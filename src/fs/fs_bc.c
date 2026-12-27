/*=================================================================
 * FS のブロックのキャッシュと I/O(段階 2)。
 *
 * - キャッシュに置くのは**メタデータのブロックだけ**(データは受け渡しの枠を通して直に読み書きする)。
 * - 読みは非同期: fs_bget() は無ければ読みを出して FS_MISS を返す。操作は読みが済んだら最初からやり直す。
 *   **同じ呼び出しの中で揃えたブロックは追い出さない**(lru の印 = その呼び出しの番号)。
 * - 追い出すのは、汚れていない(txn に入っていない・本来の場所に書いてある)・pinned でないものだけ。
 * - ブロック側との受け渡しは 520 バイトの LBA の並び(D22)。書くときに kpi_copy_in で PI を付け、
 *   読んだら kpi_copy_out で照合して外す。メタデータは頭(magic 以外: 自分の番地・CRC32C)も読んだときに見る。
 * ===============================================================*/
#include "fs_int.h"

#define IO_SLOT_BYTES (FS_BLOCK_LBAS * KPI_STRIDE)   /* 4,160 */

/* ---- 頭と CRC ---- */
uint32_t fs_crc_block(uint32_t seed, const void *blk)
{
    static const uint8_t zero4[4] = { 0, 0, 0, 0 };
    const uint8_t *b = (const uint8_t *)blk;
    uint32_t c = osal_crc32c(0xFFFFFFFFu ^ seed, b, 4);
    c = osal_crc32c(c, zero4, 4);
    c = osal_crc32c(c, b + 8, FS_BLOCK - 8u);
    return ~c;
}

void fs_hdr_seal(uint32_t seed, void *blk, uint32_t magic, uint64_t blkno, uint64_t gen, uint64_t owner)
{
    fs_hdr_t *h = (fs_hdr_t *)blk;
    h->magic = magic;
    h->blkno = blkno;
    h->gen = gen;
    h->owner = owner;
    h->crc = 0;
    h->crc = fs_crc_block(seed, blk);
}

int fs_hdr_check(uint32_t seed, const void *blk, uint32_t magic, uint64_t blkno)
{
    const fs_hdr_t *h = (const fs_hdr_t *)blk;
    if (magic != 0 && h->magic != magic) return 1;
    if (h->blkno != blkno) return 2;
    if (h->crc != fs_crc_block(seed, blk)) return 3;
    return 0;
}

/* ---- 版と機能の旗(mount と fsck が同じ決まりで見る)---- */
int fs_sb_check(const fs_sb_t *sb, int rdonly)
{
    if (sb->version != FS_VERSION || sb->draft != FS_DRAFT) {
        osal_log(OSAL_LOG_ERR, "fs: ボリュームの版 %u(下書き %u)は使えない(使えるのは版 %u、下書き %u)。mkfs し直す\n",
                 sb->version, sb->draft, FS_VERSION, FS_DRAFT);
        return -VFS_EINVAL;
    }
    if (sb->feat_incompat & ~FS_INCOMPAT_KNOWN) {
        osal_log(OSAL_LOG_ERR, "fs: 知らない機能を使っているボリューム(incompat %llx)\n",
                 (unsigned long long)(sb->feat_incompat & ~FS_INCOMPAT_KNOWN));
        return -VFS_EINVAL;
    }
    if ((sb->feat_incompat & FS_INCOMPAT_CASEFOLD) && sb->casefold_ver != FS_CASEFOLD_VER) {
        osal_log(OSAL_LOG_ERR, "fs: 大小文字の対応表の版 %u は使えない(使えるのは %u)\n", sb->casefold_ver, FS_CASEFOLD_VER);
        return -VFS_EINVAL;
    }
    if ((sb->feat_ro_compat & ~FS_RO_COMPAT_KNOWN) && !rdonly) {
        osal_log(OSAL_LOG_ERR, "fs: 知らない機能を使っているボリューム(ro_compat %llx)。読み出し専用でしか mount できない\n",
                 (unsigned long long)(sb->feat_ro_compat & ~FS_RO_COMPAT_KNOWN));
        return -VFS_EROFS;
    }
    return 0;
}

/* ---- 初期化 ---- */
int fs_bc_init(fs_t *fs, uint32_t ncb)
{
    /* FS ごとに 1 度だけ領域を受け取る(0 = 本体は OSAL_REGION_FS_CACHE、スナップショットの枠は全部で
     * OSAL_REGION_FS_SNAP を 1 度に受け取って FS_SNAP_NCB ずつ分ける。段階 7)*/
    static struct {
        int done;
        uint8_t *cache_mem, *io_mem, *jbuf, *io_used;
        fs_cb_t *cbs;
        uint32_t *hash, ncb, nhash;
    } s_m[FS_MAX_MOUNTS + FS_NODES_MAX];
    static uint8_t *s_snap_mem, *s_node_mem;
    static size_t s_snap_each, s_node_each;
    static uint32_t s_node_n;
    /* 複数コア(段階 12): node 1.. の本体の FS は g_fs_node[] にあり、置き場は OSAL_REGION_FS_NODE を 1 度に受け取って分ける */
    const int is_node = fs >= &g_fs_node[0] && fs < &g_fs_node[FS_NODES_MAX];
    const uint32_t idx = is_node ? FS_MAX_MOUNTS + (uint32_t)(fs - g_fs_node) : (uint32_t)(fs - g_fs);
    if (idx >= FS_MAX_MOUNTS + FS_NODES_MAX || (is_node && fs == &g_fs_node[0])) return -1;
    if (idx > 0 && idx < FS_MAX_MOUNTS) ncb = FS_SNAP_NCB;
    if (!s_m[idx].done) {
        uint32_t nhash = 1;
        while (nhash < ncb * 2u) nhash <<= 1;
        const size_t need = (size_t)ncb * FS_BLOCK + (size_t)ncb * sizeof(fs_cb_t) + (size_t)nhash * 4u +
                            (size_t)FS_IO_SLOTS * IO_SLOT_BYTES + FS_IO_SLOTS +
                            (size_t)(FS_TXN_MAX_BLOCKS + 2u) * IO_SLOT_BYTES + 3u * 4096u;
        uint8_t *m;
        if (idx == 0) {
            m = (uint8_t *)osal_region(OSAL_REGION_FS_CACHE, need);
        } else if (is_node) {
            const uint32_t k = idx - FS_MAX_MOUNTS;   /* 1.. */
            if (s_node_mem == NULL) {
                s_node_n = fs_node_cfg_count() > 1u ? fs_node_cfg_count() - 1u : 1u;   /* 設定の数(mount の前に取る)*/
                s_node_each = (need + 4095u) & ~(size_t)4095u;
                s_node_mem = (uint8_t *)osal_region(OSAL_REGION_FS_NODE, s_node_each * s_node_n);
                if (s_node_mem == NULL)
                    osal_log(OSAL_LOG_ERR, "fs: コア %u 個分のキャッシュの置き場(%llu MiB)を取れない\n", s_node_n,
                             (unsigned long long)((s_node_each * s_node_n) >> 20));
            }
            m = (s_node_mem && k - 1u < s_node_n) ? s_node_mem + s_node_each * (k - 1u) : NULL;
        } else {
            if (s_snap_mem == NULL) {
                s_snap_each = (need + 4095u) & ~(size_t)4095u;
                s_snap_mem = (uint8_t *)osal_region(OSAL_REGION_FS_SNAP, s_snap_each * FS_SNAP_MOUNTS);
            }
            m = s_snap_mem ? s_snap_mem + s_snap_each * (idx - 1u) : NULL;
        }
        if (m == NULL) return -1;
        s_m[idx].cache_mem = m; m += (size_t)ncb * FS_BLOCK;
        s_m[idx].cbs = (fs_cb_t *)(void *)m; m += (size_t)ncb * sizeof(fs_cb_t);
        m = (uint8_t *)(((uintptr_t)m + 63u) & ~(uintptr_t)63u);
        s_m[idx].hash = (uint32_t *)(void *)m; m += (size_t)nhash * 4u;
        m = (uint8_t *)(((uintptr_t)m + 4095u) & ~(uintptr_t)4095u);
        s_m[idx].io_mem = m; m += (size_t)FS_IO_SLOTS * IO_SLOT_BYTES;
        s_m[idx].io_used = m; m += FS_IO_SLOTS;
        m = (uint8_t *)(((uintptr_t)m + 4095u) & ~(uintptr_t)4095u);
        s_m[idx].jbuf = m;
        s_m[idx].ncb = ncb;
        s_m[idx].nhash = nhash;
        /* data は消すときも残すので、書くのは 1 度だけ(468 MiB のキャッシュでは 12 万個で、ノードの参加の step には長い。段階 16.3)*/
        for (uint32_t i = 0; i < ncb; i++) s_m[idx].cbs[i].data = s_m[idx].cache_mem + (size_t)i * FS_BLOCK;
        s_m[idx].done = 1;
    }
    fs->cbs = s_m[idx].cbs;
    fs->ncb = s_m[idx].ncb;
    fs->hash = s_m[idx].hash;
    fs->io_mem = s_m[idx].io_mem;
    fs->jbuf = s_m[idx].jbuf;
    fs->io_used = s_m[idx].io_used;
    fs->nhash = s_m[idx].nhash;
    if (is_node) {
        /* ノード 1.. はノード 0 の step の中で mount を始める(参加・引き継ぎ)。消すのは約 55 us かかるので、mount の
         * 操作の初めに区切って消す(段階 12)*/
        fs->bc_need_reset = 1;
        fs->bc_reset_pos = 0;
        return 0;
    }
    fs_bc_reset(fs);
    return 0;
}

void fs_bc_reset(fs_t *fs) { (void)fs_bc_reset_part(fs, 0, ~0u); }

/* キャッシュを [from, from + n) だけ消し、ハッシュも同じ割合で消す。終わりまで来たら受け渡しの枠も消す。次の番号を返す(ncb = 済んだ)。
 * mount の再生の後に区切って使う(全部で約 55 us。その間はキャッシュを使わない。段階 12)*/
/* 置き場の全部に 1 度触る(段階 12: Linux の匿名の mmap は触るまで実メモリが無く、ノードを参加させる step で初めて触ると
 * page fault で 1 step が 165 us になった。mount の前に殻から呼ぶ。RTOS の静的な領域では要らない)*/
void fs_bc_prefault(fs_t *fs)
{
    for (uint32_t i = 0; i < fs->ncb; i++) fs->cbs[i].data[0] = 0;
    for (size_t o = 0; o < (size_t)FS_IO_SLOTS * IO_SLOT_BYTES; o += 4096u) fs->io_mem[o] = 0;
    for (size_t o = 0; o < (size_t)(FS_TXN_MAX_BLOCKS + 2u) * IO_SLOT_BYTES; o += 4096u) fs->jbuf[o] = 0;
    fs_bc_reset(fs);
}

uint32_t fs_bc_reset_part(fs_t *fs, uint32_t from, uint32_t n)
{
    uint32_t to = n > fs->ncb - from ? fs->ncb : from + n;
    for (uint32_t i = from; i < to; i++) {
        uint8_t *d = fs->cbs[i].data;
        kmemset(&fs->cbs[i], 0, sizeof(fs_cb_t));
        fs->cbs[i].data = d;
    }
    /* ハッシュも同じ割合で区切って消す(キャッシュに比例する。468 MiB で 1 MiB あり、最後にまとめて消すと 100 us を超えた。段階 16.3)*/
    const uint32_t per = (fs->nhash + fs->ncb - 1u) / fs->ncb;
    const uint32_t h0 = from * per < fs->nhash ? from * per : fs->nhash;
    const uint32_t h1 = to < fs->ncb && to * per < fs->nhash ? to * per : fs->nhash;
    kmemset(&fs->hash[h0], 0, (size_t)(h1 - h0) * 4u);
    if (to < fs->ncb) return to;
    kmemset(fs->io_used, 0, FS_IO_SLOTS);
    for (uint32_t i = 0; i < FS_IOS; i++) {
        kmemset(&fs->ios[i], 0, sizeof(fs_io_t));
        fs->ios[i].next_free = i + 1u;
    }
    fs->io_free_head = 0;
    fs->io_rotor = 0;
    fs->io_inflight = 0;
    fs->blk_busy = 0;
    fs->clock_hand = 0;
    fs->lru_tick = 1;
    fs->ndirty_ckpt = 0;
    return fs->ncb;
}

/* ---- ハッシュ ---- */
static inline uint32_t hslot(fs_t *fs, uint64_t blkno)
{
    /* トークンの枠の番号から選ぶ: 同じ枠のブロックは必ず 1 本の鎖に並ぶ(トークンを返すときに枠から探す。fs_node.c の yield_one)*/
    return fs_tok_slot_blk(blkno) & (fs->nhash - 1u);
}

static int hfind(fs_t *fs, uint64_t blkno)
{
    uint32_t i = fs->hash[hslot(fs, blkno)];
    while (i) {
        fs_cb_t *c = &fs->cbs[i - 1u];
        if (c->state != CB_FREE && c->blkno == blkno) return (int)(i - 1u);
        i = c->hnext;
    }
    return -1;
}

/* トークンの枠 slot のブロックを順に返す。*it は 0 から始める(返したものを捨ててもよい)。-1 = 終わり */
int fs_cb_slot_next(fs_t *fs, uint32_t slot, uint32_t *it)
{
    uint32_t i = *it == 0 ? fs->hash[slot & (fs->nhash - 1u)] : *it - 1u;
    while (i) {
        const fs_cb_t *c = &fs->cbs[i - 1u];
        const uint32_t cur = i - 1u;
        i = c->hnext;
        if (c->state != CB_FREE && c->tslot == slot && fs_tok_blk_needed(fs, c->blkno)) { *it = i + 1u; return (int)cur; }
    }
    return -1;
}

static void hremove(fs_t *fs, uint32_t idx)
{
    uint32_t *pp = &fs->hash[hslot(fs, fs->cbs[idx].blkno)];
    while (*pp) {
        if (*pp == idx + 1u) { *pp = fs->cbs[idx].hnext; break; }
        pp = &fs->cbs[*pp - 1u].hnext;
    }
    fs->cbs[idx].hnext = 0;
}

static void hinsert(fs_t *fs, uint32_t idx)
{
    uint32_t *head = &fs->hash[hslot(fs, fs->cbs[idx].blkno)];
    fs->cbs[idx].hnext = *head;
    *head = idx + 1u;
}

static int cb_evictable(fs_t *fs, const fs_cb_t *c)
{
    return c->state == CB_FREE ||
           ((c->state == CB_VALID || c->state == CB_ERROR) && !c->pinned && c->txn == 0 && !c->ckpt &&
            !c->in_commit && !c->yhome && c->lru != fs->lru_tick);
}

/* 空きを 1 つ作る(時計回り)。-1 = 作れない */
static int cb_take(fs_t *fs, uint64_t blkno)
{
    for (uint32_t n = 0; n < fs->ncb; n++) {
        const uint32_t i = fs->clock_hand;
        fs->clock_hand = (fs->clock_hand + 1u) % fs->ncb;
        fs_cb_t *c = &fs->cbs[i];
        if (!cb_evictable(fs, c)) continue;
        if (c->state != CB_FREE) hremove(fs, i);
        uint8_t *d = c->data;
        kmemset(c, 0, sizeof(*c));
        c->data = d;
        c->blkno = blkno;
        c->lru = fs->lru_tick;
        c->tslot = fs_tok_slot_blk(blkno);
        hinsert(fs, i);
        return (int)i;
    }
    return -1;
}

uint32_t fs_bc_free_estimate(fs_t *fs, uint32_t cap)
{
    /* cap 個見つかったら止める(多くは追い出せるので、ふつうは cap 個ほどを見て終わる。全部を見ると 4,096 個で約 3 us)*/
    uint32_t n = 0;
    for (uint32_t i = 0; i < fs->ncb && n < cap; i++) n += cb_evictable(fs, &fs->cbs[i]) ? 1u : 0u;
    return n;
}

void fs_wake(fs_t *fs) { fs->event_gen++; }

/* ---- 受け渡しの枠 ---- */
fs_io_t *fs_io_alloc(fs_t *fs, uint32_t nblocks)
{
    if (fs->io_free_head >= FS_IOS) return NULL;
    uint32_t start = 0xFFFFFFFFu;
    if (nblocks) {
        /* 続いた nblocks 個の枠を探す(最初に合うもの)*/
        /* 前に取った所の後ろから探し、端まで行ったら先頭から(続いた枠は端をまたがない)*/
        uint32_t run = 0;
        const uint32_t from = fs->io_rotor < FS_IO_SLOTS ? fs->io_rotor : 0u;
        for (uint32_t i = from; i < FS_IO_SLOTS; i++) {
            if (fs->io_used[i]) { run = 0; continue; }
            if (++run == nblocks) { start = i + 1u - nblocks; break; }
        }
        if (start == 0xFFFFFFFFu) {
            run = 0;
            const uint32_t to = from + nblocks - 1u < FS_IO_SLOTS ? from + nblocks - 1u : FS_IO_SLOTS;
            for (uint32_t i = 0; i < to; i++) {
                if (fs->io_used[i]) { run = 0; continue; }
                if (++run == nblocks) { start = i + 1u - nblocks; break; }
            }
        }
        if (start == 0xFFFFFFFFu) return NULL;
        fs->io_rotor = start + nblocks;
        for (uint32_t i = 0; i < nblocks; i++) fs->io_used[start + i] = 1;
    }
    fs_io_t *io = &fs->ios[fs->io_free_head];
    const uint32_t nf = io->next_free;
    kmemset(io, 0, sizeof(*io));
    io->fs = fs;
    io->in_use = 1;
    io->slot = start;
    io->nslots = nblocks;
    fs->io_free_head = nf;
    return io;
}

void fs_io_free(fs_t *fs, fs_io_t *io)
{
    for (uint32_t i = 0; i < io->nslots; i++) fs->io_used[io->slot + i] = 0;
    io->in_use = 0;
    io->next_free = fs->io_free_head;
    fs->io_free_head = (uint32_t)(io - fs->ios);
}

uint8_t *fs_io_buf(fs_t *fs, fs_io_t *io)
{
    return fs->io_mem + (size_t)io->slot * IO_SLOT_BYTES;
}

/* ---- 完了 ---- */
void fs_jnl_io_done(fs_t *fs, fs_io_t *io, int status);   /* fs_jnl.c */
void fs_file_io_done(fs_t *fs, fs_io_t *io, int status);  /* fs_file.c */

uint64_t g_fs_io_done_gen;
volatile int g_fs_test_busy_nowake;

static void io_done(void *arg, int status)
{
    fs_io_t *io = (fs_io_t *)arg;
    fs_t *fs = io->fs;
    fs->io_inflight--;
    __atomic_fetch_add(&g_fs_io_done_gen, 1u, __ATOMIC_RELAXED);   /* どのコアの FS の完了でも増える(段階 12)*/
    switch (io->kind) {
    case IO_META_READ: {
        fs_cb_t *c = &fs->cbs[io->cb];
        fs->st.meta_reads++;
        if (status != BLK_OK) {
            fs->st.meta_read_err++;
            c->state = CB_ERROR;
        } else {
            uint32_t bad;
            if (kpi_copy_out(c->data, fs_io_buf(fs, io), FS_BLOCK_LBAS, io->blkno * FS_BLOCK_LBAS, &bad) != KPI_OK) {
                fs->st.pi_err++;
                c->state = CB_ERROR;
                osal_log(OSAL_LOG_WARN, "fs: ブロック %llu の PI が合わない(LBA %llu)\n",
                         (unsigned long long)io->blkno, (unsigned long long)(io->blkno * FS_BLOCK_LBAS + bad));
            } else {
                const int e = fs_bcheck(fs, c->data, 0, io->blkno);
                if (e) {
                    if (e == 2) fs->st.self_err++; else fs->st.crc_err++;
                    c->state = CB_ERROR;
                    osal_log(OSAL_LOG_WARN, "fs: ブロック %llu の頭が合わない(%s)\n", (unsigned long long)io->blkno,
                             e == 2 ? "自分の番地" : "CRC32C");
                } else {
                    c->state = CB_VALID;
                }
            }
        }
        fs_io_free(fs, io);
        fs_wake(fs);
        return;
    }
    case IO_UNMAP:
        if (io->cb < FS_UMS) { fs->um[io->cb].st = UMS_DONE; fs_wake(fs); }   /* 段階 16.5: 次の step でまとめて外す */
        else fs_busy_unmap_done(fs, io->blkno, io->nslots ? 0u : (uint32_t)io->file_off);
        fs_io_free(fs, io);
        return;
    case IO_RESIZE:
        fs_resize_io_done(fs, io, status);
        return;
    case IO_DATA_READ:
    case IO_DATA_WRITE:
        fs_file_io_done(fs, io, status);
        return;
    default:
        fs_jnl_io_done(fs, io, status);
        return;
    }
}

static int io_submit(fs_t *fs, fs_io_t *io, uint64_t blkno, uint32_t nblocks, int write, uint8_t *buf)
{
    io->blkno = blkno;
    io->sge.addr = buf ? buf : fs_io_buf(fs, io);
    io->sge.len = nblocks * IO_SLOT_BYTES;
    io->sgl.sge = &io->sge;
    io->sgl.n = 1;
    const int rc = write
        ? fs->ops->write(fs->vol, blkno * FS_BLOCK_LBAS, nblocks * FS_BLOCK_LBAS, &io->sgl, BLK_WF_NONE, io_done, io)
        : fs->ops->read(fs->vol, blkno * FS_BLOCK_LBAS, nblocks * FS_BLOCK_LBAS, &io->sgl, io_done, io);
    if (rc == BLK_OK) {
        fs->io_inflight++;
    } else if (rc == BLK_EBUSY) {
        /* 断られた側は FS_MISS / WAIT_EVENT で自分の event_gen を待つ。自分の I/O が 1 つも出ていなければ誰も起こさない
         * ので、fs_job_step が「どれかの FS の I/O の完了」か「時間」で起こす */
        fs->st.blk_busy++;
        if (!fs->blk_busy) {
            fs->blk_busy = 1;
            fs->blk_busy_gen = g_fs_io_done_gen;
            fs->blk_busy_t = timer_now();
        }
    }
    return rc;
}

int fs_io_submit_read(fs_t *fs, fs_io_t *io, uint64_t blkno, uint32_t nblocks)
{
    return io_submit(fs, io, blkno, nblocks, 0, io->nslots ? NULL : io->dst);
}

int fs_io_submit_write(fs_t *fs, fs_io_t *io, uint64_t blkno, uint32_t nblocks)
{
    return io_submit(fs, io, blkno, nblocks, 1, io->nslots ? NULL : io->dst);
}

int fs_io_unmap(fs_t *fs, uint64_t blkno, uint32_t nblocks, uint32_t slot)
{
    fs_io_t *io = fs_io_alloc(fs, 0);
    if (io == NULL) return BLK_EBUSY;
    io->kind = IO_UNMAP;
    io->cb = slot;
    io->blkno = blkno;
    io->file_off = nblocks;   /* 完了で待ちを外す範囲 */
    const int rc = fs->ops->unmap(fs->vol, blkno * FS_BLOCK_LBAS, (uint64_t)nblocks * FS_BLOCK_LBAS, io_done, io);
    if (rc != BLK_OK) { fs_io_free(fs, io); return rc; }
    fs->io_inflight++;
    fs->st.unmaps++;
    return 0;
}

/* ---- 揃える ---- */
/* 持ち続けるブロック(SB)をトークンを返した後に読み直す(段階 12)*/
static int reread_pinned(fs_t *fs, uint32_t i)
{
    fs_io_t *io = fs_io_alloc(fs, 1);
    if (io == NULL) return FS_MISS;
    fs->cbs[i].state = CB_READING;
    io->kind = IO_META_READ;
    io->cb = i;
    if (io_submit(fs, io, fs->cbs[i].blkno, 1, 0, NULL) != BLK_OK) { fs->cbs[i].state = CB_STALE; fs_io_free(fs, io); }
    fs->st.misses++;
    return FS_MISS;
}

int fs_bget(fs_t *fs, uint64_t blkno, vfs_op_t *op)
{
    if (fs->multi && fs_tok_blk_needed(fs, blkno)) {
        /* 複数コア(段階 12): 揃える前にトークン(読み / 操作が変えるなら書き)。無ければ求めて待つ */
        const int r = fs_tok_get(fs, fs_tok_slot_blk(blkno), fs->tok_intent, op);
        if (r) return r;
    }
    if (blkno == 0 && fs->sb_cb != 0xFFFFFFFFu) {
        fs_cb_t *c = &fs->cbs[fs->sb_cb];
        if (c->state == CB_VALID) return (int)fs->sb_cb;
        if (c->state == CB_STALE) return reread_pinned(fs, fs->sb_cb);
        if (c->state == CB_ERROR) { FS_SET_RO(fs); return -VFS_EIO; }
        fs->st.misses++;
        return FS_MISS;
    }
    if (blkno >= fs->nblocks && !fs_size_covers(fs, blkno)) return -VFS_EIO;   /* 拡張した大きさをまだ取り込んでいないことがある */
    const int f = hfind(fs, blkno);
    if (f >= 0) {
        fs_cb_t *c = &fs->cbs[f];
        if (c->state == CB_VALID) { c->lru = fs->lru_tick; return f; }
        if (c->state == CB_ERROR) { FS_SET_RO(fs); return -VFS_EIO; }
        if (c->state == CB_STALE) return reread_pinned(fs, (uint32_t)f);
        fs->st.misses++;
        if (op) op->p.mrd = 1;
        return FS_MISS;   /* 読んでいる途中 */
    }
    fs->st.misses++;
    fs_io_t *io = fs_io_alloc(fs, 1);
    if (io == NULL) return FS_MISS;   /* 枠が空いたら(I/O の完了で起こされて)やり直す */
    const int i = cb_take(fs, blkno);
    if (i < 0) { fs_io_free(fs, io); fs->ckpt_req = 1; return FS_MISS; }
    fs->cbs[i].state = CB_READING;
    io->kind = IO_META_READ;
    io->cb = (uint32_t)i;
    if (io_submit(fs, io, blkno, 1, 0, NULL) != BLK_OK) {
        hremove(fs, (uint32_t)i);
        fs->cbs[i].state = CB_FREE;
        fs_io_free(fs, io);
    } else if (op) op->p.mrd = 1;
    return FS_MISS;
}

int fs_bnew(fs_t *fs, uint64_t blkno)
{
    int i = hfind(fs, blkno);
    if (i >= 0) {
        if (fs->cbs[i].state == CB_READING) return FS_MISS;   /* 解放前の読みが残っている(起こされるのを待つ)*/
    } else {
        i = cb_take(fs, blkno);
        if (i < 0) { fs->ckpt_req = 1; return FS_MISS; }
    }
    fs_cb_t *c = &fs->cbs[i];
    c->state = CB_VALID;
    c->lru = fs->lru_tick;
    kmemset(c->data, 0, FS_BLOCK);
    return i;
}

/* 解放したメタデータのブロックをキャッシュから外す。**汚れているものは外さない**(txn の並びが番号で指しているため。
 * 中身はもう意味が無いが、txn が写してジャーナルへ入れ、checkpoint が本来の場所へ書くだけで害は無い。解放した
 * メタデータのブロックは次の checkpoint まで再利用しない(fs_alloc.c)ので、データを上書きすることも無い)*/
void fs_bforget(fs_t *fs, uint64_t blkno)
{
    const int i = hfind(fs, blkno);
    if (i < 0) return;
    fs_cb_t *c = &fs->cbs[i];
    if (c->state == CB_READING || c->in_commit || c->txn != 0 || c->ckpt || c->yhome) return;
    c->pinned = 0;
    hremove(fs, (uint32_t)i);
    c->state = CB_FREE;
}

/* トークンを返したブロックをキャッシュから捨てる(段階 12)。持ち続けるもの(SB)は CB_STALE にして次に使うときに読み直す。
 * 汚れているもの・書いている途中のものは呼び出し側が先に済ませる */
void fs_cb_drop(fs_t *fs, uint32_t i)
{
    fs_cb_t *c = &fs->cbs[i];
    if (c->state == CB_FREE || c->state == CB_READING) return;
    if (c->pinned) { c->state = CB_STALE; return; }
    hremove(fs, i);
    c->state = CB_FREE;
}

/* 管理の経路(引き継ぎ・mount の後): ブロックがキャッシュにあれば捨てる(汚れていなければ)*/
void fs_cb_forget_clean(fs_t *fs, uint64_t blkno)
{
    const int i = hfind(fs, blkno);
    if (i < 0) return;
    fs_cb_t *c = &fs->cbs[i];
    if (c->txn || c->in_commit || c->ckpt || c->yhome) return;
    fs_cb_drop(fs, (uint32_t)i);
}

int fs_cb_find(fs_t *fs, uint64_t blkno) { return hfind(fs, blkno); }

/* 複数コアのノード 0 の mount の後(段階 12): トークンを持たずに揃えたブロックを捨てる。持ち続けるもののうち SB は
 * 読み直しの印に(AG とビットマップと解放の記録は自分のものなので残す)*/
uint32_t fs_bc_drop_unpinned(fs_t *fs, uint32_t from, uint32_t n)
{
    const uint32_t to = n > fs->ncb - from ? fs->ncb : from + n;
    for (uint32_t i = from; i < to; i++) {
        fs_cb_t *c = &fs->cbs[i];
        if (c->state != CB_VALID && c->state != CB_ERROR) continue;
        if (c->txn || c->in_commit || c->ckpt || c->yhome) continue;
        if (c->pinned && c->blkno != 0) continue;
        fs_cb_drop(fs, i);
    }
    return to;
}
