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
uint32_t fs_crc_block(const void *blk)
{
    static const uint8_t zero4[4] = { 0, 0, 0, 0 };
    const uint8_t *b = (const uint8_t *)blk;
    uint32_t c = osal_crc32c(0xFFFFFFFFu, b, 4);
    c = osal_crc32c(c, zero4, 4);
    c = osal_crc32c(c, b + 8, FS_BLOCK - 8u);
    return ~c;
}

void fs_hdr_seal(void *blk, uint32_t magic, uint64_t blkno, uint64_t gen, uint64_t owner)
{
    fs_hdr_t *h = (fs_hdr_t *)blk;
    h->magic = magic;
    h->blkno = blkno;
    h->gen = gen;
    h->owner = owner;
    h->crc = 0;
    h->crc = fs_crc_block(blk);
}

int fs_hdr_check(const void *blk, uint32_t magic, uint64_t blkno)
{
    const fs_hdr_t *h = (const fs_hdr_t *)blk;
    if (magic != 0 && h->magic != magic) return 1;
    if (h->blkno != blkno) return 2;
    if (h->crc != fs_crc_block(blk)) return 3;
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
    } s_m[FS_MAX_MOUNTS];
    static uint8_t *s_snap_mem;
    static size_t s_snap_each;
    const uint32_t idx = (uint32_t)(fs - g_fs);
    if (idx >= FS_MAX_MOUNTS) return -1;
    if (idx > 0) ncb = FS_SNAP_NCB;
    if (!s_m[idx].done) {
        uint32_t nhash = 1;
        while (nhash < ncb * 2u) nhash <<= 1;
        const size_t need = (size_t)ncb * FS_BLOCK + (size_t)ncb * sizeof(fs_cb_t) + (size_t)nhash * 4u +
                            (size_t)FS_IO_SLOTS * IO_SLOT_BYTES + FS_IO_SLOTS +
                            (size_t)(FS_TXN_MAX_BLOCKS + 2u) * IO_SLOT_BYTES + 3u * 4096u;
        uint8_t *m;
        if (idx == 0) {
            m = (uint8_t *)osal_region(OSAL_REGION_FS_CACHE, need);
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
        s_m[idx].done = 1;
    }
    fs->cbs = s_m[idx].cbs;
    fs->ncb = s_m[idx].ncb;
    fs->hash = s_m[idx].hash;
    fs->io_mem = s_m[idx].io_mem;
    fs->jbuf = s_m[idx].jbuf;
    fs->io_used = s_m[idx].io_used;
    fs->nhash = s_m[idx].nhash;
    for (uint32_t i = 0; i < fs->ncb; i++) fs->cbs[i].data = s_m[idx].cache_mem + (size_t)i * FS_BLOCK;
    fs_bc_reset(fs);
    return 0;
}

void fs_bc_reset(fs_t *fs)
{
    for (uint32_t i = 0; i < fs->ncb; i++) {
        uint8_t *d = fs->cbs[i].data;
        kmemset(&fs->cbs[i], 0, sizeof(fs_cb_t));
        fs->cbs[i].data = d;
    }
    kmemset(fs->hash, 0, (size_t)fs->nhash * 4u);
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
}

/* ---- ハッシュ ---- */
static inline uint32_t hslot(fs_t *fs, uint64_t blkno)
{
    uint64_t x = blkno * 0x9E3779B97F4A7C15ull;
    return (uint32_t)(x >> 32) & (fs->nhash - 1u);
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
            !c->in_commit && c->lru != fs->lru_tick);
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
    g_fs_io_done_gen++;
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
                const int e = fs_hdr_check(c->data, 0, io->blkno);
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
        fs_busy_unmap_done(fs, io->blkno, io->nslots ? 0u : (uint32_t)io->file_off);
        fs_io_free(fs, io);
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

int fs_io_unmap(fs_t *fs, uint64_t blkno, uint32_t nblocks)
{
    fs_io_t *io = fs_io_alloc(fs, 0);
    if (io == NULL) return -1;
    io->kind = IO_UNMAP;
    io->blkno = blkno;
    io->file_off = nblocks;   /* 完了で待ちを外す範囲 */
    const int rc = fs->ops->unmap(fs->vol, blkno * FS_BLOCK_LBAS, (uint64_t)nblocks * FS_BLOCK_LBAS, io_done, io);
    if (rc != BLK_OK) { fs_io_free(fs, io); return -1; }
    fs->io_inflight++;
    fs->st.unmaps++;
    return 0;
}

/* ---- 揃える ---- */
int fs_bget(fs_t *fs, uint64_t blkno, vfs_op_t *op)
{
    (void)op;
    if (blkno == 0 && fs->sb_cb != 0xFFFFFFFFu) return (int)fs->sb_cb;
    if (blkno >= fs->nblocks) return -VFS_EIO;
    const int f = hfind(fs, blkno);
    if (f >= 0) {
        fs_cb_t *c = &fs->cbs[f];
        if (c->state == CB_VALID) { c->lru = fs->lru_tick; return f; }
        if (c->state == CB_ERROR) { fs->ro = 1; return -VFS_EIO; }
        fs->st.misses++;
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
    }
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
    if (c->state == CB_READING || c->in_commit || c->txn != 0 || c->ckpt) return;
    c->pinned = 0;
    hremove(fs, (uint32_t)i);
    c->state = CB_FREE;
}
