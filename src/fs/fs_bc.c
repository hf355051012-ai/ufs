/*=================================================================
 * FS のブロックのキャッシュと I/O(段階 2)。
 *
 * - キャッシュに置くのは**メタデータのブロックだけ**(データは受け渡しの枠を通して直に読み書きする)。
 * - 読みは非同期: fs_bget() は無ければ読みを出して FS_MISS を返す。操作は読みが済んだら最初からやり直す。
 *   **同じ呼び出しの中で揃えたブロックは追い出さない**(lru の印 = その呼び出しの番号)。
 * - 置き場はノードごとに 1 組で、そのノードの全部の FS が分け合う(段階 17.1b)。鍵は(FS、ブロック番号)。FS が 2 つ以上あるときは、
 *   1 つの FS が使ってよい上限と、ほかの FS が追い出せない最低限の取り分がある。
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
    /* 組とレーンの数は表の大きさと番地の計算に使う: 範囲の外なら使わない(段階 29.1)*/
    int bad = sb->nsets < FS_SETS_MIN || sb->nsets > FS_SETS_MAX || sb->nlanes < FS_LANES_MIN || sb->nlanes > FS_LANES_MAX;
    for (uint32_t k = 0; !bad && k < sb->nsets; k++)
        bad = sb->jnl[k].len <= 4u || sb->jnl[k].start == 0 || sb->jnl[k].start >= sb->nblocks || sb->jnl[k].len > sb->nblocks - sb->jnl[k].start;
    if (bad) {
        osal_log(OSAL_LOG_ERR, "fs: 組の数 %u・レーンの数 %u・ジャーナルの場所のどれかが範囲の外\n", sb->nsets, sb->nlanes);
        return -VFS_EIO;
    }
    return 0;
}

/* ---- 分け合う資源の組(段階 17.1b。説明は fs_int.h)---- */
fs_core_t *g_fs_core;
uint32_t g_fs_use_max_pct = 75;
uint32_t g_fs_jbufs = FS_JBUFS_MAX;
volatile int g_fs_test_share_nowake;
#define JBUF_BYTES ((size_t)(FS_TXN_MAX_BLOCKS + 2u) * IO_SLOT_BYTES)

size_t fs_core_io_bytes(const fs_sizes_t *z) { return (size_t)z->slots * IO_SLOT_BYTES + z->slots + (size_t)z->jbufs * JBUF_BYTES; }

int fs_core_init(uint32_t node, uint32_t ncb)
{
    /* ノード 0 は OSAL_REGION_FS_CACHE、1.. は OSAL_REGION_FS_NODE を 1 度に受け取って分ける */
    static uint8_t *s_node_mem;
    static size_t s_node_each;
    static uint32_t s_node_n;
    if (node >= g_fs_sz.nodes) return -1;
    fs_core_t *cr = &g_fs_core[node];
    if (cr->ready) return 0;
    uint32_t nhash = 1;
    while (nhash < ncb * 2u) nhash <<= 1;
    const size_t need = (size_t)ncb * FS_BLOCK + (size_t)ncb * sizeof(fs_cb_t) + (size_t)nhash * 4u +
                        fs_core_io_bytes(&g_fs_sz) + 3u * 4096u;
    uint8_t *m;
    if (node == 0) {
        m = (uint8_t *)osal_region(OSAL_REGION_FS_CACHE, need);
    } else {
        if (s_node_mem == NULL) {
            /* 後からノードを増やせるように、ノードの数の上限まで取る(段階 29.2)。領域が足りなければ入るだけ。ただし設定の数より減らさない */
            const uint32_t cfg = fs_node_cfg_count() > 1u ? fs_node_cfg_count() - 1u : 1u;
            if (s_node_n == 0) {   /* 大きさは 1 度だけ決める(受け取る途中で止まったコアの続きをほかのコアが行うとき、同じ大きさで頼む。段階 29.6d)*/
                s_node_each = (need + 4095u) & ~(size_t)4095u;
                const size_t fit = osal_region_avail() / s_node_each;
                uint32_t n = g_fs_sz.nodes - 1u;
                if (n > fit) n = (uint32_t)fit;
                __atomic_store_n(&s_node_n, n < cfg ? cfg : n, __ATOMIC_RELEASE);
            }
            s_node_mem = (uint8_t *)osal_region(OSAL_REGION_FS_NODE, s_node_each * s_node_n);
            if (s_node_mem == NULL)
                osal_log(OSAL_LOG_ERR, "fs: コア %u 個分のキャッシュの置き場(%llu MiB)を取れない\n", s_node_n,
                         (unsigned long long)((s_node_each * s_node_n) >> 20));
        }
        m = (s_node_mem && node - 1u < s_node_n) ? s_node_mem + s_node_each * (node - 1u) : NULL;
    }
    if (m == NULL) return -1;
    /* 作業場所などにも 1 度触る(前は fs_t の中にあり、mount の消去で触っていた)*/
    for (size_t o = 0; o < sizeof(*cr); o += 4096u) ((volatile uint8_t *)cr)[o] = 0;
    uint8_t *const cache_mem = m; m += (size_t)ncb * FS_BLOCK;
    m = (uint8_t *)(((uintptr_t)m + 63u) & ~(uintptr_t)63u);
    cr->cbs = (fs_cb_t *)(void *)m; m += (size_t)ncb * sizeof(fs_cb_t);
    m = (uint8_t *)(((uintptr_t)m + 63u) & ~(uintptr_t)63u);
    cr->hash = (uint32_t *)(void *)m; m += (size_t)nhash * 4u;
    m = (uint8_t *)(((uintptr_t)m + 4095u) & ~(uintptr_t)4095u);
    cr->io_mem = m; m += (size_t)g_fs_sz.slots * IO_SLOT_BYTES;
    cr->io_used = m; m += g_fs_sz.slots;
    m = (uint8_t *)(((uintptr_t)m + 4095u) & ~(uintptr_t)4095u);
    cr->jmem = m;
    cr->ncb = ncb;
    cr->nslots = g_fs_sz.slots;
    cr->nios = g_fs_sz.ios;
    cr->njb = g_fs_sz.jbufs;
    cr->nhash = nhash;
    /* data は消すときも残すので、書くのは 1 度だけ(468 MiB のキャッシュでは 12 万個で、ノードの参加の step には長い。段階 16.3)*/
    for (uint32_t i = 0; i < ncb; i++) cr->cbs[i].data = cache_mem + (size_t)i * FS_BLOCK;
    for (uint32_t i = 0; i < cr->nios; i++) cr->ios[i].next_free = i + 1u;
    cr->lru_tick = 1;
    cr->rcb.total = ncb;
    cr->rslot.total = cr->nslots;
    cr->rio.total = cr->nios;
    cr->ready = 1;
    return 0;
}

void fs_core_bind(fs_t *fs, uint32_t node)
{
    /* 組の中の番号 = FS の番号(g_fs の番号。ノード 1.. は fs_sh_t の番号)*/
    const uint32_t x = fs >= &g_fs[0] && fs < &g_fs[FS_MAX_MOUNTS] ? (uint32_t)(fs - g_fs) : fs->sh->id;
    fs_core_t *cr = &g_fs_core[node];
    fs->cr = cr;
    fs->cn = node;
    fs->use = &cr->use[x];
    fs->use->fs = fs;
    fs->use->hs = x * 0x9E3779B1u;
    fs->cbs = cr->cbs;
    fs->ncb = cr->ncb;
    fs->hash = cr->hash;
    fs->nhash = cr->nhash;
}

/* 置き場の全部に 1 度触る(段階 12: Linux の匿名の mmap は触るまで実メモリが無く、ノードを参加させる step で初めて触ると
 * page fault で 1 step が 165 us になった。mount の前に殻から呼ぶ。RTOS の静的な領域では要らない)*/
void fs_core_prefault(uint32_t node)
{
    fs_core_t *cr = &g_fs_core[node];
    if (cr->touched || cr->non) return;
    cr->touched = 1;
    for (uint32_t i = 0; i < cr->ncb; i++) cr->cbs[i].data[0] = 0;
    for (size_t o = 0; o < (size_t)cr->nhash * 4u; o += 4096u) ((volatile uint8_t *)cr->hash)[o] = 0;
    for (size_t o = 0; o < (size_t)cr->nslots * IO_SLOT_BYTES + cr->nslots; o += 4096u) cr->io_mem[o] = 0;
    for (size_t o = 0; o < (size_t)cr->njb * JBUF_BYTES; o += 4096u) cr->jmem[o] = 0;
}

/* ---- 使った数・上限・最低限の取り分 ---- */
static inline uint32_t q_short(const fs_quota_t *q) { return q->used < q->min ? q->min - q->used : 0u; }
/* あと n 個使ってよいか: 上限を超えず、ほかの FS の残りの取り分に食い込まない */
static int res_ok(const fs_res_t *r, const fs_quota_t *q, uint32_t n)
{
    return q->used + n <= q->max && r->used + n + (r->rsv - q_short(q)) <= r->total;
}
static void res_add(fs_res_t *r, fs_quota_t *q, uint32_t n)
{
    r->rsv -= q_short(q);
    q->used += n;
    r->used += n;
    r->rsv += q_short(q);
}
static void res_sub(fs_res_t *r, fs_quota_t *q, uint32_t n)
{
    r->rsv -= q_short(q);
    q->used -= n;
    r->used -= n;
    r->rsv += q_short(q);
}
static void quota_set(fs_res_t *r, fs_quota_t *q, int on, uint32_t non, uint32_t cap)
{
    if (!on) { q->min = 0; q->max = 0; return; }
    /* 1 つだけなら全部。2 つ以上なら上限を付け、取り分は合わせて半分まで */
    q->max = non <= 1u ? r->total : (uint32_t)((uint64_t)r->total * g_fs_use_max_pct / 100u);
    q->min = r->total / (2u * non);
    if (q->min > cap) q->min = cap;
    r->rsv += q_short(q);
}
static int s_test_nomin;
static void share_update(fs_core_t *cr)
{
    cr->non = 0;
    for (uint32_t k = 0; k < FS_USES; k++) cr->non += cr->use[k].on != 0;
    cr->rcb.rsv = cr->rslot.rsv = cr->rio.rsv = 0;
    for (uint32_t k = 0; k < FS_USES; k++) {
        fs_use_t *u = &cr->use[k];
        quota_set(&cr->rcb, &u->cb, u->on, cr->non, 256u);
        quota_set(&cr->rslot, &u->slot, u->on, cr->non, 64u);
        quota_set(&cr->rio, &u->io, u->on, cr->non, 16u);
        if (s_test_nomin) u->slot.min = 0;
    }
    if (s_test_nomin) cr->rslot.rsv = 0;
    cr->rel_gen++;
}
/* 分け合っていて足りない: ほかの FS が返したとき(か時間)に起こす(fs_job_step)*/
static void share_wait(fs_t *fs)
{
    fs_use_t *u = fs->use;
    if (fs->cr->non <= 1u) return;   /* 自分だけ: 自分の I/O の完了・checkpoint が起こす */
    if (!u->wait) u->st_waits++;
    u->wait = 1;
    u->wait_gen = fs->cr->rel_gen;
    u->wait_t = timer_now();
}

/* ---- ハッシュ ---- */
static inline uint32_t hslot(const fs_core_t *cr, const fs_use_t *u, uint64_t blkno)
{
    /* トークンの枠の番号(一番大きい表での)から選ぶ: 同じ FS の同じ枠のブロックは、続いた 2^(20 - tok_bits) 本の鎖に並ぶ
     * (トークンを返すときに枠から探す。fs_node.c の yield_one)。FS ごとにずらす(どの FS にもある番地の小さいブロックが 1 本に集まらない)*/
    return (fs_tok_fine(blkno) + u->hs) & (cr->nhash - 1u);
}

static int hfind(fs_t *fs, uint64_t blkno)
{
    uint32_t i = fs->hash[hslot(fs->cr, fs->use, blkno)];
    while (i) {
        const fs_cb_t *c = &fs->cbs[i - 1u];
        if (c->blkno == blkno && c->u == fs->use) return (int)(i - 1u);
        i = c->hnext;
    }
    return -1;
}

/* トークンの枠 slot のブロックを順に返す。it は { 0, 0 } から始める(返したものを捨ててもよい)。-1 = 終わり。
 * it[0] = 次に見る鎖、it[1] = 今の鎖の続き + 1(0 = 次の鎖へ)*/
int fs_cb_slot_next(fs_t *fs, uint32_t slot, uint32_t it[2])
{
    const uint32_t sft = FS_TOK_BITS - fs->sh->tok_bits;
    for (;;) {
        if (it[1] == 0) {
            if (it[0] >> sft) return -1;
            it[1] = fs->hash[((slot << sft) + it[0] + fs->use->hs) & (fs->nhash - 1u)] + 1u;
            it[0]++;
        }
        for (uint32_t i = it[1] - 1u; i;) {
            const fs_cb_t *c = &fs->cbs[i - 1u];
            const uint32_t cur = i - 1u;
            i = c->hnext;
            if (c->u == fs->use && fs_tok_slot_blk(fs->sh, c->blkno) == slot && fs_tok_blk_needed(fs, c->blkno)) { it[1] = i + 1u; return (int)cur; }
        }
        it[1] = 0;
    }
}

/* ---- FS ごとの列 ---- */
static void own_del(fs_core_t *cr, uint32_t i)
{
    fs_cb_t *c = &cr->cbs[i];
    fs_use_t *u = c->u;
    if (u->acur == i + 1u) u->acur = c->anext;   /* 順に見ている途中のものが外れた */
    if (c->aprev) cr->cbs[c->aprev - 1u].anext = c->anext; else u->ah = c->anext;
    if (c->anext) cr->cbs[c->anext - 1u].aprev = c->aprev; else u->at = c->aprev;
}
static void own_add_tail(fs_core_t *cr, uint32_t i)
{
    fs_cb_t *c = &cr->cbs[i];
    fs_use_t *u = c->u;
    c->anext = 0;
    c->aprev = u->at;
    if (u->at) cr->cbs[u->at - 1u].anext = i + 1u; else u->ah = i + 1u;
    u->at = i + 1u;
}

void fs_cb_ckpt_on(fs_t *fs, uint32_t i)
{
    fs_cb_t *c = &fs->cbs[i];
    fs_use_t *u = fs->use;
    if (c->ckpt == 0) {
        c->dnext = 0;
        c->dprev = u->dt;
        if (u->dt) fs->cbs[u->dt - 1u].dnext = i + 1u; else u->dh = i + 1u;
        u->dt = i + 1u;
        u->ndirty++;
        fs->cr->ndirty++;
    }
    c->ckpt = 1;
}
static void ckpt_del(fs_core_t *cr, uint32_t i)
{
    fs_cb_t *c = &cr->cbs[i];
    fs_use_t *u = c->u;
    if (c->ckpt == 0) return;
    c->ckpt = 0;
    if (u->dcur == i + 1u) u->dcur = c->dnext;
    if (c->dprev) cr->cbs[c->dprev - 1u].dnext = c->dnext; else u->dh = c->dnext;
    if (c->dnext) cr->cbs[c->dnext - 1u].dprev = c->dprev; else u->dt = c->dprev;
    u->ndirty--;
    cr->ndirty--;
}
void fs_cb_ckpt_off(fs_t *fs, uint32_t i) { ckpt_del(fs->cr, i); }

/* ブロックを空きに戻す(どの FS のものでも)*/
static void cb_free(fs_core_t *cr, uint32_t i)
{
    fs_cb_t *c = &cr->cbs[i];
    if (c->state == CB_FREE) return;
    fs_use_t *u = c->u;
    uint32_t *pp = &cr->hash[hslot(cr, u, c->blkno)];
    while (*pp) {
        if (*pp == i + 1u) { *pp = c->hnext; break; }
        pp = &cr->cbs[*pp - 1u].hnext;
    }
    c->hnext = 0;
    ckpt_del(cr, i);
    own_del(cr, i);
    res_sub(&cr->rcb, &u->cb, 1);
    c->state = CB_FREE;
    c->pinned = 0;
    c->u = NULL;
}

static inline int cb_evictable(const fs_core_t *cr, const fs_cb_t *c)
{
    return c->state == CB_FREE ||
           ((c->state == CB_VALID || c->state == CB_ERROR) && !c->pinned && c->txn == 0 && !c->ckpt &&
            !c->in_commit && !c->yhome && c->lru != cr->lru_tick);
}

/* 空きを 1 つ作る(時計回り)。上限まで使っていれば自分のブロックから、そうでなければ、最低限の取り分より多く使っている FS の
 * ものも追い出す。-1 = 作れない */
static int cb_take(fs_t *fs, uint64_t blkno)
{
    fs_core_t *cr = fs->cr;
    fs_use_t *u = fs->use;
    uint32_t i = 0;
    int ok = 0;
    if (u->cb.used >= u->cb.max) {
        for (uint32_t n = u->cb.used; n && !ok; n--) {
            i = u->ah - 1u;
            ok = cb_evictable(cr, &cr->cbs[i]);
            if (!ok) { own_del(cr, i); own_add_tail(cr, i); }   /* 使っている途中: 後ろへ回す */
        }
    } else {
        for (uint32_t n = 0; n < cr->ncb && !ok; n++) {
            i = cr->clock_hand;
            cr->clock_hand = i + 1u < cr->ncb ? i + 1u : 0u;
            const fs_cb_t *c = &cr->cbs[i];
            ok = cb_evictable(cr, c) && (c->state == CB_FREE || c->u == u || c->u->cb.used > c->u->cb.min);
        }
    }
    if (!ok) return -1;
    cb_free(cr, i);
    fs_cb_t *c = &cr->cbs[i];
    uint8_t *d = c->data;
    kmemset(c, 0, sizeof(*c));
    c->data = d;
    c->blkno = blkno;
    c->lru = cr->lru_tick;
    c->u = u;
    c->state = CB_READING;   /* 呼び出し側が決め直す(空きのままにしない)*/
    uint32_t *head = &cr->hash[hslot(cr, u, blkno)];
    c->hnext = *head;
    *head = i + 1u;
    own_add_tail(cr, i);
    res_add(&cr->rcb, &u->cb, 1);
    return (int)i;
}

/* fs が cb_take で取れる数。多く数えると、変える途中で取れずに読み出し専用に落ちるので、ほかの FS の取り分は 1 つずつ引く */
uint32_t fs_bc_free_estimate(fs_t *fs, uint32_t cap)
{
    /* cap 個見つかったら止める(多くは追い出せるので、ふつうは cap 個ほどを見て終わる。全部を見ると 4,096 個で約 3 us)*/
    fs_core_t *cr = fs->cr;
    fs_use_t *u = fs->use;
    uint32_t n = 0;
    if (cr->non <= 1u && u->cb.used == cr->rcb.used) {
        for (uint32_t i = 0; i < cr->ncb && n < cap; i++) n += cb_evictable(cr, &cr->cbs[i]) ? 1u : 0u;
        return n;
    }
    const uint32_t gen = ++cr->est_gen;
    const uint32_t room = u->cb.max > u->cb.used ? u->cb.max - u->cb.used : 0u;
    uint32_t own = 0, oth = 0;
    for (uint32_t i = 0; i < cr->ncb && n < cap; i++) {
        const fs_cb_t *c = &cr->cbs[i];
        if (!cb_evictable(cr, c)) continue;
        if (c->state == CB_FREE) oth++;
        else if (c->u == u) own++;
        else {
            fs_use_t *o = c->u;
            if (o->est_gen != gen) { o->est_gen = gen; o->est = o->cb.used > o->cb.min ? o->cb.used - o->cb.min : 0u; }
            if (o->est) { o->est--; oth++; }
        }
        n = own + (oth < room ? oth : room);
    }
    return n;
}

/* キャッシュに空きを作れない・変えたブロックが多い: checkpoint を求める。分け合っているときは、変えたブロックの一番多い FS にも
 * (その FS に操作が無くても、溜めたままにさせない)*/
void fs_core_press(fs_t *fs)
{
    fs_core_t *cr = fs->cr;
    if (!fs->rdonly && (cr->non <= 1u || fs->use->ndirty)) fs->ckpt_req = 1;
    if (cr->non <= 1u) return;
    fs_use_t *best = NULL;
    for (uint32_t k = 0; k < FS_USES; k++) {
        fs_use_t *u = &cr->use[k];
        if (!u->on || u->ndirty == 0 || !u->fs->mounted || u->fs->rdonly || u->fs->failed || u->fs->frozen) continue;
        if (best == NULL || u->ndirty > best->ndirty) best = u;
    }
    if (best) { best->fs->ckpt_req = 1; fs_hot(best->fs); }
    share_wait(fs);
}
int fs_core_dirty_over(const fs_t *fs) { return fs->use->ndirty > fs->use->cb.max / 2u || fs->cr->ndirty > fs->cr->ncb / 2u; }

/* ---- 使い始める・返す ---- */
int fs_bc_drop_all(fs_t *fs)
{
    if (fs->use->fly) return 1;
    for (uint32_t n = 0; fs->use->ah && n < FS_OWN_STEP; n++) cb_free(fs->cr, fs->use->ah - 1u);
    return fs->use->ah != 0;
}

int fs_core_release(fs_t *fs)
{
    fs_core_t *cr = fs->cr;
    fs_use_t *u = fs->use;
    if (fs_bc_drop_all(fs)) return 1;   /* 出した I/O の完了も待つ(完了は組の中の io を指す)*/
    if (u->io.used) {   /* 捨てた操作が持っていた枠 */
        for (uint32_t n = 0; n < 128u && u->rel_pos < cr->nios; n++, u->rel_pos++)
            if (cr->ios[u->rel_pos].in_use && cr->ios[u->rel_pos].fs == fs) fs_io_free(fs, &cr->ios[u->rel_pos]);
        if (u->io.used && u->rel_pos < cr->nios) return 1;
    }
    if (u->on && fs_alloc_detach(fs)) return 1;   /* 解放待ちの枠(コアの全部の FS で分け合う。段階 17.1c)*/
    u->rel_pos = 0;
    fs_jbuf_put(fs);
    if (cr->sw == u) cr->sw = NULL;
    if (cr->jb_last == u) cr->jb_last = NULL;
    u->jb_want = 0;
    u->wait = 0;
    u->acur = u->dcur = 0;
    if (u->on) { u->on = 0; share_update(cr); }
    return 0;
}

/* mount の初め(ノードのコアで)。引き継ぎでは止まったコアが途中まで変えているので、初めに来た FS が組の全部を消す(ほかの FS も同じ
 * コアで止まっていて、これから載せ直す)*/
int fs_core_attach(fs_t *fs)
{
    fs_core_t *cr = fs->cr;
    if (cr->wipe) {
        /* ハッシュも同じ割合で区切って消す(キャッシュに比例する。468 MiB で 1 MiB あり、最後にまとめて消すと 100 us を超えた。段階 16.3)*/
        const uint32_t from = cr->wipe_pos, to = cr->ncb - from > FS_CB_SCAN ? from + FS_CB_SCAN : cr->ncb;
        for (uint32_t i = from; i < to; i++) {
            uint8_t *d = cr->cbs[i].data;
            kmemset(&cr->cbs[i], 0, sizeof(fs_cb_t));
            cr->cbs[i].data = d;
        }
        const uint32_t per = (cr->nhash + cr->ncb - 1u) / cr->ncb;
        const uint32_t h0 = from * per < cr->nhash ? from * per : cr->nhash;
        const uint32_t h1 = to < cr->ncb && to * per < cr->nhash ? to * per : cr->nhash;
        kmemset(&cr->hash[h0], 0, (size_t)(h1 - h0) * 4u);
        cr->wipe_pos = to;
        if (to < cr->ncb) return 1;
        kmemset(cr->io_used, 0, cr->nslots);
        for (uint32_t i = 0; i < cr->nios; i++) {
            kmemset(&cr->ios[i], 0, sizeof(fs_io_t));
            cr->ios[i].next_free = i + 1u;
        }
        for (uint32_t k = 0; k < FS_USES; k++) {
            fs_use_t *u = &cr->use[k];
            struct fs *f = u->fs;
            const uint32_t hs = u->hs;
            kmemset(u, 0, sizeof(*u));
            u->fs = f;
            u->hs = hs;
        }
        kmemset(cr->jb_own, 0, sizeof(cr->jb_own));
        cr->jb_last = cr->sw = NULL;
        cr->non = 0;
        cr->rcb.used = cr->rslot.used = cr->rio.used = 0;
        cr->io_free_head = cr->io_rotor = cr->clock_hand = cr->ndirty = cr->fly = 0;
        cr->lru_tick = 1;
        cr->wipe = 0;
        return 1;
    }
    if (fs_core_release(fs)) return 1;   /* 前の mount の残り */
    fs->io_inflight = 0;
    fs->blk_busy = 0;
    fs->use->on = 1;
    share_update(cr);
    return 0;
}

/* ---- ジャーナルの組み立ての場所 ---- */
int fs_jbuf_get(fs_t *fs)
{
    fs_core_t *cr = fs->cr;
    fs_use_t *u = fs->use;
    if (fs->jbuf) return 0;
    const uint32_t nb = g_fs_jbufs < 1u ? 1u : g_fs_jbufs > cr->njb ? cr->njb : g_fs_jbufs;
    uint32_t fr = nb, nfree = 0, others = 0;
    for (uint32_t i = 0; i < nb; i++) if (cr->jb_own[i] == NULL) { nfree++; fr = i; }
    /* 返したばかりの FS は、待っている FS の分を残して取る(続けて確定する FS が独り占めしない)*/
    if (cr->jb_last == u) for (uint32_t k = 0; k < FS_USES; k++) others += &cr->use[k] != u && cr->use[k].jb_want && !cr->use[k].fs->failed;
    if (nfree <= others) {
        if (!u->jb_want) u->st_jwaits++;
        u->jb_want = 1;
        return -1;
    }
    u->jb_want = 0;
    cr->jb_own[fr] = u;
    fs->jbuf = cr->jmem + (size_t)fr * JBUF_BYTES;
    return 0;
}
void fs_jbuf_put(fs_t *fs)
{
    fs_core_t *cr = fs->cr;
    for (uint32_t i = 0; i < cr->njb; i++) if (cr->jb_own[i] == fs->use) { cr->jb_own[i] = NULL; cr->jb_last = fs->use; }
    fs->jbuf = NULL;
}

void fs_wake(fs_t *fs) { fs->event_gen++; }

/* ---- 受け渡しの枠 ---- */
/* 枠を取れない: 待っている FS として名乗る。ほかの FS は、まず等分まで、2 ms 待たせたら最低限の取り分まで使う量を絞る
 * (大きい WRITE は続いた枠が要るので、空いた端からほかの FS が取ると、いつまでも揃わない)*/
#define SW_HARD_US  2000u
#define SW_STALE_US 10000u
static fs_io_t *slot_short(fs_t *fs, uint32_t nblocks)
{
    fs_core_t *cr = fs->cr;
    if (cr->non > 1u) {
        if (nblocks && cr->sw == NULL) { cr->sw = fs->use; cr->sw_t = timer_now(); }
        if (cr->sw == fs->use) cr->sw_last = timer_now();
        share_wait(fs);
    }
    return NULL;
}
static int slot_yield(fs_t *fs, uint32_t nblocks)
{
    fs_core_t *cr = fs->cr;
    fs_use_t *u = fs->use;
    if (cr->sw == NULL || cr->sw == u) return 0;
    if (timeout_us(cr->sw_last, SW_STALE_US)) { cr->sw = NULL; return 0; }   /* 待っていた操作がもう無い */
    const uint32_t lim = timeout_us(cr->sw_t, SW_HARD_US) ? u->slot.min : cr->rslot.total / cr->non;
    return u->slot.used + nblocks > lim;
}

fs_io_t *fs_io_alloc(fs_t *fs, uint32_t nblocks)
{
    fs_core_t *cr = fs->cr;
    fs_use_t *u = fs->use;
    if (cr->io_free_head >= cr->nios || !res_ok(&cr->rio, &u->io, 1)) return slot_short(fs, 0);
    uint32_t start = 0xFFFFFFFFu;
    if (nblocks) {
        if (!res_ok(&cr->rslot, &u->slot, nblocks) || slot_yield(fs, nblocks)) return slot_short(fs, nblocks);
        /* 続いた nblocks 個の枠を探す(最初に合うもの)*/
        /* 前に取った所の後ろから探し、端まで行ったら先頭から(続いた枠は端をまたがない)*/
        uint32_t run = 0;
        const uint32_t from = cr->io_rotor < cr->nslots ? cr->io_rotor : 0u;
        for (uint32_t i = from; i < cr->nslots; i++) {
            if (cr->io_used[i]) { run = 0; continue; }
            if (++run == nblocks) { start = i + 1u - nblocks; break; }
        }
        if (start == 0xFFFFFFFFu) {
            run = 0;
            const uint32_t to = from + nblocks - 1u < cr->nslots ? from + nblocks - 1u : cr->nslots;
            for (uint32_t i = 0; i < to; i++) {
                if (cr->io_used[i]) { run = 0; continue; }
                if (++run == nblocks) { start = i + 1u - nblocks; break; }
            }
        }
        if (start == 0xFFFFFFFFu) return slot_short(fs, nblocks);
        cr->io_rotor = start + nblocks;
        for (uint32_t i = 0; i < nblocks; i++) cr->io_used[start + i] = 1;
        res_add(&cr->rslot, &u->slot, nblocks);
        if (cr->sw == u) cr->sw = NULL;
    }
    res_add(&cr->rio, &u->io, 1);
    fs_io_t *io = &cr->ios[cr->io_free_head];
    const uint32_t nf = io->next_free;
    kmemset(io, 0, sizeof(*io));
    io->fs = fs;
    io->in_use = 1;
    io->slot = start;
    io->nslots = nblocks;
    cr->io_free_head = nf;
    return io;
}

void fs_io_free(fs_t *fs, fs_io_t *io)
{
    fs_core_t *cr = fs->cr;
    for (uint32_t i = 0; i < io->nslots; i++) cr->io_used[io->slot + i] = 0;
    if (io->nslots) res_sub(&cr->rslot, &fs->use->slot, io->nslots);
    res_sub(&cr->rio, &fs->use->io, 1);
    io->in_use = 0;
    io->next_free = cr->io_free_head;
    cr->io_free_head = (uint32_t)(io - cr->ios);
    cr->rel_gen++;
}

uint8_t *fs_io_buf(fs_t *fs, fs_io_t *io)
{
    return fs->cr->io_mem + (size_t)io->slot * IO_SLOT_BYTES;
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
    fs->use->fly--;
    fs->cr->fly--;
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
                    const fs_hdr_t *hd = (const fs_hdr_t *)(const void *)c->data;
                    osal_log(OSAL_LOG_WARN, "fs%d: FS %u のブロック %llu の頭が合わない(%s。種類 %x、番地 %llu、世代 %llu)\n", fs->node, fs->sh ? fs->sh->id : 999u,
                             (unsigned long long)io->blkno, e == 2 ? "自分の番地" : "CRC32C", hd->magic, (unsigned long long)hd->blkno, (unsigned long long)hd->gen);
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
        fs->use->fly++;
        fs->cr->fly++;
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
    fs->use->fly++;
    fs->cr->fly++;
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
        const int r = fs_tok_get(fs, fs_tok_slot_blk(fs->sh, blkno), fs->tok_intent, op);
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
        if (c->state == CB_VALID) { c->lru = fs->cr->lru_tick; return f; }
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
    if (i < 0) { fs_io_free(fs, io); fs_core_press(fs); return FS_MISS; }
    fs->cbs[i].state = CB_READING;
    io->kind = IO_META_READ;
    io->cb = (uint32_t)i;
    if (io_submit(fs, io, blkno, 1, 0, NULL) != BLK_OK) {
        cb_free(fs->cr, (uint32_t)i);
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
        if (i < 0) { fs_core_press(fs); return FS_MISS; }
    }
    fs_cb_t *c = &fs->cbs[i];
    c->state = CB_VALID;
    c->lru = fs->cr->lru_tick;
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
    cb_free(fs->cr, (uint32_t)i);
}

/* トークンを返したブロックをキャッシュから捨てる(段階 12)。持ち続けるもの(SB)は CB_STALE にして次に使うときに読み直す。
 * 汚れているもの・書いている途中のものは呼び出し側が先に済ませる */
void fs_cb_drop(fs_t *fs, uint32_t i)
{
    fs_cb_t *c = &fs->cbs[i];
    if (c->state == CB_FREE || c->state == CB_READING) return;
    if (c->pinned) { c->state = CB_STALE; return; }
    cb_free(fs->cr, i);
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
void fs_bc_drop_start(fs_t *fs) { fs->use->acur = fs->use->ah; }
int fs_bc_drop_unpinned(fs_t *fs)
{
    fs_use_t *u = fs->use;
    for (uint32_t n = 0; u->acur && n < FS_OWN_STEP; n++) {
        const uint32_t i = u->acur - 1u;
        fs_cb_t *c = &fs->cbs[i];
        u->acur = c->anext;
        if (c->state != CB_VALID && c->state != CB_ERROR) continue;
        if (c->txn || c->in_commit || c->ckpt || c->yhome) continue;
        if (c->pinned && c->blkno != 0) continue;
        fs_cb_drop(fs, i);
    }
    return u->acur != 0;
}

void fs_core_test_slots(fs_core_t *cr, uint32_t total, int nomin)
{
    cr->rslot.total = total ? total : cr->nslots;
    s_test_nomin = nomin;
    share_update(cr);
}

/* 数えと列が合っているか(試験だけ。ノードのコアで、step の外から呼ぶ)。合わない数を返す */
int fs_core_audit(const fs_core_t *cr)
{
    int bad = 0;
    uint32_t used = 0, dirty = 0, sl = 0, io = 0;
    fs_res_t rs[3] = { { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 } };
#define AUD(c, what, a, b) do { if (!(c)) { bad++; osal_log(OSAL_LOG_ERR, "fs: 資源の組の数えが合わない: %s(%u / %u)\n", what, (unsigned)(a), (unsigned)(b)); } } while (0)
    for (uint32_t k = 0; k < FS_USES; k++) {
        const fs_use_t *u = &cr->use[k];
        uint32_t n = 0, d = 0, prev = 0;
        for (uint32_t i = u->ah; i && n <= cr->ncb; i = cr->cbs[i - 1u].anext, n++) {
            const fs_cb_t *c = &cr->cbs[i - 1u];
            if (c->u != u || c->aprev != prev || c->state == CB_FREE) { AUD(0, "ブロックの列", k, i); break; }
            uint32_t h = cr->hash[hslot(cr, u, c->blkno)];
            while (h && h != i) h = cr->cbs[h - 1u].hnext;
            if (h == 0) AUD(0, "ハッシュに無い", k, i);
            prev = i;
        }
        AUD(n == u->cb.used && u->at == prev, "ブロックの数", n, u->cb.used);
        prev = 0;
        for (uint32_t i = u->dh; i && d <= cr->ncb; i = cr->cbs[i - 1u].dnext, d++) {
            const fs_cb_t *c = &cr->cbs[i - 1u];
            if (c->u != u || c->dprev != prev || c->ckpt == 0) { AUD(0, "変えたブロックの列", k, i); break; }
            prev = i;
        }
        AUD(d == u->ndirty && u->dt == prev, "変えたブロックの数", d, u->ndirty);
        used += n;
        dirty += d;
        rs[0].rsv += q_short(&u->cb);
        rs[1].rsv += q_short(&u->slot);
        rs[2].rsv += q_short(&u->io);
        rs[1].used += u->slot.used;
        rs[2].used += u->io.used;
        if (!u->on) AUD(u->slot.used == 0 && u->io.used == 0 && n == 0, "下りた FS が持っている", n, u->slot.used);
    }
    for (uint32_t i = 0; i < cr->ncb; i++) if (cr->cbs[i].state != CB_FREE) used--;
    AUD(used == 0, "どの列にも無いブロック", used, 0);
    AUD(dirty == cr->ndirty, "変えたブロックの合計", dirty, cr->ndirty);
    for (uint32_t i = 0; i < cr->nslots; i++) sl += cr->io_used[i];
    for (uint32_t i = 0; i < cr->nios; i++) io += cr->ios[i].in_use != 0;
    AUD(sl == cr->rslot.used && sl == rs[1].used, "枠の数", sl, cr->rslot.used);
    AUD(io == cr->rio.used && io == rs[2].used, "I/O の管理表の数", io, cr->rio.used);
    AUD(rs[0].rsv == cr->rcb.rsv && rs[1].rsv == cr->rslot.rsv && rs[2].rsv == cr->rio.rsv, "取り分の残り", rs[0].rsv, cr->rcb.rsv);
#undef AUD
    return bad;
}
