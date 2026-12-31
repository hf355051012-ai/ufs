/*=================================================================
 * 空き領域と inode 番号の割り当て(PLAN.md 3.6 の (2)(3)(5)、段階 16.2 の区切り 5)。
 *
 * - 空き領域は割り当て群(AG)ごとのビットマップ(1 = 使用中。32,512 ブロックに 1 枚)・要約(ビットマップ 1 枚に 4 バイト)・
 *   記述子。メモリに常に置くのは AG ごとの小さい表(sh->agt: 空きの数と旗)だけで、**要約とビットマップは要る分だけ非同期に読み、
 *   追い出してよい**。
 * - **割り当てに使うビットマップ(割り当て中の組)**を 1 ノード FS_HOT 枚まで固定して持つ(fs->hot[]、番地の順)。割り当ては
 *   この中からだけ取り、txn の途中で読みを待たない。足りなくなる前に fs_alloc_step() が補充し、足りなければ txn を始める所で待つ。
 * - **解放**はビットマップがメモリにあればその場で空け、無ければ自分宛ての解放の記録に書いて、後から読んで当てる
 *   (fs_fi_apply_step。ほかのノードの AG を解放するときと同じ仕組み)。
 * - 解放したブロックはすぐには再利用しない:
 *     データ        -> 解放した txn が確定するまで(確定の前に使い回すと、落ちたときに元のファイルが他人のデータを指す)
 *     メタデータ    -> 次の checkpoint が終わるまで(ジャーナルに古い写しが残っている間に使い回すと、再生が上書きする。
 *                      ext3 の revoke の代わり)。複数ノードでは周回が 2 つ進むまで
 *   待っている範囲は fs->busy[]。ビットは、解放のあったビットマップの分だけを 1 ノード FS_BFR 枚の枠に持つ(全部のブロックの分を
 *   持つと 10 PiB で約 320 GiB になる)。枠が無ければ解放は記録に回す。
 * - inode 番号 = (レーン << 48) | そのレーンの記録の next_seq(版 4)。使い回さない(世代は作った txn の番号)。
 * ===============================================================*/
#include "fs_int.h"


uint32_t g_fs_hot_max = FS_HOT;     /* 試験: 割り当て中の組の枚数(`fs hot N`)*/
uint32_t g_fs_bfr_max = FS_BFR_MAX;     /* 試験: 解放待ちの枠の枚数(`fs bfr N`。mount の前に)*/
uint32_t g_fs_test_bmdrop;          /* 試験: 組から外したビットマップをすぐ捨てる(解放が記録に回る)*/
uint32_t g_fs_test_nosum;           /* 陰性対照: 変えた要約を txn に入れない(ディスクの要約が古いまま残る) */
#define FS_DATA_WIN 256u            /* データの割り当ての窓(1 MiB)*/
#define FS_HOT_LOW 1024u            /* 組の空きがこれより少なければ、入れ替えて補充する */
#define TXN_FREE_LIM 208u           /* 走っている txn がこれより大きければ、解放は記録に回す(FS_TXN_MAX_BLOCKS 256)*/

/* ---- ビットの操作(64 ビットの語で)---- */
static inline uint64_t wd(const uint8_t *m, uint32_t w) { uint64_t v; kmemcpy(&v, m + (size_t)w * 8u, 8); return v; }
static inline void wd_put(uint8_t *m, uint32_t w, uint64_t v) { kmemcpy(m + (size_t)w * 8u, &v, 8); }
static inline uint64_t span(uint32_t sh, uint32_t n) { return (n >= 64u ? ~0ull : ((1ull << n) - 1u)) << sh; }

/* [from, end) で最初に立っている位置(無ければ end)*/
static uint32_t next_set(const uint8_t *m, uint32_t from, uint32_t end)
{
    while (from < end) {
        const uint64_t v = wd(m, from >> 6) >> (from & 63u);
        if (v) { from += (uint32_t)__builtin_ctzll(v); return from < end ? from : end; }
        from = (from | 63u) + 1u;
    }
    return end;
}
/* [floor, from) で最後に立っている位置 + 1(無ければ floor)= from の手前の空きの始まり */
static uint32_t prev_set_end(const uint8_t *m, uint32_t from, uint32_t floor)
{
    while (from > floor) {
        const uint32_t w = (from - 1u) >> 6, k = from - (w << 6);   /* その語の下 k ビットを見る */
        const uint64_t v = wd(m, w) & span(0, k);
        if (v) { const uint32_t e = (w << 6) + 64u - (uint32_t)__builtin_clzll(v); return e > floor ? e : floor; }
        from = w << 6;
    }
    return floor;
}

/* 一番長い空き(0 の並び)。64 ビットずつ見る: 並びを 1 つずつたどると、1 ブロックおきの空き(1 枚に 16,000 個)で
 * 1 枚 120 us かかり、組に読み込む step が 148 us になった(段階 16.5)*/
uint32_t fs_bm_lrun(const uint8_t *m, uint32_t nbits)
{
    uint32_t best = 0, cur = 0;   /* cur = いま見ている語の手前で終わる空きの長さ */
    for (uint32_t i = 0; i < nbits; i += 64u) {
        uint64_t w = wd(m, i >> 6);
        if (nbits - i < 64u) w |= ~0ull << (nbits - i);
        if (w == 0) { cur += 64u; continue; }
        cur += (uint32_t)__builtin_ctzll(w);
        if (cur > best) best = cur;
        cur = (uint32_t)__builtin_clzll(w);
        if (best >= 62u) continue;   /* 語の中だけの空きは 62 まで */
        /* 語の中に best より長い空きがあるか: best 個ずらして重ね、残ったときだけ数える */
        uint64_t f = ~w;
        for (uint32_t k = best; k && f; ) { const uint32_t h = (k + 1u) / 2u; f &= f >> h; k -= h; }
        for (; f; f &= f >> 1) best++;
    }
    return cur > best ? cur : best;
}

/* ---- 解放待ちの枠 ---- */
/* 枠はノードごとで、そのノードの全部の FS が分け合う(段階 17.1b)。鍵は(FS の番号、ビットマップの通し番号)*/
typedef struct { uint32_t key, n; uint16_t hn, fsi; uint8_t hot, rsv[3]; } bfm_t;   /* key = ビットマップの通し番号 + 1(0 = 空き)、fsi = FS の番号 */
static uint64_t (*s_bfb)[FS_BFR_WORDS];      /* [組 * FS_BFR + 枠] */
static bfm_t     *s_bfm;
static uint16_t (*s_bfh)[1024];              /* [ノード] */
#define FS_BFR g_fs_sz.bfr
void fs_alloc_cmem(cmem_t *m, const fs_sizes_t *z)
{
    CMEM(m, s_bfb, (size_t)m->nnodes * z->bfr, "FS: 解放待ちのビット");
    CMEM(m, s_bfm, (size_t)m->nnodes * z->bfr, "FS: 解放待ちの枠の見出し");
    CMEM(m, s_bfh, m->nnodes, "FS: 解放待ちの枠のハッシュ");
}
/* ノードごとの空きの鎖の先頭(番号 + 1)と数。隣のノードとキャッシュラインを分ける(同じラインだと、同時の mount で 1 step 130 us)*/
static struct { uint32_t head, n; } __attribute__((aligned(64))) s_bfc[FS_NODES_MAX];
#define BFM(fs, i)  (&s_bfm[(size_t)(fs)->cn * FS_BFR + (i)])
#define BFB(fs, i)  ((uint8_t *)(void *)s_bfb[(size_t)(fs)->cn * FS_BFR + (i)])
static uint8_t s_bf_init[FS_NODES_MAX];   /* 空きの鎖を作ってある */
static inline uint32_t bf_h(uint32_t fsi, uint32_t g) { return ((g + fsi * 0x01000193u) * 0x9E3779B1u) >> 22; }

static int bf_find(fs_t *fs, uint32_t g)
{
    for (uint32_t i = s_bfh[fs->cn][bf_h(fs->sh->id, g)]; i; i = BFM(fs, i - 1u)->hn)
        if (BFM(fs, i - 1u)->key == g + 1u && BFM(fs, i - 1u)->fsi == fs->sh->id) return (int)(i - 1u);
    return -1;
}
static void bf_link(fs_t *fs, uint32_t i)
{
    uint16_t *h = &s_bfh[fs->cn][bf_h(BFM(fs, i)->fsi, BFM(fs, i)->key - 1u)];
    BFM(fs, i)->hn = *h;
    *h = (uint16_t)(i + 1u);
}
static int bf_get(fs_t *fs, uint32_t g)
{
    const int f = bf_find(fs, g);
    if (f >= 0) return f;
    const uint32_t h = s_bfc[fs->cn].head;
    if (h == 0) return -1;
    bfm_t *m = BFM(fs, h - 1u);
    s_bfc[fs->cn].head = m->hn;
    s_bfc[fs->cn].n--;
    m->n = 0;
    m->hot = 0;
    m->fsi = (uint16_t)fs->sh->id;
    __atomic_store_n(&m->key, g + 1u, __ATOMIC_RELEASE);   /* ビットより先に(途中で止まっても引き継ぎが見つける)*/
    bf_link(fs, h - 1u);
    return (int)(h - 1u);
}
static void bf_free1(fs_t *fs, uint32_t i)
{
    bfm_t *m = BFM(fs, i);
    __atomic_store_n(&m->key, 0u, __ATOMIC_RELEASE);
    m->hn = s_bfc[fs->cn].head;
    s_bfc[fs->cn].head = (uint16_t)(i + 1u);
    s_bfc[fs->cn].n++;
}
/* 使わなくなった枠を返す(n = 0 のときビットは全部 0)*/
static void bf_put(fs_t *fs, uint32_t i)
{
    bfm_t *m = BFM(fs, i);
    if (m->n || m->hot) return;
    uint16_t *pp = &s_bfh[fs->cn][bf_h(m->fsi, m->key - 1u)];
    while (*pp && *pp != i + 1u) pp = &BFM(fs, *pp - 1u)->hn;
    if (*pp) *pp = m->hn;
    bf_free1(fs, i);
}
static void bf_mark(fs_t *fs, uint32_t i, uint32_t off, uint32_t len, int v)
{
    uint64_t *b = s_bfb[(size_t)fs->cn * FS_BFR + (i)];
    uint32_t d = 0;
    while (len) {
        const uint32_t sh = off & 63u;
        uint32_t n = 64u - sh;
        if (n > len) n = len;
        const uint64_t mask = span(sh, n), old = b[off >> 6];
        b[off >> 6] = v ? old | mask : old & ~mask;
        d += (uint32_t)fs_popc(old ^ b[off >> 6]);
        off += n;
        len -= n;
    }
    bfm_t *m = BFM(fs, i);
    if (v) { m->n += d; if (m->hot) fs->hot_use -= d; }
    else   { m->n -= d; if (m->hot) fs->hot_use += d; }
}

/* ブロック -> AG・ビットマップの通し番号・中の位置 */
static inline uint32_t g_of(const fs_t *fs, uint64_t b, uint32_t *off)
{
    const uint32_t ag = (uint32_t)(b / fs->sbc.ag_blocks), o = (uint32_t)(b % fs->sbc.ag_blocks);
    *off = o % FS_BMAP_BITS;
    return ag * fs->sbc.ag_nbm + o / FS_BMAP_BITS;
}
static inline uint64_t g_base(const fs_t *fs, uint32_t g)
{
    return (uint64_t)(g / fs->sbc.ag_nbm) * fs->sbc.ag_blocks + (uint64_t)(g % fs->sbc.ag_nbm) * FS_BMAP_BITS;
}
static fs_hot_t *hot_find(fs_t *fs, uint32_t g);
/* 組のビットマップの窓 w が丸ごと空いているか(解放待ちも無い)*/
static int win_free(fs_t *fs, const fs_hot_t *h, uint32_t w)
{
    const uint8_t *m = fs_bdata(fs, h->bcb) + sizeof(fs_hdr_t), *b = BFB(fs, h->fr);
    const uint32_t q = w * (FS_DATA_WIN / 64u);
    for (uint32_t k = 0; k < FS_DATA_WIN / 64u; k++) if (wd(m, q + k) | wd(b, q + k)) return 0;
    return 1;
}
static void busy_clear(fs_t *fs, uint64_t blk, uint32_t len)
{
    uint32_t off;
    const uint32_t g = g_of(fs, blk, &off);
    const int i = bf_find(fs, g);
    if (i < 0) return;
    bf_mark(fs, (uint32_t)i, off, len, 0);
    if (BFM(fs, i)->hot) {   /* 組の中: 窓が丸ごと空いたら、また探す */
        fs_hot_t *h = hot_find(fs, g);
        for (uint32_t w = off / FS_DATA_WIN; h && h->nowin && w <= (off + len - 1u) / FS_DATA_WIN && w < FS_BMAP_BITS / FS_DATA_WIN; w++)
            if (win_free(fs, h, w)) h->nowin = 0;
    } else fs->rf_dry = 0;   /* 組の外に空きが増えた: 補充で見直す */
    bf_put(fs, (uint32_t)i);
    if (len >= 256u) fs->rf_nowin = 0;
}

/* ---- AG の表・所有者 ---- */
uint32_t fs_ag_owner(const fs_t *fs, uint32_t ag) { return fs_node_ag_own(fs->sh, ag); }
/* 自分が変えてよい(所有者で、空きの合計にも入れた。譲り受けた AG は fs_alloc_adopt_ag の後から)*/
static inline int ag_mine(const fs_t *fs, uint32_t ag)
{
    return fs_node_ag_own(fs->sh, ag) == (uint32_t)fs->node && fs_agt(fs->sh, ag)->cnt == (uint32_t)fs->node + 1u;
}
/* 渡す途中(1 個ずつの譲り渡しか、まとめて渡す分。段階 29.3c)*/
static inline int gv_hit(const fs_t *fs, uint32_t ag) { return (int32_t)ag == fs->giving || (fs->gv_nt != 0u && ag % fs->gv_nt != (uint32_t)fs->node); }
static inline int ag_alloc_ok(const fs_t *fs, uint32_t ag) { return ag_mine(fs, ag) && !gv_hit(fs, ag); }
uint32_t g_fs_ag_fair = 1u;   /* 説明は space_wait */
static inline uint64_t own_get(const fs_t *fs, uint32_t k) { return __atomic_load_n(&fs->sh->own[k].v, __ATOMIC_RELAXED); }

/* 1 個ずつ譲る途中の AG: 所有者の表は受け手になったが、受け手がまだ自分の空きに数えていない分(U25)。
 * 譲り手は 表 → ag_gen → 自分の空きから引く → 知らせ、受け手は 自分の空きに足す → cnt の順に書く */
static uint64_t gift_transit(const fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    uint64_t n = 0;
    for (uint32_t k = 0; k < sh->nn; k++) {
        const uint32_t ag = __atomic_load_n(&sh->ag_claim_ag[k], __ATOMIC_ACQUIRE);
        if (ag < fs->sbc.ag_count && fs_node_ag_own(sh, ag) == k && __atomic_load_n(&fs_agt(sh, ag)->cnt, __ATOMIC_ACQUIRE) != k + 1u) n += fs_agt(sh, ag)->free;
    }
    return n;
}
uint64_t fs_free_blocks_total(fs_t *fs)
{
    if (fs->rdonly) return fs->ro_free;
    uint64_t n = 0;
    for (int t = 0; t < 4; t++) {   /* 数えている間に渡し始めた・受け終えたら数え直す */
        const uint32_t g = __atomic_load_n(&fs->sh->ag_gen, __ATOMIC_ACQUIRE);
        const uint64_t tr = fs->multi && g_fs_ag_fair ? gift_transit(fs) : 0u;
        n = tr;
        for (uint32_t k = 0; k < fs->sh->nn; k++) n += __atomic_load_n(&fs->sh->own[k].v, __ATOMIC_ACQUIRE);
        if (!fs->multi || !g_fs_ag_fair || (__atomic_load_n(&fs->sh->ag_gen, __ATOMIC_ACQUIRE) == g && gift_transit(fs) == tr)) break;
    }
    const int64_t tr = __atomic_load_n(&fs->sh->own_tr, __ATOMIC_ACQUIRE);   /* まとめて渡す途中の分(段階 29.3c)*/
    return tr > 0 ? n + (uint64_t)tr : n;
}
uint64_t fs_free_blocks(fs_t *fs)
{
    if (!fs->multi) return fs_free_blocks_total(fs);
    /* 自分が割り当てられる分。メタデータの予備は空きに数えられているがデータには使えないので引く
     * (引かないと、予備しか残っていないときに AG を求めず、割り当てが空き無しになった。2026-12-13)*/
    const uint64_t n = own_get(fs, (uint32_t)fs->node), g = (fs->giving >= 0 ? fs_agt(fs->sh, (uint32_t)fs->giving)->free : 0u) + (fs->gv_nt ? fs->gv_free : 0u) + (uint64_t)fs->npool;
    return n > g ? n - g : 0u;
}
uint64_t fs_reserved_blocks(fs_t *fs) { return fs_size_total(fs) / 20u; }
int fs_busy_room(fs_t *fs) { return (int)(FS_BUSY_MAX - fs->nbusy); }

/* ---- 要約・ビットマップ・記述子をメモリに揃える ---- */
static inline fs_sument_t *ent_of(fs_t *fs, uint32_t scb, uint32_t j)
{
    return (fs_sument_t *)(void *)(fs_bdata(fs, scb) + sizeof(fs_hdr_t)) + j % FS_SUM_PER_BLOCK;
}
static int cb_valid(fs_t *fs, uint64_t blk)
{
    const int i = fs_cb_find(fs, blk);
    return i >= 0 && fs->cbs[i].state == CB_VALID ? i : -1;
}

/* まだ初期化していないビットマップ: AG の先頭と、AG の終わりより後ろだけが使用中 */
void fs_bm_init(const fs_sb_t *sb, uint32_t ag, uint32_t j, uint8_t *m)
{
    kmemset(m, 0, FS_BMAP_BITS / 8u);
    const uint32_t len = fs_ag_len(sb, ag), base = j * FS_BMAP_BITS;
    const uint32_t n = len > base ? (len - base < FS_BMAP_BITS ? len - base : FS_BMAP_BITS) : 0u;
    const uint32_t head = j == 0 ? fs_ag_head(sb, ag) : 0u;
    for (uint32_t i = 0; i < head;) {
        const uint32_t k = head - i < 64u ? head - i : 64u;
        wd_put(m, i >> 6, wd(m, i >> 6) | span(0, k));
        i += k;
    }
    for (uint32_t i = n; i < FS_BMAP_BITS;) {
        const uint32_t k = 64u - (i & 63u);
        wd_put(m, i >> 6, wd(m, i >> 6) | span(i & 63u, k));
        i += k;
    }
}
void fs_sum_init(const fs_sb_t *sb, uint32_t ag, uint32_t si, fs_sument_t *e)
{
    const uint32_t len = fs_ag_len(sb, ag);
    for (uint32_t k = 0; k < FS_SUM_PER_BLOCK; k++) {
        const uint32_t j = si * (uint32_t)FS_SUM_PER_BLOCK + k, base = j * FS_BMAP_BITS;
        uint32_t f = 0;
        if (j < sb->ag_nbm && len > base) f = len - base < FS_BMAP_BITS ? len - base : FS_BMAP_BITS;
        if (j == 0) f -= fs_ag_head(sb, ag);
        e[k].free = (uint16_t)(f | FS_SUM_UNINIT);
        e[k].lrun = (uint16_t)f;
    }
}

static int res_check(fs_t *fs, int r, uint32_t magic)
{
    if (r < 0) return r;
    if (((const fs_hdr_t *)(const void *)fs_bdata(fs, (uint32_t)r))->magic == magic) return r;
    osal_log(OSAL_LOG_ERR, "fs: 割り当ての表のブロック %llu の種類が違う\n", (unsigned long long)fs->cbs[r].blkno);
    FS_SET_RO(fs);
    return -VFS_EIO;
}
/* 要約 si。まだ初期化していなければ読まずに作る(変えるまでは書かない)*/
static int sum_res(fs_t *fs, uint32_t ag, uint32_t si, vfs_op_t *op)
{
    const uint64_t b = fs_sum_blk(&fs->sbc, ag, si);
    int r = cb_valid(fs, b);
    if (r >= 0) return r;
    if (!(fs_agt(fs->sh, ag)->flags & (1u << si))) return res_check(fs, fs_bget(fs, b, op), FS_MAGIC_SUM);
    r = fs_bnew(fs, b);
    if (r < 0) return FS_MISS;
    ((fs_hdr_t *)(void *)fs_bdata(fs, (uint32_t)r))->magic = FS_MAGIC_SUM;
    fs_sum_init(&fs->sbc, ag, si, (fs_sument_t *)(void *)(fs_bdata(fs, (uint32_t)r) + sizeof(fs_hdr_t)));
    return r;
}
static int bm_res(fs_t *fs, uint32_t ag, uint32_t j, uint32_t scb, vfs_op_t *op)
{
    const uint64_t b = fs_bmap_blk(&fs->sbc, ag, j);
    int r = cb_valid(fs, b);
    if (r >= 0) return r;
    if (!(ent_of(fs, scb, j)->free & FS_SUM_UNINIT)) return res_check(fs, fs_bget(fs, b, op), FS_MAGIC_BMAP);
    r = fs_bnew(fs, b);
    if (r < 0) return FS_MISS;
    ((fs_hdr_t *)(void *)fs_bdata(fs, (uint32_t)r))->magic = FS_MAGIC_BMAP;
    fs_bm_init(&fs->sbc, ag, j, fs_bdata(fs, (uint32_t)r) + sizeof(fs_hdr_t));
    return r;
}
/* 記述子は表(g_agt)から作るので読まない */
static void agd_fill(fs_t *fs, uint32_t ag, uint32_t cb)
{
    fs_hdr_t *h = (fs_hdr_t *)(void *)fs_bdata(fs, cb);
    h->magic = FS_MAGIC_AGD;
    fs_agd_t *d = (fs_agd_t *)(void *)(h + 1);
    d->free = fs_agt(fs->sh, ag)->free;
    d->flags = fs_agt(fs->sh, ag)->flags;
    d->len = fs_ag_len(&fs->sbc, ag);
}
static int agd_res(fs_t *fs, uint32_t ag)
{
    const uint64_t b = fs_agd_blk(&fs->sbc, ag);
    int r = cb_valid(fs, b);
    if (r >= 0) return r;
    r = fs_bnew(fs, b);
    if (r < 0) return FS_MISS;
    agd_fill(fs, ag, (uint32_t)r);
    return r;
}

/* ビットマップを変えた後: 要約・記述子・表・合計を直す(同じ txn)*/
static void ag_apply(fs_t *fs, uint32_t g, uint32_t bcb, uint32_t scb, uint32_t dcb, int32_t delta, uint32_t lrun)
{
    const uint32_t ag = g / fs->sbc.ag_nbm, j = g % fs->sbc.ag_nbm;
    fs_dirty(fs, bcb);
    if (!g_fs_test_nosum) fs_dirty(fs, scb);
    fs_sument_t *e = ent_of(fs, scb, j);
    const uint32_t f = (uint32_t)((int32_t)(e->free & FS_SUM_FREE) + delta);
    e->free = (uint16_t)f;
    e->lrun = (uint16_t)(lrun < f ? lrun : f);
    fs_agt(fs->sh, ag)->free = (uint32_t)((int32_t)fs_agt(fs->sh, ag)->free + delta);
    fs_agt(fs->sh, ag)->flags &= ~(1u << (j / (uint32_t)FS_SUM_PER_BLOCK));
    fs_dirty(fs, dcb);
    agd_fill(fs, ag, dcb);
    const uint32_t o = fs_agt(fs->sh, ag)->cnt ? fs_agt(fs->sh, ag)->cnt - 1u : (uint32_t)fs->node;
    __atomic_store_n(&fs->sh->own[o].v, (uint64_t)((int64_t)fs->sh->own[o].v + delta), __ATOMIC_RELAXED);   /* 書くのは所有者だけ */
}

/* ---- 割り当て中の組 ---- */
static inline uint32_t hot_usable(fs_t *fs, const fs_hot_t *h)
{
    return (ent_of(fs, h->scb, h->g % fs->sbc.ag_nbm)->free & FS_SUM_FREE) - BFM(fs, h->fr)->n;
}
static fs_hot_t *hot_find(fs_t *fs, uint32_t g)
{
    uint32_t lo = 0, hi = fs->nhot;
    while (lo < hi) {
        const uint32_t m = (lo + hi) / 2u;
        if (fs->hot[m].g < g) lo = m + 1u; else hi = m;
    }
    return lo < fs->nhot && fs->hot[lo].g == g ? &fs->hot[lo] : NULL;
}
static void hot_drop(fs_t *fs, fs_hot_t *h)
{
    const fs_hot_t o = *h;
    fs->hot_use -= hot_usable(fs, h);
    fs->cbs[o.bcb].pinned--;
    fs->cbs[o.scb].pinned--;
    fs->cbs[o.dcb].pinned--;
    BFM(fs, o.fr)->hot = 0;
    bf_put(fs, o.fr);
    const uint32_t at = (uint32_t)(h - fs->hot);
    fs->nhot--;
    for (uint32_t i = at; i < fs->nhot; i++) fs->hot[i] = fs->hot[i + 1u];
    if (g_fs_test_bmdrop) fs_cb_forget_clean(fs, fs->cbs[o.bcb].blkno);
}

/* 組へ入れる。0 = 入った、FS_MISS = 読んでいる / 枠が無い、負 = 誤り */
static int hot_load(fs_t *fs, uint32_t g, fs_hot_t *victim)
{
    const uint32_t ag = g / fs->sbc.ag_nbm, j = g % fs->sbc.ag_nbm;
    const int scb = sum_res(fs, ag, j / (uint32_t)FS_SUM_PER_BLOCK, NULL);
    if (scb < 0) return scb;
    fs->cbs[scb].lru = fs->cr->lru_tick;   /* 続けて取る番号に追い出されないように */
    const int bcb = bm_res(fs, ag, j, (uint32_t)scb, NULL);
    if (bcb < 0) return bcb;
    fs->cbs[bcb].lru = fs->cr->lru_tick;
    const int dcb = agd_res(fs, ag);
    if (dcb < 0) return dcb;
    if (victim) hot_drop(fs, victim);
    const int fr = bf_get(fs, g);
    if (fr < 0) {   /* 枠が解放待ちで埋まっている: 周回 / checkpoint を急がせる */
        if (fs->multi) fs_node_round_want(fs->sh, fs_node_round(fs->sh) + 2u); else if (!fs->ckpt_state) fs->ckpt_req = 1;
        return FS_MISS;
    }
    uint32_t at = fs->nhot;
    while (at > 0 && fs->hot[at - 1u].g > g) { fs->hot[at] = fs->hot[at - 1u]; at--; }
    fs_hot_t *h = &fs->hot[at];
    kmemset(h, 0, sizeof(*h));
    h->g = g;
    h->bcb = (uint32_t)bcb;
    h->scb = (uint32_t)scb;
    h->dcb = (uint32_t)dcb;
    h->fr = (uint32_t)fr;
    h->lrun = fs_bm_lrun(fs_bdata(fs, h->bcb) + sizeof(fs_hdr_t), FS_BMAP_BITS);
    fs->nhot++;
    fs->cbs[bcb].pinned++;
    fs->cbs[scb].pinned++;
    fs->cbs[dcb].pinned++;
    BFM(fs, fr)->hot = 1;
    fs->hot_use += hot_usable(fs, h);
    fs->st.hot_loads++;
    return 0;
}

/* 組を補充する(step ごと。読みは出すだけで待たない)。自分の AG を一回りして入れるものが無ければ rf_dry(空きが戻るまで探さない)*/
void fs_alloc_step(fs_t *fs)
{
    if (!fs->ag_ready || fs->rdonly || fs->failed) return;
    if (fs->rf_dry) {
        /* 見送ったビットマップがある: 組の空きが見送ったときの半分まで減ったら、もう一度見る(探し直さないと、空きがあるのに
         * 空き無しになる。2026-12-27)*/
        if (!fs->rf_part || fs->hot_use > fs->rf_floor) return;
        fs->rf_dry = fs->rf_part = 0;
    }
    /* 固定して持つ枚数は、キャッシュを分け合う FS の数で絞る(段階 17.1e。多いと固定の分だけでキャッシュが埋まる)*/
    uint32_t max = g_fs_hot_max < 1u ? 1u : g_fs_hot_max > FS_HOT ? FS_HOT : g_fs_hot_max;
    const uint32_t shr = fs->cr->non > 1u ? fs->ncb / (fs->cr->non * 32u) : FS_HOT;
    if (max > shr) max = shr > 4u ? shr : max < 4u ? max : 4u;
    for (uint32_t i = fs->nhot, n = 0; fs->nhot > max && i > 0 && n < 4u; i--)   /* FS が増えた: 超えた分を外す */
        if (!fs->hot[i - 1u].rsv) { hot_drop(fs, &fs->hot[i - 1u]); fs->rf_part = 1; n++; }
    if (fs->nhot >= max && fs->hot_use >= FS_HOT_LOW && !fs->rf_win) return;
    const uint32_t nag = fs->sbc.ag_count, nbm = fs->sbc.ag_nbm;
    unsigned loads = 0, ents = 0, ags = 0;
    while (loads < 4u && ents < 1024u && ags < 2048u) {
        if (fs->rf_ag >= nag) { fs->rf_ag = 0; fs->rf_j = 0; }
        if (fs->rf_seen > nag) {
            fs->rf_seen = 0;
            if (fs->rf_win) { fs->rf_win = 0; fs->rf_nowin = 1; }
            else { fs->rf_dry = 1; fs->rf_floor = fs->hot_use / 2u; fs_wake(fs); }
            return;
        }
        const uint32_t ag = fs->rf_ag;
        if (fs->rf_j >= nbm || !ag_alloc_ok(fs, ag) || fs_agt(fs->sh, ag)->free == 0) { fs->rf_ag++; fs->rf_j = 0; fs->rf_seen++; ags++; continue; }
        const int scb = sum_res(fs, ag, fs->rf_j / (uint32_t)FS_SUM_PER_BLOCK, NULL);
        if (scb < 0) return;
        const uint32_t j = fs->rf_j, g = ag * nbm + j;
        const fs_sument_t *e = ent_of(fs, (uint32_t)scb, j);
        ents++;
        uint32_t u = e->free & FS_SUM_FREE;
        if (u) { const int f = bf_find(fs, g); if (f >= 0) u -= BFM(fs, f)->n; }
        if (u == 0 || (fs->rf_win && e->lrun < 256u) || hot_find(fs, g) != NULL) { fs->rf_j++; continue; }
        fs_hot_t *victim = NULL;
        if (fs->nhot >= max) {
            uint32_t vu = 0;
            for (uint32_t i = 0; i < fs->nhot; i++) {
                if (fs->hot[i].rsv) continue;   /* 予備のブロックを取ってある */
                const uint32_t x = hot_usable(fs, &fs->hot[i]);
                if (victim == NULL || x < vu) { victim = &fs->hot[i]; vu = x; }
            }
            if (victim == NULL || (!fs->rf_win && u <= 2u * vu)) { if (victim) fs->rf_part = 1; fs->rf_j++; continue; }   /* 入れ替えても増えない */
        }
        const int r = hot_load(fs, g, victim);
        if (r != 0) return;
        fs->rf_win = 0;
        fs->rf_part = 0;
        fs->rf_seen = 0;
        fs->rf_j++;
        loads++;
        fs_wake(fs);
        if (fs->nhot >= max && fs->hot_use >= FS_HOT_LOW) return;
    }
}

/* txn を始める前: est ブロックを取れるだけの空きが組にあるか、もう足せるものが無い。FS_MISS = 補充を待つ */
int fs_alloc_ready(fs_t *fs, uint32_t est)
{
    return fs->hot_use + fs->npool >= est || (fs->rf_dry && !(fs->rf_part && fs->hot_use <= fs->rf_floor)) ? 0 : FS_MISS;
}

/* ---- 割り当て ---- */
/* h の [from, to) から取る。0 = 取れた */
static int take_in(fs_t *fs, fs_hot_t *h, uint32_t from, uint32_t to, uint32_t want, uint64_t *pblk, uint32_t *got)
{
    uint8_t *m = fs_bdata(fs, h->bcb) + sizeof(fs_hdr_t);
    const uint8_t *b = BFB(fs, h->fr);
    uint32_t i = from;
    for (; i < to; i = (i | 63u) + 1u) {
        const uint64_t v = ~(wd(m, i >> 6) | wd(b, i >> 6)) >> (i & 63u);
        if (v) { i += (uint32_t)__builtin_ctzll(v); break; }
    }
    if (i >= to) return -1;
    uint32_t len = 0;
    while (len < want && i + len < FS_BMAP_BITS) {
        const uint32_t p = i + len, sh = p & 63u;
        const uint64_t v = (wd(m, p >> 6) | wd(b, p >> 6)) >> sh;
        uint32_t n = v ? (uint32_t)__builtin_ctzll(v) : 64u - sh;
        if (n > 64u - sh) n = 64u - sh;
        if (n > want - len) n = want - len;
        if (n == 0) break;
        wd_put(m, p >> 6, wd(m, p >> 6) | span(sh, n));
        len += n;
    }
    fs->hot_use -= len;
    ag_apply(fs, h->g, h->bcb, h->scb, h->dcb, -(int32_t)len, h->lrun);
    *pblk = g_base(fs, h->g) + i;
    *got = len;
    fs->space_t0 = fs->space_ng_t = fs->ag_hold_t = 0;
    return 0;
}

/* 予備から取ったブロックを使用中にする(段階 12)。予備のあるビットマップは組から外さない */
static void take_reserved(fs_t *fs, uint64_t b)
{
    uint32_t off;
    fs_hot_t *h = hot_find(fs, g_of(fs, b, &off));
    if (h == NULL) { osal_log(OSAL_LOG_ERR, "fs: 予備のブロック %llu のビットマップが無い\n", (unsigned long long)b); FS_SET_RO(fs); return; }
    uint8_t *m = fs_bdata(fs, h->bcb) + sizeof(fs_hdr_t);
    wd_put(m, off >> 6, wd(m, off >> 6) | (1ull << (off & 63u)));
    bf_mark(fs, h->fr, off, 1, 0);
    fs->hot_use--;
    h->rsv--;
    ag_apply(fs, h->g, h->bcb, h->scb, h->dcb, -1, h->lrun);
}

int fs_alloc(fs_t *fs, uint64_t goal, uint32_t want, uint64_t *pblk, uint32_t *got, int meta)
{
    if (want == 0) want = 1;
    if (fs->multi && meta) {   /* 複数コア(段階 12): メタデータは書きのトークンを先に取った予備から */
        uint64_t b;
        want = 1;
        if (fs_pool_take(fs, &b) == 0) { take_reserved(fs, b); *pblk = b; *got = 1; return 0; }
    }
    uint32_t start = 0, goff = 0;
    if (goal && goal < fs->nblocks) {
        const uint32_t g = g_of(fs, goal, &goff);
        while (start < fs->nhot && fs->hot[start].g < g) start++;
        if (start >= fs->nhot) { start = 0; goff = 0; }
        else if (fs->hot[start].g != g) goff = 0;
    }
    for (uint32_t k = 0; k < fs->nhot; k++) {
        fs_hot_t *h = &fs->hot[(start + k) % fs->nhot];
        if (hot_usable(fs, h) == 0) continue;
        const uint32_t from = k == 0 ? goff : 0u;
        if (take_in(fs, h, from, FS_BMAP_BITS, want, pblk, got) == 0 || (from && take_in(fs, h, 0, from, want, pblk, got) == 0)) {
            /* 予備が尽きたメタデータ: 待たずに書きのトークンを取る(取れなければ fs_dirty が違反を数える)*/
            if (fs->multi && meta && !fs_tok_try(fs, fs_tok_slot_blk(fs->sh, *pblk), TK_W)) fs->ns.tok_wait_handle++;
            return 0;
        }
    }
    return -VFS_ENOSPC;
}

/* ---- データの割り当て(段階 10 の区切り J)----
 * 前の extent の続き(goal)が空いていればそこから。空いていない(ほかのファイルが先に取った)ときは、丸ごと空いている
 * FS_DATA_WIN ブロックの揃った窓の頭から取る。goal が無い(ファイルの最初のブロック)ときは前の形。
 * 前は goal の次の空きを取っていたので、8 本のジョブが 8 つのファイルを 4 KiB ずつ同時に伸ばすと、ファイルどうしが
 * 1 ブロックずつ交互に並び、extent が 1 ブロックずつに割れた(WRITE が 1 ブロックずつの I/O になって 1 MiB の write が 3 割遅い)。
 * ほかのファイルは「丸ごと空いている」窓しか選ばないので、伸ばしている途中のファイルの窓には入ってこない。 */
_Static_assert(FS_BMAP_BITS % FS_DATA_WIN == 0, "窓がビットマップの境に揃うこと");
uint32_t g_fs_data_win = 1u;   /* 0 = 前の形(`fs datawin 0`、陰性対照)*/

int fs_alloc_data(fs_t *fs, uint64_t goal, uint32_t want, uint64_t *pblk, uint32_t *got)
{
    /* goal が無い(ファイルの最初のブロック)ときは前の形(解放したばかりのブロックも使い回す)*/
    if (!g_fs_data_win || goal == 0 || goal >= fs->nblocks || fs->nhot == 0) return fs_alloc(fs, goal, want, pblk, got, 0);
    uint32_t off;
    const fs_hot_t *gh = hot_find(fs, g_of(fs, goal, &off));
    if (gh && !(((wd(fs_bdata(fs, gh->bcb) + sizeof(fs_hdr_t), off >> 6) | wd(BFB(fs, gh->fr), off >> 6)) >> (off & 63u)) & 1u))
        return fs_alloc(fs, goal, want, pblk, got, 0);
    /* 揃った窓を rotor から探す(組の中だけ。見つからなければ前の形で取り、窓のあるビットマップの補充を頼む)*/
    uint32_t roff, k0 = 0;
    const uint32_t rg = g_of(fs, fs->win_rotor < fs->nblocks ? fs->win_rotor : 0u, &roff);
    while (k0 < fs->nhot && fs->hot[k0].g < rg) k0++;
    if (k0 >= fs->nhot) k0 = 0;
    /* 見つからなかった組は nowin の印で飛ばす(印が無いと、窓が尽きた後の割り当てが毎回全部の組を見る。4 KiB のランダム
     * write が 1/4 の速さになり、step が 135 us になった)。1 回に見るのは 8 枚まで */
    unsigned seen = 0;
    for (uint32_t k = 0; k <= fs->nhot && seen < 8u; k++) {
        fs_hot_t *h = &fs->hot[(k0 + k) % fs->nhot];
        if (h->nowin || h->lrun < FS_DATA_WIN || hot_usable(fs, h) < FS_DATA_WIN) continue;
        seen++;
        const uint32_t w0 = k == 0 && h->g == rg ? roff / FS_DATA_WIN : 0u;
        for (uint32_t w = w0; w < FS_BMAP_BITS / FS_DATA_WIN; w++) {
            if (!win_free(fs, h, w)) continue;
            fs->win_rotor = g_base(fs, h->g) + (uint64_t)(w + 1u) * FS_DATA_WIN;
            return take_in(fs, h, w * FS_DATA_WIN, FS_BMAP_BITS, want, pblk, got);
        }
        if (w0 == 0) h->nowin = 1;
    }
    if (!fs->rf_nowin && !fs->rf_dry && seen < 8u) fs->rf_win = 1;
    return fs_alloc(fs, goal, want, pblk, got, 0);
}

/* 予備のために自分の AG の空きを 1 つ予約する(待ちのビットを立てて、ほかの割り当てに取られないように)*/
int fs_alloc_reserve(fs_t *fs, uint64_t *blk)
{
    uint32_t roff, k0 = 0;
    const uint32_t rg = g_of(fs, fs->pool_rotor < fs->nblocks ? fs->pool_rotor : 0u, &roff);
    while (k0 < fs->nhot && fs->hot[k0].g < rg) k0++;
    if (k0 >= fs->nhot) k0 = 0;
    for (uint32_t k = 0; k <= fs->nhot && fs->nhot; k++) {
        fs_hot_t *h = &fs->hot[(k0 + k) % fs->nhot];
        if (hot_usable(fs, h) < 64u) continue;
        const uint8_t *m = fs_bdata(fs, h->bcb) + sizeof(fs_hdr_t), *b = BFB(fs, h->fr);
        for (uint32_t i = (k == 0 && h->g == rg ? roff : 0u); i < FS_BMAP_BITS; i = (i | 63u) + 1u) {
            const uint64_t v = ~(wd(m, i >> 6) | wd(b, i >> 6)) >> (i & 63u);
            if (!v) continue;
            i += (uint32_t)__builtin_ctzll(v);
            bf_mark(fs, h->fr, i, 1, 1);
            h->rsv++;
            *blk = g_base(fs, h->g) + i;
            fs->pool_rotor = *blk + 1u;
            return 0;
        }
    }
    return -1;
}

/* ---- 解放 ---- */
/* pblk から、1 枚のビットマップに入る長さ */
static inline uint32_t piece(const fs_t *fs, uint64_t pblk, uint32_t len)
{
    const uint32_t o = (uint32_t)(pblk % fs->sbc.ag_blocks), a = fs->sbc.ag_blocks - o, b = FS_BMAP_BITS - o % FS_BMAP_BITS;
    const uint32_t c = a < b ? a : b;
    return c < len ? c : len;
}
static inline int free_local(const fs_t *fs, uint32_t ag) { return !fs->multi || fs_node_ag_own(fs->sh, ag) == (uint32_t)fs->node; }

/* その場で空けられるか(ビットマップと要約がメモリにあり、枠・一覧・txn に余地がある)。cb は 3 つの番号(NULL 可)*/
static int free_direct(fs_t *fs, uint32_t ag, uint32_t g, uint32_t cb[3])
{
    if ((fs->multi && !ag_mine(fs, ag)) || gv_hit(fs, ag)) return 0;
    const uint32_t j = g % fs->sbc.ag_nbm;
    const int b = cb_valid(fs, fs_bmap_blk(&fs->sbc, ag, j));
    const int s = b < 0 ? -1 : cb_valid(fs, fs_sum_blk(&fs->sbc, ag, j / (uint32_t)FS_SUM_PER_BLOCK));
    if (s < 0 || fs->nbusy >= FS_BUSY_MAX) return 0;
    if (s_bfc[fs->cn].n == 0 && bf_find(fs, g) < 0) return 0;
    if (fs->tx[fs->run].nblocks + 3u > (fs->fi_loaded ? TXN_FREE_LIM : FS_TXN_MAX_BLOCKS)) return 0;
    fs->cbs[b].lru = fs->cbs[s].lru = fs->cr->lru_tick;
    const int d = agd_res(fs, ag);
    if (d < 0) return 0;
    cb[0] = (uint32_t)b;
    cb[1] = (uint32_t)s;
    cb[2] = (uint32_t)d;
    return 1;
}

/* 解放の前にビットマップを揃える(txn の外)。0 = その場で空けられる / ほかのノードの記録に回る、FS_MISS = 読みを待つ、
 * FS_POLL = 枠・譲り渡しの終わりを待つ(起こされないので次の step でまた見る)、負 = 誤り */
int fs_free_prep(fs_t *fs, uint64_t pblk, uint32_t len, vfs_op_t *op)
{
    int ret = 0;
    while (len) {
        const uint32_t c = piece(fs, pblk, len), ag = (uint32_t)(pblk / fs->sbc.ag_blocks);
        uint32_t off;
        const uint32_t g = g_of(fs, pblk, &off), j = g % fs->sbc.ag_nbm;
        pblk += c;
        len -= c;
        if (!free_local(fs, ag)) continue;
        if ((fs->multi && !ag_mine(fs, ag)) || gv_hit(fs, ag)) { ret = FS_POLL; continue; }
        if (s_bfc[fs->cn].n < 40u && s_bfc[fs->cn].n < g_fs_bfr_max / 4u && bf_find(fs, g) < 0) {
            fs_busy_release(fs, fs->committed_seq, 0);
            if (fs->multi) fs_node_round_want(fs->sh, fs_node_round(fs->sh) + 2u); else if (!fs->ckpt_state && fs->nbusy) fs->ckpt_req = 1;
            if (s_bfc[fs->cn].n == 0) { ret = FS_POLL; continue; }
        }
        const int s = sum_res(fs, ag, j / (uint32_t)FS_SUM_PER_BLOCK, op);
        const int b = s < 0 ? s : bm_res(fs, ag, j, (uint32_t)s, op);
        if (b == FS_MISS) { if (ret == 0) ret = FS_MISS; }
        else if (b < 0) return b;
    }
    return ret;
}
/* 当てる処理から: いま fs_free を呼ぶと、その場で空くか、ほかのノードの記録へ回る */
int fs_free_ok(fs_t *fs, uint64_t pblk, uint32_t len)
{
    while (len) {
        const uint32_t c = piece(fs, pblk, len), ag = (uint32_t)(pblk / fs->sbc.ag_blocks);
        uint32_t off, cb[3];
        if (free_local(fs, ag) && !free_direct(fs, ag, g_of(fs, pblk, &off), cb)) return 0;
        pblk += c;
        len -= c;
    }
    return 1;
}

#define RUN_SCAN 1024u
void fs_free(fs_t *fs, uint64_t pblk, uint32_t len, int meta)
{
    while (len) {
        const uint32_t c = piece(fs, pblk, len), ag = (uint32_t)(pblk / fs->sbc.ag_blocks);
        uint32_t off, cb[3];
        const uint32_t g = g_of(fs, pblk, &off);
        const int local = free_local(fs, ag);
        if (!local || !free_direct(fs, ag, g, cb)) {
            /* ほかのノードの AG、またはビットマップがメモリに無い: 解放の記録に書く(確定したら所有者が当てる)*/
            if (local) fs->st.free_deferred++;
            if (fs_fi_add(fs, pblk, c, meta, local ? (uint32_t)fs->node : fs_ag_owner(fs, ag)) != 0) {
                fs->ns.tok_violations++;
                osal_log(OSAL_LOG_ERR, "fs%d: 解放の記録が一杯でブロック %llu..+%u を解放できない(使われないまま残る)\n",
                         fs->node, (unsigned long long)pblk, c);
            }
            pblk += c;
            len -= c;
            continue;
        }
        uint8_t *m = fs_bdata(fs, cb[0]) + sizeof(fs_hdr_t);
        uint32_t freed = 0;
        for (uint32_t i = off, left = c; left;) {
            const uint32_t sh = i & 63u;
            uint32_t n = 64u - sh;
            if (n > left) n = left;
            const uint64_t v = wd(m, i >> 6), mask = span(sh, n);
            freed += (uint32_t)fs_popc(v & mask);
            wd_put(m, i >> 6, v & ~mask);
            i += n;
            left -= n;
        }
        if (freed != c) {
            osal_log(OSAL_LOG_ERR, "fs: 空いているブロックを解放しようとした(%llu..+%u のうち %u 個)\n", (unsigned long long)pblk, c, c - freed);
            FS_SET_RO(fs);
        }
        /* 要約の一番長い空きは、実際より短くならない上限で持つ */
        const uint32_t fr = (uint32_t)bf_get(fs, g);
        fs_hot_t *h = hot_find(fs, g);
        uint32_t lr = h ? h->lrun : ent_of(fs, cb[1], g % fs->sbc.ag_nbm)->lrun;
        /* 前後に数えるのは RUN_SCAN まで(空きの多いビットマップを端まで数えると、1 step に 96 個の解放で 100 us を超えた。
         * 10 PiB で見つけた)。そこまで全部空きなら、その側の長さは今の上限 lr を超えない */
        const uint32_t hi = off + c, rl = hi + RUN_SCAN < FS_BMAP_BITS ? hi + RUN_SCAN : FS_BMAP_BITS;
        const uint32_t ll = off > RUN_SCAN ? off - RUN_SCAN : 0u;
        uint32_t right = next_set(m, hi, rl) - hi, left = off - prev_set_end(m, off, ll);
        if (hi + right == rl && rl < FS_BMAP_BITS && right < lr) right = lr;
        if (off - left == ll && ll > 0u && left < lr) left = lr;
        if (left + c + right > lr) lr = left + c + right;
        if (lr > FS_BMAP_BITS) lr = FS_BMAP_BITS;   /* 空きの数で抑えるのは ag_apply */
        if (h) { h->lrun = lr; fs->hot_use += freed; }
        ag_apply(fs, g, cb[0], cb[1], cb[2], (int32_t)freed, lr);
        bf_mark(fs, fr, off, c, 1);
        fs_txn_t *t = &fs->tx[fs->run];
        fs->busy[fs->nbusy].blk = pblk;
        fs->busy[fs->nbusy].len = c;
        fs->busy[fs->nbusy].meta = (uint8_t)meta;
        fs->busy[fs->nbusy].unmap = 0;
        /* メタデータ: 1 コアは次の checkpoint まで、複数コアは周回が 2 つ進むまで(全部のノードの checkpoint の後)*/
        fs->busy_txn[fs->nbusy] = meta ? (fs->multi ? fs_node_round(fs->sh) : 0xFFFFFFFFFFFFFFFFull) : t->seq;
        fs->nbusy++;
        if (meta && fs->multi && fs->nbusy > FS_BUSY_MAX / 4u) fs_node_round_want(fs->sh, fs_node_round(fs->sh) + 2u);
        /* データは確定の後に UNMAP する。記録に回した分は、当てる txn が UNMAP する(先に出すと、使い回した後に届いて 0 にする)*/
        if (!meta && t->nfree < FS_TXN_FREES) {
            t->frees[t->nfree].blk = pblk;
            t->frees[t->nfree].len = c;
            t->frees[t->nfree].meta = 0;
            t->nfree++;
        }
        pblk += c;
        len -= c;
    }
}

/* 確定した txn(committed_seq まで)のデータの範囲と、checkpoint が済んだらメタデータの範囲を戻す */
void fs_busy_release(fs_t *fs, uint64_t committed_seq, int ckpt_done)
{   /* ckpt_done = 2: unmount の最後(もう割り当てないので、ほかのノードの周回を待たない)*/
    uint32_t w = 0;
    for (uint32_t i = 0; i < fs->nbusy; i++) {
        const int meta = fs->busy[i].meta;
        /* UNMAP を出した範囲は、その完了まで使わない(完了の順が入れ替わると、UNMAP が使い回した後の書き込みを
         * 追い越して 0 にする)*/
        const int rel = fs->busy[i].unmap ? 0
                      : meta ? (fs->multi && ckpt_done != 2 ? fs_node_round(fs->sh) >= fs->busy_txn[i] + 2u : ckpt_done)
                      : fs->busy_txn[i] <= committed_seq;
        if (rel && meta && !g_fs_test_nounmap && !g_fs_test_nometaunmap) {
            /* メタデータも、使い回せるようになってから UNMAP する(段階 16.5)。早く出すと、このノードの checkpoint が
             * 古い中身を書き戻す */
            fs->busy[i].unmap = UM_READY;
            fs->um_rdy++;
        } else if (rel) {
            busy_clear(fs, fs->busy[i].blk, fs->busy[i].len);
            continue;
        }
        fs->busy[w] = fs->busy[i];
        fs->busy_txn[w] = fs->busy_txn[i];
        w++;
    }
    fs->nbusy = w;
}

#define UM_LOOK 256u   /* 1 回に枠へ割り振る範囲の数 */
#define UM_IDLE_US 500000u
/* 待っている UNMAP を、隣り合う範囲をまとめて出す。終わったものを使えるように戻す(step ごと)*/
void fs_busy_unmap_step(fs_t *fs)
{
    if (fs->failed) return;
    unsigned done = 0, room = 0;
    for (uint32_t s = 0; s < FS_UMS; s++) { done += fs->um[s].st == UMS_DONE; room += fs->um[s].st == UMS_FREE; }
    if (done || (fs->um_rdy && room)) {
        uint32_t w = 0, look = 0;
        for (uint32_t i = 0; i < fs->nbusy; i++) {
            fs_range_t *r = &fs->busy[i];
            if (r->unmap >= UM_SLOT && fs->um[r->unmap - UM_SLOT].st == UMS_DONE) { busy_clear(fs, r->blk, r->len); continue; }
            if (r->unmap == UM_READY && look < UM_LOOK) {
                uint32_t s, fr = FS_UMS;
                look++;
                for (s = 0; s < FS_UMS; s++) {
                    if (fs->um[s].st == UMS_FREE && fr == FS_UMS) fr = s;
                    if (fs->um[s].st != UMS_BUILT || fs->um[s].len + r->len > FS_UM_LEN) continue;
                    if (fs->um[s].blk + fs->um[s].len == r->blk) { fs->um[s].len += r->len; break; }
                    if (r->blk + r->len == fs->um[s].blk) { fs->um[s].blk = r->blk; fs->um[s].len += r->len; break; }
                }
                if (s == FS_UMS && fr < FS_UMS) {
                    s = fr;
                    fs->um[s].blk = r->blk;
                    fs->um[s].len = r->len;
                    fs->um[s].st = UMS_BUILT;
                }
                if (s < FS_UMS) { r->unmap = (uint8_t)(UM_SLOT + s); fs->um_rdy--; }
            }
            fs->busy[w] = fs->busy[i];
            fs->busy_txn[w] = fs->busy_txn[i];
            w++;
        }
        fs->nbusy = w;
        for (uint32_t s = 0; s < FS_UMS; s++) if (fs->um[s].st == UMS_DONE) fs->um[s].st = UMS_FREE;
        if (done) fs_wake(fs);
    }
    for (uint32_t s = 0; s < FS_UMS; s++) {
        if (fs->um[s].st != UMS_BUILT) continue;
        const int rc = fs_io_unmap(fs, fs->um[s].blk, fs->um[s].len, s);
        if (rc == BLK_EBUSY) break;   /* 次の step で出し直す */
        fs->um[s].st = rc == BLK_OK ? UMS_SENT : UMS_DONE;   /* 受けられない範囲は、出さずに使えるようにする */
        if (fs->multi) fs_node_stop_point(fs, FS_SP_UNMAP);
    }
    /* 暇になっても、解放したメタデータが checkpoint(複数コアは周回)を待ったまま残らないように求める */
    if (fs->nbusy != fs->um_nb) { fs->um_nb = fs->nbusy; fs->um_t = timer_now(); }
    else if (fs->mounted && !fs->frozen && !fs->um_rdy && timeout_us(fs->um_t, UM_IDLE_US)) {
        fs->um_t = timer_now();
        fs_busy_release(fs, fs->committed_seq, 0);
        if (fs->multi) fs_node_round_want(fs->sh, fs_node_round(fs->sh) + 2u); else if (!fs->ckpt_state) fs->ckpt_req = 1;
    }
}

/* 確定した txn seq のデータの範囲 [blk, blk+len) に UNMAP を出した(sent = 0: 断られたので後で出す)。完了まで待ちに残す */
void fs_busy_mark_unmap(fs_t *fs, uint64_t seq, uint64_t blk, uint32_t len, int sent)
{
    for (uint32_t i = 0; i < fs->nbusy; i++) {
        fs_range_t *r = &fs->busy[i];
        if (!r->meta && fs->busy_txn[i] == seq && r->unmap == 0 && r->blk >= blk && r->blk + r->len <= blk + len) {
            r->unmap = sent ? UM_DATA : UM_READY;
            fs->um_rdy += !sent;
        }
    }
}

void fs_busy_unmap_done(fs_t *fs, uint64_t blk, uint32_t len)
{
    uint32_t w = 0;
    for (uint32_t i = 0; i < fs->nbusy; i++) {
        fs_range_t *r = &fs->busy[i];
        if (r->unmap == UM_DATA && r->blk >= blk && r->blk + r->len <= blk + len) {
            busy_clear(fs, r->blk, r->len);
            continue;
        }
        fs->busy[w] = fs->busy[i];
        fs->busy_txn[w] = fs->busy_txn[i];
        w++;
    }
    fs->nbusy = w;
    fs_wake(fs);
}

/* 新しい inode のレーン(版 4): 受け持つレーンの中で、親のディレクトリごとに続いた 8 本(まで)に名前で散らす。
 * 同じディレクトリのファイルの inode が少ない葉に続いて入り、ノードの数を変えて mount しても 1 つのノードに寄らない */
uint32_t fs_lane_pick(fs_t *fs, uint64_t parent, uint64_t cookie)
{
    const uint32_t h = (uint32_t)((parent * 0x9E3779B97F4A7C15ull) >> 40) + (uint32_t)((cookie >> 16) & 7u);
    if (!fs->multi) return h % fs->sbc.nlanes;
    fs_lanes_sync(fs);   /* 受け持ちは変わる(段階 29.3b)*/
    if (fs->nmyl) return fs->mylane[h % fs->nmyl];
    /* 抜けるノードが最後のレーンを渡している(段階 29.3c): 受けた操作が終わるまでは、まだ自分のもの。1 本も無ければ範囲の外を返す */
    return fs->nlg ? fs->lg[h % fs->nlg].lane : FS_LANES_MAX;
}

/* レーンの記録(受け持つノードだけが読み書きする)を揃える。キャッシュの番号 / FS_MISS / -VFS_EIO。前は mount で全部を読んで固定していた。
 * 256 本になると、FS を 256 個 mount したときに固定の分だけでキャッシュが埋まる(段階 29.1)*/
static int lown_get(fs_t *fs, uint32_t lane, vfs_op_t *op)
{
    if (lane >= fs->sbc.nlanes || (fs->multi && fs_route_lane(fs->sh, lane) != (uint32_t)fs->node)) return -VFS_EIO;
    const int cb = fs_bget(fs, fs->sbc.lown_start + lane, op);
    if (cb < 0) return cb;
    const fs_lown_t *lo = (const fs_lown_t *)(const void *)fs_bdata(fs, (uint32_t)cb);
    if (lo->h.magic == FS_MAGIC_LOWN && lo->lane == lane) return cb;
    FS_SET_RO(fs);
    fs->st.self_err++;
    return -VFS_EIO;
}

/* 次に割り当てる番号(変えない)*/
int fs_peek_ino(fs_t *fs, uint64_t *ino, uint32_t lane, vfs_op_t *op)
{
    const int cb = lown_get(fs, lane, op);
    if (cb < 0) return cb;
    const fs_lown_t *lo = (const fs_lown_t *)(const void *)fs_bdata(fs, (uint32_t)cb);
    if (lo->next_seq == 0 || (lo->next_seq >> FS_LANE_SHIFT) != 0) return -VFS_ENOSPC;
    *ino = ((uint64_t)lane << FS_LANE_SHIFT) | lo->next_seq;
    return 0;
}

int fs_alloc_ino(fs_t *fs, uint64_t *ino, uint32_t lane, vfs_op_t *op)
{
    const int r = fs_peek_ino(fs, ino, lane, op);
    if (r != 0) return r;
    const int cb = lown_get(fs, lane, op);
    if (cb < 0) return cb;
    fs_dirty(fs, (uint32_t)cb);
    ((fs_lown_t *)(void *)fs_bdata(fs, (uint32_t)cb))->next_seq++;
    return 0;
}

/* ---- mount ---- */
/* 枠の鎖を初めから作り直すのは、引き継ぎ(止まったコアが途中まで変えている)か、このノードで枠を使うほかの FS が居ないとき。居れば、
 * 自分の枠だけを空ける(段階 17.1b)。作り直しは区切って進むので、その間に来たほかの FS は待たせる(s_bf_own。段階 17.1c: 2 つの FS を
 * 同時に mount すると、作り直しがもう一方の使い始めた枠を消す)。引き継ぎでは全部の FS の枠が同じコアで止まっているので、初めに来た FS が
 * 1 度だけ作り直し、引き継ぐ FS(cr->rset)の枠のビットを残す(段階 17.1d)*/
static uint16_t s_bf_own[FS_NODES_MAX];   /* 作り直している FS の番号 + 1 */
static uint8_t  s_bf_keep[FS_NODES_MAX];  /* 引き継ぎの作り直し */
void fs_alloc_node_lost(uint32_t node) { s_bf_own[node] = 0; s_bf_init[node] = 0; s_bf_keep[node] = 1; }
static int bf_alone(const fs_t *fs)
{
    for (uint32_t k = 0; k < FS_SHS; k++) if (k != fs->sh->id && fs->cr->use[k].on) return 0;
    return 1;
}
static void bf_rebuild(fs_t *fs)
{
    fs->bf_all = 1;
    s_bf_own[fs->cn] = (uint16_t)(fs->sh->id + 1u);
    s_bf_init[fs->cn] = 0;
    kmemset(s_bfh[fs->cn], 0, sizeof(s_bfh[0]));
    s_bfc[fs->cn].head = 0;
    s_bfc[fs->cn].n = 0;
}
/* 下りる: 持っている枠を返す(返さないと、同じ番号の FS を次に mount するまで、ほかの FS が使えない)。1 = 続きがある */
int fs_alloc_detach(fs_t *fs)
{
    if (fs->rdonly) return 0;   /* スナップショットは枠を持たない(番号は本体と同じ)*/
    const uint32_t nd = fs->cn;
    fs->cr->rset[fs->sh->id / 64u] &= ~(1ull << (fs->sh->id & 63u));
    if (s_bf_own[nd] == fs->sh->id + 1u) { s_bf_own[nd] = 0; return 0; }   /* 作り直しの途中で終わった: 次の FS が作り直す */
    if (!s_bf_init[nd]) return 0;
    for (unsigned k = 0, n = 0; fs->bf_rel < FS_BFR && k < 256u && n < 16u; k++, fs->bf_rel++) {
        bfm_t *m = BFM(fs, fs->bf_rel);
        if (m->key == 0 || m->fsi != fs->sh->id) continue;
        kmemset(s_bfb[(size_t)fs->cn * FS_BFR + (fs->bf_rel)], 0, sizeof(s_bfb[0]));
        n++;
        m->n = 0;
        m->hot = 0;
        bf_put(fs, fs->bf_rel);
    }
    if (fs->bf_rel < FS_BFR) return 1;
    fs->bf_rel = 0;
    return 0;
}
/* mount の初め: 組と枠を空にする。引き継ぎ(recover)では枠のビットを残す(fs_alloc_recover が見直す)*/
uint32_t g_fs_test_tail;            /* 試験: 後ろから N 個の AG から取り始める(`fs tail N`。大きいブロック番号を通す)*/
static uint32_t rf_first(const fs_t *fs) { return g_fs_test_tail && g_fs_test_tail < fs->sbc.ag_count ? fs->sbc.ag_count - g_fs_test_tail : 0u; }
void fs_alloc_reset(fs_t *fs)
{
    fs->nhot = 0;
    fs->hot_use = 0;
    fs->nbusy = 0;
    fs->um_rdy = 0;
    kmemset(fs->um, 0, sizeof(fs->um));
    fs->rf_ag = rf_first(fs);
    fs->rf_j = fs->rf_seen = 0;
    fs->rf_dry = fs->rf_part = fs->rf_win = fs->rf_nowin = 0;
    fs->agl_pos = 0;
    fs->bf_pos = 0;
    fs->rec_pos = 0;
    fs->ag_ready = 0;
    fs->ro_free = 0;
    if (fs->rdonly) return;   /* 読み出し専用(スナップショット)は割り当てない(枠と表は本体のもの)*/
    fs->bf_all = 0;
    if (s_bf_own[fs->cn] == 0u && (!s_bf_init[fs->cn] || (!fs->recover && bf_alone(fs)))) bf_rebuild(fs);
    for (uint32_t k = 0; k < FS_NODES_MAX; k++)
        if (fs->recover ? k == (uint32_t)fs->node : (fs->node == 0)) __atomic_store_n(&fs->sh->own[k].v, 0u, __ATOMIC_RELAXED);
}

/* AG の記述子を読んで表に入れる。ノード 0 の mount は全部、引き継ぎは止まったノードのものだけ、参加するノードは読まない
 * (ノード 0 が読んだ表を使う)。記述子はメモリに残さない。0 = 終わり、FS_MISS = 読みを待つ、FS_POLL = 続き、負 = 誤り */
int fs_agt_load(fs_t *fs, vfs_op_t *op)
{
    /* 枠を区切って消す(前の mount の残り)*/
    if (!fs->rdonly && fs->bf_pos < FS_BFR) {
        const uint32_t ow = s_bf_own[fs->cn];
        if (ow != 0u && ow != fs->sh->id + 1u) return FS_POLL;   /* ほかの FS が鎖を作り直している */
        if (!fs->bf_all && !s_bf_init[fs->cn]) bf_rebuild(fs);   /* 作り直していた FS が途中で終わった */
        if (!fs->bf_all && fs->recover) { fs->bf_pos = FS_BFR; return FS_POLL; }   /* 引き継ぎ: ほかの FS が作り直したときに残してある */
        const int keep = s_bf_keep[fs->cn];
        for (unsigned k = 0, n = 0; fs->bf_pos < FS_BFR && k < 256u && n < 16u; k++, fs->bf_pos++) {
            bfm_t *m = BFM(fs, fs->bf_pos);
            if (!fs->bf_all) {
                if (m->key == 0 || m->fsi != fs->sh->id) continue;
                kmemset(s_bfb[(size_t)fs->cn * FS_BFR + (fs->bf_pos)], 0, sizeof(s_bfb[0]));
                n++;
                m->n = 0;
                m->hot = 0;
                bf_put(fs, fs->bf_pos);
                continue;
            }
            if (m->key) {
                if (keep && (fs->cr->rset[m->fsi / 64u] >> (m->fsi & 63u) & 1u)) { m->hot = 0; m->n = 0; bf_link(fs, fs->bf_pos); n++; continue; }
                kmemset(s_bfb[(size_t)fs->cn * FS_BFR + (fs->bf_pos)], 0, sizeof(s_bfb[0]));
                n++;
            }
            m->key = 0;
            m->n = 0;
            m->hot = 0;
            if (fs->bf_pos < g_fs_bfr_max || keep) bf_free1(fs, fs->bf_pos);
        }
        if (fs->bf_pos >= FS_BFR && fs->bf_all) { s_bf_init[fs->cn] = 1; s_bf_own[fs->cn] = 0; s_bf_keep[fs->cn] = 0; }
        return FS_POLL;
    }
    const uint32_t nag = fs->sbc.ag_count;
    if (fs->multi && !fs->recover) return 0;
    uint32_t scan = 0, ahead = 0, got = 0, pos = fs->agl_pos;
    int stop = 0;
    const uint64_t t0 = timer_now();
    for (; pos < nag && ahead < 64u && got < 24u && scan < 8192u; pos++, scan++) {   /* 入れるのは 24 個まで(64 個で 95〜125 us)*/
        if (ahead && (ahead & 3u) == 0u && get_us_from(t0) >= 20u) break;   /* メモリが混むと 24 個でも 90 us になる(段階 17.1e)*/
        if (fs->recover && fs_node_ag_own(fs->sh, pos) != (uint32_t)fs->node) { if (!stop) fs->agl_pos = pos + 1u; continue; }
        const int r = res_check(fs, fs_bget(fs, fs_agd_blk(&fs->sbc, pos), op), FS_MAGIC_AGD);
        ahead++;
        if (r == FS_MISS) { stop = 1; continue; }
        if (r < 0) return r;
        if (stop) continue;   /* 前から順に入れる */
        got++;
        const fs_agd_t *d = (const fs_agd_t *)(const void *)(fs_bdata(fs, (uint32_t)r) + sizeof(fs_hdr_t));
        if (d->len != fs_ag_len(&fs->sbc, pos) || d->free > d->len) {
            osal_log(OSAL_LOG_ERR, "fs: AG %u の記述子の中身が合わない\n", pos);
            return -VFS_EIO;
        }
        if (fs->rdonly) fs->ro_free += d->free;
        else {
            const uint32_t o = fs_node_ag_own(fs->sh, pos);
            const int64_t tr = fs_agt(fs->sh, pos)->cnt == FS_CNT_TR ? (int64_t)fs_agt(fs->sh, pos)->free : 0;   /* 渡す途中だったものを、自分の合計に移す */
            fs_agt(fs->sh, pos)->free = d->free;
            fs_agt(fs->sh, pos)->flags = d->flags;
            fs_agt(fs->sh, pos)->cnt = o + 1u;
            __atomic_fetch_add(&fs->sh->own[o].v, d->free, __ATOMIC_RELAXED);
            if (tr) __atomic_fetch_sub(&fs->sh->own_tr, tr, __ATOMIC_ACQ_REL);
        }
        fs->agl_pos = pos + 1u;
    }
    if (fs->agl_pos >= nag) return 0;
    return stop ? FS_MISS : FS_POLL;
}

/* 引き継ぎ: 前のノードが解放して待たせていたブロックと予備(枠のビットが立ち、ビットマップは空き)を、周回の待ちとして持ち直す
 * (前の一覧は消えた。メタデータかデータか分からないので、メタデータとして扱う)。確定しなかった解放(ビットマップは使用中)の
 * ビットは下ろす。0 = 終わり */
int fs_alloc_recover(fs_t *fs, vfs_op_t *op)
{
    const uint64_t r = fs_node_round(fs->sh);
    for (unsigned n = 0; fs->agl_pos != 0xFFFFFFFFu;) {
        if (fs->rec_pos >= FS_BFR) { fs->agl_pos = 0xFFFFFFFFu; break; }
        bfm_t *f = BFM(fs, fs->rec_pos);
        if (f->key == 0 || f->fsi != fs->sh->id) { fs->rec_pos++; continue; }
        if (++n > 2u) return FS_POLL;   /* 断片の多い枠は 1 枚 10 us を超える(段階 17.1d)*/
        const uint32_t g = f->key - 1u, ag = g / fs->sbc.ag_nbm, j = g % fs->sbc.ag_nbm;
        uint64_t *b = s_bfb[(size_t)fs->cn * FS_BFR + (fs->rec_pos)];
        const int own = ag < fs->sbc.ag_count && fs_node_ag_own(fs->sh, ag) == (uint32_t)fs->node;
        const uint8_t *m = NULL;
        if (own) {
            const int s = sum_res(fs, ag, j / (uint32_t)FS_SUM_PER_BLOCK, op);
            const int c = s < 0 ? s : bm_res(fs, ag, j, (uint32_t)s, op);
            if (c < 0) return c;
            m = fs_bdata(fs, (uint32_t)c) + sizeof(fs_hdr_t);
        }
        uint32_t cnt = 0;
        for (uint32_t w = 0; w < FS_BFR_WORDS; w++) {
            b[w] = own ? b[w] & ~wd(m, w) : 0u;
            cnt += (uint32_t)fs_popc(b[w]);
        }
        f->n = cnt;
        for (uint32_t i = 0; cnt && i < FS_BMAP_BITS;) {
            const uint32_t a = next_set((const uint8_t *)b, i, FS_BMAP_BITS);
            if (a >= FS_BMAP_BITS) break;
            uint32_t e = a;
            while (e < FS_BMAP_BITS && ((b[e >> 6] >> (e & 63u)) & 1u)) e++;
            if (fs->nbusy < FS_BUSY_MAX) {   /* 溢れた分は次の mount まで使わない */
                fs->busy[fs->nbusy].blk = g_base(fs, g) + a;
                fs->busy[fs->nbusy].len = e - a;
                fs->busy[fs->nbusy].meta = 1;
                fs->busy[fs->nbusy].unmap = 0;
                fs->busy_txn[fs->nbusy] = r;
                fs->nbusy++;
            }
            i = e;
        }
        if (cnt == 0) bf_put(fs, fs->rec_pos);
        fs->rec_pos++;
    }
    return 0;
}

/* 所有者として、ノード src の記録をどこまで当てたか(自分のノードの記録に置く)*/
void fs_fi_hw_set(fs_t *fs, uint32_t src, uint64_t seq)
{
    fs_nrec_t *n = (fs_nrec_t *)(void *)fs_bdata(fs, fs->nrec_cb);
    fs_dirty(fs, fs->nrec_cb);
    const uint32_t s = fs_set_of(fs, src);
    if (seq > n->fi_hw[s]) n->fi_hw[s] = seq;
}

/* ノード 0 が 1 つで動く段の終わり: 割り当て中の組を空にする。要約・ビットマップ・記述子の残りは、この後の
 * fs_bc_drop_unpinned が捨てる(所有者のノードが変えるので、残すと古い中身を見る)*/
void fs_alloc_own_only(fs_t *fs)
{
    while (fs->nhot) hot_drop(fs, &fs->hot[fs->nhot - 1u]);
    fs->rf_ag = rf_first(fs);
    fs->rf_j = fs->rf_seen = 0;
    fs->rf_dry = fs->rf_part = fs->rf_win = fs->rf_nowin = 0;
}

/* ---- AG の譲り受け(段階 12)----
 * 1 つのファイルは 1 つのノードが持つので、自分の AG だけでは全体の 1/ノードの数 しか書けない。自分の AG が足りず全体には
 * 空きがあるときは、ほかのノードに AG を 1 つ求めて待つ(求めた操作は次の step でまた見る)。3 秒たっても受けられなければ ENOSPC。
 * 0 = 足りる、1 = 待つ、-1 = 無い */
/* 自分の AG が足りないときの待ち(複数コア)。busy = 解放待ちが空くのを待つ(AG は求めない)。1 = 待つ、-1 = 空き無し。
 * 3 秒で諦めるが、生きている譲り手が譲る途中の間は延ばす(譲り手は AG を確定させてから渡すので、書きが続くと時間がかかる)*/
/* U25(2026-12-31): 0 = 直す前の形(`fs agfair 0`、陰性対照)。前は (1) root でない書きの予約(全体の 5%)を自分のノードの空きだけで
 * 満たそうとし、ほかのノードに空きがあっても空き無しにした。(2) 譲り受けた AG を、使う前にまた譲れた(足りない 2 つのノードが同じ AG を
 * 1 秒に 1 万回譲り合い、書きが進まない)。(3) 空き無しと答えるのに操作ごとに 3 秒待った */
#define SPACE_META   64u         /* 予約まで残っているときに、自分の空きに足して残すメタデータの分 */
#define GIFT_KEEP    256u        /* 譲った後に自分に残す空き(1 つの操作が要る数より十分多い)*/
#define STRONG_US    10000u      /* これだけ待って誰も譲らなければ、1/4 を残す決まりを外してもらう */
#define HOLD_US      1000000u    /* 譲り受けた AG を使わないまま持っていてよい時間 */
static int space_wait(fs_t *fs, uint64_t need, int busy)
{
    const uint64_t all = fs_free_blocks_total(fs);
    if (all < need) { fs_node_ag_dump(fs, "全体でも空きが足りない", need); return -1; }
    if (fs->sh->nn == 1u && fs->sh->nt == 1u && fs->gv_nt == 0u) return busy || fs->nfiq_out || fs->nfiq_in ? 1 : -1;   /* 譲ってくれるノードは居ない(段階 29.3c)*/
    const uint64_t now = timer_now();
    /* 時計は割り当てが取れたとき(take_in)に戻す。空きの数が足りたときに戻すと、数は足りるのに取れない(ほかの操作の予備や
     * 解放待ちを数えている)間、待ち始めが毎回新しくなって終わらない */
    /* 少し前に 3 秒待って駄目だった後、どこの空きも増えていない: 待たずに空き無し(出ている操作が 1 つずつ 3 秒待たないように)*/
    if (fs->space_ng_t) {
        if (!busy && !fs->nfiq_in && !fs->nfiq_out && all <= fs->space_ng_free && ticks_to_us(now - fs->space_ng_t) < 1000000u) return -1;
        if (all > fs->space_ng_free || ticks_to_us(now - fs->space_ng_t) >= 1000000u) fs->space_ng_t = 0;
    }
    if (fs->space_t0 && ticks_to_us(now - fs->space_tl) > 500000u) fs->space_t0 = 0;
    fs->space_tl = now;
    if (fs->space_t0 == 0) { fs->space_t0 = now; if (!busy) fs->ns.ag_wants++; }
    else if (fs_node_ag_claimed(fs)) fs->space_t0 = now;
    else if (ticks_to_us(now - fs->space_t0) > 3000000u) {
        fs->space_t0 = 0; fs->ns.ag_enospc++; fs_node_ag_want(fs, 0);
        if (g_fs_ag_fair && !busy) { fs->space_ng_t = now; fs->space_ng_free = all; }
        fs_node_ag_dump(fs, busy ? "3 秒待っても解放待ちが空かない。空き無しで返す" : "3 秒待っても AG を譲り受けられない。空き無しで返す", need);
        return -1;
    }
    if (!busy) fs_node_ag_want(fs, g_fs_ag_fair && ticks_to_us(now - fs->space_t0) > STRONG_US ? 2 : 1);
    return 1;
}

/* need = この操作が自分の AG から取る数、rsv = 全体に残す予約(root なら 0)。予約は全部のノードの空きの合計で見る */
int fs_space(fs_t *fs, uint64_t need, uint64_t rsv)
{
    const uint64_t one = need + SPACE_META;
    need += rsv;
    const uint64_t hid = fs_size_hidden(fs);
    if (hid && fs_free_blocks_total(fs) < hid + need) return !fs->multi && (fs->nfiq_out || fs->nfiq_in) ? 1 : -1;   /* 容量の上限(段階 16.4)*/
    const uint64_t mine = fs_free_blocks(fs);
    if (mine >= need) return 0;
    if (g_fs_ag_fair && rsv && fs->multi && mine >= one && fs_free_blocks_total(fs) >= need) return 0;
    /* 自分宛ての解放の記録がまだ当たっていない: 当たれば空きが増える */
    if (!fs->multi) return fs->nfiq_out || fs->nfiq_in ? 1 : -1;
    return space_wait(fs, need, 0);
}

/* 数えでは足りるのに割り当てが空き無しだった: 組の補充・解放待ち・記録が当たるのを待つ。無ければ(複数コアは)AG を待つ */
int fs_space_short(fs_t *fs, uint64_t need)
{
    if ((!fs->rf_dry || fs->rf_part) && need) return 1;
    if (fs->nbusy > 0) {
        fs_busy_release(fs, fs->committed_seq, 0);
        /* 解放待ちは確定と checkpoint(複数コアは周回)でしか空かない。ほかに変える操作が無いと誰も起こさないので求める */
        if (fs->multi) fs_node_round_want(fs->sh, fs_node_round(fs->sh) + 2u); else if (!fs->ckpt_state) fs->ckpt_req = 1;
        fs->st.enospc_waits++;
    }
    if (!fs->multi) return fs->nbusy || fs->nfiq_out || fs->nfiq_in ? 1 : -1;
    return space_wait(fs, need, fs->nbusy > 0);
}

/* 譲る AG を選ぶ: 空きの一番多いもの。譲った後も自分に空きが残る(自分の分の 1/4 以上。strong = 求める側が待っても誰も譲らなかった
 * ときは GIFT_KEEP 以上)ときだけ。-1 = 無い / まだ見終わって
 * いない(1 回に 4,096 個ずつ見る)*/
int fs_alloc_pick_gift(fs_t *fs, int strong)
{
    const uint32_t nag = fs->sbc.ag_count;
    if (fs->gp_pos == 0) { fs->gp_best = -1; fs->gp_free = 0; }
    for (uint32_t k = 0; k < 4096u && fs->gp_pos < nag; k++, fs->gp_pos++) {
        const uint32_t f = fs_agt(fs->sh, fs->gp_pos)->free;
        if (fs->gp_pos == nag - 1u && fs_size_pending(fs->sh)) continue;   /* 長さを変える途中 */
        if (f >= 256u && f > fs->gp_free && ag_alloc_ok(fs, fs->gp_pos)) { fs->gp_free = f; fs->gp_best = (int32_t)fs->gp_pos; }
    }
    if (fs->gp_pos < nag) return -1;
    fs->gp_pos = 0;
    if (fs->gp_best < 0 || !ag_alloc_ok(fs, (uint32_t)fs->gp_best)) return -1;
    const uint64_t mine = fs_free_blocks(fs), bf = fs_agt(fs->sh, (uint32_t)fs->gp_best)->free;
    if (mine < bf || (!strong && mine - bf < mine / 4u)) return -1;
    if (g_fs_ag_fair && mine - bf < GIFT_KEEP) return -1;
    return fs->gp_best;
}

/* ---- 拡張(段階 16.4、fs_resize.c)---- */
int fs_alloc_can_grow(const fs_t *fs, uint32_t ag) { return ag_alloc_ok(fs, ag); }
void fs_alloc_clear_ag(fs_sh_t *sh, uint32_t ag) { fs_agt(sh, ag)->free = 0; fs_agt(sh, ag)->flags = 0; __atomic_store_n(&fs_agt(sh, ag)->cnt, 0u, __ATOMIC_RELEASE); }
/* 足した AG を、所有していれば自分の空きに数える。先に取り込んだノードから譲られたもの(cnt が立っている)は、受け取る側で数える */
void fs_alloc_new_ag(fs_t *fs, uint32_t ag, uint64_t nblocks)
{
    if (fs_node_ag_own(fs->sh, ag) != (uint32_t)fs->node || __atomic_load_n(&fs_agt(fs->sh, ag)->cnt, __ATOMIC_ACQUIRE) != 0u) return;
    const uint64_t left = nblocks - (uint64_t)ag * fs->sbc.ag_blocks;
    const uint32_t len = left < fs->sbc.ag_blocks ? (uint32_t)left : fs->sbc.ag_blocks, f = len - fs_ag_head(&fs->sbc, ag);
    fs_agt(fs->sh, ag)->free = f;
    fs_agt(fs->sh, ag)->flags = (1u << fs->sbc.ag_nsum) - 1u;
    __atomic_store_n(&fs_agt(fs->sh, ag)->cnt, (uint32_t)fs->node + 1u, __ATOMIC_RELEASE);
    __atomic_fetch_add(&fs->sh->own[fs->node].v, f, __ATOMIC_RELAXED);
}
void fs_alloc_grown(fs_t *fs)
{
    fs->rf_dry = fs->rf_part = fs->rf_nowin = 0;
    fs->rf_seen = 0;
    fs->gp_pos = 0;
    fs->space_t0 = 0;
}
/* 最後の AG を伸ばす前に、変えるブロックを揃える(txn の外)。伸ばす所にかかるもので書いてあるのは、要約 1 枚とビットマップ 1 枚まで
 * (それより後ろは一度も使えていないので、初期化していないまま)*/
int fs_alloc_grow_prep(fs_t *fs, uint32_t ag, uint64_t nblocks, vfs_op_t *op)
{
    const uint32_t l0 = fs_ag_len(&fs->sbc, ag), j0 = l0 / FS_BMAP_BITS;
    (void)nblocks;
    if (l0 == fs->sbc.ag_blocks) return 0;
    const int d = agd_res(fs, ag);
    if (d < 0) return d;
    const int s = sum_res(fs, ag, j0 / (uint32_t)FS_SUM_PER_BLOCK, op);
    if (s < 0) return s;
    if (l0 % FS_BMAP_BITS && !(ent_of(fs, (uint32_t)s, j0)->free & FS_SUM_UNINIT)) {
        const int b = bm_res(fs, ag, j0, (uint32_t)s, op);
        if (b < 0) return b;
    }
    return 0;
}
/* 最後の AG を伸ばし、手元の FS の大きさを nblocks にする(txn の中。待たない)*/
void fs_alloc_grow(fs_t *fs, uint32_t ag, uint64_t nblocks)
{
    const uint32_t l0 = fs_ag_len(&fs->sbc, ag);
    fs->sbc.nblocks = nblocks;
    const uint32_t l1 = fs_ag_len(&fs->sbc, ag);
    if (l1 == l0) return;
    const uint32_t j0 = l0 / FS_BMAP_BITS, part = l0 % FS_BMAP_BITS, si0 = j0 / (uint32_t)FS_SUM_PER_BLOCK, nbm = fs->sbc.ag_nbm;
    const uint32_t add0 = part == 0u ? 0u : l1 - l0 < FS_BMAP_BITS - part ? l1 - l0 : FS_BMAP_BITS - part;
    const int scb = cb_valid(fs, fs_sum_blk(&fs->sbc, ag, si0)), dcb = cb_valid(fs, fs_agd_blk(&fs->sbc, ag));
    if (scb < 0 || dcb < 0) { osal_log(OSAL_LOG_ERR, "fs: 拡張: AG %u の表が揃っていない\n", ag); FS_SET_RO(fs); return; }
    fs_hot_t *h = part ? hot_find(fs, ag * nbm + j0) : NULL;
    if (h) fs->hot_use -= hot_usable(fs, h);
    if (part) {
        const int uninit = (ent_of(fs, (uint32_t)scb, j0)->free & FS_SUM_UNINIT) != 0;
        const int bcb = cb_valid(fs, fs_bmap_blk(&fs->sbc, ag, j0));
        if (bcb < 0 && !uninit) { osal_log(OSAL_LOG_ERR, "fs: 拡張: AG %u のビットマップが揃っていない\n", ag); FS_SET_RO(fs); return; }
        if (bcb >= 0) {   /* 初期化していなくても、メモリに作ってあれば直す(書かない)*/
            if (!uninit) fs_dirty(fs, (uint32_t)bcb);
            uint8_t *m = fs_bdata(fs, (uint32_t)bcb) + sizeof(fs_hdr_t);
            for (uint32_t i = part, left = add0; left;) {
                const uint32_t sh = i & 63u, n = 64u - sh < left ? 64u - sh : left;
                wd_put(m, i >> 6, wd(m, i >> 6) & ~span(sh, n));
                i += n;
                left -= n;
            }
        }
    }
    if (!((fs_agt(fs->sh, ag)->flags >> si0) & 1u)) {   /* 書いてある要約: 伸びた分の項目を直す */
        fs_dirty(fs, (uint32_t)scb);
        for (uint32_t j = j0; j < nbm && j / (uint32_t)FS_SUM_PER_BLOCK == si0; j++) {
            fs_sument_t *e = ent_of(fs, (uint32_t)scb, j);
            const uint32_t base = j * FS_BMAP_BITS;
            if (j == j0 && part) {
                const uint32_t f = (e->free & FS_SUM_FREE) + add0, un = e->free & FS_SUM_UNINIT, lr = un ? f : e->lrun + add0;
                e->free = (uint16_t)(f | un);
                e->lrun = (uint16_t)(lr < f ? lr : f);
            } else {
                const uint32_t f = l1 <= base ? 0u : l1 - base < FS_BMAP_BITS ? l1 - base : FS_BMAP_BITS;
                e->free = (uint16_t)(f | FS_SUM_UNINIT);
                e->lrun = (uint16_t)f;
            }
        }
    }
    for (uint32_t si = si0; si < fs->sbc.ag_nsum; si++) {   /* 書いていない要約: メモリに作ってあれば作り直す */
        const int c = (fs_agt(fs->sh, ag)->flags >> si) & 1u ? cb_valid(fs, fs_sum_blk(&fs->sbc, ag, si)) : -1;
        if (c >= 0) fs_sum_init(&fs->sbc, ag, si, (fs_sument_t *)(void *)(fs_bdata(fs, (uint32_t)c) + sizeof(fs_hdr_t)));
    }
    if (h) {
        h->lrun = h->lrun + add0 < FS_BMAP_BITS ? h->lrun + add0 : FS_BMAP_BITS;
        h->nowin = 0;
        fs->hot_use += hot_usable(fs, h);
    }
    fs_agt(fs->sh, ag)->free += l1 - l0;
    __atomic_store_n(&fs->sh->own[fs->node].v, fs->sh->own[fs->node].v + (l1 - l0), __ATOMIC_RELAXED);
    fs_dirty(fs, (uint32_t)dcb);
    agd_fill(fs, ag, (uint32_t)dcb);
    fs_alloc_grown(fs);
}

/* 譲る(1 回の呼び出しで少しずつ)。fs->giving を立てた時点で、その AG からの割り当ては止まり、解放は自分宛ての記録に回る。
 *   0: 組と予備から外す  1: 解放待ちが無くなるのを待ち、checkpoint を求める  2: それが終わるのを待つ(変わったブロックは
 *   全部、本来の場所に書けた)  3: キャッシュに残ったその AG の表を捨てる
 * メモリの中身は渡さない(受け取る側は要る分だけ読む)。0 = 譲ってよい、FS_MISS = まだ */
static int release_step(fs_t *fs, uint32_t one)   /* one = 1 個だけのときの番号(まとめてのときは使わない)*/
{
    const uint32_t nbm = fs->sbc.ag_nbm;
    switch (fs->gv_st) {
    case 0:
        for (uint32_t i = 0; i < fs->npool;) {
            const uint64_t b = fs->pool[i].blk;
            if (!gv_hit(fs, (uint32_t)(b / fs->sbc.ag_blocks))) { i++; continue; }
            uint32_t off;
            fs_hot_t *h = hot_find(fs, g_of(fs, b, &off));
            if (h) h->rsv--;
            busy_clear(fs, b, 1);
            fs->pool[i] = fs->pool[--fs->npool];
        }
        for (uint32_t i = 0; i < fs->nhot;) { if (gv_hit(fs, fs->hot[i].g / nbm)) hot_drop(fs, &fs->hot[i]); else i++; }
        fs->gv_st = 1;
        /* fallthrough */
    case 1:
        fs_busy_release(fs, fs->committed_seq, 0);
        for (uint32_t i = 0; i < fs->nbusy; i++)
            if (gv_hit(fs, (uint32_t)(fs->busy[i].blk / fs->sbc.ag_blocks))) {
                if (fs->busy[i].meta) fs_node_round_want(fs->sh, fs_node_round(fs->sh) + 2u);
                return FS_MISS;
            }
        fs->gv_ck = fs->ckpt_n + (fs->ckpt_state ? 2u : 1u);
        fs->gv_st = 2;
        /* fallthrough */
    case 2:
        if (fs->ckpt_n < fs->gv_ck) { if (!fs->ckpt_state) fs->ckpt_req = 1; return FS_MISS; }
        fs->gv_st = 3;
        fs->gv_pos = 0;
        /* fallthrough */
    default: {
        /* 1 個だけなら、その AG の表の番地を順に。まとめてのときは、キャッシュのブロックを順に見る */
        const uint32_t nh = 1u + fs->sbc.ag_nsum + nbm, n = fs->gv_nt ? fs->ncb : nh;
        const uint64_t b0 = fs->gv_nt ? 0u : fs_agd_blk(&fs->sbc, one);
        for (uint32_t k = 0; k < (fs->gv_nt ? 2048u : 512u) && fs->gv_pos < n; k++, fs->gv_pos++) {
            int i;
            if (fs->gv_nt) {
                i = (int)fs->gv_pos;
                const fs_cb_t *c = &fs->cbs[i];
                if (c->state == CB_FREE || c->u != fs->use) continue;
                const uint32_t ag = (uint32_t)(c->blkno / fs->sbc.ag_blocks);
                if (ag >= fs->sbc.ag_count || !gv_hit(fs, ag)) continue;
                const uint64_t h0 = fs_agd_blk(&fs->sbc, ag);
                if (c->blkno < h0 || c->blkno >= h0 + nh) continue;
            } else i = fs_cb_find(fs, b0 + fs->gv_pos);
            if (i < 0) continue;
            const fs_cb_t *c = &fs->cbs[i];
            if (c->state == CB_READING) return FS_MISS;
            if (c->txn || c->in_commit || c->ckpt || c->yhome || c->pinned) { fs->gv_st = 1; return FS_MISS; }
            fs_cb_drop(fs, (uint32_t)i);
        }
        return fs->gv_pos < n ? FS_MISS : 0;
    }
    }
}
int fs_alloc_release_ag(fs_t *fs, uint32_t ag) { return release_step(fs, ag); }

/* ---- AG をまとめて渡す(段階 29.3c)----
 * 参加するノードの数を変えたとき、AG ag をノード ag % nt のものにする。1 個ずつ渡す(上)と、checkpoint が AG の数だけ要る。
 *  (1) 渡す AG の空きを数える。(2) gv_nt を立てる = そこからの割り当てを止める。解放待ちが無くなり、checkpoint が済み、表の写しを
 *  キャッシュから捨てるまで待つ(上と同じ手順)。(3) 所有者の表を書き換える。渡した空きは、受ける側が数えるまで sh->own_tr に入れる
 *  (どちらの合計にも無い間に、空き無しと答えないように)。(4) ad_gen を進め、受ける側が表を見て自分のものを数える。
 * 途中で止まったら: 表が自分のままの AG は、引き継いだノードが読み直してやり直す。書き換えた AG は、受ける側のもの */
#define BULK_N 4096u
int fs_alloc_bulk_count(fs_t *fs, uint32_t nt)
{
    if (fs->gv_pos == 0) fs->gv_free = fs->gv_n = 0;
    for (uint32_t k = 0; k < BULK_N && fs->gv_pos < fs->sbc.ag_count; k++, fs->gv_pos++)
        if (fs->gv_pos % nt != (uint32_t)fs->node && ag_mine(fs, fs->gv_pos)) { fs->gv_free += fs_agt(fs->sh, fs->gv_pos)->free; fs->gv_n++; }
    return fs->gv_pos < fs->sbc.ag_count;
}
int fs_alloc_release_bulk(fs_t *fs) { return release_step(fs, 0); }
int fs_alloc_bulk_flip(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    uint32_t n = 0;
    for (uint32_t k = 0; k < BULK_N && n < 512u && fs->gv_pos < fs->sbc.ag_count; k++, fs->gv_pos++) {
        const uint32_t ag = fs->gv_pos;
        if (!gv_hit(fs, ag) || !ag_mine(fs, ag)) continue;
        const uint32_t f = fs_agt(sh, ag)->free;
        __atomic_fetch_add(&sh->own_tr, (int64_t)f, __ATOMIC_ACQ_REL);
        __atomic_store_n(&fs_agt(sh, ag)->cnt, FS_CNT_TR, __ATOMIC_RELEASE);
        __atomic_fetch_sub(&sh->own[fs->node].v, f, __ATOMIC_RELAXED);
        fs->gv_free -= f < fs->gv_free ? f : fs->gv_free;
        __atomic_store_n(fs_ago(sh, ag), (uint8_t)(ag % fs->gv_nt), __ATOMIC_RELEASE);
        fs->ns.ag_given++;
        n++;
    }
    return fs->gv_pos < fs->sbc.ag_count;
}
int fs_alloc_adopt_scan(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    for (uint32_t k = 0; k < BULK_N && fs->ad_pos < fs->sbc.ag_count; k++, fs->ad_pos++) {
        const uint32_t ag = fs->ad_pos;
        if (fs_node_ag_own(sh, ag) != (uint32_t)fs->node || __atomic_load_n(&fs_agt(sh, ag)->cnt, __ATOMIC_ACQUIRE) != FS_CNT_TR) continue;
        fs_alloc_adopt_ag(fs, ag);
        __atomic_fetch_sub(&sh->own_tr, (int64_t)fs_agt(sh, ag)->free, __ATOMIC_ACQ_REL);
        fs->ns.ag_got++;
    }
    return fs->ad_pos < fs->sbc.ag_count;
}
/* 所有者の表を書き換えた後(譲った側)*/
void fs_alloc_given(fs_t *fs, uint32_t ag)
{
    __atomic_fetch_sub(&fs->sh->own[fs->node].v, fs_agt(fs->sh, ag)->free, __ATOMIC_RELEASE);
    fs->rf_dry = 0;
}
/* 受ける: 自分の空きに数える(引き継ぎの mount が先に数えていれば何もしない)*/
void fs_alloc_adopt_ag(fs_t *fs, uint32_t ag)
{
    if (fs_agt(fs->sh, ag)->cnt == (uint32_t)fs->node + 1u) return;
    const uint32_t f = fs_agt(fs->sh, ag)->free;
    __atomic_fetch_add(&fs->sh->own[fs->node].v, f, __ATOMIC_RELAXED);
    __atomic_store_n(&fs_agt(fs->sh, ag)->cnt, (uint32_t)fs->node + 1u, __ATOMIC_RELEASE);   /* 足した後(gift_transit)*/
    fs->rf_dry = 0;
    fs->rf_nowin = 0;
    fs->space_ng_t = 0;
}
/* 譲り受けた AG をまだ使っていない: 譲らない(U25。待っていた操作が使う前に渡すと、足りないノードどうしで譲り合い続ける)*/
int fs_alloc_hold(fs_t *fs)
{
    if (!g_fs_ag_fair || !fs->ag_hold_t) return 0;
    if (ticks_to_us(timer_now() - fs->ag_hold_t) < HOLD_US) return 1;
    fs->ag_hold_t = 0;
    return 0;
}
