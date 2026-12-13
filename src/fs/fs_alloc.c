/*=================================================================
 * 空き領域と inode 番号の割り当て(PLAN.md 3.2 / 5.3 の柱 3、段階 2)。
 *
 * - 空き領域は割り当て群(AG)ごとのビットマップ(1 = 使用中)と、AG の記述子の空きの数。どちらも mount で
 *   キャッシュに揃えて pinned にする(割り当ての途中で読みを待たない)。
 * - **AG は持ち主のコントローラごとに分ける**。普段は自分の AG から取り、無くなったらほかの AG の持ち主を
 *   自分に移して取る(記述子の owner を書き換える。この試作は 1 コントローラなので、持ち主 1 の AG もそうして使う)。
 * - 解放したブロックはすぐには再利用しない:
 *     データ        -> 解放した txn が確定するまで(確定の前に使い回すと、落ちたときに元のファイルが他人のデータを指す)
 *     メタデータ    -> 次の checkpoint が終わるまで(ジャーナルに古い写しが残っている間に使い回すと、再生が上書きする。
 *                      ext3 の revoke の代わり)
 *   待っている範囲は fs->busy[] と、速く引くための「待ちのビット」(キャッシュの外の、ブロックごと 1 ビット)。
 * - inode 番号 = (AG << 32) | その AG の記述子の next_ino。使い回さない(世代は作った txn の番号)。
 * ===============================================================*/
#include "fs_int.h"

#define FS_MAX_AGS 4096u
/* ビットマップのキャッシュの番号は FS ごと(fs->bmap_store。段階 7)。待ちのビットは書ける FS(本体)だけが使う */
static uint64_t *s_busy_bits;          /* nblocks ビット */
static uint64_t s_busy_bits_n;

static inline fs_agd_t *agd_of(fs_t *fs, uint32_t ag, uint32_t *cb)
{
    const uint32_t k = ag / (uint32_t)FS_AGD_PER_BLOCK;
    *cb = fs->agd_cb[k];
    return (fs_agd_t *)(void *)(fs_bdata(fs, *cb) + sizeof(fs_hdr_t)) + (ag % FS_AGD_PER_BLOCK);
}

static inline uint8_t *bmap_of(fs_t *fs, uint32_t ag) { return fs_bdata(fs, fs->bmap_cb[ag]) + sizeof(fs_hdr_t); }

static inline int bit_get(const uint8_t *m, uint32_t i) { return (m[i >> 3] >> (i & 7u)) & 1u; }
static inline void bit_set(uint8_t *m, uint32_t i) { m[i >> 3] |= (uint8_t)(1u << (i & 7u)); }
static inline void bit_clr(uint8_t *m, uint32_t i) { m[i >> 3] &= (uint8_t)~(1u << (i & 7u)); }
/* 待ちのビットは全部のノードで共有(段階 12: 自分の AG のビットしか変えないが、同じ語にほかのノードの AG が入るので atomic)*/
static inline int busy_get(uint64_t b) { return (int)((__atomic_load_n(&s_busy_bits[b >> 6], __ATOMIC_RELAXED) >> (b & 63u)) & 1u); }
static inline void busy_set(uint64_t b, int v)
{
    if (v) __atomic_or_fetch(&s_busy_bits[b >> 6], 1ull << (b & 63u), __ATOMIC_RELAXED);
    else __atomic_and_fetch(&s_busy_bits[b >> 6], ~(1ull << (b & 63u)), __ATOMIC_RELAXED);
}

/* 待ちのビットを範囲で立てる / 下ろす(64 ずつ語で。1 ビットずつの atomic では、8 MiB の extent を 1 つ解放するのに
 * 約 10 us かかり、大きいファイルの消しの 1 step が 185 us になった。段階 12)*/
static void busy_range(uint64_t b, uint64_t len, int v)
{
    while (len) {
        const uint32_t sh = (uint32_t)(b & 63u);
        uint64_t n = 64u - sh;
        if (n > len) n = len;
        const uint64_t mask = (n == 64u ? ~0ull : ((1ull << n) - 1u)) << sh;
        if (v) __atomic_or_fetch(&s_busy_bits[b >> 6], mask, __ATOMIC_RELAXED);
        else __atomic_and_fetch(&s_busy_bits[b >> 6], ~mask, __ATOMIC_RELAXED);
        b += n;
        len -= n;
    }
}

/* 複数コアでは手元の表(初めは ag % ノードの数。AG を譲り受けると変わる)。1 コアは記述子の owner(前と同じ)*/
uint32_t fs_ag_owner(const fs_t *fs, uint32_t ag) { return fs->multi ? fs->agown[ag] : (uint32_t)fs->self; }
static inline int ag_mine(fs_t *fs, uint32_t ag)
{
    if (fs->multi) return fs->agown[ag] == (uint32_t)fs->node && fs->agd_cb[ag] != 0xFFFFFFFFu;
    uint32_t cb;
    return agd_of(fs, ag, &cb)->owner == (uint32_t)fs->self;
}
/* 割り当ててよい(譲っている途中の AG からは取らない)*/
static inline int ag_alloc_ok(fs_t *fs, uint32_t ag) { return ag_mine(fs, ag) && (int32_t)ag != fs->giving; }
static inline void ag_free_pub(uint32_t ag, const fs_agd_t *d) { __atomic_store_n(&g_ag_free[ag], d->free, __ATOMIC_RELAXED); }

/* mount: ビットマップの cb を覚え、待ちのビットを用意する */
int fs_alloc_mount(fs_t *fs, const uint32_t *bmap_cb, uint32_t n)
{
    if (n > FS_MAX_AGS) return -1;
    for (uint32_t i = 0; i < n; i++) fs->bmap_store[i] = bmap_cb[i];
    fs->bmap_cb = fs->bmap_store;
    fs->nbusy = 0;
    if (fs->rdonly) return 0;   /* 読み出し専用(スナップショット)は割り当てない */
    const uint64_t words = (fs->nblocks + 63u) / 64u;
    if (fs->node == 0 && !fs->recover) {   /* 待ちのビットはノード 0 の mount が用意する(参加・引き継ぎのノードは消さない)*/
        if (s_busy_bits == NULL || s_busy_bits_n < words) {
            static uint64_t s_bits_store[(1u << 24) / 64u];   /* 16 M ブロック(64 GiB)まで */
            if (words > (1u << 24) / 64u) return -1;
            s_busy_bits = s_bits_store;
            s_busy_bits_n = words;
        }
        kmemset(s_busy_bits, 0, words * 8u);
    }
    if (s_busy_bits == NULL) return -1;
    for (uint32_t ag = 0; ag < n; ag++) {
        if (bmap_cb[ag] == 0xFFFFFFFFu) continue;
        uint32_t cb;
        ag_free_pub(ag, agd_of(fs, ag, &cb));
    }
    fs->nbusy = 0;
    return 0;
}

int fs_alloc_prepare(fs_t *fs) { (void)fs; return 0; }

int fs_bit_test(fs_t *fs, uint64_t blk)
{
    const uint32_t ag = (uint32_t)(blk / fs->sbc.ag_blocks);
    return bit_get(bmap_of(fs, ag), (uint32_t)(blk % fs->sbc.ag_blocks));
}

uint64_t fs_free_blocks(fs_t *fs)
{
    uint64_t n = 0;
    uint32_t cb;
    if (fs->multi) {   /* 自分が割り当てられる分(自分の AG)。メタデータの予備は空きに数えられているがデータには使えないので引く
                        * (引かないと、予備しか残っていないときに AG を求めず、割り当てが空き無しになった。2026-12-13)*/
        for (uint32_t ag = 0; ag < fs->sbc.ag_count; ag++)
            if (ag_alloc_ok(fs, ag)) n += __atomic_load_n(&g_ag_free[ag], __ATOMIC_RELAXED);
        return n > fs->npool ? n - fs->npool : 0u;
    }
    for (uint32_t ag = 0; ag < fs->sbc.ag_count; ag++) n += agd_of(fs, ag, &cb)->free;
    return n;
}

uint64_t fs_free_blocks_total(fs_t *fs)
{
    if (!fs->multi) return fs_free_blocks(fs);
    uint64_t n = 0;
    for (uint32_t ag = 0; ag < fs->sbc.ag_count; ag++) n += __atomic_load_n(&g_ag_free[ag], __ATOMIC_RELAXED);
    return n;
}

uint64_t fs_reserved_blocks(fs_t *fs) { return (fs->nblocks - fs->sbc.data_start) / 20u; }

int fs_busy_room(fs_t *fs) { return (int)(FS_BUSY_MAX - fs->nbusy); }

static inline int usable(fs_t *fs, uint8_t *m, uint32_t ag, uint32_t i)
{
    const uint64_t b = (uint64_t)ag * fs->sbc.ag_blocks + i;
    return b < fs->nblocks && !bit_get(m, i) && !busy_get(b);
}

/* i(64 の倍数)から 64 ブロックが全部使えない(使用中か待ち): 飛ばしてよい。AG の大きさは 64 以上の 2 の冪なので
 * AG の頭は 64 にそろい、待ちのビットの語とビットマップの 8 バイトがそのまま重なる。大きいファイルを消した直後は
 * 「空いているが待っている」ブロックが何万も並び、1 ビットずつ見ると 1 回の探しが 100 us を超えた(段階 12)*/
static inline int dead64(fs_t *fs, const uint8_t *m, uint32_t ag, uint32_t i)
{
    const uint64_t b = (uint64_t)ag * fs->sbc.ag_blocks + i;
    if (b + 64u > fs->nblocks) return 0;
    uint64_t bm;
    kmemcpy(&bm, m + (i >> 3), 8);
    return (bm | __atomic_load_n(&s_busy_bits[b >> 6], __ATOMIC_RELAXED)) == ~0ull;
}

/* AG ag の中で goal_off 以降(無ければ先頭から)の空きの並びを取る */
static int alloc_in(fs_t *fs, uint32_t ag, uint32_t goal_off, uint32_t want, uint64_t *pblk, uint32_t *got)
{
    uint32_t cb;
    fs_agd_t *d = agd_of(fs, ag, &cb);
    if (d->free == 0) return -1;
    uint8_t *m = bmap_of(fs, ag);
    const uint32_t n = fs->sbc.ag_blocks;
    for (int pass = 0; pass < 2; pass++) {
        const uint32_t from = pass == 0 ? goal_off : 0;
        const uint32_t to = pass == 0 ? n : goal_off;
        for (uint32_t i = from; i < to; i++) {
            if ((i & 63u) == 0 && i + 64u <= to && dead64(fs, m, ag, i)) { i += 63u; continue; }
            if ((i & 7u) == 0 && m[i >> 3] == 0xFFu && i + 8u <= to) { i += 7u; continue; }
            if (!usable(fs, m, ag, i)) continue;
            uint32_t len = 1;
            while (len < want && i + len < n && usable(fs, m, ag, i + len)) len++;
            for (uint32_t k = 0; k < len; k++) bit_set(m, i + k);
            fs_dirty(fs, fs->bmap_cb[ag]);
            d = agd_of(fs, ag, &cb);
            d->free -= len;
            fs_dirty(fs, cb);
            ag_free_pub(ag, d);
            *pblk = (uint64_t)ag * n + i;
            *got = len;
            return 0;
        }
    }
    return -1;
}

/* 予備から取ったブロックを使用中にする(段階 12)*/
static void take_reserved(fs_t *fs, uint64_t b)
{
    const uint32_t n = fs->sbc.ag_blocks, ag = (uint32_t)(b / n), off = (uint32_t)(b % n);
    bit_set(bmap_of(fs, ag), off);
    fs_dirty(fs, fs->bmap_cb[ag]);
    uint32_t cb;
    fs_agd_t *d = agd_of(fs, ag, &cb);
    d->free--;
    fs_dirty(fs, cb);
    ag_free_pub(ag, d);
    busy_set(b, 0);
}

/* 複数コア(段階 12): 自分の AG だけから取る。メタデータは書きのトークンを先に取った予備から */
static int alloc_multi(fs_t *fs, uint64_t goal, uint32_t want, uint64_t *pblk, uint32_t *got, int meta)
{
    if (meta) {
        uint64_t b;
        if (fs_pool_take(fs, &b) == 0) { take_reserved(fs, b); *pblk = b; *got = 1; return 0; }
    }
    const uint32_t nag = fs->sbc.ag_count;
    uint32_t start = goal ? (uint32_t)(goal / fs->sbc.ag_blocks) : (uint32_t)fs->node;
    if (start >= nag || !ag_alloc_ok(fs, start)) start = (uint32_t)fs->node;
    uint32_t cb;
    for (uint32_t k = 0; k < nag; k++) {
        const uint32_t ag = (start + k) % nag;
        if (!ag_alloc_ok(fs, ag)) continue;
        if (agd_of(fs, ag, &cb)->free == 0) continue;
        const uint32_t goff = (k == 0 && goal && goal / fs->sbc.ag_blocks == ag) ? (uint32_t)(goal % fs->sbc.ag_blocks) : 0;
        if (alloc_in(fs, ag, goff, meta ? 1u : want, pblk, got) == 0) {
            /* 予備が尽きたメタデータ: 待たずに書きのトークンを取る(取れなければ fs_dirty が違反を数える)*/
            if (meta && !fs_tok_try(fs, fs_tok_slot_blk(*pblk), TK_W)) fs->ns.tok_wait_handle++;
            return 0;
        }
    }
    return -VFS_ENOSPC;
}

int fs_alloc(fs_t *fs, uint64_t goal, uint32_t want, uint64_t *pblk, uint32_t *got, int meta)
{
    if (want == 0) want = 1;
    if (fs->multi) return alloc_multi(fs, goal, want, pblk, got, meta);
    const uint32_t nag = fs->sbc.ag_count;
    uint32_t start = goal ? (uint32_t)(goal / fs->sbc.ag_blocks) : 0;
    if (start >= nag) start = 0;
    uint32_t cb;
    /* 1 周目: 自分の AG。2 周目: ほかの AG の持ち主を移して */
    for (int pass = 0; pass < 2; pass++) {
        for (uint32_t k = 0; k < nag; k++) {
            const uint32_t ag = (start + k) % nag;
            fs_agd_t *d = agd_of(fs, ag, &cb);
            if (pass == 0 && d->owner != (uint32_t)fs->self) continue;
            if (d->free == 0) continue;
            const uint32_t goff = (k == 0 && goal) ? (uint32_t)(goal % fs->sbc.ag_blocks) : 0;
            if (alloc_in(fs, ag, goff, want, pblk, got) == 0) {
                if (pass == 1) {
                    /* 群の持ち主を移す(5.3 の柱 3。トークンの呼び出しの位置)*/
                    (void)fs_tok_acquire(fs, TOK_AG, ag, TOK_WRITE, NULL);
                    d = agd_of(fs, ag, &cb);
                    d->owner = (uint32_t)fs->self;
                    fs_dirty(fs, cb);
                }
                return 0;
            }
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
#define FS_DATA_WIN 256u
uint32_t g_fs_data_win = 1u;   /* 0 = 前の形(`fs datawin 0`、陰性対照)*/
#define s_win_rotor (fs->win_rotor)   /* 次に見る窓(ブロック番号。段階 12 でノードごと)*/

static int win_free(fs_t *fs, uint32_t ag, uint32_t off)
{
    const uint8_t *m = bmap_of(fs, ag);
    for (uint32_t k = 0; k < FS_DATA_WIN / 8u; k++)
        if (m[(off >> 3) + k]) return 0;
    const uint64_t b = (uint64_t)ag * fs->sbc.ag_blocks + off;
    if (b + FS_DATA_WIN > fs->nblocks) return 0;
    for (uint32_t k = 0; k < FS_DATA_WIN; k++)
        if (busy_get(b + k)) return 0;
    return 1;
}

int fs_alloc_data(fs_t *fs, uint64_t goal, uint32_t want, uint64_t *pblk, uint32_t *got)
{
    const uint32_t n = fs->sbc.ag_blocks;
    /* goal が無い(ファイルの最初のブロック)ときは前の形(解放したばかりのブロックも使い回す)*/
    if (!g_fs_data_win || n < FS_DATA_WIN || goal == 0) return fs_alloc(fs, goal, want, pblk, got, 0);
    if (goal < fs->nblocks) {
        const uint32_t ag = (uint32_t)(goal / n);
        if (ag < fs->sbc.ag_count && ag_alloc_ok(fs, ag) && usable(fs, bmap_of(fs, ag), ag, (uint32_t)(goal % n)))
            return fs_alloc(fs, goal, want, pblk, got, 0);
    }
    /* 揃った窓を rotor から探す(自分の AG だけ。見つからなければ前の形)*/
    const uint32_t nag = fs->sbc.ag_count;
    const uint32_t per = n / FS_DATA_WIN;
    uint64_t r = s_win_rotor < fs->nblocks ? s_win_rotor : 0;
    uint32_t ag0 = (uint32_t)(r / n), w0 = (uint32_t)((r % n) / FS_DATA_WIN);
    for (uint32_t k = 0; k <= nag; k++) {
        const uint32_t ag = (ag0 + k) % nag;
        uint32_t cb;
        if (!ag_alloc_ok(fs, ag)) { w0 = 0; continue; }
        fs_agd_t *d = agd_of(fs, ag, &cb);
        if (d->free < FS_DATA_WIN) { w0 = 0; continue; }
        for (uint32_t w = (k == 0 ? w0 : 0); w < per; w++) {
            if (!win_free(fs, ag, w * FS_DATA_WIN)) continue;
            const uint64_t b = (uint64_t)ag * n + (uint64_t)w * FS_DATA_WIN;
            s_win_rotor = b + FS_DATA_WIN;
            return fs_alloc(fs, b, want, pblk, got, 0);
        }
        w0 = 0;
    }
    return fs_alloc(fs, goal, want, pblk, got, 0);
}

void fs_free(fs_t *fs, uint64_t pblk, uint32_t len, int meta)
{
    const uint32_t n = fs->sbc.ag_blocks;
    while (len) {
        const uint32_t ag = (uint32_t)(pblk / n);
        const uint32_t off = (uint32_t)(pblk % n);
        uint32_t c = n - off;
        if (c > len) c = len;
        if (fs->multi && !ag_mine(fs, ag)) {
            /* ほかのノードの AG: 自分の解放の記録に書く(確定したら持ち主へ知らせる。段階 12)*/
            if (fs_fi_add(fs, pblk, c, meta, fs_ag_owner(fs, ag)) != 0) {
                fs->ns.tok_violations++;
                osal_log(OSAL_LOG_ERR, "fs%d: 解放の記録が一杯でブロック %llu..+%u を解放できない(使われないまま残る)\n",
                         fs->node, (unsigned long long)pblk, c);
            }
            pblk += c;
            len -= c;
            continue;
        }
        uint8_t *m = bmap_of(fs, ag);
        uint32_t freed = 0;
        for (uint32_t k = 0; k < c;) {
            const uint32_t i = off + k;
            if ((i & 7u) == 0 && k + 8u <= c && m[i >> 3] == 0xFFu) { m[i >> 3] = 0; freed += 8u; k += 8u; continue; }
            if (!bit_get(m, i)) {
                osal_log(OSAL_LOG_ERR, "fs: 空いているブロック %llu を解放しようとした\n", (unsigned long long)(pblk + k));
                FS_SET_RO(fs);
                k++;
                continue;
            }
            bit_clr(m, i);
            freed++;
            k++;
        }
        busy_range(pblk, c, 1);
        fs_dirty(fs, fs->bmap_cb[ag]);
        uint32_t cb;
        fs_agd_t *d = agd_of(fs, ag, &cb);
        d->free += freed;
        fs_dirty(fs, cb);
        ag_free_pub(ag, d);
        if (fs->nbusy < FS_BUSY_MAX) {
            fs->busy[fs->nbusy].blk = pblk;
            fs->busy[fs->nbusy].len = c;
            fs->busy[fs->nbusy].meta = (uint8_t)meta;
            fs->busy[fs->nbusy].unmap = 0;
            /* メタデータ: 1 コアは次の checkpoint まで、複数コアは周回が 2 つ進むまで(全部のノードの checkpoint の後)*/
            fs->busy_txn[fs->nbusy] = meta ? (fs->multi ? fs_node_round() : 0xFFFFFFFFFFFFFFFFull) : fs->tx[fs->run].seq;
            fs->nbusy++;
            if (meta && fs->multi && fs->nbusy > FS_BUSY_MAX / 4u) fs_node_round_want(fs_node_round() + 2u);
        } else {
            osal_log(OSAL_LOG_ERR, "fs: 解放の待ちの表が溢れた(この範囲は checkpoint まで使わない)\n");
        }
        pblk += c;
        len -= c;
    }
}

/* 確定した txn(committed_seq まで)のデータの範囲と、checkpoint が済んだらメタデータの範囲を戻す */
void fs_busy_release(fs_t *fs, uint64_t committed_seq, int ckpt_done)
{
    uint32_t w = 0;
    for (uint32_t i = 0; i < fs->nbusy; i++) {
        const int meta = fs->busy[i].meta;
        /* UNMAP を出した範囲は、その完了まで使わない(完了の順が入れ替わると、UNMAP が使い回した後の書き込みを
         * 追い越して 0 にする)*/
        const int rel = fs->busy[i].unmap ? 0
                      : meta ? (fs->multi ? fs_node_round() >= fs->busy_txn[i] + 2u : ckpt_done)
                      : fs->busy_txn[i] <= committed_seq;
        if (rel) {
            busy_range(fs->busy[i].blk, fs->busy[i].len, 0);
            continue;
        }
        fs->busy[w] = fs->busy[i];
        fs->busy_txn[w] = fs->busy_txn[i];
        w++;
    }
    fs->nbusy = w;
}

/* 確定した txn seq のデータの範囲 [blk, blk+len) に UNMAP を出す: 完了まで待ちに残す */
void fs_busy_mark_unmap(fs_t *fs, uint64_t seq, uint64_t blk, uint32_t len)
{
    for (uint32_t i = 0; i < fs->nbusy; i++) {
        fs_range_t *r = &fs->busy[i];
        if (!r->meta && fs->busy_txn[i] == seq && r->blk >= blk && r->blk + r->len <= blk + len) r->unmap = 1;
    }
}

void fs_busy_unmap_done(fs_t *fs, uint64_t blk, uint32_t len)
{
    uint32_t w = 0;
    for (uint32_t i = 0; i < fs->nbusy; i++) {
        fs_range_t *r = &fs->busy[i];
        if (r->unmap && r->blk >= blk && r->blk + r->len <= blk + len) {
            busy_range(r->blk, r->len, 0);
            continue;
        }
        fs->busy[w] = fs->busy[i];
        fs->busy_txn[w] = fs->busy_txn[i];
        w++;
    }
    fs->nbusy = w;
    fs_wake(fs);
}

/* 段階 12: 新しい inode をノード target へ送られる番号にする(next から先で、fs_route_ino が target になる最初の番号)。
 * 送り先は番号のハッシュの範囲なので、ノードが n なら平均 n 個に 1 個。飛ばした番号は使わない(番号は使い回さない形のまま)。
 * 作ったノードと送られるノードが同じなら、inode の木の葉もそのノードの範囲に入り、作る操作が別のノードの葉を書かない
 * (前は作るたびに別のノードの葉のトークンを確定 → 本来の場所へ書く、の後に受け取り、4 ノードで create が 16k → 760 ops/s)*/
static uint64_t ino_for_node(uint32_t ag, uint64_t next, uint32_t target)
{
    if (target == FS_INO_ANY || fs_node_count() <= 1u) return next;
    for (uint32_t k = 0; k < 256u && next < 0xFFFFFFFFull; k++, next++)
        if (fs_route_ino(((uint64_t)ag << 32) | next) == target) return next;
    return next;   /* 見つからない(起きない見込み): 送り先は違うが正しさは変わらない */
}

/* 次に割り当てる番号(fs_alloc_ino と同じ順で選ぶ。変えない)。0 = 見えた、-1 = 空きが無い */
int fs_peek_ino(fs_t *fs, uint64_t *ino, uint32_t target)
{
    uint32_t cb;
    for (int pass = 0; pass < 2; pass++) {
        if (pass == 1 && fs->multi) break;   /* 複数コア: 自分の AG だけ */
        for (uint32_t ag = 0; ag < fs->sbc.ag_count; ag++) {
            if (fs->multi && !ag_alloc_ok(fs, ag)) continue;
            const fs_agd_t *d = agd_of(fs, ag, &cb);
            if (pass == 0 && !fs->multi && d->owner != (uint32_t)fs->self) continue;
            const uint64_t n = fs->multi ? ino_for_node(ag, d->next_ino, target) : d->next_ino;
            if (n >= 0xFFFFFFFFull) continue;
            *ino = ((uint64_t)ag << 32) | n;
            return 0;
        }
    }
    return -1;
}

int fs_alloc_ino(fs_t *fs, uint64_t *ino, uint32_t target)
{
    if (fs_peek_ino(fs, ino, target) != 0) return -VFS_ENOSPC;
    uint32_t cb;
    fs_agd_t *d = agd_of(fs, (uint32_t)(*ino >> 32), &cb);
    d->next_ino = (*ino & 0xFFFFFFFFull) + 1u;
    fs_dirty(fs, cb);
    return 0;
}

/* ---- 複数コア(段階 12)---- */
/* 予備のために自分の AG の空きを 1 つ予約する(待ちのビットを立てて、ほかの割り当てに取られないように)*/
int fs_alloc_reserve(fs_t *fs, uint64_t *blk)
{
    const uint32_t nag = fs->sbc.ag_count, n = fs->sbc.ag_blocks;
    uint64_t r = fs->pool_rotor;
    for (uint32_t pass = 0; pass < 2; pass++) {
        for (uint32_t ag = 0; ag < nag; ag++) {
            if (!ag_alloc_ok(fs, ag)) continue;
            uint32_t cb;
            if (agd_of(fs, ag, &cb)->free < 64u) continue;
            uint8_t *m = bmap_of(fs, ag);
            const uint32_t from = (pass == 0 && r / n == ag) ? (uint32_t)(r % n) : 0u;
            for (uint32_t i = from; i < n; i++) {
                if ((i & 63u) == 0 && i + 64u <= n && dead64(fs, m, ag, i)) { i += 63u; continue; }
                if ((i & 7u) == 0 && m[i >> 3] == 0xFFu && i + 8u <= n) { i += 7u; continue; }
                if (!usable(fs, m, ag, i)) continue;
                const uint64_t b = (uint64_t)ag * n + i;
                busy_set(b, 1);
                *blk = b;
                fs->pool_rotor = b + 1u;
                return 0;
            }
        }
        r = 0;
    }
    return -1;
}

/* 持ち主のノード o が出したノード src の記録をどこまで当てたか(AG o の記述子に置く)*/
void fs_fi_hw_set(fs_t *fs, uint32_t src, uint64_t seq)
{
    uint32_t cb;
    fs_agd_t *d = agd_of(fs, (uint32_t)fs->node, &cb);
    if (seq > d->fi_hw[src]) d->fi_hw[src] = seq;
    fs_dirty(fs, cb);
}

/* 持ち主でない AG のビットマップと記述子をキャッシュから外す(ノード 0 の mount の後)*/
void fs_alloc_own_only(fs_t *fs)
{
    for (uint32_t ag = 0; ag < fs->sbc.ag_count; ag++) {
        if (ag_mine(fs, ag) || fs->agd_cb[ag] == 0xFFFFFFFFu) continue;
        uint32_t cb;
        (void)agd_of(fs, ag, &cb);
        if (fs->bmap_cb[ag] != 0xFFFFFFFFu) { fs->cbs[fs->bmap_cb[ag]].pinned = 0; fs_cb_forget_clean(fs, fs->sbc.bmap_start + ag); }
        fs->cbs[cb].pinned = 0;
        fs_cb_forget_clean(fs, fs->sbc.agd_start + ag);
        fs->bmap_store[ag] = 0xFFFFFFFFu;
        fs->agd_cb[ag] = 0xFFFFFFFFu;
    }
    /* 持ち主として当てた番号(AG node の記述子)*/
    uint32_t cb;
    const fs_agd_t *d = agd_of(fs, (uint32_t)fs->node, &cb);
    for (uint32_t k = 0; k < FS_NODES_MAX; k++) fs->fi_applied[k] = d->fi_hw[k];
}

/* 引き継ぎ: 前のノードが解放して待たせていた自分の AG のブロック(待ちのビットが立ち、ビットマップは空き)を
 * 周回の待ちとして持ち直す(前の一覧は消えた。メタデータかデータか分からないので、メタデータとして扱う)*/
void fs_alloc_rebuild_busy(fs_t *fs)
{
    const uint32_t nag = fs->sbc.ag_count, n = fs->sbc.ag_blocks;
    const uint64_t r = fs_node_round();
    for (uint32_t ag = 0; ag < nag; ag++) {
        if (!ag_mine(fs, ag)) continue;
        const uint8_t *m = bmap_of(fs, ag);
        for (uint32_t i = 0; i < n;) {
            const uint64_t b = (uint64_t)ag * n + i;
            if (b >= fs->nblocks) break;
            if (!busy_get(b) || bit_get(m, i)) { i++; continue; }
            uint32_t len = 1;
            while (i + len < n && b + len < fs->nblocks && busy_get(b + len) && !bit_get(m, i + len)) len++;
            if (fs->nbusy < FS_BUSY_MAX) {
                fs->busy[fs->nbusy].blk = b;
                fs->busy[fs->nbusy].len = len;
                fs->busy[fs->nbusy].meta = 1;
                fs->busy[fs->nbusy].unmap = 0;
                fs->busy_txn[fs->nbusy] = r;
                fs->nbusy++;
            }
            i += len;
        }
    }
}

/* ---- AG の譲り受け(段階 12)----
 * 1 つのファイルは 1 つのノードが持つので、自分の AG だけでは全体の 1/ノードの数 しか書けない。自分の AG が足りず全体には
 * 空きがあるときは、ほかのノードに AG を 1 つ求めて待つ(求めた操作は次の step でまた見る)。3 秒たっても受けられなければ ENOSPC。
 * 0 = 足りる、1 = 待つ、-1 = 無い */
/* 自分の AG が足りないときの待ち(複数コア)。busy = 解放待ちが空くのを待つ(AG は求めない)。1 = 待つ、-1 = 空き無し。
 * 3 秒で諦めるが、生きている譲り手が譲る途中の間は延ばす(譲り手は AG を確定させてから渡すので、書きが続くと時間がかかる)*/
static int space_wait(fs_t *fs, uint64_t need, int busy)
{
    if (fs_free_blocks_total(fs) < need) { fs_node_ag_dump(fs, "全体でも空きが足りない", need); return -1; }
    const uint64_t now = timer_now();
    if (fs->space_t0 == 0) { fs->space_t0 = now; if (!busy) fs->ns.ag_wants++; }
    else if (fs_node_ag_claimed(fs)) fs->space_t0 = now;
    else if (ticks_to_us(now - fs->space_t0) > 3000000u) {
        fs->space_t0 = 0; fs->ns.ag_enospc++; fs_node_ag_want(fs, 0);
        fs_node_ag_dump(fs, busy ? "3 秒待っても解放待ちが空かない。空き無しで返す" : "3 秒待っても AG を譲り受けられない。空き無しで返す", need);
        return -1;
    }
    if (!busy) fs_node_ag_want(fs, 1);
    return 1;
}

int fs_space(fs_t *fs, uint64_t need)
{
    if (fs_free_blocks(fs) >= need) { fs->space_t0 = 0; return 0; }
    if (!fs->multi) return -1;
    return space_wait(fs, need, 0);
}

/* 数えでは足りるのに割り当てが空き無しだった(複数コア): 解放待ちがあれば空くのを、無ければ AG を待つ */
int fs_space_short(fs_t *fs, uint64_t need)
{
    if (fs->nbusy > 0) {
        fs_busy_release(fs, fs->committed_seq, 0);
        fs_node_round_want(fs_node_round() + 2u);
        fs->st.enospc_waits++;
    }
    return space_wait(fs, need, fs->nbusy > 0);
}

/* 譲る AG を選ぶ: 自分の家の AG(番号 < ノードの数。解放の記録の当てた番号を持つ)でなく、空きの一番多いもの。
 * 譲った後も自分に空きが残る(自分の分の 1/4 以上)ときだけ。-1 = 無い */
int fs_alloc_pick_gift(fs_t *fs)
{
    int best = -1;
    uint32_t bf = 0;
    const uint64_t mine = fs_free_blocks(fs);
    for (uint32_t ag = fs_node_home_ags(); ag < fs->sbc.ag_count; ag++) {
        if (!ag_alloc_ok(fs, ag)) continue;
        const uint32_t f = __atomic_load_n(&g_ag_free[ag], __ATOMIC_RELAXED);
        if (f >= 256u && f > bf) { bf = f; best = (int)ag; }
    }
    if (best < 0 || mine - bf < mine / 4u) return -1;
    return best;
}

/* 譲る: その AG の記述子とビットマップが汚れていない(確定して本来の場所に書けた)ときだけ、中身を写してキャッシュから
 * 外す(以後このノードはその AG を書かない)。0 = 外した、FS_MISS = まだ汚れている(checkpoint を求めた)*/
int fs_alloc_release_ag(fs_t *fs, uint32_t ag, uint8_t *agd_out, uint8_t *bmap_out)
{
    const uint32_t acb = fs->agd_cb[ag], bcb = fs->bmap_store[ag];
    if (acb == 0xFFFFFFFFu || bcb == 0xFFFFFFFFu) return -1;
    const fs_cb_t *a = &fs->cbs[acb], *b = &fs->cbs[bcb];
    if (a->txn || a->in_commit || a->ckpt || a->yhome || b->txn || b->in_commit || b->ckpt || b->yhome) {
        if (!fs->ckpt_state) fs->ckpt_req = 1;
        return FS_MISS;
    }
    kmemcpy(agd_out, a->data, FS_BLOCK);
    kmemcpy(bmap_out, b->data, FS_BLOCK);
    /* 予備に取っておいたその AG のブロックを戻す(待ちのビットで取られないようにしていた)*/
    const uint32_t n = fs->sbc.ag_blocks;
    for (uint32_t i = 0; i < fs->npool;) {
        if (fs->pool[i].blk / n == ag) { busy_set(fs->pool[i].blk, 0); fs->pool[i] = fs->pool[--fs->npool]; continue; }
        i++;
    }
    fs->cbs[acb].pinned = 0;
    fs->cbs[bcb].pinned = 0;
    fs_cb_forget_clean(fs, fs->sbc.agd_start + ag);
    fs_cb_forget_clean(fs, fs->sbc.bmap_start + ag);
    fs->agd_cb[ag] = 0xFFFFFFFFu;
    fs->bmap_store[ag] = 0xFFFFFFFFu;
    return 0;
}

/* 受ける: 譲った側が写した中身(本来の場所と同じ)をキャッシュに入れて持ち続ける。-1 = キャッシュに空きが無い */
int fs_alloc_adopt_ag(fs_t *fs, uint32_t ag, const uint8_t *agd, const uint8_t *bmap)
{
    const int a = fs_bc_install(fs, fs->sbc.agd_start + ag, agd);
    if (a < 0) return -1;
    fs->cbs[a].pinned = 1;
    const int b = fs_bc_install(fs, fs->sbc.bmap_start + ag, bmap);
    if (b < 0) { fs->cbs[a].pinned = 0; return -1; }
    fs->cbs[b].pinned = 1;
    fs->agd_cb[ag] = (uint32_t)a;
    fs->bmap_store[ag] = (uint32_t)b;
    fs->bmap_cb = fs->bmap_store;
    uint32_t cb;
    ag_free_pub(ag, agd_of(fs, ag, &cb));
    return 0;
}
