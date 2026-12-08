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
static inline int busy_get(uint64_t b) { return (int)((s_busy_bits[b >> 6] >> (b & 63u)) & 1u); }
static inline void busy_set(uint64_t b, int v)
{
    if (v) s_busy_bits[b >> 6] |= 1ull << (b & 63u); else s_busy_bits[b >> 6] &= ~(1ull << (b & 63u));
}

/* mount: ビットマップの cb を覚え、待ちのビットを用意する */
int fs_alloc_mount(fs_t *fs, const uint32_t *bmap_cb, uint32_t n)
{
    if (n > FS_MAX_AGS) return -1;
    for (uint32_t i = 0; i < n; i++) fs->bmap_store[i] = bmap_cb[i];
    fs->bmap_cb = fs->bmap_store;
    fs->nbusy = 0;
    if (fs->rdonly) return 0;   /* 読み出し専用(スナップショット)は割り当てない */
    const uint64_t words = (fs->nblocks + 63u) / 64u;
    if (s_busy_bits == NULL || s_busy_bits_n < words) {
        static uint64_t s_bits_store[(1u << 24) / 64u];   /* 16 M ブロック(64 GiB)まで */
        if (words > (1u << 24) / 64u) return -1;
        s_busy_bits = s_bits_store;
        s_busy_bits_n = words;
    }
    kmemset(s_busy_bits, 0, words * 8u);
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
    for (uint32_t ag = 0; ag < fs->sbc.ag_count; ag++) n += agd_of(fs, ag, &cb)->free;
    return n;
}

uint64_t fs_reserved_blocks(fs_t *fs) { return (fs->nblocks - fs->sbc.data_start) / 20u; }

int fs_busy_room(fs_t *fs) { return (int)(FS_BUSY_MAX - fs->nbusy); }

static inline int usable(fs_t *fs, uint8_t *m, uint32_t ag, uint32_t i)
{
    const uint64_t b = (uint64_t)ag * fs->sbc.ag_blocks + i;
    return b < fs->nblocks && !bit_get(m, i) && !busy_get(b);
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
            if ((i & 7u) == 0 && m[i >> 3] == 0xFFu && i + 8u <= to) { i += 7u; continue; }
            if (!usable(fs, m, ag, i)) continue;
            uint32_t len = 1;
            while (len < want && i + len < n && usable(fs, m, ag, i + len)) len++;
            for (uint32_t k = 0; k < len; k++) bit_set(m, i + k);
            fs_dirty(fs, fs->bmap_cb[ag]);
            d = agd_of(fs, ag, &cb);
            d->free -= len;
            fs_dirty(fs, cb);
            *pblk = (uint64_t)ag * n + i;
            *got = len;
            return 0;
        }
    }
    return -1;
}

int fs_alloc(fs_t *fs, uint64_t goal, uint32_t want, uint64_t *pblk, uint32_t *got, int meta)
{
    (void)meta;
    if (want == 0) want = 1;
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
static uint64_t s_win_rotor;   /* 次に見る窓(ブロック番号)*/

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
        uint32_t cb;
        if (agd_of(fs, ag, &cb)->owner == (uint32_t)fs->self && usable(fs, bmap_of(fs, ag), ag, (uint32_t)(goal % n)))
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
        fs_agd_t *d = agd_of(fs, ag, &cb);
        if (d->owner != (uint32_t)fs->self || d->free < FS_DATA_WIN) { w0 = 0; continue; }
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
        uint8_t *m = bmap_of(fs, ag);
        uint32_t freed = 0;
        for (uint32_t k = 0; k < c; k++) {
            if (!bit_get(m, off + k)) {
                osal_log(OSAL_LOG_ERR, "fs: 空いているブロック %llu を解放しようとした\n", (unsigned long long)(pblk + k));
                fs->ro = 1;
                continue;
            }
            bit_clr(m, off + k);
            busy_set(pblk + k, 1);
            freed++;
        }
        fs_dirty(fs, fs->bmap_cb[ag]);
        uint32_t cb;
        fs_agd_t *d = agd_of(fs, ag, &cb);
        d->free += freed;
        fs_dirty(fs, cb);
        if (fs->nbusy < FS_BUSY_MAX) {
            fs->busy[fs->nbusy].blk = pblk;
            fs->busy[fs->nbusy].len = c;
            fs->busy[fs->nbusy].meta = (uint8_t)meta;
            fs->busy[fs->nbusy].unmap = 0;
            fs->busy_txn[fs->nbusy] = meta ? 0xFFFFFFFFFFFFFFFFull : fs->tx[fs->run].seq;
            fs->nbusy++;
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
        const int rel = fs->busy[i].unmap ? 0 : meta ? ckpt_done : fs->busy_txn[i] <= committed_seq;
        if (rel) {
            for (uint32_t k = 0; k < fs->busy[i].len; k++) busy_set(fs->busy[i].blk + k, 0);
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
            for (uint32_t k = 0; k < r->len; k++) busy_set(r->blk + k, 0);
            continue;
        }
        fs->busy[w] = fs->busy[i];
        fs->busy_txn[w] = fs->busy_txn[i];
        w++;
    }
    fs->nbusy = w;
    fs_wake(fs);
}

int fs_alloc_ino(fs_t *fs, uint64_t *ino)
{
    uint32_t cb;
    for (int pass = 0; pass < 2; pass++) {
        for (uint32_t ag = 0; ag < fs->sbc.ag_count; ag++) {
            fs_agd_t *d = agd_of(fs, ag, &cb);
            if (pass == 0 && d->owner != (uint32_t)fs->self) continue;
            if (d->next_ino >= 0xFFFFFFFFull) continue;
            *ino = ((uint64_t)ag << 32) | d->next_ino;
            d->next_ino++;
            fs_dirty(fs, cb);
            return 0;
        }
    }
    return -VFS_ENOSPC;
}
