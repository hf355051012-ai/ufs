/*=================================================================
 * mkfs(段階 2)。置き方は fs_format.h。
 *
 * 専用のジョブが、1 ブロックずつ組み立てて書きを出す(段階 16.3)。1 step は約 20 us で区切り、書きは MK_SLOTS 個まで並べる。
 * 書く順: 古いスーパーブロック(主と控え)を消す → 中身の全部 → 控え → 主。前の組が全部書き終わってから次へ進むので、途中で落ちた
 * ボリュームは、前の FS のままか、mount できないか、できあがっているかのどれかになる。
 * ===============================================================*/
#include "fs_int.h"
#include "fs_tool.h"

#define SLOT_BYTES (FS_BLOCK_LBAS * KPI_STRIDE)

typedef struct { volatile int done; int status; } sync_t;
static void sync_cb(void *arg, int status) { sync_t *s = (sync_t *)arg; s->status = status; s->done = 1; }

/* 4,096 バイトの blk を、PI を付けて番地 blkno に書く(完了まで待つ)*/
int fs_sync_write(const blk_ops_t *ops, blk_vol_t vol, uint64_t blkno, const void *blk)
{
    static uint8_t s_slot[SLOT_BYTES];
    kpi_copy_in(s_slot, blk, FS_BLOCK_LBAS, blkno * FS_BLOCK_LBAS);
    blk_sge_t sge = { s_slot, SLOT_BYTES };
    blk_sgl_t sgl = { &sge, 1 };
    sync_t s = { 0, 0 };
    int rc;
    while ((rc = ops->write(vol, blkno * FS_BLOCK_LBAS, FS_BLOCK_LBAS, &sgl, BLK_WF_NONE, sync_cb, &s)) == BLK_EBUSY)
        job_scheduler_tick();
    if (rc != BLK_OK) return rc;
    while (!s.done) job_scheduler_tick();
    return s.status;
}

/* 番地 blkno を読んで PI を照合して外す。0 / BLK_E* / 1 = PI が合わない */
int fs_sync_read(const blk_ops_t *ops, blk_vol_t vol, uint64_t blkno, void *blk)
{
    static uint8_t s_slot[SLOT_BYTES];
    blk_sge_t sge = { s_slot, SLOT_BYTES };
    blk_sgl_t sgl = { &sge, 1 };
    sync_t s = { 0, 0 };
    int rc;
    while ((rc = ops->read(vol, blkno * FS_BLOCK_LBAS, FS_BLOCK_LBAS, &sgl, sync_cb, &s)) == BLK_EBUSY)
        job_scheduler_tick();
    if (rc != BLK_OK) return rc;
    while (!s.done) job_scheduler_tick();
    if (s.status != BLK_OK) return s.status;
    uint32_t bad;
    return kpi_copy_out(blk, s_slot, FS_BLOCK_LBAS, blkno * FS_BLOCK_LBAS, &bad) == KPI_OK ? 0 : 1;
}

#define MK_SLOTS 32u
#define MK_STEP_US 20u
enum { MK_CLEAR = 0, MK_AG, MK_NREC, MK_FI, MK_JNL, MK_LANE, MK_IROOT, MK_SB2, MK_SB, MK_DONE };
typedef struct { uint8_t buf[SLOT_BYTES] __attribute__((aligned(64))); blk_sge_t sge; blk_sgl_t sgl; uint64_t blk; volatile int used; } mk_slot_t;
static mk_slot_t s_slot[MK_SLOTS];
static struct {
    const blk_ops_t *ops;
    blk_vol_t   vol;
    fs_sb_t     sb;
    uint64_t    nrec0, fi0, lown0, lroot0, iroot, orph0;
    uint32_t    phase, k;            /* 今の組と、その中の番号 */
    uint32_t    ag, si, j;           /* MK_AG の位置 */
    int         sub, any;
    fs_agd_t    d;
    mk_slot_t  *pend;                /* 組み立てたが、ブロック側が受けなかった(BLK_EBUSY)*/
    volatile uint32_t inflight;
    volatile int err;
    blk_done_fn cb;
    void       *arg;
} s_mk;
static volatile int s_mk_busy;
fs_mkfs_stat_t g_fs_mkfs_stat;
int g_fs_test_mkfs_noclear;          /* 陰性対照: 古い SB を消さずに中身を書き始める */

static uint8_t s_b[FS_BLOCK];

static fs_sument_t s_sum[FS_SUM_PER_BLOCK];
static struct { uint64_t b, n; } s_rg[FS_SETS_MAX + 8u];   /* 固定の領域の並び(最後に控えのスーパーブロック)*/
static uint32_t s_nrg;
static uint64_t s_cur;                       /* 次に置く位置 */

/* n ブロックの続いた場所を取る。0 = 入らない */
static uint64_t place(const fs_sb_t *sb, uint32_t n)
{
    uint64_t at = 0;
    for (;;) {
        const uint64_t ag = s_cur / sb->ag_blocks;
        if (ag >= sb->ag_count) break;
        const uint64_t a0 = ag * sb->ag_blocks, h = a0 + fs_ag_head(sb, (uint32_t)ag), end = a0 + fs_ag_len(sb, (uint32_t)ag);
        if (s_cur < h) s_cur = h;
        if (s_cur <= FS_SB2_BLK && s_cur + n > FS_SB2_BLK) { s_cur = FS_SB2_BLK + 1u; continue; }
        if (s_cur + n > end) { s_cur = a0 + sb->ag_blocks; continue; }
        at = s_cur;
        s_cur += n;
        break;
    }
    s_rg[s_nrg].b = at;
    s_rg[s_nrg++].n = n;
    return at;
}

/* ---- 1 ブロックを s_b に組み立てる。1 = できた(*blk へ書く)、0 = 位置だけ進んだ、-1 = この組は終わり ---- */
static void mk_bits(uint8_t *m, uint32_t from, uint32_t to)
{
    while (from < to) {
        if ((from & 7u) == 0 && to - from >= 8u) { m[from >> 3] = 0xFF; from += 8u; continue; }
        m[from >> 3] |= (uint8_t)(1u << (from & 7u));
        from++;
    }
}
static int mk_ag(uint64_t *blk)
{
    const fs_sb_t *sb = &s_mk.sb;
    const uint32_t ag = s_mk.ag, agb = sb->ag_blocks;
    if (ag >= sb->ag_count) return -1;
    const uint64_t a0 = (uint64_t)ag * agb;
    if (s_mk.sub == 0) {
        kmemset(&s_mk.d, 0, sizeof(s_mk.d));
        s_mk.d.len = fs_ag_len(sb, ag);
        s_mk.d.free = s_mk.d.len - fs_ag_head(sb, ag);
        s_mk.d.flags = (1u << sb->ag_nsum) - 1u;
        s_mk.si = 0;
        /* 固定の領域が掛かる AG だけは要約とビットマップも書く(ほかは「まだ初期化していない」)*/
        s_mk.sub = a0 > s_cur && a0 > FS_SB2_BLK ? 3 : 1;
    }
    if (s_mk.sub == 1) {
        if (s_mk.si >= sb->ag_nsum) s_mk.sub = 3;
        else {
            fs_sum_init(sb, ag, s_mk.si, s_sum);
            s_mk.any = 0;
            s_mk.j = s_mk.si * (uint32_t)FS_SUM_PER_BLOCK;
            s_mk.sub = 2;
            return 0;
        }
    }
    if (s_mk.sub == 2) {
        const uint32_t j = s_mk.j, si = s_mk.si;
        const uint64_t b0 = a0 + (uint64_t)j * FS_BMAP_BITS;
        if (j < sb->ag_nbm && j < (si + 1u) * (uint32_t)FS_SUM_PER_BLOCK && (b0 <= s_cur || b0 <= FS_SB2_BLK)) {
            uint8_t *m = s_b + sizeof(fs_hdr_t);
            const uint64_t hi0 = b0 + (agb < FS_BMAP_BITS ? agb : FS_BMAP_BITS);
            uint32_t used = 0;
            s_mk.j++;
            for (uint32_t i = 0; i < s_nrg; i++) {
                const uint64_t e = s_rg[i].b + s_rg[i].n, lo = s_rg[i].b > b0 ? s_rg[i].b : b0, hi = e < hi0 ? e : hi0;
                if (lo >= hi) continue;
                if (used == 0) { kmemset(s_b, 0, sizeof(s_b)); fs_bm_init(sb, ag, j, m); }
                mk_bits(m, (uint32_t)(lo - b0), (uint32_t)(hi - b0));
                used += (uint32_t)(hi - lo);
            }
            if (used == 0) return 0;
            s_mk.any = 1;
            fs_sument_t *e = &s_sum[j % FS_SUM_PER_BLOCK];
            e->free = (uint16_t)((e->free & FS_SUM_FREE) - used);
            e->lrun = (uint16_t)fs_bm_lrun(m, FS_BMAP_BITS);
            s_mk.d.free -= used;
            *blk = fs_bmap_blk(sb, ag, j);
            fs_hdr_seal(sb->crc_seed, s_b, FS_MAGIC_BMAP, *blk, 0, 0);
            return 1;
        }
        s_mk.si++;
        s_mk.sub = 1;
        if (!s_mk.any) return 0;
        s_mk.d.flags &= ~(1u << si);
        kmemset(s_b, 0, sizeof(s_b));
        kmemcpy(s_b + sizeof(fs_hdr_t), s_sum, sizeof(s_sum));
        *blk = fs_sum_blk(sb, ag, si);
        fs_hdr_seal(sb->crc_seed, s_b, FS_MAGIC_SUM, *blk, 0, 0);
        return 1;
    }
    kmemset(s_b, 0, sizeof(s_b));
    kmemcpy(s_b + sizeof(fs_hdr_t), &s_mk.d, sizeof(s_mk.d));
    *blk = fs_agd_blk(sb, ag);
    fs_hdr_seal(sb->crc_seed, s_b, FS_MAGIC_AGD, *blk, 0, 0);
    s_mk.ag++;
    s_mk.sub = 0;
    return 1;
}

static int mk_build(uint64_t *blk)
{
    const fs_sb_t *sb = &s_mk.sb;
    const uint32_t seed = sb->crc_seed, k = s_mk.k;
    if (s_mk.phase == MK_AG) return mk_ag(blk);
    s_mk.k++;
    kmemset(s_b, 0, sizeof(s_b));
    switch (s_mk.phase) {
    case MK_CLEAR:   /* 古いスーパーブロックを消す */
        if (k >= 2u || g_fs_test_mkfs_noclear) return -1;
        *blk = k ? FS_SB2_BLK : 0u;
        return 1;
    case MK_NREC:    /* ノードの記録: 空 */
        if (k >= sb->nsets) return -1;
        ((fs_nrec_t *)(void *)s_b)->node = k;
        *blk = s_mk.nrec0 + k;
        fs_hdr_seal(seed, s_b, FS_MAGIC_NREC, *blk, 0, 0);
        return 1;
    case MK_FI: {    /* 解放の記録(組ごと): 空 */
        if (k >= sb->nsets * FS_FI_BLOCKS) return -1;
        fs_fiblk_t *fb = (fs_fiblk_t *)(void *)s_b;
        fb->node = k / FS_FI_BLOCKS;
        for (uint32_t o = 0; o < FS_SETS_MAX; o++) fb->next_seq[o] = 1;
        *blk = s_mk.fi0 + k;
        fs_hdr_seal(seed, s_b, FS_MAGIC_FI, *blk, 0, 0);
        return 1;
    }
    case MK_JNL: {   /* ジャーナル(組ごと)のスーパーブロック(2 枠)。ログの頭は 0 にしておく(読み違いを減らす。fsid でも弾く)*/
        if (k >= sb->nsets * 3u) return -1;
        const uint32_t s = k % 3u;
        *blk = sb->jnl[k / 3u].start + s;
        if (s == 2u) return 1;
        fs_jsb_t *jb = (fs_jsb_t *)(void *)s_b;
        jb->fsid = sb->fsid;
        jb->ctrl = k / 3u;
        jb->clean = 1;
        jb->tail_txn = 1;
        fs_hdr_seal(seed, s_b, FS_MAGIC_JSB, *blk, s == 0 ? 1u : 0u, 0);
        return 1;
    }
    case MK_LANE: {  /* レーンの記録と木の根。ルートのディレクトリ(番号 1)はレーン 0 */
        if (k >= sb->nlanes * 3u) return -1;
        const uint32_t l = k / 3u;
        if (k % 3u == 0) {
            fs_lown_t *lo = (fs_lown_t *)(void *)s_b;
            lo->lane = l;
            lo->next_seq = l == 0 ? 2u : 1u;
            *blk = s_mk.lown0 + l;
            fs_hdr_seal(seed, s_b, FS_MAGIC_LOWN, *blk, 0, 0);
        } else if (k % 3u == 1u) {
            fs_lroot_t *lr = (fs_lroot_t *)(void *)s_b;
            lr->lane = l;
            lr->ino_root = l == 0 ? s_mk.iroot : 0u;
            lr->orph_root = s_mk.orph0 + l;
            *blk = s_mk.lroot0 + l;
            fs_hdr_seal(seed, s_b, FS_MAGIC_LROOT, *blk, 0, 0);
        } else {
            ((fs_btn_t *)(void *)s_b)->tree = FS_TREE_ORPH;
            *blk = s_mk.orph0 + l;
            fs_hdr_seal(seed, s_b, FS_MAGIC_BT_LEAF, *blk, 0, 0);
        }
        return 1;
    }
    case MK_IROOT: { /* レーン 0 の inode の木の根(葉)にルートのディレクトリ 1 つ */
        if (k >= 1u) return -1;
        fs_btn_t *n = (fs_btn_t *)(void *)s_b;
        n->level = 0;
        n->nkeys = 1;
        n->vsize = (uint16_t)sizeof(fs_inode_t);
        n->tree = FS_TREE_INODE;
        const fs_key_t key = 1;
        kmemcpy(s_b + FS_BT_HDR, &key, FS_BT_KEY);
        fs_inode_t *ri = (fs_inode_t *)(void *)(s_b + FS_BT_HDR + FS_BT_KEY);
        ri->ino = 1;
        ri->gen = 1;
        ri->type = FS_IT_DIR;
        ri->mode = 0755u;
        ri->nlink = 2;
        ri->atime_ns = ri->mtime_ns = ri->ctime_ns = ri->btime_ns = sb->created_ns;
        ri->change = 1;
        ri->parent = 1;
        *blk = s_mk.iroot;
        fs_hdr_seal(seed, s_b, FS_MAGIC_BT_LEAF, *blk, 0, 0);
        return 1;
    }
    case MK_SB2: case MK_SB:
        if (k >= 1u) return -1;
        *blk = s_mk.phase == MK_SB2 ? FS_SB2_BLK : 0u;
        kmemcpy(s_b, sb, sizeof(*sb));
        fs_hdr_seal(0, s_b, FS_MAGIC_SB, *blk, 0, 0);
        return 1;
    default:
        return -1;
    }
}

static void mk_cb(void *arg, int status)
{
    if (status != BLK_OK) s_mk.err = 1;
    ((mk_slot_t *)arg)->used = 0;
    __atomic_fetch_sub(&s_mk.inflight, 1u, __ATOMIC_RELEASE);
}
/* 0 = 出した(か失敗を記録した)、1 = ブロック側が受けない(次の step で)*/
static int mk_submit(mk_slot_t *s)
{
    __atomic_fetch_add(&s_mk.inflight, 1u, __ATOMIC_RELAXED);
    const int rc = s_mk.ops->write(s_mk.vol, s->blk * FS_BLOCK_LBAS, FS_BLOCK_LBAS, &s->sgl, BLK_WF_NONE, mk_cb, s);
    if (rc == BLK_OK) {
        const uint32_t n = __atomic_load_n(&s_mk.inflight, __ATOMIC_RELAXED);
        g_fs_mkfs_stat.writes++;
        if (n > g_fs_mkfs_stat.max_inflight) g_fs_mkfs_stat.max_inflight = n;
        return 0;
    }
    __atomic_fetch_sub(&s_mk.inflight, 1u, __ATOMIC_RELAXED);
    if (rc == BLK_EBUSY) return 1;
    s->used = 0;
    s_mk.err = 1;
    return 0;
}

static int mk_run(uint64_t t0)
{
    do {
        if (s_mk.err || s_mk.phase == MK_DONE) return __atomic_load_n(&s_mk.inflight, __ATOMIC_ACQUIRE) == 0;
        if (s_mk.pend) {
            if (mk_submit(s_mk.pend)) return 0;
            s_mk.pend = NULL;
            continue;
        }
        mk_slot_t *s = NULL;
        for (uint32_t i = 0; i < MK_SLOTS && s == NULL; i++) if (!s_slot[i].used) s = &s_slot[i];
        if (s == NULL) return 0;
        uint64_t blk = 0;
        const int r = mk_build(&blk);
        if (r < 0) {
            /* 古い SB を消した後・控えの前・主の前は、出した書きが全部終わるのを待つ */
            const int wait = s_mk.phase == MK_CLEAR || s_mk.phase == MK_IROOT || s_mk.phase >= MK_SB2;
            if (wait && __atomic_load_n(&s_mk.inflight, __ATOMIC_ACQUIRE) != 0) return 0;
            if (wait && s_mk.err) continue;
            s_mk.phase++;
            s_mk.k = 0;
            continue;
        }
        if (r == 0) continue;
        s->blk = blk;
        s->used = 1;
        s->sge.addr = s->buf;
        s->sge.len = SLOT_BYTES;
        s->sgl.sge = &s->sge;
        s->sgl.n = 1;
        kpi_copy_in(s->buf, s_b, FS_BLOCK_LBAS, blk * FS_BLOCK_LBAS);
        s_mk.pend = s;
    } while (get_us_from(t0) < MK_STEP_US);
    return 0;
}

static job_result_t mk_step(job_t *self)
{
    (void)self;
    const uint64_t t0 = timer_now();
    const int fin = mk_run(t0);
    const uint32_t us = (uint32_t)get_us_from(t0);
    g_fs_mkfs_stat.steps++;
    if (us > g_fs_mkfs_stat.step_max_us) g_fs_mkfs_stat.step_max_us = us;
    if (us >= 50u) g_fs_mkfs_stat.steps_over50++;
    if (!fin) return JOB_WAITING;
    const fs_sb_t *sb = &s_mk.sb;
    const int rc = s_mk.err ? -VFS_EIO : 0;
    if (rc) osal_log(OSAL_LOG_ERR, "mkfs: ボリューム %u に書けない\n", s_mk.vol);
    else osal_log(OSAL_LOG_INFO, "mkfs: %llu ブロック(4 KiB)、AG %u 個 x %u、ジャーナル %u x %u、レーン %u、固定 %llu、上限 %llu ブロック、fsid %llx\n",
                  (unsigned long long)sb->nblocks, sb->ag_count, sb->ag_blocks, sb->jnl[0].len, sb->nsets, sb->nlanes, (unsigned long long)sb->fixed_blocks,
                  (unsigned long long)sb->max_blocks, (unsigned long long)sb->fsid);
    const blk_done_fn cb = s_mk.cb;
    void *arg = s_mk.arg;
    __atomic_store_n(&s_mk_busy, 0, __ATOMIC_RELEASE);
    cb(arg, rc);
    return JOB_DONE;
}

/* 形を決めて s_mk.sb と固定の領域の位置を埋める。0 か -VFS_E* */
static int mk_plan(const blk_ops_t *ops, blk_vol_t vol, const fs_mkfs_opts_t *o)
{
    blk_vol_info_t vi;
    if (ops->vol_info(vol, &vi) != BLK_OK || vi.read_only) return -VFS_EINVAL;
    const uint64_t nblocks = vi.nblk / FS_BLOCK_LBAS;
    const uint32_t jlen = o && o->jnl_blocks ? o->jnl_blocks : 1024u;
    if (jlen < 2u * (FS_TXN_MAX_BLOCKS + 2u) + 2u || jlen > 8192u) return -VFS_EINVAL;
    if (nblocks <= FS_SB2_BLK) return -VFS_ENOSPC;
    const uint32_t nsets = o && o->sets ? o->sets : nblocks >= FS_SETS_BIG_BLOCKS ? FS_SETS_MAX : FS_SETS_MIN, nlanes = o && o->lanes ? o->lanes : FS_LANES_DEF;
    if (nsets < FS_SETS_MIN || nsets > FS_SETS_MAX || nlanes < FS_LANES_MIN || nlanes > FS_LANES_MAX) return -VFS_EINVAL;
    /* AG の大きさ(PLAN.md 3.6 の (2))*/
    uint64_t maxb = o && o->max_blocks ? o->max_blocks : nblocks * 128u;
    const uint64_t tenp = 10ull << 38;   /* 10 PiB */
    if (!(o && o->max_blocks) && maxb > tenp) maxb = nblocks > tenp ? nblocks : tenp;
    uint32_t agb = o ? o->ag_blocks : 0u;
    if (agb == 0u && nblocks < (1ull << 20)) {   /* 4 GiB 未満: ビットマップ 1 枚より小さい AG */
        agb = 16384u;
        while (agb > FS_AG_MIN_BLOCKS && nblocks / agb < 16u) agb /= 2u;
        maxb = (uint64_t)agb * FS_MAX_AGS;
    } else if (agb == 0u) {
        uint64_t a = FS_BMAP_BITS;
        while ((maxb + a - 1u) / a > FS_MAX_AGS) a *= 2u;
        if (a > (1ull << 31) || nblocks / a < 16u) return -VFS_EINVAL;   /* 上限が大きすぎる: AG が少なくてノードで分けられない */
        agb = (uint32_t)a;
        maxb = a * FS_MAX_AGS;   /* 実際に広げられる上限(拡張は AG の数で断る)*/
    } else {
        const uint32_t k = agb / FS_BMAP_BITS;
        if (agb < FS_BMAP_BITS ? agb < FS_AG_MIN_BLOCKS || (agb & 63u) : agb % FS_BMAP_BITS || (k & (k - 1u))) return -VFS_EINVAL;
        maxb = (uint64_t)agb * FS_MAX_AGS;
    }
    if (maxb < nblocks) return -VFS_EINVAL;
    const uint32_t nbm = (agb + FS_BMAP_BITS - 1u) / FS_BMAP_BITS, nsum = (nbm + (uint32_t)FS_SUM_PER_BLOCK - 1u) / (uint32_t)FS_SUM_PER_BLOCK;
    const uint32_t head = 1u + nsum + nbm;
    const uint64_t agc = fs_ag_calc(nblocks, agb, head);
    if (agc == 0 || agc > FS_MAX_AGS) return -VFS_EINVAL;
    const uint32_t ag_count = (uint32_t)agc;

    fs_sb_t sb;
    kmemset(&sb, 0, sizeof(sb));
    sb.version = FS_VERSION;
    sb.draft = FS_DRAFT;
    if (o && o->casefold) { sb.feat_incompat |= FS_INCOMPAT_CASEFOLD; sb.casefold_ver = FS_CASEFOLD_VER; }
    if (osal_random(&sb.crc_seed, sizeof(sb.crc_seed)) != 0) return -VFS_EIO;
    if (sb.crc_seed == 0) sb.crc_seed = 1;   /* 0 は「混ぜない」(スーパーブロック)と同じになる */
    if (g_fs_test_noseed) sb.crc_seed = 0;   /* 陰性対照 */
    if (osal_random(sb.uuid, sizeof(sb.uuid)) != 0) return -VFS_EIO;
    if (osal_random(sb.fh_key, sizeof(sb.fh_key)) != 0) return -VFS_EIO;
    if (osal_random(&sb.fsid, sizeof(sb.fsid)) != 0) return -VFS_EIO;
    sb.fsid |= 1u;
    sb.nblocks = nblocks;
    sb.cap_blocks = nblocks;
    sb.ag_count = ag_count;
    sb.ag_blocks = agb;
    sb.ag_nbm = nbm;
    sb.ag_nsum = nsum;
    sb.max_blocks = maxb;
    sb.nsets = nsets;
    sb.nlanes = nlanes;
    sb.state = FS_SB_CLEAN;
    /* 固定の領域: AG の先頭と控えのスーパーブロックを避けて、前から置く */
    s_nrg = 0;
    s_cur = 0;
    const uint64_t nrec0 = place(&sb, nsets), fi0 = place(&sb, nsets * FS_FI_BLOCKS);
    const uint64_t lown0 = place(&sb, nlanes), lroot0 = place(&sb, nlanes);   /* レーン(版 4)*/
    const uint64_t iroot = place(&sb, 1);         /* レーン 0 の木の根(ルートのディレクトリ)*/
    const uint64_t orph0 = place(&sb, nlanes);  /* 消しかけの木の根の葉(レーンごとに 1 枚)*/
    uint64_t fixed = 0;
    for (uint32_t j = 0; j < nsets; j++) sb.jnl[j].start = place(&sb, jlen);
    for (uint32_t i = 0; i < s_nrg; i++) {
        if (s_rg[i].b == 0) return -VFS_ENOSPC;   /* 入らない */
        fixed += s_rg[i].n;
    }
    const uint64_t covered = fs_ag_len(&sb, ag_count - 1u) + (uint64_t)(ag_count - 1u) * agb;
    const int sb2 = FS_SB2_BLK % agb < fs_ag_head(&sb, FS_SB2_BLK / agb);
    if (sb2) return -VFS_EINVAL;   /* 控えが AG の先頭に重なる大きさ */
    s_rg[s_nrg].b = FS_SB2_BLK;
    s_rg[s_nrg++].n = 1;
    sb.fixed_blocks = fixed + 1u + 1u + (uint64_t)head * ag_count + (nblocks - covered);
    if (sb.fixed_blocks + 16u >= nblocks) return -VFS_ENOSPC;
    sb.nrec_start = nrec0;
    for (uint32_t j = 0; j < nsets; j++) {
        sb.jnl[j].len = jlen;
        sb.jnl[j].ctrl = j;
    }
    sb.fi_start = fi0;
    sb.lown_start = lown0;
    sb.lroot_start = lroot0;
    sb.root_ino = 1;
    sb.created_ns = vfs_time_from_unix_ns(osal_wallclock_ns());
    s_mk.sb = sb;
    s_mk.nrec0 = nrec0;
    s_mk.fi0 = fi0;
    s_mk.lown0 = lown0;
    s_mk.lroot0 = lroot0;
    s_mk.iroot = iroot;
    s_mk.orph0 = orph0;
    return 0;
}

int fs_mkfs_start(const blk_ops_t *ops, blk_vol_t vol, const fs_mkfs_opts_t *o, blk_done_fn cb, void *arg)
{
    if (cb == NULL) return -VFS_EINVAL;
    if (__atomic_exchange_n(&s_mk_busy, 1, __ATOMIC_ACQUIRE)) return -VFS_EBUSY;
    kmemset(&s_mk, 0, sizeof(s_mk));
    kmemset(&g_fs_mkfs_stat, 0, sizeof(g_fs_mkfs_stat));
    for (uint32_t i = 0; i < MK_SLOTS; i++) s_slot[i].used = 0;
    int rc = mk_plan(ops, vol, o);
    if (rc == 0) {
        s_mk.ops = ops;
        s_mk.vol = vol;
        s_mk.cb = cb;
        s_mk.arg = arg;
        job_t *j = job_spawn(mk_step, &s_mk, "fs-mkfs");
        if (j == NULL) rc = -VFS_ENOSPC;
        else { job_pin_to_core(j, smp_core_index()); return 0; }
    }
    __atomic_store_n(&s_mk_busy, 0, __ATOMIC_RELEASE);
    return rc;
}

/* 終わるまで待つ形(試験・起動のとき)*/
int fs_mkfs(const blk_ops_t *ops, blk_vol_t vol, const fs_mkfs_opts_t *o)
{
    sync_t s = { 0, 0 };
    const int rc = fs_mkfs_start(ops, vol, o, sync_cb, &s);
    if (rc != 0) return rc;
    while (!s.done) job_scheduler_tick();
    return s.status;
}
