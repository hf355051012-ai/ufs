/*=================================================================
 * mkfs(段階 2)。置き方は fs_format.h。管理の経路の道具(fs_tool.h)。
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

static uint8_t s_b[FS_BLOCK];

static fs_sument_t s_sum[FS_SUM_PER_BLOCK];
static struct { uint64_t b, n; } s_rg[20];   /* 固定の領域の並び(最後に控えのスーパーブロック)*/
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

int fs_mkfs(const blk_ops_t *ops, blk_vol_t vol, const fs_mkfs_opts_t *o)
{
    blk_vol_info_t vi;
    if (ops->vol_info(vol, &vi) != BLK_OK || vi.read_only) return -VFS_EINVAL;
    const uint64_t nblocks = vi.nblk / FS_BLOCK_LBAS;
    const uint32_t jlen = o && o->jnl_blocks ? o->jnl_blocks : 1024u;
    if (jlen < 2u * (FS_TXN_MAX_BLOCKS + 2u) + 2u || jlen > 8192u) return -VFS_EINVAL;
    if (nblocks <= FS_SB2_BLK) return -VFS_ENOSPC;
    /* AG の大きさ(PLAN.md 3.6 の (2))*/
    uint64_t maxb = o && o->max_blocks ? o->max_blocks : nblocks * 1024u;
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
    } else {
        const uint32_t k = agb / FS_BMAP_BITS;
        if (agb < FS_BMAP_BITS ? agb < FS_AG_MIN_BLOCKS || (agb & 63u) : agb % FS_BMAP_BITS || (k & (k - 1u))) return -VFS_EINVAL;
        maxb = (uint64_t)agb * FS_MAX_AGS;
    }
    if (maxb < nblocks) return -VFS_EINVAL;
    const uint32_t nbm = (agb + FS_BMAP_BITS - 1u) / FS_BMAP_BITS, nsum = (nbm + (uint32_t)FS_SUM_PER_BLOCK - 1u) / (uint32_t)FS_SUM_PER_BLOCK;
    const uint32_t head = 1u + nsum + nbm;
    uint64_t agc = nblocks / agb;
    if (nblocks % agb >= 2u * head) agc++;   /* 残りが先頭の 2 倍に満たなければ AG を作らない */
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
    if (osal_random(&sb.fsid, sizeof(sb.fsid)) != 0) return -VFS_EIO;
    sb.fsid |= 1u;
    sb.nblocks = nblocks;
    sb.ag_count = ag_count;
    sb.ag_blocks = agb;
    sb.ag_nbm = nbm;
    sb.ag_nsum = nsum;
    sb.max_blocks = maxb;
    sb.state = FS_SB_CLEAN;
    /* 固定の領域: AG の先頭と控えのスーパーブロックを避けて、前から置く */
    s_nrg = 0;
    s_cur = 0;
    const uint64_t nrec0 = place(&sb, FS_NODES_MAX), fi0 = place(&sb, FS_NODES_MAX * FS_FI_BLOCKS);
    const uint64_t lown0 = place(&sb, FS_LANES), lroot0 = place(&sb, FS_LANES);   /* レーン(版 4)*/
    const uint64_t iroot = place(&sb, 1);         /* レーン 0 の木の根(ルートのディレクトリ)*/
    const uint64_t orph0 = place(&sb, FS_LANES);  /* 消しかけの木の根の葉(レーンごとに 1 枚)*/
    uint64_t fixed = 0;
    for (uint32_t j = 0; j < FS_NODES_MAX; j++) sb.jnl[j].start = place(&sb, jlen);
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
    for (uint32_t j = 0; j < FS_NODES_MAX; j++) {
        sb.jnl[j].len = jlen;
        sb.jnl[j].ctrl = j;
    }
    sb.fi_start = fi0;
    sb.lown_start = lown0;
    sb.lroot_start = lroot0;
    sb.root_ino = 1;
    sb.created_ns = vfs_time_from_unix_ns(osal_wallclock_ns());
    int rc;
    /* SB(主と控え)*/
    kmemset(s_b, 0, sizeof(s_b));
    kmemcpy(s_b, &sb, sizeof(sb));
    fs_hdr_seal(0, s_b, FS_MAGIC_SB, 0, 0, 0);
    if ((rc = fs_sync_write(ops, vol, 0, s_b)) != 0) return -VFS_EIO;
    fs_hdr_seal(0, s_b, FS_MAGIC_SB, (uint64_t)FS_SB2_BLK, 0, 0);
    if ((rc = fs_sync_write(ops, vol, (uint64_t)FS_SB2_BLK, s_b)) != 0) return -VFS_EIO;
    /* AG の記述子。固定の領域が掛かる AG だけは要約とビットマップも書く(ほかは「まだ初期化していない」)*/
    for (uint32_t ag = 0; ag < ag_count; ag++) {
        const uint64_t a0 = (uint64_t)ag * agb;
        fs_agd_t d;
        kmemset(&d, 0, sizeof(d));
        d.len = fs_ag_len(&sb, ag);
        d.free = d.len - fs_ag_head(&sb, ag);
        d.flags = (1u << nsum) - 1u;
        for (uint32_t si = 0; si < nsum; si++) {
            fs_sum_init(&sb, ag, si, s_sum);
            int any = 0;
            for (uint32_t j = si * (uint32_t)FS_SUM_PER_BLOCK; j < nbm && j < (si + 1u) * (uint32_t)FS_SUM_PER_BLOCK; j++) {
                const uint64_t b0 = a0 + (uint64_t)j * FS_BMAP_BITS;
                if (b0 > s_cur && b0 > FS_SB2_BLK) break;   /* 固定の領域は前の方だけ */
                uint8_t *m = s_b + sizeof(fs_hdr_t);
                uint32_t used = 0;
                for (uint32_t i = 0; i < s_nrg; i++) {
                    const uint64_t lo = s_rg[i].b > b0 ? s_rg[i].b : b0, e = s_rg[i].b + s_rg[i].n;
                    const uint64_t hi0 = b0 + (agb < FS_BMAP_BITS ? agb : FS_BMAP_BITS), hi = e < hi0 ? e : hi0;
                    if (lo >= hi) continue;
                    if (used == 0) { kmemset(s_b, 0, sizeof(s_b)); fs_bm_init(&sb, ag, j, m); }
                    for (uint64_t x = lo; x < hi; x++) m[(x - b0) >> 3] |= (uint8_t)(1u << ((x - b0) & 7u));
                    used += (uint32_t)(hi - lo);
                }
                if (used == 0) continue;
                any = 1;
                fs_sument_t *e = &s_sum[j % FS_SUM_PER_BLOCK];
                e->free = (uint16_t)((e->free & FS_SUM_FREE) - used);
                e->lrun = (uint16_t)fs_bm_lrun(m, FS_BMAP_BITS);
                d.free -= used;
                const uint64_t bb = fs_bmap_blk(&sb, ag, j);
                fs_hdr_seal(sb.crc_seed, s_b, FS_MAGIC_BMAP, bb, 0, 0);
                if (fs_sync_write(ops, vol, bb, s_b) != 0) return -VFS_EIO;
            }
            if (!any) continue;
            d.flags &= ~(1u << si);
            kmemset(s_b, 0, sizeof(s_b));
            kmemcpy(s_b + sizeof(fs_hdr_t), s_sum, sizeof(s_sum));
            fs_hdr_seal(sb.crc_seed, s_b, FS_MAGIC_SUM, fs_sum_blk(&sb, ag, si), 0, 0);
            if (fs_sync_write(ops, vol, fs_sum_blk(&sb, ag, si), s_b) != 0) return -VFS_EIO;
        }
        kmemset(s_b, 0, sizeof(s_b));
        kmemcpy(s_b + sizeof(fs_hdr_t), &d, sizeof(d));
        fs_hdr_seal(sb.crc_seed, s_b, FS_MAGIC_AGD, fs_agd_blk(&sb, ag), 0, 0);
        if (fs_sync_write(ops, vol, fs_agd_blk(&sb, ag), s_b) != 0) return -VFS_EIO;
    }
    /* ノードの記録: 空 */
    for (uint32_t k = 0; k < FS_NODES_MAX; k++) {
        kmemset(s_b, 0, sizeof(s_b));
        ((fs_nrec_t *)(void *)s_b)->node = k;
        fs_hdr_seal(sb.crc_seed, s_b, FS_MAGIC_NREC, nrec0 + k, 0, 0);
        if (fs_sync_write(ops, vol, nrec0 + k, s_b) != 0) return -VFS_EIO;
    }
    /* 解放の記録(コアごと、段階 12): 空 */
    for (uint32_t k = 0; k < FS_NODES_MAX * FS_FI_BLOCKS; k++) {
        kmemset(s_b, 0, sizeof(s_b));
        fs_fiblk_t *fb = (fs_fiblk_t *)(void *)s_b;
        fb->node = k / FS_FI_BLOCKS;
        for (uint32_t o = 0; o < FS_NODES_MAX; o++) fb->next_seq[o] = 1;
        fs_hdr_seal(sb.crc_seed, s_b, FS_MAGIC_FI, fi0 + k, 0, 0);
        if (fs_sync_write(ops, vol, fi0 + k, s_b) != 0) return -VFS_EIO;
    }
    /* ジャーナル(コアごと)のスーパーブロック(2 枠)。ログの頭は 0 にしておく(読み違いを減らす。fsid でも弾く)*/
    for (uint32_t j = 0; j < FS_NODES_MAX; j++) {
        const uint64_t js = sb.jnl[j].start;
        for (int s = 0; s < 2; s++) {
            kmemset(s_b, 0, sizeof(s_b));
            fs_jsb_t *jb = (fs_jsb_t *)(void *)s_b;
            jb->fsid = sb.fsid;
            jb->ctrl = (uint32_t)j;
            jb->clean = 1;
            jb->tail_txn = 1;
            fs_hdr_seal(sb.crc_seed, s_b, FS_MAGIC_JSB, js + (uint64_t)s, s == 0 ? 1u : 0u, 0);
            if (fs_sync_write(ops, vol, js + (uint64_t)s, s_b) != 0) return -VFS_EIO;
        }
        kmemset(s_b, 0, sizeof(s_b));
        if (fs_sync_write(ops, vol, js + 2u, s_b) != 0) return -VFS_EIO;
    }
    /* レーンの記録と木の根。ルートのディレクトリ(番号 1)はレーン 0 */
    for (uint32_t l = 0; l < FS_LANES; l++) {
        kmemset(s_b, 0, sizeof(s_b));
        fs_lown_t *lo = (fs_lown_t *)(void *)s_b;
        lo->lane = l;
        lo->next_seq = l == 0 ? 2u : 1u;
        fs_hdr_seal(sb.crc_seed, s_b, FS_MAGIC_LOWN, lown0 + l, 0, 0);
        if (fs_sync_write(ops, vol, lown0 + l, s_b) != 0) return -VFS_EIO;
        kmemset(s_b, 0, sizeof(s_b));
        fs_lroot_t *lr = (fs_lroot_t *)(void *)s_b;
        lr->lane = l;
        lr->ino_root = l == 0 ? iroot : 0u;
        lr->orph_root = orph0 + l;
        fs_hdr_seal(sb.crc_seed, s_b, FS_MAGIC_LROOT, lroot0 + l, 0, 0);
        if (fs_sync_write(ops, vol, lroot0 + l, s_b) != 0) return -VFS_EIO;
        kmemset(s_b, 0, sizeof(s_b));
        ((fs_btn_t *)(void *)s_b)->tree = FS_TREE_ORPH;
        fs_hdr_seal(sb.crc_seed, s_b, FS_MAGIC_BT_LEAF, orph0 + l, 0, 0);
        if (fs_sync_write(ops, vol, orph0 + l, s_b) != 0) return -VFS_EIO;
    }
    /* レーン 0 の inode の木の根(葉)にルートのディレクトリ 1 つ */
    kmemset(s_b, 0, sizeof(s_b));
    fs_btn_t *n = (fs_btn_t *)(void *)s_b;
    n->level = 0;
    n->nkeys = 1;
    n->vsize = (uint16_t)sizeof(fs_inode_t);
    n->tree = FS_TREE_INODE;
    const fs_key_t k = 1;
    kmemcpy(s_b + FS_BT_HDR, &k, FS_BT_KEY);
    fs_inode_t *ri = (fs_inode_t *)(void *)(s_b + FS_BT_HDR + FS_BT_KEY);
    ri->ino = 1;
    ri->gen = 1;
    ri->type = FS_IT_DIR;
    ri->mode = 0755u;
    ri->nlink = 2;
    ri->atime_ns = ri->mtime_ns = ri->ctime_ns = ri->btime_ns = sb.created_ns;
    ri->change = 1;
    ri->parent = 1;
    fs_hdr_seal(sb.crc_seed, s_b, FS_MAGIC_BT_LEAF, iroot, 0, 0);
    if (fs_sync_write(ops, vol, iroot, s_b) != 0) return -VFS_EIO;
    osal_log(OSAL_LOG_INFO, "mkfs: %llu ブロック(4 KiB)、AG %u 個 x %u、ジャーナル %u x %u、固定 %llu、上限 %llu ブロック、fsid %llx\n",
             (unsigned long long)nblocks, ag_count, agb, jlen, FS_NODES_MAX, (unsigned long long)sb.fixed_blocks, (unsigned long long)maxb,
             (unsigned long long)sb.fsid);
    return 0;
}
