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

int fs_mkfs(const blk_ops_t *ops, blk_vol_t vol, const fs_mkfs_opts_t *o)
{
    blk_vol_info_t vi;
    if (ops->vol_info(vol, &vi) != BLK_OK || vi.read_only) return -VFS_EINVAL;
    const uint64_t nblocks = vi.nblk / FS_BLOCK_LBAS;
    uint32_t agb = o && o->ag_blocks ? o->ag_blocks : FS_AG_MAX_BLOCKS;
    if (agb > FS_AG_MAX_BLOCKS || (agb & (agb - 1u)) || agb < 64u) return -VFS_EINVAL;
    const uint32_t jlen = o && o->jnl_blocks ? o->jnl_blocks : 1024u;
    if (jlen < 2u * (FS_TXN_MAX_BLOCKS + 2u) + 2u) return -VFS_EINVAL;
    const uint32_t ag_count = (uint32_t)((nblocks + agb - 1u) / agb);
    const uint32_t agd_n = (uint32_t)((ag_count + FS_AGD_PER_BLOCK - 1u) / FS_AGD_PER_BLOCK);
    if (ag_count > 4096u || agd_n > 4096u) return -VFS_EINVAL;
    const uint64_t agd_start = 1, bmap_start = 1u + agd_n;
    const uint64_t j0 = bmap_start + ag_count;   /* ジャーナル k は j0 + k * jlen(版 2: FS_NODES_MAX 本)*/
    const uint64_t fi0 = j0 + (uint64_t)FS_NODES_MAX * jlen;
    const uint64_t iroot = fi0 + (uint64_t)FS_NODES_MAX * FS_FI_BLOCKS;
    const uint64_t data_start = iroot + 1u;
    if (data_start + 16u >= nblocks) return -VFS_ENOSPC;

    fs_sb_t sb;
    kmemset(&sb, 0, sizeof(sb));
    sb.version = FS_VERSION;
    sb.flags = FS_SBF_BIGTIME | ((o && o->casefold) ? FS_SBF_CASEFOLD : 0);
    if (osal_random(sb.uuid, sizeof(sb.uuid)) != 0) return -VFS_EIO;
    if (osal_random(&sb.fsid, sizeof(sb.fsid)) != 0) return -VFS_EIO;
    sb.fsid |= 1u;
    sb.nblocks = nblocks;
    sb.ag_count = ag_count;
    sb.ag_blocks = agb;
    sb.agd_start = agd_start;
    sb.agd_n = agd_n;
    sb.state = FS_SB_CLEAN;
    sb.bmap_start = bmap_start;
    for (uint32_t j = 0; j < FS_NODES_MAX; j++) {
        sb.jnl[j].start = j0 + (uint64_t)j * jlen;
        sb.jnl[j].len = jlen;
        sb.jnl[j].ctrl = j;
    }
    sb.fi_start = fi0;
    sb.ino_root = iroot;
    sb.root_ino = 1;
    sb.created_ns = vfs_time_from_unix_ns(osal_wallclock_ns());
    sb.data_start = data_start;
    int rc;
    /* SB(主と写し)*/
    kmemset(s_b, 0, sizeof(s_b));
    kmemcpy(s_b, &sb, sizeof(sb));
    fs_hdr_seal(s_b, FS_MAGIC_SB, 0, 0, 0);
    if ((rc = fs_sync_write(ops, vol, 0, s_b)) != 0) return -VFS_EIO;
    fs_hdr_seal(s_b, FS_MAGIC_SB, nblocks - 1u, 0, 0);
    if ((rc = fs_sync_write(ops, vol, nblocks - 1u, s_b)) != 0) return -VFS_EIO;
    /* ビットマップと AG の記述子 */
    static uint32_t s_free[4096];
    for (uint32_t ag = 0; ag < ag_count; ag++) {
        kmemset(s_b, 0, sizeof(s_b));
        uint8_t *m = s_b + sizeof(fs_hdr_t);
        uint32_t freec = 0;
        for (uint32_t i = 0; i < agb; i++) {
            const uint64_t b = (uint64_t)ag * agb + i;
            const int used = b < data_start || b >= nblocks - 1u;
            if (used) m[i >> 3] |= (uint8_t)(1u << (i & 7u)); else freec++;
        }
        s_free[ag] = freec;
        fs_hdr_seal(s_b, FS_MAGIC_BMAP, bmap_start + ag, 0, 0);
        if (fs_sync_write(ops, vol, bmap_start + ag, s_b) != 0) return -VFS_EIO;
    }
    for (uint32_t k = 0; k < agd_n; k++) {
        kmemset(s_b, 0, sizeof(s_b));
        fs_agd_t *d = (fs_agd_t *)(void *)(s_b + sizeof(fs_hdr_t));
        for (uint32_t i = 0; i < FS_AGD_PER_BLOCK; i++) {
            const uint32_t ag = k * (uint32_t)FS_AGD_PER_BLOCK + i;
            if (ag >= ag_count) break;
            d[i].free = s_free[ag];
            d[i].owner = 0;   /* 版 2: 持ち主のコアは動いている間の表で決める(段階 12)*/
            d[i].bmap_blk = bmap_start + ag;
            d[i].next_ino = ag == 0 ? 2u : 1u;
        }
        fs_hdr_seal(s_b, FS_MAGIC_AGD, agd_start + k, 0, 0);
        if (fs_sync_write(ops, vol, agd_start + k, s_b) != 0) return -VFS_EIO;
    }
    /* 解放の記録(コアごと、段階 12): 空 */
    for (uint32_t k = 0; k < FS_NODES_MAX * FS_FI_BLOCKS; k++) {
        kmemset(s_b, 0, sizeof(s_b));
        fs_fiblk_t *fb = (fs_fiblk_t *)(void *)s_b;
        fb->node = k / FS_FI_BLOCKS;
        for (uint32_t o = 0; o < FS_NODES_MAX; o++) fb->next_seq[o] = 1;
        fs_hdr_seal(s_b, FS_MAGIC_FI, fi0 + k, 0, 0);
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
            fs_hdr_seal(s_b, FS_MAGIC_JSB, js + (uint64_t)s, s == 0 ? 1u : 0u, 0);
            if (fs_sync_write(ops, vol, js + (uint64_t)s, s_b) != 0) return -VFS_EIO;
        }
        kmemset(s_b, 0, sizeof(s_b));
        if (fs_sync_write(ops, vol, js + 2u, s_b) != 0) return -VFS_EIO;
    }
    /* inode の木の根(葉)にルートのディレクトリ 1 つ */
    kmemset(s_b, 0, sizeof(s_b));
    fs_btn_t *n = (fs_btn_t *)(void *)s_b;
    n->level = 0;
    n->nkeys = 1;
    n->vsize = (uint16_t)sizeof(fs_inode_t);
    n->tree = FS_TREE_INODE;
    const fs_key_t k = fs_ikey(1);
    kmemcpy(s_b + FS_BT_HDR, &k, 16);
    fs_inode_t *ri = (fs_inode_t *)(void *)(s_b + FS_BT_HDR + 16u);
    ri->ino = 1;
    ri->gen = 1;
    ri->type = FS_IT_DIR;
    ri->mode = 0755u;
    ri->nlink = 2;
    ri->atime_ns = ri->mtime_ns = ri->ctime_ns = ri->btime_ns = sb.created_ns;
    ri->change = 1;
    ri->parent = 1;
    fs_hdr_seal(s_b, FS_MAGIC_BT_LEAF, iroot, 0, 0);
    if (fs_sync_write(ops, vol, iroot, s_b) != 0) return -VFS_EIO;
    osal_log(OSAL_LOG_INFO, "mkfs: %llu ブロック(4 KiB)、AG %u 個 x %u、ジャーナル %u x %u、データは %llu から、fsid %llx\n",
             (unsigned long long)nblocks, ag_count, agb, jlen, FS_NODES_MAX, (unsigned long long)data_start,
             (unsigned long long)sb.fsid);
    return 0;
}
