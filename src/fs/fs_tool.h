#ifndef FS_TOOL_H
#define FS_TOOL_H
/*=================================================================
 * FS の保守の道具: mkfs と fsck(段階 2)と、試験から使う入口。
 *
 * mkfs / fsck は**管理の経路の道具**で、FS を mount していないときに呼ぶ。I/O の完了は job_scheduler_tick() を
 * 回して待つ(同期)。協調ジョブの 1 step 50 us の約束の外(製品で使うときは区切る。PLAN.md 段階 2 の記録)。
 * ===============================================================*/
#include <stdint.h>
#include "blk_api.h"

typedef struct {
    uint32_t ag_blocks;      /* 0 = 容量と拡張の上限から決める。32,512 x 2^k か、2,048 以上 32,512 未満の 64 の倍数 */
    uint32_t jnl_blocks;     /* ジャーナル 1 本のブロック数(0 = 1,024)*/
    uint32_t casefold;       /* 1 = 名前を大小文字を区別せずに引く */
    uint64_t max_blocks;     /* 拡張できる上限(ブロック数。0 = 初めの容量の 128 倍、最大 10 PiB)*/
    uint32_t sets;           /* 組(ジャーナル・ノードの記録・解放の記録)の数。8〜64。0 = 32 GiB 以上は 64、小さければ 8 */
    uint32_t lanes;          /* inode のレーンの数。64〜256。0 = 256 */
} fs_mkfs_opts_t;

/* mkfs を始める。呼んだコアのジョブが step に区切って進め、終わったら cb(arg, 0 か -VFS_EIO)。戻り値 0 = 始めた、
 * -VFS_EBUSY = 別の mkfs が動いている、ほかの負 = 形が作れない(何も書いていない)。mount 中のボリュームに呼ばないこと */
int fs_mkfs_start(const blk_ops_t *ops, blk_vol_t vol, const fs_mkfs_opts_t *o, blk_done_fn cb, void *arg);
/* 同じことを、終わるまで待つ */
int fs_mkfs(const blk_ops_t *ops, blk_vol_t vol, const fs_mkfs_opts_t *o);
typedef struct { uint64_t steps, writes; uint32_t step_max_us, steps_over50, max_inflight; } fs_mkfs_stat_t;
extern fs_mkfs_stat_t g_fs_mkfs_stat;   /* 最後の mkfs */

typedef struct {
    uint32_t errors;
    uint32_t warnings;
    uint32_t inodes, dirs, files, symlinks, orphans;
    uint64_t used_blocks, meta_blocks, data_blocks;
    uint64_t max_blk;          /* 使っている一番大きいブロック番号(AG の先頭を除く)*/
    uint64_t dir_leaves;
    uint64_t ino_leaves;     /* inode の木の葉の数(詰まり具合を見る)*/
    uint64_t crc_errors;     /* 頭(CRC / 自分の番地)の合わないメタデータのブロック */
    uint64_t pi_errors;
    uint32_t sb_clean;       /* SB が clean(unmount / freeze で書いた)*/
    uint32_t jnl_pending;    /* ジャーナルに再生する(確定した)txn が残っている数(0 = 再生が要らない像。段階 7)*/
    uint32_t fi_pending;     /* 解放の記録に残った(持ち主の AG にまだ当てていない)項目の数(段階 12。空きの数の検査から外す)*/
    uint32_t verbose;        /* 1 = 誤りを全部出す(既定は最初の 16 個)*/
} fs_fsck_t;

/* 0 = 誤り無し、1 = 誤りあり、負 = 読めない */
int fs_fsck(const blk_ops_t *ops, blk_vol_t vol, fs_fsck_t *r);

/* 試験から使う(fs_ops.c)*/
int  ufs_mount_ex(blk_vol_t v, ufs_fs_t *out, blk_done_fn cb, void *arg);
int  ufs_unmount_ex(ufs_fs_t id, blk_done_fn cb, void *arg);
void ufs_abandon(ufs_fs_t id);
/* 段階 7: スナップショットを読み出し専用で mount する(再生の要る像は VFS_EROFS)。thaw の完了を待つ版、freeze 中か */
int  ufs_mount_snap(blk_vol_t v, ufs_fs_t parent, const char *name, uint64_t fsid_view, ufs_fs_t *out, blk_done_fn cb, void *arg);
int  ufs_thaw_ex(ufs_fs_t id, blk_done_fn cb, void *arg);
int  ufs_frozen(ufs_fs_t id);
uint64_t ufs_tok_calls(void);
void ufs_fs_stat_clear(ufs_fs_t id);

#endif /* FS_TOOL_H */
