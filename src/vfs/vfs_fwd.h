#ifndef VFS_FWD_H
#define VFS_FWD_H
/*=================================================================
 * 所有者への転送(段階 13.3、PLAN.md 5.3 の 6a / 7.2)。
 *
 * FS ごとに所有者のコントローラが 1 台あり、所有者でない側はその FS を mount しない。プロトコルの層は、所有者でない FS を
 * 番号 VFS_FWD_FS0 + k で持ち(vfs_fwd_open で根を相方から受け取る)、vfs_submit に渡せば、ここが FWD_OP にして相方へ送り、
 * FWD_REPLY で結果を返す(op->done は送り手のコアで呼ぶ)。客の XID / メッセージ ID は相方へ渡さない(プロトコルの層が覚える)。
 *
 * メッセージはブロック側の ic_send(失われない・順に届く。BLK_EBUSY なら後で出し直す)。1 つは VFS_FWD_MSG バイトまでで、
 * READ / WRITE などのデータは同じ操作の続きのメッセージに分けて運ぶ。データの置き場は、受ける側(所有者)が持つ領域を
 * **頼む側が割り当てて**番号を渡す(所有者は領域の空きを数えなくてよく、受けられないことが起きない)。
 *
 * ディレクトリが変わった知らせ(vfs_set_dir_hook の口)は、所有者が自分の口へ渡すのと一緒に相方へも送る
 * (相方の客の delegation の呼び戻し)。変えた操作の origin は相方の客の番号なので、相方から来た操作は
 * VFS_ORIGIN_REMOTE を付けて区別し、所有者の口には「分からない」(0)として、相方へは元の番号で返す。
 *
 * 試験の形 loop: 相方の代わりに自分へ折り返す(1 つの ufs の中で、FS 0 を所有者、VFS_FWD_FS0 を所有者でない側として使う)。
 *
 * 全部を送り手のコア(プロトコルのコア)で呼ぶこと。freestanding(blk_api.h・job・klib だけ)。
 * ===============================================================*/
#include <stdint.h>
#include "blk_api.h"
#include "vfs.h"

#define VFS_FWD_FS0       1024u        /* 所有者でない FS の番号の始まり。自分の FS の番号(FS_MAX_MOUNTS まで。本体 256 個とスナップショット)より上(段階 17.1c。前は 64)*/
#define VFS_FWD_NFS       8u
#define VFS_FWD_MSG       65536u       /* メッセージ 1 つの大きさの上限(ic_send の受け口の枠)*/
#define VFS_ORIGIN_REMOTE 0x40000000u  /* 相方の客が変えた(origin の印)*/

/* 起動時に 1 回(ブロック側の表)。loop = 1 なら相方の代わりに自分へ折り返す。job を作る(core に固定)*/
int  vfs_fwd_attach(const blk_ops_t *ops, int loop, unsigned core);
int  vfs_fwd_on(void);
/* 所有者でない FS fs(VFS_FWD_FS0 + k)を、相方の FS owner_fs として使う。根を相方に聞き、受けたら cb(arg, 0)、
 * 断られたら cb(arg, 負)。cb はジョブの中で呼ぶ */
int  vfs_fwd_open(vfs_fs_t fs, uint32_t owner_fs, blk_done_fn cb, void *arg);
int  vfs_fwd_remote(vfs_fs_t fs);       /* 所有者でない FS か(vfs_submit などの入口が見る)*/
int  vfs_fwd_submit(vfs_fs_t fs, vfs_op_t *op);
int  vfs_fwd_root(vfs_fs_t fs, vfs_fh_t *fh);
int  vfs_fwd_fh_key(vfs_fs_t fs, uint8_t key[16]);
int  vfs_fwd_fsid_ok(vfs_fs_t fs, uint64_t fsid);

/* FS が呼ぶ: 自分の口へ渡す origin(相方から来た操作は 0)。skip = 1 なら自分の口へは渡さない(loop の形で、同じ客に二度渡さない)*/
uint32_t vfs_fwd_origin_local(uint32_t origin, int *skip);
/* FS が呼ぶ: ディレクトリが変わった(相方へも知らせる)。hooking = 相方へ知らせる要があるか */
void vfs_fwd_dir_changed(uint64_t fsid, uint64_t ino, uint32_t origin);
int  vfs_fwd_hooking(void);

/* 範囲ロック(段階 13.3、vfs_lock.c から)*/
int  vfs_fwd_fsid_fs(uint64_t fsid);   /* fsid が所有者でない FS のものなら、その FS の番号。でなければ負 */
void vfs_fwd_lock_unlock_send(uint64_t fsid, uint64_t ino, uint64_t owner, uint64_t start, uint64_t end);
void vfs_fwd_lock_changed(uint64_t fsid, uint64_t ino);   /* 自分が所有者のファイルのロックが外れた / 弱まった */
/* 答えを待たない操作を、fsid の所有者へ送る(所有者でない FS のものでなければ何もしない)。post_all は所有者でない FS の全部へ
 * (fh は根)。範囲ロックの外し・共有の予約(vfs_share.c)が使う */
void vfs_fwd_post(uint64_t fsid, uint64_t ino, int type, uint64_t owner, uint32_t lk_type, uint64_t off, uint64_t len);
void vfs_fwd_post_all(int type, uint64_t owner, uint32_t lk_type);
/* 相方の客の delegation の呼び戻しを相方へ頼む(所有者の客の access の open と衝突した)*/
void vfs_fwd_recall_send(uint64_t fsid, uint64_t ino, uint32_t access);

void vfs_fwd_recv(const void *msg, uint32_t len);   /* ufs_ic_recv から */
void vfs_fwd_event(uint32_t type, uint64_t arg);    /* ufs_event から(ブロック側の模擬のコアから呼ばれる。印を立てるだけ)*/
/* 段階 13.4 の引き継ぎ。相方の死(PEER_DOWN)を転送のジョブが拾うと、送るのをやめ(以後の送りは捨てる)、所有者として持っていた相方の客の
 * ロック・共有の予約・delegation を外し、所有者でない FS の印を vfs_fwd_takeover_wanted に立てる。主ループ(ジョブの外。mount はジョブを回して
 * 待つので)はその FS のボリュームを mount してから vfs_fwd_takeover(fs, local) を呼ぶ。以後 fs は local へ写し替える(vfs_fwd_local)。
 * 転送中の操作と枠を待っていた操作は local へ出し直す(範囲ロックは自分の表で、共有の予約の頼みは VFS_EBUSY で返してやり直させる)*/
uint32_t vfs_fwd_takeover_wanted(void);            /* mount を待つ所有者でない FS の印(ビット k = VFS_FWD_FS0 + k)*/
int      vfs_fwd_takeover(vfs_fs_t fs, vfs_fs_t local);
vfs_fs_t vfs_fwd_local(vfs_fs_t fs);              /* 引き継いだ FS なら写し替えた先、でなければ fs のまま */
int      vfs_fwd_peer_dead(void);
/* 段階 13.4 の復帰: 相方との小さな知らせ(種類と引数。プラットフォームの層が決める)。fn は転送のジョブ(送り手のコア)で呼ぶ */
void     vfs_fwd_set_ctl(void (*fn)(uint32_t kind, uint32_t arg));
void     vfs_fwd_ctl_send(uint32_t kind, uint32_t arg);
/* 試験(段階 13.4 の確定済みの見分け): 所有者で、種類 type(VFS_OP_*)の転送された操作を実行して確定させても答えを返さない(0 = 止める)。
 * nofix = 1 は陰性対照(引き継いで出し直すときに「もう済んでいた」誤りを直さない)*/
void     vfs_fwd_set_test(int hold_type, int nofix);
void     vfs_fwd_set_hol(int on);   /* 試験の陰性対照(U18): 門で待つ操作が後ろを止める */
void     vfs_fwd_test_post(vfs_fs_t fs, uint64_t fsid, uint64_t ino, uint64_t owner, uint32_t lk_type);   /* 試験(U19): 共有の予約を、答えを待たずに置く / 外す */
/* 段階 29.6b: プロトコルのコアの停止(core0.c)。lost = プロトコルの領域を像へ戻す前、reboot = 戻した後。相方と合わせ直す(vfs_fwd.c の頭)*/
void     vfs_fwd_lost(void);
/* 段階 29.6c: 状態を残したままプロトコルのコアが移った。ops_each / has は転送を待つ・転送中の操作を見る */
void vfs_fwd_moved(void);
void vfs_fwd_ops_each(void (*fn)(vfs_op_t *op, void *arg), void *arg);
int  vfs_fwd_has(const vfs_op_t *op);
void     vfs_fwd_reboot(uint32_t own_locks);
extern int g_fwd_old_u34, g_fwd_stop_reply;   /* 試験(U34)*/
void     vfs_fwd_set_noresync(int on);   /* 陰性対照: 相方に知らせない(前の形)*/
void vfs_fwd_show(void);
void vfs_fwd_clear(void);

#endif /* VFS_FWD_H */
