#ifndef VFS_SHARE_H
#define VFS_SHARE_H
/*=================================================================
 * 共有の予約(share reservation)を所有者のコントローラで判定する(段階 13.3、PLAN.md 7.2 の「衝突を見る状態は所有者に置く」)。
 *
 * 共有の予約はプロトコルごとに持つ(NFSv4 の OPEN の access / deny は nfs4_state、NLM の SHARE は nlm4 の表)。1 台の中では
 * プロトコルどうしを照らさない(今までどおり)。コントローラをまたぐときは、
 *   - 所有者でない側: 自分の表で衝突が無ければ、VFS_OP_SHARE(持ち主・access・deny の合計)を所有者へ送って判定を受ける。
 *     置けたら自分の表にも置く(写し)。外す・弱める(CLOSE・OPEN_DOWNGRADE・UNSHARE・客の片付け)は所有者へ送るだけ(答えは待たない。
 *     同じ待ちの列なので後の要求より先に届く)。
 *   - 所有者: 相方の客の予約をこの表(相方の分)に持つ。自分の客の要求は、自分のプロトコルの表に加えてこの表とも照らす
 *     (vfs_share_peer_conflict)。相方から来た要求は、同じプロトコルの自分の表(vfs_share_set_check で差した関数)とこの表で照らす。
 *
 * 持ち主は 64 ビット。上の 8 ビットがプロトコル(VFS_SOWN_*)で、照らすのは同じプロトコルどうしだけ。この表の持ち主には
 * VFS_LOWN_PEER(相方の客)が付く。access / deny はビット(1 = 読み、2 = 書き。NFSv4 の OPEN4_SHARE_* と NLM の fsa / fsh と同じ)。
 * 衝突 = (相手の deny & access) || (相手の access & deny)。
 *
 * VFS_OP_SHARE の引数: fh(fsid, ino)、lk_owner = 持ち主、lk_type = access | deny << 8(access = 0 なら外す)。
 * lk_type = VFS_SHARE_CLEAR なら、lk_owner のプロトコルの、相方の客の予約を全部外す(相方のプロトコルの再起動)。
 * 結果: VFS_OK、衝突なら VFS_EAGAIN、表が満ちたら VFS_ENOLCK。
 *
 * freestanding(klib だけ)。呼ぶのはプロトコルのコアから。
 * ===============================================================*/
#include <stdint.h>
#include "vfs_lock.h"

#define VFS_SHARES      16384u
#define VFS_SHARE_HASH  4096u
#define VFS_SOWN_NLM    (1ull << 56)
#define VFS_SOWN_NFS4   (2ull << 56)
#define VFS_SHARE_CLEAR 0xFFFF0000u
#define VFS_SOWN_TAG(o) ((o) & (0x7Full << 56))

struct vfs_op;
/* プロトコルが差す: 自分の客の予約と衝突するか(1 = 衝突)。tag = VFS_SOWN_* */
void vfs_share_set_check(uint64_t tag, int (*fn)(const vfs_lkey_t *k, uint32_t access, uint32_t deny));
/* このファイルの判定が相方(所有者)にあるか */
int  vfs_share_remote(const vfs_lkey_t *k);
/* 所有者: 相方の客の予約と衝突するか(tag のプロトコルの分だけ)*/
int  vfs_share_peer_conflict(const vfs_lkey_t *k, uint64_t tag, uint32_t access, uint32_t deny);
/* 所有者でない側: 判定を頼む(op は呼び出し側が持つ。fh・lk_owner・lk_type・done・ctx を入れて渡す。vfs_submit と同じ戻り値)*/
int  vfs_share_submit(struct vfs_op *op);
/* 所有者でない側: 外す / 弱めたことを送る(答えは待たない)。access = 0 なら外す */
void vfs_share_send(const vfs_lkey_t *k, uint64_t owner, uint32_t access, uint32_t deny);
/* 所有者でない側: プロトコル tag の予約を全部(所有者でない FS の全部)外させる */
void vfs_share_clear_send(uint64_t tag);
/* 所有者: 相方から来た VFS_OP_SHARE を行う */
void vfs_share_exec(struct vfs_op *op);
void vfs_share_clear(void);
uint32_t vfs_share_count(void);

#endif /* VFS_SHARE_H */
