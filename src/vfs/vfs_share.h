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
 * NFSv4 のファイルの delegation(段階 13.3): 所有者は相方の客の delegation もこの表に持つ(持ち主 = VFS_SOWN_NFS4D | 相方の
 * client の番号、access = 種類 1 読み / 2 書き)。
 *   - 所有者でない側の OPEN は、VFS_OP_SHARE の lk_type の 16〜17 ビットに渡したい delegation の種類を入れ、op->off に client の番号を
 *     入れる。所有者は共有の予約を認めた後、自分の客の open / delegation と照らして渡してよければ表に置き、op->count に種類を返す
 *     (0 = 渡さない)。所有者でない側はそれより強い delegation を渡さない。渡さなかったら(認められたのに)外しを送る。
 *   - 相方から来た OPEN は、所有者の客の delegation と衝突すれば、所有者が自分の客へ呼び戻しを出して VFS_EBUSY を返す(相方は DELAY)。
 *   - 所有者の客の OPEN が相方の客の delegation と衝突すれば、所有者は相方へ RECALL のメッセージを送り、自分の客には DELAY を返す。
 *     相方は自分の客へ CB_RECALL を出し、返る(または取り消す)と外しを送る。
 *
 * SMB(段階 13.3): 共有モードは持ち主 VFS_SOWN_SMB | 開いたものの番号、access = 読み 1 / 書き 2 / 消す 4 と、数に入る開きの印 8、
 * deny = 許さないもの(ShareAccess の否定)と、上書き 0x10・閉じて消す 0x20 の印(照らす式には効かない)。lk_type の 16〜19 ビットに
 * 求めるリース / oplock の状態(R 1 / H 2 / W 4、oplock なら 8)、op->off にその持ち主の番号(VFS_SOWN_SMBL の下)を入れる。所有者は
 * 自分の客の開いたもの・持ち主と照らして与えてよい状態を op->count に返し、相方の持ち主を VFS_SOWN_SMBL | 番号(access = 状態)で表に置く。
 * 相方は持ち主の状態が変わるたびに送り直す(0 なら外す)。所有者の客の開く・書くが相方の持ち主を落とす要があれば RECALL
 * (VFS_SHARE_RECALL_SMB | 印)を送り、相方は自分の客へブレークを出す。相方から来た書き込みは vfs_share_peer_wrote で所有者の客の R を落とす。
 *
 * freestanding(klib だけ)。そのファイルの区画(vfs_part.h)を受け持つコアから呼ぶ(段階 29.4)。
 * ===============================================================*/
#include <stdint.h>
#include "vfs_lock.h"

#define VFS_SHARES      49152u   /* 相方の客の SMB の開いたもの 16,384 × 2(共有モードと持ち主。U17)+ NFSv4・NLM の 16,384 */
#define VFS_SHARE_HASH  8192u   /* 区画ごとの桶(段階 29.4)*/
#define VFS_SOWN_NLM    (1ull << 56)
#define VFS_SOWN_NFS4   (2ull << 56)
#define VFS_SOWN_NFS4D  (3ull << 56)
#define VFS_SOWN_SMB    (4ull << 56)
#define VFS_SOWN_SMBL   (5ull << 56)
#define VFS_SOWN_NFS4DD  (6ull << 56)   /* 相方の客の NFSv4 のディレクトリの delegation(番号 = client の番号。段階 13.3)*/
#define VFS_SOWN_SMBL_OPLOCK (1ull << 55)    /* SMBL の番号: oplock(開いたもの 1 つ)の持ち主 */
#define VFS_SHARE_RECALL_SMB 0x80000000u    /* RECALL の値: SMB の持ち主を落とす。下の印を合わせる */
#define VFS_SHARE_RECALL_DIR 0x40000000u    /* RECALL の値: そのディレクトリの delegation を呼び戻す */
#define VFS_SHARE_RC_OVERWRITE 0x1u
#define VFS_SHARE_RC_VIOLATION 0x2u
#define VFS_SHARE_RC_DOC       0x4u
#define VFS_SHARE_RC_WRITE     0x8u
#define VFS_SHARE_DLG_SH 16u
#define VFS_SHARE_CLEAR 0xFFFF0000u
#define VFS_SOWN_TAG(o) ((o) & (0x7Full << 56))

struct vfs_op;
/* プロトコルが差す: 自分の客の予約と衝突するか(1 = 衝突、2 = 待たせる(自分の客の delegation を呼び戻している))。tag = VFS_SOWN_* */
void vfs_share_set_check(uint64_t tag, int (*fn)(const vfs_lkey_t *k, uint32_t access, uint32_t deny));
/* NFSv4 が差す: allow = 相方の客にこの種類の delegation を渡してよいか(自分の客の open / delegation と照らす)。
 * recall = 相方の所有者から呼び戻しを頼まれた(自分の客の delegation のうち、access の open と衝突するものを呼び戻す)*/
void vfs_share_set_deleg(int (*allow)(const vfs_lkey_t *k, uint32_t dtype), void (*recall)(const vfs_lkey_t *k, uint32_t access));
/* 所有者: 相方の客の delegation が自分の客の access の open と衝突するか(1 = 衝突。相方へ呼び戻しを頼んだ)*/
int  vfs_share_peer_deleg_conflict(const vfs_lkey_t *k, uint32_t access);
/* 所有者: 自分の客へ dtype の delegation を渡すのを相方の客の open / delegation が妨げるか */
int  vfs_share_peer_blocks_deleg(const vfs_lkey_t *k, uint32_t dtype);
/* SMB が差す: allow = 相方の客にこの状態のリース / oplock を与えてよいか(与えてよい状態を返す)。recall = 相方の所有者から
 * 落とすよう頼まれた(VFS_SHARE_RC_* の印)。wrote = 相方の客がファイルを書いた(自分の客の R を落とす)*/
void vfs_share_set_smb(uint32_t (*allow)(const vfs_lkey_t *k, uint32_t want), void (*recall)(const vfs_lkey_t *k, uint32_t flags),
                       void (*wrote)(const vfs_lkey_t *k));
/* 所有者: 相方の客の tag の項目を並べる(持ち主と access。戻り値 = 数、max まで)*/
uint32_t vfs_share_peer_list(const vfs_lkey_t *k, uint64_t tag, uint64_t *owner, uint32_t *access, uint32_t max);
/* vfs_fwd が呼ぶ: 相方の客がこのファイルを書いた */
void vfs_share_peer_wrote(const vfs_lkey_t *k);
/* 段階 13.3: ディレクトリの delegation。所有者でない側の nfs4 が呼び戻しの口を差す。所有者の門(fs_ops)は、相方の客の操作でなければ
 * vfs_share_peer_dir_gate に聞き、相方の客のディレクトリの delegation があれば(100 ms ごとに)呼び戻しを頼んで 1 を返す(待て)*/
void vfs_share_set_dir(void (*recall)(const vfs_lkey_t *k));
int  vfs_share_peer_dir_gate(uint64_t fsid, uint64_t ino);
/* vfs_fwd が呼ぶ: 相方から呼び戻しを頼まれた */
void vfs_share_recall_local(const vfs_lkey_t *k, uint32_t access);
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
int  vfs_share_keep_save(uint32_t *pos);   /* 段階 29.6b(vfs_lock_keep_save と同じ)*/
int  vfs_share_keep_back(uint32_t *pos);
uint32_t vfs_share_count(void);
void vfs_share_show(void);   /* 表の頭の 16 個を出す(試験)*/

#endif /* VFS_SHARE_H */
