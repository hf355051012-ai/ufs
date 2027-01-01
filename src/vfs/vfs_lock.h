#ifndef VFS_LOCK_H
#define VFS_LOCK_H
/*=================================================================
 * バイト範囲のロック(POSIX の fcntl ロックと同じ意味。段階 4)。プロトコルに共通(NLM、後で NFSv4 の LOCK、SMB)。
 *
 *   持ち主(owner)は 64 ビットの不透明な値(プロトコルが決める。上の 8 ビットをプロトコルの種類に使う約束:
 *   VFS_LOWN_NLM = NLM の (客, svid))。同じ持ち主のロックは重ならない形に保つ(POSIX と同じ):
 *   置くと同じ持ち主の重なる範囲を置き換え、同じ種類で重なる / 接する範囲は 1 つにまとめる。外すと範囲の分だけ削る
 *   (真ん中を外すと 2 つに割れる)。違う持ち主とは、どちらかが書き(排他)で範囲が重なれば衝突。
 *   範囲は [start, end](end を含む。VFS_LEND = 終わりまで)。
 *
 * ロックは助言(advisory)だけ。FS の READ / WRITE は見ない(Linux の knfsd と同じ)。
 * ファイルは (fsid, ino) で見分ける(世代は見ない。inode の番号は使い回さない)。
 * メモリは静的(VFS_LOCKS 個)。割れる分の空きが無ければ -1(NLM の DENIED_NOLOCKS)。
 * 外した・弱めた(書き -> 読み)ときは notify を呼ぶ(待っているロックを見直すため。中で同じ表を触らないこと)。
 *
 * freestanding(klib だけ)。1 つのファイルの操作は、そのファイルの区画(vfs_part.h)を受け持つコアから呼ぶ(段階 29.4)。
 * ===============================================================*/
#include <stdint.h>

#define VFS_LOCKS     16384u   /* 1,024 台の客の SMB・NFSv4・NLM のロック(段階 10、PLAN.md 7.1 の区切り D)*/
#define VFS_LOCK_HASH 4096u
#define VFS_LEND      0xFFFFFFFFFFFFFFFFull

enum { VFS_LK_READ = 1, VFS_LK_WRITE = 2 };
#define VFS_LOWN_NLM  (1ull << 56)
#define VFS_LOWN_NFS4 (2ull << 56)   /* NFSv4 の lock-owner(下位 32 ビット = 持ち主の表の番号)*/

typedef struct { uint64_t fsid, ino; } vfs_lkey_t;

/* 段階 13.3: 所有者の表では、相方のコントローラの客の持ち主にこの印を付けて区別する(両方の表の番号は別々に振るので)。
 * 衝突の相手として返すときは、所有者でない側で印を裏返す(自分の客のものは印なし、所有者の客のものは印あり)*/
#define VFS_LOWN_PEER (1ull << 63)

typedef struct {
    uint64_t owner;
    uint32_t type;        /* VFS_LK_* */
    uint64_t start, end;
} vfs_lconf_t;

/* 調べる。0 = 置ける、1 = 衝突(*conf に相手の 1 つ)*/
int  vfs_lock_test(const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end, vfs_lconf_t *conf);
/* 置く。0 = 置いた、1 = 衝突(*conf)、-1 = 空きが無い */
int  vfs_lock_set(const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end, vfs_lconf_t *conf);
/* 外す(持っていなくても 0)。-1 = 割る空きが無い */
int  vfs_lock_unlock(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end);
/* 持ち主を選んで全部外す。pred が 1 を返した持ち主のロックを外す。戻り値 = 外した数 */
uint32_t vfs_lock_release_if(int (*pred)(uint64_t owner, void *arg), void *arg);
/* 区画 part の分だけ(段階 29.4。その区画を受け持つコアが呼ぶ)*/
uint32_t vfs_lock_release_part(uint32_t part, int (*pred)(uint64_t owner, void *arg), void *arg);
void vfs_lock_clear(void);
/* 段階 29.6b: プロトコルのコアの停止の立て直しの間、相方の客のロックをよけておく。save = 像へ戻す前、back = 戻した後。区切って進む(1 = 終わった)。
 * 初めに pos = 0 で呼ぶ */
int  vfs_lock_keep_save(uint32_t *pos);
int  vfs_lock_keep_back(uint32_t *pos);
uint32_t vfs_lock_keep_own(void);   /* よけた時に、自分の客が持っていたロックの数 */
uint32_t vfs_lock_count(void);
/* 持ち主がこのファイルに持っているか(試験・表示用)*/
int  vfs_lock_held(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end, uint32_t type);
/* 持ち主がこのファイルに何か 1 つでもロックを持っているか(NFSv4 の CLOSE の LOCKS_HELD)*/
int  vfs_lock_owner_has(const vfs_lkey_t *k, uint64_t owner);
/* 持ち主がどこかのファイルに 1 つでも持っているか(区画を 1 つずつ見る。区画のロックを持って呼ばない)*/
int  vfs_lock_owner_any(uint64_t owner);
/* 上の 32 ビット(種類と NLM の客)が owner と同じ持ち主のロックがあるか(NLM の客の片付け。持ち主の組の鎖だけを見る)*/
int  vfs_lock_group_any(uint64_t owner);
void vfs_lock_set_notify(void (*fn)(const vfs_lkey_t *k));
/* サーバ全体の grace(段階 5): NLM と NFSv4 が同じものを見る(knfsd の locks_in_grace と同じく 1 つ)。
 * 再起動の模擬が始め、sec 秒で終わる。時刻は呼び出し側が渡す(単調時計の us)*/
void vfs_lock_grace_begin(uint64_t now_us, uint32_t sec);
int  vfs_lock_in_grace(uint64_t now_us);
void vfs_lock_grace_end(void);   /* 取り戻す客が全部済んだ(段階 6)*/
/* 全部を順に見る(表示用)。fn が 0 以外を返したらやめる */
void vfs_lock_foreach(int (*fn)(const vfs_lkey_t *k, const vfs_lconf_t *l, void *arg), void *arg);

/* ---- 段階 13.3: 所有者でない FS のロック ----
 * vfs_lock_remote: このファイルのロックの判定が相方(所有者)にあるか。真なら LOCK / LOCKT は vfs_op_t(VFS_OP_LOCK / LOCKT)にして
 *   vfs_submit で送り、完了を待つ。この表は自分の客が置けたものの写し(vfs_lock_owner_has などの問い合わせはこの表で答える)。
 * vfs_lock_unlock_any: 外す。所有者でない FS なら、写しから外して所有者へも外しを送る(答えは待たない。後の要求より先に届く)。
 * vfs_lock_exec: op の LOCK / LOCKT / LOCKU をこの表で行う(所有者が相方から受けたものを行う)。
 * vfs_lock_set_release_hook: vfs_lock_release_if が外す 1 つずつに呼ぶ(所有者へ外しを送るため。中で表を触らない)。
 * vfs_lock_notify_local: 相方の表でロックが外れた知らせを、自分の notify の口へ渡す */
struct vfs_op;
int  vfs_lock_remote(const vfs_lkey_t *k);
int  vfs_lock_unlock_any(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end);
void vfs_lock_exec(struct vfs_op *op);
int  vfs_lock_submit(struct vfs_op *op);   /* op->fh.fsid の所有者へ送る(vfs_submit と同じ戻り値)*/
void vfs_lock_set_release_hook(void (*fn)(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end));
void vfs_lock_notify_local(const vfs_lkey_t *k);

#endif /* VFS_LOCK_H */
