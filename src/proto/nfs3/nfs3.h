#ifndef NFS3_H
#define NFS3_H
/*=================================================================
 * NFSv3(RFC 1813)と MOUNT v3(RFC 1813 付録 I)。段階 3。
 *
 * NFS: プログラム 100003、版 3、TCP の 2049。手続きは 22 個全部(NULL〜COMMIT)。
 *   各手続きは引数を読み、VFS の操作(vfs_op_t。呼び出しの枠 rpc_call_t の proc に置く)を出して RPC_ASYNC で返り、
 *   FS の完了(op->done。FS のジョブの step の中)で結果を書いて rpc_call_finish() する。
 *   2 つの操作を続ける手続き: CREATE(UNCHECKED であったものの大きさ / 作った後の時刻)-> SETATTR、
 *   FSSTAT / FSINFO / PATHCONF / COMMIT -> 先に GETATTR(属性と、ハンドルの検査)、READDIR / READDIRPLUS は
 *   応答が埋まるまで FS の READDIR を繰り返す。
 *   WRITE は UNSTABLE も含めて FS が書き終えて(メタデータの確定まで)から FILE_SYNC と答える(D3)。
 *   COMMIT は何もせず属性と write verifier(起動の時刻)を返す。
 *   エラーは NFS3ERR_* へ(VFS の番号は errno と同じ。PI の照合の失敗は FS が EIO にする -> NFS3ERR_IO)。
 *   権限: AUTH_SYS の uid / gid(エクスポートの root_squash の後)を FS へ渡し、FS が判定する(knfsd に合わせる)。
 * MOUNT: プログラム 100005、版 1〜3、TCP / UDP の 20048。MNT / UMNT / EXPORT / DUMP(空)/ UMNTALL。
 *
 * freestanding(klib / osal / rpc / vfs)。
 * ===============================================================*/
#include "rpc.h"
#include "vfs.h"
#include "nfs_export.h"

#define NFS_PROG   100003u
#define NFS_PORT   2049u
#define MOUNT_PROG 100005u
#define MOUNT_PORT 20048u

#define NFS3_IO_MAX     (1024u * 1024u) /* rtmax / wtmax(段階 10 で 64 KiB → 1 MiB。RPC_SVC_IO_MAX と同じ。枠に入らない分は共有の置き場から借りる)*/
#define NFS3_DTPREF     (32u * 1024u)
#define NFS3_PATH_MAX   4096u   /* knfsd の NFS3_MAXPATHLEN(= PATH_MAX)。行き先は call の scratch に置く */

extern rpc_program_t g_nfs3_program;   /* 段階 5: nfs4_init() が vers_hi を 4 にする */
extern const rpc_program_t g_mount3_program;

/* rpc に登録し、rpcbind の表に 100003 v3 tcp 2049 と 100005 v1〜3 tcp / udp 20048 を入れる */
int  nfs3_init(void);
void nfs3_reboot(void);
void nfs3_show(void);
void nfs3_stat_clear(void);
int  mount3_init(void);
void mount3_show(void);

#endif /* NFS3_H */
