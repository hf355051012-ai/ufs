#ifndef NFS4_H
#define NFS4_H
/*=================================================================
 * NFSv4.1 / v4.2 のサーバ(RFC 8881 / RFC 7862、段階 5)。NFS のプログラム 100003 の版 4 として 2049 で受ける
 * (nfs3.c の振り分けから nfs4_dispatch() を呼ぶ)。minorversion 0 は受けない(MINOR_VERS_MISMATCH)。
 *
 * 作りの全体(各ファイルの頭に詳しく):
 *   nfs4.c       COMPOUND の非同期の進行(FS の完了を待って次の操作へ)と各操作
 *   nfs4_state.c client / session(スロットと応答のキャッシュ)/ 状態の持ち主 / open / lock の stateid、lease、grace
 *   nfs4_attr.c  属性のビットマップと fattr4 の組み立て・読み取り、owner の「名前@ドメイン」
 * 擬似の根: PUTROOTFH は「エクスポートの名前を並べた仮のディレクトリ」を指す(客は server:/ufs を
 *   PUTROOTFH + LOOKUP "ufs" で引く)。擬似の根のハンドルはエクスポートの番号 0。
 * ロックの本体は VFS の範囲ロック(vfs_lock.h。NLM のロックとも衝突する)。
 * freestanding(klib / osal / job / rpc / vfs / vfs_lock / nfs_export)。
 * ===============================================================*/
#include <stdint.h>
#include "rpc.h"

/* ---- 操作の番号(nfs_opnum4)---- */
enum {
    OP_ACCESS = 3, OP_CLOSE = 4, OP_COMMIT = 5, OP_CREATE = 6, OP_DELEGPURGE = 7, OP_DELEGRETURN = 8, OP_GETATTR = 9,
    OP_GETFH = 10, OP_LINK = 11, OP_LOCK = 12, OP_LOCKT = 13, OP_LOCKU = 14, OP_LOOKUP = 15, OP_LOOKUPP = 16,
    OP_NVERIFY = 17, OP_OPEN = 18, OP_OPENATTR = 19, OP_OPEN_CONFIRM = 20, OP_OPEN_DOWNGRADE = 21, OP_PUTFH = 22,
    OP_PUTPUBFH = 23, OP_PUTROOTFH = 24, OP_READ = 25, OP_READDIR = 26, OP_READLINK = 27, OP_REMOVE = 28, OP_RENAME = 29,
    OP_RENEW = 30, OP_RESTOREFH = 31, OP_SAVEFH = 32, OP_SECINFO = 33, OP_SETATTR = 34, OP_SETCLIENTID = 35,
    OP_SETCLIENTID_CONFIRM = 36, OP_VERIFY = 37, OP_WRITE = 38, OP_RELEASE_LOCKOWNER = 39,
    /* 4.1 */
    OP_BACKCHANNEL_CTL = 40, OP_BIND_CONN_TO_SESSION = 41, OP_EXCHANGE_ID = 42, OP_CREATE_SESSION = 43,
    OP_DESTROY_SESSION = 44, OP_FREE_STATEID = 45, OP_GET_DIR_DELEGATION = 46, OP_GETDEVICEINFO = 47,
    OP_GETDEVICELIST = 48, OP_LAYOUTCOMMIT = 49, OP_LAYOUTGET = 50, OP_LAYOUTRETURN = 51, OP_SECINFO_NO_NAME = 52,
    OP_SEQUENCE = 53, OP_SET_SSV = 54, OP_TEST_STATEID = 55, OP_WANT_DELEGATION = 56, OP_DESTROY_CLIENTID = 57,
    OP_RECLAIM_COMPLETE = 58,
    /* 4.2 */
    OP_ALLOCATE = 59, OP_COPY = 60, OP_COPY_NOTIFY = 61, OP_DEALLOCATE = 62, OP_IO_ADVISE = 63, OP_LAYOUTERROR = 64,
    OP_LAYOUTSTATS = 65, OP_OFFLOAD_CANCEL = 66, OP_OFFLOAD_STATUS = 67, OP_READ_PLUS = 68, OP_SEEK = 69,
    OP_WRITE_SAME = 70, OP_CLONE = 71,
    /* 4.2 の拡張属性(RFC 8276)*/
    OP_GETXATTR = 72, OP_SETXATTR = 73, OP_LISTXATTRS = 74, OP_REMOVEXATTR = 75,
    OP_MAX_ = 76,
    OP_ILLEGAL = 10044,
};

/* ---- 状態の値(nfsstat4)---- */
enum {
    NFS4_OK = 0, NFS4ERR_PERM = 1, NFS4ERR_NOENT = 2, NFS4ERR_IO = 5, NFS4ERR_NXIO = 6, NFS4ERR_ACCESS = 13,
    NFS4ERR_EXIST = 17, NFS4ERR_XDEV = 18, NFS4ERR_NOTDIR = 20, NFS4ERR_ISDIR = 21, NFS4ERR_INVAL = 22,
    NFS4ERR_FBIG = 27, NFS4ERR_NOSPC = 28, NFS4ERR_ROFS = 30, NFS4ERR_MLINK = 31, NFS4ERR_NAMETOOLONG = 63,
    NFS4ERR_NOTEMPTY = 66, NFS4ERR_DQUOT = 69, NFS4ERR_STALE = 70, NFS4ERR_BADHANDLE = 10001,
    NFS4ERR_BAD_COOKIE = 10003, NFS4ERR_NOTSUPP = 10004, NFS4ERR_TOOSMALL = 10005, NFS4ERR_SERVERFAULT = 10006,
    NFS4ERR_BADTYPE = 10007, NFS4ERR_DELAY = 10008, NFS4ERR_SAME = 10009, NFS4ERR_DENIED = 10010,
    NFS4ERR_EXPIRED = 10011, NFS4ERR_LOCKED = 10012, NFS4ERR_GRACE = 10013, NFS4ERR_FHEXPIRED = 10014,
    NFS4ERR_SHARE_DENIED = 10015, NFS4ERR_WRONGSEC = 10016, NFS4ERR_CLID_INUSE = 10017, NFS4ERR_RESOURCE = 10018,
    NFS4ERR_MOVED = 10019, NFS4ERR_NOFILEHANDLE = 10020, NFS4ERR_MINOR_VERS_MISMATCH = 10021,
    NFS4ERR_STALE_CLIENTID = 10022, NFS4ERR_STALE_STATEID = 10023, NFS4ERR_OLD_STATEID = 10024,
    NFS4ERR_BAD_STATEID = 10025, NFS4ERR_BAD_SEQID = 10026, NFS4ERR_NOT_SAME = 10027, NFS4ERR_LOCK_RANGE = 10028,
    NFS4ERR_SYMLINK = 10029, NFS4ERR_RESTOREFH = 10030, NFS4ERR_LEASE_MOVED = 10031, NFS4ERR_ATTRNOTSUPP = 10032,
    NFS4ERR_NO_GRACE = 10033, NFS4ERR_RECLAIM_BAD = 10034, NFS4ERR_RECLAIM_CONFLICT = 10035, NFS4ERR_BADXDR = 10036,
    NFS4ERR_LOCKS_HELD = 10037, NFS4ERR_OPENMODE = 10038, NFS4ERR_BADOWNER = 10039, NFS4ERR_BADCHAR = 10040,
    NFS4ERR_BADNAME = 10041, NFS4ERR_BAD_RANGE = 10042, NFS4ERR_LOCK_NOTSUPP = 10043, NFS4ERR_OP_ILLEGAL = 10044,
    NFS4ERR_DEADLOCK = 10045, NFS4ERR_FILE_OPEN = 10046, NFS4ERR_ADMIN_REVOKED = 10047, NFS4ERR_CB_PATH_DOWN = 10048,
    NFS4ERR_BADIOMODE = 10049, NFS4ERR_BADLAYOUT = 10050, NFS4ERR_BAD_SESSION_DIGEST = 10051,
    NFS4ERR_BADSESSION = 10052, NFS4ERR_BADSLOT = 10053, NFS4ERR_COMPLETE_ALREADY = 10054,
    NFS4ERR_CONN_NOT_BOUND_TO_SESSION = 10055, NFS4ERR_DELEG_ALREADY_WANTED = 10056, NFS4ERR_BACK_CHAN_BUSY = 10057,
    NFS4ERR_LAYOUTTRYLATER = 10058, NFS4ERR_LAYOUTUNAVAILABLE = 10059, NFS4ERR_NOMATCHING_LAYOUT = 10060,
    NFS4ERR_RECALLCONFLICT = 10061, NFS4ERR_UNKNOWN_LAYOUTTYPE = 10062, NFS4ERR_SEQ_MISORDERED = 10063,
    NFS4ERR_SEQUENCE_POS = 10064, NFS4ERR_REQ_TOO_BIG = 10065, NFS4ERR_REP_TOO_BIG = 10066,
    NFS4ERR_REP_TOO_BIG_TO_CACHE = 10067, NFS4ERR_RETRY_UNCACHED_REP = 10068, NFS4ERR_UNSAFE_COMPOUND = 10069,
    NFS4ERR_TOO_MANY_OPS = 10070, NFS4ERR_OP_NOT_IN_SESSION = 10071, NFS4ERR_HASH_ALG_UNSUPP = 10072,
    NFS4ERR_CLIENTID_BUSY = 10074, NFS4ERR_PNFS_IO_HOLE = 10075, NFS4ERR_SEQ_FALSE_RETRY = 10076,
    NFS4ERR_BAD_HIGH_SLOT = 10077, NFS4ERR_DEADSESSION = 10078, NFS4ERR_ENCR_ALG_UNSUPP = 10079,
    NFS4ERR_PNFS_NO_LAYOUT = 10080, NFS4ERR_NOT_ONLY_OP = 10081, NFS4ERR_WRONG_CRED = 10082,
    NFS4ERR_WRONG_TYPE = 10083, NFS4ERR_DIRDELEG_UNAVAIL = 10084, NFS4ERR_REJECT_DELEG = 10085,
    NFS4ERR_RETURNCONFLICT = 10086, NFS4ERR_DELEG_REVOKED = 10087, NFS4ERR_PARTNER_NOTSUPP = 10088,
    NFS4ERR_PARTNER_NO_AUTH = 10089, NFS4ERR_UNION_NOTSUPP = 10090, NFS4ERR_OFFLOAD_DENIED = 10091,
    NFS4ERR_WRONG_LFS = 10092, NFS4ERR_BADLABEL = 10093, NFS4ERR_OFFLOAD_NO_REQS = 10094,
    NFS4ERR_NOXATTR = 10095, NFS4ERR_XATTR2BIG = 10096,
};

/* ---- 種類(nfs_ftype4)---- */
enum { NF4REG = 1, NF4DIR = 2, NF4BLK = 3, NF4CHR = 4, NF4LNK = 5, NF4SOCK = 6, NF4FIFO = 7, NF4ATTRDIR = 8,
       NF4NAMEDATTR = 9 };

#define NFS4_FHSIZE       128u
#define NFS4_VERIFIER     8u
#define NFS4_OPAQUE_LIMIT 1024u
#define NFS4_SESSIONID    16u
#define NFS4_OTHER        12u    /* stateid の other */
#define NFS4_LEASE_S      90u
#define NFS4_IO_MAX       (1024u * 1024u)   /* READ / WRITE の上限(段階 10 で 64 KiB → 1 MiB。枠に入らない分は RPC が共有の置き場から借りる)*/
#define NFS4_MAX_OPS      32u    /* セッションの maxoperations の上限 */
#define NFS4_SLOTS        128u   /* セッションの maxrequests の上限(区切り J: 32 → 128)*/
#define NFS4_CACHE_MAX    3072u  /* 1 スロットの応答のキャッシュ(maxresponsesize_cached)*/
/* 応答のキャッシュの置き場(段階 10、PLAN.md 7.1 の区切り E): スロットごとに持たず(1 セッション約 100 KiB、1,088 個で 107 MiB)、
 * 全体で共有する。cachethis の応答を写すときに借り、同じスロットの次の要求かセッションを消すときに返す。
 * 足りなければ写さない(再送には NFS4ERR_RETRY_UNCACHED_REP。RFC 8881 2.10.6.1.3)*/
#define NFS4_RCACHE       4096u  /* 3 KiB の塊の数(12 MiB)。番号 + 1 を 16 ビットに入れる */
#define NFS4_MAX_REQ      (NFS4_IO_MAX + 4096u)
#define NFS4_MAX_RESP     (NFS4_IO_MAX + 4096u)

/* stateid4 */
typedef struct {
    uint32_t seqid;
    uint8_t  other[NFS4_OTHER];
} nfs4_stateid_t;

int  nfs4_init(void);
/* nfs3.c の振り分けから(版 4)*/
int  nfs4_dispatch(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r);
/* サーバの再起動の模擬(状態を全部捨て、client の記録だけ残して grace に入る)*/
void nfs4_restart(void);
/* 起動したとき(段階 6): 安定記憶から取り戻せる client を読み、あれば grace に入る。fresh なら記録を捨てる */
void nfs4_boot(int fresh);
void nfs4_reboot(void);   /* 段階 12: プロトコルのコアの停止の後(起動の印を新しくし、記録を読み直して grace へ)*/
void nfs4_set_grace(uint32_t sec);
/* 段階 13.4: 仮想サーバ。客が繋いだ自分の IP で client を分ける(同じ客が両方のコントローラの IP に繋いでも、別のサーバの別の client)。
 * 番号はその IP を元から持つコントローラの番号。server_owner も番号ごとに変え、客が 2 つの IP をまとめない(trunking しない)。
 * nfs4_set_node は起動の前に(clientid の上位の起動の値の下のビットを番号にして、2 台で重ならないようにする)*/
void nfs4_set_node(uint32_t id);
void nfs4_set_vsrv(uint32_t tag, uint32_t ip);
/* 段階 13.4: 相方の IP を引き取った。相方の安定記憶の NFSv4 の区画(area, size)の client を取り戻せる記録に足し、grace に入る。
 * どのコアからでも(プロトコルのコアの n4s_tick が拾う)*/
void nfs4_takeover(const void *area, uint32_t size, uint32_t tag);   /* 記録のうち仮想サーバ tag の分だけ */
/* 段階 13.4 の復帰: 仮想サーバ tag の client を全部捨てる(IP を元のコントローラへ返す前)。どのコアからでも。終わったら nfs4_release_done が 1 */
void nfs4_release_vsrv(uint32_t tag);
int  nfs4_release_done(void);
/* 応答のキャッシュの置き場で使ってよい塊の数(陰性対照。NFS4_RCACHE を超える値は NFS4_RCACHE)*/
void nfs4_set_rcache(uint32_t n);
/* ディレクトリの delegation を渡すか(段階 10。既定 1。0 は比べるため)*/
void nfs4_set_dirdeleg(uint32_t on);
void nfs4_show(void);
void nfs4_stat_clear(void);

#endif /* NFS4_H */
