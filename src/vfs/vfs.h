#ifndef VFS_H
#define VFS_H
/*=================================================================
 * VFS: プロトコル層(NFS / SMB)から見たファイルシステムの操作(PLAN.md 1 章の約束 1・2、4.3)。
 *
 * **操作はすべて非同期**: 呼び出し側が vfs_op_t を用意して(静的なプールから。中身は完了まで触らない)
 * vfs_submit() で渡し、終わると op->done(op) が FS のジョブの step の中で呼ばれる。結果は op の中。
 * メタデータを変える操作は、ジャーナルの書き込みが完了してから終わる(3.4。NFS の FILE_SYNC と同じ扱い、D3)。
 * WRITE はデータの書き込みの完了の後にメタデータを確定する(ordered)。
 *
 * ファイルハンドル = (fsid, inode 番号, 世代)。世代が違えば ESTALE(削除して番号を... 番号は使い回さないので、
 * 消えた inode を指すハンドルはいつも ESTALE)。
 *
 * freestanding(stdint だけ)。
 * ===============================================================*/
#include <stdint.h>
#include <stddef.h>

enum {
    VFS_OK = 0,
    VFS_EPERM = 1, VFS_EACCES = 13,
    VFS_ENOENT = 2, VFS_EIO = 5, VFS_EEXIST = 17, VFS_EXDEV = 18, VFS_ENOTDIR = 20, VFS_EISDIR = 21,
    VFS_EINVAL = 22, VFS_EFBIG = 27, VFS_ENOSPC = 28, VFS_EROFS = 30, VFS_EMLINK = 31,
    VFS_ENAMETOOLONG = 63, VFS_ENOTEMPTY = 66, VFS_ESTALE = 70, VFS_ENOTSUP = 95, VFS_EBUSY = 16,
    VFS_ENOTSYNC = 10002,    /* SETATTR の guard(ctime)が合わない */
    VFS_EBADTYPE = 10007,    /* MKNOD で作れない種類 */
};

/* 種類(FS の inode の種類と同じ番号)*/
enum { VFS_REG = 1, VFS_DIR = 2, VFS_LNK = 3, VFS_CHR = 4, VFS_BLK = 5, VFS_FIFO = 6, VFS_SOCK = 7 };

/* 呼び出した人(NFS の AUTH_SYS。squash の後)。op->cred = NULL は「FS の内側 / 試験」で root と同じ */
#define VFS_CRED_GIDS 16u
typedef struct {
    uint32_t uid, gid;
    uint32_t ngids;
    uint32_t gids[VFS_CRED_GIDS];
} vfs_cred_t;

/* 変える前の属性(NFSv3 の wcc_data の pre_op_attr)*/
typedef struct {
    uint32_t valid;
    uint64_t size, mtime_ns, ctime_ns;
} vfs_wcc_t;

/* ACCESS の問い(NFSv3 の ACCESS3_* と同じビット)*/
enum { VFS_ACC_READ = 1u, VFS_ACC_LOOKUP = 2u, VFS_ACC_MODIFY = 4u, VFS_ACC_EXTEND = 8u, VFS_ACC_DELETE = 16u,
       VFS_ACC_EXECUTE = 32u };

typedef struct {
    uint64_t fsid;
    uint64_t ino;
    uint64_t gen;
} vfs_fh_t;

typedef struct {
    uint32_t type;           /* VFS_REG / VFS_DIR / VFS_LNK */
    uint32_t mode;           /* 下位 12 ビット */
    uint32_t nlink;
    uint32_t uid, gid;
    uint64_t size;
    uint64_t used;           /* 割り当てたバイト数 */
    uint64_t fsid, ino, gen;
    uint64_t atime_ns, mtime_ns, ctime_ns, btime_ns;
    uint64_t change;
    uint32_t rdev_major, rdev_minor;   /* VFS_CHR / VFS_BLK */
} vfs_attr_t;

enum {
    VFS_SA_MODE = 1u, VFS_SA_UID = 2u, VFS_SA_GID = 4u, VFS_SA_SIZE = 8u,
    VFS_SA_ATIME = 16u, VFS_SA_MTIME = 32u,
    VFS_SA_ATIME_NOW = 64u, VFS_SA_MTIME_NOW = 128u,   /* サーバの時刻にする(権限の判定が「時刻を指定」と違う)*/
    VFS_SA_GUARD = 256u,                               /* ctime が guard_ctime_ns のときだけ変える(違えば ENOTSYNC)*/
};
typedef struct {
    uint32_t mask;
    uint32_t mode, uid, gid;
    uint64_t size;
    uint64_t atime_ns, mtime_ns;
    uint64_t guard_ctime_ns;
} vfs_sattr_t;

typedef struct {
    uint64_t total_bytes, free_bytes;
    uint64_t total_files, free_files;
    uint32_t block_size;
    uint32_t name_max;
} vfs_fsstat_t;

enum {
    VFS_OP_LOOKUP = 1, VFS_OP_GETATTR, VFS_OP_SETATTR, VFS_OP_CREATE, VFS_OP_MKDIR, VFS_OP_SYMLINK,
    VFS_OP_LINK, VFS_OP_REMOVE, VFS_OP_RMDIR, VFS_OP_RENAME, VFS_OP_READ, VFS_OP_WRITE, VFS_OP_READDIR,
    VFS_OP_FSSTAT, VFS_OP_READLINK, VFS_OP_ALLOCATE, VFS_OP_MKNOD, VFS_OP_ACCESS,
    /* FS の内側で使う(呼び出し側は使わない) */
    VFS_OP_MOUNT_, VFS_OP_UNMOUNT_, VFS_OP_REAP_,
    VFS_OP_MAX_
};

/* READDIR の結果の 1 項目(buf に詰めて並べる。8 バイトに揃える)*/
typedef struct {
    uint64_t cookie;         /* 次の READDIR に渡すと、この項目の次から返る */
    uint64_t ino;
    uint8_t  type;
    uint8_t  namelen;
    char     name[];         /* 0 で終える */
} vfs_dirent_t;
#define VFS_DIRENT_SIZE(namelen) ((sizeof(vfs_dirent_t) + (namelen) + 1u + 7u) & ~7u)

/* READDIR に VFS_RDF_PLUS を付けたときの 1 項目(属性と世代つき。NFSv3 の READDIRPLUS)。1 回に VFS_RDPLUS_MAX 項目まで */
typedef struct {
    uint64_t   cookie;
    uint64_t   ino, gen;
    vfs_attr_t attr;
    uint8_t    type;
    uint8_t    namelen;
    uint8_t    has_attr;     /* 0 = 引けなかった(属性とハンドルを返さない)*/
    char       name[];
} vfs_direntp_t;
#define VFS_DIRENTP_SIZE(namelen) ((sizeof(vfs_direntp_t) + (namelen) + 1u + 7u) & ~7u)
#define VFS_RDPLUS_MAX 16u

/* FS の内側の進行の状態(呼び出し側は触らない) */
typedef struct {
    int      state;
    int      wait;
    uint64_t wait_gen, wait_txn;
    uint32_t io_pending;
    int      io_err;
    uint32_t restarts;
    uint64_t a, b, c, d, e, f, g;
    void    *iop;
    uint64_t pos;            /* READ / WRITE / 切り詰めの進み */
    uint64_t locks[4];
    uint8_t  nlocks;
    uint8_t  handle;         /* txn の handle を持っている */
    uint8_t  in_list;
    uint8_t  dirtied;        /* 何かを txn に入れた(確定を待つ)*/
    uint64_t txn;
    uint64_t t_submit;
    struct vfs_op *next, *prev;
} vfs_op_priv_t;

typedef struct vfs_op {
    int       type;          /* VFS_OP_* */
    /* 引数(呼び出し側が入れる。完了まで変えない) */
    vfs_fh_t  fh;            /* 対象 / ディレクトリ */
    vfs_fh_t  fh2;           /* LINK の行き先のディレクトリ / RENAME の行き先のディレクトリ */
    const char *name;        /* LOOKUP / CREATE / MKDIR / SYMLINK / LINK / REMOVE / RMDIR / RENAME の元 */
    const char *name2;       /* RENAME の行き先 / SYMLINK の行き先 */
    vfs_sattr_t sattr;       /* SETATTR / CREATE / MKDIR / SYMLINK / MKNOD の属性 */
    uint32_t  flags;         /* CREATE: VFS_CF_*、READDIR: VFS_RDF_PLUS */
    const vfs_cred_t *cred;  /* 権限の判定(NULL = root)*/
    uint64_t  verf;          /* CREATE の VFS_CF_VERF: 排他の作成の verifier */
    uint32_t  mknod_type;    /* MKNOD: VFS_CHR / VFS_BLK / VFS_FIFO / VFS_SOCK */
    uint32_t  rdev_major, rdev_minor;
    uint64_t  off;           /* READ / WRITE / ALLOCATE / READDIR のクッキー */
    uint64_t  len;           /* READ / WRITE / ALLOCATE のバイト数、READDIR / READLINK の buf の大きさ */
    void     *buf;           /* READ / WRITE / READDIR / READLINK */
    /* 結果 */
    int       status;        /* VFS_OK / VFS_E* */
    vfs_attr_t attr;         /* 対象(作ったもの)の属性 */
    vfs_attr_t dir_attr;     /* 変えたディレクトリの属性(NFS の wcc / post_op_attr)。RENAME は元のディレクトリ */
    vfs_attr_t dir2_attr;    /* RENAME の行き先のディレクトリ */
    vfs_wcc_t pre;           /* 変える前: fh(ディレクトリの操作はディレクトリ、SETATTR / WRITE はファイル)*/
    vfs_wcc_t pre2;          /* 変える前: fh2(RENAME の行き先 / LINK のディレクトリ)*/
    int       existed;       /* CREATE: あったものを返した(UNCHECKED / verifier が合った)*/
    vfs_fh_t  out_fh;
    uint64_t  count;         /* READ / WRITE のバイト数、READDIR の項目の数、READLINK の長さ */
    int       eof;
    vfs_fsstat_t st;
    /* 完了 */
    void    (*done)(struct vfs_op *op);
    void     *ctx;
    vfs_op_priv_t p;
} vfs_op_t;

enum { VFS_CF_EXCL = 1u,        /* あれば EEXIST(NFS の GUARDED)*/
       VFS_CF_VERF = 2u };      /* 排他の作成(NFS の EXCLUSIVE): あって verf が同じなら成功、違えば EEXIST */
enum { VFS_RDF_PLUS = 1u };

#define VFS_MAX_IO (1024u * 1024u)   /* 1 回の READ / WRITE の上限 */

typedef uint32_t vfs_fs_t;

/* 受けたら 0(完了は done で)。受けられなければ負(done は呼ばない)。 */
int vfs_submit(vfs_fs_t fs, vfs_op_t *op);
/* FS の根のハンドル(mount している間。根は作り直さないので世代はいつも 1)。0 = 成功 */
int vfs_root(vfs_fs_t fs, vfs_fh_t *fh);
const char *vfs_op_name(int type);

#endif /* VFS_H */
