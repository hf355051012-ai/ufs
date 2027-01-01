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
    VFS_ENODATA = 61,        /* 拡張属性が無い(段階 5)*/
    VFS_ENXIO = 6,           /* SEEK: 大きさより後ろ */
    VFS_E2BIG = 7,           /* 拡張属性の値が大きすぎる */
    VFS_ERANGE = 34,         /* 拡張属性の値が buf に入らない */
    VFS_ENOTSYNC = 10002,    /* SETATTR の guard(ctime)が合わない */
    VFS_EAGAIN = 11,         /* 範囲ロックが衝突した(段階 13.3、VFS_OP_LOCK / LOCKT)*/
    VFS_ENOLCK = 37,         /* 範囲ロックの表が満ちた */
    VFS_EBADTYPE = 10007,    /* MKNOD で作れない種類 */
};

/* 時刻(atime_ns などの値): **1901-12-13T20:45:52Z(Unix の -2^31 秒)からの ns**。符号なし 64 ビットで 2486 年まで
 * (XFS の bigtime と同じ範囲。Unix の時刻の 1970 年より前と 2262 年より後も持てる。SMB の試験 timestamps)。
 * プロトコルへ出すとき / 受けるときに下の関数で Unix の時刻と変える。範囲の外は端に寄せる(Linux の VFS と同じ)。*/
#define VFS_TIME_UNIX0 (2147483648ull * 1000000000ull)   /* Unix の 0 秒の値 */
#define VFS_TIME_MAX_SEC 16299260425ll                     /* 表せる最後の Unix の秒(2486-07-02)*/
static inline uint64_t vfs_time_from_unix_ns(uint64_t unix_ns) { return unix_ns + VFS_TIME_UNIX0; }   /* 1970 年より後の ns(時計の値)*/
static inline uint64_t vfs_time_from_unix(int64_t sec, uint32_t nsec)
{
    if (sec < -2147483648ll) return 0;
    if (sec >= VFS_TIME_MAX_SEC) return (uint64_t)(VFS_TIME_MAX_SEC + 2147483648ll) * 1000000000ull;   /* 最後の秒の頭 */
    return (uint64_t)(sec + 2147483648ll) * 1000000000ull + (nsec < 1000000000u ? nsec : 999999999u);
}
static inline int64_t vfs_time_sec(uint64_t t) { return (int64_t)(t / 1000000000ull) - 2147483648ll; }
static inline uint32_t vfs_time_nsec(uint64_t t) { return (uint32_t)(t % 1000000000ull); }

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
    uint64_t change;         /* NFSv4 の change_info の before(段階 5)*/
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
    uint32_t has_acl;        /* ACL を持つ(段階 5。無ければ mode が全部)*/
    uint32_t dosattr;        /* SMB の DOS の属性(段階 9。VFS_DOS_SET が無ければ決めていない = SMB が mode と名前から組み立てる)*/
} vfs_attr_t;

/* NFSv4 の ACE(段階 5、D7: mode + NFSv4 ACL)。type / flag / mask は NFSv4 の ACE4_* と同じ値。
 * who: VFS_ACE_WHO_ID なら id が利用者(flag に VFS_ACEF_GROUP があればグループ)、ほかは OWNER@ / GROUP@ / EVERYONE@ */
typedef struct {
    uint8_t  type;
    uint8_t  flag;
    uint8_t  who;
    uint8_t  rsv;
    uint32_t mask;
    uint32_t id;
} vfs_ace_t;
enum { VFS_ACE_ALLOW = 0, VFS_ACE_DENY = 1, VFS_ACE_AUDIT = 2, VFS_ACE_ALARM = 3 };
enum { VFS_ACE_WHO_ID = 0, VFS_ACE_WHO_OWNER = 1, VFS_ACE_WHO_GROUP = 2, VFS_ACE_WHO_EVERYONE = 3 };
enum { VFS_ACEF_FILE_INHERIT = 0x1u, VFS_ACEF_DIR_INHERIT = 0x2u, VFS_ACEF_NO_PROPAGATE = 0x4u,
       VFS_ACEF_INHERIT_ONLY = 0x8u, VFS_ACEF_GROUP = 0x40u, VFS_ACEF_INHERITED = 0x80u };
enum { VFS_ACEM_READ_DATA = 0x1u, VFS_ACEM_WRITE_DATA = 0x2u, VFS_ACEM_APPEND = 0x4u, VFS_ACEM_EXECUTE = 0x20u };
#define VFS_DOS_SET 0x80000000u   /* vfs_attr_t / vfs_sattr_t の dosattr: 決めてある印(下位は FILE_ATTRIBUTE_* のまま)*/
#define VFS_ACL_MAX 338u     /* 1 つのファイルの ACE の数の上限(メタデータのブロック 1 つ)*/

enum {
    VFS_SA_MODE = 1u, VFS_SA_UID = 2u, VFS_SA_GID = 4u, VFS_SA_SIZE = 8u,
    VFS_SA_ATIME = 16u, VFS_SA_MTIME = 32u,
    VFS_SA_ATIME_NOW = 64u, VFS_SA_MTIME_NOW = 128u,   /* サーバの時刻にする(権限の判定が「時刻を指定」と違う)*/
    VFS_SA_GUARD = 256u,                               /* ctime が guard_ctime_ns のときだけ変える(違えば ENOTSYNC)*/
    VFS_SA_BTIME = 512u,                               /* 作った時刻を変える(SMB の FileBasicInformation)*/
    VFS_SA_DOSATTR = 2048u,                            /* SMB の DOS の属性を変える(持ち主か root。FS は中身を見ずに持つ。段階 9)。
                                                        * CREATE / MKDIR の sattr でも渡せる */
    VFS_SA_KEEP_MTIME = 1024u,                         /* この操作では mtime を進めない(SETATTR の大きさ・WRITE・PUNCH。
                                                        * SMB で書き込みの時刻を固定した開いたもの。MS-FSA の UserSetModificationTime)*/
};
typedef struct {
    uint32_t mask;
    uint32_t mode, uid, gid;
    uint64_t size;
    uint64_t atime_ns, mtime_ns, btime_ns;
    uint64_t guard_ctime_ns;
    uint32_t dosattr;        /* VFS_SA_DOSATTR のとき(VFS_DOS_SET を付けて渡す)*/
} vfs_sattr_t;

typedef struct {
    uint64_t total_bytes, free_bytes;
    uint64_t avail_bytes;    /* root でない人が使える分(free から root のための予約を除いた分。ext4 と同じ 5%。段階 5)*/
    uint64_t total_files, free_files;
    uint32_t block_size;
    uint32_t name_max;
    uint32_t flags;          /* VFS_FS_* */
} vfs_fsstat_t;
enum { VFS_FS_CASEFOLD = 1u };   /* 名前を大小文字を区別せずに引く(D6。SMB の FileFsAttributeInformation に効く)*/

enum {
    VFS_OP_LOOKUP = 1, VFS_OP_GETATTR, VFS_OP_SETATTR, VFS_OP_CREATE, VFS_OP_MKDIR, VFS_OP_SYMLINK,
    VFS_OP_LINK, VFS_OP_REMOVE, VFS_OP_RMDIR, VFS_OP_RENAME, VFS_OP_READ, VFS_OP_WRITE, VFS_OP_READDIR,
    VFS_OP_FSSTAT, VFS_OP_READLINK, VFS_OP_ALLOCATE, VFS_OP_MKNOD, VFS_OP_ACCESS,
    /* 拡張属性(段階 5、NFSv4.2 の RFC 8276)。名前は op->name、値は op->buf / op->len。
     *   GETXATTR: 値を buf へ(count = 長さ。入らなければ ERANGE)、無ければ ENODATA
     *   SETXATTR: flags に VFS_XA_CREATE(あれば EEXIST)/ VFS_XA_REPLACE(無ければ ENODATA)
     *   LISTXATTR: off 番目からの名前を buf へ [長さ 1 バイト][名前] の並びで(count = 名前の数、eof)
     *   REMOVEXATTR: 無ければ ENODATA
     * 1 つのファイルの拡張属性は合わせて 1 ブロック(4,064 バイト)まで(ext4 と同じ)。普通のファイルとディレクトリだけ */
    VFS_OP_GETXATTR, VFS_OP_SETXATTR, VFS_OP_LISTXATTR, VFS_OP_REMOVEXATTR,
    /* 段階 5(NFSv4.2):
     *   PUNCH: [off, off+len) を穴にする(大きさは変えない。端の半端なブロックは 0 で埋める。fallocate の PUNCH_HOLE)
     *   SEEK: off から次のデータ(flags 0)/ 穴(flags 1)を探す。結果は off と eof。off が大きさ以上なら ENXIO。
     *         未書き込みの extent は穴として扱う(ext4 と同じ)*/
    VFS_OP_PUNCH, VFS_OP_SEEK,
    /* 段階 5(D7): NFSv4 の ACL。buf は vfs_ace_t の並び。
     *   GETACL: len = 入る数、count = 数。持たなければ ENODATA(呼び出し側が mode から組み立てる)。入らなければ ERANGE
     *   SETACL: len = 数(VFS_ACL_MAX まで、超えれば E2BIG)。持ち主か root だけ(EPERM)。普通のファイルとディレクトリだけ。
     *           mode の rwx は ACL から決め直す(OWNER@ / GROUP@ / EVERYONE@ に許すもの。suid / sgid / sticky は残す)。
     *           SETATTR で mode を変えると ACL は捨てる(ZFS の aclmode=discard と同じ)
     * ACL を持つファイルの権限は ACL で決める(RFC 8881 6.2.1: 先頭から、まだ決まっていないビットを許す / 拒む。
     * 最後まで決まらなければ拒む)。見るのは READ_DATA / WRITE_DATA / EXECUTE(r / w / x に当たるもの)だけ */
    VFS_OP_GETACL, VFS_OP_SETACL,
    /* 段階 9(SMB の名前つきのストリーム): 普通のファイル / ディレクトリは隠れたディレクトリ(ストリームのディレクトリ)を
     * 1 つ持てる。中の普通のファイルがストリーム。名前の木からはたどれない(NFS から見えない)。持ち主が消えると中身ごと消える。
     *   STREAMDIR: fh の持ち主のストリームのディレクトリを out_fh / attr に(dir_attr は持ち主)。無ければ ENOENT、
     *              flags に VFS_SD_CREATE なら作る(mode 0777、持ち主は元の inode と同じ)。権限は見ない(呼ぶ側が持ち主で判定する)。
     *              ストリームのディレクトリの中では LOOKUP / CREATE / REMOVE / RENAME / READDIR / READ / WRITE などが普通に使える */
    VFS_OP_STREAMDIR,
    /* 段階 13.3: 範囲ロックを所有者で判定する。所有者でない FS のロック(vfs_lock_remote が真)だけを vfs_submit で所有者へ送る
     * (所有者の FS のロックは今までどおり vfs_lock_* を直に呼ぶ。FS はこの操作を受けない)。範囲は off 〜 len(len は終わりの位置で、
     * 含む)、持ち主は lk_owner、種類は lk_type(VFS_LK_*)。LOCK / LOCKT が衝突すれば status = VFS_EAGAIN で lkc_* に相手の 1 つ、
     * 表が満ちれば VFS_ENOLCK。LOCK が置けたら、所有者でない側の表にも同じものを写す(持ち主ごとの問い合わせと片付けは写しで答える)*/
    VFS_OP_LOCK, VFS_OP_LOCKT, VFS_OP_LOCKU,
    /* 段階 13.3: 共有の予約(NFSv4 の OPEN の access / deny、NLM の SHARE)を所有者で判定する。引数と結果は vfs_share.h */
    VFS_OP_SHARE,
    /* FS の内側で使う(呼び出し側は使わない) */
    VFS_OP_MOUNT_, VFS_OP_UNMOUNT_, VFS_OP_REAP_, VFS_OP_FREEZE_, VFS_OP_THAW_,
    VFS_OP_FI_,              /* 複数コア: ほかのノードの解放の記録を当てる(段階 12)*/
    VFS_OP_MKINO_,           /* 複数コア: ほかのノードに頼まれて inode を作る(段階 12 の区切り 3。ctx = fs_mkslot_t)*/
    VFS_OP_RESIZE_, VFS_OP_RSZTX_,   /* 拡張と縮小(段階 16.4、fs_resize.c)*/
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
/* 冷えた READDIR+ で、待つ前に inode の読みを出しておく項目の数 */
#define VFS_RDPLUS_AHEAD 24u
#define VFS_RDPLUS_AHEAD_MISS 2u   /* 読みを出すのは 2 つまで(読みを出す手間で 1 回の step が 50 us を超えないように)*/

/* FS の内側の進行の状態(呼び出し側は触らない) */
typedef struct {
    int      state;
    int      wait;
    uint64_t wait_gen, wait_txn;
    uint32_t io_pending;
    volatile uint32_t par_left;   /* 手伝いのコアへ出した写しの残り(kpar、段階 10 の区切り J)*/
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
    uint8_t  lazy;           /* 変えたのが時刻だけ: 確定を待たずに答える(区切り J、WRITE の上書き)*/
    uint8_t  gate;           /* ディレクトリの delegation の門: 1 = 通った(段階 10。通ったら変えているディレクトリの表に載る)、2 = プロトコルのコアに聞いている(段階 29.5a)*/
    uint8_t  gslot;          /* 聞いている枠(段階 29.5a)*/
    uint8_t  snd;            /* 出した送り手の番号(段階 29.5a)*/
    volatile uint8_t fin;    /* ノードが終えた(送り手のコアが止まっても、結果は残っている。段階 29.6c)*/
    uint16_t reg;            /* 送り手の表の番号(段階 29.6c)*/
    uint8_t  rtype;          /* ノード: 送り手へ返すのを待っている知らせの種類(段階 29.5a)*/
    uint64_t txn;
    uint64_t t_submit;
    uint64_t tkt;            /* 段階 12: トークンを初めて待った順の番号(古いほど優先。0 = まだ待っていない)*/
    uint32_t  mrd;            /* トークンか、自分のメタデータの読みの完了を待っている(次に動かすときに下ろす)*/
    uint32_t origin;         /* vfs_op_t の origin を受けたもの */
    uint64_t fwd_tag;        /* vfs_op_t の fwd_tag を受けたもの(段階 13.4)*/
    uint64_t only_ino, only_gen;   /* vfs_op_t の only_* を受けたもの(U16)*/
    struct vfs_op *next, *prev;
    /* 複数コア(段階 12): 送り手だけが触る。ノードは触らない */
    struct vfs_op *fnext, *fprev;
    struct vfs_op *bnext;    /* ノード: 送り手への輪が一杯のときの待ちの鎖(段階 29.5a)*/
    uint8_t  routed;         /* ノードへ送った(完了は送り手へ返す)*/
    uint8_t  fnode;          /* 送ったノード */
    uint16_t lane1;          /* ノード: 数えているレーン + 1(0 = 数えていない。段階 29.3b)*/
    uint64_t fseq;           /* 転送を頼んだ順の番号(vfs_fwd.c。U19)*/
    uint8_t  snap;           /* 送ったスナップショットの番号 + 1(0 = 本体。段階 17.1d)*/
    void    *sh;             /* 送った FS の共有の状態(fs_sh_t)*/
    void    *mk;             /* 段階 12 の区切り 3: inode の作成を頼んでいる枠(fs_mkslot_t)*/
    uint32_t why;            /* 最後に知らせを待った所(fs_file.c / fs_ops.c の行。nodestat wait で出す)*/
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
    const void *slot;        /* 操作が要求の枠の外にあるとき、待っている要求の枠の中の番地(枠の中にあるか、待つ要求が無ければ NULL)*/
    uint64_t  verf;          /* CREATE の VFS_CF_VERF: 排他の作成の verifier */
    uint32_t  mknod_type;    /* MKNOD: VFS_CHR / VFS_BLK / VFS_FIFO / VFS_SOCK */
    uint32_t  rdev_major, rdev_minor;
    uint64_t  off;           /* READ / WRITE / ALLOCATE / READDIR のクッキー */
    uint64_t  len;           /* READ / WRITE / ALLOCATE のバイト数、READDIR / READLINK の buf の大きさ */
    void     *buf;           /* READ / WRITE / READDIR / READLINK */
    /* WRITE のデータが 2 片のとき(区切り O、受信のリングの端で折り返した): [0, split) が buf、[split, len) が buf2。
     * buf2 = NULL なら 1 片(WRITE を出す側は必ず入れる)*/
    const void *buf2;
    uint64_t  split;
    /* 変えた人(段階 10、ディレクトリの delegation): ディレクトリを変えたときに vfs_set_dir_hook の口へそのまま渡す値。
     * 0 = 分からない(NFSv3 / SMB / FS の内側)。NFSv4 は client の番号 + 1。vfs_submit が受け取って 0 に戻す(1 回だけ効く)*/
    uint32_t  origin;
    /* 段階 13.4: 相手側のコントローラから転送された操作の番号(0 = 違う)。FS は変えた txn の記録にこれを残し、引き継いだ側が再生で
     * 「確定済みか」を見分ける(vfs_fwd_committed)。vfs_submit が受け取って 0 に戻す */
    uint64_t  fwd_tag;
    /* U16: REMOVE / RMDIR / RENAME の条件。0 でなければ、name の指すものがこの inode・世代のときだけ行う(違えば ENOENT で、何も変えない)。
     * 開いているものを名前で消す SMB が、名前の変わった後に別のファイルを消さないため。vfs_submit が受け取って 0 に戻す */
    uint64_t  only_ino, only_gen;
    /* 範囲ロック(段階 13.3、VFS_OP_LOCK / LOCKT / LOCKU)*/
    uint64_t  lk_owner;
    uint32_t  lk_type;
    uint32_t  lkc_type;      /* 結果: 衝突した相手(VFS_EAGAIN のとき)*/
    uint64_t  lkc_owner, lkc_start, lkc_end;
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
enum { VFS_XA_CREATE = 1u, VFS_XA_REPLACE = 2u };
enum { VFS_SD_CREATE = 1u, VFS_SD_DROP = 2u };   /* STREAMDIR の flags。DROP = ストリームを全部捨てる(attr = 元の inode)*/   /* STREAMDIR の flags */
#define VFS_XA_INTERNAL 0x01u   /* 名前の先頭がこれの拡張属性はサーバの内側で使う(NFS から名前を受けず、LISTXATTR に出さない。fs_ops.c)*/

#define VFS_MAX_IO (8u * 1024u * 1024u)   /* 1 回の READ / WRITE の上限(段階 10 で 1 MiB → 8 MiB。SMB の MaxRead / MaxWriteSize)*/

typedef uint32_t vfs_fs_t;

/* ディレクトリの中身か属性が変わったときに呼ぶ口(段階 10、NFSv4 のディレクトリの delegation の呼び戻し)。
 * FS のジョブの step の中で、変えた直後に呼ぶ(全部のプロトコルと FS の内側の変更。.snapshot の出入りも)。
 * origin は変えた操作の vfs_op_t の origin。口は軽く(重い仕事は自分のジョブへ回す)。NULL で外す */
/* origin が VFS_ORIGIN_GONE なら、そのディレクトリは消えた(持っている delegation は返せないので捨ててよい)*/
#define VFS_ORIGIN_GONE 0xFFFFFFFFu
typedef void (*vfs_dir_hook_t)(uint64_t fsid, uint64_t ino, uint32_t origin);
vfs_dir_hook_t vfs_set_dir_hook(vfs_dir_hook_t h);   /* 前の口を返す */
/* ディレクトリを変える前の門(段階 10)。ディレクトリを変える操作(CREATE / MKDIR / SYMLINK / MKNOD / LINK / REMOVE / RMDIR /
 * RENAME / SETATTR / SETACL / SETXATTR / REMOVEXATTR)は、始める前に変えるディレクトリ(fh、LINK は fh2、RENAME は両方)ごとに
 * 門に聞き、1 が返る間は待つ(FS のジョブが繰り返し聞く。門は呼び戻しを出して、返るか取り消すまで 1 を返す)。
 * 変える前に待たせるのは、客が delegation を返す途中の GETATTR で新しい change を受けると、自分の変更と見て名前の引きを
 * 確かめ直さなくなるから(後から呼び戻すだけでは古い中身が残る)。NULL で外す */
typedef int (*vfs_dir_gate_t)(uint64_t fsid, uint64_t ino, uint32_t origin);
vfs_dir_gate_t vfs_set_dir_gate(vfs_dir_gate_t g);   /* 前の門を返す */
/* 門を通って変えている途中の操作があるディレクトリか(その間は delegation を渡さない。渡すと変更が後から入る)*/
int vfs_dir_busy(uint64_t fsid, uint64_t ino);
/* ディレクトリの delegation の数を d だけ変える(段階 29.5a)。操作を出すコアは、変えるディレクトリの数が 0 なら門に聞かずに進む。
 * 渡す側は「足す → vfs_dir_busy が 0 なのを見る → 渡す」の順にし、渡さなければ引く(操作の側は「変えている途中の印を付ける → 数を見る」
 * なので、少なくとも一方が相手を見る)。who = 数える側(プロトコルの立て直しで、自分の分だけを 0 に戻す)*/
enum { VFS_DD_NFS4 = 0, VFS_DD_PEER = 1, VFS_DD_N };
void vfs_dir_deleg(uint32_t who, uint64_t fsid, uint64_t ino, int d);
void vfs_dir_deleg_clear(uint32_t who);
uint64_t vfs_dir_gate_waits(void);   /* 門で待たせた操作の数(表示)*/

/* 受けたら 0(完了は done で)。受けられなければ負(done は呼ばない)。 */
/* 段階 13.4: FS id を mount したときに再生した txn に、転送された操作の番号 tag があったか(= 前の所有者で確定済み)*/
/* プロトコルのコアが元へ戻せない所で止まってプロトコルの領域を像へ戻すとき、戻さずに残す変数(段階 29.6b。Makefile の proto_cc は .bss だけを名前を付け替える)*/
#define VFS_KEEP __attribute__((section(".bss.keep")))
int vfs_fwd_committed(vfs_fs_t id, uint64_t tag);
/* 段階 29.5a: どのコアから呼んでもよい(FS のノードが 2 つ以上のとき)。done は呼んだコアで呼ぶ。ノードが 1 つのときと、相方の FS への
 * 転送は、プロトコルのコアだけ(ほかのコアからは -VFS_EINVAL)*/
int vfs_submit(vfs_fs_t fs, vfs_op_t *op);
/* 転送した操作に答える(vfs_fwd.c だけが使う。fs_node.c)*/
void vfs_done_begin(vfs_op_t *op);
void vfs_done_run(vfs_op_t *op);
/* 段階 29.5b: プロトコルの処理をコアごとに分ける運び手のための口。
 *   vfs_any_core      fs への操作をどのコアからでも出せるか(0 = プロトコルのコアだけ: FS のノードが 1 つか、相方の FS)
 *   vfs_core_lost     コア c が止まった。c が出していた操作は、ノードが終えるのを待ってから、プロトコルのコアが引き取る(段階 29.6c):
 *                     終わっていたものは done を呼び、終わらなかったものは出し直す
 *   vfs_core_drained  c が出していた操作を、FS が全部終えたか(終えるまで、操作とデータの置き場を使い直さない)
 *   vfs_core_taken    引き取りが済んだ(止まっていないときも 1)
 *   vfs_done_passed   done の中で、要求を運び手に返す直前に: ここから先で止まっても、done をもう一度呼ばせない
 *   vfs_core_ready    c から操作を出してよいか(引き取りが済み、送り手が動いている)
 *   vfs_lost_ops_each 止まったコアが出したままの、引き取りを待つ操作を順に渡す
 *   vfs_lost_hooks    運び手が差す: ready(c) = コア c の枠と接続の片付けが済んだ(済むまで引き取らない)、taken(op) = 引き取った
 *                     (done を呼ぶ・出し直す直前に、引き取ったコアで)、owns(op) = 操作が要求の枠の中にある(done の途中で止まったら、
 *                     枠の中身も書きかけなので、もう一度は呼ばない。運び手が、その要求を失ったものとして片付ける)
 *   vfs_done_op       コア c が、done の途中で止まった操作(NULL = 無い)
 *   vfs_gate_pass     プロトコルのコアが止まった: 門の答えを待っている操作を通す(delegation は立て直しで全部なくなる)*/
int  vfs_any_core(vfs_fs_t fs);
void vfs_core_lost(unsigned c);
int  vfs_core_drained(unsigned c);
int  vfs_core_ready(unsigned c);
int  vfs_core_taken(unsigned c);
void vfs_done_passed(void);
void vfs_lost_ops_each(void (*fn)(vfs_op_t *op, void *arg), void *arg);
void vfs_lost_hooks(int (*ready)(unsigned c), void (*taken)(vfs_op_t *op), int (*owns)(const vfs_op_t *op));
vfs_op_t *vfs_done_op(unsigned c);
void vfs_gate_pass(void);
/* 区間の中で出した操作は、単位が確定してから送り手に載る(元へ戻された単位は、操作も出していない。段階 29.6c)。送るのは区間を出た後 */
void vfs_submit_late(unsigned core, void *sh, vfs_op_t *op, uint32_t snap, int mine);
void vfs_snd_kick(void);
/* FS の根のハンドル(mount している間。根は作り直さないので世代はいつも 1)。0 = 成功 */
int vfs_root(vfs_fs_t fs, vfs_fh_t *fh);
/* 名前の大小文字(ASCII)を区別しない FS か。所有者でない FS は分からないので 0 */
int vfs_casefold(vfs_fs_t fs);
/* NFS のファイルハンドルの検査値の鍵(FS ごと。変わらない。段階 17.2)。0 = 成功 */
int vfs_fh_key(vfs_fs_t fs, uint8_t key[16]);
const char *vfs_op_name(int type);
/* fsid が FS fs か、その下に読み出し専用で mount したスナップショット(根の .snapshot/<名前>)のものか(段階 7)。
 * vfs_submit はハンドルの fsid でスナップショットの FS へ振り分ける */
int vfs_fsid_ok(vfs_fs_t fs, uint64_t fsid);
#define VFS_SNAPDIR_NAME ".snapshot"
#define VFS_SNAPDIR_INO 0xFFFFFFFFFFFFFF00ull   /* .snapshot の inode 番号(FS_SNAPDIR_INO と同じ)*/

/* 止まりを見つけたときの呼び口(調べ用。プロトコルの見張りが、長く返らない要求を見つけたときに 1 回呼ぶ)。
 * 試験の殻が FS の待ちを書き出す関数を差す。NULL なら何もしない */
extern void (*vfs_stall_hook)(void);

#endif /* VFS_H */
