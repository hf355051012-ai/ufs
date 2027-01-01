#ifndef NFS4_INT_H
#define NFS4_INT_H
/*=================================================================
 * NFSv4 のサーバの内側の約束(nfs4.c / nfs4_state.c / nfs4_attr.c の間だけ)。
 * ===============================================================*/
#include "nfs4.h"
#include "vfs.h"
#include "vfs_lock.h"
#include "nfs_export.h"
#include "xdr.h"

/* ---- 表の大きさ ---- */
#define N4_CLIENTS   1088u  /* 1,024 台の客 + 余り(段階 10、PLAN.md 7.1 の区切り C)。clientid の下 12 ビット = 番号 */
#define N4_SESSIONS  1088u  /* 1 つ 1 KiB 足らず(応答のキャッシュは共有の置き場。区切り E)。sessionid の 4〜7 バイト目 = 番号 */
/* 段階 10、PLAN.md 7.1 の区切り D: 1,024 台の客がそれぞれ数個の持ち主と十数個の stateid を持てるように広げた。
 * 表を頭から舐めると 1 回の要求で 50 us を超えるので、引き方は ID(stateid の other・持ち主の番号)で直に、
 * ファイル・client・open・持ち主の名前ごとの鎖で、空きはビット表で探す(nfs4_state.c の頭の説明)*/
#define N4_OWNERS    4096u    /* 1 つ約 1 KiB(不透明な値をそのまま持つ)*/
#define N4_STATES    16384u   /* 1 つ約 100 B。鎖は「番号 + 1」を 16 ビットで持つ(0 = 終わり)*/
#define N4_RECLAIM   1088u    /* 再起動の前に状態を持っていた client の記録(安定記憶)。N4_CLIENTS と同じ数 */

/* ---- client ---- */
typedef struct {
    int      in_use;
    int      confirmed;
    uint64_t clientid;
    uint8_t  verf[NFS4_VERIFIER];
    uint32_t ownerlen;
    uint8_t  owner[NFS4_OPAQUE_LIMIT];
    uint32_t uid, gid;           /* EXCHANGE_ID を送った人(AUTH_SYS)。比べる principal */
    uint32_t seq;                /* 次に受ける CREATE_SESSION の csa_sequence */
    uint32_t cs_len;             /* 直前の CREATE_SESSION の応答(再送に返す)*/
    uint8_t  cs_reply[160];
    uint64_t renewed;            /* 最後に lease を延ばした時刻(timer_now)*/
    int      reclaim_ok;         /* grace の間に取り戻してよい(再起動の前に状態を持っていた)*/
    int      reclaim_done;       /* RECLAIM_COMPLETE を受けた */
    int      recorded;           /* 安定記憶に記録した(段階 6。RECLAIM_COMPLETE で書き、client を捨てたら消す)*/
    int      had_state;          /* 何か状態を持った(再起動の記録に残す)*/
    uint32_t revoked;            /* 取り消した delegation で、まだ FREE_STATEID を受けていない数(SEQUENCE の旗)*/
    /* co_ownerid の SHA-256(段階 10、PLAN.md 7.1 の区切り D)。取り戻しの記録は co_ownerid そのものではなくこれで照らす
     * (1 件 2 KiB では 1,088 件が安定記憶の区画に入らない)。n4s_client_set_owner が owner と一緒に書く */
    uint8_t  odig[32];
    uint32_t vsrv;               /* 段階 13.4: 繋いだ仮想サーバ(nfs4_set_vsrv)*/
} n4_client_t;

/* ---- session ---- */
typedef struct {
    uint32_t seqid;
    uint8_t  busy;               /* 処理中 */
    uint8_t  cached;             /* 0 = 何も無い、1 = SEQUENCE だけ、2 = 全部(rc の塊に)*/
    uint16_t len;
    uint16_t rc;                 /* 借りている応答のキャッシュの塊の番号 + 1(0 = 借りていない。n4s_rc_*)*/
} n4_slot_t;

typedef struct {
    int       in_use;
    uint8_t   id[NFS4_SESSIONID];
    uint32_t  client;            /* n4_client_t の番号 */
    uint32_t  nslots, maxops, maxreq, maxresp, maxresp_cached;
    uint32_t  flags;
    uint32_t  back_attrs[6];     /* headerpad, maxreq, maxresp, maxresp_cached, maxops, maxreqs */
    uint32_t  cb_prog;
    /* back channel(段階 5): CB を送る接続と、その資格(CREATE_SESSION / BACKCHANNEL_CTL の最初の項目)*/
    uint64_t  back_conn;         /* 0 = 無い */
    uint32_t  cb_seq;            /* back channel のスロット 0 の次の sequenceid */
    uint32_t  cb_flavor;         /* AUTH_NONE / AUTH_SYS */
    uint32_t  cb_stamp, cb_uid, cb_gid, cb_ngids, cb_gids[16];
    char      cb_machine[64];
    uint32_t  minor;
    n4_slot_t slot[NFS4_SLOTS];
} n4_session_t;

/* ---- 状態の持ち主(open-owner / lock-owner)---- */
enum { N4O_OPEN = 1, N4O_LOCK = 2 };
typedef struct {
    int      in_use;
    uint8_t  kind;
    uint32_t client;
    uint32_t len;
    uint8_t  data[NFS4_OPAQUE_LIMIT];
} n4_owner_t;

/* ---- stateid ---- */
enum { N4S_OPEN = 1, N4S_LOCK = 2, N4S_DELEG = 3 };
/* 鎖の鍵になる欄(段階 10、PLAN.md 7.1 の区切り D)。state はファイル・client・open・持ち主ごとの鎖に掛かるので、
 * これらの欄を後から書き換えると鎖が古くなる。読みは s->client のまま、書きは n4s_state_new が set_ を通してだけ
 * 行う(const の側へ書けばコンパイラが止める)*/
typedef struct {
    uint32_t   client, owner;
    uint32_t   open;             /* lock: 親の open の番号 */
    vfs_lkey_t key;
} n4_stkey_t;

typedef struct {
    int        in_use;           /* nfs4_state.c だけが書く(鎖とビット表を一緒に直すため)*/
    uint8_t    kind;
    uint8_t    closed;           /* CLOSE / FREE_STATEID の後(番号だけ残す)*/
    uint32_t   seqid;
    uint32_t   idx_gen;          /* other の中の世代 */
    union {
        struct { const uint32_t client, owner; const uint32_t open; const vfs_lkey_t key; };
        n4_stkey_t set_;         /* n4s_state_new だけが書く */
    };
    vfs_fh_t   fh;
    uint32_t   exp_id, exp_gen;
    uint32_t   access, deny;     /* open: 共有の予約(OPEN4_SHARE_ACCESS_* / DENY_*)*/
    uint8_t    dtype;            /* delegation: 1 = 読み、2 = 書き、3 = ディレクトリ(N4_DT_DIR、段階 10) */
    uint8_t    recalled, revoked;
    uint64_t   recall_t;         /* CB_RECALL を送った時刻(lease の間に返らなければ取り消す)*/
    uint64_t   d_change;         /* 渡したときの change(CB_GETATTR で変わったかを見る)*/
} n4_state_t;

extern n4_client_t  g_n4_client[N4_CLIENTS];
extern n4_session_t g_n4_session[N4_SESSIONS];
/* セッションの持ち主の影(段階 10): client の番号 + 1(0 = 使っていない)。client ごとのセッションを、1 つ約 100 KiB の
 * セッションの構造体を舐めずに探すため。n4s_session_new / n4s_session_free / n4s_client_free / n4s_restart が書く */
extern uint32_t     g_n4_sess_cl[N4_SESSIONS];
/* セッションの世代(段階 29.5c): 捨てるたびに進む。途中の COMPOUND が、使い回されたセッションに触らないため */
extern uint32_t     g_n4_ses_gen[N4_SESSIONS];
extern n4_owner_t   g_n4_owner[N4_OWNERS];
extern n4_state_t   g_n4_state[N4_STATES];
/* ディレクトリの delegation(段階 10): dtype、生きている数(state_drop が減らし、再起動で 0。0 なら FS の口はすぐ戻る)*/
#define N4_DT_DIR 3u
extern uint32_t     g_n4_ndirdeleg;
extern uint32_t     g_n4_boot;           /* 起動(と再起動の模擬)ごとに変わる値。clientid / stateid / sessionid に入れる */
extern uint8_t      g_n4_write_verf[NFS4_VERIFIER];

/* ---- nfs4_state.c ---- */
void     n4s_init(void);
int      n4s_in_grace(void);
void     n4s_set_grace(uint32_t sec);
uint32_t n4s_grace_sec(void);
void     n4s_restart(void);
uint32_t n4s_lease_left(const n4_client_t *c);
/* 時間で進むもの(lease の切れた client を消す)。nfs4.c のジョブから */
void     n4s_tick(void);

n4_client_t *n4s_client_by_id(uint64_t clientid);
n4_client_t *n4s_client_by_owner(const uint8_t *owner, uint32_t len, int confirmed, uint32_t vsrv);
uint32_t n4s_vsrv_of(const netaddr_t *local);
n4_client_t *n4s_client_new(void);
/* co_ownerid を client に書く(要約 odig も一緒に。段階 10)*/
void     n4s_client_set_owner(n4_client_t *c, const uint8_t *owner, uint32_t len, uint32_t vsrv);
uint32_t n4s_client_index(const n4_client_t *c);
void     n4s_client_free(n4_client_t *c);          /* 状態を全部捨てる */
int      n4s_client_has_state(const n4_client_t *c);
uint32_t n4s_client_sessions(const n4_client_t *c);
void     n4s_renew(n4_client_t *c);
int      n4s_reclaimable(const n4_client_t *c);   /* c の co_ownerid(要約 odig)が取り戻しの記録にあるか */
void     n4s_record(n4_client_t *c);          /* 安定記憶に書く(RECLAIM_COMPLETE。段階 6)*/
void     n4s_reboot(void);                     /* 段階 12: プロトコルを像へ戻した後の立て直し */
void     n4s_boot(int fresh);                 /* 起動したとき: 安定記憶から取り戻せる client を読み、あれば grace へ */

n4_session_t *n4s_session_by_id(const uint8_t id[NFS4_SESSIONID]);
n4_session_t *n4s_session_new(uint32_t client);
void     n4s_session_free(n4_session_t *s);
/* 応答のキャッシュの置き場(区切り E): スロットに塊を借りる(借りていればそのまま。無ければ NULL)/ 返す / 中身 */
uint8_t *n4s_rc_get(n4_slot_t *sl);
void     n4s_rc_put(n4_slot_t *sl);
uint8_t *n4s_rc_data(const n4_slot_t *sl);
void     n4s_rc_set_limit(uint32_t n);

/* 参照を 1 つ持って返す。使い終えたら n4s_owner_put(段階 29.5c。state と参照が無くなれば空く)*/
uint32_t n4s_owner_get(uint32_t client, uint8_t kind, const uint8_t *d, uint32_t len, int create);   /* N4_OWNERS = 無い */

void     n4s_owner_put(uint32_t client, uint32_t oi);

/* 段階 29.5c の決まり: state の関数は、そのファイルの区画のロック(vpart_flock)を持って呼ぶ。client・セッションを作る・捨てるものは
 * 独占(vsec_excl_begin)の中で呼ぶ。n4s_courtesy_expire は、独占の中でなければ捨てずに vsec_want(VSEC_EXCL) を立てる */
/* stateid: 0 = 見つかった(*out)、NFS4ERR_* */
uint32_t n4s_state_find(const nfs4_stateid_t *sid, uint64_t want_client, n4_state_t **out);
/* 作って鎖に掛ける。鍵の欄(client / owner / open / key)はここでだけ決まる(段階 10)。owner は無ければ N4_OWNERS、
 * open は lock のときだけ(ほかは N4_STATES)*/
n4_state_t *n4s_state_new(uint8_t kind, uint32_t client, uint32_t owner, const vfs_lkey_t *key, uint32_t open);
/* 同じファイルの state を順に(段階 10。ファイルのハッシュの鎖をたどる)。最初は prev = NULL、終わりは NULL。
 * 返した state を n4s_state_free で捨てる前に次を取っておくこと */
n4_state_t *n4s_file_next(const vfs_lkey_t *k, const n4_state_t *prev);
/* open に属する lock の state を順に(段階 10。open ごとの鎖)。使い方は n4s_file_next と同じ */
n4_state_t *n4s_open_lock_next(const n4_state_t *open, const n4_state_t *prev);
uint32_t n4s_state_index(const n4_state_t *s);
void     n4s_stateid_of(const n4_state_t *s, nfs4_stateid_t *sid);
void     n4s_state_free(n4_state_t *s);
/* 同じファイルの open で、共有の予約が衝突するか(except は自分の open。NULL 可)*/
int      n4s_share_conflict(const vfs_lkey_t *k, uint32_t access, uint32_t deny, const n4_state_t *except);
int      n4s_share_conflict_local(const vfs_lkey_t *k, uint32_t access, uint32_t deny, const n4_state_t *except);
uint64_t n4s_share_owner(uint32_t oi);
int      n4s_courtesy_expire(uint32_t client);
/* open が持つ lock の stateid があるか(CLOSE の LOCKS_HELD)*/
int      n4s_open_has_locks(const n4_state_t *open);
uint64_t n4s_lock_owner_id(uint32_t owner);        /* vfs_lock の持ち主 */
int      n4s_is_special(const nfs4_stateid_t *sid, int *bypass);   /* 全部 0 / 全部 1 の特別な stateid */

void     n4s_show(void);

/* ---- nfs4_cb.c(back channel の CB)---- */
void     n4cb_init(void);
/* holder の client の session で back channel があるもの(N4_SESSIONS = 無い)*/
uint32_t n4cb_session_of(uint32_t client);
int      n4cb_recall(n4_state_t *d);                       /* 0 = 送った */
/* CB_GETATTR(change と size)。done は答え(ok = 1)か時間切れ(ok = 0)で 1 回だけ呼ぶ。0 = 送った */
int      n4cb_getattr(n4_state_t *d, void (*done)(void *ctx, int ok, uint64_t change, uint64_t size), void *ctx);
void     n4cb_tick(void);
void     n4cb_show(void);

/* ---- nfs4_attr.c ---- */
#define FATTR4_WORDS 3u
typedef struct {
    const vfs_attr_t   *a;
    const vfs_fsstat_t *st;          /* NULL = 無い(空きの属性を求めたら呼び出し側が先に引く)*/
    const uint8_t      *fh;          /* ハンドルの中身(filehandle 属性)*/
    uint32_t            fhlen;
    int                 pseudo;      /* 擬似の根 */
    uint32_t            rdattr_error;
    const vfs_ace_t    *acl;         /* 引いた ACL(NULL = 引いていない: a->has_acl なら acl を返さない、無ければ mode から組み立てる)*/
    uint32_t            nacl;
    uint32_t            minor;       /* その COMPOUND の minorversion */
} n4_attrsrc_t;

/* SETATTR で受けた ACL(段階 5、D7)。buf / cap は呼び出し側が用意する */
typedef struct {
    vfs_ace_t *buf;
    uint32_t   cap;
    uint32_t   n;
    int        present;
} n4_aclin_t;

/* minor = その COMPOUND の minorversion(属性の supported が版で違う: xattr_support は 4.2 だけ。knfsd と同じ。段階 29.4 で引数にした)*/
void     n4a_supported(uint32_t bm[FATTR4_WORDS], uint32_t minor);
int      n4a_needs_fsstat(const uint32_t req[FATTR4_WORDS]);
/* fattr4 を書く(bitmap4 + attrlist4)。返したものだけをビットに立てる */
void     n4a_encode(xdr_enc_t *e, const uint32_t req[FATTR4_WORDS], const n4_attrsrc_t *s);
/* bitmap4 を読む(4 語より長いものは後ろを捨てる)*/
void     n4a_get_bitmap(xdr_dec_t *d, uint32_t bm[FATTR4_WORDS]);
void     n4a_put_bitmap(xdr_enc_t *e, const uint32_t bm[FATTR4_WORDS]);
/* SETATTR / CREATE / OPEN の fattr4 を sattr へ。0 / NFS4ERR_*(ATTRNOTSUPP / INVAL / BADOWNER / BADXDR)。
 * set には受けた属性のビット(attrsset)。atime / mtime の「サーバの時刻」も sattr の印にする */
uint32_t n4a_decode_sattr(xdr_dec_t *d, uint32_t minor, vfs_sattr_t *sa, uint32_t set[FATTR4_WORDS], n4_aclin_t *acl);   /* acl = NULL: acl を受けない(ATTRNOTSUPP)*/
/* owner / owner_group の文字列(数字の文字列、または 名前@ドメイン の固定の表)*/
uint32_t n4a_name_to_id(const uint8_t *s, uint32_t n, int group, uint32_t *id);
uint32_t n4a_type(uint32_t vfs_type);

static inline int bm_has(const uint32_t bm[FATTR4_WORDS], uint32_t n) { return n < 96u && (bm[n / 32u] >> (n % 32u)) & 1u; }
static inline void bm_set(uint32_t bm[FATTR4_WORDS], uint32_t n) { if (n < 96u) bm[n / 32u] |= 1u << (n % 32u); }

enum {
    FATTR4_SUPPORTED_ATTRS = 0, FATTR4_TYPE = 1, FATTR4_FH_EXPIRE_TYPE = 2, FATTR4_CHANGE = 3, FATTR4_SIZE = 4,
    FATTR4_LINK_SUPPORT = 5, FATTR4_SYMLINK_SUPPORT = 6, FATTR4_NAMED_ATTR = 7, FATTR4_FSID = 8,
    FATTR4_UNIQUE_HANDLES = 9, FATTR4_LEASE_TIME = 10, FATTR4_RDATTR_ERROR = 11, FATTR4_ACL = 12,
    FATTR4_ACLSUPPORT = 13, FATTR4_ARCHIVE = 14, FATTR4_CANSETTIME = 15, FATTR4_CASE_INSENSITIVE = 16,
    FATTR4_CASE_PRESERVING = 17, FATTR4_CHOWN_RESTRICTED = 18, FATTR4_FILEHANDLE = 19, FATTR4_FILEID = 20,
    FATTR4_FILES_AVAIL = 21, FATTR4_FILES_FREE = 22, FATTR4_FILES_TOTAL = 23, FATTR4_FS_LOCATIONS = 24,
    FATTR4_HIDDEN = 25, FATTR4_HOMOGENEOUS = 26, FATTR4_MAXFILESIZE = 27, FATTR4_MAXLINK = 28, FATTR4_MAXNAME = 29,
    FATTR4_MAXREAD = 30, FATTR4_MAXWRITE = 31, FATTR4_MIMETYPE = 32, FATTR4_MODE = 33, FATTR4_NO_TRUNC = 34,
    FATTR4_NUMLINKS = 35, FATTR4_OWNER = 36, FATTR4_OWNER_GROUP = 37, FATTR4_QUOTA_AVAIL_HARD = 38,
    FATTR4_QUOTA_AVAIL_SOFT = 39, FATTR4_QUOTA_USED = 40, FATTR4_RAWDEV = 41, FATTR4_SPACE_AVAIL = 42,
    FATTR4_SPACE_FREE = 43, FATTR4_SPACE_TOTAL = 44, FATTR4_SPACE_USED = 45, FATTR4_SYSTEM = 46,
    FATTR4_TIME_ACCESS = 47, FATTR4_TIME_ACCESS_SET = 48, FATTR4_TIME_BACKUP = 49, FATTR4_TIME_CREATE = 50,
    FATTR4_TIME_DELTA = 51, FATTR4_TIME_METADATA = 52, FATTR4_TIME_MODIFY = 53, FATTR4_TIME_MODIFY_SET = 54,
    FATTR4_MOUNTED_ON_FILEID = 55, FATTR4_FS_LAYOUT_TYPES = 62, FATTR4_MODE_SET_MASKED = 74,
    FATTR4_SUPPATTR_EXCLCREAT = 75, FATTR4_FS_CHARSET_CAP = 76, FATTR4_CLONE_BLKSIZE = 77, FATTR4_SPACE_FREED = 78,
    FATTR4_CHANGE_ATTR_TYPE = 79, FATTR4_XATTR_SUPPORT = 82, FATTR4_OPEN_ARGUMENTS = 86,
};

/* ---- 共有の予約 ---- */
enum { OPEN4_SHARE_ACCESS_READ = 1, OPEN4_SHARE_ACCESS_WRITE = 2, OPEN4_SHARE_ACCESS_BOTH = 3,
       OPEN4_SHARE_DENY_NONE = 0, OPEN4_SHARE_DENY_READ = 1, OPEN4_SHARE_DENY_WRITE = 2, OPEN4_SHARE_DENY_BOTH = 3 };

#endif /* NFS4_INT_H */
