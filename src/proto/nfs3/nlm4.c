/*=================================================================
 * NLM v4 と NSM のサーバ。説明は nlm.h。
 *
 * 表の引き方(段階 10、PLAN.md 7.1 の区切り D): 1,024 台の客に合わせて客・待ち・共有の表を 1,088 にした。表を頭から
 * 舐めると 1 回の要求や 1 回の step で 50 us を超えるので:
 *   - 客は名前のハッシュの鎖(host_get・SM_NOTIFY の名前)に掛ける。アドレスは影(s_host_ah)に持ち、SM_NOTIFY のときだけ順に見る。
 *   - 待ちは (持ち主, ファイル, 範囲) のハッシュの鎖に掛け、状態(st)ごとのビット表を持つ。st は wait_set でだけ書く
 *     (nlm_wait_t の st は const。直に書けばコンパイラが止める)。待ちの客の番号は影 s_wait_host へ移した。
 *   - 共有はファイルのハッシュの鎖に掛け、使っているかと客の番号は影(s_share_used / s_share_host)へ移した。
 *   - 空きは kpool のビット表。表示の数は数えて持つ。
 *   - 段階 29.4: 待ちと共有の鎖・待っている印・見直しは、ファイルの区画ごと(vfs_part.h)。客は名前のハッシュの組。
 *   - ジョブの見直し(待ちを置き直す・GRANTED の知らせ直し・SM_NOTIFY の送り直し・客の片付け)は、1 回の step で
 *     見る数と送る数を絞り、続きは次の step で行う。
 * 客の片付け(段階 10。knfsd の nlm_gc_hosts と同じ考え): ロック・待ち・共有を何も持たない客の欄は、NLM_HOST_IDLE_US の
 * 間使われなければ空け、NSM の記録(安定記憶の欄)も消す(印を先に消す)。ロックを持つかは範囲ロックの表で確かめる
 * (LOCK を受けたことのある客だけ。1 回の step で 1 客まで)。grace の間と、SM_NOTIFY を送っている間は片付けない。
 * ===============================================================*/
#include "vfs_undo.h"   /* 一番初めに(書き込みの記録。段階 29.6a)*/
#include "nlm.h"
#include "vfs_part.h"
#include "kpool.h"
#include "vfs_stable.h"
#include "nfs_export.h"
#include "rpc.h"
#include "rpcbind.h"
#include "rpc_clnt.h"
#include "vfs_lock.h"
#include "vfs_share.h"
#include "vfs.h"
#include "klib.h"
#include "osal.h"
#include "job.h"

enum {
    NLMPROC4_NULL = 0, NLMPROC4_TEST, NLMPROC4_LOCK, NLMPROC4_CANCEL, NLMPROC4_UNLOCK, NLMPROC4_GRANTED,
    NLMPROC4_TEST_MSG, NLMPROC4_LOCK_MSG, NLMPROC4_CANCEL_MSG, NLMPROC4_UNLOCK_MSG, NLMPROC4_GRANTED_MSG,
    NLMPROC4_TEST_RES, NLMPROC4_LOCK_RES, NLMPROC4_CANCEL_RES, NLMPROC4_UNLOCK_RES, NLMPROC4_GRANTED_RES,
    NLMPROC4_SHARE = 20, NLMPROC4_UNSHARE, NLMPROC4_NM_LOCK, NLMPROC4_FREE_ALL, NLMPROC4_NPROC
};
enum {
    NLM4_GRANTED = 0, NLM4_DENIED = 1, NLM4_DENIED_NOLOCKS = 2, NLM4_BLOCKED = 3, NLM4_DENIED_GRACE_PERIOD = 4,
    NLM4_DEADLCK = 5, NLM4_ROFS = 6, NLM4_STALE_FH = 7, NLM4_FBIG = 8, NLM4_FAILED = 9,
};
enum { SM_NULL = 0, SM_STAT, SM_MON, SM_UNMON, SM_UNMON_ALL, SM_SIMU_CRASH, SM_NOTIFY };
enum { STAT_SUCC = 0, STAT_FAIL = 1 };
#define LM_MAXSTRLEN  1024u
#define MAXNETOBJ_SZ  1024u
#define SM_MAXSTRLEN  1024u
#define NLM_OFFSET_MAX 0x7FFFFFFFFFFFFFFFull   /* knfsd の OFFSET_MAX(loff_t の最大)*/
#define NLM_REGRANT_US 10000000ull

static const char *const s_pname[NLMPROC4_NPROC] = {
    "NULL", "TEST", "LOCK", "CANCEL", "UNLOCK", "GRANTED", "TEST_MSG", "LOCK_MSG", "CANCEL_MSG", "UNLOCK_MSG",
    "GRANTED_MSG", "TEST_RES", "LOCK_RES", "CANCEL_RES", "UNLOCK_RES", "GRANTED_RES", "16", "17", "18", "19",
    "SHARE", "UNSHARE", "NM_LOCK", "FREE_ALL",
};

static uint32_t s_boot_hosts;   /* 起動・引き継ぎで SM_NOTIFY を送った客の数(grace が終わったら 0)*/
#define s_boot_hosts VU_ST(s_boot_hosts)

/* ---- 表 ---- */
typedef struct {
    int       in_use;
    char      name[NLM_NAME_MAX + 1u];
    netaddr_t addr;           /* 客のアドレス(SM_NOTIFY・GRANTED の宛先)*/
    netaddr_t local;          /* 客が繋いできた自分のアドレス(送り元・SM_NOTIFY の mon_name)*/
    int       monitored;      /* LOCK を受けたことがある(再起動で SM_NOTIFY を送る)*/
    int32_t   nsm_state;
    int       stored;         /* 安定記憶に書いた(段階 6)*/
    /* SM_NOTIFY の送り直し(段階 6: 起動した直後はリンクや ARP がまだで届かないことがある。statd と同じく送り直す)。
     * 送り直す印(notify_pending)は段階 10 でビット表 s_host_ntf へ移した */
    uint8_t   notify_inflight;
    uint8_t   may_lock;       /* LOCK を受けたことがある(片付ける前に範囲ロックの表で確かめる。段階 10)*/
    uint32_t  notify_tries;
    uint64_t  notify_next;
    uint64_t  used_t;         /* 最後にこの客の要求を受けた時刻(片付け。段階 10)*/
    int32_t   vstate;         /* 段階 13.4: 0 でなければ SM_NOTIFY でこの状態番号を送る(引き取った IP の客)*/
} nlm_host_t;
#define NLM_NOTIFY_RETRY_US 5000000ull
#define NLM_NOTIFY_TRIES    60u
#define NLM_HOST_IDLE_US    60000000ull   /* 何も持たない客をこの間使われなければ片付ける(段階 10)*/

/* 安定記憶の NSM の区画(段階 6): [0] 状態番号、[64〜] 見張っている客(s_host と同じ番号)*/
typedef struct {
    uint32_t  in_use;
    uint32_t  rsv;
    netaddr_t addr, local;
    char      name[NLM_NAME_MAX + 1u];
} nsm_disk_host_t;
#define NSM_DISK_HOSTS NLM_HOSTS   /* 段階 10、PLAN.md 7.1 の区切り D で 64 から(区画は 384 KiB)*/

enum { W_FREE = 0, W_WAIT, W_GRANTING, W_REGRANT, W_PROBE };   /* W_PROBE: 所有者へ置けるか聞いている(段階 13.3)*/
typedef struct {
    union { const int st; int st_; };   /* 書くのは wait_set だけ(ビット表・鎖・数を一緒に直す。段階 10)*/
    /* 客の番号は影 s_wait_host へ移した(段階 10。客ごとに外すときに 1,088 個の構造体を舐めない)*/
    vfs_lkey_t key;
    uint64_t   owner;
    uint32_t   type;
    uint64_t   start, end;
    int32_t    svid;
    uint64_t   l_offset, l_len;  /* 客が送ったままの範囲(GRANTED に返す)*/
    uint32_t   fhlen, ohlen;
    uint8_t    fh[64];
    uint8_t    oh[NLM_OH_MAX];
    uint32_t   cookie;
    uint32_t   tries;
    uint32_t   vers;             /* 客が LOCK に使った版(GRANTED もその版で送る。knfsd と同じ)*/
    uint64_t   next;             /* W_REGRANT: 次に知らせる時刻 */
} nlm_wait_t;

/* 使っているかと客の番号は影 s_share_used / s_share_host へ移した(段階 10)*/
typedef struct {
    vfs_lkey_t key;
    uint32_t   ohlen;
    uint8_t    oh[NLM_OH_MAX];
    uint32_t   mode, access;
} nlm_share_t;

static nlm_host_t  s_host[NLM_HOSTS];
#define s_host VU_ST(s_host)
static nlm_wait_t  s_wait[NLM_WAITS];
static nlm_share_t s_share[NLM_SHARES];

/* ---- 鎖・影・ビット表(段階 10、PLAN.md 7.1 の区切り D)。鎖は「番号 + 1」を 16 ビットで持つ(0 = 終わり)---- */
#define NLM_HASH 1024u   /* どの鎖の頭も(2 の冪)*/
#define NLM_W(n) (((n) + 63u) / 64u)
_Static_assert(NLM_HOSTS < 0xFFFFu && NLM_WAITS < 0xFFFFu && NLM_SHARES < 0xFFFFu, "番号 + 1 が 16 ビットに入ること");
/* 段階 29.4(vfs_part.h): 客は「客の状態」で、組は名前のハッシュ(名前の鎖の桶 = 組)。待ちと共有は「ファイルの状態」で、鎖の頭と、
 * 待っている印・知らせ直す印・見直しの続きを区画ごとに持つ。空きの印は kpool、区画をまたぐ数は原子的に足す */
_Static_assert(NLM_HASH == VPART_GROUPS && NLM_HOSTS % 64u == 0u && NLM_WAITS % 64u == 0u && NLM_SHARES % 64u == 0u, "桶 = 組");
#define NLM_FHASH 256u   /* 待ち・共有の鎖の頭(区画ごと)*/
static uint16_t s_hn_head[NLM_HASH], s_hn_next[NLM_HOSTS];   /* 客: 名前 */
#define s_hn_head VU_ST(s_hn_head)
static uint32_t s_host_ah[NLM_HOSTS];                        /* 客: アドレスのハッシュ + 1(0 = 空き)。SM_NOTIFY のときに順に見る */
static uint64_t s_host_used[NLM_W(NLM_HOSTS)];
static uint64_t s_host_ntf[NLM_W(NLM_HOSTS)];                /* SM_NOTIFY を送る(送り直す)印 */
static uint32_t s_host_nwait[NLM_HOSTS], s_host_nshare[NLM_HOSTS];
static uint32_t s_nhosts;
static uint16_t s_wh_head[VPART_MAX][NLM_FHASH], s_wh_next[NLM_WAITS];   /* 待ち: (持ち主, ファイル, 範囲) */
static uint16_t s_wait_host[NLM_WAITS];
static uint64_t s_wait_used[NLM_W(NLM_WAITS)];
static struct {
    uint64_t w[NLM_W(NLM_WAITS)], rg[NLM_W(NLM_WAITS)];      /* 待っている / 知らせ直す */
    int      rescan;                                         /* 外れたロックがある */
    uint32_t cur;                                            /* 見直しの続き + 1(0 = 見直していない)*/
    uint32_t note_gen;                                       /* 外れた知らせの数(所有者へ聞いている間に来たかを見る。段階 13.3)*/
    uint32_t rg_cur;
} s_wp[VPART_MAX];
static uint32_t s_nwait_used, s_nwait_w;
static uint16_t s_sh_head[VPART_MAX][NLM_FHASH], s_sh_next[NLM_SHARES];  /* 共有: ファイル */
static uint16_t s_share_host[NLM_SHARES];
static uint64_t s_share_used[NLM_W(NLM_SHARES)];
static uint32_t s_nshares;
#define s_nshares VU_ST(s_nshares)
#define A_INC(v) (void)__atomic_fetch_add(&(v), 1u, __ATOMIC_RELAXED)
#define A_DEC(v) (void)__atomic_fetch_sub(&(v), 1u, __ATOMIC_RELAXED)
static int32_t     s_state = 1;          /* NSM の状態(奇数 = 動いている)*/
#define s_state VU_ST(s_state)
static uint32_t    s_grace_s = NLM_GRACE_S_DEFAULT;
static uint32_t    s_cookie;
static job_t      *s_job;
static struct {
    uint64_t calls[NLMPROC4_NPROC], st[10];
    uint32_t nsm_calls[7], granted_sent, granted_ok, granted_denied, granted_fail, notify_sent, notify_ok, notify_fail,
             notify_rx, freed_by_notify, res_sent, res_fail, no_host, no_wait, host_gc, gc_checks;
} s_st;

/* ---- 小物 ---- */
static uint64_t owner_of(uint32_t host, int32_t svid) { return VFS_LOWN_NLM | ((uint64_t)host << 32) | (uint32_t)svid; }
static int owner_is_nlm(uint64_t o) { return (o >> 56) == (VFS_LOWN_NLM >> 56); }
static uint32_t owner_host(uint64_t o) { return (uint32_t)((o >> 32) & 0xFFFFFFu); }

/* grace はサーバに 1 つ(NFSv4 と共有。vfs_lock の grace)*/
int nlm_in_grace(void) { return vfs_lock_in_grace(ticks_to_us(timer_now())); }

static void ip_str(char *b, uint32_t n, const netaddr_t *a)
{
    if (a->family == NETADDR_V4) ksnprintf(b, n, "%u.%u.%u.%u", a->a[0], a->a[1], a->a[2], a->a[3]);
    else kstrlcpy(b, "::", n);
}

/* ---- ビット表と鎖の小物(段階 10)---- */
static int  bm_get(const uint64_t *bm, uint32_t i) { return (int)((bm[i / 64u] >> (i % 64u)) & 1u); }
static void bm_on(uint64_t *bm, uint32_t i) { (void)kpool_claim(bm, i); }
static void bm_off(uint64_t *bm, uint32_t i) { kpool_off(bm, i); }
/* from 以上で立っている一番小さい番号(無ければ n)*/
static uint32_t bm_next(const uint64_t *bm, uint32_t n, uint32_t from)
{
    while (from < n) {
        const uint64_t w = bm[from / 64u] & (~0ull << (from % 64u));
        if (w) { const uint32_t i = (from & ~63u) + (uint32_t)__builtin_ctzll(w); return i < n ? i : n; }
        from = (from & ~63u) + 64u;
    }
    return n;
}
/* 単方向の鎖から外す(鎖は短い)*/
static void chain_del(uint16_t *head, uint16_t *next, uint32_t i)
{
    uint16_t *pp = head;
    while (*pp && *pp != i + 1u) pp = &next[*pp - 1u];
    if (*pp) *pp = next[i];
    next[i] = 0;
}
static void chain_push(uint16_t *head, uint16_t *next, uint32_t i) { next[i] = *head; *head = (uint16_t)(i + 1u); }

static uint32_t fnv(uint32_t h, const void *p, uint32_t n)
{
    const uint8_t *d = (const uint8_t *)p;
    for (uint32_t i = 0; i < n; i++) { h ^= d[i]; h *= 16777619u; }
    return h;
}
static uint32_t fold(uint32_t h) { return (h ^ (h >> 16)) & (NLM_HASH - 1u); }
static uint32_t name_hash(const void *name, uint32_t nlen) { return fold(fnv(2166136261u, name, nlen)); }
/* アドレスの影: IPv4 は 4 バイトのハッシュ、ほかは 1 つの値(ip_str が "::" と書くもの。SM_NOTIFY の "::" で全部を選ぶため)*/
#define AH_OTHER 0xFFFFFFFFu
static uint32_t addr_hash(const netaddr_t *a) { return a->family == NETADDR_V4 ? (fnv(2166136261u, a->a, 4) & 0x7FFFFFFFu) + 1u : AH_OTHER; }
static uint32_t key_hash(const vfs_lkey_t *k) { return fold((uint32_t)((k->ino * 0x9E3779B97F4A7C15ull ^ k->fsid) >> 32)) % NLM_FHASH; }
static uint32_t wait_hash(uint64_t owner, const vfs_lkey_t *k, uint64_t s, uint64_t e)
{
    const uint64_t v[5] = { owner, k->fsid, k->ino, s, e };
    return fold(fnv(2166136261u, v, sizeof(v))) % NLM_FHASH;
}

/* 客を引く(無ければ作る)。NLM_HOSTS = 空きが無い */
static void host_store(uint32_t hi);
static nsm_disk_host_t *disk_hosts(void);

/* 客を鎖に掛ける(中身を書いた後)/ 外す */
static void host_link(uint32_t hi)
{
    nlm_host_t *h = &s_host[hi];
    chain_push(&s_hn_head[name_hash(h->name, (uint32_t)kstrnlen(h->name, NLM_NAME_MAX + 1u))], s_hn_next, hi);
    s_host_ah[hi] = addr_hash(&h->addr);
    bm_on(s_host_used, hi);   /* host_get からなら、もう取ってある */
    bm_off(s_host_ntf, hi);
    h->used_t = timer_now();
    A_INC(s_nhosts);
}
static void host_unlink(uint32_t hi)
{
    nlm_host_t *h = &s_host[hi];
    if (!h->in_use) return;
    chain_del(&s_hn_head[name_hash(h->name, (uint32_t)kstrnlen(h->name, NLM_NAME_MAX + 1u))], s_hn_next, hi);
    s_host_ah[hi] = 0;
    bm_off(s_host_ntf, hi);
    A_DEC(s_nhosts);
    h->in_use = 0;
    kpool_put(s_host_used, hi);   /* 最後に空ける(ほかのコアがすぐに取る)*/
}

/* 引くだけ。NLM_HOSTS = 居ない */
static uint32_t host_find(const char *name, uint32_t nlen, const netaddr_t *addr, const netaddr_t *local)
{
    if (nlen > NLM_NAME_MAX) nlen = NLM_NAME_MAX;
    /* 名前の鎖で探す(段階 10)。同じ客が何度も居れば前と同じく番号の一番小さいもの */
    uint32_t hit = NLM_HOSTS;
    for (uint16_t j = s_hn_head[name_hash(name, nlen)]; j; j = s_hn_next[j - 1u]) {
        const nlm_host_t *h = &s_host[j - 1u];
        /* 段階 13.4: 客が繋いできた自分のアドレスも比べる(knfsd の nlmsvc_lookup_host と同じ。引き取った相手側の IP に繋いだ客を、
         * 自分の IP に繋いだ同じ客と分け、IP を返すときにその分だけを片付ける)*/
        if (h->in_use && kstrnlen(h->name, NLM_NAME_MAX + 1u) == nlen && kmemcmp(h->name, name, nlen) == 0 &&
            netaddr_eq(&h->addr, addr) && netaddr_eq(&h->local, local) && j - 1u < hit)
            hit = j - 1u;
    }
    if (hit != NLM_HOSTS) s_host[hit].used_t = timer_now();
    return hit;
}
/* 無ければ作る(プロトコルのコアだけ。独占の中で足す)*/
static uint32_t host_get(const char *name, uint32_t nlen, const netaddr_t *addr, const netaddr_t *local)
{
    if (nlen > NLM_NAME_MAX) nlen = NLM_NAME_MAX;
    const uint32_t hit = host_find(name, nlen, addr, local);
    if (hit != NLM_HOSTS) return hit;
    const uint32_t fr = kpool_take(s_host_used, NLM_HOSTS, vpart_from(vpart_client(name_hash(name, nlen)), NLM_W(NLM_HOSTS)));
    if (fr == NLM_HOSTS) { A_INC(s_st.no_host); return NLM_HOSTS; }
    vsec_excl_begin();
    nlm_host_t *h = &s_host[fr];
    kmemset(h, 0, sizeof(*h));
    h->in_use = 1;
    kmemcpy(h->name, name, nlen);
    h->name[nlen] = 0;
    h->addr = *addr;
    h->local = *local;
    host_link(fr);
    vsec_excl_end();
    return fr;
}

/* ---- 引数 ---- */
typedef struct {
    const uint8_t *caller; uint32_t caller_len;
    const uint8_t *fh;     uint32_t fhlen;
    const uint8_t *oh;     uint32_t ohlen;
    int32_t  svid;
    uint64_t l_offset, l_len;
} nlm_lock_t;

/* ver = 呼び出しの版(1 / 3 = 32 ビットの範囲、4)*/
static void get_lock(xdr_dec_t *d, nlm_lock_t *l, uint32_t ver)
{
    l->caller_len = xdr_get_opaque(d, &l->caller, LM_MAXSTRLEN);
    l->fhlen = xdr_get_opaque(d, &l->fh, MAXNETOBJ_SZ);
    if (ver < 4u && l->fhlen != 32u) d->err = 1;   /* 版 1 / 3 のハンドルは NFSv2 の 32 バイトちょうど(knfsd と同じ)*/
    l->ohlen = xdr_get_opaque(d, &l->oh, MAXNETOBJ_SZ);
    l->svid = xdr_get_i32(d);
    if (ver >= 4u) {
        l->l_offset = xdr_get_u64(d);
        l->l_len = xdr_get_u64(d);
    } else {   /* 版 1 / 3: 32 ビット */
        l->l_offset = xdr_get_u32(d);
        l->l_len = xdr_get_u32(d);
    }
}

/* 範囲。0 = 読めた、NLM4_FBIG = loff_t に入らない(knfsd の nlm4svc_retrieve_args と同じ: 始まりが OFFSET_MAX を
 * 超える、または長さ - 1 が OFFSET_MAX - 始まりを超える)。長さ 0 は終わりまで */
static uint32_t range_of(const nlm_lock_t *l, uint64_t *s, uint64_t *e)
{
    if (l->l_offset > NLM_OFFSET_MAX || (l->l_len && l->l_len - 1u > NLM_OFFSET_MAX - l->l_offset)) return NLM4_FBIG;
    *s = l->l_offset;
    *e = l->l_len == 0 ? VFS_LEND : l->l_offset + l->l_len - 1u;
    return 0;
}

/* ハンドルから鍵。0 = 引けた、NLM4_* = 失敗(knfsd の nlm_fopen と同じく、古いハンドルは STALE_FH、形の違う
 * ハンドル・許さない接続元は FAILED)*/
static uint32_t key_of(const nlm_lock_t *l, const rpc_ctx_t *ctx, vfs_lkey_t *k, const nfs_export_t **xo)
{
    const nfs_export_t *x = NULL;
    vfs_fh_t fh;
    const int dr = nfs_fh_decode(l->fh, l->fhlen, &x, &fh);
    if (dr == -2) return NLM4_STALE_FH;
    if (dr != 0) return NLM4_FAILED;
    if (!nfs_export_client_ok(x, &ctx->remote)) return NLM4_FAILED;
    k->fsid = fh.fsid;
    k->ino = fh.ino;
    if (xo) *xo = x;
    return 0;
}

static void put_cookie(xdr_enc_t *r, const uint8_t *c, uint32_t n) { xdr_put_opaque(r, c, n); }

/* 客・鍵・範囲を揃える(knfsd の nlm4svc_retrieve_args と同じ順: 客 -> ファイル -> 範囲)。0 = 揃った */
/* 段階 29.5c: TEST・LOCK・CANCEL・UNLOCK・SHARE・UNSHARE・NM_LOCK は接続を受けたコアで、区間とファイルの区画のロック(vfs_part.h)の
 * 中で行う。次のときは何も変えずに NLM_HOME で戻り、プロトコルのコアが始めからやり直す: 客を表に足す・記録を直す、相手のコントローラが
 * 所有者の FS、客へ知らせている途中の待ち(rpc_clnt を使う)。待ちの見直し・知らせ・客の片付けはプロトコルのコアのジョブが行う */
#define NLM_HOME 0x100u
static int away(const rpc_ctx_t *ctx) { return ctx->call != NULL && ctx->call->away == RPC_AWAY; }
static uint32_t host_of(const rpc_ctx_t *ctx, const uint8_t *name, uint32_t nlen)
{
    return (away(ctx) ? host_find : host_get)((const char *)name, nlen, &ctx->remote, &ctx->local);
}
static uint32_t retrieve(const rpc_ctx_t *ctx, const nlm_lock_t *l, uint32_t *hi, vfs_lkey_t *k, uint64_t *s, uint64_t *e)
{
    *hi = host_of(ctx, l->caller, l->caller_len);
    if (*hi == NLM_HOSTS) return away(ctx) ? NLM_HOME : NLM4_DENIED_NOLOCKS;
    const uint32_t ks = key_of(l, ctx, k, NULL);
    if (ks) return ks;
    if (away(ctx) && vfs_lock_remote(k)) return NLM_HOME;
    return range_of(l, s, e);
}

/* 版 1 / 3 の結果: 0〜4 はそのまま、DEADLCK は DENIED、ほかは DENIED_NOLOCKS(knfsd の cast_status)*/
static uint32_t cast(uint32_t st, uint32_t ver)
{
    if (ver >= 4u || st <= NLM4_DENIED_GRACE_PERIOD) return st;
    return st == NLM4_DEADLCK ? NLM4_DENIED : NLM4_DENIED_NOLOCKS;
}

/* 32 ビットへ(knfsd の loff_t_to_s32: 大きければ INT32_MAX)*/
static uint32_t to_s32(uint64_t v) { return v > 0x7FFFFFFFull ? 0x7FFFFFFFu : (uint32_t)v; }

/* ---- 待ち ---- */
/* 待ちの状態を変える。ビット表・鎖・客ごとの数を一緒に直す(段階 10)。W_FREE から出すときは、先に鍵の欄
 * (owner / key / start / end)と s_wait_host を書いておくこと */
static void wait_set(nlm_wait_t *w, int st)
{
    const uint32_t i = (uint32_t)(w - s_wait);
    const int old = w->st;
    if (old == st) return;
    const uint32_t p = vpart_file(&w->key);
    uint16_t *head = &s_wh_head[p][wait_hash(w->owner, &w->key, w->start, w->end)];
    if (old == W_WAIT) { bm_off(s_wp[p].w, i); A_DEC(s_nwait_w); }
    if (old == W_REGRANT) bm_off(s_wp[p].rg, i);
    if (st == W_WAIT) { bm_on(s_wp[p].w, i); A_INC(s_nwait_w); }
    if (st == W_REGRANT) bm_on(s_wp[p].rg, i);
    if (old == W_FREE) {
        chain_push(head, s_wh_next, i);
        A_INC(s_nwait_used);
        A_INC(s_host_nwait[s_wait_host[i]]);
    }
    w->st_ = st;
    if (st == W_FREE) {
        chain_del(head, s_wh_next, i);
        A_DEC(s_nwait_used);
        if (s_host_nwait[s_wait_host[i]]) A_DEC(s_host_nwait[s_wait_host[i]]);
        kpool_put(s_wait_used, i);   /* 最後に空ける */
    }
}

/* 組 g の待ちと共有を渡す(vfs_part.h)。客は名前の鎖の桶が組なので、つなぎ直すものが無い */
static void nlm_move(uint32_t kind, uint32_t g, uint32_t from, uint32_t to)
{
    if (kind != VPART_FILE) return;
    int any = 0;
    if (s_nwait_used)
        for (uint32_t i = bm_next(s_wait_used, NLM_WAITS, 0); i < NLM_WAITS; i = bm_next(s_wait_used, NLM_WAITS, i + 1u)) {
            nlm_wait_t *w = &s_wait[i];
            if (vpart_kgrp(&w->key) != g || w->st == W_FREE) continue;
            const uint32_t h = wait_hash(w->owner, &w->key, w->start, w->end);
            chain_del(&s_wh_head[from][h], s_wh_next, i);
            chain_push(&s_wh_head[to][h], s_wh_next, i);
            if (w->st == W_WAIT) { bm_off(s_wp[from].w, i); bm_on(s_wp[to].w, i); any = 1; }
            if (w->st == W_REGRANT) { bm_off(s_wp[from].rg, i); bm_on(s_wp[to].rg, i); }
        }
    if (any) s_wp[to].rescan = 1;   /* 前の区画で見直しの途中だったかもしれない: 受け取った側で見直す */
    s_wp[to].note_gen++;            /* 所有者へ聞いている途中のもの: 知らせを逃したとみて、もう一度聞く */
    if (s_nshares)
        for (uint32_t i = bm_next(s_share_used, NLM_SHARES, 0); i < NLM_SHARES; i = bm_next(s_share_used, NLM_SHARES, i + 1u)) {
            if (vpart_kgrp(&s_share[i].key) != g) continue;
            chain_del(&s_sh_head[from][key_hash(&s_share[i].key)], s_sh_next, i);
            chain_push(&s_sh_head[to][key_hash(&s_share[i].key)], s_sh_next, i);
        }
}

static void wait_free(nlm_wait_t *w)
{
    if (w->st != W_WAIT) rpc_clnt_cancel_ctx(w);   /* 待っているだけなら、出した呼び出しは無い */
    wait_set(w, W_FREE);
}

static nlm_wait_t *wait_find(uint64_t owner, const vfs_lkey_t *k, uint64_t s, uint64_t e)
{
    /* (持ち主, ファイル, 範囲) の鎖で探す(段階 10)*/
    nlm_wait_t *hit = NULL;
    for (uint16_t j = s_wh_head[vpart_file(k)][wait_hash(owner, k, s, e)]; j; j = s_wh_next[j - 1u]) {
        nlm_wait_t *w = &s_wait[j - 1u];
        if (w->st != W_FREE && w->owner == owner && w->key.fsid == k->fsid && w->key.ino == k->ino && w->start == s &&
            w->end == e && (hit == NULL || w < hit))
            hit = w;
    }
    return hit;
}

/* ロックが外れた: 同じ区画の待ちだけを見直す(待ちの相手は同じファイルのロックなので、ほかの区画の待ちには関わらない)*/
static void on_unlock(const vfs_lkey_t *k) { const uint32_t p = vpart_file(k); __atomic_store_n(&s_wp[p].rescan, 1, __ATOMIC_RELAXED); A_INC(s_wp[p].note_gen); }

/* ---- 所有者でない FS のロック(段階 13.3)----
 * TEST / LOCK は所有者へ聞いて答える(RPC_ASYNC で後から答える。*_MSG は答えを *_RES で送る)。待つロックの置き直しも所有者へ聞く */
#define NLM_AOPS 256u
enum { A_TEST = 1, A_LOCK, A_PROBE, A_SHARE };
typedef struct {
    vfs_op_t    op;
    int         kind;
    rpc_call_t *call;            /* 後で答える呼び出し(*_MSG なら NULL)*/
    netaddr_t   local, remote;   /* *_MSG: *_RES を送る先 */
    uint32_t    proc, vers;
    uint32_t    hi, block, note_gen, widx, wcookie;
    uint32_t    ckn, fhlen, ohlen;
    int32_t     svid;
    uint64_t    l_offset, l_len;
    uint8_t     ck[32];
    uint8_t     fh[64];
    uint8_t     oh[NLM_OH_MAX];
} nlm_aop_t;
static nlm_aop_t s_aop[NLM_AOPS];
static uint64_t  s_aop_used[NLM_AOPS / 64u];
static struct { uint64_t test, lock, probe, share, busy, udp; } s_ast;

static nlm_aop_t *aop_get(void)
{
    const uint32_t i = kpool_take(s_aop_used, NLM_AOPS, 0);
    if (i < NLM_AOPS) { kmemset(&s_aop[i], 0, sizeof(s_aop[i])); return &s_aop[i]; }
    s_ast.busy++;
    return NULL;
}
static void aop_put(nlm_aop_t *a) { kpool_put(s_aop_used, (uint32_t)(a - s_aop)); }
static void aop_done(vfs_op_t *op);
static int aop_submit(nlm_aop_t *a, const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t s, uint64_t e, int vt)
{
    a->op.type = vt;
    a->op.fh.fsid = k->fsid;
    a->op.fh.ino = k->ino;
    a->op.lk_owner = owner;
    a->op.lk_type = type;
    a->op.off = s;
    a->op.len = e;
    a->op.done = aop_done;
    a->note_gen = s_wp[vpart_file(k)].note_gen;
    if (vfs_lock_submit(&a->op) != 0) { aop_put(a); return -1; }
    return 0;
}

static void granted_done(void *ctx, int st, xdr_dec_t *res);

/* 置けた待ちを客に知らせる(GRANTED。引数は nlm4_testargs)*/
static void send_granted(nlm_wait_t *w)
{
    const nlm_host_t *h = &s_host[s_wait_host[w - s_wait]];
    uint8_t a[RPC_CLNT_ARGS_MAX];
    xdr_enc_t e;
    xdr_enc_init(&e, a, sizeof(a));
    uint8_t ck[8];
    kst_be32(ck, w->cookie);
    kst_be32(ck + 4, (uint32_t)(w - s_wait));
    xdr_put_opaque(&e, ck, 8);
    xdr_put_bool(&e, w->type == VFS_LK_WRITE);
    char me[64];
    ip_str(me, sizeof(me), &h->local);
    xdr_put_string(&e, me);
    xdr_put_opaque(&e, w->fh, w->fhlen);
    xdr_put_opaque(&e, w->oh, w->ohlen);
    xdr_put_u32(&e, (uint32_t)w->svid);
    if (w->vers >= 4u) { xdr_put_u64(&e, w->l_offset); xdr_put_u64(&e, w->l_len); }
    else { xdr_put_u32(&e, (uint32_t)w->l_offset); xdr_put_u32(&e, (uint32_t)w->l_len); }
    wait_set(w, W_GRANTING);
    w->tries++;
    s_st.granted_sent++;
    if (e.err || rpc_clnt_call(&h->local, &h->addr, 0, NLM_PROG, w->vers, NLMPROC4_GRANTED, a, e.len, granted_done, w) != 0) {
        wait_set(w, W_REGRANT);
        w->next = timer_now();
        s_st.granted_fail++;
    }
}

static void granted_answer(nlm_wait_t *w, int st, xdr_dec_t *res)
{
    if (st == 0 && res != NULL) {
        const uint8_t *c;
        (void)xdr_get_opaque(res, &c, MAXNETOBJ_SZ);
        const uint32_t stat = xdr_get_u32(res);
        if (!res->err && stat == NLM4_GRANTED) { s_st.granted_ok++; wait_free(w); return; }
        if (!res->err) {
            /* 客がもう待っていない: 置いたロックを外す(knfsd も同じ)*/
            s_st.granted_denied++;
            (void)vfs_lock_unlock_any(&w->key, w->owner, w->start, w->end);
            wait_free(w);
            return;
        }
    }
    s_st.granted_fail++;
    if (w->tries >= 30u) { wait_free(w); return; }   /* 5 分知らせて答えが無ければ諦める(ロックは残す)*/
    wait_set(w, W_REGRANT);
    w->next = timer_now();
}

static void granted_done(void *ctx, int st, xdr_dec_t *res)
{
    nlm_wait_t *w = (nlm_wait_t *)ctx;
    if (w->st != W_GRANTING) return;   /* この状態から変えるのはプロトコルのコアだけ */
    const vfs_lkey_t k = w->key;
    const uint32_t p = vpart_flock(&k);
    granted_answer(w, st, res);
    vpart_funlock(p);
}

/* 外れたロックがあったら、待ちを番号の小さい順に置き直してみる。1 回の step で置いてみるのは NLM_RESCAN_N 個まで
 * (段階 10、PLAN.md 7.1 の区切り D: 1,088 個の待ちを 1 step で全部置き直すと 50 us を超える)。続きは次の step。
 * 見直しの途中でまた外れたら、今の見直しを終えてから頭からもう 1 回 */
#define NLM_RESCAN_N 16u
/* 区画 p の分(ロックの中)。戻り値 = 見た数 */
static uint32_t rescan(uint32_t p, uint32_t max)
{
    if (s_wp[p].cur == 0) {
        if (!s_wp[p].rescan) return 0;
        s_wp[p].rescan = 0;
        s_wp[p].cur = 1;
    }
    uint32_t n = 0;
    for (; n < max; n++) {
        const uint32_t i = bm_next(s_wp[p].w, NLM_WAITS, s_wp[p].cur - 1u);
        s_wp[p].cur = i == NLM_WAITS ? 0u : i + 2u;
        if (i == NLM_WAITS) return n;
        nlm_wait_t *w = &s_wait[i];
        if (vfs_lock_remote(&w->key)) {
            nlm_aop_t *a = aop_get();
            if (a == NULL) { s_wp[p].rescan = 1; return n; }   /* 空きが出たら見直し直す */
            a->kind = A_PROBE;
            a->widx = i;
            a->wcookie = w->cookie;
            wait_set(w, W_PROBE);
            s_ast.probe++;
            if (aop_submit(a, &w->key, w->owner, w->type, w->start, w->end, VFS_OP_LOCK) != 0) { wait_set(w, W_WAIT); s_wp[p].rescan = 1; return n; }
            continue;
        }
        const int r = vfs_lock_set(&w->key, w->owner, w->type, w->start, w->end, NULL);
        if (r == 0) send_granted(w);
    }
    return n;
}

/* ---- 客ごとに全部外す ---- */
typedef struct { const uint8_t *hosts; } host_set_t;
static int pred_hosts(uint64_t o, void *arg)
{
    const uint8_t *set = (const uint8_t *)arg;
    return owner_is_nlm(o) && owner_host(o) < NLM_HOSTS && set[owner_host(o)];
}

/* 共有を空ける(段階 10: 影と鎖を一緒に直す)*/
static void share_free(uint32_t i)
{
    if (!bm_get(s_share_used, i)) return;
    /* 段階 13.3: 所有者でない FS の共有なら、所有者の表からも外させる(答えは待たない)*/
    if (vfs_share_remote(&s_share[i].key)) vfs_share_send(&s_share[i].key, VFS_SOWN_NLM | i, 0, 0);
    chain_del(&s_sh_head[vpart_file(&s_share[i].key)][key_hash(&s_share[i].key)], s_sh_next, i);
    if (s_host_nshare[s_share_host[i]]) A_DEC(s_host_nshare[s_share_host[i]]);
    A_DEC(s_nshares);
    kpool_put(s_share_used, i);
}

static uint32_t release_hosts(const uint8_t *set)   /* 独占の中 */
{
    uint32_t n = vfs_lock_release_if(pred_hosts, (void *)set);
    /* 使っている待ち・共有だけをビット表でたどり、客の番号は影で見る(段階 10)*/
    for (uint32_t i = bm_next(s_wait_used, NLM_WAITS, 0); i < NLM_WAITS; i = bm_next(s_wait_used, NLM_WAITS, i + 1u))
        if (set[s_wait_host[i]]) wait_free(&s_wait[i]);
    for (uint32_t i = bm_next(s_share_used, NLM_SHARES, 0); i < NLM_SHARES; i = bm_next(s_share_used, NLM_SHARES, i + 1u))
        if (set[s_share_host[i]]) { share_free(i); n++; }
    return n;
}

/* "a.b.c.d"(数字と点だけ、4 つ、各 0〜255)なら 1。SM_NOTIFY の名前がアドレスの文字列のときの候補の鎖を選ぶだけで、
 * 当たりの判定は前と同じ ip_str との比べ(先頭の 0 などはそこで外れる)*/
static int parse_v4(const uint8_t *s, uint32_t n, netaddr_t *out)
{
    uint32_t part = 0, v = 0, digits = 0;
    kmemset(out, 0, sizeof(*out));
    out->family = NETADDR_V4;
    for (uint32_t i = 0; i <= n; i++) {
        if (i == n || s[i] == '.') {
            if (digits == 0 || part > 3u) return 0;
            out->a[part++] = (uint8_t)v;
            v = 0; digits = 0;
            continue;
        }
        if (s[i] < '0' || s[i] > '9' || ++digits > 3u) return 0;
        v = v * 10u + (uint32_t)(s[i] - '0');
        if (v > 255u) return 0;
    }
    return part == 4u;
}

/* 名前で客を選んで全部外す: caller_name が同じ客と、アドレスの文字列が同じ客(knfsd は既定で客をアドレスの文字列で
 * 見張り、statd は名前を引いてアドレスで比べる)。送り元のアドレスだけでは選ばない(関係の無い名前の SM_NOTIFY で
 * 外さない。knfsd の statd も同じ)*/
static uint32_t release_by_name(const uint8_t *name, uint32_t nlen, int32_t state)
{
    vsec_excl_begin();
    uint8_t set[NLM_HOSTS];
    kmemset(set, 0, sizeof(set));
    const uint32_t full = nlen;
    if (nlen > NLM_NAME_MAX) nlen = NLM_NAME_MAX;
    int any = 0;
    /* 候補は名前の鎖と、名前がアドレスの文字列("a.b.c.d" か "::")ならそのアドレスの影(段階 10・29.4)。当たりの判定は前と同じ */
    netaddr_t a;
    uint32_t ah = 0;
    if (full == 2u && name[0] == ':' && name[1] == ':') ah = AH_OTHER;
    else if (parse_v4(name, full, &a)) ah = addr_hash(&a);
    for (uint16_t j = s_hn_head[name_hash(name, nlen)]; j; j = s_hn_next[j - 1u]) {
        nlm_host_t *h = &s_host[j - 1u];
        if (!h->in_use || kstrnlen(h->name, NLM_NAME_MAX + 1u) != nlen || kmemcmp(h->name, name, nlen) != 0) continue;
        set[j - 1u] = 1; any = 1; h->nsm_state = state;
    }
    for (uint32_t i = 0; ah && i < NLM_HOSTS; i++) {
        nlm_host_t *h = &s_host[i];
        if (s_host_ah[i] != ah || !h->in_use || set[i]) continue;
        char ip[64];
        ip_str(ip, sizeof(ip), &h->addr);
        if (kstrnlen(ip, sizeof(ip)) == nlen && kmemcmp(ip, name, nlen) == 0) { set[i] = 1; any = 1; h->nsm_state = state; }
    }
    const uint32_t n = any ? release_hosts(set) : 0;
    vsec_excl_end();
    return n;
}

/* ---- 手続き ---- */
static void put_res(xdr_enc_t *r, uint32_t ver, const uint8_t *ck, uint32_t ckn, uint32_t stat)
{
    stat = cast(stat, ver);
    put_cookie(r, ck, ckn);
    xdr_put_u32(r, stat);
    if (stat < 10u) A_INC(s_st.st[stat]);
}

static void put_test_denied(xdr_enc_t *r, uint32_t ver, const uint8_t *ck, uint32_t ckn, const vfs_lconf_t *cp);

/* 後で答える手続きを始める。後で答えられない(UDP の TEST / LOCK)か空きが無ければ NULL */
static nlm_aop_t *remote_start(const rpc_ctx_t *ctx, int kind, const uint8_t *ck, uint32_t ckn)
{
    const int msg = ctx->proc >= NLMPROC4_TEST_MSG && ctx->proc <= NLMPROC4_UNLOCK_MSG;
    if (!msg && ctx->call == NULL) { s_ast.udp++; return NULL; }
    if (ckn > sizeof(((nlm_aop_t *)0)->ck)) return NULL;
    nlm_aop_t *a = aop_get();
    if (a == NULL) return NULL;
    a->kind = kind;
    a->call = msg ? NULL : ctx->call;
    a->local = ctx->local;
    a->remote = ctx->remote;
    a->proc = ctx->proc;
    a->vers = ctx->vers;
    a->ckn = ckn;
    kmemcpy(a->ck, ck, ckn);
    return a;
}

/* 手続きの *bad: 1 = 引数を読めない、NLM_LATER = 所有者の答えを待って後で答える */
#define NLM_LATER 2
/* TEST。res は nlm4_testres */
static void do_test(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    const int excl = xdr_get_bool(a);
    nlm_lock_t l;
    get_lock(a, &l, ctx->vers);
    if (a->err) { *bad = 1; return; }
    vfs_lkey_t k;
    uint32_t hi;
    uint64_t s, e;
    const uint32_t rs = retrieve(ctx, &l, &hi, &k, &s, &e);
    if (rs == NLM_HOME) { *bad = (int)NLM_HOME; return; }
    if (rs) { put_res(r, ctx->vers, ck, ckn, rs); return; }
    if (nlm_in_grace()) { put_res(r, ctx->vers, ck, ckn, NLM4_DENIED_GRACE_PERIOD); return; }
    if (vfs_lock_remote(&k)) {
        nlm_aop_t *ap = remote_start(ctx, A_TEST, ck, ckn);
        if (ap == NULL) { put_res(r, ctx->vers, ck, ckn, NLM4_DENIED_NOLOCKS); return; }
        if (aop_submit(ap, &k, owner_of(hi, l.svid), excl ? VFS_LK_WRITE : VFS_LK_READ, s, e, VFS_OP_LOCKT) != 0) {
            put_res(r, ctx->vers, ck, ckn, NLM4_DENIED_NOLOCKS);
            return;
        }
        s_ast.test++;
        *bad = NLM_LATER;
        return;
    }
    vfs_lconf_t c;
    if (!vfs_lock_test(&k, owner_of(hi, l.svid), excl ? VFS_LK_WRITE : VFS_LK_READ, s, e, &c)) {
        put_res(r, ctx->vers, ck, ckn, NLM4_GRANTED);
        return;
    }
    put_test_denied(r, ctx->vers, ck, ckn, &c);
}

static void put_test_denied(xdr_enc_t *r, uint32_t ver, const uint8_t *ck, uint32_t ckn, const vfs_lconf_t *cp)
{
    const vfs_lconf_t c = *cp;
    put_res(r, ver, ck, ckn, NLM4_DENIED);
    /* nlm4_holder: exclusive, svid, oh(knfsd は返さない = 長さ 0), l_offset, l_len(終わりまでは 0)。版 1 / 3 は 32 ビット */
    const uint64_t hl = (c.end == VFS_LEND || c.end == NLM_OFFSET_MAX) ? 0u : c.end - c.start + 1u;
    xdr_put_bool(r, c.type == VFS_LK_WRITE);
    xdr_put_u32(r, owner_is_nlm(c.owner) ? (uint32_t)c.owner : 0u);
    xdr_put_opaque(r, NULL, 0);
    if (ver >= 4u) { xdr_put_u64(r, c.start); xdr_put_u64(r, hl); }
    else { xdr_put_u32(r, to_s32(c.start)); xdr_put_u32(r, to_s32(hl)); }
}

/* 待ちを作る(あれば種類を直す)。答えの番号を返す */
static uint32_t wait_add(nlm_wait_t *w, uint32_t hi, const vfs_lkey_t *k, uint64_t ow, uint32_t type, uint64_t s, uint64_t e,
                         int32_t svid, uint64_t l_offset, uint64_t l_len, const uint8_t *fh, uint32_t fhlen,
                         const uint8_t *oh, uint32_t ohlen, uint32_t ver)
{
    if (w == NULL) {
        const uint32_t wi = kpool_take(s_wait_used, NLM_WAITS, vpart_from(vpart_file(k), NLM_W(NLM_WAITS)));
        if (wi == NLM_WAITS) { A_INC(s_st.no_wait); return NLM4_DENIED_NOLOCKS; }
        w = &s_wait[wi];
        kmemset(w, 0, sizeof(*w));
        s_wait_host[wi] = (uint16_t)hi; w->key = *k; w->owner = ow; w->start = s; w->end = e;
        w->svid = svid; w->l_offset = l_offset; w->l_len = l_len;
        w->fhlen = fhlen > sizeof(w->fh) ? (uint32_t)sizeof(w->fh) : fhlen;
        kmemcpy(w->fh, fh, w->fhlen);
        w->ohlen = ohlen > NLM_OH_MAX ? NLM_OH_MAX : ohlen;
        kmemcpy(w->oh, oh, w->ohlen);
        w->cookie = vundo_seq32(&s_cookie);
        w->vers = ver;
    }
    w->type = type;
    wait_set(w, W_WAIT);
    return NLM4_BLOCKED;
}

/* LOCK / NM_LOCK。res は nlm4_res */
static void do_lock(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad, int nm)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    int block = xdr_get_bool(a);
    const int excl = xdr_get_bool(a);
    nlm_lock_t l;
    get_lock(a, &l, ctx->vers);
    const int reclaim = xdr_get_bool(a);
    const int32_t state = xdr_get_i32(a);
    if (a->err) { *bad = 1; return; }
    if (nm) block = 0;
    vfs_lkey_t k;
    uint32_t hi;
    uint64_t s, e;
    const uint32_t rs = retrieve(ctx, &l, &hi, &k, &s, &e);
    if (rs == NLM_HOME) { *bad = (int)NLM_HOME; return; }
    if (rs) { put_res(r, ctx->vers, ck, ckn, rs); return; }
    const int grace = nlm_in_grace();
    if ((grace && !reclaim) || (!grace && reclaim)) { put_res(r, ctx->vers, ck, ckn, NLM4_DENIED_GRACE_PERIOD); return; }
    if (!nm && away(ctx) && (!s_host[hi].monitored || s_host[hi].nsm_state != state || (!s_host[hi].stored && disk_hosts() != NULL))) {
        *bad = (int)NLM_HOME;   /* 客の記録を直して安定記憶に書く */
        return;
    }
    if (!nm && !away(ctx)) { s_host[hi].monitored = 1; s_host[hi].nsm_state = state; host_store(hi); }
    if (!s_host[hi].may_lock) s_host[hi].may_lock = 1;   /* 片付ける前に範囲ロックの表で確かめる(段階 10)*/
    const uint64_t ow = owner_of(hi, l.svid);
    const uint32_t type = excl ? VFS_LK_WRITE : VFS_LK_READ;
    if (vfs_lock_remote(&k)) {
        const uint32_t pp = vpart_flock(&k);
        nlm_wait_t *pw = wait_find(ow, &k, s, e);
        const int probing = pw && pw->st == W_PROBE && block;
        if (probing) pw->type = type;
        vpart_funlock(pp);
        if (probing) { put_res(r, ctx->vers, ck, ckn, NLM4_BLOCKED); return; }   /* 聞いている途中 */
        nlm_aop_t *ap = remote_start(ctx, A_LOCK, ck, ckn);
        if (ap == NULL) { put_res(r, ctx->vers, ck, ckn, NLM4_DENIED_NOLOCKS); return; }
        ap->hi = hi;
        ap->block = (uint32_t)block;
        ap->svid = l.svid;
        ap->l_offset = l.l_offset;
        ap->l_len = l.l_len;
        ap->fhlen = l.fhlen > sizeof(ap->fh) ? (uint32_t)sizeof(ap->fh) : l.fhlen;
        kmemcpy(ap->fh, l.fh, ap->fhlen);
        ap->ohlen = l.ohlen > NLM_OH_MAX ? NLM_OH_MAX : l.ohlen;
        kmemcpy(ap->oh, l.oh, ap->ohlen);
        if (aop_submit(ap, &k, ow, type, s, e, VFS_OP_LOCK) != 0) { put_res(r, ctx->vers, ck, ckn, NLM4_DENIED_NOLOCKS); return; }
        s_ast.lock++;
        *bad = NLM_LATER;
        return;
    }
    const uint32_t p = vpart_flock(&k);
    nlm_wait_t *w = wait_find(ow, &k, s, e);
    if (w && w->st != W_WAIT && away(ctx)) { vpart_funlock(p); *bad = (int)NLM_HOME; return; }
    const int rc = vfs_lock_set(&k, ow, type, s, e, NULL);
    uint32_t st;
    if (rc == 0) {
        if (w) wait_free(w);   /* 待っていたものが置けた(GRANTED の知らせより先に客が LOCK を送り直した)*/
        st = NLM4_GRANTED;
    } else if (rc < 0) st = NLM4_DENIED_NOLOCKS;
    else if (!block) st = NLM4_DENIED;
    else st = wait_add(w, hi, &k, ow, type, s, e, l.svid, l.l_offset, l.l_len, l.fh, l.fhlen, l.oh, l.ohlen, ctx->vers);
    vpart_funlock(p);
    put_res(r, ctx->vers, ck, ckn, st);
}

static void do_cancel(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    (void)xdr_get_bool(a);   /* block */
    (void)xdr_get_bool(a);   /* exclusive */
    nlm_lock_t l;
    get_lock(a, &l, ctx->vers);
    if (a->err) { *bad = 1; return; }
    if (nlm_in_grace()) { put_res(r, ctx->vers, ck, ckn, NLM4_DENIED_GRACE_PERIOD); return; }
    vfs_lkey_t k;
    uint32_t hi;
    uint64_t s, e;
    const uint32_t rs = retrieve(ctx, &l, &hi, &k, &s, &e);
    if (rs == NLM_HOME) { *bad = (int)NLM_HOME; return; }
    if (rs) { put_res(r, ctx->vers, ck, ckn, rs); return; }
    {
        const uint64_t ow = owner_of(hi, l.svid);
        const uint32_t p = vpart_flock(&k);
        nlm_wait_t *w = wait_find(ow, &k, s, e);
        if (w && w->st != W_WAIT && away(ctx)) { vpart_funlock(p); *bad = (int)NLM_HOME; return; }
        if (w) {
            /* 置いて知らせている途中なら置いたものも外す(客は諦めた)*/
            if (w->st == W_GRANTING || w->st == W_REGRANT) (void)vfs_lock_unlock_any(&k, ow, s, e);
            wait_free(w);
        }
        vpart_funlock(p);
    }
    put_res(r, ctx->vers, ck, ckn, NLM4_GRANTED);
}

static void do_unlock(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    nlm_lock_t l;
    get_lock(a, &l, ctx->vers);
    if (a->err) { *bad = 1; return; }
    if (nlm_in_grace()) { put_res(r, ctx->vers, ck, ckn, NLM4_DENIED_GRACE_PERIOD); return; }
    vfs_lkey_t k;
    uint32_t hi;
    uint64_t s, e;
    const uint32_t rs = retrieve(ctx, &l, &hi, &k, &s, &e);
    if (rs == NLM_HOME) { *bad = (int)NLM_HOME; return; }
    if (rs) { put_res(r, ctx->vers, ck, ckn, rs); return; }
    const int rc = vfs_lock_unlock_any(&k, owner_of(hi, l.svid), s, e);
    put_res(r, ctx->vers, ck, ckn, rc < 0 ? NLM4_DENIED_NOLOCKS : NLM4_GRANTED);
}

/* 客の側の手続き(サーバでは待っている客のロックが無い)*/
static void do_granted(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    (void)xdr_get_bool(a);
    nlm_lock_t l;
    get_lock(a, &l, ctx->vers);
    if (a->err) { *bad = 1; return; }
    put_res(r, ctx->vers, ck, ckn, NLM4_DENIED);
}

/* 段階 13.3: 所有者に断られた仮の共有を戻す(prev = mode | access << 8、0x10000 = 新しく作ったので空ける)*/
static void share_undo(uint32_t i, uint32_t prev)   /* プロトコルのコアだけ(相手が所有者の FS なので)*/
{
    if (i >= NLM_SHARES || !bm_get(s_share_used, i)) return;
    if (prev & 0x10000u) { share_free(i); return; }
    s_share[i].mode = prev & 0xFFu;
    s_share[i].access = (prev >> 8) & 0xFFu;
    if (vfs_share_remote(&s_share[i].key)) vfs_share_send(&s_share[i].key, VFS_SOWN_NLM | i, s_share[i].access, s_share[i].mode);
}

/* 段階 13.3: 相方の客の SHARE を所有者の自分が照らす(自分の客の共有と衝突するか)*/
static int share_check(const vfs_lkey_t *k, uint32_t access, uint32_t mode)
{
    const uint32_t p = vpart_flock(k);
    int hit = 0;
    for (uint16_t j = s_sh_head[vpart_file(k)][key_hash(k)]; j; j = s_sh_next[j - 1u]) {
        const nlm_share_t *s = &s_share[j - 1u];
        if (s->key.fsid != k->fsid || s->key.ino != k->ino) continue;
        if ((s->access & mode) || (s->mode & access)) hit = 1;
    }
    vpart_funlock(p);
    return hit;
}

/* SHARE / UNSHARE。res は nlm4_shareres(cookie, stat, sequence)*/
static void do_share(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad, int un)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    nlm_lock_t l;
    l.caller_len = xdr_get_opaque(a, &l.caller, LM_MAXSTRLEN);
    l.fhlen = xdr_get_opaque(a, &l.fh, MAXNETOBJ_SZ);
    if (ctx->vers < 4u && l.fhlen != 32u) a->err = 1;   /* 版 3 も 32 バイトちょうど */
    l.ohlen = xdr_get_opaque(a, &l.oh, MAXNETOBJ_SZ);
    const uint32_t mode = xdr_get_u32(a);
    const uint32_t access = xdr_get_u32(a);
    const int reclaim = xdr_get_bool(a);
    if (a->err) { *bad = 1; return; }
    uint32_t stat = NLM4_GRANTED;
    const int grace = nlm_in_grace();
    vfs_lkey_t k;
    uint32_t hi = NLM_HOSTS;
    if (un ? grace : (grace && !reclaim)) stat = NLM4_DENIED_GRACE_PERIOD;
    if (stat == NLM4_GRANTED) stat = key_of(&l, ctx, &k, NULL);
    if (stat == NLM4_GRANTED) {
        hi = host_of(ctx, l.caller, l.caller_len);
        if (away(ctx) && (hi == NLM_HOSTS || vfs_lock_remote(&k) || vfs_share_remote(&k))) { *bad = (int)NLM_HOME; return; }
        if (hi == NLM_HOSTS) stat = NLM4_DENIED_NOLOCKS;
    }
    const uint32_t ohn = l.ohlen > NLM_OH_MAX ? NLM_OH_MAX : l.ohlen;
    if (stat == NLM4_GRANTED) {
        const uint32_t p = vpart_flock(&k);
        /* そのファイルの共有だけを鎖で見る(段階 10)。自分のもの(mine)は前と同じく番号の一番大きいもの */
        uint32_t mine = NLM_SHARES;
        for (uint16_t j = s_sh_head[vpart_file(&k)][key_hash(&k)]; j; j = s_sh_next[j - 1u]) {
            const uint32_t i = j - 1u;
            const nlm_share_t *s = &s_share[i];
            if (s->key.fsid != k.fsid || s->key.ino != k.ino) continue;
            if (s_share_host[i] == hi && s->ohlen == ohn && kmemcmp(s->oh, l.oh, ohn) == 0) {
                if (mine == NLM_SHARES || i > mine) mine = i;
                continue;
            }
            if (!un && ((s->access & mode) || (s->mode & access))) stat = NLM4_DENIED;
        }
        /* 段階 13.3: 自分が所有者の FS なら、相方の客の共有とも照らす */
        if (!un && stat == NLM4_GRANTED && vfs_share_peer_conflict(&k, VFS_SOWN_NLM, access, mode)) stat = NLM4_DENIED;
        uint32_t prev = 0x10000u;   /* 所有者に断られたときに戻す値(mode | access << 8、0x10000 = 新しく作った)*/
        if (!un && stat == NLM4_GRANTED && mine != NLM_SHARES) prev = s_share[mine].mode | (s_share[mine].access << 8);
        if (un) {
            if (mine != NLM_SHARES) share_free(mine);
        } else if (stat == NLM4_GRANTED) {
            if (mine == NLM_SHARES) {
                mine = kpool_take(s_share_used, NLM_SHARES, vpart_from(vpart_file(&k), NLM_W(NLM_SHARES)));
                if (mine != NLM_SHARES) {
                    s_share[mine].key = k;
                    s_share_host[mine] = (uint16_t)hi;
                    chain_push(&s_sh_head[vpart_file(&k)][key_hash(&k)], s_sh_next, mine);
                    A_INC(s_host_nshare[hi]);
                    A_INC(s_nshares);
                }
            }
            if (mine == NLM_SHARES) stat = NLM4_DENIED_NOLOCKS;
            else {
                nlm_share_t *m = &s_share[mine];
                m->ohlen = ohn;
                kmemcpy(m->oh, l.oh, ohn);
                m->mode = mode; m->access = access;
            }
        }
        vpart_funlock(p);
        /* 段階 13.3: 所有者でない FS: 置いたもの(仮)を所有者に照らしてもらい、後で答える(断られたら戻す)*/
        if (!un && stat == NLM4_GRANTED && vfs_share_remote(&k)) {
            nlm_aop_t *ap = remote_start(ctx, A_SHARE, ck, ckn);
            if (ap != NULL) {
                ap->widx = mine;
                ap->wcookie = prev;
                ap->op.type = VFS_OP_SHARE;
                ap->op.fh.fsid = k.fsid;
                ap->op.fh.ino = k.ino;
                ap->op.lk_owner = VFS_SOWN_NLM | mine;
                ap->op.lk_type = access | (mode << 8);
                ap->op.done = aop_done;
                if (vfs_share_submit(&ap->op) == 0) { s_ast.share++; *bad = NLM_LATER; return; }
                aop_put(ap);
            }
            share_undo(mine, prev);
            stat = NLM4_DENIED_NOLOCKS;
        }
    }
    put_res(r, ctx->vers, ck, ckn, stat);
    xdr_put_u32(r, 0);   /* sequence */
}

static void do_free_all(xdr_dec_t *a, int *bad)
{
    const uint8_t *nm;
    const uint32_t n = xdr_get_opaque(a, &nm, LM_MAXSTRLEN);
    const int32_t state = xdr_get_i32(a);
    if (a->err) { *bad = 1; return; }
    (void)release_by_name(nm, n, state);
}

/* *_MSG: 手続きを行い、結果を *_RES の呼び出しで客の lockd へ送る。この呼び出し自体の結果は void */
static void res_done(void *ctx, int st, xdr_dec_t *res) { (void)ctx; (void)res; if (st != 0) s_st.res_fail++; }

static int do_msg(rpc_ctx_t *ctx, xdr_dec_t *a, uint32_t proc)
{
    uint8_t out[RPC_CLNT_ARGS_MAX];
    xdr_enc_t e;
    xdr_enc_init(&e, out, sizeof(out));
    int bad = 0;
    switch (proc) {
    case NLMPROC4_TEST_MSG: do_test(ctx, a, &e, &bad); break;
    case NLMPROC4_LOCK_MSG: do_lock(ctx, a, &e, &bad, 0); break;
    case NLMPROC4_CANCEL_MSG: do_cancel(ctx, a, &e, &bad); break;
    case NLMPROC4_UNLOCK_MSG: do_unlock(ctx, a, &e, &bad); break;
    default: do_granted(ctx, a, &e, &bad); break;
    }
    if (bad == 1) return RPC_GARBAGE_ARGS;
    if (bad == NLM_LATER || e.err) return RPC_SUCCESS;   /* 後で答える: 所有者の答えで *_RES を送る */
    s_st.res_sent++;
    if (rpc_clnt_call(&ctx->local, &ctx->remote, 0, NLM_PROG, ctx->vers, proc + 5u, out, e.len, res_done, NULL) != 0) s_st.res_fail++;
    return RPC_SUCCESS;
}

/* 所有者の答え(段階 13.3)。戻り値 = 答える呼び出し(NULL = 無い)*/
static rpc_call_t *aop_finish(vfs_op_t *op)   /* プロトコルのコアで */
{
    nlm_aop_t *a = (nlm_aop_t *)op;
    const int rc = op->status == VFS_OK ? 0 : op->status == VFS_EAGAIN ? 1 : -1;
    const vfs_lkey_t k = { op->fh.fsid, op->fh.ino };
    if (a->kind == A_SHARE) {   /* 段階 13.3: 所有者の答え。断られたら仮に置いたものを戻す */
        if (rc != 0) { const uint32_t p = vpart_flock(&k); share_undo(a->widx, a->wcookie); vpart_funlock(p); }
        put_res(&a->call->enc, a->vers, a->ck, a->ckn, rc == 0 ? NLM4_GRANTED : rc > 0 ? NLM4_DENIED : NLM4_DENIED_NOLOCKS);
        xdr_put_u32(&a->call->enc, 0);   /* sequence */
        return a->call;
    }
    if (a->kind == A_PROBE) {
        const uint32_t p = vpart_flock(&k);
        nlm_wait_t *w = &s_wait[a->widx];
        if (w->st != W_PROBE || w->cookie != a->wcookie) {   /* 待ちが消えた(客が諦めた): 置けたものは外す */
            if (rc == 0) (void)vfs_lock_unlock_any(&k, op->lk_owner, op->off, op->len);
        } else if (rc == 0) send_granted(w);
        else {
            wait_set(w, W_WAIT);
            if (s_wp[p].note_gen != a->note_gen) s_wp[p].rescan = 1;   /* 聞いている間に外れた知らせが来た: もう一度 */
        }
        vpart_funlock(p);
        return NULL;
    }
    uint8_t out[RPC_CLNT_ARGS_MAX];
    xdr_enc_t me;
    xdr_enc_t *r;
    if (a->call) r = &a->call->enc;
    else { xdr_enc_init(&me, out, sizeof(out)); r = &me; }
    if (a->kind == A_TEST) {
        if (rc == 0) put_res(r, a->vers, a->ck, a->ckn, NLM4_GRANTED);
        else if (rc > 0) {
            const vfs_lconf_t c = { op->lkc_owner, op->lkc_type, op->lkc_start, op->lkc_end };
            put_test_denied(r, a->vers, a->ck, a->ckn, &c);
        } else put_res(r, a->vers, a->ck, a->ckn, NLM4_DENIED_NOLOCKS);
    } else {
        const uint32_t p = vpart_flock(&k);
        nlm_wait_t *w = wait_find(op->lk_owner, &k, op->off, op->len);
        if (rc == 0) {
            if (w && w->st != W_GRANTING && w->st != W_REGRANT) wait_free(w);
            put_res(r, a->vers, a->ck, a->ckn, NLM4_GRANTED);
        } else if (rc < 0) put_res(r, a->vers, a->ck, a->ckn, NLM4_DENIED_NOLOCKS);
        else if (!a->block) put_res(r, a->vers, a->ck, a->ckn, NLM4_DENIED);
        else {
            put_res(r, a->vers, a->ck, a->ckn, wait_add(w, a->hi, &k, op->lk_owner, op->lk_type, op->off, op->len, a->svid, a->l_offset,
                                               a->l_len, a->fh, a->fhlen, a->oh, a->ohlen, a->vers));
            if (s_wp[p].note_gen != a->note_gen) s_wp[p].rescan = 1;
        }
        vpart_funlock(p);
    }
    if (a->call) return a->call;
    if (r->err) return NULL;
    s_st.res_sent++;
    if (rpc_clnt_call(&a->local, &a->remote, 0, NLM_PROG, a->vers, a->proc + 5u, out, r->len, res_done, NULL) != 0) s_st.res_fail++;
    return NULL;
}

static void aop_done(vfs_op_t *op)
{
    nlm_aop_t *const a = (nlm_aop_t *)op;
    if (vsec_enter_wait() != 0) return;   /* 全部が立て直される */
    if (a->call) vundo_keep(&a->call->enc, sizeof(a->call->enc));   /* 途中で止まれば、引き取ったコアが初めから行う */
    rpc_call_t *const c = aop_finish(op);
    aop_put(a);
    if (c) rpc_call_finish(c, RPC_SUCCESS);
    vsec_leave();
}

/* GRANTED_RES: 送った GRANTED(_MSG)の答え。cookie の後ろ 4 バイトが待ちの番号 */
static int do_granted_res(xdr_dec_t *a)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    const uint32_t stat = xdr_get_u32(a);
    if (a->err) return RPC_GARBAGE_ARGS;
    if (ckn == 8u) {
        const uint32_t i = kld_be32(ck + 4);
        if (i < NLM_WAITS && s_wait[i].cookie == kld_be32(ck) && s_wait[i].st != W_FREE && s_wait[i].st != W_WAIT) {
            nlm_wait_t *w = &s_wait[i];
            const vfs_lkey_t k = w->key;
            const uint32_t p = vpart_flock(&k);
            if (stat != NLM4_GRANTED) (void)vfs_lock_unlock_any(&w->key, w->owner, w->start, w->end);
            wait_free(w);
            vpart_funlock(p);
        }
    }
    return RPC_SUCCESS;
}

static int nlm_do(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r)
{
    const uint32_t p = ctx->proc;
    int bad = 0;
    /* 手続きの数: 版 1 は 17(0〜16)、版 3 / 4 は 24(0〜23)。16〜19 は使っていない番号で、引数を読めない扱い
     * (knfsd の nlmsvc_proc_unused と同じ答え = GARBAGE_ARGS)*/
    if (p >= (ctx->vers == 1u ? 17u : (uint32_t)NLMPROC4_NPROC)) return RPC_PROC_UNAVAIL;
    if (p > NLMPROC4_GRANTED_RES && p < NLMPROC4_SHARE) return RPC_GARBAGE_ARGS;
    switch (p) {
    case NLMPROC4_NULL: return RPC_SUCCESS;
    case NLMPROC4_TEST: do_test(ctx, a, r, &bad); break;
    case NLMPROC4_LOCK: do_lock(ctx, a, r, &bad, 0); break;
    case NLMPROC4_CANCEL: do_cancel(ctx, a, r, &bad); break;
    case NLMPROC4_UNLOCK: do_unlock(ctx, a, r, &bad); break;
    case NLMPROC4_GRANTED: do_granted(ctx, a, r, &bad); break;
    case NLMPROC4_TEST_MSG: case NLMPROC4_LOCK_MSG: case NLMPROC4_CANCEL_MSG: case NLMPROC4_UNLOCK_MSG:
    case NLMPROC4_GRANTED_MSG:
        return do_msg(ctx, a, p);
    case NLMPROC4_GRANTED_RES: return do_granted_res(a);
    case NLMPROC4_TEST_RES: case NLMPROC4_LOCK_RES: case NLMPROC4_CANCEL_RES: case NLMPROC4_UNLOCK_RES:
        return RPC_SUCCESS;   /* サーバは *_MSG を送らないので来ても捨てる */
    case NLMPROC4_SHARE: do_share(ctx, a, r, &bad, 0); break;
    case NLMPROC4_UNSHARE: do_share(ctx, a, r, &bad, 1); break;
    case NLMPROC4_NM_LOCK: do_lock(ctx, a, r, &bad, 1); break;
    case NLMPROC4_FREE_ALL: do_free_all(a, &bad); break;
    default: return RPC_PROC_UNAVAIL;
    }
    if (bad == 1) return RPC_GARBAGE_ARGS;
    if (bad == (int)NLM_HOME) return RPC_HOME;
    return bad == NLM_LATER ? RPC_ASYNC : RPC_SUCCESS;
}
static int nlm_dispatch(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r)
{
    const uint32_t p = ctx->proc;
    int st;
    if (!away(ctx)) st = nlm_do(ctx, a, r);
    else {
        if (!(p <= NLMPROC4_UNLOCK || (p >= NLMPROC4_SHARE && p <= NLMPROC4_NM_LOCK)) || vsec_enter() != 0) return RPC_HOME;
        st = nlm_do(ctx, a, r);
        vsec_leave();
    }
    if (st != RPC_HOME && p < NLMPROC4_NPROC) A_INC(s_st.calls[p]);
    return st;
}

/* ---- NSM ---- */
static int nsm_dispatch(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r)
{
    const uint32_t p = ctx->proc;
    if (p > SM_NOTIFY) return RPC_PROC_UNAVAIL;
    s_st.nsm_calls[p]++;
    const uint8_t *s;
    switch (p) {
    case SM_NULL: return RPC_SUCCESS;
    case SM_STAT:   /* sm_name -> sm_stat_res。Linux の statd は誰にも STAT_FAIL と自分の状態を返す */
        (void)xdr_get_opaque(a, &s, SM_MAXSTRLEN);
        if (a->err) return RPC_GARBAGE_ARGS;
        xdr_put_u32(r, STAT_FAIL);
        xdr_put_u32(r, (uint32_t)s_state);
        return RPC_SUCCESS;
    case SM_MON:    /* mon -> sm_stat_res。外の機械からは受けない */
        (void)xdr_get_opaque(a, &s, SM_MAXSTRLEN);
        (void)xdr_get_opaque(a, &s, SM_MAXSTRLEN);
        (void)xdr_get_u32(a); (void)xdr_get_u32(a); (void)xdr_get_u32(a);
        (void)xdr_get_fixed(a, 16);
        if (a->err) return RPC_GARBAGE_ARGS;
        xdr_put_u32(r, STAT_FAIL);
        xdr_put_u32(r, (uint32_t)s_state);
        return RPC_SUCCESS;
    case SM_UNMON:  /* mon_id -> sm_stat */
        (void)xdr_get_opaque(a, &s, SM_MAXSTRLEN);
        /* fall through */
    case SM_UNMON_ALL:   /* my_id -> sm_stat */
        (void)xdr_get_opaque(a, &s, SM_MAXSTRLEN);
        (void)xdr_get_u32(a); (void)xdr_get_u32(a); (void)xdr_get_u32(a);
        if (a->err) return RPC_GARBAGE_ARGS;
        xdr_put_u32(r, (uint32_t)s_state);
        return RPC_SUCCESS;
    case SM_SIMU_CRASH:
        return RPC_SUCCESS;
    case SM_NOTIFY: {    /* stat_chge(mon_name, state)-> void: その客は再起動した */
        const uint32_t n = xdr_get_opaque(a, &s, SM_MAXSTRLEN);
        const int32_t state = xdr_get_i32(a);
        if (a->err) return RPC_GARBAGE_ARGS;
        s_st.notify_rx++;
        const uint32_t freed = release_by_name(s, n, state);
        s_st.freed_by_notify += freed;
        osal_log(OSAL_LOG_INFO, "nsm: SM_NOTIFY(状態 %d)を受けた。その客のロックなど %u 個を外した\n", state, freed);
        return RPC_SUCCESS;
    }
    default: return RPC_PROC_UNAVAIL;
    }
}

static const rpc_program_t s_nlm_prog = { NLM_PROG, 1u, 4u, "nlockmgr", nlm_dispatch, 1u << 2, 1 };   /* 版 1 / 3 / 4 */
static const rpc_program_t s_nsm_prog = { NSM_PROG, 1u, 1u, "status", nsm_dispatch, 0, 0 };

static void send_notify(uint32_t hi);
static void host_gc_step(void);

/* ---- ジョブ: 待ちの見直し、知らせ直し、客の片付け ----
 * 段階 10、PLAN.md 7.1 の区切り D: 知らせ直しと SM_NOTIFY の送り直しは、印のビット表を回る位置から順に、1 回の step で
 * 見るのは NLM_LOOK_N 個、送るのは NLM_SEND_N 個まで(1,088 個を毎 step 見て、時刻の来たものを全部送ると 50 us を超える)*/
#define NLM_LOOK_N 64u
#define NLM_SEND_N 8u
static job_result_t nlm_step(job_t *self)
{
    (void)self;
    if (vsec_enter_wait() != 0) return JOB_WAITING;
    /* 段階 29.4: 待ちの見直しと知らせ直しは区画ごと(段階 29.5 で、それぞれのコアが自分の区画だけを見る)。1 回の step の上限は
     * 全部の区画の合計で数え、続きは次の区画から */
    static uint32_t part, ntf_cur;
    const uint32_t np = vpart_n();
    for (uint32_t k = 0, left = NLM_RESCAN_N, look = NLM_LOOK_N, send = NLM_SEND_N; __atomic_load_n(&s_nwait_used, __ATOMIC_RELAXED) && k < np && left; k++) {
        const uint32_t p = part < np ? part : 0u;
        if (s_wp[p].cur == 0u && !__atomic_load_n(&s_wp[p].rescan, __ATOMIC_RELAXED) && bm_next(s_wp[p].rg, NLM_WAITS, 0) == NLM_WAITS) {
            part = p + 1u < np ? p + 1u : 0u;
            continue;
        }
        vpart_lock(VPART_FILE, p);
        left -= rescan(p, left);
        for (uint32_t wrapped = 0; look && send; look--) {
            const uint32_t i = bm_next(s_wp[p].rg, NLM_WAITS, s_wp[p].rg_cur);
            if (i == NLM_WAITS) { const uint32_t c = s_wp[p].rg_cur; s_wp[p].rg_cur = 0; if (c == 0 || wrapped++) break; continue; }
            s_wp[p].rg_cur = i + 1u;
            nlm_wait_t *w = &s_wait[i];
            if (get_us_from(w->next) >= NLM_REGRANT_US) { send_granted(w); send--; }
        }
        vpart_unlock(VPART_FILE, p);
        vsec_point();
        if (left) part = p + 1u < np ? p + 1u : 0u;   /* 上限に当たった区画は、次もそこから */
    }
    for (uint32_t n = 0, sent = 0, wrapped = 0; n < NLM_LOOK_N && sent < NLM_SEND_N; n++) {
        const uint32_t i = bm_next(s_host_ntf, NLM_HOSTS, ntf_cur);
        if (i == NLM_HOSTS) { ntf_cur = 0; if (wrapped++) break; continue; }
        ntf_cur = i + 1u;
        nlm_host_t *h = &s_host[i];
        if (h->in_use && !h->notify_inflight && get_us_from(h->notify_next) >= NLM_NOTIFY_RETRY_US) { send_notify(i); sent++; vsec_point(); }
    }
    vsec_leave();
    host_gc_step();
    if (s_boot_hosts && !nlm_in_grace()) s_boot_hosts = 0;   /* 段階 13.4: grace が終わったら、次の grace を NFSv4 が早く終えてよいように */
    return JOB_WAITING;
}

int nlm_init(void)
{
    vfs_lock_set_notify(on_unlock);
    vfs_share_set_check(VFS_SOWN_NLM, share_check);
    (void)vpart_on_move(nlm_move);
    if (rpc_find_program(NLM_PROG) == NULL && rpc_register(&s_nlm_prog) != 0) return -1;
    if (rpc_find_program(NSM_PROG) == NULL && rpc_register(&s_nsm_prog) != 0) return -1;
    int rc = 0;
    for (uint32_t v = 1; v <= 4u; v++) {
        if (v == 2u) continue;
        rc |= rpcb_add(NLM_PROG, v, RPC_XPRT_TCP, NLM_PORT, "superuser");
        rc |= rpcb_add(NLM_PROG, v, RPC_XPRT_UDP, NLM_PORT, "superuser");
    }
    rc |= rpcb_add(NSM_PROG, 1u, RPC_XPRT_TCP, NLM_PORT, "superuser");
    rc |= rpcb_add(NSM_PROG, 1u, RPC_XPRT_UDP, NLM_PORT, "superuser");
    rc |= rpc_clnt_init(NLM_PORT);
    if (s_job == NULL) s_job = job_spawn(nlm_step, NULL, "nlm");
    return rc | (s_job == NULL);
}

/* ---- 再起動の模擬 ---- */
static void notify_done(void *ctx, int st, xdr_dec_t *res)
{
    (void)res;
    const uint32_t hi = (uint32_t)(uintptr_t)ctx;
    if (st == 0) s_st.notify_ok++; else s_st.notify_fail++;
    if (hi >= NLM_HOSTS) return;
    nlm_host_t *h = &s_host[hi];
    h->notify_inflight = 0;
    if (st == 0 || ++h->notify_tries >= NLM_NOTIFY_TRIES) bm_off(s_host_ntf, hi);
    else h->notify_next = timer_now();   /* NLM_NOTIFY_RETRY_US 後に nlm_step が送り直す */
}

static void send_notify(uint32_t hi)
{
    nlm_host_t *h = &s_host[hi];
    uint8_t a[256];
    xdr_enc_t e;
    xdr_enc_init(&e, a, sizeof(a));
    char me[64];
    ip_str(me, sizeof(me), &h->local);
    xdr_put_string(&e, me);           /* mon_name: 客が mount に使った名前(ここではアドレス)*/
    xdr_put_u32(&e, (uint32_t)(h->vstate ? h->vstate : s_state));
    s_st.notify_sent++;
    h->notify_inflight = 1;
    if (rpc_clnt_call(&h->local, &h->addr, 0, NSM_PROG, 1u, SM_NOTIFY, a, e.len, notify_done, (void *)(uintptr_t)hi) != 0) {
        s_st.notify_fail++;
        h->notify_inflight = 0;
        h->notify_next = timer_now();
    }
}

void nlm_clear(void)
{
    vsec_excl_begin();
    vfs_lock_clear();
    vfs_share_clear_send(VFS_SOWN_NLM);   /* 段階 13.3: 所有者でない FS の共有を所有者の表から外させる */
    for (uint32_t i = bm_next(s_wait_used, NLM_WAITS, 0); i < NLM_WAITS; i = bm_next(s_wait_used, NLM_WAITS, i + 1u)) wait_free(&s_wait[i]);
    kmemset(s_share, 0, sizeof(s_share));
    kmemset(s_sh_head, 0, sizeof(s_sh_head));
    kmemset(s_sh_next, 0, sizeof(s_sh_next));
    kmemset(s_share_used, 0, sizeof(s_share_used));
    kmemset(s_host_nshare, 0, sizeof(s_host_nshare));
    s_nshares = 0;
    vsec_excl_end();
}

/* 見張っている客へ「再起動した」と知らせる(状態番号は s_state)*/
/* now = 0: 印だけ立てて nlm_step に送らせる(起動の処理は RPC の口を開ける前に行うので、rpc_clnt がまだ無い)*/
static uint32_t notify_all_ex(int now)
{
    uint32_t n = 0;
    for (uint32_t i = bm_next(s_host_used, NLM_HOSTS, 0); i < NLM_HOSTS; i = bm_next(s_host_used, NLM_HOSTS, i + 1u)) {
        nlm_host_t *h = &s_host[i];
        if (!h->in_use || !h->monitored) continue;
        /* 同じアドレスの客には 1 回だけ(番号の小さいほう)。同じアドレスの客はアドレスの影で探す(段階 29.4)*/
        int dup = 0;
        for (uint32_t j = 0, ah = s_host_ah[i]; j < i && !dup; j++)
            if (s_host_ah[j] == ah && s_host[j].in_use && s_host[j].monitored && netaddr_eq(&s_host[j].addr, &h->addr) &&
                netaddr_eq(&s_host[j].local, &h->local)) dup = 1;   /* 段階 13.4: mon_name(自分のアドレス)ごとに 1 回 */
        if (dup) continue;
        bm_on(s_host_ntf, i);
        h->notify_tries = 0;
        h->notify_inflight = 0;
        h->notify_next = 0;   /* nlm_step がすぐに送る */
        if (now) send_notify(i);
        n++;
    }
    return n;
}

void nlm_restart(void)
{
    vsec_excl_begin();
    nlm_clear();
    s_state += 2;
    vfs_lock_grace_begin(ticks_to_us(timer_now()), s_grace_s);
    /* 送るのは nlm_step に任せる(段階 10: 1,088 台へ 1 step で送ると 50 us を超える。nlm_step が次の step から
     * 1 回に NLM_SEND_N 台ずつ送る。知らせる客と中身は前と同じ)*/
    const uint32_t n = notify_all_ex(0);
    vsec_excl_end();
    osal_log(OSAL_LOG_INFO, "nlm: 再起動の模擬: 状態 %d、grace %u 秒、SM_NOTIFY を %u 台へ\n", s_state, s_grace_s, n);
}

/* ---- 安定記憶(段階 6)---- */
static nsm_disk_host_t *disk_hosts(void)
{
    uint32_t sz = 0;
    uint8_t *a = (uint8_t *)vfs_stable_area(VFS_ST_NSM, &sz);
    _Static_assert(64u + NSM_DISK_HOSTS * sizeof(nsm_disk_host_t) <= 384u * 1024u, "NSM の区画に入ること");
    return a ? (nsm_disk_host_t *)(void *)(a + 64) : NULL;
}

/* 見張り始めた客を書く(プロトコルのコアで。中身の後に印。応答の前に RPC が確定する)*/
static void host_store(uint32_t hi)
{
    nlm_host_t *h = &s_host[hi];
    nsm_disk_host_t *d = disk_hosts();
    if (h->stored || d == NULL || hi >= NSM_DISK_HOSTS) return;
    nsm_disk_host_t *x = &d[hi];
    kmemset(x, 0, sizeof(*x));
    x->addr = h->addr;
    x->local = h->local;
    kstrlcpy(x->name, h->name, sizeof(x->name));
    const uint32_t off = 64u + hi * (uint32_t)sizeof(*x);
    vfs_stable_write(VFS_ST_NSM, off, (uint32_t)sizeof(*x));
    x->in_use = 1;
    vfs_stable_write(VFS_ST_NSM, off, 4u);
    h->stored = 1;
}

static int s_booted, s_rejoin;
#define s_booted VU_ST(s_booted)
void nlm_set_rejoin(int on) { s_rejoin = on; }
uint32_t nlm_boot_hosts(void) { return s_boot_hosts; }

/* 段階 12: プロトコルを像へ戻した後の立て直し(状態番号を進めて、見張っていた客へ知らせ直す)*/
void nlm_reboot(void)
{
    s_booted = 0;
    nlm_boot(0);
}

void nlm_boot(int fresh)
{
    uint32_t sz = 0;
    uint8_t *a = (uint8_t *)vfs_stable_area(VFS_ST_NSM, &sz);
    nsm_disk_host_t *d = disk_hosts();
    if (a == NULL || d == NULL || s_booted) return;
    s_booted = 1;
    /* 起動のときに 1 回だけ(1,088 件を読み書きする。要求の途中では呼ばれない)*/
    if (fresh) {
        for (uint32_t i = 0; i < NSM_DISK_HOSTS; i++) d[i].in_use = 0;
        vfs_stable_write(VFS_ST_NSM, 64u, NSM_DISK_HOSTS * (uint32_t)sizeof(nsm_disk_host_t));
    }
    /* 状態番号: 前の起動の奇数から 2 進める(初めてなら 1)*/
    int32_t st = 0;
    kmemcpy(&st, a, sizeof(st));
    st = st <= 0 ? 1 : ((st | 1) + 2);
    s_state = st;
    kmemcpy(a, &st, sizeof(st));
    vfs_stable_write(VFS_ST_NSM, 0, sizeof(st));
    uint32_t n = 0;
    vsec_excl_begin();
    if (s_rejoin) {
        /* 段階 13.4: 戻る側。自分の記録は死ぬ前のもの(相手側が引き取って記録し直している)。捨てて、IP を返してもらってから
         * 相手側の記録のコピーから取り込む(今送ると、客の取り戻しが IP をまだ名乗っている相手側へ行く)*/
        for (uint32_t i = 0; i < NSM_DISK_HOSTS; i++) d[i].in_use = 0;
        vfs_stable_write(VFS_ST_NSM, 64u, NSM_DISK_HOSTS * (uint32_t)sizeof(nsm_disk_host_t));
    }
    for (uint32_t i = 0; i < NSM_DISK_HOSTS && i < NLM_HOSTS; i++) {
        if (!d[i].in_use) continue;
        nlm_host_t *h = &s_host[i];
        host_unlink(i);   /* 起動の前に同じ番号に作った客が居れば鎖から外す(前と同じく上書きする)*/
        kmemset(h, 0, sizeof(*h));
        h->in_use = 1;
        kstrlcpy(h->name, d[i].name, sizeof(h->name));
        h->addr = d[i].addr;
        h->local = d[i].local;
        h->monitored = 1;
        h->stored = 1;
        host_link(i);
        n++;
    }
    vfs_stable_fence();
    vsec_excl_end();
    if (n) {
        vfs_lock_grace_begin(ticks_to_us(timer_now()), s_grace_s);
        s_boot_hosts = notify_all_ex(0);
    }
    osal_log(OSAL_LOG_INFO, "nlm: 起動: 状態 %d、見張っていた客 %u(SM_NOTIFY %u 台)%s\n", s_state, n, s_boot_hosts,
             n ? "、grace に入る" : "");
}

void nlm_set_grace(uint32_t sec) { s_grace_s = sec; }

/* ---- 段階 13.4: デュアルコントローラの引き継ぎ ---- */
static int addr_is(const netaddr_t *a, uint32_t ip)
{
    return a->family == NETADDR_V4 && a->a[0] == (uint8_t)(ip >> 24) && a->a[1] == (uint8_t)(ip >> 16) &&
           a->a[2] == (uint8_t)(ip >> 8) && a->a[3] == (uint8_t)ip;
}

uint32_t nlm_takeover(const void *area, uint32_t size, uint32_t ip, int notify)
{
    if (area == NULL || size < 64u + NSM_DISK_HOSTS * (uint32_t)sizeof(nsm_disk_host_t)) {
        osal_log(OSAL_LOG_WARN, "nlm: 相手側の NSM の記録が無い(NFSv3 の客のロックは取り戻せない)\n");
        return 0;
    }
    const uint8_t *a = (const uint8_t *)area;
    int32_t pst = 0;
    kmemcpy(&pst, a, sizeof(pst));
    /* 送る状態番号: 客の statd は同じ mon_name で前と同じ番号を受けても再起動と見ない。同じ IP は 2 台が交互に名乗るので、
     * 両方の番号より大きく、かつ時刻(秒。奇数)より小さくない番号にする(前に送ったものより必ず大きい)*/
    int32_t vst = (pst > s_state ? pst : s_state);
    vst = vst <= 0 ? 3 : ((vst | 1) + 2);
    const int32_t sec = (int32_t)((osal_wallclock_ns() / 1000000000ull) & 0x7FFFFFFEull) | 1;
    if (sec > vst) vst = sec;
    const nsm_disk_host_t *pd = (const nsm_disk_host_t *)(const void *)(a + 64);
    uint32_t n = 0, nf = 0;
    for (uint32_t i = 0; i < NSM_DISK_HOSTS; i++) {
        if (!pd[i].in_use || !addr_is(&pd[i].local, ip)) continue;
        const uint32_t hi = host_get(pd[i].name, (uint32_t)kstrnlen(pd[i].name, NLM_NAME_MAX + 1u), &pd[i].addr, &pd[i].local);
        if (hi == NLM_HOSTS) { nf++; continue; }
        nlm_host_t *h = &s_host[hi];
        h->monitored = 1;
        h->vstate = vst;
        host_store(hi);
        n++;
    }
    vfs_stable_fence();
    osal_log(OSAL_LOG_WARN, "nlm: 相手側の NSM の記録から %u.%u.%u.%u の客 %u を取り込んだ(状態 %d を送る%s)\n", (unsigned)(ip >> 24),
             (unsigned)((ip >> 16) & 0xffu), (unsigned)((ip >> 8) & 0xffu), (unsigned)(ip & 0xffu), n, vst, nf ? "、表が一杯で落とした客がある" : "");
    if (notify && n) (void)nlm_notify_ip(ip);
    return n;
}

uint32_t nlm_notify_ip(uint32_t ip)
{
    uint32_t n = 0;
    for (uint32_t i = bm_next(s_host_used, NLM_HOSTS, 0); i < NLM_HOSTS; i = bm_next(s_host_used, NLM_HOSTS, i + 1u)) {
        nlm_host_t *h = &s_host[i];
        if (!h->in_use || !h->monitored || !h->vstate || !addr_is(&h->local, ip)) continue;
        bm_on(s_host_ntf, i);
        h->notify_tries = 0;
        h->notify_inflight = 0;
        h->notify_next = 0;
        n++;
    }
    if (n) {
        vfs_lock_grace_begin(ticks_to_us(timer_now()), s_grace_s);
        s_boot_hosts += n;   /* NFSv4 が grace を早く終えない(NLM の客の取り戻しの終わりは分からない)*/
    }
    osal_log(OSAL_LOG_WARN, "nlm: %u.%u.%u.%u の客 %u 台へ SM_NOTIFY を送る%s\n", (unsigned)(ip >> 24), (unsigned)((ip >> 16) & 0xffu),
             (unsigned)((ip >> 8) & 0xffu), (unsigned)(ip & 0xffu), n, n ? "、grace に入る" : "");
    return n;
}

uint32_t nlm_release_ip(uint32_t ip)
{
    uint8_t set[NLM_HOSTS];
    kmemset(set, 0, sizeof(set));
    uint32_t nh = 0;
    for (uint32_t i = bm_next(s_host_used, NLM_HOSTS, 0); i < NLM_HOSTS; i = bm_next(s_host_used, NLM_HOSTS, i + 1u))
        if (s_host[i].in_use && addr_is(&s_host[i].local, ip)) { set[i] = 1; nh++; }
    if (nh == 0) return 0;
    vsec_excl_begin();
    const uint32_t freed = release_hosts(set);
    nsm_disk_host_t *d = disk_hosts();
    for (uint32_t i = 0; i < NLM_HOSTS; i++) {
        if (!set[i]) continue;
        if (s_host[i].stored && d && i < NSM_DISK_HOSTS) {
            d[i].in_use = 0;
            vfs_stable_write(VFS_ST_NSM, 64u + i * (uint32_t)sizeof(nsm_disk_host_t), 4u);
        }
        host_unlink(i);
    }
    vsec_excl_end();
    vfs_stable_fence();
    osal_log(OSAL_LOG_WARN, "nlm: %u.%u.%u.%u の客 %u を片付けた(ロックなど %u 個)\n", (unsigned)(ip >> 24), (unsigned)((ip >> 16) & 0xffu),
             (unsigned)((ip >> 8) & 0xffu), (unsigned)(ip & 0xffu), nh, freed);
    return nh;
}

/* ---- 客の片付け(段階 10。knfsd の nlm_gc_hosts と同じ考え)----
 * 回る位置から 1 回の step で NLM_GC_N 客を見る。ロック・待ち・共有を何も持たず、NLM_HOST_IDLE_US の間要求が無く、
 * SM_NOTIFY を送っていない客を空ける。LOCK を受けたことのある客は、範囲ロックの持ち主の組の鎖(vfs_lock_group_any。その客の
 * ロックだけを辿る)でロックが無いことを確かめてから(持っていれば使っている扱いで時刻を進め、次は NLM_HOST_IDLE_US 後)。
 * grace の間は片付けない(取り戻しの LOCK が来る)*/
#define NLM_GC_N 32u
#define NLM_GC_LOCKS 4u   /* 1 回の step でロックの有無を確かめる客(全部の区画の鎖の頭を見るので。段階 29.4)*/
static void host_gc_step(void)
{
    static uint32_t cur;
    uint32_t looks = 0;
    if (nlm_in_grace() || s_nhosts == 0) return;
    for (uint32_t n = 0, wrapped = 0; n < NLM_GC_N; n++) {
        const uint32_t hi = bm_next(s_host_used, NLM_HOSTS, cur);
        if (hi == NLM_HOSTS) { cur = 0; if (wrapped++) return; continue; }
        cur = hi + 1u;
        nlm_host_t *h = &s_host[hi];
        if (!h->in_use || bm_get(s_host_ntf, hi) || h->notify_inflight || s_host_nwait[hi] || s_host_nshare[hi]) continue;
        if (get_us_from(h->used_t) < NLM_HOST_IDLE_US) continue;
        if (looks++ >= NLM_GC_LOCKS) { cur = hi; return; }   /* 続きは次の step */
        /* 見てから外すまでに、ほかのコアがこの客の要求を受けないように、独占の中で見直す(段階 29.5c)*/
        vsec_excl_begin();
        if (s_host_nwait[hi] || s_host_nshare[hi] || get_us_from(h->used_t) < NLM_HOST_IDLE_US) { vsec_excl_end(); continue; }
        if (h->may_lock) {
            s_st.gc_checks++;
            if (vfs_lock_group_any(owner_of(hi, 0))) { h->used_t = timer_now(); vsec_excl_end(); continue; }   /* その客のロックの鎖だけを見る */
        }
        /* NSM の記録を消す(印を先に消す。中身は残してよい。次に使う客が中身を書いてから印を立てる)*/
        nsm_disk_host_t *d = disk_hosts();
        if (h->stored && d && hi < NSM_DISK_HOSTS) {
            d[hi].in_use = 0;
            vfs_stable_write(VFS_ST_NSM, 64u + hi * (uint32_t)sizeof(nsm_disk_host_t), 4u);
        }
        host_unlink(hi);
        vsec_excl_end();
        s_st.host_gc++;
    }
}

/* ---- 表示 ---- */
static int show_lock(const vfs_lkey_t *k, const vfs_lconf_t *l, void *arg)
{
    uint32_t *n = (uint32_t *)arg;
    if ((*n)++ >= 20u) return 1;
    const uint32_t h = owner_is_nlm(l->owner) ? owner_host(l->owner) : 0xFFFFFFu;
    osal_log(OSAL_LOG_INFO, "  ロック ino %llu %s [%llu, %s%llu] 客 %u svid %d\n", (unsigned long long)k->ino,
             l->type == VFS_LK_WRITE ? "書き" : "読み", (unsigned long long)l->start, l->end == VFS_LEND ? "終わり " : "",
             (unsigned long long)(l->end == VFS_LEND ? 0 : l->end), h, (int32_t)(uint32_t)l->owner);
    return 0;
}

void nlm_show(void)
{
    /* 数は数えて持っている(段階 10)*/
    osal_log(OSAL_LOG_INFO, "nlm: 状態 %d、grace %s(%u 秒)、ロック %u、待ち %u(知らせ中 %u)、共有 %u、客 %u(片付けた %u、"
             "片付けの前にロックを確かめた %u)\n", s_state, nlm_in_grace() ? "中" : "外", s_grace_s, vfs_lock_count(), s_nwait_w,
             s_nwait_used - s_nwait_w, s_nshares, s_nhosts, s_st.host_gc, s_st.gc_checks);
    char line[512];
    uint32_t o = 0;
    o += (uint32_t)ksnprintf(line + o, sizeof(line) - o, "nlm: 呼び出し");
    for (uint32_t p = 0; p < NLMPROC4_NPROC; p++)
        if (s_st.calls[p]) o += (uint32_t)ksnprintf(line + o, sizeof(line) - o, " %s %llu", s_pname[p], (unsigned long long)s_st.calls[p]);
    osal_log(OSAL_LOG_INFO, "%s\n", line);
    osal_log(OSAL_LOG_INFO, "nlm: 答え GRANTED %llu / DENIED %llu / NOLOCKS %llu / BLOCKED %llu / GRACE %llu / STALE_FH %llu / FAILED %llu\n",
             (unsigned long long)s_st.st[0], (unsigned long long)s_st.st[1], (unsigned long long)s_st.st[2],
             (unsigned long long)s_st.st[3], (unsigned long long)s_st.st[4], (unsigned long long)s_st.st[7],
             (unsigned long long)s_st.st[9]);
    osal_log(OSAL_LOG_INFO, "nlm: GRANTED の知らせ %u(受けた %u、要らない %u、届かない %u)、*_RES %u(失敗 %u)、客の表が一杯 %u、"
             "待ちの表が一杯 %u\n", s_st.granted_sent, s_st.granted_ok, s_st.granted_denied, s_st.granted_fail, s_st.res_sent,
             s_st.res_fail, s_st.no_host, s_st.no_wait);
    if (s_ast.test || s_ast.lock || s_ast.probe || s_ast.share || s_ast.busy || s_ast.udp)
        osal_log(OSAL_LOG_INFO, "nlm: 所有者へ聞いた TEST %llu / LOCK %llu / 待ちの置き直し %llu / SHARE %llu、空きが無い %llu、UDP で聞けない %llu\n",
                 (unsigned long long)s_ast.test, (unsigned long long)s_ast.lock, (unsigned long long)s_ast.probe,
                 (unsigned long long)s_ast.share, (unsigned long long)s_ast.busy, (unsigned long long)s_ast.udp);
    osal_log(OSAL_LOG_INFO, "nsm: 呼び出し NULL %u / STAT %u / MON %u / UNMON %u / UNMON_ALL %u / SIMU_CRASH %u / NOTIFY %u、"
             "SM_NOTIFY を送った %u(届いた %u、届かない %u)、受けた %u(外した %u)\n", s_st.nsm_calls[0], s_st.nsm_calls[1],
             s_st.nsm_calls[2], s_st.nsm_calls[3], s_st.nsm_calls[4], s_st.nsm_calls[5], s_st.nsm_calls[6], s_st.notify_sent,
             s_st.notify_ok, s_st.notify_fail, s_st.notify_rx, s_st.freed_by_notify);
    for (uint32_t i = 0, shown = 0; i < NLM_HOSTS; i++) {
        const nlm_host_t *h = &s_host[i];
        if (!h->in_use) continue;
        if (++shown > 16u) continue;   /* 1,024 台のときに 1,000 行を出さない(数は上の行にある。段階 10)*/
        char ip[64];
        ip_str(ip, sizeof(ip), &h->addr);
        osal_log(OSAL_LOG_INFO, "  客 %u: %s(%s)%s 状態 %d\n", i, h->name, ip, h->monitored ? " 見張り" : "", h->nsm_state);
    }
    uint32_t n = 0;
    vfs_lock_foreach(show_lock, &n);
}

void nlm_stat_clear(void) { kmemset(&s_st, 0, sizeof(s_st)); }
