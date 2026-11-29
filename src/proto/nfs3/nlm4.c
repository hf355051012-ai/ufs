/*=================================================================
 * NLM v4 と NSM のサーバ。説明は nlm.h。
 * ===============================================================*/
#include "nlm.h"
#include "vfs_stable.h"
#include "nfs_export.h"
#include "rpc.h"
#include "rpcbind.h"
#include "rpc_clnt.h"
#include "vfs_lock.h"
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

/* ---- 表 ---- */
typedef struct {
    int       in_use;
    char      name[NLM_NAME_MAX + 1u];
    netaddr_t addr;           /* 客のアドレス(SM_NOTIFY・GRANTED の宛先)*/
    netaddr_t local;          /* 客が繋いできた自分のアドレス(送り元・SM_NOTIFY の mon_name)*/
    int       monitored;      /* LOCK を受けたことがある(再起動で SM_NOTIFY を送る)*/
    int32_t   nsm_state;
    int       stored;         /* 安定記憶に書いた(段階 6)*/
    /* SM_NOTIFY の送り直し(段階 6: 起動した直後はリンクや ARP がまだで届かないことがある。statd と同じく送り直す)*/
    uint8_t   notify_pending, notify_inflight;
    uint32_t  notify_tries;
    uint64_t  notify_next;
} nlm_host_t;
#define NLM_NOTIFY_RETRY_US 5000000ull
#define NLM_NOTIFY_TRIES    60u

/* 安定記憶の NSM の区画(段階 6): [0] 状態番号、[64〜] 見張っている客(s_host と同じ番号)*/
typedef struct {
    uint32_t  in_use;
    uint32_t  rsv;
    netaddr_t addr, local;
    char      name[NLM_NAME_MAX + 1u];
} nsm_disk_host_t;
#define NSM_DISK_HOSTS 64u

enum { W_FREE = 0, W_WAIT, W_GRANTING, W_REGRANT };
typedef struct {
    int        st;
    uint32_t   host;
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

typedef struct {
    int        in_use;
    uint32_t   host;
    vfs_lkey_t key;
    uint32_t   ohlen;
    uint8_t    oh[NLM_OH_MAX];
    uint32_t   mode, access;
} nlm_share_t;

static nlm_host_t  s_host[NLM_HOSTS];
static nlm_wait_t  s_wait[NLM_WAITS];
static nlm_share_t s_share[NLM_SHARES];
static int32_t     s_state = 1;          /* NSM の状態(奇数 = 動いている)*/
static uint32_t    s_grace_s = NLM_GRACE_S_DEFAULT;
static int         s_rescan;
static uint32_t    s_cookie;
static job_t      *s_job;
static uint32_t    s_vers = 4;           /* いま処理している呼び出しの版(1 / 3 = 32 ビットの範囲、4)*/
static struct {
    uint64_t calls[NLMPROC4_NPROC], st[10];
    uint32_t nsm_calls[7], granted_sent, granted_ok, granted_denied, granted_fail, notify_sent, notify_ok, notify_fail,
             notify_rx, freed_by_notify, res_sent, res_fail, no_host, no_wait;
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

/* 客を引く(無ければ作る)。NLM_HOSTS = 空きが無い */
static void host_store(uint32_t hi);

static uint32_t host_get(const char *name, uint32_t nlen, const netaddr_t *addr, const netaddr_t *local)
{
    if (nlen > NLM_NAME_MAX) nlen = NLM_NAME_MAX;
    uint32_t fr = NLM_HOSTS;
    for (uint32_t i = 0; i < NLM_HOSTS; i++) {
        nlm_host_t *h = &s_host[i];
        if (!h->in_use) { if (fr == NLM_HOSTS) fr = i; continue; }
        if (kstrnlen(h->name, NLM_NAME_MAX + 1u) == nlen && kmemcmp(h->name, name, nlen) == 0 && netaddr_eq(&h->addr, addr))
            return i;
    }
    if (fr == NLM_HOSTS) { s_st.no_host++; return NLM_HOSTS; }
    nlm_host_t *h = &s_host[fr];
    kmemset(h, 0, sizeof(*h));
    h->in_use = 1;
    kmemcpy(h->name, name, nlen);
    h->name[nlen] = 0;
    h->addr = *addr;
    h->local = *local;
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

static void get_lock(xdr_dec_t *d, nlm_lock_t *l)
{
    l->caller_len = xdr_get_opaque(d, &l->caller, LM_MAXSTRLEN);
    l->fhlen = xdr_get_opaque(d, &l->fh, MAXNETOBJ_SZ);
    if (s_vers < 4u && l->fhlen != 32u) d->err = 1;   /* 版 1 / 3 のハンドルは NFSv2 の 32 バイトちょうど(knfsd と同じ)*/
    l->ohlen = xdr_get_opaque(d, &l->oh, MAXNETOBJ_SZ);
    l->svid = xdr_get_i32(d);
    if (s_vers >= 4u) {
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
static uint32_t host_get(const char *name, uint32_t nlen, const netaddr_t *addr, const netaddr_t *local);
static uint32_t retrieve(const rpc_ctx_t *ctx, const nlm_lock_t *l, uint32_t *hi, vfs_lkey_t *k, uint64_t *s, uint64_t *e)
{
    *hi = host_get((const char *)l->caller, l->caller_len, &ctx->remote, &ctx->local);
    if (*hi == NLM_HOSTS) return NLM4_DENIED_NOLOCKS;
    const uint32_t ks = key_of(l, ctx, k, NULL);
    if (ks) return ks;
    return range_of(l, s, e);
}

/* 版 1 / 3 の結果: 0〜4 はそのまま、DEADLCK は DENIED、ほかは DENIED_NOLOCKS(knfsd の cast_status)*/
static uint32_t cast(uint32_t st)
{
    if (s_vers >= 4u || st <= NLM4_DENIED_GRACE_PERIOD) return st;
    return st == NLM4_DEADLCK ? NLM4_DENIED : NLM4_DENIED_NOLOCKS;
}

/* 32 ビットへ(knfsd の loff_t_to_s32: 大きければ INT32_MAX)*/
static uint32_t to_s32(uint64_t v) { return v > 0x7FFFFFFFull ? 0x7FFFFFFFu : (uint32_t)v; }

/* ---- 待ち ---- */
static void wait_free(nlm_wait_t *w)
{
    rpc_clnt_cancel_ctx(w);
    w->st = W_FREE;
}

static nlm_wait_t *wait_find(uint64_t owner, const vfs_lkey_t *k, uint64_t s, uint64_t e)
{
    for (uint32_t i = 0; i < NLM_WAITS; i++) {
        nlm_wait_t *w = &s_wait[i];
        if (w->st != W_FREE && w->owner == owner && w->key.fsid == k->fsid && w->key.ino == k->ino && w->start == s &&
            w->end == e)
            return w;
    }
    return NULL;
}

static void on_unlock(const vfs_lkey_t *k) { (void)k; s_rescan = 1; }

static void granted_done(void *ctx, int st, xdr_dec_t *res);

/* 置けた待ちを客に知らせる(GRANTED。引数は nlm4_testargs)*/
static void send_granted(nlm_wait_t *w)
{
    const nlm_host_t *h = &s_host[w->host];
    static uint8_t a[RPC_CLNT_ARGS_MAX];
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
    w->st = W_GRANTING;
    w->tries++;
    s_st.granted_sent++;
    if (e.err || rpc_clnt_call(&h->local, &h->addr, 0, NLM_PROG, w->vers, NLMPROC4_GRANTED, a, e.len, granted_done, w) != 0) {
        w->st = W_REGRANT;
        w->next = timer_now();
        s_st.granted_fail++;
    }
}

static void granted_done(void *ctx, int st, xdr_dec_t *res)
{
    nlm_wait_t *w = (nlm_wait_t *)ctx;
    if (w->st != W_GRANTING) return;
    if (st == 0 && res != NULL) {
        const uint8_t *c;
        (void)xdr_get_opaque(res, &c, MAXNETOBJ_SZ);
        const uint32_t stat = xdr_get_u32(res);
        if (!res->err && stat == NLM4_GRANTED) { s_st.granted_ok++; wait_free(w); return; }
        if (!res->err) {
            /* 客がもう待っていない: 置いたロックを外す(knfsd も同じ)*/
            s_st.granted_denied++;
            (void)vfs_lock_unlock(&w->key, w->owner, w->start, w->end);
            wait_free(w);
            return;
        }
    }
    s_st.granted_fail++;
    if (w->tries >= 30u) { wait_free(w); return; }   /* 5 分知らせて答えが無ければ諦める(ロックは残す)*/
    w->st = W_REGRANT;
    w->next = timer_now();
}

static void rescan(void)
{
    s_rescan = 0;
    for (uint32_t i = 0; i < NLM_WAITS; i++) {
        nlm_wait_t *w = &s_wait[i];
        if (w->st != W_WAIT) continue;
        const int r = vfs_lock_set(&w->key, w->owner, w->type, w->start, w->end, NULL);
        if (r == 0) send_granted(w);
    }
}

/* ---- 客ごとに全部外す ---- */
typedef struct { const uint8_t *hosts; } host_set_t;
static int pred_hosts(uint64_t o, void *arg)
{
    const uint8_t *set = (const uint8_t *)arg;
    return owner_is_nlm(o) && owner_host(o) < NLM_HOSTS && set[owner_host(o)];
}

static uint32_t release_hosts(const uint8_t *set)
{
    uint32_t n = vfs_lock_release_if(pred_hosts, (void *)set);
    for (uint32_t i = 0; i < NLM_WAITS; i++) if (s_wait[i].st != W_FREE && set[s_wait[i].host]) wait_free(&s_wait[i]);
    for (uint32_t i = 0; i < NLM_SHARES; i++) if (s_share[i].in_use && set[s_share[i].host]) { s_share[i].in_use = 0; n++; }
    return n;
}

/* 名前で客を選んで全部外す: caller_name が同じ客と、アドレスの文字列が同じ客(knfsd は既定で客をアドレスの文字列で
 * 見張り、statd は名前を引いてアドレスで比べる)。送り元のアドレスだけでは選ばない(関係の無い名前の SM_NOTIFY で
 * 外さない。knfsd の statd も同じ)*/
static uint32_t release_by_name(const uint8_t *name, uint32_t nlen, int32_t state)
{
    static uint8_t set[NLM_HOSTS];
    kmemset(set, 0, sizeof(set));
    if (nlen > NLM_NAME_MAX) nlen = NLM_NAME_MAX;
    int any = 0;
    for (uint32_t i = 0; i < NLM_HOSTS; i++) {
        nlm_host_t *h = &s_host[i];
        if (!h->in_use) continue;
        char ip[64];
        ip_str(ip, sizeof(ip), &h->addr);
        const int by_name = kstrnlen(h->name, NLM_NAME_MAX + 1u) == nlen && kmemcmp(h->name, name, nlen) == 0;
        const int by_addr = kstrnlen(ip, sizeof(ip)) == nlen && kmemcmp(ip, name, nlen) == 0;
        if (by_name || by_addr) { set[i] = 1; any = 1; h->nsm_state = state; }
    }
    return any ? release_hosts(set) : 0;
}

/* ---- 手続き ---- */
static void put_res(xdr_enc_t *r, const uint8_t *ck, uint32_t ckn, uint32_t stat)
{
    stat = cast(stat);
    put_cookie(r, ck, ckn);
    xdr_put_u32(r, stat);
    if (stat < 10u) s_st.st[stat]++;
}

/* TEST。res は nlm4_testres */
static void do_test(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    const int excl = xdr_get_bool(a);
    nlm_lock_t l;
    get_lock(a, &l);
    if (a->err) { *bad = 1; return; }
    vfs_lkey_t k;
    uint32_t hi;
    uint64_t s, e;
    const uint32_t rs = retrieve(ctx, &l, &hi, &k, &s, &e);
    if (rs) { put_res(r, ck, ckn, rs); return; }
    if (nlm_in_grace()) { put_res(r, ck, ckn, NLM4_DENIED_GRACE_PERIOD); return; }
    vfs_lconf_t c;
    if (!vfs_lock_test(&k, owner_of(hi, l.svid), excl ? VFS_LK_WRITE : VFS_LK_READ, s, e, &c)) {
        put_res(r, ck, ckn, NLM4_GRANTED);
        return;
    }
    put_res(r, ck, ckn, NLM4_DENIED);
    /* nlm4_holder: exclusive, svid, oh(knfsd は返さない = 長さ 0), l_offset, l_len(終わりまでは 0)。版 1 / 3 は 32 ビット */
    const uint64_t hl = (c.end == VFS_LEND || c.end == NLM_OFFSET_MAX) ? 0u : c.end - c.start + 1u;
    xdr_put_bool(r, c.type == VFS_LK_WRITE);
    xdr_put_u32(r, owner_is_nlm(c.owner) ? (uint32_t)c.owner : 0u);
    xdr_put_opaque(r, NULL, 0);
    if (s_vers >= 4u) { xdr_put_u64(r, c.start); xdr_put_u64(r, hl); }
    else { xdr_put_u32(r, to_s32(c.start)); xdr_put_u32(r, to_s32(hl)); }
}

/* LOCK / NM_LOCK。res は nlm4_res */
static void do_lock(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad, int nm)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    int block = xdr_get_bool(a);
    const int excl = xdr_get_bool(a);
    nlm_lock_t l;
    get_lock(a, &l);
    const int reclaim = xdr_get_bool(a);
    const int32_t state = xdr_get_i32(a);
    if (a->err) { *bad = 1; return; }
    if (nm) block = 0;
    vfs_lkey_t k;
    uint32_t hi;
    uint64_t s, e;
    const uint32_t rs = retrieve(ctx, &l, &hi, &k, &s, &e);
    if (rs) { put_res(r, ck, ckn, rs); return; }
    const int grace = nlm_in_grace();
    if ((grace && !reclaim) || (!grace && reclaim)) { put_res(r, ck, ckn, NLM4_DENIED_GRACE_PERIOD); return; }
    if (!nm) { s_host[hi].monitored = 1; s_host[hi].nsm_state = state; host_store(hi); }
    const uint64_t ow = owner_of(hi, l.svid);
    const uint32_t type = excl ? VFS_LK_WRITE : VFS_LK_READ;
    nlm_wait_t *w = wait_find(ow, &k, s, e);
    const int rc = vfs_lock_set(&k, ow, type, s, e, NULL);
    if (rc == 0) {
        if (w) wait_free(w);   /* 待っていたものが置けた(GRANTED の知らせより先に客が LOCK を送り直した)*/
        put_res(r, ck, ckn, NLM4_GRANTED);
        return;
    }
    if (rc < 0) { put_res(r, ck, ckn, NLM4_DENIED_NOLOCKS); return; }
    if (!block) { put_res(r, ck, ckn, NLM4_DENIED); return; }
    if (w == NULL) {
        for (uint32_t i = 0; i < NLM_WAITS && w == NULL; i++) if (s_wait[i].st == W_FREE) w = &s_wait[i];
        if (w == NULL) { s_st.no_wait++; put_res(r, ck, ckn, NLM4_DENIED_NOLOCKS); return; }
        kmemset(w, 0, sizeof(*w));
        w->host = hi; w->key = k; w->owner = ow; w->start = s; w->end = e;
        w->svid = l.svid; w->l_offset = l.l_offset; w->l_len = l.l_len;
        w->fhlen = l.fhlen > sizeof(w->fh) ? (uint32_t)sizeof(w->fh) : l.fhlen;
        kmemcpy(w->fh, l.fh, w->fhlen);
        w->ohlen = l.ohlen > NLM_OH_MAX ? NLM_OH_MAX : l.ohlen;
        kmemcpy(w->oh, l.oh, w->ohlen);
        w->cookie = ++s_cookie;
        w->vers = s_vers;
    }
    w->type = type;
    w->st = W_WAIT;
    put_res(r, ck, ckn, NLM4_BLOCKED);
}

static void do_cancel(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    (void)xdr_get_bool(a);   /* block */
    (void)xdr_get_bool(a);   /* exclusive */
    nlm_lock_t l;
    get_lock(a, &l);
    if (a->err) { *bad = 1; return; }
    if (nlm_in_grace()) { put_res(r, ck, ckn, NLM4_DENIED_GRACE_PERIOD); return; }
    vfs_lkey_t k;
    uint32_t hi;
    uint64_t s, e;
    const uint32_t rs = retrieve(ctx, &l, &hi, &k, &s, &e);
    if (rs) { put_res(r, ck, ckn, rs); return; }
    {
        const uint64_t ow = owner_of(hi, l.svid);
        nlm_wait_t *w = wait_find(ow, &k, s, e);
        if (w) {
            /* 置いて知らせている途中なら置いたものも外す(客は諦めた)*/
            if (w->st == W_GRANTING || w->st == W_REGRANT) (void)vfs_lock_unlock(&k, ow, s, e);
            wait_free(w);
        }
    }
    put_res(r, ck, ckn, NLM4_GRANTED);
}

static void do_unlock(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    nlm_lock_t l;
    get_lock(a, &l);
    if (a->err) { *bad = 1; return; }
    if (nlm_in_grace()) { put_res(r, ck, ckn, NLM4_DENIED_GRACE_PERIOD); return; }
    vfs_lkey_t k;
    uint32_t hi;
    uint64_t s, e;
    const uint32_t rs = retrieve(ctx, &l, &hi, &k, &s, &e);
    if (rs) { put_res(r, ck, ckn, rs); return; }
    const int rc = vfs_lock_unlock(&k, owner_of(hi, l.svid), s, e);
    put_res(r, ck, ckn, rc < 0 ? NLM4_DENIED_NOLOCKS : NLM4_GRANTED);
}

/* 客の側の手続き(サーバでは待っている客のロックが無い)*/
static void do_granted(xdr_dec_t *a, xdr_enc_t *r, int *bad)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    (void)xdr_get_bool(a);
    nlm_lock_t l;
    get_lock(a, &l);
    if (a->err) { *bad = 1; return; }
    put_res(r, ck, ckn, NLM4_DENIED);
}

/* SHARE / UNSHARE。res は nlm4_shareres(cookie, stat, sequence)*/
static void do_share(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r, int *bad, int un)
{
    const uint8_t *ck;
    const uint32_t ckn = xdr_get_opaque(a, &ck, MAXNETOBJ_SZ);
    nlm_lock_t l;
    l.caller_len = xdr_get_opaque(a, &l.caller, LM_MAXSTRLEN);
    l.fhlen = xdr_get_opaque(a, &l.fh, MAXNETOBJ_SZ);
    if (s_vers < 4u && l.fhlen != 32u) a->err = 1;   /* 版 3 も 32 バイトちょうど */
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
        hi = host_get((const char *)l.caller, l.caller_len, &ctx->remote, &ctx->local);
        if (hi == NLM_HOSTS) stat = NLM4_DENIED_NOLOCKS;
    }
    const uint32_t ohn = l.ohlen > NLM_OH_MAX ? NLM_OH_MAX : l.ohlen;
    if (stat == NLM4_GRANTED) {
        nlm_share_t *mine = NULL, *fr = NULL;
        for (uint32_t i = 0; i < NLM_SHARES; i++) {
            nlm_share_t *s = &s_share[i];
            if (!s->in_use) { if (!fr) fr = s; continue; }
            if (s->key.fsid != k.fsid || s->key.ino != k.ino) continue;
            if (s->host == hi && s->ohlen == ohn && kmemcmp(s->oh, l.oh, ohn) == 0) { mine = s; continue; }
            if (!un && ((s->access & mode) || (s->mode & access))) stat = NLM4_DENIED;
        }
        if (un) {
            if (mine) mine->in_use = 0;
        } else if (stat == NLM4_GRANTED) {
            if (!mine) mine = fr;
            if (!mine) stat = NLM4_DENIED_NOLOCKS;
            else {
                mine->in_use = 1; mine->host = hi; mine->key = k; mine->ohlen = ohn;
                kmemcpy(mine->oh, l.oh, ohn);
                mine->mode = mode; mine->access = access;
            }
        }
    }
    put_res(r, ck, ckn, stat);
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
    static uint8_t out[RPC_CLNT_ARGS_MAX];
    xdr_enc_t e;
    xdr_enc_init(&e, out, sizeof(out));
    int bad = 0;
    switch (proc) {
    case NLMPROC4_TEST_MSG: do_test(ctx, a, &e, &bad); break;
    case NLMPROC4_LOCK_MSG: do_lock(ctx, a, &e, &bad, 0); break;
    case NLMPROC4_CANCEL_MSG: do_cancel(ctx, a, &e, &bad); break;
    case NLMPROC4_UNLOCK_MSG: do_unlock(ctx, a, &e, &bad); break;
    default: do_granted(a, &e, &bad); break;
    }
    if (bad) return RPC_GARBAGE_ARGS;
    if (e.err) return RPC_SUCCESS;
    s_st.res_sent++;
    if (rpc_clnt_call(&ctx->local, &ctx->remote, 0, NLM_PROG, s_vers, proc + 5u, out, e.len, res_done, NULL) != 0) s_st.res_fail++;
    return RPC_SUCCESS;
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
            if (stat != NLM4_GRANTED) (void)vfs_lock_unlock(&w->key, w->owner, w->start, w->end);
            wait_free(w);
        }
    }
    return RPC_SUCCESS;
}

static int nlm_dispatch(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r)
{
    const uint32_t p = ctx->proc;
    s_vers = ctx->vers;
    /* 手続きの数: 版 1 は 17(0〜16)、版 3 / 4 は 24(0〜23)。16〜19 は使っていない番号で、引数を読めない扱い
     * (knfsd の nlmsvc_proc_unused と同じ答え = GARBAGE_ARGS)*/
    if (p >= (s_vers == 1u ? 17u : (uint32_t)NLMPROC4_NPROC)) return RPC_PROC_UNAVAIL;
    if (p > NLMPROC4_GRANTED_RES && p < NLMPROC4_SHARE) return RPC_GARBAGE_ARGS;
    s_st.calls[p]++;
    int bad = 0;
    switch (p) {
    case NLMPROC4_NULL: return RPC_SUCCESS;
    case NLMPROC4_TEST: do_test(ctx, a, r, &bad); break;
    case NLMPROC4_LOCK: do_lock(ctx, a, r, &bad, 0); break;
    case NLMPROC4_CANCEL: do_cancel(ctx, a, r, &bad); break;
    case NLMPROC4_UNLOCK: do_unlock(ctx, a, r, &bad); break;
    case NLMPROC4_GRANTED: do_granted(a, r, &bad); break;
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
    return bad ? RPC_GARBAGE_ARGS : RPC_SUCCESS;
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

static const rpc_program_t s_nlm_prog = { NLM_PROG, 1u, 4u, "nlockmgr", nlm_dispatch, 1u << 2 };   /* 版 1 / 3 / 4 */
static const rpc_program_t s_nsm_prog = { NSM_PROG, 1u, 1u, "status", nsm_dispatch, 0 };

static void send_notify(uint32_t hi);

/* ---- ジョブ: 待ちの見直し、知らせ直し ---- */
static job_result_t nlm_step(job_t *self)
{
    (void)self;
    if (s_rescan) rescan();
    for (uint32_t i = 0; i < NLM_WAITS; i++) {
        nlm_wait_t *w = &s_wait[i];
        if (w->st == W_REGRANT && get_us_from(w->next) >= NLM_REGRANT_US) send_granted(w);
    }
    for (uint32_t i = 0; i < NLM_HOSTS; i++) {
        nlm_host_t *h = &s_host[i];
        if (h->in_use && h->notify_pending && !h->notify_inflight && get_us_from(h->notify_next) >= NLM_NOTIFY_RETRY_US) send_notify(i);
    }
    return JOB_WAITING;
}

int nlm_init(void)
{
    vfs_lock_set_notify(on_unlock);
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
    if (st == 0 || ++h->notify_tries >= NLM_NOTIFY_TRIES) h->notify_pending = 0;
    else h->notify_next = timer_now();   /* NLM_NOTIFY_RETRY_US 後に nlm_step が送り直す */
}

static void send_notify(uint32_t hi)
{
    nlm_host_t *h = &s_host[hi];
    static uint8_t a[256];
    xdr_enc_t e;
    xdr_enc_init(&e, a, sizeof(a));
    char me[64];
    ip_str(me, sizeof(me), &h->local);
    xdr_put_string(&e, me);           /* mon_name: 客が mount に使った名前(ここではアドレス)*/
    xdr_put_u32(&e, (uint32_t)s_state);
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
    vfs_lock_clear();
    for (uint32_t i = 0; i < NLM_WAITS; i++) if (s_wait[i].st != W_FREE) wait_free(&s_wait[i]);
    kmemset(s_share, 0, sizeof(s_share));
}

/* 見張っている客へ「再起動した」と知らせる(状態番号は s_state)*/
/* now = 0: 印だけ立てて nlm_step に送らせる(起動の処理は RPC の口を開ける前に行うので、rpc_clnt がまだ無い)*/
static uint32_t notify_all_ex(int now)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < NLM_HOSTS; i++) {
        nlm_host_t *h = &s_host[i];
        if (!h->in_use || !h->monitored) continue;
        /* 同じアドレスの客には 1 回だけ */
        int dup = 0;
        for (uint32_t j = 0; j < i; j++) if (s_host[j].in_use && s_host[j].monitored && netaddr_eq(&s_host[j].addr, &h->addr)) dup = 1;
        if (dup) continue;
        h->notify_pending = 1;
        h->notify_tries = 0;
        h->notify_inflight = 0;
        h->notify_next = 0;   /* nlm_step がすぐに送る */
        if (now) send_notify(i);
        n++;
    }
    return n;
}
static uint32_t notify_all(void) { return notify_all_ex(1); }

void nlm_restart(void)
{
    nlm_clear();
    s_state += 2;
    vfs_lock_grace_begin(ticks_to_us(timer_now()), s_grace_s);
    const uint32_t n = notify_all();
    osal_log(OSAL_LOG_INFO, "nlm: 再起動の模擬: 状態 %d、grace %u 秒、SM_NOTIFY を %u 台へ\n", s_state, s_grace_s, n);
}

/* ---- 安定記憶(段階 6)---- */
static nsm_disk_host_t *disk_hosts(void)
{
    uint32_t sz = 0;
    uint8_t *a = (uint8_t *)vfs_stable_area(VFS_ST_NSM, &sz);
    _Static_assert(64u + NSM_DISK_HOSTS * sizeof(nsm_disk_host_t) <= 64u * 1024u, "NSM の区画に入ること");
    return a ? (nsm_disk_host_t *)(void *)(a + 64) : NULL;
}

/* 見張り始めた客を書く(中身の後に印。応答の前に RPC が確定する)*/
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

static uint32_t s_boot_hosts;
static int s_booted;
uint32_t nlm_boot_hosts(void) { return s_boot_hosts; }

void nlm_boot(int fresh)
{
    uint32_t sz = 0;
    uint8_t *a = (uint8_t *)vfs_stable_area(VFS_ST_NSM, &sz);
    nsm_disk_host_t *d = disk_hosts();
    if (a == NULL || d == NULL || s_booted) return;
    s_booted = 1;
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
    for (uint32_t i = 0; i < NSM_DISK_HOSTS && i < NLM_HOSTS; i++) {
        if (!d[i].in_use) continue;
        nlm_host_t *h = &s_host[i];
        kmemset(h, 0, sizeof(*h));
        h->in_use = 1;
        kstrlcpy(h->name, d[i].name, sizeof(h->name));
        h->addr = d[i].addr;
        h->local = d[i].local;
        h->monitored = 1;
        h->stored = 1;
        n++;
    }
    vfs_stable_fence();
    if (n) {
        vfs_lock_grace_begin(ticks_to_us(timer_now()), s_grace_s);
        s_boot_hosts = notify_all_ex(0);
    }
    osal_log(OSAL_LOG_INFO, "nlm: 起動: 状態 %d、見張っていた客 %u(SM_NOTIFY %u 台)%s\n", s_state, n, s_boot_hosts,
             n ? "、grace に入る" : "");
}

void nlm_set_grace(uint32_t sec) { s_grace_s = sec; }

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
    uint32_t hosts = 0, waits = 0, granting = 0, shares = 0;
    for (uint32_t i = 0; i < NLM_HOSTS; i++) hosts += s_host[i].in_use;
    for (uint32_t i = 0; i < NLM_WAITS; i++) { waits += s_wait[i].st == W_WAIT; granting += s_wait[i].st >= W_GRANTING; }
    for (uint32_t i = 0; i < NLM_SHARES; i++) shares += s_share[i].in_use;
    osal_log(OSAL_LOG_INFO, "nlm: 状態 %d、grace %s(%u 秒)、ロック %u、待ち %u(知らせ中 %u)、共有 %u、客 %u\n", s_state,
             nlm_in_grace() ? "中" : "外", s_grace_s, vfs_lock_count(), waits, granting, shares, hosts);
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
    osal_log(OSAL_LOG_INFO, "nsm: 呼び出し NULL %u / STAT %u / MON %u / UNMON %u / UNMON_ALL %u / SIMU_CRASH %u / NOTIFY %u、"
             "SM_NOTIFY を送った %u(届いた %u、届かない %u)、受けた %u(外した %u)\n", s_st.nsm_calls[0], s_st.nsm_calls[1],
             s_st.nsm_calls[2], s_st.nsm_calls[3], s_st.nsm_calls[4], s_st.nsm_calls[5], s_st.nsm_calls[6], s_st.notify_sent,
             s_st.notify_ok, s_st.notify_fail, s_st.notify_rx, s_st.freed_by_notify);
    for (uint32_t i = 0; i < NLM_HOSTS; i++) {
        const nlm_host_t *h = &s_host[i];
        if (!h->in_use) continue;
        char ip[64];
        ip_str(ip, sizeof(ip), &h->addr);
        osal_log(OSAL_LOG_INFO, "  客 %u: %s(%s)%s 状態 %d\n", i, h->name, ip, h->monitored ? " 見張り" : "", h->nsm_state);
    }
    uint32_t n = 0;
    vfs_lock_foreach(show_lock, &n);
}

void nlm_stat_clear(void) { kmemset(&s_st, 0, sizeof(s_st)); }
