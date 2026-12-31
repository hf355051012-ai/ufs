/*=================================================================
 * RPCSEC_GSS(RFC 2203)のサーバ側。説明は rpc_gss.h。段階 14.3。
 *
 * 呼び出しの流れ(TCP の呼び出しだけ。UDP の GSS は断る):
 *   rpc_gss_cred   資格を読む。DATA / DESTROY はヘッダの MIC と通番の窓を見て、身元を cred に入れ、応答の検証子を作る
 *   rpc_gss_start  プログラムが決まった後。INIT は AP-REQ の検証を始めて仕事に並べる。DESTROY は答える。
 *                  integrity / privacy は本体の確かめ / 解きを仕事に並べる。none は呼び手がふつうに手続きへ回す
 *   rpc_call_work  並べた仕事を区切って進める(トランスポートの step から。budget_us まで)
 *   rpc_gss_finish 手続きが後で答えたとき(rpc_call_finish から)、結果を包む仕事を並べる
 * 文脈は参照の数を持ち、使っている呼び出しがある間は消さない(DESTROY・追い出しは印だけ付けて、最後の参照で消す)。
 * ===============================================================*/
#include "rpc.h"
#include "rpc_gss.h"
#include "klib.h"
#include "osal.h"
#include "timer.h"
#include "klock.h"

enum { G_NONE = 0, G_INIT, G_IN, G_DISP, G_FIN, G_WAIT, G_OUT };
#define CHUNK 2048u                     /* 1 回の暗号の仕事(AES はソフトウェアで 8 KiB に 100 us 近い。2 KiB で 25 us ほど)*/
#define GSS_S_COMPLETE   0u
#define GSS_S_DEFECTIVE_TOKEN (9u << 16)
#define GSS_S_FAILURE    (13u << 16)

typedef struct {
    uint32_t gen;                       /* 0 = 空き */
    uint8_t  dead;                      /* 消すと決めた(参照が 0 になったら消す)*/
    uint32_t refs;
    krb5_gss_t k;
    int64_t  endtime;
    uint32_t uid, gid, ngids, gids[RPC_AUTH_SYS_GIDS];
    uint8_t  anon;
    char     name[KRB5_NAME_MAX];
    uint32_t seq_hi;
    uint8_t  seen;
    uint64_t win[RPC_GSS_WINDOW / 64u]; /* 見た通番の印。通番 s は bit (s % RPC_GSS_WINDOW) の輪 */
    uint64_t used;                      /* 最後に使った時刻(追い出しの順)*/
} gss_cx_t;

static gss_cx_t s_cx[RPC_GSS_CTXS];
static uint32_t s_gen = 1;
static int s_gen_seeded;
static volatile uint32_t s_lock;
static uint64_t s_tick;
/* 通番の窓(`rpc gsswin <N>` で狭める。段階 15.1: 窓の外の要求で閉じては繋ぐことを起こす試験用)。印の輪の大きさは変えない */
static uint32_t s_window = RPC_GSS_WINDOW;

typedef struct {
    uint32_t in_use;
    char name[64];
    uint32_t uid, gid, ngids, gids[RPC_AUTH_SYS_GIDS];
} gss_user_t;
static gss_user_t s_users[RPC_GSS_USERS];
static struct { uint32_t in_use; char name[64]; uint32_t gid; } s_groups[RPC_GSS_USERS];

/* 統計(コアごと。段階 29.5b)。初めの GSS_SUMS 個は合計、残りは最大(diff_drop_min だけは最小)*/
typedef struct {
    uint64_t init_ok, init_fail, init_sync, destroy, data[4], ctx_missing, ctx_expired, bad_mic, bad_body, seq_drop, seq_old, seq_dup,
        maxseq, evicted, anon, work_calls, work_max_us, init_max_step_us, in_max_us, disp_max_us, out_max_us, diff_ok_max, diff_drop_min, diff_drop_max;
    uint32_t last_krb_err;
} __attribute__((aligned(64))) gss_st_t;
#define GSS_SUMS (offsetof(gss_st_t, work_max_us) / 8u)
static gss_st_t s_stc[SMP_MAX_CORES];
#define s_st (s_stc[smp_core_index()])
static void gss_st_sum(gss_st_t *t)
{
    uint64_t *const d = (uint64_t *)(void *)t;
    kmemset(t, 0, sizeof(*t));
    for (unsigned c = 0; c < smp_ncores(); c++) {
        const uint64_t *const v = (const uint64_t *)(const void *)&s_stc[c];
        for (uint32_t k = 0; k < offsetof(gss_st_t, last_krb_err) / 8u; k++) {
            if (k < GSS_SUMS) d[k] += v[k];
            else if (k == offsetof(gss_st_t, diff_drop_min) / 8u) { if (v[k] && (d[k] == 0u || v[k] < d[k])) d[k] = v[k]; }
            else if (v[k] > d[k]) d[k] = v[k];
        }
        if (s_stc[c].last_krb_err) t->last_krb_err = s_stc[c].last_krb_err;
    }
}

/* 錠は 2 種類(段階 29.4)。文脈 1 つごとの錠(通番の窓・参照の数・世代)と、空きを選ぶときの錠(INIT だけ)。要求ごとに取るのは
 * 自分の文脈の錠だけなので、文脈の違う客どうしは待ち合わない。順は 空きの錠 → 文脈の錠 */
static struct { volatile uint32_t v __attribute__((aligned(64))); } s_cxlk[RPC_GSS_CTXS];
/* 持ったままコアが止まったら取り上げる(段階 29.5b)。文脈の中身は書きかけかもしれないので、もう使わせない(客は文脈を作り直す)*/
static void cx_lock(uint32_t i) { if (klock_take(&s_cxlk[i].v)) s_cx[i].dead = 1; }
static void cx_unlock(uint32_t i) { klock_give(&s_cxlk[i].v); }
static uint64_t tick(void) { return __atomic_add_fetch(&s_tick, 1u, __ATOMIC_RELAXED); }

static int64_t now_sec(void) { return (int64_t)(osal_wallclock_ns() / 1000000000ull); }

/* ---- 身元の表 ---- */
int rpc_gss_user_add(const char *name, uint32_t uid, uint32_t gid, uint32_t ngids, const uint32_t *gids)
{
    if (name == NULL || name[0] == 0 || kstrnlen(name, 64) >= 64u || ngids > RPC_AUTH_SYS_GIDS) return -1;
    int slot = -1;
    for (unsigned i = 0; i < RPC_GSS_USERS; i++) {
        if (s_users[i].in_use && kstrcmp(s_users[i].name, name) == 0) { slot = (int)i; break; }
        if (!s_users[i].in_use && slot < 0) slot = (int)i;
    }
    if (slot < 0) return -1;
    gss_user_t *u = &s_users[slot];
    kstrlcpy(u->name, name, sizeof(u->name));
    u->uid = uid;
    u->gid = gid;
    u->ngids = ngids;
    for (uint32_t i = 0; i < ngids; i++) u->gids[i] = gids[i];
    u->in_use = 1;
    return 0;
}

int rpc_gss_group_add(const char *name, uint32_t gid)
{
    if (name == NULL || name[0] == 0 || kstrnlen(name, 64) >= 64u) return -1;
    int slot = -1;
    for (unsigned i = 0; i < RPC_GSS_USERS; i++) {
        if (s_groups[i].in_use && kstrcmp(s_groups[i].name, name) == 0) { slot = (int)i; break; }
        if (!s_groups[i].in_use && slot < 0) slot = (int)i;
    }
    if (slot < 0) return -1;
    kstrlcpy(s_groups[slot].name, name, sizeof(s_groups[slot].name));
    s_groups[slot].gid = gid;
    s_groups[slot].in_use = 1;
    return 0;
}

void rpc_gss_users_clear(void)
{
    kmemset(s_users, 0, sizeof(s_users));
    kmemset(s_groups, 0, sizeof(s_groups));
}

/* "名前@ドメイン" の名前の部分の長さ */
static uint32_t name_part(const char *s, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) if (s[i] == '@') return i;
    return len;
}

static int name_eq(const char *a, const char *s, uint32_t n)
{
    return kstrnlen(a, 64) == n && kmemcmp(a, s, n) == 0;
}

int rpc_gss_name_to_uid(const char *s, uint32_t len, uint32_t *uid)
{
    const uint32_t n = name_part(s, len);
    for (unsigned i = 0; i < RPC_GSS_USERS; i++)
        if (s_users[i].in_use && name_eq(s_users[i].name, s, n)) { *uid = s_users[i].uid; return 0; }
    return -1;
}

int rpc_gss_name_to_gid(const char *s, uint32_t len, uint32_t *gid)
{
    const uint32_t n = name_part(s, len);
    for (unsigned i = 0; i < RPC_GSS_USERS; i++)
        if (s_groups[i].in_use && name_eq(s_groups[i].name, s, n)) { *gid = s_groups[i].gid; return 0; }
    return -1;
}

/* 客の名前 "利用者@REALM" を身元に。REALM はサービス "nfs/名前@REALM" と同じこと。表に無ければ nobody */
static void map_name(gss_cx_t *x, const char *cname, const char *sname)
{
    x->uid = x->gid = 65534u;
    x->ngids = 0;
    x->anon = 1;
    const uint32_t cl = kstrnlen(cname, KRB5_NAME_MAX), sl = kstrnlen(sname, KRB5_NAME_MAX);
    const uint32_t ca = name_part(cname, cl), sa = name_part(sname, sl);
    if (ca >= cl || sa >= sl) return;
    if (cl - ca != sl - sa || kmemcmp(cname + ca, sname + sa, cl - ca) != 0) return;   /* 別の realm */
    for (uint32_t i = 0; i < ca; i++) if (cname[i] == '/') return;                       /* nfs/... host/... */
    for (unsigned i = 0; i < RPC_GSS_USERS; i++) {
        const gss_user_t *u = &s_users[i];
        if (!u->in_use || !name_eq(u->name, cname, ca)) continue;
        x->uid = u->uid;
        x->gid = u->gid;
        x->ngids = u->ngids;
        for (uint32_t j = 0; j < u->ngids; j++) x->gids[j] = u->gids[j];
        x->anon = 0;
        return;
    }
}

/* ---- 文脈 ---- */
static void cx_free(gss_cx_t *x)
{
    krb5_gss_wipe(&x->k);
    kmemset(x, 0, sizeof(*x));
}

/* 空きを借りる(無ければ使っていない一番古いものを追い出す)。空きの錠の中で呼び、その文脈の錠を取って返す */
static gss_cx_t *cx_alloc(void)
{
    for (uint32_t tries = 0; tries < 4u; tries++) {
        uint32_t old = RPC_GSS_CTXS, pick = RPC_GSS_CTXS;
        for (uint32_t i = 0; i < RPC_GSS_CTXS; i++) {
            const gss_cx_t *x = &s_cx[i];
            if (x->gen == 0) { pick = i; break; }
            if (x->refs == 0 && (old == RPC_GSS_CTXS || x->used < s_cx[old].used)) old = i;
        }
        if (pick == RPC_GSS_CTXS) pick = old;
        if (pick == RPC_GSS_CTXS) return NULL;
        cx_lock(pick);
        gss_cx_t *x = &s_cx[pick];
        if (x->gen == 0) return x;
        if (x->refs == 0) { cx_free(x); s_st.evicted++; return x; }
        cx_unlock(pick);   /* 選んだ後に使われ始めた: 選び直す */
    }
    return NULL;
}

static void cx_unref(uint32_t idx)
{
    if (idx >= RPC_GSS_CTXS) return;
    cx_lock(idx);
    gss_cx_t *x = &s_cx[idx];
    if (x->refs) x->refs--;
    if (x->refs == 0 && x->dead && x->gen) cx_free(x);
    cx_unlock(idx);
}

uint32_t rpc_gss_set_window(uint32_t n)
{
    s_window = (n == 0u || n > RPC_GSS_WINDOW) ? RPC_GSS_WINDOW : n;
    return s_window;
}

uint32_t rpc_gss_drop_all(void)
{
    uint32_t n = 0;
    for (unsigned i = 0; i < RPC_GSS_CTXS; i++) {
        cx_lock(i);
        gss_cx_t *x = &s_cx[i];
        if (x->gen != 0 && !x->dead) {
            n++;
            if (x->refs) x->dead = 1;
            else cx_free(x);
        }
        cx_unlock(i);
    }
    return n;
}

/* 通番の窓(RFC 2203 5.3.3.1)。1 = 受ける、0 = 捨てる(窓より古い / 見た)。文脈の錠の中で */
static inline void win_set(gss_cx_t *x, uint32_t s) { const uint32_t b = s & (RPC_GSS_WINDOW - 1u); x->win[b >> 6] |= 1ull << (b & 63u); }
static inline int win_get(const gss_cx_t *x, uint32_t s) { const uint32_t b = s & (RPC_GSS_WINDOW - 1u); return (int)((x->win[b >> 6] >> (b & 63u)) & 1u); }

static int window_ok(gss_cx_t *x, uint32_t seq)
{
    if (!x->seen) {
        x->seen = 1;
        x->seq_hi = seq;
        kmemset(x->win, 0, sizeof(x->win));
        win_set(x, seq);
        return 1;
    }
    if (seq > x->seq_hi) {
        /* 進んだ分(seq_hi + 1 .. seq)の印を消す: 窓から外れた古い通番の位置にあたる */
        const uint32_t sh = seq - x->seq_hi;
        if (sh >= RPC_GSS_WINDOW) kmemset(x->win, 0, sizeof(x->win));
        else {
            uint32_t s = x->seq_hi + 1u;
            const uint32_t end = seq + 1u;
            while (s != end) {
                const uint32_t b = s & (RPC_GSS_WINDOW - 1u);
                if ((b & 63u) == 0u && end - s >= 64u) { x->win[b >> 6] = 0; s += 64u; continue; }
                x->win[b >> 6] &= ~(1ull << (b & 63u));
                s++;
            }
        }
        win_set(x, seq);
        x->seq_hi = seq;
        return 1;
    }
    const uint32_t diff = x->seq_hi - seq;
    if (diff >= s_window) {
        s_st.seq_old++;
        if (s_st.diff_drop_min == 0 || diff < s_st.diff_drop_min) s_st.diff_drop_min = diff;
        if (diff > s_st.diff_drop_max) s_st.diff_drop_max = diff;
        return 0;
    }
    if (diff > s_st.diff_ok_max) s_st.diff_ok_max = diff;
    if (win_get(x, seq)) { s_st.seq_dup++; return 0; }
    win_set(x, seq);
    return 1;
}

/* ---- 資格 ---- */
int rpc_gss_cred(rpc_ctx_t *ctx, const uint8_t *msg, uint32_t hdr_end, const uint8_t *cb, uint32_t cl,
                 uint32_t vfl, const uint8_t *vb, uint32_t vl, uint32_t *why)
{
    rpc_gss_req_t *g = &ctx->call->gss;
    xdr_dec_t d;
    xdr_dec_init(&d, cb, cl);
    const uint32_t vers = xdr_get_u32(&d), gproc = xdr_get_u32(&d), seq = xdr_get_u32(&d), svc = xdr_get_u32(&d);
    const uint8_t *hp;
    const uint32_t hl = xdr_get_opaque(&d, &hp, 32u);
    *why = RPC_AUTH_BADCRED;
    if (d.err || d.off != cl || vers != 1u || svc < RPC_GSS_SVC_NONE || svc > RPC_GSS_SVC_PRIV) return -1;
    g->gproc = (uint8_t)gproc;
    g->seq = seq;
    g->svc = (uint8_t)svc;
    g->verf_len = 0;
    g->cx = ~0u;
    ctx->cred.flavor = RPC_AUTH_GSS;
    ctx->cred.uid = ctx->cred.gid = 65534u;
    ctx->cred.gss_svc = (uint8_t)svc;
    if (gproc == RPC_GSS_INIT || gproc == RPC_GSS_CONTINUE_INIT) {
        if (vfl != RPC_AUTH_NONE) { *why = RPC_AUTH_BADVERF; return -1; }
        if (gproc == RPC_GSS_CONTINUE_INIT) { *why = RPCSEC_GSS_CREDPROBLEM; return -1; }   /* krb5 は 1 往復で終わる */
        return 0;
    }
    if (gproc != RPC_GSS_DATA && gproc != RPC_GSS_DESTROY) return -1;
    if (hl != 8u) { s_st.ctx_missing++; *why = RPCSEC_GSS_CREDPROBLEM; return -1; }
    const uint32_t idx = kld_be32(hp), gen = kld_be32(hp + 4);
    if (vfl != RPC_AUTH_GSS) { *why = RPC_AUTH_BADVERF; return -1; }
    if (idx >= RPC_GSS_CTXS) { s_st.ctx_missing++; *why = RPCSEC_GSS_CREDPROBLEM; return -1; }
    gss_cx_t *x = &s_cx[idx];
    cx_lock(idx);
    if (x->gen == 0 || x->gen != gen || x->dead) { cx_unlock(idx); s_st.ctx_missing++; *why = RPCSEC_GSS_CREDPROBLEM; return -1; }
    if (now_sec() >= x->endtime) { cx_unlock(idx); s_st.ctx_expired++; *why = RPCSEC_GSS_CTXPROBLEM; return -1; }
    x->refs++;
    cx_unlock(idx);
    /* ヘッダの MIC(xid から資格の終わりまで)。鍵は文脈を作った後は変わらないので錠の外で */
    if (krb5_gss_verify_mic(&x->k, 0, msg, hdr_end, vb, vl) != 0) {
        cx_unref(idx);
        s_st.bad_mic++;
        *why = RPCSEC_GSS_CREDPROBLEM;
        return -1;
    }
    if (seq >= RPC_GSS_MAXSEQ) { cx_unref(idx); s_st.maxseq++; *why = RPCSEC_GSS_CTXPROBLEM; return -1; }
    cx_lock(idx);
    const int ok = window_ok(x, seq);
    x->used = tick();
    cx_unlock(idx);
    if (!ok) { cx_unref(idx); s_st.seq_drop++; return -2; }
    g->cx = idx;
    rpc_cred_t *c = &ctx->cred;
    c->uid = x->uid;
    c->gid = x->gid;
    c->ngids = x->ngids;
    for (uint32_t i = 0; i < x->ngids; i++) c->gids[i] = x->gids[i];
    kstrlcpy(c->machine, x->name, sizeof(c->machine));
    if (x->anon) s_st.anon++;
    uint8_t sq[4];
    kst_be32(sq, seq);
    g->verf_len = (uint8_t)krb5_gss_get_mic(&x->k, 1, sq, 4u, g->verf);
    s_st.data[svc]++;
    return 0;
}

void rpc_gss_put_verf(xdr_enc_t *e, const rpc_gss_req_t *g)
{
    if (g != NULL && g->svc && g->verf_len) {
        xdr_put_u32(e, RPC_AUTH_GSS);
        xdr_put_opaque(e, g->verf, g->verf_len);
    } else {
        xdr_put_u32(e, RPC_AUTH_NONE);
        xdr_put_u32(e, 0);
    }
}

static uint32_t reply_head(rpc_call_t *c, xdr_enc_t *e, uint32_t stat)
{
    xdr_enc_init(e, c->out, c->cap);
    rpc_put_accepted(e, c->ctx.xid, stat, &c->gss);
    return e->len;
}

static void done(rpc_call_t *c, uint32_t n)
{
    c->gss.phase = G_NONE;
    if (c->on_done) c->on_done(c, n);
}

static void reply_error(rpc_call_t *c, uint32_t stat)
{
    xdr_enc_t e;
    reply_head(c, &e, stat);
    if (stat == RPC_GARBAGE_ARGS) g_rpc_stat.garbage_args++;
    else if (stat == RPC_PROC_UNAVAIL) g_rpc_stat.proc_unavail++;
    else g_rpc_stat.system_err++;
    done(c, e.err ? 0 : e.len);
}

static void queue(rpc_call_t *c)
{
    if (c->queue_work) { c->queue_work(c); return; }
    /* 並べる先が無い(試験の呼び出し): その場で全部 */
    while (rpc_call_work(c, 0, 0) == 1) { }
}

/* ---- INIT: AP-REQ の検証を区切る ---- */
static void init_reply(rpc_call_t *c)
{
    rpc_gss_req_t *g = &c->gss;
    const uint8_t *req, *rep;
    uint32_t rl, repl;
    const krb5_ap_t *ap;
    const int rc = krb5_ap_result(g->ap - 1, &req, &rl, &ap, &rep, &repl);
    xdr_enc_t e;
    gss_cx_t *x = NULL;
    uint32_t idx = 0, gen = 0;
    if (rc == 0) {
        (void)klock_take(&s_lock);   /* 空きを選ぶ順だけ。書きかけは残らない */
        x = cx_alloc();
        if (x) {
            idx = (uint32_t)(x - s_cx);
            /* 段階 14.4: 世代は起動ごとの乱数で始める。1 から振ると、IP を引き取った側で相手側のコントローラが振った
             * ハンドルが自分のクライアントのコンテキストに当たり、MIC が合わずに数えられる(SMB のセッション番号と同じ)*/
            if (!s_gen_seeded) {
                uint32_t r = 0;
                (void)osal_random(&r, sizeof(r));
                s_gen = r | 1u;
                s_gen_seeded = 1;
            }
            gen = s_gen++;
            if (s_gen == 0) s_gen = 1;
            x->gen = gen;
            x->used = tick();
            x->refs = 1;   /* 答えを作り終えるまで */
            cx_unlock(idx);
        }
        klock_give(&s_lock);
    }
    int ok = rc == 0 && x != NULL;
    if (ok) {
        const krb5_key_t *k = ap->subkey.len ? &ap->subkey : &ap->skey;
        ok = krb5_gss_init(&x->k, k) == 0;
        x->endtime = ap->endtime;
        kstrlcpy(x->name, ap->cname, sizeof(x->name));
        map_name(x, ap->cname, ap->sname);
    }
    /* 応答: 検証子は seq_window の MIC(成功のとき)*/
    g->verf_len = 0;
    if (ok) {
        uint8_t w[4];
        kst_be32(w, s_window);
        g->verf_len = (uint8_t)krb5_gss_get_mic(&x->k, 1, w, 4u, g->verf);
    }
    reply_head(c, &e, RPC_SUCCESS);
    if (ok) {
        uint8_t h[8];
        kst_be32(h, idx);
        kst_be32(h + 4, gen);
        xdr_put_opaque(&e, h, 8u);
        xdr_put_u32(&e, GSS_S_COMPLETE);
        xdr_put_u32(&e, 0);
        xdr_put_u32(&e, s_window);
        uint8_t tok[1024];
        const uint32_t tl = repl ? krb5_gss_aprep(rep, repl, tok, sizeof(tok)) : 0u;
        xdr_put_opaque(&e, tok, tl);
        s_st.init_ok++;
    } else {
        xdr_put_opaque(&e, NULL, 0);
        xdr_put_u32(&e, GSS_S_FAILURE);
        xdr_put_u32(&e, rc < 0 ? (uint32_t)-rc : 0u);
        xdr_put_u32(&e, 0);
        xdr_put_opaque(&e, NULL, 0);
        s_st.init_fail++;
        s_st.last_krb_err = rc < 0 ? (uint32_t)-rc : 0u;
        if (x) { cx_lock(idx); x->refs = 0; cx_free(x); cx_unlock(idx); x = NULL; }
    }
    krb5_ap_end(g->ap - 1);
    g->ap = 0;
    if (x) cx_unref(idx);
    g_rpc_stat.success++;
    done(c, e.err ? 0 : e.len);
}

/* ---- 手続きへ回す(integ / priv の本体が揃った後)---- */
static int dispatch(rpc_call_t *c)
{
    rpc_gss_req_t *g = &c->gss;
    if (g->blen < 4u || kld_be32(g->body) != g->seq) { s_st.bad_body++; reply_error(c, RPC_GARBAGE_ARGS); return 0; }
    xdr_dec_t args;
    xdr_dec_init(&args, g->body + 4, g->blen - 4u);
    xdr_enc_t *e = &c->enc;
    xdr_enc_init(e, c->out, c->cap - RPC_GSS_TAIL);
    e->len = g->res_off;
    xdr_put_u32(e, g->seq);
    c->head = e->len;
    const rpc_program_t *p = (const rpc_program_t *)c->prog;
    g->phase = G_DISP;
    int st = rpc_run(p, &c->ctx, &args, e);
    if (st == RPC_ASYNC) {
        if (g->phase != G_FIN) { g->phase = G_WAIT; return 0; }   /* 手続きが後で rpc_call_finish を呼ぶ */
        st = g->fin_st;
    } else {
        g->phase = G_FIN;
    }
    (void)rpc_gss_finish(c, st);
    return g->phase == G_OUT;   /* 包む(断ったなら答え済み)*/
}

/* 結果を包む仕事を始める */
static void out_begin(rpc_call_t *c)
{
    rpc_gss_req_t *g = &c->gss;
    const uint32_t end = c->enc.len, dlen = end - g->res_off;   /* seq | 結果 */
    g->off = 0;
    if (g->svc == RPC_GSS_SVC_INTEG) {
        kst_be32(c->out + g->res_off - 4u, dlen);
        krb5_gss_mic_start(&s_cx[g->cx].k, 1, &g->h);
    } else {
        g->tok_off = g->res_off - 2u * KRB5_GSS_HDR;
        const uint32_t tl = krb5_gss_wrap_begin(&s_cx[g->cx].k, 1, &g->st, c->out + g->tok_off, dlen);
        kst_be32(c->out + g->tok_off - 4u, tl);
        g->wlen = g->tok_off + tl;
    }
    g->phase = G_OUT;
}

int rpc_gss_finish(rpc_call_t *c, int st)
{
    rpc_gss_req_t *g = &c->gss;
    if (g->svc < RPC_GSS_SVC_INTEG || g->phase == G_NONE) return 0;
    if (g->phase == G_DISP) { g->fin_st = st; g->phase = G_FIN; return 1; }   /* 処理の中で答えが出た: dispatch が続ける */
    if (st != RPC_SUCCESS || c->enc.err) {
        int why = st == RPC_SUCCESS ? RPC_SYSTEM_ERR : st;
        if (st == RPC_SUCCESS) g_rpc_stat.reply_too_big++;
        if (why != RPC_PROC_UNAVAIL && why != RPC_GARBAGE_ARGS) why = RPC_SYSTEM_ERR;
        reply_error(c, (uint32_t)why);
        return 1;
    }
    const int in_work = g->phase == G_FIN;
    out_begin(c);
    if (!in_work) queue(c);   /* 後で答えた: 並べ直す(仕事の中なら呼び手がそのまま続ける)*/
    return 1;
}

/* ---- プログラムが決まった後 ---- */
uint32_t rpc_gss_start(rpc_ctx_t *ctx, const void *prog, xdr_dec_t *args, uint8_t *out, uint32_t cap)
{
    rpc_call_t *c = ctx->call;
    rpc_gss_req_t *g = &c->gss;
    xdr_enc_t e;
    c->out = out;
    c->cap = cap;
    c->prog = prog;
    if (g->gproc == RPC_GSS_INIT) {
        const uint8_t *tok, *req;
        uint32_t rl;
        const uint32_t tl = xdr_get_opaque(args, &tok, 64u * 1024u);
        if (ctx->proc != 0 || args->err || krb5_gss_apreq(tok, tl, &req, &rl) != 0) {
            g->svc = 0;   /* 検証子は AUTH_NONE */
            xdr_enc_init(&e, out, cap);
            rpc_put_accepted(&e, ctx->xid, RPC_SUCCESS, NULL);
            xdr_put_opaque(&e, NULL, 0);
            xdr_put_u32(&e, GSS_S_DEFECTIVE_TOKEN);
            xdr_put_u32(&e, 0);
            xdr_put_u32(&e, 0);
            xdr_put_opaque(&e, NULL, 0);
            s_st.init_fail++;
            g_rpc_stat.success++;
            return e.err ? 0 : e.len;
        }
        int h = krb5_ap_begin(req, rl, now_sec());
        if (h < 0) {
            /* 区切る文脈が空いていない: 断る(客はやり直す。数える)*/
            s_st.init_sync++;
            g->svc = 0;
            xdr_enc_init(&e, out, cap);
            rpc_put_accepted(&e, ctx->xid, RPC_SUCCESS, NULL);
            xdr_put_opaque(&e, NULL, 0);
            xdr_put_u32(&e, GSS_S_FAILURE);   /* 相互認証の答えを作れないので断る(客はやり直す)*/
            xdr_put_u32(&e, 0);
            xdr_put_u32(&e, 0);
            xdr_put_opaque(&e, NULL, 0);
            s_st.init_fail++;
            g_rpc_stat.success++;
            return e.err ? 0 : e.len;
        }
        g->ap = h + 1;
        g->ap_wait = 0;
        g->phase = G_INIT;
        queue(c);
        return RPC_REPLY_PENDING;
    }
    if (g->gproc == RPC_GSS_DESTROY) {
        xdr_enc_init(&e, out, cap);
        rpc_put_accepted(&e, ctx->xid, RPC_SUCCESS, g);
        if (g->cx < RPC_GSS_CTXS) { cx_lock(g->cx); s_cx[g->cx].dead = 1; cx_unlock(g->cx); }
        s_st.destroy++;
        g_rpc_stat.success++;
        return e.err ? 0 : e.len;
    }
    if (g->svc == RPC_GSS_SVC_NONE) return RPC_GSS_GO_ON;
    /* integrity: { databody_integ<>, checksum<> }、privacy: { databody_priv<> } */
    const uint8_t *b, *ck = NULL;
    uint32_t bl, cl = 0;
    bl = xdr_get_opaque(args, &b, 4u * 1024u * 1024u);
    if (g->svc == RPC_GSS_SVC_INTEG) cl = xdr_get_opaque(args, &ck, 64u);
    if (args->err) {
        s_st.bad_body++;
        xdr_enc_init(&e, out, cap);
        rpc_put_accepted(&e, ctx->xid, RPC_GARBAGE_ARGS, g);
        g_rpc_stat.garbage_args++;
        return e.err ? 0 : e.len;
    }
    g->body = (uint8_t *)(uintptr_t)b;   /* 要求の置き場(privacy はその場で解く。GSS の記録はリングに留めない)*/
    g->blen = bl;
    g->ck = ck;
    g->cklen = cl;
    g->off = 0;
    g->begun = 0;
    xdr_enc_init(&e, out, cap);
    rpc_put_accepted(&e, ctx->xid, RPC_SUCCESS, g);
    /* 結果の前を空ける: integ = 長さ 4、priv = 長さ 4 + トークンの頭 16 + confounder 16 */
    g->res_off = e.len + (g->svc == RPC_GSS_SVC_INTEG ? 4u : 4u + 2u * KRB5_GSS_HDR);
    if (g->res_off + 4u + RPC_GSS_TAIL > cap) return 0;
    g->phase = G_IN;
    queue(c);
    return RPC_REPLY_PENDING;
}

/* ---- 区切った仕事 ---- */
static void max_us(uint64_t *m, uint64_t ts)
{
    const uint64_t u = get_us_from(ts);
    if (u > *m) *m = u;
}

int rpc_call_work(rpc_call_t *c, uint64_t t0, uint32_t budget_us)
{
    rpc_gss_req_t *g = &c->gss;
    const int timed = budget_us != 0u;
    s_st.work_calls++;
    for (;;) {
        if (timed && get_us_from(t0) >= budget_us) return 1;
        switch (g->phase) {
        case G_INIT: {
            /* 1 段は冷えていると 30 us 近い: step の頭でだけ進める(200 回来なければそのまま)*/
            if (timed && get_us_from(t0) > 10u && ++g->ap_wait < 200u) return 1;
            g->ap_wait = 0;
            const uint64_t ts = timer_now();
            const int more = krb5_ap_step(g->ap - 1);
            const uint64_t us = get_us_from(ts);
            if (us > s_st.init_max_step_us) s_st.init_max_step_us = us;
            if (more) continue;
            init_reply(c);
            return 0;
        }
        case G_IN:
            if (g->svc == RPC_GSS_SVC_INTEG) {
                if (!g->begun) { krb5_gss_mic_start(&s_cx[g->cx].k, 0, &g->h); g->begun = 1; }
                if (g->off < g->blen) {
                    const uint64_t ts = timer_now();
                    const uint32_t n = g->blen - g->off < CHUNK ? g->blen - g->off : CHUNK;
                    crypto_hmac_update(&g->h, g->body + g->off, n);
                    g->off += n;
                    max_us(&s_st.in_max_us, ts);
                    continue;
                }
                if (krb5_gss_mic_check(&s_cx[g->cx].k, 0, &g->h, g->ck, g->cklen) != 0) {
                    s_st.bad_mic++;
                    reply_error(c, RPC_GARBAGE_ARGS);
                    return 0;
                }
            } else {
                if (!g->begun) {
                    if (krb5_gss_unwrap_begin(&s_cx[g->cx].k, 0, &g->st, g->body, g->blen) != 0) {
                        s_st.bad_body++;
                        reply_error(c, RPC_GARBAGE_ARGS);
                        return 0;
                    }
                    g->begun = 1;
                }
                const uint64_t ts = timer_now();
                const int r = krb5_dec_step(&g->st, CHUNK);
                max_us(&s_st.in_max_us, ts);
                if (r == 1) continue;
                uint8_t *pt;
                uint32_t pl;
                if (r != 0 || krb5_gss_unwrap_end(&s_cx[g->cx].k, g->body, g->blen, &pt, &pl) != 0) {
                    s_st.bad_mic++;
                    reply_error(c, RPC_GARBAGE_ARGS);
                    return 0;
                }
                g->body = pt;
                g->blen = pl;
            }
            {
                const uint64_t ts = timer_now();
                const int more = dispatch(c);
                max_us(&s_st.disp_max_us, ts);
                if (!more) return 0;   /* 後で答える / 断った */
            }
            continue;                  /* 包む */
        case G_OUT:
            if (g->svc == RPC_GSS_SVC_INTEG) {
                const uint32_t dlen = c->enc.len - g->res_off;
                if (g->off < dlen) {
                    const uint64_t ts = timer_now();
                    const uint32_t n = dlen - g->off < CHUNK ? dlen - g->off : CHUNK;
                    crypto_hmac_update(&g->h, c->out + g->res_off + g->off, n);
                    g->off += n;
                    max_us(&s_st.out_max_us, ts);
                    continue;
                }
                uint8_t *tp = c->out + c->enc.len + 4u;
                const uint32_t tl = krb5_gss_mic_make(&s_cx[g->cx].k, 1, &g->h, tp);
                kst_be32(c->out + c->enc.len, tl);
                g_rpc_stat.success++;
                done(c, c->enc.len + 4u + tl);
                return 0;
            } else {
                const uint64_t ts = timer_now();
                const int more = krb5_enc_step(&g->st, CHUNK);
                max_us(&s_st.out_max_us, ts);
                if (more == 1) continue;
                g_rpc_stat.success++;
                done(c, g->wlen);
                return 0;
            }
        default:
            return 0;
        }
    }
}

void rpc_call_release(rpc_call_t *c)
{
    rpc_gss_req_t *g = &c->gss;
    if (g->ap) { const int h = g->ap - 1; *(volatile __typeof__(g->ap) *)&g->ap = 0; krb5_ap_end(h); }
    const uint32_t cx = g->svc ? g->cx : ~0u;
    *(volatile uint32_t *)&g->cx = ~0u;   /* 欄を空けてから返す(途中でコアが止まっても、片付けが 2 回返さないように。段階 29.5b)*/
    if (cx < RPC_GSS_CTXS) cx_unref(cx);
    g->svc = 0;
    g->phase = G_NONE;
}

void rpc_gss_stat_clear(void) { kmemset(s_stc, 0, sizeof(s_stc)); }

void rpc_gss_show(void)
{
    gss_st_t t;
    gss_st_sum(&t);
    uint32_t n = 0, dead = 0, refs = 0;
    for (unsigned i = 0; i < RPC_GSS_CTXS; i++) {
        if (s_cx[i].gen == 0) continue;
        n++;
        dead += s_cx[i].dead;
        refs += s_cx[i].refs;
    }
    osal_log(OSAL_LOG_INFO, "rpc: RPCSEC_GSS: 文脈 %u(消す印 %u、使用中の参照 %u)、INIT 通った %llu / 断った %llu(その場で検証 %llu、"
             "最後の KRB-ERROR %u)、DESTROY %llu、追い出した %llu\n", n, dead, refs, (unsigned long long)t.init_ok,
             (unsigned long long)t.init_fail, (unsigned long long)t.init_sync, t.last_krb_err,
             (unsigned long long)t.destroy, (unsigned long long)t.evicted);
    osal_log(OSAL_LOG_INFO, "rpc: RPCSEC_GSS: DATA krb5 %llu / krb5i %llu / krb5p %llu(nobody %llu)、文脈が無い %llu、期限切れ %llu、"
             "MIC が合わない %llu、本体が壊れている %llu、窓で捨てた %llu(古い %llu / 見た %llu、頭からの差: 受けた最大 %llu / 捨てた %llu〜%llu)、MAXSEQ %llu、仕事 %llu 回(1 段の最大: INIT %llu / 解く %llu / 手続き %llu / 包む %llu us)\n",
             (unsigned long long)t.data[1], (unsigned long long)t.data[2], (unsigned long long)t.data[3],
             (unsigned long long)t.anon, (unsigned long long)t.ctx_missing, (unsigned long long)t.ctx_expired,
             (unsigned long long)t.bad_mic, (unsigned long long)t.bad_body, (unsigned long long)t.seq_drop,
             (unsigned long long)t.seq_old, (unsigned long long)t.seq_dup,
             (unsigned long long)t.diff_ok_max, (unsigned long long)t.diff_drop_min, (unsigned long long)t.diff_drop_max,
             (unsigned long long)t.maxseq, (unsigned long long)t.work_calls, (unsigned long long)t.init_max_step_us,
             (unsigned long long)t.in_max_us, (unsigned long long)t.disp_max_us, (unsigned long long)t.out_max_us);
    for (unsigned i = 0; i < RPC_GSS_USERS; i++)
        if (s_users[i].in_use)
            osal_log(OSAL_LOG_INFO, "rpc: RPCSEC_GSS: 利用者 %s -> uid %u gid %u(補助 %u)\n", s_users[i].name, s_users[i].uid,
                     s_users[i].gid, s_users[i].ngids);
}
