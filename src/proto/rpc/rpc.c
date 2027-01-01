/*=================================================================
 * ONC RPC v2(RFC 5531)のサーバ側の芯。説明は rpc.h。
 *
 * 呼び出し(RFC 5531 9 章):
 *   xid, msg_type(0 = CALL), rpcvers(2), prog, vers, proc, cred(opaque_auth), verf(opaque_auth), 引数
 * 応答:
 *   xid, msg_type(1 = REPLY), reply_stat
 *     MSG_ACCEPTED: verf(AUTH_NONE, 長さ 0), accept_stat, [SUCCESS: 結果 / PROG_MISMATCH: low, high]
 *     MSG_DENIED:   reject_stat, [RPC_MISMATCH: low, high / AUTH_ERROR: auth_stat]
 * ===============================================================*/
#include "rpc.h"
#include "klib.h"
#include "osal.h"
#include "vfs_part.h"

rpc_stat_t g_rpc_stats[SMP_MAX_CORES];
void rpc_stat_sum(rpc_stat_t *t)
{
    uint32_t *const d = (uint32_t *)(void *)t;
    kmemset(t, 0, sizeof(*t));
    for (unsigned c = 0; c < smp_ncores(); c++)
        for (uint32_t k = 0; k < sizeof(*t) / 4u; k++) d[k] += ((const uint32_t *)(const void *)&g_rpc_stats[c])[k];
}

static const rpc_program_t *s_progs[RPC_MAX_PROGRAMS];
static unsigned s_nprogs;

int rpc_register(const rpc_program_t *p)
{
    if (p == NULL || p->dispatch == NULL || p->vers_lo > p->vers_hi) return -1;
    if (rpc_find_program(p->prog) != NULL || s_nprogs >= RPC_MAX_PROGRAMS) return -1;
    s_progs[s_nprogs++] = p;
    return 0;
}

const rpc_program_t *rpc_find_program(uint32_t prog)
{
    for (unsigned i = 0; i < s_nprogs; i++)
        if (s_progs[i]->prog == prog) return s_progs[i];
    return NULL;
}

void rpc_unregister_all(void)
{
    s_nprogs = 0;
}

/* AUTH_SYS(RFC 5531 付録 A): stamp, machinename<255>, uid, gid, gids<16>。本体の長さと読んだ量が合うこと。 */
static int parse_auth_sys(const uint8_t *body, uint32_t blen, rpc_cred_t *c)
{
    xdr_dec_t d;
    xdr_dec_init(&d, body, blen);
    c->stamp = xdr_get_u32(&d);
    (void)xdr_get_string(&d, c->machine, sizeof(c->machine), RPC_AUTH_SYS_NAME_MAX);
    c->uid = xdr_get_u32(&d);
    c->gid = xdr_get_u32(&d);
    c->ngids = xdr_get_u32(&d);
    if (d.err || c->ngids > RPC_AUTH_SYS_GIDS) return -1;
    for (uint32_t i = 0; i < c->ngids; i++) c->gids[i] = xdr_get_u32(&d);
    if (d.err || d.off != blen) return -1;
    return 0;
}

static void put_reply_head(xdr_enc_t *e, uint32_t xid, uint32_t reply_stat)
{
    xdr_put_u32(e, xid);
    xdr_put_u32(e, RPC_REPLY);
    xdr_put_u32(e, reply_stat);
}

static uint32_t reply_denied_auth(xdr_enc_t *e, uint32_t xid, uint32_t why)
{
    put_reply_head(e, xid, RPC_MSG_DENIED);
    xdr_put_u32(e, RPC_AUTH_ERROR);
    xdr_put_u32(e, why);
    return e->err ? 0 : e->len;
}

/* MSG_ACCEPTED の頭(verf = AUTH_NONE か RPCSEC_GSS の seq の MIC)と accept_stat */
void rpc_put_accepted(xdr_enc_t *e, uint32_t xid, uint32_t stat, const rpc_gss_req_t *g)
{
    put_reply_head(e, xid, RPC_MSG_ACCEPTED);
    rpc_gss_put_verf(e, g);
    xdr_put_u32(e, stat);
}
static void put_accepted(xdr_enc_t *e, uint32_t xid, uint32_t stat) { rpc_put_accepted(e, xid, stat, NULL); }

uint32_t rpc_process(const uint8_t *msg, uint32_t len, rpc_ctx_t *ctx, uint8_t *out, uint32_t cap)
{
    return rpc_process_split(msg, len, len, NULL, NULL, 0, ctx, out, cap);
}

uint32_t rpc_process_split(const uint8_t *msg, uint32_t split, uint32_t len, const uint8_t *msg2, uint8_t *scr, uint32_t scr_cap,
                           rpc_ctx_t *ctx, uint8_t *out, uint32_t cap)
{
    xdr_dec_t d;
    xdr_enc_t e;
    xdr_dec_init_split(&d, msg, split, msg2, len, scr, scr_cap);
    xdr_enc_init(&e, out, cap);

    const uint32_t xid = xdr_get_u32(&d);
    const uint32_t mtype = xdr_get_u32(&d);
    if (d.err) { g_rpc_stat.dropped_short++; return 0; }
    if (mtype != RPC_CALL) { g_rpc_stat.dropped_not_call++; return 0; }
    g_rpc_stat.calls++;
    ctx->xid = xid;
    rpc_gss_req_t *g = NULL;
    if (ctx->call) {
        g = &ctx->call->gss;
        g->svc = 0;
        g->phase = 0;
        g->verf_len = 0;
        g->cx = ~0u;
    }

    const uint32_t rpcvers = xdr_get_u32(&d);
    if (d.err) { g_rpc_stat.dropped_short++; return 0; }
    if (rpcvers != RPC_VERS) {
        g_rpc_stat.rpc_mismatch++;
        put_reply_head(&e, xid, RPC_MSG_DENIED);
        xdr_put_u32(&e, RPC_RPC_MISMATCH);
        xdr_put_u32(&e, RPC_VERS);
        xdr_put_u32(&e, RPC_VERS);
        return e.err ? 0 : e.len;
    }
    ctx->prog = xdr_get_u32(&d);
    ctx->vers = xdr_get_u32(&d);
    ctx->proc = xdr_get_u32(&d);
    if (d.err) { g_rpc_stat.dropped_short++; return 0; }

    /* 資格 */
    const uint32_t cfl = xdr_get_u32(&d);
    const uint8_t *cbody;
    const uint32_t clen = xdr_get_opaque(&d, &cbody, RPC_AUTH_BODY_MAX);
    if (d.err) { g_rpc_stat.auth_badcred++; return reply_denied_auth(&e, xid, RPC_AUTH_BADCRED); }
    kmemset(&ctx->cred, 0, sizeof(ctx->cred));
    ctx->cred.flavor = cfl;
    if (cfl == RPC_AUTH_NONE) {
        if (clen != 0) { g_rpc_stat.auth_badcred++; return reply_denied_auth(&e, xid, RPC_AUTH_BADCRED); }
    } else if (cfl == RPC_AUTH_SYS) {
        if (parse_auth_sys(cbody, clen, &ctx->cred) != 0) {
            g_rpc_stat.auth_badcred++;
            return reply_denied_auth(&e, xid, RPC_AUTH_BADCRED);
        }
    } else if (cfl == RPC_AUTH_TLS && clen == 0 && ctx->proc == 0) {
        /* RFC 9289 4.1: AUTH_TLS は NULL の手続きで「TLS に切り替えられるか」を問うだけ。本体は空。
         * 応じられるなら検証子 AUTH_NONE の本体に "STARTTLS" を入れて答え、この応答の後で TLS へ切り替える。
         * 応じられないとき(UDP・証明書が無い・もう TLS)は普通の NULL として答える(knfsd と同じ)。 */
        const uint32_t vfl0 = xdr_get_u32(&d);
        const uint8_t *vb0;
        (void)xdr_get_opaque(&d, &vb0, RPC_AUTH_BODY_MAX);
        if (d.err || vfl0 != RPC_AUTH_NONE) { g_rpc_stat.auth_badverf++; return reply_denied_auth(&e, xid, RPC_AUTH_BADVERF); }
        if (rpc_find_program(ctx->prog) == NULL) {
            g_rpc_stat.prog_unavail++;
            put_accepted(&e, xid, RPC_PROG_UNAVAIL);
            return e.err ? 0 : e.len;
        }
        put_reply_head(&e, xid, RPC_MSG_ACCEPTED);
        if (ctx->tls_capable) {
            static const uint8_t st[8] = { 'S', 'T', 'A', 'R', 'T', 'T', 'L', 'S' };
            xdr_put_u32(&e, RPC_AUTH_NONE);
            xdr_put_opaque(&e, st, sizeof(st));
            ctx->starttls = 1;
            g_rpc_stat.starttls++;
        } else {
            xdr_put_u32(&e, RPC_AUTH_NONE);
            xdr_put_u32(&e, 0);
        }
        xdr_put_u32(&e, RPC_SUCCESS);
        g_rpc_stat.success++;
        return e.err ? 0 : e.len;
    } else if (cfl == RPC_AUTH_GSS) {
        /* RPCSEC_GSS(段階 14.3)。後で答えられる呼び出し(TCP)で、記録が 1 片のときだけ */
        if (g == NULL || (msg2 != NULL && split < len)) { g_rpc_stat.auth_badcred++; return reply_denied_auth(&e, xid, RPC_AUTH_BADCRED); }
        const uint32_t hdr_end = d.off;
        const uint32_t gvfl = xdr_get_u32(&d);
        const uint8_t *gvb;
        const uint32_t gvl = xdr_get_opaque(&d, &gvb, RPC_AUTH_BODY_MAX);
        if (d.err) { g_rpc_stat.auth_badverf++; return reply_denied_auth(&e, xid, RPC_AUTH_BADVERF); }
        uint32_t why = RPC_AUTH_BADCRED;
        const int r = rpc_gss_cred(ctx, msg, hdr_end, cbody, clen, gvfl, gvb, gvl, &why);
        if (r == -2) {
            /* 窓より古い / 見た通番: 答えない(RFC 2203 5.3.3.1)。NFSv4 の客は接続が切れるまで送り直さないので、
             * 捨てたら接続を閉じる。客はつなぎ直し、新しい通番で送り直す(nconnect で接続ごとの遅れが窓を越えたとき)*/
            g_rpc_stat.gss_drop++;
            ctx->close_conn = 1;
            return 0;
        }
        if (r < 0) { g->svc = 0; g_rpc_stat.gss_denied++; return reply_denied_auth(&e, xid, why); }
    } else {
        g_rpc_stat.auth_badcred++;
        return reply_denied_auth(&e, xid, RPC_AUTH_BADCRED);
    }
    if (cfl != RPC_AUTH_GSS) {
        /* 検証子(AUTH_NONE / AUTH_SYS の呼び出しでは AUTH_NONE だけ) */
        const uint32_t vfl = xdr_get_u32(&d);
        const uint8_t *vbody;
        (void)xdr_get_opaque(&d, &vbody, RPC_AUTH_BODY_MAX);
        if (d.err || vfl != RPC_AUTH_NONE) { g_rpc_stat.auth_badverf++; return reply_denied_auth(&e, xid, RPC_AUTH_BADVERF); }
    }

    const rpc_gss_req_t *gv = (g != NULL && g->svc) ? g : NULL;   /* 応答の検証子 */
    const rpc_program_t *p = rpc_find_program(ctx->prog);
    if (p == NULL) {
        g_rpc_stat.prog_unavail++;
        rpc_put_accepted(&e, xid, RPC_PROG_UNAVAIL, gv);
        return e.err ? 0 : e.len;
    }
    if (ctx->vers < p->vers_lo || ctx->vers > p->vers_hi || (ctx->vers < 32u && (p->vers_skip & (1u << ctx->vers)))) {
        g_rpc_stat.prog_mismatch++;
        rpc_put_accepted(&e, xid, RPC_PROG_MISMATCH, gv);
        xdr_put_u32(&e, p->vers_lo);
        xdr_put_u32(&e, p->vers_hi);
        return e.err ? 0 : e.len;
    }

    xdr_dec_t args;
    xdr_dec_rest(&args, &d);
    if (gv != NULL || (g != NULL && g->gproc == RPC_GSS_INIT && ctx->cred.flavor == RPC_AUTH_GSS)) {
        /* INIT / DESTROY / integrity / privacy は rpc_gss.c が答える(区切る仕事に並べる)*/
        const uint32_t r = rpc_gss_start(ctx, p, &args, out, cap);
        if (r != RPC_GSS_GO_ON) return r;
    }
    /* 手続き: 結果は SUCCESS の頭の後ろへ書かせる。失敗なら頭から書き直す */
    rpc_put_accepted(&e, xid, RPC_SUCCESS, gv);
    const uint32_t head = e.len;
    if (e.err) return 0;
    if (ctx->call) {
        rpc_call_t *c = ctx->call;
        c->enc = e;
        c->head = head;
        c->out = out;
        c->cap = cap;
    }
    const int st = rpc_run(p, ctx, &args, ctx->call ? &ctx->call->enc : &e);
    if (st == RPC_ASYNC && ctx->call) return RPC_REPLY_PENDING;
    if (ctx->call) e = ctx->call->enc;
    if (st == RPC_SUCCESS && !e.err) {
        g_rpc_stat.success++;
        return e.len;
    }
    int why = st;
    if (st == RPC_SUCCESS) {   /* 結果が応答の場所に入り切らなかった */
        g_rpc_stat.reply_too_big++;
        why = RPC_SYSTEM_ERR;
    }
    if (why == RPC_PROC_UNAVAIL) g_rpc_stat.proc_unavail++;
    else if (why == RPC_GARBAGE_ARGS) g_rpc_stat.garbage_args++;
    else { g_rpc_stat.system_err++; why = RPC_SYSTEM_ERR; }
    (void)head;
    xdr_enc_init(&e, out, cap);
    rpc_put_accepted(&e, xid, (uint32_t)why, gv);
    return e.err ? 0 : e.len;
}

int rpc_run(const rpc_program_t *p, rpc_ctx_t *ctx, xdr_dec_t *args, xdr_enc_t *res)
{
    rpc_call_t *const c = ctx->call;
    if (c != NULL) { c->home_fn = NULL; c->lost = NULL; }
    if (c == NULL || c->away != RPC_AWAY) return p->dispatch(ctx, args, res);
    const xdr_dec_t a0 = *args;
    const uint32_t len = res->len;
    if (p->any_core) {
        const int st = p->dispatch(ctx, args, res);
        if (st == RPC_MOVE) { rpc_call_move(c, c->home_fn); return RPC_ASYNC; }
        if (st != RPC_HOME) return st;
    }
    c->args = a0;
    c->enc.len = len;
    c->enc.err = 0;
    c->hprog = p;
    c->away = RPC_AT_HOME;
    c->hand(c);   /* この後 c に触らない */
    return RPC_ASYNC;
}

void rpc_call_move(rpc_call_t *c, void (*fn)(rpc_call_t *c))
{
    c->home_fn = fn;
    c->away = RPC_AT_HOME;
    c->hand(c);
}
void rpc_call_run_home(rpc_call_t *c)
{
    if (vsec_enter_wait() != 0) return;   /* 全部が立て直される */
    if (c->home_fn) { c->home_fn(c); vsec_leave(); return; }
    const int st = ((const rpc_program_t *)c->hprog)->dispatch(&c->ctx, &c->args, &c->enc);
    vsec_leave();
    if (st != RPC_ASYNC) rpc_call_finish(c, st);
}

void rpc_call_returned(rpc_call_t *c)
{
    c->away = 0;
    rpc_call_finish(c, c->fin_st);
}

int rpc_call_grow(rpc_call_t *c, uint32_t need)
{
    if (c == NULL) return -1;
    if (need <= c->enc.cap) return 0;
    if (c->grow == NULL) return -1;
    /* RPCSEC_GSS の integrity / privacy: 結果の後ろに MIC / Wrap の尻尾を空けておく */
    const uint32_t tail = c->gss.svc >= RPC_GSS_SVC_INTEG ? RPC_GSS_TAIL : 0u;
    c->enc.cap += tail;   /* 置き場の本当の大きさで比べさせる */
    const int r = c->grow(c, need + tail);
    c->enc.cap -= tail;
    return r;
}

void rpc_call_finish(rpc_call_t *c, int st)
{
    if (c->away == RPC_AT_HOME) { c->fin_st = st; c->back(c); return; }   /* 包みと送りは接続のコアで(段階 29.5b)*/
    if (rpc_gss_finish(c, st)) return;   /* integrity / privacy: 結果を包む仕事に並べた */
    xdr_enc_t e = c->enc;
    uint32_t n;
    if (st == RPC_SUCCESS && !e.err) {
        g_rpc_stat.success++;
        n = e.len;
    } else {
        int why = st;
        if (st == RPC_SUCCESS) { g_rpc_stat.reply_too_big++; why = RPC_SYSTEM_ERR; }
        if (why == RPC_PROC_UNAVAIL) g_rpc_stat.proc_unavail++;
        else if (why == RPC_GARBAGE_ARGS) g_rpc_stat.garbage_args++;
        else { g_rpc_stat.system_err++; why = RPC_SYSTEM_ERR; }
        xdr_enc_init(&e, c->out, c->cap);
        rpc_put_accepted(&e, c->ctx.xid, (uint32_t)why, c->gss.svc ? &c->gss : NULL);
        n = e.err ? 0 : e.len;
    }
    if (c->on_done) c->on_done(c, n);
}
