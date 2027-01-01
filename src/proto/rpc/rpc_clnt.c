/*=================================================================
 * ONC RPC の客の側(UDP)。説明は rpc_clnt.h。
 * ===============================================================*/
#include "vfs_undo.h"   /* 一番初めに(書き込みの記録。段階 29.6c)*/
#include "rpc_clnt.h"
#include "vfs_part.h"
#include "rpc.h"
#include "klib.h"
#include "osal.h"
#include "job.h"
#include "udp.h"
#include "arp.h"
#include "netif.h"

enum { CL_FREE = 0, CL_ARP, CL_GETPORT, CL_CALL };
#define CL_RETRY_US  1000000ull
#define CL_ARP_US    200000ull
#define CL_ARP_TRIES 15u

typedef struct {
    int         st;
    netaddr_t   local, dst;
    uint16_t    port;            /* 0 = まだ知らない */
    uint8_t     mac[6];
    uint32_t    prog, vers, proc;
    uint32_t    xid;             /* いま待っている応答の xid(GETPORT か本体)*/
    uint32_t    tries;
    uint64_t    sent;            /* 最後に送った時刻(timer_now)*/
    rpc_clnt_done_fn done;
    void       *ctx;
    uint32_t    alen;
    uint8_t     args[RPC_CLNT_ARGS_MAX];
} cl_t;

static cl_t     s_cl[RPC_CLNT_CALLS];
#define s_cl VU_ST(s_cl)
static uint16_t s_lport;
static uint32_t s_xid;
static job_t   *s_job;
static uint8_t  s_msg[RPC_CLNT_ARGS_MAX + 256u];
static struct { uint32_t calls, ok, failed, timeouts, noport, noarp, sent, resent, replies, stray; } s_st;

static void finish(cl_t *c, int st, xdr_dec_t *res)
{
    const rpc_clnt_done_fn fn = c->done;
    void *ctx = c->ctx;
    c->st = CL_FREE;
    if (st == 0) s_st.ok++; else s_st.failed++;
    if (st == RPC_CLNT_ETIMEDOUT) s_st.timeouts++;
    if (st == RPC_CLNT_ENOPORT) s_st.noport++;
    if (st == RPC_CLNT_ENOARP) s_st.noarp++;
    if (fn) fn(ctx, st, res);
}

/* 呼び出しを組んで送る。GETPORT なら portmap v2 の GETPORT(prog, vers, UDP, 0)*/
static int send_call(cl_t *c, int getport)
{
    xdr_enc_t e;
    xdr_enc_init(&e, s_msg, sizeof(s_msg));
    c->xid = vundo_seq32(&s_xid);
    xdr_put_u32(&e, c->xid);
    xdr_put_u32(&e, RPC_CALL);
    xdr_put_u32(&e, RPC_VERS);
    xdr_put_u32(&e, getport ? 100000u : c->prog);
    xdr_put_u32(&e, getport ? 2u : c->vers);
    xdr_put_u32(&e, getport ? 3u : c->proc);
    /* 資格: AUTH_SYS(stamp, machinename, uid 0, gid 0, gids なし)*/
    xdr_put_u32(&e, RPC_AUTH_SYS);
    const uint32_t pos = xdr_reserve_u32(&e);
    const uint32_t b0 = e.len;
    xdr_put_u32(&e, 0);
    xdr_put_string(&e, RPC_CLNT_NAME);
    xdr_put_u32(&e, 0);
    xdr_put_u32(&e, 0);
    xdr_put_u32(&e, 0);
    xdr_patch_u32(&e, pos, e.len - b0);
    xdr_put_u32(&e, RPC_AUTH_NONE);
    xdr_put_u32(&e, 0);
    if (getport) {
        xdr_put_u32(&e, c->prog);
        xdr_put_u32(&e, c->vers);
        xdr_put_u32(&e, RPC_XPRT_UDP);
        xdr_put_u32(&e, 0);
    } else {
        xdr_put_fixed(&e, c->args, c->alen);
    }
    if (e.err) return -1;
    netif_t *ni = netif_find_by_ip(netaddr_v4_host(&c->local));
    netif_t *prev = g_active_ctx;
    if (ni) netif_activate(ni);
    const int rc = udp_send(c->dst.a, c->mac, s_lport, getport ? 111u : c->port, s_msg, (uint16_t)e.len);
    if (ni && prev) netif_activate(prev);
    c->sent = timer_now();
    s_st.sent++;
    return rc < 0 ? -1 : 0;
}

static job_result_t clnt_step(job_t *self)
{
    (void)self;
    const uint64_t t0 = timer_now();
    int in = 0;
    for (uint32_t i = 0; i < RPC_CLNT_CALLS && get_us_from(t0) < 20u; i++) {
        cl_t *c = &s_cl[i];
        if (c->st == CL_FREE) continue;
        /* 1 件を 1 つの単位に: 終わりの印と、待っている側への知らせが、一緒に残るか一緒に戻る(段階 29.6c)*/
        if (!in && vsec_enter_wait() != 0) return JOB_WAITING;
        in = 1;
        vsec_point();
        if (c->st == CL_ARP) {
            /* ARP の表はポートごと: 送り元のポートの表を引く(段階 6。起動し直した直後は客から ARP が来ないので、
             * ほかのポートの表を引くといつまでも見つからない)*/
            netif_t *lni = netif_find_by_ip(netaddr_v4_host(&c->local));
            netif_t *lprev = g_active_ctx;
            if (lni) netif_activate(lni);
            const int hit = arp_cache_lookup(netaddr_v4_host(&c->dst), c->mac) == 0;
            if (lni && lprev) netif_activate(lprev);
            if (hit) {
                c->st = c->port ? CL_CALL : CL_GETPORT;
                c->tries = 0;
                c->sent = 0;
            } else if (c->sent == 0 || get_us_from(c->sent) >= CL_ARP_US) {
                if (c->tries++ >= CL_ARP_TRIES) { finish(c, RPC_CLNT_ENOARP, NULL); continue; }
                netif_t *ni = netif_find_by_ip(netaddr_v4_host(&c->local));
                netif_t *prev = g_active_ctx;
                if (ni) netif_activate(ni);
                (void)arp_send_request(netaddr_v4_host(&c->dst));
                if (ni && prev) netif_activate(prev);
                c->sent = timer_now();
            }
            continue;
        }
        if (c->sent != 0 && get_us_from(c->sent) < CL_RETRY_US) continue;
        if (c->tries >= RPC_CLNT_TRIES) { finish(c, RPC_CLNT_ETIMEDOUT, NULL); continue; }
        if (c->tries) s_st.resent++;
        c->tries++;
        if (send_call(c, c->st == CL_GETPORT) != 0) c->sent = timer_now();   /* 送れなくても次の周回で */
    }
    if (in) vsec_leave();
    return JOB_WAITING;
}

int rpc_clnt_init(uint16_t local_port)
{
    s_lport = local_port;
    if (s_xid == 0) {
        uint32_t r = 0;
        (void)osal_random(&r, sizeof(r));
        s_xid = r | 1u;
    }
    if (s_job == NULL) s_job = job_spawn(clnt_step, NULL, "rpc-clnt");
    return s_job ? 0 : -1;
}

int rpc_clnt_call(const netaddr_t *local, const netaddr_t *dst, uint16_t port, uint32_t prog, uint32_t vers, uint32_t proc,
                  const void *args, uint32_t alen, rpc_clnt_done_fn done, void *ctx)
{
    if (alen > RPC_CLNT_ARGS_MAX || (alen & 3u) || dst->family != NETADDR_V4 || s_lport == 0) return -1;
    for (uint32_t i = 0; i < RPC_CLNT_CALLS; i++) {
        cl_t *c = &s_cl[i];
        if (c->st != CL_FREE) continue;
        kmemset(c, 0, offsetof(cl_t, args));
        c->local = *local;
        c->dst = *dst;
        c->port = port;
        c->prog = prog; c->vers = vers; c->proc = proc;
        c->done = done; c->ctx = ctx;
        c->alen = alen;
        kmemcpy(c->args, args, alen);
        c->st = CL_ARP;
        s_st.calls++;
        return 0;
    }
    return -1;
}

static int input(const uint8_t *msg, uint32_t len, const netaddr_t *src, uint16_t src_port)
{
    (void)src_port;
    xdr_dec_t d;
    xdr_dec_init(&d, msg, len);
    const uint32_t xid = xdr_get_u32(&d);
    if (xdr_get_u32(&d) != RPC_REPLY || d.err) return 0;
    s_st.replies++;
    for (uint32_t i = 0; i < RPC_CLNT_CALLS; i++) {
        cl_t *c = &s_cl[i];
        if (c->st != CL_GETPORT && c->st != CL_CALL) continue;
        if (c->xid != xid || !netaddr_eq(&c->dst, src)) continue;
        const uint32_t rs = xdr_get_u32(&d);
        if (d.err) return 1;
        if (rs != RPC_MSG_ACCEPTED) { finish(c, RPC_CLNT_EDENIED, NULL); return 1; }
        (void)xdr_get_u32(&d);                      /* verf の種類 */
        const uint8_t *vp;
        (void)xdr_get_opaque(&d, &vp, 400u);
        const uint32_t as = xdr_get_u32(&d);
        if (d.err) { finish(c, RPC_CLNT_EDENIED, NULL); return 1; }
        if (as != RPC_SUCCESS) { finish(c, (int)as, NULL); return 1; }
        if (c->st == CL_GETPORT) {
            const uint32_t port = xdr_get_u32(&d);
            if (d.err || port == 0 || port > 0xFFFFu) { finish(c, RPC_CLNT_ENOPORT, NULL); return 1; }
            c->port = (uint16_t)port;
            c->st = CL_CALL;
            c->tries = 0;
            c->sent = 0;                            /* 次の周回で本体を送る */
            return 1;
        }
        finish(c, 0, &d);
        return 1;
    }
    s_st.stray++;
    return 1;
}

int rpc_clnt_input(const uint8_t *msg, uint32_t len, const netaddr_t *src, uint16_t src_port)
{
    if (vsec_enter_wait() != 0) return 1;
    const int r = input(msg, len, src, src_port);
    vsec_leave();
    return r;
}

void rpc_clnt_cancel_ctx(const void *ctx)
{
    for (uint32_t i = 0; i < RPC_CLNT_CALLS; i++) if (s_cl[i].st != CL_FREE && s_cl[i].ctx == ctx) s_cl[i].st = CL_FREE;
}

void rpc_clnt_show(void)
{
    uint32_t busy = 0;
    for (uint32_t i = 0; i < RPC_CLNT_CALLS; i++) busy += s_cl[i].st != CL_FREE;
    osal_log(OSAL_LOG_INFO, "rpc-clnt: 呼び出し %u(成功 %u、失敗 %u: 時間切れ %u / ポートが無い %u / ARP %u)、いま %u、"
             "送った %u(送り直し %u)、応答 %u(知らない xid %u)\n", s_st.calls, s_st.ok, s_st.failed, s_st.timeouts,
             s_st.noport, s_st.noarp, busy, s_st.sent, s_st.resent, s_st.replies, s_st.stray);
}
