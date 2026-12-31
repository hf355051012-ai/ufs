/*=================================================================
 * rpcbind / portmapper(RFC 1833)。説明は rpcbind.h。
 *
 * XDR の形:
 *   PMAP v2 の mapping:  prog, vers, prot, port(どれも u32)
 *   PMAP v2 の DUMP:     pmaplist = *(bool more, mapping) + FALSE
 *   RPCB v3/4 の rpcb:   r_prog, r_vers, string r_netid, string r_addr, string r_owner
 *   RPCB v3/4 の DUMP:   rpcblist = *(bool more, rpcb) + FALSE
 *   GETADDR の結果:      string(見つからなければ "")
 *   GETTIME の結果:      u32(1970 年からの秒)
 * ===============================================================*/
#include "rpcbind.h"
#include "klib.h"
#include "osal.h"

typedef struct {
    uint32_t prog, vers;
    uint8_t  xprt;
    uint16_t port;
    char     owner[16];
} rpcb_ent_t;

static rpcb_ent_t s_ent[RPCB_MAX_ENTRIES];
static unsigned s_nent;

enum {
    PMAPPROC_NULL = 0, PMAPPROC_SET = 1, PMAPPROC_UNSET = 2, PMAPPROC_GETPORT = 3, PMAPPROC_DUMP = 4,
    PMAPPROC_CALLIT = 5,
};
enum {
    RPCBPROC_NULL = 0, RPCBPROC_SET = 1, RPCBPROC_UNSET = 2, RPCBPROC_GETADDR = 3, RPCBPROC_DUMP = 4,
    RPCBPROC_CALLIT = 5, RPCBPROC_GETTIME = 6, RPCBPROC_UADDR2TADDR = 7, RPCBPROC_TADDR2UADDR = 8,
    RPCBPROC_GETVERSADDR = 9, RPCBPROC_INDIRECT = 10, RPCBPROC_GETADDRLIST = 11, RPCBPROC_GETSTAT = 12,
};

#define RPCB_NETID_MAX 32u
#define RPCB_ADDR_MAX  128u
#define RPCB_OWNER_MAX 128u

int rpcb_add(uint32_t prog, uint32_t vers, uint8_t xprt, uint16_t port, const char *owner)
{
    if (s_nent >= RPCB_MAX_ENTRIES) return -1;
    for (unsigned i = 0; i < s_nent; i++)
        if (s_ent[i].prog == prog && s_ent[i].vers == vers && s_ent[i].xprt == xprt) return -1;
    rpcb_ent_t *e = &s_ent[s_nent++];
    e->prog = prog;
    e->vers = vers;
    e->xprt = xprt;
    e->port = port;
    kstrlcpy(e->owner, owner ? owner : "", sizeof(e->owner));
    return 0;
}

void rpcb_clear(void) { s_nent = 0; }

static const char *netid_of(uint8_t xprt) { return xprt == RPC_XPRT_TCP ? "tcp" : "udp"; }

static int xprt_of_netid(const char *n)
{
    if (kstrcmp(n, "tcp") == 0) return RPC_XPRT_TCP;
    if (kstrcmp(n, "udp") == 0) return RPC_XPRT_UDP;
    return -1;
}

/* exact = 1: 版の一致だけ。0: 一致が無ければ同じ prog・xprt のほかの版 */
static const rpcb_ent_t *find(uint32_t prog, uint32_t vers, int xprt, int exact)
{
    const rpcb_ent_t *any = NULL;
    for (unsigned i = 0; i < s_nent; i++) {
        const rpcb_ent_t *e = &s_ent[i];
        if (e->prog != prog || (xprt >= 0 && e->xprt != (uint8_t)xprt)) continue;
        if (e->vers == vers) return e;
        if (any == NULL) any = e;
    }
    return exact ? NULL : any;
}

static uint32_t put_dec(char *b, uint32_t v)
{
    char t[12];
    uint32_t n = 0, k = 0;
    do { t[n++] = (char)('0' + v % 10u); v /= 10u; } while (v);
    while (n) b[k++] = t[--n];
    return k;
}

uint32_t rpcb_uaddr(char *buf, uint32_t bufsz, const netaddr_t *ip, uint16_t port)
{
    char t[32];
    uint32_t n = 0;
    for (int i = 0; i < 4; i++) { n += put_dec(t + n, ip->a[i]); t[n++] = '.'; }
    n += put_dec(t + n, (uint32_t)(port >> 8));
    t[n++] = '.';
    n += put_dec(t + n, (uint32_t)(port & 0xFFu));
    t[n] = 0;
    kstrlcpy(buf, t, bufsz);
    return n;
}

/* ---- v2(PMAP)---- */
static int pmap_dispatch(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r)
{
    switch (ctx->proc) {
    case PMAPPROC_NULL:
        return RPC_SUCCESS;
    case PMAPPROC_SET:
    case PMAPPROC_UNSET:
        (void)xdr_get_u32(a); (void)xdr_get_u32(a); (void)xdr_get_u32(a); (void)xdr_get_u32(a);
        if (a->err) return RPC_GARBAGE_ARGS;
        xdr_put_bool(r, 0);   /* 外からの登録は受けない */
        return RPC_SUCCESS;
    case PMAPPROC_GETPORT: {
        const uint32_t prog = xdr_get_u32(a), vers = xdr_get_u32(a), prot = xdr_get_u32(a);
        (void)xdr_get_u32(a);
        if (a->err) return RPC_GARBAGE_ARGS;
        const rpcb_ent_t *e = (prot == IPPROTO_TCP_ || prot == IPPROTO_UDP_) ? find(prog, vers, (int)prot, 0) : NULL;
        xdr_put_u32(r, e ? e->port : 0u);
        return RPC_SUCCESS;
    }
    case PMAPPROC_DUMP:
        for (unsigned i = 0; i < s_nent; i++) {
            xdr_put_bool(r, 1);
            xdr_put_u32(r, s_ent[i].prog);
            xdr_put_u32(r, s_ent[i].vers);
            xdr_put_u32(r, s_ent[i].xprt);
            xdr_put_u32(r, s_ent[i].port);
        }
        xdr_put_bool(r, 0);
        return RPC_SUCCESS;
    default:
        return RPC_PROC_UNAVAIL;
    }
}

/* rpcb の引数を読む */
typedef struct {
    uint32_t prog, vers;
    char netid[RPCB_NETID_MAX + 1u];
    char addr[RPCB_ADDR_MAX + 1u];
    char owner[RPCB_OWNER_MAX + 1u];
} rpcb_arg_t;

static int get_rpcb(xdr_dec_t *a, rpcb_arg_t *o)
{
    o->prog = xdr_get_u32(a);
    o->vers = xdr_get_u32(a);
    (void)xdr_get_string(a, o->netid, sizeof(o->netid), RPCB_NETID_MAX);
    (void)xdr_get_string(a, o->addr, sizeof(o->addr), RPCB_ADDR_MAX);
    (void)xdr_get_string(a, o->owner, sizeof(o->owner), RPCB_OWNER_MAX);
    return a->err ? -1 : 0;
}

static void put_uaddr_of(rpc_ctx_t *ctx, xdr_enc_t *r, const rpcb_ent_t *e)
{
    char ua[32] = "";
    if (e != NULL && ctx->local.family == NETADDR_V4) rpcb_uaddr(ua, sizeof(ua), &ctx->local, e->port);
    xdr_put_string(r, ua);
}

/* ---- v3 / v4(RPCB)---- */
static int rpcb_dispatch(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r)
{
    rpcb_arg_t arg;
    switch (ctx->proc) {
    case RPCBPROC_NULL:
        return RPC_SUCCESS;
    case RPCBPROC_SET:
    case RPCBPROC_UNSET:
        if (get_rpcb(a, &arg) != 0) return RPC_GARBAGE_ARGS;
        xdr_put_bool(r, 0);
        return RPC_SUCCESS;
    case RPCBPROC_GETADDR:
    case RPCBPROC_GETVERSADDR: {
        if (ctx->proc == RPCBPROC_GETVERSADDR && ctx->vers < 4u) return RPC_PROC_UNAVAIL;
        if (get_rpcb(a, &arg) != 0) return RPC_GARBAGE_ARGS;
        /* netid が空なら、呼び出しが来たトランスポートの netid とみなす(RFC 1833 の r_netid の説明) */
        const int x = arg.netid[0] ? xprt_of_netid(arg.netid) : (int)ctx->xprt;
        const rpcb_ent_t *e = x < 0 ? NULL : find(arg.prog, arg.vers, x, ctx->proc == RPCBPROC_GETVERSADDR);
        put_uaddr_of(ctx, r, e);
        return RPC_SUCCESS;
    }
    case RPCBPROC_DUMP: {
        for (unsigned i = 0; i < s_nent; i++) {
            const rpcb_ent_t *e = &s_ent[i];
            xdr_put_bool(r, 1);
            xdr_put_u32(r, e->prog);
            xdr_put_u32(r, e->vers);
            xdr_put_string(r, netid_of(e->xprt));
            put_uaddr_of(ctx, r, e);
            xdr_put_string(r, e->owner);
        }
        xdr_put_bool(r, 0);
        return RPC_SUCCESS;
    }
    case RPCBPROC_GETTIME:
        xdr_put_u32(r, (uint32_t)(osal_wallclock_ns() / 1000000000ull));
        return RPC_SUCCESS;
    default:
        return RPC_PROC_UNAVAIL;
    }
}

static int rpcbind_dispatch(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r)
{
    return ctx->vers == 2u ? pmap_dispatch(ctx, a, r) : rpcb_dispatch(ctx, a, r);
}

const rpc_program_t g_rpcbind_program = { RPCB_PROG, 2u, 4u, "rpcbind", rpcbind_dispatch, 0, 0 };

int rpcbind_init(void)
{
    if (rpc_find_program(RPCB_PROG) == NULL && rpc_register(&g_rpcbind_program) != 0) return -1;
    for (uint32_t v = 4; v >= 2u; v--) {
        (void)rpcb_add(RPCB_PROG, v, RPC_XPRT_TCP, RPCB_PORT, "superuser");
        (void)rpcb_add(RPCB_PROG, v, RPC_XPRT_UDP, RPCB_PORT, "superuser");
    }
    return 0;
}
