/*=================================================================
 * ONC RPC の自己検査(`rpc test`)。ネットワークを使わず、rpc_process() とレコードマークへ
 * 組み立てたバイト列を直接渡して、応答の形を 1 フィールドずつ見る(陽性 / 陰性の対)。
 * 期待値は RFC 5531 / RFC 1833 / RFC 1813 から手で書いた(自作の XDR で作った応答を自作で読むだけに
 * しないため、応答の読み取りは素の be32 で行う)。
 * ===============================================================*/
#include "rpc_test.h"
#include "rpc.h"
#include "rpc_rm.h"
#include "rpcbind.h"
#include "nfs3.h"
#include "klib.h"
#include "uart.h"

#include <stdio.h>
#include <string.h>

static int s_fail;
static void rt_report(const char *name, int ok, const char *detail)
{
    uart_printf("  %s %s%s%s\n", ok ? "OK" : "NG", name, detail && *detail ? " -- " : "", detail ? detail : "");
    if (!ok) s_fail++;
}

/* ---- 呼び出しを組み立てる(素の be32 で) ---- */
typedef struct { uint8_t b[2048]; uint32_t n; } buf_t;
static void w32(buf_t *b, uint32_t v) { kst_be32(b->b + b->n, v); b->n += 4; }
static void wstr(buf_t *b, const char *s)
{
    const uint32_t n = (uint32_t)strlen(s);
    w32(b, n);
    memcpy(b->b + b->n, s, n);
    b->n += n;
    while (b->n & 3u) b->b[b->n++] = 0;
}

/* cred: 0 = AUTH_NONE、1 = AUTH_SYS(正しい形) */
static void call_head(buf_t *b, uint32_t xid, uint32_t rpcvers, uint32_t prog, uint32_t vers, uint32_t proc, int sys)
{
    b->n = 0;
    w32(b, xid); w32(b, RPC_CALL); w32(b, rpcvers); w32(b, prog); w32(b, vers); w32(b, proc);
    if (sys) {
        w32(b, RPC_AUTH_SYS);
        const uint32_t lenpos = b->n;
        w32(b, 0);
        const uint32_t st = b->n;
        w32(b, 12345); wstr(b, "optiplex"); w32(b, 1000); w32(b, 1000); w32(b, 2); w32(b, 4); w32(b, 24);
        kst_be32(b->b + lenpos, b->n - st);
    } else {
        w32(b, RPC_AUTH_NONE); w32(b, 0);
    }
    w32(b, RPC_AUTH_NONE); w32(b, 0);
}

static uint8_t s_out[8192];
static rpc_ctx_t s_ctx;
static uint32_t run(const buf_t *b)
{
    memset(&s_ctx, 0, sizeof(s_ctx));
    s_ctx.xprt = RPC_XPRT_TCP;
    s_ctx.local = netaddr_v4(0xC0A8650Bu);   /* 192.168.101.11 */
    s_ctx.local_port = 111;
    return rpc_process(b->b, b->n, &s_ctx, s_out, sizeof(s_out));
}
static uint32_t r32(uint32_t i) { return kld_be32(s_out + 4u * i); }

/* 受理された応答の accept_stat(頭が正しくなければ 0xFFFFFFFF) */
static uint32_t accepted_stat(uint32_t n, uint32_t xid)
{
    if (n < 24 || r32(0) != xid || r32(1) != RPC_REPLY || r32(2) != RPC_MSG_ACCEPTED || r32(3) != RPC_AUTH_NONE || r32(4) != 0)
        return 0xFFFFFFFFu;
    return r32(5);
}

static void t_header(void)
{
    buf_t b;
    char d[160];
    /* 陰性: 正しい NULL */
    call_head(&b, 0x1001, 2, RPCB_PROG, 2, 0, 0);
    uint32_t n = run(&b);
    const int ok0 = n == 24 && accepted_stat(n, 0x1001) == RPC_SUCCESS;
    /* rpcvers = 3 */
    call_head(&b, 0x1002, 3, RPCB_PROG, 2, 0, 0);
    n = run(&b);
    const int ok1 = n == 24 && r32(0) == 0x1002 && r32(1) == RPC_REPLY && r32(2) == RPC_MSG_DENIED &&
                    r32(3) == RPC_RPC_MISMATCH && r32(4) == 2 && r32(5) == 2;
    /* msg_type = REPLY は捨てる */
    call_head(&b, 0x1003, 2, RPCB_PROG, 2, 0, 0);
    kst_be32(b.b + 4, RPC_REPLY);
    const int ok2 = run(&b) == 0;
    /* 頭が短い(xid と msg_type だけ / 6 バイト)は捨てる */
    b.n = 8;
    kst_be32(b.b + 4, RPC_CALL);
    const int ok3 = run(&b) == 0;
    b.n = 6;
    const int ok4 = run(&b) == 0;
    snprintf(d, sizeof(d), "NULL %d、rpcvers=3 %d、REPLY %d、頭が 8 / 6 バイト %d / %d", ok0, ok1, ok2, ok3, ok4);
    rt_report("呼び出しの頭(陰性: NULL は SUCCESS / 陽性: RPC_MISMATCH 2..2、REPLY と短い頭は応答しない)",
              ok0 && ok1 && ok2 && ok3 && ok4, d);
}

static void t_prog(void)
{
    buf_t b;
    char d[200];
    call_head(&b, 0x2001, 2, 99999, 1, 0, 0);
    uint32_t n = run(&b);
    const int pu = n == 24 && accepted_stat(n, 0x2001) == RPC_PROG_UNAVAIL;
    call_head(&b, 0x2002, 2, NFS_PROG, 4, 0, 0);
    n = run(&b);
    const int pm4 = n == 32 && accepted_stat(n, 0x2002) == RPC_PROG_MISMATCH && r32(6) == 3 && r32(7) == 3;
    call_head(&b, 0x2003, 2, NFS_PROG, 2, 0, 0);
    n = run(&b);
    const int pm2 = n == 32 && accepted_stat(n, 0x2003) == RPC_PROG_MISMATCH && r32(6) == 3 && r32(7) == 3;
    call_head(&b, 0x2004, 2, NFS_PROG, 3, 0, 1);
    n = run(&b);
    const int null3 = n == 24 && accepted_stat(n, 0x2004) == RPC_SUCCESS;
    call_head(&b, 0x2005, 2, NFS_PROG, 3, 99, 0);
    n = run(&b);
    const int pr = n == 24 && accepted_stat(n, 0x2005) == RPC_PROC_UNAVAIL;
    call_head(&b, 0x2006, 2, RPCB_PROG, 5, 0, 0);
    n = run(&b);
    const int rb5 = n == 32 && accepted_stat(n, 0x2006) == RPC_PROG_MISMATCH && r32(6) == 2 && r32(7) == 4;
    snprintf(d, sizeof(d), "PROG_UNAVAIL %d、nfs v4 / v2 の PROG_MISMATCH 3..3 %d / %d、nfs v3 NULL %d、PROC_UNAVAIL %d、rpcbind v5 -> 2..4 %d",
             pu, pm4, pm2, null3, pr, rb5);
    rt_report("プログラム・版・手続き(陰性: nfs v3 NULL / 陽性: PROG_UNAVAIL・PROG_MISMATCH・PROC_UNAVAIL)",
              pu && pm4 && pm2 && null3 && pr && rb5, d);
}

static void t_auth(void)
{
    buf_t b;
    char d[200];
    call_head(&b, 0x3001, 2, NFS_PROG, 3, 0, 1);
    uint32_t n = run(&b);
    const int sys_ok = n == 24 && accepted_stat(n, 0x3001) == RPC_SUCCESS && s_ctx.cred.flavor == RPC_AUTH_SYS &&
                       s_ctx.cred.uid == 1000 && s_ctx.cred.ngids == 2 && s_ctx.cred.gids[1] == 24 &&
                       strcmp(s_ctx.cred.machine, "optiplex") == 0;
#define DENIED_AUTH(why) (n == 20 && r32(2) == RPC_MSG_DENIED && r32(3) == RPC_AUTH_ERROR && r32(4) == (why))
    /* gids が 17 個 */
    b.n = 0;
    w32(&b, 0x3002); w32(&b, RPC_CALL); w32(&b, 2); w32(&b, NFS_PROG); w32(&b, 3); w32(&b, 0);
    w32(&b, RPC_AUTH_SYS); w32(&b, 4 + 4 + 4 + 4 + 4 + 17 * 4);
    w32(&b, 1); w32(&b, 0); w32(&b, 0); w32(&b, 0); w32(&b, 17);
    for (int i = 0; i < 17; i++) w32(&b, (uint32_t)i);
    w32(&b, 0); w32(&b, 0);
    n = run(&b);
    const int g17 = DENIED_AUTH(RPC_AUTH_BADCRED);
    /* 本体の長さが中身より 4 長い */
    call_head(&b, 0x3003, 2, NFS_PROG, 3, 0, 1);
    {
        const uint32_t blen = kld_be32(b.b + 28);
        buf_t c = b;
        c.n = 32 + blen;           /* cred の本体の終わりまで */
        w32(&c, 0);                /* 余分な 4 バイトを本体に足す */
        kst_be32(c.b + 28, blen + 4);
        w32(&c, RPC_AUTH_NONE); w32(&c, 0);
        b = c;
    }
    n = run(&b);
    const int glen = DENIED_AUTH(RPC_AUTH_BADCRED);
    /* 知らない種類(7)*/
    call_head(&b, 0x3004, 2, NFS_PROG, 3, 0, 0);
    kst_be32(b.b + 24, 9);   /* 7 は AUTH_TLS(RFC 9289)なので避ける */
    n = run(&b);
    const int gfl = DENIED_AUTH(RPC_AUTH_BADCRED);
    /* AUTH_NONE なのに本体がある */
    b.n = 0;
    w32(&b, 0x3005); w32(&b, RPC_CALL); w32(&b, 2); w32(&b, NFS_PROG); w32(&b, 3); w32(&b, 0);
    w32(&b, RPC_AUTH_NONE); w32(&b, 4); w32(&b, 0); w32(&b, RPC_AUTH_NONE); w32(&b, 0);
    n = run(&b);
    const int gnb = DENIED_AUTH(RPC_AUTH_BADCRED);
    /* 資格の本体が 401 バイト(上限超え) */
    b.n = 0;
    w32(&b, 0x3006); w32(&b, RPC_CALL); w32(&b, 2); w32(&b, NFS_PROG); w32(&b, 3); w32(&b, 0);
    w32(&b, RPC_AUTH_SYS); w32(&b, 401);
    memset(b.b + b.n, 0, 404); b.n += 404;
    w32(&b, RPC_AUTH_NONE); w32(&b, 0);
    n = run(&b);
    const int gbig = DENIED_AUTH(RPC_AUTH_BADCRED);
    /* 検証子が AUTH_SYS */
    call_head(&b, 0x3007, 2, NFS_PROG, 3, 0, 0);
    kst_be32(b.b + 32, RPC_AUTH_SYS);
    n = run(&b);
    const int vbad = DENIED_AUTH(RPC_AUTH_BADVERF);
    snprintf(d, sizeof(d), "AUTH_SYS %d、gids 17 %d、長さ違い %d、種類 9 %d、NONE に本体 %d、401 バイト %d、verf %d",
             sys_ok, g17, glen, gfl, gnb, gbig, vbad);
    rt_report("資格(陰性: AUTH_SYS を読める / 陽性: AUTH_BADCRED 5 通り・AUTH_BADVERF)",
              sys_ok && g17 && glen && gfl && gnb && gbig && vbad, d);
}

/* AUTH_TLS(RFC 9289、段階 8): NULL の問い合わせに、切り替えられるなら検証子 AUTH_NONE の本体 "STARTTLS" で答える */
static uint32_t run_tls(const buf_t *b, int capable)
{
    memset(&s_ctx, 0, sizeof(s_ctx));
    s_ctx.xprt = RPC_XPRT_TCP;
    s_ctx.tls_capable = (uint8_t)capable;
    return rpc_process(b->b, b->n, &s_ctx, s_out, sizeof(s_out));
}

static void t_tls(void)
{
    buf_t b;
    char d[200];
    call_head(&b, 0x3101, 2, NFS_PROG, 3, 0, 0);
    kst_be32(b.b + 24, RPC_AUTH_TLS);
    uint32_t n = run_tls(&b, 1);
    const int st = n == 32 && r32(0) == 0x3101 && r32(2) == RPC_MSG_ACCEPTED && r32(3) == RPC_AUTH_NONE && r32(4) == 8 &&
                   memcmp(s_out + 20, "STARTTLS", 8) == 0 && r32(7) == RPC_SUCCESS && s_ctx.starttls == 1;
    n = run_tls(&b, 0);   /* 切り替えられない(UDP / 証明書が無い / もう TLS): 普通の NULL */
    const int plain = n == 24 && accepted_stat(n, 0x3101) == RPC_SUCCESS && s_ctx.starttls == 0;
    call_head(&b, 0x3102, 2, NFS_PROG, 3, 1, 0);   /* NULL でない手続き */
    kst_be32(b.b + 24, RPC_AUTH_TLS);
    n = run_tls(&b, 1);
#define DENIED_AUTH2(why) (n == 20 && r32(2) == RPC_MSG_DENIED && r32(3) == RPC_AUTH_ERROR && r32(4) == (why))
    const int notnull = DENIED_AUTH2(RPC_AUTH_BADCRED) && s_ctx.starttls == 0;
    b.n = 0;                                        /* 本体がある */
    w32(&b, 0x3103); w32(&b, RPC_CALL); w32(&b, 2); w32(&b, NFS_PROG); w32(&b, 3); w32(&b, 0);
    w32(&b, RPC_AUTH_TLS); w32(&b, 4); w32(&b, 0); w32(&b, RPC_AUTH_NONE); w32(&b, 0);
    n = run_tls(&b, 1);
    const int body = DENIED_AUTH2(RPC_AUTH_BADCRED) && s_ctx.starttls == 0;
#undef DENIED_AUTH2
    snprintf(d, sizeof(d), "STARTTLS %d、切り替えられない %d、NULL でない %d、本体あり %d", st, plain, notnull, body);
    rt_report("AUTH_TLS(陰性: 切り替えられなければ普通の NULL / 陽性: STARTTLS で答える・NULL でない / 本体ありは AUTH_BADCRED)",
              st && plain && notnull && body, d);
}

static void t_rpcbind(void)
{
    buf_t b;
    char d[256];
    /* GETPORT nfs 3 tcp */
    call_head(&b, 0x4001, 2, RPCB_PROG, 2, 3, 0);
    w32(&b, NFS_PROG); w32(&b, 3); w32(&b, 6); w32(&b, 0);
    uint32_t n = run(&b);
    const int gp = n == 28 && accepted_stat(n, 0x4001) == RPC_SUCCESS && r32(6) == 2049;
    /* 陽性: 引数が 1 つ足りない -> GARBAGE_ARGS */
    b.n -= 4;
    n = run(&b);
    const int gpg = n == 24 && accepted_stat(n, 0x4001) == RPC_GARBAGE_ARGS;
    /* udp には nfs が無い -> 0 */
    call_head(&b, 0x4002, 2, RPCB_PROG, 2, 3, 0);
    w32(&b, NFS_PROG); w32(&b, 3); w32(&b, 17); w32(&b, 0);
    n = run(&b);
    const int gpu = n == 28 && r32(6) == 0;
    /* DUMP v2: 13 件(rpcbind 2..4 x tcp/udp + nfs 3 tcp + mountd 1..3 x tcp/udp。段階 3) */
    call_head(&b, 0x4003, 2, RPCB_PROG, 2, 4, 0);
    n = run(&b);
    unsigned cnt = 0, i = 6, nfs_seen = 0;
    while (4u * i < n && r32(i) == 1) {
        if (r32(i + 1) == NFS_PROG && r32(i + 2) == 3 && r32(i + 3) == 6 && r32(i + 4) == 2049) nfs_seen = 1;
        cnt++; i += 5;
    }
    const int dump2 = accepted_stat(n, 0x4003) == RPC_SUCCESS && cnt == 13 && nfs_seen && r32(i) == 0 && 4u * (i + 1) == n;
    /* GETADDR v3 nfs 3 tcp -> "192.168.101.11.8.1" */
    call_head(&b, 0x4004, 2, RPCB_PROG, 3, 3, 0);
    w32(&b, NFS_PROG); w32(&b, 3); wstr(&b, "tcp"); wstr(&b, ""); wstr(&b, "");
    n = run(&b);
    const char want[] = "192.168.101.11.8.1";
    const int ga = accepted_stat(n, 0x4004) == RPC_SUCCESS && r32(6) == strlen(want) && memcmp(s_out + 28, want, strlen(want)) == 0;
    /* GETADDR の版の言い換え(v4 は無いので v3 を返す) / GETVERSADDR は一致だけ("") */
    call_head(&b, 0x4005, 2, RPCB_PROG, 4, 3, 0);
    w32(&b, NFS_PROG); w32(&b, 4); wstr(&b, "tcp"); wstr(&b, ""); wstr(&b, "");
    n = run(&b);
    const int gaf = accepted_stat(n, 0x4005) == RPC_SUCCESS && r32(6) == strlen(want);
    call_head(&b, 0x4006, 2, RPCB_PROG, 4, 9, 0);
    w32(&b, NFS_PROG); w32(&b, 4); wstr(&b, "tcp"); wstr(&b, ""); wstr(&b, "");
    n = run(&b);
    const int gva = accepted_stat(n, 0x4006) == RPC_SUCCESS && n == 28 && r32(6) == 0;
    /* 知らない netid -> "" */
    call_head(&b, 0x4007, 2, RPCB_PROG, 3, 3, 0);
    w32(&b, NFS_PROG); w32(&b, 3); wstr(&b, "tcp6"); wstr(&b, ""); wstr(&b, "");
    n = run(&b);
    const int gan = n == 28 && r32(6) == 0;
    /* DUMP v4: 13 件、各項目に uaddr と owner */
    call_head(&b, 0x4008, 2, RPCB_PROG, 4, 4, 0);
    n = run(&b);
    xdr_dec_t x;
    xdr_dec_init(&x, s_out + 24, n - 24);
    unsigned c4 = 0, ua_ok = 1;
    while (xdr_get_bool(&x)) {
        char netid[16], ua[40], owner[40];
        const uint32_t prog = xdr_get_u32(&x), vers = xdr_get_u32(&x);
        xdr_get_string(&x, netid, sizeof(netid), 15);
        xdr_get_string(&x, ua, sizeof(ua), 39);
        xdr_get_string(&x, owner, sizeof(owner), 39);
        if (x.err) break;
        if (prog == NFS_PROG && (vers != 3 || strcmp(netid, "tcp") || strcmp(ua, want))) ua_ok = 0;
        if (prog == RPCB_PROG && strcmp(ua, "192.168.101.11.0.111")) ua_ok = 0;
        c4++;
    }
    const int dump4 = !x.err && c4 == 13 && ua_ok && xdr_dec_left(&x) == 0;
    /* GETTIME */
    call_head(&b, 0x4009, 2, RPCB_PROG, 3, 6, 0);
    n = run(&b);
    const int gt = n == 28 && r32(6) > 1700000000u;
    /* SET は受けない(FALSE) */
    call_head(&b, 0x400a, 2, RPCB_PROG, 2, 1, 0);
    w32(&b, 200000); w32(&b, 1); w32(&b, 6); w32(&b, 999);
    n = run(&b);
    const int set = n == 28 && r32(6) == 0;
    snprintf(d, sizeof(d), "GETPORT %d / 足りない %d / udp %d、DUMP v2 %u 件 %d、GETADDR %d / 言い換え %d / VERSADDR %d / tcp6 %d、DUMP v4 %u 件 %d、GETTIME %d、SET %d",
             gp, gpg, gpu, cnt, dump2, ga, gaf, gva, gan, c4, dump4, gt, set);
    rt_report("rpcbind(GETPORT・DUMP v2 / v4・GETADDR・GETVERSADDR・GETTIME・SET、引数が足りなければ GARBAGE_ARGS)",
              gp && gpg && gpu && dump2 && ga && gaf && gva && gan && dump4 && gt && set, d);
}

/* ---- レコードマーク ---- */
static uint8_t s_rm_msg[256];
static void t_rm(void)
{
    rpc_rm_t rm;
    uint32_t used;
    char d[256];
    /* (a) 1 断片 12 バイトを 1 バイトずつ */
    uint8_t s1[16];
    kst_be32(s1, RPC_RM_LAST | 12);
    for (int i = 0; i < 12; i++) s1[4 + i] = (uint8_t)(i + 1);
    rpc_rm_init(&rm, s_rm_msg, sizeof(s_rm_msg), sizeof(s_rm_msg));
    int r = RPC_RM_MORE, k;
    for (k = 0; k < 16 && r == RPC_RM_MORE; k++) r = rpc_rm_feed(&rm, s1 + k, 1, &used);
    const int a = r == RPC_RM_READY && k == 16 && rm.msg_len == 12 && memcmp(rm.msg, s1 + 4, 12) == 0;
    /* (b) 3 断片(5 / 0 / 7)と、続けてもう 1 記録(1 断片 4)を 1 つの塊で */
    uint8_t s2[64];
    uint32_t n2 = 0;
    kst_be32(s2 + n2, 5); n2 += 4; memcpy(s2 + n2, "ABCDE", 5); n2 += 5;
    kst_be32(s2 + n2, 0); n2 += 4;
    kst_be32(s2 + n2, RPC_RM_LAST | 7); n2 += 4; memcpy(s2 + n2, "FGHIJKL", 7); n2 += 7;
    const uint32_t first_end = n2;
    kst_be32(s2 + n2, RPC_RM_LAST | 4); n2 += 4; memcpy(s2 + n2, "WXYZ", 4); n2 += 4;
    rpc_rm_init(&rm, s_rm_msg, sizeof(s_rm_msg), sizeof(s_rm_msg));
    r = rpc_rm_feed(&rm, s2, n2, &used);
    const int b1 = r == RPC_RM_READY && used == first_end && rm.msg_len == 12 && memcmp(rm.msg, "ABCDEFGHIJKL", 12) == 0 && rm.nfrags == 3;
    rpc_rm_next(&rm);
    uint32_t used2;
    r = rpc_rm_feed(&rm, s2 + used, n2 - used, &used2);
    const int b2 = r == RPC_RM_READY && used2 == n2 - first_end && rm.msg_len == 4 && memcmp(rm.msg, "WXYZ", 4) == 0;
    /* (c) 最大長: 上限 100 で断片 101 -> TOO_BIG(中身は読まない)。陰性: 100 は通る */
    uint8_t s3[8];
    kst_be32(s3, RPC_RM_LAST | 101);
    rpc_rm_init(&rm, s_rm_msg, sizeof(s_rm_msg), 100);
    r = rpc_rm_feed(&rm, s3, 8, &used);
    const int c1 = r == RPC_RM_TOO_BIG && used == 4;
    kst_be32(s3, RPC_RM_LAST | 100);
    rpc_rm_init(&rm, s_rm_msg, sizeof(s_rm_msg), 100);
    r = rpc_rm_feed(&rm, s3, 4, &used);
    const int c2 = r == RPC_RM_MORE && used == 4;
    /* (d) 断片を足した合計が上限を超える(60 + 41 > 100) */
    static uint8_t s4[200];
    kst_be32(s4, 60); memset(s4 + 4, 'x', 60); kst_be32(s4 + 64, RPC_RM_LAST | 41);
    rpc_rm_init(&rm, s_rm_msg, sizeof(s_rm_msg), 100);
    r = rpc_rm_feed(&rm, s4, 68, &used);
    const int d1 = r == RPC_RM_TOO_BIG && used == 68;
    /* (e) 長さ 0 の断片を延々と(上限 1024 個) */
    static uint8_t s5[4 * 1100];
    memset(s5, 0, sizeof(s5));
    rpc_rm_init(&rm, s_rm_msg, sizeof(s_rm_msg), sizeof(s_rm_msg));
    r = rpc_rm_feed(&rm, s5, sizeof(s5), &used);
    const int e1 = r == RPC_RM_TOO_MANY_FRAGS && used == 4u * (RPC_RM_MAX_FRAGS + 1u);
    /* (f) 上限の中だが置き場(cap 100)に入らない記録(60 + 80): 2 つ目の断片の頭で NEED_BIG(段階 10)→ 大きい置き場へ写して続ける */
    static uint8_t s6[200], big6[256];
    kst_be32(s6, 60); for (int i = 0; i < 60; i++) s6[4 + i] = (uint8_t)i;
    kst_be32(s6 + 64, RPC_RM_LAST | 80); for (int i = 0; i < 80; i++) s6[68 + i] = (uint8_t)(60 + i);
    rpc_rm_init(&rm, s_rm_msg, 100, 200);
    r = rpc_rm_feed(&rm, s6, 148, &used);
    int f1 = r == RPC_RM_NEED_BIG && used == 68 && rm.need == 140 && rm.msg_len == 60;
    if (f1) {
        memcpy(big6, rm.msg, rm.msg_len);
        rm.msg = big6;
        rm.cap = sizeof(big6);
        r = rpc_rm_feed(&rm, s6 + used, 148 - used, &used2);
        f1 = r == RPC_RM_READY && used2 == 80 && rm.msg_len == 140;
        for (int i = 0; f1 && i < 140; i++) f1 = big6[i] == (uint8_t)i;
    }
    snprintf(d, sizeof(d), "1 バイトずつ %d、3 断片 + 続きの記録 %d / %d、上限 100 で 101 / 100 %d / %d、合計の超過 %d、0 の断片 %d、置き場の替え %d",
             a, b1, b2, c1, c2, d1, e1, f1);
    rt_report("レコードマーク(陰性: 割れた頭・複数断片・続けて 2 記録・上限ちょうど / 陽性: 上限超え・合計の超過・断片の多すぎ)",
              a && b1 && b2 && c1 && c2 && d1 && e1 && f1, d);
}

static void t_xdr(void)
{
    uint8_t buf[64];
    xdr_enc_t e;
    xdr_enc_init(&e, buf, sizeof(buf));
    xdr_put_u32(&e, 0xDEADBEEFu);
    xdr_put_string(&e, "abcde");
    xdr_put_u64(&e, 0x0102030405060708ull);
    const int enc = !e.err && e.len == 4 + 4 + 8 + 8 && buf[12] == 'e' && buf[13] == 0 && buf[14] == 0 && buf[15] == 0 && buf[16] == 1;
    xdr_dec_t d;
    char s[8];
    xdr_dec_init(&d, buf, e.len);
    const int dec = xdr_get_u32(&d) == 0xDEADBEEFu && xdr_get_string(&d, s, sizeof(s), 7) == 5 && strcmp(s, "abcde") == 0 &&
                    xdr_get_u64(&d) == 0x0102030405060708ull && !d.err && xdr_dec_left(&d) == 0;
    /* 陽性: 上限を超える長さ・はみ出す長さ・bool の 2・書く場所が足りない */
    xdr_dec_init(&d, buf, e.len);
    (void)xdr_get_u32(&d);
    (void)xdr_get_string(&d, s, sizeof(s), 4);
    const int lim = d.err;
    uint8_t bad[8];
    kst_be32(bad, 100);
    xdr_dec_init(&d, bad, 8);
    const uint8_t *p;
    (void)xdr_get_opaque(&d, &p, 1000);
    const int over = d.err;
    kst_be32(bad, 2);
    xdr_dec_init(&d, bad, 4);
    (void)xdr_get_bool(&d);
    const int bl = d.err;
    xdr_enc_init(&e, buf, 6);
    xdr_put_u32(&e, 1);
    xdr_put_u32(&e, 2);
    const int full = e.err && e.len == 4;
    char dd[128];
    snprintf(dd, sizeof(dd), "書く %d、読む %d、上限 %d、はみ出し %d、bool %d、満杯 %d", enc, dec, lim, over, bl, full);
    rt_report("XDR(陰性: 書いて読める・詰め物は 0 / 陽性: 上限超え・はみ出し・bool の 2・満杯で誤り)",
              enc && dec && lim && over && bl && full, dd);

    /* 区切り O: 2 片の記録。全部の位置で 2 片に割り(片 1 の後ろと片 2 の前は別の置き場)、1 片で読んだのと同じ値が出るか。
     * 片 1 の後ろは 0xEE で汚す(読み越すと値が変わる)。またぐ opaque は scr へ集まり、opaque_split は 2 片のまま返す */
    static uint8_t rec[400], a1[400 + 64], a2[400], scr[400];
    uint8_t big[150];
    for (unsigned i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 7u + 3u);
    xdr_enc_init(&e, rec, sizeof(rec));
    xdr_put_u32(&e, 0x11223344u);
    xdr_put_u64(&e, 0x5566778899AABBCCull);
    xdr_put_string(&e, "split-name");
    xdr_put_fixed(&e, big, 13);
    xdr_put_opaque(&e, big, sizeof(big));   /* WRITE のデータ役(opaque_split で受ける)*/
    xdr_put_u32(&e, 0xCAFEF00Du);
    xdr_put_opaque(&e, big + 5, 40);        /* 後ろの op の値役(xdr_get_opaque で受ける)*/
    const uint32_t rl = e.len;
    unsigned bad_at = ~0u, nsplit = 0, nscr = 0;
    for (uint32_t sp = 0; sp <= rl && !e.err; sp++) {
        memcpy(a1, rec, sp);
        memset(a1 + sp, 0xEE, sizeof(a1) - sp);
        memcpy(a2, rec + sp, rl - sp);
        xdr_dec_init_split(&d, a1, sp, a2, rl, scr, sizeof(scr));
        const uint8_t *fx, *q1, *q2, *op2;
        uint32_t n1;
        char nm[16];
        int ok = xdr_get_u32(&d) == 0x11223344u && xdr_get_u64(&d) == 0x5566778899AABBCCull &&
                 xdr_get_string(&d, nm, sizeof(nm), 15) == 10 && strcmp(nm, "split-name") == 0;
        fx = xdr_get_fixed(&d, 13);
        ok = ok && fx != NULL && memcmp(fx, big, 13) == 0;
        const uint32_t n = xdr_get_opaque_split(&d, &q1, &n1, &q2, 1000);
        uint8_t got[sizeof(big)];
        if (n == sizeof(big) && n1 <= n) { memcpy(got, q1, n1); if (n1 < n && q2) memcpy(got + n1, q2, n - n1); }
        ok = ok && n == sizeof(big) && (n1 == n ? q2 == NULL : q2 == a2) && memcmp(got, big, sizeof(big)) == 0;
        nsplit += q2 != NULL;
        ok = ok && xdr_get_u32(&d) == 0xCAFEF00Du;
        xdr_dec_t r2;
        xdr_dec_rest(&r2, &d);   /* 残りを別の読み手で(rpc.c の args と同じ)*/
        ok = ok && xdr_get_opaque(&r2, &op2, 100) == 40 && memcmp(op2, big + 5, 40) == 0 && !r2.err && xdr_dec_left(&r2) == 0;
        nscr += r2.scr_len != 0 || d.scr_len != 0;
        if (!ok || d.err) { bad_at = sp; break; }
    }
    /* 陽性: scr が無いとまたぐ opaque は誤り */
    xdr_enc_init(&e, rec, sizeof(rec));
    xdr_put_opaque(&e, big, 40);
    memcpy(a1, rec, 20);
    memcpy(a2, rec + 20, e.len - 20);
    xdr_dec_init_split(&d, a1, 20, a2, e.len, NULL, 0);
    (void)xdr_get_opaque(&d, &p, 100);
    const int noscr = d.err;
    char d2[256];
    snprintf(d2, sizeof(d2), "%u 通りの割り方で一致(最初に違った位置 %d)、データが 2 片 %u 通り、集めた %u 通り、scr 無しで誤り %d",
             rl + 1u, bad_at == ~0u ? -1 : (int)bad_at, nsplit, nscr, noscr);
    rt_report("XDR の 2 片の記録(区切り O。陰性: 全部の位置で 1 片と同じ値 / 陽性: 集める置き場が無ければ誤り)",
              bad_at == ~0u && nsplit > 100u && nscr > 0u && noscr, d2);
}

int rpc_selftest(void)
{
    s_fail = 0;
    uart_printf("[rpc selftest]\n");
    if (rpc_find_program(RPCB_PROG) == NULL) { rpcb_clear(); (void)rpcbind_init(); (void)nfs3_init(); }
    t_xdr();
    t_rm();
    t_header();
    t_prog();
    t_auth();
    t_tls();
    t_rpcbind();
    uart_printf("[rpc selftest] %s(不合格 %d)\n", s_fail ? "不合格" : "合格", s_fail);
    return s_fail ? -1 : 0;
}
