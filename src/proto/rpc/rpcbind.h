#ifndef RPCBIND_H
#define RPCBIND_H
/*=================================================================
 * rpcbind(RFC 1833)と portmapper(RFC 1833 3 章 = PMAP v2)。プログラム 100000、版 2〜4、ポート 111。
 *
 * 答える手続き:
 *   v2: NULL / SET / UNSET(いつも FALSE = 外からの登録は受けない)/ GETPORT / DUMP / CALLIT(PROC_UNAVAIL)
 *   v3: NULL / SET / UNSET / GETADDR / DUMP / GETTIME / UADDR2TADDR・TADDR2UADDR(PROC_UNAVAIL)
 *   v4: v3 + GETVERSADDR(版が一致するものだけ)。GETADDRLIST / GETSTAT / INDIRECT は PROC_UNAVAIL
 * 登録は自分のサービスだけ(rpcb_add()、起動時)。netid は "tcp" / "udp"(IPv4 だけ)。
 * GETADDR / GETPORT は、版の一致が無ければ同じプログラム・同じ netid のほかの版を返す(Linux の rpcbind と
 * 同じ。客はその版へ呼んで PROG_MISMATCH から版の範囲を知る)。GETVERSADDR は一致だけ。
 * uaddr は受けた自分の IPv4 アドレスで "a.b.c.d.p1.p2"。
 * ===============================================================*/
#include <stdint.h>
#include "rpc.h"

#define RPCB_PROG 100000u
#define RPCB_PORT 111u
#define RPCB_MAX_ENTRIES 32u

enum { IPPROTO_TCP_ = 6, IPPROTO_UDP_ = 17 };

int  rpcb_add(uint32_t prog, uint32_t vers, uint8_t xprt, uint16_t port, const char *owner);
void rpcb_clear(void);
/* rpcbind 自身を rpc に登録し、100000 v2〜4 の tcp / udp を表に入れる */
int  rpcbind_init(void);
extern const rpc_program_t g_rpcbind_program;

/* uaddr("a.b.c.d.p1.p2")を作る。戻り値 = 長さ */
uint32_t rpcb_uaddr(char *buf, uint32_t bufsz, const netaddr_t *ip, uint16_t port);

#endif /* RPCBIND_H */
