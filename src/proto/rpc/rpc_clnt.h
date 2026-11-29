#ifndef RPC_CLNT_H
#define RPC_CLNT_H
/*=================================================================
 * ONC RPC の客の側(UDP だけ。段階 4)。サーバから客へ呼び返す小さな呼び出しに使う:
 * NLM の GRANTED / *_RES(客の lockd へ)、NSM の SM_NOTIFY(客の statd へ)。
 *
 *   rpc_clnt_call() で積むと、協調ジョブ "rpc-clnt" が
 *     (1) 相手の MAC を ARP の表から引く(無ければ ARP を出して待つ)
 *     (2) port が 0 なら相手の rpcbind(UDP 111、portmap v2 の GETPORT)でポートを聞く
 *     (3) 呼び出しを送り、応答を待つ(1 秒ごとに送り直し、RPC_CLNT_TRIES 回で諦める)
 *   を進め、終わったら done(ctx, 状態, 応答の結果の部分)を呼ぶ。状態: 0 = 受け付けられて成功、
 *   正 = accept_stat(PROG_UNAVAIL など)、RPC_CLNT_EDENIED = MSG_DENIED、RPC_CLNT_ETIMEDOUT、RPC_CLNT_ENOPORT。
 *   送り元のポートは rpc_clnt_init() の local_port(サーバとして待ち受けている UDP のポート)。応答はその受け口
 *   (rpc_svc の UDP)が REPLY を見分けて rpc_clnt_input() へ渡す。
 *
 * 資格は AUTH_SYS(uid 0、machinename = RPC_CLNT_NAME)。freestanding(udp / arp / netif の小さな口と klib)。
 * ===============================================================*/
#include <stdint.h>
#include "xdr.h"
#include "netaddr.h"

#define RPC_CLNT_CALLS     32u
#define RPC_CLNT_ARGS_MAX  2048u
#define RPC_CLNT_TRIES     5u
#define RPC_CLNT_NAME      "ufs"

enum { RPC_CLNT_EDENIED = -1, RPC_CLNT_ETIMEDOUT = -2, RPC_CLNT_ENOPORT = -3, RPC_CLNT_ENOARP = -4 };

typedef void (*rpc_clnt_done_fn)(void *ctx, int st, xdr_dec_t *res);

int  rpc_clnt_init(uint16_t local_port);
/* 積む。0 = 積んだ(done は後で必ず 1 回呼ぶ)、-1 = 空きが無い / 引数が大きすぎる(done は呼ばない)。
 * local は送り元の自分のアドレス(どの NIC から出すか)。 */
int  rpc_clnt_call(const netaddr_t *local, const netaddr_t *dst, uint16_t port, uint32_t prog, uint32_t vers, uint32_t proc,
                   const void *args, uint32_t alen, rpc_clnt_done_fn done, void *ctx);
/* UDP の受け口から: REPLY を渡す。1 = 自分の呼び出しの応答だった */
int  rpc_clnt_input(const uint8_t *msg, uint32_t len, const netaddr_t *src, uint16_t src_port);
/* ctx を持つ呼び出しを取り下げる(done は呼ばない)*/
void rpc_clnt_cancel_ctx(const void *ctx);
void rpc_clnt_show(void);

#endif /* RPC_CLNT_H */
