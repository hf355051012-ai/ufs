#ifndef RPC_SVC_H
#define RPC_SVC_H
/*=================================================================
 * ONC RPC のトランスポート(サーバ)。自製 TCP(レコードマーク)と UDP の上で rpc_process() を回す。
 *
 * TCP: rpc_svc_tcp_start(port) で待ち受け、協調ジョブ(コアに 1 つ。段階 29.5b)が、受けたコアで受信・
 *      レコードの組み立て・処理・応答を回す。受け皿の用意と accept はプロトコルのコアの "rpc-tcp"(1 回の step は RPC_SVC_STEP_US を目安に区切る)。
 *      応答は tcpq へ渡す(送信のリングへ写すか、大きいものは写さずに枠を指したまま)。網のコアが
 *      tcp_send_ref_nowait() で送る(tcp_send は ACK まで待つので使わない)。リングに空きが無ければ
 *      次の step で続ける(その間も受信は進める)。
 *      閉じる: 相手の FIN / RST、記録が上限を超えた・断片が多すぎる(RFC 5531 には決まりが無いが、
 *      Linux の sunrpc と同じく読まずに閉じる)。
 * UDP: rpc_svc_udp_start(port)。受信の上(netif の受信の途中)で 1 つ処理して、その場で(FS を待つものは後で)1 つ返す。
 *
 * freestanding(osal / tcp / udp / job / klib)。
 * ===============================================================*/
#include <stdint.h>
#include "rpc.h"

#define RPC_SVC_MAX_TCP     4u        /* 待ち受けるポートの数 */
#define RPC_SVC_CONNS       512u      /* 1 ポートの同時の接続(段階 10、PLAN.md 7.1。接続の ID の 12 ビットに入る数)*/
#define RPC_SVC_TLS_N       16u       /* TLS の状態の置き場(STARTTLS した接続だけが借りる)*/
/* NFS の READ / WRITE の 1 回の上限(FSINFO の rtmax / wtmax。段階 10 で 64 KiB → 1 MiB。Linux の客の上限と同じ)。
 * 枠の置き場は 64 KiB(RPC_SVC_SLOT_IO)のまま、それを超える記録と応答だけ共有の置き場(RPC_SVC_BIG_POOL、kbig)から借りる */
#define RPC_SVC_IO_MAX      (1024u * 1024u)
#define RPC_SVC_SLOT_IO     (64u * 1024u)
#define RPC_SVC_MAX_RECORD  (RPC_SVC_IO_MAX + 4096u)   /* 記録(要求)の上限 = WRITE のデータ + 頭 */
#define RPC_SVC_REPLY_MAX   (RPC_SVC_SLOT_IO + 4096u)  /* 枠の応答の置き場 = READ のデータ + 頭(大きい READ は借りる)*/
#define RPC_SVC_SLOT_REQ    (RPC_SVC_SLOT_IO + 4096u)  /* 枠の要求の置き場 */
#define RPC_SVC_BIG_POOL    (64u * 1024u * 1024u)   /* 1 MiB の READ 約 60 個(32 MiB では fio の 1 MiB read で短い READ が 3 割出た)*/
#define RPC_SVC_BIG_SHIFT   16u                        /* 64 KiB 単位 */
#define RPC_SVC_SCRATCH     (32u * 1024u)   /* 手続きの作業の場所(READDIR の FS の結果)*/
#define RPC_SVC_SLOTS_PER_CORE 16u    /* 枠の数はコアの数で増やす(段階 29.5b)。RPC_SVC_SLOTS より少なくはしない */
#define RPC_SVC_SLOTS       128u      /* 同時に進む呼び出しの枠(全部の接続で。区切り J: 32 では 64 KiB x 32 = 2 MiB しか同時に進まず、書き込みが 2 GiB/s で頭打ち)*/
#define RPC_SVC_SLOTS_PER_CONN 64u
#define RPC_SVC_RX          (16u * 1024u)
#define RPC_SVC_UDP_MAX     1400u     /* UDP の応答の上限(IP の断片にしない) */
#define RPC_SVC_STEP_US     30u

int  rpc_svc_tcp_start(uint16_t port);
int  rpc_svc_udp_start(uint16_t port);
void rpc_svc_show(void);
/* そのポートの接続を全部閉じさせる(サーバの再起動の模擬: 客に繋ぎ直させる。接続のコアが閉じる)。戻り値 = 頼んだ数 */
uint32_t rpc_svc_tcp_drop(uint16_t port);
/* プロトコルのコアの停止(段階 29.5b、core0.c)。quiesce で全部の分け前に止まるよう頼み、quiesced が 1 になれば、もう誰もプロトコルの領域と
 * 呼び出しの枠に触らない。領域を戻した後に reboot で初めに戻して動かす */
/* プロトコルのコアで: 要求の続き(FS の完了など)を動かしている間の印(段階 29.6c)*/
int  rpc_svc_running(rpc_call_t *call);   /* 1 = 付けた(終わりに rpc_svc_running_end)*/
void rpc_svc_running_end(void);
void rpc_svc_role_lost(unsigned from);   /* プロトコルのコアの停止を引き継いだコアで(core0.c)*/
void rpc_svc_quiesce(void);
int  rpc_svc_quiesced(void);
void rpc_svc_reboot(void);
uint32_t rpc_svc_tcp_drop_ip(uint32_t ip);   /* 段階 13.4 */

/* back channel(段階 5、NFSv4.1 の CB): 客の接続の上でサーバから呼ぶ。
 *   どれもプロトコルのコアから呼ぶ。送るのと受けるのは接続のコアで、間は並びで渡す(段階 29.5b)
 *   rpc_svc_conn_call(): 記録(RPC の CALL。レコードマークは付けない)をその接続の送りの並びに積む。0 = 積んだ、
 *                        -1 = 接続がもう無い(閉じた / 使い回された)/ 枠が無い / 大きすぎる
 *   受けた記録が REPLY なら、手続きに回さず set_reply_handler() の関数へ渡す(接続の ID つき)*/
typedef void (*rpc_svc_reply_fn)(uint64_t conn_id, const uint8_t *msg, uint32_t len);
void rpc_svc_set_reply_handler(rpc_svc_reply_fn fn);
int  rpc_svc_conn_call(uint64_t conn_id, const void *msg, uint32_t len);
int  rpc_svc_conn_alive(uint64_t conn_id);
void rpc_svc_stat_clear(void);

/* RPC-with-TLS(段階 8、RFC 9289): 証明書を渡すと、TCP の接続で AUTH_TLS の問い合わせに STARTTLS で答え、
 * その応答の後を TLS 1.3 にする(証明書の握手。tls13.c)。cert = NULL で切る(以後の新しい問い合わせだけ)。
 * keylog は SSLKEYLOGFILE の形の 1 行を受け取る(NULL = 書き出さない。tshark で復号するため)。
 * cert は tls13_cert_t *(tls13.h。ここでは include しない)。rpc_svc_tls_show: 握手が済んだ / 失敗した接続の数 */
void rpc_svc_tls_set(const void *cert, void (*keylog)(void *arg, const char *line), void *keylog_arg);
void rpc_svc_tls_show(void);

/* 試験用: TCP の記録の上限を一時的に下げる(0 = 既定に戻す)。 */
void rpc_svc_set_max_record(uint32_t bytes);

/* 試験用(陰性対照): 1 = 閉じるときに tcp_close()(その場で待つ)を使う。既定 0 = tcp_close_begin()。 */
void rpc_svc_set_sync_close(int on);
int  rpc_svc_sync_close(void);
/* 受信のリングに留める記録の最小の長さ(段階 10 の区切り I。0 = 留めない)。 */
void rpc_svc_set_hold_min(uint32_t bytes);
uint32_t rpc_svc_hold_min(void);
/* 写さずに参照で送る応答の最小の長さ(段階 10。0 = いつも送信のリングへ写す)。 */
void rpc_svc_set_ref_min(uint32_t bytes);
/* 受信のリングの端で折り返す記録も留めるか(区切り O。0 = 写す)。 */
void rpc_svc_set_hold_wrap(uint32_t on);
uint32_t rpc_svc_hold_wrap(void);
/* TLS の受信の暗号文をリングを指したまま復号するか(段階 10。0 = 前の形で写してから)。 */
void rpc_svc_set_tls_peek(uint32_t on);
uint32_t rpc_svc_tls_peek(void);
uint32_t rpc_svc_ref_min(void);
/* 試験用: 大きい記録と応答の共有の置き場を mib MiB に絞る(0 = 全部)。使っていれば -1 */
int rpc_svc_big_limit(uint32_t mib);

#endif /* RPC_SVC_H */
