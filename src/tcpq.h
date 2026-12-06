#ifndef TCPQ_H
#define TCPQ_H
/*=================================================================
 * TCP の接続を、網のコアとファイル側のコアの間で受け渡す(SMP、段階 10 の最初の区切り)。
 *
 * TCP の接続は、RSS で受信が届くコア(網のコア、tcp_conn_t の owner_core)でしか触れない
 * (vfio_nvme の SPEC 23.2)。ファイル側(SMB / NFS の運び手・FS)は 1 つのコア(ファイル側のコア)で
 * 動くので、その間を接続ごとの 2 本のリング(受信と送信。どちらも書き手 1 つ・読み手 1 つ)でつなぐ。
 *
 *   網のコア k(ジョブ "tcpq-k"): TCP の受信 -> 受信のリング、送信のリング -> TCP の短経路の非同期送信、
 *                                   閉じる(tcp_close_begin / tcp_close_done)
 *   ファイル側のコア          : tcpq_accept / tcpq_recv / tcpq_send / tcpq_close
 *
 * ファイル側は tcp_conn_t に触らない。接続の受け皿(tcp_accept_begin)を用意して確立を確かめるのだけは
 * ファイル側のコアで行う(tcp.c が別のコアからの受け皿を受け付ける作りになっている)。
 * 1 コアのとき(`netmt 1`)は網のコアもファイル側と同じコア 0 で、同じ道を通る。
 * ===============================================================*/
#include <stdint.h>
#include "netaddr.h"

typedef struct tcpq_conn tcpq_conn_t;

/* 網の側のジョブを起こす(NIC を立てた後に 1 回)。 */
void tcpq_init(void);

/* 待ち受け。戻り値 = 待ち受けの番号(-1 = 失敗)。 */
int  tcpq_listen(uint16_t port);
void tcpq_unlisten(int l);

/* 確立した接続を 1 本受け取る(無ければ NULL)。ファイル側のコアから呼ぶ。 */
tcpq_conn_t *tcpq_accept(int l);
/* 同じだが、受信のリングに書かれたとき・FIN・切断のときに *nw へ nb を立てる(網のコアが atomic に OR する)。
 * 多くの接続を持つ側が、印の立った接続だけを読めばよいように(段階 10、1,024 本)。 */
tcpq_conn_t *tcpq_accept_n(int l, volatile uint64_t *nw, uint64_t nb);

/* 受信のリングから読む。> 0 = 読んだ量、0 = 相手が閉じた(FIN、全部読み終えた)、-1 = いまは無い。 */
int tcpq_recv(tcpq_conn_t *q, void *buf, uint32_t max);
/* 読めるものがある(データ・FIN・切断)。1 = ある。読み手が「読める」印を取った後に読み残したかを見る。 */
int tcpq_rx_pending(const tcpq_conn_t *q);
/* 接続が切れた(RST・再送の上限など)。1 = 切れた。 */
int tcpq_dead(const tcpq_conn_t *q);

/* 送信のリングの空き。tcpq_send は len 全部を写すか、入らなければ何もせず -1。 */
uint32_t tcpq_send_room(const tcpq_conn_t *q);
int      tcpq_send(tcpq_conn_t *q, const void *p, uint32_t len);

/* 閉じる。送信のリングに残った分を送ってから(相手が受け取らなければ 1 秒で諦めて)FIN を出す。
 * **呼んだ後は q に触らない**(網のコアが閉じ終えてから受け皿に戻す)。sync = 1 は網のコアで
 * tcp_close()(ACK まで待つ)を使う陰性対照(`rpc syncclose on`)。 */
void tcpq_close(tcpq_conn_t *q, int sync);

/* 接続のアドレス(確立したときに写したもの)。 */
void tcpq_addr(const tcpq_conn_t *q, netaddr_t *local, uint16_t *lport, netaddr_t *remote, uint16_t *rport);

/* 生きている接続の数(`netmt` を変えてよいかの判定に使う)。 */
unsigned tcpq_live(void);
void tcpq_show(void);
void tcpq_stat_clear(void);

#endif /* TCPQ_H */
