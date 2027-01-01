#ifndef TCPQ_H
#define TCPQ_H
/*=================================================================
 * TCP の接続を、網のコアとファイル側のコアの間で受け渡す(SMP、段階 10 の最初の区切り)。
 *
 * TCP の接続は、RSS で受信が届くコア(網のコア、tcp_conn_t の owner_core)でしか触れない
 * (vfio_nvme の SPEC 23.2)。ファイル側(SMB / NFS の運び手・FS)は 1 つのコア(ファイル側のコア)で
 * 動くので、その間を接続ごとの 2 本のリング(受信と送信。どちらも書き手 1 つ・読み手 1 つ)でつなぐ。
 *
 *   網のコア k(ジョブ "tcpq-k"): TCP の受信 -> 受信のリング、送信のリングと参照 -> tcp_send_ref_nowait()(写さず、待たない)、
 *                                   閉じる(tcp_close_begin / tcp_close_done)
 *   ファイル側のコア          : tcpq_accept / tcpq_recv / tcpq_send / tcpq_close
 *
 * ファイル側は tcp_conn_t に触らない。接続の受け皿(tcp_accept_begin)を用意して確立を確かめるのだけは
 * ファイル側のコアで行う(tcp.c が別のコアからの受け皿を受け付ける作りになっている)。
 * 1 コアのとき(`netmt 1`)は網のコアもファイル側と同じコア 0 で、同じ道を通る。
 * ===============================================================*/
#include <stdint.h>
#include <stddef.h>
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
 * 多くの接続を持つ側が、印の立った接続だけを読めばよいように(段階 10、1,024 本)。
 * 段階 29.5b: ファイル側をコアごとに分ける運び手は、印の表をコアごとに stride バイトおきに置く(受けたコア k の接続は nw + k * stride へ
 * 立てる。stride 0 = 全部同じ表)。*core に受けたコアを返す(NULL 可)。受け取った後の q は、そのコアのファイル側だけが触る */
tcpq_conn_t *tcpq_accept_n(int l, volatile uint64_t *nw, uint64_t nb, size_t stride, unsigned *core);

/* 受信のリングから読む。> 0 = 読んだ量、0 = 相手が閉じた(FIN、全部読み終えた)、-1 = いまは無い。 */
int tcpq_recv(tcpq_conn_t *q, void *buf, uint32_t max);
/* 写さずに見る(段階 10 の区切り I)。*p に受信のリングの中の読める所を指させ、続いている長さ(リングの端までで切り、max を超えない)を
 * 返す。0 = 相手が閉じた(FIN、全部読み終えた)、-1 = いまは無い。見た所は tcpq_consume() で返すまでリングに残り、網のコアは
 * 上書きしない(返すまで窓は空かない)。tcpq_recv() と混ぜてよい(どちらも読み手の位置から読む)。 */
int  tcpq_peek(tcpq_conn_t *q, const uint8_t **p, uint32_t max);
/* 読み手の位置を n だけ進めて、リングの空きを網のコアに返す(窓を知らせ直させる)。n は tcpq_peek() が返した長さ以下。
 * = tcpq_skip() + tcpq_release_to(読んだ位置)。留めているデータがある接続では使わない。 */
void tcpq_consume(tcpq_conn_t *q, uint32_t n);
/* 留める(段階 10 の区切り I、写しを 1 回に): 読んだ位置だけを進め(tcpq_skip)、リングを返すのは後で(tcpq_release_to。
 * 位置は読んだ位置と同じ数え方で、前に返した位置から読んだ位置までの間)。返すまで網のコアはそこを上書きしない。
 * tcpq_rd_pos = 読んだ位置、tcpq_rx_avail = 届いていて読んでいない量、tcpq_rx_contig = 読んだ位置からリングの端までの長さ
 * (まだ届いていない所も含む)、tcpq_rx_ptr = 読んだ位置のアドレス。
 * tcpq_hold / tcpq_unhold: 留めている要求の数。tcpq_close() の後も、0 になるまでリングの枠を使い回さない
 * (閉じた後に完了する要求がリングを読み続けるので)。tcpq_unhold() の後は q に触らない。 */
void tcpq_skip(tcpq_conn_t *q, uint32_t n);
void tcpq_release_to(tcpq_conn_t *q, uint32_t pos);
uint32_t tcpq_rd_pos(const tcpq_conn_t *q);
uint32_t tcpq_rx_avail(const tcpq_conn_t *q);
uint32_t tcpq_rx_contig(const tcpq_conn_t *q);
const uint8_t *tcpq_rx_ptr(const tcpq_conn_t *q);
/* 受信のリングの先頭のアドレスと大きさ(区切り O: 端で折り返す要求を 2 片のまま使う)。 */
const uint8_t *tcpq_rx_base(const tcpq_conn_t *q);
uint32_t tcpq_rx_size(const tcpq_conn_t *q);
void tcpq_hold(tcpq_conn_t *q);
void tcpq_unhold(tcpq_conn_t *q);
/* 読めるものがある(データ・FIN・切断)。1 = ある。読み手が「読める」印を取った後に読み残したかを見る。 */
int tcpq_rx_pending(const tcpq_conn_t *q);
/* 接続が切れた(RST・再送の上限など)。1 = 切れた。 */
int tcpq_dead(const tcpq_conn_t *q);
/* 相手が FIN を送った(この後は届かない)か。受信のリングにまだ読んでいない分が残っていてもよい */
int tcpq_eof(const tcpq_conn_t *q);

/* 送信のリングの空き。tcpq_send は len 全部を写すか、入らなければ何もせず -1。 */
uint32_t tcpq_send_room(const tcpq_conn_t *q);
int      tcpq_send(tcpq_conn_t *q, const void *p, uint32_t len);
/* p[0..len) を写さずに送る(段階 10。網のコアと NIC が p を指したまま送る)。tcpq_send と混ぜてよい(渡した順に送る)。
 * 渡したら q の holds を 1 つ増やす。tcpq_ref_done(q, *ticket) が 1 になる(相手が ACK した、または閉じ終えた)まで
 * p を書き換えない。1 になったら tcpq_unhold(q) を呼ぶ(tcpq_close の後も)。表が一杯なら何もせず -1。 */
int      tcpq_send_ref(tcpq_conn_t *q, const void *p, uint32_t len, uint32_t *ticket);
int      tcpq_ref_done(const tcpq_conn_t *q, uint32_t ticket);

/* 閉じる。送信のリングに残った分を送ってから(相手が受け取らなければ 1 秒で諦めて)FIN を出す。
 * **呼んだ後は q に触らない**(網のコアが閉じ終えてから受け皿に戻す)。sync = 1 は網のコアで
 * tcp_close()(ACK まで待つ)を使う陰性対照(`rpc syncclose on`)。 */
void tcpq_close(tcpq_conn_t *q, int sync);

/* 接続のアドレス(確立したときに写したもの)。 */
void tcpq_addr(const tcpq_conn_t *q, netaddr_t *local, uint16_t *lport, netaddr_t *remote, uint16_t *rport);

/* 生きている接続の数(`netmt` を変えてよいかの判定に使う)。 */
unsigned tcpq_live(void);
/* 段階 12: プロトコルのコアの停止(platform の core0.c)。全部の接続を RST で打ち切らせる / 打ち切り終えたか */
unsigned tcpq_abort_all(void);
/* 段階 29.5b: 網のコア d の停止を引き継いだとき(枠を付け替えた後)に、引き継いだコアから呼ぶ関数を加える(加えた順に呼ぶ。同じ関数は
 * 1 度だけ)。ファイル側もそのコアで動く運び手(RPC・SMB)のため */
void tcpq_on_core_lost(void (*fn)(unsigned d));
/* 止まったコアのファイル側が留めたままにした数を捨てる(閉じてと頼んだ後、残った要求を全部片付けてから)*/
void     tcpq_holds_drop(tcpq_conn_t *q);
int      tcpq_abort_settled(void);
void tcpq_show(void);
void tcpq_stat_clear(void);

#endif /* TCPQ_H */
