/*=================================================================
 * TCP の接続を網のコアとファイル側のコアの間で受け渡す。説明は tcpq.h。
 *
 * 接続の一生(st):
 *   FREE  -> ARMED(ファイル側が受け皿を用意した)-> LIVE(確立。以後 tcp_conn_t は網のコアだけが触る)
 *         -> CLOSING(網のコアが閉じ始めた)-> FREE(網のコアが閉じ終えて返した)
 * st を FREE / ARMED / LIVE にするのはファイル側、CLOSING / FREE(閉じ終えたとき)にするのは網のコア。
 *
 * リング: 添字は 32 ビットで回しっぱなしにし、大きさ(2 の冪)で割った余りを位置にする。
 * 書き手は書いてから添字を release で進め、読み手は添字を acquire で読んでから中身を読む。
 *
 * 1,024 本(段階 10、PLAN 7.1): 網のコアは全部の接続を毎 step 回らない(1 本 0.1 us でも 50 us を超える)。
 *   - コアごとの印の表(ビット表、1 ビット = 1 本): s_own(そのコアが持つ接続)、s_kick(ファイル側が送った・読んだ・
 *     閉じてと言った。ファイル側が立て、網のコアが取る)、s_pend(網のコアだけが使う: 送り終えていない・閉じている途中)。
 *   - 毎 step、s_kick を s_pend へ移し、s_pend の接続を回る。加えて s_own を TCPQ_SWEEP 本ずつ順に回り、
 *     ファイル側が何もしていない接続の FIN・切断を拾う。
 *   - 空いた枠は s_free(網のコアが返すときに立て、ファイル側が取る)から探す。
 *   - リングは番号の小さい枠ほど大きい(メモリ。空いた枠は番号の小さい方から使う)。加えて、確立した接続の
 *     うち同時に g_tcpq_huge 本までには、受信に TCPQ_RING_RX_H のリングを渡す(q_huge_take。閉じたら返す)。
 * ===============================================================*/
#include "tcpq.h"
#include "tcp.h"
#include "job.h"
#include "smp.h"
#include "timer.h"
#include "uart.h"
#include "netif.h"   /* 段階 12: net_core_live()・g_net_core_lost_hook */

#include <stddef.h>

#define TCPQ_CONNS   1152u          /* 1,024 本 + 余り(SMB と RPC の合計)*/
#define TCPQ_BIG_N   64u            /* 大きいリングを持つ枠の数(番号 0..63)*/
#define TCPQ_RING    (256u * 1024u) /* 大きいリング(送信、2 の冪)*/
#define TCPQ_RING_RX (2048u * 1024u) /* 大きいリング(受信、2 の冪。区切り J: 256 KiB では 1 本の接続に WRITE が 1 MiB 分しか載らない)*/
/* 特に大きい受信のリング(段階 29.0b)。WRITE のデータは処理が終わるまでリングを占めるので、2 MiB では 1 本の接続で同時に
 * 進む 1 MiB の WRITE が 1〜2 件になり、CPU が余っていても客が窓の空きを待っていた。ただしリングは端から端まで順に使うので、
 * 全部の接続の合計が L3 を超えると、書くたびにキャッシュに無い場所へ当たって遅くなる。渡す本数は g_tcpq_huge で決める */
#define TCPQ_HUGE_N  16u            /* 置き場の数(64 以下)*/
#define TCPQ_RING_RX_H (8192u * 1024u)
#define TCPQ_RING_S  (32u * 1024u)  /* 小さいリング */
#define TCPQ_LISTEN  8u
#define TCPQ_STEP_US 40u            /* 網のコアの 1 step の目安(50 us の規則の内側)*/
#define TCPQ_TX_STEP (128u * 1024u) /* 1 step で 1 本の接続から送る量の目安。上限(g_tcpq_inflight)まで一度に空いても、step を 50 us に収める */
#define TCPQ_SWEEP   64u            /* 1 step で順に見て回る本数 */
#define TCPQ_CLOSE_DRAIN_MS 1000u   /* 閉じるときに送信のリングを送り切るのを待つ上限 */
#define TCPQ_W       ((TCPQ_CONNS + 63u) / 64u)
/* 1 本の接続で ACK を待つ量の上限(段階 10、写さずに送る形。0 = 決めない。`tcpq inflight <バイト>`)。前は送信のリング
 * (256 KiB)がこれを決めていた */
uint32_t g_tcpq_inflight = 262144u;   /* 256 KiB(段階 29.0b): 128 KiB では接続 1 本の 1 MiB read が往復の待ちで約 1.9 GiB/s に止まる。
                                       * 512 KiB と 0(決めない)は 256 KiB より遅く、網のコアの step も 50 us を超える */
#define TCPQ_REFS    64u            /* 写さずに送る応答の表(接続ごと、2 の冪。段階 10)*/
_Static_assert((TCPQ_REFS & (TCPQ_REFS - 1u)) == 0u, "TCPQ_REFS は 2 の冪");

/* 送り残しと ACK 待ちの合計が g_tcpq_deep 以下(1 MiB の応答 1 つ分まで)の間は、上限を小さい方にする(段階 29.0b)。
 * 要求が 1 つずつ来る 1 MiB read では、上限 256 KiB は 128 KiB より約 3 割遅かった(NFS 938 → 638 MiB/s)。
 * 応答が 2 つ以上たまっている間は 256 KiB のほうが約 5 割速い。0 = 分けない */
uint32_t g_tcpq_deep = 1024u * 1024u + 65536u;
#define TCPQ_INFLIGHT_LO 131072u

uint32_t g_tcpq_huge = 1u;   /* 特に大きい受信のリングを渡す接続の数(`tcpq huge <n>`。0 = 渡さない = 前の形)*/

/* 写さずに送る応答(tcpq_send_ref)。spos = 送る並びの中の先頭の位置、rpos = その時点のリングに写した量 */
typedef struct { const uint8_t *p; uint32_t len, spos, rpos; } tcpq_ref_t;

_Static_assert((TCPQ_RING & (TCPQ_RING - 1u)) == 0u, "TCPQ_RING は 2 の冪");
_Static_assert((TCPQ_RING_RX & (TCPQ_RING_RX - 1u)) == 0u, "TCPQ_RING_RX は 2 の冪");
_Static_assert((TCPQ_RING_S & (TCPQ_RING_S - 1u)) == 0u, "TCPQ_RING_S は 2 の冪");
_Static_assert((TCPQ_RING_RX_H & (TCPQ_RING_RX_H - 1u)) == 0u, "TCPQ_RING_RX_H は 2 の冪");
_Static_assert(TCPQ_HUGE_N < 64u && TCPQ_BIG_N <= TCPQ_CONNS, "TCPQ_HUGE_N / TCPQ_BIG_N");

enum { TQ_FREE = 0, TQ_ARMED = 1, TQ_LIVE = 2, TQ_CLOSING = 3 };

struct tcpq_conn {
    tcp_conn_t tcp;                      /* 先頭(64 バイト揃え)。LIVE の間は網のコアだけが触る */
    /* ファイル側が書く(確立のとき)*/
    volatile uint32_t st;
    uint32_t  core;                      /* 網のコア(= tcp.owner_core)*/
    netaddr_t local, remote;
    uint16_t  lport, rport;
    volatile uint32_t close_req, sync_close;
    volatile uint32_t abort_req;         /* 段階 12: RST で打ち切る(プロトコルのコアの停止。tcpq_abort_all)*/
    volatile uint64_t *nw;               /* 読めるようになったら立てる印(tcpq_accept_n)。NULL = 立てない */
    uint64_t  nb;
    /* 初めに決まる(変わらない)*/
    uint8_t  *rxb, *txb;
    uint32_t  size;          /* 送信のリングの大きさ */
    /* 確立したときにファイル側が決め、FREE まで変えない: 受信のリングの大きさと、特に大きいリングの番号 + 1(0 = 枠のリング)*/
    uint32_t  rsize, huge;
    /* 網のコアが書く */
    volatile uint32_t eof __attribute__((aligned(64)));
    volatile uint32_t dead;
    uint64_t  close_t0;
    /* 網のコアだけが使う(段階 10): TCP に輪を渡したか、送る並びのどこまで TCP に渡したか(tx_s)、
     * 並びの位置 0 に当たる送信の seq(tx_base。tx_r = SND.UNA - tx_base)、受信の数え(統計)の前回の位置。
     * 送る並び = リングに写した応答と、写さずに参照で渡した応答(refs)を、渡された順に並べたもの。ring_s = リングから TCP に
     * 渡した量、ref_s = 次に送る参照の番号、ref_a = ACK を待ついちばん古い参照の番号、ref_acked = ACK された参照の長さの合計 */
    uint32_t  bound;
    uint32_t  tx_s;
    uint32_t  tx_base;
    uint32_t  rx_seen;
    uint32_t  ring_s, ref_s, ref_a, ref_acked;
    volatile uint32_t rx_w __attribute__((aligned(64)));   /* 網のコアが進める */
    volatile uint32_t tx_r __attribute__((aligned(64)));   /* 網のコアが進める(並びの位置)*/
    volatile uint32_t ring_r;    /* 網のコアが進める: ACK されたリングの量(リングの空き)*/
    volatile uint32_t ref_rel;   /* 網のコアが進める: これより前の番号の参照はもう TCP が読まない(ACK か、閉じ終えた)*/
    volatile uint32_t rx_r __attribute__((aligned(64)));   /* ファイル側が進める(返した位置。網のコアはここまで上書きしない)*/
    /* ファイル側だけが使う(段階 10 の区切り I): 読んだ位置。rx_r <= rx_rd <= rx_w。rx_r と rx_rd の間は読み終えたが
     * 要求の置き場の代わりにまだ使っている(留めている)データ */
    uint32_t  rx_rd;
    /* 留めている要求の数(ファイル側が増減、網のコアは CLOSING -> FREE の前に 0 を待つ)。閉じた後も、留めた要求が
     * リングを読み終えるまで枠を使い回させない */
    volatile uint32_t holds;
    volatile uint32_t tx_w __attribute__((aligned(64)));   /* ファイル側が進める(並びの位置)*/
    uint32_t  ring_w;            /* ファイル側だけ: リングに写した量 */
    volatile uint32_t ref_w;     /* ファイル側が進める: 次の参照の番号 */
    tcpq_ref_t refs[TCPQ_REFS];  /* ファイル側が書き(ref_w の前に)、網のコアが読む */
} __attribute__((aligned(64)));

typedef struct {
    int          in_use;
    int          tl;                     /* tcp_listen の番号 */
    tcpq_conn_t *armed;
    uint64_t     t_check;                /* 最後に確立を確かめた時刻(TCPQ_ACCEPT_US に 1 回)*/
} tcpq_listener_t;

/* 確立を確かめる間隔。tcp_accept_ready_poll() は受け渡し・全体のロック(網のコアと取り合う)を
 * 毎回行うので、ファイル側のコアの毎 step で呼ぶと重い(perf でコア 0 の約 7 %、段階 10)。受け付けが 50 us 遅れても困らない */
#define TCPQ_ACCEPT_US 50u

typedef struct {
    uint64_t steps, over50, max_us, rx_bytes, tx_bytes, tx_wait, accepted, closed, tx_ref_bytes, inflight_wait;
} __attribute__((aligned(64))) tcpq_core_stat_t;

static tcpq_conn_t     s_q[TCPQ_CONNS];
static uint8_t         s_rx_h[TCPQ_HUGE_N][TCPQ_RING_RX_H] __attribute__((aligned(64)));
static uint8_t         s_rx[TCPQ_BIG_N][TCPQ_RING_RX] __attribute__((aligned(64)));
static uint8_t         s_tx[TCPQ_BIG_N][TCPQ_RING] __attribute__((aligned(64)));
static uint8_t         s_rx_s[TCPQ_CONNS - TCPQ_BIG_N][TCPQ_RING_S] __attribute__((aligned(64)));
static uint8_t         s_tx_s[TCPQ_CONNS - TCPQ_BIG_N][TCPQ_RING_S] __attribute__((aligned(64)));
typedef struct { volatile uint64_t w[TCPQ_W]; } __attribute__((aligned(64))) tcpq_bits_t;
static tcpq_bits_t     s_own[SMP_MAX_CORES];      /* ファイル側が立て(LIVE にするとき)、網のコアが消す(FREE にするとき)*/
static tcpq_bits_t     s_kick[SMP_MAX_CORES];     /* ファイル側が立て、網のコアが取る */
static tcpq_bits_t     s_pend[SMP_MAX_CORES];     /* 網のコアだけ */
static tcpq_bits_t     s_free;                    /* 網のコアが立て、ファイル側が取る(1 = FREE)*/
static uint32_t        s_rr[SMP_MAX_CORES];       /* 頼まれた接続を次に見始める位置(時間切れで打ち切った続き。段階 15.2)*/
static uint32_t        s_sweep[SMP_MAX_CORES];    /* s_own を順に見る位置 */
static volatile uint64_t s_huge_used;             /* 特に大きいリングの使用中の印(ファイル側が立て、網のコアが消す)*/
static int             s_inited;
static tcpq_listener_t s_lis[TCPQ_LISTEN];
static volatile uint32_t s_core_n[SMP_MAX_CORES];   /* コアごとの LIVE / CLOSING の数(0 のコアは step で何もしない)*/
static tcpq_core_stat_t  s_cst[SMP_MAX_CORES];
static job_t            *s_job[SMP_MAX_CORES];
static uint32_t          s_arm_wait;                /* 受け皿にする枠が無かった回数 */
static uint32_t          s_arm_stale;               /* 空いた枠を TCP の表がまだ指していた回数(区切り F の確かめ)*/

static inline uint32_t ld_acq(const volatile uint32_t *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
static inline void st_rel(volatile uint32_t *p, uint32_t v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }
static inline unsigned q_idx(const tcpq_conn_t *q) { return (unsigned)(q - s_q); }
static inline void bit_set(tcpq_bits_t *b, unsigned i)
{
    volatile uint64_t *w = &b->w[i >> 6];
    const uint64_t m = 1ull << (i & 63u);
    if ((__atomic_load_n(w, __ATOMIC_RELAXED) & m) == 0u) __atomic_fetch_or(w, m, __ATOMIC_RELEASE);
}
static inline void bit_clr(tcpq_bits_t *b, unsigned i)
{
    __atomic_fetch_and(&b->w[i >> 6], ~(1ull << (i & 63u)), __ATOMIC_RELEASE);
}
/* ファイル側 -> 網のコア: この接続を見てほしい */
static inline void q_kick(const tcpq_conn_t *q) { bit_set(&s_kick[q->core], q_idx(q)); }
/* 網のコア -> ファイル側: 読める(または切れた)*/
static inline void q_notify(const tcpq_conn_t *q)
{
    if (q->nw != NULL && (__atomic_load_n(q->nw, __ATOMIC_RELAXED) & q->nb) == 0u)
        __atomic_fetch_or(q->nw, q->nb, __ATOMIC_RELEASE);
}

/* 受信のリングを枠のもの(番号で決まる)に戻す */
static void q_rx_ring_own(tcpq_conn_t *q)
{
    const unsigned i = q_idx(q);
    q->huge = 0;
    if (i < TCPQ_BIG_N) { q->rxb = s_rx[i]; q->rsize = TCPQ_RING_RX; }
    else { q->rxb = s_rx_s[i - TCPQ_BIG_N]; q->rsize = TCPQ_RING_S; }
}
/* 確立したとき(ファイル側。LIVE にする前): 空いていれば特に大きいリングにする。小さい枠(接続が多いとき)には渡さない */
static void q_huge_take(tcpq_conn_t *q)
{
    const uint32_t lim = g_tcpq_huge < TCPQ_HUGE_N ? g_tcpq_huge : TCPQ_HUGE_N;
    q_rx_ring_own(q);
    if (q_idx(q) >= TCPQ_BIG_N) return;
    for (uint32_t k = 0; k < lim; k++) {
        if (__atomic_fetch_or(&s_huge_used, 1ull << k, __ATOMIC_ACQUIRE) & (1ull << k)) continue;
        q->rxb = s_rx_h[k];
        q->rsize = TCPQ_RING_RX_H;
        q->huge = k + 1u;
        return;
    }
}
/* FREE にする直前(網のコア): もう誰もリングを読み書きしない */
static void q_huge_release(tcpq_conn_t *q)
{
    const uint32_t k = q->huge;
    if (k == 0u) return;
    q->huge = 0;
    __atomic_fetch_and(&s_huge_used, ~(1ull << (k - 1u)), __ATOMIC_RELEASE);
}

static void q_init_all(void)
{
    if (s_inited) return;
    for (unsigned i = 0; i < TCPQ_CONNS; i++) {
        tcpq_conn_t *q = &s_q[i];
        if (i < TCPQ_BIG_N) { q->txb = s_tx[i]; q->size = TCPQ_RING; }
        else { q->txb = s_tx_s[i - TCPQ_BIG_N]; q->size = TCPQ_RING_S; }
        q_rx_ring_own(q);
        s_free.w[i >> 6] |= 1ull << (i & 63u);
    }
    s_inited = 1;
}

/* ---------------------------------------------------------------- */
/* 網のコアの側                                                      */
/* ---------------------------------------------------------------- */

/* 送信の並び -> TCP(段階 10): リングも参照で渡された応答も指したまま送り(写さない)、相手が ACK した所まで tx_r を進め、
 * リングを空け(ring_r)、参照を返す(ref_rel)。再送も TCP がそこから読むので、ACK されるまで書き換えさせない。 */
static void q_tx(tcpq_conn_t *q, tcpq_core_stat_t *cs, uint64_t t0)
{
    uint32_t acked = tcp_snd_una(&q->tcp) - q->tx_base;
    if ((int32_t)(acked - q->tx_s) > 0) acked = q->tx_s;   /* FIN の分(閉じた後)は数えない */
    if (acked != q->tx_r) {
        /* ACK された参照を返す。リングの ACK された量 = ACK された位置 - その前の参照の長さ(途中まで ACK された参照があれば、
         * その参照の前までのリングの量)*/
        uint32_t ring_r = 0;
        int inside = 0;
        const uint32_t rw = ld_acq(&q->ref_w);
        /* 送り終えていない参照(ref_s)も見る(途中まで ACK されうる)。まだ送っていない参照は spos >= tx_s >= acked なので止まる */
        while (q->ref_a != rw) {
            const tcpq_ref_t *e = &q->refs[q->ref_a & (TCPQ_REFS - 1u)];
            if ((int32_t)(acked - (e->spos + e->len)) >= 0) { q->ref_acked += e->len; q->ref_a++; continue; }
            if ((int32_t)(acked - e->spos) > 0) { ring_r = e->rpos; inside = 1; }
            break;
        }
        if (!inside) ring_r = acked - q->ref_acked;
        st_rel(&q->ring_r, ring_r);
        st_rel(&q->ref_rel, q->ref_a);
        st_rel(&q->tx_r, acked);
    }
    const uint32_t s0 = q->tx_s;
    for (;;) {
        const uint32_t w = ld_acq(&q->tx_w);
        if (w == q->tx_s) return;
        if (q->tx_s - s0 >= TCPQ_TX_STEP) return;   /* 残りは次の step で(q_visit() が見残しとして返す)*/
        if (get_us_from(t0) >= TCPQ_STEP_US) return;
        uint32_t lim = g_tcpq_inflight;
        if (g_tcpq_deep != 0u && w - acked <= g_tcpq_deep && lim > TCPQ_INFLIGHT_LO) lim = TCPQ_INFLIGHT_LO;
        if (lim != 0u && q->tx_s - acked >= lim) { cs->inflight_wait++; return; }
        const uint32_t rw = ld_acq(&q->ref_w);   /* tx_w より前に出ている(ファイル側は参照を置いてから tx_w を進める)*/
        const uint8_t *src;
        uint32_t run;
        int is_ref = 0;
        if (q->ref_s != rw && (int32_t)(q->tx_s - q->refs[q->ref_s & (TCPQ_REFS - 1u)].spos) >= 0) {
            const tcpq_ref_t *e = &q->refs[q->ref_s & (TCPQ_REFS - 1u)];
            const uint32_t o = q->tx_s - e->spos;
            src = e->p + o;
            run = e->len - o;
            is_ref = 1;
        } else {
            /* リングの分: 次の参照の前まで */
            run = (q->ref_s != rw ? q->refs[q->ref_s & (TCPQ_REFS - 1u)].spos : w) - q->tx_s;
            const uint32_t off = q->ring_s & (q->size - 1u);
            if (run > q->size - off) run = q->size - off;
            src = &q->txb[off];
        }
        const int n = tcp_send_ref_nowait(&q->tcp, src, run);
        if (n < 0) { st_rel(&q->dead, 1u); q_notify(q); return; }
        if (n == 0) { cs->tx_wait++; return; }
        q->tx_s += (uint32_t)n;
        if (is_ref) {
            if ((uint32_t)n == run) q->ref_s++;
            cs->tx_ref_bytes += (uint32_t)n;
        } else {
            q->ring_s += (uint32_t)n;
        }
        cs->tx_bytes += (uint32_t)n;
    }
}

/* TCP -> 受信のリング(段階 10): TCP が受信のリングへ直接書く(tcp_rx_ring_bind())。ここでは読み手が空けた分の
 * 窓の更新と、FIN を見るだけ */
static void q_rx(tcpq_conn_t *q, tcpq_core_stat_t *cs)
{
    const int f = tcp_rx_ring_poll(&q->tcp);
    const uint32_t w = q->rx_w;
    cs->rx_bytes += w - q->rx_seen;
    q->rx_seen = w;
    if (f > 0 && !q->eof) { st_rel(&q->eof, 1u); q_notify(q); }
}

static void q_service(tcpq_conn_t *q, unsigned core, tcpq_core_stat_t *cs, uint64_t t0)
{
    if (!q->dead && (q->tcp.state == TCP_CLOSED || q->tcp.state == TCP_TIME_WAIT)) { st_rel(&q->dead, 1u); q_notify(q); }
    if (ld_acq(&q->abort_req) && q->tcp.state != TCP_CLOSED) {
        /* 段階 12: プロトコルの領域を戻す前に、TCP がそこ(写さずに渡した応答)を読まないようにする */
        tcp_abort(&q->tcp);
        st_rel(&q->dead, 1u);
    }
    if (ld_acq(&q->close_req)) {
        if (q->close_t0 == 0u) q->close_t0 = timer_now() | 1u;
        if (q->dead || ld_acq(&q->tx_w) == q->tx_r || timeout_ms(q->close_t0, TCPQ_CLOSE_DRAIN_MS)) {
            /* 切れていても呼ぶ(登録が残っていれば外す。外れていれば何もしない)*/
            if (q->sync_close && !q->dead) tcp_close(&q->tcp);   /* 陰性対照: その場で ACK まで待つ */
            else tcp_close_begin(&q->tcp);
            st_rel(&q->st, TQ_CLOSING);
            cs->closed++;
            (void)core;
            return;
        }
    }
    if (q->dead) return;
    if (!q->bound) {
        /* 確立の後の最初の step: TCP に受信のリングを渡す(それまでに届いた分は TCP がリングへ移す)。送信の添字の基準もここで決める
         * (tcpq より前にこの接続で送るものは無い)*/
        if (tcp_rx_ring_bind(&q->tcp, q->rxb, q->rsize, &q->rx_w, &q->rx_r, q->nw, q->nb) != 0) {
            st_rel(&q->dead, 1u);
            q_notify(q);
            return;
        }
        if (q->rx_w != 0u) q_notify(q);   /* 渡す前に届いていた分 */
        q->tx_base = q->tcp.snd_seq;
        q->tx_s = 0;
        q->rx_seen = 0;
        q->bound = 1;
    }
    q_tx(q, cs, t0);
    q_rx(q, cs);
}

/* 1 本を見る。戻り値 1 = 次の step でも見る(送り終えていない・閉じている途中)。 */
static int q_visit(tcpq_conn_t *q, unsigned core, tcpq_core_stat_t *cs, uint64_t t0)
{
    const uint32_t st = ld_acq(&q->st);
    /* **持ち主のコアだけが扱う**(区切り F で直した)。前は CLOSING を見たコアが持ち主かを確かめずに FREE にしていた。
     * 前の一生の古い印(own / kick / pend)を持つ別のコアが FREE にすると、そのコアの数(s_core_n)を引き、
     * そのコアの own の印を消す(持ち主の印は残る)。数が 0 になったコアは step で何もしなくなり、
     * 生きている接続の応答が、同じコアに次の接続が来るまで送られなかった(smbtorture の止まり、ufs58・62・66・67・70)。
     * 残った古い印は次の一生で同じ誤りを生んでいた。 */
    if (q->core != core) return 0;
    if (st == TQ_CLOSING) {
        if (tcp_close_done(&q->tcp)) {
            /* TCP はもう送らない: 参照で渡された応答を全部返す(ACK されないまま閉じた分も。ファイル側が見て holds を減らす)*/
            if (ld_acq(&q->ref_rel) != ld_acq(&q->ref_w)) st_rel(&q->ref_rel, ld_acq(&q->ref_w));
            if (ld_acq(&q->holds) != 0u) return 1;   /* 留めた要求がまだリングを読む: 次の step でまた見る(区切り I)*/
            const unsigned i = q_idx(q);
            bit_clr(&s_own[core], i);
            q_huge_release(q);
            st_rel(&q->st, TQ_FREE);
            bit_set(&s_free, i);
            __atomic_sub_fetch(&s_core_n[core], 1u, __ATOMIC_RELEASE);
            return 0;
        }
        return 1;
    }
    if (st != TQ_LIVE || q->core != core) return 0;
    q_service(q, core, cs, t0);
    if (ld_acq(&q->st) == TQ_CLOSING) return 1;
    if (q->dead) return ld_acq(&q->close_req) != 0u;   /* 切れた: ファイル側が閉じてと言うまで見なくてよい */
    if (!q->bound || q->close_req) return 1;
    if (ld_acq(&q->tx_w) != q->tx_s || q->tx_r != q->tx_s) return 1;   /* 送り残し・ACK 待ち */
    return 0;
}

static job_result_t tcpq_step(job_t *self)
{
    const unsigned core = (unsigned)(uintptr_t)self->ctx;
    if (ld_acq(&s_core_n[core]) == 0u) return JOB_WAITING;
    tcpq_core_stat_t *cs = &s_cst[core];
    const uint64_t t0 = timer_now();
    tcpq_bits_t *pend = &s_pend[core], *kick = &s_kick[core], *own = &s_own[core];
    int over = 0;
    /* 1. 頼まれた接続と見残しの接続。時間切れで打ち切ったら、次の step はその続きから(始めの語は 2 回に分けて見る)*/
    const unsigned w0 = s_rr[core] >> 6;
    const uint64_t from = ~0ull << (s_rr[core] & 63u);
    for (unsigned k = 0; k <= TCPQ_W && !over; k++) {
        const unsigned wi = (w0 + k) % TCPQ_W;
        const uint64_t part = k == 0 ? from : k == TCPQ_W ? ~from : ~0ull;
        uint64_t m = pend->w[wi];
        if (__atomic_load_n(&kick->w[wi], __ATOMIC_RELAXED) != 0u) m |= __atomic_exchange_n(&kick->w[wi], 0u, __ATOMIC_ACQUIRE);
        uint64_t keep = m & ~part;
        m &= part;
        while (m != 0u) {
            const unsigned b = (unsigned)__builtin_ctzll(m);
            m &= m - 1u;
            if (q_visit(&s_q[wi * 64u + b], core, cs, t0)) keep |= 1ull << b;
            if (get_us_from(t0) >= TCPQ_STEP_US) { keep |= m; s_rr[core] = (wi * 64u + b + 1u) % (TCPQ_W * 64u); over = 1; break; }
        }
        pend->w[wi] = keep;
    }
    /* 2. 持っている接続を順に少しずつ(FIN・切断・相手の ACK を拾う)*/
    if (!over) {
        uint32_t pos = s_sweep[core];
        unsigned seen = 0;
        for (unsigned k = 0; k < TCPQ_W && seen < TCPQ_SWEEP; k++) {
            const unsigned wi = (pos >> 6) % TCPQ_W;
            uint64_t m = __atomic_load_n(&own->w[wi], __ATOMIC_ACQUIRE) & (~0ull << (pos & 63u));
            while (m != 0u && seen < TCPQ_SWEEP) {
                const unsigned b = (unsigned)__builtin_ctzll(m);
                m &= m - 1u;
                const unsigned i = wi * 64u + b;
                if (q_visit(&s_q[i], core, cs, t0)) pend->w[wi] |= 1ull << b;
                seen++;
                pos = i + 1u;
            }
            if (m == 0u) pos = ((wi + 1u) % TCPQ_W) * 64u;
            if (get_us_from(t0) >= TCPQ_STEP_US) break;
        }
        s_sweep[core] = pos % (TCPQ_W * 64u);
    }
    const uint64_t us = get_us_from(t0);
    cs->steps++;
    if (us > cs->max_us) cs->max_us = us;
    if (us > 50u) cs->over50++;
    return JOB_WAITING;
}

/*=================================================================
 * 段階 12: 網のコア d が止まり、me が引き継いだ(netif.c の net_core_take() から、me のコアで呼ばれる)。d が持っていた
 * LIVE / CLOSING の枠を me に付け替える。TCP の接続は捨ててある(CLOSED)ので、me の step で切れた扱いになり
 * (ファイル側は dead を見て閉じる)、閉じた後は me が FREE に戻す。again = 1 は 10 ms ごとの掃き直し(止める前に受け付けを
 * 始めていて、後から d を持ち主にして LIVE になった枠を拾う)。
 * ===============================================================*/
#define LOST_FNS 4u
static void (*s_lost_fn[LOST_FNS])(unsigned d);
void tcpq_on_core_lost(void (*fn)(unsigned d))
{
    for (unsigned i = 0; i < LOST_FNS; i++) {
        if (s_lost_fn[i] == fn) return;
        if (s_lost_fn[i] == NULL) { s_lost_fn[i] = fn; return; }
    }
    uart_printf("[!] tcpq: 停止を知らせる先が一杯\n");
}
static void tcpq_core_lost(unsigned d, unsigned me, int again)
{
    if (d >= smp_ncores() || me >= smp_ncores() || d == me) return;
    unsigned moved = 0;
    for (unsigned i = 0; i < TCPQ_CONNS; i++) {
        tcpq_conn_t *q = &s_q[i];
        if (q->core != d) continue;
        const uint32_t st = ld_acq(&q->st);
        if (st != TQ_LIVE && st != TQ_CLOSING) continue;
        q->core = me;
        __atomic_add_fetch(&s_core_n[me], 1u, __ATOMIC_RELEASE);
        bit_set(&s_own[me], i);
        bit_set(&s_kick[me], i);
        moved++;
    }
    if (!again) {
        for (unsigned wi = 0; wi < TCPQ_W; wi++) s_own[d].w[wi] = s_kick[d].w[wi] = s_pend[d].w[wi] = 0;
        st_rel(&s_core_n[d], 0u);
        for (unsigned i = 0; i < LOST_FNS && s_lost_fn[i]; i++) s_lost_fn[i](d);
    }
    if (moved != 0u || !again)
        uart_printf("[tcpq] core%u の枠 %u 個を core%u へ付け替えた(切れた扱い%s)\n", d, moved, me, again ? "、掃き直し" : "");
}

/*=================================================================
 * 段階 12: プロトコルのコアが、途中の変更を元へ戻せない所で止まった。ほかのコアから呼ぶ。プロトコルの層の状態を捨てて立て直すので、
 * 全部の接続を RST で打ち切らせる(客は繋ぎ直す)。読めたことの知らせ(nw)と留め(holds)はプロトコルの領域の話なので
 * ここで外す。tcpq_abort_settled() が 1 になれば、網のコアはもう接続のためにプロトコルの領域を読み書きしない。
 * 待ち受けと、その受け皿(ARMED)は残す(立て直したプロトコルがそのまま使う)。
 * ===============================================================*/
unsigned tcpq_abort_all(void)
{
    unsigned n = 0;
    for (unsigned i = 0; i < TCPQ_CONNS; i++) {
        tcpq_conn_t *q = &s_q[i];
        const uint32_t st = ld_acq(&q->st);
        if (st != TQ_LIVE && st != TQ_CLOSING) continue;
        q->nw = NULL;
        st_rel(&q->holds, 0u);
        if (st == TQ_LIVE) {
            st_rel(&q->abort_req, 1u);
            st_rel(&q->close_req, 1u);
            n++;
        }
        q_kick(q);
    }
    uart_printf("[tcpq] プロトコルを立て直すため、接続 %u 本を RST で打ち切る\n", n);
    return n;
}

int tcpq_abort_settled(void)
{
    for (unsigned i = 0; i < TCPQ_CONNS; i++) {
        const tcpq_conn_t *q = &s_q[i];
        if (ld_acq(&q->st) == TQ_LIVE && ld_acq(&q->abort_req)) return 0;
    }
    return 1;
}

void tcpq_init(void)
{
    q_init_all();
    g_net_core_lost_hook = tcpq_core_lost;
    for (unsigned c = 0; c < smp_ncores(); c++) {
        if (s_job[c] != NULL) continue;
        s_job[c] = job_spawn(tcpq_step, (void *)(uintptr_t)c, "tcpq");
        if (s_job[c] == NULL) { uart_printf("[!] tcpq: core%u のジョブを作れない\n", c); continue; }
        job_pin_to_core(s_job[c], c);
    }
}

/* ---------------------------------------------------------------- */
/* ファイル側のコアの側                                              */
/* ---------------------------------------------------------------- */

int tcpq_listen(uint16_t port)
{
    q_init_all();
    for (unsigned i = 0; i < TCPQ_LISTEN; i++) {
        if (s_lis[i].in_use) continue;
        const int tl = tcp_listen(port, NULL);   /* NULL = どのインターフェースでも受ける */
        if (tl < 0) return -1;
        s_lis[i].in_use = 1;
        s_lis[i].tl = tl;
        s_lis[i].armed = NULL;
        return (int)i;
    }
    return -1;
}

static void q_go_live(tcpq_conn_t *q, unsigned core)
{
    q->core = core;
    q->local = q->tcp.local_ip;
    q->remote = q->tcp.remote_ip;
    q->lport = q->tcp.local_port;
    q->rport = q->tcp.remote_port;
    q->rx_w = q->rx_r = q->tx_w = q->tx_r = 0;
    q->rx_rd = 0;
    q->eof = q->dead = 0;
    q->close_req = q->sync_close = 0;
    q->abort_req = 0;
    q->close_t0 = 0;
    q->bound = 0;
    q_huge_take(q);
    q->tx_s = q->tx_base = q->rx_seen = 0;
    q->ring_s = q->ref_s = q->ref_a = q->ref_acked = 0;
    q->ring_r = q->ref_rel = q->ring_w = q->ref_w = 0;
    __atomic_add_fetch(&s_core_n[q->core], 1u, __ATOMIC_RELEASE);
    s_cst[q->core].accepted++;
    st_rel(&q->st, TQ_LIVE);
    bit_set(&s_own[q->core], q_idx(q));
    q_kick(q);   /* 早く受信のリングを渡させる */
}

void tcpq_unlisten(int l)
{
    if (l < 0 || (unsigned)l >= TCPQ_LISTEN || !s_lis[l].in_use) return;
    tcpq_listener_t *L = &s_lis[l];
    if (L->armed) {
        tcpq_conn_t *q = L->armed;
        L->armed = NULL;
        if (tcp_accept_cancel(L->tl, &q->tcp)) {   /* 取り下げる間に確立していた: 網のコアに閉じさせる */
            q->nw = NULL;
            q_go_live(q, q->tcp.owner_core < smp_ncores() ? net_core_live(q->tcp.owner_core) : 0u);
            tcpq_close(q, 0);
        } else {
            q->st = TQ_FREE;
            bit_set(&s_free, q_idx(q));
        }
    }
    tcp_unlisten(L->tl);
    L->in_use = 0;
}

/* 空いた枠を 1 つ取る(番号の小さい方 = 大きいリングから)。無ければ NULL。 */
static tcpq_conn_t *q_take_free(void)
{
    for (unsigned wi = 0; wi < TCPQ_W; wi++) {
        const uint64_t m = __atomic_load_n(&s_free.w[wi], __ATOMIC_ACQUIRE);
        if (m == 0u) continue;
        const unsigned b = (unsigned)__builtin_ctzll(m);
        bit_clr(&s_free, wi * 64u + b);
        tcpq_conn_t *q = &s_q[wi * 64u + b];
        if (ld_acq(&q->st) != TQ_FREE) return NULL;   /* 起きないはず */
        return q;
    }
    return NULL;
}

tcpq_conn_t *tcpq_accept(int l)
{
    return tcpq_accept_n(l, NULL, 0u, 0u, NULL);
}

tcpq_conn_t *tcpq_accept_n(int l, volatile uint64_t *nw, uint64_t nb, size_t stride, unsigned *core)
{
    if (l < 0 || (unsigned)l >= TCPQ_LISTEN || !s_lis[l].in_use) return NULL;
    tcpq_listener_t *L = &s_lis[l];
    if (L->armed == NULL) {
        tcpq_conn_t *q = q_take_free();
        if (q == NULL) { s_arm_wait++; return NULL; }
        /* 区切り F の確かめ: 空いた枠の tcp_conn_t を TCP の表がまだ指していれば使わない(枠は外したまま、記録だけ残す)*/
        unsigned sc = 0, ss = 0;
        if (tcp_conn_registered_any(&q->tcp, &sc, &ss)) {
            if (++s_arm_stale <= 16u)
                uart_printf("[!] tcpq: 空いた枠 %u の接続を TCP の表(コア %u の %u)がまだ指している。使わない\n", q_idx(q), sc, ss);
            return NULL;
        }
        __builtin_memset(&q->tcp, 0, sizeof(q->tcp));
        q->st = TQ_ARMED;
        L->armed = q;   /* 先に覚える: この間で止まっても、下の tcp_accept_ready_poll() が置き直す(段階 29.6d)*/
        tcp_accept_begin(L->tl, &q->tcp);
    }
    if (L->t_check != 0u && get_us_from(L->t_check) < TCPQ_ACCEPT_US) return NULL;
    L->t_check = timer_now();
    if (!tcp_accept_ready_poll(L->tl, &L->armed->tcp)) return NULL;
    tcpq_conn_t *q = L->armed;
    L->armed = NULL;
    /* 段階 12: 受けた網のコアが止まって引き継がれていれば、引き継いだコアに持たせる(TCP の接続は捨てられて CLOSED なので、
     * そのコアの最初の step で切れた扱いになる)*/
    const unsigned k = q->tcp.owner_core < smp_ncores() ? net_core_live(q->tcp.owner_core) : 0u;
    q->nw = nw == NULL ? NULL : (volatile uint64_t *)(volatile void *)((volatile uint8_t *)nw + k * stride);
    q->nb = nb;
    if (core) *core = k;
    q_go_live(q, k);
    return q;
}

int tcpq_recv(tcpq_conn_t *q, void *buf, uint32_t max)
{
    const uint32_t e = ld_acq(&q->eof);
    const uint32_t w = ld_acq(&q->rx_w), r = q->rx_rd;
    uint32_t n = w - r;
    if (n == 0u) return e ? 0 : -1;
    if (n > max) n = max;
    const uint32_t off = r & (q->rsize - 1u);
    const uint32_t l1 = n < q->rsize - off ? n : q->rsize - off;
    __builtin_memcpy(buf, &q->rxb[off], l1);
    if (n > l1) __builtin_memcpy((uint8_t *)buf + l1, &q->rxb[0], n - l1);
    q->rx_rd = r + n;
    st_rel(&q->rx_r, r + n);   /* 写して読んだ: 留めるものは無い(TLS の受信など。留めている接続では使わない)*/
    q_kick(q);   /* 窓を知らせ直させる */
    return (int)n;
}

int tcpq_peek(tcpq_conn_t *q, const uint8_t **p, uint32_t max)
{
    const uint32_t e = ld_acq(&q->eof);
    const uint32_t w = ld_acq(&q->rx_w), r = q->rx_rd;
    uint32_t n = w - r;
    if (n == 0u) return e ? 0 : -1;
    const uint32_t off = r & (q->rsize - 1u);
    if (n > q->rsize - off) n = q->rsize - off;   /* リングの端で切る(残りは次の peek で先頭から)*/
    if (n > max) n = max;
    *p = &q->rxb[off];
    return (int)n;
}

void tcpq_skip(tcpq_conn_t *q, uint32_t n) { q->rx_rd += n; }

void tcpq_release_to(tcpq_conn_t *q, uint32_t pos)
{
    if (pos == q->rx_r) return;
    st_rel(&q->rx_r, pos);
    q_kick(q);   /* 窓を知らせ直させる */
}

void tcpq_consume(tcpq_conn_t *q, uint32_t n)
{
    if (n == 0u) return;
    tcpq_skip(q, n);
    tcpq_release_to(q, q->rx_rd);
}

uint32_t tcpq_rd_pos(const tcpq_conn_t *q) { return q->rx_rd; }
uint32_t tcpq_rx_avail(const tcpq_conn_t *q) { return ld_acq(&q->rx_w) - q->rx_rd; }
uint32_t tcpq_rx_contig(const tcpq_conn_t *q) { return q->rsize - (q->rx_rd & (q->rsize - 1u)); }
const uint8_t *tcpq_rx_ptr(const tcpq_conn_t *q) { return &q->rxb[q->rx_rd & (q->rsize - 1u)]; }
const uint8_t *tcpq_rx_base(const tcpq_conn_t *q) { return q->rxb; }
uint32_t tcpq_rx_size(const tcpq_conn_t *q) { return q->rsize; }
void tcpq_hold(tcpq_conn_t *q) { __atomic_add_fetch(&q->holds, 1u, __ATOMIC_RELAXED); }
void tcpq_holds_drop(tcpq_conn_t *q) { st_rel(&q->holds, 0u); }
void tcpq_unhold(tcpq_conn_t *q) { __atomic_sub_fetch(&q->holds, 1u, __ATOMIC_RELEASE); }

int tcpq_rx_pending(const tcpq_conn_t *q)
{
    return ld_acq(&q->rx_w) != q->rx_rd || ld_acq(&q->eof) != 0u || ld_acq(&q->dead) != 0u;
}

int tcpq_dead(const tcpq_conn_t *q)
{
    return ld_acq(&q->dead) != 0u;
}

int tcpq_eof(const tcpq_conn_t *q)
{
    return ld_acq(&q->eof) != 0u;
}

uint32_t tcpq_send_room(const tcpq_conn_t *q)
{
    return q->size - (q->ring_w - ld_acq(&q->ring_r));
}

int tcpq_send(tcpq_conn_t *q, const void *p, uint32_t len)
{
    if (len > tcpq_send_room(q)) return -1;
    const uint32_t rw = q->ring_w;
    const uint32_t off = rw & (q->size - 1u);
    const uint32_t l1 = len < q->size - off ? len : q->size - off;
    __builtin_memcpy(&q->txb[off], p, l1);
    if (len > l1) __builtin_memcpy(&q->txb[0], (const uint8_t *)p + l1, len - l1);
    q->ring_w = rw + len;
    st_rel(&q->tx_w, q->tx_w + len);
    q_kick(q);
    return 0;
}

int tcpq_send_ref(tcpq_conn_t *q, const void *p, uint32_t len, uint32_t *ticket)
{
    const uint32_t k = q->ref_w;
    if (len == 0u || k - ld_acq(&q->ref_rel) >= TCPQ_REFS) return -1;
    tcpq_ref_t *e = &q->refs[k & (TCPQ_REFS - 1u)];
    e->p = (const uint8_t *)p;
    e->len = len;
    e->spos = q->tx_w;
    e->rpos = q->ring_w;
    __atomic_add_fetch(&q->holds, 1u, __ATOMIC_RELAXED);   /* 返されるまで q を使い回させない */
    st_rel(&q->ref_w, k + 1u);
    st_rel(&q->tx_w, q->tx_w + len);
    *ticket = k;
    q_kick(q);
    return 0;
}

int tcpq_ref_done(const tcpq_conn_t *q, uint32_t ticket)
{
    return (int32_t)(ld_acq(&q->ref_rel) - ticket) > 0;
}

void tcpq_close(tcpq_conn_t *q, int sync)
{
    if (q == NULL) return;
    q->sync_close = sync ? 1u : 0u;
    st_rel(&q->close_req, 1u);
    q_kick(q);
}

void tcpq_addr(const tcpq_conn_t *q, netaddr_t *local, uint16_t *lport, netaddr_t *remote, uint16_t *rport)
{
    if (local) *local = q->local;
    if (lport) *lport = q->lport;
    if (remote) *remote = q->remote;
    if (rport) *rport = q->rport;
}

unsigned tcpq_live(void)
{
    unsigned n = 0;
    for (unsigned c = 0; c < smp_ncores(); c++) n += ld_acq(&s_core_n[c]);
    return n;
}

void tcpq_show(void)
{
    unsigned live = 0, closing = 0, armed = 0;
    for (unsigned i = 0; i < TCPQ_CONNS; i++) {
        const uint32_t st = ld_acq(&s_q[i].st);
        live += st == TQ_LIVE;
        closing += st == TQ_CLOSING;
        armed += st == TQ_ARMED;
    }
    uart_printf("tcpq: 接続の枠 %u(生きている %u / 閉じている途中 %u / 受け皿 %u)、リング 受信 %u KiB / 送信 %u KiB x %u 本・%u KiB x %u 本、受信だけ %u KiB を %u 本まで(使用中 %u)、"
                "受け皿の枠が無かった %u 回、閉じ終えたのに表に残っていた接続 %u 回\n",
                TCPQ_CONNS, live, closing, armed, TCPQ_RING_RX / 1024u, TCPQ_RING / 1024u, TCPQ_BIG_N, TCPQ_RING_S / 1024u,
                TCPQ_CONNS - TCPQ_BIG_N, TCPQ_RING_RX_H / 1024u, g_tcpq_huge, (unsigned)__builtin_popcountll(s_huge_used), s_arm_wait, g_tcp_stale_reg + s_arm_stale);
    uart_printf("tcpq: 枠の番地 %p から %u バイトずつ(TCP の記録の conn と比べる)\n", (void *)&s_q[0], (unsigned)sizeof(s_q[0]));
    /* 区切り F: コアごとの数(s_core_n)と、実際にそのコアが持つ LIVE / CLOSING の枠の数を比べる(食い違えば止まりの元)*/
    for (unsigned c = 0; c < smp_ncores(); c++) {
        unsigned real = 0;
        for (unsigned i = 0; i < TCPQ_CONNS; i++) {
            const uint32_t st = ld_acq(&s_q[i].st);
            real += (st == TQ_LIVE || st == TQ_CLOSING) && s_q[i].core == c;
        }
        if (real != s_core_n[c]) uart_printf("[!] tcpq: core%u の数 %u が実際の枠の数 %u と違う\n", c, s_core_n[c], real);
    }
    for (unsigned c = 0; c < smp_ncores(); c++) {
        const tcpq_core_stat_t *cs = &s_cst[c];
        if (cs->steps == 0u && cs->accepted == 0u) continue;
        uart_printf("  core%u: いま %u 本、受けた %llu 本 / 閉じた %llu 本、受信 %llu B / 送信 %llu B(うち写さずに参照で %llu B)、送信の待ち %llu(ACK を待つ量の上限で %llu)、"
                    "step %llu 回 最大 %llu us 50 us 超 %llu\n",
                    c, s_core_n[c], (unsigned long long)cs->accepted, (unsigned long long)cs->closed,
                    (unsigned long long)cs->rx_bytes, (unsigned long long)cs->tx_bytes, (unsigned long long)cs->tx_ref_bytes,
                    (unsigned long long)cs->tx_wait, (unsigned long long)cs->inflight_wait, (unsigned long long)cs->steps, (unsigned long long)cs->max_us, (unsigned long long)cs->over50);
    }
}

void tcpq_stat_clear(void)
{
    for (unsigned c = 0; c < smp_ncores(); c++) {
        s_cst[c].steps = s_cst[c].over50 = s_cst[c].max_us = 0;
        s_cst[c].rx_bytes = s_cst[c].tx_bytes = s_cst[c].tx_wait = s_cst[c].tx_ref_bytes = s_cst[c].inflight_wait = 0;
        s_cst[c].accepted = s_cst[c].closed = 0;
    }
    s_arm_wait = 0;
}
