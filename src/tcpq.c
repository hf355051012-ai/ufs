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
 *   - リングは初めの TCPQ_BIG_N 本が大きく、残りは小さい(メモリ。空いた枠は番号の小さい方から使う)。
 * ===============================================================*/
#include "tcpq.h"
#include "tcp.h"
#include "job.h"
#include "smp.h"
#include "timer.h"
#include "uart.h"

#include <stddef.h>

#define TCPQ_CONNS   1152u          /* 1,024 本 + 余り(SMB と RPC の合計)*/
#define TCPQ_BIG_N   64u            /* 大きいリングを持つ枠の数(番号 0..63)*/
#define TCPQ_RING    (256u * 1024u) /* 大きいリング(送信、2 の冪)*/
#define TCPQ_RING_RX (2048u * 1024u) /* 大きいリング(受信、2 の冪。区切り J: 256 KiB では 1 本の接続に WRITE が 1 MiB 分しか載らない)*/
#define TCPQ_RING_S  (32u * 1024u)  /* 小さいリング */
#define TCPQ_LISTEN  8u
#define TCPQ_STEP_US 40u            /* 網のコアの 1 step の目安(50 us の規則の内側)*/
#define TCPQ_SWEEP   64u            /* 1 step で順に見て回る本数 */
#define TCPQ_CLOSE_DRAIN_MS 1000u   /* 閉じるときに送信のリングを送り切るのを待つ上限 */
#define TCPQ_W       ((TCPQ_CONNS + 63u) / 64u)

_Static_assert((TCPQ_RING & (TCPQ_RING - 1u)) == 0u, "TCPQ_RING は 2 の冪");
_Static_assert((TCPQ_RING_RX & (TCPQ_RING_RX - 1u)) == 0u, "TCPQ_RING_RX は 2 の冪");
_Static_assert((TCPQ_RING_S & (TCPQ_RING_S - 1u)) == 0u, "TCPQ_RING_S は 2 の冪");
_Static_assert(TCPQ_BIG_N <= TCPQ_CONNS, "TCPQ_BIG_N");

enum { TQ_FREE = 0, TQ_ARMED = 1, TQ_LIVE = 2, TQ_CLOSING = 3 };

struct tcpq_conn {
    tcp_conn_t tcp;                      /* 先頭(64 バイト揃え)。LIVE の間は網のコアだけが触る */
    /* ファイル側が書く(確立のとき)*/
    volatile uint32_t st;
    uint32_t  core;                      /* 網のコア(= tcp.owner_core)*/
    netaddr_t local, remote;
    uint16_t  lport, rport;
    volatile uint32_t close_req, sync_close;
    volatile uint64_t *nw;               /* 読めるようになったら立てる印(tcpq_accept_n)。NULL = 立てない */
    uint64_t  nb;
    /* 初めに決まる(変わらない)*/
    uint8_t  *rxb, *txb;
    uint32_t  size, rsize;   /* 送信 / 受信のリングの大きさ */
    /* 網のコアが書く */
    volatile uint32_t eof __attribute__((aligned(64)));
    volatile uint32_t dead;
    uint64_t  close_t0;
    /* 網のコアだけが使う(段階 10): TCP に輪を渡したか、送信の輪のどこまで TCP に渡したか(tx_s)、
     * 輪の添字 0 に当たる送信の seq(tx_base。tx_r = SND.UNA - tx_base)、受信の数え(統計)の前回の位置 */
    uint32_t  bound;
    uint32_t  tx_s;
    uint32_t  tx_base;
    uint32_t  rx_seen;
    volatile uint32_t rx_w __attribute__((aligned(64)));   /* 網のコアが進める */
    volatile uint32_t tx_r __attribute__((aligned(64)));   /* 網のコアが進める */
    volatile uint32_t rx_r __attribute__((aligned(64)));   /* ファイル側が進める(返した位置。網のコアはここまで上書きしない)*/
    /* ファイル側だけが使う(段階 10 の区切り I): 読んだ位置。rx_r <= rx_rd <= rx_w。rx_r と rx_rd の間は読み終えたが
     * 要求の置き場の代わりにまだ使っている(留めている)データ */
    uint32_t  rx_rd;
    /* 留めている要求の数(ファイル側が増減、網のコアは CLOSING -> FREE の前に 0 を待つ)。閉じた後も、留めた要求が
     * リングを読み終えるまで枠を使い回させない */
    volatile uint32_t holds;
    volatile uint32_t tx_w __attribute__((aligned(64)));   /* ファイル側が進める */
} __attribute__((aligned(64)));

typedef struct {
    int          in_use;
    int          tl;                     /* tcp_listen の番号 */
    tcpq_conn_t *armed;
    uint64_t     t_check;                /* 最後に確立を確かめた時刻(TCPQ_ACCEPT_US に 1 回)*/
} tcpq_listener_t;

/* 確立を確かめる間隔。tcp_accept_ready_poll() は NIC のポーリング・受け渡し・全体のロック(網のコアと取り合う)を
 * 毎回行うので、ファイル側のコアの毎 step で呼ぶと重い(perf でコア 0 の約 7 %、段階 10)。受け付けが 50 us 遅れても困らない */
#define TCPQ_ACCEPT_US 50u

typedef struct {
    uint64_t steps, over50, max_us, rx_bytes, tx_bytes, tx_wait, accepted, closed;
} __attribute__((aligned(64))) tcpq_core_stat_t;

static tcpq_conn_t     s_q[TCPQ_CONNS];
static uint8_t         s_rx[TCPQ_BIG_N][TCPQ_RING_RX] __attribute__((aligned(64)));
static uint8_t         s_tx[TCPQ_BIG_N][TCPQ_RING] __attribute__((aligned(64)));
static uint8_t         s_rx_s[TCPQ_CONNS - TCPQ_BIG_N][TCPQ_RING_S] __attribute__((aligned(64)));
static uint8_t         s_tx_s[TCPQ_CONNS - TCPQ_BIG_N][TCPQ_RING_S] __attribute__((aligned(64)));
typedef struct { volatile uint64_t w[TCPQ_W]; } __attribute__((aligned(64))) tcpq_bits_t;
static tcpq_bits_t     s_own[SMP_MAX_CORES];      /* ファイル側が立て(LIVE にするとき)、網のコアが消す(FREE にするとき)*/
static tcpq_bits_t     s_kick[SMP_MAX_CORES];     /* ファイル側が立て、網のコアが取る */
static tcpq_bits_t     s_pend[SMP_MAX_CORES];     /* 網のコアだけ */
static tcpq_bits_t     s_free;                    /* 網のコアが立て、ファイル側が取る(1 = FREE)*/
static uint32_t        s_sweep[SMP_MAX_CORES];    /* s_own を順に見る位置 */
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

static void q_init_all(void)
{
    if (s_inited) return;
    for (unsigned i = 0; i < TCPQ_CONNS; i++) {
        tcpq_conn_t *q = &s_q[i];
        if (i < TCPQ_BIG_N) { q->rxb = s_rx[i]; q->txb = s_tx[i]; q->size = TCPQ_RING; q->rsize = TCPQ_RING_RX; }
        else { q->rxb = s_rx_s[i - TCPQ_BIG_N]; q->txb = s_tx_s[i - TCPQ_BIG_N]; q->size = q->rsize = TCPQ_RING_S; }
        s_free.w[i >> 6] |= 1ull << (i & 63u);
    }
    s_inited = 1;
}

/* ---------------------------------------------------------------- */
/* 網のコアの側                                                      */
/* ---------------------------------------------------------------- */

/* 送信のリング -> TCP(段階 10): リングを指したまま送り(写さない)、相手が ACK した所まで tx_r を進めて空ける。
 * 再送も TCP がリングから読むので、ACK されるまで書き換えさせない。 */
static void q_tx(tcpq_conn_t *q, tcpq_core_stat_t *cs, uint64_t t0)
{
    uint32_t acked = tcp_snd_una(&q->tcp) - q->tx_base;
    if ((int32_t)(acked - q->tx_s) > 0) acked = q->tx_s;   /* FIN の分(閉じた後)は数えない */
    if (acked != q->tx_r) st_rel(&q->tx_r, acked);
    for (;;) {
        const uint32_t w = ld_acq(&q->tx_w);
        const uint32_t avail = w - q->tx_s;
        if (avail == 0u) return;
        if (get_us_from(t0) >= TCPQ_STEP_US) return;
        const uint32_t off = q->tx_s & (q->size - 1u);
        const uint32_t run = avail < q->size - off ? avail : q->size - off;
        const int n = tcp_send_ref_nowait(&q->tcp, &q->txb[off], run);
        if (n < 0) { st_rel(&q->dead, 1u); q_notify(q); return; }
        if (n == 0) { cs->tx_wait++; return; }
        q->tx_s += (uint32_t)n;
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
            if (ld_acq(&q->holds) != 0u) return 1;   /* 留めた要求がまだリングを読む: 次の step でまた見る(区切り I)*/
            const unsigned i = q_idx(q);
            bit_clr(&s_own[core], i);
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
    /* 1. 頼まれた接続と見残しの接続 */
    for (unsigned wi = 0; wi < TCPQ_W && !over; wi++) {
        uint64_t m = pend->w[wi];
        if (__atomic_load_n(&kick->w[wi], __ATOMIC_RELAXED) != 0u) m |= __atomic_exchange_n(&kick->w[wi], 0u, __ATOMIC_ACQUIRE);
        uint64_t keep = 0;
        while (m != 0u) {
            const unsigned b = (unsigned)__builtin_ctzll(m);
            m &= m - 1u;
            if (q_visit(&s_q[wi * 64u + b], core, cs, t0)) keep |= 1ull << b;
            if (get_us_from(t0) >= TCPQ_STEP_US) { keep |= m; over = 1; break; }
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

void tcpq_init(void)
{
    q_init_all();
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
        if (s_job[c] != NULL) continue;
        static const char *const names[] = { "tcpq-0", "tcpq-1", "tcpq-2", "tcpq-3", "tcpq-4",
                                             "tcpq-5", "tcpq-6", "tcpq-7", "tcpq-8" };
        _Static_assert(sizeof(names) / sizeof(names[0]) >= SMP_MAX_CORES, "名前を足すこと");
        s_job[c] = job_spawn(tcpq_step, (void *)(uintptr_t)c, names[c]);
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

static void q_go_live(tcpq_conn_t *q)
{
    q->core = q->tcp.owner_core < SMP_MAX_CORES ? q->tcp.owner_core : 0u;
    q->local = q->tcp.local_ip;
    q->remote = q->tcp.remote_ip;
    q->lport = q->tcp.local_port;
    q->rport = q->tcp.remote_port;
    q->rx_w = q->rx_r = q->tx_w = q->tx_r = 0;
    q->rx_rd = 0;
    q->eof = q->dead = 0;
    q->close_req = q->sync_close = 0;
    q->close_t0 = 0;
    q->bound = 0;
    q->tx_s = q->tx_base = q->rx_seen = 0;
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
            q_go_live(q);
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
    return tcpq_accept_n(l, NULL, 0u);
}

tcpq_conn_t *tcpq_accept_n(int l, volatile uint64_t *nw, uint64_t nb)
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
        tcp_accept_begin(L->tl, &q->tcp);
        L->armed = q;
    }
    if (L->t_check != 0u && get_us_from(L->t_check) < TCPQ_ACCEPT_US) return NULL;
    L->t_check = timer_now();
    if (!tcp_accept_ready_poll(L->tl)) return NULL;
    tcpq_conn_t *q = L->armed;
    L->armed = NULL;
    q->nw = nw;
    q->nb = nb;
    q_go_live(q);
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
void tcpq_hold(tcpq_conn_t *q) { __atomic_add_fetch(&q->holds, 1u, __ATOMIC_RELAXED); }
void tcpq_unhold(tcpq_conn_t *q) { __atomic_sub_fetch(&q->holds, 1u, __ATOMIC_RELEASE); }

int tcpq_rx_pending(const tcpq_conn_t *q)
{
    return ld_acq(&q->rx_w) != q->rx_rd || ld_acq(&q->eof) != 0u || ld_acq(&q->dead) != 0u;
}

int tcpq_dead(const tcpq_conn_t *q)
{
    return ld_acq(&q->dead) != 0u;
}

uint32_t tcpq_send_room(const tcpq_conn_t *q)
{
    return q->size - (q->tx_w - ld_acq(&q->tx_r));
}

int tcpq_send(tcpq_conn_t *q, const void *p, uint32_t len)
{
    if (len > tcpq_send_room(q)) return -1;
    const uint32_t w = q->tx_w;
    const uint32_t off = w & (q->size - 1u);
    const uint32_t l1 = len < q->size - off ? len : q->size - off;
    __builtin_memcpy(&q->txb[off], p, l1);
    if (len > l1) __builtin_memcpy(&q->txb[0], (const uint8_t *)p + l1, len - l1);
    st_rel(&q->tx_w, w + len);
    q_kick(q);
    return 0;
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
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) n += ld_acq(&s_core_n[c]);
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
    uart_printf("tcpq: 接続の枠 %u(生きている %u / 閉じている途中 %u / 受け皿 %u)、リング 受信 %u KiB / 送信 %u KiB x %u 本・%u KiB x %u 本、"
                "受け皿の枠が無かった %u 回、閉じ終えたのに表に残っていた接続 %u 回\n",
                TCPQ_CONNS, live, closing, armed, TCPQ_RING_RX / 1024u, TCPQ_RING / 1024u, TCPQ_BIG_N, TCPQ_RING_S / 1024u,
                TCPQ_CONNS - TCPQ_BIG_N, s_arm_wait, g_tcp_stale_reg + s_arm_stale);
    uart_printf("tcpq: 枠の番地 %p から %u バイトずつ(TCP の記録の conn と比べる)\n", (void *)&s_q[0], (unsigned)sizeof(s_q[0]));
    /* 区切り F: コアごとの数(s_core_n)と、実際にそのコアが持つ LIVE / CLOSING の枠の数を比べる(食い違えば止まりの元)*/
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
        unsigned real = 0;
        for (unsigned i = 0; i < TCPQ_CONNS; i++) {
            const uint32_t st = ld_acq(&s_q[i].st);
            real += (st == TQ_LIVE || st == TQ_CLOSING) && s_q[i].core == c;
        }
        if (real != s_core_n[c]) uart_printf("[!] tcpq: core%u の数 %u が実際の枠の数 %u と違う\n", c, s_core_n[c], real);
    }
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
        const tcpq_core_stat_t *cs = &s_cst[c];
        if (cs->steps == 0u && cs->accepted == 0u) continue;
        uart_printf("  core%u: いま %u 本、受けた %llu 本 / 閉じた %llu 本、受信 %llu B / 送信 %llu B、送信の待ち %llu、"
                    "step %llu 回 最大 %llu us 50 us 超 %llu\n",
                    c, s_core_n[c], (unsigned long long)cs->accepted, (unsigned long long)cs->closed,
                    (unsigned long long)cs->rx_bytes, (unsigned long long)cs->tx_bytes, (unsigned long long)cs->tx_wait,
                    (unsigned long long)cs->steps, (unsigned long long)cs->max_us, (unsigned long long)cs->over50);
    }
}

void tcpq_stat_clear(void)
{
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
        s_cst[c].steps = s_cst[c].over50 = s_cst[c].max_us = 0;
        s_cst[c].rx_bytes = s_cst[c].tx_bytes = s_cst[c].tx_wait = 0;
        s_cst[c].accepted = s_cst[c].closed = 0;
    }
    s_arm_wait = 0;
}
