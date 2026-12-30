/*=================================================================
 * ONC RPC のトランスポート(サーバ)。説明は rpc_svc.h。
 *
 * 段階 3: 呼び出しごとに「枠」(svc_slot_t: 要求・応答・作業の場所と rpc_call_t)を全体の表から取り、
 * 手続きが後で答えられる(FS の非同期の完了を待つ)ようにした。1 本の接続の上で複数の呼び出しが同時に進み、
 * 応答は**終わった順**に送る(RPC は xid で対応を取るので順は問わない。Linux の sunrpc も同じ)。
 *   枠の一生: FREE -> RECV(記録を組み立てる)-> PROC(手続きの中)-> READY(送る順番待ち)-> FREE
 *   接続が閉じたとき PROC の枠は持ち主を外して(orphan)、手続きの完了で捨てる。
 * ===============================================================*/
#include "rpc_svc.h"
#include "vfs_stable.h"
#include "rpc.h"
#include "rpc_rm.h"
#include "osal.h"
#include "klib.h"
#include "tcpq.h"
#include "tcp.h"   /* 表示する数(g_tcp_close_*)だけ */
#include "udp.h"
#include "netif.h"
#include "rpc_clnt.h"
#include "vfs_stable.h"
#include "tls13.h"

/* TCP の接続は tcpq(網のコアとの間の受信 / 送信のリング、SMP)を通す。閉じるのは網のコアなので、
 * 閉じた接続の枠はすぐ使い回せる(閉じかけの TCP の状態は tcpq の側が持つ)。 */
enum { SC_FREE = 0, SC_ACTIVE = 2 };
enum { SL_FREE = 0, SL_RECV = 1, SL_PROC = 2, SL_READY = 3, SL_ACK = 4, SL_WORK = 5 };   /* WORK = RPCSEC_GSS の区切る仕事の並び(段階 14.3)*/   /* ACK = 写さずに送った応答の ACK を待つ(段階 10)*/

struct svc_conn;

typedef struct svc_slot {
    rpc_call_t       call;
    int              st;
    struct svc_conn *conn;       /* NULL = 持ち主の接続が閉じた(手続きの完了で捨てる)*/
    uint32_t         reply_len;  /* レコードマーク 4 バイトを含む */
    uint8_t          starttls;   /* STARTTLS の応答: 送り終えたら、この接続の送信を TLS にする(段階 8)*/
    struct svc_slot *qnext;
    struct svc_slot *wnext;      /* 仕事の並び(SL_WORK)*/
    /* 要求の場所(区切り I、写しを 1 回に): ふつうは req。大きい記録を受信のリングに留めたときはリングの中を指し、
     * hq = その接続(要求を使い終えたら hold_done() で留めを外す)、hidx = 接続の留めの並びの番号 */
    uint8_t         *rq;
    tcpq_conn_t     *hq;
    uint32_t         hidx;
    const uint8_t   *rq2;        /* 区切り O: 記録がリングの端で折り返した。[0, rsplit) が rq、残りが rq2(リングの先頭)*/
    uint32_t         rsplit;
    uint64_t         t_ready;    /* 記録が揃った時刻(応答ができるまでの時間を数える。区切り J の調べ)*/
    /* 大きい記録と応答(段階 10): 枠の置き場に入らないものだけ共有の置き場から借りる。rp = 応答(レコードマークの 4 バイトから。
     * ふつうは rep)、big_req = 借りた要求の置き場(rq がそこを指す)、big_rep = 借りた応答の置き場(rp がそこを指す)*/
    uint8_t         *rp;
    uint8_t         *big_req, *big_rep;
    uint32_t         big_req_len, big_rep_len;
    /* 写さずに送った応答(段階 10、SL_ACK): aq = その tcpq の接続、aticket = tcpq_send_ref の番号 */
    tcpq_conn_t     *aq;
    uint32_t         aticket;
    /* TLS の応答を参照で送る(区切り N): tx_buf = 暗号化したレコードを並べる置き場(要求の置き場 req か、入らなければ借りた
     * big_tx)、tx_out = 書いた長さ、tx_sent = 参照で渡した長さ、anref = 渡した参照の数(ACK の後に tcpq_unhold する数)*/
    uint8_t         *tx_buf, *big_tx;
    uint32_t         tx_out, tx_sent, anref, big_tx_len;
    uint8_t          req[RPC_SVC_SLOT_REQ];
    uint8_t          rep[4u + RPC_SVC_REPLY_MAX];
    uint8_t          scratch[RPC_SVC_SCRATCH];
} __attribute__((aligned(64))) svc_slot_t;

typedef struct svc_tcp svc_tcp_t;

/* RPC-with-TLS(段階 8、RFC 9289)の接続ごとの状態。TLS の上では RPC の記録(レコードマーク込み)を TLS の
 * application_data として運ぶ。受信: 暗号文(ct)→ tls13_input → 平文(plain)→ rpc_rm。
 * 送信: 握手 / alert(hs)を先に、応答は 16 KiB までずつ 1 レコードに暗号化(rec)して MSS ずつ送る */
typedef struct {
    tls13_t  t;
    uint8_t  ct[RPC_SVC_RX];
    uint8_t  plain[RPC_SVC_RX + TLS13_REC_MAX];   /* 前の呼び出しで途中まで来たレコードの分も入る */
    uint8_t  hs[8192];
    uint32_t hs_len, hs_off;
    uint8_t  rec[TLS13_REC_MAX];
    uint32_t rec_len, rec_off;
} svc_tls_t;

typedef struct svc_conn {
    tcpq_conn_t *q;           /* 網のコアとの受け渡し(ACTIVE の間だけ)*/
    int         st;
    svc_tcp_t  *srv;
    rpc_rm_t    rm;
    svc_slot_t *rx_slot;      /* 組み立て中の記録の枠 */
    uint32_t    rx_len, rx_off;
    svc_slot_t *txq_head, *txq_tail;
    svc_slot_t *wq_head, *wq_tail;   /* RPCSEC_GSS の区切る仕事を待つ枠(段階 14.3)*/
    uint32_t    tx_off;       /* 先頭の応答の送った量 */
    uint32_t    nslots;       /* この接続が持っている枠 */
    uint32_t    records, replies;
    uint32_t    gen;          /* accept ごとに 1 進める(接続の ID に入れて、使い回しを見分ける)*/
    /* TLS(段階 8)。tls_rx: STARTTLS を答えた後の受信は TLS(rx_len / rx_off は平文の位置)。
     * tls_tx: STARTTLS の応答を送り終えた後の送信は TLS。tls_end: 失敗 / close_notify。送るものを送ったら閉じる */
    uint8_t     tls_rx, tls_tx, tls_end, tls_open;
    svc_tls_t  *x;
    /* 平文の受信は tcpq のリングを指す(写さない。段階 10 の区切り I)。rx_off が rx_len に届いたら tcpq_consume() で返す。
     * TLS の受信(tls_rx)は今までどおり暗号文を x->ct へ写して復号し、rx_off / rx_len は x->plain の位置 */
    const uint8_t *rx;
    /* 留めている記録の並び(区切り I)。古い順の輪(hold_h から hold_n 個)。start = 記録の先頭(レコードマーク)のリングの位置、
     * done = 要求を使い終えた。リングを返すのは「いちばん古い留めの先頭」か「読んだ位置」の手前まで */
    struct { uint32_t start; uint32_t done; } hold[RPC_SVC_SLOTS_PER_CONN];
    uint32_t    hold_h, hold_n;
} __attribute__((aligned(64))) svc_conn_t;

struct svc_tcp {
    int         in_use;
    uint16_t    port;
    int         listener;
    job_t      *job;
    /* 統計 */
    uint32_t accepted, closed_fin, closed_rst, closed_too_big, closed_frags, closed_err, closed_gss;
    uint32_t tx_wait, steps, steps_over50;
    uint32_t slot_wait, conn_slot_wait, orphaned;
    /* 仕事をしなかった step(accept の確認だけ)も含めた数。**50 us の判定はこちらを見る** */
    uint64_t all_steps, all_over50, all_max_us;
    uint64_t step_max_us;
    /* step の中の部分ごとの最大(どこで延びたかを見る)*/
    uint64_t max_accept_us, max_recv_us, max_proc_us, max_send_us, max_close_us, max_work_us, work_calls;
    uint32_t close_begun, close_done;
    uint32_t tls_nomem;
    /* 1,024 本(段階 10): 印の立った接続だけを回る(smb_svc.c と同じ形)。rd = 網のコアが立てる(読める)、
     * act = ここで立てる(送る応答・読み残し・TLS の仕事)、cfree = 空いた枠 */
    struct { volatile uint64_t w[(RPC_SVC_CONNS + 63u) / 64u]; } __attribute__((aligned(64))) rd;
    uint64_t act[(RPC_SVC_CONNS + 63u) / 64u];
    uint64_t cfree[(RPC_SVC_CONNS + 63u) / 64u];
    uint32_t sweep;
    uint32_t rr;   /* 次の step で見始める接続(時間切れで打ち切った続き。段階 15.2)*/
    svc_conn_t conns[RPC_SVC_CONNS];
};
#define RPC_W ((RPC_SVC_CONNS + 63u) / 64u)
#define RPC_SWEEP 16u

static svc_tcp_t  s_tcp[RPC_SVC_MAX_TCP];
static rpc_svc_reply_fn s_reply_fn;
static uint32_t s_cb_sent, s_cb_replies, s_cb_fail;
static uint32_t s_conn_gen;
static svc_slot_t s_slots[RPC_SVC_SLOTS];
static uint32_t   s_slots_used, s_slots_max;
static uint64_t   s_lat_sum_us, s_lat_n, s_lat_max_us;   /* 記録が揃ってから応答ができるまで */
static uint32_t   s_max_record = RPC_SVC_MAX_RECORD;
/* 受信のリングに留める記録の最小の長さ(区切り I。0 = 留めない = 前の形で写す。`rpc hold <バイト>`)。小さい記録は写す方が安い */
static uint32_t   s_hold_min = 8192u;
static uint64_t   s_held, s_hold_wait, s_held_wrap;
/* 端で折り返す記録も留めるか(区切り O。0 = 前の形で置き場へ写す。`rpc holdwrap 0|1`)*/
static uint32_t   s_hold_wrap = 1u;
void rpc_svc_set_hold_wrap(uint32_t on) { s_hold_wrap = on; }
uint32_t rpc_svc_hold_wrap(void) { return s_hold_wrap; }
/* TLS の受信の暗号文を、受信のリングを指したまま tls13_input に渡すか(段階 10。0 = 前の形で x->ct へ写してから渡す。
 * `rpc tlspeek 0|1`)。tls13_input は入力を指したまま残さない(切れたレコードは自分の rbuf へ写す)ので、渡した分は
 * すぐリングへ返してよい。レコードが丸ごと続いていればその 1 レコードだけを渡し、近道でリングから平文へ直に復号する */
static uint32_t   s_tls_peek = 1u;
static uint64_t   s_tls_peek_whole, s_tls_peek_part, s_tls_peek_wait;
void rpc_svc_set_tls_peek(uint32_t on) { s_tls_peek = on; }
uint32_t rpc_svc_tls_peek(void) { return s_tls_peek; }
/* 大きい記録と応答の共有の置き場(段階 10)*/
static uint8_t  s_big_mem[RPC_SVC_BIG_POOL] __attribute__((aligned(4096)));
static uint64_t s_big_map[(RPC_SVC_BIG_POOL >> RPC_SVC_BIG_SHIFT) / 64u + 1u];
static kbig_t   s_big;
static int      s_big_init;
static uint64_t s_big_rx, s_big_rx_wait, s_big_rep_n, s_big_rep_fail;
/* 1 = 閉じるときに網のコアで tcp_close()(その場で待つ、vfio_nvme の元の形)を使う。**恒久の陰性対照**(`rpc syncclose on`)。
 * 既定 0 = tcp_close_begin()(待たない)。 */
static int        s_sync_close;

/* TLS(段階 8)*/
static svc_tls_t s_tlsx[RPC_SVC_TLS_N];
static uint8_t   s_tlsx_used[RPC_SVC_TLS_N];
static const tls13_cert_t *s_tls_cert;
static void (*s_tls_keylog)(void *arg, const char *line);
static void *s_tls_keylog_arg;
static uint32_t s_tls_starts, s_tls_open, s_tls_fail, s_tls_close_notify;
static uint64_t s_tls_work_max_us, s_tls_feed_max_us, s_tls_work_calls;

void rpc_svc_tls_set(const void *cert, void (*keylog)(void *arg, const char *line), void *keylog_arg)
{
    s_tls_cert = (const tls13_cert_t *)cert;
    s_tls_keylog = keylog;
    s_tls_keylog_arg = keylog_arg;
}

void rpc_svc_tls_show(void)
{
    osal_log(OSAL_LOG_INFO, "rpc: TLS %s: STARTTLS %u、握手が済んだ %u、失敗 %u、close_notify %u、"
             "握手の計算(tls13_work)%llu 回 最大 %llu us、受信の復号(tls13_input)最大 %llu us、"
             "リングを指したまま復号(%s): 丸ごとのレコード %llu・切れた分 %llu・残りを待った %llu\n",
             s_tls_cert ? "あり" : "なし", s_tls_starts, s_tls_open, s_tls_fail, s_tls_close_notify,
             (unsigned long long)s_tls_work_calls, (unsigned long long)s_tls_work_max_us, (unsigned long long)s_tls_feed_max_us,
             s_tls_peek ? "on" : "off", (unsigned long long)s_tls_peek_whole, (unsigned long long)s_tls_peek_part, (unsigned long long)s_tls_peek_wait);
}

void rpc_svc_set_sync_close(int on) { s_sync_close = on ? 1 : 0; }
int rpc_svc_big_limit(uint32_t mib) { return s_big_init ? kbig_limit(&s_big, mib << (20u - RPC_SVC_BIG_SHIFT)) : -1; }
void rpc_svc_set_hold_min(uint32_t bytes) { s_hold_min = bytes; }
/* 写さずに(送信のリングを通さずに)参照で送る応答の最小の長さ(段階 10。0 = いつも写す = 前の形。`rpc ref <バイト>`)。
 * 枠は相手が ACK するまで使い回さない。小さい応答は写して枠をすぐ返す方が安い */
static uint32_t   s_ref_min = 16384u;
static uint32_t   s_ack_n;   /* SL_ACK の枠の数 */
static uint64_t   s_ref_sent, s_ref_bytes, s_ref_full;
static uint64_t   s_tls_ref, s_tls_ref_bytes, s_tls_ref_nobuf;   /* TLS の応答を参照で送った数・長さ、置き場が借りられず写した数(区切り N)*/
void rpc_svc_set_ref_min(uint32_t bytes) { s_ref_min = bytes; }
uint32_t rpc_svc_ref_min(void) { return s_ref_min; }
uint32_t rpc_svc_hold_min(void) { return s_hold_min; }
int  rpc_svc_sync_close(void) { return s_sync_close; }

void rpc_svc_set_max_record(uint32_t bytes)
{
    s_max_record = (bytes == 0 || bytes > RPC_SVC_MAX_RECORD) ? RPC_SVC_MAX_RECORD : bytes;
}

/* ---- 枠 ---- */
static svc_slot_t *slot_get(svc_conn_t *c)
{
    for (unsigned i = 0; i < RPC_SVC_SLOTS; i++) {
        svc_slot_t *s = &s_slots[i];
        if (s->st != SL_FREE) continue;
        s->st = SL_RECV;
        s->conn = c;
        s->qnext = NULL;
        s->reply_len = 0;
        s->starttls = 0;
        s->rq = s->req;
        s->hq = NULL;
        s->rq2 = NULL;
        s->rp = s->rep;
        s->big_req = s->big_rep = NULL;
        s->tx_buf = s->big_tx = NULL;
        s->tx_out = s->tx_sent = s->anref = 0;
        s->call.grow = NULL;
        c->nslots++;
        if (++s_slots_used > s_slots_max) s_slots_max = s_slots_used;
        return s;
    }
    return NULL;
}

/* リングを返す: いちばん古い留めの先頭か、読んだ位置の手前まで(区切り I)*/
static void hold_release(svc_conn_t *c)
{
    const uint32_t pos = c->hold_n ? c->hold[c->hold_h].start : tcpq_rd_pos(c->q);
    tcpq_release_to(c->q, pos);
}

/* 要求を使い終えた: 留めを外し、古い方から使い終えた分のリングを返す。接続が閉じた後(持ち主の無い枠)は数を減らすだけ。
 * slot_reply / slot_put の頭で必ず呼ぶ(2 回目は何もしない)*/
static void hold_done(svc_slot_t *sl)
{
    tcpq_conn_t *q = sl->hq;
    if (q == NULL) return;
    sl->hq = NULL;
    sl->rq = sl->req;
    sl->rq2 = NULL;
    svc_conn_t *c = sl->conn;
    if (c != NULL && c->st == SC_ACTIVE && c->q == q) {
        c->hold[sl->hidx].done = 1;
        while (c->hold_n && c->hold[c->hold_h].done) {
            c->hold_h = (c->hold_h + 1u) % RPC_SVC_SLOTS_PER_CONN;
            c->hold_n--;
        }
        hold_release(c);
    }
    tcpq_unhold(q);   /* この後 q に触らない */
}

static void big_req_done(svc_slot_t *s)
{
    if (s->big_req == NULL) return;
    kbig_free(&s_big, s->big_req, s->big_req_len);
    s->big_req = NULL;
    s->rq = s->req;
}

static void slot_put(svc_slot_t *s)
{
    rpc_call_release(&s->call);
    hold_done(s);
    big_req_done(s);
    if (s->big_rep) { kbig_free(&s_big, s->big_rep, s->big_rep_len); s->big_rep = NULL; }
    if (s->big_tx) { kbig_free(&s_big, s->big_tx, s->big_tx_len); s->big_tx = NULL; }
    s->tx_buf = NULL;
    s->rp = s->rep;
    kbig_forget(&s_big, s);
    if (s->conn) s->conn->nslots--;
    s->conn = NULL;
    s->st = SL_FREE;
    s_slots_used--;
}

/* 応答ができた(n = 応答の長さ、0 = 答えない)。手続きの完了(FS のジョブの中)からも呼ばれる: TCP には触らず並べるだけ */
static void slot_reply(svc_slot_t *s, uint32_t n)
{
    hold_done(s);   /* 応答ができた = 要求(リングの中かもしれない)はもう読まない */
    big_req_done(s);
    svc_conn_t *c = s->conn;
    if (c == NULL || n == 0 || c->st != SC_ACTIVE) { slot_put(s); return; }
    if (s->t_ready) {
        const uint64_t u = get_us_from(s->t_ready);
        s_lat_sum_us += u; s_lat_n++;
        if (u > s_lat_max_us) s_lat_max_us = u;
        s->t_ready = 0;
    }
    vfs_stable_fence();   /* 安定記憶の写しを、客に応答が届く前に確定する(段階 6、D26 のダミーリード)*/
    kst_be32(s->rp, RPC_RM_LAST | n);
    s->reply_len = n + 4u;
    s->st = SL_READY;
    s->qnext = NULL;
    if (c->txq_tail) c->txq_tail->qnext = s; else c->txq_head = s;
    c->txq_tail = s;
    c->replies++;
    {
        svc_tcp_t *sv = c->srv;
        const uint32_t ci = (uint32_t)(c - sv->conns);
        sv->act[ci >> 6] |= 1ull << (ci & 63u);
    }
}

static void slot_on_done(rpc_call_t *call, uint32_t n) { slot_reply((svc_slot_t *)call->owner, n); }

/* RPCSEC_GSS の区切る仕事を並べる(段階 14.3)。手続きの完了(FS のジョブの中)からも呼ばれる: 並べて印を立てるだけ。
 * 接続がもう無ければ答えずに枠を返す */
static void slot_queue_work(rpc_call_t *call)
{
    svc_slot_t *sl = (svc_slot_t *)call->owner;
    svc_conn_t *c = sl->conn;
    if (c == NULL || c->st != SC_ACTIVE) { slot_reply(sl, 0); return; }
    sl->st = SL_WORK;
    sl->wnext = NULL;
    if (c->wq_tail) c->wq_tail->wnext = sl; else c->wq_head = sl;
    c->wq_tail = sl;
    svc_tcp_t *sv = c->srv;
    const uint32_t ci = (uint32_t)(c - sv->conns);
    sv->act[ci >> 6] |= 1ull << (ci & 63u);
}

/* 応答の置き場を広げる(rpc_call_grow。段階 10、大きい READ)。空きが無ければ -1(手続きは短く答える)*/
static int slot_grow(rpc_call_t *call, uint32_t need)
{
    svc_slot_t *s = (svc_slot_t *)call->owner;
    if (need > RPC_SVC_IO_MAX + 4096u) need = RPC_SVC_IO_MAX + 4096u;
    if (need <= call->enc.cap) return 0;
    uint8_t *p = kbig_alloc(&s_big, 4u + need, NULL);
    if (p == NULL) { s_big_rep_fail++; return -1; }
    kmemcpy(p + 4, call->enc.p, call->enc.len);
    if (s->big_rep) kbig_free(&s_big, s->big_rep, s->big_rep_len);
    s->big_rep = p;
    s->big_rep_len = 4u + need;
    s->rp = p;
    call->enc.p = p + 4;
    call->enc.cap = need;
    call->out = p + 4;
    call->cap = need;
    s_big_rep_n++;
    return 0;
}

/* ---- TCP ---- */
/* 段階 13.4: 接続を安定記憶に記録する(相方が IP を引き取ったときの tickle ACK 用。IPv4 だけ)*/
static void conn_rec(uint32_t slot, const tcpq_conn_t *q)
{
    netaddr_t l, r;
    uint16_t lp = 0, rp = 0;
    tcpq_addr(q, &l, &lp, &r, &rp);
    if (l.family != NETADDR_V4 || r.family != NETADDR_V4) return;
    vfs_conn_set(slot, ((uint32_t)l.a[0] << 24) | ((uint32_t)l.a[1] << 16) | ((uint32_t)l.a[2] << 8) | l.a[3], lp,
                 ((uint32_t)r.a[0] << 24) | ((uint32_t)r.a[1] << 16) | ((uint32_t)r.a[2] << 8) | r.a[3], rp);
}
static uint32_t conn_slot(const svc_tcp_t *s, const svc_conn_t *c) { return (uint32_t)(s - s_tcp) * RPC_SVC_CONNS + (uint32_t)(c - s->conns); }

/* 閉じる(網のコアに頼むだけで待たない。s_sync_close は網のコアで tcp_close() を使わせる陰性対照)。 */
static void conn_close(svc_tcp_t *s, svc_conn_t *c, uint32_t *why)
{
    (*why)++;
    vfs_conn_clear(conn_slot(s, c));
    const uint64_t t = timer_now();
    tcpq_close(c->q, s_sync_close);
    c->q = NULL;
    const uint64_t u = get_us_from(t);
    if (u > s->max_close_us) s->max_close_us = u;
    s->close_begun++;
    s->close_done++;
    c->st = SC_FREE;
    /* 区切る仕事を待つ枠は返す(手続きの外にいる)*/
    while (c->wq_head) {
        svc_slot_t *w = c->wq_head;
        c->wq_head = w->wnext;
        slot_put(w);
    }
    c->wq_tail = NULL;
    /* 枠を返す。手続きの中の枠は持ち主を外す(完了で捨てる)*/
    for (unsigned i = 0; i < RPC_SVC_SLOTS; i++) {
        svc_slot_t *sl = &s_slots[i];
        if (sl->st == SL_FREE || sl->conn != c) continue;
        if (sl->st != SL_PROC && sl->st != SL_ACK && sl->anref != 0u) { sl->st = SL_ACK; s_ack_n++; }   /* TLS の応答を途中まで参照で渡した */
        if (sl->st == SL_PROC || sl->st == SL_ACK) { sl->conn = NULL; c->nslots--; if (sl->st == SL_PROC) s->orphaned++; }
        else slot_put(sl);   /* SL_ACK は TCP が読み終えるまで残す(ack_poll で返す)*/
    }
    c->rx_slot = NULL;
    c->hold_h = c->hold_n = 0;   /* 留めている持ち主の無い枠は、完了で数(tcpq の holds)だけを減らす */
    c->txq_head = c->txq_tail = NULL;
    c->tx_off = 0;
    if (c->x) {
        if (c->tls_rx && !c->tls_open) s_tls_fail++;
        kmemset(&c->x->t, 0, sizeof(c->x->t));   /* 鍵を残さない */
        s_tlsx_used[c->x - s_tlsx] = 0;
        c->x = NULL;
    }
    {
        const uint32_t ci = (uint32_t)(c - s->conns);
        s->cfree[ci >> 6] |= 1ull << (ci & 63u);
    }
    c->tls_rx = c->tls_tx = c->tls_end = c->tls_open = 0;
}

/* ---- TLS(段階 8)---- */
/* TLS の置き場を借りる(無ければ NULL)。返すのは conn_close */
static svc_tls_t *tls_get(void)
{
    for (unsigned i = 0; i < RPC_SVC_TLS_N; i++) if (!s_tlsx_used[i]) { s_tlsx_used[i] = 1; return &s_tlsx[i]; }
    return NULL;
}

/* 暗号文を食わせ、平文を plain へ(rx_len / rx_off を平文の位置にする)。握手 / alert は hs に溜まる。
 * 戻り値: 平文のバイト数(0 = まだ無い)。失敗 / close_notify なら tls_end を立てる */
static uint32_t tls_feed(svc_conn_t *c, const uint8_t *ct, uint32_t n)
{
    svc_tls_t *x = c->x;
    size_t outlen = x->hs_len, applen = 0;
    const uint64_t tf = timer_now();
    const int rc = tls13_input(&x->t, ct, n, x->hs, sizeof(x->hs), &outlen, x->plain, sizeof(x->plain), &applen);
    const uint64_t uf = get_us_from(tf);
    if (uf > s_tls_feed_max_us) s_tls_feed_max_us = uf;
    x->hs_len = (uint32_t)outlen;
    if (!c->tls_open && x->t.state == TLS13_ST_OPEN) { c->tls_open = 1; s_tls_open++; }
    if (rc < 0 || x->t.state == TLS13_ST_FAILED) {
        if (!c->tls_end) {
            osal_log(OSAL_LOG_WARN, "rpc: TLS が失敗した(%s、送った alert %u / 受けた alert %u)。接続を閉じる\n",
                     x->t.why ? x->t.why : "?", x->t.alert_sent, x->t.alert_recv);
        }
        c->tls_end = 1;
    } else if (x->t.state == TLS13_ST_CLOSED) {
        if (!c->tls_end) s_tls_close_notify++;
        c->tls_end = 1;
    }
    c->rx_off = 0;
    c->rx_len = (uint32_t)applen;
    return (uint32_t)applen;
}

/* STARTTLS を答えた: 受信を今から TLS にする(送信は応答を送り終えてから)。受けて残っているバイト列は
 * もう TLS(客は応答を受けてから ClientHello を送るので、ふつうは無い)*/
static void tls_begin(svc_tcp_t *s, svc_conn_t *c)
{
    svc_tls_t *x = tls_get();
    if (x == NULL) {
        /* 置き場が尽きた: STARTTLS の応答は送ったので、平文には戻せない。送り終えたら閉じる */
        s->tls_nomem++;
        c->tls_end = 1;
        return;
    }
    tls13_server_init(&x->t, NULL, 0);
    tls13_server_set_cert(&x->t, s_tls_cert);
    x->t.keylog = s_tls_keylog;
    x->t.keylog_arg = s_tls_keylog_arg;
    x->hs_len = x->hs_off = 0;
    x->rec_len = x->rec_off = 0;
    c->x = x;
    c->tls_rx = 1;
    c->tls_tx = c->tls_end = c->tls_open = 0;
    s_tls_starts++;
    /* STARTTLS の後ろに続けて届いていた分(リングの中)を暗号文の置き場へ写し、リングへ返す */
    const uint32_t left = c->rx_len - c->rx_off;
    if (left) { kmemcpy(x->ct, c->rx + c->rx_off, left); tcpq_skip(c->q, left); }
    hold_release(c);
    c->rx_off = c->rx_len = 0;
    if (left) (void)tls_feed(c, x->ct, left);
}

void rpc_svc_set_reply_handler(rpc_svc_reply_fn fn) { s_reply_fn = fn; }

static svc_conn_t *conn_of(uint64_t id)
{
    const uint32_t si = (uint32_t)(id >> 12) & 0xFu, ci = (uint32_t)id & 0xFFFu, gen = (uint32_t)(id >> 16);
    if (si >= RPC_SVC_MAX_TCP || ci >= RPC_SVC_CONNS || gen == 0) return NULL;
    svc_conn_t *c = &s_tcp[si].conns[ci];
    return (s_tcp[si].in_use && c->st == SC_ACTIVE && c->gen == gen) ? c : NULL;
}

int rpc_svc_conn_alive(uint64_t id) { return conn_of(id) != NULL; }

int rpc_svc_conn_call(uint64_t id, const void *msg, uint32_t len)
{
    svc_conn_t *c = conn_of(id);
    if (c == NULL || len == 0 || len > RPC_SVC_REPLY_MAX) { s_cb_fail++; return -1; }
    svc_slot_t *sl = slot_get(c);
    if (sl == NULL) { s_cb_fail++; return -1; }
    kmemcpy(sl->rep + 4, msg, len);
    slot_reply(sl, len);   /* 応答と同じ並びで送る */
    s_cb_sent++;
    return 0;
}

uint32_t rpc_svc_tcp_drop(uint16_t port)
{
    uint32_t n = 0;
    for (unsigned i = 0; i < RPC_SVC_MAX_TCP; i++) {
        svc_tcp_t *s = &s_tcp[i];
        if (!s->in_use || s->port != port) continue;
        for (unsigned k = 0; k < RPC_SVC_CONNS; k++) {
            if (s->conns[k].st != SC_ACTIVE) continue;
            conn_close(s, &s->conns[k], &s->closed_err);
            n++;
        }
    }
    return n;
}

/* 段階 13.4: 自分のアドレス ip(a.b.c.d を上位から)で受けた接続を全部閉じる(引き取った IP を相方へ返すとき)*/
uint32_t rpc_svc_tcp_drop_ip(uint32_t ip)
{
    uint32_t n = 0;
    for (unsigned i = 0; i < RPC_SVC_MAX_TCP; i++) {
        svc_tcp_t *s = &s_tcp[i];
        if (!s->in_use) continue;
        for (unsigned k = 0; k < RPC_SVC_CONNS; k++) {
            if (s->conns[k].st != SC_ACTIVE || s->conns[k].q == NULL) continue;
            netaddr_t l;
            tcpq_addr(s->conns[k].q, &l, NULL, NULL, NULL);
            if (l.family != NETADDR_V4 || (((uint32_t)l.a[0] << 24) | ((uint32_t)l.a[1] << 16) | ((uint32_t)l.a[2] << 8) | l.a[3]) != ip) continue;
            conn_close(s, &s->conns[k], &s->closed_err);
            n++;
        }
    }
    return n;
}

#define RPC_SVC_TX_CHUNK (32u * 1024u)   /* 段階 10: 大きい応答を続けて送ると 64 KiB ずつでは step が 50 us を超えた */

/* p[*off..len) を送信のリングへ写す(網のコアがリングを指したまま、1 回に 32 KiB まで送る)。0 = 写し切った、1 = まだ(次の step)、-1 = 失敗 */
static int send_bytes(svc_tcp_t *s, svc_conn_t *c, const uint8_t *p, uint32_t len, uint32_t *off, uint64_t t0)
{
    while (*off < len) {
        /* 送る前に時間を見る(1 区切りの送信は約 10 us。送った後に見ると step が 40 us を超えた)*/
        if (get_us_from(t0) >= RPC_SVC_STEP_US - 10u) return 1;
        uint32_t chunk = len - *off;
        const uint32_t room = tcpq_send_room(c->q);
        if (room == 0u) { s->tx_wait++; return 1; }
        if (chunk > room) chunk = room;
        if (chunk > RPC_SVC_TX_CHUNK) chunk = RPC_SVC_TX_CHUNK;   /* 1 回の写しを短く(step の時間の区切り)*/
        if (tcpq_send(c->q, p + *off, chunk) < 0) return -1;
        *off += chunk;
    }
    return 0;
}

/* TLS の応答を参照で送る置き場を決める(区切り N)。レコード 1 つで 5 + 1 + 16 バイト増える。要求の置き場(応答ができたら
 * もう読まない)に入ればそこ、入らなければ共有の置き場から借りる。借りられなければ tx_buf = NULL のまま(前の形で写す)*/
static void tls_ref_begin(svc_slot_t *sl)
{
    const uint32_t nrec = (sl->reply_len + TLS13_PLAIN_MAX - 1u) / TLS13_PLAIN_MAX;
    const uint32_t need = sl->reply_len + nrec * 22u;
    if (need <= sizeof(sl->req)) sl->tx_buf = sl->req;
    else {
        uint8_t *p = kbig_alloc(&s_big, need, NULL);
        if (p == NULL) { s_tls_ref_nobuf++; return; }
        sl->big_tx = p;
        sl->big_tx_len = need;
        sl->tx_buf = p;
    }
    sl->tx_out = sl->tx_sent = 0;
}

/* 時間の許す限り 16 KiB ずつ暗号化して置き場に並べ、並べた分をまとめて 1 つの参照で渡す。
 * 0 = 全部渡した、1 = まだ(次の step)、-1 = 失敗 */
static int tls_ref_flush(svc_conn_t *c, svc_slot_t *sl, uint64_t t0)
{
    svc_tls_t *x = c->x;
    while (c->tx_off < sl->reply_len) {
        if (x->t.state != TLS13_ST_OPEN) return c->tls_end ? -1 : 1;
        if (get_us_from(t0) >= RPC_SVC_STEP_US - 15u) break;   /* 16 KiB の暗号化は約 10 us */
        uint32_t chunk = sl->reply_len - c->tx_off;
        if (chunk > TLS13_PLAIN_MAX) chunk = TLS13_PLAIN_MAX;
        const size_t rl = tls13_seal2(&x->t, sl->rp + c->tx_off, chunk, sl->rp, 0, sl->tx_buf + sl->tx_out);
        if (rl == 0) return -1;
        sl->tx_out += (uint32_t)rl;
        c->tx_off += chunk;
    }
    if (sl->tx_out > sl->tx_sent) {
        uint32_t t;
        if (tcpq_send_ref(c->q, sl->tx_buf + sl->tx_sent, sl->tx_out - sl->tx_sent, &t) != 0) { s_ref_full++; return 1; }
        sl->tx_sent = sl->tx_out;
        sl->aq = c->q;
        sl->aticket = t;
        sl->anref++;
    }
    return c->tx_off >= sl->reply_len ? 0 : 1;
}

/* 並んだ応答を tcpq へ渡す(網のコアが送る)。TLS なら握手 / alert を先に、応答は 16 KiB までずつ暗号化して送る。
 * 0 = 送り切った、1 = まだ(次の step)、-1 = 失敗 */
static int conn_flush(svc_tcp_t *s, svc_conn_t *c, uint64_t t0)
{
    svc_tls_t *x = c->x;
    if (x && x->hs_off < x->hs_len) {
        const int r = send_bytes(s, c, x->hs, x->hs_len, &x->hs_off, t0);
        if (r != 0) return r;
        x->hs_off = x->hs_len = 0;
    }
    while (c->txq_head) {
        svc_slot_t *sl = c->txq_head;
        if (!c->tls_tx && c->tx_off == 0u && s_ref_min != 0u && sl->reply_len >= s_ref_min && !sl->starttls) {
            /* 写さずに参照で送る(段階 10): 枠は ACK まで残す(ack_poll で返す)*/
            uint32_t t;
            if (tcpq_send_ref(c->q, sl->rp, sl->reply_len, &t) != 0) { s_ref_full++; return 1; }
            c->txq_head = sl->qnext;
            if (c->txq_head == NULL) c->txq_tail = NULL;
            sl->st = SL_ACK;
            sl->aq = c->q;
            sl->aticket = t;
            s_ack_n++;
            s_ref_sent++;
            s_ref_bytes += sl->reply_len;
            continue;
        }
        if (!c->tls_tx) {
            const int r = send_bytes(s, c, sl->rp, sl->reply_len, &c->tx_off, t0);
            if (r != 0) return r;
        } else {
            if (sl->tx_buf == NULL && c->tx_off == 0u && x->rec_off >= x->rec_len && s_ref_min != 0u && sl->reply_len >= s_ref_min &&
                !sl->starttls)
                tls_ref_begin(sl);
            if (sl->tx_buf != NULL) {
                /* 暗号化したレコードを置き場に並べ、写さずに参照で送る(区切り N)。枠は ACK まで残す */
                const int r = tls_ref_flush(c, sl, t0);
                if (r != 0) return r;
                c->txq_head = sl->qnext;
                if (c->txq_head == NULL) c->txq_tail = NULL;
                c->tx_off = 0;
                sl->st = SL_ACK;
                s_ack_n++;
                s_tls_ref++;
                s_tls_ref_bytes += sl->tx_out;
                continue;
            }
            for (;;) {
                if (x->rec_off < x->rec_len) {
                    const int r = send_bytes(s, c, x->rec, x->rec_len, &x->rec_off, t0);
                    if (r != 0) return r;
                    x->rec_off = x->rec_len = 0;
                }
                if (c->tx_off >= sl->reply_len) break;
                if (x->t.state != TLS13_ST_OPEN) return c->tls_end ? -1 : 1;   /* 握手の前に応答は出さない */
                /* 16 KiB の暗号化は約 10 us。始める前に時間を見る */
                if (get_us_from(t0) >= RPC_SVC_STEP_US - 15u) return 1;
                uint32_t chunk = sl->reply_len - c->tx_off;
                if (chunk > TLS13_PLAIN_MAX) chunk = TLS13_PLAIN_MAX;
                /* seal2: 平文を出力へ写してから解く tls13_seal と違い、平文から直に暗号化する(区切り N)*/
                const size_t rl = tls13_seal2(&x->t, sl->rp + c->tx_off, chunk, sl->rp, 0, x->rec);
                if (rl == 0) return -1;
                x->rec_len = (uint32_t)rl;
                x->rec_off = 0;
                c->tx_off += chunk;
            }
        }
        c->txq_head = sl->qnext;
        if (c->txq_head == NULL) c->txq_tail = NULL;
        c->tx_off = 0;
        if (sl->starttls && c->tls_rx) c->tls_tx = 1;   /* STARTTLS の応答を送り終えた: 以後の送信は TLS */
        slot_put(sl);
    }
    return 0;
}

/* 平文の受信で見ている区間を読み終えたら、リングへ返す(窓を空ける)*/
static inline void rx_done(svc_conn_t *c)
{
    if (c->tls_rx) return;
    hold_release(c);
    if (c->rx_off >= c->rx_len) c->rx_len = c->rx_off = 0;
}

/* 大きい記録を受信のリングに留める(区切り I、写しを 1 回に)。記録の境目で、1 断片だけの記録がリングの端で折り返さずに
 * 収まるなら、届き切るのを待って、要求の置き場の代わりにリングの中を指す(FS はそこから PI を付けながら 1 回で写す)。
 * 戻り値: > 0 = 留めた(記録の長さ)、0 = 留めない(写す)、-1 = 届き切るのを待つ */
static int try_hold(svc_tcp_t *s, svc_conn_t *c, svc_slot_t *sl)
{
    tcpq_conn_t *q = c->q;
    const uint32_t avail = tcpq_rx_avail(q), contig = tcpq_rx_contig(q);
    if (avail < 4u || contig < 4u) return 0;
    const uint8_t *p = tcpq_rx_ptr(q);
    const uint32_t h = kld_be32(p), len = h & RPC_RM_LEN_MASK;
    if (!(h & RPC_RM_LAST) || len < s_hold_min || len > c->rm.max_record) return 0;
    /* RPCSEC_GSS の記録は留めない(krb5p はその場で解く。段階 14.3)。資格の種類は記録の頭から 28 バイト目 */
    if (contig >= 32u && kld_be32(p + 28) == RPC_AUTH_GSS) return 0;
    /* 端で折り返す記録(区切り O): 頭(記録の印と RPC の頭)が端の前に続いて収まり、リングに入り切るなら 2 片のまま留める */
    const int wrap = len + 4u > contig;
    if (wrap && (!s_hold_wrap || contig < 512u || len + 4u > tcpq_rx_size(q))) return 0;
    if (avail < len + 4u) { s_hold_wait++; return -1; }
    const uint32_t idx = (c->hold_h + c->hold_n) % RPC_SVC_SLOTS_PER_CONN;
    c->hold[idx].start = tcpq_rd_pos(q);
    c->hold[idx].done = 0;
    c->hold_n++;
    tcpq_skip(q, len + 4u);
    tcpq_hold(q);
    sl->rq = (uint8_t *)(uintptr_t)(p + 4);
    sl->hq = q;
    sl->hidx = idx;
    if (wrap) {
        sl->rq2 = tcpq_rx_base(q);
        sl->rsplit = contig - 4u;
        s_held_wrap++;
    }
    c->rx_len = c->rx_off = 0;   /* 見ていた区間は読んだ位置より前になった: 次は見直す */
    s_held++;
    (void)s;
    return (int)len;
}

/* 1 つの接続を進める。記録は 1 回に 4 つまで、step の始め(t0)から RPC_SVC_STEP_US を過ぎたら次の step へ回す。
 * 戻り値 = 処理した記録の数 + 送った応答(-1 = 閉じた) */
static int conn_step(svc_tcp_t *s, svc_conn_t *c, uint64_t t0)
{
    /* TLS の握手の重い計算(CertificateVerify の署名)を 1 区切り進める(段階 8)*/
    if (c->x && tls13_busy(&c->x->t)) {
        size_t ol = c->x->hs_len;
        const uint64_t tw = timer_now();
        if (tls13_work(&c->x->t, c->x->hs, sizeof(c->x->hs), &ol) < 0) c->tls_end = 1;
        const uint64_t uw = get_us_from(tw);
        if (uw > s_tls_work_max_us) s_tls_work_max_us = uw;
        s_tls_work_calls++;
        c->x->hs_len = (uint32_t)ol;
    }
    const int hs_pending = c->x != NULL && c->x->hs_off < c->x->hs_len;
    int worked = c->txq_head != NULL || hs_pending || (c->x != NULL && tls13_busy(&c->x->t));
    if (c->txq_head || hs_pending) {
        const uint64_t ts = timer_now();
        const int f = conn_flush(s, c, t0);
        const uint64_t us = get_us_from(ts);
        if (us > s->max_send_us) s->max_send_us = us;
        if (f < 0) { conn_close(s, c, &s->closed_err); return -1; }
    }
    /* TLS が失敗した / close_notify: alert を送り終えたら閉じる */
    if (c->tls_end && (c->x == NULL || c->x->hs_off >= c->x->hs_len)) { conn_close(s, c, &s->closed_err); return -1; }
    if (tcpq_dead(c->q)) { conn_close(s, c, &s->closed_rst); return -1; }
    /* RPCSEC_GSS の区切る仕事(INIT の検証、krb5i / krb5p の本体の確かめ・解き・包み。段階 14.3)*/
    while (c->wq_head && get_us_from(t0) < RPC_SVC_STEP_US) {
        svc_slot_t *sl = c->wq_head;
        sl->st = SL_PROC;
        const uint64_t tw = timer_now();
        const int r = rpc_call_work(&sl->call, t0, RPC_SVC_STEP_US);
        const uint64_t uw = get_us_from(tw);
        if (uw > s->max_work_us) s->max_work_us = uw;
        s->work_calls++;
        worked = 1;
        if (r == 1) { sl->st = SL_WORK; break; }
        c->wq_head = sl->wnext;   /* 答えた(送りの並びへ)/ 手続きが後で答える */
        if (c->wq_head == NULL) c->wq_tail = NULL;
    }
    if (c->x && tls13_busy(&c->x->t)) return worked;   /* 署名の途中: 受けるものは無い(客はこちらの Finished を待つ)*/
    if (get_us_from(t0) >= RPC_SVC_STEP_US) return worked;
    int done = 0;
    while (done < 4 && get_us_from(t0) < RPC_SVC_STEP_US) {
        if (c->rx_off >= c->rx_len) {
            if (c->tls_rx && c->hold_n) break;   /* 平文の間に留めた記録が残っている(区切り I)*/
            const uint64_t tr = timer_now();
            /* TLS は 1 回に 8 KiB まで受けて復号する(16 KiB を一度に開けると 50 us に届いた。段階 8)。平文はリングを指すだけ */
            int n;
            const uint8_t *ctp = NULL;
            const int peeked = c->tls_rx && s_tls_peek;
            if (peeked) {
                /* リングを指したまま渡す。組み立て中のレコードが無く、次のレコードが丸ごと続いていればその 1 個だけ
                 * (近道で直に復号する)、そうでなければ 8 KiB まで(tls13_input が rbuf で組み立てる)*/
                n = tcpq_peek(c->q, &ctp, TLS13_REC_MAX);
                if (n > 0) {
                    uint32_t take = (uint32_t)n < RPC_SVC_RX / 2u ? (uint32_t)n : RPC_SVC_RX / 2u;
                    if (c->x->t.rlen == 0u && n >= 5) {
                        const uint32_t rl = 5u + ((uint32_t)ctp[3] << 8 | ctp[4]);
                        if (rl <= (uint32_t)n) { take = rl; s_tls_peek_whole++; }
                        else if (tcpq_rx_avail(c->q) < rl && rl <= TLS13_REC_MAX && !tcpq_eof(c->q)) {
                            /* 頭は見えたが残りがまだ届いていない: 渡さずに待つ(届けば網のコアが印を立てる)。
                             * 渡すと途中までを rbuf へ写すことになる(網のコアはセグメントごとに届けるので、待たないと
                             * 16 KiB のレコードの 9 割以上が切れて見えた)。大きすぎる長さは待たずに渡して tls13_input に断らせる */
                            s_tls_peek_wait++;
                            n = -1;
                        } else s_tls_peek_part++;   /* リングの端をまたぐ: 切れた形で渡す */
                    } else if (c->x->t.rlen == 0u && tcpq_rx_avail(c->q) < 5u && !tcpq_eof(c->q)) {
                        s_tls_peek_wait++;          /* 頭の 5 バイトもまだ: 待つ */
                        n = -1;
                    } else {
                        /* 組み立て中のレコードがある: その残りちょうどを渡す(多く渡すと次のレコードの途中まで rbuf に入り、
                         * 境がずれたまま後のレコードが全部切れて見えた)*/
                        const tls13_t *tt = &c->x->t;
                        const uint32_t want = tt->rlen >= 5u ? 5u + ((uint32_t)tt->rbuf[3] << 8 | tt->rbuf[4]) : 5u;
                        if (tt->rlen != 0u && want > tt->rlen && want - (uint32_t)tt->rlen < take) take = want - (uint32_t)tt->rlen;
                        s_tls_peek_part++;
                    }
                    if (n > 0) n = (int)take;
                }
            } else {
                n = c->tls_rx ? tcpq_recv(c->q, c->x->ct, RPC_SVC_RX / 2u) : tcpq_peek(c->q, &c->rx, RPC_SVC_RX);
                ctp = c->tls_rx ? c->x->ct : NULL;
            }
            if (n == 0) { conn_close(s, c, &s->closed_fin); return -1; }
            if (n < 0) break;
            if (c->tls_rx) {
                /* 暗号文 → 平文(握手のメッセージなら平文は 0、送るものは hs に)*/
                worked = 1;
                const uint32_t got = tls_feed(c, ctp, (uint32_t)n);
                if (peeked) tcpq_consume(c->q, (uint32_t)n);   /* 平文は x->plain にある。暗号文はもう読まない */
                const uint64_t ur = get_us_from(tr);
                if (ur > s->max_recv_us) s->max_recv_us = ur;
                if (c->tls_end || tls13_busy(&c->x->t) || (c->x->hs_len > c->x->hs_off)) break;   /* 送るものを先に */
                if (got == 0) continue;
            } else {
                const uint64_t ur = get_us_from(tr);
                if (ur > s->max_recv_us) s->max_recv_us = ur;
                c->rx_len = (uint32_t)n;
                c->rx_off = 0;
            }
        }
        /* 記録を受ける枠(無ければ受信を止める = TCP の窓で相手を待たせる)。**枠はデータが届いてから取る**(何もしていない
         * 接続が枠を握ると、全体で RPC_SVC_SLOTS 個しか無い枠が尽きて、働いている接続が待つ。1,024 本、段階 10)*/
        if (c->rx_slot == NULL) {
            if (c->nslots >= RPC_SVC_SLOTS_PER_CONN) { s->conn_slot_wait++; break; }
            c->rx_slot = slot_get(c);
            if (c->rx_slot == NULL) { s->slot_wait++; break; }
            c->rm.msg = c->rx_slot->req;
            c->rm.cap = RPC_SVC_SLOT_REQ;
        }
        int held = 0;
        if (!c->tls_rx && s_hold_min != 0u && c->rm.hdr_got == 0u && !c->rm.in_frag && c->rm.msg_len == 0u &&
            c->hold_n < RPC_SVC_SLOTS_PER_CONN) {
            held = try_hold(s, c, c->rx_slot);
            if (held < 0) break;   /* 届き切るのを待つ(届けば網のコアが印を立てる)*/
        }
        if (held == 0) {
            const uint8_t *src = c->tls_rx ? c->x->plain : c->rx;
            uint32_t used = 0;
            const int r = rpc_rm_feed(&c->rm, src + c->rx_off, c->rx_len - c->rx_off, &used);
            c->rx_off += used;
            if (!c->tls_rx) tcpq_skip(c->q, used);
            rx_done(c);
            if (r == RPC_RM_TOO_BIG) {
                osal_log(OSAL_LOG_WARN, "rpc: port %u 記録が上限 %u を超える。接続を閉じる\n", s->port, c->rm.max_record);
                conn_close(s, c, &s->closed_too_big);
                return -1;
            }
            if (r == RPC_RM_TOO_MANY_FRAGS) { conn_close(s, c, &s->closed_frags); return -1; }
            if (r == RPC_RM_NEED_BIG) {
                /* 枠の置き場に入らない記録(大きい WRITE): 共有の置き場から借りて組み立て直す。無ければ受けるのを止めて待つ */
                svc_slot_t *bs = c->rx_slot;
                uint8_t *bp = kbig_alloc(&s_big, c->rm.need, bs);
                if (bp == NULL) { s_big_rx_wait++; break; }
                kmemcpy(bp, c->rm.msg, c->rm.msg_len);
                if (bs->big_req) kbig_free(&s_big, bs->big_req, bs->big_req_len);
                bs->big_req = bp;
                bs->big_req_len = c->rm.need;
                bs->rq = bp;
                c->rm.msg = bp;
                c->rm.cap = c->rm.need;
                s_big_rx++;
                continue;
            }
            if (r != RPC_RM_READY) continue;   /* 受けた分を使い切った: 次を受ける */
        }
        c->records++;
        done++;
        svc_slot_t *sl = c->rx_slot;
        sl->t_ready = timer_now();
        c->rx_slot = NULL;
        uint32_t mlen;
        if (held > 0) mlen = (uint32_t)held;
        else { mlen = c->rm.msg_len; rpc_rm_next(&c->rm); }
        const uint64_t cid = ((uint64_t)c->gen << 16) | ((uint64_t)(s - s_tcp) << 12) | (uint64_t)(c - s->conns);
        if (mlen >= 8u && kld_be32(sl->rq + 4) == RPC_REPLY) {   /* back channel の答え(段階 5)*/
            s_cb_replies++;
            if (s_reply_fn) s_reply_fn(cid, sl->rq, mlen);
            slot_put(sl);
            continue;
        }
        rpc_call_t *call = &sl->call;
        kmemset(&call->ctx, 0, sizeof(call->ctx));
        call->ctx.conn_id = cid;
        call->ctx.xprt = RPC_XPRT_TCP;
        tcpq_addr(c->q, &call->ctx.local, &call->ctx.local_port, &call->ctx.remote, &call->ctx.remote_port);
        call->ctx.call = call;
        call->scratch = sl->scratch;
        call->scratch_cap = RPC_SVC_SCRATCH;
        call->on_done = slot_on_done;
        call->queue_work = slot_queue_work;
        call->grow = slot_grow;
        call->owner = sl;
        call->ctx.tls_capable = s_tls_cert != NULL && !c->tls_rx;
        call->ctx.tls = c->tls_open;
        sl->st = SL_PROC;
        const uint64_t tp = timer_now();
        /* 2 片の記録(区切り O)は、またぐ値を要求の枠の置き場(留めている間は使っていない)へ集める */
        const uint32_t n = sl->rq2 != NULL
            ? rpc_process_split(sl->rq, sl->rsplit, mlen, sl->rq2, sl->req, sizeof(sl->req), &call->ctx, sl->rp + 4, RPC_SVC_REPLY_MAX)
            : rpc_process(sl->rq, mlen, &call->ctx, sl->rp + 4, RPC_SVC_REPLY_MAX);
        const uint64_t up = get_us_from(tp);
        if (up > s->max_proc_us) s->max_proc_us = up;
        if (call->ctx.starttls && n != 0 && n != RPC_REPLY_PENDING) {
            /* STARTTLS(段階 8): この応答を平文で送り終えたら送信を TLS に。受信は今から TLS */
            sl->starttls = 1;
            slot_reply(sl, n);
            tls_begin(s, c);
            break;
        }
        if (call->ctx.close_conn) {
            /* RPCSEC_GSS の窓で捨てた(段階 14.3): 接続を閉じて客に送り直させる */
            slot_reply(sl, 0);
            conn_close(s, c, &s->closed_gss);
            return -1;
        }
        if (n != RPC_REPLY_PENDING) slot_reply(sl, n);
    }
    return worked + done;
}

/* 次の step でも見る要るか */
static int conn_busy(const svc_conn_t *c)
{
    if (c->txq_head || c->wq_head || c->rx_off < c->rx_len || c->tls_end) return 1;
    if (c->x != NULL && (tls13_busy(&c->x->t) || c->x->hs_off < c->x->hs_len)) return 1;
    return tcpq_rx_pending(c->q);
}

/* 写さずに送った応答の ACK を見て、TCP が読み終えた枠を返す(段階 10。接続が閉じた後も)*/
static void ack_poll(void)
{
    uint32_t left = s_ack_n;
    for (unsigned i = 0; i < RPC_SVC_SLOTS && left != 0u; i++) {
        svc_slot_t *sl = &s_slots[i];
        if (sl->st != SL_ACK) continue;
        left--;
        if (!tcpq_ref_done(sl->aq, sl->aticket)) continue;
        const uint32_t nref = sl->anref ? sl->anref : 1u;   /* 参照 1 つごとに holds が 1 つ */
        for (uint32_t k = 0; k < nref; k++) tcpq_unhold(sl->aq);   /* この後 aq に触らない */
        sl->aq = NULL;
        sl->anref = 0;
        s_ack_n--;
        slot_put(sl);
    }
}

static job_result_t svc_tcp_step(job_t *self)
{
    svc_tcp_t *s = (svc_tcp_t *)self->ctx;
    const uint64_t t0 = timer_now();
    int worked = 0;
    if (s_ack_n != 0u) ack_poll();
    svc_conn_t *fc = NULL;
    for (unsigned wi = 0; wi < RPC_W && fc == NULL; wi++)
        if (s->cfree[wi] != 0u) fc = &s->conns[wi * 64u + (unsigned)__builtin_ctzll(s->cfree[wi])];
    const uint32_t nci = fc != NULL ? (uint32_t)(fc - s->conns) : 0u;
    const uint64_t ta = timer_now();
    tcpq_conn_t *nq = fc != NULL ? tcpq_accept_n(s->listener, &s->rd.w[nci >> 6], 1ull << (nci & 63u)) : NULL;   /* 空いた接続の枠があるときだけ受ける */
    const uint64_t ua = get_us_from(ta);
    if (ua > s->max_accept_us) s->max_accept_us = ua;
    if (nq != NULL) {
        svc_conn_t *c = fc;
        c->q = nq;
        conn_rec(conn_slot(s, c), nq);
        c->st = SC_ACTIVE;
        c->gen = ++s_conn_gen;
        if (c->gen == 0) c->gen = ++s_conn_gen;
        c->srv = s;
        c->rx_len = c->rx_off = 0;
        c->rx_slot = NULL;
        c->txq_head = c->txq_tail = NULL;
        c->wq_head = c->wq_tail = NULL;
        c->tx_off = 0;
        c->nslots = 0;
        c->records = c->replies = 0;
        c->tls_rx = c->tls_tx = c->tls_end = c->tls_open = 0;
        c->x = NULL;
        rpc_rm_init(&c->rm, s_slots[0].req, RPC_SVC_SLOT_REQ, s_max_record);   /* msg は記録ごとに枠へ向け直す */
        s->cfree[nci >> 6] &= ~(1ull << (nci & 63u));
        s->act[nci >> 6] |= 1ull << (nci & 63u);
        s->accepted++;
        worked = 1;
    }
    /* 印の立った接続だけを回る。**時間切れで打ち切ったら、次の step はその続きの接続から始める**(段階 15.2)。前は始める語だけを
     * ずらしていて、語の中はいつも番号の若い接続からだったので、混んでいる間は後ろの接続だけが遅れた。始めの語は 2 回に分けて見る */
    const unsigned w0 = s->rr >> 6;
    const uint64_t from = ~0ull << (s->rr & 63u);
    int over = 0;
    for (unsigned k = 0; k <= RPC_W && !over; k++) {
        const unsigned wi = (w0 + k) % RPC_W;
        const uint64_t part = k == 0 ? from : k == RPC_W ? ~from : ~0ull;
        uint64_t m = s->act[wi];
        if (__atomic_load_n(&s->rd.w[wi], __ATOMIC_RELAXED) != 0u) m |= __atomic_exchange_n(&s->rd.w[wi], 0u, __ATOMIC_ACQUIRE);
        s->act[wi] = m & ~part;
        m &= part;
        while (m != 0u) {
            const unsigned b = (unsigned)__builtin_ctzll(m);
            m &= m - 1u;
            svc_conn_t *c = &s->conns[wi * 64u + b];
            if (c->st != SC_ACTIVE) continue;
            const int r = conn_step(s, c, t0);
            if (r != 0) worked = 1;
            if (r >= 0 && c->st == SC_ACTIVE && conn_busy(c)) s->act[wi] |= 1ull << b;
            if (get_us_from(t0) >= RPC_SVC_STEP_US) { s->act[wi] |= m; s->rr = (wi * 64u + b + 1u) % (RPC_W * 64u); over = 1; break; }
        }
    }
    /* 印の漏れの保険: 生きている接続を少しずつ順に見る(空きの印の表で生きている接続だけを辿る。smb_svc.c と同じ)*/
    for (unsigned n = 0, k = 0; !over && n < RPC_SWEEP && k <= RPC_W; k++) {
        const unsigned wi = (s->sweep >> 6) % RPC_W;
        uint64_t m = ~s->cfree[wi] & (~0ull << (s->sweep & 63u));
        if (wi == RPC_W - 1u && (RPC_SVC_CONNS & 63u) != 0u) m &= (1ull << (RPC_SVC_CONNS & 63u)) - 1u;
        while (m != 0u && n < RPC_SWEEP) {
            const unsigned b = (unsigned)__builtin_ctzll(m);
            m &= m - 1u;
            const uint32_t ci = wi * 64u + b;
            n++;
            s->sweep = ci + 1u;
            if (s->conns[ci].st == SC_ACTIVE && conn_busy(&s->conns[ci])) s->act[wi] |= 1ull << b;
        }
        if (m == 0u) s->sweep = ((wi + 1u) % RPC_W) * 64u;
    }
    s->sweep %= RPC_W * 64u;
    const uint64_t us = get_us_from(t0);
    s->all_steps++;
    if (us > s->all_max_us) s->all_max_us = us;
    if (us > 50u) s->all_over50++;
    if (worked) {
        s->steps++;
        if (us > s->step_max_us) s->step_max_us = us;
        if (us > 50u) s->steps_over50++;
    }
    return JOB_WAITING;
}

int rpc_svc_tcp_start(uint16_t port)
{
    svc_tcp_t *s = NULL;
    for (unsigned i = 0; i < RPC_SVC_MAX_TCP; i++) {
        if (s_tcp[i].in_use && s_tcp[i].port == port) return 0;
        if (!s_tcp[i].in_use && s == NULL) s = &s_tcp[i];
    }
    if (s == NULL) return -1;
    const int l = tcpq_listen(port);
    if (l < 0) return -1;
    kmemset(s, 0, sizeof(*s) - sizeof(s->conns));
    for (unsigned i = 0; i < RPC_SVC_CONNS; i++) s->conns[i].st = SC_FREE;
    for (unsigned i = 0; i < RPC_SVC_CONNS; i++) s->cfree[i >> 6] |= 1ull << (i & 63u);
    s->port = port;
    s->listener = l;
    s->job = job_spawn(svc_tcp_step, s, "rpc-tcp");
    if (s->job == NULL) { tcpq_unlisten(l); return -1; }
    if (!s_big_init) {
        kbig_init(&s_big, s_big_mem, RPC_SVC_BIG_POOL, RPC_SVC_BIG_SHIFT, s_big_map, sizeof(s_big_map) / 8u);
        s_big_init = 1;
    }
    s->in_use = 1;
    osal_log(OSAL_LOG_INFO, "rpc: TCP %u で待ち受け(記録の上限 %u バイト、枠 %u)\n", port, s_max_record, RPC_SVC_SLOTS);
    return 0;
}

/* ---- UDP(rpcbind と mountd。受信の上でその場で 1 つ答える。後で答える手続きは受けない)---- */
#define SVC_UDP_PORTS 3u   /* 111 / 20048 / NLM(段階 4)*/
static uint16_t s_udp_port[SVC_UDP_PORTS];
static uint8_t  s_udp_out[RPC_SVC_UDP_MAX];
static uint32_t s_udp_rx, s_udp_tx, s_udp_drop;

/* 後で答える UDP の呼び出し(段階 17.2: MNT で下のディレクトリを辿る。mount.nfs は v3 の MNT をまず UDP で送る)。枠が無ければ、その場で
 * 答えられるものだけを答える。RPCSEC_GSS は TCP だけなので枠を渡さない */
#define UDP_CALLS 8u
typedef struct {
    rpc_call_t call;
    uint8_t    out[RPC_SVC_UDP_MAX];
    netif_t   *ni;        /* 受けたポート(後で答えるときに選び直す。送り元の IP はここから決まる)*/
    uint8_t    mac[6];
    uint8_t    busy;
} udp_call_t;
static udp_call_t s_uc[UDP_CALLS];

static void svc_udp_reply(const rpc_ctx_t *ctx, const uint8_t *mac, const uint8_t *out, uint32_t n)
{
    if (n == 0) { s_udp_drop++; return; }
    vfs_stable_fence();
    const int rc = ctx->remote.family == NETADDR_V4
        ? udp_send(ctx->remote.a, mac, ctx->local_port, ctx->remote_port, out, (uint16_t)n)
        : udp_send6(ctx->remote.a, mac, ctx->local_port, ctx->remote_port, out, (uint16_t)n);
    if (rc >= 0) s_udp_tx++; else s_udp_drop++;
}
static void udp_on_done(rpc_call_t *c, uint32_t n)
{
    udp_call_t *u = (udp_call_t *)c->owner;
    netif_t *prev = g_active_ctx;
    if (u->ni) netif_activate(u->ni);
    svc_udp_reply(&c->ctx, u->mac, u->out, n);
    if (u->ni && prev) netif_activate(prev);
    u->busy = 0;
}

static void svc_udp_rx(unsigned k, const uint8_t *data, size_t len, const netaddr_t *src, uint16_t src_port,
                       const netaddr_t *dst, const uint8_t *src_mac)
{
    s_udp_rx++;
    if (len > 0xFFFFFFFFu) { s_udp_drop++; return; }
    /* REPLY は自分が出した呼び出し(rpc_clnt: NLM の GRANTED / NSM の SM_NOTIFY)の答え(段階 4)*/
    if (len >= 8u && kld_be32(data + 4) == RPC_REPLY) {
        if (!rpc_clnt_input(data, (uint32_t)len, src, src_port)) s_udp_drop++;
        return;
    }
    rpc_ctx_t c0;
    udp_call_t *u = NULL;
    if (len >= 28u && kld_be32(data + 24) != RPC_AUTH_GSS)
        for (uint32_t i = 0; i < UDP_CALLS && u == NULL; i++) if (!s_uc[i].busy) u = &s_uc[i];
    rpc_ctx_t *ctx = u ? &u->call.ctx : &c0;
    kmemset(ctx, 0, sizeof(*ctx));
    ctx->xprt = RPC_XPRT_UDP;
    ctx->local = *dst;
    ctx->local_port = s_udp_port[k];
    ctx->remote = *src;
    ctx->remote_port = src_port;
    if (u) {
        u->busy = 1;
        u->ni = g_active_ctx;
        kmemcpy(u->mac, src_mac, 6);
        ctx->call = &u->call;
        u->call.scratch = NULL;
        u->call.scratch_cap = 0;
        u->call.on_done = udp_on_done;
        u->call.queue_work = NULL;
        u->call.grow = NULL;
        u->call.owner = u;
    }
    uint8_t *out = u ? u->out : s_udp_out;
    const uint32_t n = rpc_process(data, (uint32_t)len, ctx, out, RPC_SVC_UDP_MAX);
    if (n == RPC_REPLY_PENDING) return;   /* 後で udp_on_done */
    svc_udp_reply(ctx, src_mac, out, n);
    if (u) u->busy = 0;
}

static void svc_udp_rx0(const uint8_t *d, size_t l, const netaddr_t *s, uint16_t sp, const netaddr_t *dst, const uint8_t *m)
{ svc_udp_rx(0, d, l, s, sp, dst, m); }
static void svc_udp_rx1(const uint8_t *d, size_t l, const netaddr_t *s, uint16_t sp, const netaddr_t *dst, const uint8_t *m)
{ svc_udp_rx(1, d, l, s, sp, dst, m); }
static void svc_udp_rx2(const uint8_t *d, size_t l, const netaddr_t *s, uint16_t sp, const netaddr_t *dst, const uint8_t *m)
{ svc_udp_rx(2, d, l, s, sp, dst, m); }
static const udp_handler_t s_udp_fn[SVC_UDP_PORTS] = { svc_udp_rx0, svc_udp_rx1, svc_udp_rx2 };

int rpc_svc_udp_start(uint16_t port)
{
    for (unsigned k = 0; k < SVC_UDP_PORTS; k++) if (s_udp_port[k] == port) return 0;
    for (unsigned k = 0; k < SVC_UDP_PORTS; k++) {
        if (s_udp_port[k]) continue;
        if (udp_bind(port, s_udp_fn[k]) != 0) return -1;
        s_udp_port[k] = port;
        osal_log(OSAL_LOG_INFO, "rpc: UDP %u で待ち受け\n", port);
        return 0;
    }
    return -1;
}

/* ---- 表示 ---- */
void rpc_svc_show(void)
{
    const rpc_stat_t *g = &g_rpc_stat;
    osal_log(OSAL_LOG_INFO, "rpc: 呼び出し %u(成功 %u)、捨てた: CALL でない %u / 短い %u\n",
             g->calls, g->success, g->dropped_not_call, g->dropped_short);
    osal_log(OSAL_LOG_INFO, "rpc: 拒否: RPC_MISMATCH %u、AUTH_BADCRED %u、AUTH_BADVERF %u、PROG_UNAVAIL %u、"
             "PROG_MISMATCH %u、PROC_UNAVAIL %u、GARBAGE_ARGS %u、SYSTEM_ERR %u(応答が入らない %u)\n",
             g->rpc_mismatch, g->auth_badcred, g->auth_badverf, g->prog_unavail, g->prog_mismatch,
             g->proc_unavail, g->garbage_args, g->system_err, g->reply_too_big);
    osal_log(OSAL_LOG_INFO, "rpc: 枠 %u 個(いま %u、最大 %u)\n", RPC_SVC_SLOTS, s_slots_used, s_slots_max);
    osal_log(OSAL_LOG_INFO, "rpc: 記録が揃ってから応答ができるまで 平均 %llu us、最大 %llu us(%llu 回)\n",
             (unsigned long long)(s_lat_n ? s_lat_sum_us / s_lat_n : 0), (unsigned long long)s_lat_max_us, (unsigned long long)s_lat_n);
    osal_log(OSAL_LOG_INFO, "rpc: 受信のリングに留める記録: %u バイト以上(0 = 留めない)、留めた %llu(うち端で折り返す %llu、折り返しも留める %u)、"
             "届き切るのを待った %llu\n", s_hold_min, (unsigned long long)s_held, (unsigned long long)s_held_wrap, s_hold_wrap,
             (unsigned long long)s_hold_wait);
    osal_log(OSAL_LOG_INFO, "rpc: 大きい記録と応答(I/O の上限 %u バイト): 共有の置き場 %u MiB(いま %u / 最大 %u 単位、最大 %u バイト、"
             "借りた %llu・断った %llu・譲った %llu)、大きい記録 %llu(置き場を待った %llu)、大きい応答 %llu(借りられず短く答えた %llu)\n",
             RPC_SVC_IO_MAX, RPC_SVC_BIG_POOL >> 20, s_big.used, s_big.max_used, s_big.max_bytes, (unsigned long long)s_big.allocs,
             (unsigned long long)s_big.fails, (unsigned long long)s_big.yielded, (unsigned long long)s_big_rx,
             (unsigned long long)s_big_rx_wait, (unsigned long long)s_big_rep_n, (unsigned long long)s_big_rep_fail);
    osal_log(OSAL_LOG_INFO, "rpc: 写さずに参照で送る応答: %u バイト以上(0 = いつも写す)、送った %llu(%llu バイト)、表が一杯で待った %llu、"
             "いま ACK を待つ枠 %u\n", s_ref_min, (unsigned long long)s_ref_sent, (unsigned long long)s_ref_bytes,
             (unsigned long long)s_ref_full, s_ack_n);
    osal_log(OSAL_LOG_INFO, "rpc: TLS の応答を参照で送った %llu(%llu バイト)、置き場が借りられず写した %llu\n",
             (unsigned long long)s_tls_ref, (unsigned long long)s_tls_ref_bytes, (unsigned long long)s_tls_ref_nobuf);
    for (unsigned i = 0; i < RPC_SVC_MAX_TCP; i++) {
        const svc_tcp_t *s = &s_tcp[i];
        if (!s->in_use) continue;
        unsigned act = 0, cl = 0;
        for (unsigned k = 0; k < RPC_SVC_CONNS; k++) { act += s->conns[k].st == SC_ACTIVE; }
        osal_log(OSAL_LOG_INFO, "rpc: TCP %u: 接続 %u(いま %u)、閉じた: FIN %u / RST %u / 長すぎる記録 %u / 断片が多すぎる %u / 送れない %u、"
                 "送信の待ち %u、枠の待ち %u(接続ごとの上限 %u)、持ち主の無い枠 %u、閉じ始め %u / 閉じ終わり %u(いま閉じている途中 %u)、"
                 "仕事をした step %u 回 最大 %u us 50 us 超 %u、全部の step %llu 回 最大 %llu us 50 us 超 %llu"
                 "(部分ごとの最大: accept の確認 %u / 受信 %u / 処理 %u / 送信 %u / 閉じ始め %u us)\n",
                 s->port, s->accepted, act, s->closed_fin, s->closed_rst, s->closed_too_big, s->closed_frags,
                 s->closed_err, s->tx_wait, s->slot_wait, s->conn_slot_wait, s->orphaned, s->close_begun, s->close_done, cl,
                 s->steps, (unsigned)s->step_max_us, s->steps_over50, (unsigned long long)s->all_steps,
                 (unsigned long long)s->all_max_us, (unsigned long long)s->all_over50, (unsigned)s->max_accept_us,
                 (unsigned)s->max_recv_us, (unsigned)s->max_proc_us, (unsigned)s->max_send_us, (unsigned)s->max_close_us);
        if (s->work_calls || s->closed_gss)   /* 長い行は記録で切れるので分ける */
            osal_log(OSAL_LOG_INFO, "rpc: TCP %u: RPCSEC_GSS の区切る仕事 %llu 回、1 回の最大 %u us、窓で捨てて閉じた %u\n", s->port,
                     (unsigned long long)s->work_calls, (unsigned)s->max_work_us, s->closed_gss);
    }
    osal_log(OSAL_LOG_INFO, "rpc: TCP の待たない close: 始め %u / 終わり %u、FIN の再送 %u、FIN_WAIT_2 の時間切れ %u、"
             "再送の上限で RST %u、TIME_WAIT へ %u\n", g_tcp_close_async_begun, g_tcp_close_async_done, g_tcp_close_fin_retx,
             g_tcp_close_fin2_timeout, g_tcp_close_retx_abort, g_tcp_close_timewait);
    for (unsigned k = 0; k < SVC_UDP_PORTS; k++)
        if (s_udp_port[k]) osal_log(OSAL_LOG_INFO, "rpc: UDP %u で待ち受け\n", s_udp_port[k]);
    osal_log(OSAL_LOG_INFO, "rpc: UDP: 受けた %u、返した %u、捨てた %u\n", s_udp_rx, s_udp_tx, s_udp_drop);
    osal_log(OSAL_LOG_INFO, "rpc: back channel: 呼んだ %u、答え %u、送れない %u\n", s_cb_sent, s_cb_replies, s_cb_fail);
}

void rpc_svc_stat_clear(void)
{
    kmemset(&g_rpc_stat, 0, sizeof(g_rpc_stat));
    rpc_gss_stat_clear();   /* RPCSEC_GSS の数も(段階 14.3)*/
    s_lat_sum_us = s_lat_n = s_lat_max_us = 0;
    s_ref_sent = s_ref_bytes = s_ref_full = 0;
    s_tls_ref = s_tls_ref_bytes = s_tls_ref_nobuf = 0;
    s_tls_feed_max_us = 0;
    s_tls_peek_whole = s_tls_peek_part = s_tls_peek_wait = 0;
    for (unsigned i = 0; i < RPC_SVC_MAX_TCP; i++) {
        svc_tcp_t *s = &s_tcp[i];
        s->accepted = s->closed_fin = s->closed_rst = s->closed_too_big = s->closed_frags = s->closed_err = s->closed_gss = 0;
        s->tx_wait = s->steps = s->steps_over50 = 0;
        s->slot_wait = s->conn_slot_wait = s->orphaned = 0;
        s->step_max_us = 0;
        s->max_accept_us = s->max_recv_us = s->max_proc_us = s->max_send_us = s->max_close_us = s->max_work_us = s->work_calls = 0;
        s->close_begun = s->close_done = 0;
        s->all_steps = s->all_over50 = s->all_max_us = 0;
    }
    s_slots_max = s_slots_used;
    s_udp_rx = s_udp_tx = s_udp_drop = 0;
}
