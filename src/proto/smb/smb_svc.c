/*=================================================================
 * SMB の運び手(サーバ)。説明は smb2.h。rpc_svc.c(段階 3)と同じ形:
 *   枠の一生: FREE -> RECV(要求を組み立てる)-> PROC(smb2_process の中 / FS の完了待ち)-> READY(送る順番待ち)-> FREE
 *   接続が閉じたとき PROC の枠は持ち主を外して(orphan)、処理の完了で捨てる。
 * TCP には直接触らず、tcpq(網のコアとの間の受信 / 送信のリング)を通す(SMP、段階 10)。網のコアが tcp_send_ref_nowait() で送る。
 * Direct TCP(MS-SMB2 2.1): 4 バイトの頭 = 0x00 + 24 ビット(big endian)の長さ。頭の 1 バイト目が 0 でない
 * (NetBIOS のセッションの要求など)か、長さが上限を超えれば閉じる。
 * ===============================================================*/
#include "smb2.h"
#include "vfs_stable.h"
#include "smb_int.h"
#include "osal.h"
#include "klib.h"
#include "krb5.h"
#include "tcpq.h"
#include "vfs_stable.h"

enum { SC_FREE = 0, SC_ACTIVE = 2 };
enum { SL_FREE = 0, SL_RECV = 1, SL_PROC = 2, SL_READY = 3, SL_WORK = 4, SL_ACK = 5 };   /* ACK = 写さずに送った応答の ACK を待つ(段階 10)*/   /* WORK = 準備 / 仕上げの暗号の仕事の並び */

typedef struct {
    tcpq_conn_t *q;            /* 網のコアとの受け渡し(ACTIVE の間だけ)*/
    int         st;
    uint32_t    gen;
    smb_slot_t *rx_slot;       /* 組み立て中の要求の枠 */
    uint8_t     hdr[4];
    uint32_t    hdr_got;
    uint32_t    need, got;     /* 要求の長さと受けた量 */
    uint32_t    rx_len, rx_off;
    smb_slot_t *txq_head, *txq_tail;
    smb_slot_t *wq_head, *wq_tail;   /* 準備 / 仕上げ(smb2_prep_step / smb2_fin_step)を待つ枠 */
    uint32_t    tx_off;
    uint32_t    nslots;
    uint32_t    msgs, replies;
    uint64_t    prog_t;        /* 最後に受けた / 応答を並べた時刻(止まった接続の見張り)*/
    uint64_t    pend_t;        /* 見回りで受信が溜まっているのを最初に見た時刻(0 = 溜まっていない)*/
    uint32_t    stuck_logged;
    /* 受信は tcpq のリングを指す(写さない。段階 10 の区切り I)。rx_off が rx_len に届いたら tcpq_consume() で返す */
    const uint8_t *rx;
    /* 留めている WRITE の並び(区切り I)。古い順の輪(hold_h から hold_n 個)。start = 要求の先頭のリングの位置、done = 使い終えた */
    struct { uint32_t start; uint32_t done; } hold[SMB_SLOTS_PER_CONN];
    uint32_t    hold_h, hold_n;
} __attribute__((aligned(64))) smb_conn_t;

/* リングを返す: いちばん古い留めの先頭か、読んだ位置の手前まで(区切り I)*/
static void hold_release(smb_conn_t *c)
{
    const uint32_t pos = c->hold_n ? c->hold[c->hold_h].start : tcpq_rd_pos(c->q);
    tcpq_release_to(c->q, pos);
}

/* 見ている区間を読み終えたら、リングへ返す(窓を空ける)。読んだ位置は使った分ずつ tcpq_skip() で進めてある */
static inline void rx_done(smb_conn_t *c)
{
    hold_release(c);
    if (c->rx_off >= c->rx_len) c->rx_len = c->rx_off = 0;
}

enum { PT_RECV, PT_PROC, PT_SEND, PT_WORK, PT_HEAD, PT_COPY, PT_PREP, PT_ACC, PT_TICK, PT_REAP, PT_CLOSE, PT_N };
static struct {
    int        in_use;
    uint16_t   port;
    int        listener;
    job_t     *job;
    uint32_t   accepted, closed_fin, closed_rst, closed_bad, closed_proto, closed_err;
    uint32_t   tx_wait, slot_wait, conn_slot_wait, orphaned;
    uint64_t   all_steps, all_over50, all_max_us;
    uint64_t   max_recv_us, max_proc_us, max_send_us, max_work_us, work_calls, async_runs;
    /* 50 us を超えた step の内訳: その step で一番長かった部分(受信 / 処理 / 送信 / 暗号の仕事)、
     * どの部分も step の半分に届かなければ「外」(測っている部分の外で時間が消えた: 追い出しなど)*/
    uint32_t   cur_us[PT_N];
    uint64_t   ov_part[PT_N + 1];
    /* 処理が 30 us 以上かかった回数と最大を、最初のコマンドごとに(19 = 待ちのやり直し)。どの処理が step を延ばすかの切り分け */
    uint32_t   pslow[20], pmax[20];
    uint32_t   stuck, idle_runs;   /* 止まった接続(受信が溜まって 5 秒進まない)、送るものがあると数えたのに何も作れなかった回数 */
    uint32_t   slot_old;           /* 10 秒を超えて返らない枠(区切り F の見張り。1 回の使いにつき 1 回だけ数える)*/
    uint32_t   slw;                /* その見張りが次に見る枠 */
} s;
static void part_add(unsigned k, uint64_t us) { s.cur_us[k] += (uint32_t)us; }
static void proc_note(unsigned cmd, uint64_t us)
{
    if (cmd > 19u) cmd = 19u;
    if (us >= 30u) s.pslow[cmd]++;
    if (us > s.pmax[cmd]) s.pmax[cmd] = (uint32_t)us;
}
static smb_conn_t s_conns[SMB_CONNS];
/* 1,024 本(段階 10、PLAN.md 7.1): 毎 step 全部の接続を見ない。見るのは次の印の立った接続だけ(1 ビット = 1 本):
 *   s_rd   網のコアが立てる(受信のリングに書いた・FIN・切断。tcpq_accept_n)。ここで取る
 *   s_act  ここで立てる(送る応答がある・暗号の仕事・読み残し・知らせ / 待つ要求のやり直しがある。FS の完了からも)
 *   s_cfree 空いている接続の枠
 * 加えて毎 step SMB_SWEEP 本ずつ順に見る(印の漏れの保険)。 */
#define SMB_W     ((SMB_CONNS + 63u) / 64u)
#define SMB_SWEEP 16u
typedef struct { volatile uint64_t w[SMB_W]; } __attribute__((aligned(64))) smb_bits_t;
static smb_bits_t s_rd;
static uint64_t   s_act[SMB_W];
static uint64_t   s_cfree[SMB_W];
static uint32_t   s_sweep;
static inline void act_set(uint32_t ci) { s_act[ci >> 6] |= 1ull << (ci & 63u); }
void smb_svc_kick(uint32_t ci) { if (ci < SMB_CONNS) act_set(ci); }
static smb_slot_t s_slots[SMB_SLOTS];
static uint32_t   s_slots_used, s_slots_max;
/* 受信のリングに留める WRITE の最小の長さ(区切り I。0 = 留めない = 前の形で写す。`smb hold <バイト>`)*/
static uint32_t   s_hold_min = 8192u;
static uint64_t   s_held, s_held_enc, s_hold_wait, s_held_wrap;
/* 端で折り返す WRITE も留めるか(区切り O。0 = 前の形で置き場へ写す。`smb holdwrap 0|1`)*/
static uint32_t   s_hold_wrap = 1u;
void smb_svc_set_hold_wrap(uint32_t on) { s_hold_wrap = on; }
uint32_t smb_svc_hold_wrap(void) { return s_hold_wrap; }
/* 写さずに(送信のリングを通さずに)参照で送る応答の最小の長さ(段階 10。0 = いつも写す = 前の形。`smb ref <バイト>`)。
 * 枠は相手が ACK するまで使い回さない */
static uint32_t   s_ref_min = 16384u;
static uint32_t   s_ack_n;
static uint64_t   s_ref_sent, s_ref_bytes, s_ref_full;
void smb_svc_set_ref_min(uint32_t bytes) { s_ref_min = bytes; }
uint32_t smb_svc_ref_min(void) { return s_ref_min; }
void smb_svc_set_hold_min(uint32_t bytes) { s_hold_min = bytes; }
/* 暗号の要求もリングに留めて直に解くか(区切り M。0 = 前の形で置き場へ写してから解く。`smb holdenc 0|1`)*/
static uint32_t   s_hold_enc = 1u;
void smb_svc_set_hold_enc(uint32_t on) { s_hold_enc = on; }
uint32_t smb_svc_hold_enc(void) { return s_hold_enc; }
uint32_t smb_svc_hold_min(void) { return s_hold_min; }
static uint32_t   s_gen;

/* ---- 大きい READ / WRITE の置き場(段階 10、READ / WRITE の上限を上げる)----
 * 枠の置き場(要求 SMB_REQ_MAX・応答 SMB_REP_MAX)を超える要求と応答だけ、共有の置き場から 64 KiB 単位で借りる。
 * 大きい要求: 頭の長さを見て受ける前に借りる(無ければその接続の受信を止めて待つ = TCP の窓で客を待たせる)。
 * 大きい応答: READ が smb_svc_big_rep で借りる(無ければ smb_svc_big_wait で並び、空いたら smb2_resume でやり直す)*/
static uint8_t  s_big_mem[SMB_BIG_POOL] __attribute__((aligned(4096)));
static uint64_t s_big_map[(SMB_BIG_POOL >> SMB_BIG_UNIT_SHIFT) / 64u + 1u];
static kbig_t   s_big;
static uint32_t s_iomax = SMB_BIG_IO;
static smb_slot_t *s_bigw_head, *s_bigw_tail;
static uint64_t s_big_rx, s_big_rx_wait, s_big_rep_n, s_big_rep_wait;

uint32_t smb_svc_iomax(void) { return s_iomax; }
int smb_svc_big_limit(uint32_t mib) { return kbig_limit(&s_big, mib << (20u - SMB_BIG_UNIT_SHIFT)); }
void smb_svc_set_iomax(uint32_t bytes)
{
    if (bytes < SMB_IO_MAX) bytes = SMB_IO_MAX;
    if (bytes > SMB_BIG_IO) bytes = SMB_BIG_IO;
    s_iomax = bytes;
}

static void big_req_done(smb_slot_t *sl)
{
    if (sl->big_req == NULL) return;
    kbig_free(&s_big, sl->big_req, sl->big_req_len);
    sl->big_req = NULL;
    sl->rqp = sl->req;
}

static void big_all_done(smb_slot_t *sl)
{
    big_req_done(sl);
    if (sl->big_rep) { kbig_free(&s_big, sl->big_rep, sl->big_rep_len); sl->big_rep = NULL; }
    sl->rp = sl->rep;
    sl->rep_cap = SMB_REP_MAX;
    kbig_forget(&s_big, sl);
}

int smb_svc_big_rep(smb_slot_t *sl, uint32_t body_need)
{
    if (body_need <= sl->rep_cap) return 0;
    const uint32_t len = SMB_REP_BODY + body_need;
    uint8_t *p = kbig_alloc(&s_big, len, sl);
    if (p == NULL) return -1;
    /* いまの応答(複合の前の応答・いまの応答の頭・後ろの中間応答)を写す */
    uint32_t used = sl->r.out_len > sl->r.out_off + SMB_HDR ? sl->r.out_len : sl->r.out_off + SMB_HDR;
    used += SMB_REP_BODY + sl->tail_len;
    if (used > SMB_REP_BODY + sl->rep_cap) used = SMB_REP_BODY + sl->rep_cap;
    kmemcpy(p, sl->rp, used);
    if (sl->big_rep) kbig_free(&s_big, sl->big_rep, sl->big_rep_len);
    sl->big_rep = p;
    sl->big_rep_len = len;
    sl->rp = p;
    sl->rep_cap = body_need;
    s_big_rep_n++;
    return 0;
}

void smb_svc_big_wait(smb_slot_t *sl, uint32_t body_need)
{
    sl->big_need = body_need;
    sl->big_next = NULL;
    if (s_bigw_tail) s_bigw_tail->big_next = sl; else s_bigw_head = sl;
    s_bigw_tail = sl;
    s_big_rep_wait++;
    /* 借りてよいのは並びの頭だけ(kbig が覚える「待つ者」を頭にする)。kbig に任せると、並びの後ろの者が待つ者になったとき、
     * 頭はその者に譲り続け、その者は頭の後ろで待ち続けて止まる(置き場を使い切らせる試験で踏んだ)*/
    s_big.waiter = s_bigw_head;
}

/* 置き場を待っている READ を、並んだ順にやり直す(smb_step の頭)*/
static void big_wait_step(void)
{
    while (s_bigw_head) {
        smb_slot_t *sl = s_bigw_head;
        s_big.waiter = sl;
        if (!kbig_can(&s_big, SMB_REP_BODY + sl->big_need, sl)) return;
        s_bigw_head = sl->big_next;
        if (s_bigw_head == NULL) s_bigw_tail = NULL;
        sl->big_next = NULL;
        smb2_resume(sl);
        if (s_big.waiter == sl) s_big.waiter = NULL;   /* 借りずに終えた(閉じた・誤り)*/
    }
}

static smb_slot_t *slot_get(smb_conn_t *c)
{
    for (unsigned i = 0; i < SMB_SLOTS; i++) {
        smb_slot_t *sl = &s_slots[i];
        if (sl->st != SL_FREE) continue;
        sl->st = SL_RECV;
        sl->ci = (uint32_t)(c - s_conns);
        sl->gen = c->gen;
        sl->orphan = 0;
        sl->old_logged = 0;
        sl->cmd = 0xFFFFu;
        sl->mid = 0;
        sl->t_get = timer_now();
        sl->qnext = NULL;
        sl->rep_len = 0;
        sl->tail_len = 0;
        sl->rqp = sl->req;
        sl->hq = NULL;
        sl->rq2 = NULL;
        sl->rp = sl->rep;
        sl->rep_cap = SMB_REP_MAX;
        sl->big_req = sl->big_rep = NULL;
        sl->big_next = NULL;
        c->nslots++;
        if (++s_slots_used > s_slots_max) s_slots_max = s_slots_used;
        return sl;
    }
    return NULL;
}

/* 要求を使い終えた: 留めを外し、古い方から使い終えた分のリングを返す。接続が閉じた後(持ち主の無い枠)は数を減らすだけ。
 * slot_reply / slot_put の頭で必ず呼ぶ(2 回目は何もしない)*/
static void hold_done(smb_slot_t *sl)
{
    tcpq_conn_t *q = sl->hq;
    if (q == NULL) return;
    sl->hq = NULL;
    sl->rqp = sl->req;
    sl->rq2 = NULL;
    smb_conn_t *c = &s_conns[sl->ci];
    if (!sl->orphan && c->st == SC_ACTIVE && c->gen == sl->gen && c->q == q) {
        c->hold[sl->hidx].done = 1;
        while (c->hold_n && c->hold[c->hold_h].done) {
            c->hold_h = (c->hold_h + 1u) % SMB_SLOTS_PER_CONN;
            c->hold_n--;
        }
        hold_release(c);
    }
    tcpq_unhold(q);   /* この後 q に触らない */
}

static void slot_put(smb_slot_t *sl)
{
    if (sl->w.krb) { krb5_ap_end(sl->w.krb - 1); sl->w.krb = 0; }   /* 段階 14.2: 使わずに終わった Kerberos の検証の文脈 */
    hold_done(sl);
    big_all_done(sl);
    if (!sl->orphan) s_conns[sl->ci].nslots--;
    sl->st = SL_FREE;
    s_slots_used--;
}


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
static void conn_close(smb_conn_t *c, uint32_t *why)
{
    const uint64_t tq = timer_now();
    vfs_conn_clear(VFS_CONN_SMB0 + (uint32_t)(c - s_conns));
    (*why)++;
    tcpq_close(c->q, 0);   /* 閉じ終えるのは網のコア。この接続の枠はすぐ使い回せる */
    c->q = NULL;
    c->st = SC_FREE;
    const uint32_t ci = (uint32_t)(c - s_conns);
    s_cfree[ci >> 6] |= 1ull << (ci & 63u);
    for (unsigned i = 0; i < SMB_SLOTS; i++) {
        smb_slot_t *sl = &s_slots[i];
        if (sl->st == SL_FREE || sl->orphan || sl->ci != ci) continue;
        if (sl->st == SL_PROC || sl->st == SL_ACK) { sl->orphan = 1; c->nslots--; if (sl->st == SL_PROC) s.orphaned++; }
        else slot_put(sl);   /* SL_ACK は TCP が読み終えるまで残す(ack_poll で返す)*/
    }
    c->rx_slot = NULL;
    c->hold_h = c->hold_n = 0;   /* 留めている持ち主の無い枠は、完了で数(tcpq の holds)だけを減らす */
    c->txq_head = c->txq_tail = NULL;
    c->wq_head = c->wq_tail = NULL;
    c->tx_off = 0;
    smb2_conn_gone(ci, c->gen);
    part_add(PT_CLOSE, get_us_from(tq));
}

int smb_svc_conn_alive(uint32_t ci, uint32_t gen)
{
    return ci < SMB_CONNS && s_conns[ci].st == SC_ACTIVE && s_conns[ci].gen == gen;
}

static uint32_t conn_ip(uint32_t ci, int remote)
{
    if (ci >= SMB_CONNS || s_conns[ci].st != SC_ACTIVE || s_conns[ci].q == NULL) return 0;
    netaddr_t l, r;
    tcpq_addr(s_conns[ci].q, &l, NULL, &r, NULL);
    const uint8_t *a = remote ? r.a : l.a;
    return ((uint32_t)a[0] << 24) | ((uint32_t)a[1] << 16) | ((uint32_t)a[2] << 8) | a[3];
}

void smb_svc_local(uint32_t ci, uint32_t *ip) { *ip = conn_ip(ci, 0); }

void smb_svc_remote(uint32_t ci, uint32_t *ip) { *ip = conn_ip(ci, 1); }

/* 応答を並べる(FS の完了の中からも呼ばれる: TCP には触らない)*/
static void slot_reply(smb_slot_t *sl, uint32_t ret)
{
    hold_done(sl);   /* 処理が済んだ = 要求(リングの中かもしれない)はもう読まない(仕上げは応答だけを使う)*/
    big_req_done(sl);
    smb_conn_t *c = &s_conns[sl->ci];
    if (ret == SMB_CLOSE && !sl->orphan && c->st == SC_ACTIVE && c->gen == sl->gen) {
        slot_put(sl);
        conn_close(c, &s.closed_proto);
        return;
    }
    if (ret == SMB_FIN && !sl->orphan && c->st == SC_ACTIVE && c->gen == sl->gen) {
        /* 署名 / 暗号の仕上げ: 運び手のジョブで区切って計算する(FS の完了の中ではしない)*/
        sl->st = SL_WORK;
        sl->wnext = NULL;
        if (c->wq_tail) c->wq_tail->wnext = sl; else c->wq_head = sl;
        c->wq_tail = sl;
        act_set(sl->ci);
        return;
    }
    if (sl->orphan || ret != 1u || sl->rep_len == 0 || c->st != SC_ACTIVE || c->gen != sl->gen) { slot_put(sl); return; }
    vfs_stable_fence();   /* 安定記憶の写しを、客に応答が届く前に確定する(段階 6)*/
    /* Direct TCP の頭 */
    uint8_t *h = sl->rp + sl->rep_off - 4u;
    h[0] = 0;
    h[1] = (uint8_t)(sl->rep_len >> 16);
    h[2] = (uint8_t)(sl->rep_len >> 8);
    h[3] = (uint8_t)sl->rep_len;
    sl->rep_off -= 4u;
    sl->rep_len += 4u + sl->tail_len;   /* 後ろの中間応答(頭まで付いている)も続けて送る */
    sl->tail_len = 0;
    sl->st = SL_READY;
    sl->qnext = NULL;
    if (c->txq_tail) c->txq_tail->qnext = sl; else c->txq_head = sl;
    c->txq_tail = sl;
    c->replies++;
    c->prog_t = timer_now();
    act_set(sl->ci);
}

void smb_svc_done(smb_slot_t *sl, uint32_t ret) { slot_reply(sl, ret); }

extern int g_smb2_nodurable;
uint32_t smb_svc_drop_ip(uint32_t ip)
{
    uint32_t n = 0;
    g_smb2_nodurable = 1;
    for (unsigned k = 0; k < SMB_CONNS; k++) {
        if (s_conns[k].st != SC_ACTIVE || conn_ip(k, 0) != ip) continue;
        conn_close(&s_conns[k], &s.closed_err);
        n++;
    }
    g_smb2_nodurable = 0;
    smb2_file_reap_all();   /* 相方へ「返した」と知らせる前に閉じ終える */
    return n;
}

uint32_t smb_svc_drop(void)
{
    uint32_t n = 0;
    for (unsigned k = 0; k < SMB_CONNS; k++) {
        if (s_conns[k].st != SC_ACTIVE) continue;
        conn_close(&s_conns[k], &s.closed_err);
        n++;
    }
    return n;
}

#define SMB_TX_CHUNK (32u * 1024u)   /* 段階 10: 大きい応答を続けて送ると 64 KiB ずつでは step が 50 us を超えた */

static int send_bytes(smb_conn_t *c, const uint8_t *p, uint32_t len, uint32_t *off, uint64_t t0)
{
    while (*off < len) {
        if (get_us_from(t0) >= SMB_STEP_US - 10u) return 1;
        uint32_t chunk = len - *off;
        const uint32_t room = tcpq_send_room(c->q);
        if (room == 0u) { s.tx_wait++; return 1; }
        if (chunk > room) chunk = room;
        if (chunk > SMB_TX_CHUNK) chunk = SMB_TX_CHUNK;   /* 1 回の写しを短く(step の時間の区切り)*/
        if (tcpq_send(c->q, p + *off, chunk) < 0) return -1;
        *off += chunk;
    }
    return 0;
}

static int conn_flush(smb_conn_t *c, uint64_t t0)
{
    while (c->txq_head) {
        smb_slot_t *sl = c->txq_head;
        if (c->tx_off == 0u && s_ref_min != 0u && sl->rep_len >= s_ref_min) {
            /* 写さずに参照で送る(段階 10): 枠は ACK まで残す(ack_poll で返す)*/
            uint32_t t;
            if (tcpq_send_ref(c->q, sl->rp + sl->rep_off, sl->rep_len, &t) != 0) { s_ref_full++; return 1; }
            c->txq_head = sl->qnext;
            if (c->txq_head == NULL) c->txq_tail = NULL;
            sl->st = SL_ACK;
            sl->aq = c->q;
            sl->aticket = t;
            s_ack_n++;
            s_ref_sent++;
            s_ref_bytes += sl->rep_len;
            continue;
        }
        const int r = send_bytes(c, sl->rp + sl->rep_off, sl->rep_len, &c->tx_off, t0);
        if (r != 0) return r;
        c->txq_head = sl->qnext;
        if (c->txq_head == NULL) c->txq_tail = NULL;
        c->tx_off = 0;
        slot_put(sl);
    }
    return 0;
}

static void wq_push(smb_conn_t *c, smb_slot_t *sl)
{
    sl->st = SL_WORK;
    sl->wnext = NULL;
    if (c->wq_tail) c->wq_tail->wnext = sl; else c->wq_head = sl;
    c->wq_tail = sl;
}

/* 要求を処理する(準備が済んだもの)*/
static void process(smb_conn_t *c, smb_slot_t *sl)
{
    sl->st = SL_PROC;
    const unsigned cmd = sl->plain_len >= 64u ? (unsigned)(sl->msg[12] | (sl->msg[13] << 8)) : 18u;
    sl->cmd = (uint16_t)cmd;
    sl->mid = sl->plain_len >= 64u ? kld_le64(sl->msg + 24) : 0u;
    const uint64_t tp = timer_now();
    const uint32_t ret = smb2_process(sl);
    const uint64_t up = get_us_from(tp);
    if (up > s.max_proc_us) s.max_proc_us = up;
    part_add(PT_PROC, up);
    proc_note(cmd < 19u ? cmd : 18u, up);
    (void)c;
    if (ret != SMB_PENDING) slot_reply(sl, ret);
}

/* 準備 / 仕上げの仕事を時間の許す限り進める。-1 = 接続を閉じた */
static int work_step(smb_conn_t *c, uint64_t t0)
{
    while (c->wq_head && get_us_from(t0) < SMB_STEP_US) {
        smb_slot_t *sl = c->wq_head;
        const int prep = sl->w.kind == 1 || sl->w.kind == 3;
        const uint64_t tw = timer_now();
        const int r = sl->w.kind == 3 ? 0 : prep ? smb2_prep_step(sl, t0, SMB_STEP_US - 10u) : smb2_fin_step(sl, t0, SMB_STEP_US - 10u);
        const uint64_t uw = get_us_from(tw);
        if (uw > s.max_work_us) s.max_work_us = uw;
        part_add(PT_WORK, uw);
        s.work_calls++;
        if (r == 1) break;
        c->wq_head = sl->wnext;
        if (c->wq_head == NULL) c->wq_tail = NULL;
        if (prep) {
            if (r < 0) { slot_put(sl); conn_close(c, &s.closed_proto); return -1; }
            if (sl->w.enc) hold_done(sl);   /* 暗号は解き終えた(msg は plain か借りた置き場): リングの留めを外す(区切り M)*/
            process(c, sl);
            if (c->st != SC_ACTIVE) return -1;
            /* 処理で知らせ(ブレーク)が生まれた: 次の要求より先に送る(呼び手の async_step が作る)*/
            if (smb2_async_ready((uint32_t)(c - s_conns), c->gen)) break;
        } else {
            if (r < 0) slot_put(sl);
            else { sl->st = SL_PROC; slot_reply(sl, 1); }
        }
    }
    return 0;
}

/* 待っていた要求のやり直しとブレークの知らせ(空いた枠で作る)*/
static int async_step(smb_conn_t *c, uint64_t t0)
{
    const uint32_t ci = (uint32_t)(c - s_conns);
    int n = 0;
    while (get_us_from(t0) < SMB_STEP_US && !smb2_file_reaping() && smb2_async_ready(ci, c->gen)) {
        if (c->nslots + 1u >= SMB_SLOTS_PER_CONN) { s.conn_slot_wait++; break; }   /* 受ける枠を 1 つ残す */
        smb_slot_t *sl = slot_get(c);
        if (sl == NULL) { s.slot_wait++; break; }
        sl->st = SL_PROC;
        sl->cmd = 0xFFFEu;
        const uint64_t tp = timer_now();
        const uint32_t ret = smb2_async_run(sl);
        const uint64_t up = get_us_from(tp);
        if (up > s.max_proc_us) s.max_proc_us = up;
        proc_note(19u, up);
    part_add(PT_PROC, up);
        s.async_runs++;
        n++;
        if (ret == 0u) s.idle_runs++;   /* 何も作らなかった(数えと鎖が合っていない疑い)*/
        if (ret != SMB_PENDING) slot_reply(sl, ret);
        if (c->st != SC_ACTIVE) return -1;
    }
    return n;
}

/* 1 つの接続を進める。戻り値 = 仕事をした(-1 = 閉じた)*/
static int conn_step(smb_conn_t *c, uint64_t t0)
{
    int worked = c->txq_head != NULL || c->wq_head != NULL;
    if (c->wq_head && work_step(c, t0) < 0) return -1;
    {
        const int a = async_step(c, t0);
        if (a < 0) return -1;
        worked += a;
    }
    if (c->txq_head) {
        const uint64_t ts = timer_now();
        const int f = conn_flush(c, t0);
        const uint64_t us = get_us_from(ts);
        if (us > s.max_send_us) s.max_send_us = us;
        part_add(PT_SEND, us);
        if (f < 0) { conn_close(c, &s.closed_err); return -1; }
    }
    if (tcpq_dead(c->q)) { conn_close(c, &s.closed_rst); return -1; }
    int done = 0;
    while (done < 4 && get_us_from(t0) < SMB_STEP_US && !smb2_file_reaping()) {
        /* 前の要求の処理で生まれた知らせ(ブレーク)とやり直しを、次の要求の応答より先に送る。ブレークを起こした
         * 要求の後ろの要求の応答が知らせを追い越すと、客は知らせを受ける前に次へ進む(smb2.lease.rename_wait。
         * 網を複数のコアにすると RENAME と次の CREATE が 1 回の受信で揃って届く)。作れなければ(枠が無い)受けるのを止める */
        if (smb2_async_ready((uint32_t)(c - s_conns), c->gen)) {
            const int a = async_step(c, t0);
            if (a < 0) return -1;
            worked += a;
            if (smb2_async_ready((uint32_t)(c - s_conns), c->gen)) break;
        }
        /* 枠はデータが届いてから取る(何もしていない接続が大きな枠を握らないように。接続が多いとき枠が足りなくなる)*/
        if (c->rx_slot == NULL && c->rx_off < c->rx_len) {
            if (c->nslots >= SMB_SLOTS_PER_CONN) { s.conn_slot_wait++; break; }
            c->rx_slot = slot_get(c);
            if (c->rx_slot == NULL) { s.slot_wait++; break; }
            c->hdr_got = 0;
            c->need = c->got = 0;
        }
        if (c->rx_off >= c->rx_len) {
            const uint64_t tr = timer_now();
            /* 大きい要求を受けている間は 1 回に 32 KiB まで見る(写す回数を減らす)*/
            const uint32_t pk = (c->rx_slot && c->need - c->got > SMB_RX) ? 32768u : SMB_RX;
            const int n = tcpq_peek(c->q, &c->rx, pk);
            if (n == 0) { conn_close(c, &s.closed_fin); return -1; }
            if (n < 0) break;
            const uint64_t ur = get_us_from(tr);
            if (ur > s.max_recv_us) s.max_recv_us = ur;
            part_add(PT_RECV, ur);
            c->rx_len = (uint32_t)n;
            c->rx_off = 0;
            c->prog_t = timer_now();
            worked = 1;
        }
        if (c->rx_slot == NULL) continue;   /* 届いた: 上で枠を取ってから組み立てる */
        smb_slot_t *sl = c->rx_slot;
        {
            const uint32_t o0 = c->rx_off;
            while (c->hdr_got < 4u && c->rx_off < c->rx_len) c->hdr[c->hdr_got++] = c->rx[c->rx_off++];
            tcpq_skip(c->q, c->rx_off - o0);
            rx_done(c);
        }
        if (c->hdr_got < 4u) continue;
        if (c->need == 0) {
            const uint32_t len = ((uint32_t)c->hdr[1] << 16) | ((uint32_t)c->hdr[2] << 8) | c->hdr[3];
            if (c->hdr[0] != 0 || len == 0 || len > SMB_BIG_REQ) {
                osal_log(OSAL_LOG_WARN, "smb: 頭が違う(%02x、長さ %u)。接続を閉じる\n", c->hdr[0], len);
                conn_close(c, &s.closed_bad);
                return -1;
            }
            c->need = len;
            c->got = 0;
        }
        /* 大きい WRITE を受信のリングに留める(区切り I、写しを 1 回に)。要求の頭から、リングの端で折り返さずに収まるなら、
         * 届き切るのを待って、要求の置き場の代わりにリングの中を指す(FS はそこから PI を付けながら 1 回で写す)。
         * 暗号の要求(区切り M)も留め、暗号をリングから直に plain か借りた置き場へ解く(リングから置き場への写しを無くす)。
         * 中のコマンドは解くまで分からないので、長さだけで決める。解いたら留めを外す(work_step)*/
        const uint32_t contig = tcpq_rx_contig(c->q);
        /* 端で折り返す要求(区切り O): 頭が端の前に続いて収まり、リングに入り切るなら、下で WRITE のデータの途中で折り返すかを見る */
        const int wrap = c->need > contig;
        if (c->got == 0 && s_hold_min != 0u && c->need >= s_hold_min && c->hold_n < SMB_SLOTS_PER_CONN &&
            (!wrap || (s_hold_wrap && contig >= 256u && c->need <= tcpq_rx_size(c->q)))) {
            const uint32_t avail = tcpq_rx_avail(c->q);
            if (avail < 16u) { s_hold_wait++; break; }   /* コマンドを見るまで待つ */
            const uint8_t *p = tcpq_rx_ptr(c->q);
            const int enc = s_hold_enc != 0u && kmemcmp(p, "\xFDSMB", 4) == 0 && !wrap;
            /* 折り返すのは、署名の無い 1 つだけの WRITE で、端がデータの中にあるときだけ(頭は 1 片で読める。データは FS が 2 片で受ける)*/
            const int wr = kmemcmp(p, "\xFESMB", 4) == 0 && (p[12] | (p[13] << 8)) == 0x0009 &&
                (!wrap || ((kld_le32(p + 16) & 0x8u) == 0u && kld_le32(p + 20) == 0u && kld_le16(p + 64) == 49u &&
                           kld_le16(p + 66) <= contig && kld_le16(p + 66) + (uint64_t)kld_le32(p + 68) >= contig &&
                           kld_le16(p + 66) + (uint64_t)kld_le32(p + 68) <= c->need));
            if (enc || wr) {   /* SMB2 WRITE か暗号の頭 */
                if (avail < c->need) { s_hold_wait++; break; }   /* 届き切るのを待つ(届けば網のコアが印を立てる)*/
                if (enc && c->need > SMB_REQ_MAX) {   /* 解いた先(plain に入らない): 共有の置き場から借りる。無ければ待つ */
                    uint8_t *bp = kbig_alloc(&s_big, c->need, sl);
                    if (bp == NULL) { s_big_rx_wait++; break; }
                    sl->big_req = bp;   /* rqp はリングを指したまま(smb2_prep_step が big_req へ解く)*/
                    sl->big_req_len = c->need;
                    s_big_rx++;
                }
                const uint32_t idx = (c->hold_h + c->hold_n) % SMB_SLOTS_PER_CONN;
                c->hold[idx].start = tcpq_rd_pos(c->q);
                c->hold[idx].done = 0;
                c->hold_n++;
                tcpq_skip(c->q, c->need);
                tcpq_hold(c->q);
                sl->rqp = (uint8_t *)(uintptr_t)p;
                sl->hq = c->q;
                sl->hidx = idx;
                c->got = c->need;
                c->rx_len = c->rx_off = 0;   /* 見ていた区間は読んだ位置より前になった: 次は見直す */
                if (enc) s_held_enc++;
                else s_held++;
                if (wrap) {
                    sl->rq2 = tcpq_rx_base(c->q);
                    sl->rsplit = contig;
                    s_held_wrap++;
                }
            }
        }
        /* 枠の置き場に入らない要求(大きい WRITE): 共有の置き場から借りる。無ければ受けるのを止めて待つ */
        if (c->need > SMB_REQ_MAX && sl->rqp == sl->req) {
            uint8_t *bp = kbig_alloc(&s_big, c->need, sl);
            if (bp == NULL) { s_big_rx_wait++; break; }
            sl->big_req = bp;
            sl->big_req_len = c->need;
            sl->rqp = bp;
            s_big_rx++;
        }
        uint32_t k = c->rx_len - c->rx_off;
        if (k > c->need - c->got) k = c->need - c->got;
        const uint64_t tc = timer_now();
        kmemcpy(sl->rqp + c->got, c->rx + c->rx_off, k);
        part_add(PT_COPY, get_us_from(tc));
        c->got += k;
        c->rx_off += k;
        tcpq_skip(c->q, k);
        rx_done(c);
        if (c->got < c->need) continue;
        /* 要求が揃った */
        c->rx_slot = NULL;
        c->msgs++;
        done++;
        sl->msg_len = c->need;
        const uint64_t tb = timer_now();
        const int pr = smb2_prep_begin(sl);
        part_add(PT_PREP, get_us_from(tb));
        if (pr < 0) { slot_put(sl); conn_close(c, &s.closed_proto); return -1; }
        if (pr > 0 || c->wq_head) {
            /* 暗号を解く / 署名を確かめる仕事を並べ、時間が残っていれば進める。準備の要らない要求も、前に並んだ仕事が
             * あれば後ろに並べる(受けた順に処理する: 署名つきの要求の後の署名なしの CANCEL が追い越さないように)*/
            if (pr == 0) sl->w.kind = 3;
            wq_push(c, sl);
            if (work_step(c, t0) < 0) return -1;
            continue;
        }
        process(c, sl);
        if (c->st != SC_ACTIVE) return -1;
    }
    return worked + done;
}

/* 次の step でも見る要るか(送る応答・暗号の仕事・読み残し・知らせ / 待つ要求のやり直し)*/
static int conn_busy(smb_conn_t *c)
{
    if (c->txq_head || c->wq_head || c->rx_off < c->rx_len) return 1;
    if (tcpq_rx_pending(c->q)) return 1;
    return smb2_async_ready((uint32_t)(c - s_conns), c->gen);
}

/* ---- 断り口(段階 10、PLAN.md 7.1 の区切り E)----
 * 接続の表(SMB_CONNS)が一杯のとき、TCP の接続をここで受け、最初の要求が SMB2 なら同じコマンド・MessageId の頭に
 * STATUS_INSUFFICIENT_RESOURCES を付けた誤りの応答(MS-SMB2 2.2.2)を返して閉じる。SMB1 の要求・壊れた頭なら答えずに閉じる。
 * 何も来なければ SMB_REJ_MS で閉じる。客の mount はすぐ失敗する(黙って待たせない)。TCP の層は変えない
 * (断り口も埋まれば、今までどおり TCP の待ち行列に残り、それも溢れれば SYN を黙って捨てる。tcp.c の段階 1 の教訓)*/
#define SMB_REJ     4u
#define SMB_REJ_MS  5000u
#define ST_INSUFFICIENT_RESOURCES 0xC000009Au
static struct { tcpq_conn_t *q; uint64_t t0; uint32_t got; uint8_t b[4u + 64u]; } s_rej[SMB_REJ];
static struct { uint64_t accepted, answered, closed_quiet; } s_rejst;

static void rej_accept(void)
{
    for (unsigned i = 0; i < SMB_REJ; i++) {
        if (s_rej[i].q != NULL) continue;
        tcpq_conn_t *q = tcpq_accept_n(s.listener, NULL, 0u, 0u, NULL);   /* 印は立てない(断り口は毎 step 見る。高々 4 本)*/
        if (q == NULL) return;
        s_rej[i].q = q;
        s_rej[i].t0 = timer_now();
        s_rej[i].got = 0;
        s_rejst.accepted++;
        return;
    }
}

static void rej_close(unsigned i, int answered)
{
    tcpq_close(s_rej[i].q, 0);
    s_rej[i].q = NULL;
    if (answered) s_rejst.answered++; else s_rejst.closed_quiet++;
}

static void rej_step(void)
{
    for (unsigned i = 0; i < SMB_REJ; i++) {
        if (s_rej[i].q == NULL) continue;
        tcpq_conn_t *q = s_rej[i].q;
        uint8_t *b = s_rej[i].b;
        if (s_rej[i].got < sizeof(s_rej[i].b)) {
            const int n = tcpq_recv(q, b + s_rej[i].got, (uint32_t)sizeof(s_rej[i].b) - s_rej[i].got);
            if (n == 0 || tcpq_dead(q)) { rej_close(i, 0); continue; }
            if (n > 0) s_rej[i].got += (uint32_t)n;
        }
        if (s_rej[i].got >= sizeof(s_rej[i].b)) {
            const uint8_t *h = b + 4;
            if (b[0] != 0 || kmemcmp(h, "\xFESMB", 4) != 0) { rej_close(i, 0); continue; }   /* SMB1 / 壊れた頭 */
            uint8_t r[4u + 64u + 9u];
            kmemset(r, 0, sizeof(r));
            r[3] = 64u + 9u;                            /* Direct TCP の長さ */
            uint8_t *m = r + 4;
            kmemcpy(m, "\xFESMB", 4);
            kst_le16(m + 4, 64);
            kst_le16(m + 6, kld_le16(h + 6));           /* CreditCharge */
            kst_le32(m + 8, ST_INSUFFICIENT_RESOURCES);
            kst_le16(m + 12, kld_le16(h + 12));         /* Command */
            kst_le16(m + 14, 1);                        /* CreditResponse */
            kst_le32(m + 16, 1u);                       /* Flags: SERVER_TO_REDIR */
            kmemcpy(m + 24, h + 24, 8);                 /* MessageId */
            kst_le16(m + 64, 9);                        /* ERROR の StructureSize */
            if (tcpq_send(q, r, sizeof(r)) != 0) { rej_close(i, 0); continue; }
            rej_close(i, 1);   /* 閉じると網のコアが送り切ってから FIN(TCPQ_CLOSE_DRAIN_MS)*/
            continue;
        }
        if (get_us_from(s_rej[i].t0) > SMB_REJ_MS * 1000u) rej_close(i, 0);
    }
}

/* 写さずに送った応答の ACK を見て、TCP が読み終えた枠を返す(段階 10。接続が閉じた後も)*/
static void ack_poll(void)
{
    uint32_t left = s_ack_n;
    for (unsigned i = 0; i < SMB_SLOTS && left != 0u; i++) {
        smb_slot_t *sl = &s_slots[i];
        if (sl->st != SL_ACK) continue;
        left--;
        if (!tcpq_ref_done(sl->aq, sl->aticket)) continue;
        tcpq_unhold(sl->aq);   /* この後 aq に触らない */
        sl->aq = NULL;
        s_ack_n--;
        slot_put(sl);
    }
}

static job_result_t smb_step(job_t *self)
{
    (void)self;
    const uint64_t t0 = timer_now();
    if (s_ack_n != 0u) ack_poll();
    kmemset(s.cur_us, 0, sizeof(s.cur_us));
    part_add(PT_HEAD, get_us_from(t0));
    {
        const uint64_t tz = timer_now();
        smb2_file_reap(t0);
        part_add(PT_REAP, get_us_from(tz));
    }
    const uint64_t ta = timer_now();
    smb_conn_t *c = NULL;
    for (unsigned wi = 0; wi < SMB_W && c == NULL; wi++)
        if (s_cfree[wi] != 0u) c = &s_conns[wi * 64u + (unsigned)__builtin_ctzll(s_cfree[wi])];
    const uint32_t nci = c != NULL ? (uint32_t)(c - s_conns) : 0u;
    tcpq_conn_t *nq = c != NULL ? tcpq_accept_n(s.listener, &s_rd.w[nci >> 6], 1ull << (nci & 63u), 0u, NULL) : NULL;   /* 空いた接続の枠があるときだけ受ける */
    if (nq != NULL) {
        s_cfree[nci >> 6] &= ~(1ull << (nci & 63u));
        act_set(nci);
        c->q = nq;
        conn_rec(VFS_CONN_SMB0 + nci, nq);
        c->st = SC_ACTIVE;
        c->gen = ++s_gen;
        if (c->gen == 0) c->gen = ++s_gen;
        c->rx_len = c->rx_off = 0;
        c->rx_slot = NULL;
        c->txq_head = c->txq_tail = NULL;
    c->wq_head = c->wq_tail = NULL;
        c->tx_off = 0;
        c->nslots = 0;
        c->msgs = c->replies = 0;
        c->prog_t = timer_now();
        c->stuck_logged = 0;
        c->pend_t = 0;
        s.accepted++;
        smb2_conn_open((uint32_t)(c - s_conns), c->gen);
    } else if (c == NULL) {
        rej_accept();   /* 接続の表が一杯: 断り口で受けて答えて閉じる(区切り E)*/
    }
    rej_step();
    part_add(PT_ACC, get_us_from(ta));
    const uint64_t tk = timer_now();
    if (s_bigw_head && !smb2_file_reaping()) big_wait_step();
    smb2_async_tick();
    part_add(PT_TICK, get_us_from(tk));
    /* 印の立った接続だけを回る。時間切れで打ち切ったら、次の step はその続きの接続から始める
     * (語の中も。段階 15.2、rpc_svc.c と同じ)。始めの語は 2 回に分けて見る */
    static uint32_t s_rr;
    const unsigned w0 = s_rr >> 6;
    const uint64_t from = ~0ull << (s_rr & 63u);
    int over = smb2_file_reaping() != 0u;   /* 片付けの途中: 終わるまで要求を進めない(段階 15.3)*/
    for (unsigned k = 0; k <= SMB_W && !over; k++) {
        const unsigned wi = (w0 + k) % SMB_W;
        const uint64_t part = k == 0 ? from : k == SMB_W ? ~from : ~0ull;
        uint64_t m = s_act[wi];
        if (__atomic_load_n(&s_rd.w[wi], __ATOMIC_RELAXED) != 0u) m |= __atomic_exchange_n(&s_rd.w[wi], 0u, __ATOMIC_ACQUIRE);
        s_act[wi] = m & ~part;
        m &= part;
        while (m != 0u) {
            const unsigned b = (unsigned)__builtin_ctzll(m);
            m &= m - 1u;
            smb_conn_t *cc = &s_conns[wi * 64u + b];
            if (cc->st != SC_ACTIVE) continue;
            if (conn_step(cc, t0) >= 0 && cc->st == SC_ACTIVE && conn_busy(cc)) s_act[wi] |= 1ull << b;
            if (get_us_from(t0) >= SMB_STEP_US || smb2_file_reaping()) { s_act[wi] |= m; s_rr = (wi * 64u + b + 1u) % (SMB_W * 64u); over = 1; break; }
        }
    }
    /* 印の漏れの保険: 生きている接続を少しずつ順に見る。**空きの印の表で生きている接続だけを辿る**(接続の構造体を
     * 順に読むと、1 本 16 KiB 超の 1,088 本を毎 step 触り、接続が少ないときほど全部を舐めて遅くなった)*/
    for (unsigned n = 0, k = 0; !over && n < SMB_SWEEP && k <= SMB_W; k++) {
        const unsigned wi = (s_sweep >> 6) % SMB_W;
        uint64_t m = ~s_cfree[wi] & (~0ull << (s_sweep & 63u));
        if (wi == SMB_W - 1u && (SMB_CONNS & 63u) != 0u) m &= (1ull << (SMB_CONNS & 63u)) - 1u;
        while (m != 0u && n < SMB_SWEEP) {
            const unsigned b = (unsigned)__builtin_ctzll(m);
            m &= m - 1u;
            const uint32_t ci = wi * 64u + b;
            n++;
            s_sweep = ci + 1u;
            if (s_conns[ci].st == SC_ACTIVE && conn_busy(&s_conns[ci])) act_set(ci);
            smb_conn_t *sc = &s_conns[ci];
            /* 止まった接続の見張り: 受信が溜まっている(FIN を含む)状態が、見回りで 5 秒続けて見えた。1 本につき 1 回だけ記録する */
            /* 区切り F: 自分の受信の置き場(rx)に読み残しがあるのも溜まっているとみなす(枠が取れずに止まった形も拾う)*/
            const int pend = sc->st == SC_ACTIVE && (tcpq_rx_pending(sc->q) || sc->rx_off < sc->rx_len);
            if (!pend) sc->pend_t = 0;
            else if (sc->pend_t == 0u) sc->pend_t = timer_now() | 1u;
            if (pend && !sc->stuck_logged && get_us_from(sc->pend_t) > 5000000u && get_us_from(sc->prog_t) > 5000000u) {
                sc->stuck_logged = 1;
                s.stuck++;
                osal_log(OSAL_LOG_WARN, "smb: 接続 %u 世代 %u が止まっている: 枠 %u、受信 %u/%u(組み立て中 %u)、送る %u、仕事 %u、"
                         "要求 %u、応答 %u、送信の空き %u\n", ci, sc->gen, sc->nslots, sc->rx_off, sc->rx_len, sc->rx_slot != NULL,
                         sc->txq_head != NULL, sc->wq_head != NULL, sc->msgs, sc->replies, tcpq_send_room(sc->q));
                smb2_conn_debug(ci, sc->gen);
            }
        }
        if (m == 0u) s_sweep = ((wi + 1u) % SMB_W) * 64u;
    }
    s_sweep %= SMB_W * 64u;
    /* 長く返らない枠の見張り(区切り F): 毎 step 枠を 1 つずつ見る。枠は要求 1 つの間だけ持つもので、
     * 待つ要求は枠を放して(park)待つので、10 秒を超えて持たれている枠は FS の完了が来ていないか、漏れている */
    if (!over) {
        smb_slot_t *x = &s_slots[s.slw++ % SMB_SLOTS];
        if (x->st != SL_FREE && !x->old_logged && get_us_from(x->t_get) > 10000000u) {
            x->old_logged = 1;
            s.slot_old++;
            osal_log(OSAL_LOG_WARN, "smb: 枠 %u が %llu 秒返らない: 状態 %d、接続 %u 世代 %u(いまの世代 %u、持ち主なし %u)、"
                     "コマンド 0x%x、MessageId %llu、仕事 %u\n", x->idx, (unsigned long long)(get_us_from(x->t_get) / 1000000u),
                     x->st, x->ci, x->gen, s_conns[x->ci].gen, x->orphan, x->cmd, (unsigned long long)x->mid, x->w.kind);
            static int s_stall_dumped;   /* FS の待ちを書き出すのは最初の 1 回だけ */
            if (!s_stall_dumped && vfs_stall_hook != NULL) { s_stall_dumped = 1; vfs_stall_hook(); }
        }
    }
    const uint64_t us = get_us_from(t0);
    s.all_steps++;
    if (us > s.all_max_us) s.all_max_us = us;
    if (us > 50u) {
        s.all_over50++;
        unsigned k = 0;
        for (unsigned i = 1; i < PT_N; i++) if (s.cur_us[i] > s.cur_us[k]) k = i;
        s.ov_part[(uint64_t)s.cur_us[k] * 2u >= us ? k : PT_N]++;
    }
    return JOB_WAITING;
}

int smb_svc_start(uint16_t port)
{
    if (s.in_use) return 0;
    const int l = tcpq_listen(port);
    if (l < 0) return -1;
    kmemset(&s, 0, sizeof(s));
    for (unsigned i = 0; i < SMB_CONNS; i++) s_conns[i].st = SC_FREE;
    for (unsigned i = 0; i < SMB_W; i++) { s_act[i] = 0; s_rd.w[i] = 0; s_cfree[i] = 0; }
    for (unsigned i = 0; i < SMB_CONNS; i++) s_cfree[i >> 6] |= 1ull << (i & 63u);
    for (unsigned i = 0; i < SMB_SLOTS; i++) s_slots[i].idx = i;
    kbig_init(&s_big, s_big_mem, SMB_BIG_POOL, SMB_BIG_UNIT_SHIFT, s_big_map, sizeof(s_big_map) / 8u);
    s_bigw_head = s_bigw_tail = NULL;
    s.port = port;
    s.listener = l;
    s.job = job_spawn(smb_step, NULL, "smb-tcp");
    if (s.job == NULL) { tcpq_unlisten(l); return -1; }
    s.in_use = 1;
    osal_log(OSAL_LOG_INFO, "smb: TCP %u で待ち受け(要求の上限 %u バイト、枠 %u)\n", port, SMB_REQ_MAX, SMB_SLOTS);
    return 0;
}

void smb_svc_show(void)
{
    unsigned act = 0;
    for (unsigned k = 0; k < SMB_CONNS; k++) act += s_conns[k].st == SC_ACTIVE;
    osal_log(OSAL_LOG_INFO, "smb: TCP %u: 接続 %u(いま %u)、閉じた: FIN %u / RST %u / 頭が違う %u / プロトコル %u / 送れない %u、"
             "送信の待ち %u、枠の待ち %u(接続ごと %u)、持ち主の無い枠 %u、枠 %u 個(いま %u、最大 %u)、"
             "step %llu 回 最大 %llu us 50 us 超 %llu(部分ごとの最大: 受信 %llu / 処理 %llu / 送信 %llu / 暗号の仕事 %llu us、仕事 %llu 回)、待ちのやり直し / 知らせ %llu 回\n",
             s.port, s.accepted, act, s.closed_fin, s.closed_rst, s.closed_bad, s.closed_proto, s.closed_err,
             s.tx_wait, s.slot_wait, s.conn_slot_wait, s.orphaned, SMB_SLOTS, s_slots_used, s_slots_max,
             (unsigned long long)s.all_steps, (unsigned long long)s.all_max_us, (unsigned long long)s.all_over50,
             (unsigned long long)s.max_recv_us, (unsigned long long)s.max_proc_us, (unsigned long long)s.max_send_us,
             (unsigned long long)s.max_work_us, (unsigned long long)s.work_calls, (unsigned long long)s.async_runs);
    osal_log(OSAL_LOG_INFO, "smb: 受信のリングに留める WRITE と暗号の要求: %u バイト以上(0 = 留めない)、留めた WRITE %llu(うち端で折り返す %llu、"
             "折り返しも留める %u)・暗号 %llu、待った %llu\n", s_hold_min, (unsigned long long)s_held, (unsigned long long)s_held_wrap,
             s_hold_wrap, (unsigned long long)s_held_enc, (unsigned long long)s_hold_wait);
    osal_log(OSAL_LOG_INFO, "smb: 大きい READ / WRITE: 上限 %u バイト、共有の置き場 %u MiB(いま %u / 最大 %u 単位、最大 %u バイト、"
             "借りた %llu・断った %llu・譲った %llu)、大きい要求 %llu(置き場を待った %llu)、大きい応答 %llu(待った %llu、いま待つ %u)\n",
             s_iomax, SMB_BIG_POOL >> 20, s_big.used, s_big.max_used, s_big.max_bytes, (unsigned long long)s_big.allocs,
             (unsigned long long)s_big.fails, (unsigned long long)s_big.yielded, (unsigned long long)s_big_rx,
             (unsigned long long)s_big_rx_wait, (unsigned long long)s_big_rep_n, (unsigned long long)s_big_rep_wait,
             s_bigw_head != NULL);
    osal_log(OSAL_LOG_INFO, "smb: 写さずに参照で送る応答: %u バイト以上(0 = いつも写す)、送った %llu(%llu バイト)、表が一杯で待った %llu、"
             "いま ACK を待つ枠 %u\n", s_ref_min, (unsigned long long)s_ref_sent, (unsigned long long)s_ref_bytes,
             (unsigned long long)s_ref_full, s_ack_n);
    osal_log(OSAL_LOG_INFO, "smb: 50 us 超えの step で一番長かった部分: 受信 %llu / 処理 %llu / 送信 %llu / 暗号の仕事 %llu / "
             "閉じる確認 %llu / 要求の写し %llu / 準備の始め %llu / 受け付け %llu / 待ちの見回り %llu / 片付け %llu / 接続を閉じる %llu / 部分の外 %llu\n",
             (unsigned long long)s.ov_part[0], (unsigned long long)s.ov_part[1], (unsigned long long)s.ov_part[2],
             (unsigned long long)s.ov_part[3], (unsigned long long)s.ov_part[4], (unsigned long long)s.ov_part[5],
             (unsigned long long)s.ov_part[6], (unsigned long long)s.ov_part[7], (unsigned long long)s.ov_part[8],
             (unsigned long long)s.ov_part[PT_REAP], (unsigned long long)s.ov_part[PT_CLOSE], (unsigned long long)s.ov_part[PT_N]);
    char line[512];
    uint32_t n = 0;
    line[0] = 0;
    for (unsigned k = 0; k < 20u; k++) {
        if (s.pslow[k] == 0) continue;
        const int w = ksnprintf(line + n, sizeof(line) - n, " %u:%u回/最大%uus", k, s.pslow[k], s.pmax[k]);
        if (w <= 0 || (uint32_t)w >= sizeof(line) - n) break;
        n += (uint32_t)w;
    }
    osal_log(OSAL_LOG_INFO, "smb: 処理が 30 us 以上(最初のコマンド: 回数 / 最大。19 = 待ちのやり直し):%s\n", n ? line : " なし");
    osal_log(OSAL_LOG_INFO, "smb: 止まった接続 %u(受信が溜まって 5 秒進まない)、送るものを作れなかった 待ちのやり直し %u 回、"
             "10 秒を超えて返らない枠 %u\n", s.stuck, s.idle_runs, s.slot_old);
    /* 使っている枠の全部(32 個): 枠が尽きて受けられない形を見分ける */
    for (unsigned i = 0; i < SMB_SLOTS; i++) {
        const smb_slot_t *x = &s_slots[i];
        if (x->st == SL_FREE) continue;
        osal_log(OSAL_LOG_INFO, "smb:   枠 %u: 状態 %d、接続 %u 世代 %u(いまの世代 %u)、持ち主なし %u、コマンド 0x%x、MessageId %llu、"
                 "%llu ms、仕事 %u\n", i, x->st, x->ci, x->gen, s_conns[x->ci].gen, x->orphan, x->cmd,
                 (unsigned long long)x->mid, (unsigned long long)(get_us_from(x->t_get) / 1000u), x->w.kind);
    }
    unsigned rej_now = 0;
    for (unsigned i = 0; i < SMB_REJ; i++) rej_now += s_rej[i].q != NULL;
    osal_log(OSAL_LOG_INFO, "smb: 接続の表が一杯で断った: 受けた %llu(いま %u)、INSUFFICIENT_RESOURCES で答えた %llu、答えずに閉じた %llu\n",
             (unsigned long long)s_rejst.accepted, rej_now, (unsigned long long)s_rejst.answered,
             (unsigned long long)s_rejst.closed_quiet);
    /* いま開いている接続(多いときは最初の 8 本): 止まった接続を見分ける */
    unsigned shown = 0;
    for (unsigned k = 0; k < SMB_CONNS && shown < 8u; k++) {
        const smb_conn_t *c = &s_conns[k];
        if (c->st != SC_ACTIVE) continue;
        shown++;
        osal_log(OSAL_LOG_INFO, "smb:   接続 %u 世代 %u: 枠 %u、受信 %u/%u(組み立て中 %u)、送る %u、仕事 %u、要求 %u、応答 %u\n",
                 k, c->gen, c->nslots, c->rx_off, c->rx_len, c->rx_slot != NULL, c->txq_head != NULL, c->wq_head != NULL,
                 c->msgs, c->replies);
        smb2_conn_debug(k, c->gen);
    }
}

void smb_svc_stat_clear(void)
{
    s.accepted = s.closed_fin = s.closed_rst = s.closed_bad = s.closed_proto = s.closed_err = 0;
    s.tx_wait = s.slot_wait = s.conn_slot_wait = s.orphaned = 0;
    s.all_steps = s.all_over50 = s.all_max_us = 0;
    s.max_recv_us = s.max_proc_us = s.max_send_us = s.max_work_us = s.work_calls = s.async_runs = 0;
    kmemset(s.ov_part, 0, sizeof(s.ov_part));
    kmemset(s.pslow, 0, sizeof(s.pslow));
    kmemset(s.pmax, 0, sizeof(s.pmax));
    s_slots_max = s_slots_used;
}
