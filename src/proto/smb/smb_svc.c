/*=================================================================
 * SMB の運び手(サーバ)。説明は smb2.h。rpc_svc.c(段階 3)と同じ形:
 *   枠の一生: FREE -> RECV(要求を組み立てる)-> PROC(smb2_process の中 / FS の完了待ち)-> READY(送る順番待ち)-> FREE
 *   接続が閉じたとき PROC の枠は持ち主を外して(orphan)、処理の完了で捨てる。
 * 応答は**短経路の非同期送信だけ**で送る(tcp_send は ACK まで待つので使わない。vfio_nvme の CLAUDE.md)。
 * Direct TCP(MS-SMB2 2.1): 4 バイトの頭 = 0x00 + 24 ビット(big endian)の長さ。頭の 1 バイト目が 0 でない
 * (NetBIOS のセッションの要求など)か、長さが上限を超えれば閉じる。
 * ===============================================================*/
#include "smb2.h"
#include "smb_int.h"
#include "osal.h"
#include "klib.h"
#include "tcp.h"
#include "vfs_stable.h"

enum { SC_FREE = 0, SC_ARMED = 1, SC_ACTIVE = 2, SC_CLOSING = 3 };
enum { SL_FREE = 0, SL_RECV = 1, SL_PROC = 2, SL_READY = 3, SL_WORK = 4 };   /* WORK = 準備 / 仕上げの暗号の仕事の並び */

typedef struct {
    tcp_conn_t  tcp;           /* 先頭(64 バイト揃え)*/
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
    uint8_t     rx[SMB_RX];
} __attribute__((aligned(64))) smb_conn_t;

static struct {
    int        in_use;
    uint16_t   port;
    int        listener;
    job_t     *job;
    smb_conn_t *armed;
    uint32_t   accepted, closed_fin, closed_rst, closed_bad, closed_proto, closed_err;
    uint32_t   tx_wait, slot_wait, conn_slot_wait, orphaned;
    uint64_t   all_steps, all_over50, all_max_us;
    uint64_t   max_recv_us, max_proc_us, max_send_us, max_work_us, work_calls, async_runs;
    /* 50 us を超えた step の内訳: その step で一番長かった部分(受信 / 処理 / 送信 / 暗号の仕事)、
     * どの部分も step の半分に届かなければ「外」(測っている部分の外で時間が消えた: 追い出しなど)*/
    uint32_t   cur_us[9];
    uint64_t   ov_part[10];
    /* 処理が 30 us 以上かかった回数と最大を、最初のコマンドごとに(19 = 待ちのやり直し)。どの処理が step を延ばすかの切り分け */
    uint32_t   pslow[20], pmax[20];
} s;
enum { PT_RECV, PT_PROC, PT_SEND, PT_WORK, PT_HEAD, PT_COPY, PT_PREP, PT_ACC, PT_TICK, PT_N };
static void part_add(unsigned k, uint64_t us) { s.cur_us[k] += (uint32_t)us; }
static void proc_note(unsigned cmd, uint64_t us)
{
    if (cmd > 19u) cmd = 19u;
    if (us >= 30u) s.pslow[cmd]++;
    if (us > s.pmax[cmd]) s.pmax[cmd] = (uint32_t)us;
}
static smb_conn_t s_conns[SMB_CONNS];
static smb_slot_t s_slots[SMB_SLOTS];
static uint32_t   s_slots_used, s_slots_max;
static uint32_t   s_gen;

static smb_slot_t *slot_get(smb_conn_t *c)
{
    for (unsigned i = 0; i < SMB_SLOTS; i++) {
        smb_slot_t *sl = &s_slots[i];
        if (sl->st != SL_FREE) continue;
        sl->st = SL_RECV;
        sl->ci = (uint32_t)(c - s_conns);
        sl->gen = c->gen;
        sl->orphan = 0;
        sl->qnext = NULL;
        sl->rep_len = 0;
        sl->tail_len = 0;
        c->nslots++;
        if (++s_slots_used > s_slots_max) s_slots_max = s_slots_used;
        return sl;
    }
    return NULL;
}

static void slot_put(smb_slot_t *sl)
{
    if (!sl->orphan) s_conns[sl->ci].nslots--;
    sl->st = SL_FREE;
    s_slots_used--;
}

static void conn_close(smb_conn_t *c, uint32_t *why)
{
    (*why)++;
    tcp_close_begin(&c->tcp);
    c->st = SC_CLOSING;
    const uint32_t ci = (uint32_t)(c - s_conns);
    for (unsigned i = 0; i < SMB_SLOTS; i++) {
        smb_slot_t *sl = &s_slots[i];
        if (sl->st == SL_FREE || sl->orphan || sl->ci != ci) continue;
        if (sl->st == SL_PROC) { sl->orphan = 1; c->nslots--; s.orphaned++; }
        else slot_put(sl);
    }
    c->rx_slot = NULL;
    c->txq_head = c->txq_tail = NULL;
    c->wq_head = c->wq_tail = NULL;
    c->tx_off = 0;
    smb2_conn_gone(ci, c->gen);
}

int smb_svc_conn_alive(uint32_t ci, uint32_t gen)
{
    return ci < SMB_CONNS && s_conns[ci].st == SC_ACTIVE && s_conns[ci].gen == gen;
}

void smb_svc_local(uint32_t ci, uint32_t *ip)
{
    const uint8_t *a = s_conns[ci < SMB_CONNS ? ci : 0].tcp.local_ip.a;
    *ip = ci < SMB_CONNS ? ((uint32_t)a[0] << 24) | ((uint32_t)a[1] << 16) | ((uint32_t)a[2] << 8) | a[3] : 0;
}

void smb_svc_remote(uint32_t ci, uint32_t *ip)
{
    const uint8_t *a = s_conns[ci < SMB_CONNS ? ci : 0].tcp.remote_ip.a;
    *ip = ci < SMB_CONNS ? ((uint32_t)a[0] << 24) | ((uint32_t)a[1] << 16) | ((uint32_t)a[2] << 8) | a[3] : 0;
}

/* 応答を並べる(FS の完了の中からも呼ばれる: TCP には触らない)*/
static void slot_reply(smb_slot_t *sl, uint32_t ret)
{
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
        return;
    }
    if (sl->orphan || ret != 1u || sl->rep_len == 0 || c->st != SC_ACTIVE || c->gen != sl->gen) { slot_put(sl); return; }
    vfs_stable_fence();   /* 安定記憶の写しを、客に応答が届く前に確定する(段階 6)*/
    /* Direct TCP の頭 */
    uint8_t *h = sl->rep + sl->rep_off - 4u;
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
}

void smb_svc_done(smb_slot_t *sl, uint32_t ret) { slot_reply(sl, ret); }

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

static int send_bytes(smb_conn_t *c, const uint8_t *p, uint32_t len, uint32_t *off, uint64_t t0)
{
    while (*off < len) {
        if (get_us_from(t0) >= SMB_STEP_US - 10u) return 1;
        uint32_t mss = c->tcp.snd_mss ? c->tcp.snd_mss : 1400u;
        if (mss > TCP_ASYNC_SHORT_SLOT_BYTES) mss = TCP_ASYNC_SHORT_SLOT_BYTES;
        uint32_t chunk = len - *off;
        if (chunk > mss) chunk = mss;
        uint32_t usable = 0;
        (void)tcp_send_room(&c->tcp, &usable);
        if (tcp_send_short_free(&c->tcp, NULL) == 0 || usable < chunk) { s.tx_wait++; return 1; }
        if (tcp_send_async3(&c->tcp, p + *off, (uint16_t)chunk, NULL, 0, NULL, 0) < 0) return -1;
        *off += chunk;
    }
    return 0;
}

static int conn_flush(smb_conn_t *c, uint64_t t0)
{
    while (c->txq_head) {
        smb_slot_t *sl = c->txq_head;
        const int r = send_bytes(c, sl->rep + sl->rep_off, sl->rep_len, &c->tx_off, t0);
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
            process(c, sl);
            if (c->st != SC_ACTIVE) return -1;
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
    while (get_us_from(t0) < SMB_STEP_US && smb2_async_ready(ci, c->gen)) {
        if (c->nslots + 1u >= SMB_SLOTS_PER_CONN) { s.conn_slot_wait++; break; }   /* 受ける枠を 1 つ残す */
        smb_slot_t *sl = slot_get(c);
        if (sl == NULL) { s.slot_wait++; break; }
        sl->st = SL_PROC;
        const uint64_t tp = timer_now();
        const uint32_t ret = smb2_async_run(sl);
        const uint64_t up = get_us_from(tp);
        if (up > s.max_proc_us) s.max_proc_us = up;
        proc_note(19u, up);
    part_add(PT_PROC, up);
        s.async_runs++;
        n++;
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
    if (c->tcp.state == TCP_CLOSED || c->tcp.state == TCP_TIME_WAIT) { conn_close(c, &s.closed_rst); return -1; }
    int done = 0;
    while (done < 4 && get_us_from(t0) < SMB_STEP_US) {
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
            const int n = tcp_recv_nopoll(&c->tcp, c->rx, SMB_RX);
            if (n == 0) { conn_close(c, &s.closed_fin); return -1; }
            if (n < 0) break;
            const uint64_t ur = get_us_from(tr);
            if (ur > s.max_recv_us) s.max_recv_us = ur;
            part_add(PT_RECV, ur);
            c->rx_len = (uint32_t)n;
            c->rx_off = 0;
            worked = 1;
        }
        if (c->rx_slot == NULL) continue;   /* 届いた: 上で枠を取ってから組み立てる */
        smb_slot_t *sl = c->rx_slot;
        while (c->hdr_got < 4u && c->rx_off < c->rx_len) c->hdr[c->hdr_got++] = c->rx[c->rx_off++];
        if (c->hdr_got < 4u) continue;
        if (c->need == 0) {
            const uint32_t len = ((uint32_t)c->hdr[1] << 16) | ((uint32_t)c->hdr[2] << 8) | c->hdr[3];
            if (c->hdr[0] != 0 || len == 0 || len > SMB_REQ_MAX) {
                osal_log(OSAL_LOG_WARN, "smb: 頭が違う(%02x、長さ %u)。接続を閉じる\n", c->hdr[0], len);
                conn_close(c, &s.closed_bad);
                return -1;
            }
            c->need = len;
            c->got = 0;
        }
        uint32_t k = c->rx_len - c->rx_off;
        if (k > c->need - c->got) k = c->need - c->got;
        const uint64_t tc = timer_now();
        kmemcpy(sl->req + c->got, c->rx + c->rx_off, k);
        part_add(PT_COPY, get_us_from(tc));
        c->got += k;
        c->rx_off += k;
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

static job_result_t smb_step(job_t *self)
{
    (void)self;
    const uint64_t t0 = timer_now();
    kmemset(s.cur_us, 0, sizeof(s.cur_us));
    for (unsigned i = 0; i < SMB_CONNS; i++) {
        if (s_conns[i].st == SC_CLOSING && tcp_close_done(&s_conns[i].tcp)) s_conns[i].st = SC_FREE;
    }
    part_add(PT_HEAD, get_us_from(t0));
    const uint64_t ta = timer_now();
    if (s.armed == NULL) {
        for (unsigned i = 0; i < SMB_CONNS; i++) {
            if (s_conns[i].st != SC_FREE) continue;
            smb_conn_t *c = &s_conns[i];
            kmemset(&c->tcp, 0, sizeof(c->tcp));
            tcp_accept_begin(s.listener, &c->tcp);
            c->st = SC_ARMED;
            s.armed = c;
            break;
        }
    }
    if (s.armed != NULL && tcp_accept_ready_poll(s.listener)) {
        smb_conn_t *c = s.armed;
        s.armed = NULL;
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
        s.accepted++;
        smb2_conn_open((uint32_t)(c - s_conns), c->gen);
    }
    part_add(PT_ACC, get_us_from(ta));
    const uint64_t tk = timer_now();
    smb2_async_tick();
    part_add(PT_TICK, get_us_from(tk));
    static unsigned rr;
    rr++;
    for (unsigned k = 0; k < SMB_CONNS; k++) {
        smb_conn_t *c = &s_conns[(k + rr) % SMB_CONNS];
        if (c->st != SC_ACTIVE) continue;
        (void)conn_step(c, t0);
        if (get_us_from(t0) >= SMB_STEP_US) break;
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
    const int l = tcp_listen(port, NULL);
    if (l < 0) return -1;
    kmemset(&s, 0, sizeof(s));
    for (unsigned i = 0; i < SMB_CONNS; i++) s_conns[i].st = SC_FREE;
    for (unsigned i = 0; i < SMB_SLOTS; i++) s_slots[i].idx = i;
    s.port = port;
    s.listener = l;
    s.job = job_spawn(smb_step, NULL, "smb-tcp");
    if (s.job == NULL) { tcp_unlisten(l); return -1; }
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
    osal_log(OSAL_LOG_INFO, "smb: 50 us 超えの step で一番長かった部分: 受信 %llu / 処理 %llu / 送信 %llu / 暗号の仕事 %llu / "
             "閉じる確認 %llu / 要求の写し %llu / 準備の始め %llu / 受け付け %llu / 待ちの見回り %llu / 部分の外 %llu\n",
             (unsigned long long)s.ov_part[0], (unsigned long long)s.ov_part[1], (unsigned long long)s.ov_part[2],
             (unsigned long long)s.ov_part[3], (unsigned long long)s.ov_part[4], (unsigned long long)s.ov_part[5],
             (unsigned long long)s.ov_part[6], (unsigned long long)s.ov_part[7], (unsigned long long)s.ov_part[8],
             (unsigned long long)s.ov_part[9]);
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
