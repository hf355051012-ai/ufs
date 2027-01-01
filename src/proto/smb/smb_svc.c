/*=================================================================
 * SMB の運び手(サーバ)。説明は smb2.h。rpc_svc.c(段階 3)と同じ形:
 *   枠の一生: FREE -> RECV(要求を組み立てる)-> PROC(smb2_process の中 / FS の完了待ち)-> READY(送る順番待ち)-> FREE
 *   接続が閉じたとき PROC の枠は持ち主を外して(orphan)、処理の完了で捨てる。
 * TCP には直接触らず、tcpq(網のコアとの間の受信 / 送信のリング)を通す(SMP、段階 10)。網のコアが tcp_send_ref_nowait() で送る。
 * Direct TCP(MS-SMB2 2.1): 4 バイトの頭 = 0x00 + 24 ビット(big endian)の長さ。頭の 1 バイト目が 0 でない
 * (NetBIOS のセッションの要求など)か、長さが上限を超えれば閉じる。
 *
 * 段階 29.5d: 接続の仕事(受信・組み立て・署名・暗号・要求の処理・応答)は、接続を受けた網のコアで行う(rpc_svc.c の 29.5b と同じ形)。
 *   - 接続を受けるのはプロトコルのコアだけで、受けた接続をそのコアの分け前(smb_part_t)に渡す。渡した後は、その分け前だけが触る。
 *   - セッション・ツリーなどを変えるまれな要求は、プロトコルのコアの独占の中で行う: 枠を s_home の並びへ渡し、答えができたら元の分け前の
 *     ret の並びへ返す(smb2.c の SMB_MOVE)。渡した要求が始まるまで、その接続の次の要求は始めない(fence。受けた順を守る)。
 *   - 閉じた接続の番号は s_closed の印でプロトコルのコア へ返す。プロトコルのコア が独占の中でセッションを片付け(smb2_conn_gone)、番号を使い回す。
 *   - 分け前のコアが止まったら、受信を引き継いだコアが片付ける(lost_step)。プロトコルのコアが止まっても、1 つだけの仕事は
 *     ほかのコアが続ける(smb_svc_role_lost。段階 29.6c)。途中の変更を元へ戻せないときだけ、全部の分け前を止めてから像へ戻す
 *     (smb_svc_quiesce → smb_svc_quiesced → smb_svc_reboot。core0.c)。
 * ===============================================================*/
#include "smb2.h"
#include "vfs_stable.h"
#include "smb_int.h"
#include "osal.h"
#include "klib.h"
#include "krb5.h"
#include "tcpq.h"
#include "vfs_fwd.h"
#include "vfs_part.h"
#define VUNDO_SELF
#include "vfs_undo.h"
#include "kpool.h"
#include "klock.h"
#include "kcmem.h"

enum { SC_FREE = 0, SC_ACTIVE = 2 };
enum { SL_FREE = 0, SL_RECV = 1, SL_PROC = 2, SL_READY = 3, SL_WORK = 4, SL_ACK = 5, SL_LATER = 6 };   /* LATER = FS の完了の続きを、次の step で行う(独占の間だった)*/   /* ACK = 写さずに送った応答の ACK を待つ(段階 10)*/   /* WORK = 準備 / 仕上げの暗号の仕事の並び */

#define P_NONE 0xFFu
/* 枠がどちらの側にあるか(rpc_svc.c と同じ): MINE = 分け前、SENT = プロトコルのコアへ渡した(まだ取られていない)、HOME = 取った、BACK = 返した */
enum { AT_MINE = 0, AT_SENT, AT_HOME, AT_BACK };
typedef struct smb_part smb_part_t;
typedef struct {
    tcpq_conn_t *q;            /* 網のコアとの受け渡し(ACTIVE の間だけ)*/
    volatile int st;           /* プロトコルのコアが ACTIVE に、持っている分け前が FREE にする */
    volatile uint32_t gen;
    smb_part_t *p;             /* 持っている分け前(段階 29.5d)*/
    volatile uint32_t kill;    /* この世代の接続を閉じてほしい(smb_svc_drop。どのコアからでも)*/
    /* プロトコルのコアへ渡した要求の数(接続のコアが書く)と、始まった数(プロトコルのコアが書く)。同じになるまで次の要求を始めない */
    volatile uint32_t fin, fout;
    uint32_t    lip, rip;      /* 自分と相手の IPv4 アドレス */
    smb_slot_t *slots;         /* 持っている枠の並び */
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
/* 分け前ごとの統計。どれも uint64_t(初めの SST_SUMS 個は合計、残りは最大)*/
typedef struct {
    uint64_t accepted, closed_fin, closed_rst, closed_bad, closed_proto, closed_err;
    uint64_t tx_wait, slot_wait, conn_slot_wait, orphaned;
    uint64_t all_steps, all_over50, work_calls, async_runs, msgs;
    /* 50 us を超えた step の内訳: その step で一番長かった部分、どの部分も step の半分に届かなければ「外」(測っている部分の外)*/
    uint64_t ov_part[PT_N + 1];
    /* 処理が 30 us 以上かかった回数と最大を、最初のコマンドごとに(19 = 待ちのやり直し)*/
    uint64_t pslow[20];
    uint64_t stuck, idle_runs;     /* 止まった接続(受信が溜まって 5 秒進まない)、送るものがあると数えたのに何も作れなかった回数 */
    uint64_t slot_old;             /* 10 秒を超えて返らない枠(1 回の使いにつき 1 回だけ数える)*/
    uint64_t held, held_enc, hold_wait, held_wrap;
    uint64_t ref_sent, ref_bytes, ref_full;
    uint64_t big_rx, big_rx_wait, big_rep_n, big_rep_wait;
    uint64_t homed, home_run, refused, later;   /* 渡した・渡されて動かした・独占の間で始めなかった・続きを後に回した */
    uint64_t used_max;             /* コアごとの最大の合計になる */
    uint64_t all_max_us, max_recv_us, max_proc_us, max_send_us, max_work_us, home_max_us, pmax[20];
} smb_st_t;
#define SST_SUMS (offsetof(smb_st_t, all_max_us) / 8u)

static struct { int in_use; uint16_t port; int listener; } s_lis;
static smb_conn_t s_conns[SMB_CONNS];
/* 1,024 本(段階 10、PLAN.md 7.1): 毎 step 全部の接続を見ない。見るのは次の印の立った接続だけ(1 ビット = 1 本):
 *   rd     網のコア(受信のリングに書いた・FIN・切断。tcpq_accept_n)と、仕事を作ったコア(smb_svc_kick)が立てる
 *   act    分け前が自分で立てる(送る応答がある・暗号の仕事・読み残し)
 *   s_cfree 空いている接続の番号(プロトコルのコア)
 * 加えて毎 step SMB_SWEEP 本ずつ順に見る(印の漏れの保険)。 */
#define SMB_W     ((SMB_CONNS + 63u) / 64u)
#define SMB_SWEEP 16u
#define PART_HINTS 16u
struct smb_part {
    struct { volatile uint64_t w[SMB_W]; } __attribute__((aligned(64))) rd;
    smb_slot_t *volatile ret __attribute__((aligned(64)));   /* プロトコルのコアから返ってきた枠 */
    volatile uint32_t nlive;         /* 持っている接続の数 */
    volatile uint32_t stopped;       /* 止めてほしい(s_stop)に応えた */
    volatile uint32_t lost;          /* コアが止まっている / 片付けが済んでいない */
    /* ここから下は、持ち主のコアだけ(片付けの間は、片付けるコアだけ)*/
    uint8_t     id;
    uint8_t     rec;
    volatile uint8_t rdy;            /* 1 度は片付いた(FS へ出した操作を引き取ってよい)*/
    uint32_t    rec_round;
    uint64_t    act[SMB_W] __attribute__((aligned(64)));
    uint64_t    mine[SMB_W];
    uint32_t    sweep, rr, slw;      /* slw = 返らない枠の見張りが次に見る枠 */
    smb_slot_t *retl;                /* ret から取った分(古い順)*/
    smb_slot_t *ackq;                /* ACK を待つ枠 */
    smb_slot_t *lat_h, *lat_t;       /* FS の完了の続きを後で行う枠 */
    uint32_t    used;
    uint16_t    hint[PART_HINTS];
    uint32_t    hint_h, hint_n;
    job_t      *job;
    uint32_t    cur_us[PT_N];
    smb_st_t    s;
} __attribute__((aligned(64)));
static smb_part_t *s_part;                 /* コアの数だけ(smb_svc_cmem)*/
static uint32_t   s_nparts, s_nslots;
static smb_slot_t *s_slots;
static uint64_t   s_slot_bm[SMB_SLOTS_PER_CORE * SMP_MAX_CORES / 64u];
static uint64_t   s_cfree[SMB_W];
static smb_slot_t *volatile s_home __attribute__((aligned(64)));
static smb_slot_t *s_homel;
static smb_slot_t *volatile s_hometk;      /* プロトコルのコアの停止に備えたもの(段階 29.6c。rpc_svc.c の同じ名前のもの)*/
static job_t     *s_role_job;
static struct { smb_slot_t *volatile s; volatile uint32_t ph, seq; volatile uint32_t fci, fgen, fval; } s_run;   /* f* = 始まった数を進める途中の接続 */
static struct { smb_slot_t *s; uint64_t t; uint32_t n; } s_rchk;
static uint64_t   s_cchk_t, s_cchk[SMB_W];
#define BIGW_ROLE 0xFFu   /* bigw: プロトコルのコアで動いている枠 */
static volatile uint64_t s_closed[SMB_W] __attribute__((aligned(64)));
static volatile uint32_t s_closed_any;
typedef struct {
    volatile uint32_t stop, nadopt;
    volatile uint8_t  adopt[SMP_MAX_CORES];
} __attribute__((aligned(64))) smb_ctl_t;
static smb_ctl_t *s_ctl;                   /* 巻き戻す領域の外に置く(rpc_svc.c と同じ)*/
#define s_stop   (s_ctl->stop)
#define s_nadopt (s_ctl->nadopt)
#define s_adopt  (s_ctl->adopt)
static volatile uint32_t s_round;          /* プロトコルのコアが並びを見終えた回数 */

void smb_svc_cmem(cmem_t *m)
{
    uint32_t n = SMB_SLOTS_PER_CORE * m->ncores;
    if (n < SMB_SLOTS) n = SMB_SLOTS;
    n = (n + 63u) & ~63u;
    if (m->base) { s_nparts = m->ncores; s_nslots = n; }
    CMEM(m, s_ctl, 1u, "SMB の分け前の止め方");
    CMEM(m, s_part, m->ncores, "SMB の接続の分け前");
    CMEM(m, s_slots, n, "SMB の要求の枠");
    smb2_cmem(m, n);
}
static void sst_sum(smb_st_t *t)
{
    uint64_t *const d = (uint64_t *)(void *)t;
    kmemset(t, 0, sizeof(*t));
    for (uint32_t i = 0; i < s_nparts; i++) {
        const uint64_t *const v = (const uint64_t *)(const void *)&s_part[i].s;
        for (uint32_t k = 0; k < sizeof(*t) / 8u; k++) if (k < SST_SUMS) d[k] += v[k]; else if (v[k] > d[k]) d[k] = v[k];
    }
}

static void part_add(smb_part_t *p, unsigned k, uint64_t us) { p->cur_us[k] += (uint32_t)us; }
static void proc_note(smb_part_t *p, unsigned cmd, uint64_t us)
{
    if (cmd > 19u) cmd = 19u;
    if (us >= 30u) p->s.pslow[cmd]++;
    if (us > p->s.pmax[cmd]) p->s.pmax[cmd] = us;
}
static inline uint32_t conn_ci(const smb_conn_t *c) { return (uint32_t)(c - s_conns); }
static inline void act_set(smb_part_t *p, uint32_t ci) { p->act[ci >> 6] |= 1ull << (ci & 63u); }
static inline int conn_dead(const smb_conn_t *c) { return __atomic_load_n(&c->kill, __ATOMIC_ACQUIRE) == c->gen; }
/* どのコアからも: この接続を持っている分け前に、次の step で見させる */
void smb_svc_kick(uint32_t ci)
{
    if (ci >= SMB_CONNS) return;
    smb_part_t *const p = s_conns[ci].p;
    if (p) __atomic_fetch_or(&p->rd.w[ci >> 6], 1ull << (ci & 63u), __ATOMIC_RELEASE);
}
/* 枠を動かしている分け前(渡した枠はプロトコルのコアのもの)*/
static inline smb_part_t *part_at(const smb_slot_t *sl) { return &s_part[sl->hm ? smp_core_index() : sl->pid]; }

/* 受信のリングに留める WRITE の最小の長さ(区切り I。0 = 留めない = 前の形で写す。`smb hold <バイト>`)*/
static uint32_t   s_hold_min = 8192u;
/* 端で折り返す WRITE も留めるか(区切り O。0 = 前の形で置き場へ写す。`smb holdwrap 0|1`)*/
static uint32_t   s_hold_wrap = 1u;
void smb_svc_set_hold_wrap(uint32_t on) { s_hold_wrap = on; }
uint32_t smb_svc_hold_wrap(void) { return s_hold_wrap; }
/* 写さずに(送信のリングを通さずに)参照で送る応答の最小の長さ(段階 10。0 = いつも写す = 前の形。`smb ref <バイト>`)。
 * 枠は相手が ACK するまで使い回さない */
static uint32_t   s_ref_min = 16384u;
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
/* 応答の置き場を待つ枠の並び(全部のコアで 1 つ。古い順。s_bigw_lock で守る)。やり直すのは、枠を動かしている分け前 */
static smb_slot_t *volatile s_bigw_head;
static smb_slot_t *s_bigw_tail;
static volatile uint32_t s_bigw_lock;

uint32_t smb_svc_iomax(void) { return s_iomax; }
int smb_svc_big_limit(uint32_t mib) { return kbig_limit(&s_big, mib << (20u - SMB_BIG_UNIT_SHIFT)); }
void smb_svc_set_iomax(uint32_t bytes)
{
    if (bytes < SMB_IO_MAX) bytes = SMB_IO_MAX;
    if (bytes > SMB_BIG_IO) bytes = SMB_BIG_IO;
    s_iomax = bytes;
}

/* 欄を空けてから返す(途中でコアが止まっても、片付けが 2 回返さないように)*/
static void big_put(uint8_t **pp, uint32_t len)
{
    uint8_t *const b = *pp;
    if (b == NULL) return;
    *(uint8_t *volatile *)pp = NULL;
    kbig_free(&s_big, b, len);
}
static void big_req_done(smb_slot_t *sl)
{
    if (sl->big_req == NULL) return;
    sl->rqp = sl->req;
    big_put(&sl->big_req, sl->big_req_len);
}

static void big_all_done(smb_slot_t *sl)
{
    big_req_done(sl);
    big_put(&sl->big_rep, sl->big_rep_len);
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
    big_put(&sl->big_rep, sl->big_rep_len);
    sl->big_rep = p;
    sl->big_rep_len = len;
    sl->rp = p;
    sl->rep_cap = body_need;
    part_at(sl)->s.big_rep_n++;
    return 0;
}

/* 持ったまま止まったコアから取り上げたら、並びは書きかけかもしれない: 待っている印のある枠から作り直す(順は枠の番号になる)*/
static void bigw_take(void)
{
    if (!klock_take(&s_bigw_lock)) return;
    smb_slot_t *h = NULL, *t = NULL;
    for (uint32_t i = 0; i < s_nslots; i++) {
        smb_slot_t *const x = &s_slots[i];
        if (x->bigw == 0u) continue;
        x->big_next = NULL;
        if (t) t->big_next = x; else h = x;
        t = x;
    }
    s_bigw_head = h;
    s_bigw_tail = t;
}
void smb_svc_big_wait(smb_slot_t *sl, uint32_t body_need)
{
    smb_part_t *const p = part_at(sl);
    sl->big_need = body_need;
    bigw_take();
    sl->big_next = NULL;
    sl->bigw = sl->hm ? BIGW_ROLE : (uint8_t)(p->id + 1u);   /* ロックの中で: 先に付けると、並びを作り直したコアがこの枠も入れ、下でもう一度入る(並びが輪になる)*/
    if (s_bigw_tail) s_bigw_tail->big_next = sl; else s_bigw_head = sl;
    s_bigw_tail = sl;
    /* 借りてよいのは並びの頭だけ(kbig が覚える「待つ者」を頭にする)。kbig に任せると、並びの後ろの者が待つ者になったとき、
     * 頭はその者に譲り続け、その者は頭の後ろで待ち続けて止まる(置き場を使い切らせる試験で踏んだ)*/
    __atomic_store_n(&s_big.waiter, s_bigw_head, __ATOMIC_RELEASE);
    klock_give(&s_bigw_lock);
    p->s.big_rep_wait++;
}

/* 置き場を待っている READ を、並んだ順にやり直す(smb_step の頭)。頭がほかの分け前の枠なら、その分け前がする */
static void big_wait_step(uint32_t who)
{
    for (;;) {
        if (__atomic_load_n(&s_bigw_head, __ATOMIC_ACQUIRE) == NULL) return;
        bigw_take();
        smb_slot_t *const sl = s_bigw_head;
        if (sl == NULL || sl->bigw != who) { klock_give(&s_bigw_lock); return; }
        __atomic_store_n(&s_big.waiter, sl, __ATOMIC_RELEASE);
        if (!kbig_can(&s_big, SMB_REP_BODY + sl->big_need, sl)) { klock_give(&s_bigw_lock); return; }
        if (who == BIGW_ROLE) smb_svc_running(sl);
        s_bigw_head = sl->big_next;
        if (s_bigw_head == NULL) s_bigw_tail = NULL;
        sl->big_next = NULL;
        sl->bigw = 0;
        klock_give(&s_bigw_lock);
        smb2_resume(sl);
        if (sl->st != SL_LATER) kbig_forget(&s_big, sl);   /* 借りずに終えた(閉じた・誤り)*/
    }
}

/* ---- 並び(多くのコアが積み、1 つのコアが全部取る)。取ると古い順に直す ---- */
static void stack_push(smb_slot_t *volatile *h, smb_slot_t *s)
{
    smb_slot_t *o = __atomic_load_n(h, __ATOMIC_RELAXED);
    do { s->hnext = o; } while (!__atomic_compare_exchange_n(h, &o, s, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED));
}
static smb_slot_t *stack_take(smb_slot_t *volatile *h)
{
    if (__atomic_load_n(h, __ATOMIC_RELAXED) == NULL) return NULL;
    smb_slot_t *s = __atomic_exchange_n(h, NULL, __ATOMIC_ACQUIRE), *r = NULL;
    while (s) { smb_slot_t *const n = s->hnext; s->hnext = r; r = s; s = n; }
    return r;
}
static void list_join(smb_slot_t **l, smb_slot_t *n)
{
    if (n == NULL) return;
    if (*l == NULL) { *l = n; return; }
    smb_slot_t *t = *l;
    while (t->hnext) t = t->hnext;
    t->hnext = n;
}

/* ---- 枠 ---- */
static smb_slot_t *slot_get(smb_conn_t *c)
{
    smb_part_t *const p = c->p;
    uint32_t i = s_nslots;
    while (p->hint_n) {
        p->hint_n--;
        const uint32_t h = p->hint[--p->hint_h % PART_HINTS];
        if (kpool_claim(s_slot_bm, h)) { i = h; break; }
    }
    if (i == s_nslots) i = kpool_take(s_slot_bm, s_nslots, p->id % (s_nslots / 64u));
    if (i == s_nslots) return NULL;
    smb_slot_t *const sl = &s_slots[i];
    sl->at = AT_MINE;
    sl->mark = 0;
    sl->hm = 0;
    sl->mv = 0;
    sl->bigw = 0;
    sl->st = SL_RECV;
    sl->ci = conn_ci(c);
    sl->gen = c->gen;
    sl->orphan = 0;
    sl->hs = sl->keep = sl->fenced = 0;
    sl->old_logged = 0;
    sl->cmd = 0xFFFFu;
    sl->mid = 0;
    sl->t_get = timer_now();
    sl->qnext = NULL;
    sl->rep_len = 0;
    sl->tail_len = 0;
    sl->rqp = sl->req;
    sl->hq = NULL;
    sl->aq = NULL;
    sl->rq2 = NULL;
    sl->rp = sl->rep;
    sl->rep_cap = SMB_REP_MAX;
    sl->big_req = sl->big_rep = NULL;
    sl->big_next = NULL;
    sl->r.ai = 0;
    __atomic_store_n(&sl->pid, p->id, __ATOMIC_RELEASE);
    sl->cp = NULL;
    sl->cn = c->slots;
    if (c->slots) c->slots->cp = sl;
    c->slots = sl;
    c->nslots++;
    if (++p->used > p->s.used_max) p->s.used_max = p->used;
    return sl;
}
/* 接続の並びから外す(持ち主なしにする)*/
static void slot_unlink(smb_slot_t *sl)
{
    if (sl->orphan) return;
    smb_conn_t *const c = &s_conns[sl->ci];
    if (sl->cp) sl->cp->cn = sl->cn; else c->slots = sl->cn;
    if (sl->cn) sl->cn->cp = sl->cp;
    sl->cn = sl->cp = NULL;
    c->nslots--;
    sl->orphan = 1;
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
    if (!sl->orphan && c->st == SC_ACTIVE && c->gen == sl->gen && c->q == q) {   /* 持ち主のある枠は、接続と同じコア */
        c->hold[sl->hidx].done = 1;
        while (c->hold_n && c->hold[c->hold_h].done) {
            c->hold_h = (c->hold_h + 1u) % SMB_SLOTS_PER_CONN;
            c->hold_n--;
        }
        hold_release(c);
    }
    tcpq_unhold(q);   /* この後 q に触らない */
}

/* 枠の持っているものを返して、枠を空きにする(分け前の数え・手がかりは触らない。片付けからも呼ぶ)*/
static void slot_free(smb_slot_t *sl)
{
    if (sl->w.krb) { krb5_ap_end(sl->w.krb - 1); sl->w.krb = 0; }   /* 段階 14.2: 使わずに終わった Kerberos の検証の文脈 */
    big_all_done(sl);
    smb2_slot_end(sl);
    sl->st = SL_FREE;
    __atomic_store_n(&sl->pid, P_NONE, __ATOMIC_RELEASE);
    kpool_put(s_slot_bm, sl->idx);
}
static void slot_put(smb_slot_t *sl)
{
    smb_part_t *const p = &s_part[sl->pid];
    hold_done(sl);
    slot_unlink(sl);
    slot_free(sl);
    p->used--;
    p->hint[p->hint_h++ % PART_HINTS] = (uint16_t)sl->idx;
    if (p->hint_n < PART_HINTS) p->hint_n++;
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
/* 接続の番号をプロトコルのコアへ返す(セッションの片付けと、安定記憶の接続の記録を消すのは、そこがする)*/
static void conn_return(smb_conn_t *c)
{
    smb_part_t *const p = c->p;
    const uint32_t ci = conn_ci(c);
    __atomic_store_n(&c->st, SC_FREE, __ATOMIC_RELEASE);
    __atomic_fetch_and(&p->mine[ci >> 6], ~(1ull << (ci & 63u)), __ATOMIC_ACQ_REL);
    p->act[ci >> 6] &= ~(1ull << (ci & 63u));
    __atomic_sub_fetch(&p->nlive, 1u, __ATOMIC_ACQ_REL);
    __atomic_fetch_or(&s_closed[ci >> 6], 1ull << (ci & 63u), __ATOMIC_ACQ_REL);   /* この後 c に触らない */
    __atomic_store_n(&s_closed_any, 1u, __ATOMIC_RELEASE);
}
static void conn_close(smb_conn_t *c, uint64_t *why)
{
    const uint64_t tq = timer_now();
    smb_part_t *const p = c->p;
    (*why)++;
    tcpq_close(c->q, 0);   /* 閉じ終えるのは網のコア。この接続の枠はすぐ使い回せる */
    c->q = NULL;
    c->st = SC_FREE;
    for (smb_slot_t *sl = c->slots, *n; sl; sl = n) {
        n = sl->cn;
        if (sl->st == SL_PROC || sl->st == SL_LATER) { slot_unlink(sl); p->s.orphaned++; }
        else if (sl->st == SL_ACK) slot_unlink(sl);   /* TCP が読み終えるまで残す(ack_poll で返す)*/
        else slot_put(sl);
    }
    c->rx_slot = NULL;
    c->hold_h = c->hold_n = 0;   /* 留めている持ち主の無い枠は、完了で数(tcpq の holds)だけを減らす */
    c->txq_head = c->txq_tail = NULL;
    c->wq_head = c->wq_tail = NULL;
    c->tx_off = 0;
    conn_return(c);
    part_add(p, PT_CLOSE, get_us_from(tq));
}

int smb_svc_conn_alive(uint32_t ci, uint32_t gen)
{
    return ci < SMB_CONNS && __atomic_load_n(&s_conns[ci].st, __ATOMIC_ACQUIRE) == SC_ACTIVE && s_conns[ci].gen == gen && !conn_dead(&s_conns[ci]);
}

void smb_svc_local(uint32_t ci, uint32_t *ip) { *ip = ci < SMB_CONNS ? s_conns[ci].lip : 0u; }

void smb_svc_remote(uint32_t ci, uint32_t *ip) { *ip = ci < SMB_CONNS ? s_conns[ci].rip : 0u; }

/* 接続のコア → プロトコルのコア。渡した後は、返ってくるまで枠の中身に触らない(接続の側の欄 cn・cp・orphan のほかは)*/
static void slot_send_home(smb_slot_t *sl)
{
    s_part[sl->pid].s.homed++;
    sl->fenced = 0;
    if (!sl->orphan) {   /* 接続のコアだけが書く(引き取った枠には、もう接続が無い)*/
        smb_conn_t *const c = &s_conns[sl->ci];
        sl->fenced = 1;
        __atomic_store_n(&c->fin, c->fin + 1u, __ATOMIC_RELEASE);
    }
    sl->hs = 0;
    sl->t_home = timer_now();
    vsec_point();
    vfs_done_passed();
    __atomic_store_n(&sl->at, AT_SENT, __ATOMIC_RELEASE);
    stack_push(&s_home, sl);
}
/* 応答を並べる(FS の完了の中からも呼ばれる: TCP には触らない)*/
static void slot_reply(smb_slot_t *sl, uint32_t ret)
{
    if (ret == SMB_MOVE) { slot_send_home(sl); return; }
    smb_part_t *const p = &s_part[sl->pid];
    sl->hm = 0;
    vsec_point();
    vfs_done_passed();
    hold_done(sl);   /* 処理が済んだ = 要求(リングの中かもしれない)はもう読まない(仕上げは応答だけを使う)*/
    big_req_done(sl);
    smb_conn_t *c = &s_conns[sl->ci];
    if (ret == SMB_CLOSE && !sl->orphan && c->st == SC_ACTIVE && c->gen == sl->gen) {
        slot_put(sl);
        conn_close(c, &p->s.closed_proto);
        return;
    }
    if (ret == SMB_FIN && !sl->orphan && c->st == SC_ACTIVE && c->gen == sl->gen) {
        /* 署名 / 暗号の仕上げ: 運び手のジョブで区切って計算する(FS の完了の中ではしない)*/
        sl->st = SL_WORK;
        sl->wnext = NULL;
        if (c->wq_tail) c->wq_tail->wnext = sl; else c->wq_head = sl;
        c->wq_tail = sl;
        act_set(p, sl->ci);
        return;
    }
    if (sl->orphan || ret != 1u || sl->rep_len == 0 || c->st != SC_ACTIVE || c->gen != sl->gen || conn_dead(c)) { slot_put(sl); return; }
    /* 安定記憶の写しは、客に応答が届く前に、書いたプロトコルのコアが確定している(段階 6。smb_svc_done)*/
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
    act_set(p, sl->ci);
}

/* 後で答える要求が済んだ(FS の完了の続きから)。プロトコルのコアで動いていた枠は、接続のコアへ返す */
void smb_svc_done(smb_slot_t *sl, uint32_t ret)
{
    if (sl->at == AT_MINE) { slot_reply(sl, ret); return; }
    smb_part_t *const p = &s_part[sl->pid];
    uint32_t seq, rb;
    (void)vundo_units(smp_core_index(), &seq, &rb);
    __atomic_store_n(&s_run.s, NULL, __ATOMIC_RELEASE);
    sl->ret = ret;
    s_run.seq = seq;
    s_run.ph = 2;
    __atomic_store_n(&s_run.s, sl, __ATOMIC_RELEASE);
    vsec_point();
    vfs_stable_fence();   /* 安定記憶に書いたのはこのコア */
    vfs_done_passed();
    __atomic_store_n(&sl->at, AT_BACK, __ATOMIC_RELEASE);
    stack_push(&p->ret, sl);
    __atomic_store_n(&s_run.s, NULL, __ATOMIC_RELEASE);
}
void smb_svc_running(smb_slot_t *sl) { s_run.ph = 1; __atomic_store_n(&s_run.s, sl, __ATOMIC_RELEASE); }
void smb_svc_running_end(smb_slot_t *sl) { if (s_run.s == sl) __atomic_store_n(&s_run.s, NULL, __ATOMIC_RELEASE); }
/* FS の完了の続きが、独占の間で始められなかった: 次の step で行う */
void smb_svc_later(smb_slot_t *sl)
{
    smb_part_t *const p = &s_part[sl->pid];
    sl->st = SL_LATER;
    sl->wnext = NULL;
    if (p->lat_t) p->lat_t->wnext = sl; else p->lat_h = sl;
    p->lat_t = sl;
    p->s.later++;
}

/* プロトコルのコアで: 渡された要求を動かす。戻り値 = 動かした数 */
static uint32_t home_step(smb_part_t *p0, uint64_t t0)
{
    smb_slot_t *n = __atomic_load_n(&s_home, __ATOMIC_ACQUIRE);
    if (n != NULL) {
        do { __atomic_store_n(&s_hometk, n, __ATOMIC_SEQ_CST); } while (!__atomic_compare_exchange_n(&s_home, &n, NULL, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
        smb_slot_t *r = NULL;
        for (smb_slot_t *x = n; x; x = x->hnext) __atomic_store_n(&x->at, AT_HOME, __ATOMIC_RELEASE);
        __atomic_store_n(&s_hometk, NULL, __ATOMIC_RELEASE);
        while (n) { smb_slot_t *const x = n->hnext; n->hnext = r; r = n; n = x; }   /* 古い順に */
        list_join(&s_homel, r);
    }
    uint32_t done = 0;
    while (s_homel != NULL && !smb2_file_reaping() && (done == 0u || get_us_from(t0) < SMB_STEP_US)) {
        smb_slot_t *const sl = s_homel;
        smb_svc_running(sl);
        sl->hs = 1;
        s_homel = sl->hnext;
        smb_conn_t *const c = &s_conns[sl->ci];   /* 番号は、閉じてもプロトコルのコアが片付けるまで使い回されない */
        const uint32_t ci = sl->ci, gen = sl->gen;
        const int fenced = sl->fenced;
        sl->fenced = 0;
        if (fenced && c->gen == gen) {
            s_run.fgen = gen;
            s_run.fval = c->fout + 1u;
            __atomic_store_n(&s_run.fci, ci + 1u, __ATOMIC_RELEASE);
        }
        const uint64_t t = timer_now();
        const uint32_t ret = smb2_home(sl);
        const uint64_t u = get_us_from(t);
        smb_svc_running_end(sl);
        if (ret != SMB_PENDING) smb_svc_done(sl, ret);   /* この後 sl に触らない */
        if (s_run.fci != 0u) {
            __atomic_store_n(&c->fout, s_run.fval, __ATOMIC_RELEASE);
            smb_svc_kick(ci);
            __atomic_store_n(&s_run.fci, 0u, __ATOMIC_RELEASE);
        }
        if (u > p0->s.home_max_us) p0->s.home_max_us = u;
        p0->s.home_run++;
        done++;
    }
    __atomic_store_n(&s_round, s_round + 1u, __ATOMIC_RELEASE);
    return done;
}
/* 接続のコアで: 返ってきた枠を受け取る */
static uint32_t ret_step(smb_part_t *p, uint64_t t0)
{
    list_join(&p->retl, stack_take(&p->ret));
    uint32_t done = 0;
    while (p->retl != NULL && (done == 0u || get_us_from(t0) < SMB_STEP_US)) {
        smb_slot_t *const sl = p->retl;
        p->retl = sl->hnext;
        sl->hnext = NULL;
        __atomic_store_n(&sl->at, AT_MINE, __ATOMIC_RELEASE);
        slot_reply(sl, sl->ret);
        done++;
    }
    return done;
}

/* 閉じてほしい、と印を付ける(待たない)*/
static void conn_kill(smb_conn_t *c)
{
    __atomic_store_n(&c->kill, c->gen, __ATOMIC_RELEASE);
    smb_svc_kick(conn_ci(c));
}
extern int g_smb2_nodurable;
/* プロトコルのコアで。相方へ「返した」と知らせる前に、そのセッションの開いたものを閉じ終える。TCP を閉じるのは接続のコアが後でする */
uint32_t smb_svc_drop_ip(uint32_t ip)
{
    uint32_t n = 0;
    vsec_excl_begin();
    g_smb2_nodurable = 1;
    for (unsigned k = 0; k < SMB_CONNS; k++) {
        smb_conn_t *const c = &s_conns[k];
        if (__atomic_load_n(&c->st, __ATOMIC_ACQUIRE) != SC_ACTIVE || c->lip != ip) continue;
        conn_kill(c);
        smb2_conn_gone(k, c->gen);
        n++;
    }
    g_smb2_nodurable = 0;
    smb2_file_reap_all();
    vsec_excl_end();
    return n;
}

uint32_t smb_svc_drop(void)
{
    uint32_t n = 0;
    for (unsigned k = 0; k < SMB_CONNS; k++) {
        if (__atomic_load_n(&s_conns[k].st, __ATOMIC_ACQUIRE) != SC_ACTIVE) continue;
        conn_kill(&s_conns[k]);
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
        if (room == 0u) { c->p->s.tx_wait++; return 1; }
        if (chunk > room) chunk = room;
        if (chunk > SMB_TX_CHUNK) chunk = SMB_TX_CHUNK;   /* 1 回の写しを短く(step の時間の区切り)*/
        if (tcpq_send(c->q, p + *off, chunk) < 0) return -1;
        *off += chunk;
    }
    return 0;
}

static int conn_flush(smb_conn_t *c, uint64_t t0)
{
    smb_part_t *const p = c->p;
    while (c->txq_head) {
        smb_slot_t *sl = c->txq_head;
        if (c->tx_off == 0u && s_ref_min != 0u && sl->rep_len >= s_ref_min) {
            /* 写さずに参照で送る(段階 10): 枠は ACK まで残す(ack_poll で返す)*/
            uint32_t t;
            if (tcpq_send_ref(c->q, sl->rp + sl->rep_off, sl->rep_len, &t) != 0) { p->s.ref_full++; return 1; }
            c->txq_head = sl->qnext;
            if (c->txq_head == NULL) c->txq_tail = NULL;
            sl->st = SL_ACK;
            sl->aq = c->q;
            sl->aticket = t;
            sl->qnext = p->ackq;
            p->ackq = sl;
            p->s.ref_sent++;
            p->s.ref_bytes += sl->rep_len;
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
    smb_part_t *const p = c->p;
    sl->st = SL_PROC;
    const unsigned cmd = sl->plain_len >= 64u ? (unsigned)(sl->msg[12] | (sl->msg[13] << 8)) : 18u;
    sl->cmd = (uint16_t)cmd;
    sl->mid = sl->plain_len >= 64u ? kld_le64(sl->msg + 24) : 0u;
    const uint64_t tp = timer_now();
    const uint32_t ret = smb2_process(sl);
    vsec_point();   /* 渡す・送る前に確定する(vfs_undo.h)*/
    const uint64_t up = get_us_from(tp);
    if (up > p->s.max_proc_us) p->s.max_proc_us = up;
    part_add(p, PT_PROC, up);
    proc_note(p, cmd < 19u ? cmd : 18u, up);
    if (ret != SMB_PENDING) slot_reply(sl, ret);
}

/* 準備 / 仕上げの仕事を時間の許す限り進める。-1 = 接続を閉じた */
static int work_step(smb_conn_t *c, uint64_t t0)
{
    smb_part_t *const p = c->p;
    while (c->wq_head && get_us_from(t0) < SMB_STEP_US) {
        smb_slot_t *sl = c->wq_head;
        const int prep = sl->w.kind == 1 || sl->w.kind == 3;
        if (prep && __atomic_load_n(&c->fout, __ATOMIC_ACQUIRE) != c->fin) break;   /* 前の要求がプロトコルのコアで始まるのを待つ(始まれば印が立つ)*/
        const uint64_t tw = timer_now();
        const int r = sl->w.kind == 3 ? 0 : prep ? smb2_prep_step(sl, t0, SMB_STEP_US - 10u) : smb2_fin_step(sl, t0, SMB_STEP_US - 10u);
        const uint64_t uw = get_us_from(tw);
        if (uw > p->s.max_work_us) p->s.max_work_us = uw;
        part_add(p, PT_WORK, uw);
        p->s.work_calls++;
        if (r == 1) break;
        c->wq_head = sl->wnext;
        if (c->wq_head == NULL) c->wq_tail = NULL;
        if (prep) {
            if (r < 0) { slot_put(sl); conn_close(c, &p->s.closed_proto); return -1; }
            if (sl->w.enc) hold_done(sl);   /* 暗号は解き終えた(msg は plain か借りた置き場): リングの留めを外す(区切り M)*/
            process(c, sl);
            if (c->st != SC_ACTIVE) return -1;
            /* 処理で知らせ(ブレーク)が生まれた: 次の要求より先に送る(呼び手の async_step が作る)*/
            if (smb2_async_ready(conn_ci(c), c->gen)) break;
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
    const uint32_t ci = conn_ci(c);
    smb_part_t *const p = c->p;
    int n = 0;
    while (get_us_from(t0) < SMB_STEP_US && !smb2_file_reaping() && smb2_async_ready(ci, c->gen)) {
        if (c->nslots + 1u >= SMB_SLOTS_PER_CONN) { p->s.conn_slot_wait++; break; }   /* 受ける枠を 1 つ残す */
        smb_slot_t *sl = slot_get(c);
        if (sl == NULL) { p->s.slot_wait++; break; }
        sl->st = SL_PROC;
        sl->cmd = 0xFFFEu;
        const uint64_t tp = timer_now();
        const uint32_t ret = smb2_async_run(sl);
        vsec_point();
        const uint64_t up = get_us_from(tp);
        if (up > p->s.max_proc_us) p->s.max_proc_us = up;
        proc_note(p, 19u, up);
        part_add(p, PT_PROC, up);
        p->s.async_runs++;
        n++;
        if (ret == 0u) p->s.idle_runs++;   /* 何も作らなかった(数えと鎖が合っていない疑い)*/
        if (ret != SMB_PENDING) slot_reply(sl, ret);
        if (c->st != SC_ACTIVE) return -1;
    }
    return n;
}

/* 1 つの接続を進める。戻り値 = 仕事をした(-1 = 閉じた)*/
static int conn_step(smb_conn_t *c, uint64_t t0)
{
    smb_part_t *const p = c->p;
    if (conn_dead(c)) { conn_close(c, &p->s.closed_err); return -1; }   /* 閉じてほしい(smb_svc_drop)*/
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
        if (us > p->s.max_send_us) p->s.max_send_us = us;
        part_add(p, PT_SEND, us);
        if (f < 0) { conn_close(c, &p->s.closed_err); return -1; }
    }
    if (tcpq_dead(c->q)) { conn_close(c, &p->s.closed_rst); return -1; }
    int done = 0;
    while (done < 4 && get_us_from(t0) < SMB_STEP_US && !smb2_file_reaping() && __atomic_load_n(&c->fout, __ATOMIC_ACQUIRE) == c->fin) {
        /* 前の要求の処理で生まれた知らせ(ブレーク)とやり直しを、次の要求の応答より先に送る。ブレークを起こした
         * 要求の後ろの要求の応答が知らせを追い越すと、客は知らせを受ける前に次へ進む(smb2.lease.rename_wait。
         * 網を複数のコアにすると RENAME と次の CREATE が 1 回の受信で揃って届く)。作れなければ(枠が無い)受けるのを止める */
        if (smb2_async_ready(conn_ci(c), c->gen)) {
            const int a = async_step(c, t0);
            if (a < 0) return -1;
            worked += a;
            if (smb2_async_ready(conn_ci(c), c->gen)) break;
        }
        /* 枠はデータが届いてから取る(何もしていない接続が大きな枠を握らないように。接続が多いとき枠が足りなくなる)*/
        if (c->rx_slot == NULL && c->rx_off < c->rx_len) {
            if (c->nslots >= SMB_SLOTS_PER_CONN) { p->s.conn_slot_wait++; break; }
            c->rx_slot = slot_get(c);
            if (c->rx_slot == NULL) { p->s.slot_wait++; break; }
            c->hdr_got = 0;
            c->need = c->got = 0;
        }
        if (c->rx_off >= c->rx_len) {
            const uint64_t tr = timer_now();
            /* 大きい要求を受けている間は 1 回に 32 KiB まで見る(写す回数を減らす)*/
            const uint32_t pk = (c->rx_slot && c->need - c->got > SMB_RX) ? 32768u : SMB_RX;
            const int n = tcpq_peek(c->q, &c->rx, pk);
            if (n == 0) { conn_close(c, &p->s.closed_fin); return -1; }
            if (n < 0) break;
            const uint64_t ur = get_us_from(tr);
            if (ur > p->s.max_recv_us) p->s.max_recv_us = ur;
            part_add(p, PT_RECV, ur);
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
                conn_close(c, &p->s.closed_bad);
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
            if (avail < 16u) { p->s.hold_wait++; break; }   /* コマンドを見るまで待つ */
            const uint8_t *m = tcpq_rx_ptr(c->q);
            const int enc = s_hold_enc != 0u && kmemcmp(m, "\xFDSMB", 4) == 0 && !wrap;
            /* 折り返すのは、署名の無い 1 つだけの WRITE で、端がデータの中にあるときだけ(頭は 1 片で読める。データは FS が 2 片で受ける)*/
            const int wr = kmemcmp(m, "\xFESMB", 4) == 0 && (m[12] | (m[13] << 8)) == 0x0009 &&
                (!wrap || ((kld_le32(m + 16) & 0x8u) == 0u && kld_le32(m + 20) == 0u && kld_le16(m + 64) == 49u &&
                           kld_le16(m + 66) <= contig && kld_le16(m + 66) + (uint64_t)kld_le32(m + 68) >= contig &&
                           kld_le16(m + 66) + (uint64_t)kld_le32(m + 68) <= c->need));
            if (enc || wr) {   /* SMB2 WRITE か暗号の頭 */
                if (avail < c->need) { p->s.hold_wait++; break; }   /* 届き切るのを待つ(届けば網のコアが印を立てる)*/
                if (enc && c->need > SMB_REQ_MAX) {   /* 解いた先(plain に入らない): 共有の置き場から借りる。無ければ待つ */
                    uint8_t *bp = kbig_alloc(&s_big, c->need, sl);
                    if (bp == NULL) { p->s.big_rx_wait++; break; }
                    sl->big_req = bp;   /* rqp はリングを指したまま(smb2_prep_step が big_req へ解く)*/
                    sl->big_req_len = c->need;
                    p->s.big_rx++;
                }
                const uint32_t idx = (c->hold_h + c->hold_n) % SMB_SLOTS_PER_CONN;
                c->hold[idx].start = tcpq_rd_pos(c->q);
                c->hold[idx].done = 0;
                c->hold_n++;
                tcpq_skip(c->q, c->need);
                tcpq_hold(c->q);
                sl->rqp = (uint8_t *)(uintptr_t)m;
                sl->hq = c->q;
                sl->hidx = idx;
                c->got = c->need;
                c->rx_len = c->rx_off = 0;   /* 見ていた区間は読んだ位置より前になった: 次は見直す */
                if (enc) p->s.held_enc++;
                else p->s.held++;
                if (wrap) {
                    sl->rq2 = tcpq_rx_base(c->q);
                    sl->rsplit = contig;
                    p->s.held_wrap++;
                }
            }
        }
        /* 枠の置き場に入らない要求(大きい WRITE): 共有の置き場から借りる。無ければ受けるのを止めて待つ */
        if (c->need > SMB_REQ_MAX && sl->rqp == sl->req) {
            uint8_t *bp = kbig_alloc(&s_big, c->need, sl);
            if (bp == NULL) { p->s.big_rx_wait++; break; }
            sl->big_req = bp;
            sl->big_req_len = c->need;
            sl->rqp = bp;
            p->s.big_rx++;
        }
        uint32_t k = c->rx_len - c->rx_off;
        if (k > c->need - c->got) k = c->need - c->got;
        const uint64_t tc = timer_now();
        kmemcpy(sl->rqp + c->got, c->rx + c->rx_off, k);
        part_add(p, PT_COPY, get_us_from(tc));
        c->got += k;
        c->rx_off += k;
        tcpq_skip(c->q, k);
        rx_done(c);
        if (c->got < c->need) continue;
        /* 要求が揃った */
        c->rx_slot = NULL;
        c->msgs++;
        p->s.msgs++;
        done++;
        sl->msg_len = c->need;
        const uint64_t tb = timer_now();
        const int pr = smb2_prep_begin(sl);
        part_add(p, PT_PREP, get_us_from(tb));
        if (pr < 0) { slot_put(sl); conn_close(c, &p->s.closed_proto); return -1; }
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
    if (tcpq_rx_pending(c->q) || conn_dead(c)) return 1;
    return smb2_async_ready(conn_ci(c), c->gen);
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
        tcpq_conn_t *q = tcpq_accept_n(s_lis.listener, NULL, 0u, 0u, NULL);   /* 印は立てない(断り口は毎 step 見る。高々 4 本)*/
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
static void ack_poll(smb_part_t *p)
{
    smb_slot_t **pp = &p->ackq;
    while (*pp != NULL) {
        smb_slot_t *const sl = *pp;
        if (!tcpq_ref_done(sl->aq, sl->aticket)) { pp = &sl->qnext; continue; }
        *pp = sl->qnext;
        tcpq_conn_t *const q = sl->aq;
        sl->aq = NULL;
        tcpq_unhold(q);   /* この後 q に触らない */
        slot_put(sl);
    }
}

/* プロトコルのコアで: 閉じた接続のセッションを片付け、番号を空きに戻す */
static void closed_collect(uint64_t t0)
{
    if (__atomic_load_n(&s_closed_any, __ATOMIC_RELAXED) == 0u) return;
    (void)__atomic_exchange_n(&s_closed_any, 0u, __ATOMIC_ACQ_REL);
    for (unsigned w = 0; w < SMB_W; w++) {
        if (__atomic_load_n(&s_closed[w], __ATOMIC_RELAXED) == 0u) continue;
        for (uint64_t m = __atomic_exchange_n(&s_closed[w], 0u, __ATOMIC_ACQ_REL); m; m &= m - 1u) {
            if (get_us_from(t0) >= SMB_STEP_US - 10u) {   /* 残りは次の step */
                __atomic_fetch_or(&s_closed[w], m, __ATOMIC_ACQ_REL);
                __atomic_store_n(&s_closed_any, 1u, __ATOMIC_RELEASE);
                return;
            }
            const uint32_t ci = w * 64u + (uint32_t)__builtin_ctzll(m);
            vsec_excl_begin();
            smb2_conn_gone(ci, s_conns[ci].gen);
            vsec_excl_end();
            vfs_conn_clear(VFS_CONN_SMB0 + ci);
            s_cfree[ci >> 6] |= 1ull << (ci & 63u);
        }
    }
}

/* プロトコルのコアで: 1 つ受けて、受けた網のコアの分け前へ渡す */
static void accept_one(smb_part_t *p0)
{
    uint32_t ci = SMB_CONNS;
    for (unsigned wi = 0; wi < SMB_W && ci == SMB_CONNS; wi++)
        if (s_cfree[wi] != 0u) ci = wi * 64u + (uint32_t)__builtin_ctzll(s_cfree[wi]);
    if (ci == SMB_CONNS) { rej_accept(); return; }   /* 接続の表が一杯: 断り口で受けて答えて閉じる(区切り E)*/
    const uint64_t bit = 1ull << (ci & 63u);
    unsigned k = 0;
    tcpq_conn_t *const q = tcpq_accept_n(s_lis.listener, &p0->rd.w[ci >> 6], bit, sizeof(smb_part_t), &k);
    if (q == NULL) return;
    smb_part_t *const p = &s_part[k < s_nparts ? k : 0u];
    smb_conn_t *const c = &s_conns[ci];
    netaddr_t l, r;
    s_cfree[ci >> 6] &= ~bit;
    conn_rec(VFS_CONN_SMB0 + ci, q);
    tcpq_addr(q, &l, NULL, &r, NULL);
    c->q = q;
    c->lip = ((uint32_t)l.a[0] << 24) | ((uint32_t)l.a[1] << 16) | ((uint32_t)l.a[2] << 8) | l.a[3];
    c->rip = ((uint32_t)r.a[0] << 24) | ((uint32_t)r.a[1] << 16) | ((uint32_t)r.a[2] << 8) | r.a[3];
    c->kill = 0;
    c->fin = c->fout = 0;
    c->gen = ++s_gen;
    if (c->gen == 0) c->gen = ++s_gen;
    c->p = p;
    c->slots = NULL;
    c->rx_len = c->rx_off = 0;
    c->rx_slot = NULL;
    c->txq_head = c->txq_tail = NULL;
    c->wq_head = c->wq_tail = NULL;
    c->tx_off = 0;
    c->nslots = 0;
    c->msgs = c->replies = 0;
    c->hold_h = c->hold_n = 0;
    c->prog_t = timer_now();
    c->stuck_logged = 0;
    c->pend_t = 0;
    p0->s.accepted++;
    if (vsec_enter_wait() == 0) { smb2_conn_open(ci, c->gen); vsec_leave(); }
    /* 渡す: 中身を書き終えてから ACTIVE にし、印を立てる */
    __atomic_add_fetch(&p->nlive, 1u, __ATOMIC_ACQ_REL);
    __atomic_store_n(&c->st, SC_ACTIVE, __ATOMIC_RELEASE);
    __atomic_fetch_or(&p->mine[ci >> 6], bit, __ATOMIC_ACQ_REL);
    __atomic_fetch_or(&p->rd.w[ci >> 6], bit, __ATOMIC_ACQ_REL);
}

/* ---- 止まったコアの分け前の片付け(段階 29.5d。段の説明は rpc_svc.c の lost_step。受信を引き継いだコアで)---- */
static int rec_waited(const smb_part_t *p) { return __atomic_load_n(&s_round, __ATOMIC_ACQUIRE) - p->rec_round >= 2u; }
static void lost_slot(smb_slot_t *sl)
{
    if (sl->r.ai != 0u && vsec_enter_wait() == 0) { smb2_slot_lost(sl); vsec_leave(); }
    sl->hq = NULL;
    sl->aq = NULL;
    slot_free(sl);
}
static void lost_ret(smb_part_t *p)
{
    for (int k = 0; k < 2; k++) {
        smb_slot_t *n = k == 0 ? p->retl : stack_take(&p->ret);
        if (k == 0) p->retl = NULL;
        while (n) {
            smb_slot_t *const sl = n;
            n = sl->hnext;
            tcpq_conn_t *const q = sl->hq;
            sl->at = AT_MINE;
            lost_slot(sl);
            if (q) tcpq_unhold(q);
        }
    }
}
static smb_slot_t *slot_at(const void *a)
{
    const uintptr_t o = (uintptr_t)a - (uintptr_t)s_slots;
    return a != NULL && o < (uintptr_t)s_nslots * sizeof(smb_slot_t) ? &s_slots[o / sizeof(smb_slot_t)] : NULL;
}
static smb_slot_t *slot_of_op(const vfs_op_t *op) { return slot_at(op->slot ? op->slot : (const void *)op); }
static void keep_op(vfs_op_t *op, void *arg)
{
    (void)arg;
    smb_slot_t *const s = slot_of_op(op);
    if (s) s->keep = 1;
}
static void keep_mark(void)
{
    for (uint32_t i = 0; i < s_nslots; i++) s_slots[i].keep = 0;
    vfs_lost_ops_each(keep_op, NULL);
}
static void lost_step(smb_part_t *p)
{
    const unsigned d = p->id;
    switch (p->rec) {
    case 0:
        if (!vfs_core_drained(d) || !rec_waited(p)) return;
        for (uint32_t i = 0; i < s_nslots; i++) if (s_slots[i].pid == d) s_slots[i].mark = __atomic_load_n(&s_slots[i].at, __ATOMIC_ACQUIRE) == AT_BACK;
        p->rec_round = s_round;
        p->rec = 2;
        return;
    case 2:
        if (!rec_waited(p)) return;
        lost_ret(p);
        p->rec = 3;
        return;
    case 3: {
        uint32_t nf = 0, nk = 0, nc = 0;
        keep_mark();
        bigw_take();   /* 応答の置き場を待っていた枠を並びから外す */
        smb_slot_t *h = s_bigw_head, *nh = NULL, *nt = NULL;
        for (smb_slot_t *x = h, *n; x; x = n) {
            n = x->big_next;
            x->big_next = NULL;
            if (x->bigw == d + 1u) { x->bigw = 0; kbig_forget(&s_big, x); continue; }
            if (nt) nt->big_next = x; else nh = x;
            nt = x;
        }
        s_bigw_head = nh;
        s_bigw_tail = nt;
        klock_give(&s_bigw_lock);
        for (uint32_t i = 0; i < s_nslots; i++) {   /* 留めの数を 0 から数え直す */
            const smb_slot_t *const sl = &s_slots[i];
            if (sl->pid != d) continue;
            if (sl->hq) tcpq_holds_drop(sl->hq);
            if (sl->aq) tcpq_holds_drop(sl->aq);
        }
        for (unsigned w = 0; w < SMB_W; w++) for (uint64_t b = p->mine[w]; b; b &= b - 1u) {
            const smb_conn_t *const c = &s_conns[w * 64u + (uint32_t)__builtin_ctzll(b)];
            if (c->q) tcpq_holds_drop(c->q);
        }
        p->used = 0;
        for (uint32_t i = 0; i < s_nslots; i++) {
            smb_slot_t *const sl = &s_slots[i];
            if (sl->pid != d) continue;
            const uint32_t at = __atomic_load_n(&sl->at, __ATOMIC_ACQUIRE);
            if (at == AT_HOME || (at == AT_BACK && !sl->mark) || (at == AT_MINE && sl->keep && sl->st == SL_PROC)) {   /* 最後のもの: 引き取られて続く */
                sl->orphan = 1;
                if (sl->hq) tcpq_hold(sl->hq);
                p->used++;
                nk++;
            } else { lost_slot(sl); nf++; }
        }
        for (unsigned w = 0; w < SMB_W; w++) for (uint64_t b = __atomic_load_n(&p->mine[w], __ATOMIC_ACQUIRE); b; b &= b - 1u) {
            smb_conn_t *const c = &s_conns[w * 64u + (uint32_t)__builtin_ctzll(b)];
            if (c->q) tcpq_close(c->q, 0);
            c->q = NULL;
            c->slots = NULL;
            conn_return(c);
            nc++;
        }
        for (unsigned w = 0; w < SMB_W; w++) p->act[w] = 0;
        p->ackq = NULL;
        p->lat_h = p->lat_t = NULL;
        p->sweep = p->rr = 0;
        p->hint_h = p->hint_n = 0;
        p->rec = 4;
        __atomic_store_n(&p->rdy, 1u, __ATOMIC_RELEASE);
        osal_log(OSAL_LOG_WARN, "smb: 止まったコア %u の接続 %u 本と要求の枠 %u 個を片付けた(動いている %u 個は終わるのを待つ)\n",
                 d, nc, nf, nk);
        return;
    }
    default:
        lost_ret(p);
        if (smp_core_halted(d)) {
            for (unsigned w = 0; w < SMB_W; w++) if (__atomic_load_n(&p->mine[w], __ATOMIC_ACQUIRE) != 0u) { p->rec_round = s_round; p->rec = 0; return; }   /* 行き違いで渡された接続 */
            return;
        }
        /* コアが戻っていれば、渡された接続は切らずに、引き渡すまで待たせる(切ると、客がすぐ繋ぎ直し、その片付けが続いて引き渡しに着かない)*/
        if (!vfs_core_taken(d)) return;
        p->used = 0;   /* コアが戻った: 引き渡す */
        for (uint32_t i = 0; i < s_nslots; i++) p->used += s_slots[i].pid == d;
        __atomic_store_n(&s_adopt[d], 0u, __ATOMIC_RELEASE);
        __atomic_sub_fetch(&s_nadopt, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&p->lost, 0u, __ATOMIC_RELEASE);
        return;
    }
}
/* 網のコア d の停止を引き継いだコアで(tcpq から)*/
static void part_core_lost(unsigned d)
{
    const uint8_t me = (uint8_t)(smp_core_index() + 1u);
    if (d >= s_nparts) return;
    for (unsigned x = 0; x < s_nparts; x++) if (s_adopt[x] == d + 1u) { s_adopt[x] = me; if (s_part[x].rec != 4u) { s_part[x].rec = 0; s_part[x].rec_round = s_round; } }
    if (s_adopt[d] == 0u) __atomic_add_fetch(&s_nadopt, 1u, __ATOMIC_ACQ_REL);
    s_part[d].rec = 0;
    s_part[d].rdy = 0;
    s_part[d].rec_round = s_round;
    __atomic_store_n(&s_part[d].lost, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&s_adopt[d], me, __ATOMIC_RELEASE);
}

/* 引き取り(rpc_svc.c の同じ名前の関数と同じ)*/
static int part_ready(unsigned c)
{
    return c >= s_nparts || s_part[c].job == NULL || (__atomic_load_n(&s_part[c].lost, __ATOMIC_ACQUIRE) && __atomic_load_n(&s_part[c].rdy, __ATOMIC_ACQUIRE));
}
static int part_owns(const vfs_op_t *op) { return slot_at(op) != NULL; }
static void part_taken(vfs_op_t *op)
{
    smb_slot_t *const s = slot_of_op(op);
    if (s == NULL || s->at != AT_MINE || s->pid == P_NONE || s->pid == smp_core_index()) return;
    s_part[s->pid].used--;
    s_part[smp_core_index()].used++;
    __atomic_store_n(&s->pid, (uint8_t)smp_core_index(), __ATOMIC_RELEASE);
}

/* ---- プロトコルのコアの停止(段階 29.6c)。考え方は rpc_svc.c の同じ名前の関数の説明 ---- */
void smb_svc_role_lost(unsigned from)
{
    if (s_role_job == NULL) return;
    smb_slot_t *const tk = s_hometk, *const run = s_run.s;
    const vfs_op_t *const dop = vfs_done_op(from);
    const smb_slot_t *const ds = dop ? slot_at(dop) : NULL;
    uint32_t ph = s_run.ph, seq, rb;
    (void)vundo_units(from, &seq, &rb);
    if (ph == 2u && rb != 0u && rb == s_run.seq) ph = 1;
    s_run.s = NULL;
    if (s_run.fci != 0u) {   /* 始まった数を進めるところだった(同じ値を書くので、済んでいてもよい)*/
        smb_conn_t *const c = &s_conns[s_run.fci - 1u];
        if (c->gen == s_run.fgen) { __atomic_store_n(&c->fout, s_run.fval, __ATOMIC_RELEASE); smb_svc_kick(s_run.fci - 1u); }
        s_run.fci = 0;
    }
    if (tk != NULL) {
        int in = 0;
        for (const smb_slot_t *x = __atomic_load_n(&s_home, __ATOMIC_ACQUIRE); x && !in; x = x->hnext) in = x == tk;
        if (!in) for (smb_slot_t *x = tk; x; x = x->hnext) __atomic_store_n(&x->at, AT_HOME, __ATOMIC_RELEASE);
        s_hometk = NULL;
    }
    keep_mark();
    vfs_fwd_ops_each(keep_op, NULL);   /* 相方へ頼んでいる操作も生きている */
    if (run != NULL && run->keep) ph = 1;
    s_homel = NULL;
    uint32_t nq = 0, nd = 0, nw = 0;
    for (uint32_t i = 0; i < s_nslots; i++) {
        smb_slot_t *const s = &s_slots[i];
        if (s->pid == P_NONE || __atomic_load_n(&s->at, __ATOMIC_ACQUIRE) != AT_HOME || (s == run && ph == 2u)) continue;
        if (s->hs == 0u) {
            smb_slot_t **pp = &s_homel;
            while (*pp && (*pp)->t_home <= s->t_home) pp = &(*pp)->hnext;
            s->hnext = *pp;
            *pp = s;
            nq++;
        } else if ((s == run || s == ds) && !s->keep && s->bigw == 0u) {   /* 途中で失った: 答えずに捨てて、接続を閉じる */
            smb_conn_t *const c = &s_conns[s->ci];
            if (vsec_enter_wait() == 0) { smb2_slot_lost(s); vsec_leave(); }
            if (__atomic_load_n(&c->st, __ATOMIC_ACQUIRE) == SC_ACTIVE && c->gen == s->gen) conn_kill(c);
            smb_svc_done(s, 0u);
            nd++;
        } else nw++;
    }
    if (run != NULL && ph == 2u && run->pid != P_NONE) {
        const uint32_t at = __atomic_load_n(&run->at, __ATOMIC_ACQUIRE);
        if (at == AT_HOME) smb_svc_done(run, run->ret);
        else if (at == AT_BACK) { s_rchk.s = run; s_rchk.t = timer_now(); s_rchk.n = 0; }
    }
    s_cchk_t = timer_now();
    kmemset(s_cchk, 0, sizeof(s_cchk));
    __atomic_store_n(&s_closed_any, 1u, __ATOMIC_RELEASE);
    osal_log(OSAL_LOG_WARN, "smb: 渡された要求を引き継いだ(並べ直した %u、待っている %u、途中で失った %u)\n", nq, nw, nd);
}
static void role_check(void)
{
    if (s_rchk.s != NULL && get_us_from(s_rchk.t) >= 2000u) {
        smb_slot_t *const s = s_rchk.s;
        s_rchk.t = timer_now();
        const uint32_t pid = s->pid;
        if (pid >= s_nparts || __atomic_load_n(&s->at, __ATOMIC_ACQUIRE) != AT_BACK || s_part[pid].lost) s_rchk.s = NULL;
        else if (s_part[pid].ret != NULL || *(smb_slot_t *volatile *)&s_part[pid].retl != NULL) s_rchk.n = 0;
        else if (++s_rchk.n >= 3u) { s_rchk.s = NULL; stack_push(&s_part[pid].ret, s); }
    }
    if (s_cchk_t == 0u || get_us_from(s_cchk_t) < 5000u) return;
    uint32_t left = 0;
    for (uint32_t ci = 0; ci < SMB_CONNS; ci++) {
        smb_conn_t *const c = &s_conns[ci];
        const uint64_t b = 1ull << (ci & 63u);
        const int st = __atomic_load_n(&c->st, __ATOMIC_ACQUIRE);
        if (s_cfree[ci >> 6] & b) { if (c->q != NULL) { tcpq_close(c->q, 0); c->q = NULL; } continue; }   /* 受けたところで止まった */
        int odd = 0;
        if (st == SC_FREE) odd = !(__atomic_load_n(&s_closed[ci >> 6], __ATOMIC_ACQUIRE) & b);
        else if (st == SC_ACTIVE && c->p != NULL) odd = !(__atomic_load_n(&c->p->mine[ci >> 6], __ATOMIC_ACQUIRE) & b);
        if (!odd) { s_cchk[ci >> 6] &= ~b; continue; }
        if (!(s_cchk[ci >> 6] & b)) { s_cchk[ci >> 6] |= b; left = 1; continue; }
        s_cchk[ci >> 6] &= ~b;
        if (st == SC_FREE) {
            if (c->q != NULL) { tcpq_close(c->q, 0); c->q = NULL; }
            __atomic_fetch_or(&s_closed[ci >> 6], b, __ATOMIC_ACQ_REL);
            __atomic_store_n(&s_closed_any, 1u, __ATOMIC_RELEASE);
        } else {
            __atomic_fetch_or(&c->p->mine[ci >> 6], b, __ATOMIC_ACQ_REL);
            __atomic_fetch_or(&c->p->rd.w[ci >> 6], b, __ATOMIC_ACQ_REL);
        }
    }
    s_cchk_t = left ? timer_now() : 0u;
}

/* ---- プロトコルを像へ戻す(core0.c)。rpc_svc.c の同じ名前の関数と同じ ---- */
void smb_svc_quiesce(void)
{
    for (uint32_t i = 0; i < s_nparts; i++) __atomic_store_n(&s_part[i].stopped, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s_stop, 1u, __ATOMIC_RELEASE);
}
int smb_svc_quiesced(void)
{
    if (s_nparts == 0u || s_part[0].job == NULL) return 1;   /* SMB を使っていない */
    for (uint32_t i = 0; i < s_nparts; i++) {
        const smb_part_t *const p = &s_part[i];
        if (__atomic_load_n(&p->lost, __ATOMIC_ACQUIRE) || smp_core_halted(i)) { if (!vfs_core_drained(i)) return 0; }
        else if (!__atomic_load_n(&p->stopped, __ATOMIC_ACQUIRE)) return 0;
    }
    return 1;
}
void smb_svc_reboot(void)
{
    kmemset(s_slot_bm, 0, sizeof(s_slot_bm));
    for (uint32_t i = 0; i < s_nparts; i++) {
        smb_part_t *const p = &s_part[i];
        p->ret = p->retl = p->ackq = p->lat_h = p->lat_t = NULL;
        p->nlive = p->used = p->sweep = p->rr = p->hint_h = p->hint_n = 0;
        for (unsigned w = 0; w < SMB_W; w++) p->rd.w[w] = p->act[w] = p->mine[w] = 0;
        if (p->lost) p->rec = 4;
        p->rec_round = s_round;
    }
    for (uint32_t i = 0; i < s_nslots; i++) { s_slots[i].pid = P_NONE; s_slots[i].st = SL_FREE; s_slots[i].w.krb = 0; }
    __atomic_store_n(&s_stop, 0u, __ATOMIC_RELEASE);
}
/* 自分の分け前の、FS に出したままの要求が無くなれば、止まったと知らせる */
static void part_stop(smb_part_t *p)
{
    if (p->stopped) return;
    for (uint32_t i = 0; i < s_nslots; i++)
        if (s_slots[i].pid == p->id && s_slots[i].at == AT_MINE && s_slots[i].st == SL_PROC && s_slots[i].bigw == 0u) return;
    __atomic_store_n(&p->stopped, 1u, __ATOMIC_RELEASE);
}

/* 後に回した FS の完了の続き */
static void later_step(smb_part_t *p, uint64_t t0)
{
    while (p->lat_h != NULL && get_us_from(t0) < SMB_STEP_US) {
        if (vsec_enter() != 0) return;
        smb_slot_t *const sl = p->lat_h;
        p->lat_h = sl->wnext;
        if (p->lat_h == NULL) p->lat_t = NULL;
        sl->st = SL_PROC;
        smb2_resume(sl);
        vsec_leave();
    }
}

/* 1 回の step の長さを、一番長かった部分と一緒に数える */
static void step_note(smb_part_t *p, uint64_t us)
{
    smb_st_t *const s = &p->s;
    s->all_steps++;
    if (us > s->all_max_us) s->all_max_us = us;
    if (us <= 50u) return;
    s->all_over50++;
    unsigned k = 0;
    for (unsigned i = 1; i < PT_N; i++) if (p->cur_us[i] > p->cur_us[k]) k = i;
    s->ov_part[(uint64_t)p->cur_us[k] * 2u >= us ? k : PT_N]++;
}
/* プロトコルのコアの仕事: 多くの閉じ残し・閉じた接続の回収・受け付け・渡された要求・待つ要求の期限 */
static job_result_t role_step(job_t *self)
{
    (void)self;
    if (s_stop) return JOB_WAITING;
    smb_part_t *const p = &s_part[smp_core_index()];
    const uint64_t t0 = timer_now();
    kmemset(p->cur_us, 0, sizeof(p->cur_us));
    smb2_file_reap(t0);
    const uint64_t tc = timer_now();
    part_add(p, PT_REAP, ticks_to_us(tc - t0));
    closed_collect(t0);
    const uint64_t ta = timer_now();
    part_add(p, PT_CLOSE, ticks_to_us(ta - tc));
    accept_one(p);
    rej_step();
    const uint64_t th = timer_now();
    part_add(p, PT_ACC, ticks_to_us(th - ta));
    (void)home_step(p, t0);
    if (s_bigw_head != NULL && !smb2_file_reaping()) big_wait_step(BIGW_ROLE);
    const uint64_t tk = timer_now();
    part_add(p, PT_PROC, ticks_to_us(tk - th));
    if (vsec_enter_wait() == 0) { smb2_async_tick(); vsec_leave(); }
    part_add(p, PT_TICK, get_us_from(tk));
    if (s_rchk.s != NULL || s_cchk_t != 0u) role_check();
    step_note(p, get_us_from(t0));
    return JOB_WAITING;
}

static job_result_t smb_step(job_t *self)
{
    smb_part_t *const p = (smb_part_t *)self->ctx;
    if (__atomic_load_n(&s_nadopt, __ATOMIC_RELAXED) != 0u && s_stop == 0u) {
        const uint8_t me = (uint8_t)(smp_core_index() + 1u);
        for (uint32_t d = 0; d < s_nparts; d++) if (__atomic_load_n(&s_adopt[d], __ATOMIC_ACQUIRE) == me && d != p->id) lost_step(&s_part[d]);
    }
    if (__atomic_load_n(&p->lost, __ATOMIC_ACQUIRE)) return JOB_WAITING;
    if (__atomic_load_n(&s_stop, __ATOMIC_ACQUIRE)) { part_stop(p); return JOB_WAITING; }
    if (__atomic_load_n(&p->nlive, __ATOMIC_ACQUIRE) == 0u && p->ackq == NULL && p->ret == NULL && p->retl == NULL &&
        p->lat_h == NULL && p->used == 0u) return JOB_WAITING;
    const uint64_t t0 = timer_now();
    kmemset(p->cur_us, 0, sizeof(p->cur_us));
    if (p->ackq != NULL) ack_poll(p);
    if (p->ret != NULL || p->retl != NULL) (void)ret_step(p, t0);
    part_add(p, PT_HEAD, get_us_from(t0));
    const uint64_t tk = timer_now();
    if (p->lat_h != NULL) later_step(p, t0);
    if (s_bigw_head != NULL && !smb2_file_reaping()) big_wait_step(p->id + 1u);
    part_add(p, PT_TICK, get_us_from(tk));
    /* 印の立った接続だけを回る。時間切れで打ち切ったら、次の step はその続きの接続から始める
     * (語の中も。段階 15.2、rpc_svc.c と同じ)。始めの語は 2 回に分けて見る */
    const unsigned w0 = p->rr >> 6;
    const uint64_t from = ~0ull << (p->rr & 63u);
    int over = smb2_file_reaping() != 0u;   /* 片付けの途中: 終わるまで要求を進めない(段階 15.3)*/
    for (unsigned k = 0; k <= SMB_W && !over; k++) {
        const unsigned wi = (w0 + k) % SMB_W;
        const uint64_t part = k == 0 ? from : k == SMB_W ? ~from : ~0ull;
        uint64_t m = p->act[wi];
        if (__atomic_load_n(&p->rd.w[wi], __ATOMIC_RELAXED) != 0u) m |= __atomic_exchange_n(&p->rd.w[wi], 0u, __ATOMIC_ACQUIRE);
        p->act[wi] = m & ~part;
        m &= part;
        while (m != 0u) {
            const unsigned b = (unsigned)__builtin_ctzll(m);
            m &= m - 1u;
            smb_conn_t *cc = &s_conns[wi * 64u + b];
            if (__atomic_load_n(&cc->st, __ATOMIC_ACQUIRE) != SC_ACTIVE || cc->p != p) continue;   /* 前の一生の印 */
            /* 接続 1 本を進める間は、状態に触る区間に居る。独占の間なら、次の step で同じ接続から */
            if (vsec_enter() != 0) { p->act[wi] |= m | 1ull << b; p->rr = wi * 64u + b; p->s.refused++; over = 1; break; }
            const int cr = conn_step(cc, t0);
            vsec_leave();
            if (cr >= 0 && cc->st == SC_ACTIVE && conn_busy(cc)) p->act[wi] |= 1ull << b;
            if (get_us_from(t0) >= SMB_STEP_US || smb2_file_reaping()) { p->act[wi] |= m; p->rr = (wi * 64u + b + 1u) % (SMB_W * 64u); over = 1; break; }
        }
    }
    /* 印の漏れの保険: 生きている接続を少しずつ順に見る。**持っている印の表で生きている接続だけを辿る**(接続の構造体を
     * 順に読むと、1 本 16 KiB 超の 1,088 本を毎 step 触り、接続が少ないときほど全部を舐めて遅くなった)*/
    for (unsigned n = 0, k = 0; !over && n < SMB_SWEEP && k <= SMB_W; k++) {
        const unsigned wi = (p->sweep >> 6) % SMB_W;
        uint64_t m = __atomic_load_n(&p->mine[wi], __ATOMIC_ACQUIRE) & (~0ull << (p->sweep & 63u));
        while (m != 0u && n < SMB_SWEEP) {
            const unsigned b = (unsigned)__builtin_ctzll(m);
            m &= m - 1u;
            const uint32_t ci = wi * 64u + b;
            n++;
            p->sweep = ci + 1u;
            smb_conn_t *sc = &s_conns[ci];
            if (sc->st != SC_ACTIVE) continue;
            if (conn_busy(sc)) act_set(p, ci);
            /* 止まった接続の見張り: 受信が溜まっている(FIN を含む)状態が、見回りで 5 秒続けて見えた。1 本につき 1 回だけ記録する */
            /* 区切り F: 自分の受信の置き場(rx)に読み残しがあるのも溜まっているとみなす(枠が取れずに止まった形も拾う)*/
            const int pend = tcpq_rx_pending(sc->q) || sc->rx_off < sc->rx_len;
            if (!pend) sc->pend_t = 0;
            else if (sc->pend_t == 0u) sc->pend_t = timer_now() | 1u;
            if (pend && !sc->stuck_logged && get_us_from(sc->pend_t) > 5000000u && get_us_from(sc->prog_t) > 5000000u) {
                sc->stuck_logged = 1;
                p->s.stuck++;
                osal_log(OSAL_LOG_WARN, "smb: 接続 %u 世代 %u が止まっている: 枠 %u、受信 %u/%u(組み立て中 %u)、送る %u、仕事 %u、"
                         "要求 %u、応答 %u、送信の空き %u、渡して始まっていない要求 %u\n", ci, sc->gen, sc->nslots, sc->rx_off, sc->rx_len, sc->rx_slot != NULL,
                         sc->txq_head != NULL, sc->wq_head != NULL, sc->msgs, sc->replies, tcpq_send_room(sc->q), sc->fin - sc->fout);
                smb2_conn_debug(ci, sc->gen);
            }
        }
        if (m == 0u) p->sweep = ((wi + 1u) % SMB_W) * 64u;
    }
    p->sweep %= SMB_W * 64u;
    /* 長く返らない枠の見張り(区切り F): 毎 step 枠を 1 つずつ見る。枠は要求 1 つの間だけ持つもので、
     * 待つ要求は枠を放して(park)待つので、10 秒を超えて持たれている枠は FS の完了が来ていないか、漏れている */
    if (!over) {
        smb_slot_t *x = &s_slots[p->slw++ % s_nslots];
        if (x->pid == p->id && x->st != SL_FREE && !x->old_logged && get_us_from(x->t_get) > 10000000u) {
            x->old_logged = 1;
            p->s.slot_old++;
            osal_log(OSAL_LOG_WARN, "smb: 枠 %u が %llu 秒返らない: 状態 %d、接続 %u 世代 %u(いまの世代 %u、持ち主なし %u)、"
                     "コマンド 0x%x、MessageId %llu、仕事 %u\n", x->idx, (unsigned long long)(get_us_from(x->t_get) / 1000000u),
                     x->st, x->ci, x->gen, s_conns[x->ci].gen, x->orphan, x->cmd, (unsigned long long)x->mid, x->w.kind);
            static int s_stall_dumped;   /* FS の待ちを書き出すのは最初の 1 回だけ */
            if (!s_stall_dumped && vfs_stall_hook != NULL) { s_stall_dumped = 1; vfs_stall_hook(); }
        }
    }
    step_note(p, get_us_from(t0));
    return JOB_WAITING;
}

int smb_svc_start(uint16_t port)
{
    if (s_lis.in_use) return 0;
    if (s_nparts == 0u) return -1;
    const int l = tcpq_listen(port);
    if (l < 0) return -1;
    for (unsigned i = 0; i < SMB_CONNS; i++) s_cfree[i >> 6] |= 1ull << (i & 63u);
    for (uint32_t i = 0; i < s_nslots; i++) { s_slots[i].idx = i; s_slots[i].pid = P_NONE; }
    kbig_init(&s_big, s_big_mem, SMB_BIG_POOL, SMB_BIG_UNIT_SHIFT, s_big_map, sizeof(s_big_map) / 8u);
    s_lis.port = port;
    s_lis.listener = l;
    tcpq_on_core_lost(vpart_net_core_lost);
    tcpq_on_core_lost(part_core_lost);
    vfs_lost_hooks(part_ready, part_taken, part_owns);
    if (s_role_job == NULL) s_role_job = job_spawn(role_step, NULL, "smb-role");
    if (s_role_job == NULL) { tcpq_unlisten(l); return -1; }
    job_pin_to_core(s_role_job, smp_core_index());
    for (uint32_t i = s_nparts; i-- > 0u;) {
        smb_part_t *const p = &s_part[i];
        p->id = (uint8_t)i;
        if (p->job != NULL) continue;
        p->job = job_spawn(smb_step, p, "smb-tcp");
        if (p->job == NULL) { tcpq_unlisten(l); return -1; }
        job_pin_to_core(p->job, i);
    }
    s_lis.in_use = 1;
    osal_log(OSAL_LOG_INFO, "smb: TCP %u で待ち受け(要求の上限 %u バイト、枠 %u)\n", port, SMB_REQ_MAX, s_nslots);
    return 0;
}

void smb_svc_show(void)
{
    unsigned act = 0, used = 0, ack = 0;
    smb_st_t s;
    sst_sum(&s);
    for (uint32_t w = 0; w < s_nslots / 64u; w++) used += kpopc64(s_slot_bm[w]);
    for (uint32_t i = 0; i < s_nslots; i++) ack += s_slots[i].pid != P_NONE && s_slots[i].st == SL_ACK;
    for (unsigned k = 0; k < SMB_CONNS; k++) act += s_conns[k].st == SC_ACTIVE;
    osal_log(OSAL_LOG_INFO, "smb: TCP %u: 接続 %llu(いま %u)、閉じた: FIN %llu / RST %llu / 頭が違う %llu / プロトコル %llu / 送れない %llu、"
             "送信の待ち %llu、枠の待ち %llu(接続ごと %llu)、持ち主の無い枠 %llu、枠 %u 個(いま %u、最大 %llu)、"
             "step %llu 回 最大 %llu us 50 us 超 %llu(部分ごとの最大: 受信 %llu / 処理 %llu / 送信 %llu / 暗号の仕事 %llu us、仕事 %llu 回)、待ちのやり直し / 知らせ %llu 回\n",
             s_lis.port, (unsigned long long)s.accepted, act, (unsigned long long)s.closed_fin, (unsigned long long)s.closed_rst,
             (unsigned long long)s.closed_bad, (unsigned long long)s.closed_proto, (unsigned long long)s.closed_err,
             (unsigned long long)s.tx_wait, (unsigned long long)s.slot_wait, (unsigned long long)s.conn_slot_wait, (unsigned long long)s.orphaned,
             s_nslots, used, (unsigned long long)s.used_max,
             (unsigned long long)s.all_steps, (unsigned long long)s.all_max_us, (unsigned long long)s.all_over50,
             (unsigned long long)s.max_recv_us, (unsigned long long)s.max_proc_us, (unsigned long long)s.max_send_us,
             (unsigned long long)s.max_work_us, (unsigned long long)s.work_calls, (unsigned long long)s.async_runs);
    osal_log(OSAL_LOG_INFO, "smb: 受信のリングに留める WRITE と暗号の要求: %u バイト以上(0 = 留めない)、留めた WRITE %llu(うち端で折り返す %llu、"
             "折り返しも留める %u)・暗号 %llu、待った %llu\n", s_hold_min, (unsigned long long)s.held, (unsigned long long)s.held_wrap,
             s_hold_wrap, (unsigned long long)s.held_enc, (unsigned long long)s.hold_wait);
    osal_log(OSAL_LOG_INFO, "smb: 大きい READ / WRITE: 上限 %u バイト、共有の置き場 %u MiB(いま %u / 最大 %u 単位、最大 %u バイト、"
             "借りた %llu・断った %llu・譲った %llu)、大きい要求 %llu(置き場を待った %llu)、大きい応答 %llu(待った %llu、いま待つ %u)\n",
             s_iomax, SMB_BIG_POOL >> 20, s_big.used, s_big.max_used, s_big.max_bytes, (unsigned long long)s_big.allocs,
             (unsigned long long)s_big.fails, (unsigned long long)s_big.yielded, (unsigned long long)s.big_rx,
             (unsigned long long)s.big_rx_wait, (unsigned long long)s.big_rep_n, (unsigned long long)s.big_rep_wait,
             s_bigw_head != NULL);
    osal_log(OSAL_LOG_INFO, "smb: 写さずに参照で送る応答: %u バイト以上(0 = いつも写す)、送った %llu(%llu バイト)、表が一杯で待った %llu、"
             "いま ACK を待つ枠 %u\n", s_ref_min, (unsigned long long)s.ref_sent, (unsigned long long)s.ref_bytes,
             (unsigned long long)s.ref_full, ack);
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
        const int w = ksnprintf(line + n, sizeof(line) - n, " %u:%llu回/最大%lluus", k, (unsigned long long)s.pslow[k], (unsigned long long)s.pmax[k]);
        if (w <= 0 || (uint32_t)w >= sizeof(line) - n) break;
        n += (uint32_t)w;
    }
    osal_log(OSAL_LOG_INFO, "smb: 処理が 30 us 以上(最初のコマンド: 回数 / 最大。19 = 待ちのやり直し):%s\n", n ? line : " なし");
    osal_log(OSAL_LOG_INFO, "smb: 止まった接続 %llu(受信が溜まって 5 秒進まない)、送るものを作れなかった 待ちのやり直し %llu 回、"
             "10 秒を超えて返らない枠 %llu\n", (unsigned long long)s.stuck, (unsigned long long)s.idle_runs, (unsigned long long)s.slot_old);
    for (uint32_t k = 0; k < s_nparts; k++) {   /* 段階 29.5d: 仕事がコアに散っているか */
        const smb_part_t *const p = &s_part[k];
        if (p->s.msgs == 0u && p->s.home_run == 0u && p->nlive == 0u && !p->lost) continue;
        osal_log(OSAL_LOG_INFO, "smb: コア %u の分け前%s: 接続 %u、要求 %llu(プロトコルのコアへ渡した %llu、独占で待った step %llu、続きを後に回した %llu)、"
                 "渡されて動かした %llu(1 件の最大 %llu us)、枠 %u(最大 %llu)、step の最大 %llu us(50 us 超 %llu)\n", k, p->lost ? "(止まっている)" : "", p->nlive,
                 (unsigned long long)p->s.msgs, (unsigned long long)p->s.homed, (unsigned long long)p->s.refused, (unsigned long long)p->s.later,
                 (unsigned long long)p->s.home_run, (unsigned long long)p->s.home_max_us, p->used, (unsigned long long)p->s.used_max,
                 (unsigned long long)p->s.all_max_us, (unsigned long long)p->s.all_over50);
    }
    /* 使っている枠の全部(32 個): 枠が尽きて受けられない形を見分ける */
    for (unsigned i = 0, sn = 0; i < s_nslots && sn < 32u; i++) {
        const smb_slot_t *x = &s_slots[i];
        if (x->pid == P_NONE) continue;
        sn++;
        osal_log(OSAL_LOG_INFO, "smb:   枠 %u: 状態 %d、接続 %u 世代 %u(いまの世代 %u)、持ち主なし %u、コマンド 0x%x、MessageId %llu、"
                 "%llu ms、仕事 %u、居場所 %u 始めた %u\n", i, x->st, x->ci, x->gen, s_conns[x->ci].gen, x->orphan, x->cmd,
                 (unsigned long long)x->mid, (unsigned long long)(get_us_from(x->t_get) / 1000u), x->w.kind, x->at, x->hs);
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
        osal_log(OSAL_LOG_INFO, "smb:   接続 %u 世代 %u: 枠 %u、受信 %u/%u(組み立て中 %u)、送る %u、仕事 %u、要求 %u、応答 %u、渡した %u 始まった %u、未読 %u、死んだ印 %d\n",
                 k, c->gen, c->nslots, c->rx_off, c->rx_len, c->rx_slot != NULL, c->txq_head != NULL, c->wq_head != NULL,
                 c->msgs, c->replies, c->fin, c->fout, c->q ? (unsigned)tcpq_rx_pending(c->q) : 0u, conn_dead(c));
        smb2_conn_debug(k, c->gen);
    }
}

void smb_svc_stat_clear(void)
{
    for (uint32_t i = 0; i < s_nparts; i++) kmemset(&s_part[i].s, 0, sizeof(s_part[i].s));
}
