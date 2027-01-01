/*=================================================================
 * ONC RPC のトランスポート(サーバ)。説明は rpc_svc.h。
 *
 * 段階 3: 呼び出しごとに「枠」(svc_slot_t: 要求・応答・作業の場所と rpc_call_t)を全体の表から取り、
 * 手続きが後で答えられる(FS の非同期の完了を待つ)ようにした。1 本の接続の上で複数の呼び出しが同時に進み、
 * 応答は**終わった順**に送る(RPC は xid で対応を取るので順は問わない。Linux の sunrpc も同じ)。
 *   枠の一生: FREE -> RECV(記録を組み立てる)-> PROC(手続きの中)-> READY(送る順番待ち)-> FREE
 *   接続が閉じたとき PROC の枠は持ち主を外して(orphan)、手続きの完了で捨てる。
 *
 * 段階 29.5b: **接続の仕事(受信・記録の組み立て・RPC の頭と資格・RPCSEC_GSS・TLS・応答)は、接続を受けた網のコアでする。**
 *   - 接続を受けるのはプロトコルのコアだけの仕事で、受けた接続を、そのコアの分け前(svc_part_t)に渡す。渡した後の接続は、
 *     その分け前だけが触る(錠は要らない)。閉じた接続の番号は s_closed の印でプロトコルのコア へ返し、プロトコルのコア が使い回す。
 *   - 分け前の番号はジョブの ctx で決まる。プロトコルのコアの仕事は別のジョブ(rpc-role)で、止まるとほかのコアへ移る(段階 29.6c)。
 *   - 手続きは、どのコアでもよいもの(NFSv3)はそのまま、ほかはプロトコルのコアで動かす: 枠を s_home の並びへ渡し(slot_hand)、
 *     プロトコルのコアが手続きを動かし(home_step)、答えができたら元の分け前の ret の並びへ返す(slot_back)。包みと送りは元のコア。
 *     back channel の呼び出し(プロトコルのコア → 接続のコア)と、その答え(逆)も同じ並びを通る。
 *   - 枠・大きい I/O の置き場・TLS の置き場は全部のコアで 1 つ。空きは原子的な印の表で取る(kpool / kbig)。
 *   - 安定記憶に書くのも確定するのも、プロトコルのコアだけ(接続の記録も、返ってきた番号を見てプロトコルのコア が消す)。
 *   - 分け前のコアが止まったら、受信を引き継いだコアが片付ける(lost_step)。プロトコルのコアが止まっても
 *     同じで、1 つだけの仕事(受け付け・渡された要求)はほかのコアが続ける(rpc_svc_role_lost。段階 29.6c)。途中の変更を元へ戻せないときだけ、
 *     全部の分け前を止めてから像へ戻す(rpc_svc_quiesce → rpc_svc_quiesced → rpc_svc_reboot。core0.c)。
 * ===============================================================*/
#include "rpc_svc.h"
#include "vfs_stable.h"
#include "vfs_fwd.h"
#include "vfs_part.h"
#define VUNDO_SELF
#include "vfs_undo.h"
#include "vfs.h"
#include "rpc.h"
#include "rpc_rm.h"
#include "osal.h"
#include "klib.h"
#include "tcpq.h"
#include "tcp.h"   /* 表示する数(g_tcp_close_*)だけ */
#include "udp.h"
#include "netif.h"
#include "rpc_clnt.h"
#include "tls13.h"
#include "kcmem.h"
#include "kpool.h"

/* TCP の接続は tcpq(網のコアとの間の受信 / 送信のリング、SMP)を通す。閉じるのは網のコアなので、
 * 閉じた接続の枠はすぐ使い回せる(閉じかけの TCP の状態は tcpq の側が持つ)。 */
enum { SC_FREE = 0, SC_ACTIVE = 2 };
enum { SL_FREE = 0, SL_RECV = 1, SL_PROC = 2, SL_READY = 3, SL_ACK = 4, SL_WORK = 5 };   /* WORK = RPCSEC_GSS の区切る仕事の並び(段階 14.3)*/   /* ACK = 写さずに送った応答の ACK を待つ(段階 10)*/

struct svc_conn;
typedef struct svc_part svc_part_t;
#define P_NONE 0xFFu
/* 枠がどちらの側にあるか(段階 29.5b): MINE = 分け前、SENT = プロトコルのコアへ渡した(まだ取られていない)、
 * HOME = プロトコルのコアが取った、BACK = 返した。コアが止まったときの片付けが、触ってよい枠を見分けるのに使う */
enum { AT_MINE = 0, AT_SENT, AT_HOME, AT_BACK };
enum { HK_CALL = 0, HK_REPLY, HK_CB };   /* 並びを通るもの: 手続き、back channel の答え、back channel の呼び出し */

typedef struct svc_slot {
    rpc_call_t       call;
    int              st;
    uint8_t          pid;        /* 持っている分け前(P_NONE = 空き)*/
    uint8_t          kind;       /* HK_* */
    uint8_t          mark;       /* 片付け: 1 回目に見たとき BACK だった */
    volatile uint32_t at;        /* AT_* */
    uint32_t         mlen;       /* HK_REPLY: 記録の長さ、HK_CB: 送る長さ */
    uint64_t         cid;        /* HK_CB: 送る接続 */
    struct svc_slot *hnext;      /* s_home / ret の並び */
    /* プロトコルのコアの停止(段階 29.6c)*/
    uint64_t         t_home;     /* 渡した時刻(動かし始めていないものを、順に並べ直す)*/
    uint8_t          hs;         /* プロトコルのコアで動かし始めた */
    uint8_t          keep;       /* 片付け: FS に出した操作が生きている(引き取られて続く)*/
    uint8_t          drop;       /* 途中で失った: 答えずに捨てる */
    uint8_t          uc;         /* ほかの処理の単位の中で動かした: そのコア + 1(0 = 違う)と、単位の番号(U35)*/
    uint32_t         useq;
    struct svc_slot *cn, *cp;    /* 接続の持つ枠の並び */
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
    volatile int st;          /* プロトコルのコア が ACTIVE に、持っている分け前が FREE にする */
    svc_tcp_t  *srv;
    svc_part_t *p;            /* 持っている分け前(段階 29.5b)*/
    volatile uint32_t kill;   /* この世代の接続を閉じてほしい(rpc_svc_tcp_drop。どのコアからでも)*/
    svc_slot_t *slots;        /* 持っている枠の並び */
    uint32_t    lip;          /* 自分の IPv4 アドレス(0 = IPv6)*/
    rpc_rm_t    rm;
    svc_slot_t *rx_slot;      /* 組み立て中の記録の枠 */
    uint32_t    rx_len, rx_off;
    svc_slot_t *txq_head, *txq_tail;
    svc_slot_t *wq_head, *wq_tail;   /* RPCSEC_GSS の区切る仕事を待つ枠(段階 14.3)*/
    uint32_t    tx_off;       /* 先頭の応答の送った量 */
    uint32_t    nslots;       /* この接続が持っている枠 */
    uint32_t    records, replies;
    volatile uint32_t gen;    /* accept ごとに 1 進める(接続の ID に入れて、使い回しを見分ける)*/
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

/* 待ち受けるポート。触るのはプロトコルのコアだけ */
struct svc_tcp {
    int         in_use;
    uint16_t    port;
    int         listener;
    uint64_t    cfree[(RPC_SVC_CONNS + 63u) / 64u];   /* 空いた接続の番号 */
};
/* 分け前ごと・ポートごとの統計(表示で合計する)*/
typedef struct {
    uint32_t accepted, closed_fin, closed_rst, closed_too_big, closed_frags, closed_err, closed_gss;
    uint32_t tx_wait, slot_wait, conn_slot_wait, orphaned, close_begun, close_done, tls_nomem;
    uint64_t work_calls;
    /* step の中の部分ごとの最大(どこで延びたかを見る)*/
    uint64_t max_recv_us, max_proc_us, max_send_us, max_close_us, max_work_us;
} svc_pst_t;
#define PST_SUMS 14u   /* 初めの uint32_t の数 */
/* 分け前ごとの統計。どれも uint64_t(初めの GST_SUMS 個は合計、残りは最大)*/
typedef struct {
    uint64_t steps, steps_over50, all_steps, all_over50, records, replies, homed, home_run, used_max;
    uint64_t lat_sum_us, lat_n;       /* 記録が揃ってから応答ができるまで */
    uint64_t held, hold_wait, held_wrap;
    uint64_t big_rx, big_rx_wait, big_rep_n, big_rep_fail;
    uint64_t ref_sent, ref_bytes, ref_full, tls_ref, tls_ref_bytes, tls_ref_nobuf;
    uint64_t tls_starts, tls_open, tls_fail, tls_close_notify, tls_work_calls, tls_peek_whole, tls_peek_part, tls_peek_wait;
    uint64_t cb_sent, cb_replies, cb_fail;
    uint64_t step_max_us, all_max_us, max_accept_us, lat_max_us, tls_work_max_us, tls_feed_max_us, home_max_us;
} svc_gst_t;
#define GST_SUMS (offsetof(svc_gst_t, step_max_us) / 8u)

/* 接続の通し番号(ポートの番号 x RPC_SVC_CONNS + 接続の番号)の印の表 */
#define RPC_GN (RPC_SVC_MAX_TCP * RPC_SVC_CONNS)
#define RPC_W  ((RPC_GN + 63u) / 64u)
#define RPC_SWEEP 16u
#define PART_HINTS 16u
_Static_assert((RPC_SVC_CONNS & 63u) == 0u && RPC_SVC_CONNS <= 4096u && RPC_SVC_MAX_TCP <= 16u, "接続の通し番号と ID");

/* 分け前(コアに 1 つ。段階 29.5b)*/
struct svc_part {
    /* 網のコア(読める)と、プロトコルのコア(新しい接続・閉じてほしい)が立てる */
    struct { volatile uint64_t w[RPC_W]; } __attribute__((aligned(64))) rd;
    svc_slot_t *volatile ret __attribute__((aligned(64)));   /* プロトコルのコアから返ってきた枠 */
    volatile uint32_t nlive;         /* 持っている接続の数 */
    volatile uint32_t stopped;       /* 止めてほしい(s_stop)に応えた */
    volatile uint32_t lost;          /* コアが止まっている / 片付けが済んでいない(1 の間、分け前のジョブは何もしない)*/
    /* ここから下は、持ち主のコアだけ(片付けの間は、片付けるコアだけ)*/
    uint8_t     id;
    uint8_t     rec;                 /* 片付けの段 */
    volatile uint8_t rdy;            /* 1 度は片付いた(FS へ出した操作を引き取ってよい)*/
    uint32_t    rec_round;
    uint64_t    act[RPC_W] __attribute__((aligned(64)));   /* 送る応答・読み残し・TLS の仕事 */
    uint64_t    mine[RPC_W];         /* 持っている接続 */
    uint32_t    sweep, rr;           /* rr = 次の step で見始める接続(時間切れで打ち切った続き。段階 15.2)*/
    svc_slot_t *retl;                /* ret から取った分(古い順)*/
    svc_slot_t *ackq;                /* ACK を待つ枠 */
    uint32_t    used;                /* 持っている枠の数 */
    /* 最近返した枠の番号: キャッシュに載っている枠から使う。番号を覚えるだけで、枠を握ってはいない */
    uint16_t    hint[PART_HINTS];
    uint32_t    hint_h, hint_n;
    job_t      *job;
    svc_gst_t   g;
    svc_pst_t   st[RPC_SVC_MAX_TCP];
} __attribute__((aligned(64)));

static svc_tcp_t  s_tcp[RPC_SVC_MAX_TCP];
static uint32_t   s_acc_i;                 /* 次に受け付けを見るポート */
static svc_conn_t s_conns[RPC_GN];
static svc_part_t *s_part;                 /* コアの数だけ(rpc_svc_cmem)*/
static uint32_t   s_nparts, s_nslots;
static svc_slot_t *s_slots;
static uint64_t   s_slot_bm[RPC_SVC_SLOTS_PER_CORE * SMP_MAX_CORES / 64u];
static svc_slot_t *volatile s_home __attribute__((aligned(64)));   /* プロトコルのコアで動かす手続きの並び(どのコアも積む)*/
static svc_slot_t *volatile s_hometk;      /* 並びから取っている途中の頭(途中で止まっても辿れるように)*/
static svc_slot_t *s_homel;                /* そこから取った分(古い順)*/
/* プロトコルのコア = 1 つだけの仕事(渡された手続き・受け付け・UDP)を受け持つコア。その仕事は、分け前とは別のジョブ(段階 29.6c)*/
static volatile uint32_t s_role;
static job_t     *s_role_job;
/* プロトコルのコアが触っている枠。ph 1 = 手続きの中、2 = 答えができて返すところ */
/* seq = 返すところの、確定する前の単位の番号。outer = s を動かす前に動かしていた枠(その単位の中で s を動かした)*/
static struct { svc_slot_t *volatile s, *volatile outer; volatile uint32_t ph, seq; } s_run;
int g_rpc_old_u35;   /* 陰性対照(U35): 単位が確定する前に「動かしている」印を消す(前の形)*/
static struct { svc_slot_t *s; uint64_t t; uint32_t n; } s_rchk;   /* 引き継ぎの後: 返しかけていた枠が並びに載ったか */
static uint64_t   s_cchk_t;                /* 引き継ぎの後: 行き先を失った接続の番号を見る時刻(0 = 見ない)*/
static uint64_t   s_cchk[RPC_W];
static volatile uint64_t s_closed[RPC_W] __attribute__((aligned(64)));   /* 閉じた接続の番号(プロトコルのコアへ返す)*/
static volatile uint32_t s_closed_any;
/* 立て直しの間も読むので、巻き戻す領域の外(コアの数で切り分ける領域)に置く */
typedef struct {
    volatile uint32_t stop;                /* プロトコルの立て直し: 全部の分け前を止める */
    volatile uint32_t nadopt;              /* 片付けている(コアが止まっている)分け前の数 */
    volatile uint8_t  adopt[SMP_MAX_CORES];   /* 止まったコアの分け前を片付けるコア + 1(0 = 無し)*/
} __attribute__((aligned(64))) svc_ctl_t;
static svc_ctl_t *s_ctl;
#define s_stop   (s_ctl->stop)
#define s_nadopt (s_ctl->nadopt)
#define s_adopt  (s_ctl->adopt)
static volatile uint32_t s_round;          /* プロトコルのコアが並びを見終えた回数(片付けが、渡しかけの枠の行き先を確かめるのに使う)*/
#define PST(c) (&(c)->p->st[(c)->srv - s_tcp])
static inline uint32_t conn_gi(const svc_conn_t *c) { return (uint32_t)(c - s_conns); }
static inline void part_act(svc_part_t *p, uint32_t gi) { p->act[gi >> 6] |= 1ull << (gi & 63u); }

void rpc_svc_cmem(cmem_t *m)
{
    uint32_t n = RPC_SVC_SLOTS_PER_CORE * m->ncores;
    if (n < RPC_SVC_SLOTS) n = RPC_SVC_SLOTS;
    n = (n + 63u) & ~63u;
    if (m->base) { s_nparts = m->ncores; s_nslots = n; }
    CMEM(m, s_ctl, 1u, "RPC の分け前の止め方");
    CMEM(m, s_part, m->ncores, "RPC の接続の分け前");
    CMEM(m, s_slots, n, "RPC の呼び出しの枠");
}

/* 並び(多くのコアが積み、1 つのコアが全部取る)。取ると古い順に直して *list の後ろへ足す */
static void stack_push(svc_slot_t *volatile *h, svc_slot_t *s)
{
    svc_slot_t *o = __atomic_load_n(h, __ATOMIC_RELAXED);
    do { s->hnext = o; } while (!__atomic_compare_exchange_n(h, &o, s, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED));
}
static svc_slot_t *stack_take(svc_slot_t *volatile *h)
{
    if (__atomic_load_n(h, __ATOMIC_RELAXED) == NULL) return NULL;
    svc_slot_t *s = __atomic_exchange_n(h, NULL, __ATOMIC_ACQUIRE), *r = NULL;
    while (s) { svc_slot_t *const n = s->hnext; s->hnext = r; r = s; s = n; }
    return r;
}

static rpc_svc_reply_fn s_reply_fn;
static uint32_t s_conn_gen;
static uint32_t   s_max_record = RPC_SVC_MAX_RECORD;
/* 受信のリングに留める記録の最小の長さ(区切り I。0 = 留めない = 前の形で写す。`rpc hold <バイト>`)。小さい記録は写す方が安い */
static uint32_t   s_hold_min = 8192u;
/* 端で折り返す記録も留めるか(区切り O。0 = 前の形で置き場へ写す。`rpc holdwrap 0|1`)*/
static uint32_t   s_hold_wrap = 1u;
void rpc_svc_set_hold_wrap(uint32_t on) { s_hold_wrap = on; }
uint32_t rpc_svc_hold_wrap(void) { return s_hold_wrap; }
/* TLS の受信の暗号文を、受信のリングを指したまま tls13_input に渡すか(段階 10。0 = 前の形で x->ct へ写してから渡す。
 * `rpc tlspeek 0|1`)。tls13_input は入力を指したまま残さない(切れたレコードは自分の rbuf へ写す)ので、渡した分は
 * すぐリングへ返してよい。レコードが丸ごと続いていればその 1 レコードだけを渡し、近道でリングから平文へ直に復号する */
static uint32_t   s_tls_peek = 1u;
void rpc_svc_set_tls_peek(uint32_t on) { s_tls_peek = on; }
uint32_t rpc_svc_tls_peek(void) { return s_tls_peek; }
/* 大きい記録と応答の共有の置き場(段階 10)*/
static uint8_t  s_big_mem[RPC_SVC_BIG_POOL] __attribute__((aligned(4096)));
static uint64_t s_big_map[(RPC_SVC_BIG_POOL >> RPC_SVC_BIG_SHIFT) / 64u + 1u];
static kbig_t   s_big;
static int      s_big_init;
/* 1 = 閉じるときに網のコアで tcp_close()(その場で待つ、vfio_nvme の元の形)を使う。**恒久の陰性対照**(`rpc syncclose on`)。
 * 既定 0 = tcp_close_begin()(待たない)。 */
static int        s_sync_close;

/* TLS(段階 8)*/
static svc_tls_t s_tlsx[RPC_SVC_TLS_N];
static uint64_t  s_tlsx_used;   /* 印の表(kpool)*/
static const tls13_cert_t *s_tls_cert;
static void (*s_tls_keylog)(void *arg, const char *line);
static void *s_tls_keylog_arg;

static void gst_sum(svc_gst_t *t)
{
    uint64_t *const d = (uint64_t *)(void *)t;
    kmemset(t, 0, sizeof(*t));
    for (uint32_t i = 0; i < s_nparts; i++) {
        const uint64_t *const v = (const uint64_t *)(const void *)&s_part[i].g;
        for (uint32_t k = 0; k < sizeof(*t) / 8u; k++) if (k < GST_SUMS) d[k] += v[k]; else if (v[k] > d[k]) d[k] = v[k];
    }
}

void rpc_svc_tls_set(const void *cert, void (*keylog)(void *arg, const char *line), void *keylog_arg)
{
    s_tls_cert = (const tls13_cert_t *)cert;
    s_tls_keylog = keylog;
    s_tls_keylog_arg = keylog_arg;
}

void rpc_svc_tls_show(void)
{
    svc_gst_t t;
    gst_sum(&t);
    osal_log(OSAL_LOG_INFO, "rpc: TLS %s: STARTTLS %llu、握手が済んだ %llu、失敗 %llu、close_notify %llu、"
             "握手の計算(tls13_work)%llu 回 最大 %llu us、受信の復号(tls13_input)最大 %llu us、"
             "リングを指したまま復号(%s): 丸ごとのレコード %llu・切れた分 %llu・残りを待った %llu\n",
             s_tls_cert ? "あり" : "なし", (unsigned long long)t.tls_starts, (unsigned long long)t.tls_open, (unsigned long long)t.tls_fail,
             (unsigned long long)t.tls_close_notify,
             (unsigned long long)t.tls_work_calls, (unsigned long long)t.tls_work_max_us, (unsigned long long)t.tls_feed_max_us,
             s_tls_peek ? "on" : "off", (unsigned long long)t.tls_peek_whole, (unsigned long long)t.tls_peek_part, (unsigned long long)t.tls_peek_wait);
}

void rpc_svc_set_sync_close(int on) { s_sync_close = on ? 1 : 0; }
int rpc_svc_big_limit(uint32_t mib) { return s_big_init ? kbig_limit(&s_big, mib << (20u - RPC_SVC_BIG_SHIFT)) : -1; }
void rpc_svc_set_hold_min(uint32_t bytes) { s_hold_min = bytes; }
/* 写さずに(送信のリングを通さずに)参照で送る応答の最小の長さ(段階 10。0 = いつも写す = 前の形。`rpc ref <バイト>`)。
 * 枠は相手が ACK するまで使い回さない。小さい応答は写して枠をすぐ返す方が安い */
static uint32_t   s_ref_min = 16384u;
void rpc_svc_set_ref_min(uint32_t bytes) { s_ref_min = bytes; }
uint32_t rpc_svc_ref_min(void) { return s_ref_min; }
uint32_t rpc_svc_hold_min(void) { return s_hold_min; }
int  rpc_svc_sync_close(void) { return s_sync_close; }

void rpc_svc_set_max_record(uint32_t bytes)
{
    s_max_record = (bytes == 0 || bytes > RPC_SVC_MAX_RECORD) ? RPC_SVC_MAX_RECORD : bytes;
}

/* ---- 枠 ---- */
static void slot_link(svc_slot_t *s, svc_conn_t *c)
{
    s->conn = c;
    s->cp = NULL;
    s->cn = c->slots;
    if (c->slots) c->slots->cp = s;
    c->slots = s;
    c->nslots++;
}
static void slot_unlink(svc_slot_t *s)
{
    svc_conn_t *const c = s->conn;
    if (c == NULL) return;
    if (s->cp) s->cp->cn = s->cn; else c->slots = s->cn;
    if (s->cn) s->cn->cp = s->cp;
    s->cn = s->cp = NULL;
    s->conn = NULL;
    c->nslots--;
}

/* 枠を取る。p = 持つことになる分け前。by = 取る分け前(プロトコルのコアが、ほかの分け前のために取ることがある)*/
static svc_slot_t *slot_take(svc_part_t *by, const svc_part_t *p)
{
    uint32_t i = s_nslots;
    while (by->hint_n) {
        by->hint_n--;
        const uint32_t h = by->hint[--by->hint_h % PART_HINTS];
        if (kpool_claim(s_slot_bm, h)) { i = h; break; }
    }
    if (i == s_nslots) i = kpool_take(s_slot_bm, s_nslots, by->id % (s_nslots / 64u));
    if (i == s_nslots) return NULL;
    svc_slot_t *const s = &s_slots[i];
    s->at = by == p ? AT_MINE : AT_HOME;   /* ほかの分け前のために取る間は、片付けに触らせない */
    s->mark = 0;
    s->kind = HK_CALL;
    s->st = SL_RECV;
    s->conn = NULL;
    s->cn = s->cp = NULL;
    s->qnext = s->wnext = NULL;
    s->reply_len = 0;
    s->starttls = 0;
    s->t_ready = 0;
    s->rq = s->req;
    s->hs = s->keep = s->drop = 0;
    s->hq = NULL;
    s->aq = NULL;
    s->rq2 = NULL;
    s->rp = s->rep;
    s->big_req = s->big_rep = NULL;
    s->tx_buf = s->big_tx = NULL;
    s->tx_out = s->tx_sent = s->anref = 0;
    s->call.grow = NULL;
    s->call.away = 0;
    s->call.home_fn = NULL;
    s->call.lost = NULL;
    s->call.gss.svc = 0;
    s->call.gss.ap = 0;
    __atomic_store_n(&s->pid, p->id, __ATOMIC_RELEASE);
    return s;
}
static svc_slot_t *slot_get(svc_conn_t *c)
{
    svc_part_t *const p = c->p;
    svc_slot_t *const s = slot_take(p, p);
    if (s == NULL) return NULL;
    slot_link(s, c);
    if (++p->used > p->g.used_max) p->g.used_max = p->used;
    return s;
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

/* 置き場は、欄を空けてから返す(途中でコアが止まっても、片付けが 2 回返さないように)*/
static void big_put(uint8_t **pp, uint32_t len)
{
    uint8_t *const b = *pp;
    if (b == NULL) return;
    *(uint8_t *volatile *)pp = NULL;
    kbig_free(&s_big, b, len);
}
static void big_req_done(svc_slot_t *s)
{
    if (s->big_req == NULL) return;
    s->rq = s->req;
    big_put(&s->big_req, s->big_req_len);
}

/* 枠の持っているものを返して、枠を空きにする(分け前の数え・手がかりは触らない。片付けからも呼ぶ)*/
static void slot_free(svc_slot_t *s)
{
    big_req_done(s);
    big_put(&s->big_rep, s->big_rep_len);
    big_put(&s->big_tx, s->big_tx_len);
    s->tx_buf = NULL;
    s->rp = s->rep;
    kbig_forget(&s_big, s);
    s->st = SL_FREE;
    __atomic_store_n(&s->pid, P_NONE, __ATOMIC_RELEASE);
    kpool_put(s_slot_bm, (uint32_t)(s - s_slots));
}

static void slot_put(svc_slot_t *s)
{
    svc_part_t *const p = &s_part[s->pid];
    rpc_call_release(&s->call);
    hold_done(s);
    slot_unlink(s);
    slot_free(s);
    p->used--;
    p->hint[p->hint_h++ % PART_HINTS] = (uint16_t)(s - s_slots);
    if (p->hint_n < PART_HINTS) p->hint_n++;
}

/* 応答ができた(n = 応答の長さ、0 = 答えない)。接続のコアで。手続きの完了(FS の送り手のジョブの中)からも呼ばれる: TCP には触らず並べるだけ */
static void slot_reply(svc_slot_t *s, uint32_t n)
{
    vsec_point();
    vfs_done_passed();
    hold_done(s);   /* 応答ができた = 要求(リングの中かもしれない)はもう読まない */
    big_req_done(s);
    svc_conn_t *c = s->conn;
    if (c == NULL || n == 0 || c->st != SC_ACTIVE) { slot_put(s); return; }
    svc_part_t *const p = c->p;
    if (s->t_ready) {
        const uint64_t u = get_us_from(s->t_ready);
        p->g.lat_sum_us += u; p->g.lat_n++;
        if (u > p->g.lat_max_us) p->g.lat_max_us = u;
        s->t_ready = 0;
    }
    /* 安定記憶の写しは、客に応答が届く前に、書いたプロトコルのコアが確定している(段階 6、D26 のダミーリード。slot_back)*/
    kst_be32(s->rp, RPC_RM_LAST | n);
    s->reply_len = n + 4u;
    s->st = SL_READY;
    s->qnext = NULL;
    if (c->txq_tail) c->txq_tail->qnext = s; else c->txq_head = s;
    c->txq_tail = s;
    c->replies++;
    p->g.replies++;
    part_act(p, conn_gi(c));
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
    part_act(c->p, conn_gi(c));
}

/* ---- プロトコルのコアとの受け渡し(段階 29.5b)---- */
/* 接続のコア → プロトコルのコア。渡した後は、返ってくるまで枠の中身(call・要求・応答)に触らない */
static void slot_send_home(svc_slot_t *s)
{
    s_part[s->pid].g.homed++;
    vsec_point();
    vfs_done_passed();
    s->hs = 0;
    s->t_home = timer_now();
    __atomic_store_n(&s->at, AT_SENT, __ATOMIC_RELEASE);
    stack_push(&s_home, s);
}
static void slot_hand(rpc_call_t *call) { slot_send_home((svc_slot_t *)call->owner); }
/* プロトコルのコア → 接続のコア。安定記憶に書いたのはこのコアなので、返す前に確定する */
static void slot_back(rpc_call_t *call)
{
    svc_slot_t *const s = (svc_slot_t *)call->owner;
    svc_part_t *const p = &s_part[s->pid];
    uint32_t seq, rb;
    (void)vundo_units(smp_core_index(), &seq, &rb);
    if (s_run.s != NULL && s_run.s != s) __atomic_store_n(&s_run.outer, s_run.s, __ATOMIC_RELEASE);
    __atomic_store_n(&s_run.s, NULL, __ATOMIC_RELEASE);
    s_run.seq = seq;
    s_run.ph = 2;
    __atomic_store_n(&s_run.s, s, __ATOMIC_RELEASE);
    vsec_point();   /* 返す前に確定する(vfs_undo.h)*/
    vfs_stable_fence();
    vfs_done_passed();
    __atomic_store_n(&s->at, AT_BACK, __ATOMIC_RELEASE);
    stack_push(&p->ret, s);
    __atomic_store_n(&s_run.s, NULL, __ATOMIC_RELEASE);
    s_run.ph = 1;
    rpc_svc_running_end();
}
/* 手続きの続き(FS の完了など)を動かし始める: 途中で止まったら、その要求を失ったと分かるように。
 * もう動かしている要求(渡されて動かし始めたもの)なら 0 を返し、印はそのまま: 印を消すのは、外側の単位が確定した後(U35)。
 * ほかの処理の単位の中で動かすときは、枠に単位の番号を残す: 印を消した後でも、その単位が元へ戻されたら失ったと分かる */
int rpc_svc_running(rpc_call_t *call)
{
    svc_slot_t *const s = (svc_slot_t *)call->owner;
    const unsigned me = smp_core_index();
    if (call->away != RPC_AT_HOME) return 0;
    if (!g_rpc_old_u35) {
        if (s_run.s == s) return 0;
        s->uc = 0;
        if (vsec_inside(me)) {
            uint32_t rb;
            (void)vundo_units(me, &s->useq, &rb);
            s->uc = (uint8_t)(me + 1u);
        }
        __atomic_store_n(&s_run.outer, s_run.s, __ATOMIC_RELEASE);
    }
    s_run.ph = 1;
    __atomic_store_n(&s_run.s, s, __ATOMIC_RELEASE);
    return 1;
}
void rpc_svc_running_end(void)
{
    __atomic_store_n(&s_run.s, s_run.outer, __ATOMIC_RELEASE);
    __atomic_store_n(&s_run.outer, NULL, __ATOMIC_RELEASE);
}

/* プロトコルのコアで: 渡された手続きを動かす。戻り値 = 動かした数 */
static uint32_t home_step(uint64_t t0, uint32_t budget_us)
{
    svc_slot_t *n = __atomic_load_n(&s_home, __ATOMIC_ACQUIRE);
    if (n != NULL) {
        do { __atomic_store_n(&s_hometk, n, __ATOMIC_SEQ_CST); } while (!__atomic_compare_exchange_n(&s_home, &n, NULL, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
        svc_slot_t *r = NULL;
        for (svc_slot_t *x = n; x; x = x->hnext) __atomic_store_n(&x->at, AT_HOME, __ATOMIC_RELEASE);
        __atomic_store_n(&s_hometk, NULL, __ATOMIC_RELEASE);   /* ここから先で止まれば、AT_HOME の枠から並べ直す */
        while (n) { svc_slot_t *const x = n->hnext; n->hnext = r; r = n; n = x; }   /* 古い順に */
        n = r;
        if (s_homel == NULL) s_homel = n;
        else { svc_slot_t *t = s_homel; while (t->hnext) t = t->hnext; t->hnext = n; }
    }
    uint32_t done = 0;
    svc_part_t *const p0 = &s_part[smp_core_index()];
    while (s_homel != NULL && (done == 0u || get_us_from(t0) < budget_us)) {
        svc_slot_t *const s = s_homel;
        s_run.ph = 1;
        __atomic_store_n(&s_run.s, s, __ATOMIC_RELEASE);
        s->hs = 1;
        s_homel = s->hnext;
        const uint64_t t = timer_now();
        if (s->kind == HK_REPLY) {   /* back channel の答え */
            if (vsec_enter_wait() != 0) break;
            if (s_reply_fn) s_reply_fn(s->cid, s->rq, s->mlen);
            vsec_leave();
            slot_back(&s->call);
        } else rpc_call_run_home(&s->call);
        __atomic_store_n(&s_run.s, NULL, __ATOMIC_RELEASE);
        const uint64_t u = get_us_from(t);
        if (u > p0->g.home_max_us) p0->g.home_max_us = u;
        p0->g.home_run++;
        done++;
    }
    __atomic_store_n(&s_round, s_round + 1u, __ATOMIC_RELEASE);
    return done;
}

static svc_conn_t *conn_of(uint64_t id);
/* 接続のコアで: 返ってきた枠を受け取る。戻り値 = 受け取った数 */
static uint32_t ret_step(svc_part_t *p, uint64_t t0)
{
    svc_slot_t *const n = stack_take(&p->ret);
    if (n != NULL) {
        if (p->retl == NULL) p->retl = n;
        else { svc_slot_t *t = p->retl; while (t->hnext) t = t->hnext; t->hnext = n; }
    }
    uint32_t done = 0;
    while (p->retl != NULL && (done == 0u || get_us_from(t0) < RPC_SVC_STEP_US)) {
        svc_slot_t *const s = p->retl;
        p->retl = s->hnext;
        s->hnext = NULL;
        done++;
        __atomic_store_n(&s->at, AT_MINE, __ATOMIC_RELEASE);
        if (s->kind == HK_CB) {   /* サーバからの呼び出し: 応答と同じ並びで送る */
            svc_conn_t *const c = conn_of(s->cid);
            p->used++;
            if (c == NULL || c->p != p) { p->g.cb_fail++; slot_put(s); continue; }
            slot_link(s, c);
            slot_reply(s, s->mlen);
            p->g.cb_sent++;
        } else if (s->kind == HK_REPLY) slot_put(s);
        else if (s->drop) slot_reply(s, 0);
        else rpc_call_returned(&s->call);
    }
    return done;
}

/* 応答の置き場を広げる(rpc_call_grow。段階 10、大きい READ)。空きが無ければ -1(手続きは短く答える)*/
static int slot_grow(rpc_call_t *call, uint32_t need)
{
    svc_slot_t *s = (svc_slot_t *)call->owner;
    if (need > RPC_SVC_IO_MAX + 4096u) need = RPC_SVC_IO_MAX + 4096u;
    if (need <= call->enc.cap) return 0;
    svc_gst_t *const g = &s_part[smp_core_index()].g;   /* 呼んだコアの分け前(プロトコルのコアからも呼ばれる)*/
    uint8_t *p = kbig_alloc(&s_big, 4u + need, NULL);
    if (p == NULL) { g->big_rep_fail++; return -1; }
    kmemcpy(p + 4, call->enc.p, call->enc.len);
    big_put(&s->big_rep, s->big_rep_len);
    s->big_rep = p;
    s->big_rep_len = 4u + need;
    s->rp = p;
    call->enc.p = p + 4;
    call->enc.cap = need;
    call->out = p + 4;
    call->cap = need;
    g->big_rep_n++;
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

/* 接続の番号をプロトコルのコアへ返す(安定記憶の接続の記録も、そこが消す)*/
static void conn_return(svc_conn_t *c)
{
    svc_part_t *const p = c->p;
    const uint32_t gi = conn_gi(c);
    __atomic_store_n(&c->st, SC_FREE, __ATOMIC_RELEASE);
    __atomic_fetch_and(&p->mine[gi >> 6], ~(1ull << (gi & 63u)), __ATOMIC_ACQ_REL);
    p->act[gi >> 6] &= ~(1ull << (gi & 63u));
    __atomic_sub_fetch(&p->nlive, 1u, __ATOMIC_ACQ_REL);
    __atomic_fetch_or(&s_closed[gi >> 6], 1ull << (gi & 63u), __ATOMIC_ACQ_REL);   /* この後 c に触らない */
    __atomic_store_n(&s_closed_any, 1u, __ATOMIC_RELEASE);
}
static void conn_tls_put(svc_conn_t *c)
{
    svc_tls_t *const x = c->x;
    if (x == NULL) return;
    c->x = NULL;
    kmemset(&x->t, 0, sizeof(x->t));   /* 鍵を残さない */
    kpool_put(&s_tlsx_used, (uint32_t)(x - s_tlsx));
}

/* 閉じる(網のコアに頼むだけで待たない。s_sync_close は網のコアで tcp_close() を使わせる陰性対照)。 */
static void conn_close(svc_pst_t *s, svc_conn_t *c, uint32_t *why)
{
    svc_part_t *const p = c->p;
    (*why)++;
    const uint64_t t = timer_now();
    tcpq_close(c->q, s_sync_close);
    c->q = NULL;
    const uint64_t u = get_us_from(t);
    if (u > s->max_close_us) s->max_close_us = u;
    s->close_begun++;
    s->close_done++;
    c->st = SC_FREE;
    /* 枠を返す(区切る仕事を待つものも。手続きの外にいる)。手続きの中の枠は持ち主を外す(完了で捨てる)*/
    c->wq_head = c->wq_tail = NULL;
    for (svc_slot_t *sl = c->slots, *n; sl; sl = n) {
        n = sl->cn;
        if (sl->st == SL_PROC) { slot_unlink(sl); s->orphaned++; }
        else if (sl->st == SL_ACK) slot_unlink(sl);   /* TCP が読み終えるまで残す(ack_poll で返す)*/
        else if (sl->anref != 0u) {   /* TLS の応答を途中まで参照で渡した */
            slot_unlink(sl);
            sl->st = SL_ACK;
            sl->qnext = p->ackq;
            p->ackq = sl;
        } else slot_put(sl);
    }
    c->rx_slot = NULL;
    c->hold_h = c->hold_n = 0;   /* 留めている持ち主の無い枠は、完了で数(tcpq の holds)だけを減らす */
    c->txq_head = c->txq_tail = NULL;
    c->tx_off = 0;
    if (c->x && c->tls_rx && !c->tls_open) p->g.tls_fail++;
    conn_tls_put(c);
    c->tls_rx = c->tls_tx = c->tls_end = c->tls_open = 0;
    conn_return(c);
}

/* ---- TLS(段階 8)---- */
/* TLS の置き場を借りる(無ければ NULL)。返すのは conn_close */
static svc_tls_t *tls_get(void)
{
    for (unsigned i = 0; i < RPC_SVC_TLS_N; i++) if (!kpool_has(&s_tlsx_used, i) && kpool_claim(&s_tlsx_used, i)) return &s_tlsx[i];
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
    svc_gst_t *const g = &c->p->g;
    if (uf > g->tls_feed_max_us) g->tls_feed_max_us = uf;
    x->hs_len = (uint32_t)outlen;
    if (!c->tls_open && x->t.state == TLS13_ST_OPEN) { c->tls_open = 1; g->tls_open++; }
    if (rc < 0 || x->t.state == TLS13_ST_FAILED) {
        if (!c->tls_end) {
            osal_log(OSAL_LOG_WARN, "rpc: TLS が失敗した(%s、送った alert %u / 受けた alert %u)。接続を閉じる\n",
                     x->t.why ? x->t.why : "?", x->t.alert_sent, x->t.alert_recv);
        }
        c->tls_end = 1;
    } else if (x->t.state == TLS13_ST_CLOSED) {
        if (!c->tls_end) g->tls_close_notify++;
        c->tls_end = 1;
    }
    c->rx_off = 0;
    c->rx_len = (uint32_t)applen;
    return (uint32_t)applen;
}

/* STARTTLS を答えた: 受信を今から TLS にする(送信は応答を送り終えてから)。受けて残っているバイト列は
 * もう TLS(客は応答を受けてから ClientHello を送るので、ふつうは無い)*/
static void tls_begin(svc_pst_t *s, svc_conn_t *c)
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
    c->p->g.tls_starts++;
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
    svc_conn_t *c = &s_conns[si * RPC_SVC_CONNS + ci];
    return (__atomic_load_n(&c->st, __ATOMIC_ACQUIRE) == SC_ACTIVE && c->gen == gen) ? c : NULL;
}

int rpc_svc_conn_alive(uint64_t id) { return conn_of(id) != NULL; }

/* プロトコルのコアで呼ぶ。接続のコアへ渡す(接続が向こうで閉じていれば、そこで捨てる)*/
int rpc_svc_conn_call(uint64_t id, const void *msg, uint32_t len)
{
    svc_conn_t *c = conn_of(id);
    svc_part_t *const p0 = &s_part[smp_core_index()];
    if (c == NULL || len == 0 || len > RPC_SVC_REPLY_MAX) { p0->g.cb_fail++; return -1; }
    svc_slot_t *sl = slot_take(p0, c->p);
    if (sl == NULL) { p0->g.cb_fail++; return -1; }
    sl->kind = HK_CB;
    sl->cid = id;
    sl->mlen = len;
    sl->call.owner = sl;
    kmemcpy(sl->rep + 4, msg, len);
    slot_back(&sl->call);
    return 0;
}

/* 接続のコアに閉じさせる(待たない)*/
static void conn_kill(svc_conn_t *c)
{
    const uint32_t gi = conn_gi(c);
    __atomic_store_n(&c->kill, c->gen, __ATOMIC_RELEASE);
    __atomic_fetch_or(&c->p->rd.w[gi >> 6], 1ull << (gi & 63u), __ATOMIC_RELEASE);
}

uint32_t rpc_svc_tcp_drop(uint16_t port)
{
    uint32_t n = 0;
    for (unsigned gi = 0; gi < RPC_GN; gi++) {
        svc_conn_t *const c = &s_conns[gi];
        if (__atomic_load_n(&c->st, __ATOMIC_ACQUIRE) != SC_ACTIVE || c->srv->port != port) continue;
        conn_kill(c);
        n++;
    }
    return n;
}

/* 段階 13.4: 自分のアドレス ip(a.b.c.d を上位から)で受けた接続を全部閉じる(引き取った IP を相方へ返すとき)*/
uint32_t rpc_svc_tcp_drop_ip(uint32_t ip)
{
    uint32_t n = 0;
    for (unsigned gi = 0; gi < RPC_GN; gi++) {
        svc_conn_t *const c = &s_conns[gi];
        if (__atomic_load_n(&c->st, __ATOMIC_ACQUIRE) != SC_ACTIVE || c->lip != ip) continue;
        conn_kill(c);
        n++;
    }
    return n;
}

#define RPC_SVC_TX_CHUNK (32u * 1024u)   /* 段階 10: 大きい応答を続けて送ると 64 KiB ずつでは step が 50 us を超えた */

/* p[*off..len) を送信のリングへ写す(網のコアがリングを指したまま、1 回に 32 KiB まで送る)。0 = 写し切った、1 = まだ(次の step)、-1 = 失敗 */
static int send_bytes(svc_pst_t *s, svc_conn_t *c, const uint8_t *p, uint32_t len, uint32_t *off, uint64_t t0)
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
static void tls_ref_begin(svc_gst_t *g, svc_slot_t *sl)
{
    const uint32_t nrec = (sl->reply_len + TLS13_PLAIN_MAX - 1u) / TLS13_PLAIN_MAX;
    const uint32_t need = sl->reply_len + nrec * 22u;
    if (need <= sizeof(sl->req)) sl->tx_buf = sl->req;
    else {
        uint8_t *p = kbig_alloc(&s_big, need, NULL);
        if (p == NULL) { g->tls_ref_nobuf++; return; }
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
        if (tcpq_send_ref(c->q, sl->tx_buf + sl->tx_sent, sl->tx_out - sl->tx_sent, &t) != 0) { c->p->g.ref_full++; return 1; }
        sl->tx_sent = sl->tx_out;
        sl->aq = c->q;
        sl->aticket = t;
        sl->anref++;
    }
    return c->tx_off >= sl->reply_len ? 0 : 1;
}

/* 並んだ応答を tcpq へ渡す(網のコアが送る)。TLS なら握手 / alert を先に、応答は 16 KiB までずつ暗号化して送る。
 * 0 = 送り切った、1 = まだ(次の step)、-1 = 失敗 */
static int conn_flush(svc_pst_t *s, svc_conn_t *c, uint64_t t0)
{
    svc_tls_t *x = c->x;
    svc_part_t *const p = c->p;
    svc_gst_t *const g = &p->g;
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
            if (tcpq_send_ref(c->q, sl->rp, sl->reply_len, &t) != 0) { g->ref_full++; return 1; }
            c->txq_head = sl->qnext;
            if (c->txq_head == NULL) c->txq_tail = NULL;
            sl->st = SL_ACK;
            sl->aq = c->q;
            sl->aticket = t;
            sl->qnext = p->ackq;
            p->ackq = sl;
            g->ref_sent++;
            g->ref_bytes += sl->reply_len;
            continue;
        }
        if (!c->tls_tx) {
            const int r = send_bytes(s, c, sl->rp, sl->reply_len, &c->tx_off, t0);
            if (r != 0) return r;
        } else {
            if (sl->tx_buf == NULL && c->tx_off == 0u && x->rec_off >= x->rec_len && s_ref_min != 0u && sl->reply_len >= s_ref_min &&
                !sl->starttls)
                tls_ref_begin(g, sl);
            if (sl->tx_buf != NULL) {
                /* 暗号化したレコードを置き場に並べ、写さずに参照で送る(区切り N)。枠は ACK まで残す */
                const int r = tls_ref_flush(c, sl, t0);
                if (r != 0) return r;
                c->txq_head = sl->qnext;
                if (c->txq_head == NULL) c->txq_tail = NULL;
                c->tx_off = 0;
                sl->st = SL_ACK;
                sl->qnext = p->ackq;
                p->ackq = sl;
                g->tls_ref++;
                g->tls_ref_bytes += sl->tx_out;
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
static int try_hold(svc_conn_t *c, svc_slot_t *sl)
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
    if (avail < len + 4u) { c->p->g.hold_wait++; return -1; }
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
        c->p->g.held_wrap++;
    }
    c->rx_len = c->rx_off = 0;   /* 見ていた区間は読んだ位置より前になった: 次は見直す */
    c->p->g.held++;
    return (int)len;
}

/* 1 つの接続を進める。記録は 1 回に 4 つまで、step の始め(t0)から RPC_SVC_STEP_US を過ぎたら次の step へ回す。
 * 戻り値 = 処理した記録の数 + 送った応答(-1 = 閉じた) */
static int conn_step(svc_conn_t *c, uint64_t t0)
{
    svc_pst_t *const s = PST(c);
    svc_part_t *const p = c->p;
    svc_gst_t *const g = &p->g;
    if (c->kill == c->gen) { conn_close(s, c, &s->closed_err); return -1; }   /* 閉じてほしい(rpc_svc_tcp_drop)*/
    /* TLS の握手の重い計算(CertificateVerify の署名)を 1 区切り進める(段階 8)*/
    if (c->x && tls13_busy(&c->x->t)) {
        size_t ol = c->x->hs_len;
        const uint64_t tw = timer_now();
        if (tls13_work(&c->x->t, c->x->hs, sizeof(c->x->hs), &ol) < 0) c->tls_end = 1;
        const uint64_t uw = get_us_from(tw);
        if (uw > g->tls_work_max_us) g->tls_work_max_us = uw;
        g->tls_work_calls++;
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
                        if (rl <= (uint32_t)n) { take = rl; g->tls_peek_whole++; }
                        else if (tcpq_rx_avail(c->q) < rl && rl <= TLS13_REC_MAX && !tcpq_eof(c->q)) {
                            /* 頭は見えたが残りがまだ届いていない: 渡さずに待つ(届けば網のコアが印を立てる)。
                             * 渡すと途中までを rbuf へ写すことになる(網のコアはセグメントごとに届けるので、待たないと
                             * 16 KiB のレコードの 9 割以上が切れて見えた)。大きすぎる長さは待たずに渡して tls13_input に断らせる */
                            g->tls_peek_wait++;
                            n = -1;
                        } else g->tls_peek_part++;   /* リングの端をまたぐ: 切れた形で渡す */
                    } else if (c->x->t.rlen == 0u && tcpq_rx_avail(c->q) < 5u && !tcpq_eof(c->q)) {
                        g->tls_peek_wait++;          /* 頭の 5 バイトもまだ: 待つ */
                        n = -1;
                    } else {
                        /* 組み立て中のレコードがある: その残りちょうどを渡す(多く渡すと次のレコードの途中まで rbuf に入り、
                         * 境がずれたまま後のレコードが全部切れて見えた)*/
                        const tls13_t *tt = &c->x->t;
                        const uint32_t want = tt->rlen >= 5u ? 5u + ((uint32_t)tt->rbuf[3] << 8 | tt->rbuf[4]) : 5u;
                        if (tt->rlen != 0u && want > tt->rlen && want - (uint32_t)tt->rlen < take) take = want - (uint32_t)tt->rlen;
                        g->tls_peek_part++;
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
            held = try_hold(c, c->rx_slot);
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
                osal_log(OSAL_LOG_WARN, "rpc: port %u 記録が上限 %u を超える。接続を閉じる\n", c->srv->port, c->rm.max_record);
                conn_close(s, c, &s->closed_too_big);
                return -1;
            }
            if (r == RPC_RM_TOO_MANY_FRAGS) { conn_close(s, c, &s->closed_frags); return -1; }
            if (r == RPC_RM_NEED_BIG) {
                /* 枠の置き場に入らない記録(大きい WRITE): 共有の置き場から借りて組み立て直す。無ければ受けるのを止めて待つ */
                svc_slot_t *bs = c->rx_slot;
                uint8_t *bp = kbig_alloc(&s_big, c->rm.need, bs);
                if (bp == NULL) { g->big_rx_wait++; break; }
                kmemcpy(bp, c->rm.msg, c->rm.msg_len);
                big_put(&bs->big_req, bs->big_req_len);
                bs->big_req = bp;
                bs->big_req_len = c->rm.need;
                bs->rq = bp;
                c->rm.msg = bp;
                c->rm.cap = c->rm.need;
                g->big_rx++;
                continue;
            }
            if (r != RPC_RM_READY) continue;   /* 受けた分を使い切った: 次を受ける */
        }
        c->records++;
        g->records++;
        done++;
        svc_slot_t *sl = c->rx_slot;
        sl->t_ready = timer_now();
        c->rx_slot = NULL;
        uint32_t mlen;
        if (held > 0) mlen = (uint32_t)held;
        else { mlen = c->rm.msg_len; rpc_rm_next(&c->rm); }
        const uint64_t cid = ((uint64_t)c->gen << 16) | ((uint64_t)(c->srv - s_tcp) << 12) | (uint64_t)(conn_gi(c) % RPC_SVC_CONNS);
        if (mlen >= 8u && kld_be32(sl->rq + 4) == RPC_REPLY) {   /* back channel の答え(段階 5)*/
            g->cb_replies++;
            sl->call.owner = sl;
            /* 受けるのはプロトコルのコアの仕事(段階 29.5b)*/
            sl->kind = HK_REPLY;
            sl->cid = cid;
            sl->mlen = mlen;
            sl->st = SL_PROC;
            slot_send_home(sl);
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
        call->away = RPC_AWAY;   /* どのコアの接続も同じ(段階 29.6c)*/
        call->hand = slot_hand;
        call->back = slot_back;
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
static void ack_poll(svc_part_t *p)
{
    svc_slot_t **pp = &p->ackq;
    while (*pp != NULL) {
        svc_slot_t *const sl = *pp;
        if (!tcpq_ref_done(sl->aq, sl->aticket)) { pp = &sl->qnext; continue; }
        *pp = sl->qnext;
        const uint32_t nref = sl->anref ? sl->anref : 1u;   /* 参照 1 つごとに holds が 1 つ */
        tcpq_conn_t *const q = sl->aq;
        sl->aq = NULL;
        sl->anref = 0;
        for (uint32_t k = 0; k < nref; k++) tcpq_unhold(q);   /* この後 q に触らない */
        slot_put(sl);
    }
}

/* プロトコルのコアで: 返ってきた接続の番号を空きに戻す */
static void closed_collect(void)
{
    if (__atomic_load_n(&s_closed_any, __ATOMIC_RELAXED) == 0u) return;
    (void)__atomic_exchange_n(&s_closed_any, 0u, __ATOMIC_ACQ_REL);
    for (unsigned w = 0; w < RPC_W; w++) {
        if (__atomic_load_n(&s_closed[w], __ATOMIC_RELAXED) == 0u) continue;
        const uint64_t m = __atomic_exchange_n(&s_closed[w], 0u, __ATOMIC_ACQ_REL);
        for (uint64_t b = m; b; b &= b - 1u) {
            const uint32_t gi = w * 64u + (uint32_t)__builtin_ctzll(b);
            vfs_conn_clear(gi);
            s_tcp[gi / RPC_SVC_CONNS].cfree[(gi % RPC_SVC_CONNS) >> 6] |= 1ull << (gi & 63u);
        }
    }
}

/* プロトコルのコアで: 1 つ受けて、受けた網のコアの分け前へ渡す。戻り値 1 = 受けた */
static int accept_one(svc_tcp_t *s)
{
    uint32_t ci = RPC_SVC_CONNS;
    for (unsigned wi = 0; wi < RPC_SVC_CONNS / 64u && ci == RPC_SVC_CONNS; wi++)
        if (s->cfree[wi] != 0u) ci = wi * 64u + (uint32_t)__builtin_ctzll(s->cfree[wi]);
    if (ci == RPC_SVC_CONNS) return 0;   /* 空いた接続の枠があるときだけ受ける */
    const uint32_t gi = (uint32_t)(s - s_tcp) * RPC_SVC_CONNS + ci;
    const uint64_t bit = 1ull << (gi & 63u);
    unsigned k = 0;
    tcpq_conn_t *const q = tcpq_accept_n(s->listener, &s_part[0].rd.w[gi >> 6], bit, sizeof(svc_part_t), &k);
    if (q == NULL) return 0;
    svc_part_t *const p = &s_part[k < s_nparts ? k : 0u];
    svc_conn_t *const c = &s_conns[gi];
    netaddr_t l;
    c->q = q;
    conn_rec(gi, q);
    tcpq_addr(q, &l, NULL, NULL, NULL);
    c->lip = l.family == NETADDR_V4 ? ((uint32_t)l.a[0] << 24) | ((uint32_t)l.a[1] << 16) | ((uint32_t)l.a[2] << 8) | l.a[3] : 0u;
    c->kill = 0;
    c->gen = ++s_conn_gen;
    if (c->gen == 0) c->gen = ++s_conn_gen;
    c->srv = s;
    c->p = p;
    c->slots = NULL;
    c->rx_len = c->rx_off = 0;
    c->rx_slot = NULL;
    c->txq_head = c->txq_tail = NULL;
    c->wq_head = c->wq_tail = NULL;
    c->tx_off = 0;
    c->nslots = 0;
    c->records = c->replies = 0;
    c->hold_h = c->hold_n = 0;
    c->tls_rx = c->tls_tx = c->tls_end = c->tls_open = 0;
    c->x = NULL;
    rpc_rm_init(&c->rm, s_slots[0].req, RPC_SVC_SLOT_REQ, s_max_record);   /* msg は記録ごとに枠へ向け直す */
    s->cfree[ci >> 6] &= ~(1ull << (ci & 63u));
    s_part[smp_core_index()].st[s - s_tcp].accepted++;
    /* 渡す: 中身を書き終えてから ACTIVE にし、印を立てる(これより前に網のコアが立てた印は、分け前が ACTIVE でないと見て捨てている)*/
    __atomic_add_fetch(&p->nlive, 1u, __ATOMIC_ACQ_REL);
    __atomic_store_n(&c->st, SC_ACTIVE, __ATOMIC_RELEASE);
    __atomic_fetch_or(&p->mine[gi >> 6], bit, __ATOMIC_ACQ_REL);
    __atomic_fetch_or(&p->rd.w[gi >> 6], bit, __ATOMIC_ACQ_REL);
    return 1;
}

/* ---- 止まったコアの分け前の片付け(段階 29.5b。受信を引き継いだコアで)----
 * 止まったコアの TCP の接続は捨ててある(tcpq は切れた扱いでこのコアに付け替えた)。残っているのは、枠・置き場・接続の番号。
 *   0 待つ: そのコアが FS に出していた操作を FS が全部終えるのと、渡しかけの枠の行き先が決まるのを(プロトコルのコアが並びを 2 回見る)
 *   1 返してきた(BACK)枠に印を付ける
 *   2 もう 2 回待ち、返ってきた並びを片付ける
 *   3 残りの枠を片付ける: 自分の側・渡し損ねた・印の付いた(並びから取った所で止まった)ものは返し、プロトコルのコアで動いている
 *     ものは持ち主を外して残す(終われば ret に来る)。留めの数は、残した枠の分だけに直す。接続の番号を返す
 *   4 そのコアが戻るまで、遅れて来る枠と、行き違いで渡された接続を片付け続ける */
/* プロトコルのコアが止まっている間は進まない(ほかのコアで動き出せば進む。立て直しが先なら rpc_svc_reboot が片付ける)*/
static int rec_waited(const svc_part_t *p) { return __atomic_load_n(&s_round, __ATOMIC_ACQUIRE) - p->rec_round >= 2u; }
static void lost_slot(svc_slot_t *s)
{
    if (s->kind == HK_CALL && s->st == SL_PROC && s->call.lost) s->call.lost(&s->call);
    rpc_call_release(&s->call);
    s->hq = NULL;
    s->aq = NULL;
    s->conn = NULL;
    slot_free(s);
}
static void lost_ret(svc_part_t *p)
{
    for (int k = 0; k < 2; k++) {
        svc_slot_t *n = k == 0 ? p->retl : stack_take(&p->ret);
        if (k == 0) p->retl = NULL;
        while (n) {
            svc_slot_t *const s = n;
            n = s->hnext;
            tcpq_conn_t *const q = s->hq;
            s->at = AT_MINE;
            lost_slot(s);
            if (q) tcpq_unhold(q);
        }
    }
}
/* 番地 a を含む枠 */
static svc_slot_t *slot_at(const void *a)
{
    const uintptr_t o = (uintptr_t)a - (uintptr_t)s_slots;
    return a != NULL && o < (uintptr_t)s_nslots * sizeof(svc_slot_t) ? &s_slots[o / sizeof(svc_slot_t)] : NULL;
}
static svc_slot_t *slot_of_op(const vfs_op_t *op) { return slot_at(op->slot ? op->slot : (const void *)op); }
static void keep_op(vfs_op_t *op, void *arg)
{
    (void)arg;
    svc_slot_t *const s = slot_of_op(op);
    if (s) s->keep = 1;
}
static void keep_mark(void)
{
    for (uint32_t i = 0; i < s_nslots; i++) s_slots[i].keep = 0;
    vfs_lost_ops_each(keep_op, NULL);
}
static void lost_step(svc_part_t *p)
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
        for (uint32_t i = 0; i < s_nslots; i++) {   /* 留めの数を 0 から数え直す */
            const svc_slot_t *const s = &s_slots[i];
            if (s->pid != d) continue;
            if (s->hq) tcpq_holds_drop(s->hq);
            if (s->aq) tcpq_holds_drop(s->aq);
        }
        for (unsigned w = 0; w < RPC_W; w++) for (uint64_t b = p->mine[w]; b; b &= b - 1u) {
            const svc_conn_t *const c = &s_conns[w * 64u + (uint32_t)__builtin_ctzll(b)];
            if (c->q) tcpq_holds_drop(c->q);
        }
        p->used = 0;
        for (uint32_t i = 0; i < s_nslots; i++) {
            svc_slot_t *const s = &s_slots[i];
            if (s->pid != d) continue;
            const uint32_t at = __atomic_load_n(&s->at, __ATOMIC_ACQUIRE);
            /* FS に出した操作が生きているものも残す: プロトコルのコアが引き取り、終わったところで捨てる(段階 29.6c)*/
            if (at == AT_HOME || (at == AT_BACK && !s->mark) || (at == AT_MINE && s->keep && s->st == SL_PROC)) {
                s->conn = NULL;
                if (s->hq) tcpq_hold(s->hq);
                p->used++;
                nk++;
            } else { lost_slot(s); nf++; }
        }
        for (unsigned w = 0; w < RPC_W; w++) for (uint64_t b = __atomic_load_n(&p->mine[w], __ATOMIC_ACQUIRE); b; b &= b - 1u) {
            svc_conn_t *const c = &s_conns[w * 64u + (uint32_t)__builtin_ctzll(b)];
            if (c->st != SC_ACTIVE && c->st != SC_FREE) continue;
            if (c->q) tcpq_close(c->q, 0);
            c->q = NULL;
            c->slots = NULL;
            conn_tls_put(c);
            conn_return(c);
            nc++;
        }
        for (unsigned w = 0; w < RPC_W; w++) p->act[w] = 0;
        p->ackq = NULL;
        p->sweep = p->rr = 0;
        p->hint_h = p->hint_n = 0;
        p->rec = 4;
        __atomic_store_n(&p->rdy, 1u, __ATOMIC_RELEASE);
        osal_log(OSAL_LOG_WARN, "rpc: 止まったコア %u の接続 %u 本と呼び出しの枠 %u 個を片付けた(動いている %u 個は終わるのを待つ)\n",
                 d, nc, nf, nk);
        return;
    }
    default:
        lost_ret(p);
        if (smp_core_halted(d)) {
            for (unsigned w = 0; w < RPC_W; w++) if (__atomic_load_n(&p->mine[w], __ATOMIC_ACQUIRE) != 0u) { p->rec_round = s_round; p->rec = 0; return; }   /* 行き違いで渡された接続 */
            return;
        }
        /* コアが戻っていれば、渡された接続は切らずに、引き渡すまで待たせる(切ると、客がすぐ繋ぎ直し、その片付けが続いて引き渡しに着かない)*/
        if (!vfs_core_taken(d)) return;
        /* コアが戻った: 引き渡す */
        p->used = 0;
        for (uint32_t i = 0; i < s_nslots; i++) p->used += s_slots[i].pid == d && s_slots[i].kind != HK_CB;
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

/* 引き取り(vfs.h の vfs_lost_hooks)。止まったコア c の分け前の片付けが済んだか */
static int part_ready(unsigned c)
{
    return c >= s_nparts || s_part[c].job == NULL || (__atomic_load_n(&s_part[c].lost, __ATOMIC_ACQUIRE) && __atomic_load_n(&s_part[c].rdy, __ATOMIC_ACQUIRE));
}
static int part_owns(const vfs_op_t *op) { return slot_at(op) != NULL; }
/* 操作を引き取った: 待っている枠を、このコアの分け前のものにする(接続はもう無いので、終わったところで捨てられる)*/
static void part_taken(vfs_op_t *op)
{
    svc_slot_t *const s = slot_of_op(op);
    if (s == NULL || s->at != AT_MINE || s->pid == P_NONE || s->pid == smp_core_index()) return;
    s_part[s->pid].used--;
    s_part[smp_core_index()].used++;
    __atomic_store_n(&s->pid, (uint8_t)smp_core_index(), __ATOMIC_RELEASE);
}

/* 後で答える UDP の呼び出し(下の「UDP」)*/
#define UDP_CALLS 8u
typedef struct {
    rpc_call_t call;
    uint8_t    out[RPC_SVC_UDP_MAX];
    netif_t   *ni;        /* 受けたポート(後で答えるときに選び直す。送り元の IP はここから決まる)*/
    uint8_t    mac[6];
    uint8_t    busy, keep;
} udp_call_t;
static udp_call_t s_uc[UDP_CALLS];
/* ---- プロトコルのコアの停止(段階 29.6c)----
 * 1 つだけの仕事を、状態を残したままこのコアで続ける(core0.c が、プロトコルの状態の途中の変更を元へ戻した後に呼ぶ)。
 *   - 渡されて、動かし始めていない要求は、渡された順に並べ直す。FS の完了や客の答えを待っているものは、そのまま待つ
 *   - 手続きの中で止まった要求は、どこまで進んだか分からないので失ったことにする: 答えずに捨てて、その接続を閉じる(客が送り直す)
 *   - 受け付けと、閉じた番号の回収の途中だったものは、少し待ってから見て直す(role_check)*/
static void slot_dropped(svc_slot_t *s)
{
    if (s->kind == HK_CALL) {
        if (s->call.lost) s->call.lost(&s->call);
        svc_conn_t *const c = conn_of(s->call.ctx.conn_id);
        if (c != NULL) conn_kill(c);
        s->drop = 1;
    }
    slot_back(&s->call);
}
static void uc_keep(vfs_op_t *op, void *arg)
{
    (void)arg;
    const uintptr_t o = (uintptr_t)(op->slot ? op->slot : (const void *)op) - (uintptr_t)s_uc;
    if (o < sizeof(s_uc)) s_uc[o / sizeof(s_uc[0])].keep = 1;
}
void rpc_svc_role_lost(unsigned from)
{
    if (s_role_job == NULL) return;
    svc_slot_t *const tk = s_hometk, *const run = s_run.s, *const outer = s_run.outer;
    const vfs_op_t *const dop = vfs_done_op(from);
    const svc_slot_t *const ds = dop ? slot_at(dop) : NULL;   /* FS の完了を受けている途中だった枠 */
    uint32_t ph = s_run.ph, seq, rb;
    (void)vundo_units(from, &seq, &rb);
    if (ph == 2u && rb != 0u && rb == s_run.seq) ph = 1;   /* 返すところだったが、したことは元へ戻された */
    s_run.s = s_run.outer = NULL;
    if (tk != NULL) {
        int in = 0;
        for (const svc_slot_t *x = __atomic_load_n(&s_home, __ATOMIC_ACQUIRE); x && !in; x = x->hnext) in = x == tk;
        if (!in) for (svc_slot_t *x = tk; x; x = x->hnext) __atomic_store_n(&x->at, AT_HOME, __ATOMIC_RELEASE);
        s_hometk = NULL;
    }
    keep_mark();
    vfs_fwd_ops_each(keep_op, NULL);   /* 相方へ頼んでいる操作も生きている */
    if (run != NULL && run->keep) ph = 1;
    s_homel = NULL;
    uint32_t nq = 0, nd = 0, nw = 0;
    for (uint32_t i = 0; i < s_nslots; i++) {
        svc_slot_t *const s = &s_slots[i];
        if (s->pid == P_NONE || __atomic_load_n(&s->at, __ATOMIC_ACQUIRE) != AT_HOME || (s == run && ph == 2u)) continue;
        if (s->kind == HK_CB) { slot_free(s); continue; }   /* 出すところだった呼び出し(出した側は時間切れでやり直す)*/
        if (s->hs == 0u) {
            svc_slot_t **pp = &s_homel;
            while (*pp && (*pp)->t_home <= s->t_home) pp = &(*pp)->hnext;
            s->hnext = *pp;
            *pp = s;
            nq++;
        } else if ((s == run || s == outer || s == ds || (rb != 0u && s->uc == from + 1u && s->useq == rb)) && !s->keep) { slot_dropped(s); nd++; }
        else nw++;
    }
    if (run != NULL && ph == 2u && run->pid != P_NONE) {
        const uint32_t at = __atomic_load_n(&run->at, __ATOMIC_ACQUIRE);
        if (at == AT_HOME) slot_back(&run->call);
        else if (at == AT_BACK) { s_rchk.s = run; s_rchk.t = timer_now(); s_rchk.n = 0; }
    }
    for (uint32_t i = 0; i < UDP_CALLS; i++) s_uc[i].keep = 0;
    vfs_lost_ops_each(uc_keep, NULL);
    vfs_fwd_ops_each(uc_keep, NULL);
    for (uint32_t i = 0; i < UDP_CALLS; i++) if (s_uc[i].busy && !s_uc[i].keep) s_uc[i].busy = 0;   /* 客が送り直す */
    s_cchk_t = timer_now();
    kmemset(s_cchk, 0, sizeof(s_cchk));
    __atomic_store_n(&s_closed_any, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&s_role, smp_core_index(), __ATOMIC_RELEASE);
    osal_log(OSAL_LOG_WARN, "rpc: 渡された要求を引き継いだ(並べ直した %u、待っている %u、途中で失った %u)\n", nq, nw, nd);
}
/* 引き継ぎの後で、止まったコアが触っていたものの行き先を確かめる */
static void role_check(void)
{
    if (s_rchk.s != NULL && get_us_from(s_rchk.t) >= 2000u) {
        svc_slot_t *const s = s_rchk.s;
        s_rchk.t = timer_now();
        const uint32_t pid = s->pid;
        if (pid >= s_nparts || __atomic_load_n(&s->at, __ATOMIC_ACQUIRE) != AT_BACK || s_part[pid].lost) s_rchk.s = NULL;   /* 届いていた(止まったコアの分け前なら、その片付けが見る)*/
        else if (s_part[pid].ret != NULL || *(svc_slot_t *volatile *)&s_part[pid].retl != NULL) s_rchk.n = 0;
        else if (++s_rchk.n >= 3u) { s_rchk.s = NULL; stack_push(&s_part[pid].ret, s); }
    }
    if (s_cchk_t == 0u || get_us_from(s_cchk_t) < 5000u) return;
    /* 空きにも、返ってきた番号にも、使用中にも無い番号が、2 回続けて見えたら戻す */
    uint32_t left = 0;
    for (uint32_t gi = 0; gi < RPC_GN; gi++) {
        svc_tcp_t *const t = &s_tcp[gi / RPC_SVC_CONNS];
        svc_conn_t *const c = &s_conns[gi];
        const uint64_t b = 1ull << (gi & 63u);
        if (!t->in_use) continue;
        const int fr = (t->cfree[(gi % RPC_SVC_CONNS) >> 6] & b) != 0u;
        const int st = __atomic_load_n(&c->st, __ATOMIC_ACQUIRE);
        if (fr) { if (c->q != NULL) { tcpq_close(c->q, 0); c->q = NULL; } continue; }   /* 受けたところで止まった */
        int odd = 0;
        if (st == SC_FREE) odd = !(__atomic_load_n(&s_closed[gi >> 6], __ATOMIC_ACQUIRE) & b);
        else if (st == SC_ACTIVE && c->p != NULL) odd = !(__atomic_load_n(&c->p->mine[gi >> 6], __ATOMIC_ACQUIRE) & b);
        if (!odd) { s_cchk[gi >> 6] &= ~b; continue; }
        if (!(s_cchk[gi >> 6] & b)) { s_cchk[gi >> 6] |= b; left = 1; continue; }
        s_cchk[gi >> 6] &= ~b;
        if (st == SC_FREE) {
            if (c->q != NULL) { tcpq_close(c->q, 0); c->q = NULL; }
            __atomic_fetch_or(&s_closed[gi >> 6], b, __ATOMIC_ACQ_REL);
            __atomic_store_n(&s_closed_any, 1u, __ATOMIC_RELEASE);
        } else {
            __atomic_fetch_or(&c->p->mine[gi >> 6], b, __ATOMIC_ACQ_REL);
            __atomic_fetch_or(&c->p->rd.w[gi >> 6], b, __ATOMIC_ACQ_REL);
        }
    }
    s_cchk_t = left ? timer_now() : 0u;
}

/* ---- プロトコルを像へ戻す(core0.c。状態を元へ戻せなかったとき)---- */
void rpc_svc_quiesce(void)
{
    for (uint32_t i = 0; i < s_nparts; i++) __atomic_store_n(&s_part[i].stopped, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s_stop, 1u, __ATOMIC_RELEASE);
}
/* 分け前が全部止まり、FS に出した操作も残っていないか(1 なら、もう誰もプロトコルの領域と枠に触らない)*/
int rpc_svc_quiesced(void)
{
    if (s_nparts == 0u || s_part[0].job == NULL) return 1;   /* RPC を使っていない(分け前のジョブが無い)*/
    for (uint32_t i = 0; i < s_nparts; i++) {
        const svc_part_t *const p = &s_part[i];
        if (__atomic_load_n(&p->lost, __ATOMIC_ACQUIRE) || smp_core_halted(i)) { if (!vfs_core_drained(i)) return 0; }
        else if (!__atomic_load_n(&p->stopped, __ATOMIC_ACQUIRE)) return 0;
    }
    return 1;
}
/* プロトコルの領域を戻した後に: 領域の外の状態(分け前と枠の表)を初めに戻し、分け前を動かす */
void rpc_svc_reboot(void)
{
    kmemset(s_slot_bm, 0, sizeof(s_slot_bm));
    for (uint32_t i = 0; i < s_nparts; i++) {
        svc_part_t *const p = &s_part[i];
        p->ret = p->retl = p->ackq = NULL;
        p->nlive = p->used = p->sweep = p->rr = p->hint_h = p->hint_n = 0;
        for (unsigned w = 0; w < RPC_W; w++) p->rd.w[w] = p->act[w] = p->mine[w] = 0;
        if (p->lost) p->rec = 4;
        p->rec_round = s_round;
    }
    /* 枠の持ち主の印は、片付けが見るので消す(空きの表は 0 にした)*/
    for (uint32_t i = 0; i < s_nslots; i++) s_slots[i].pid = P_NONE;
    s_role = smp_core_index();
    __atomic_store_n(&s_stop, 0u, __ATOMIC_RELEASE);
}
/* 自分の分け前の、FS に出したままの呼び出しが無くなれば、止まったと知らせる */
static void part_stop(svc_part_t *p)
{
    if (p->stopped) return;
    for (uint32_t i = 0; i < s_nslots; i++)
        if (s_slots[i].pid == p->id && s_slots[i].at == AT_MINE && s_slots[i].st == SL_PROC) return;
    __atomic_store_n(&p->stopped, 1u, __ATOMIC_RELEASE);
}

static job_result_t svc_step(job_t *self)
{
    svc_part_t *const p = (svc_part_t *)self->ctx;
    if (__atomic_load_n(&s_nadopt, __ATOMIC_RELAXED) != 0u && s_stop == 0u) {   /* 引き継いだのがコア 0 のこともある(網のコアが 1 つ)*/
        const uint8_t me = (uint8_t)(smp_core_index() + 1u);
        for (uint32_t d = 0; d < s_nparts; d++) if (__atomic_load_n(&s_adopt[d], __ATOMIC_ACQUIRE) == me && d != p->id) lost_step(&s_part[d]);
    }
    if (__atomic_load_n(&p->lost, __ATOMIC_ACQUIRE)) return JOB_WAITING;
    if (__atomic_load_n(&s_stop, __ATOMIC_ACQUIRE)) { part_stop(p); return JOB_WAITING; }
    if (__atomic_load_n(&p->nlive, __ATOMIC_ACQUIRE) == 0u && p->ackq == NULL && p->ret == NULL && p->retl == NULL) return JOB_WAITING;
    const uint64_t t0 = timer_now();
    int worked = 0;
    if (p->ackq != NULL) ack_poll(p);
    if (p->ret != NULL || p->retl != NULL) worked |= ret_step(p, t0) != 0u;
    /* 印の立った接続だけを回る。**時間切れで打ち切ったら、次の step はその続きの接続から始める**(段階 15.2)。前は始める語だけを
     * ずらしていて、語の中はいつも番号の若い接続からだったので、混んでいる間は後ろの接続だけが遅れた。始めの語は 2 回に分けて見る */
    const unsigned w0 = p->rr >> 6;
    const uint64_t from = ~0ull << (p->rr & 63u);
    int over = 0;
    for (unsigned k = 0; k <= RPC_W && !over; k++) {
        const unsigned wi = (w0 + k) % RPC_W;
        const uint64_t part = k == 0 ? from : k == RPC_W ? ~from : ~0ull;
        uint64_t m = p->act[wi];
        if (__atomic_load_n(&p->rd.w[wi], __ATOMIC_RELAXED) != 0u) m |= __atomic_exchange_n(&p->rd.w[wi], 0u, __ATOMIC_ACQUIRE);
        p->act[wi] = m & ~part;
        m &= part;
        while (m != 0u) {
            const unsigned b = (unsigned)__builtin_ctzll(m);
            m &= m - 1u;
            svc_conn_t *c = &s_conns[wi * 64u + b];
            if (__atomic_load_n(&c->st, __ATOMIC_ACQUIRE) != SC_ACTIVE || c->p != p) continue;   /* 前の一生の印 */
            const int r = conn_step(c, t0);
            if (r != 0) worked = 1;
            if (r >= 0 && conn_busy(c)) p->act[wi] |= 1ull << b;
            if (get_us_from(t0) >= RPC_SVC_STEP_US) { p->act[wi] |= m; p->rr = (wi * 64u + b + 1u) % RPC_GN; over = 1; break; }
        }
    }
    /* 印の漏れの保険: 生きている接続を少しずつ順に見る(smb_svc.c と同じ)*/
    for (unsigned n = 0, k = 0; !over && n < RPC_SWEEP && k <= RPC_W; k++) {
        const unsigned wi = (p->sweep >> 6) % RPC_W;
        uint64_t m = __atomic_load_n(&p->mine[wi], __ATOMIC_ACQUIRE) & (~0ull << (p->sweep & 63u));
        while (m != 0u && n < RPC_SWEEP) {
            const unsigned b = (unsigned)__builtin_ctzll(m);
            m &= m - 1u;
            const uint32_t gi = wi * 64u + b;
            n++;
            p->sweep = gi + 1u;
            if (conn_busy(&s_conns[gi])) p->act[wi] |= 1ull << b;
        }
        if (m == 0u) p->sweep = ((wi + 1u) % RPC_W) * 64u;
    }
    p->sweep %= RPC_GN;
    const uint64_t us = get_us_from(t0);
    svc_gst_t *const g = &p->g;
    g->all_steps++;
    if (us > g->all_max_us) g->all_max_us = us;
    if (us > 50u) g->all_over50++;
    if (worked) {
        g->steps++;
        if (us > g->step_max_us) g->step_max_us = us;
        if (us > 50u) g->steps_over50++;
    }
    return JOB_WAITING;
}

/* プロトコルのコアの仕事: 渡された手続き・閉じた番号の回収・受け付け */
static job_result_t role_step(job_t *self)
{
    (void)self;
    if (s_stop) return JOB_WAITING;
    svc_gst_t *const g = &s_part[smp_core_index()].g;
    const uint64_t t0 = timer_now();
    (void)home_step(t0, RPC_SVC_STEP_US - 10u);
    closed_collect();
    const uint64_t ta = timer_now();
    /* 1 回の step で見るのは 1 ポートだけ: 受信もこのコアがする構成では、受け付けの確認のたびに NIC を見て届いたものを処理する */
    for (unsigned n = 0; n < RPC_SVC_MAX_TCP; n++) {
        s_acc_i = (s_acc_i + 1u) % RPC_SVC_MAX_TCP;
        if (s_tcp[s_acc_i].in_use) { (void)accept_one(&s_tcp[s_acc_i]); break; }
    }
    const uint64_t ua = get_us_from(ta), us = get_us_from(t0);
    if (ua > g->max_accept_us) g->max_accept_us = ua;
    if (us > g->all_max_us) g->all_max_us = us;
    if (us > 50u) g->all_over50++;
    if (s_rchk.s != NULL || s_cchk_t != 0u) role_check();
    return JOB_WAITING;
}

/* 分け前を用意する(初めの待ち受けのとき)*/
static int parts_start(void)
{
    if (s_nparts == 0u) return -1;
    if (s_part[0].job != NULL) return 0;
    for (uint32_t i = 0; i < s_nslots; i++) s_slots[i].pid = P_NONE;
    kbig_init(&s_big, s_big_mem, RPC_SVC_BIG_POOL, RPC_SVC_BIG_SHIFT, s_big_map, sizeof(s_big_map) / 8u);
    s_big_init = 1;
    tcpq_on_core_lost(vpart_net_core_lost);
    tcpq_on_core_lost(part_core_lost);
    vfs_lost_hooks(part_ready, part_taken, part_owns);
    s_role = smp_core_index();
    s_role_job = job_spawn(role_step, NULL, "rpc-role");
    if (s_role_job == NULL) return -1;
    job_pin_to_core(s_role_job, s_role);
    for (uint32_t i = s_nparts; i-- > 0u;) {
        svc_part_t *const p = &s_part[i];
        p->id = (uint8_t)i;
        p->job = job_spawn(svc_step, p, "rpc-tcp");
        if (p->job == NULL) return -1;
        job_pin_to_core(p->job, i);
    }
    return 0;
}

int rpc_svc_tcp_start(uint16_t port)
{
    svc_tcp_t *s = NULL;
    for (unsigned i = 0; i < RPC_SVC_MAX_TCP; i++) {
        if (s_tcp[i].in_use && s_tcp[i].port == port) return 0;
        if (!s_tcp[i].in_use && s == NULL) s = &s_tcp[i];
    }
    if (s == NULL || parts_start() != 0) return -1;
    const int l = tcpq_listen(port);
    if (l < 0) return -1;
    for (unsigned i = 0; i < RPC_SVC_CONNS; i++) s->cfree[i >> 6] |= 1ull << (i & 63u);
    s->port = port;
    s->listener = l;
    s->in_use = 1;
    osal_log(OSAL_LOG_INFO, "rpc: TCP %u で待ち受け(記録の上限 %u バイト、枠 %u)\n", port, s_max_record, s_nslots);
    return 0;
}

/* ---- UDP(rpcbind と mountd。受信の上でその場で 1 つ答える。後で答える手続きは受けない)---- */
#define SVC_UDP_PORTS 3u   /* 111 / 20048 / NLM(段階 4)*/
static uint16_t s_udp_port[SVC_UDP_PORTS];
static uint8_t  s_udp_out[RPC_SVC_UDP_MAX];
static uint32_t s_udp_rx, s_udp_tx, s_udp_drop;

/* 後で答える UDP の呼び出し(段階 17.2: MNT で下のディレクトリを辿る。mount.nfs は v3 の MNT をまず UDP で送る)。枠が無ければ、その場で
 * 答えられるものだけを答える。RPCSEC_GSS は TCP だけなので枠を渡さない */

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
    vsec_point();   /* 答える前に確定する */
    vfs_done_passed();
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
    if (vsec_enter_wait() != 0) { if (u) u->busy = 0; return; }
    const uint32_t n = rpc_process(data, (uint32_t)len, ctx, out, RPC_SVC_UDP_MAX);
    vsec_leave();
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
    rpc_stat_t rs;
    const rpc_stat_t *g = &rs;
    svc_gst_t t;
    uint32_t used = 0, ack = 0;
    rpc_stat_sum(&rs);
    gst_sum(&t);
    for (uint32_t w = 0; w < s_nslots / 64u; w++) used += kpopc64(s_slot_bm[w]);
    for (uint32_t i = 0; i < s_nslots; i++) ack += s_slots[i].pid != P_NONE && s_slots[i].st == SL_ACK;
    osal_log(OSAL_LOG_INFO, "rpc: 呼び出し %u(成功 %u)、捨てた: CALL でない %u / 短い %u\n",
             g->calls, g->success, g->dropped_not_call, g->dropped_short);
    osal_log(OSAL_LOG_INFO, "rpc: 拒否: RPC_MISMATCH %u、AUTH_BADCRED %u、AUTH_BADVERF %u、PROG_UNAVAIL %u、"
             "PROG_MISMATCH %u、PROC_UNAVAIL %u、GARBAGE_ARGS %u、SYSTEM_ERR %u(応答が入らない %u)\n",
             g->rpc_mismatch, g->auth_badcred, g->auth_badverf, g->prog_unavail, g->prog_mismatch,
             g->proc_unavail, g->garbage_args, g->system_err, g->reply_too_big);
    osal_log(OSAL_LOG_INFO, "rpc: 枠 %u 個(いま %u、最大 %llu = コアごとの最大の合計)\n", s_nslots, used, (unsigned long long)t.used_max);
    osal_log(OSAL_LOG_INFO, "rpc: 記録が揃ってから応答ができるまで 平均 %llu us、最大 %llu us(%llu 回)\n",
             (unsigned long long)(t.lat_n ? t.lat_sum_us / t.lat_n : 0), (unsigned long long)t.lat_max_us, (unsigned long long)t.lat_n);
    osal_log(OSAL_LOG_INFO, "rpc: 受信のリングに留める記録: %u バイト以上(0 = 留めない)、留めた %llu(うち端で折り返す %llu、折り返しも留める %u)、"
             "届き切るのを待った %llu\n", s_hold_min, (unsigned long long)t.held, (unsigned long long)t.held_wrap, s_hold_wrap,
             (unsigned long long)t.hold_wait);
    osal_log(OSAL_LOG_INFO, "rpc: 大きい記録と応答(I/O の上限 %u バイト): 共有の置き場 %u MiB(いま %u / 最大 %u 単位、最大 %u バイト、"
             "借りた %llu・断った %llu・譲った %llu)、大きい記録 %llu(置き場を待った %llu)、大きい応答 %llu(借りられず短く答えた %llu)\n",
             RPC_SVC_IO_MAX, RPC_SVC_BIG_POOL >> 20, s_big.used, s_big.max_used, s_big.max_bytes, (unsigned long long)s_big.allocs,
             (unsigned long long)s_big.fails, (unsigned long long)s_big.yielded, (unsigned long long)t.big_rx,
             (unsigned long long)t.big_rx_wait, (unsigned long long)t.big_rep_n, (unsigned long long)t.big_rep_fail);
    osal_log(OSAL_LOG_INFO, "rpc: 写さずに参照で送る応答: %u バイト以上(0 = いつも写す)、送った %llu(%llu バイト)、表が一杯で待った %llu、"
             "いま ACK を待つ枠 %u\n", s_ref_min, (unsigned long long)t.ref_sent, (unsigned long long)t.ref_bytes,
             (unsigned long long)t.ref_full, ack);
    osal_log(OSAL_LOG_INFO, "rpc: TLS の応答を参照で送った %llu(%llu バイト)、置き場が借りられず写した %llu\n",
             (unsigned long long)t.tls_ref, (unsigned long long)t.tls_ref_bytes, (unsigned long long)t.tls_ref_nobuf);
    for (unsigned i = 0; i < RPC_SVC_MAX_TCP; i++) {
        if (!s_tcp[i].in_use) continue;
        svc_pst_t q;
        const svc_pst_t *const s = &q;
        unsigned act = 0;
        kmemset(&q, 0, sizeof(q));
        for (uint32_t k = 0; k < s_nparts; k++) {
            const svc_pst_t *const v = &s_part[k].st[i];
            for (uint32_t j = 0; j < PST_SUMS; j++) ((uint32_t *)(void *)&q)[j] += ((const uint32_t *)(const void *)v)[j];
            q.work_calls += v->work_calls;
            for (uint32_t j = 0; j < 5u; j++) if ((&v->max_recv_us)[j] > (&q.max_recv_us)[j]) (&q.max_recv_us)[j] = (&v->max_recv_us)[j];
        }
        for (unsigned k = 0; k < RPC_SVC_CONNS; k++) act += s_conns[i * RPC_SVC_CONNS + k].st == SC_ACTIVE;
        osal_log(OSAL_LOG_INFO, "rpc: TCP %u: 接続 %u(いま %u)、閉じた: FIN %u / RST %u / 長すぎる記録 %u / 断片が多すぎる %u / 送れない %u、"
                 "送信の待ち %u、枠の待ち %u(接続ごとの上限 %u)、持ち主の無い枠 %u、閉じ始め %u / 閉じ終わり %u、"
                 "仕事をした step %llu 回 最大 %u us 50 us 超 %llu、全部の step %llu 回 最大 %llu us 50 us 超 %llu"
                 "(部分ごとの最大: accept の確認 %u / 受信 %u / 処理 %u / 送信 %u / 閉じ始め %u us)\n",
                 s_tcp[i].port, s->accepted, act, s->closed_fin, s->closed_rst, s->closed_too_big, s->closed_frags,
                 s->closed_err, s->tx_wait, s->slot_wait, s->conn_slot_wait, s->orphaned, s->close_begun, s->close_done,
                 (unsigned long long)t.steps, (unsigned)t.step_max_us, (unsigned long long)t.steps_over50, (unsigned long long)t.all_steps,
                 (unsigned long long)t.all_max_us, (unsigned long long)t.all_over50, (unsigned)t.max_accept_us,
                 (unsigned)s->max_recv_us, (unsigned)s->max_proc_us, (unsigned)s->max_send_us, (unsigned)s->max_close_us);
        if (s->work_calls || s->closed_gss)   /* 長い行は記録で切れるので分ける */
            osal_log(OSAL_LOG_INFO, "rpc: TCP %u: RPCSEC_GSS の区切る仕事 %llu 回、1 回の最大 %u us、窓で捨てて閉じた %u\n", s_tcp[i].port,
                     (unsigned long long)s->work_calls, (unsigned)s->max_work_us, s->closed_gss);
    }
    for (uint32_t k = 0; k < s_nparts; k++) {   /* 段階 29.5b: 仕事がコアに散っているか */
        const svc_part_t *const p = &s_part[k];
        if (p->g.records == 0u && p->g.home_run == 0u && p->nlive == 0u && !p->lost) continue;
        osal_log(OSAL_LOG_INFO, "rpc: コア %u の分け前%s: 接続 %u、記録 %llu(プロトコルのコアへ渡した %llu)、渡されて動かした %llu(1 件の最大 %llu us)、"
                 "枠 %u(最大 %llu)、step の最大 %llu us(50 us 超 %llu)\n", k, p->lost ? "(止まっている)" : "", p->nlive,
                 (unsigned long long)p->g.records, (unsigned long long)p->g.homed, (unsigned long long)p->g.home_run,
                 (unsigned long long)p->g.home_max_us, p->used, (unsigned long long)p->g.used_max, (unsigned long long)p->g.all_max_us,
                 (unsigned long long)p->g.all_over50);
    }
    osal_log(OSAL_LOG_INFO, "rpc: TCP の待たない close: 始め %u / 終わり %u、FIN の再送 %u、FIN_WAIT_2 の時間切れ %u、"
             "再送の上限で RST %u、TIME_WAIT へ %u\n", g_tcp_close_async_begun, g_tcp_close_async_done, g_tcp_close_fin_retx,
             g_tcp_close_fin2_timeout, g_tcp_close_retx_abort, g_tcp_close_timewait);
    for (unsigned k = 0; k < SVC_UDP_PORTS; k++)
        if (s_udp_port[k]) osal_log(OSAL_LOG_INFO, "rpc: UDP %u で待ち受け\n", s_udp_port[k]);
    osal_log(OSAL_LOG_INFO, "rpc: UDP: 受けた %u、返した %u、捨てた %u\n", s_udp_rx, s_udp_tx, s_udp_drop);
    osal_log(OSAL_LOG_INFO, "rpc: back channel: 呼んだ %llu、答え %llu、送れない %llu\n", (unsigned long long)t.cb_sent,
             (unsigned long long)t.cb_replies, (unsigned long long)t.cb_fail);
}

void rpc_svc_stat_clear(void)
{
    kmemset(g_rpc_stats, 0, sizeof(g_rpc_stats));
    rpc_gss_stat_clear();   /* RPCSEC_GSS の数も(段階 14.3)*/
    for (uint32_t i = 0; i < s_nparts; i++) {
        kmemset(&s_part[i].g, 0, sizeof(s_part[i].g));
        kmemset(s_part[i].st, 0, sizeof(s_part[i].st));
    }
    s_udp_rx = s_udp_tx = s_udp_drop = 0;
}
