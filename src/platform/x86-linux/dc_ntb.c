/*
 * 段階 13.2: NTB の模擬(dc_ntb.h を参照)。
 *
 * 張り方(U20 で作り直した): 起動のときに RC QP を 1 本作って INIT まで進め、RECV を積み、交換の欄に(世代・張りの番号・QP の番号・PSN・
 * MKey・GID・MAC・受け口、繋いだ先 = 相方の(世代, 張りの番号)。まだなら 0)を書く。張りの番号は QP を作るたびに 1 増える。
 *   FRESH  作ったまま。コントローラ 1 は相方も作ったままなら繋ぐ(RTS)。コントローラ 0 は、相方が自分へ繋いだと書いてから繋ぐ
 *   COMMIT 繋いだ。相方が自分へ繋いだと書く(= 受けられる)まで何も送らない
 *   PROBE  試しの RDMA_READ を出した。返るまでは「繋がった」としない(上の層は待つだけで、fence の時間切れに当たらない)
 *   OPEN   使える
 * 相方の世代か張りの番号が繋いだ先と違うか、使っていて切れたら、QP を作り直して FRESH へ戻る。先に繋ぐ側を決めてあるので、
 * 行ったり来たりしない。RESET へ戻して番号を保つ形(2RST_QP)は、この FW では戻した後の RST2INIT が BAD_PARAM
 * (syndrome 0x0020fd05)で断られたので使わない。
 * ic_send は「失われず順に届く」約束なので、SEND の中身は相方が処理した印(受け口の後ろの数)が来るまで s_tx に残し、同じ世代の相方へ
 * 張り直したら、相方が処理した数(欄の rx_total)の次から送り直す。写しは張り直すたびに全部送り直す。
 * 錠は短く持つ: fence は錠の中で RDMA_READ を積むだけで、完了は錠を取り直して CQ を少しずつ読みながら待つ
 * (長く持つと、ほかのコアの待ちが smp_lock_wait の「固まった」に当たる)。
 * 送るものは DMA の送り出しの環へ写してから積む(呼び手の src は DMA の領域とは限らない)。環は SQ の完了で空く。
 */
#include "dc_ntb.h"
#include "mlx5_qp.h"
#include "blk_api.h"
#include "platform.h"
#include "job.h"
#include "smp.h"
#include "uart.h"
#include "timer.h"
#include "net.h"
#include "blk_emul.h"
#include "vfs_stable.h"
#include "klock.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define NTB_QP_INDEX   15u
#define NTB_NRECV      64u
#define NTB_MSG_MAX    65536u           /* 段階 13.3: 転送のデータを 64 KiB ずつ運ぶ(vfs_fwd.h の VFS_FWD_MSG)*/
#define NTB_RX_BYTES   (2u << 20)       /* 受け口: 前の 1 MiB = ufs の写し、後ろの 1 MiB = 試験(dc mirtest)*/
#define NTB_CREDIT_OFF NTB_RX_BYTES     /* 受け口の後ろ: 相方が「受けて枠を積み直した数」を書く(送り手の空きの数え)*/
#define NTB_PER_STEP   4u               /* 1 step に渡すメッセージの数(64 KiB を写すので 50 us の内に)*/
#define NTB_MIR_BYTES  (1u << 20)
#define NTB_STAGE      (4u << 20)       /* 写しの送り出しの環(SEND は s_tx に置く)*/
#define NTB_SQ_MAX     480u             /* SQ は 512 WQEBB。積んだまま完了していない数の上限 */
#define NTB_FENCE_MS   200u
#define NTB_RETRY_MS   1000u            /* 張ってからこの間に切れたら、ここまで待って作り直す(作り直しを続けない)*/
#define NTB_PROBE_MS   3000u            /* 試しの READ をこれだけ待つ(NIC の再送が尽きるのは約 8.6 秒)*/

typedef struct {
    volatile uint32_t ver;              /* 奇数 = 書き換え中、0 = まだ無い。読む側は前後で同じことを確かめる */
    volatile uint32_t qpn, psn, mkey;
    volatile uint64_t epoch, rx_iova;
    uint8_t  gid[16], mac[6], pad[2];
    volatile uint64_t mt_acked, mt_size;   /* dc mirtest: fence の後に「答えた」番号と 1 件の大きさ */
    volatile uint64_t tgt_epoch;           /* 繋いだ先(相方の世代と張りの番号)。作ったままなら 0 */
    volatile uint32_t tgt_link, link;      /* link = 自分の張りの番号 */
    volatile uint64_t rx_epoch, rx_total;  /* 世代 rx_epoch の相方から受けて処理した SEND の数(QP を作り直したときの値)*/
} ntb_info_t;
_Static_assert(sizeof(ntb_info_t) <= 512u, "交換の欄に入ること");

enum { NS_BAD = 0, NS_FRESH, NS_COMMIT, NS_PROBE, NS_OPEN };

static mlx5_dev_t   *s_dev;
static mlx5_qp_t     s_qp;
static volatile uint32_t s_lk;             /* klock。持ったままコアが止まれば取り上げて、QP を作り直す(段階 29.6b)*/
static volatile int  s_torn;               /* 取り上げた: QP の状態は書きかけかもしれない */
static volatile int  s_in_step;            /* ntb_step の途中(ここで止まったら QP を作り直す)*/
static volatile int  s_hold;               /* プロトコルのコアの引き継ぎの途中: 受けたものを渡さない */
static volatile int  s_die;                /* 試験(core0stop ntb / netstop N ntb): 次にこのコア + 1 が錠を取ったら、持ったまま止まる */
static volatile int  s_conn;
static volatile int  s_cut;   /* 段階 13.4 の陰性対照(`dc cut on`): 相方の死を知らせずに通信だけ切る(送らない・受けたものを渡さない。繋がりは保つ)*/
static int           s_started, s_state;
static volatile uint32_t s_link;           /* 張りの番号(QP を作るたびに 1 増える)*/
static uint32_t      s_conn_link;
static volatile int  s_err;                /* この QP で完了の誤りを見た */
static uint64_t      s_t_make, s_t_link, s_t_down;   /* 作った / 繋いだ・試し始めた / 切れたと見た時刻 */
static uint32_t      s_probe_target;
static uint64_t      s_sess_epoch;         /* SEND の数を数えている相方の世代 */
static uint64_t      s_rx_total;           /* その相方から受けて処理した SEND の数 */
static uint8_t      *s_tx;                 /* SEND の中身(相方が処理するまで残す。番号 % NTB_NRECV)*/
static uint32_t      s_tx_len[NTB_NRECV];
static uint64_t      s_st_resend, s_down_max_ns;
static int           s_nokeep;             /* 陰性対照(`dc nokeep 1`): 張り直しても SEND を送り直さない */
static uint32_t      s_brk_ms, s_brk_n;    /* 試験(`dc break`): s_brk_ms ごとに QP を誤りにする残りの回数 */
static uint64_t      s_brk_t;
static uint32_t      s_own_ip;
static uint8_t       s_own_mac[6];
static uint64_t      s_conn_epoch;
static uint32_t      s_conn_qpn, s_peer_mkey;
static uint64_t      s_peer_rx;
static uint8_t      *s_rx;                 /* 受け口(相方が書く)*/
static uint8_t      *s_recv;               /* RECV の枠 */
static uint8_t      *s_stage;              /* 送り出しの環 */
static uint8_t      *s_scratch;            /* fence の READ の置き場 */
static uint8_t      *s_rb;                 /* 段階 13.4: 相方の受け口から自分の写しを読み戻す置き場(1 MiB)*/
static int           s_rb_done;            /* この起動で読み戻しを試した */
static uint64_t      s_head, s_tail;       /* 環の位置(単調に増える)*/
static uint64_t      s_wqe_end[512];
static uint32_t      s_sq_done, s_rq_done, s_rq_handled;
static uint64_t      s_sent, s_credit_tx;     /* 送った SEND の数(張り直しても続きから数える)/ 相方へ書いた「処理した数」*/
static uint64_t      s_st_busy;
static uint32_t      s_rlen[NTB_NRECV];       /* 受けた長さ(CQE から)*/
static uint64_t      s_st_send, s_st_recv, s_st_wr, s_st_wr_bytes, s_st_fence, s_st_fence_fail, s_st_err, s_st_reconn;
static uint64_t      s_fence_max_ns, s_fence_sum_ns;
static uint64_t      s_ping_t0, s_ping_rtt_ns, s_pong;
static job_t        *s_job, *s_mt_job;
static uint32_t      s_mt_size = 64u << 10;
static uint64_t      s_mt_seq, s_mt_iter_max;

static ntb_info_t *info(unsigned k) { return (ntb_info_t *)blk_emul_dc_area(k); }

static uint64_t ns_from(uint64_t t0) { return (timer_now() - t0) * 1000000000ull / timer_freq(); }

static void ntb_lock(void)
{
    if (klock_take(&s_lk)) {
        s_torn = 1;
        s_err = 1;
        s_conn = 0;
        uart_printf("[ntb] 錠を持ったまま止まったコアから取り上げた。QP を作り直す\n");
    }
    if (s_die != 0 && (unsigned)s_die == smp_core_index() + 1u) { s_die = 0; smp_core_halt(smp_core_index()); for (;;) { } }
}
static void ntb_unlock(void) { klock_give(&s_lk); }

/* CQ を読む(錠の中で)。戻り値 = 読んだ数、誤りは s_conn = 0 */
static unsigned ntb_poll_locked(unsigned max)
{
    unsigned n = 0;
    while (n < max) {
        int is_send = 0;
        uint32_t rlen = 0;
        uint8_t synd = 0;
        const int r = mlx5_qp_poll_cqe(s_dev, &s_qp, &is_send, &rlen, &synd);
        if (r == 0) break;
        n++;
        if (r < 0) {
            if (!s_err) uart_printf("[ntb] 完了の誤り(syndrome 0x%02x、opcode %x)。相方との繋がりを切る\n", synd,
                                    (unsigned)mlx5_qp_last_cqe_opcode(s_dev, &s_qp));
            s_st_err++;
            s_err = 1;
            s_conn = 0;
            continue;
        }
        if (is_send) {
            s_tail = s_wqe_end[s_sq_done & 511u];
            s_sq_done++;
        } else {
            s_rlen[s_rq_done % NTB_NRECV] = rlen;
            __atomic_store_n(&s_rq_done, s_rq_done + 1u, __ATOMIC_RELEASE);
        }
    }
    return n;
}

/* 環から len バイトを取る(錠の中で)。空くまで CQ を読む。失えば NULL */
static uint8_t *stage_take(uint32_t len)
{
    const uint64_t t0 = timer_now();
    for (;;) {
        if (!s_conn) return NULL;
        uint64_t pos = s_head;
        if ((pos % NTB_STAGE) + len > NTB_STAGE) pos += NTB_STAGE - (pos % NTB_STAGE);   /* 末尾を跨がない */
        if (pos + len - s_tail <= NTB_STAGE && s_qp.sq_pc - s_sq_done < NTB_SQ_MAX) {
            s_head = pos + len;
            return s_stage + (pos % NTB_STAGE);
        }
        ntb_poll_locked(64u);
        if (ns_from(t0) > (uint64_t)NTB_FENCE_MS * 1000000ull) { uart_printf("[ntb] 送り出しの環が空かない\n"); s_conn = 0; return NULL; }
    }
}

int dc_ntb_connected(void) { return s_conn; }

static uint64_t peer_credit(void) { return __atomic_load_n((volatile uint64_t *)(s_rx + NTB_CREDIT_OFF), __ATOMIC_ACQUIRE); }

/* 0 = 積んだ、-1 = 相方なし / 長すぎる、-2 = 相方の受け枠が空いていない(後で出し直す)*/
int dc_ntb_send(const void *msg, uint32_t len)
{
    if (s_cut) { s_st_busy++; return -2; }   /* 切れている: 送り手は出し直しを待つ */
    if (!s_conn || len == 0 || len > NTB_MSG_MAX) return -1;
    ntb_lock();
    if (s_conn && s_sent - peer_credit() >= NTB_NRECV) { s_st_busy++; ntb_unlock(); return -2; }
    int rc = -1;
    if (stage_take(0) != NULL) {   /* SQ の空きを待つ(中身は s_tx に置く)*/
        const uint32_t k = (uint32_t)(s_sent % NTB_NRECV);
        uint8_t *b = s_tx + (size_t)k * NTB_MSG_MAX;
        memcpy(b, msg, len);
        s_tx_len[k] = len;
        s_wqe_end[s_qp.sq_pc & 511u] = s_head;
        /* 先に数える: 積んだ後・数える前にコアが止まると、相方の「処理した数」より少なくなり、受け枠の数えがずっと合わない(段階 29.6b)*/
        __atomic_store_n(&s_sent, s_sent + 1u, __ATOMIC_SEQ_CST);
        rc = mlx5_qp_post_send(s_dev, &s_qp, b, len);
        if (rc == 0) s_st_send++; else s_sent--;
    }
    ntb_unlock();
    return rc;
}

/* 相方の受け口の off へ書く(錠の中で)*/
static int write_locked(uint64_t off, const void *src, uint32_t len)
{
    uint8_t *b = stage_take(len);
    if (b == NULL) return -1;
    memcpy(b, src, len);
    s_wqe_end[s_qp.sq_pc & 511u] = s_head;
    return mlx5_qp_post_rdma_write(s_dev, &s_qp, b, len, s_peer_rx + off, s_peer_mkey);
}

static int ntb_write(uint32_t off, const void *src, uint32_t len)
{
    if (!s_conn || off > NTB_RX_BYTES || len > NTB_RX_BYTES - off) return -1;
    if (len == 0) return 0;
    ntb_lock();
    uint8_t *b = stage_take(len);
    int rc = -1;
    if (b != NULL) {
        memcpy(b, src, len);
        s_wqe_end[s_qp.sq_pc & 511u] = s_head;
        rc = mlx5_qp_post_rdma_write(s_dev, &s_qp, b, len, s_peer_rx + off, s_peer_mkey);
        if (rc == 0) { s_st_wr++; s_st_wr_bytes += len; }
    }
    ntb_unlock();
    return rc;
}

int dc_ntb_mirror_write(uint32_t off, const void *src, uint32_t len)
{
    if (s_cut) return -1;
    if (off > NTB_MIR_BYTES || len > NTB_MIR_BYTES - off) return -1;
    return ntb_write(off, src, len);
}

int dc_ntb_fence(void)
{
    if (s_cut) { s_st_fence_fail++; return -1; }   /* 切れている(繋がりを切ったとは見ない)*/
    if (!s_conn) return -1;
    const uint64_t t0 = timer_now();
    ntb_lock();
    const uint32_t link = s_link;
    uint8_t *b = stage_take(0);
    if (b == NULL) { ntb_unlock(); s_st_fence_fail++; return -1; }
    s_wqe_end[s_qp.sq_pc & 511u] = s_head;
    const uint32_t target = s_qp.sq_pc + 1u;
    const int rc = mlx5_qp_post_rdma_read(s_dev, &s_qp, s_scratch, 8u, s_peer_rx, s_peer_mkey);
    ntb_unlock();
    if (rc != 0) { s_st_fence_fail++; return -1; }
    /* READ の完了まで(SQ は順に完了する)。待つ間に張り直されたら、数えは新しい QP のものなので失敗とする */
    for (;;) {
        int st = 0;   /* 1 = 届いた、-1 = 失った */
        ntb_lock();
        if (s_link != link) st = -1;
        else {
            if (s_conn) ntb_poll_locked(64u);
            if ((int32_t)(s_sq_done - target) >= 0) st = 1;
            else if (!s_conn) st = -1;
            else if (ns_from(t0) > (uint64_t)NTB_FENCE_MS * 1000000ull) {
                uart_printf("[ntb] fence が %u ms 返らない。相方を失ったと見る\n", NTB_FENCE_MS);
                s_conn = 0;
                st = -1;
            }
        }
        ntb_unlock();
        if (st > 0) break;
        if (st < 0) { s_st_fence_fail++; return -1; }
    }
    const uint64_t ns = ns_from(t0);
    s_st_fence++;
    s_fence_sum_ns += ns;
    if (ns > s_fence_max_ns) s_fence_max_ns = ns;
    return 0;
}

const uint8_t *dc_ntb_peer_mirror(uint32_t *size)
{
    if (size) *size = NTB_MIR_BYTES;
    return s_rx;
}

/* ---- 繋ぐ ---- */
static void publish(void)
{
    ntb_info_t *me = info(blk_emul_dc_id());
    const uint32_t v = me->ver | 1u;   /* 前の起動が書きかけで落ちていても奇数から始める */
    const int linked = s_state >= NS_COMMIT;
    __atomic_store_n(&me->ver, v, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    me->tgt_epoch = linked ? s_conn_epoch : 0u;
    me->tgt_link = linked ? s_conn_link : 0u;
    me->link = s_link;
    me->rx_epoch = s_sess_epoch;
    me->rx_total = s_rx_total;
    me->qpn = s_qp.qpn;
    me->psn = s_qp.local_psn;
    me->mkey = s_qp.mkey;
    me->epoch = blk_emul_dc_inc();
    me->rx_iova = mlx5_dma_addr(s_rx);
    mlx5_build_roce_gid_v4(s_own_ip, me->gid);
    memcpy(me->mac, s_own_mac, 6);
    __atomic_store_n(&me->ver, v + 1u, __ATOMIC_RELEASE);
}

/* 相方の欄を写す。1 = 揃っている */
static int peer_info(ntb_info_t *o)
{
    const ntb_info_t *p = info(1u - blk_emul_dc_id());
    const uint32_t v = __atomic_load_n(&p->ver, __ATOMIC_ACQUIRE);
    if (v == 0u || (v & 1u)) return 0;
    memcpy(o, (const void *)p, sizeof(*o));
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return __atomic_load_n(&p->ver, __ATOMIC_ACQUIRE) == v && o->link != 0u;
}

static int post_recvs(void)
{
    for (unsigned i = 0; i < NTB_NRECV; i++)
        if (mlx5_qp_post_recv(s_dev, &s_qp, s_recv + (size_t)i * NTB_MSG_MAX, NTB_MSG_MAX) != 0) return -1;
    return 0;
}

/* QP を作って INIT まで進め、RECV を積む(錠の中で)。SEND の数え(s_sent・s_rx_total)は変えない */
static int qp_make(void)
{
    s_state = NS_BAD;
    s_t_make = timer_now();
    s_link++;
    s_err = 0;
    s_sq_done = s_rq_done = s_rq_handled = 0;
    s_head = s_tail = 0;
    if (mlx5_qp_create_rc(s_dev, &s_qp, NTB_QP_INDEX) != 0) return -1;
    s_qp.local_gid_index = 0;
    if (mlx5_qp_modify_rst2init(s_dev, &s_qp) != 0 || post_recvs() != 0) return -1;
    s_state = NS_FRESH;
    return 0;
}

static void ntb_remake(const char *why)
{
    ntb_lock();
    if (s_state == NS_OPEN && s_t_down == 0) s_t_down = timer_now();
    s_conn = 0;
    if (s_state != NS_BAD && !s_torn) while (ntb_poll_locked(64u)) { }
    s_torn = 0;
    (void)mlx5_qp_destroy(s_dev, &s_qp);
    const int ok = qp_make() == 0;
    ntb_unlock();
    s_st_reconn++;
    publish();
    uart_printf("[ntb] %sので QP を作り直した(張りの番号 %u、QP %u%s)\n", why, s_link, s_qp.qpn, ok ? "" : "、失敗");
}

/* 相方の QP へ繋ぐ(RTS まで)。相方が同じ世代なら SEND の数えを続け、違えば 0 から */
static void ntb_commit(const ntb_info_t *p)
{
    ntb_lock();
    if (p->epoch != s_sess_epoch) {
        s_sess_epoch = p->epoch;
        s_sent = s_rx_total = 0;
    }
    s_conn_epoch = p->epoch;
    s_conn_link = p->link;
    s_conn_qpn = p->qpn;
    s_peer_mkey = p->mkey;
    s_peer_rx = p->rx_iova;
    /* 相方の前の QP はもう無い(作り直した後に欄を書く)ので、この数を後から上書きするものは届かない */
    __atomic_store_n((volatile uint64_t *)(s_rx + NTB_CREDIT_OFF), p->rx_epoch == blk_emul_dc_inc() ? p->rx_total : 0ull, __ATOMIC_RELEASE);
    s_credit_tx = s_rx_total;   /* 相方も同じように、こちらの欄から取る */
    if (mlx5_qp_modify_init2rtr(s_dev, &s_qp, p->qpn, p->gid, p->mac, p->psn) != 0 || mlx5_qp_modify_rtr2rts(s_dev, &s_qp) != 0) s_err = 1;
    s_state = NS_COMMIT;
    s_t_link = timer_now();
    ntb_unlock();
    publish();   /* 繋いだ先を書く(相方はこれを見て送り始める)*/
}

/* 試しの READ を出す。起動して初めてなら、相方の受け口にある自分の写し(落ちる前に書いていたもの、1 MiB)を読み戻すことを兼ねる
 * (段階 13.4 の復帰。使い始める = 写しを上書きする前に読む)*/
static void ntb_probe(void)
{
    ntb_lock();
    const uint32_t step = s_rb_done ? 8u : 262144u, end = s_rb_done ? 8u : NTB_MIR_BYTES;
    for (uint32_t off = 0; off < end; off += step) {
        s_wqe_end[s_qp.sq_pc & 511u] = s_head;
        if (mlx5_qp_post_rdma_read(s_dev, &s_qp, s_rb_done ? s_scratch : s_rb + off, step, s_peer_rx + off, s_peer_mkey) != 0) s_err = 1;
    }
    s_probe_target = s_qp.sq_pc;
    s_state = NS_PROBE;
    s_t_link = timer_now();
    ntb_unlock();
}

/* 読み戻した 1 MiB の安定記憶の見出しが正しければ、自分の写しの領域へ写す(自分の写しはプロセスの中にあり、落ちると消える)。
 * 相方も起動したばかりなら受け口は 0 なので何もしない */
static void readback_apply(void)
{
    s_rb_done = 1;
    if (vfs_stable_area_in(s_rb, NTB_MIR_BYTES, 0, NULL) == NULL) { uart_printf("[ntb] 相方の受け口に自分の写しは無い(読み戻さない)\n"); return; }
    const blk_ops_t *o = blk_emul_ops();
    uint32_t sz = 0;
    uint8_t *mine = (o && o->ic_mirror_base) ? (uint8_t *)o->ic_mirror_base(&sz) : NULL;
    if (mine == NULL) return;
    memcpy(mine, s_rb, sz < NTB_MIR_BYTES ? sz : NTB_MIR_BYTES);
    uart_printf("[ntb] 相方の受け口から自分の写しを読み戻した(%u KiB、%llu us)\n", NTB_MIR_BYTES / 1024u,
                (unsigned long long)(ns_from(s_t_link) / 1000u));
}

/* 試しの READ が返った: 相方が処理していない SEND を送り直してから使い始める */
static void ntb_open(void)
{
    const uint64_t probe_us = ns_from(s_t_link) / 1000u;
    if (!s_rb_done) readback_apply();
    ntb_lock();
    unsigned n = 0;
    for (uint64_t i = peer_credit(); i < s_sent && !s_nokeep; i++, n++) {
        const uint32_t k = (uint32_t)(i % NTB_NRECV);
        s_wqe_end[s_qp.sq_pc & 511u] = s_head;
        if (mlx5_qp_post_send(s_dev, &s_qp, s_tx + (size_t)k * NTB_MSG_MAX, s_tx_len[k]) != 0) { s_err = 1; break; }
    }
    s_st_resend += n;
    s_state = NS_OPEN;
    s_t_link = timer_now();
    if (!s_err) s_conn = 1;
    ntb_unlock();
    const uint64_t down = s_t_down ? ns_from(s_t_down) : 0;
    if (down > s_down_max_ns) s_down_max_ns = down;
    s_t_down = 0;
    uart_printf("[ntb] 相方(世代 %llu、QP %u)へ繋いだ(張りの番号 %u、試しの READ %llu us、送り直した SEND %u、切れていた %llu ms)\n",
                (unsigned long long)s_conn_epoch, s_conn_qpn, s_link, (unsigned long long)probe_us, n, (unsigned long long)(down / 1000000u));
    /* 段階 13.4: 切れている間(起動の直後も)に書いた写しは相方へ届いていない。写しの領域を全部送り直す
     * (後の書き込みは同じ QP で後に届くので、送り直しの途中で書き換わっても相方の側は最後の値になる)*/
    const blk_ops_t *o = blk_emul_ops();
    uint32_t sz = 0, sent = 0;
    const uint8_t *b = (o && o->ic_mirror_base) ? (const uint8_t *)o->ic_mirror_base(&sz) : NULL;
    if (sz > NTB_MIR_BYTES) sz = NTB_MIR_BYTES;
    for (uint32_t off = 0; b && off < sz; off += 65536u) {
        const uint32_t l = sz - off < 65536u ? sz - off : 65536u;
        if (ntb_write(off, b + off, l) != 0) break;
        sent += l;
    }
    uart_printf("[ntb] 写しの領域を送り直した(%u KiB)\n", sent / 1024u);
}

/* 繋ぎの状態を進める(ジョブから)*/
static void ntb_link_step(void)
{
    ntb_info_t p;
    const int have = peer_info(&p);
    if (s_state == NS_OPEN && !s_conn && s_t_down == 0) s_t_down = timer_now();
    if (s_state >= NS_COMMIT && have && (p.epoch != s_conn_epoch || p.link != s_conn_link)) {
        ntb_remake(p.epoch != s_conn_epoch ? "相方が立ち直した" : "相方が QP を作り直した");
    } else if (s_state == NS_BAD || (s_state >= NS_COMMIT && s_err) || (s_state == NS_OPEN && !s_conn)) {
        if (ns_from(s_state == NS_BAD ? s_t_make : s_t_link) < (uint64_t)NTB_RETRY_MS * 1000000ull) return;
        ntb_remake("繋がりが切れた");
    } else if (s_state == NS_PROBE && ns_from(s_t_link) > (uint64_t)NTB_PROBE_MS * 1000000ull) {
        ntb_remake("試しの READ が返らない");
    }
    if (!have) return;
    const int to_me = p.tgt_epoch == blk_emul_dc_inc() && p.tgt_link == s_link;   /* 相方は自分へ繋いだ = 受けられる */
    if (s_state == NS_FRESH && (blk_emul_dc_id() == 1u ? p.tgt_epoch == 0u : to_me)) ntb_commit(&p);
    if (s_state == NS_COMMIT && !s_err && to_me && p.epoch == s_conn_epoch && p.link == s_conn_link) ntb_probe();
    if (s_state == NS_PROBE) {
        ntb_lock();
        ntb_poll_locked(64u);
        ntb_unlock();
        if (!s_err && (int32_t)(s_sq_done - s_probe_target) >= 0) ntb_open();
    }
}

/* ---- 受けたメッセージ ---- */
#define NTB_PING 0x474e495043445546ull   /* "FUDCPING" */
#define NTB_PONG 0x474e4f5043445546ull   /* "FUDCPONG" */

static void ntb_deliver(const uint8_t *m, uint32_t len)
{
    s_st_recv++;
    uint64_t tag = 0;
    if (len >= 8) memcpy(&tag, m, 8);
    if (tag == NTB_PING) {
        uint64_t pong[2] = { NTB_PONG, 0 };
        if (len >= 16) memcpy(&pong[1], m + 8, 8);
        (void)dc_ntb_send(pong, sizeof(pong));
        return;
    }
    if (tag == NTB_PONG) {
        s_ping_rtt_ns = ns_from(s_ping_t0);
        __atomic_add_fetch(&s_pong, 1u, __ATOMIC_ACQ_REL);
        return;
    }
    ufs_ic_recv(m, len);
}

static job_result_t ntb_step1(void)
{
    ntb_link_step();
    if (s_brk_n && s_conn && ns_from(s_brk_t) > (uint64_t)s_brk_ms * 1000000ull) {   /* 試験: 使っている QP を誤りにする */
        s_brk_n--;
        s_brk_t = timer_now();
        if (mlx5_qp_force_err(s_dev, s_qp.qpn) != 0) uart_printf("dc break: 2ERR_QP に失敗\n");
    }
    if (!s_conn || s_cut || s_hold) return JOB_WAITING;
    ntb_lock();
    ntb_poll_locked(32u);
    ntb_unlock();
    /* 受けたものを順に渡し、枠を積み直す(RC の RECV は積んだ順に完了する)*/
    for (unsigned n = 0; n < NTB_PER_STEP && s_rq_handled != __atomic_load_n(&s_rq_done, __ATOMIC_ACQUIRE); n++) {
        const unsigned slot = s_rq_handled % NTB_NRECV;
        uint8_t *m = s_recv + (size_t)slot * NTB_MSG_MAX;
        ntb_deliver(m, s_rlen[slot]);   /* 途中でコアが止まれば、引き継いだコアがもう一度渡す(受ける側が二度目を捨てる。段階 29.6c)*/
        s_rq_handled++;
        ntb_lock();
        (void)mlx5_qp_post_recv(s_dev, &s_qp, m, NTB_MSG_MAX);
        ntb_unlock();
        s_rx_total++;
    }
    /* 処理した数を相方へ知らせる(相方の送り手の空きの数えと、残した SEND を捨てる印)。RECV を積んだ後に書くので、相方が見た時には枠がある */
    if (s_conn && s_credit_tx != s_rx_total) {
        ntb_lock();
        const uint64_t v = s_rx_total;
        if (write_locked(NTB_CREDIT_OFF, &v, 8u) == 0) s_credit_tx = v;
        ntb_unlock();
    }
    return JOB_WAITING;
}

static job_result_t ntb_step(job_t *self)
{
    (void)self;
    __atomic_store_n(&s_in_step, 1, __ATOMIC_SEQ_CST);
    const job_result_t r = ntb_step1();
    __atomic_store_n(&s_in_step, 0, __ATOMIC_SEQ_CST);
    return r;
}

/* 段階 29.6b: プロトコルのコアが止まった(ジョブは core0.c が移す)。転送の層を立て直すまで、受けたものは渡さない(繋がりは保つ。写しと fence は
 * ほかのコアが続ける)。step の途中で止まっていれば、受けた数や張り直しの段が中途半端なので QP を作り直す */
void dc_ntb_hold(int on)
{
    if (!s_started) return;
    if (on && s_in_step) { ntb_lock(); s_err = 1; s_conn = 0; ntb_unlock(); }
    s_hold = on;
}
void dc_ntb_test_die(unsigned core) { s_die = (int)core + 1; }

int dc_ntb_start(mlx5_dev_t *dev, uint32_t own_ip, const uint8_t own_mac[6])
{
    if (!blk_emul_dc_on() || s_started) return 0;
    s_dev = dev;
    s_rx = (uint8_t *)dma_alloc(NTB_RX_BYTES + 4096u, 4096u, DMA_DEVICE).cpu;
    s_recv = (uint8_t *)dma_alloc((uint64_t)NTB_NRECV * NTB_MSG_MAX, 4096u, DMA_DEVICE).cpu;
    s_stage = (uint8_t *)dma_alloc(NTB_STAGE, 4096u, DMA_DEVICE).cpu;
    s_scratch = (uint8_t *)dma_alloc(4096u, 4096u, DMA_DEVICE).cpu;
    s_rb = (uint8_t *)dma_alloc(NTB_MIR_BYTES, 4096u, DMA_DEVICE).cpu;
    s_tx = (uint8_t *)dma_alloc((uint64_t)NTB_NRECV * NTB_MSG_MAX, 4096u, DMA_DEVICE).cpu;
    if (!s_rx || !s_recv || !s_stage || !s_scratch || !s_rb || !s_tx) { uart_printf("[ntb] DMA の領域が取れない\n"); return -1; }
    memset(s_rx, 0, NTB_RX_BYTES + 4096u);
    uint8_t gid[16];
    mlx5_build_roce_gid_v4(own_ip, gid);
    if (mlx5_set_roce_address(dev, 0, gid, own_mac) != 0) { uart_printf("[ntb] SET_ROCE_ADDRESS に失敗\n"); return -1; }
    if (qp_make() != 0) { uart_printf("[ntb] RC QP を作れない\n"); return -1; }
    s_started = 1;
    s_own_ip = own_ip;
    memcpy(s_own_mac, own_mac, 6);
    info(blk_emul_dc_id())->mt_acked = 0;
    info(blk_emul_dc_id())->mt_size = 0;
    publish();
    s_job = job_spawn(ntb_step, NULL, "dc-ntb");
    if (s_job == NULL) return -1;
    job_pin_to_core(s_job, 0u);
    uart_printf("[ntb] コントローラ %u: QP %u、受け口 IOVA %llx(%u MiB)。相方を待つ\n", blk_emul_dc_id(), s_qp.qpn,
                (unsigned long long)mlx5_dma_addr(s_rx), NTB_RX_BYTES >> 20);
    return 0;
}

/* ---- 試験: dc mirtest / mircheck ----
 * mirtest: 試験の領域(受け口の後ろの 1 MiB)を mt_size ごとの枠に分け、番号 i の件を枠 i % NS に「全部の 8 バイトが i」で書き、
 * ic_fence の後(nofence なら書いてすぐ)に交換の欄の mt_acked = i とする(客へ答えたことの代わり。共有の領域なので、VM を殺しても残る)。
 * mircheck(残った側): 相方の mt_acked = a に対し、番号 a - NS + 1 .. a の枠に、その番号以上の件が全部の語で揃っているかを見る。 */
static uint8_t *s_mt_src;
static job_result_t mt_step(job_t *self)
{
    (void)self;
    if (!s_conn) { uart_printf("[ntb] mirtest: 繋がりが無いので止める(%llu 件)\n", (unsigned long long)s_mt_seq); s_mt_job = NULL; return JOB_DONE; }
    const uint32_t ns = NTB_MIR_BYTES / s_mt_size;
    const uint64_t t0 = timer_now();
    const uint64_t i = ++s_mt_seq;
    uint64_t *w = (uint64_t *)s_mt_src;
    for (uint32_t k = 0; k < s_mt_size / 8u; k++) w[k] = i;
    if (ntb_write(NTB_MIR_BYTES + (uint32_t)(i % ns) * s_mt_size, s_mt_src, s_mt_size) != 0) return JOB_WAITING;
    if (!g_dc_nofence && dc_ntb_fence() != 0) return JOB_WAITING;
    info(blk_emul_dc_id())->mt_acked = i;
    const uint64_t us = ns_from(t0) / 1000u;
    if (us > s_mt_iter_max) s_mt_iter_max = us;
    return JOB_WAITING;
}

static void mircheck(void)
{
    const ntb_info_t *p = info(1u - blk_emul_dc_id());
    const uint64_t a = p->mt_acked, sz = p->mt_size;
    if (sz == 0 || a == 0) { uart_printf("dc mircheck: 相方は mirtest をしていない\n"); return; }
    const uint32_t ns = NTB_MIR_BYTES / (uint32_t)sz;
    /* 答えていない次の件 a + 1 は、一番古い件 a - ns + 1 の枠へ上書きされる(殺された瞬間の書きかけが混ざる)。
     * 見るのは a - ns + 2 .. a の ns - 1 枠で、上書き中の枠は別に示す */
    unsigned lost = 0, torn = 0;
    uint64_t newest = 0;
    for (uint64_t s = (a + 2u > ns ? a - ns + 2u : 1u); s <= a; s++) {
        const uint64_t *w = (const uint64_t *)(s_rx + NTB_MIR_BYTES + (s % ns) * sz);
        const uint64_t v = w[0];
        int same = 1;
        for (uint64_t k = 1; k < sz / 8u; k++) if (w[k] != v) { same = 0; break; }
        if (!same) torn++;
        else if (v < s) lost++;
        if (v > newest) newest = v;
    }
    const uint64_t *w = (const uint64_t *)(s_rx + NTB_MIR_BYTES + ((a + 1u) % ns) * sz);
    unsigned nx = 0;   /* 上書き中の枠で、次の件 a + 1 が届いていた語の数 */
    for (uint64_t k = 0; k < sz / 8u; k++) if (w[k] == a + 1u) nx++;
    uart_printf("dc mircheck: 相方が答えた番号 %llu(1 件 %llu KiB、%u 枠中 %u 枠を見た)、欠け %u 枠、混ざった %u 枠、届いた中で一番新しい %llu。"
                "答えていない次の件は %u / %llu 語が届いていた\n",
                (unsigned long long)a, (unsigned long long)(sz >> 10), ns, ns - 1u, lost, torn, (unsigned long long)newest,
                nx, (unsigned long long)(sz / 8u));
}

void dc_ntb_cmd(const char *arg)
{
    while (*arg == ' ') arg++;
    if (!s_started) { uart_printf("dc: NTB を立てていない(UFS_DC_ID と装置 1 つの形で)\n"); return; }
    if (!strncmp(arg, "ping", 4)) {
        unsigned n = (unsigned)atoi(arg + 4);
        if (n == 0) n = 10;
        uint64_t sum = 0, mx = 0;
        unsigned got = 0;
        for (unsigned i = 0; i < n; i++) {
            const uint64_t want = s_pong + 1u;
            uint64_t ping[2] = { NTB_PING, i };
            s_ping_t0 = timer_now();
            if (dc_ntb_send(ping, sizeof(ping)) != 0) break;
            while (__atomic_load_n(&s_pong, __ATOMIC_ACQUIRE) < want && ns_from(s_ping_t0) < 100000000ull) ntb_step(NULL);
            if (s_pong < want) break;
            got++;
            sum += s_ping_rtt_ns;
            if (s_ping_rtt_ns > mx) mx = s_ping_rtt_ns;
        }
        uart_printf("dc ping: %u / %u 往復、平均 %llu ns、最大 %llu ns\n", got, n, got ? (unsigned long long)(sum / got) : 0ull,
                    (unsigned long long)mx);
    } else if (!strncmp(arg, "fence", 5)) {
        const uint64_t f0 = s_st_fence;
        for (int i = 0; i < 1000; i++) if (dc_ntb_fence() != 0) break;
        uart_printf("dc fence: %llu 回、平均 %llu ns、最大 %llu ns\n", (unsigned long long)(s_st_fence - f0),
                    s_st_fence ? (unsigned long long)(s_fence_sum_ns / s_st_fence) : 0ull, (unsigned long long)s_fence_max_ns);
    } else if (!strncmp(arg, "cut", 3)) {
        const char *v = arg + 3;
        while (*v == ' ') v++;
        if (*v) s_cut = !strncmp(v, "on", 2) || *v == '1';
        uart_printf("dc: cut %s(陰性対照: 相方の死を知らせずに通信だけ切る)\n", s_cut ? "on" : "off");
    } else if (!strncmp(arg, "break", 5)) {   /* dc break [間隔 ms] [回数]: 使っている QP を誤りにして、張り直しを試す */
        unsigned ms = 0, n = 1;
        (void)sscanf(arg + 5, "%u %u", &ms, &n);
        s_brk_ms = ms;
        s_brk_t = timer_now();
        s_brk_n = n;
        uart_printf("dc break: QP を %u ms ごとに %u 回誤りにする\n", ms, n);
    } else if (!strncmp(arg, "nokeep", 6)) {
        s_nokeep = atoi(arg + 6);
        uart_printf("dc: 張り直した後に SEND を送り直%s\n", s_nokeep ? "さない(陰性対照)" : "す");
    } else if (!strncmp(arg, "nofence", 7)) {
        g_dc_nofence = (uint32_t)atoi(arg + 7);
        uart_printf("dc: ic_fence のダミーリードを%s(陰性対照)\n", g_dc_nofence ? "省く" : "する");
    } else if (!strncmp(arg, "mirtest", 7)) {
        const char *a = arg + 7;
        while (*a == ' ') a++;
        if (!strncmp(a, "stop", 4)) {
            if (s_mt_job) { job_cancel_by_ctx(&s_mt_seq); s_mt_job = NULL; }
            uart_printf("dc mirtest: 止めた(%llu 件、1 件の最大 %llu us)\n", (unsigned long long)s_mt_seq, (unsigned long long)s_mt_iter_max);
            return;
        }
        const unsigned kib = (unsigned)atoi(a);
        s_mt_size = (kib >= 4u && kib <= 256u ? kib : 64u) << 10;
        if (s_mt_src == NULL) s_mt_src = (uint8_t *)dma_alloc(256u << 10, 4096u, DMA_DEVICE).cpu;
        s_mt_seq = 0;
        s_mt_iter_max = 0;
        info(blk_emul_dc_id())->mt_acked = 0;
        info(blk_emul_dc_id())->mt_size = s_mt_size;
        if (s_mt_job == NULL) {
            s_mt_job = job_spawn(mt_step, &s_mt_seq, "dc-mirtest");
            if (s_mt_job) job_pin_to_core(s_mt_job, 0u);
        }
        uart_printf("dc mirtest: 始めた(1 件 %u KiB、fence %s)\n", s_mt_size >> 10, g_dc_nofence ? "なし" : "あり");
    } else if (!strncmp(arg, "mircheck", 8)) {
        mircheck();
    } else {
        const ntb_info_t *p = info(1u - blk_emul_dc_id());
        uart_printf("dc: コントローラ %u、QP %u、繋がり %s(相方の世代 %llu、QP %u。張り直し %llu 回)、相方の欄 %s 世代 %llu\n",
                    blk_emul_dc_id(), s_qp.qpn, s_conn ? "あり" : "無し", (unsigned long long)s_conn_epoch, s_conn_qpn,
                    (unsigned long long)s_st_reconn, p->ver && !(p->ver & 1u) ? "有効" : "無効", (unsigned long long)p->epoch);
        uart_printf("dc: send %llu、受けた %llu、RDMA_WRITE %llu 回 %llu バイト、fence %llu 回(失敗 %llu、平均 %llu ns、最大 %llu ns)、"
                    "完了の誤り %llu、mirtest %llu 件、受け枠を待った %llu、送り直した SEND %llu、切れていた最長 %llu ms\n",
                    (unsigned long long)s_st_send, (unsigned long long)s_st_recv, (unsigned long long)s_st_wr,
                    (unsigned long long)s_st_wr_bytes, (unsigned long long)s_st_fence, (unsigned long long)s_st_fence_fail,
                    s_st_fence ? (unsigned long long)(s_fence_sum_ns / s_st_fence) : 0ull, (unsigned long long)s_fence_max_ns,
                    (unsigned long long)s_st_err, (unsigned long long)s_mt_seq, (unsigned long long)s_st_busy,
                    (unsigned long long)s_st_resend, (unsigned long long)(s_down_max_ns / 1000000u));
    }
}
