/*
 * 段階 13.2: NTB の模擬(dc_ntb.h を参照)。
 *
 * 張り方: 起動のときに RC QP を 1 本作って INIT まで進め、RECV を積み、交換の欄に(世代・QP の番号・PSN・MKey・GID・MAC・受け口、
 * 繋いだ先 = 相方の(世代, QP の番号)。まだなら 0)を書く。ジョブが相方の欄を見て:
 *   - 繋いだことのある QP で、相方の世代が繋いだときと違えば(相方が立ち直した)、QP を壊して作り直す(番号は変わる)。
 *   - 作ったままの QP は、相方も作ったまま(繋いだ先が 0)か、相方の繋いだ先が自分(世代と番号)を指していれば、相方へ繋ぐ。
 * 作り直すのは「相方の世代が変わった」ときだけなので、行ったり来たりしない。RESET へ戻して番号を保つ形(2RST_QP)は、
 * この FW では戻した後の RST2INIT が BAD_PARAM(syndrome 0x0020fd05)で断られたので使わない。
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

#include <string.h>
#include <stdlib.h>

#define NTB_QP_INDEX   15u
#define NTB_NRECV      64u
#define NTB_MSG_MAX    65536u           /* 段階 13.3: 転送のデータを 64 KiB ずつ運ぶ(vfs_fwd.h の VFS_FWD_MSG)*/
#define NTB_RX_BYTES   (2u << 20)       /* 受け口: 前の 1 MiB = ufs の写し、後ろの 1 MiB = 試験(dc mirtest)*/
#define NTB_CREDIT_OFF NTB_RX_BYTES     /* 受け口の後ろ: 相方が「受けて枠を積み直した数」を書く(送り手の空きの数え)*/
#define NTB_PER_STEP   4u               /* 1 step に渡すメッセージの数(64 KiB を写すので 50 us の内に)*/
#define NTB_MIR_BYTES  (1u << 20)
#define NTB_STAGE      (8u << 20)
#define NTB_SQ_MAX     480u             /* SQ は 512 WQEBB。積んだまま完了していない数の上限 */
#define NTB_FENCE_MS   200u

typedef struct {
    volatile uint32_t state;            /* 0 = 書き換え中、1 = 有効 */
    volatile uint32_t qpn, psn, mkey;
    volatile uint64_t epoch, rx_iova;
    uint8_t  gid[16], mac[6], pad[2];
    volatile uint64_t mt_acked, mt_size;   /* dc mirtest: fence の後に「答えた」番号と 1 件の大きさ */
    volatile uint64_t tgt_epoch;           /* 繋いだ先(相方の世代と QP の番号)。作ったままなら 0 */
    volatile uint32_t tgt_qpn, pad2;
} ntb_info_t;

static mlx5_dev_t   *s_dev;
static mlx5_qp_t     s_qp;
static smp_spinlock_t s_lk;
static volatile int  s_conn;
static volatile int  s_cut;   /* 段階 13.4 の陰性対照(`dc cut on`): 相方の死を知らせずに通信だけ切る(送らない・受けたものを渡さない。繋がりは保つ)*/
static int           s_started, s_fresh;   /* s_fresh = 作ったまま(INIT、RECV を積んである)*/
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
static uint64_t      s_sent, s_credit_tx;     /* 送った SEND の数 / 相方へ書いた「積み直した数」*/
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
            if (s_conn) uart_printf("[ntb] 完了の誤り(syndrome 0x%02x、opcode %x)。相方との繋がりを切る\n", synd,
                                    (unsigned)mlx5_qp_last_cqe_opcode(s_dev, &s_qp));
            s_st_err++;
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
    smp_spin_lock(&s_lk);
    if (s_sent - peer_credit() >= NTB_NRECV) { s_st_busy++; smp_spin_unlock(&s_lk); return -2; }
    uint8_t *b = stage_take(len);
    int rc = -1;
    if (b != NULL) {
        memcpy(b, msg, len);
        s_wqe_end[s_qp.sq_pc & 511u] = s_head;
        rc = mlx5_qp_post_send(s_dev, &s_qp, b, len);
        if (rc == 0) { s_st_send++; s_sent++; }
    }
    smp_spin_unlock(&s_lk);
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
    smp_spin_lock(&s_lk);
    uint8_t *b = stage_take(len);
    int rc = -1;
    if (b != NULL) {
        memcpy(b, src, len);
        s_wqe_end[s_qp.sq_pc & 511u] = s_head;
        rc = mlx5_qp_post_rdma_write(s_dev, &s_qp, b, len, s_peer_rx + off, s_peer_mkey);
        if (rc == 0) { s_st_wr++; s_st_wr_bytes += len; }
    }
    smp_spin_unlock(&s_lk);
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
    smp_spin_lock(&s_lk);
    uint8_t *b = stage_take(0);
    if (b == NULL) { smp_spin_unlock(&s_lk); s_st_fence_fail++; return -1; }
    s_wqe_end[s_qp.sq_pc & 511u] = s_head;
    const uint32_t target = s_qp.sq_pc + 1u;
    const int rc = mlx5_qp_post_rdma_read(s_dev, &s_qp, s_scratch, 8u, s_peer_rx, s_peer_mkey);
    smp_spin_unlock(&s_lk);
    if (rc != 0) { s_st_fence_fail++; return -1; }
    /* READ の完了まで(SQ は順に完了する)*/
    while ((int32_t)(__atomic_load_n(&s_sq_done, __ATOMIC_ACQUIRE) - target) < 0) {
        if (!s_conn || ns_from(t0) > (uint64_t)NTB_FENCE_MS * 1000000ull) {
            if (s_conn) uart_printf("[ntb] fence が %u ms 返らない。相方を失ったと見る\n", NTB_FENCE_MS);
            s_conn = 0;
            s_st_fence_fail++;
            return -1;
        }
        smp_spin_lock(&s_lk);
        ntb_poll_locked(64u);
        smp_spin_unlock(&s_lk);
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
static void publish(uint32_t own_ip, const uint8_t mac[6])
{
    ntb_info_t *me = info(blk_emul_dc_id());
    __atomic_store_n(&me->state, 0u, __ATOMIC_RELEASE);
    me->tgt_epoch = s_fresh ? 0u : s_conn_epoch;
    me->tgt_qpn = s_fresh ? 0u : s_conn_qpn;
    me->qpn = s_qp.qpn;
    me->psn = s_qp.local_psn;
    me->mkey = s_qp.mkey;
    me->epoch = blk_emul_dc_inc();
    me->rx_iova = mlx5_dma_addr(s_rx);
    mlx5_build_roce_gid_v4(own_ip, me->gid);
    memcpy(me->mac, mac, 6);
    __atomic_store_n(&me->state, 1u, __ATOMIC_RELEASE);
}

static int post_recvs(void)
{
    for (unsigned i = 0; i < NTB_NRECV; i++)
        if (mlx5_qp_post_recv(s_dev, &s_qp, s_recv + (size_t)i * NTB_MSG_MAX, NTB_MSG_MAX) != 0) return -1;
    return 0;
}

/* QP を作って INIT まで進め、RECV を積む(錠の中で)*/
static int qp_make(void)
{
    if (mlx5_qp_create_rc(s_dev, &s_qp, NTB_QP_INDEX) != 0) return -1;
    s_qp.local_gid_index = 0;
    s_sq_done = s_rq_done = s_rq_handled = 0;
    s_head = s_tail = 0;
    s_sent = s_credit_tx = 0;
    if (s_rx) __atomic_store_n((volatile uint64_t *)(s_rx + NTB_CREDIT_OFF), 0ull, __ATOMIC_RELEASE);
    if (mlx5_qp_modify_rst2init(s_dev, &s_qp) != 0 || post_recvs() != 0) return -1;
    s_fresh = 1;
    return 0;
}

static void ntb_remake(void)
{
    smp_spin_lock(&s_lk);
    s_conn = 0;
    while (ntb_poll_locked(64u)) { }
    (void)mlx5_qp_destroy(s_dev, &s_qp);
    const int ok = qp_make() == 0;
    smp_spin_unlock(&s_lk);
    s_st_reconn++;
    publish(s_own_ip, s_own_mac);
    uart_printf("[ntb] 相方が立ち直したので QP を作り直した(QP %u%s)\n", s_qp.qpn, ok ? "" : "、失敗");
}

/* 段階 13.4 の復帰: 起動して初めて繋いだとき、相方の受け口にある自分の写し(落ちる前に相方へ書いていたもの)を RDMA READ で読み戻し、
 * 安定記憶の見出しが正しければ自分の写しの領域へ写す(自分の写しはプロセスの中にあり、落ちると消える)。相方も起動したばかりなら
 * 受け口は 0 なので何もしない。1 回だけの冷たい経路なので、1 MiB を読み終えるまで待つ */
static void ntb_readback(void)
{
    if (s_rb_done) return;
    s_rb_done = 1;
    const uint64_t t0 = timer_now();
    smp_spin_lock(&s_lk);
    int rc = 0;
    for (uint32_t off = 0; off < NTB_MIR_BYTES && rc == 0; off += 262144u) {
        uint8_t *b = stage_take(0);
        if (b == NULL) { rc = -1; break; }
        s_wqe_end[s_qp.sq_pc & 511u] = s_head;
        rc = mlx5_qp_post_rdma_read(s_dev, &s_qp, s_rb + off, 262144u, s_peer_rx + off, s_peer_mkey);
    }
    const uint32_t target = s_qp.sq_pc;
    smp_spin_unlock(&s_lk);
    if (rc != 0) { uart_printf("[ntb] 写しの読み戻しを出せない\n"); return; }
    while ((int32_t)(__atomic_load_n(&s_sq_done, __ATOMIC_ACQUIRE) - target) < 0) {
        if (!s_conn || ns_from(t0) > 1000000000ull) { uart_printf("[ntb] 写しの読み戻しが返らない\n"); return; }
        smp_spin_lock(&s_lk);
        ntb_poll_locked(64u);
        smp_spin_unlock(&s_lk);
    }
    if (vfs_stable_area_in(s_rb, NTB_MIR_BYTES, 0, NULL) == NULL) { uart_printf("[ntb] 相方の受け口に自分の写しは無い(読み戻さない)\n"); return; }
    const blk_ops_t *o = blk_emul_ops();
    uint32_t sz = 0;
    uint8_t *mine = (o && o->ic_mirror_base) ? (uint8_t *)o->ic_mirror_base(&sz) : NULL;
    if (mine == NULL) return;
    memcpy(mine, s_rb, sz < NTB_MIR_BYTES ? sz : NTB_MIR_BYTES);
    uart_printf("[ntb] 相方の受け口から自分の写しを読み戻した(%u KiB、%llu us)\n", NTB_MIR_BYTES / 1024u,
                (unsigned long long)(ns_from(t0) / 1000u));
}

static void ntb_connect(const ntb_info_t *p)
{
    uint8_t gid[16], mac[6];
    memcpy(gid, p->gid, 16);
    memcpy(mac, p->mac, 6);
    const uint32_t qpn = p->qpn, psn = p->psn, mkey = p->mkey;
    const uint64_t epoch = p->epoch, rx = p->rx_iova;
    smp_spin_lock(&s_lk);
    s_conn = 0;
    s_fresh = 0;
    const int ok = mlx5_qp_modify_init2rtr(s_dev, &s_qp, qpn, gid, mac, psn) == 0 && mlx5_qp_modify_rtr2rts(s_dev, &s_qp) == 0;
    s_conn_epoch = epoch;
    s_conn_qpn = qpn;
    s_peer_mkey = mkey;
    s_peer_rx = rx;
    if (ok) s_conn = 1;
    smp_spin_unlock(&s_lk);
    publish(s_own_ip, s_own_mac);   /* 繋いだ先を書く(相方が作ったままなら、これを見て繋ぐ)*/
    uart_printf("[ntb] 相方(世代 %llu、QP %u)へ%s\n", (unsigned long long)epoch, qpn, ok ? "繋いだ" : "繋げない");
    /* 段階 13.4: 繋ぐ前に書いた写し(安定記憶の見出し・起動の処理の記録)は相方へ届いていない。繋いだら写しの領域を全部送り直す
     * (後の書き込みは同じ QP で後に届くので、送り直しの途中で書き換わっても相方の側は最後の値になる)*/
    if (ok) ntb_readback();
    if (ok) {
        const blk_ops_t *o = blk_emul_ops();
        uint32_t sz = 0;
        const uint8_t *b = (o && o->ic_mirror_base) ? (const uint8_t *)o->ic_mirror_base(&sz) : NULL;
        if (sz > NTB_MIR_BYTES) sz = NTB_MIR_BYTES;
        uint32_t sent = 0;
        for (uint32_t off = 0; b && off < sz; off += 65536u) {
            const uint32_t l = sz - off < 65536u ? sz - off : 65536u;
            if (ntb_write(off, b + off, l) != 0) break;
            sent += l;
        }
        uart_printf("[ntb] 写しの領域を送り直した(%u KiB)\n", sent / 1024u);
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

static job_result_t ntb_step(job_t *self)
{
    (void)self;
    const ntb_info_t *p = info(1u - blk_emul_dc_id());
    if (__atomic_load_n(&p->state, __ATOMIC_ACQUIRE) == 1u) {
        if (!s_fresh && p->epoch != s_conn_epoch) ntb_remake();   /* 相方が立ち直した */
        if (s_fresh && (p->tgt_epoch == 0u || (p->tgt_epoch == blk_emul_dc_inc() && p->tgt_qpn == s_qp.qpn)))
            ntb_connect(p);
    }
    if (!s_conn || s_cut) return JOB_WAITING;
    smp_spin_lock(&s_lk);
    ntb_poll_locked(32u);
    smp_spin_unlock(&s_lk);
    /* 受けたものを順に渡し、枠を積み直す(RC の RECV は積んだ順に完了する)*/
    for (unsigned n = 0; n < NTB_PER_STEP && s_rq_handled != __atomic_load_n(&s_rq_done, __ATOMIC_ACQUIRE); n++) {
        const unsigned slot = s_rq_handled % NTB_NRECV;
        uint8_t *m = s_recv + (size_t)slot * NTB_MSG_MAX;
        ntb_deliver(m, s_rlen[slot]);
        s_rq_handled++;
        smp_spin_lock(&s_lk);
        (void)mlx5_qp_post_recv(s_dev, &s_qp, m, NTB_MSG_MAX);
        smp_spin_unlock(&s_lk);
    }
    /* 積み直した数を相方へ知らせる(相方の送り手の空きの数え)。RECV を積んだ後に書くので、相方が見た時には枠がある */
    if (s_conn && s_credit_tx != s_rq_handled) {
        smp_spin_lock(&s_lk);
        const uint64_t v = s_rq_handled;
        if (write_locked(NTB_CREDIT_OFF, &v, 8u) == 0) s_credit_tx = v;
        smp_spin_unlock(&s_lk);
    }
    return JOB_WAITING;
}

int dc_ntb_start(mlx5_dev_t *dev, uint32_t own_ip, const uint8_t own_mac[6])
{
    if (!blk_emul_dc_on() || s_started) return 0;
    s_dev = dev;
    s_rx = (uint8_t *)dma_alloc(NTB_RX_BYTES + 4096u, 4096u, DMA_DEVICE).cpu;
    s_recv = (uint8_t *)dma_alloc((uint64_t)NTB_NRECV * NTB_MSG_MAX, 4096u, DMA_DEVICE).cpu;
    s_stage = (uint8_t *)dma_alloc(NTB_STAGE, 4096u, DMA_DEVICE).cpu;
    s_scratch = (uint8_t *)dma_alloc(4096u, 4096u, DMA_DEVICE).cpu;
    s_rb = (uint8_t *)dma_alloc(NTB_MIR_BYTES, 4096u, DMA_DEVICE).cpu;
    if (!s_rx || !s_recv || !s_stage || !s_scratch || !s_rb) { uart_printf("[ntb] DMA の領域が取れない\n"); return -1; }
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
    publish(own_ip, own_mac);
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
                    (unsigned long long)s_st_reconn, p->state == 1u ? "有効" : "無効", (unsigned long long)p->epoch);
        uart_printf("dc: send %llu、受けた %llu、RDMA_WRITE %llu 回 %llu バイト、fence %llu 回(失敗 %llu、平均 %llu ns、最大 %llu ns)、"
                    "完了の誤り %llu、mirtest %llu 件、受け枠を待った %llu\n",
                    (unsigned long long)s_st_send, (unsigned long long)s_st_recv, (unsigned long long)s_st_wr,
                    (unsigned long long)s_st_wr_bytes, (unsigned long long)s_st_fence, (unsigned long long)s_st_fence_fail,
                    s_st_fence ? (unsigned long long)(s_fence_sum_ns / s_st_fence) : 0ull, (unsigned long long)s_fence_max_ns,
                    (unsigned long long)s_st_err, (unsigned long long)s_mt_seq, (unsigned long long)s_st_busy);
    }
}
