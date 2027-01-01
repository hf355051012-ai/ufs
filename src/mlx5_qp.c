#include "smp.h"
#include "mlx5_qp.h"
#include "mmio.h"
#include "timer.h"
#include "uart.h"
#include "cache.h"
#include "netif.h"
#include "net.h"
#include "ib_mad.h"
#include "timestamp.h"
#include "platform.h"
#include "dif.h"   /* DIF_STRIDE(RAM ディスクの 1 ブロックの間隔)*/

#define MLX5_QP_CQE_SIZE        64u
#define MLX5_QP_CQ_NUM_ENTRIES  (MLX5_CQ_BUF_SIZE / MLX5_QP_CQE_SIZE) // 1024
#define MLX5_QP_CQ_LOG_SIZE     10u
#define MLX5_CQE_OFF_BYTE_CNT   44u
#define MLX5_CQE_OFF_SYNDROME   55u
#define MLX5_CQE_OFF_OP_OWN     63u
#define MLX5_CQE_OPCODE_REQ         0x0u // 送信完了(SQ側)
#define MLX5_CQE_OPCODE_RESP_SEND   0x2u // SEND受信完了(RQ側)
#define MLX5_CQE_OPCODE_SIG_ERR     0xCu
#define MLX5_CQE_OPCODE_REQ_ERR     0xDu
#define MLX5_CQE_OPCODE_RESP_ERR    0xEu
#define MLX5_CQE_OPCODE_INVALID     0xFu

_Static_assert(MLX5_QP_CQ_NUM_ENTRIES == 1024u, "MLX5_CQ_BUF_SIZE/MLX5_QP_CQE_SIZE assumption changed");

/*=================================================================
 * SQ の doorbell を鳴らす。WQE を書き終えた後に呼ぶ。
 * ① doorbell record の送信カウンタ(dbr[4..7])に new_pc を書く
 * → ② バリア → ③ UAR の BlueFlame 位置へ WQE の先頭 8 バイトを書く、の順。
 * 最後に qp->sq_pc を new_pc へ進める。
 *
 * 引数:
 *   dev    - この QP を持つ HCA
 *   qp     - 対象 QP(uarn と sq_pc を使う)
 *   dbr    - doorbell record(RC は mlx5_qp_dbr_addr()、GSI は dev->gsi_dbr_cpu)
 *   new_pc - 投稿後の送信カウンタ(WQEBB 単位)
 *   wqe    - 書き終えた WQE の先頭
 * コール元:
 *   mlx5_qp_post_send_ex(), mlx5_qp_post_send_ud(), mlx5_qp_post_rdma_common()
 * ===============================================================*/
static inline void mlx5_qp_ring_sq(mlx5_dev_t *dev, mlx5_qp_t *qp, volatile uint8_t *dbr,
                                   uint32_t new_pc, const volatile uint8_t *wqe) {
    dbr[4] = (uint8_t)(new_pc >> 24);
    dbr[5] = (uint8_t)(new_pc >> 16);
    dbr[6] = (uint8_t)(new_pc >> 8);
    dbr[7] = (uint8_t)new_pc;

    dma_wmb();

    uint32_t raw0 = (uint32_t)wqe[0] | ((uint32_t)wqe[1] << 8) |
                    ((uint32_t)wqe[2] << 16) | ((uint32_t)wqe[3] << 24);
    uint32_t raw1 = (uint32_t)wqe[4] | ((uint32_t)wqe[5] << 8) |
                    ((uint32_t)wqe[6] << 16) | ((uint32_t)wqe[7] << 24);
    uint64_t uar_addr = dev->bar0_base + (uint64_t)qp->uarn * 4096u;
    /* BlueFlame の 8 バイトは 1 命令でアトミックに書く。32bit x 2 に分けると
     * PCIe 上で分割されうる(Linux の mlx5_write64() が「32bit システムでは
     * ロックが必要」と注記しているのと同じ理由)。同時 RDMA_READ を 1 本から
     * 16 本へ緩めてドアベル発行頻度が上がった途端、LOCAL_QP_OP_ERR
     * (syndrome=0x02)として実機で顕在化した。 */
    uint64_t raw64 = (uint64_t)raw0 | ((uint64_t)raw1 << 32);
    mmio_write64(uar_addr + MLX5_BF_OFFSET, raw64);

    qp->sq_pc = new_pc;
}

/*=================================================================
 * RC QP の SQ へ SEND WQE を 1 個投稿し、BlueFlame ドアベルを鳴らす。
 * 送信完了は待たない(mlx5_qp_poll_cqe() で確認する)。
 *
 * 引数:
 *   dev  - この QP を持つ HCA
 *   qp   - 送信元 RC QP
 *   data - 送信するペイロード
 *   len  - そのバイト数
 * 戻り値:
 *   0=投稿成功、-1=引数不正/SQ 空き待ちタイムアウト
 * コール元:
 *   rdma_cm_job_step(), nvmet_rdma_job_step(), nvmetr_pl_send_response(),
 *   nvme_rdma_connect_job_step(), nvmer_post_send()
 * ===============================================================*/
int mlx5_qp_post_send(mlx5_dev_t *dev, mlx5_qp_t *qp, const void *data, uint32_t len) {
    return mlx5_qp_post_send_ex(dev, qp, data, len, 0, 0, 0);
}

int mlx5_qp_post_send2(mlx5_dev_t *dev, mlx5_qp_t *qp, const void *data0, uint32_t len0,
                       const void *data1, uint32_t len1) {
    return mlx5_qp_post_send_ex(dev, qp, data0, len0, data1, len1, 0);
}

/*=================================================================
 * SEND を 2 つのバッファから 1 つのメッセージとして送る。data1 が NULL
 * なら 1 バッファの通常の SEND。**NVMe-oF の in-capsule write** が
 * 「64 バイトのコマンド + データ」を 1 メッセージで送るために要る
 * (Linux の nvme_rdma_map_sg_inline() も sge[0]/sge[1] の 2 本)。
 * data_seg が 1 本増えても ds_cnt は 3、WQE は 48 バイトなので
 * 1 WQEBB(64 バイト)に収まる。
 *
 * 引数:
 *   dev / qp    - 対象デバイスと QP
 *   data0 / len0 - 1 本目(コマンド capsule)
 *   data1 / len1 - 2 本目(データ。NULL なら付けない)
 * 戻り値:
 *   0=成功
 * コール元:
 *   mlx5_qp_post_send(), nvme_rdma.c の in-capsule write
 * ===============================================================*/
int mlx5_qp_post_send_ex(mlx5_dev_t *dev, mlx5_qp_t *qp, const void *data0, uint32_t len0,
                         const void *data1, uint32_t len1, uint32_t inval_rkey) {
    const void *data = data0;
    uint32_t len = len0;
    uint32_t pc = qp->sq_pc;
    uint32_t idx = pc & 511u; // log_sq_size=9 -- 512 WQEBB
    volatile uint8_t *sq_base =
        (volatile uint8_t *)(uintptr_t)(mlx5_qp_wqe_addr(dev, qp) + 4096u); // SQ regionはRQ regionの直後
    volatile uint8_t *wqe = sq_base + (uint64_t)idx * MLX5_SEND_WQE_BB;
    for (unsigned i = 0; i < MLX5_SEND_WQE_BB; i++) {
        wqe[i] = 0;
    }

    /* **小さい送信は WQE へ埋め込む(inline data segment)。** ポインタで渡すと
     * NIC が WQE とペイロードで PCIe の DMA 読みを 2 回する。埋め込めば WQE の
     * 取得 1 回で済む。NVMe-oF の応答 capsule は 16 バイトなので必ず収まる。 */
    const int use_inl = (data1 == 0 && len0 <= MLX5_SEND_INLINE_MAX);
    /* inline: ctrl(1) + ceil((4+len)/16)。通常: ctrl(1)+data_seg(1..2) */
    const uint32_t ds_cnt = use_inl ? (1u + ((4u + len0 + 15u) / 16u))
                                    : ((data1 != 0) ? 3u : 2u);
    /* inval_rkey が非 0 なら SEND_WITH_INVALIDATE。相手の HCA にその rkey を
     * 無効化させる。**これを返さないと、ホストは 1 コマンドごとに自分で
     * LOCAL_INV を投げる**(Linux の nvme-rdma は register_always=Y が既定で、
     * コマンドごとに MR を登録して SGL の型に invalidate(0x4f)を立ててくる)。
     * 実測で 4096B read qd=128 が 663 -> 825 MiB/s。 */
    uint32_t op = (inval_rkey != 0u) ? MLX5_OPCODE_SEND_INVAL : MLX5_OPCODE_SEND;
    uint32_t opmod_idx_opcode = ((pc & 0xFFFFu) << 8) | op;
    wqe[0] = (uint8_t)(opmod_idx_opcode >> 24);
    wqe[1] = (uint8_t)(opmod_idx_opcode >> 16);
    wqe[2] = (uint8_t)(opmod_idx_opcode >> 8);
    wqe[3] = (uint8_t)opmod_idx_opcode;

    uint32_t qpn_ds = (qp->qpn << 8) | ds_cnt;
    wqe[4] = (uint8_t)(qpn_ds >> 24);
    wqe[5] = (uint8_t)(qpn_ds >> 16);
    wqe[6] = (uint8_t)(qpn_ds >> 8);
    wqe[7] = (uint8_t)qpn_ds;

    wqe[11] = (uint8_t)MLX5_WQE_CTRL_CQ_UPDATE; // fm_ce_se -- 常にCQE要求(診断用途、常にsignaled)
    if (inval_rkey != 0u) { // ctrl_seg の imm(byte12-15)へ無効化する rkey(BE)
        wqe[12] = (uint8_t)(inval_rkey >> 24);
        wqe[13] = (uint8_t)(inval_rkey >> 16);
        wqe[14] = (uint8_t)(inval_rkey >> 8);
        wqe[15] = (uint8_t)inval_rkey;
    }

    if (use_inl) { // inline_seg(wqe[16..19]=byte_count|MLX5_INLINE_SEG、以降にデータ)
        uint32_t bc = 0x80000000u | len0;   // bit31 = inline
        wqe[16] = (uint8_t)(bc >> 24);
        wqe[17] = (uint8_t)(bc >> 16);
        wqe[18] = (uint8_t)(bc >> 8);
        wqe[19] = (uint8_t)bc;
        const uint8_t *src = (const uint8_t *)data0;
        for (uint32_t i = 0; i < len0; i++) wqe[20 + i] = src[i];
        goto ring_db;
    }
    // data_seg(wqe[16..31]): byte_count(4B BE)+lkey(4B BE)+addr(8B BE)。
    uint32_t byte_count = len;
    wqe[16] = (uint8_t)(byte_count >> 24);
    wqe[17] = (uint8_t)(byte_count >> 16);
    wqe[18] = (uint8_t)(byte_count >> 8);
    wqe[19] = (uint8_t)byte_count;
    wqe[20] = (uint8_t)(qp->mkey >> 24);
    wqe[21] = (uint8_t)(qp->mkey >> 16);
    wqe[22] = (uint8_t)(qp->mkey >> 8);
    wqe[23] = (uint8_t)qp->mkey;
    uint64_t data_pa = mlx5_dma_addr(data);
    for (unsigned b = 0; b < 8; b++) {
        wqe[24 + b] = (uint8_t)(data_pa >> (56 - 8 * b));
    }

    if (data1 != 0) { // 2本目のdata_seg(wqe[32..47])
        wqe[32] = (uint8_t)(len1 >> 24);
        wqe[33] = (uint8_t)(len1 >> 16);
        wqe[34] = (uint8_t)(len1 >> 8);
        wqe[35] = (uint8_t)len1;
        wqe[36] = (uint8_t)(qp->mkey >> 24);
        wqe[37] = (uint8_t)(qp->mkey >> 16);
        wqe[38] = (uint8_t)(qp->mkey >> 8);
        wqe[39] = (uint8_t)qp->mkey;
        uint64_t d1_pa = mlx5_dma_addr(data1);
        for (unsigned b = 0; b < 8; b++) {
            wqe[40 + b] = (uint8_t)(d1_pa >> (56 - 8 * b));
        }
    }

ring_db:;
    uint32_t new_pc = pc + 1u;
    mlx5_qp_ring_sq(dev, qp, (volatile uint8_t *)(uintptr_t)mlx5_qp_dbr_addr(dev, qp), new_pc, wqe);

    volatile ts_rdma_t ts_info = {0};
    ts_info.rdma_op = TS_RDMA_OP_SQ_SEND;
    ts_info.wqe_cqe_opcode = (uint8_t)op;
    ts_info.ds_cnt = (uint8_t)ds_cnt;
    ts_info.qpn = qp->qpn;
    ts_info.counter = new_pc;
    ts_info.len = len + len1;
    ts_log_rdma(TS_MK(TS_FILE_MLX5_QP, TS_FUNC_mlx5_qp_post_send, 0), &ts_info);

    return 0;
}

/*=================================================================
 * UD/GSI QP の SQ へ SEND WQE を 1 個投稿する。ctrl_seg + datagram_seg
 * (struct mlx5_av 相当、宛先 GID/MAC/QPN/UDP sport)+ data_seg の構成。
 * GSI 宛の送信では remote_qpn に常に 1(既知の GSI QPN)を渡すこと。
 *
 * 引数:
 *   dev / qp     - 送信元 HCA と UD/GSI QP
 *   data / len   - 送信ペイロード
 *   remote_qpn   - 宛先 QPN(GSI なら 1 固定)
 *   remote_gid   - 宛先 GID(16 バイト)
 *   remote_mac   - 宛先 MAC(6 バイト)
 * 戻り値:
 *   0=投稿成功、-1=失敗
 * コール元:
 *   rdma_cm_job_step(), nvmetr_check_gsi_disconnect()
 * ===============================================================*/
/* **GSI の送信は複数のコアから来る**(rdmacores 2 以上では、IO キューの受け皿の CM ジョブが core2 / core3 で
 * REP を、admin のジョブが core1 で DREP を送る)。sq_pc と WQE とドアベルを守る物が無く、2 コアで
 * GSI が壊れて(完了が syndrome 0x05 で返る)そのポートの接続を以後一切受けられなくなった。冷たい経路なので
 * 全装置で 1 本のロックにする。 */
static smp_spinlock_t s_ud_send_lock;
static int mlx5_qp_post_send_ud_locked(mlx5_dev_t *dev, mlx5_qp_t *qp, const void *data, uint32_t len,
                                       uint32_t remote_qpn, uint32_t remote_qkey,
                                       const uint8_t remote_gid[16], const uint8_t remote_mac[6]);

int mlx5_qp_post_send_ud(mlx5_dev_t *dev, mlx5_qp_t *qp, const void *data, uint32_t len,
                          uint32_t remote_qpn, uint32_t remote_qkey,
                          const uint8_t remote_gid[16], const uint8_t remote_mac[6]) {
    smp_spin_lock(&s_ud_send_lock);
    int rc = mlx5_qp_post_send_ud_locked(dev, qp, data, len, remote_qpn, remote_qkey, remote_gid, remote_mac);
    smp_spin_unlock(&s_ud_send_lock);
    return rc;
}

static int mlx5_qp_post_send_ud_locked(mlx5_dev_t *dev, mlx5_qp_t *qp, const void *data, uint32_t len,
                                       uint32_t remote_qpn, uint32_t remote_qkey,
                                       const uint8_t remote_gid[16], const uint8_t remote_mac[6]) {
    uint32_t pc = qp->sq_pc;
    uint32_t idx0 = pc & 63u; // log_sq_size=6 -- 64 WQEBB
    uint32_t idx1 = (idx0 + 1u) & 63u;
    volatile uint8_t *sq_base =
        (volatile uint8_t *)(uintptr_t)((uint64_t)dev->gsi_wqe_cpu + 4096u); // SQ regionはRQ regionの直後
    volatile uint8_t *wqe0 = sq_base + (uint64_t)idx0 * MLX5_SEND_WQE_BB;
    volatile uint8_t *wqe1 = sq_base + (uint64_t)idx1 * MLX5_SEND_WQE_BB;
    for (unsigned i = 0; i < MLX5_SEND_WQE_BB; i++) {
        wqe0[i] = 0;
        wqe1[i] = 0;
    }

    const uint32_t ds_cnt = 5u; // ctrl_seg(1)+datagram_seg(3)+data_seg(1)
    uint32_t opmod_idx_opcode = ((pc & 0xFFFFu) << 8) | MLX5_OPCODE_SEND;
    wqe0[0] = (uint8_t)(opmod_idx_opcode >> 24);
    wqe0[1] = (uint8_t)(opmod_idx_opcode >> 16);
    wqe0[2] = (uint8_t)(opmod_idx_opcode >> 8);
    wqe0[3] = (uint8_t)opmod_idx_opcode;

    uint32_t qpn_ds = (qp->qpn << 8) | ds_cnt;
    wqe0[4] = (uint8_t)(qpn_ds >> 24);
    wqe0[5] = (uint8_t)(qpn_ds >> 16);
    wqe0[6] = (uint8_t)(qpn_ds >> 8);
    wqe0[7] = (uint8_t)qpn_ds;

    wqe0[11] = (uint8_t)MLX5_WQE_CTRL_CQ_UPDATE; // fm_ce_se -- 常にsignaled

    // datagram_seg / struct mlx5_av(wqe0[16..63]、48バイト)。
    wqe0[16] = (uint8_t)(remote_qkey >> 24);
    wqe0[17] = (uint8_t)(remote_qkey >> 16);
    wqe0[18] = (uint8_t)(remote_qkey >> 8);
    wqe0[19] = (uint8_t)remote_qkey; // key.qkey
    wqe0[24] = (uint8_t)((remote_qpn >> 24) | 0x80u); // bit31=MLX5_EXTENDED_UD_AV
    wqe0[25] = (uint8_t)(remote_qpn >> 16);
    wqe0[26] = (uint8_t)(remote_qpn >> 8);
    wqe0[27] = (uint8_t)remote_qpn; // dqp_dct(下位24bit=宛先QPN)
    uint16_t udp_sport = mlx5_calc_udp_sport(qp->qpn, remote_qpn);
    wqe0[30] = (uint8_t)(udp_sport >> 8);
    wqe0[31] = (uint8_t)udp_sport;
    // wqe0[32..35] reserved0 = 0
    for (unsigned i = 0; i < 6; i++) {
        wqe0[36 + i] = remote_mac[i];
    }
    // wqe0[42] tclass = 0
    wqe0[43] = 64; // hop_limit
    uint32_t grh_gid_fl = (1u << 30) | ((uint32_t)qp->local_gid_index << 20); // GRH bit|sgid_index、flow_label=0
    wqe0[44] = (uint8_t)(grh_gid_fl >> 24);
    wqe0[45] = (uint8_t)(grh_gid_fl >> 16);
    wqe0[46] = (uint8_t)(grh_gid_fl >> 8);
    wqe0[47] = (uint8_t)grh_gid_fl;
    for (unsigned i = 0; i < 16; i++) {
        wqe0[48 + i] = remote_gid[i];
    }

    // data_seg(wqe1[0..15]、ローカルの送信データバッファ)。
    uint32_t byte_count = len;
    wqe1[0] = (uint8_t)(byte_count >> 24);
    wqe1[1] = (uint8_t)(byte_count >> 16);
    wqe1[2] = (uint8_t)(byte_count >> 8);
    wqe1[3] = (uint8_t)byte_count;
    wqe1[4] = (uint8_t)(qp->mkey >> 24);
    wqe1[5] = (uint8_t)(qp->mkey >> 16);
    wqe1[6] = (uint8_t)(qp->mkey >> 8);
    wqe1[7] = (uint8_t)qp->mkey;
    uint64_t data_pa = mlx5_dma_addr(data);
    for (unsigned b = 0; b < 8; b++) {
        wqe1[8 + b] = (uint8_t)(data_pa >> (56 - 8 * b));
    }

    uint32_t new_pc = pc + 2u; // このWQEはWQEBB 2個分を消費した
    mlx5_qp_ring_sq(dev, qp, (volatile uint8_t *)(uintptr_t)(uint64_t)dev->gsi_dbr_cpu, new_pc, wqe0);

    volatile ts_rdma_t ts_info = {0};
    ts_info.rdma_op = TS_RDMA_OP_SQ_SEND;
    ts_info.wqe_cqe_opcode = (uint8_t)MLX5_OPCODE_SEND;
    ts_info.ds_cnt = (uint8_t)ds_cnt;
    ts_info.qpn = qp->qpn;
    ts_info.counter = new_pc;
    ts_info.len = len;
    ts_log_rdma(TS_MK(TS_FILE_MLX5_QP, TS_FUNC_mlx5_qp_post_send_ud, 0), &ts_info);

    return 0;
}

/*=================================================================
 * RDMA_WRITE / RDMA_READ 共通の WQE 組み立て。ctrl_seg + raddr_seg
 * (リモートアドレス + rkey)+ data_seg(ローカルバッファ)の ds_cnt=3。
 *
 * 引数:
 *   dev / qp     - 送信元 HCA と RC QP
 *   opcode       - MLX5_OPCODE_RDMA_WRITE か MLX5_OPCODE_RDMA_READ
 *   local / len  - ローカル側バッファとバイト数
 *   remote_addr  - 相手側の仮想アドレス
 *   remote_key   - 相手側 rkey
 * 戻り値:
 *   0=投稿成功、-1=失敗
 * コール元:
 *   mlx5_qp_post_rdma_write(), mlx5_qp_post_rdma_read()
 * ===============================================================*/
static int mlx5_qp_post_rdma_common(mlx5_dev_t *dev, mlx5_qp_t *qp, uint32_t opcode,
                                     void *local_data, uint32_t len,
                                     uint64_t remote_addr, uint32_t remote_rkey) {
    uint32_t pc = qp->sq_pc;
    uint32_t idx = pc & 511u; // log_sq_size=9 -- 512 WQEBB
    volatile uint8_t *sq_base =
        (volatile uint8_t *)(uintptr_t)(mlx5_qp_wqe_addr(dev, qp) + 4096u);
    volatile uint8_t *wqe = sq_base + (uint64_t)idx * MLX5_SEND_WQE_BB;
    for (unsigned i = 0; i < MLX5_SEND_WQE_BB; i++) {
        wqe[i] = 0;
    }

    const uint32_t ds_cnt = 3u; // ctrl_seg(1)+raddr_seg(1)+data_seg(1)
    uint32_t opmod_idx_opcode = ((pc & 0xFFFFu) << 8) | opcode;
    wqe[0] = (uint8_t)(opmod_idx_opcode >> 24);
    wqe[1] = (uint8_t)(opmod_idx_opcode >> 16);
    wqe[2] = (uint8_t)(opmod_idx_opcode >> 8);
    wqe[3] = (uint8_t)opmod_idx_opcode;

    uint32_t qpn_ds = (qp->qpn << 8) | ds_cnt;
    wqe[4] = (uint8_t)(qpn_ds >> 24);
    wqe[5] = (uint8_t)(qpn_ds >> 16);
    wqe[6] = (uint8_t)(qpn_ds >> 8);
    wqe[7] = (uint8_t)qpn_ds;

    wqe[11] = (uint8_t)MLX5_WQE_CTRL_CQ_UPDATE; // fm_ce_se -- 常にsignaled

    // raddr_seg(wqe[16..31]): raddr(8B BE)+rkey(4B BE)+reserved(4B)。
    for (unsigned b = 0; b < 8; b++) {
        wqe[16 + b] = (uint8_t)(remote_addr >> (56 - 8 * b));
    }
    wqe[24] = (uint8_t)(remote_rkey >> 24);
    wqe[25] = (uint8_t)(remote_rkey >> 16);
    wqe[26] = (uint8_t)(remote_rkey >> 8);
    wqe[27] = (uint8_t)remote_rkey;

    uint32_t byte_count = len;
    wqe[32] = (uint8_t)(byte_count >> 24);
    wqe[33] = (uint8_t)(byte_count >> 16);
    wqe[34] = (uint8_t)(byte_count >> 8);
    wqe[35] = (uint8_t)byte_count;
    wqe[36] = (uint8_t)(qp->mkey >> 24);
    wqe[37] = (uint8_t)(qp->mkey >> 16);
    wqe[38] = (uint8_t)(qp->mkey >> 8);
    wqe[39] = (uint8_t)qp->mkey;
    uint64_t data_pa = mlx5_dma_addr(local_data);
    for (unsigned b = 0; b < 8; b++) {
        wqe[40 + b] = (uint8_t)(data_pa >> (56 - 8 * b));
    }

    uint32_t new_pc = pc + 1u;
    mlx5_qp_ring_sq(dev, qp, (volatile uint8_t *)(uintptr_t)mlx5_qp_dbr_addr(dev, qp), new_pc, wqe);

    volatile ts_rdma_t ts_info = {0};
    ts_info.rdma_op = (opcode == MLX5_OPCODE_RDMA_READ) ? TS_RDMA_OP_SQ_RDMA_READ
                                                          : TS_RDMA_OP_SQ_RDMA_WRITE;
    ts_info.wqe_cqe_opcode = (uint8_t)opcode;
    ts_info.ds_cnt = (uint8_t)ds_cnt;
    ts_info.qpn = qp->qpn;
    ts_info.counter = new_pc;
    ts_info.len = len;
    ts_info.remote_addr = (uint32_t)remote_addr;
    ts_info.remote_rkey = remote_rkey;
    ts_log_rdma(TS_MK(TS_FILE_MLX5_QP, TS_FUNC_mlx5_qp_post_rdma_common, 0), &ts_info);

    return 0;
}

/*=================================================================
 * local_data(len バイト)を相手の remote_addr へ書き込む。CQE は送信元
 * (この QP)にのみ生成され、相手側には一切通知されない(IBTA 仕様)。
 *
 * 引数:
 *   dev / qp - 送信元 HCA と RC QP
 *   local_data / len - 送るデータ
 *   remote_addr / remote_key - 相手側のアドレスと rkey
 * 戻り値:
 *   0=投稿成功、-1=失敗
 * コール元:
 *   nvmet_rdma_job_step(), nvmetr_pl_start_data_move()
 * ===============================================================*/
int mlx5_qp_post_rdma_write(mlx5_dev_t *dev, mlx5_qp_t *qp, const void *local_data, uint32_t len,
                             uint64_t remote_addr, uint32_t remote_rkey) {
    return mlx5_qp_post_rdma_common(dev, qp, MLX5_OPCODE_RDMA_WRITE,
                                     (void *)(uintptr_t)local_data, len, remote_addr, remote_rkey);
}

/*=================================================================
 * 相手の remote_addr から len バイト読み出して local_buf へ書き込む。
 * CQE は要求した側(この QP)にのみ生成される。同時発行数は相手の
 * Responder Resources 上限に制約される。
 *
 * 引数:
 *   dev / qp - 要求元 HCA と RC QP
 *   local_buf / len - 読み出し先とバイト数
 *   remote_addr / remote_key - 相手側のアドレスと rkey
 * 戻り値:
 *   0=投稿成功、-1=失敗
 * コール元:
 *   nvmet_rdma_job_step(), nvmetr_pl_issue_rdma_read()
 * ===============================================================*/
int mlx5_qp_post_rdma_read(mlx5_dev_t *dev, mlx5_qp_t *qp, void *local_buf, uint32_t len,
                            uint64_t remote_addr, uint32_t remote_rkey) {
    return mlx5_qp_post_rdma_common(dev, qp, MLX5_OPCODE_RDMA_READ,
                                     local_buf, len, remote_addr, remote_rkey);
}

/*=================================================================
 * RC QP の RQ へ RECV WQE を 1 個投稿する(data_seg 1 個のみ)。
 *
 * 引数:
 *   dev / qp - 対象 HCA と RC QP
 *   buf      - 受信先バッファ
 *   buf_len  - その容量
 * 戻り値:
 *   0=投稿成功、-1=失敗
 * コール元:
 *   rdma_cm_job_step(), nvmet_rdma_job_step(), nvmetr_pl_post_recv_slot(),
 *   nvmer_post_recv(), nvmer_pl_post_recv_slot()
 * ===============================================================*/
int mlx5_qp_post_recv(mlx5_dev_t *dev, mlx5_qp_t *qp, void *buf, uint32_t buf_len) {
    uint32_t pc = qp->rq_pc;
    uint32_t idx = pc & 255u; // log_rq_size=8 -- 256エントリ
    volatile uint8_t *rq_base = (volatile uint8_t *)(uintptr_t)mlx5_qp_wqe_addr(dev, qp);
    volatile uint8_t *wqe = rq_base + (uint64_t)idx * 16u; // stride=16B(log_rq_strideフィールド値0)

    uint32_t byte_count = buf_len;
    wqe[0] = (uint8_t)(byte_count >> 24);
    wqe[1] = (uint8_t)(byte_count >> 16);
    wqe[2] = (uint8_t)(byte_count >> 8);
    wqe[3] = (uint8_t)byte_count;
    wqe[4] = (uint8_t)(qp->mkey >> 24);
    wqe[5] = (uint8_t)(qp->mkey >> 16);
    wqe[6] = (uint8_t)(qp->mkey >> 8);
    wqe[7] = (uint8_t)qp->mkey;
    uint64_t buf_pa = mlx5_dma_addr(buf);
    for (unsigned b = 0; b < 8; b++) {
        wqe[8 + b] = (uint8_t)(buf_pa >> (56 - 8 * b));
    }

    volatile uint8_t *dbr = (volatile uint8_t *)(uintptr_t)mlx5_qp_dbr_addr(dev, qp);
    uint32_t new_pc = pc + 1u;
    dbr[0] = (uint8_t)(new_pc >> 24);
    dbr[1] = (uint8_t)(new_pc >> 16);
    dbr[2] = (uint8_t)(new_pc >> 8);
    dbr[3] = (uint8_t)new_pc;

    dma_wmb();

    qp->rq_pc = new_pc;

    volatile ts_rdma_t ts_info = {0};
    ts_info.rdma_op = TS_RDMA_OP_RQ_POST;
    ts_info.qpn = qp->qpn;
    ts_info.counter = new_pc;
    ts_info.len = buf_len;
    ts_log_rdma(TS_MK(TS_FILE_MLX5_QP, TS_FUNC_mlx5_qp_post_recv, 0), &ts_info);

    return 0;
}

/*=================================================================
 * RC QP の CQ を 1 件だけ非ブロッキングでポーリングする。owner bit の
 * 周回トグルと opcode!=INVALID の両方で「HW が書いた完了か」を判定する。
 *
 * 引数:
 *   dev / qp      - 対象 HCA と RC QP
 *   out_is_send   - 1=SQ(送信)の完了、0=RQ(受信)の完了
 *   out_byte_cnt  - 受信完了時のバイト数
 *   out_wqe_idx   - 完了した WQE のインデックス
 * 戻り値:
 *   1=完了を1件取り出した、0=まだ無い、-1=エラー完了
 * コール元:
 *   rdma_cm_job_step(), nvmet_rdma_job_step(), nvme_rdma_connect_job_step(),
 *   nvmer_wait_exec()
 * ===============================================================*/
int mlx5_qp_poll_cqe(mlx5_dev_t *dev, mlx5_qp_t *qp, int *out_is_send,
                     uint32_t *out_recv_len, uint8_t *out_syndrome) {
    uint64_t cq_buf = mlx5_qp_cq_buf_addr(dev, qp);
    uint32_t ci = qp->cq_cc & (MLX5_QP_CQ_NUM_ENTRIES - 1u);
    volatile uint8_t *cqe = (volatile uint8_t *)(uintptr_t)(cq_buf + (uint64_t)ci * MLX5_QP_CQE_SIZE);

    dcache_invalidate_range((const void *)(uintptr_t)cqe, MLX5_QP_CQE_SIZE);

    uint8_t op_own = cqe[MLX5_CQE_OFF_OP_OWN];
    uint8_t owner_bit = op_own & 0x01u;
    uint8_t opcode = (uint8_t)(op_own >> 4);
    uint8_t expected_owner = (uint8_t)((qp->cq_cc >> MLX5_QP_CQ_LOG_SIZE) & 0x01u);

    if (owner_bit != expected_owner || opcode == MLX5_CQE_OPCODE_INVALID) {
        return 0; // まだHWが書いていない
    }

    // 消費: CQドアベル(consumer_index、bytes0-3)を更新する。
    qp->cq_cc++;
    volatile uint8_t *dbr = (volatile uint8_t *)(uintptr_t)mlx5_qp_cq_dbr_addr(dev, qp);
    dbr[0] = (uint8_t)(qp->cq_cc >> 24);
    dbr[1] = (uint8_t)(qp->cq_cc >> 16);
    dbr[2] = (uint8_t)(qp->cq_cc >> 8);
    dbr[3] = (uint8_t)qp->cq_cc;
    dcache_clean_range((const void *)(uintptr_t)dbr, 64u);

    if (opcode == MLX5_CQE_OPCODE_SIG_ERR) {
        /* 署名の照合の失敗(Linux の cq.c の MLX5_CQE_SIG_ERR と同じく、操作の完了とは別に届く)。
         * どの署名 mkey かを控え、次の CQE を拾い直す。mkey は byte 36-39、syndrome は byte 32-33。 */
        const uint32_t mk = ((uint32_t)cqe[36] << 24) | ((uint32_t)cqe[37] << 16) |
                            ((uint32_t)cqe[38] << 8) | cqe[39];
        g_mlx5_sigerr_cqe++;
        for (unsigned i = 0; i < MLX5_SIG_POOL; i++) {
            if ((qp->sig[i].mkey >> 8) == (mk >> 8)) {
                qp->sig[i].err = 1;
                qp->sig[i].sigerr++;
                break;
            }
        }
        return mlx5_qp_poll_cqe(dev, qp, out_is_send, out_recv_len, out_syndrome);
    }
    if (opcode == MLX5_CQE_OPCODE_REQ_ERR || opcode == MLX5_CQE_OPCODE_RESP_ERR) {
        uint8_t synd = cqe[MLX5_CQE_OFF_SYNDROME];
        if (out_syndrome) {
            *out_syndrome = synd;
        }
        volatile ts_rdma_t ts_err = {0};
        ts_err.rdma_op = TS_RDMA_OP_CQE_ERR;
        ts_err.wqe_cqe_opcode = opcode;
        ts_err.syndrome = synd;
        ts_err.qpn = qp->qpn;
        ts_err.counter = qp->cq_cc;
        ts_log_rdma(TS_MK(TS_FILE_MLX5_QP, TS_FUNC_mlx5_qp_poll_cqe, 0), &ts_err);
        return -1;
    }

    if (out_is_send) {
        *out_is_send = (opcode == MLX5_CQE_OPCODE_REQ) ? 1 : 0;
    }
    uint32_t byte_cnt = 0;
    if (opcode == MLX5_CQE_OPCODE_RESP_SEND) {
        byte_cnt = ((uint32_t)cqe[MLX5_CQE_OFF_BYTE_CNT] << 24) |
                   ((uint32_t)cqe[MLX5_CQE_OFF_BYTE_CNT + 1] << 16) |
                   ((uint32_t)cqe[MLX5_CQE_OFF_BYTE_CNT + 2] << 8) |
                   cqe[MLX5_CQE_OFF_BYTE_CNT + 3];
        if (out_recv_len) {
            *out_recv_len = byte_cnt;
        }
    }

    volatile ts_rdma_t ts_ok = {0};
    ts_ok.rdma_op = TS_RDMA_OP_CQE;
    ts_ok.wqe_cqe_opcode = opcode;
    ts_ok.qpn = qp->qpn;
    ts_ok.counter = qp->cq_cc;
    ts_ok.len = byte_cnt;
    ts_log_rdma(TS_MK(TS_FILE_MLX5_QP, TS_FUNC_mlx5_qp_poll_cqe, 1), &ts_ok);

    return 1;
}

/*=================================================================
 * 直前に mlx5_qp_poll_cqe() が消費した CQE の opcode(上位 nibble)を返す。
 * エラー完了が REQ_ERR(自分が requester)か RESP_ERR(responder)かの
 * 切り分けに使う診断用。
 *
 * 引数:
 *   dev / qp - 対象 HCA と RC QP
 * 戻り値:
 *   CQE opcode(0xd=REQ_ERR, 0xe=RESP_ERR 等)
 * コール元:
 *   nvmet_rdma_job_step(), nvme_rdma_connect_job_step()
 * ===============================================================*/
uint8_t mlx5_qp_last_cqe_opcode(mlx5_dev_t *dev, mlx5_qp_t *qp) {
    uint64_t cq_buf = mlx5_qp_cq_buf_addr(dev, qp);
    uint32_t ci = (qp->cq_cc - 1u) & (MLX5_QP_CQ_NUM_ENTRIES - 1u);
    volatile uint8_t *cqe = (volatile uint8_t *)(uintptr_t)(cq_buf + (uint64_t)ci * MLX5_QP_CQE_SIZE);
    return (uint8_t)(cqe[MLX5_CQE_OFF_OP_OWN] >> 4);
}

/* GSI の受信バッファは GSI の持ち物(WQE ごとに 1 枠のリング)。
 *
 * **以前は投稿した側のバッファ(各 CM コンテキストの recv_buf)を WQE に
 * 入れていた。** GSI は admin と IO キューで 1 本を共有しているので、
 * 受信完了を拾った側と WQE を投稿した側が違うことがあり、拾った側は
 * 自分の recv_buf に残っていた古い MAD を読んでいた(DREQ を見落として
 * 繋ぎ直しが通らなくなった)。リングの枠は WQE の番号で決まるので、
 * 受信完了の wqe_counter から届いた場所が一意に分かる。 */
#define MLX5_GSI_RX_SLOT  512u
#define MLX5_GSI_RX_SLOTS 256u      /* log_rq_size=8 と同じ */
static struct {
    mlx5_dev_t *dev;
    volatile uint8_t *ring;
    const volatile uint8_t *last;   /* 直前の受信完了のデータ */
} s_gsi_rx[2];

static int mlx5_gsi_rx_index(mlx5_dev_t *dev) {
    for (int i = 0; i < 2; i++) {
        if (s_gsi_rx[i].dev == dev) return i;
    }
    for (int i = 0; i < 2; i++) {
        mlx5_dev_t *expected = NULL;
        if (__atomic_compare_exchange_n(&s_gsi_rx[i].dev, &expected, dev, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ||
            expected == dev) {
            return i;
        }
    }
    return 0;
}

static volatile uint8_t *mlx5_gsi_rx_ring(mlx5_dev_t *dev) {
    int i = mlx5_gsi_rx_index(dev);
    if (s_gsi_rx[i].ring == NULL) {
        s_gsi_rx[i].ring = (volatile uint8_t *)dma_alloc((uint64_t)MLX5_GSI_RX_SLOT * MLX5_GSI_RX_SLOTS,
                                                         4096u, DMA_COHERENT).cpu;
    }
    return s_gsi_rx[i].ring;
}

/* 直前に mlx5_qp_poll_cqe_gsi() が拾った受信完了のデータ(GRH 40 バイトから)。 */
const volatile uint8_t *mlx5_qp_gsi_last_rx(mlx5_dev_t *dev) {
    return s_gsi_rx[mlx5_gsi_rx_index(dev)].last;
}

/* buf は使わない(受信先は GSI のリング。上のコメント)。buf_len は長さの上限にだけ使う。 */
int mlx5_qp_post_recv_gsi(mlx5_dev_t *dev, mlx5_qp_t *qp, void *buf, uint32_t buf_len) {
    (void)buf;
    uint32_t pc = qp->rq_pc;
    uint32_t idx = pc & (MLX5_GSI_RX_SLOTS - 1u); // log_rq_size=8 -- 256エントリ
    volatile uint8_t *rq_base = (volatile uint8_t *)(uintptr_t)(uint64_t)dev->gsi_wqe_cpu;
    volatile uint8_t *wqe = rq_base + (uint64_t)idx * 16u;
    volatile uint8_t *ring = mlx5_gsi_rx_ring(dev);
    if (ring == NULL) return -1;
    buf = (void *)(uintptr_t)(ring + (uint64_t)idx * MLX5_GSI_RX_SLOT);

    uint32_t byte_count = buf_len < MLX5_GSI_RX_SLOT ? buf_len : MLX5_GSI_RX_SLOT;
    wqe[0] = (uint8_t)(byte_count >> 24);
    wqe[1] = (uint8_t)(byte_count >> 16);
    wqe[2] = (uint8_t)(byte_count >> 8);
    wqe[3] = (uint8_t)byte_count;
    wqe[4] = (uint8_t)(qp->mkey >> 24);
    wqe[5] = (uint8_t)(qp->mkey >> 16);
    wqe[6] = (uint8_t)(qp->mkey >> 8);
    wqe[7] = (uint8_t)qp->mkey;
    uint64_t buf_pa = mlx5_dma_addr(buf);
    for (unsigned b = 0; b < 8; b++) {
        wqe[8 + b] = (uint8_t)(buf_pa >> (56 - 8 * b));
    }

    volatile uint8_t *dbr = (volatile uint8_t *)(uintptr_t)(uint64_t)dev->gsi_dbr_cpu;
    uint32_t new_pc = pc + 1u;
    dbr[0] = (uint8_t)(new_pc >> 24);
    dbr[1] = (uint8_t)(new_pc >> 16);
    dbr[2] = (uint8_t)(new_pc >> 8);
    dbr[3] = (uint8_t)new_pc;

    dma_wmb();

    qp->rq_pc = new_pc;

    volatile ts_rdma_t ts_info = {0};
    ts_info.rdma_op = TS_RDMA_OP_RQ_POST;
    ts_info.qpn = qp->qpn;
    ts_info.counter = new_pc;
    ts_info.len = buf_len;
    ts_log_rdma(TS_MK(TS_FILE_MLX5_QP, TS_FUNC_mlx5_qp_post_recv_gsi, 0), &ts_info);

    return 0;
}

/*=================================================================
 * GSI/UD QP の共有 CQ を 1 件だけ非ブロッキングでポーリングする。
 * mlx5_qp_poll_cqe() と同じロジックだが GSI 専用の CQ アドレスを見る。
 *
 * 引数:
 *   dev / qp / out_is_send / out_byte_cnt / out_wqe_idx
 *            - mlx5_qp_poll_cqe() と同じ
 * 戻り値:
 *   1=完了を1件取り出した、0=まだ無い、-1=エラー完了
 * コール元:
 *   rdma_cm_job_step(), nvmetr_check_gsi_disconnect()
 * ===============================================================*/
int mlx5_qp_poll_cqe_gsi(mlx5_dev_t *dev, mlx5_qp_t *qp, int *out_is_send,
                          uint32_t *out_recv_len, uint8_t *out_syndrome) {
    uint64_t cq_buf = (uint64_t)dev->gsi_cq_buf_cpu;
    uint32_t ci = qp->cq_cc & (MLX5_QP_CQ_NUM_ENTRIES - 1u);
    volatile uint8_t *cqe = (volatile uint8_t *)(uintptr_t)(cq_buf + (uint64_t)ci * MLX5_QP_CQE_SIZE);

    dcache_invalidate_range((const void *)(uintptr_t)cqe, MLX5_QP_CQE_SIZE);

    uint8_t op_own = cqe[MLX5_CQE_OFF_OP_OWN];
    uint8_t owner_bit = op_own & 0x01u;
    uint8_t opcode = (uint8_t)(op_own >> 4);
    uint8_t expected_owner = (uint8_t)((qp->cq_cc >> MLX5_QP_CQ_LOG_SIZE) & 0x01u);

    if (owner_bit != expected_owner || opcode == MLX5_CQE_OPCODE_INVALID) {
        return 0;
    }

    /* [切り分け] この CQE が本当に自分の QP のものか。sop_drop_qpn(byte56-59)の
     * 下位 24bit が QPN、wqe_counter は byte60-61。 */
    {
        uint32_t cqe_qpn = (((uint32_t)cqe[57] << 16) | ((uint32_t)cqe[58] << 8) | cqe[59]);
        uint32_t wqe_cnt = ((uint32_t)cqe[60] << 8) | cqe[61];
        uint32_t bcnt    = ((uint32_t)cqe[44] << 24) | ((uint32_t)cqe[45] << 16) |
                           ((uint32_t)cqe[46] << 8) | cqe[47];
        uart_printf("mlx5qp: [DBG] GSI CQE op=%u own=%u qpn=%u(自qpn=%u) wqe_cnt=%u byte_cnt=%u\n",
                    opcode, owner_bit, cqe_qpn, qp->qpn, wqe_cnt, bcnt);
    }

    qp->cq_cc++;
    volatile uint8_t *dbr = (volatile uint8_t *)(uintptr_t)dev->gsi_cq_dbr_cpu;
    dbr[0] = (uint8_t)(qp->cq_cc >> 24);
    dbr[1] = (uint8_t)(qp->cq_cc >> 16);
    dbr[2] = (uint8_t)(qp->cq_cc >> 8);
    dbr[3] = (uint8_t)qp->cq_cc;
    dcache_clean_range((const void *)(uintptr_t)dbr, 64u);

    if (opcode == MLX5_CQE_OPCODE_SIG_ERR || opcode == MLX5_CQE_OPCODE_REQ_ERR ||
        opcode == MLX5_CQE_OPCODE_RESP_ERR) {
        uint8_t synd = cqe[MLX5_CQE_OFF_SYNDROME];
        if (out_syndrome) {
            *out_syndrome = synd;
        }
        volatile ts_rdma_t ts_err = {0};
        ts_err.rdma_op = TS_RDMA_OP_CQE_ERR;
        ts_err.wqe_cqe_opcode = opcode;
        ts_err.syndrome = synd;
        ts_err.qpn = qp->qpn;
        ts_err.counter = qp->cq_cc;
        ts_log_rdma(TS_MK(TS_FILE_MLX5_QP, TS_FUNC_mlx5_qp_poll_cqe_gsi, 0), &ts_err);
        return -1;
    }

    if (out_is_send) {
        *out_is_send = (opcode == MLX5_CQE_OPCODE_REQ) ? 1 : 0;
    }
    uint32_t byte_cnt = 0;
    if (opcode == MLX5_CQE_OPCODE_RESP_SEND) {
        byte_cnt = ((uint32_t)cqe[MLX5_CQE_OFF_BYTE_CNT] << 24) |
                   ((uint32_t)cqe[MLX5_CQE_OFF_BYTE_CNT + 1] << 16) |
                   ((uint32_t)cqe[MLX5_CQE_OFF_BYTE_CNT + 2] << 8) |
                   cqe[MLX5_CQE_OFF_BYTE_CNT + 3];
        if (out_recv_len) {
            *out_recv_len = byte_cnt;
        }
        /* 受信完了の wqe_counter = 消費した RQ の WQE の番号 = リングの枠 */
        uint32_t wqe_idx = (((uint32_t)cqe[60] << 8) | cqe[61]) & (MLX5_GSI_RX_SLOTS - 1u);
        volatile uint8_t *ring = mlx5_gsi_rx_ring(dev);
        s_gsi_rx[mlx5_gsi_rx_index(dev)].last =
            ring ? ring + (uint64_t)wqe_idx * MLX5_GSI_RX_SLOT : NULL;
    }

    volatile ts_rdma_t ts_ok = {0};
    ts_ok.rdma_op = TS_RDMA_OP_CQE;
    ts_ok.wqe_cqe_opcode = opcode;
    ts_ok.qpn = qp->qpn;
    ts_ok.counter = qp->cq_cc;
    ts_ok.len = byte_cnt;
    ts_log_rdma(TS_MK(TS_FILE_MLX5_QP, TS_FUNC_mlx5_qp_poll_cqe_gsi, 1), &ts_ok);

    return 1;
}


/* ================================================================
 * 署名(T10-DIF)のオフロード。Linux の drivers/infiniband/hw/mlx5/wr.c の handle_reg_mr_integrity()
 * (LOCAL_INV + 署名 UMR + SET_PSV x 2)と set_sig_data_segment()(データと PI が別の場所にある
 * 「strided block」)を写した。データの鍵は QP の PA の mkey(qp->mkey)で、RAM ディスクはそのまま
 * 連続、PI は別の配列。
 * ================================================================ */
volatile uint64_t g_mlx5_sigerr_cqe;
volatile uint32_t g_mlx5_sig_test;

static inline void wr_be16(volatile uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wr_be32(volatile uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline void wr_be64(volatile uint8_t *p, uint64_t v) { wr_be32(p, (uint32_t)(v >> 32)); wr_be32(p + 4, (uint32_t)v); }

/* ctrl セグメント(16 バイト)を書く。ds は 16 バイト単位の長さ。 */
static inline void sig_ctrl(volatile uint8_t *w, uint32_t pc, uint8_t opcode, uint32_t qpn, uint32_t ds,
                            uint8_t fm_ce_se, uint32_t imm)
{
    for (unsigned i = 0; i < 16; i++) w[i] = 0;
    wr_be32(&w[0], ((pc & 0xFFFFu) << 8) | opcode);
    wr_be32(&w[4], (qpn << 8) | ds);
    w[11] = fm_ce_se;
    wr_be32(&w[12], imm);
}

/*=================================================================
 * 署名 mkey を 1 つ借りる。初めてなら作る(作れなければ以後この QP では使わない)。
 * 引数: dev / qp - 対象
 * 戻り値: 添字 / -1 = 全部貸している(空くまで待つ)/ -2 = この HCA では使えない
 * コール元: nvmet_rdma.c / iscsit_iser.c
 * ===============================================================*/
int mlx5_sig_get(mlx5_dev_t *dev, mlx5_qp_t *qp)
{
    if (!dev->sho)
        return -2;
    if (qp->sig_state == 0)
        qp->sig_state = (mlx5_sig_pool_create(dev, qp) == 0) ? 1u : 2u;
    if (qp->sig_state != 1)
        return -2;
    for (unsigned i = 0; i < MLX5_SIG_POOL; i++) {
        if (!qp->sig[i].in_use) {
            qp->sig[i].in_use = 1;
            qp->sig[i].err = 0;
            return (int)i;
        }
    }
    return -1;
}

/* 署名 mkey がいま 1 つ以上空いているか(作っていなければ、作れる見込みがあれば 1) */
int mlx5_sig_avail(const mlx5_qp_t *qp)
{
    if (qp->sig_state == 0) return 1;
    if (qp->sig_state != 1) return 0;
    for (unsigned i = 0; i < MLX5_SIG_POOL; i++)
        if (!qp->sig[i].in_use) return 1;
    return 0;
}

void mlx5_sig_put(mlx5_qp_t *qp, int idx)
{
    if (idx >= 0 && (unsigned)idx < MLX5_SIG_POOL)
        qp->sig[idx].in_use = 0;
}

/* 貸してから SIGERR を受けたか(受けていれば 1、消す)。操作の完了を拾った後に呼ぶ。 */
int mlx5_sig_take_err(mlx5_qp_t *qp, int idx)
{
    if (idx < 0 || (unsigned)idx >= MLX5_SIG_POOL)
        return 0;
    int e = qp->sig[idx].err;
    qp->sig[idx].err = 0;
    return e;
}

/*=================================================================
 * 署名 mkey を通した RDMA を投稿する: [LOCAL_INV] + 署名 UMR + SET_PSV(mem)+ SET_PSV(wire)+ RDMA_READ / WRITE。
 * RAM ディスクは 1 ブロック 520 バイト(データ 512 + PI 8、dif.h)。署名 mkey はそれを「ワイヤ側は 512 バイトの
 * 繰り返し」と読み替える。RDMA の操作だけが通知つき(CQE は 1 つ)。端をまたぐ WQE は NOP で埋めて次の周へ送る。
 *
 * 引数:
 *   dev / qp  - 対象
 *   idx       - mlx5_sig_get() の添字
 *   mode      - MLX5_SIG_GEN = RDMA_READ(ワイヤ -> メモリ、HCA が PI を付けて置く)/
 *               MLX5_SIG_CHECK = RDMA_WRITE(メモリ -> ワイヤ、HCA が guard と ref を照合して PI を外す。
 *               app tag 0xFFFF のブロックは照合しない)/
 *               MLX5_SIG_MAP_READ / MLX5_SIG_MAP_WRITE = 読み替えだけ(PI には触らない。CPU が付ける・照合する)
 *   blk       - 先頭ブロックの実際の場所(520 バイト x nblk)
 *   nblk, ref - ブロック数と先頭の ref tag(読み替えだけのときは ref は使わない)
 *   loff, len - 転送する範囲(データだけを数えた先頭からのバイト位置と長さ。PI を扱うときは 0 と nblk * 512)
 *   remote_addr / remote_rkey - 相手
 * 戻り値: 0 = 投稿した / -1 = 失敗
 * コール元: nvmet_rdma.c / iscsit_iser.c
 * ===============================================================*/
int mlx5_qp_post_rdma_sig(mlx5_dev_t *dev, mlx5_qp_t *qp, int idx, int mode, volatile uint8_t *blk,
                          uint32_t nblk, uint32_t ref, uint32_t loff, uint32_t len,
                          uint64_t remote_addr, uint32_t remote_rkey)
{
    if (idx < 0 || (unsigned)idx >= MLX5_SIG_POOL || nblk == 0 || len == 0 || loff + len > nblk * 512u)
        return -1;
    const int check = (mode == MLX5_SIG_CHECK || mode == MLX5_SIG_MAP_WRITE);   /* RDMA_WRITE */
    const int pi_on = (mode == MLX5_SIG_GEN || mode == MLX5_SIG_CHECK);
    if (pi_on && (loff != 0 || len != nblk * 512u))
        return -1;
    const uint32_t data_len = nblk * 512u;
    const uint32_t tst = g_mlx5_sig_test;
    const uint8_t umr_fm = (tst & MLX5_SIGT_UMRNF) ? 0u : dev->umr_fence;
    const uint8_t op_fm = 0x20u;   /* initiator small(前の UMR / SET_PSV を待つ。外せない)*/
    const uint32_t mkey = qp->sig[idx].mkey;
    const int linv = qp->sig[idx].used;
    const uint32_t need = (linv ? 2u : 0u) + 4u + 1u + 1u + 1u;
    volatile uint8_t *sq_base = (volatile uint8_t *)(uintptr_t)(mlx5_qp_wqe_addr(dev, qp) + 4096u);
    uint32_t pc = qp->sq_pc;
    volatile uint8_t *w;
    volatile uint8_t *last = NULL;

    /* 端に収まらなければ、残りを NOP で埋める(WQE は端をまたがせない) */
    const uint32_t room = 512u - (pc & 511u);
    if (room < need) {
        w = sq_base + (uint64_t)(pc & 511u) * MLX5_SEND_WQE_BB;
        for (unsigned i = 0; i < room * MLX5_SEND_WQE_BB; i++) w[i] = 0;
        sig_ctrl(w, pc, MLX5_OPCODE_NOP, qp->qpn, room * 4u, 0, 0);
        last = w;
        pc += room;
    }

    if (linv) {   /* LOCAL_INV: UMR(mkey_mask = FREE、mkey の status = free) */
        w = sq_base + (uint64_t)(pc & 511u) * MLX5_SEND_WQE_BB;
        for (unsigned i = 0; i < 2u * MLX5_SEND_WQE_BB; i++) w[i] = 0;
        sig_ctrl(w, pc, 0x25u, qp->qpn, 8u, op_fm, mkey);   /* Linux も LOCAL_INV は small(UMR だけ umr_fence)*/
        w[16] = 0x80u;                              /* umr ctrl: flags = INLINE */
        wr_be64(&w[16 + 8], 1ull << 29);            /* mkey_mask = FREE */
        w[64] = 0x40u;                              /* mkey seg: status = free */
        last = w;
        pc += 2u;
    }

    /* 署名 UMR: ctrl(16)+ umr ctrl(48)+ mkey seg(64)+ strided block(48 -> 64)+ BSF(64)= 256 バイト */
    w = sq_base + (uint64_t)(pc & 511u) * MLX5_SEND_WQE_BB;
    for (unsigned i = 0; i < 4u * MLX5_SEND_WQE_BB; i++) w[i] = 0;
    sig_ctrl(w, pc, 0x25u, qp->qpn, 16u, umr_fm, mkey);
    volatile uint8_t *u = &w[16];
    u[0] = 0x80u | 0x20u;                           /* INLINE | CHECK_FREE */
    wr_be16(&u[4], 4u);                             /* xlt_octowords */
    wr_be16(&u[6], 4u);                             /* bsf_octowords */
    wr_be64(&u[8], (1ull << 0) | (1ull << 1) | (1ull << 6) | (1ull << 8) | (1ull << 9) | (1ull << 12) |
                   (1ull << 13) | (1ull << 17) | (1ull << 18) | (1ull << 19) | (1ull << 20) | (1ull << 23) |
                   (1ull << 29));                   /* sig_mkey_mask() */
    volatile uint8_t *m = &w[64];
    m[2] = 0x80u | 0x08u | 0x04u | 0x02u;           /* UMR_EN | LOCAL_WRITE | LOCAL_READ | KLM */
    wr_be32(&m[4], 0xFFFFFF00u | (mkey & 0xFFu));
    wr_be32(&m[12], (1u << 24) | ((uint32_t)(qp->sig[idx].sigerr & 1u) << 26) | (1u << 30) | qp->pdn);
    wr_be64(&m[24], (uint64_t)data_len + (pi_on ? (uint64_t)nblk * 8u : 0u));   /* len = データ(+ PI)*/
    wr_be32(&m[32], 4u);                            /* bsfs_octo_size */
    wr_be32(&m[52], 4u);                            /* xlt_oct_size */
    volatile uint8_t *t = &w[128];                  /* strided block: 1 周 = データ 512(+ PI 8)*/
    wr_be32(&t[0], pi_on ? 520u : 512u);
    wr_be32(&t[4], 0x400u);                         /* MLX5_STRIDE_BLOCK_OP */
    wr_be32(&t[8], nblk);
    wr_be16(&t[14], pi_on ? 2u : 1u);
    /* entry = stride(2)+ bcount(2)+ key(4)+ va(8)。どちらも DIF_STRIDE おき(データとその後ろの PI)*/
    wr_be16(&t[16], DIF_STRIDE); wr_be16(&t[18], 512u); wr_be32(&t[20], qp->mkey);
    wr_be64(&t[24], mlx5_dma_addr((const void *)(uintptr_t)blk));
    if (pi_on) {
        wr_be16(&t[32], DIF_STRIDE); wr_be16(&t[34], 8u); wr_be32(&t[36], qp->mkey);
        wr_be64(&t[40], mlx5_dma_addr((const void *)(uintptr_t)(blk + 512u)));
    }
    volatile uint8_t *b = &w[192];                  /* BSF: basic(16)+ ext(16)+ w_inl(16)+ m_inl(16) */
    b[0] = 0x80u;                                   /* bsf_size_sbs: basic + extended + inline */
    b[1] = (check && pi_on) ? (uint8_t)(0xC0u | 0x0Fu) : 0u;   /* check_byte_mask: guard と ref(app は見ない) */
    b[3] = pi_on ? 0x01u : 0u;                      /* mem.bs_selector = 512 */
    wr_be32(&b[4], data_len);                       /* raw_data_size */
    wr_be32(&b[12], qp->sig[idx].psv_mem);          /* m_bfs_psv */
    volatile uint8_t *mi = &b[48];                  /* m_inl */
    if (pi_on)
        wr_be16(&mi[0], (1u << 15) | (1u << 14));   /* VALID | REFRESH_DIF */
    wr_be16(&mi[2], 0u);                            /* dif_apptag */
    wr_be32(&mi[4], ref);                           /* dif_reftag */
    mi[8] = 0x01u;                                  /* sig_type = CRC */
    mi[9] = 0x80u;                                  /* rp_inv_seed = REPEAT_BLOCK */
    mi[13] = (uint8_t)((1u << 6) | (check ? 0x01u : 0u));   /* INC_REFTAG | APPTAG_ESCAPE */
    wr_be16(&mi[14], check ? 0xFFFFu : 0u);         /* dif_app_bitmask_check */
    last = w;
    pc += 4u;

    /* SET_PSV(mem: guard の種 0、app 0、ref)と SET_PSV(wire: PI なし)。通知なし・エラーのときだけ知らせる */
    for (int k = 0; k < 2; k++) {
        w = sq_base + (uint64_t)(pc & 511u) * MLX5_SEND_WQE_BB;
        for (unsigned i = 0; i < MLX5_SEND_WQE_BB; i++) w[i] = 0;
        sig_ctrl(w, pc, 0x20u, qp->qpn, 2u, (uint8_t)(0x02u | op_fm), 0);
        wr_be32(&w[16], k == 0 ? qp->sig[idx].psv_mem : qp->sig[idx].psv_wire);
        if (k == 0) wr_be32(&w[28], ref);
        last = w;
        pc += 1u;
    }

    /* RDMA_READ / RDMA_WRITE(通知つき、前の UMR を待つ fence)。ローカルは署名 mkey のアドレス 0 から */
    w = sq_base + (uint64_t)(pc & 511u) * MLX5_SEND_WQE_BB;
    for (unsigned i = 0; i < MLX5_SEND_WQE_BB; i++) w[i] = 0;
    sig_ctrl(w, pc, check ? MLX5_OPCODE_RDMA_WRITE : MLX5_OPCODE_RDMA_READ, qp->qpn, 3u,
             (uint8_t)(MLX5_WQE_CTRL_CQ_UPDATE | op_fm), 0);
    wr_be64(&w[16], remote_addr);
    wr_be32(&w[24], remote_rkey);
    wr_be32(&w[32], len);
    wr_be32(&w[36], mkey);
    wr_be64(&w[40], loff);
    last = w;
    pc += 1u;

    qp->sig[idx].used = 1;
    mlx5_qp_ring_sq(dev, qp, (volatile uint8_t *)(uintptr_t)mlx5_qp_dbr_addr(dev, qp), pc, last);
    return 0;
}

/* 送信の位置(sq_pc)は WQE を書き終えてから進める。知らせる前に止まったものは、次の送信が書き直すか、一緒に知らせる */
void mlx5_qp_locks(void) { smp_lock_reg(&s_ud_send_lock, "ud-send", NULL); }
