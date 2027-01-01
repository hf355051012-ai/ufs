#include "mlx5.h"
#include "smp.h"
#include "mmio.h"
#include "timer.h"
#include "uart.h"
#include "cache.h"
#include "net.h"
#include "netif.h"
#include "mlx5_qp.h"
#include <stddef.h>
#include <string.h>
#include "platform.h"

static inline uint32_t mlx5_read32(const mlx5_dev_t *dev, uint64_t off) {
    return __builtin_bswap32(mmio_read32(dev->bar0_base + off));
}

static inline void mlx5_write32(const mlx5_dev_t *dev, uint64_t off, uint32_t val) {
    mmio_write32(dev->bar0_base + off, __builtin_bswap32(val));
}

#define MLX5_ISEG_FW_REV            0x000u  // __be32 fw_rev
#define MLX5_ISEG_CMDIF_REV_FW_SUB  0x004u  // __be32 cmdif_rev_fw_sub (cmdif_revは上位16bit)
#define MLX5_ISEG_CMDQ_ADDR_H       0x010u  // __be32 cmdq_addr_h
#define MLX5_ISEG_CMDQ_ADDR_L_SZ    0x014u  // __be32 cmdq_addr_l_sz (下位8bitにlog_sz<<4|log_stride)
#define MLX5_ISEG_CMD_DBELL         0x018u  // __be32 cmd_dbell
#define MLX5_ISEG_INITIALIZING      0x1FCu  // __be32 initializing (bit31)

#define MLX5_CMD_IF_REV 5u

#define MLX5_FW_INIT_TIMEOUT_MS 5000u

// フェーズ2(下記)の前方宣言。
static int mlx5_cmdq_init(mlx5_dev_t *dev);
static int mlx5_enable_hca(mlx5_dev_t *dev);
static int mlx5_query_issi(mlx5_dev_t *dev, uint16_t *out_current_issi, uint32_t *out_supported_issi_dw0);
static int mlx5_set_issi(mlx5_dev_t *dev, uint16_t issi);
static int mlx5_query_pages(mlx5_dev_t *dev, uint32_t op_mod, uint16_t *out_function_id, int32_t *out_num_pages);
static int mlx5_manage_pages_give(mlx5_dev_t *dev, uint16_t function_id, int32_t npages);
#define MLX5_QUERY_PAGES_OP_MOD_BOOT_PAGES 0x1u
#define MLX5_QUERY_PAGES_OP_MOD_INIT_PAGES 0x2u

// フェーズ3(下記)の前方宣言。
static int mlx5_query_hca_cap_general(mlx5_dev_t *dev, uint8_t *cap_out);
static int mlx5_set_hca_cap_general(mlx5_dev_t *dev, const uint8_t *cap_in);
static int mlx5_query_hca_cap_eth_offloads(mlx5_dev_t *dev, uint32_t *out_max_lso_bytes); // 2026-08-10、LSO対応
static int mlx5_init_hca(mlx5_dev_t *dev);
#define MLX5_HCA_CAP_BYTES 256u // 定義根拠は下記フェーズ3セクションのコメント参照

/* EQ のイベントの種別(Linux の include/linux/mlx5/device.h の enum mlx5_event)。 */
#define MLX5_EVT_PATH_MIG          0x01u
#define MLX5_EVT_COMM_EST          0x02u
#define MLX5_EVT_SQ_DRAINED        0x03u
#define MLX5_EVT_CQ_ERROR          0x04u
#define MLX5_EVT_WQ_CATAS_ERROR    0x05u
#define MLX5_EVT_PATH_MIG_FAILED   0x07u
#define MLX5_EVT_INTERNAL_ERROR    0x08u
#define MLX5_EVT_PORT_CHANGE       0x09u
#define MLX5_EVT_PAGE_REQUEST      0x0bu
#define MLX5_EVT_WQ_INVAL_REQ      0x10u
#define MLX5_EVT_WQ_ACCESS_ERROR   0x11u
#define MLX5_EVT_SRQ_CATAS_ERROR   0x12u
#define MLX5_EVT_SRQ_LAST_WQE      0x13u
#define MLX5_EVT_SRQ_RQ_LIMIT      0x14u
#define MLX5_EVT_PORT_MODULE       0x16u
#define MLX5_EVT_TEMP_WARN         0x17u
#define MLX5_EVT_GENERAL           0x22u
/* Linux の MLX5_ASYNC_EVENT_MASK(eq.c)と同じ組。 */
#define MLX5_EQ_ASYNC_MASK ((1ull << MLX5_EVT_PATH_MIG) | (1ull << MLX5_EVT_COMM_EST) | \
                            (1ull << MLX5_EVT_SQ_DRAINED) | (1ull << MLX5_EVT_CQ_ERROR) | \
                            (1ull << MLX5_EVT_WQ_CATAS_ERROR) | (1ull << MLX5_EVT_PATH_MIG_FAILED) | \
                            (1ull << MLX5_EVT_WQ_INVAL_REQ) | (1ull << MLX5_EVT_WQ_ACCESS_ERROR) | \
                            (1ull << MLX5_EVT_PORT_CHANGE) | (1ull << MLX5_EVT_SRQ_CATAS_ERROR) | \
                            (1ull << MLX5_EVT_SRQ_LAST_WQE) | (1ull << MLX5_EVT_SRQ_RQ_LIMIT))

// フェーズ4(下記)の前方宣言。
static int mlx5_alloc_uar(mlx5_dev_t *dev, uint32_t *out_uarn);
static int mlx5_create_eq(mlx5_dev_t *dev, uint32_t uarn, uint32_t *out_eqn);
static int mlx5_alloc_pd(mlx5_dev_t *dev, uint32_t *out_pdn);
static int mlx5_create_mkey_pa(mlx5_dev_t *dev, uint32_t pdn, uint32_t *out_mkey);
static int mlx5_create_cq(mlx5_dev_t *dev, uint32_t uarn, uint32_t eqn, uint64_t buf_addr, uint64_t dbr_addr, uint32_t *out_cqn);
static int mlx5_alloc_transport_domain(mlx5_dev_t *dev, uint32_t *out_tdn);
static int mlx5_create_tis(mlx5_dev_t *dev, uint32_t tdn, uint32_t *out_tisn);
static int mlx5_create_rq(mlx5_dev_t *dev, unsigned rxq_idx, uint32_t cqn, uint32_t pdn, uint32_t uarn, uint32_t mkey, uint32_t *out_rqn);
static int mlx5_alloc_q_counter(mlx5_dev_t *dev, uint8_t *out_id);
static int mlx5_modify_rq_to_rdy(mlx5_dev_t *dev, uint32_t rqn);
static int mlx5_create_tir(mlx5_dev_t *dev, uint32_t rqn, uint32_t tdn, uint32_t *out_tirn);
static int mlx5_create_rqt(mlx5_dev_t *dev, const uint32_t *rqns, unsigned n, uint32_t *out_rqtn);
static int mlx5_create_tir_rss(mlx5_dev_t *dev, uint32_t rqtn, uint32_t tdn, uint32_t *out_tirn);
int mlx5_nic_vport_set_allmulti(mlx5_dev_t *dev, int on);
static int mlx5_create_flow_table_nic_rx(mlx5_dev_t *dev, uint32_t *out_table_id);
static int mlx5_set_flow_table_root_nic_rx(mlx5_dev_t *dev, uint32_t table_id);
static int mlx5_create_flow_group_catchall(mlx5_dev_t *dev, uint32_t table_id, uint32_t *out_group_id);
static int mlx5_set_fte_fwd_tir(mlx5_dev_t *dev, uint32_t table_id, uint32_t group_id, uint32_t tirn, int modify);
static int mlx5_create_sq(mlx5_dev_t *dev, unsigned q, uint32_t cqn, uint32_t pdn, uint32_t uarn, uint32_t tisn, uint32_t *out_sqn);
static int mlx5_modify_sq_to_rdy(mlx5_dev_t *dev, uint32_t sqn);
static int mlx5_set_port_admin_status_up(mlx5_dev_t *dev);
static int mlx5_query_port_oper_status(mlx5_dev_t *dev, uint8_t *out_oper_status);
static int mlx5_set_port_mtu(mlx5_dev_t *dev, uint16_t desired_mtu, uint16_t *out_applied_mtu);

static int mlx5_query_port_status(mlx5_dev_t *dev, uint8_t *out_admin_status, uint8_t *out_oper_status);
static int mlx5_ppcnt_query(mlx5_dev_t *dev, uint8_t grp, uint8_t *counter_set_out);
static void mlx5_dump_ieee802_3(mlx5_dev_t *dev, const char *label);
static void mlx5_dump_phys_layer(mlx5_dev_t *dev, const char *label);
static int mlx5_query_wq_state(mlx5_dev_t *dev, uint16_t opcode, uint32_t objn,
                                uint8_t *out_state, uint32_t *out_hw_counter, uint32_t *out_sw_counter);
static int mlx5_query_cq_state(mlx5_dev_t *dev, uint32_t cqn, uint8_t *out_status, uint8_t *out_st,
                                uint32_t *out_consumer_counter, uint32_t *out_producer_counter);
static void mlx5_monitor_dump_dev(mlx5_dev_t *dev, const char *label);

/*=================================================================
 * Initialization Segment の initializing ビット(bit31)がクリアされる
 * まで待つ。FW のブートが終わるまでコマンドを発行してはならない。
 *
 * 引数:
 *   dev   - 対象 HCA
 *   phase - ログ用のフェーズ名
 * 戻り値:
 *   0=クリアされた、-1=タイムアウト
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_wait_fw_init(const mlx5_dev_t *dev, const char *phase) {
    uart_printf("mlx5: waiting for firmware %s...\n", phase);
    uint64_t start = timer_now();
    while (1) {
        uint32_t initializing = mlx5_read32(dev, MLX5_ISEG_INITIALIZING);
        if (!(initializing >> 31)) {
            return 0;
        }
        if (timeout_ms(start, MLX5_FW_INIT_TIMEOUT_MS)) {
            uart_printf("mlx5: firmware %s timed out after %ums (initializing=0x%08x)\n",
                        phase, MLX5_FW_INIT_TIMEOUT_MS, initializing);
            return -1;
        }
    }
}

int g_mlx5_skip_fte_experiment = 0;

/*=================================================================
 * ConnectX を使える状態まで一気に立ち上げる。FW init 待ち -> cmdq 登録 ->
 * ENABLE_HCA -> ISSI -> boot/init ページ供給 -> HCA cap 設定 -> INIT_HCA ->
 * UAR/EQ/PD/MKey/CQ/TIS/RQ/TIR/SQ 作成 -> ポート admin UP と MTU 設定 ->
 * フローステアリング(catch-all)まで。
 *
 * 引数:
 *   dev          - 初期化する HCA(bar0_base と pf_index を設定済みのこと)
 *   label        - ログ用の名前("PF0" 等)
 *   monitor_only - 1=ENABLE_HCA と capability までで止める(モニタ用途)
 * 戻り値:
 *   0=成功、-1=いずれかの段階で失敗
 * コール元:
 *   bringup_pf()
 * ===============================================================*/
int mlx5_hca_bringup(mlx5_dev_t *dev, const char *label, int monitor_only) {
    uart_printf("mlx5: ===== bringing up %s (bar0_base=0x%08x%08x pf_index=%u) =====\n",
                label, (uint32_t)(dev->bar0_base >> 32), (uint32_t)dev->bar0_base,
                (unsigned)dev->pf_index);
    dev->fw_pages_used = 0;
    dev->hca_enabled = 0;
    dev->bringup_generation++;

    {
        static uintptr_t s_rcqp_cq_buf[2][MLX5_NUM_RCQP], s_rcqp_cq_dbr[2][MLX5_NUM_RCQP];
        static uintptr_t s_rcqp_wqe[2][MLX5_NUM_RCQP], s_rcqp_dbr[2][MLX5_NUM_RCQP];
        static uintptr_t s_gsicq_buf[2], s_gsicq_dbr[2];
        /* 段階3: Ethernet(mlx5_net)経路の RQ/SQ CQ + RQ 受信データバッファ。 */
        static uintptr_t s_rqcq_buf[2][MLX5_NUM_RXQ], s_rqcq_dbr[2][MLX5_NUM_RXQ];
        static uintptr_t s_sqcq_buf[2][MLX5_NUM_TXQ], s_sqcq_dbr[2][MLX5_NUM_TXQ];
        static uintptr_t s_rqdata[2][MLX5_NUM_RXQ];
        static uintptr_t s_cmdq[2], s_outmbox[2], s_inmbox[2], s_fwpages[2];
        static uintptr_t s_eqbuf[2];
        static uintptr_t s_rqwqe[2][MLX5_NUM_RXQ], s_rqdbr[2][MLX5_NUM_RXQ];
        static uintptr_t s_sqwqe[2][MLX5_NUM_TXQ], s_sqdbr[2][MLX5_NUM_TXQ];
        static uintptr_t s_nettxstage[2][MLX5_NUM_TXQ];
        static uintptr_t s_sqtxframe[2];
        static uintptr_t s_gsiwqe[2], s_gsidbr[2];
        unsigned pf = dev->pf_index;
        if (s_rcqp_cq_buf[pf][0] == 0) {
            /* **RC QP はキューごとに 1 組ずつ。** 昔は 2 本決め打ちだった。 */
            for (unsigned k = 0; k < MLX5_NUM_RCQP; k++) {
                s_rcqp_cq_buf[pf][k] = (uintptr_t)dma_alloc(MLX5_CQ_BUF_SIZE, 4096u, DMA_COHERENT).cpu;
                s_rcqp_cq_dbr[pf][k] = (uintptr_t)dma_alloc(MLX5_CQ_DBR_SIZE, 64u,   DMA_COHERENT).cpu;
                s_rcqp_wqe[pf][k]    = (uintptr_t)dma_alloc(MLX5_QP_WQE_BUF_SIZE, 4096u, DMA_DEVICE).cpu;
                s_rcqp_dbr[pf][k]    = (uintptr_t)dma_alloc(MLX5_QP_DBR_SIZE, 64u,   DMA_DEVICE).cpu;
            }
            s_gsicq_buf[pf] = (uintptr_t)dma_alloc(MLX5_CQ_BUF_SIZE, 4096u, DMA_COHERENT).cpu;
            s_gsicq_dbr[pf] = (uintptr_t)dma_alloc(MLX5_CQ_DBR_SIZE, 64u,   DMA_COHERENT).cpu;
            for (unsigned q = 0; q < mlx5_rxqs(); q++) {
                s_rqcq_buf[pf][q] = (uintptr_t)dma_alloc(MLX5_CQ_BUF_SIZE, 4096u, DMA_COHERENT).cpu;
                s_rqcq_dbr[pf][q] = (uintptr_t)dma_alloc(MLX5_CQ_DBR_SIZE, 64u,   DMA_COHERENT).cpu;
                s_rqdata[pf][q]   = (uintptr_t)dma_alloc(MLX5_RQ_DATA_SIZE, 4096u, DMA_COHERENT).cpu;
                s_rqwqe[pf][q]    = (uintptr_t)dma_alloc(MLX5_RQ_WQE_SIZE, MLX5_RQ_WQE_SIZE, DMA_DEVICE).cpu;
                s_rqdbr[pf][q]    = (uintptr_t)dma_alloc(MLX5_RQ_DBR_SIZE, 64u,   DMA_DEVICE).cpu;
            }
            /* **送信キューはコアごとに 1 本ずつ**(排他を無くすため)。 */
            for (unsigned q = 0; q < mlx5_txqs(); q++) {
                s_sqcq_buf[pf][q]   = (uintptr_t)dma_alloc(MLX5_SQ_CQ_BUF_SIZE, 4096u, DMA_COHERENT).cpu;
                s_sqcq_dbr[pf][q]   = (uintptr_t)dma_alloc(MLX5_SQ_CQ_DBR_SIZE, 64u,   DMA_COHERENT).cpu;
                s_sqwqe[pf][q]      = (uintptr_t)dma_alloc(MLX5_SQ_WQE_SIZE, 4096u, DMA_DEVICE).cpu;
                s_sqdbr[pf][q]      = (uintptr_t)dma_alloc(MLX5_SQ_DBR_SIZE, 64u,   DMA_DEVICE).cpu;
                s_nettxstage[pf][q] = (uintptr_t)dma_alloc(MLX5_NET_TX_STAGE_TOTAL_SIZE, 64u, DMA_DEVICE).cpu;
            }
            s_cmdq[pf]       = (uintptr_t)dma_alloc(4096u,                                4096u, DMA_DEVICE).cpu;
            s_outmbox[pf]    = (uintptr_t)dma_alloc(MLX5_CMD_MBOX_CHAIN_BLOCKS * MLX5_CMD_MBOX_ALIGN, MLX5_CMD_MBOX_ALIGN, DMA_DEVICE).cpu;
            s_inmbox[pf]     = (uintptr_t)dma_alloc(MLX5_CMD_MBOX_CHAIN_BLOCKS * MLX5_CMD_MBOX_ALIGN, MLX5_CMD_MBOX_ALIGN, DMA_DEVICE).cpu;
            s_fwpages[pf]    = (uintptr_t)dma_alloc((uint64_t)MLX5_MAX_FW_PAGES * MLX5_FW_PAGE_SIZE, 4096u, DMA_DEVICE).cpu;
            s_eqbuf[pf]      = (uintptr_t)dma_alloc(MLX5_EQ_BUF_SIZE,                     4096u, DMA_DEVICE).cpu;
            s_sqtxframe[pf]  = (uintptr_t)dma_alloc(MLX5_SQ_TX_FRAME_SIZE,                64u,   DMA_DEVICE).cpu;
            s_gsiwqe[pf]     = (uintptr_t)dma_alloc(MLX5_GSI_WQE_BUF_SIZE,                4096u, DMA_DEVICE).cpu;
            s_gsidbr[pf]     = (uintptr_t)dma_alloc(MLX5_GSI_DBR_SIZE,                    64u,   DMA_DEVICE).cpu;
        }
        for (unsigned k = 0; k < MLX5_NUM_RCQP; k++) {
            dev->rcqp[k].cq_buf_cpu = s_rcqp_cq_buf[pf][k];
            dev->rcqp[k].cq_dbr_cpu = s_rcqp_cq_dbr[pf][k];
            dev->rcqp[k].wqe_cpu    = s_rcqp_wqe[pf][k];
            dev->rcqp[k].dbr_cpu    = s_rcqp_dbr[pf][k];
        }
        dev->gsi_cq_buf_cpu = s_gsicq_buf[pf];
        dev->gsi_cq_dbr_cpu = s_gsicq_dbr[pf];
        for (unsigned q = 0; q < mlx5_rxqs(); q++) {
            dev->rxq[q].cq_buf_cpu = s_rqcq_buf[pf][q];
            dev->rxq[q].cq_dbr_cpu = s_rqcq_dbr[pf][q];
            dev->rxq[q].data_cpu   = s_rqdata[pf][q];
            dev->rxq[q].wqe_cpu    = s_rqwqe[pf][q];
            dev->rxq[q].dbr_cpu    = s_rqdbr[pf][q];
        }
        for (unsigned q = 0; q < mlx5_txqs(); q++) {
            dev->txq[q].cq_buf_cpu = s_sqcq_buf[pf][q];
            dev->txq[q].cq_dbr_cpu = s_sqcq_dbr[pf][q];
            dev->txq[q].wqe_cpu    = s_sqwqe[pf][q];
            dev->txq[q].dbr_cpu    = s_sqdbr[pf][q];
            dev->txq[q].stage_cpu  = s_nettxstage[pf][q];
        }
        dev->cmdq_cpu        = s_cmdq[pf];
        dev->out_mbox_cpu    = s_outmbox[pf];
        dev->in_mbox_cpu     = s_inmbox[pf];
        dev->fw_pages_cpu    = s_fwpages[pf];
        dev->eq_buf_cpu      = s_eqbuf[pf];
        dev->sq_tx_frame_cpu = s_sqtxframe[pf];
        dev->gsi_wqe_cpu     = s_gsiwqe[pf];
        dev->gsi_dbr_cpu     = s_gsidbr[pf];
    }

    uint32_t fw_rev = mlx5_read32(dev, MLX5_ISEG_FW_REV);
    uint32_t cmdif_rev_fw_sub = mlx5_read32(dev, MLX5_ISEG_CMDIF_REV_FW_SUB);
    uint32_t cmdif_rev = cmdif_rev_fw_sub >> 16;

    uart_printf("mlx5: fw_rev=0x%08x cmdif_rev=%u (driver expects %u)\n",
                fw_rev, cmdif_rev, (unsigned)MLX5_CMD_IF_REV);

    if (fw_rev == 0xffffffffu) {
        uart_printf("mlx5: init segment read back all-1s -- BAR0 not accessible, aborting\n");
        return -1;
    }

    if (cmdif_rev != MLX5_CMD_IF_REV) {
        uart_printf("mlx5: unexpected cmdif_rev, aborting (structures/opcodes below assume rev %u)\n",
                    (unsigned)MLX5_CMD_IF_REV);
        return -1;
    }

    if (mlx5_wait_fw_init(dev, "pre-initializing") != 0) {
        return -1;
    }

    if (mlx5_cmdq_init(dev) != 0) {
        return -1;
    }

    if (mlx5_enable_hca(dev) != 0) {
        uart_printf("mlx5: ENABLE_HCA failed\n");
        return -1;
    }
    uart_printf("mlx5: ENABLE_HCA ok\n");
    dev->hca_enabled = 1;

    uint16_t current_issi = 0;
    uint32_t supported_issi_dw0 = 0;
    if (mlx5_query_issi(dev, &current_issi, &supported_issi_dw0) != 0) {
        return -1;
    }
    uart_printf("mlx5: QUERY_ISSI: current_issi=%u supported_issi_dw0=0x%08x\n",
                current_issi, supported_issi_dw0);

    if (supported_issi_dw0 & (1u << 1)) {
        if (mlx5_set_issi(dev, 1) != 0) {
            uart_printf("mlx5: SET_ISSI(1) failed\n");
            return -1;
        }
        uart_printf("mlx5: SET_ISSI(1) ok\n");

        uint16_t verify_issi = 0;
        if (mlx5_query_issi(dev, &verify_issi, NULL) == 0) {
            uart_printf("mlx5: post-SET_ISSI current_issi=%u (expected 1)\n", verify_issi);
        }
    } else {
        uart_printf("mlx5: ISSI 1 not supported (supported_issi_dw0=0x%08x), staying at ISSI 0\n",
                    supported_issi_dw0);
    }

    uint16_t func_id = 0;
    int32_t num_boot_pages = 0;
    if (mlx5_query_pages(dev, MLX5_QUERY_PAGES_OP_MOD_BOOT_PAGES, &func_id, &num_boot_pages) != 0) {
        return -1;
    }
    uart_printf("mlx5: QUERY_PAGES(boot): function_id=%u num_pages=%d\n", func_id, num_boot_pages);

    if (mlx5_manage_pages_give(dev, func_id, num_boot_pages) != 0) {
        uart_printf("mlx5: MANAGE_PAGES(GIVE, boot) failed\n");
        return -1;
    }
    uart_printf("mlx5: MANAGE_PAGES(GIVE, boot): gave %d pages ok\n", num_boot_pages);

    uint8_t hca_cap[MLX5_HCA_CAP_BYTES];
    if (mlx5_query_hca_cap_general(dev, hca_cap) != 0) {
        return -1;
    }
    uart_printf("mlx5: QUERY_HCA_CAP(general, cur) ok\n");
    uart_printf("mlx5: num_ports=%u lag_master=%u num_lag_ports=%u\n",
                hca_cap[55], (uint8_t)((hca_cap[79] >> 4) & 0x1u), (uint8_t)(hca_cap[79] & 0xFu));
    /* native_port_num = bit 0x608、num_vhca_ports = bit 0x610
     * (struct mlx5_ifc_cmd_hca_cap_bits より)。**num_vhca_ports が 0 でない
     * HCA では SET/QUERY_ROCE_ADDRESS に vhca_port_num を入れる必要がある**
     * (Linux の mlx5_core_roce_gid_set() が同じ条件で入れている)。 */
    dev->num_vhca_ports = hca_cap[194];
    /* disable_local_lb_uc = bit 0x3e1、disable_local_lb_mc = bit 0x3e2
     * (struct mlx5_ifc_cmd_hca_cap_bits より、byte 124 の 0x40 / 0x20)。 */
    dev->can_disable_lb_uc = (uint8_t)((hca_cap[124] & 0x40u) ? 1u : 0u);
    uart_printf("mlx5: native_port_num=%u num_vhca_ports=%u disable_local_lb(uc=%u mc=%u)\n",
                hca_cap[193], hca_cap[194], dev->can_disable_lb_uc,
                (unsigned)((hca_cap[124] & 0x20u) ? 1u : 0u));

    dev->clock_khz = ((uint32_t)hca_cap[156] << 24) | ((uint32_t)hca_cap[157] << 16) |
                      ((uint32_t)hca_cap[158] << 8) | (uint32_t)hca_cap[159];
    uart_printf("mlx5: device_frequency_khz=%u\n", dev->clock_khz);

    /* struct mlx5_ifc_cmd_hca_cap_bits より:
     *   reserved_at_147[0x2] / roce_accl[0x1] / log_max_ra_req_qp[0x6]  -> bit 0x14a-0x14f
     *   reserved_at_150[0xa]                  / log_max_ra_res_qp[0x6]  -> bit 0x15a-0x15f
     * どちらもバイト内の下位 6bit(byte41 と byte43)。res 側は以前 byte42/43 を
     * またぐ 4bit ずれた抽出になっており、常に 0(=同時 RDMA_READ 1 本)と読めて
     * いた。その結果 write が RDMA_READ 1 本に直列化され、8k で SPDK の半分の
     * スループットしか出ていなかった(実機の真値は req/res とも 4 = 16 本)。 */
    /* sho = bit 0x217(byte 66 の 0x01)、sigerr_cqe = bit 0x212(byte 66 の 0x20)、umr_fence = bit 0x20a-0x20b
     * (byte 65 の 0x30)。mlx5_ifc_cmd_hca_cap_bits より。 */
    dev->sho        = (uint8_t)(hca_cap[66] & 0x01u);
    dev->sigerr_cqe = (uint8_t)((hca_cap[66] >> 5) & 0x01u);
    {
        /* 0 = strong / 1 = small / 2 = 要らない(Linux の MLX5_CAP_UMR_FENCE_*、mlx5_get_umr_fence())。
         * fence のモードは bit 7:5(1 = initiator small = 0x20、3 = strong ordering = 0x60)。 */
        const uint8_t uf = (uint8_t)((hca_cap[65] >> 4) & 0x03u);
        dev->umr_fence = (uf == 2) ? 0x00u : (uf == 1) ? 0x20u : 0x60u;
    }
    uart_printf("mlx5: 署名のオフロード sho=%u sigerr_cqe=%u umr_fence=%u\n", dev->sho, dev->sigerr_cqe,
                (unsigned)((hca_cap[65] >> 4) & 0x03u));
    dev->log_max_ra_req_qp = hca_cap[41] & 0x3Fu;
    dev->log_max_ra_res_qp = hca_cap[43] & 0x3Fu;
    uart_printf("mlx5: log_max_ra_req_qp=%u (max=%u) log_max_ra_res_qp=%u (max=%u)\n",
                dev->log_max_ra_req_qp, 1u << dev->log_max_ra_req_qp,
                dev->log_max_ra_res_qp, 1u << dev->log_max_ra_res_qp);

    if (mlx5_set_hca_cap_general(dev, hca_cap) != 0) {
        uart_printf("mlx5: SET_HCA_CAP(general) failed\n");
        return -1;
    }
    uart_printf("mlx5: SET_HCA_CAP(general) ok\n");

    if (mlx5_query_hca_cap_eth_offloads(dev, &dev->max_lso_bytes) != 0) {
        uart_printf("mlx5: QUERY_HCA_CAP(eth_offloads) failed -- LSO disabled\n");
        dev->max_lso_bytes = 0u;
    } else {
        uart_printf("mlx5: ETHERNET_OFFLOADS max_lso_cap -> max_lso_bytes=%u\n",
                    dev->max_lso_bytes);
    }

    uint16_t init_func_id = 0;
    int32_t num_init_pages = 0;
    if (mlx5_query_pages(dev, MLX5_QUERY_PAGES_OP_MOD_INIT_PAGES, &init_func_id, &num_init_pages) != 0) {
        return -1;
    }
    uart_printf("mlx5: QUERY_PAGES(init): function_id=%u num_pages=%d\n", init_func_id, num_init_pages);

    if (mlx5_manage_pages_give(dev, init_func_id, num_init_pages) != 0) {
        uart_printf("mlx5: MANAGE_PAGES(GIVE, init) failed\n");
        return -1;
    }
    uart_printf("mlx5: MANAGE_PAGES(GIVE, init): gave %d pages ok\n", num_init_pages);

    if (mlx5_init_hca(dev) != 0) {
        uart_printf("mlx5: INIT_HCA failed\n");
        return -1;
    }
    uart_printf("mlx5: INIT_HCA ok\n");

    if (monitor_only) {
        (void)mlx5_set_port_admin_status_up(dev);
        uint64_t st = timer_now();
        uint8_t oper = 0xFFu;
        while (!timeout_ms(st, 1000u)) {
            if (mlx5_query_port_oper_status(dev, &oper) == 0 && oper == 1u) break;
        }
        uart_printf("mlx5: (monitor-only) データパス資源(EQ/CQ/RQ/SQ/TIR/flow)作成をスキップ\n");
        return 0;
    }

    uint32_t uarn = 0;
    if (mlx5_alloc_uar(dev, &uarn) != 0) {
        uart_printf("mlx5: ALLOC_UAR failed\n");
        return -1;
    }
    uart_printf("mlx5: ALLOC_UAR ok: uarn=%u\n", uarn);

    /* 購読するイベント。Linux の MLX5_ASYNC_EVENT_MASK(eq.c)+ ページ要求(Linux は別の EQ)+
     * 能力で決まるもの(gather_async_events_mask())。能力のビット位置は struct mlx5_ifc_cmd_hca_cap_bits:
     * page_request_disable = bit 0x6(byte 0 の 0x02)、port_module_event = bit 0x1b0(byte 54 の 0x80)、
     * temp_warn_event = bit 0x1d0(byte 58 の 0x80)、general_notification_event = bit 0x1d2(byte 58 の 0x20)。 */
    dev->eq_mask = MLX5_EQ_ASYNC_MASK;
    if (!(hca_cap[0] & 0x02u)) dev->eq_mask |= 1ull << MLX5_EVT_PAGE_REQUEST;
    if (hca_cap[54] & 0x80u)   dev->eq_mask |= 1ull << MLX5_EVT_PORT_MODULE;
    if (hca_cap[58] & 0x80u)   dev->eq_mask |= 1ull << MLX5_EVT_TEMP_WARN;
    if (hca_cap[58] & 0x20u)   dev->eq_mask |= 1ull << MLX5_EVT_GENERAL;
    dev->eq_mask &= g_mlx5_eq_mask_and;   /* VFIO_NVME_EQMASK(陰性対照。0 で何も購読しない = R2 の前と同じ)*/

    uint32_t eqn = 0;
    if (mlx5_create_eq(dev, uarn, &eqn) != 0) {
        uart_printf("mlx5: CREATE_EQ failed\n");
        return -1;
    }
    uart_printf("mlx5: CREATE_EQ ok: eqn=%u event_bitmask=0x%llx\n", eqn, (unsigned long long)dev->eq_mask);

    uint32_t pdn = 0;
    if (mlx5_alloc_pd(dev, &pdn) != 0) {
        uart_printf("mlx5: ALLOC_PD failed\n");
        return -1;
    }
    uart_printf("mlx5: ALLOC_PD ok: pdn=%u\n", pdn);

    uint32_t mkey = 0;
    if (mlx5_create_mkey_pa(dev, pdn, &mkey) != 0) {
        uart_printf("mlx5: CREATE_MKEY failed\n");
        return -1;
    }
    uart_printf("mlx5: CREATE_MKEY ok: mkey=0x%08x\n", mkey);

    uint32_t tdn = 0;
    if (mlx5_alloc_transport_domain(dev, &tdn) != 0) {
        uart_printf("mlx5: ALLOC_TRANSPORT_DOMAIN failed\n");
        return -1;
    }
    uart_printf("mlx5: ALLOC_TRANSPORT_DOMAIN ok: tdn=%u\n", tdn);

    uint32_t tisn = 0;
    if (mlx5_create_tis(dev, tdn, &tisn) != 0) {
        uart_printf("mlx5: CREATE_TIS failed\n");
        return -1;
    }
    uart_printf("mlx5: CREATE_TIS ok: tisn=%u\n", tisn);

    for (unsigned q = 0; q < mlx5_rxqs(); q++) {
        /* **受信キューごとに Q カウンタを 1 つ割り当て、RQ に結びつける**(`nicstat` の
         * out_of_buffer = WQE が尽きて NIC が捨てた数)。失敗しても致命的にしない。 */
        dev->rxq[q].qcnt_valid = (uint8_t)(mlx5_alloc_q_counter(dev, &dev->rxq[q].qcnt) == 0);
        uint32_t cqn = 0;
        if (mlx5_create_cq(dev, uarn, eqn,
                           (uint64_t)dev->rxq[q].cq_buf_cpu, (uint64_t)dev->rxq[q].cq_dbr_cpu, &cqn) != 0) {
            uart_printf("mlx5: CREATE_CQ[%u] failed\n", q);
            return -1;
        }
        dev->rxq[q].cqn = cqn;

        uint32_t rqn = 0;
        if (mlx5_create_rq(dev, q, cqn, pdn, uarn, mkey, &rqn) != 0) {
            uart_printf("mlx5: CREATE_RQ[%u] failed\n", q);
            return -1;
        }
        dev->rxq[q].rqn = rqn;

        if (mlx5_modify_rq_to_rdy(dev, rqn) != 0) {
            uart_printf("mlx5: MODIFY_RQ[%u](RST->RDY) failed\n", q);
            return -1;
        }

        uint32_t tirn = 0;
        if (mlx5_create_tir(dev, rqn, tdn, &tirn) != 0) {
            uart_printf("mlx5: CREATE_TIR[%u] failed\n", q);
            return -1;
        }
        dev->rxq[q].tirn = tirn;
        uart_printf("mlx5: RXQ[%u] ok: cqn=%u rqn=%u tirn=%u\n", q, cqn, rqn, tirn);
    }

    /* **全 RQ を束ねた RQT と、それを引く RSS の TIR。** 作るだけで、
     * catch-all の転送先は既定では rxq[0] の直接 TIR のまま(従来の挙動)。
     * `netmt N` で mlx5_set_rss_enable() が張り替える。
     * **失敗しても致命的にしない** -- RSS が使えないだけで単一コアでは動く。 */
    for (unsigned n = 2u; n <= mlx5_rxqs(); n++) {
        uint32_t rqns[MLX5_RSS_TABLE_SIZE];
        /* **rxq[0..n-1] を繰り返して表を埋める。** 表の大きさは固定の
         * MLX5_RSS_TABLE_SIZE(2 の冪)にしておき、中身の繰り返しで「散らす本数」を
         * 決める。こうすると RQT を作り直さずに本数を変えられる。 */
        for (unsigned i = 0; i < MLX5_RSS_TABLE_SIZE; i++) rqns[i] = dev->rxq[i % n].rqn;
        if (mlx5_create_rqt(dev, rqns, MLX5_RSS_TABLE_SIZE, &dev->rqtn[n]) != 0) {
            uart_printf("mlx5: CREATE_RQT(%u本) failed -- RSS はこの本数では使えない\n", n);
            dev->rqtn[n] = 0;
        } else if (mlx5_create_tir_rss(dev, dev->rqtn[n], tdn, &dev->rss_tirn[n]) != 0) {
            uart_printf("mlx5: CREATE_TIR(RSS %u本) failed\n", n);
            dev->rss_tirn[n] = 0;
        } else {
            dev->rss_ready[n] = 1u;
            uart_printf("mlx5: RSS[%u本] ok: rqtn=%u tirn=%u\n",
                        n, dev->rqtn[n], dev->rss_tirn[n]);
        }
    }

    uint32_t table_id = 0;
    if (mlx5_create_flow_table_nic_rx(dev, &table_id) != 0) {
        uart_printf("mlx5: CREATE_FLOW_TABLE failed\n");
        return -1;
    }
    uart_printf("mlx5: CREATE_FLOW_TABLE ok: table_id=%u\n", table_id);

    if (mlx5_set_flow_table_root_nic_rx(dev, table_id) != 0) {
        uart_printf("mlx5: SET_FLOW_TABLE_ROOT failed\n");
        return -1;
    }
    uart_printf("mlx5: SET_FLOW_TABLE_ROOT ok\n");

    uint32_t group_id = 0;
    if (mlx5_create_flow_group_catchall(dev, table_id, &group_id) != 0) {
        uart_printf("mlx5: CREATE_FLOW_GROUP failed\n");
        return -1;
    }
    uart_printf("mlx5: CREATE_FLOW_GROUP ok: group_id=%u\n", group_id);

    if (g_mlx5_skip_fte_experiment) {
        uart_printf("mlx5: SET_FLOW_TABLE_ENTRY SKIPPED (experiment: g_mlx5_skip_fte_experiment=1)\n");
    } else if (mlx5_set_fte_fwd_tir(dev, table_id, group_id, dev->rxq[0].tirn, 0) != 0) {
        uart_printf("mlx5: SET_FLOW_TABLE_ENTRY failed\n");
        return -1;
    } else {
        uart_printf("mlx5: SET_FLOW_TABLE_ENTRY ok (catch-all -> rxq[0].tirn=%u)\n", dev->rxq[0].tirn);
    }
    /* **張り替えに使うので覚えておく。** `netmt N` で転送先を RSS TIR へ
     * 差し替えて受信を複数コアへ分散する(mlx5_set_rss_enable)。 */
    dev->rx_ft_table_id = table_id;
    dev->rx_ft_group_id = group_id;
    dev->rx_ft_valid    = 1u;

    /* **SQ はコアごとに 1 本作る**(添字 = コア番号)。TIS は共有でよい。
     * 全部ここで作っておけば、`netmt N` の切り替えで作り直さずに済む。 */
    for (unsigned q = 0; q < mlx5_txqs(); q++) {
        uint32_t sq_cqn = 0;
        if (mlx5_create_cq(dev, uarn, eqn, (uint64_t)dev->txq[q].cq_buf_cpu,
                           (uint64_t)dev->txq[q].cq_dbr_cpu, &sq_cqn) != 0) {
            uart_printf("mlx5: CREATE_CQ(SQ%u) failed\n", q);
            return -1;
        }
        uint32_t sqn = 0;
        if (mlx5_create_sq(dev, q, sq_cqn, pdn, uarn, tisn, &sqn) != 0) {
            uart_printf("mlx5: CREATE_SQ(%u) failed\n", q);
            return -1;
        }
        if (mlx5_modify_sq_to_rdy(dev, sqn) != 0) {
            uart_printf("mlx5: MODIFY_SQ(sqn=%u, RST->RDY) failed\n", sqn);
            return -1;
        }
        dev->txq[q].cqn = sq_cqn;
        dev->txq[q].sqn = sqn;
        uart_printf("mlx5: TXキュー%u ok: cqn=%u sqn=%u\n", q, sq_cqn, sqn);
    }

    if (dev->is_vf) {
        /* 段階 13: VF はポートの命令(ACCESS_REG の PMTU・PAOS)が許されない。MTU は vport の設定で入れ(上限はホストが PF に
         * 決めたポートの MTU)、リンクは PF が立てる(eSwitch の vport は link-state auto)*/
        dev->port_mtu = mlx5_nic_vport_set_mtu(dev, (uint16_t)MLX5_JUMBO_MAX_LEN) == 0 ? (uint16_t)MLX5_JUMBO_MAX_LEN : 1518u;
        uart_printf("mlx5: VF: MTU %u(vport)、ポートの命令は飛ばす\n", (unsigned)dev->port_mtu);
    } else {
    {
        uint16_t applied_mtu = 1518u;
        if (mlx5_set_port_mtu(dev, (uint16_t)MLX5_JUMBO_MAX_LEN, &applied_mtu) != 0) {
            uart_printf("mlx5: PMTU(set admin_mtu) failed -- ジャンボフレーム無しで継続します\n");
            applied_mtu = 1518u;
        }
        dev->port_mtu = applied_mtu;
    }

    if (mlx5_set_port_admin_status_up(dev) != 0) {
        uart_printf("mlx5: PAOS(set admin UP) failed\n");
        return -1;
    }
    uart_printf("mlx5: PAOS(set admin UP) ok\n");

    {
        uint64_t start = timer_now();
        uint8_t oper_status = 0xFFu;
        while (1) {
            if (mlx5_query_port_oper_status(dev, &oper_status) == 0 && oper_status == 1u) {
                break;
            }
            if (timeout_ms(start, 3000u)) {
                break;
            }
        }
        uart_printf("mlx5: PAOS oper_status=%u (1=UP)\n", oper_status);
    }
    }

    dev->uarn = uarn;
    dev->eqn = eqn;
    dev->pdn = pdn;
    dev->mkey = mkey;
    // dev->rxq[q].{cqn,rqn,tirn} は上記のRXキュー生成ループで設定済み。
    dev->tdn = tdn;
    dev->tisn = tisn;
    // dev->txq[q].{cqn,sqn} は上記のTXキュー生成ループで設定済み。

    (void)mlx5_nic_vport_set_allmulti(dev, 1);
    mlx5_dump_nic_vport_context(dev, "bring-up 直後");

    /* **bring-up の間に溜まったイベントを読み、FW のページ要求に答えておく。** FW は INIT_HCA の後に
     * 追加のページを求める(Linux は pages EQ で受けて渡す)。答えないうちは出し直してくるので、
     * イベントが 100 ms 来なくなるまで読む(上限 2 秒)。 */
    {
        const uint64_t t0 = timer_now();
        uint64_t last = t0;
        unsigned total = 0;
        while (!timeout_ms(t0, 2000u)) {
            const unsigned n = mlx5_eq_poll(dev);
            total += n;
            if (n) last = timer_now();
            else if (timeout_ms(last, 100u)) break;
        }
        uart_printf("mlx5: bring-up 中のイベント %u 個を読んだ (%u ms)。FW に渡したページ 計 %u\n",
                    total, (unsigned)((timer_now() - t0) / 1000000u), dev->fw_pages_used);
    }
    uart_printf("mlx5: ===== %s bringup complete =====\n", label);
    return 0;
}

static mlx5_dev_t s_last_dev0;
static mlx5_dev_t s_last_dev1;
static int s_last_devs_valid = 0;

/*=================================================================
 * モニタコマンドが再初期化なしで参照できるよう、bring-up 済みの PF0/PF1 を
 * 保存する。
 *
 * 引数:
 *   dev0, dev1 - 保存する HCA ハンドル
 * コール元:
 *   mlx5_net_register_dual()
 * ===============================================================*/
void mlx5_monitor_set_devs(const mlx5_dev_t *dev0, const mlx5_dev_t *dev1)
{
    s_last_dev0 = *dev0;
    s_last_dev1 = *dev1;
    s_last_devs_valid = 1;
}

typedef struct {
    uint8_t  type;
    uint8_t  rsvd0[3];
    uint32_t inlen;
    uint64_t in_ptr;
    uint32_t in[4];
    uint32_t out[4];
    uint64_t out_ptr;
    uint32_t outlen;
    uint8_t  token;
    uint8_t  sig;
    uint8_t  rsvd1;
    uint8_t  status_own;
} __attribute__((packed)) mlx5_cmd_layout_t;
_Static_assert(sizeof(mlx5_cmd_layout_t) == 64, "mlx5_cmd_layout_t must be 64 bytes");

typedef struct {
    uint8_t  data[512];
    uint8_t  rsvd0[48];
    uint64_t next;
    uint32_t block_num;
    uint8_t  rsvd1;
    uint8_t  token;
    uint8_t  ctrl_sig;
    uint8_t  sig;
} __attribute__((packed)) mlx5_cmd_prot_block_t;
_Static_assert(sizeof(mlx5_cmd_prot_block_t) == 576, "mlx5_cmd_prot_block_t must be 576 bytes");

#define MLX5_CMD_OWNER_HW    0x1u  // status_ownのオーナービット(1=FW所有、driver.hのCMD_OWNER_HW)
#define MLX5_PCI_CMD_XPORT   7u    // device.hのMLX5_PCI_CMD_XPORT(lay->typeの固定値)
#define MLX5_CMD_MAILBOX_MAX (16u + 512u) // lay->in/out(16B) + メールボックス1個(512B) -- 単一ブロックで足りる小さいコマンド用
#define MLX5_CMD_MBOX_CHAIN_MAX (16u + MLX5_CMD_MBOX_CHAIN_BLOCKS * 512u) // 16B + 複数ブロック(mlx5.h参照) -- mlx5_cmd_exec()自体の上限

#define S_CMDQ(dev)        ((volatile uint8_t *)(uintptr_t)(dev)->cmdq_cpu)
#define S_OUT_MBOX(dev, i) ((volatile mlx5_cmd_prot_block_t *)(uintptr_t)((dev)->out_mbox_cpu + (uint64_t)(i) * MLX5_CMD_MBOX_ALIGN))
#define S_IN_MBOX(dev, i)  ((volatile mlx5_cmd_prot_block_t *)(uintptr_t)((dev)->in_mbox_cpu + (uint64_t)(i) * MLX5_CMD_MBOX_ALIGN))

/*=================================================================
 * FW へ MANAGE_PAGES(GIVE)で譲渡するスクラッチページ(4KB 単位)の
 * アドレスを返す。
 *
 * 引数:
 *   dev - 対象 HCA
 *   idx - ページ番号
 * 戻り値:
 *   そのページの先頭
 * コール元:
 *   mlx5_manage_pages_give_chunk()
 * ===============================================================*/
static inline volatile uint8_t *mlx5_fw_page(const mlx5_dev_t *dev, uint32_t idx) {
    /* Phase 2 段階4: DEVICE アリーナから確保した fw_pages 先頭 + idx*4096。 */
    return (volatile uint8_t *)(uintptr_t)((uint64_t)dev->fw_pages_cpu + (uint64_t)idx * MLX5_FW_PAGE_SIZE);
}

#define MLX5_CMD_TIMEOUT_MS 2000u

/*=================================================================
 * コマンドキューを FW へ登録する(Initialization Segment の
 * CMDQ_ADDR_H/L へ物理アドレスを書く)。書き込み直後は FW が新しい cmdq を
 * 取り込み切るまで少し待つ必要がある。
 *
 * 引数:
 *   dev - 対象 HCA
 * 戻り値:
 *   0=成功、-1=タイムアウト
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_cmdq_init(mlx5_dev_t *dev) {
    uint32_t cmd_l = mlx5_read32(dev, MLX5_ISEG_CMDQ_ADDR_L_SZ) & 0xffu;
    uint32_t log_sz = (cmd_l >> 4) & 0xfu;
    uint32_t log_stride = cmd_l & 0xfu;
    uart_printf("mlx5: cmdq log_sz=%u (%u entries) log_stride=%u (%u bytes/entry)\n",
                log_sz, 1u << log_sz, log_stride, 1u << log_stride);

    if (log_stride != 6u) {
        uart_printf("mlx5: warning: unexpected log_stride=%u (expected 6=64bytes) -- "
                    "entry 0 still usable, but this struct assumes 64-byte stride\n",
                    log_stride);
    }
    if ((1u << log_sz) < 1u) {
        uart_printf("mlx5: cmdq size looks invalid, aborting\n");
        return -1;
    }

    uint64_t cmdq_dma = mlx5_dma_addr(S_CMDQ(dev));
    dev->cmdq_dma = cmdq_dma;
    mlx5_write32(dev, MLX5_ISEG_CMDQ_ADDR_H, (uint32_t)(cmdq_dma >> 32));
    mlx5_write32(dev, MLX5_ISEG_CMDQ_ADDR_L_SZ, (uint32_t)cmdq_dma);
    dma_wmb();

    timer_delay_ms(10);

    return 0;
}

/* **コマンドキューは entry 0 の 1 つだけで、ロックが無かった。** RDMA ターゲットの IO キューを複数のコアへ
 * 散らすと(rdmacores 2 以上)、受け皿の QP の作成・遷移・破棄が別々のコアから同時に走り、同じ entry と
 * メールボックスを書き合う。FW コマンドは冷たい経路なので、全装置で 1 本のロックで直列にする。 */
static smp_spinlock_t s_mlx5_cmd_lock;
/* 命令がどこまで進んだか(段階 29.6d。s_mlx5_cmd_lock の中)。持ったまま止まったコアから取り上げたとき、FW が命令を終えるまで口を使わないため */
enum { CP_NONE = 0, CP_PREP, CP_BELL, CP_SENT };   /* 書いている / FW に知らせるところ / 知らせた */
static mlx5_dev_t *s_cmd_dev;
static volatile uint32_t s_cmd_ph;
static int mlx5_cmd_exec_locked(mlx5_dev_t *dev, const uint8_t *in_buf, uint32_t in_len, void *out_buf, uint32_t out_len);

static int mlx5_cmd_async_poll(int wait);
static int mlx5_cmd_async_mine(void);

static int mlx5_cmd_exec(mlx5_dev_t *dev, const uint8_t *in_buf, uint32_t in_len, void *out_buf, uint32_t out_len) {
    if (__builtin_expect(mlx5_cmd_async_mine(), 0)) (void)mlx5_cmd_async_poll(1);
    smp_spin_lock(&s_mlx5_cmd_lock);
    int rc = mlx5_cmd_exec_locked(dev, in_buf, in_len, out_buf, out_len);
    smp_spin_unlock(&s_mlx5_cmd_lock);
    return rc;
}

/* 命令を書いて FW に渡す(返事は待たない)。0=渡した */
static int mlx5_cmd_start(mlx5_dev_t *dev, const uint8_t *in_buf, uint32_t in_len, uint32_t out_len) {
    /* **死んだと判定した HCA にはコマンドを出さない**(R5)。出すと 1 回ごとに 2 秒待ち、
     * 作り直しの前に全コアを止めるのが間に合わなくなる。 */
    if (dev->hca_dead) return -1;
    if (out_len > MLX5_CMD_MBOX_CHAIN_MAX) {
        uart_printf("mlx5: cmd_exec: out_len=%u exceeds mailbox chain support (max %u)\n",
                    out_len, MLX5_CMD_MBOX_CHAIN_MAX);
        return -1;
    }
    if (in_len > MLX5_CMD_MBOX_CHAIN_MAX) {
        uart_printf("mlx5: cmd_exec: in_len=%u exceeds mailbox chain support (max %u)\n",
                    in_len, MLX5_CMD_MBOX_CHAIN_MAX);
        return -1;
    }

    volatile mlx5_cmd_layout_t *lay = (volatile mlx5_cmd_layout_t *)(void *)S_CMDQ(dev);
    s_cmd_dev = dev;
    __atomic_store_n(&s_cmd_ph, CP_PREP, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < sizeof(*lay); i++) {
        ((volatile uint8_t *)lay)[i] = 0;
    }

    {
        volatile uint8_t *dst = (volatile uint8_t *)lay->in;
        for (uint32_t i = 0; i < 16u; i++) {
            dst[i] = (i < in_len) ? in_buf[i] : 0;
        }
    }

    if (in_len > 16u) {
        uint32_t remaining = in_len - 16u;
        uint32_t nblocks = (remaining + 511u) / 512u;
        for (uint32_t b = 0; b < nblocks; b++) {
            volatile mlx5_cmd_prot_block_t *blk = S_IN_MBOX(dev, b);
            for (unsigned i = 0; i < sizeof(*blk); i++) {
                ((volatile uint8_t *)blk)[i] = 0;
            }
            uint32_t chunk = remaining > 512u ? 512u : remaining;
            for (uint32_t i = 0; i < chunk; i++) {
                blk->data[i] = in_buf[16 + b * 512u + i];
            }
            blk->block_num = __builtin_bswap32(b);
            if (b + 1 < nblocks) {
                blk->next = __builtin_bswap64(mlx5_dma_addr(S_IN_MBOX(dev, b + 1)));
            }
            remaining -= chunk;
        }
        lay->in_ptr = __builtin_bswap64(mlx5_dma_addr(S_IN_MBOX(dev, 0)));
    }
    lay->inlen = __builtin_bswap32(in_len);

    int need_mbox = (out_len > 16u);
    uint32_t out_nblocks = 0;
    if (need_mbox) {
        uint32_t out_remaining = out_len - 16u;
        out_nblocks = (out_remaining + 511u) / 512u;
        for (uint32_t b = 0; b < out_nblocks; b++) {
            volatile mlx5_cmd_prot_block_t *blk = S_OUT_MBOX(dev, b);
            for (unsigned i = 0; i < sizeof(*blk); i++) {
                ((volatile uint8_t *)blk)[i] = 0;
            }
            blk->block_num = __builtin_bswap32(b);
            if (b + 1 < out_nblocks) {
                blk->next = __builtin_bswap64(mlx5_dma_addr(S_OUT_MBOX(dev, b + 1)));
            }
        }
        lay->out_ptr = __builtin_bswap64(mlx5_dma_addr(S_OUT_MBOX(dev, 0)));
    }
    lay->outlen = __builtin_bswap32(out_len);
    lay->type = MLX5_PCI_CMD_XPORT;
    lay->token = 0;

    {
        uint8_t x = 0;
        const volatile uint8_t *b = (const volatile uint8_t *)lay;
        for (unsigned i = 0; i < sizeof(*lay); i++) {
            if (i == offsetof(mlx5_cmd_layout_t, sig)) {
                continue;
            }
            x ^= b[i];
        }
        lay->sig = (uint8_t)~x;
    }

    // 所有権をFWへ渡す(以降driverはstatus_ownを読むだけ、書き換えない)。
    lay->status_own = MLX5_CMD_OWNER_HW;
    dma_wmb();

    __atomic_store_n(&s_cmd_ph, CP_BELL, __ATOMIC_RELEASE);
    if (dev->cmd_drop) dev->cmd_drop--;               /* 試験用(hcafault cmdto): 鳴らさずに待ち切れさせる */
    else mlx5_write32(dev, MLX5_ISEG_CMD_DBELL, 1u << 0); // entry 0
    __atomic_store_n(&s_cmd_ph, CP_SENT, __ATOMIC_RELEASE);
    return 0;
}

static int mlx5_cmd_pending(mlx5_dev_t *dev)
{
    return (((volatile mlx5_cmd_layout_t *)(void *)S_CMDQ(dev))->status_own & MLX5_CMD_OWNER_HW) != 0;
}

/* 返事が来た命令の結果を写す */
static int mlx5_cmd_finish(mlx5_dev_t *dev, uint32_t opcode, void *out_buf, uint32_t out_len) {
    volatile mlx5_cmd_layout_t *lay = (volatile mlx5_cmd_layout_t *)(void *)S_CMDQ(dev);
    const uint32_t out_nblocks = out_len > 16u ? (out_len - 16u + 511u) / 512u : 0u;
    dev->cmd_timeouts = 0;

    uint8_t delivery_status = (uint8_t)(lay->status_own >> 1);
    if (delivery_status != 0) {
        uart_printf("mlx5: cmd_exec: opcode=0x%x delivery status=0x%02x (expected 0=OK)\n",
                    opcode, delivery_status);
        return -1;
    }

    if (out_buf) {
        uint8_t *dst = (uint8_t *)out_buf;
        uint32_t copy0 = out_len < 16u ? out_len : 16u;
        const volatile uint8_t *src0 = (const volatile uint8_t *)lay->out;
        for (uint32_t i = 0; i < copy0; i++) {
            dst[i] = src0[i];
        }
        if (out_len > 16u) {
            uint32_t rest = out_len - 16u;
            for (uint32_t b = 0; b < out_nblocks; b++) {
                const volatile mlx5_cmd_prot_block_t *blk = S_OUT_MBOX(dev, b);
                uint32_t chunk = rest > 512u ? 512u : rest;
                for (uint32_t i = 0; i < chunk; i++) {
                    dst[16 + b * 512u + i] = blk->data[i];
                }
                rest -= chunk;
            }
        }
    }

    return 0;
}

static int mlx5_cmd_exec_locked(mlx5_dev_t *dev, const uint8_t *in_buf, uint32_t in_len, void *out_buf, uint32_t out_len) {
    const uint32_t opcode = ((uint32_t)in_buf[0] << 8) | in_buf[1];
    if (mlx5_cmd_start(dev, in_buf, in_len, out_len) != 0) return -1;
    const uint64_t start = timer_now();
    while (mlx5_cmd_pending(dev)) {
        if (timeout_ms(start, MLX5_CMD_TIMEOUT_MS)) {
            uart_printf("mlx5: cmd_exec: opcode=0x%x timed out waiting for completion\n", opcode);
            dev->cmd_timeouts++;
            return -1;
        }
    }
    return mlx5_cmd_finish(dev, opcode, out_buf, out_len);
}

/* ---- 返事を待たない命令(段階 29.0b。同時に 1 つ)----
 * 命令の口は 1 つなので、出してから結果を受け取るまで s_mlx5_cmd_lock を持ったままにする。**出したコアの別の処理が普通の命令を
 * 出すと自分のロックを待って止まる**ので、mlx5_cmd_exec() はその前に出してある命令の返事を待って片付ける。 */
static struct {
    mlx5_dev_t *dev;        /* NULL = 出していない */
    uint32_t    opcode;
    uint64_t    t0;
    volatile uint32_t core1;   /* 出したコア + 1(ロックを持っている間)*/
    int         done, rc;
    uint8_t     out[16];
} s_cmd_async;

static int mlx5_cmd_async_begin(mlx5_dev_t *dev, const uint8_t *in, uint32_t in_len)
{
    const uint32_t me = smp_core_index() + 1u;
    if (s_cmd_async.dev != NULL) return -1;
    if (!smp_spin_trylock(&s_mlx5_cmd_lock)) return 1;   /* ほかの命令が出ている: 後で */
    if (mlx5_cmd_start(dev, in, in_len, sizeof(s_cmd_async.out)) != 0) { smp_spin_unlock(&s_mlx5_cmd_lock); return -1; }
    s_cmd_async.opcode = ((uint32_t)in[0] << 8) | in[1];
    s_cmd_async.t0 = timer_now();
    s_cmd_async.done = 0;
    s_cmd_async.dev = dev;
    __atomic_store_n(&s_cmd_async.core1, me, __ATOMIC_RELEASE);
    return 0;
}

static int mlx5_cmd_async_mine(void) { return __atomic_load_n(&s_cmd_async.core1, __ATOMIC_ACQUIRE) == smp_core_index() + 1u; }

/* 1 = まだ、0 = 成功、-1 = 失敗。出したコア(か引き継いだコア)から呼ぶ */
static int mlx5_cmd_async_poll(int wait)
{
    mlx5_dev_t *dev = s_cmd_async.dev;
    if (dev == NULL) return -1;
    if (!s_cmd_async.done) {
        int late = 0;
        while (mlx5_cmd_pending(dev) && !(late = timeout_ms(s_cmd_async.t0, MLX5_CMD_TIMEOUT_MS))) if (!wait) return 1;
        if (late) {
            uart_printf("mlx5: cmd_async: opcode=0x%x timed out waiting for completion\n", s_cmd_async.opcode);
            dev->cmd_timeouts++;
            s_cmd_async.rc = -1;
        } else {
            s_cmd_async.rc = mlx5_cmd_finish(dev, s_cmd_async.opcode, s_cmd_async.out, sizeof(s_cmd_async.out));
            if (s_cmd_async.rc == 0 && s_cmd_async.out[0] != 0) {
                const uint8_t *o = s_cmd_async.out;
                uart_printf("mlx5: cmd_async: opcode=0x%x status=0x%02x syndrome=0x%08x\n", s_cmd_async.opcode, o[0],
                            ((uint32_t)o[4] << 24) | ((uint32_t)o[5] << 16) | ((uint32_t)o[6] << 8) | o[7]);
                s_cmd_async.rc = -1;
            }
        }
        s_cmd_async.done = 1;
        __atomic_store_n(&s_cmd_async.core1, 0u, __ATOMIC_RELEASE);
        smp_spin_unlock(&s_mlx5_cmd_lock);
        if (wait) return 1;   /* 結果は出した側が次の poll で受け取る */
    }
    s_cmd_async.dev = NULL;
    return s_cmd_async.rc;
}

/* 出したコア d が止まった: 返事を待っている命令があれば me が受け取る(ロックの持ち主も移す)。戻り値 1 = 引き継いだ、
 * 0 = 待っているものは無い(受け取っていない結果は捨てる。呼び手が初めから出し直す)*/
int mlx5_cmd_async_adopt(unsigned d, unsigned me)
{
    uint32_t own = __atomic_load_n(&s_mlx5_cmd_lock, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&s_cmd_async.core1, __ATOMIC_ACQUIRE) != d + 1u || (own & 0xFFu) != d + 1u ||
        !__atomic_compare_exchange_n(&s_mlx5_cmd_lock, &own, smp_lock_word(me), 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {   /* ほかのコアが先に取り上げた(cmd_fix)*/
        s_cmd_async.dev = NULL;
        return 0;
    }
    s_cmd_async.done = 0;   /* 結果を受け取った所で止まっていても、もう 1 度受け取ってロックを空ける(mlx5_cmd_async_poll)*/
    __atomic_store_n(&s_cmd_async.core1, me + 1u, __ATOMIC_RELEASE);
    return 1;
}

/* 止まったコアから命令の口のロックを取り上げたとき(段階 29.6d)。**FW が読み書きしている間に次の命令を書くと、両方が壊れる**ので、
 * 出してある命令が終わるのを待つ(ふつうの命令も同じだけ待つので、待ちは増えない)。結果は捨てる: 受け取るはずのコアは止まっている
 *   - 知らせる前だった: FW は見ていない。取り消す
 *   - 知らせるところだった: 届いたか分からない。20 ms 待っても終わらなければ知らせ直す(届いていれば、とうに終わっている)*/
static void cmd_fix(void)
{
    mlx5_dev_t *const dev = s_cmd_dev;
    const uint32_t ph = s_cmd_ph;
    if (dev != NULL && ph != CP_NONE) {
        volatile mlx5_cmd_layout_t *const lay = (volatile mlx5_cmd_layout_t *)(void *)S_CMDQ(dev);
        if (ph == CP_PREP) lay->status_own = 0;
        const uint64_t t0 = timer_now();
        int again = ph == CP_BELL;
        while (mlx5_cmd_pending(dev) && !dev->hca_dead && !timeout_ms(t0, MLX5_CMD_TIMEOUT_MS)) {
            if (again && timeout_ms(t0, 20u)) { again = 0; mlx5_write32(dev, MLX5_ISEG_CMD_DBELL, 1u << 0); }
            __builtin_ia32_pause();
        }
        if (mlx5_cmd_pending(dev)) dev->cmd_timeouts++;
        __atomic_store_n(&s_cmd_ph, CP_NONE, __ATOMIC_RELEASE);
    }
    if (__atomic_load_n(&s_cmd_async.core1, __ATOMIC_ACQUIRE) != 0u) {   /* 返事を待たない命令の途中だった。出した仕事を継ぐコアが出し直す */
        __atomic_store_n(&s_cmd_async.core1, 0u, __ATOMIC_RELEASE);
        s_cmd_async.rc = -1;
        s_cmd_async.done = 1;
    }
}
void mlx5_locks(void) { smp_lock_reg(&s_mlx5_cmd_lock, "mlx5cmd", cmd_fix); }

#define MLX5_CMD_OP_ENABLE_HCA   0x104u
#define MLX5_CMD_OP_QUERY_PAGES  0x107u
#define MLX5_CMD_OP_MANAGE_PAGES 0x108u
#define MLX5_MANAGE_PAGES_OP_MOD_GIVE      0x1u

/*=================================================================
 * ENABLE_HCA コマンドを発行する。
 *
 * 引数:
 *   dev - 対象 HCA
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_enable_hca(mlx5_dev_t *dev) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_ENABLE_HCA >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ENABLE_HCA & 0xffu);

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: ENABLE_HCA: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }
    return 0;
}

/*=================================================================
 * QUERY_PAGES で、FW が要求するページ数(boot/init)を問い合わせる。
 *
 * 引数:
 *   dev              - 対象 HCA
 *   op_mod           - boot か init か
 *   out_function_id  - 対象 function id の格納先
 *   out_num_pages    - 要求ページ数の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_query_pages(mlx5_dev_t *dev, uint32_t op_mod, uint16_t *out_function_id, int32_t *out_num_pages) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_QUERY_PAGES >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_QUERY_PAGES & 0xffu);
    in[6] = (uint8_t)(op_mod >> 8);
    in[7] = (uint8_t)(op_mod & 0xffu);

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: QUERY_PAGES(op_mod=%u): command status=0x%02x syndrome=0x%08x\n",
                    op_mod, status, syndrome);
        return -1;
    }

    if (out_function_id) {
        *out_function_id = (uint16_t)(((uint16_t)out[10] << 8) | out[11]);
    }
    if (out_num_pages) {
        *out_num_pages = (int32_t)(((uint32_t)out[12] << 24) | ((uint32_t)out[13] << 16) |
                                    ((uint32_t)out[14] << 8) | out[15]);
    }
    return 0;
}

#define MLX5_MANAGE_PAGES_MAX_PER_CALL 64u
_Static_assert(16u + MLX5_MANAGE_PAGES_MAX_PER_CALL * 8u <= MLX5_CMD_MAILBOX_MAX,
               "MLX5_MANAGE_PAGES_MAX_PER_CALL must fit in a single mailbox block");

/*=================================================================
 * MANAGE_PAGES(GIVE)を 1 チャンク分(単一メールボックスに収まる最大
 * ページ数まで)発行する。
 *
 * 引数:
 *   dev            - 対象 HCA
 *   function_id    - 対象 function
 *   n              - このチャンクで渡すページ数
 *   page_base_idx  - 渡すページの開始番号
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_manage_pages_give()
 * ===============================================================*/
static int mlx5_manage_pages_give_chunk(mlx5_dev_t *dev, uint16_t function_id, uint32_t n, uint32_t page_base_idx) {
    uint8_t in[16 + MLX5_MANAGE_PAGES_MAX_PER_CALL * 8];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_MANAGE_PAGES >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_MANAGE_PAGES & 0xffu);
    in[6] = 0x00; // op_mod上位バイト
    in[7] = (uint8_t)MLX5_MANAGE_PAGES_OP_MOD_GIVE;
    in[10] = (uint8_t)(function_id >> 8); // embedded_cpu_function=0, function_id
    in[11] = (uint8_t)(function_id & 0xffu);
    in[12] = (uint8_t)(n >> 24);
    in[13] = (uint8_t)(n >> 16);
    in[14] = (uint8_t)(n >> 8);
    in[15] = (uint8_t)n;

    for (uint32_t i = 0; i < n; i++) {
        uint64_t addr = mlx5_dma_addr(mlx5_fw_page(dev, page_base_idx + i));
        unsigned off = 16u + i * 8u;
        for (unsigned b = 0; b < 8; b++) {
            in[off + b] = (uint8_t)(addr >> (56 - 8 * b));
        }
    }

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, 16u + n * 8u, out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: MANAGE_PAGES(GIVE, n=%u): command status=0x%02x syndrome=0x%08x\n",
                    n, status, syndrome);
        return -1;
    }
    return 0;
}

/*=================================================================
 * npages 全体をチャンクに分けて MANAGE_PAGES(GIVE)を繰り返し発行する
 * (init ページは数千ページになるため 1 回では送れない)。
 *
 * 引数:
 *   dev         - 対象 HCA
 *   function_id - 対象 function
 *   npages      - 渡すページ総数
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_manage_pages_give(mlx5_dev_t *dev, uint16_t function_id, int32_t npages) {
    if (npages <= 0) {
        return 0; // 要求無し、何もしなくてよい(pagealloc.cのmlx5_satisfy_startup_pages()と同じ)。
    }
    uint32_t remaining = (uint32_t)npages;
    if (remaining > MLX5_MAX_FW_PAGES - dev->fw_pages_used) {
        uart_printf("mlx5: MANAGE_PAGES: requested %u pages exceeds remaining pool (%u/%u used)\n",
                    remaining, dev->fw_pages_used, (unsigned)MLX5_MAX_FW_PAGES);
        return -1;
    }

    while (remaining > 0) {
        uint32_t n = remaining > MLX5_MANAGE_PAGES_MAX_PER_CALL ? MLX5_MANAGE_PAGES_MAX_PER_CALL : remaining;
        int rc = mlx5_manage_pages_give_chunk(dev, function_id, n, dev->fw_pages_used);
        if (rc != 0) {
            return rc;
        }
        dev->fw_pages_used += n;
        remaining -= n;
    }
    return 0;
}

#define MLX5_CMD_OP_TEARDOWN_HCA 0x103u
#define MLX5_TEARDOWN_PROFILE_GRACEFUL     0x0u
#define MLX5_TEARDOWN_PROFILE_FORCE        0x1u

/*=================================================================
 * 終了処理用のコマンド発行。**コマンドの排他を 1 秒だけ待ち、取れなければ
 * 排他なしで出す。** 終了のときはワーカを止めてから呼ぶので普通は空いているが、
 * 止まりきらなかったワーカが排他を握ったまま固まっていると、mlx5_cmd_exec() では
 * 終了処理まで永久に止まる。
 *
 * 引数 / 戻り値: mlx5_cmd_exec() と同じ
 * コール元:
 *   mlx5_teardown_hca()
 * ===============================================================*/
static int mlx5_cmd_exec_shutdown(mlx5_dev_t *dev, const uint8_t *in, uint32_t in_len, void *out, uint32_t out_len)
{
    const uint64_t st = timer_now();
    int locked = 0;
    while (!timeout_ms(st, 1000u)) {
        if (smp_spin_trylock(&s_mlx5_cmd_lock)) { locked = 1; break; }
        __builtin_ia32_pause();
    }
    if (!locked) uart_printf("mlx5: 終了処理: コマンドの排他が 1 秒空かないので、排他なしで出す\n");
    int rc = mlx5_cmd_exec_locked(dev, in, in_len, out, out_len);
    if (locked) smp_spin_unlock(&s_mlx5_cmd_lock);
    return rc;
}

/* 出力の先頭 8 バイト(status / syndrome)を見る。0=成功。 */
static int mlx5_shutdown_status(const char *label, const char *what, int rc, const uint8_t *out)
{
    if (rc != 0) {
        uart_printf("mlx5: %s: %s: コマンドが返らない\n", label, what);
        return -1;
    }
    if (out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: %s: %s: status=0x%02x syndrome=0x%08x\n", label, what, out[0], syndrome);
        return -1;
    }
    return 0;
}

/*=================================================================
 * TEARDOWN_HCA(Linux の mlx5_cmd_teardown_hca() / mlx5_cmd_force_teardown_hca())。
 * profile=GRACEFUL で断られたら FORCE を出す。FORCE は出力の state(bit 0x7f =
 * out[15] の bit0)が 1 なら失敗。
 *
 * 引数:
 *   dev   - 対象 HCA
 *   label - ログ用の名前
 * 戻り値:
 *   0=止まった、-1=どちらも断られた
 * コール元:
 *   mlx5_hca_shutdown()
 * ===============================================================*/
static int mlx5_teardown_hca(mlx5_dev_t *dev, const char *label)
{
    for (unsigned prof = MLX5_TEARDOWN_PROFILE_GRACEFUL; prof <= MLX5_TEARDOWN_PROFILE_FORCE; prof++) {
        uint8_t in[16] = {0}, out[16] = {0};
        in[0] = (uint8_t)(MLX5_CMD_OP_TEARDOWN_HCA >> 8);
        in[1] = (uint8_t)(MLX5_CMD_OP_TEARDOWN_HCA & 0xffu);
        in[10] = (uint8_t)(prof >> 8);
        in[11] = (uint8_t)prof;
        const char *what = (prof == MLX5_TEARDOWN_PROFILE_GRACEFUL) ? "TEARDOWN_HCA(graceful)" : "TEARDOWN_HCA(force)";
        int rc = mlx5_cmd_exec_shutdown(dev, in, sizeof(in), out, sizeof(out));
        if (mlx5_shutdown_status(label, what, rc, out) != 0) continue;
        if (prof == MLX5_TEARDOWN_PROFILE_FORCE && (out[15] & 0x1u)) {
            uart_printf("mlx5: %s: TEARDOWN_HCA(force): state=FAIL\n", label);
            continue;
        }
        uart_printf("mlx5: %s: %s ok\n", label, what);
        return 0;
    }
    return -1;
}

/*=================================================================
 * 終了時に FW を止める(TEARDOWN_HCA)。**呼ぶ前にワーカを止めておくこと**
 * (止めずに呼ぶと、ワーカが壊れた QP / CQ を叩き続ける)。失敗しても先へ進む
 * (この後の bus master の解除と FLR が残りを片付ける)。
 *
 * **TEARDOWN_HCA の後は FW にコマンドを出さない。** QP / CQ / EQ などを壊さずに
 * TEARDOWN_HCA すると、その後の MANAGE_PAGES(TAKE)は 15 秒待っても、DISABLE_HCA は
 * 2 秒待っても返らなかった(Precision の FW 14.29)。Linux も TEARDOWN の後に
 * ページの回収と DISABLE_HCA を出すのは資源を全部壊した後の通常の unload だけで、
 * 資源を残したまま止める fast / force teardown の後はエラー状態へ移り、FW には何も
 * 聞かずにページを取り戻す(main.c の mlx5_try_fast_unload()、pagealloc.c の
 * reclaim_pages_cmd())。FW がプロセスのメモリへ書かないことは、呼び出し側が
 * bus master を落として保証する。
 *
 * 引数:
 *   dev   - 対象 HCA
 *   label - ログ用の名前
 * 戻り値:
 *   0=全部成功、-1=どれかが失敗
 * コール元:
 *   app_shutdown()(main.c)
 * ===============================================================*/
int mlx5_hca_shutdown(mlx5_dev_t *dev, const char *label)
{
    if (!dev->hca_enabled) return 0;
    if (mlx5_read32(dev, MLX5_ISEG_FW_REV) == 0xffffffffu) {
        uart_printf("mlx5: %s: BAR0 が全 1(装置が見えない)。FW を止める手順は飛ばす\n", label);
        return -1;
    }
    const uint64_t st = timer_now();
    int ng = 0;
    ng |= mlx5_teardown_hca(dev, label);
    dev->hca_enabled = 0;   /* 成否によらず、この後は FW にコマンドを出さない */
    uart_printf("mlx5: %s: FW を止めた (%u ms)%s\n", label,
                (unsigned)((timer_now() - st) / 1000000u), ng ? " -- 一部失敗" : "");
    return ng ? -1 : 0;
}

#define MLX5_CMD_OP_QUERY_ISSI 0x10au
#define MLX5_CMD_OP_SET_ISSI   0x10bu

/*=================================================================
 * QUERY_ISSI で現在の ISSI と対応 ISSI のビットマップを読む。
 *
 * 引数:
 *   dev                     - 対象 HCA
 *   out_current_issi        - 現在値の格納先
 *   out_supported_issi_dw0  - 対応ビットマップの格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_query_issi(mlx5_dev_t *dev, uint16_t *out_current_issi, uint32_t *out_supported_issi_dw0) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_QUERY_ISSI >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_QUERY_ISSI & 0xffu);

    uint8_t out[112];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: QUERY_ISSI: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }

    uint16_t current_issi = (uint16_t)(((uint16_t)out[10] << 8) | out[11]);
    uint32_t supported_issi_dw0 = ((uint32_t)out[108] << 24) | ((uint32_t)out[109] << 16) |
                                   ((uint32_t)out[110] << 8) | out[111];

    if (out_current_issi) {
        *out_current_issi = current_issi;
    }
    if (out_supported_issi_dw0) {
        *out_supported_issi_dw0 = supported_issi_dw0;
    }
    return 0;
}

/*=================================================================
 * SET_ISSI で使用する ISSI を設定する。
 *
 * 引数:
 *   dev  - 対象 HCA
 *   issi - 設定する ISSI(通常 1)
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_set_issi(mlx5_dev_t *dev, uint16_t issi) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_SET_ISSI >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_SET_ISSI & 0xffu);
    in[10] = (uint8_t)(issi >> 8);
    in[11] = (uint8_t)(issi & 0xffu);

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: SET_ISSI(%u): command status=0x%02x syndrome=0x%08x\n",
                    issi, status, syndrome);
        return -1;
    }
    return 0;
}

#define MLX5_CMD_OP_QUERY_HCA_CAP 0x100u
#define MLX5_CMD_OP_INIT_HCA      0x102u
#define MLX5_CMD_OP_SET_HCA_CAP   0x109u

#define MLX5_CAP_TYPE_GENERAL 0u
#define MLX5_CAP_TYPE_ETHERNET_OFFLOADS 1u
#define MLX5_CAP_TYPE_ATOMIC 3u
#define MLX5_CAP_TYPE_ROCE 4u
#define MLX5_HCA_CAP_OPMOD_CUR 1u

_Static_assert(16u + MLX5_HCA_CAP_BYTES <= MLX5_CMD_MAILBOX_MAX,
               "general HCA caps must fit in a single mailbox block");

/*=================================================================
 * QUERY_HCA_CAP(general, current)で 256 バイトの general capability を読む。
 *
 * 引数:
 *   dev     - 対象 HCA
 *   cap_out - 256 バイトの格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_query_hca_cap_general(mlx5_dev_t *dev, uint8_t *cap_out) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_QUERY_HCA_CAP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_QUERY_HCA_CAP & 0xffu);
    uint16_t op_mod = (uint16_t)((MLX5_CAP_TYPE_GENERAL << 1) | MLX5_HCA_CAP_OPMOD_CUR);
    in[6] = (uint8_t)(op_mod >> 8);
    in[7] = (uint8_t)(op_mod & 0xffu);

    uint8_t out[16 + MLX5_HCA_CAP_BYTES];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: QUERY_HCA_CAP(general): command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }

    for (uint32_t i = 0; i < MLX5_HCA_CAP_BYTES; i++) {
        cap_out[i] = out[16 + i];
    }
    return 0;
}

/*=================================================================
 * QUERY_HCA_CAP(ETHERNET_OFFLOADS)を読み、LSO の最大バイト数を取り出す。
 *
 * 引数:
 *   dev               - 対象 HCA
 *   out_max_lso_bytes - LSO 上限の格納先(非対応なら 0)
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_query_hca_cap_eth_offloads(mlx5_dev_t *dev, uint32_t *out_max_lso_bytes) {
    *out_max_lso_bytes = 0u;

    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_QUERY_HCA_CAP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_QUERY_HCA_CAP & 0xffu);
    uint16_t op_mod = (uint16_t)((MLX5_CAP_TYPE_ETHERNET_OFFLOADS << 1) | MLX5_HCA_CAP_OPMOD_CUR);
    in[6] = (uint8_t)(op_mod >> 8);
    in[7] = (uint8_t)(op_mod & 0xffu);

    uint8_t out[16 + MLX5_HCA_CAP_BYTES];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: QUERY_HCA_CAP(eth_offloads): command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }

    uint8_t max_lso_cap = out[16 + 1] & 0x1Fu;
    uint32_t max_lso_bytes = max_lso_cap ? (1u << max_lso_cap) : 0u;
    if (max_lso_bytes > MLX5_LSO_MAX_BYTES_CAP) {
        max_lso_bytes = MLX5_LSO_MAX_BYTES_CAP;
    }
    *out_max_lso_bytes = max_lso_bytes;
    return 0;
}

/*=================================================================
 * QUERY_HCA_CAP(ATOMIC、current)を読む。struct mlx5_ifc_atomic_caps_bits
 * のうち、短い RDMA 転送(rdma_short.c)が見る 4 項目だけを取り出す。
 *
 *   byte  8 bit7-6 atomic_req_8B_endianness_mode(0=BE / 1=ホスト順)
 *   byte  8 bit1   supported_atomic_req_8B_endianness_mode_1
 *   byte 18-19     atomic_operations(bit0 CS / bit1 FA / bit2 拡張CS / bit3 拡張FA)
 *   byte 22-23     atomic_size_qp(bit n = 2^n バイトの atomic に対応)
 *
 * 引数:
 *   dev - 対象 HCA
 *   out - 格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_short_shell()
 * ===============================================================*/
int mlx5_query_atomic_caps(mlx5_dev_t *dev, mlx5_atomic_caps_t *out) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_QUERY_HCA_CAP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_QUERY_HCA_CAP & 0xffu);
    uint16_t op_mod = (uint16_t)((MLX5_CAP_TYPE_ATOMIC << 1) | MLX5_HCA_CAP_OPMOD_CUR);
    in[6] = (uint8_t)(op_mod >> 8);
    in[7] = (uint8_t)(op_mod & 0xffu);

    uint8_t out_buf[16 + MLX5_HCA_CAP_BYTES];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out_buf, sizeof(out_buf));
    if (rc != 0) {
        return rc;
    }
    if (out_buf[0] != 0) {
        uint32_t syndrome = ((uint32_t)out_buf[4] << 24) | ((uint32_t)out_buf[5] << 16) |
                             ((uint32_t)out_buf[6] << 8) | out_buf[7];
        uart_printf("mlx5: QUERY_HCA_CAP(atomic): command status=0x%02x syndrome=0x%08x\n",
                    out_buf[0], syndrome);
        return -1;
    }
    const uint8_t *c = &out_buf[16];
    out->req_endianness_mode = (uint8_t)(c[8] >> 6);
    out->supported_endianness_mode_1 = (uint8_t)((c[8] >> 1) & 0x01u);
    out->operations = (uint16_t)(((uint16_t)c[18] << 8) | c[19]);
    out->size_qp = (uint16_t)(((uint16_t)c[22] << 8) | c[23]);
    return 0;
}

/*=================================================================
 * SET_HCA_CAP(general)で capability を設定する。QUERY_HCA_CAP で読んだ
 * 現在値をそのまま送り返す最小実装。
 *
 * 引数:
 *   dev    - 対象 HCA
 *   cap_in - 送り返す 256 バイト
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_set_hca_cap_general(mlx5_dev_t *dev, const uint8_t *cap_in) {
    uint8_t in[16 + MLX5_HCA_CAP_BYTES];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_SET_HCA_CAP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_SET_HCA_CAP & 0xffu);
    uint16_t op_mod = (uint16_t)(MLX5_CAP_TYPE_GENERAL << 1); // GENERAL_DEVICE
    in[6] = (uint8_t)(op_mod >> 8);
    in[7] = (uint8_t)(op_mod & 0xffu);
    for (uint32_t i = 0; i < MLX5_HCA_CAP_BYTES; i++) {
        in[16 + i] = cap_in[i];
    }

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: SET_HCA_CAP(general): command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }
    return 0;
}

/*=================================================================
 * INIT_HCA コマンドを発行し HCA を稼働状態にする。
 *
 * 引数:
 *   dev - 対象 HCA
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_init_hca(mlx5_dev_t *dev) {
    uint8_t in[32] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_INIT_HCA >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_INIT_HCA & 0xffu);

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: INIT_HCA: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }
    return 0;
}

#define MLX5_CMD_OP_ALLOC_UAR 0x802u
#define MLX5_CMD_OP_CREATE_EQ 0x301u

/*=================================================================
 * ALLOC_UAR で UAR(ドアベル書き込み用の BAR 領域)を確保する。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   out_uarn - UAR 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup(), mlx5_qp_create_rc(), mlx5_qp_create_ud_common()
 * ===============================================================*/
static int mlx5_alloc_uar(mlx5_dev_t *dev, uint32_t *out_uarn) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_ALLOC_UAR >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ALLOC_UAR & 0xffu);

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: ALLOC_UAR: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }

    if (out_uarn) {
        *out_uarn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

#define MLX5_EQE_SIZE 64u
#define MLX5_EQ_NUM_ENTRIES (MLX5_EQ_BUF_SIZE / MLX5_EQE_SIZE)
#define MLX5_EQE_OWNER_INIT_VAL 1u // eq.cのinit_eq_buf()と同じ初期値
_Static_assert(MLX5_EQ_NUM_ENTRIES == 64u, "MLX5_EQ_BUF_SIZE/MLX5_EQE_SIZE assumption changed");

/*=================================================================
 * CREATE_EQ で Event Queue を作る。割り込みは使わない(arm しない)。CQ は arm しないので
 * 完了のイベントは来ず、来るのは event_bitmask(dev->eq_mask)で購読した非同期イベント
 * だけ。中身は core0 が mlx5_eq_poll() で読む。
 *
 * 引数:
 *   dev     - 対象 HCA
 *   uarn    - 使用する UAR 番号
 *   out_eqn - EQ 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_create_eq(mlx5_dev_t *dev, uint32_t uarn, uint32_t *out_eqn) {
    volatile uint8_t *eq_buf = (volatile uint8_t *)(uintptr_t)(uint64_t)dev->eq_buf_cpu;
    for (unsigned i = 0; i < MLX5_EQ_NUM_ENTRIES; i++) {
        eq_buf[i * MLX5_EQE_SIZE + (MLX5_EQE_SIZE - 1)] = (uint8_t)MLX5_EQE_OWNER_INIT_VAL;
    }

    uint8_t in[272 + 8];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_EQ >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_EQ & 0xffu);

    in[16 + 12] = 6u; // log_eq_size=6 (64エントリ)、上位3bit(reserved)は0のまま
    in[16 + 13] = (uint8_t)(uarn >> 16);
    in[16 + 14] = (uint8_t)(uarn >> 8);
    in[16 + 15] = (uint8_t)uarn;
    in[16 + 22] = 0x00; // intr上位4bit=0
    in[16 + 23] = 0x00; // intr下位8bit=0
    in[16 + 24] = 0u;   // log_page_size=0 (4KB)
    /* event_bitmask[0](bit 0x2c0 = byte 88 からの 64bit BE。Linux の create_map_eq() も mask[0] を
     * cpu_to_be64 で置く)。 */
    for (unsigned b = 0; b < 8; b++) {
        in[88 + b] = (uint8_t)(dev->eq_mask >> (56 - 8 * b));
    }
    dev->eq_cc = 0;

    uint64_t eq_pa = mlx5_dma_addr((volatile void *)(uintptr_t)(uint64_t)dev->eq_buf_cpu);
    unsigned pas_off = 272;
    for (unsigned b = 0; b < 8; b++) {
        in[pas_off + b] = (uint8_t)(eq_pa >> (56 - 8 * b));
    }

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_EQ: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }

    if (out_eqn) {
        *out_eqn = out[11];
    }
    return 0;
}

/* ---- EQ を読む(PLAN_recovery.md の R2) ---- */

/* CI を書くドアベル(Linux の MLX5_EQ_DOORBELL_OFFSET 0x40)。+8 は arm しない更新(eq_update_ci() の
 * `doorbell + (arm ? 0 : 2)`、32bit 単位で 2 つ先)。値は (cons_index & 0xffffff) | (eqn << 24) の BE。 */
#define MLX5_EQ_DOORBELL_NOARM 0x48u
/* 1 回の呼び出しで読む上限と、途中で CI を書き戻す間隔(64 エントリの EQ を溢れさせないため)。 */
#define MLX5_EQ_POLL_BUDGET    64u
#define MLX5_EQ_CI_UPDATE_EACH 16u
#define MLX5_EQ_LOG_DEPTH      16u

typedef struct {
    uint64_t at_ns;
    uint8_t  type;
    uint8_t  sub_type;
    uint8_t  aux;      /* CQ_ERROR の syndrome / QP 系の type / PORT_CHANGE のポート番号 */
    uint32_t num;      /* CQN / QPN・SQN・RQN / ページ数(符号付き)*/
} mlx5_eq_log_t;

typedef struct {
    uint32_t total;
    uint32_t by_type[64];
    uint32_t unknown;          /* 64 以上の種別 */
    uint32_t page_give_ok;     /* ページ要求に GIVE で答えた回数 */
    uint32_t page_give_pages;
    uint32_t page_give_fail;
    uint32_t page_reclaim_req; /* 回収の要求(負のページ数)。答えずにページは FW に預けたまま */
    uint32_t page_cant_give;   /* CANT_GIVE で「渡せない」と伝えた回数 */
    uint32_t page_superseded;  /* 同じ読み取りの中で後の要求に置き換わり、答えなかった要求 */
    uint32_t page_pend_events; /* この読み取りで来た要求の数(mlx5_eq_poll() の中だけで使う)*/
    int32_t  page_pend_n;
    uint16_t page_pend_func;
    volatile uint32_t link_gen;   /* PORT_CHANGE の DOWN / ACTIVE を受けるたびに +1 */
    volatile int      link_up;    /* 1=ACTIVE / 0=DOWN / -1=まだ来ていない */
    uint32_t log_head;
    mlx5_eq_log_t log[MLX5_EQ_LOG_DEPTH];
} mlx5_eq_stat_t;

/* 購読するイベントを絞る(main.c が環境変数 VFIO_NVME_EQMASK から入れる)。既定は全部。 */
uint64_t g_mlx5_eq_mask_and = ~0ull;
/* 0 にするとページ要求に答えない(試験用。FW が要求を出し直し続けるので、EQ が一周する場面を作れる)。 */
int g_mlx5_eq_answer_pages = 1;

static mlx5_eq_stat_t s_eq_stat[2] = { { .link_up = -1 }, { .link_up = -1 } };

static const char *mlx5_evt_name(uint8_t t)
{
    switch (t) {
    case MLX5_EVT_PATH_MIG:        return "PATH_MIG";
    case MLX5_EVT_COMM_EST:        return "COMM_EST";
    case MLX5_EVT_SQ_DRAINED:      return "SQ_DRAINED";
    case MLX5_EVT_CQ_ERROR:        return "CQ_ERROR";
    case MLX5_EVT_WQ_CATAS_ERROR:  return "WQ_CATAS_ERROR";
    case MLX5_EVT_PATH_MIG_FAILED: return "PATH_MIG_FAILED";
    case MLX5_EVT_INTERNAL_ERROR:  return "INTERNAL_ERROR";
    case MLX5_EVT_PORT_CHANGE:     return "PORT_CHANGE";
    case MLX5_EVT_PAGE_REQUEST:    return "PAGE_REQUEST";
    case MLX5_EVT_WQ_INVAL_REQ:    return "WQ_INVAL_REQ_ERROR";
    case MLX5_EVT_WQ_ACCESS_ERROR: return "WQ_ACCESS_ERROR";
    case MLX5_EVT_SRQ_CATAS_ERROR: return "SRQ_CATAS_ERROR";
    case MLX5_EVT_SRQ_LAST_WQE:    return "SRQ_LAST_WQE";
    case MLX5_EVT_SRQ_RQ_LIMIT:    return "SRQ_RQ_LIMIT";
    case MLX5_EVT_PORT_MODULE:     return "PORT_MODULE";
    case MLX5_EVT_TEMP_WARN:       return "TEMP_WARN";
    case MLX5_EVT_GENERAL:         return "GENERAL";
    default:                       return "?";
    }
}

static uint32_t eqe_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/*=================================================================
 * EQE を 1 個処理する。並びは Linux の struct mlx5_eqe(type = byte 1、sub_type = byte 3、
 * data = byte 32 から 28 バイト、owner = byte 63)と、data の各形:
 *   mlx5_eqe_cq_err      cqn = data+0(BE32)、syndrome = data+11
 *   mlx5_eqe_qp_srq      type = data+20、qp_srq_n = data+24(下位 24bit)
 *   mlx5_eqe_port_state  port = data+8 の上位 4bit
 *   mlx5_eqe_page_req    func_id = data+2(BE16)、num_pages = data+4(BE32、符号付き)
 *   mlx5_eqe_port_module module = data+1、module_status = data+3、error_type = data+6
 *   mlx5_eqe_temp_warning sensor_warning_msb / lsb = data+0 / data+8(BE64)
 * **R2 では記録と表示だけ**(キューの立て直しは R3、リンクの追従は R4、HCA の作り直しは R5)。
 * ページ要求だけはここで答える。
 * ===============================================================*/
static void mlx5_eq_print_owner(const mlx5_dev_t *dev, unsigned kind, uint32_t num);
static void mlx5_eq_handle(mlx5_dev_t *dev, const uint8_t *e)
{
    mlx5_eq_stat_t *st = &s_eq_stat[dev->pf_index & 1u];
    const char *pf = dev->pf_index ? "PF1" : "PF0";
    const uint8_t type = e[1], sub = e[3];
    const uint8_t *d = e + 32;
    mlx5_eq_log_t lg = { .at_ns = timer_now(), .type = type, .sub_type = sub };
    st->total++;
    if (type < 64u) st->by_type[type]++; else st->unknown++;

    switch (type) {
    case MLX5_EVT_PORT_CHANGE: {
        lg.aux = (uint8_t)(d[8] >> 4);
        const char *what = sub == 1u ? "DOWN" : sub == 4u ? "ACTIVE" : "その他";
        if (sub == 1u || sub == 4u) {
            st->link_up = (sub == 4u);
            st->link_gen++;
        }
        uart_printf("[eq] %s: ポート %u の状態が変わった: %s (sub_type=%u)\n", pf, lg.aux, what, sub);
        break;
    }
    case MLX5_EVT_PAGE_REQUEST:
        /* ここでは答えない。mlx5_eq_poll() が 1 回の読み取りの最後の要求にだけ答える。 */
        st->page_pend_func = (uint16_t)(((uint16_t)d[2] << 8) | d[3]);
        st->page_pend_n = (int32_t)eqe_be32(d + 4);
        st->page_pend_events++;
        lg.num = (uint32_t)st->page_pend_n;
        break;
    case MLX5_EVT_CQ_ERROR:
        lg.num = eqe_be32(d) & 0xffffffu;
        lg.aux = d[11];
        uart_printf("[eq] %s: !! CQ_ERROR cqn=%u syndrome=0x%02x\n", pf, lg.num, lg.aux);
        mlx5_eq_print_owner(dev, 3u, lg.num);
        break;
    case MLX5_EVT_WQ_CATAS_ERROR:
    case MLX5_EVT_WQ_INVAL_REQ:
    case MLX5_EVT_WQ_ACCESS_ERROR:
    case MLX5_EVT_PATH_MIG_FAILED:
    case MLX5_EVT_SRQ_CATAS_ERROR:
        lg.aux = d[20];
        lg.num = eqe_be32(d + 24) & 0xffffffu;
        uart_printf("[eq] %s: !! %s %s=%u\n", pf, mlx5_evt_name(type),
                    lg.aux == 0u ? "qpn" : lg.aux == 1u ? "rqn" : lg.aux == 2u ? "sqn" : "num", lg.num);
        mlx5_eq_print_owner(dev, lg.aux, lg.num);
        break;
    case MLX5_EVT_PORT_MODULE:
        /* module_status: 1=挿さって使える / 2=抜けた / 3=エラー(error_type はこのときだけ意味がある)。 */
        lg.aux = d[1];
        lg.num = d[3];
        if (d[3] == 3u)
            uart_printf("[eq] %s: !! PORT_MODULE module=%u エラー error_type=%u\n", pf, d[1], d[6]);
        else
            uart_printf("[eq] %s: PORT_MODULE module=%u %s\n", pf, d[1],
                        d[3] == 1u ? "挿さっている" : d[3] == 2u ? "抜けた" : "状態不明");
        break;
    case MLX5_EVT_TEMP_WARN:
        uart_printf("[eq] %s: !! TEMP_WARN sensor=0x%08x%08x%08x%08x\n", pf,
                    eqe_be32(d), eqe_be32(d + 4), eqe_be32(d + 8), eqe_be32(d + 12));
        break;
    case MLX5_EVT_COMM_EST:
    case MLX5_EVT_SQ_DRAINED:
    case MLX5_EVT_SRQ_LAST_WQE:
    case MLX5_EVT_SRQ_RQ_LIMIT:
        /* 正常な動作でも出る(COMM_EST は RTR の間に最初のパケットが届いたとき)。数えるだけ。 */
        lg.aux = d[20];
        lg.num = eqe_be32(d + 24) & 0xffffffu;
        break;
    default:
        uart_printf("[eq] %s: %s (type=0x%02x sub_type=%u)\n", pf, mlx5_evt_name(type), type, sub);
        break;
    }
    st->log[st->log_head++ % MLX5_EQ_LOG_DEPTH] = lg;
}

/* MANAGE_PAGES の op_mod=CANT_GIVE(0)で「渡せない」と伝える(Linux の page_notify_fail())。
 * 伝えないと FW は要求を出し直し続ける。 */
static void mlx5_manage_pages_cant_give(mlx5_dev_t *dev, uint16_t func)
{
    uint8_t in[16] = {0}, out[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_MANAGE_PAGES >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_MANAGE_PAGES & 0xffu);
    in[10] = (uint8_t)(func >> 8);
    in[11] = (uint8_t)func;
    if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0 || out[0] != 0)
        uart_printf("mlx5: MANAGE_PAGES(CANT_GIVE) が通らない (status=0x%02x)\n", out[0]);
}

/*=================================================================
 * 1 回の読み取りで来たページ要求のうち、**最後の 1 つにだけ答える。**
 * FW は答えが来るまで要求を出し直す(Precision の FW 14.29 では、bring-up の間に溜まった
 * 要求が 3,291 から 64 ずつ減りながら 20 個並んだ)。溜まった全部に答えると与えすぎ、
 * 直後に返却を求められる(最初の版で 5,638 ページ与えて 2,283 ページの返却を求められた)。
 * 最後の要求が FW の今の不足分なので、それだけに答える。
 *
 * 正 = GIVE(足りなければ CANT_GIVE)、負 = 返却の申し出(TAKE は実装していないので、
 * 記録だけして FW に預けたままにする。プール(MLX5_MAX_FW_PAGES)から出したページを
 * 戻す仕組みが無いため)。
 * ===============================================================*/
static void mlx5_eq_answer_pages(mlx5_dev_t *dev, mlx5_eq_stat_t *st)
{
    const char *pf = dev->pf_index ? "PF1" : "PF0";
    const int32_t n = st->page_pend_n;
    const uint16_t func = st->page_pend_func;
    st->page_superseded += st->page_pend_events - 1u;
    st->page_pend_events = 0;
    if (n > 0) {
        if ((uint32_t)n <= MLX5_MAX_FW_PAGES - dev->fw_pages_used && mlx5_manage_pages_give(dev, func, n) == 0) {
            st->page_give_ok++;
            st->page_give_pages += (uint32_t)n;
            uart_printf("[eq] %s: FW のページ要求に答えた (func=%u、%d ページ、合計 %u)\n",
                        pf, func, (int)n, dev->fw_pages_used);
        } else {
            st->page_give_fail++;
            st->page_cant_give++;
            mlx5_manage_pages_cant_give(dev, func);
            uart_printf("[eq] %s: !! FW のページ要求 %d ページに答えられない (残り %u)。CANT_GIVE を返した\n",
                        pf, (int)n, (unsigned)(MLX5_MAX_FW_PAGES - dev->fw_pages_used));
        }
    } else if (n < 0) {
        st->page_reclaim_req++;
        uart_printf("[eq] %s: FW がページの返却を申し出た (%d ページ)。預けたままにする\n", pf, (int)n);
    }
}

/*=================================================================
 * EQ のエラーイベントの番号から持ち主を引いて表示する。kind: 0=QP / 1=RQ / 2=SQ(mlx5_eqe_qp_srq の type)、
 * 3=CQ。Ethernet の SQ / RQ と、RC QP の枠(dev->rcqp[k].qpn)だけを知っている。
 * ===============================================================*/
static void mlx5_eq_print_owner(const mlx5_dev_t *dev, unsigned kind, uint32_t num)
{
    if (kind == 2u) {
        for (unsigned q = 0; q < mlx5_txqs(); q++)
            if (dev->txq[q].sqn == num) { uart_printf("      持ち主: Ethernet の SQ%u(core%u の送信)\n", q, q); return; }
    } else if (kind == 1u) {
        for (unsigned q = 0; q < mlx5_rxqs(); q++)
            if (dev->rxq[q].rqn == num) { uart_printf("      持ち主: Ethernet の RQ%u\n", q); return; }
    } else if (kind == 0u) {
        for (unsigned k = 0; k < MLX5_NUM_RCQP; k++)
            if (dev->rcqp[k].qpn != 0 && dev->rcqp[k].qpn == num) {
                uart_printf("      持ち主: RC QP の枠 %u(NVMe-oF RDMA 0〜5 / iSER 6・8〜14 / rshort 15)\n", k);
                return;
            }
    } else {
        for (unsigned q = 0; q < mlx5_txqs(); q++)
            if (dev->txq[q].cqn == num) { uart_printf("      持ち主: Ethernet の SQ%u の CQ\n", q); return; }
        for (unsigned q = 0; q < mlx5_rxqs(); q++)
            if (dev->rxq[q].cqn == num) { uart_printf("      持ち主: Ethernet の RQ%u の CQ\n", q); return; }
    }
    uart_printf("      持ち主: 不明(GSI か、控えていない QP / CQ)\n");
}

/* consumer counter を FW へ知らせる(arm しない)。 */
static void mlx5_eq_update_ci(mlx5_dev_t *dev)
{
    const uint32_t val = (dev->eq_cc & 0xffffffu) | (dev->eqn << 24);
    mmio_write32(dev->bar0_base + (uint64_t)dev->uarn * 4096u + MLX5_EQ_DOORBELL_NOARM,
                 __builtin_bswap32(val));
}

/*=================================================================
 * EQ に溜まった EQE を読む。EQE が有効かは Linux の next_eqe_sw() と同じく
 * `(owner & 1) == !!(cc & nent)`(初期値 owner=1 なので 1 周目は FW が 0 を書く)。
 * 処理の途中でも MLX5_EQ_CI_UPDATE_EACH 個ごとに CI を書き戻す。
 *
 * 引数:
 *   dev - 対象 HCA
 * 戻り値:
 *   読んだ EQE の数
 * コール元:
 *   app_eq_job_step()(main.c、core0 の監視ジョブ)、`eqstat`
 * ===============================================================*/
unsigned mlx5_eq_poll(mlx5_dev_t *dev)
{
    if (!dev->hca_enabled || dev->eq_buf_cpu == 0 || dev->eq_mask == 0) return 0;
    volatile const uint8_t *buf = (volatile const uint8_t *)(uintptr_t)dev->eq_buf_cpu;
    unsigned n = 0;
    while (n < MLX5_EQ_POLL_BUDGET) {
        volatile const uint8_t *e = buf + (dev->eq_cc & (MLX5_EQ_NUM_ENTRIES - 1u)) * MLX5_EQE_SIZE;
        const uint8_t want = (dev->eq_cc & MLX5_EQ_NUM_ENTRIES) ? 1u : 0u;
        if ((e[MLX5_EQE_SIZE - 1u] & 1u) != want) break;
        __asm__ volatile("" ::: "memory");   /* owner を見てから中身を読む(x86 は load どうしを入れ替えない)*/
        uint8_t eqe[MLX5_EQE_SIZE];
        for (unsigned i = 0; i < MLX5_EQE_SIZE; i++) eqe[i] = e[i];
        dev->eq_cc++;
        n++;
        mlx5_eq_handle(dev, eqe);
        if ((n % MLX5_EQ_CI_UPDATE_EACH) == 0u) mlx5_eq_update_ci(dev);
    }
    if (n % MLX5_EQ_CI_UPDATE_EACH) mlx5_eq_update_ci(dev);
    mlx5_eq_stat_t *st = &s_eq_stat[dev->pf_index & 1u];
    if (st->page_pend_events) {
        if (g_mlx5_eq_answer_pages) mlx5_eq_answer_pages(dev, st);
        else { st->page_superseded += st->page_pend_events; st->page_pend_events = 0; }
    }
    return n;
}

/*=================================================================
 * `eqstat` の表示。
 * ===============================================================*/
void mlx5_eq_stat_dump(const mlx5_dev_t *dev, const char *label, int clear)
{
    mlx5_eq_stat_t *st = &s_eq_stat[dev->pf_index & 1u];
    uart_printf("%s: eqn=%u 購読=0x%llx 読んだ EQE=%u(consumer counter %u) リンク=%s(変化 %u 回)\n",
                label, dev->eqn, (unsigned long long)dev->eq_mask, st->total, dev->eq_cc,
                st->link_up < 0 ? "未通知" : st->link_up ? "ACTIVE" : "DOWN", st->link_gen);
    for (unsigned t = 0; t < 64u; t++) {
        if (st->by_type[t]) uart_printf("  %-18s %u\n", mlx5_evt_name((uint8_t)t), st->by_type[t]);
    }
    if (st->unknown) uart_printf("  (種別 >= 64)        %u\n", st->unknown);
    if (st->page_give_ok || st->page_give_fail || st->page_reclaim_req || st->page_superseded)
        uart_printf("  ページ要求: GIVE %u 回 / %u ページ、CANT_GIVE %u、返却の申し出 %u、出し直しで飛ばした %u"
                    "(FW に渡したページ 計 %u / %u)\n",
                    st->page_give_ok, st->page_give_pages, st->page_cant_give, st->page_reclaim_req,
                    st->page_superseded, dev->fw_pages_used, (unsigned)MLX5_MAX_FW_PAGES);
    const uint32_t cnt = st->log_head < MLX5_EQ_LOG_DEPTH ? st->log_head : MLX5_EQ_LOG_DEPTH;
    const uint64_t now = timer_now();
    for (uint32_t i = 0; i < cnt; i++) {
        const mlx5_eq_log_t *lg = &st->log[(st->log_head - cnt + i) % MLX5_EQ_LOG_DEPTH];
        uart_printf("  %6llu ms 前  %-18s sub=%u aux=%u num=%u\n",
                    (unsigned long long)((now - lg->at_ns) / 1000000u), mlx5_evt_name(lg->type),
                    lg->sub_type, lg->aux, lg->num);
    }
    if (clear) {
        const uint32_t gen = st->link_gen;
        const int up = st->link_up;
        memset(st, 0, sizeof(*st));
        st->link_gen = gen;   /* リンクの状態と通番は残す(R4 が変化を見る)*/
        st->link_up = up;
    }
}

uint32_t mlx5_eq_link_state(unsigned pf, int *up)
{
    const mlx5_eq_stat_t *st = &s_eq_stat[pf & 1u];
    if (up) *up = st->link_up;
    return st->link_gen;
}

#define MLX5_CMD_OP_ALLOC_PD    0x800u
#define MLX5_CMD_OP_CREATE_MKEY 0x200u
#define MLX5_CMD_OP_CREATE_PSV  0x600u   /* include/linux/mlx5/mlx5_ifc.h */
#define MLX5_CMD_OP_DESTROY_PSV 0x601u

/*=================================================================
 * ALLOC_PD で Protection Domain を確保する。
 *
 * 引数:
 *   dev     - 対象 HCA
 *   out_pdn - PD 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup(), mlx5_qp_create_rc(), mlx5_qp_create_ud_common()
 * ===============================================================*/
static int mlx5_alloc_pd(mlx5_dev_t *dev, uint32_t *out_pdn) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_ALLOC_PD >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ALLOC_PD & 0xffu);

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: ALLOC_PD: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }

    if (out_pdn) {
        *out_pdn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

/*=================================================================
 * CREATE_MKEY で PA(物理アドレス)モードの MKey を作る。start_addr=0 /
 * length64=1 で物理アドレス空間全体を対象にする最小実装。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   pdn      - 所属 PD
 *   out_mkey - mkey の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_create_mkey_pa(mlx5_dev_t *dev, uint32_t pdn, uint32_t *out_mkey) {
    uint8_t in[272];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_MKEY >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_MKEY & 0xffu);

    in[16 + 2] = 0x0Cu; // lw=1, lr=1, access_mode_1_0=0(PA)
    in[16 + 4] = 0xFFu;
    in[16 + 5] = 0xFFu;
    in[16 + 6] = 0xFFu;
    in[16 + 12] = 0x80u; // length64=1
    in[16 + 13] = (uint8_t)(pdn >> 16);
    in[16 + 14] = (uint8_t)(pdn >> 8);
    in[16 + 15] = (uint8_t)pdn;

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_MKEY: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }

    if (out_mkey) {
        uint32_t mkey_index = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
        *out_mkey = mkey_index << 8; // | mkey_7_0(=0)
    }
    return 0;
}

#define MLX5_CMD_OP_CREATE_CQ 0x400u

#define MLX5_CQE_SIZE 64u
#define MLX5_CQ_NUM_ENTRIES (MLX5_CQ_BUF_SIZE / MLX5_CQE_SIZE)
_Static_assert(MLX5_CQ_NUM_ENTRIES == 1024u, "MLX5_CQ_BUF_SIZE/MLX5_CQE_SIZE assumption changed");
#define MLX5_CQ_LOG_SIZE_VAL 10u // log2(1024) -- cqc.log_cq_sizeへ書く値
_Static_assert((1u << MLX5_CQ_LOG_SIZE_VAL) == MLX5_CQ_NUM_ENTRIES,
               "MLX5_CQ_LOG_SIZE_VAL must be log2(MLX5_CQ_NUM_ENTRIES)");
#define MLX5_CQ_NUM_PAGES (MLX5_CQ_BUF_SIZE / 4096u)
_Static_assert(MLX5_CQ_NUM_PAGES == 16u, "MLX5_CQ_BUF_SIZE/4096 assumption changed");
_Static_assert(272u + MLX5_CQ_NUM_PAGES * 8u <= 528u,
               "CREATE_CQ input must still fit in a single mailbox block");
#define MLX5_CQE_INVALID 0xFu // cq.hのenum MLX5_CQE_INVALID -- op_own上位nibbleがこの値なら「まだHWが書いていない」

/*=================================================================
 * CREATE_CQ で Completion Queue を作る。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   uarn     - 使用する UAR 番号
 *   eqn      - 紐付ける EQ 番号
 *   buf_addr - CQ バッファ(1 ページ)
 *   dbr_addr - ドアベルレコード
 *   out_cqn  - CQ 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup(), mlx5_qp_create_rc(), mlx5_qp_create_ud_common()
 * ===============================================================*/
static int mlx5_create_cq(mlx5_dev_t *dev, uint32_t uarn, uint32_t eqn, uint64_t buf_addr, uint64_t dbr_addr, uint32_t *out_cqn) {
    volatile uint8_t *dbr = (volatile uint8_t *)(uintptr_t)dbr_addr;
    for (unsigned i = 0; i < MLX5_CQ_DBR_SIZE; i++) {
        dbr[i] = 0;
    }
    dcache_clean_range((const void *)dbr_addr, MLX5_CQ_DBR_SIZE);

    {
        volatile uint8_t *cq_buf = (volatile uint8_t *)(uintptr_t)buf_addr;
        for (unsigned i = 0; i < MLX5_CQ_NUM_ENTRIES; i++) {
            cq_buf[i * MLX5_CQE_SIZE + (MLX5_CQE_SIZE - 1)] = (uint8_t)(MLX5_CQE_INVALID << 4);
        }
        dcache_clean_range((const void *)buf_addr, (uint64_t)MLX5_CQ_NUM_ENTRIES * MLX5_CQE_SIZE);
    }

    uint8_t in[272 + MLX5_CQ_NUM_PAGES * 8];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_CQ >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_CQ & 0xffu);

    in[16 + 12] = (uint8_t)MLX5_CQ_LOG_SIZE_VAL; // log_cq_size (1024エントリ)
    in[16 + 13] = (uint8_t)(uarn >> 16);
    in[16 + 14] = (uint8_t)(uarn >> 8);
    in[16 + 15] = (uint8_t)uarn;
    in[16 + 20] = (uint8_t)(eqn >> 24); // c_eqn_or_apu_element(32bit BE)
    in[16 + 21] = (uint8_t)(eqn >> 16);
    in[16 + 22] = (uint8_t)(eqn >> 8);
    in[16 + 23] = (uint8_t)eqn;
    in[16 + 24] = 0u; // log_page_size=0 (4KB)

    uint64_t dbr_pa = mlx5_dma_addr((volatile void *)(uintptr_t)dbr_addr);
    for (unsigned b = 0; b < 8; b++) {
        in[16 + 56 + b] = (uint8_t)(dbr_pa >> (56 - 8 * b));
    }

    uint64_t cq_pa = mlx5_dma_addr((volatile void *)(uintptr_t)buf_addr);
    unsigned pas_off = 272;
    for (unsigned p = 0; p < MLX5_CQ_NUM_PAGES; p++) {
        uint64_t page_pa = cq_pa + (uint64_t)p * 4096u;
        for (unsigned b = 0; b < 8; b++) {
            in[pas_off + p * 8u + b] = (uint8_t)(page_pa >> (56 - 8 * b));
        }
    }

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_CQ: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }

    if (out_cqn) {
        *out_cqn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

#define MLX5_CMD_OP_ALLOC_TRANSPORT_DOMAIN 0x816u
#define MLX5_CMD_OP_CREATE_TIS             0x912u

/*=================================================================
 * ALLOC_TRANSPORT_DOMAIN で transport domain を確保する。
 *
 * 引数:
 *   dev     - 対象 HCA
 *   out_tdn - TD 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_alloc_transport_domain(mlx5_dev_t *dev, uint32_t *out_tdn) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_ALLOC_TRANSPORT_DOMAIN >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ALLOC_TRANSPORT_DOMAIN & 0xffu);

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: ALLOC_TRANSPORT_DOMAIN: command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }

    if (out_tdn) {
        *out_tdn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

/*=================================================================
 * CREATE_TIS で送信側の Transport Interface Send を作る。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   tdn      - 所属 transport domain
 *   out_tisn - TIS 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_create_tis(mlx5_dev_t *dev, uint32_t tdn, uint32_t *out_tisn) {
    uint8_t in[192];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_TIS >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_TIS & 0xffu);

    in[32 + 37] = (uint8_t)(tdn >> 16);
    in[32 + 38] = (uint8_t)(tdn >> 8);
    in[32 + 39] = (uint8_t)tdn;

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_TIS: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }

    if (out_tisn) {
        *out_tisn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

#define MLX5_CMD_OP_CREATE_RQ  0x908u
#define MLX5_CMD_OP_MODIFY_RQ  0x909u
#define MLX5_CMD_OP_CREATE_TIR 0x900u

#define MLX5_WQ_TYPE_CYCLIC        1u
#define MLX5_WQ_END_PAD_MODE_ALIGN 1u
#define MLX5_RQC_STATE_RST         0u
#define MLX5_RQC_STATE_RDY         1u
#define MLX5_RQC_STATE_ERR         3u

/*=================================================================
 * CREATE_RQ で受信キューを作る。単一の CYCLIC WQ で、各 WQE が専用の受信
 * バッファを指す。作成直後に RQ ドアベルへ「投稿済み WQE 数」を書いて全
 * エントリを一括で武装する(これを忘れると HW は受信を配送できない)。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   rxq_idx  - この PF 内の受信キュー番号
 *   cqn      - 完了を受け取る CQ
 *   pdn      - 所属 PD
 *   uarn     - 使用する UAR
 *   mkey     - 受信バッファを参照する mkey
 *   out_rqn  - RQ 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_create_rq(mlx5_dev_t *dev, unsigned rxq_idx, uint32_t cqn, uint32_t pdn, uint32_t uarn, uint32_t mkey, uint32_t *out_rqn) {
    volatile uint8_t *wqe_ring = (volatile uint8_t *)(uintptr_t)(uint64_t)dev->rxq[rxq_idx].wqe_cpu;
    for (unsigned i = 0; i < MLX5_RQ_NUM_WQES; i++) {
        volatile uint8_t *wqe = wqe_ring + (uint64_t)i * 16u;
        uint32_t rq_buf_len = MLX5_RQ_BUF_PER_WQE - MLX5_RX_HEADROOM;
        uint64_t buf_pa = mlx5_dma_addr(
            (volatile void *)(uintptr_t)((uint64_t)dev->rxq[rxq_idx].data_cpu
                                         + (uint64_t)i * MLX5_RQ_BUF_PER_WQE + MLX5_RX_HEADROOM));
        wqe[0] = (uint8_t)(rq_buf_len >> 24);
        wqe[1] = (uint8_t)(rq_buf_len >> 16);
        wqe[2] = (uint8_t)(rq_buf_len >> 8);
        wqe[3] = (uint8_t)rq_buf_len;
        wqe[4] = (uint8_t)(mkey >> 24);
        wqe[5] = (uint8_t)(mkey >> 16);
        wqe[6] = (uint8_t)(mkey >> 8);
        wqe[7] = (uint8_t)mkey;
        for (unsigned b = 0; b < 8; b++) {
            wqe[8 + b] = (uint8_t)(buf_pa >> (56 - 8 * b));
        }
    }

    volatile uint8_t *dbr = (volatile uint8_t *)(uintptr_t)(uint64_t)dev->rxq[rxq_idx].dbr_cpu;
    for (unsigned i = 0; i < MLX5_RQ_DBR_SIZE; i++) {
        dbr[i] = 0;
    }
    dbr[0] = (uint8_t)(MLX5_RQ_NUM_WQES >> 24);
    dbr[1] = (uint8_t)(MLX5_RQ_NUM_WQES >> 16);
    dbr[2] = (uint8_t)(MLX5_RQ_NUM_WQES >> 8);
    dbr[3] = (uint8_t)MLX5_RQ_NUM_WQES;

    uint8_t in[272 + 8];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_RQ >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_RQ & 0xffu);

    in[33] = (uint8_t)(MLX5_RQC_STATE_RST << 4);
    in[41] = (uint8_t)(cqn >> 16);
    in[42] = (uint8_t)(cqn >> 8);
    in[43] = (uint8_t)cqn;

    if (dev->rxq[rxq_idx].qcnt_valid) in[32 + 12] = dev->rxq[rxq_idx].qcnt;  /* rqc.counter_set_id */

    in[80] = (uint8_t)((MLX5_WQ_TYPE_CYCLIC << 4) | (MLX5_WQ_END_PAD_MODE_ALIGN << 1));
    in[89] = (uint8_t)(pdn >> 16);
    in[90] = (uint8_t)(pdn >> 8);
    in[91] = (uint8_t)pdn;
    (void)uarn;

    uint64_t dbr_pa = mlx5_dma_addr((volatile void *)(uintptr_t)(uint64_t)dev->rxq[rxq_idx].dbr_cpu);
    for (unsigned b = 0; b < 8; b++) {
        in[96 + b] = (uint8_t)(dbr_pa >> (56 - 8 * b));
    }

    in[113] = 4u; // log_wq_stride=4 (16バイト)
    /* WQE の領域(MLX5_RQ_WQE_SIZE)を 1 ページとして渡す。物理アドレスの表は 1 項目だけなので、
     * 領域は物理的に連続で、その大きさに揃っていること(dma_alloc の整列で保証する)。 */
    in[114] = (uint8_t)(__builtin_ctz(MLX5_RQ_WQE_SIZE) - 12); // log_wq_pg_sz
    in[115] = (uint8_t)__builtin_ctz(MLX5_RQ_NUM_WQES);        // log_wq_sz

    uint64_t wqe_pa = mlx5_dma_addr((volatile void *)(uintptr_t)(uint64_t)dev->rxq[rxq_idx].wqe_cpu);
    for (unsigned b = 0; b < 8; b++) {
        in[272 + b] = (uint8_t)(wqe_pa >> (56 - 8 * b));
    }

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_RQ: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }

    if (out_rqn) {
        *out_rqn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

/*=================================================================
 * MODIFY_RQ で RQ を RST から RDY へ遷移させる。
 *
 * 引数:
 *   dev - 対象 HCA
 *   rqn - 対象 RQ
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_modify_rq_state(mlx5_dev_t *dev, uint32_t rqn, uint8_t cur_state, uint8_t new_state);
static int mlx5_modify_rq_to_rdy(mlx5_dev_t *dev, uint32_t rqn) {
    return mlx5_modify_rq_state(dev, rqn, MLX5_RQC_STATE_RST, MLX5_RQC_STATE_RDY);
}

/*=================================================================
 * MODIFY_RQ で RQ の状態を遷移させる(RST -> RDY、RDY -> ERR、ERR -> RST)。
 *
 * 引数:
 *   dev       - 対象 HCA
 *   rqn       - 対象 RQ
 *   cur_state - 現在の状態
 *   new_state - 遷移先の状態
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_modify_rq_to_rdy(), mlx5_recover_rq(), mlx5_rq_to_rdy(), mlx5_wq_force_err()
 * ===============================================================*/
static int mlx5_modify_rq_state(mlx5_dev_t *dev, uint32_t rqn, uint8_t cur_state, uint8_t new_state) {
    uint8_t in[272];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_MODIFY_RQ >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_MODIFY_RQ & 0xffu);

    in[8] = (uint8_t)(cur_state << 4); // rq_state(現在の状態)
    in[9] = (uint8_t)(rqn >> 16);
    in[10] = (uint8_t)(rqn >> 8);
    in[11] = (uint8_t)rqn;

    in[32 + 1] = (uint8_t)(new_state << 4); // ctx.state(新しい状態)

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: MODIFY_RQ(rqn=%u, %u->%u): command status=0x%02x syndrome=0x%08x\n",
                    rqn, cur_state, new_state, status, syndrome);
        return -1;
    }
    return 0;
}

/*=================================================================
 * CREATE_TIR で受信側の Transport Interface Receive を作る。RSS は使わず
 * DIRECT で単一 RQ へ固定ルーティングする最小実装。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   rqn      - 転送先 RQ
 *   tdn      - 所属 transport domain
 *   out_tirn - TIR 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_create_tir(mlx5_dev_t *dev, uint32_t rqn, uint32_t tdn, uint32_t *out_tirn) {
    uint8_t in[272];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_TIR >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_TIR & 0xffu);

    in[61] = (uint8_t)(rqn >> 16);
    in[62] = (uint8_t)(rqn >> 8);
    in[63] = (uint8_t)rqn;
    in[69] = (uint8_t)(tdn >> 16);
    in[70] = (uint8_t)(tdn >> 8);
    in[71] = (uint8_t)tdn;

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_TIR: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }

    if (out_tirn) {
        *out_tirn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

#define MLX5_CMD_OP_CREATE_RQT 0x916u

/*=================================================================
 * CREATE_RQT で「RQ を束ねた表(indirection table)」を作る。RSS の TIR は
 * ハッシュ値でこの表を引いて配送先 RQ を決める。
 *
 * **オフセットの根拠**(推測せず OptiPlex のカーネルヘッダ mlx5_ifc.h の
 * mlx5_ifc_create_rqt_in_bits / rqtc_bits を読んだ): rqt_context は in の
 * byte 32 から。その中で rqt_max_size = byte 22-23、
 * rqt_actual_size = byte 26-27、rq_num[] = byte 240 から 4 バイトずつ
 * (下位 24bit が RQ 番号)。
 *
 * 引数:
 *   dev       - 対象 HCA
 *   rqns      - 束ねる RQ 番号の配列
 *   n         - 表の長さ(2 の冪、MLX5_RSS_TABLE_SIZE 以下であること)
 *   out_rqtn  - RQT 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_create_rqt(mlx5_dev_t *dev, const uint32_t *rqns, unsigned n, uint32_t *out_rqtn) {
    if (n > MLX5_RSS_TABLE_SIZE) return -1;
    uint8_t in[272 + 4u * MLX5_RSS_TABLE_SIZE];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_RQT >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_RQT & 0xffu);

    in[32 + 22] = (uint8_t)(n >> 8);   /* rqt_max_size */
    in[32 + 23] = (uint8_t)n;
    in[32 + 26] = (uint8_t)(n >> 8);   /* rqt_actual_size */
    in[32 + 27] = (uint8_t)n;
    for (unsigned i = 0; i < n; i++) {
        unsigned off = 32u + 240u + 4u * i;
        in[off + 1] = (uint8_t)(rqns[i] >> 16);
        in[off + 2] = (uint8_t)(rqns[i] >> 8);
        in[off + 3] = (uint8_t)rqns[i];
    }

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, (uint32_t)(272u + 4u * n), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }
    if (out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_RQT: command status=0x%02x syndrome=0x%08x\n", out[0], syndrome);
        return -1;
    }
    if (out_rqtn) {
        *out_rqtn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

/*=================================================================
 * RSS の TIR を作る。RQT をハッシュで引いて配送先 RQ を決める。
 *
 * **同じコネクションは必ず同じ RQ へ行く**(4-tuple の Toeplitz ハッシュ)
 * ので、受信したコアがそのままそのコネクションの担当コアになる。
 * ソフトウェア側でハッシュを合わせる必要はない。
 *
 * **オフセットの根拠**(mlx5_ifc_tirc_bits。tirc は in の byte 32 から):
 * disp_type = byte 4 の上位 4bit、indirect_table = byte 33-35、
 * rx_hash_fn = byte 36 の上位 4bit、transport_domain = byte 37-39、
 * toeplitz key = byte 40 から 40 バイト、
 * rx_hash_field_selector_outer = byte 80-83。
 *
 * **ハッシュ対象は IPv4 + TCP の 4-tuple。** 当てはまらないフレーム
 * (ARP/ICMP/UDP)はハッシュが立たず RQT の先頭 = rxq[0] = core1 へ落ちる。
 * 近隣キャッシュのような netif 共有の状態を触るのはそれらなので、
 * 1 コアへ寄せておくほうが安全。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   rqtn     - 引く RQT
 *   tdn      - transport domain
 *   out_tirn - TIR 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_create_tir_rss(mlx5_dev_t *dev, uint32_t rqtn, uint32_t tdn, uint32_t *out_tirn) {
    uint8_t in[272];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_TIR >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_TIR & 0xffu);

    in[32 + 4] = (uint8_t)(1u << 4);            /* disp_type = INDIRECT */
    in[32 + 33] = (uint8_t)(rqtn >> 16);        /* indirect_table */
    in[32 + 34] = (uint8_t)(rqtn >> 8);
    in[32 + 35] = (uint8_t)rqtn;
    in[32 + 36] = (uint8_t)(2u << 4);           /* rx_hash_fn = TOEPLITZ */
    in[32 + 37] = (uint8_t)(tdn >> 16);
    in[32 + 38] = (uint8_t)(tdn >> 8);
    in[32 + 39] = (uint8_t)tdn;

    /* Toeplitz の鍵。**素性の分かっている標準の RSS 鍵を使う。**
     * 最初は `0x6d + i*0x1f` のような等差数列で埋めたが、**Toeplitz は鍵を
     * シフトレジスタとして使うので、規則的な鍵だと入力ビットが出力の下位
     * ビットへ効かず、全コネクションが同じバケツへ落ちた**(実機で 5 本とも
     * 同じコアになった)。固定値なのは、起動ごとに分散先が変わると測定が
     * 再現しないため。 */
    _Static_assert(MLX5_RSS_TABLE_SIZE == NET_RSS_TABLE_SIZE, "RSS の表の長さは netif.h と同じにする");
    for (unsigned i = 0; i < 40u; i++) {
        in[32 + 40 + i] = g_net_rss_key[i];   /* net_rss_core_v4() と同じ鍵(netif.c)*/
    }

    /* rx_hash_field_selector_outer:
     * l3_prot_type=0(IPv4)/ l4_prot_type=0(TCP)/ selected_fields =
     * SRC_IP|DST_IP|L4_SPORT|L4_DPORT = 0xF */
    in[32 + 83] = 0x0F;

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }
    if (out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_TIR(RSS): command status=0x%02x syndrome=0x%08x\n", out[0], syndrome);
        return -1;
    }
    if (out_tirn) {
        *out_tirn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

/*=================================================================
 * catch-all の FTE の転送先を、直接 TIR(rxq[0])と RSS TIR で張り替える。
 * **受信を複数コアへ分散するかの切り替えそのもの。**
 *
 * 引数:
 *   dev - 対象 HCA
 *   on  - 1=RSS TIR へ、0=rxq[0] の直接 TIR へ
 * 戻り値:
 *   0=成功、-1=失敗(RSS 未作成を含む)
 * コール元:
 *   mlx5_net_set_rss()
 * ===============================================================*/
int mlx5_set_rss_enable(mlx5_dev_t *dev, unsigned ncores) {
    if (!dev || !dev->rx_ft_valid) return -1;
    uint32_t tirn;
    if (ncores <= 1u) {
        tirn = dev->rxq[0].tirn;          /* 従来どおり 1 本へ集める */
    } else {
        if (ncores > mlx5_rxqs()) ncores = mlx5_rxqs();
        /* **番号 0 は有効な TIR 番号**なので、0 を未作成の印にはできない。 */
        if (!dev->rss_ready[ncores]) return -1;
        tirn = dev->rss_tirn[ncores];
    }
    return mlx5_set_fte_fwd_tir(dev, dev->rx_ft_table_id, dev->rx_ft_group_id, tirn, 1);
}

/*=================================================================
 * MODIFY_RQT で RSS の表の中身を書き換える(段階 29.0b)。1 マス = ハッシュの下位 6 ビットの 1 つの値。
 *
 * **オフセットの根拠**(OptiPlex のカーネルヘッダ mlx5_ifc.h の mlx5_ifc_modify_rqt_in_bits): rqtn = byte 9-11、
 * bitmask(64 ビット)= byte 16-23 で rqn_list は最後のビット、rqtc = byte 32 から(CREATE_RQT と同じ形)。
 *
 * 引数:
 *   dev     - 対象 HCA
 *   ncores  - 使っている RSS の本数(その本数の RQT を書き換える)
 *   q_of    - マスごとの受信キューの番号(0..ncores-1)
 * 戻り値:
 *   0=命令を出した(結果は mlx5_set_rss_table_poll())、1=ほかの命令が出ている(後でやり直す)、-1=失敗(表は元のまま)
 * コール元:
 *   mlx5_net_rss_table_step()
 * ===============================================================*/
#define MLX5_CMD_OP_MODIFY_RQT 0x917u
int mlx5_set_rss_table_begin(mlx5_dev_t *dev, unsigned ncores, const uint8_t *q_of)
{
    if (!dev || ncores < 2u || ncores > mlx5_rxqs() || !dev->rss_ready[ncores]) return -1;
    uint8_t in[272 + 4u * MLX5_RSS_TABLE_SIZE];
    for (unsigned i = 0; i < sizeof(in); i++) in[i] = 0;
    in[0]  = (uint8_t)(MLX5_CMD_OP_MODIFY_RQT >> 8);
    in[1]  = (uint8_t)(MLX5_CMD_OP_MODIFY_RQT & 0xffu);
    in[9]  = (uint8_t)(dev->rqtn[ncores] >> 16);
    in[10] = (uint8_t)(dev->rqtn[ncores] >> 8);
    in[11] = (uint8_t)dev->rqtn[ncores];
    in[23] = 1u;                                          /* bitmask.rqn_list */
    in[32 + 26] = (uint8_t)(MLX5_RSS_TABLE_SIZE >> 8);    /* rqt_actual_size */
    in[32 + 27] = (uint8_t)MLX5_RSS_TABLE_SIZE;
    for (unsigned i = 0; i < MLX5_RSS_TABLE_SIZE; i++) {
        if (q_of[i] >= ncores) return -1;
        const uint32_t rqn = dev->rxq[q_of[i]].rqn;
        const unsigned off = 32u + 240u + 4u * i;
        in[off + 1] = (uint8_t)(rqn >> 16);
        in[off + 2] = (uint8_t)(rqn >> 8);
        in[off + 3] = (uint8_t)rqn;
    }
    return mlx5_cmd_async_begin(dev, in, sizeof(in));
}
int mlx5_set_rss_table_poll(void) { return mlx5_cmd_async_poll(0); }

#define MLX5_CMD_OP_CREATE_SQ 0x904u

#define MLX5_CMD_OP_MODIFY_SQ 0x905u
#define MLX5_SQC_STATE_RST    0u
#define MLX5_SQC_STATE_RDY    1u
#define MLX5_SQC_STATE_ERR    3u  // mlx5_monitor_dump_dev()のstate表示コメント参照

/*=================================================================
 * CREATE_SQ で送信キューを作る。tis_lst_sz=1 と tis_num_0 の設定が必須で、
 * これを忘れると CREATE_SQ/MODIFY_SQ は成功するのに WQE が一切フェッチ
 * されず SQ が黙って ERR へ落ちる。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   q        - 送信キュー番号(添字 = コア番号)
 *   cqn      - 完了を受け取る CQ
 *   pdn      - 所属 PD
 *   uarn     - 使用する UAR
 *   tisn     - 送信に使う TIS
 *   out_sqn  - SQ 番号の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_create_sq(mlx5_dev_t *dev, unsigned q, uint32_t cqn, uint32_t pdn, uint32_t uarn, uint32_t tisn, uint32_t *out_sqn) {
    volatile uint8_t *dbr = (volatile uint8_t *)(uintptr_t)(uint64_t)dev->txq[q].dbr_cpu;
    for (unsigned i = 0; i < MLX5_SQ_DBR_SIZE; i++) {
        dbr[i] = 0;
    }

    uint8_t in[272 + 8];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_SQ >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_SQ & 0xffu);

    in[32 + 1] = (uint8_t)(MLX5_SQC_STATE_RST << 4);
    in[32 + 9] = (uint8_t)(cqn >> 16);
    in[32 + 10] = (uint8_t)(cqn >> 8);
    in[32 + 11] = (uint8_t)cqn;
    in[32 + 32] = 0x00u;
    in[32 + 33] = 0x01u; // tis_lst_sz=1
    in[32 + 45] = (uint8_t)(tisn >> 16);
    in[32 + 46] = (uint8_t)(tisn >> 8);
    in[32 + 47] = (uint8_t)tisn;

    in[80] = (uint8_t)(MLX5_WQ_TYPE_CYCLIC << 4);
    in[89] = (uint8_t)(pdn >> 16);
    in[90] = (uint8_t)(pdn >> 8);
    in[91] = (uint8_t)pdn;
    in[93] = (uint8_t)(uarn >> 16);
    in[94] = (uint8_t)(uarn >> 8);
    in[95] = (uint8_t)uarn;

    uint64_t dbr_pa = mlx5_dma_addr((volatile void *)(uintptr_t)(uint64_t)dev->txq[q].dbr_cpu);
    for (unsigned b = 0; b < 8; b++) {
        in[96 + b] = (uint8_t)(dbr_pa >> (56 - 8 * b));
    }

    in[113] = 6u; // log_wq_stride=6 (64バイト、MLX5_SEND_WQE_BB)
    in[114] = 0u; // log_wq_pg_sz=0 (4KB)
    in[115] = 4u; // log_wq_sz=4 (16 WQEBB)

    uint64_t wqe_pa = mlx5_dma_addr((volatile void *)(uintptr_t)(uint64_t)dev->txq[q].wqe_cpu);
    for (unsigned b = 0; b < 8; b++) {
        in[272 + b] = (uint8_t)(wqe_pa >> (56 - 8 * b));
    }

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_SQ: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }

    if (out_sqn) {
        *out_sqn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

/*=================================================================
 * MODIFY_SQ で SQ の状態を遷移させる。
 *
 * 引数:
 *   dev       - 対象 HCA
 *   sqn       - 対象 SQ
 *   cur_state - 現在の状態
 *   new_state - 遷移先の状態
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_modify_sq_to_rdy(), mlx5_recover_sq()
 * ===============================================================*/
static int mlx5_modify_sq_state(mlx5_dev_t *dev, uint32_t sqn, uint8_t cur_state, uint8_t new_state) {
    uint8_t in[272];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_MODIFY_SQ >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_MODIFY_SQ & 0xffu);

    in[8] = (uint8_t)(cur_state << 4); // sq_state(現在の状態)
    in[9] = (uint8_t)(sqn >> 16);
    in[10] = (uint8_t)(sqn >> 8);
    in[11] = (uint8_t)sqn;

    in[32 + 1] = (uint8_t)(new_state << 4); // ctx.state(新しい状態)

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: MODIFY_SQ(sqn=%u, %u->%u): command status=0x%02x syndrome=0x%08x\n",
                    sqn, cur_state, new_state, status, syndrome);
        return -1;
    }
    return 0;
}

/*=================================================================
 * SQ を RST から RDY へ遷移させる薄いラッパ。
 *
 * 引数:
 *   dev - 対象 HCA
 *   sqn - 対象 SQ
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_modify_sq_to_rdy(mlx5_dev_t *dev, uint32_t sqn) {
    return mlx5_modify_sq_state(dev, sqn, MLX5_SQC_STATE_RST, MLX5_SQC_STATE_RDY);
}

#define MLX5_CMD_OP_ACCESS_REG 0x805u
#define MLX5_REG_PAOS          0x5006u
/*=================================================================
 * ACCESS_REG(PAOS)でポートの admin 状態を UP にする。これを呼ばないと
 * ポートは論理的に無効のままで、フレームが一切流れない。
 *
 * 引数:
 *   dev - 対象 HCA
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_set_port_admin_status_up(mlx5_dev_t *dev) {
    uint8_t in[16 + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG & 0xffu);
    // op_mod(in[6..7]) = WRITE(0) -- 既に0のまま。
    in[10] = (uint8_t)(MLX5_REG_PAOS >> 8);
    in[11] = (uint8_t)(MLX5_REG_PAOS & 0xffu);
    // argument(in[12..15]) = 0のまま。

    in[16 + 1] = 0x01u; // local_port=1
    in[16 + 2] = 0x01u; // admin_status=UP(1、下位nibble)
    in[16 + 4] = 0x80u; // ase=1(bit7)

    uint8_t out[16 + 16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5: PAOS(set admin UP): mlx5_cmd_exec failed rc=%d\n", rc);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: PAOS(set admin UP): command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }
    return 0;
}

/*=================================================================
 * PAOS の oper_status(PHY のオートネゴシエーション完了を要する実際の
 * リンク状態、admin_status とは別)を読む。
 *
 * 引数:
 *   dev             - 対象 HCA
 *   out_oper_status - 格納先(1=UP)
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_query_port_oper_status(mlx5_dev_t *dev, uint8_t *out_oper_status) {
    uint8_t in[16 + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG & 0xffu);
    in[6] = 0x00; in[7] = 0x01; // op_mod=READ(1)
    in[10] = (uint8_t)(MLX5_REG_PAOS >> 8);
    in[11] = (uint8_t)(MLX5_REG_PAOS & 0xffu);
    in[16 + 1] = 0x01u; // local_port=1

    uint8_t out[16 + 16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }
    if (out[0] != 0) {
        return -1;
    }
    *out_oper_status = (uint8_t)(out[16 + 3] & 0x0Fu);
    return 0;
}

/*=================================================================
 * ポートの oper_status(PAOS)を読む。リンクの監視(R4)の保険で、EQ の
 * PORT_CHANGE を取りこぼしても 1 秒ごとにこれで追いつく。
 *
 * 戻り値:
 *   1=UP、0=DOWN(それ以外の値も含む)、-1=読めない
 * コール元:
 *   main.c の app_link_watch()
 * ===============================================================*/
int mlx5_port_oper_up(mlx5_dev_t *dev)
{
    uint8_t oper = 0xFFu;
    if (mlx5_query_port_oper_status(dev, &oper) != 0) return -1;
    return oper == 1u ? 1 : 0;
}

/*=================================================================
 * HCA の健康診断(R5)。Linux の mlx5_health_check_fatal_sensors() と poll_health() に
 * 合わせた読み方で、作り直しが要る状態かを返す。core0 の監視ジョブが 100 ms ごとに呼ぶ。
 *
 *  - PCI: health の fw_ver(init segment の 0x230)が 0xFFFFFFFF(PCIe の向こうに装置が見えない)
 *  - NIC_IFC: cmdq_addr_l_sz の bit 10:8 が DISABLED(1)か SW_RESET(7)
 *  - SYND: health の synd(0x23d)が 0 以外で、rfr_severity(0x238)の bit7(リセットを求める)が立つ
 *  - CMDQ: 自分が登録した cmdq のアドレスを FW が覚えていない(誰かが FLR した)
 *  - CMD: コマンドが 2 回続けて待ち切れた
 *
 * health_counter(0x1010、毎秒約 120 増える)が 3 秒止まったのは**記録だけ**する
 * (Linux も報告だけで、これだけでは作り直さない)。
 *
 * 引数:
 *   dev   - 対象 HCA
 *   stall - NULL でなければ「health_counter が止まっている」を返す
 * 戻り値:
 *   MLX5_HEALTH_* の論理和(0 = 作り直しは要らない)
 * コール元:
 *   main.c の app_hca_watch()
 * ===============================================================*/
#define MLX5_ISEG_HEALTH_RFR    0x238u   // rfr_severity(上位 8 ビット)
#define MLX5_ISEG_HEALTH_SYND   0x23cu   // irisc_index | synd | ext_synd
#define MLX5_ISEG_HEALTH_FW_VER 0x230u
#define MLX5_ISEG_HEALTH_CTR    0x1010u
unsigned mlx5_health_poll(mlx5_dev_t *dev, int *stall)
{
    static uint32_t s_prev[2];
    static uint64_t s_prev_at[2];
    const unsigned pf = dev->pf_index & 1u;
    unsigned r = 0;
    if (mlx5_read32(dev, MLX5_ISEG_HEALTH_FW_VER) == 0xffffffffu) return MLX5_HEALTH_PCI;
    const uint32_t lsz = mlx5_read32(dev, MLX5_ISEG_CMDQ_ADDR_L_SZ);
    const unsigned ifc = (lsz >> 8) & 7u;
    if (ifc == 1u || ifc == 7u) r |= MLX5_HEALTH_NIC_IFC;
    const uint32_t hi = mlx5_read32(dev, MLX5_ISEG_CMDQ_ADDR_H);
    if (dev->cmdq_dma != 0 &&
        (hi != (uint32_t)(dev->cmdq_dma >> 32) || (lsz & 0xFFFFF000u) != ((uint32_t)dev->cmdq_dma & 0xFFFFF000u))) {
        r |= MLX5_HEALTH_CMDQ;
    }
    const uint8_t synd = (uint8_t)((mlx5_read32(dev, MLX5_ISEG_HEALTH_SYND) >> 16) & 0xffu);
    const uint8_t rfr  = (uint8_t)(mlx5_read32(dev, MLX5_ISEG_HEALTH_RFR) >> 24);
    if (synd != 0u && (rfr & 0x80u)) r |= MLX5_HEALTH_SYND;
    if (dev->cmd_timeouts >= 2u) r |= MLX5_HEALTH_CMD;
    if (stall) {
        const uint32_t c = mlx5_read32(dev, MLX5_ISEG_HEALTH_CTR);
        const uint64_t now = timer_now();
        if (c != s_prev[pf] || s_prev_at[pf] == 0) { s_prev[pf] = c; s_prev_at[pf] = now; }
        *stall = timeout_ms(s_prev_at[pf], 3000u) ? 1 : 0;
    }
    return r;
}

/* 理由のビットを文字にする(表示用)。 */
const char *mlx5_health_str(unsigned r)
{
    if (r & MLX5_HEALTH_PCI)     return "PCIe の向こうに見えない(fw_ver が全 1)";
    if (r & MLX5_HEALTH_CMDQ)    return "cmdq のアドレスが消えた(FLR された)";
    if (r & MLX5_HEALTH_NIC_IFC) return "NIC_IFC が DISABLED / SW_RESET";
    if (r & MLX5_HEALTH_SYND)    return "FW の致命的エラー(synd + RFR)";
    if (r & MLX5_HEALTH_CMD)     return "コマンドが続けて待ち切れた";
    if (r & MLX5_HEALTH_INJECT)  return "試験(hcafault)";
    return "-";
}

#define MLX5_REG_PMTU 0x5003u

/*=================================================================
 * PMTU の max_mtu(このポートが受け付ける最大フレーム長)を読む。
 *
 * 引数:
 *   dev         - 対象 HCA
 *   out_max_mtu - 格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_set_port_mtu()
 * ===============================================================*/
static int mlx5_query_port_max_mtu(mlx5_dev_t *dev, uint16_t *out_max_mtu) {
    uint8_t in[16 + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG & 0xffu);
    in[6] = 0x00; in[7] = 0x01; // op_mod=READ(1)
    in[10] = (uint8_t)(MLX5_REG_PMTU >> 8);
    in[11] = (uint8_t)(MLX5_REG_PMTU & 0xffu);
    in[16 + 1] = 0x01u; // local_port=1

    uint8_t out[16 + 16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }
    if (out[0] != 0) {
        return -1;
    }
    *out_max_mtu = (uint16_t)(((uint16_t)out[16 + 4] << 8) | out[16 + 5]);
    return 0;
}

/*=================================================================
 * PMTU の admin_mtu へ希望値を書く。先に max_mtu を読み、超える場合は
 * 切り詰めてから書く(黙って拒否されるより安全側)。
 *
 * 引数:
 *   dev              - 対象 HCA
 *   desired_mtu      - 希望するワイヤ上の最大フレーム長
 *   out_applied_mtu  - 実際に適用された値の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_set_port_mtu(mlx5_dev_t *dev, uint16_t desired_mtu, uint16_t *out_applied_mtu) {
    uint16_t max_mtu = 0;
    if (mlx5_query_port_max_mtu(dev, &max_mtu) != 0) {
        uart_printf("mlx5: PMTU(query max_mtu) failed\n");
        return -1;
    }
    uint16_t mtu = desired_mtu;
    if (max_mtu != 0 && mtu > max_mtu) {
        uart_printf("mlx5: PMTU: desired_mtu=%u exceeds max_mtu=%u, clamping\n",
                    (unsigned)desired_mtu, (unsigned)max_mtu);
        mtu = max_mtu;
    }

    uint8_t in[16 + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG & 0xffu);
    // op_mod(in[6..7]) = WRITE(0) -- 既に0のまま。
    in[10] = (uint8_t)(MLX5_REG_PMTU >> 8);
    in[11] = (uint8_t)(MLX5_REG_PMTU & 0xffu);

    in[16 + 1] = 0x01u; // local_port=1
    in[16 + 8] = (uint8_t)(mtu >> 8); // admin_mtu(BE16)
    in[16 + 9] = (uint8_t)mtu;

    uint8_t out[16 + 16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5: PMTU(set admin_mtu): mlx5_cmd_exec failed rc=%d\n", rc);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: PMTU(set admin_mtu): command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }
    uart_printf("mlx5: PMTU(set admin_mtu=%u) ok (max_mtu=%u)\n", (unsigned)mtu, (unsigned)max_mtu);
    *out_applied_mtu = mtu;
    return 0;
}

#define MLX5_CMD_OP_QUERY_ROCE_ADDRESS 0x760u
#define MLX5_CMD_OP_SET_ROCE_ADDRESS   0x761u
#define MLX5_ROCE_L3_TYPE_IPV4 0u
#define MLX5_ROCE_VERSION_2    2u

/*=================================================================
 * IPv4 から IPv4-mapped IPv6 形式の RoCEv2 GID(::ffff:a.b.c.d)を構築する。
 *
 * 引数:
 *   ipv4_host_order - IPv4(ホストバイトオーダー)
 *   out_gid         - 16 バイトの格納先
 * コール元:
 *   rdma_cm_fill_addr()
 * ===============================================================*/
void mlx5_build_roce_gid_v4(uint32_t ipv4_host_order, uint8_t out_gid[16]) {
    for (unsigned i = 0; i < 10; i++) {
        out_gid[i] = 0;
    }
    out_gid[10] = 0xFF;
    out_gid[11] = 0xFF;
    out_gid[12] = (uint8_t)(ipv4_host_order >> 24);
    out_gid[13] = (uint8_t)(ipv4_host_order >> 16);
    out_gid[14] = (uint8_t)(ipv4_host_order >> 8);
    out_gid[15] = (uint8_t)ipv4_host_order;
}

/*=================================================================
 * SET_ROCE_ADDRESS で GID テーブルへ自分の GID と MAC を登録する
 * (RoCEv2 固定、L3 type は IPv4)。
 *
 * 引数:
 *   dev   - 対象 HCA
 *   index - GID テーブルのインデックス
 *   gid   - 登録する GID(16 バイト)
 *   mac   - 登録する MAC(6 バイト)
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_cm_setup_gsi()
 * ===============================================================*/
int mlx5_set_roce_address(mlx5_dev_t *dev, uint32_t index, const uint8_t gid[16], const uint8_t mac[6]) {
    uint8_t in[16 + 32] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_SET_ROCE_ADDRESS >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_SET_ROCE_ADDRESS & 0xffu);
    in[8] = (uint8_t)(index >> 8);
    in[9] = (uint8_t)(index & 0xffu);

    for (unsigned i = 0; i < 16; i++) {
        in[16 + i] = gid[i];
    }
    for (unsigned i = 0; i < 6; i++) {
        in[34 + i] = mac[i];
    }
    in[42] = (uint8_t)(MLX5_ROCE_L3_TYPE_IPV4 & 0x0Fu);
    in[43] = MLX5_ROCE_VERSION_2;

    /* [調査用] GID を VLAN 付きで登録する。roce_addr_layout の
     * reserved_at_80[0x3] / vlan_valid[0x1] / vlan_id[0xc] は roce_address の
     * bit 0x80-0x8f = in[32..33](roce_address は in[16] から)。
     * vlan_valid = bit0x83 -> in[32] の 0x10、vlan_id の上位4bitが in[32] の
     * 下位ニブル、下位8bitが in[33]。 */
    if (dev->roce_gid_vlan != 0) {
        in[32] = (uint8_t)(0x10u | ((dev->roce_gid_vlan >> 8) & 0x0Fu));
        in[33] = (uint8_t)(dev->roce_gid_vlan & 0xFFu);
        uart_printf("mlx5: SET_ROCE_ADDRESS(index=%u): VLAN %u 付きで登録\n",
                    (unsigned)index, (unsigned)dev->roce_gid_vlan);
    }

    uint8_t out[16 + 32];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5: SET_ROCE_ADDRESS(index=%u): mlx5_cmd_exec failed rc=%d\n",
                    (unsigned)index, rc);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: SET_ROCE_ADDRESS(index=%u): command status=0x%02x syndrome=0x%08x\n",
                    (unsigned)index, status, syndrome);
        return -1;
    }
    return 0;
}

/*=================================================================
 * QUERY_ROCE_ADDRESS で GID テーブルの中身を読み戻す(登録の検算用)。
 *
 * 引数:
 *   dev       - 対象 HCA
 *   index     - GID テーブルのインデックス
 *   port_num  - vhca_port_num(0=指定しない)
 *   out_gid   - 16 バイトの格納先
 *   out_mac   - 6 バイトの格納先
 *   out_l3    - roce_l3_type / out_ver - roce_version
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_cm_setup_gsi()
 * ===============================================================*/
int mlx5_query_roce_address(mlx5_dev_t *dev, uint32_t index, uint8_t port_num,
                            uint8_t out_gid[16], uint8_t out_mac[6],
                            uint8_t *out_l3, uint8_t *out_ver) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_QUERY_ROCE_ADDRESS >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_QUERY_ROCE_ADDRESS & 0xffu);
    in[8] = (uint8_t)(index >> 8);
    in[9] = (uint8_t)(index & 0xffu);
    in[11] = (uint8_t)(port_num & 0x0Fu);

    uint8_t out[16 + 32] = {0};
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) return rc;
    if (out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: QUERY_ROCE_ADDRESS(index=%u port=%u): status=0x%02x syndrome=0x%08x\n",
                    (unsigned)index, (unsigned)port_num, out[0], syndrome);
        return -1;
    }
    for (unsigned i = 0; i < 16; i++) out_gid[i] = out[16 + i];
    for (unsigned i = 0; i < 6; i++)  out_mac[i] = out[34 + i];
    if (out_l3)  *out_l3  = (uint8_t)(out[42] & 0x0Fu);
    if (out_ver) *out_ver = out[43];
    return 0;
}

#define MLX5_CMD_OP_CREATE_QP     0x500u
#define MLX5_CMD_OP_DESTROY_QP    0x501u
#define MLX5_CMD_OP_RST2INIT_QP   0x502u
#define MLX5_CMD_OP_INIT2RTR_QP   0x503u
#define MLX5_CMD_OP_RTR2RTS_QP    0x504u
#define MLX5_CMD_OP_QUERY_QP      0x50bu
#define MLX5_CMD_OP_QUERY_NIC_VPORT_CONTEXT  0x754u
#define MLX5_CMD_OP_MODIFY_NIC_VPORT_CONTEXT 0x755u

#define MLX5_QP_ST_RC          0x0u  // include/linux/mlx5/qp.hのenum(MLX5_QP_ST_RC)で確認済み
#define MLX5_QP_PM_MIGRATED    0x3u  // 同qp.h
#define MLX5_NON_ZERO_RQ       0x0u  // 同qp.h(通常のcyclic RQ、SRQ/RMP/XRQではない)
#define IB_MTU_1024            0x3u  // include/rdma/ib_verbs.hのenum ib_mtu

#define MLX5_QPC_BYTES 232u // struct mlx5_ifc_qpc_bits全体、上記コメント参照

/* RC QP の ack timeout(4.096 us x 2^N。再送はこれの retry_count = 7 回まで)。
 * Linux の RoCE は rdma_cm のパケット寿命 16 + 1 = 17(0.54 秒、7 回で約 4 秒)。
 * 14(67 ms、約 0.5 秒)だとリンクが 0.5 秒落ちただけで QP がリトライ超過で ERR になり、
 * 相手が繋ぎ直す(4 秒の断で再現。17 なら繋ぎ直さない)。既定は Linux と同じ 17。
 * `rdmaacktmo [N]` で変えられる(次に RTS にする QP から効く)。 */
volatile uint8_t g_mlx5_ack_timeout = 17u;

/*=================================================================
 * QPC の primary_address_path(44 バイト)へ RoCEv2 のアドレス情報
 * (相手 GID/MAC、UDP sport、hop limit、vhca_port_num)を書く。
 *
 * 引数:
 *   ads             - qpc+24 を指すポインタ
 *   remote_gid      - 相手 GID
 *   remote_mac      - 相手 MAC
 *   udp_sport       - 算出済み UDP 送信元ポート
 *   set_ack_timeout - 1=ack_timeout も設定する(RTR2RTS 用)
 * コール元:
 *   mlx5_qp_modify_init2rtr(), mlx5_qp_modify_init2rtr_ud(), mlx5_qp_modify_rtr2rts()
 * ===============================================================*/
static void mlx5_ads_fill_roce(uint8_t *ads /* qpc+24を指す、44バイト */,
                                const uint8_t remote_gid[16], const uint8_t remote_mac[6],
                                uint16_t udp_sport, int full, int set_ack_timeout) {
    ads[37] = 1; // vhca_port_num(常に設定)
    if (set_ack_timeout) {
        ads[8] = (uint8_t)((g_mlx5_ack_timeout & 0x1Fu) << 3); // ack_timeout(pos0-4、mask0xF8)
    }
    if (!full) {
        return;
    }
    ads[9] = 0; // src_addr_index(自分のGIDテーブルindex、常に0)
    ads[11] = 64; // hop_limit
    // tclass/flow_labelは0固定のまま(ads[12]/[13]の該当ビットは既に0)。
    for (unsigned i = 0; i < 16; i++) {
        ads[16 + i] = remote_gid[i];
    }
    ads[34] = (uint8_t)(udp_sport >> 8);
    ads[35] = (uint8_t)udp_sport;
    for (unsigned i = 0; i < 6; i++) {
        ads[38 + i] = remote_mac[i];
    }
}

/*=================================================================
 * QPN の組から RoCEv2 の UDP 送信元ポートを算出する(Linux の
 * rdma_calc_flow_label()/rdma_flow_label_to_udp_sport() と同じ式)。
 *
 * 引数:
 *   lqpn - 自分の QPN
 *   rqpn - 相手の QPN
 * 戻り値:
 *   UDP 送信元ポート
 * コール元:
 *   mlx5_qp_modify_init2rtr(), mlx5_qp_post_send_ud()
 * ===============================================================*/
uint16_t mlx5_calc_udp_sport(uint32_t lqpn, uint32_t rqpn) {
    uint64_t v = (uint64_t)lqpn * (uint64_t)rqpn;
    v ^= v >> 20;
    v ^= v >> 40;
    uint32_t fl = (uint32_t)(v & 0x000FFFFFu);
    uint32_t fl_low = fl & 0x3FFFu;
    uint32_t fl_high = fl & 0xFC000u;
    fl_low ^= fl_high >> 14;
    return (uint16_t)(fl_low | 0xC000u);
}

/*=================================================================
 * リモートからの RDMA_WRITE/READ を許可した PA モード MKey を作る
 * (rw/rr ビットを立てる)。RDMA データ転送にはこちらが要る。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   pdn      - 所属 PD
 *   out_mkey - mkey の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_qp_create_rc(), mlx5_qp_create_ud_common()
 * ===============================================================*/
static int mlx5_create_mkey_pa_rw(mlx5_dev_t *dev, uint32_t pdn, uint32_t *out_mkey) {
    uint8_t in[272];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_MKEY >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_MKEY & 0xffu);

    in[16 + 2] = 0x3Cu; // umr_en=0,a=0,rw=1,rr=1,lw=1,lr=1,access_mode_1_0=0(PA)
    in[16 + 4] = 0xFFu;
    in[16 + 5] = 0xFFu;
    in[16 + 6] = 0xFFu; // qpn=0xFFFFFF(既存mlx5_create_mkey_pa()と同じ、特定QPに紐付けない汎用MKey)
    in[16 + 12] = 0x80u; // length64=1
    in[16 + 13] = (uint8_t)(pdn >> 16);
    in[16 + 14] = (uint8_t)(pdn >> 8);
    in[16 + 15] = (uint8_t)pdn;

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_MKEY(rw): command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }
    if (out_mkey) {
        uint32_t mkey_index = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
        *out_mkey = mkey_index << 8;
    }
    return 0;
}

/*=================================================================
 * MODIFY_NIC_VPORT_CONTEXT で roce_en=1 を立てる。これが無いと
 * INIT2RTR_QP が BAD_OP_ERR で拒否される(RoCE アドレスパスを参照しない
 * CREATE_QP/RST2INIT_QP は成功してしまうため気付きにくい)。
 *
 * 引数:
 *   dev - 対象 HCA
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_qp_create_rc(), mlx5_qp_create_ud_common()
 * ===============================================================*/
/*=================================================================
 * QUERY_NIC_VPORT_CONTEXT で vport の状態を読み戻して表示する。
 *
 * 見たいのは nic_vport_context の先頭 32bit(struct
 * mlx5_ifc_nic_vport_context_bits より):
 *   bit29 = disable_mc_local_lb / bit30 = disable_uc_local_lb / bit31 = roce_en
 * 出力側は status(4) + syndrome(4) + reserved(8) の後ろから
 * nic_vport_context なので、その 32bit は out[16..19]。
 *
 * 引数:
 *   dev - 対象 HCA
 *   tag - ログに出す文脈(いつ読んだのか)
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_nic_vport_enable_roce(), mlx5_hca_bringup()
 * ===============================================================*/
int mlx5_dump_nic_vport_context(mlx5_dev_t *dev, const char *tag) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_QUERY_NIC_VPORT_CONTEXT >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_QUERY_NIC_VPORT_CONTEXT & 0xffu);

    uint8_t out[272] = {0};
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5: QUERY_NIC_VPORT_CONTEXT(%s): mlx5_cmd_exec failed rc=%d\n", tag, rc);
        return rc;
    }
    if (out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: QUERY_NIC_VPORT_CONTEXT(%s): status=0x%02x syndrome=0x%08x\n",
                    tag, out[0], syndrome);
        return -1;
    }
    uint8_t w = out[19];
    uart_printf("mlx5: [vport] %s: roce_en=%u disable_uc_local_lb=%u disable_mc_local_lb=%u "
                "(word0=%02x%02x%02x%02x)\n",
                tag, (unsigned)(w & 0x01u), (unsigned)((w >> 1) & 0x01u),
                (unsigned)((w >> 2) & 0x01u), out[16], out[17], out[18], out[19]);
    return 0;
}

/*=================================================================
 * vport のマルチキャスト受信を全許可(ALLMULTI)にする。
 *
 * **これが無いと外部ホストからの IPv6 が一切受け取れない。** NDP の
 * Neighbor Solicitation は要請ノードマルチキャスト(L2 は 33:33:ff:XX:XX:XX)
 * 宛で来るので、vport のマルチキャストフィルタに弾かれる。実機では
 * 「Linux から IPv4 の ping は通るのに IPv6 は NS 段階で必ず失敗する」という
 * 形で出た(自作同士の ping6 は自分で送って自分で poll する自己完結テスト
 * なので、この穴を踏まなかった)。RA(ff02::1)と MLD も同じ経路なので、
 * PLAN の B1/B2 はこれが前提になる。
 *
 * マルチキャストアドレスの一覧を登録する方式ではなく ALLMULTI にしてある。
 * アドレスが増減するたびに vport を更新する仕組みを持っていないため。
 *
 * 引数:
 *   dev - 対象 HCA
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
/* 段階 13: vport の MTU(hw の MTU。L2 の頭と FCS を含む。上限はポートの MTU)を MODIFY_NIC_VPORT_CONTEXT で入れる(VF 用)。
 * field_select.mtu = bit 0x19 -> byte15 の 0x40。nic_vport_context.mtu = bit 0x130 から 16 bit -> context(in[256])の 38〜39 バイト */
int mlx5_nic_vport_set_mtu(mlx5_dev_t *dev, uint16_t mtu) {
    uint8_t in[516];
    for (unsigned i = 0; i < sizeof(in); i++) in[i] = 0;
    in[0] = (uint8_t)(MLX5_CMD_OP_MODIFY_NIC_VPORT_CONTEXT >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_MODIFY_NIC_VPORT_CONTEXT & 0xffu);
    in[15] |= 0x40u;
    in[256 + 38] = (uint8_t)(mtu >> 8);
    in[256 + 39] = (uint8_t)(mtu & 0xffu);
    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0 || out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: MODIFY_NIC_VPORT_CONTEXT(mtu=%u): rc=%d status=0x%02x syndrome=0x%08x\n",
                    (unsigned)mtu, rc, out[0], syndrome);
        return -1;
    }
    return 0;
}

/* 段階 13: vport の UC のアドレス表に自分の MAC を 1 つ登録する(VF 用)。SR-IOV の eSwitch(legacy)は VF の vport のこの表を見て
 * 転送の規則を作るので、登録しないと VF には何も届かない(Linux の VF ドライバも同じことをする)。
 * field_select.addresses_list = bit 0x1d -> byte15 の 0x04。context(in[256])の 0x785 から 3 bit = allowed_list_type(0 = UC)、
 * 0x794 から 12 bit = allowed_list_size、0x800 から current_uc_mac_address[](各 64 bit、後ろの 48 bit が MAC)*/
int mlx5_nic_vport_set_uc_mac(mlx5_dev_t *dev, const uint8_t mac[6]) {
    uint8_t in[256 + 264];
    for (unsigned i = 0; i < sizeof(in); i++) in[i] = 0;
    in[0] = (uint8_t)(MLX5_CMD_OP_MODIFY_NIC_VPORT_CONTEXT >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_MODIFY_NIC_VPORT_CONTEXT & 0xffu);
    in[15] |= 0x04u;
    in[256 + 243] = 1u;                       /* allowed_list_size = 1、allowed_list_type = 0(UC)*/
    for (unsigned i = 0; i < 6u; i++) in[256 + 256 + 2 + i] = mac[i];
    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0 || out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: MODIFY_NIC_VPORT_CONTEXT(uc の表): rc=%d status=0x%02x syndrome=0x%08x\n", rc, out[0], syndrome);
        return -1;
    }
    uart_printf("mlx5: vport の UC の表に %02x:%02x:%02x:%02x:%02x:%02x を登録\n", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return 0;
}

int mlx5_nic_vport_set_allmulti(mlx5_dev_t *dev, int on) {
    uint8_t in[516];
    for (unsigned i = 0; i < sizeof(in); i++) in[i] = 0;
    in[0] = (uint8_t)(MLX5_CMD_OP_MODIFY_NIC_VPORT_CONTEXT >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_MODIFY_NIC_VPORT_CONTEXT & 0xffu);
    /* field_select.promisc = bit27 -> byte15 の 0x10
     * (struct mlx5_ifc_modify_nic_vport_field_select_bits より) */
    in[15] |= 0x10u;
    /* nic_vport_context.promisc_mc = bit 0x781。context は in[256] からなので
     * 0x780/8 = 240 -> in[496]、bit0x781 は MSB から 1 番目 = 0x40。 */
    if (on) in[496] |= 0x40u;

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0 || out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: MODIFY_NIC_VPORT_CONTEXT(promisc_mc): rc=%d status=0x%02x "
                    "syndrome=0x%08x\n", rc, out[0], syndrome);
        return -1;
    }
    uart_printf("mlx5: MODIFY_NIC_VPORT_CONTEXT(promisc_mc=%d) ok\n", on ? 1 : 0);
    return 0;
}

static int mlx5_nic_vport_enable_roce(mlx5_dev_t *dev) {
    uint8_t in[516];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_MODIFY_NIC_VPORT_CONTEXT >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_MODIFY_NIC_VPORT_CONTEXT & 0xffu);
    in[15] |= 0x02u; // field_select.roce_en=1
    in[259] |= 0x01u; // nic_vport_context.roce_en=1

    /* **ユニキャストのローカルループバックは切らない。**
     * field_select.disable_uc_local_lb(bit20 -> byte14 の 0x08)と
     * nic_vport_context.disable_uc_local_lb(bit30 -> byte259 の 0x02)を
     * 立てると、QUERY_NIC_VPORT_CONTEXT の読み戻しで **確かに 1 になる**
     * (word0=0x01000003)。しかし PF0 -> PF1 の RoCEv2 は相変わらずワイヤに
     * 出ない。**書けているのに効かない**ので原因はここではない。
     * 同じことを繰り返さないための記録。 */

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5: MODIFY_NIC_VPORT_CONTEXT(roce_en): mlx5_cmd_exec failed rc=%d\n", rc);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: MODIFY_NIC_VPORT_CONTEXT(roce_en): command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }
    uart_printf("mlx5: MODIFY_NIC_VPORT_CONTEXT(roce_en=1) ok\n");
    mlx5_dump_nic_vport_context(dev, "roce_en 設定後");
    return 0;
}

/*=================================================================
 * RC QP を 1 本作る。必要な UAR/PD/MKey(rw+rr)/CQ もここでまとめて確保し、
 * roce_en も立てる。WQE/CQ の DMA アドレスは qp_index で 1 本目/2 本目を
 * 切り替える。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   qp       - 初期化する QP ハンドル
 *   qp_index - 0=admin 用、1=IO キュー用
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_cm_setup_rc()
 * ===============================================================*/
int mlx5_qp_create_rc(mlx5_dev_t *dev, mlx5_qp_t *qp, uint8_t qp_index) {
    return mlx5_qp_create_rc_ex(dev, qp, qp_index, 0u);
}

/* cs_req: requester scatter to CQE(qpc.cs_req、bit 0x630 = byte 198)。
 * 0x11 にすると、signaled な RDMA READ / ATOMIC の応答データ(32B まで)を
 * NIC がバッファではなく **CQE の先頭 32B に書く**(CQE の op_own bit2 が印)。
 * 書き込みが CQE 1 本で済む。Linux の mlx5_ib も sq_sig_all の QP では既定で
 * 0x11 にする(configure_requester_scat_cqe())。 */
int mlx5_qp_create_rc_ex(mlx5_dev_t *dev, mlx5_qp_t *qp, uint8_t qp_index, uint8_t cs_req) {
    if (mlx5_nic_vport_enable_roce(dev) != 0) {
        uart_printf("mlx5qp: MODIFY_NIC_VPORT_CONTEXT(roce_en) failed\n");
        return -1;
    }

    for (unsigned i = 0; i < sizeof(*qp); i++) {
        ((uint8_t *)qp)[i] = 0;
    }
    qp->in_use = 1;
    qp->gen = dev->bringup_generation;
    qp->qp_index = qp_index; // ゼロクリアの後で設定すること(前に設定すると消える)
    qp->local_psn = (uint32_t)(timer_now() & 0x00FFFFFFu); // 24bit PSN空間

    /* 途中で失敗したら、そこまでに取れたぶんを mlx5_qp_destroy() で返す
     * (qpn==0 でも残りを解放する実装になっている)。返さずに抜けると、
     * 失敗するたびに UAR/PD/MKey/CQ が積み上がる。 */
    if (mlx5_alloc_uar(dev, &qp->uarn) != 0) {
        uart_printf("mlx5qp: ALLOC_UAR failed\n");
        mlx5_qp_destroy(dev, qp);
        return -1;
    }
    if (mlx5_alloc_pd(dev, &qp->pdn) != 0) {
        uart_printf("mlx5qp: ALLOC_PD failed\n");
        mlx5_qp_destroy(dev, qp);
        return -1;
    }
    if (mlx5_create_mkey_pa_rw(dev, qp->pdn, &qp->mkey) != 0) {
        uart_printf("mlx5qp: CREATE_MKEY(rw) failed\n");
        mlx5_qp_destroy(dev, qp);
        return -1;
    }

    uint64_t cq_buf = mlx5_qp_cq_buf_addr(dev, qp);
    uint64_t cq_dbr = mlx5_qp_cq_dbr_addr(dev, qp);
    if (mlx5_create_cq(dev, qp->uarn, dev->eqn, cq_buf, cq_dbr, &qp->cqn) != 0) {
        uart_printf("mlx5qp: CREATE_CQ failed\n");
        mlx5_qp_destroy(dev, qp);
        return -1;
    }

    volatile uint8_t *wqe_buf = (volatile uint8_t *)(uintptr_t)mlx5_qp_wqe_addr(dev, qp);
    for (unsigned i = 0; i < MLX5_QP_WQE_BUF_SIZE; i++) {
        wqe_buf[i] = 0;
    }
    volatile uint8_t *dbr = (volatile uint8_t *)(uintptr_t)mlx5_qp_dbr_addr(dev, qp);
    for (unsigned i = 0; i < MLX5_QP_DBR_SIZE; i++) {
        dbr[i] = 0;
    }

    uint8_t in[24 + MLX5_QPC_BYTES + 8 + 4 + 4 + 8 * MLX5_QP_WQ_PAGES];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_QP & 0xffu);
    // qpc_ext=0, input_qpn=0(新規QP), opt_param_mask=0, ece=0のまま。

    uint8_t *qpc = &in[24];
    qpc[1] = MLX5_QP_ST_RC; // st(byte1)
    qpc[5] = (uint8_t)(qp->pdn >> 16);
    qpc[6] = (uint8_t)(qp->pdn >> 8);
    qpc[7] = (uint8_t)qp->pdn; // pd(byte5-7)
    qpc[8] = (uint8_t)((IB_MTU_1024 << 5) | (20u & 0x1Fu)); // mtu(pos0-2)|log_msg_max(pos3-7)=20
    qpc[9] = (uint8_t)((8u & 0xFu) << 3); // log_rq_size=8(256エントリ)、log_rq_stride=0(pos5-7)
    qpc[10] = (uint8_t)((9u & 0xFu) << 3); // log_sq_size=9(512 WQEBB)、no_sq=0
    qpc[26] |= 0x08u; // fre=1(bit 0xd4、fast registration enabled。UMR を投げるのに要る。Linux も全カーネル QP に立てる)
    qpc[13] = (uint8_t)(qp->uarn >> 16);
    qpc[14] = (uint8_t)(qp->uarn >> 8);
    qpc[15] = (uint8_t)qp->uarn; // uar_page(byte13-15)
    // log_page_size(byte20下位5bit)=0(4KBページ)のまま。
    qpc[125] = (uint8_t)(qp->cqn >> 16);
    qpc[126] = (uint8_t)(qp->cqn >> 8);
    qpc[127] = (uint8_t)qp->cqn; // cqn_snd(byte125-127)
    qpc[157] = (uint8_t)(qp->cqn >> 16);
    qpc[158] = (uint8_t)(qp->cqn >> 8);
    qpc[159] = (uint8_t)qp->cqn; // cqn_rcv(byte157-159)
    uint64_t dbr_pa = mlx5_dma_addr((volatile void *)(uintptr_t)dbr);
    for (unsigned b = 0; b < 8; b++) {
        qpc[160 + b] = (uint8_t)(dbr_pa >> (56 - 8 * b));
    } // dbr_addr(byte160-167)
    qpc[172] = (uint8_t)(MLX5_NON_ZERO_RQ & 0x07u); // rq_type(byte172下位3bit)
    qpc[198] = cs_req; // cs_req(bit 0x630)。0=従来どおりバッファへ

    // wq_umem_valid=0(既に全体ゼロ初期化済み、物理アドレスpas[]方式を使う)。
    unsigned pas_off = 24 + MLX5_QPC_BYTES + 8 + 4 + 4; // = 272
    /* **WQ 全体(RQ + SQ)を 4KB ページ単位で列挙する。** 以前は RQ の 1 枚と
     * SQ の 1 枚だけを渡していたので、SQ が 4KB を超えた時点で FW が CREATE_QP を
     * syndrome=0x002f50ca で拒否する(実機で踏んだ)。物理的に連続していなくても
     * ページごとにアドレスを引き直すので正しい。 */
    for (unsigned pg = 0; pg < MLX5_QP_WQ_PAGES; pg++) {
        uint64_t pa = mlx5_dma_addr((volatile void *)(uintptr_t)(wqe_buf + pg * 4096u));
        for (unsigned b = 0; b < 8; b++) {
            in[pas_off + pg * 8u + b] = (uint8_t)(pa >> (56 - 8 * b));
        }
    }

    uint8_t out[16 + 4];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5qp: CREATE_QP: mlx5_cmd_exec failed rc=%d\n", rc);
        mlx5_qp_destroy(dev, qp);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5qp: CREATE_QP: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        mlx5_qp_destroy(dev, qp);
        return -1;
    }
    qp->qpn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    dev->rcqp[mlx5_rcqp_slot(qp)].qpn = qp->qpn;
    uart_printf("mlx5qp: CREATE_QP ok: qpn=%u local_psn=%u cqn=%u pdn=%u uarn=%u mkey=0x%08x\n",
                qp->qpn, qp->local_psn, qp->cqn, qp->pdn, qp->uarn, qp->mkey);
    return 0;
}

/*=================================================================
 * RC QP を RST から INIT へ遷移させる。この FW では pd と
 * vhca_port_num だけを設定すること(rre/rwe/rae を含めると BAD_PARAM_ERR)。
 *
 * 引数:
 *   dev - 対象 HCA
 *   qp  - 対象 QP
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_cm_setup_rc()
 * ===============================================================*/
int mlx5_qp_modify_rst2init(mlx5_dev_t *dev, mlx5_qp_t *qp) {
    uint8_t in[24 + MLX5_QPC_BYTES + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_RST2INIT_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_RST2INIT_QP & 0xffu);
    in[9] = (uint8_t)(qp->qpn >> 16);
    in[10] = (uint8_t)(qp->qpn >> 8);
    in[11] = (uint8_t)qp->qpn;
    // opt_param_mask(in[16..19])=0のまま。

    uint8_t *qpc = &in[24];
    qpc[5] = (uint8_t)(qp->pdn >> 16);
    qpc[6] = (uint8_t)(qp->pdn >> 8);
    qpc[7] = (uint8_t)qp->pdn; // pd
    qpc[11] |= 0x10; // rlky=1 (bit0x5B、qpc.h確認済み) -- ib_qp.cの
    mlx5_ads_fill_roce(&qpc[24], NULL, NULL, 0, 0, 0); // vhca_port_num=1のみ

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5qp: RST2INIT_QP: mlx5_cmd_exec failed rc=%d\n", rc);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5qp: RST2INIT_QP: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }
    uart_printf("mlx5qp: RST2INIT_QP(qpn=%u) ok\n", qp->qpn);
    return 0;
}

/*=================================================================
 * RC QP を INIT から RTR へ遷移させる。相手 QPN・開始 PSN・path MTU と
 * RoCEv2 アドレスパスを設定する。**開始 PSN の向きに注意** -- 自分が受信に
 * 期待する PSN は自分が REQ/REP で宣言した値、送信に使う PSN は相手が
 * 宣言した値。
 *
 * 引数:
 *   dev              - 対象 HCA
 *   qp               - 対象 QP
 *   remote_qpn       - 相手の QPN
 *   remote_start_psn - 相手が宣言した開始 PSN
 *   remote_gid       - 相手 GID
 *   remote_mac       - 相手 MAC
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_cm_job_step()
 * ===============================================================*/
int mlx5_qp_modify_init2rtr(mlx5_dev_t *dev, mlx5_qp_t *qp, uint32_t remote_qpn,
                             const uint8_t remote_gid[16], const uint8_t remote_mac[6],
                             uint32_t remote_start_psn) {
    qp->remote_qpn = remote_qpn;
    for (unsigned i = 0; i < 16; i++) {
        qp->remote_gid[i] = remote_gid[i];
    }
    for (unsigned i = 0; i < 6; i++) {
        qp->remote_mac[i] = remote_mac[i];
    }
    qp->remote_psn = remote_start_psn;
    qp->remote_udp_sport = mlx5_calc_udp_sport(qp->qpn, remote_qpn);

    uint8_t in[24 + MLX5_QPC_BYTES + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_INIT2RTR_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_INIT2RTR_QP & 0xffu);
    in[9] = (uint8_t)(qp->qpn >> 16);
    in[10] = (uint8_t)(qp->qpn >> 8);
    in[11] = (uint8_t)qp->qpn;
    uint32_t optpar = 0x02u | 0x04u | 0x08u | 0x10u; // RRE|RAE|RWE|PKEY_INDEX
    in[16] = (uint8_t)(optpar >> 24);
    in[17] = (uint8_t)(optpar >> 16);
    in[18] = (uint8_t)(optpar >> 8);
    in[19] = (uint8_t)optpar;

    uint8_t *qpc = &in[24];
    qpc[5] = (uint8_t)(qp->pdn >> 16);
    qpc[6] = (uint8_t)(qp->pdn >> 8);
    qpc[7] = (uint8_t)qp->pdn; // pd
    uint8_t mtu_val = qp->path_mtu;
    if (mtu_val < 1u || mtu_val > 5u) mtu_val = IB_MTU_1024; // 1=256..5=4096、範囲外は1024
    qpc[8] = (uint8_t)((mtu_val << 5) | (20u & 0x1Fu)); // mtu(pos0-2)|log_msg_max(pos3-7)
    qpc[21] = (uint8_t)(remote_qpn >> 16);
    qpc[22] = (uint8_t)(remote_qpn >> 8);
    qpc[23] = (uint8_t)remote_qpn; // remote_qpn(byte21-23)
    /* log_rra_max(= IBTA の max_dest_rd_atomic、responder として同時に受け付ける
     * RDMA_READ 数)は **INIT2RTR で設定する**。Linux の mlx5_ib_modify_qp() も
     * IB_QP_MAX_DEST_RD_ATOMIC を INIT2RTR でのみ受け付ける(RTR2RTS で書いても
     * FW は保持しない)。ここが未設定だと相手が 2 本目以降の RDMA_READ を投げた
     * 瞬間に REMOTE_INVAL_REQ_ERR(syndrome=0x12)を返してしまう。 */
    {
        uint8_t log_rra = dev->log_max_ra_res_qp;
        if (log_rra > 4u) log_rra = 4u; // フィールド幅は3bit(0-7)、実用上16本で十分
        qpc[145] = (uint8_t)(log_rra << 5); // log_rra_max(pos0-2)
    }
    qpc[148] = (uint8_t)(12u & 0x1Fu); // min_rnr_nak(pos3-7)=12
    qpc[149] = (uint8_t)(qp->local_psn >> 16);
    qpc[150] = (uint8_t)(qp->local_psn >> 8);
    qpc[151] = (uint8_t)qp->local_psn; // next_rcv_psn(byte149-151) = 自分がREQ/REPで宣言した値
    mlx5_ads_fill_roce(&qpc[24], remote_gid, remote_mac, qp->remote_udp_sport, 1, 0);

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5qp: INIT2RTR_QP: mlx5_cmd_exec failed rc=%d\n", rc);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5qp: INIT2RTR_QP: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }
    uart_printf("mlx5qp: INIT2RTR_QP(qpn=%u) ok: remote_qpn=%u remote_start_psn=%u udp_sport=%u\n",
                qp->qpn, remote_qpn, remote_start_psn, qp->remote_udp_sport);
    return 0;
}

/*=================================================================
 * この HCA が同時に扱える RDMA_READ の数を返す(general cap の
 * log_max_ra_req_qp[initiator として発行できる数] と
 * log_max_ra_res_qp[responder として受け付けられる数]の小さい方)。
 * PF0<->PF1 ループバックでは両端が同じカードなので min で足りる。
 * 実測ではどちらも 4 = 16 本。
 *
 * 引数:
 *   dev - 対象 HCA
 * 戻り値:
 *   同時 RDMA_READ 数
 * コール元:
 *   mlx5_qp_modify_rtr2rts(), nvmet_rdma_job_step()
 * ===============================================================*/
uint32_t mlx5_qp_max_concurrent_rdma_read(mlx5_dev_t *dev) {
    uint8_t log_v = dev->log_max_ra_req_qp;
    if (dev->log_max_ra_res_qp < log_v) log_v = dev->log_max_ra_res_qp;
    if (log_v > 4u) log_v = 4u;
    return 1u << log_v;
}

/*=================================================================
 * RC QP を RTR から RTS へ遷移させる。rre/rwe(リモート RDMA アクセス許可)
 * と log_rra_max はこの遷移で設定する -- INIT2RTR で書いても FW は保持しない。
 *
 * 引数:
 *   dev - 対象 HCA
 *   qp  - 対象 QP
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_cm_job_step()
 * ===============================================================*/
int mlx5_qp_modify_rtr2rts(mlx5_dev_t *dev, mlx5_qp_t *qp) {
    uint8_t in[24 + MLX5_QPC_BYTES + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_RTR2RTS_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_RTR2RTS_QP & 0xffu);
    in[9] = (uint8_t)(qp->qpn >> 16);
    in[10] = (uint8_t)(qp->qpn >> 8);
    in[11] = (uint8_t)qp->qpn;
    uint32_t optpar = 0x02u | 0x04u | 0x08u | 0x400u | 0x40u; // RRE|RAE|RWE|PM_STATE|RNR_TIMEOUT
    in[16] = (uint8_t)(optpar >> 24);
    in[17] = (uint8_t)(optpar >> 16);
    in[18] = (uint8_t)(optpar >> 8);
    in[19] = (uint8_t)optpar;

    uint8_t *qpc = &in[24];
    qpc[2] = (uint8_t)(MLX5_QP_PM_MIGRATED << 3); // pm_state(pos3-4)
    uint8_t log_rra = dev->log_max_ra_res_qp;
    if (log_rra > 4u) log_rra = 4u; // qpc[145]のフィールド幅は3bit(0-7)
    uint8_t log_sra = 0;
    { // mlx5_qp_max_concurrent_rdma_read()と同じmin(req,res)クランプを
      // 対数のまま計算(log2(その関数の戻り値)相当)。
        uint32_t v = mlx5_qp_max_concurrent_rdma_read(dev);
        while ((1u << log_sra) < v && log_sra < 4u) log_sra++;
    }
    qpc[145] = (uint8_t)(log_rra << 5); // log_rra_max
    qpc[146] = 0xC0u; // rre|rwe = 1,1 (rae=0)
    qpc[113] = (uint8_t)((log_sra << 5) | (7u & 0x07u)); // log_sra_max(pos0-2)|retry_count=7(pos5-7)
    qpc[114] = (uint8_t)(7u << 5); // rnr_retry=7(pos0-2、7=infinite retry、IBTA仕様)
    qpc[121] = (uint8_t)(qp->remote_psn >> 16);
    qpc[122] = (uint8_t)(qp->remote_psn >> 8);
    qpc[123] = (uint8_t)qp->remote_psn; // next_send_psn(byte121-123) = 相手がREQ/REPで宣言した値
    mlx5_ads_fill_roce(&qpc[24], NULL, NULL, 0, 0, 1); // ack_timeout/vhca_port_numのみ

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5qp: RTR2RTS_QP: mlx5_cmd_exec failed rc=%d\n", rc);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5qp: RTR2RTS_QP: command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }
    uart_printf("mlx5qp: RTR2RTS_QP(qpn=%u) ok -- QP should now be RTS\n", qp->qpn);
    return 0;
}

/*=================================================================
 * QUERY_QP で QP の RQ/SQ が実際に何 WQE 処理したかを読む(HW 側と
 * ソフトウェア側のカウンタを突き合わせ、詰まりの所在を切り分ける診断用)。
 *
 * 引数:
 *   dev - 対象 HCA
 *   qp  - 対象 QP
 *   out_hw_rq / out_sw_rq - RQ の HW/SW カウンタ
 *   out_hw_sq / out_sw_sq - SQ の HW/SW カウンタ
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   nvme_rdma_connect_job_step(), nvmet_rdma_job_step()
 * ===============================================================*/
int mlx5_qp_query_counters(mlx5_dev_t *dev, mlx5_qp_t *qp, uint32_t *out_hw_rq, uint32_t *out_sw_rq,
                            uint16_t *out_hw_sq, uint16_t *out_sw_sq) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_QUERY_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_QUERY_QP & 0xffu);
    in[9] = (uint8_t)(qp->qpn >> 16);
    in[10] = (uint8_t)(qp->qpn >> 8);
    in[11] = (uint8_t)qp->qpn;

    uint8_t out[24 + MLX5_QPC_BYTES];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }
    if (out[0] != 0) {
        return -1;
    }
    const uint8_t *qpc = &out[24];
    if (out_hw_sq) {
        *out_hw_sq = (uint16_t)(((uint16_t)qpc[180] << 8) | qpc[181]);
    }
    if (out_sw_sq) {
        *out_sw_sq = (uint16_t)(((uint16_t)qpc[182] << 8) | qpc[183]);
    }
    if (out_hw_rq) {
        *out_hw_rq = ((uint32_t)qpc[184] << 24) | ((uint32_t)qpc[185] << 16) |
                     ((uint32_t)qpc[186] << 8) | qpc[187];
    }
    if (out_sw_rq) {
        *out_sw_rq = ((uint32_t)qpc[188] << 24) | ((uint32_t)qpc[189] << 16) |
                     ((uint32_t)qpc[190] << 8) | qpc[191];
    }
    return 0;
}

/* 解放系の opcode。値は include/linux/mlx5/mlx5_ifc.h の enum mlx5_cmd_opcode で
 * 確認済み(推測ではない)。入力構造体もすべて 16 バイトで同じ形をしていて、
 * byte9-11 に 24bit のオブジェクト ID を置く。 */
#define MLX5_CMD_OP_DESTROY_MKEY 0x202u
#define MLX5_CMD_OP_DESTROY_CQ   0x401u
#define MLX5_CMD_OP_DEALLOC_PD   0x801u
#define MLX5_CMD_OP_DEALLOC_UAR  0x803u

/*=================================================================
 * 「16 バイト入力・byte9-11 に 24bit の ID」という共通の形をした解放コマンドを
 * 実行する(DESTROY_MKEY / DESTROY_CQ / DEALLOC_PD / DEALLOC_UAR)。
 *
 * 失敗しても致命的にはしない。切断経路から呼ばれるので、ここでブロックしたり
 * 中断したりすると「後始末でハングする」パターンになる。
 *
 * 引数:
 *   dev    - 対象 HCA
 *   opcode - コマンド opcode
 *   id     - 解放するオブジェクトの 24bit ID
 *   name   - ログ表示用の名前
 * 戻り値:
 *   0=成功、-1=失敗(ログは出す)
 * コール元:
 *   mlx5_qp_destroy()
 * ===============================================================*/
static int mlx5_destroy_obj24(mlx5_dev_t *dev, uint16_t opcode, uint32_t id, const char *name) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(opcode >> 8);
    in[1] = (uint8_t)(opcode & 0xffu);
    in[9]  = (uint8_t)(id >> 16);
    in[10] = (uint8_t)(id >> 8);
    in[11] = (uint8_t)id;

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5: %s(id=%u): mlx5_cmd_exec failed rc=%d\n", name, id, rc);
        return -1;
    }
    if (out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: %s(id=%u): status=0x%02x syndrome=0x%08x\n",
                    name, id, out[0], syndrome);
        return -1;
    }
    return 0;
}

/*=================================================================
 * QP と、その QP のために確保した FW 側リソースをまとめて解放する。
 *
 * `mlx5_qp_create_rc()` / `mlx5_qp_create_ud_common()` は QP 1 本につき
 * UAR / PD / MKey / CQ も確保する。以前は DESTROY_QP しか発行しておらず、
 * **作り直すたびに 4 種類のリソースが積み上がっていた**(実測: qploop で
 * 252 回まわすと cqn 19->286 / pdn 18->269 / uarn 17->268 と単調増加し、
 * 再利用がゼロだった)。十分に繰り返せば確保が失敗する。
 *
 * 解放順は依存の逆順で QP -> MKey -> CQ -> PD -> UAR。MKey は PD に属し、
 * CQ は UAR を参照するので、PD/UAR を先に返してはいけない。
 *
 * **`mlx5_hca_bringup()` が作る Ethernet 用の資源(EQ/PD/MKey/CQ/TIS/RQ/TIR/
 * SQ/フローテーブル)は対象外。** あちらはプロセス生存中ずっと使う。
 *
 * 途中で失敗してもログを出して続行し、最後にハンドルをゼロクリアする
 * (二重解放を防ぐ。呼び出し元は切断経路なので、ここで止まると後始末が
 * ハングする)。
 *
 * 引数:
 *   dev - 対象 HCA
 *   qp  - 解放する QP
 * 戻り値:
 *   0=すべて成功、-1=どれかが失敗(QP 自体の解放失敗も含む)
 * コール元:
 *   nvmer_destroy_qp_if_valid(), nvmetr_destroy_qp_if_valid(), shell_qploop()
 * ===============================================================*/
/*=================================================================
 * QP の署名 mkey(KLM、bsf_en、free の状態で作る)と PSV(mem / wire)を MLX5_SIG_POOL 組作る。
 * Linux の mlx5_alloc_integrity_descs() と同じ形(PSV は CREATE_PSV で 2 つずつ)。
 * 引数: dev / qp - 対象(qp->pdn の PD に作る)
 * 戻り値: 0 = 作った / -1 = 失敗(作ったものは返す)
 * コール元: mlx5_sig_get()(初めて使うとき)
 * ===============================================================*/
int mlx5_sig_pool_create(mlx5_dev_t *dev, mlx5_qp_t *qp) {
    for (unsigned i = 0; i < MLX5_SIG_POOL; i++) {
        uint8_t in[16] = {0}, out[32] = {0};
        in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_PSV >> 8);
        in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_PSV & 0xffu);
        in[8] = (uint8_t)(2u << 4);   /* num_psv = 2 */
        in[9] = (uint8_t)(qp->pdn >> 16); in[10] = (uint8_t)(qp->pdn >> 8); in[11] = (uint8_t)qp->pdn;
        if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0 || out[0] != 0) {
            uart_printf("mlx5: CREATE_PSV 失敗 status=0x%02x syndrome=0x%02x%02x%02x%02x\n", out[0], out[4], out[5], out[6], out[7]);
            mlx5_sig_pool_destroy(dev, qp);
            return -1;
        }
        qp->sig[i].psv_mem  = ((uint32_t)out[17] << 16) | ((uint32_t)out[18] << 8) | out[19];
        qp->sig[i].psv_wire = ((uint32_t)out[21] << 16) | ((uint32_t)out[22] << 8) | out[23];

        uint8_t mi[272] = {0}, mo[16] = {0};
        mi[0] = (uint8_t)(MLX5_CMD_OP_CREATE_MKEY >> 8);
        mi[1] = (uint8_t)(MLX5_CMD_OP_CREATE_MKEY & 0xffu);
        uint8_t *mkc = &mi[16];
        mkc[0]  = 0x40u;          /* free = 1 */
        mkc[2]  = 0x80u | 0x08u | 0x04u | 0x02u;   /* umr_en / lw / lr / access_mode_1_0 = 2(KLM) */
        mkc[4] = 0xFFu; mkc[5] = 0xFFu; mkc[6] = 0xFFu;   /* qpn = 0xFFFFFF */
        mkc[12] = 0x40u;          /* bsf_en = 1 */
        mkc[13] = (uint8_t)(qp->pdn >> 16); mkc[14] = (uint8_t)(qp->pdn >> 8); mkc[15] = (uint8_t)qp->pdn;
        mkc[35] = 4u;             /* bsf_octword_size = 4 */
        mkc[55] = 4u;             /* translations_octword_size = 4(strided block の 3 octword を 64 バイトへ揃える) */
        if (mlx5_cmd_exec(dev, mi, sizeof(mi), mo, sizeof(mo)) != 0 || mo[0] != 0) {
            uart_printf("mlx5: CREATE_MKEY(署名) 失敗 status=0x%02x syndrome=0x%02x%02x%02x%02x\n", mo[0], mo[4], mo[5], mo[6], mo[7]);
            mlx5_sig_pool_destroy(dev, qp);
            return -1;
        }
        qp->sig[i].mkey = (((uint32_t)mo[9] << 16) | ((uint32_t)mo[10] << 8) | mo[11]) << 8;
        qp->sig[i].in_use = qp->sig[i].used = qp->sig[i].err = 0;
        qp->sig[i].sigerr = 1;    /* Linux と同じく「次の UMR で SIGERR を有効にする」(++sigerr_count) */
    }
    return 0;
}

/*=================================================================
 * 署名 mkey と PSV を返す(mlx5_qp_destroy() の中、PD を返す前)。
 * 引数: dev / qp - 対象
 * 戻り値: なし
 * コール元: mlx5_qp_destroy()、mlx5_sig_pool_create() の失敗
 * ===============================================================*/
void mlx5_sig_pool_destroy(mlx5_dev_t *dev, mlx5_qp_t *qp) {
    for (unsigned i = 0; i < MLX5_SIG_POOL; i++) {
        if (qp->sig[i].mkey) (void)mlx5_destroy_obj24(dev, MLX5_CMD_OP_DESTROY_MKEY, qp->sig[i].mkey >> 8, "DESTROY_MKEY(署名)");
        if (qp->sig[i].psv_mem) (void)mlx5_destroy_obj24(dev, MLX5_CMD_OP_DESTROY_PSV, qp->sig[i].psv_mem, "DESTROY_PSV");
        if (qp->sig[i].psv_wire) (void)mlx5_destroy_obj24(dev, MLX5_CMD_OP_DESTROY_PSV, qp->sig[i].psv_wire, "DESTROY_PSV");
        qp->sig[i].mkey = qp->sig[i].psv_mem = qp->sig[i].psv_wire = 0;
        qp->sig[i].in_use = 0;
    }
    qp->sig_state = 0;
}

int mlx5_qp_destroy(mlx5_dev_t *dev, mlx5_qp_t *qp) {
    int failed = 0;

    /* **HCA を作り直す前に作った QP には何も出さない**(R5)。FLR の後の FW にはもう無く、同じ番号が
     * 作り直した後の別の物(Ethernet の CQ や別の接続の QP)を指していることがある。記録だけ消す。 */
    if (qp->gen != dev->bringup_generation) {
        for (unsigned i = 0; i < sizeof(*qp); i++) ((uint8_t *)qp)[i] = 0;
        return 0;
    }

    if (qp->qpn != 0 && dev->rcqp[mlx5_rcqp_slot(qp)].qpn == qp->qpn) dev->rcqp[mlx5_rcqp_slot(qp)].qpn = 0;

    if (qp->qpn != 0) {
        if (mlx5_destroy_obj24(dev, MLX5_CMD_OP_DESTROY_QP, qp->qpn, "DESTROY_QP") != 0) {
            failed = 1;
        }
    }
    mlx5_sig_pool_destroy(dev, qp);   /* 署名 mkey は QP の PD に属するので PD より先に */
    if (qp->mkey != 0) {
        /* CREATE_MKEY は mkey_index を返し、mlx5_create_mkey_pa*() が
         * `index << 8` を mkey として保持している。DESTROY_MKEY が取るのは
         * インデックスの方なので 8bit 戻す。 */
        if (mlx5_destroy_obj24(dev, MLX5_CMD_OP_DESTROY_MKEY, qp->mkey >> 8, "DESTROY_MKEY") != 0) {
            failed = 1;
        }
    }
    if (qp->cqn != 0) {
        if (mlx5_destroy_obj24(dev, MLX5_CMD_OP_DESTROY_CQ, qp->cqn, "DESTROY_CQ") != 0) {
            failed = 1;
        }
    }
    if (qp->pdn != 0) {
        if (mlx5_destroy_obj24(dev, MLX5_CMD_OP_DEALLOC_PD, qp->pdn, "DEALLOC_PD") != 0) {
            failed = 1;
        }
    }
    if (qp->uarn != 0) {
        if (mlx5_destroy_obj24(dev, MLX5_CMD_OP_DEALLOC_UAR, qp->uarn, "DEALLOC_UAR") != 0) {
            failed = 1;
        }
    }

    qp->in_use = 0;
    qp->qpn  = 0;
    qp->mkey = 0;
    qp->cqn  = 0;
    qp->pdn  = 0;
    qp->uarn = 0;
    return failed ? -1 : 0;
}

#define MLX5_QP_ST_UD  0x2u // include/linux/mlx5/qp.hのenumで確認済み
#define MLX5_QP_ST_QP1 0x8u // 同、drivers/infiniband/hw/mlx5/qp.cの
#define MLX5_QP1_QKEY  0x80010000u // include/rdma/ib_mad.hのIB_QP1_QKEY。

/*=================================================================
 * UD / GSI QP を 1 本作る共通実装(service type だけが違う)。RC 同様に
 * UAR/PD/MKey/CQ の確保と roce_en も行う。
 *
 * 引数:
 *   dev - 対象 HCA
 *   qp  - 初期化する QP ハンドル
 *   st  - service type(UD か QP1)
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_qp_create_gsi()
 * ===============================================================*/
static int mlx5_qp_create_ud_common(mlx5_dev_t *dev, mlx5_qp_t *qp, uint8_t st) {
    if (mlx5_nic_vport_enable_roce(dev) != 0) {
        uart_printf("mlx5qp: MODIFY_NIC_VPORT_CONTEXT(roce_en) failed\n");
        return -1;
    }

    for (unsigned i = 0; i < sizeof(*qp); i++) {
        ((uint8_t *)qp)[i] = 0;
    }
    qp->in_use = 1;
    qp->gen = dev->bringup_generation;
    qp->local_psn = (uint32_t)(timer_now() & 0x00FFFFFFu);

    /* RC 側と同じく、途中で失敗したらそこまでに取れたぶんを返す。 */
    if (mlx5_alloc_uar(dev, &qp->uarn) != 0) {
        uart_printf("mlx5qp: ALLOC_UAR failed\n");
        mlx5_qp_destroy(dev, qp);
        return -1;
    }
    if (mlx5_alloc_pd(dev, &qp->pdn) != 0) {
        uart_printf("mlx5qp: ALLOC_PD failed\n");
        mlx5_qp_destroy(dev, qp);
        return -1;
    }
    if (mlx5_create_mkey_pa_rw(dev, qp->pdn, &qp->mkey) != 0) {
        uart_printf("mlx5qp: CREATE_MKEY(rw) failed\n");
        mlx5_qp_destroy(dev, qp);
        return -1;
    }

    uint64_t cq_buf = (uint64_t)dev->gsi_cq_buf_cpu;
    uint64_t cq_dbr = (uint64_t)dev->gsi_cq_dbr_cpu;
    if (mlx5_create_cq(dev, qp->uarn, dev->eqn, cq_buf, cq_dbr, &qp->cqn) != 0) {
        uart_printf("mlx5qp: CREATE_CQ failed\n");
        mlx5_qp_destroy(dev, qp);
        return -1;
    }

    volatile uint8_t *wqe_buf = (volatile uint8_t *)(uintptr_t)(uint64_t)dev->gsi_wqe_cpu;
    for (unsigned i = 0; i < MLX5_GSI_WQE_BUF_SIZE; i++) {
        wqe_buf[i] = 0;
    }
    volatile uint8_t *dbr = (volatile uint8_t *)(uintptr_t)(uint64_t)dev->gsi_dbr_cpu;
    for (unsigned i = 0; i < MLX5_GSI_DBR_SIZE; i++) {
        dbr[i] = 0;
    }

    uint8_t in[24 + MLX5_QPC_BYTES + 8 + 4 + 4 + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_QP & 0xffu);

    uint8_t *qpc = &in[24];
    qpc[1] = st; // st(byte1) -- mlx5_qp_create_rc()との本質的な違いはここだけ
    qpc[5] = (uint8_t)(qp->pdn >> 16);
    qpc[6] = (uint8_t)(qp->pdn >> 8);
    qpc[7] = (uint8_t)qp->pdn; // pd(byte5-7)
    qpc[8] = (uint8_t)((IB_MTU_1024 << 5) | (20u & 0x1Fu)); // mtu|log_msg_max
    qpc[9] = (uint8_t)((8u & 0xFu) << 3); // log_rq_size=8(256エントリ)
    qpc[10] = (uint8_t)((6u & 0xFu) << 3); // log_sq_size=6(64 WQEBB)
    qpc[13] = (uint8_t)(qp->uarn >> 16);
    qpc[14] = (uint8_t)(qp->uarn >> 8);
    qpc[15] = (uint8_t)qp->uarn; // uar_page(byte13-15)
    qpc[125] = (uint8_t)(qp->cqn >> 16);
    qpc[126] = (uint8_t)(qp->cqn >> 8);
    qpc[127] = (uint8_t)qp->cqn; // cqn_snd(byte125-127)
    qpc[157] = (uint8_t)(qp->cqn >> 16);
    qpc[158] = (uint8_t)(qp->cqn >> 8);
    qpc[159] = (uint8_t)qp->cqn; // cqn_rcv(byte157-159)
    uint64_t dbr_pa = mlx5_dma_addr((volatile void *)(uintptr_t)dbr);
    for (unsigned b = 0; b < 8; b++) {
        qpc[160 + b] = (uint8_t)(dbr_pa >> (56 - 8 * b));
    } // dbr_addr(byte160-167)
    qpc[172] = (uint8_t)(MLX5_NON_ZERO_RQ & 0x07u); // rq_type

    unsigned pas_off = 24 + MLX5_QPC_BYTES + 8 + 4 + 4; // = 272
    uint64_t rq_pa = mlx5_dma_addr((volatile void *)(uintptr_t)wqe_buf);
    uint64_t sq_pa = mlx5_dma_addr((volatile void *)(uintptr_t)(wqe_buf + 4096));
    for (unsigned b = 0; b < 8; b++) {
        in[pas_off + b] = (uint8_t)(rq_pa >> (56 - 8 * b));
        in[pas_off + 8 + b] = (uint8_t)(sq_pa >> (56 - 8 * b));
    }

    uint8_t out[16 + 4];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5qp: CREATE_QP(st=0x%x): mlx5_cmd_exec failed rc=%d\n", st, rc);
        mlx5_qp_destroy(dev, qp);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5qp: CREATE_QP(st=0x%x): command status=0x%02x syndrome=0x%08x\n",
                    st, status, syndrome);
        mlx5_qp_destroy(dev, qp);
        return -1;
    }
    qp->qpn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    uart_printf("mlx5qp: CREATE_QP(st=0x%x) ok: qpn=%u local_psn=%u cqn=%u pdn=%u uarn=%u mkey=0x%08x\n",
                st, qp->qpn, qp->local_psn, qp->cqn, qp->pdn, qp->uarn, qp->mkey);
    return 0;
}

/*=================================================================
 * GSI(QP1 相当)QP を作る薄いラッパ。
 *
 * 引数:
 *   dev - 対象 HCA
 *   qp  - 初期化する QP ハンドル
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_cm_setup_gsi()
 * ===============================================================*/
int mlx5_qp_create_gsi(mlx5_dev_t *dev, mlx5_qp_t *qp) {
    return mlx5_qp_create_ud_common(dev, qp, MLX5_QP_ST_QP1);
}

/*=================================================================
 * UD/GSI QP を RST から INIT へ遷移させる。
 *
 * 引数:
 *   dev  - 対象 HCA
 *   qp   - 対象 QP
 *   qkey - このキューの Q_Key
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_cm_setup_gsi()
 * ===============================================================*/
int mlx5_qp_modify_rst2init_ud(mlx5_dev_t *dev, mlx5_qp_t *qp, uint32_t qkey) {
    qp->qkey = qkey;
    uint8_t in[24 + MLX5_QPC_BYTES + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_RST2INIT_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_RST2INIT_QP & 0xffu);
    in[9] = (uint8_t)(qp->qpn >> 16);
    in[10] = (uint8_t)(qp->qpn >> 8);
    in[11] = (uint8_t)qp->qpn;

    uint8_t *qpc = &in[24];
    qpc[5] = (uint8_t)(qp->pdn >> 16);
    qpc[6] = (uint8_t)(qp->pdn >> 8);
    qpc[7] = (uint8_t)qp->pdn; // pd
    qpc[11] |= 0x10; // rlky=1(RCと同じ、カーネルモードQPとして常に立てる)
    mlx5_ads_fill_roce(&qpc[24], NULL, NULL, 0, 0, 0); // vhca_port_num=1のみ
    qpc[168] = (uint8_t)(qkey >> 24);
    qpc[169] = (uint8_t)(qkey >> 16);
    qpc[170] = (uint8_t)(qkey >> 8);
    qpc[171] = (uint8_t)qkey; // q_key(byte168-171)

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5qp: RST2INIT_QP(ud): mlx5_cmd_exec failed rc=%d\n", rc);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5qp: RST2INIT_QP(ud): command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }
    uart_printf("mlx5qp: RST2INIT_QP(ud, qpn=%u) ok, qkey=0x%08x\n", qp->qpn, qkey);
    return 0;
}

/*=================================================================
 * UD/GSI QP を INIT から RTR へ遷移させる。UD は相手情報を QPC ではなく
 * 送信 WQE の AV に載せるため、ここでは path 情報を設定しない。
 *
 * 引数:
 *   dev - 対象 HCA
 *   qp  - 対象 QP
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_cm_setup_gsi()
 * ===============================================================*/
int mlx5_qp_modify_init2rtr_ud(mlx5_dev_t *dev, mlx5_qp_t *qp) {
    uint8_t in[24 + MLX5_QPC_BYTES + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_INIT2RTR_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_INIT2RTR_QP & 0xffu);
    in[9] = (uint8_t)(qp->qpn >> 16);
    in[10] = (uint8_t)(qp->qpn >> 8);
    in[11] = (uint8_t)qp->qpn;
    uint32_t optpar = 0x10u | 0x20u; // PKEY_INDEX|Q_KEY
    in[16] = (uint8_t)(optpar >> 24);
    in[17] = (uint8_t)(optpar >> 16);
    in[18] = (uint8_t)(optpar >> 8);
    in[19] = (uint8_t)optpar;

    uint8_t *qpc = &in[24];
    qpc[5] = (uint8_t)(qp->pdn >> 16);
    qpc[6] = (uint8_t)(qp->pdn >> 8);
    qpc[7] = (uint8_t)qp->pdn; // pd
    qpc[8] = (uint8_t)((IB_MTU_1024 << 5) | (20u & 0x1Fu)); // mtu|log_msg_max
    mlx5_ads_fill_roce(&qpc[24], NULL, NULL, 0, 0, 0); // vhca_port_num=1のみ
    qpc[168] = (uint8_t)(qp->qkey >> 24);
    qpc[169] = (uint8_t)(qp->qkey >> 16);
    qpc[170] = (uint8_t)(qp->qkey >> 8);
    qpc[171] = (uint8_t)qp->qkey; // q_key -- 念のため再送(フェーズc教訓)

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5qp: INIT2RTR_QP(ud): mlx5_cmd_exec failed rc=%d\n", rc);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5qp: INIT2RTR_QP(ud): command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }
    uart_printf("mlx5qp: INIT2RTR_QP(ud, qpn=%u) ok\n", qp->qpn);
    return 0;
}

/*=================================================================
 * UD/GSI QP を RTR から RTS へ遷移させる。
 *
 * 引数:
 *   dev - 対象 HCA
 *   qp  - 対象 QP
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   rdma_cm_setup_gsi()
 * ===============================================================*/
int mlx5_qp_modify_rtr2rts_ud(mlx5_dev_t *dev, mlx5_qp_t *qp) {
    uint8_t in[24 + MLX5_QPC_BYTES + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_RTR2RTS_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_RTR2RTS_QP & 0xffu);
    in[9] = (uint8_t)(qp->qpn >> 16);
    in[10] = (uint8_t)(qp->qpn >> 8);
    in[11] = (uint8_t)qp->qpn;
    // opt_param_mask(in[16..19])=0のまま。

    uint8_t *qpc = &in[24];
    qpc[121] = (uint8_t)(qp->local_psn >> 16);
    qpc[122] = (uint8_t)(qp->local_psn >> 8);
    qpc[123] = (uint8_t)qp->local_psn; // next_send_psn(byte121-123)

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        uart_printf("mlx5qp: RTR2RTS_QP(ud): mlx5_cmd_exec failed rc=%d\n", rc);
        return rc;
    }
    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5qp: RTR2RTS_QP(ud): command status=0x%02x syndrome=0x%08x\n", status, syndrome);
        return -1;
    }
    uart_printf("mlx5qp: RTR2RTS_QP(ud, qpn=%u) ok -- QP should now be RTS\n", qp->qpn);
    return 0;
}

#define MLX5_CMD_OP_SET_FLOW_TABLE_ROOT  0x92fu
#define MLX5_CMD_OP_CREATE_FLOW_TABLE    0x930u
#define MLX5_CMD_OP_DESTROY_FLOW_TABLE   0x931u
#define MLX5_CMD_OP_DESTROY_FLOW_GROUP   0x934u
#define MLX5_CMD_OP_DELETE_FLOW_TABLE_ENTRY 0x938u
#define MLX5_CMD_OP_CREATE_FLOW_GROUP    0x933u
#define MLX5_CMD_OP_SET_FLOW_TABLE_ENTRY 0x936u

#define MLX5_FLOW_TABLE_TYPE_NIC_RX          0u
#define MLX5_FLOW_TABLE_TYPE_NIC_TX          1u  /* enum mlx5_flow_table_type より */
#define MLX5_IFC_FLOW_DESTINATION_TYPE_TIR   2u
#define MLX5_FLOW_CONTEXT_ACTION_FWD_DEST    0x4u
#define MLX5_FLOW_CONTEXT_ACTION_ALLOW       0x1u  /* enum より(素通し)*/

/*=================================================================
 * CREATE_FLOW_TABLE で NIC RX のフローテーブルを作る。
 *
 * 引数:
 *   dev          - 対象 HCA
 *   out_table_id - テーブル ID の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_create_flow_table_nic_rx(mlx5_dev_t *dev, uint32_t *out_table_id) {
    uint8_t in[64];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_FLOW_TABLE >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_FLOW_TABLE & 0xffu);
    in[16] = (uint8_t)MLX5_FLOW_TABLE_TYPE_NIC_RX;

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_FLOW_TABLE: command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }

    if (out_table_id) {
        *out_table_id = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

/*=================================================================
 * この装置がどのフローテーブル型を作れるかを実際に試して確かめる。
 *
 * **cap ビットのオフセットを手で数えるより、作ってみて FW の返事を見るほうが
 * 確実。** table_type は create_flow_table_in の byte16(bit 0x80)の 1 バイト
 * (struct mlx5_ifc_create_flow_table_in_bits より)。成功したものは
 * DESTROY_FLOW_TABLE(0x931、table_type=byte16 / table_id=byte21-23)で返す。
 *
 * 引数:
 *   dev / label - 対象 HCA とログ用の名前
 * コール元:
 *   shell_dispatch()(ftprobe)
 * ===============================================================*/
void mlx5_probe_flow_table_types(mlx5_dev_t *dev, const char *label) {
    static const char *names[] = {"NIC_RX", "NIC_TX", "ESW_EGRESS_ACL",
                                  "ESW_INGRESS_ACL", "FDB", "SNIFFER_RX", "SNIFFER_TX"};
    for (unsigned t = 0; t < 7u; t++) {
        uint8_t in[64] = {0};
        in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_FLOW_TABLE >> 8);
        in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_FLOW_TABLE & 0xffu);
        in[16] = (uint8_t)t;

        uint8_t out[16] = {0};
        int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
        if (rc != 0) {
            uart_printf("ftprobe[%s] type=%u %-16s cmd_exec 失敗 rc=%d\n", label, t, names[t], rc);
            continue;
        }
        if (out[0] != 0) {
            uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                                 ((uint32_t)out[6] << 8) | out[7];
            uart_printf("ftprobe[%s] type=%u %-16s 非対応 status=0x%02x syndrome=0x%08x\n",
                        label, t, names[t], out[0], syndrome);
            continue;
        }
        uint32_t table_id = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
        uart_printf("ftprobe[%s] type=%u %-16s **作成できた** table_id=%u\n",
                    label, t, names[t], table_id);

        uint8_t din[64] = {0};
        din[0] = (uint8_t)(MLX5_CMD_OP_DESTROY_FLOW_TABLE >> 8);
        din[1] = (uint8_t)(MLX5_CMD_OP_DESTROY_FLOW_TABLE & 0xffu);
        din[16] = (uint8_t)t;
        din[21] = (uint8_t)(table_id >> 16);
        din[22] = (uint8_t)(table_id >> 8);
        din[23] = (uint8_t)table_id;
        uint8_t dout[16] = {0};
        if (mlx5_cmd_exec(dev, din, sizeof(din), dout, sizeof(dout)) != 0 || dout[0] != 0) {
            uart_printf("ftprobe[%s] type=%u DESTROY_FLOW_TABLE 失敗(status=0x%02x)\n",
                        label, t, dout[0]);
        }
    }
}

/*=================================================================
 * NIC_TX のフローテーブルに「全部 UPLINK(ワイヤ)へ」の catch-all を入れて、
 * 送信が内部で折り返されるのを止められるか試す。
 *
 * **ルートへの設定は FTE が成功したときだけ行う。** NIC_TX のルートを
 * 空のテーブルにしてしまうと miss action 次第で全送信が落ちる恐れがある。
 * 元に戻す手段は用意していない(プロセスを終了すると vfio-pci が
 * デバイスをリセットするので、それで消える)。
 *
 * 引数:
 *   dev / label - 対象 HCA とログ用の名前
 * 戻り値:
 *   0=ルートまで設定できた、-1=どこかで失敗(その場合ルートは触っていない)
 * コール元:
 *   shell_dispatch()(txuplink)
 * ===============================================================*/
int mlx5_force_tx_to_uplink(mlx5_dev_t *dev, const char *label,
                            uint8_t table_type, int set_root) {
    const uint8_t TT = table_type;
    uint8_t out[16];
    uint32_t table_id = 0, group_id = 0;

    {   /* 1) NIC_TX のフローテーブル */
        uint8_t in[64] = {0};
        in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_FLOW_TABLE >> 8);
        in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_FLOW_TABLE & 0xffu);
        in[16] = TT;
        for (unsigned i = 0; i < sizeof(out); i++) out[i] = 0;
        if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0 || out[0] != 0) {
            uart_printf("txuplink[%s] CREATE_FLOW_TABLE(NIC_TX) 失敗 status=0x%02x\n", label, out[0]);
            return -1;
        }
        table_id = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
        uart_printf("txuplink[%s] NIC_TX テーブル作成 table_id=%u\n", label, table_id);
    }

    {   /* 2) catch-all グループ(match_criteria_enable=0) */
        uint8_t in[1024] = {0};
        in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_FLOW_GROUP >> 8);
        in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_FLOW_GROUP & 0xffu);
        in[16] = TT;
        in[21] = (uint8_t)(table_id >> 16);
        in[22] = (uint8_t)(table_id >> 8);
        in[23] = (uint8_t)table_id;
        for (unsigned i = 0; i < sizeof(out); i++) out[i] = 0;
        if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0 || out[0] != 0) {
            uart_printf("txuplink[%s] CREATE_FLOW_GROUP 失敗 status=0x%02x\n", label, out[0]);
            return -1;
        }
        group_id = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
        uart_printf("txuplink[%s] グループ作成 group_id=%u\n", label, group_id);
    }

    {   /* 3) FTE。宛先の表し方を何通りか試す。**成功したものが 1 つも無ければ
         *    ルートは触らない**(NIC_TX のルートを空テーブルにすると miss action
         *    次第で全送信が落ちるため)。 */
        struct { uint16_t action; uint8_t dtype; uint32_t did; const char *name; } cand[] = {
            { MLX5_FLOW_CONTEXT_ACTION_FWD_DEST, 0x08u, 0xFFFFu, "FWD -> UPLINK(0x8)" },
            { MLX5_FLOW_CONTEXT_ACTION_FWD_DEST, 0x00u, 0xFFFFu, "FWD -> VPORT(0x0) id=0xffff" },
            { MLX5_FLOW_CONTEXT_ACTION_FWD_DEST, 0x00u, 0x0000u, "FWD -> VPORT(0x0) id=0" },
            { MLX5_FLOW_CONTEXT_ACTION_ALLOW,    0x00u, 0x0000u, "ALLOW(素通し、対照)" },
        };
        int ok = 0;
        for (unsigned c = 0; c < sizeof(cand) / sizeof(cand[0]); c++) {
            uint8_t in[840] = {0};
            in[0] = (uint8_t)(MLX5_CMD_OP_SET_FLOW_TABLE_ENTRY >> 8);
            in[1] = (uint8_t)(MLX5_CMD_OP_SET_FLOW_TABLE_ENTRY & 0xffu);
            in[16] = TT;
            in[21] = (uint8_t)(table_id >> 16);
            in[22] = (uint8_t)(table_id >> 8);
            in[23] = (uint8_t)table_id;
            in[68] = (uint8_t)(group_id >> 24);
            in[69] = (uint8_t)(group_id >> 16);
            in[70] = (uint8_t)(group_id >> 8);
            in[71] = (uint8_t)group_id;
            in[78] = (uint8_t)(cand[c].action >> 8);
            in[79] = (uint8_t)(cand[c].action & 0xffu);
            if (cand[c].action == MLX5_FLOW_CONTEXT_ACTION_FWD_DEST) {
                in[83]  = 1;                        /* destination_list_size = 1 */
                in[832] = cand[c].dtype;
                in[833] = (uint8_t)(cand[c].did >> 16);
                in[834] = (uint8_t)(cand[c].did >> 8);
                in[835] = (uint8_t)cand[c].did;
            }
            for (unsigned i = 0; i < sizeof(out); i++) out[i] = 0;
            if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) == 0 && out[0] == 0) {
                uart_printf("txuplink[%s] FTE **成功**: %s\n", label, cand[c].name);
                ok = (cand[c].action == MLX5_FLOW_CONTEXT_ACTION_FWD_DEST) ? 2 : 1;
                break;
            }
            uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                                 ((uint32_t)out[6] << 8) | out[7];
            uart_printf("txuplink[%s] FTE 失敗: %-30s status=0x%02x syndrome=0x%08x\n",
                        label, cand[c].name, out[0], syndrome);
        }
        if (!ok) {
            uart_printf("txuplink[%s] どの宛先も通らなかった(ルートは触っていない)\n", label);
            return -1;
        }
    }

    if (!set_root) {
        /* **調査モードでは必ず後始末する。** FDB に catch-all のエントリを
         * 置いたままにすると、ルートへ設定していなくても転送が壊れる
         * (実機で ARP の解決すら失敗するようになった)。 */
        uint8_t z[64];
        for (unsigned i = 0; i < sizeof(z); i++) z[i] = 0;
        z[0] = (uint8_t)(MLX5_CMD_OP_DELETE_FLOW_TABLE_ENTRY >> 8);
        z[1] = (uint8_t)(MLX5_CMD_OP_DELETE_FLOW_TABLE_ENTRY & 0xffu);
        z[16] = TT; z[21] = (uint8_t)(table_id >> 16);
        z[22] = (uint8_t)(table_id >> 8); z[23] = (uint8_t)table_id;
        for (unsigned i = 0; i < sizeof(out); i++) out[i] = 0;
        (void)mlx5_cmd_exec(dev, z, sizeof(z), out, sizeof(out));
        uint8_t s1 = out[0];

        for (unsigned i = 0; i < sizeof(z); i++) z[i] = 0;
        z[0] = (uint8_t)(MLX5_CMD_OP_DESTROY_FLOW_GROUP >> 8);
        z[1] = (uint8_t)(MLX5_CMD_OP_DESTROY_FLOW_GROUP & 0xffu);
        z[16] = TT; z[21] = (uint8_t)(table_id >> 16);
        z[22] = (uint8_t)(table_id >> 8); z[23] = (uint8_t)table_id;
        z[33] = (uint8_t)(group_id >> 16); z[34] = (uint8_t)(group_id >> 8);
        z[35] = (uint8_t)group_id;
        for (unsigned i = 0; i < sizeof(out); i++) out[i] = 0;
        (void)mlx5_cmd_exec(dev, z, sizeof(z), out, sizeof(out));
        uint8_t s2 = out[0];

        for (unsigned i = 0; i < sizeof(z); i++) z[i] = 0;
        z[0] = (uint8_t)(MLX5_CMD_OP_DESTROY_FLOW_TABLE >> 8);
        z[1] = (uint8_t)(MLX5_CMD_OP_DESTROY_FLOW_TABLE & 0xffu);
        z[16] = TT; z[21] = (uint8_t)(table_id >> 16);
        z[22] = (uint8_t)(table_id >> 8); z[23] = (uint8_t)table_id;
        for (unsigned i = 0; i < sizeof(out); i++) out[i] = 0;
        (void)mlx5_cmd_exec(dev, z, sizeof(z), out, sizeof(out));
        uart_printf("txuplink[%s] 後始末(FTE/group/table 削除 status=%02x/%02x/%02x)\n",
                    label, s1, s2, out[0]);
        return 0;
    }
    {   /* 4) ここまで来たら NIC_TX のルートにする */
        uint8_t in[64] = {0};
        in[0] = (uint8_t)(MLX5_CMD_OP_SET_FLOW_TABLE_ROOT >> 8);
        in[1] = (uint8_t)(MLX5_CMD_OP_SET_FLOW_TABLE_ROOT & 0xffu);
        in[16] = TT;
        in[21] = (uint8_t)(table_id >> 16);
        in[22] = (uint8_t)(table_id >> 8);
        in[23] = (uint8_t)table_id;
        for (unsigned i = 0; i < sizeof(out); i++) out[i] = 0;
        if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0 || out[0] != 0) {
            uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                                 ((uint32_t)out[6] << 8) | out[7];
            uart_printf("txuplink[%s] SET_FLOW_TABLE_ROOT(NIC_TX) 失敗 "
                        "status=0x%02x syndrome=0x%08x\n", label, out[0], syndrome);
            return -1;
        }
        uart_printf("txuplink[%s] NIC_TX のルートに設定した\n", label);
    }
    return 0;
}

/*=================================================================
 * SET_FLOW_TABLE_ROOT で作ったテーブルを NIC RX のルートに設定する。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   table_id - ルートにするテーブル
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_set_flow_table_root_nic_rx(mlx5_dev_t *dev, uint32_t table_id) {
    uint8_t in[64];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_SET_FLOW_TABLE_ROOT >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_SET_FLOW_TABLE_ROOT & 0xffu);
    in[16] = (uint8_t)MLX5_FLOW_TABLE_TYPE_NIC_RX;
    in[21] = (uint8_t)(table_id >> 16);
    in[22] = (uint8_t)(table_id >> 8);
    in[23] = (uint8_t)table_id;

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: SET_FLOW_TABLE_ROOT: command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }
    return 0;
}

/*=================================================================
 * CREATE_FLOW_GROUP で match 条件を一切持たない catch-all グループを作る
 * (1024 バイトの固定長コマンドでメールボックスチェインが要る)。
 *
 * 引数:
 *   dev          - 対象 HCA
 *   table_id     - 所属テーブル
 *   out_group_id - グループ ID の格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_create_flow_group_catchall(mlx5_dev_t *dev, uint32_t table_id, uint32_t *out_group_id) {
    uint8_t in[1024];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_CREATE_FLOW_GROUP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_CREATE_FLOW_GROUP & 0xffu);
    in[16] = (uint8_t)MLX5_FLOW_TABLE_TYPE_NIC_RX;
    in[21] = (uint8_t)(table_id >> 16);
    in[22] = (uint8_t)(table_id >> 8);
    in[23] = (uint8_t)table_id;
    // start_flow_index/end_flow_index/match_criteria_enableは全て0のまま。

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: CREATE_FLOW_GROUP: command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }

    if (out_group_id) {
        *out_group_id = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    }
    return 0;
}

/*=================================================================
 * SET_FLOW_TABLE_ENTRY で「全受信フレームを TIR へ転送する」ルールを 1 本
 * 入れる。これが無いと HW はフレームを RQ へ届けない。
 *
 * 引数:
 *   dev      - 対象 HCA
 *   table_id - 対象テーブル
 *   group_id - 対象グループ
 *   tirn     - 転送先 TIR
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_set_fte_fwd_tir(mlx5_dev_t *dev, uint32_t table_id, uint32_t group_id, uint32_t tirn, int modify) {
    uint8_t in[840];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_SET_FLOW_TABLE_ENTRY >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_SET_FLOW_TABLE_ENTRY & 0xffu);
    if (modify) {
        /* **既にある FTE を書き換えるときは op_mod=1 + modify_enable_mask。**
         * op_mod=0 のまま同じ flow_index へ SET し直すと FW が拒否する
         * (受信の分散を切り替えるときに実機で踏んだ)。ビット位置は
         * mlx5_ifc.h の MLX5_SET_FTE_MODIFY_ENABLE_MASK_DESTINATION_LIST = 2、
         * modify_enable_mask のバイト位置は set_fte_in の bit 0xd8 = byte 27。 */
        in[7]  = 1u;          /* op_mod = 1(modify)*/
        in[27] = 1u << 2;     /* modify_enable_mask = DESTINATION_LIST */
    }
    in[16] = (uint8_t)MLX5_FLOW_TABLE_TYPE_NIC_RX;
    in[21] = (uint8_t)(table_id >> 16);
    in[22] = (uint8_t)(table_id >> 8);
    in[23] = (uint8_t)table_id;
    // flow_index(in[32..35])は0のまま。

    in[68] = (uint8_t)(group_id >> 24); // flow_context.group_id(32bit BE)
    in[69] = (uint8_t)(group_id >> 16);
    in[70] = (uint8_t)(group_id >> 8);
    in[71] = (uint8_t)group_id;
    in[78] = (uint8_t)(MLX5_FLOW_CONTEXT_ACTION_FWD_DEST >> 8); // action(16bit BE)
    in[79] = (uint8_t)(MLX5_FLOW_CONTEXT_ACTION_FWD_DEST & 0xffu);
    in[81] = 0; // destination_list_size(24bit BE) = 1
    in[82] = 0;
    in[83] = 1;

    in[832] = (uint8_t)MLX5_IFC_FLOW_DESTINATION_TYPE_TIR; // destination[0].destination_type
    in[833] = (uint8_t)(tirn >> 16); // destination[0].destination_id(24bit BE)
    in[834] = (uint8_t)(tirn >> 8);
    in[835] = (uint8_t)tirn;

    uint8_t out[16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }

    uint8_t status = out[0];
    if (status != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: SET_FLOW_TABLE_ENTRY: command status=0x%02x syndrome=0x%08x\n",
                    status, syndrome);
        return -1;
    }
    return 0;
}

#define MLX5_REG_PPCNT               0x5008u
#define MLX5_PPCNT_GRP_IEEE_802_3    0x0u  // MLX5_IEEE_802_3_COUNTERS_GROUP(device.h)
#define MLX5_PPCNT_GRP_PHYSICAL_LAYER 0x12u // MLX5_PHYSICAL_LAYER_COUNTERS_GROUP(device.h)
#define MLX5_PPCNT_COUNTER_SET_BYTES 248u   // struct mlx5_ifc_ppcnt_reg_bits.counter_set(グループ種別によらず固定)
// 2026-08-15、HWモニタ(温度/PCIeエラー)。register_id は driver.h の enum mlx5_reg。
#define MLX5_REG_MTMP                0x900Au // Management Temperature(struct mlx5_ifc_mtmp_reg_bits)
#define MLX5_REG_MPCNT               0x9051u // Management PCIe Counters(struct mlx5_ifc_mpcnt_reg_bits)
#define MLX5_MPCNT_GRP_PCIE_PERF     0x0u    // PCIE_PERFORMANCE_COUNTERS_GROUP

#define MLX5_CMD_OP_QUERY_RQ 0x90bu
#define MLX5_CMD_OP_QUERY_SQ 0x907u
#define MLX5_CMD_OP_QUERY_CQ 0x402u

/*=================================================================
 * PAOS から admin/oper 両方のポート状態を読む。
 *
 * 引数:
 *   dev - 対象 HCA
 *   out_admin_status / out_oper_status - 格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_monitor_dump_dev(), mlx5_monitor_summary3()
 * ===============================================================*/
static int mlx5_query_port_status(mlx5_dev_t *dev, uint8_t *out_admin_status, uint8_t *out_oper_status) {
    uint8_t in[16 + 16];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG & 0xffu);
    in[6] = 0x00; in[7] = 0x01; // op_mod=READ(1)
    in[10] = (uint8_t)(MLX5_REG_PAOS >> 8);
    in[11] = (uint8_t)(MLX5_REG_PAOS & 0xffu);
    in[16 + 1] = 0x01u; // local_port=1

    uint8_t out[16 + 16];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }
    if (out[0] != 0) {
        return -1;
    }
    if (out_admin_status) {
        *out_admin_status = (uint8_t)(out[16 + 2] & 0x0Fu);
    }
    if (out_oper_status) {
        *out_oper_status = (uint8_t)(out[16 + 3] & 0x0Fu);
    }
    return 0;
}

/*=================================================================
 * ACCESS_REG(PPCNT)で物理ポートの統計カウンタグループを読む。
 *
 * 引数:
 *   dev     - 対象 HCA
 *   grp     - カウンタグループ(0x0=IEEE802.3, 0x12=Physical Layer)
 *   out     - 読んだレジスタの格納先
 *   out_len - その容量
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_dump_ieee802_3(), mlx5_dump_phys_layer(), mlx5_hw_error_flags()
 * ===============================================================*/
static int mlx5_ppcnt_query_prio(mlx5_dev_t *dev, uint8_t grp, uint8_t prio, uint8_t *counter_set_out);
static int mlx5_ppcnt_query(mlx5_dev_t *dev, uint8_t grp, uint8_t *counter_set_out) {
    return mlx5_ppcnt_query_prio(dev, grp, 0u, counter_set_out);
}

/*=================================================================
 * mlx5_ppcnt_query() の優先度つき版。優先度ごとのグループ(0x10)は prio_tc
 * (ppcnt_reg の byte 7 の下位 5 ビット)で優先度を選ぶ。PFC を使わない構成の
 * 全体の PAUSE は優先度 0 に数えられる(Linux の rx/tx_global_pause と同じ)。
 *
 * コール元:
 *   mlx5_ppcnt_query(), mlx5_port_stats_read()
 * ===============================================================*/
static int mlx5_ppcnt_query_prio(mlx5_dev_t *dev, uint8_t grp, uint8_t prio, uint8_t *counter_set_out) {
    uint8_t in[16 + 8 + MLX5_PPCNT_COUNTER_SET_BYTES];
    for (unsigned i = 0; i < sizeof(in); i++) {
        in[i] = 0;
    }
    in[0] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG & 0xffu);
    in[6] = 0x00; in[7] = 0x01; // op_mod=READ(1)
    in[10] = (uint8_t)(MLX5_REG_PPCNT >> 8);
    in[11] = (uint8_t)(MLX5_REG_PPCNT & 0xffu);
    in[16 + 1] = 0x01u; // local_port=1
    in[16 + 3] = (uint8_t)(grp & 0x3Fu);
    in[16 + 7] = (uint8_t)(prio & 0x1Fu); // prio_tc

    uint8_t out[sizeof(in)];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }
    if (out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: PPCNT(grp=0x%x): command status=0x%02x syndrome=0x%08x\n",
                    grp, out[0], syndrome);
        return -1;
    }
    for (unsigned i = 0; i < MLX5_PPCNT_COUNTER_SET_BYTES; i++) {
        counter_set_out[i] = out[16 + 8 + i];
    }
    return 0;
}

#define MLX5_CMD_OP_ALLOC_Q_COUNTER 0x771u
#define MLX5_CMD_OP_QUERY_Q_COUNTER 0x773u
#define MLX5_PPCNT_GRP_RFC_2863     0x1u
#define MLX5_PPCNT_GRP_ETH_EXT      0x5u
#define MLX5_PPCNT_GRP_PER_PRIO     0x10u

/*=================================================================
 * Q カウンタを 1 つ割り当てる(ALLOC_Q_COUNTER)。RQ の rqc.counter_set_id に
 * 入れると、その RQ の out_of_buffer(受信 WQE が尽きて捨てた数)などを数える。
 * 入力は opcode だけの 16 バイト、出力の counter_set_id は byte 11。
 *
 * 引数:
 *   dev    - 対象 HCA
 *   out_id - 割り当てた番号の格納先
 * 戻り値:
 *   0=成功、-1=失敗
 * コール元:
 *   mlx5_hca_bringup()
 * ===============================================================*/
static int mlx5_alloc_q_counter(mlx5_dev_t *dev, uint8_t *out_id) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_ALLOC_Q_COUNTER >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ALLOC_Q_COUNTER & 0xffu);
    uint8_t out[16];
    if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0 || out[0] != 0) {
        uart_printf("mlx5: ALLOC_Q_COUNTER failed (status=0x%02x) -- out_of_buffer は数えない\n", out[0]);
        return -1;
    }
    *out_id = out[11];
    return 0;
}

/*=================================================================
 * Q カウンタの out_of_buffer を読む(QUERY_Q_COUNTER)。入力 32 バイトの byte 31 が
 * counter_set_id(clear = byte 24 の最上位ビットは立てない)、出力 256 バイトの
 * byte 48 が out_of_buffer(32 ビット)。
 *
 * コール元:
 *   mlx5_port_stats_read()
 * ===============================================================*/
static int mlx5_query_q_out_of_buffer(mlx5_dev_t *dev, uint8_t id, uint32_t *out_val) {
    uint8_t in[32] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_QUERY_Q_COUNTER >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_QUERY_Q_COUNTER & 0xffu);
    in[31] = id;
    uint8_t out[256];
    if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0 || out[0] != 0) return -1;
    *out_val = ((uint32_t)out[48] << 24) | ((uint32_t)out[49] << 16) | ((uint32_t)out[50] << 8) | out[51];
    return 0;
}

static uint64_t mlx5_cs64(const uint8_t *cs, unsigned off) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8u; i++) v = (v << 8) | cs[off + i];
    return v;
}

int mlx5_port_stats_read(mlx5_dev_t *dev, mlx5_port_stats_t *s) {
    uint8_t cs[MLX5_PPCNT_COUNTER_SET_BYTES];
    for (unsigned i = 0; i < sizeof(*s); i++) ((uint8_t *)s)[i] = 0;
    if (!dev) return -1;
    int ok = 1;
    if (mlx5_ppcnt_query_prio(dev, MLX5_PPCNT_GRP_IEEE_802_3, 0u, cs) == 0) {
        s->tx_frames = mlx5_cs64(cs, 0);  s->rx_frames = mlx5_cs64(cs, 8);
        s->tx_octets = mlx5_cs64(cs, 32); s->rx_octets = mlx5_cs64(cs, 40);
    } else ok = 0;
    if (mlx5_ppcnt_query_prio(dev, MLX5_PPCNT_GRP_PER_PRIO, 0u, cs) == 0) {
        s->rx_pause = mlx5_cs64(cs, 80); s->rx_pause_us = mlx5_cs64(cs, 88);
        s->tx_pause = mlx5_cs64(cs, 96); s->tx_pause_us = mlx5_cs64(cs, 104);
    } else ok = 0;
    if (mlx5_ppcnt_query_prio(dev, MLX5_PPCNT_GRP_RFC_2863, 0u, cs) == 0) {
        s->rx_discards_phy = mlx5_cs64(cs, 16); s->tx_discards_phy = mlx5_cs64(cs, 56);
    } else ok = 0;
    if (mlx5_ppcnt_query_prio(dev, MLX5_PPCNT_GRP_ETH_EXT, 0u, cs) == 0) {
        s->rx_buf_almost_full = mlx5_cs64(cs, 40); s->rx_buf_full = mlx5_cs64(cs, 48);
    } else ok = 0;
    for (unsigned q = 0; q < mlx5_rxqs(); q++) {
        if (dev->rxq[q].qcnt_valid && mlx5_query_q_out_of_buffer(dev, dev->rxq[q].qcnt, &s->out_of_buffer[q]) == 0)
            s->oob_valid[q] = 1u;
    }
    s->ok = ok;
    return ok ? 0 : -1;
}

static void mlx5_print_ctr64(const char *name, const uint8_t *cs, unsigned byte_off) {
    uint32_t hi = ((uint32_t)cs[byte_off] << 24) | ((uint32_t)cs[byte_off + 1] << 16) |
                  ((uint32_t)cs[byte_off + 2] << 8) | cs[byte_off + 3];
    uint32_t lo = ((uint32_t)cs[byte_off + 4] << 24) | ((uint32_t)cs[byte_off + 5] << 16) |
                  ((uint32_t)cs[byte_off + 6] << 8) | cs[byte_off + 7];
    if (hi == 0) {
        uart_printf(" %s=%u", name, lo);
    } else {
        uart_printf(" %s=0x%08x%08x", name, hi, lo);
    }
}

/*=================================================================
 * PPCNT レジスタから 32bit カウンタを取り出す。
 *
 * 引数:
 *   reg - PPCNT レジスタ
 *   off - バイトオフセット
 * 戻り値:
 *   カウンタ値
 * コール元:
 *   mlx5_dump_phys_layer(), mlx5_hw_error_flags()
 * ===============================================================*/
static uint32_t mlx5_ctr32(const uint8_t *cs, unsigned byte_off) {
    return ((uint32_t)cs[byte_off] << 24) | ((uint32_t)cs[byte_off + 1] << 16) |
           ((uint32_t)cs[byte_off + 2] << 8) | cs[byte_off + 3];
}

/*=================================================================
 * PPCNT の IEEE802.3 グループ(tx/rx frames_ok、fcs_err、align_err 等)を
 * 表示する。MAC 層まで実際にフレームが届いているかの確認に使う。
 *
 * 引数:
 *   dev - 対象 HCA
 * コール元:
 *   mlx5_monitor_dump_dev()
 * ===============================================================*/
static void mlx5_dump_ieee802_3(mlx5_dev_t *dev, const char *label) {
    uint8_t cs[MLX5_PPCNT_COUNTER_SET_BYTES];
    if (mlx5_ppcnt_query(dev, MLX5_PPCNT_GRP_IEEE_802_3, cs) != 0) {
        uart_printf("mlx5: [%s] PPCNT(IEEE802.3) query failed\n", label);
        return;
    }
    uart_printf("mlx5: [%s] IEEE802.3:", label);
    mlx5_print_ctr64("tx_frames_ok", cs, 0);
    mlx5_print_ctr64("rx_frames_ok", cs, 8);
    mlx5_print_ctr64("fcs_err", cs, 16);
    mlx5_print_ctr64("align_err", cs, 24);
    mlx5_print_ctr64("tx_octets_ok", cs, 32);
    mlx5_print_ctr64("rx_octets_ok", cs, 40);
    uart_printf("\n");
    uart_printf("mlx5: [%s] IEEE802.3:", label);
    mlx5_print_ctr64("in_range_len_err", cs, 80);
    mlx5_print_ctr64("out_of_range_len", cs, 88);
    mlx5_print_ctr64("frame_too_long", cs, 96);
    mlx5_print_ctr64("symbol_err_carrier", cs, 104);
    uart_printf("\n");
}

/*=================================================================
 * PPCNT の Physical Layer グループ(symbol_errors、link_down_events 等)を
 * 表示する。
 *
 * 引数:
 *   dev - 対象 HCA
 * コール元:
 *   mlx5_monitor_dump_dev()
 * ===============================================================*/
static void mlx5_dump_phys_layer(mlx5_dev_t *dev, const char *label) {
    uint8_t cs[MLX5_PPCNT_COUNTER_SET_BYTES];
    if (mlx5_ppcnt_query(dev, MLX5_PPCNT_GRP_PHYSICAL_LAYER, cs) != 0) {
        uart_printf("mlx5: [%s] PPCNT(PhysLayer) query failed\n", label);
        return;
    }
    uart_printf("mlx5: [%s] PhysLayer:", label);
    mlx5_print_ctr64("symbol_errors", cs, 8);
    uart_printf(" link_down_events=%u successful_recovery_events=%u\n",
                mlx5_ctr32(cs, 192), mlx5_ctr32(cs, 196));
}

/*=================================================================
 * ACCESS_REG(MTMP)でチップ温度を読む。値はいずれも 1/8 度単位。
 *
 * out_peak は「許容最大」ではなく **これまでに記録された最高温度**
 * (struct mlx5_ifc_mtmp_reg_bits の max_temperature、Linux hwmon の
 * temp1_highest 相当。mtr ビットでリセットでき、mte ビットで記録の
 * 有効/無効を切り替えられる履歴値)。許容最大は out_crit の方
 * (temp_threshold_hi、hwmon の temp1_crit 相当)。
 *
 * 引数:
 *   dev       - 対象 HCA
 *   out_temp  - 現在の温度の格納先(不要なら NULL)
 *   out_peak  - 記録された最高温度の格納先(不要なら NULL)
 *   out_crit  - 許容最大(critical しきい値)の格納先(不要なら NULL)
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_monitor_summary3()
 * ===============================================================*/
static int mlx5_query_mtmp(mlx5_dev_t *dev, int16_t *out_temp, int16_t *out_peak,
                           int16_t *out_crit) {
    uint8_t in[16 + 32];
    for (unsigned i = 0; i < sizeof(in); i++) in[i] = 0;
    in[0] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG & 0xffu);
    in[6] = 0x00; in[7] = 0x01;                     // op_mod=READ(1)
    in[10] = (uint8_t)(MLX5_REG_MTMP >> 8);
    in[11] = (uint8_t)(MLX5_REG_MTMP & 0xffu);
    // sensor_index=0 -> register_data 全ゼロでよい。

    uint8_t out[sizeof(in)];
    if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0) return -1;
    if (out[0] != 0) return -1;
    const uint8_t *rd = &out[16];
    // バイト位置は mtmp_reg のビットオフセットそのまま:
    //   temperature=0x30 -> 6, max_temperature=0x50 -> 10, temp_threshold_hi=0x70 -> 14
    if (out_temp) *out_temp = (int16_t)(((uint16_t)rd[6] << 8) | rd[7]);
    if (out_peak) *out_peak = (int16_t)(((uint16_t)rd[10] << 8) | rd[11]);
    if (out_crit) *out_crit = (int16_t)(((uint16_t)rd[14] << 8) | rd[15]);
    return 0;
}

/*=================================================================
 * ACCESS_REG(MPCNT)で PCIe レイヤのエラーカウンタを読む。
 *
 * 引数:
 *   dev     - 対象 HCA
 *   grp     - カウンタグループ
 *   out     - 読んだレジスタの格納先
 *   out_len - その容量
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_hw_error_flags()
 * ===============================================================*/
static int mlx5_mpcnt_query(mlx5_dev_t *dev, uint8_t grp, uint8_t *cs_out) {
    uint8_t in[16 + 8 + MLX5_PPCNT_COUNTER_SET_BYTES];
    for (unsigned i = 0; i < sizeof(in); i++) in[i] = 0;
    in[0] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_ACCESS_REG & 0xffu);
    in[6] = 0x00; in[7] = 0x01;                     // op_mod=READ(1)
    in[10] = (uint8_t)(MLX5_REG_MPCNT >> 8);
    in[11] = (uint8_t)(MLX5_REG_MPCNT & 0xffu);
    in[16 + 3] = (uint8_t)(grp & 0x3Fu);            // grp
    uint8_t out[sizeof(in)];
    if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0) return -1;
    if (out[0] != 0) return -1;
    for (unsigned i = 0; i < MLX5_PPCNT_COUNTER_SET_BYTES; i++) cs_out[i] = out[16 + 8 + i];
    return 0;
}

/*=================================================================
 * PPCNT/MPCNT の 64bit カウンタが非ゼロかを調べる。
 *
 * 引数:
 *   reg - レジスタ
 *   off - バイトオフセット
 * 戻り値:
 *   1=非ゼロ、0=ゼロ
 * コール元:
 *   mlx5_hw_error_flags()
 * ===============================================================*/
static int mlx5_ctr64_nonzero(const uint8_t *cs, unsigned off) {
    for (unsigned i = 0; i < 8; i++) if (cs[off + i]) return 1;
    return 0;
}

#define MLX5_HWERR_FW      0x01u
#define MLX5_HWERR_PCIE    0x02u
#define MLX5_HWERR_ETH_FCS 0x04u
#define MLX5_HWERR_ETH_ALN 0x08u
#define MLX5_HWERR_ETH_SYM 0x10u
/*=================================================================
 * PPCNT/MPCNT/health レジスタを走査し、ハードウェアエラーが 1 つでも
 * 立っているかをフラグにまとめる。
 *
 * 引数:
 *   dev - 対象 HCA
 * 戻り値:
 *   エラー種別のビットマスク(0=異常なし)
 * コール元:
 *   mlx5_monitor_summary3()
 * ===============================================================*/
static uint32_t mlx5_hw_error_flags(mlx5_dev_t *dev, uint16_t devsta) {
    uint32_t f = 0;
    // FW health synd(init-seg 相対 byte0x23d、mlx5_read32(0x23c)の bits23:16)
    if ((uint8_t)((mlx5_read32(dev, 0x23cu) >> 16) & 0xffu)) f |= MLX5_HWERR_FW;
    uint8_t cs[MLX5_PPCNT_COUNTER_SET_BYTES];
    if (mlx5_mpcnt_query(dev, MLX5_MPCNT_GRP_PCIE_PERF, cs) == 0) {
        if (mlx5_ctr32(cs, 32) || mlx5_ctr32(cs, 36)) f |= MLX5_HWERR_PCIE; // crc dllp/tlp
    }
    if (devsta & 0x0Eu) f |= MLX5_HWERR_PCIE; // DevSta NonFatal|Fatal|UnsupReq
    if (mlx5_ppcnt_query(dev, MLX5_PPCNT_GRP_IEEE_802_3, cs) == 0) {
        if (mlx5_ctr64_nonzero(cs, 16))  f |= MLX5_HWERR_ETH_FCS; // fcs_err
        if (mlx5_ctr64_nonzero(cs, 24))  f |= MLX5_HWERR_ETH_ALN; // align_err
        if (mlx5_ctr64_nonzero(cs, 104)) f |= MLX5_HWERR_ETH_SYM; // symbol_err_carrier
    }
    return f;
}

typedef struct {
    int valid;
    unsigned cur_spd, cur_w, max_spd, max_w, mps, mrrs;
    uint16_t devsta;
} mlx5_pcie_info_t;
/*=================================================================
 * PCI コンフィグ空間の PCIe Capability からリンク速度・幅・MPS・MRRS を
 * 読み出す。
 *
 * 引数:
 *   rd  - コンフィグ空間リード関数
 *   ctx - rd へ渡すコンテキスト
 *   o   - 読み取り結果の格納先
 * コール元:
 *   mlx5_monitor_summary3()
 * ===============================================================*/
static void mlx5_pcie_query_cfg(uint32_t (*rd)(void *, uint32_t), void *ctx, mlx5_pcie_info_t *o) {
    o->valid = 0;
    if (!((rd(ctx, 0x04u) >> 16) & 0x10u)) return;    // Status: capability list 無し
    uint8_t cap = (uint8_t)(rd(ctx, 0x34u) & 0xfcu);  // Capabilities Pointer
    uint32_t pcie = 0;
    for (int i = 0; i < 48 && cap >= 0x40u; i++) {
        uint32_t h = rd(ctx, cap);
        if ((h & 0xffu) == 0x10u) { pcie = cap; break; } // PCIe Express Cap
        cap = (uint8_t)((h >> 8) & 0xfcu);
    }
    if (pcie == 0) return;
    uint32_t lnkcap = rd(ctx, pcie + 0x0cu);
    uint16_t lnksta = (uint16_t)(rd(ctx, pcie + 0x10u) >> 16); // +0x12
    uint32_t devcs  = rd(ctx, pcie + 0x08u);
    uint16_t devctl = (uint16_t)(devcs & 0xffffu);             // +0x08
    o->cur_spd = lnksta & 0xfu;  o->cur_w = (lnksta >> 4) & 0x3fu;
    o->max_spd = lnkcap & 0xfu;  o->max_w = (lnkcap >> 4) & 0x3fu;
    o->mps  = (devctl >> 5) & 0x7u;
    o->mrrs = (devctl >> 12) & 0x7u;
    o->devsta = (uint16_t)(devcs >> 16);                       // +0x0a
    o->valid = 1;
}

/*=================================================================
 * シェルの `monitor`。PF0/PF1 について温度・health・PCIe リンク状態・
 * MAC/PHY エラーカウンタ・ポート状態をまとめて表示する。
 *
 * 引数:
 *   dev0, dev1 - 表示する HCA
 *   rd         - コンフィグ空間リード関数
 *   ctx0, ctx1 - rd へ渡すコンテキスト
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
void mlx5_monitor_summary3(mlx5_dev_t *d0, mlx5_dev_t *d1,
                           uint32_t (*rd)(void *, uint32_t), void *cx0, void *cx1) {
    mlx5_dev_t *dv[2] = { d0, d1 };
    void *cx[2] = { cx0, cx1 };
    mlx5_pcie_info_t pi[2];
    uint32_t ef[2];
    int16_t tc[2] = { 0, 0 }, tp[2] = { 0, 0 }, tk[2] = { 0, 0 };
    uint8_t op[2] = { 0, 0 };
    for (int i = 0; i < 2; i++) {
        mlx5_pcie_query_cfg(rd, cx[i], &pi[i]);
        ef[i] = mlx5_hw_error_flags(dv[i], pi[i].valid ? pi[i].devsta : 0);
        mlx5_query_mtmp(dv[i], &tc[i], &tp[i], &tk[i]);
        uint8_t admin = 0;
        mlx5_query_port_status(dv[i], &admin, &op[i]);
    }
    // --- 1行目: エラー有無 + 温度 + FW ---
    uint32_t all = ef[0] | ef[1];
    if (all == 0) {
        uart_printf("mlx5: No Error");
    } else {
        uart_printf("mlx5: ERROR:");
        for (int i = 0; i < 2; i++) {
            if (!ef[i]) continue;
            uart_printf(" PF%d[", i);
            if (ef[i] & MLX5_HWERR_FW)      uart_printf("FW-assert ");
            if (ef[i] & MLX5_HWERR_PCIE)    uart_printf("PCIe ");
            if (ef[i] & MLX5_HWERR_ETH_FCS) uart_printf("fcs ");
            if (ef[i] & MLX5_HWERR_ETH_ALN) uart_printf("align ");
            if (ef[i] & MLX5_HWERR_ETH_SYM) uart_printf("symbol ");
            uart_printf("]");
        }
    }
    // peak=これまでの最高記録、crit=許容最大(MTMP の max_temperature /
    // temp_threshold_hi、mlx5_query_mtmp() のコメント参照)。
    uart_printf("  |  temp PF0/PF1=%d/%dC (peak %d/%d, crit %d/%d)  |  FW=%s\n",
                tc[0] / 8, tc[1] / 8, tp[0] / 8, tp[1] / 8, tk[0] / 8, tk[1] / 8,
                (all & MLX5_HWERR_FW) ? "ASSERT" : "ok");
    // --- 2行目: Ether ポートのリンク状態 ---
    uart_printf("mlx5: Ether:  PF0(port1) link=%s   PF1(port2) link=%s\n",
                op[0] ? "UP" : "DOWN", op[1] ? "UP" : "DOWN");
    // --- 3行目: PCIe リンク(PF0/PF1 は同一ASICなのでMPS/MRRSは共通表示) ---
    uart_printf("mlx5: PCIe :  PF0 Gen%u x%u   PF1 Gen%u x%u   MPS=%uB MRRS=%uB\n",
                pi[0].cur_spd, pi[0].cur_w, pi[1].cur_spd, pi[1].cur_w,
                128u << pi[0].mps, 128u << pi[0].mrrs);
}

/*=================================================================
 * QUERY_RQ / QUERY_SQ で WQ の状態(RST/RDY/ERR)と hw/sw カウンタを読む。
 *
 * 引数:
 *   dev       - 対象 HCA
 *   is_sq     - 1=SQ、0=RQ
 *   wqn       - 対象 WQ 番号
 *   out_state - 状態の格納先
 *   out_hw / out_sw - カウンタの格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_monitor_dump_dev(), mlx5_recover_sq()
 * ===============================================================*/
static int mlx5_query_wq_state(mlx5_dev_t *dev, uint16_t opcode, uint32_t objn,
                                uint8_t *out_state, uint32_t *out_hw_counter, uint32_t *out_sw_counter) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(opcode >> 8);
    in[1] = (uint8_t)(opcode & 0xffu);
    in[9] = (uint8_t)(objn >> 16);
    in[10] = (uint8_t)(objn >> 8);
    in[11] = (uint8_t)objn;

    uint8_t out[32 + 240];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }
    if (out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: QUERY_%s(objn=%u): command status=0x%02x syndrome=0x%08x\n",
                    (opcode == MLX5_CMD_OP_QUERY_RQ) ? "RQ" : "SQ", objn, out[0], syndrome);
        return -1;
    }
    if (out_state) {
        *out_state = (uint8_t)(out[33] >> 4);
    }
    if (out_hw_counter) {
        *out_hw_counter = ((uint32_t)out[104] << 24) | ((uint32_t)out[105] << 16) |
                           ((uint32_t)out[106] << 8) | out[107];
    }
    if (out_sw_counter) {
        *out_sw_counter = ((uint32_t)out[108] << 24) | ((uint32_t)out[109] << 16) |
                           ((uint32_t)out[110] << 8) | out[111];
    }
    return 0;
}

/*=================================================================
 * ERR 状態に落ちた SQ を ERR->RST->RDY と遷移させて復帰させる。まず
 * QUERY_SQ で本当に ERR かを確認してから行う。
 *
 * 引数:
 *   dev - 対象 HCA
 *   q   - 送信キュー番号(添字 = コア番号)
 * 戻り値:
 *   0=復帰した、-1=失敗
 * コール元:
 *   mlx5_net_try_recover()
 * ===============================================================*/
int mlx5_recover_sq(mlx5_dev_t *dev, unsigned q) {
    uint8_t state = 0xFFu;
    if (mlx5_query_wq_state(dev, MLX5_CMD_OP_QUERY_SQ, dev->txq[q].sqn, &state, NULL, NULL) != 0) {
        uart_printf("mlx5: SQ(sqn=%u) recovery: QUERY_SQ失敗\n", dev->txq[q].sqn);
        return -1;
    }
    if (state == MLX5_SQC_STATE_RDY) {
        return 1; // 既にRDY -- 実リセットしていない(ソフトカウンタを触るな)
    }
    if (state != MLX5_SQC_STATE_ERR) {
        uart_printf("mlx5: SQ(sqn=%u) recovery: 想定外の状態(state=%u)、復帰を諦めます\n",
                    dev->txq[q].sqn, state);
        return -1;
    }
    uart_printf("mlx5: SQ(sqn=%u) がERROR状態です、ERR->RST->RDYで復帰を試みます\n", dev->txq[q].sqn);
    if (mlx5_modify_sq_state(dev, dev->txq[q].sqn, MLX5_SQC_STATE_ERR, MLX5_SQC_STATE_RST) != 0) {
        return -1;
    }
    if (mlx5_modify_sq_state(dev, dev->txq[q].sqn, MLX5_SQC_STATE_RST, MLX5_SQC_STATE_RDY) != 0) {
        return -1;
    }
    uart_printf("mlx5: SQ(sqn=%u) 復帰完了、RDYへ戻りました\n", dev->txq[q].sqn);
    return 0;
}

/*=================================================================
 * Ethernet の RQ がエラー CQE を返したときの立ち直りの前半(Linux の mlx5e_flush_rq() と同じ順:
 * ERR -> RST、CQ を読み切る、RST -> RDY、WQE を投稿し直す)。ここは ERR -> RST まで。
 *
 * 戻り値:
 *   0=RST にした(呼び出し側が CQ を読み切って mlx5_rq_to_rdy() を呼ぶ)、
 *   1=もう RDY(何もしていない)、-1=問い合わせ・遷移の失敗か想定外の状態
 * コール元:
 *   mlx5_net_rq_recover()
 * ===============================================================*/
int mlx5_recover_rq(mlx5_dev_t *dev, unsigned q) {
    uint8_t state = 0xFFu;
    if (mlx5_query_wq_state(dev, MLX5_CMD_OP_QUERY_RQ, dev->rxq[q].rqn, &state, NULL, NULL) != 0) {
        uart_printf("mlx5: RQ(rqn=%u) recovery: QUERY_RQ失敗\n", dev->rxq[q].rqn);
        return -1;
    }
    if (state == MLX5_RQC_STATE_RDY) return 1;
    if (state != MLX5_RQC_STATE_ERR) {
        uart_printf("mlx5: RQ(rqn=%u) recovery: 想定外の状態(state=%u)\n", dev->rxq[q].rqn, state);
        return -1;
    }
    return mlx5_modify_rq_state(dev, dev->rxq[q].rqn, MLX5_RQC_STATE_ERR, MLX5_RQC_STATE_RST);
}

/* RQ を RST -> RDY に戻す(mlx5_recover_rq() の後半)。 */
int mlx5_rq_to_rdy(mlx5_dev_t *dev, unsigned q) {
    return mlx5_modify_rq_state(dev, dev->rxq[q].rqn, MLX5_RQC_STATE_RST, MLX5_RQC_STATE_RDY);
}

/*=================================================================
 * **試験用。** Ethernet の SQ / RQ を RDY -> ERR にする。ERR になった SQ / RQ は、残っている
 * WQE と次に投稿した WQE をエラー(flush)の CQE で返すので、受信 / 送信の経路の立ち直りが走る。
 * コール元:
 *   shell_dispatch() の qerr
 * ===============================================================*/
int mlx5_wq_force_err(mlx5_dev_t *dev, int is_sq, unsigned q) {
    if (is_sq) {
        if (q >= mlx5_txqs()) return -1;
        return mlx5_modify_sq_state(dev, dev->txq[q].sqn, MLX5_SQC_STATE_RDY, MLX5_SQC_STATE_ERR);
    }
    if (q >= mlx5_rxqs()) return -1;
    return mlx5_modify_rq_state(dev, dev->rxq[q].rqn, MLX5_RQC_STATE_RDY, MLX5_RQC_STATE_ERR);
}

#define MLX5_CMD_OP_2ERR_QP 0x507u
/*=================================================================
 * **試験用。** RC QP を ERR にする(2ERR_QP、入力は 16 バイト、qpn は byte 9-11。
 * struct mlx5_ifc_qp_2err_in_bits)。ERR の QP は投稿済みの WQE を flush のエラー CQE で返す。
 * コール元:
 *   shell_dispatch() の qerr qp
 * ===============================================================*/
/* 段階 13.2: RC QP を RESET へ戻す(2RST_QP)。QP の番号は変わらない。SQ / RQ の積んだ数と WQE・ドアベルの記録を 0 に戻す
 * (CQ はそのまま。呼ぶ前に読み切っておく)。相方が立ち直したときに、自分の番号を変えずに張り直すのに使う。 */
#define MLX5_CMD_OP_2RST_QP 0x50au
int mlx5_qp_reset(mlx5_dev_t *dev, mlx5_qp_t *qp) {
    uint8_t in[16] = {0}, out[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_2RST_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_2RST_QP & 0xffu);
    in[9] = (uint8_t)(qp->qpn >> 16);
    in[10] = (uint8_t)(qp->qpn >> 8);
    in[11] = (uint8_t)qp->qpn;
    if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0 || out[0] != 0) {
        uart_printf("mlx5: 2RST_QP(qpn=%u): status=0x%02x\n", qp->qpn, out[0]);
        return -1;
    }
    volatile uint8_t *wqe = (volatile uint8_t *)(uintptr_t)mlx5_qp_wqe_addr(dev, qp);
    for (unsigned i = 0; i < MLX5_QP_WQE_BUF_SIZE; i++) wqe[i] = 0;
    volatile uint8_t *dbr = (volatile uint8_t *)(uintptr_t)mlx5_qp_dbr_addr(dev, qp);
    for (unsigned i = 0; i < MLX5_QP_DBR_SIZE; i++) dbr[i] = 0;
    qp->sq_pc = 0;
    qp->rq_pc = 0;
    return 0;
}

int mlx5_qp_force_err(mlx5_dev_t *dev, uint32_t qpn) {
    uint8_t in[16] = {0}, out[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_2ERR_QP >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_2ERR_QP & 0xffu);
    in[9] = (uint8_t)(qpn >> 16);
    in[10] = (uint8_t)(qpn >> 8);
    in[11] = (uint8_t)qpn;
    if (mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0) return -1;
    if (out[0] != 0) {
        uart_printf("mlx5: 2ERR_QP(qpn=%u): status=0x%02x\n", qpn, out[0]);
        return -1;
    }
    return 0;
}

/*=================================================================
 * QUERY_CQ で CQ の status と producer/consumer カウンタを読む
 * (CQ オーバーフローの検出に使う)。
 *
 * 引数:
 *   dev        - 対象 HCA
 *   cqn        - 対象 CQ
 *   out_status - status の格納先
 *   out_pc / out_cc - カウンタの格納先
 * 戻り値:
 *   0=成功、-1=コマンド失敗
 * コール元:
 *   mlx5_monitor_dump_dev()
 * ===============================================================*/
static int mlx5_query_cq_state(mlx5_dev_t *dev, uint32_t cqn, uint8_t *out_status, uint8_t *out_st,
                                uint32_t *out_consumer_counter, uint32_t *out_producer_counter) {
    uint8_t in[16] = {0};
    in[0] = (uint8_t)(MLX5_CMD_OP_QUERY_CQ >> 8);
    in[1] = (uint8_t)(MLX5_CMD_OP_QUERY_CQ & 0xffu);
    in[9] = (uint8_t)(cqn >> 16);
    in[10] = (uint8_t)(cqn >> 8);
    in[11] = (uint8_t)cqn;

    uint8_t out[16 + 64];
    int rc = mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out));
    if (rc != 0) {
        return rc;
    }
    if (out[0] != 0) {
        uint32_t syndrome = ((uint32_t)out[4] << 24) | ((uint32_t)out[5] << 16) |
                             ((uint32_t)out[6] << 8) | out[7];
        uart_printf("mlx5: QUERY_CQ(cqn=%u): command status=0x%02x syndrome=0x%08x\n",
                    cqn, out[0], syndrome);
        return -1;
    }
    if (out_status) {
        *out_status = (uint8_t)(out[16 + 0] >> 4);
    }
    if (out_st) {
        *out_st = (uint8_t)(out[16 + 2] & 0x0Fu);
    }
    if (out_consumer_counter) {
        *out_consumer_counter = ((uint32_t)out[16 + 41] << 16) | ((uint32_t)out[16 + 42] << 8) | out[16 + 43];
    }
    if (out_producer_counter) {
        *out_producer_counter = ((uint32_t)out[16 + 45] << 16) | ((uint32_t)out[16 + 46] << 8) | out[16 + 47];
    }
    return 0;
}

/*=================================================================
 * 1 つの HCA について、ポート状態・MAC/PHY カウンタ・RQ/SQ/CQ の状態を
 * まとめて表示する。
 *
 * 引数:
 *   dev   - 対象 HCA
 *   label - ログ用の名前
 * コール元:
 *   mlx5_monitor_dump_saved()
 * ===============================================================*/
static void mlx5_monitor_dump_dev(mlx5_dev_t *dev, const char *label) {
    uint8_t admin = 0xFFu, oper = 0xFFu;
    if (mlx5_query_port_status(dev, &admin, &oper) == 0) {
        uart_printf("mlx5: [%s] PAOS: admin_status=%u oper_status=%u (1=UP)\n", label, admin, oper);
    } else {
        uart_printf("mlx5: [%s] PAOS query failed\n", label);
    }

    mlx5_dump_ieee802_3(dev, label);
    mlx5_dump_phys_layer(dev, label);

    uint8_t rq_state = 0xFFu;
    uint32_t rq_hw = 0, rq_sw = 0;
    if (mlx5_query_wq_state(dev, MLX5_CMD_OP_QUERY_RQ, dev->rxq[0].rqn, &rq_state, &rq_hw, &rq_sw) == 0) {
        uart_printf("mlx5: [%s] RQ(rqn=%u): state=%u(0=RST,1=RDY,3=ERR) hw_counter=%u sw_counter=%u\n",
                    label, dev->rxq[0].rqn, rq_state, rq_hw, rq_sw);
    }
    uint8_t sq_state = 0xFFu;
    uint32_t sq_hw = 0, sq_sw = 0;
    if (mlx5_query_wq_state(dev, MLX5_CMD_OP_QUERY_SQ, dev->txq[0].sqn, &sq_state, &sq_hw, &sq_sw) == 0) {
        uart_printf("mlx5: [%s] SQ(sqn=%u): state=%u(0=RST,1=RDY,3=ERR) hw_counter=%u sw_counter=%u\n",
                    label, dev->txq[0].sqn, sq_state, sq_hw, sq_sw);
    }

    uint8_t rqcq_status = 0xFFu, rqcq_st = 0xFFu;
    uint32_t rqcq_cc = 0, rqcq_pc = 0;
    if (mlx5_query_cq_state(dev, dev->rxq[0].cqn, &rqcq_status, &rqcq_st, &rqcq_cc, &rqcq_pc) == 0) {
        uart_printf("mlx5: [%s] RQ's CQ(cqn=%u): status=%u st=%u consumer_counter=%u producer_counter=%u\n",
                    label, dev->rxq[0].cqn, rqcq_status, rqcq_st, rqcq_cc, rqcq_pc);
    }
    uint8_t sqcq_status = 0xFFu, sqcq_st = 0xFFu;
    uint32_t sqcq_cc = 0, sqcq_pc = 0;
    if (mlx5_query_cq_state(dev, dev->txq[0].cqn, &sqcq_status, &sqcq_st, &sqcq_cc, &sqcq_pc) == 0) {
        uart_printf("mlx5: [%s] SQ's CQ(cqn=%u): status=%u st=%u consumer_counter=%u producer_counter=%u\n",
                    label, dev->txq[0].cqn, sqcq_status, sqcq_st, sqcq_cc, sqcq_pc);
    }
}

/*=================================================================
 * mlx5_monitor_set_devs() で保存済みの PF0/PF1 について
 * mlx5_monitor_dump_dev() を呼ぶ(SQ 復帰時などに再初期化なしで状態を残す)。
 *
 * コール元:
 *   mlx5_net_try_recover()
 * ===============================================================*/
void mlx5_monitor_dump_saved(void) {
    if (!s_last_devs_valid) {
        uart_printf("mlx5: no saved HCA state -- run `mlx5` (bring-up) first\n");
        return;
    }
    mlx5_monitor_dump_dev(&s_last_dev0, "PF0(port1)");
    mlx5_monitor_dump_dev(&s_last_dev1, "PF1(port2)");
}

/* 自己検査(`lktest`): 0 = 命令を 1 つ行う、1 = 返事を待たない命令を出す、2 = 結果を見る */
int mlx5_lktest(int op, mlx5_dev_t *dev, uint8_t tag)
{
    uint8_t in[16] = { 0x01, tag }, out[16];
    if (op == 0) return mlx5_cmd_exec(dev, in, sizeof(in), out, sizeof(out)) != 0 ? -1 : out[1];
    if (op == 1) return mlx5_cmd_async_begin(dev, in, sizeof(in));
    return mlx5_cmd_async_poll(0);
}
/* 装置の代わり: fin = 0 で、知らせ(ドアベル)が来ていれば命令を読む(1 = 読んだ)。fin = 1 で結果を書く(1 = 読んだときの命令が書きかけ
 * だったか、読んでから結果を書くまでの間に書き換わった)*/
int mlx5_lktest_fw(mlx5_dev_t *dev, volatile uint32_t *bell, int fin)
{
    static uint8_t s_in[sizeof(mlx5_cmd_layout_t)];
    volatile mlx5_cmd_layout_t *const lay = (volatile mlx5_cmd_layout_t *)(void *)S_CMDQ(dev);
    const volatile uint8_t *const b = (const volatile uint8_t *)lay;
    uint8_t x = 0, df = 0;
    if (!fin) {
        if (*bell == 0u || !__atomic_exchange_n(bell, 0u, __ATOMIC_ACQ_REL)) return 0;
        if (!(lay->status_own & MLX5_CMD_OWNER_HW)) return 0;   /* 終えた命令の知らせ直し: 何も無い */
        for (unsigned i = 0; i < sizeof(*lay); i++) s_in[i] = b[i];
        return 1;
    }
    for (unsigned i = 0; i < sizeof(*lay); i++) {
        df |= s_in[i] ^ b[i];
        if (&b[i] != (const volatile uint8_t *)&lay->status_own) x ^= s_in[i];
    }
    ((volatile uint8_t *)lay->out)[0] = 0;
    ((volatile uint8_t *)lay->out)[1] = ((volatile uint8_t *)lay->in)[1];
    __atomic_store_n(&lay->status_own, 0, __ATOMIC_RELEASE);
    return x != 0xFFu || df != 0u;
}
uint64_t mlx5_lktest_bell_off(void) { return MLX5_ISEG_CMD_DBELL; }
