#include "timestamp.h"
#include "timer.h"
#include "uart.h"
/* ufs: vfio_nvme では nvme_tcp_pdu.h を include していた(PDU の種類の文字列化にだけ使う)。
 * NVMe/TCP は写さないので、使う定数だけをここに置く(値は NVMe/TCP 1.0 の PDU Type)。 */
#define NVME_TCP_PDU_ICREQ      0x00u
#define NVME_TCP_PDU_ICRESP     0x01u
#define NVME_TCP_PDU_H2C_TERM   0x02u
#define NVME_TCP_PDU_C2H_TERM   0x03u
#define NVME_TCP_PDU_CMD        0x04u
#define NVME_TCP_PDU_RSP        0x05u
#define NVME_TCP_PDU_H2C_DATA   0x06u
#define NVME_TCP_PDU_C2H_DATA   0x07u
#define NVME_TCP_PDU_R2T        0x09u
#include "smp.h"

/* 総量 8 MiB をコアの数で分ける(1 コア 1 MiB まで。段階 29.2)。1 コアの項目の数は 2 の冪 */
#define TS_LOG_TOTAL (8u * TS_LOG_COUNT)
static ts_entry_t *s_ts_buf;
static uint32_t    s_ts_n = TS_LOG_COUNT;
#define TS_ENT(core, idx) s_ts_buf[(size_t)(core) * s_ts_n + (idx)]
static uint64_t   s_ts_total[SMP_MAX_CORES];  // 単調増加、ts_log*()の累計呼び出し回数
static volatile int s_ts_paused[SMP_MAX_CORES];  // 1の間はts_log*()系が即座に何もせず返る

_Static_assert(sizeof(ts_entry_t) == TS_LOG_ENTRY_BYTES,
               "ts_entry_t must be exactly 64 bytes");

/*=================================================================
 * ts エントリの拡張領域(kind 別の詳細フィールド)をゼロクリアする。
 *
 * 引数:
 *   e - 対象エントリ
 * コール元:
 *   ts_log(), ts_log_nvme_tcp_pdu(), ts_log_rdma(), ts_log_tcp_ack()
 * ===============================================================*/
static void ts_entry_clear_ext(volatile ts_entry_t *e)
{
    e->kind        = TS_KIND_PLAIN;
    e->pdu_type    = 0;
    e->hlen        = 0;
    e->pdo         = 0;
    e->cid         = 0;
    e->cccid       = 0;
    e->status      = 0;
    e->tcp_flags   = 0;
    e->pdu_len     = 0;
    e->data_offset = 0;
    e->data_length = 0;
    e->ttag        = 0;
    e->tcp_seq     = 0;
    e->tcp_ack_seq = 0;
    e->tcp_window  = 0;
    e->conn_slot   = 0;
    e->opcode      = 0;
    e->sgl_type    = 0;
    for (int i = 0; i < 5; i++) {
        e->pad[i] = 0;
    }
}

void ts_log(uint32_t tag, uint32_t arg)
{
    unsigned core = smp_core_index();
    if (s_ts_paused[core]) return;
    uint32_t   idx = (uint32_t)(s_ts_total[core] & (s_ts_n - 1u));
    volatile ts_entry_t *e = &TS_ENT(core, idx);

    e->ticks = timer_now();
    e->tag   = tag;
    e->arg   = arg;
    ts_entry_clear_ext(e);  // kind=TS_KIND_PLAINのまま

    s_ts_total[core]++;
}

void ts_log_nvme_tcp_pdu(uint32_t tag, const volatile ts_nvme_pdu_t *info)
{
    unsigned core = smp_core_index();
    if (s_ts_paused[core]) return;
    uint32_t   idx = (uint32_t)(s_ts_total[core] & (s_ts_n - 1u));
    volatile ts_entry_t *e = &TS_ENT(core, idx);

    e->ticks = timer_now();
    e->tag   = tag;
    e->arg   = 0;
    ts_entry_clear_ext(e);

    e->kind        = TS_KIND_NVME_PDU;
    e->pdu_type    = info->pdu_type;
    e->hlen        = info->hlen;
    e->pdo         = info->pdo;
    e->pdu_len     = info->plen;
    e->cid         = info->cid;
    e->opcode      = info->opcode;
    e->sgl_type    = info->sgl_type;
    e->status      = info->status;
    e->cccid       = info->cccid;
    e->ttag        = info->ttag;
    e->data_offset = info->data_offset;
    e->data_length = info->data_length;

    s_ts_total[core]++;
}

void ts_log_rdma(uint32_t tag, const volatile ts_rdma_t *info)
{
    unsigned core = smp_core_index();
    if (s_ts_paused[core]) return;
    uint32_t   idx = (uint32_t)(s_ts_total[core] & (s_ts_n - 1u));
    volatile ts_entry_t *e = &TS_ENT(core, idx);

    e->ticks = timer_now();
    e->tag   = tag;
    e->arg   = 0;
    ts_entry_clear_ext(e);

    e->kind        = TS_KIND_RDMA;
    e->pdu_type    = info->rdma_op;
    e->opcode      = info->wqe_cqe_opcode;
    e->hlen        = info->ds_cnt;
    e->status      = info->syndrome;
    e->pdu_len     = info->qpn;
    e->ttag        = info->counter;
    e->data_length = info->len;
    e->data_offset = info->remote_addr;
    e->cid         = (uint16_t)(info->remote_rkey >> 16);
    e->cccid       = (uint16_t)info->remote_rkey;

    s_ts_total[core]++;
}

/*=================================================================
 * TCP の ACK 処理イベントを、seq/ack/flags 付きで ts リングへ記録する。
 *
 * 引数:
 *   tag  - TS_MK(file, func, info) で作った識別子
 *   info - 記録する TCP フィールド一式
 * コール元:
 *   tcp_input()
 * ===============================================================*/
void ts_log_tcp_ack(uint32_t tag, uint8_t conn_slot, uint32_t seq,
                     uint32_t ack_seq, uint32_t window, uint16_t flags)
{
    unsigned core = smp_core_index();
    if (s_ts_paused[core]) return;
    uint32_t   idx = (uint32_t)(s_ts_total[core] & (s_ts_n - 1u));
    volatile ts_entry_t *e = &TS_ENT(core, idx);

    e->ticks = timer_now();
    e->tag   = tag;
    e->arg   = 0;
    ts_entry_clear_ext(e);

    e->kind        = TS_KIND_TCP_ACK;
    e->conn_slot   = conn_slot;
    e->tcp_seq     = seq;
    e->tcp_ack_seq = ack_seq;
    e->tcp_window  = window;
    e->tcp_flags   = flags;

    s_ts_total[core]++;
}

/*=================================================================
 * tag の File# をソースファイル名の文字列へ変換する。
 *
 * 引数:
 *   file - TS_FILE_* の値
 * 戻り値:
 *   ファイル名。未知の値なら "?"
 * コール元:
 *   ts_print_entry()
 * ===============================================================*/
static const char *ts_file_name(uint8_t f)
{
    switch (f) {
    case TS_FILE_TCP:        return "tcp.c";
    case TS_FILE_NVME:       return "nvme.c";
    case TS_FILE_MLX5_NET:   return "mlx5_net.c";
    case TS_FILE_NVMET:      return "nvmet.c";
    case TS_FILE_NVMET_TCP:  return "nvmet_tcp.c";
    case TS_FILE_MLX5_QP:    return "mlx5_qp.c";
    case TS_FILE_ETH:        return "eth.c";
    case TS_FILE_NVME_TCP:   return "nvme_tcp.c";
    case TS_FILE_NVMET_RDMA: return "nvmet_rdma.c";
    default:                 return "?";
    }
}

/*=================================================================
 * tag の Func# を関数名の文字列へ変換する。
 *
 * 引数:
 *   func - TS_FUNC_* の値
 * 戻り値:
 *   関数名。未知の値なら "?"
 * コール元:
 *   ts_print_entry()
 * ===============================================================*/
static const char *ts_func_name(uint8_t f)
{
    switch (f) {
    case TS_FUNC_tcp_send_segment:       return "tcp_send_segment";
    case TS_FUNC_tcp_send:               return "tcp_send";
    case TS_FUNC_tcp_recv_internal:      return "tcp_recv_internal";
    case TS_FUNC_tcp_input:              return "tcp_input";
    case TS_FUNC_tcp_async_poll:         return "tcp_async_poll";
    case TS_FUNC_tcp_async_short_poll:   return "tcp_async_short_poll";
    case TS_FUNC_tcp_send_async_enqueue: return "tcp_send_async_enqueue";
    case TS_FUNC_tcp_send_async_short:   return "tcp_send_async_short";
    case TS_FUNC_nvme_read_pipelined_run:   return "nvme_read_pipelined_run";
    case TS_FUNC_nvme_write_pipelined_run:  return "nvme_write_pipelined_run";
    case TS_FUNC_nvme_pipeline_read_rx_tick:return "nvme_pipeline_read_rx_tick";
    case TS_FUNC_nvme_pipeline_rx_tick:     return "nvme_pipeline_rx_tick";
    case TS_FUNC_nvme_pipeline_h2c_pump:    return "nvme_pipeline_h2c_pump";
    case TS_FUNC_nvme_connect_job_step:     return "nvme_connect_job_step";
    case TS_FUNC_nvme_exec_step:            return "nvme_exec_step";
    case TS_FUNC_mlx5_net_post_frame:       return "mlx5_net_post_frame";
    case TS_FUNC_mlx5_net_post_lso_frame:   return "mlx5_net_post_lso_frame";
    case TS_FUNC_mlx5_net_sq_wait_room:     return "mlx5_net_sq_wait_room";
    case TS_FUNC_mlx5_net_try_recover:      return "mlx5_net_try_recover";
    case TS_FUNC_mlx5_wqe_analyze:          return "mlx5_wqe_analyze";
    case TS_FUNC_mlx5_net_send_frags:       return "mlx5_net_send_frags";
    case TS_FUNC_mlx5_net_send_frags_async: return "mlx5_net_send_frags_async";
    case TS_FUNC_mlx5_net_send_lso_async:   return "mlx5_net_send_lso_async";
    case TS_FUNC_mlx5_net_sq_reap_one:      return "mlx5_net_sq_reap_one";
    case TS_FUNC_mlx5_net_poll_recv:        return "mlx5_net_poll_recv";
    case TS_FUNC_nvmet_admin_dispatch:      return "nvmet_admin_dispatch";
    case TS_FUNC_nvmet_io_dispatch_cmd:     return "nvmet_io_dispatch_cmd";
    case TS_FUNC_nvmet_io_dispatch_h2c:     return "nvmet_io_dispatch_h2c";
    case TS_FUNC_nvmet_io_job_step_impl:    return "nvmet_io_job_step_impl";
    case TS_FUNC_nvmet_admin_job_step:      return "nvmet_admin_job_step";
    case TS_FUNC_nvmet_io_rx_upcall:        return "nvmet_io_rx_upcall";
    case TS_FUNC_nvmet_tcp_recv_cmd:        return "nvmet_tcp_recv_cmd";
    case TS_FUNC_nvmet_tcp_recv_cmd_body:   return "nvmet_tcp_recv_cmd_body";
    case TS_FUNC_nvmet_tcp_send_c2h:        return "nvmet_tcp_send_c2h";
    case TS_FUNC_nvmet_tcp_send_c2h_async:  return "nvmet_tcp_send_c2h_async";
    case TS_FUNC_nvmet_tcp_send_icresp:     return "nvmet_tcp_send_icresp";
    case TS_FUNC_nvmet_tcp_send_r2t:        return "nvmet_tcp_send_r2t";
    case TS_FUNC_nvmet_tcp_send_resp:       return "nvmet_tcp_send_resp";
    case TS_FUNC_mlx5_qp_post_send:         return "mlx5_qp_post_send";
    case TS_FUNC_mlx5_qp_post_send_ud:      return "mlx5_qp_post_send_ud";
    case TS_FUNC_mlx5_qp_post_rdma_common:  return "mlx5_qp_post_rdma_common";
    case TS_FUNC_mlx5_qp_post_recv:         return "mlx5_qp_post_recv";
    case TS_FUNC_mlx5_qp_post_recv_gsi:     return "mlx5_qp_post_recv_gsi";
    case TS_FUNC_mlx5_qp_poll_cqe:          return "mlx5_qp_poll_cqe";
    case TS_FUNC_mlx5_qp_poll_cqe_gsi:      return "mlx5_qp_poll_cqe_gsi";
    case TS_FUNC_eth_dump_tx_ring_debug:    return "eth_dump_tx_ring_debug";
    case TS_FUNC_eth_tx_queue:              return "eth_tx_queue";
    case TS_FUNC_nvme_tcp_recv_poll:        return "nvme_tcp_recv_poll";
    case TS_FUNC_nvmet_rdma_job_step:       return "nvmet_rdma_job_step";
    default:                                return "?";
    }
}

/*=================================================================
 * NVMe/TCP の PDU 種別コードを表示用の文字列へ変換する。
 *
 * 引数:
 *   t - PDU type(NVME_TCP_PDU_*)
 * 戻り値:
 *   種別名。未知の値なら "?"
 * コール元:
 *   ts_print_entry()
 * ===============================================================*/
static const char *ts_nvme_tcp_pdu_type_str(uint8_t type)
{
    switch (type) {
    case NVME_TCP_PDU_ICREQ:    return "ICREQ";
    case NVME_TCP_PDU_ICRESP:   return "ICRESP";
    case NVME_TCP_PDU_H2C_TERM: return "H2C_TERM";
    case NVME_TCP_PDU_C2H_TERM: return "C2H_TERM";
    case NVME_TCP_PDU_CMD:      return "CMD";
    case NVME_TCP_PDU_RSP:      return "RSP";
    case NVME_TCP_PDU_H2C_DATA: return "H2C_DATA";
    case NVME_TCP_PDU_C2H_DATA: return "C2H_DATA";
    case NVME_TCP_PDU_R2T:      return "R2T";
    default:                    return "UNKNOWN";
    }
}

/*=================================================================
 * ts_log_rdma() が記録した RDMA サブイベント種別を文字列へ変換する。
 *
 * 引数:
 *   op - TS_RDMA_OP_* の値
 * 戻り値:
 *   種別名。未知の値なら "?"
 * コール元:
 *   ts_print_entry()
 * ===============================================================*/
static const char *ts_rdma_op_str(uint8_t op)
{
    switch (op) {
    case TS_RDMA_OP_SQ_SEND:       return "SQ_SEND";
    case TS_RDMA_OP_SQ_RDMA_WRITE: return "SQ_RDMA_WRITE";
    case TS_RDMA_OP_SQ_RDMA_READ:  return "SQ_RDMA_READ";
    case TS_RDMA_OP_RQ_POST:       return "RQ_POST";
    case TS_RDMA_OP_CQE:           return "CQE";
    case TS_RDMA_OP_CQE_ERR:       return "CQE_ERR";
    case TS_RDMA_OP_CMD_RECV:      return "CMD_RECV";
    default:                       return "UNKNOWN";
    }
}

/*=================================================================
 * ts エントリ 1 件を 1 行(kind 別の詳細があれば追加行)で表示する。
 * 通し番号・前エントリからの経過時間・tag の File:Func#info を出す。
 *
 * 引数:
 *   e    - 表示するエントリ
 *   seq  - 通し番号
 *   prev - 直前エントリの tick(delta 表示用)
 * コール元:
 *   ts_log_dump_core()
 * ===============================================================*/
static void ts_print_entry(uint64_t n, const ts_entry_t *e, uint32_t delta_us)
{
    uart_printf("  #%8u tick=%08x%08x delta=%8uus tag=0x%08x %s:%s#%u arg=0x%08x",
                (uint32_t)n, (uint32_t)(e->ticks >> 32), (uint32_t)e->ticks,
                delta_us, e->tag,
                ts_file_name(TS_TAG_FILE(e->tag)), ts_func_name(TS_TAG_FUNC(e->tag)),
                (unsigned)TS_TAG_INFO(e->tag), e->arg);

    if (e->kind == TS_KIND_NVME_PDU) {
        uart_printf(" CH: TYPE=%s(0x%02x) HLEN=%u PDO=%u PLEN=%u",
                    ts_nvme_tcp_pdu_type_str(e->pdu_type), e->pdu_type,
                    e->hlen, e->pdo, e->pdu_len);
        switch (e->pdu_type) {
        case NVME_TCP_PDU_CMD:
            uart_printf(" PSH: CID=%u OPCODE=0x%02x SGLTYPE=0x%02x LEN=%u",
                        e->cid, e->opcode, e->sgl_type, e->data_length);
            break;
        case NVME_TCP_PDU_RSP:
            uart_printf(" PSH: CID=%u STATUS=0x%04x", e->cid, e->status);
            break;
        case NVME_TCP_PDU_R2T:
            uart_printf(" PSH: CCCID=%u TTAG=%u R2TO=%u R2TL=%u",
                        e->cccid, e->ttag, e->data_offset, e->data_length);
            break;
        case NVME_TCP_PDU_H2C_DATA:
        case NVME_TCP_PDU_C2H_DATA:
            uart_printf(" PSH: CCCID=%u TTAG=%u DATAO=%u DATAL=%u",
                        e->cccid, e->ttag, e->data_offset, e->data_length);
            break;
        default:
            uart_printf(" PSH: CID=%u CCCID=%u STATUS=0x%04x DATAO=%u DATAL=%u TTAG=%u",
                        e->cid, e->cccid, e->status, e->data_offset, e->data_length, e->ttag);
            break;
        }
    } else if (e->kind == TS_KIND_TCP_ACK) {
        uart_printf(" TCP: CONN=%u SEQ=%u ACK=%u WIN=%u FLAGS=0x%04x",
                    e->conn_slot, e->tcp_seq, e->tcp_ack_seq, e->tcp_window, e->tcp_flags);
    } else if (e->kind == TS_KIND_RDMA) {
        uart_printf(" RDMA: OP=%s QPN=%u CTR=%u WQE/CQE_OP=0x%x",
                    ts_rdma_op_str(e->pdu_type), e->pdu_len, e->ttag, e->opcode);
        switch (e->pdu_type) {
        case TS_RDMA_OP_SQ_SEND:
            uart_printf(" DS_CNT=%u LEN=%u", e->hlen, e->data_length);
            break;
        case TS_RDMA_OP_SQ_RDMA_WRITE:
        case TS_RDMA_OP_SQ_RDMA_READ:
            uart_printf(" DS_CNT=%u LEN=%u RADDR=0x%08x RKEY=0x%04x%04x",
                        e->hlen, e->data_length, e->data_offset, e->cid, e->cccid);
            break;
        case TS_RDMA_OP_RQ_POST:
            uart_printf(" LEN=%u", e->data_length);
            break;
        case TS_RDMA_OP_CQE:
            uart_printf(" BYTE_CNT=%u", e->data_length);
            break;
        case TS_RDMA_OP_CQE_ERR:
            uart_printf(" SYNDROME=0x%02x", e->status);
            break;
        case TS_RDMA_OP_CMD_RECV:
            uart_printf(" CID=%u LEN=%u", e->data_offset, e->data_length);
            break;
        default:
            break;
        }
    }

    uart_printf("\n");
}

/*=================================================================
 * リングバッファ内で最も古い有効エントリの通し番号を返す(まだ一周して
 * いなければ 0)。
 *
 * 引数:
 *   core - 対象コア
 * 戻り値:
 *   最古の有効エントリの通し番号
 * コール元:
 *   ts_log_dump_core(), ts_log_freeze(), ts_log_query_start_last_n(),
 *   ts_log_query_start_last_n_matching()
 * ===============================================================*/
static uint64_t ts_first_valid(uint64_t total)
{
    uint32_t avail = (total < s_ts_n) ? (uint32_t)total : s_ts_n;
    return total - avail;
}

/*=================================================================
 * 「直近 n 件」を表示するための開始通し番号を求める。
 *
 * 引数:
 *   core - 対象コア
 *   n    - 表示したい件数
 * 戻り値:
 *   ts_log_dump_core() へ渡す開始通し番号
 * コール元:
 *   shell_ts()
 * ===============================================================*/
uint64_t ts_log_query_start_last_n(unsigned core, uint32_t count)
{
    if (core >= smp_ncores()) core = 0;
    uint64_t total = s_ts_total[core];
    uint64_t first = ts_first_valid(total);
    uint64_t avail = total - first;
    if (count > avail) count = (uint32_t)avail;
    return total - count;
}

/*=================================================================
 * (tag & mask) == value に一致するエントリのうち「直近 n 件」を表示する
 * ための開始通し番号を求める。
 *
 * 引数:
 *   core       - 対象コア
 *   n          - 表示したい件数
 *   mask/value - tag の絞り込み条件
 * 戻り値:
 *   ts_log_dump_core() へ渡す開始通し番号
 * コール元:
 *   shell_ts()
 * ===============================================================*/
uint64_t ts_log_query_start_last_n_matching(unsigned core, uint32_t mask, uint32_t value, uint32_t count)
{
    if (core >= smp_ncores()) core = 0;
    uint64_t total = s_ts_total[core];
    uint64_t first = ts_first_valid(total);
    if (count == 0) return total;

    uint32_t remaining = count;
    uint64_t n = total;
    while (n > first) {
        n--;
        uint32_t idx = (uint32_t)(n & (s_ts_n - 1u));
        if ((TS_ENT(core, idx).tag & mask) == value) {
            remaining--;
            if (remaining == 0) return n;
        }
    }
    return first;  // 一致がcount件に満たない場合は保持範囲の先頭から
}

/*=================================================================
 * 指定コアの ts リングを、開始通し番号から count 件表示する。tag_mask が
 * 非 0 なら (tag & mask) == value のエントリだけを出す。
 *
 * 引数:
 *   core       - 対象コア
 *   start      - 開始通し番号(ts_log_query_start_* で求める)
 *   count      - 最大表示件数
 *   mask/value - tag の絞り込み条件(mask=0 で絞り込み無し)
 * コール元:
 *   shell_ts()
 * ===============================================================*/
void ts_log_dump_core(unsigned core, uint64_t start, uint32_t count, uint32_t mask, uint32_t value)
{
    if (core >= smp_ncores()) core = 0;
    uint64_t total = s_ts_total[core];
    uint64_t first = ts_first_valid(total);
    if (start < first) start = first;
    if (start > total) start = total;

    uart_printf("ts: core=%u start=#%u count=%u", core, (uint32_t)start, count);
    if (mask != 0) {
        uart_printf(" mask=0x%08x value=0x%08x", mask, value);
    }
    uart_printf(" (保持範囲#%u〜#%u)\n",
                (uint32_t)first, (uint32_t)(total > 0 ? total - 1 : 0));

    uint64_t prev_ticks = 0;
    int      have_prev  = 0;
    uint32_t shown       = 0;
    for (uint64_t n = start; n < total && shown < count; n++) {
        uint32_t   idx = (uint32_t)(n & (s_ts_n - 1u));
        ts_entry_t e   = TS_ENT(core, idx);
        if (mask != 0 && (e.tag & mask) != value) {
            continue;  // mask絞り込み中は不一致をスキップ(deltaの基準にもしない)
        }

        uint32_t delta_us = 0;
        if (have_prev) {
            delta_us = (uint32_t)ticks_to_us(e.ticks - prev_ticks);
        }

        ts_print_entry(n, &e, delta_us);

        prev_ticks = e.ticks;
        have_prev  = 1;
        shown++;
    }
    if (shown == 0) {
        uart_printf("ts: 該当エントリなし\n");
    }
}

static ts_entry_t (*s_ts_frozen)[TS_FREEZE_COUNT];
static uint64_t   s_ts_frozen_start_n[SMP_MAX_CORES];  // フリーズした先頭エントリの通し番号
static uint32_t   s_ts_frozen_count[SMP_MAX_CORES];    // 実際にフリーズした件数(TS_FREEZE_COUNT以下)
static int        s_ts_frozen_valid[SMP_MAX_CORES];

/*=================================================================
 * その時点までの直近エントリを、以後の ts_log() で上書きされない専用
 * バッファへ退避する。障害検出の瞬間に呼び、後始末で流れる前の記録を残す。
 *
 * 引数:
 *   core - 対象コア
 * コール元:
 *   mlx5_net_try_recover()
 * ===============================================================*/
void ts_log_freeze(void)
{
    unsigned core     = smp_core_index();
    uint64_t total    = s_ts_total[core];
    uint64_t first    = ts_first_valid(total);
    uint64_t avail64  = total - first;
    uint32_t count    = (avail64 < TS_FREEZE_COUNT) ? (uint32_t)avail64 : TS_FREEZE_COUNT;
    uint64_t start    = total - count;

    for (uint32_t i = 0; i < count; i++) {
        uint32_t idx = (uint32_t)((start + i) & (s_ts_n - 1u));
        s_ts_frozen[core][i] = TS_ENT(core, idx);
    }
    s_ts_frozen_start_n[core] = start;
    s_ts_frozen_count[core]   = count;
    s_ts_frozen_valid[core]   = 1;
}

/*=================================================================
 * 指定コアの ts 記録を一時停止/再開する(シェルの `ts pause|resume`)。
 *
 * 引数:
 *   core   - 対象コア
 *   paused - 1=停止、0=再開
 * コール元:
 *   shell_ts()
 * ===============================================================*/
void ts_log_set_paused_core(unsigned core, int paused)
{
    if (core >= smp_ncores()) core = 0;
    s_ts_paused[core] = paused;
}

uint32_t g_ts_log_mode = 0x1;
inline uint32_t ts_log_mode(void)
{
    return g_ts_log_mode;
}

/*=================================================================
 * ts 記録モードのビットマスクを設定する。bit1 で受信経路の詳細計測など、
 * 通常運用ではゼロコストにしたい計装を切り替える。
 *
 * 引数:
 *   mode - 新しいモード(ビットマスク)
 * コール元:
 *   shell_ts()
 * ===============================================================*/
void  ts_log_mode_set(uint32_t mode)
{
    g_ts_log_mode = mode;
}

static uint32_t ts_per_core(unsigned n)
{
    uint32_t v = TS_LOG_COUNT;
    while (v > TS_FREEZE_COUNT && (uint64_t)v * n > TS_LOG_TOTAL) v >>= 1;
    return v;
}
void ts_cmem(cmem_t *m)
{
    const uint32_t per = ts_per_core(m->ncores);
    if (m->base) s_ts_n = per;
    CMEM(m, s_ts_buf, (size_t)per * m->ncores, "時刻の記録");
    CMEM(m, s_ts_frozen, m->ncores, "時刻の記録の控え");
}
