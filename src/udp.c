#include <stddef.h>
#include "udp.h"
#include "ip.h"
#include "ipv6.h"
#include "net.h"
#include "net_buf.h"
#include "netif.h"
#include "uart.h"
#include "smp.h"

#define UDP_OFF_SRC_PORT 0u
#define UDP_OFF_DST_PORT 2u
#define UDP_OFF_LENGTH   4u
#define UDP_OFF_CHECKSUM 6u

#define UDP_MAX_BINDINGS 8u

typedef struct {
    int                 used;
    uint16_t            port;
    udp_handler_t       handler;
    udp_error_handler_t err;      /* NULL 可。ICMP エラーを受けるとき */
    unsigned            core;     /* ufs: バインドしたコア。受信のハンドラはこのコアで呼ぶ(SMP)*/
} udp_binding_t;

static udp_binding_t s_bindings[UDP_MAX_BINDINGS];

/* ufs(SMP): RSS で別のコアに届いたデータグラムは、バインドしたコアの待ち行列へ写し、そのコアの
 * udp_deliver_poll() がハンドラを呼ぶ(ハンドラは上位の状態をバインドしたコアの上で触る前提)。
 * 書き手は受信したコア(複数)なのでスピンロックで並べ、読み手はバインドしたコア 1 つだけ。
 * 受けたインターフェースも写し、ハンドラを呼ぶ間はそれを有効にする(応答の送信元の選択のため)。 */
#define UDPQ_DEPTH 32u
#define UDPQ_MAX   NET_BUF_SIZE
typedef struct {
    netif_t  *ni;
    uint32_t  bind;
    uint16_t  port, sport;
    uint32_t  len;
    netaddr_t src, dst;
    uint8_t   mac[6];
    uint8_t   has_mac;
    uint8_t   data[UDPQ_MAX];
} udpq_ent_t;
static struct {
    smp_spinlock_t    lock;
    volatile uint32_t w, r;
    udpq_ent_t        e[UDPQ_DEPTH];
} *s_udpq;   /* コアごと(udp_cmem)*/
static uint8_t (*s_buf)[NET_BUF_SIZE], (*s_buf6)[NET_BUF_SIZE];   /* コアごとの、送信の組み立ての場所 */
static volatile uint32_t s_udpq_queued, s_udpq_drop;

static void udpq_push(unsigned target, unsigned bi, const uint8_t *data, size_t len, const netaddr_t *src,
                      uint16_t sport, const netaddr_t *dst, const uint8_t *src_mac)
{
    if (len > UDPQ_MAX) { __atomic_add_fetch(&s_udpq_drop, 1u, __ATOMIC_RELAXED); return; }
    __typeof__(&s_udpq[0]) q = &s_udpq[target];
    smp_spin_lock(&q->lock);
    const uint32_t w = q->w;
    if (w - __atomic_load_n(&q->r, __ATOMIC_ACQUIRE) >= UDPQ_DEPTH) {
        smp_spin_unlock(&q->lock);
        __atomic_add_fetch(&s_udpq_drop, 1u, __ATOMIC_RELAXED);
        return;
    }
    udpq_ent_t *e = &q->e[w % UDPQ_DEPTH];
    e->ni = g_active_ctx;
    e->bind = bi;
    e->port = s_bindings[bi].port;
    e->sport = sport;
    e->len = (uint32_t)len;
    e->src = *src;
    e->dst = *dst;
    e->has_mac = src_mac != NULL;
    for (unsigned j = 0; j < 6u; j++) e->mac[j] = src_mac ? src_mac[j] : 0u;
    for (size_t j = 0; j < len; j++) e->data[j] = data[j];
    __atomic_store_n(&q->w, w + 1u, __ATOMIC_RELEASE);
    smp_spin_unlock(&q->lock);
    __atomic_add_fetch(&s_udpq_queued, 1u, __ATOMIC_RELAXED);
}

void udp_deliver_poll(void)
{
    unsigned core = smp_core_index();
    if (core >= smp_ncores()) return;
    __typeof__(&s_udpq[0]) q = &s_udpq[core];
    uint32_t r = q->r;
    if (__atomic_load_n(&q->w, __ATOMIC_ACQUIRE) == r) return;   /* 普段はここだけ */
    netif_t *prev = g_active_ctx;
    while (__atomic_load_n(&q->w, __ATOMIC_ACQUIRE) != r) {
        udpq_ent_t *e = &q->e[r % UDPQ_DEPTH];
        const udp_binding_t *b = &s_bindings[e->bind];
        if (b->used && b->port == e->port) {
            netif_activate(e->ni);
            b->handler(e->data, e->len, &e->src, e->sport, &e->dst, e->has_mac ? e->mac : NULL);
        }
        r++;
        __atomic_store_n(&q->r, r, __ATOMIC_RELEASE);
    }
    netif_activate(prev);
}

unsigned udp_rebind_core(unsigned from, unsigned to)
{
    if (from >= smp_ncores() || to >= smp_ncores()) return 0;
    unsigned n = 0;
    for (unsigned i = 0; i < UDP_MAX_BINDINGS; i++)
        if (s_bindings[i].used && s_bindings[i].core == from) { __atomic_store_n(&s_bindings[i].core, to, __ATOMIC_RELEASE); n++; }
    s_udpq[from].r = __atomic_load_n(&s_udpq[from].w, __ATOMIC_ACQUIRE);
    return n;
}

void udp_deliver_stats(uint32_t *queued, uint32_t *dropped)
{
    if (queued) *queued = s_udpq_queued;
    if (dropped) *dropped = s_udpq_drop;
}

/*=================================================================
 * UDP 層を初期化する(全バインドを解除する)。
 *
 * コール元:
 *   run_shell()
 * ===============================================================*/
void udp_init(void)
{
    for (unsigned i = 0; i < UDP_MAX_BINDINGS; i++) {
        s_bindings[i].used = 0;
    }
}

/*=================================================================
 * 宛先ポートに受信ハンドラを登録する。同じポートへの再登録は上書き。
 *
 * 引数:
 *   port    - 待ち受けるポート番号(ホストバイトオーダ)
 *   handler - 受信時に呼ぶ関数
 * 戻り値:
 *   0=登録できた、-1=空きが無い
 * コール元:
 *   (UDP を使う上位プロトコルから。現状はまだ利用者が居ない)
 * ===============================================================*/
int udp_bind(uint16_t port, udp_handler_t handler)
{
    for (unsigned i = 0; i < UDP_MAX_BINDINGS; i++) {
        if (s_bindings[i].used && s_bindings[i].port == port) {
            s_bindings[i].handler = handler;
            s_bindings[i].core    = smp_core_index();
            return 0;
        }
    }
    for (unsigned i = 0; i < UDP_MAX_BINDINGS; i++) {
        if (!s_bindings[i].used) {
            s_bindings[i].used    = 1;
            s_bindings[i].port    = port;
            s_bindings[i].handler = handler;
            s_bindings[i].err     = NULL;
            s_bindings[i].core    = smp_core_index();
            return 0;
        }
    }
    uart_printf("[!] UDP: バインド表が満杯 (port=%u)\n", port);
    return -1;
}

/*=================================================================
 * 登録済みのポートに ICMP エラーのハンドラを付ける(NULL で外す)。
 *
 * 戻り値:
 *   0=付けた、-1=そのポートは登録されていない
 * ===============================================================*/
int udp_set_error_handler(uint16_t port, udp_error_handler_t fn)
{
    for (unsigned i = 0; i < UDP_MAX_BINDINGS; i++) {
        if (s_bindings[i].used && s_bindings[i].port == port) {
            s_bindings[i].err = fn;
            return 0;
        }
    }
    return -1;
}

/*=================================================================
 * ICMP / ICMPv6 のエラーが引用した UDP ヘッダから、自分のどのポートの送信が
 * 失敗したかを引き、そのポートのエラーハンドラへ渡す(RFC 1122 4.1.3.3:
 * UDP は受けた ICMP エラーをすべて上位へ渡す MUST)。ハンドラが無ければ数えるだけ。
 *
 * 引数:
 *   remote     - 引用されたデータグラムの宛先(= 相手)
 *   quoted_udp - 引用の UDP ヘッダ(8 バイト以上)
 *   type/code  - ICMP(v6 なら ICMPv6)の type / code
 * コール元:
 *   icmp_handle(), ipv6_handle_icmpv6()
 * ===============================================================*/
volatile uint32_t g_udp_icmp_errors;

void udp_icmp_error(const netaddr_t *remote, const uint8_t *quoted_udp, size_t qlen,
                    uint8_t type, uint8_t code, int v6)
{
    if (qlen < 4u) return;
    uint16_t local_port  = rd16be(quoted_udp + UDP_OFF_SRC_PORT);
    uint16_t remote_port = rd16be(quoted_udp + UDP_OFF_DST_PORT);
    g_udp_icmp_errors++;
    for (unsigned i = 0; i < UDP_MAX_BINDINGS; i++) {
        if (s_bindings[i].used && s_bindings[i].port == local_port) {
            if (s_bindings[i].err) {
                s_bindings[i].err(remote, remote_port, local_port, type, code, v6);
            }
            return;
        }
    }
}

/*=================================================================
 * 登録済みの受信ハンドラを解除する。
 *
 * 引数:
 *   port - 解除するポート番号
 * コール元:
 *   (UDP を使う上位プロトコルから)
 * ===============================================================*/
void udp_unbind(uint16_t port)
{
    for (unsigned i = 0; i < UDP_MAX_BINDINGS; i++) {
        if (s_bindings[i].used && s_bindings[i].port == port) {
            s_bindings[i].used = 0;
            return;
        }
    }
}

/*=================================================================
 * 受信 UDP データグラムを検証してポート別ハンドラへ渡す。IPv4/IPv6 の
 * どちらも同じ入口を通る(疑似ヘッダの形だけ family で分岐する)。
 *
 * 引数:
 *   data    - UDP ヘッダ先頭(L3 ヘッダの直後)
 *   len     - data のバイト数
 *   src/dst - 送信元・宛先アドレス(疑似ヘッダに使う)
 *   src_mac - 送信元 MAC(応答用にハンドラへ渡す)
 * 戻り値:
 *   0=処理した、-1=宛先ポートに待ち受けが無い(呼び出し元が ICMP
 *   Port Unreachable を返す)、-2=不正なデータグラムとして破棄した
 * コール元:
 *   udp_input(), ipv6_handle_frame()
 * ===============================================================*/
int udp_input_addr(const uint8_t *data, size_t len,
                   const netaddr_t *src, const netaddr_t *dst,
                   const uint8_t *src_mac)
{
    if (len < UDP_HDR_LEN) {
        uart_printf("[UDP] ヘッダ長不足 (len=%u)\n", (unsigned)len);
        return -2;
    }

    /* 受信バッファ由来のポインタはvolatile経由に統一する */
    const volatile uint8_t *in = data;

    uint16_t src_port = rd16be(in + UDP_OFF_SRC_PORT);
    uint16_t dst_port = rd16be(in + UDP_OFF_DST_PORT);
    uint16_t udp_len  = rd16be(in + UDP_OFF_LENGTH);

    if (udp_len < UDP_HDR_LEN || (size_t)udp_len > len) {
        uart_printf("[UDP] length フィールド不正 (udp_len=%u len=%u) 破棄\n",
                    udp_len, (unsigned)len);
        return -2;
    }

    /* IPv4 の UDP チェックサムは省略可(0 なら未計算)。**IPv6 では必須**で、
     * 0 のものは捨てる(RFC 8200 8.1 の must。IPv6 には IP ヘッダのチェックサムが
     * 無いので、UDP のチェックサムが無いとアドレスの化けを誰も検出できない)。 */
    uint16_t rx_csum = rd16be(in + UDP_OFF_CHECKSUM);
    if (rx_csum == 0u && src->family == NETADDR_V6) {
        uart_printf("[UDP] IPv6 でチェックサムが 0 -- 破棄(RFC 8200 8.1)\n");
        return -2;
    }
    if (rx_csum != 0u && !eth_rx_hw_csum_ok()) {
        uint16_t verify;
        if (src->family == NETADDR_V6) {
            verify = ipv6_pseudo_checksum(src->a, dst->a, IPV6_NH_UDP, in, udp_len);
        } else {
            verify = pseudo_header_checksum(src->a, dst->a, IP_PROTO_UDP, in, udp_len);
        }
        if (verify != 0u) {
            uart_printf("[UDP] チェックサム不正 (計算結果=0x%04X) 破棄\n", verify);
            return -2;
        }
    }

    for (unsigned i = 0; i < UDP_MAX_BINDINGS; i++) {
        if (s_bindings[i].used && s_bindings[i].port == dst_port) {
            if (s_bindings[i].core != smp_core_index() && s_bindings[i].core < smp_ncores()) {
                /* ufs(SMP): バインドしたコアへ渡す */
                udpq_push(s_bindings[i].core, i, data + UDP_HDR_LEN, (size_t)udp_len - UDP_HDR_LEN,
                          src, src_port, dst, src_mac);
                return 0;
            }
            s_bindings[i].handler(data + UDP_HDR_LEN, (size_t)udp_len - UDP_HDR_LEN,
                                   src, src_port, dst, src_mac);
            return 0;
        }
    }
    return -1;  /* 待ち受け無し -- 呼び出し元が Port Unreachable を返す */
}

/*=================================================================
 * IPv4 用の受信入口(ip_handle_frame から呼ぶ薄いラッパ)。
 *
 * 引数:
 *   data/len/src_ip/dst_ip/src_mac - udp_input_addr() と同じ
 * 戻り値:
 *   udp_input_addr() の戻り値そのまま
 * コール元:
 *   ip_handle_frame()
 * ===============================================================*/
int udp_input(const uint8_t *data, size_t len,
              const uint8_t src_ip[4], const uint8_t dst_ip[4],
              const uint8_t *src_mac)
{
    netaddr_t s, d;
    s.family = NETADDR_V4; d.family = NETADDR_V4;
    for (unsigned i = 0; i < 16; i++) { s.a[i] = 0; d.a[i] = 0; }
    for (unsigned i = 0; i < 4; i++) { s.a[i] = src_ip[i]; d.a[i] = dst_ip[i]; }
    return udp_input_addr(data, len, &s, &d, src_mac);
}

/*=================================================================
 * UDP データグラムを 1 個送信する。チェックサムは疑似ヘッダ込みで計算する
 * (結果が 0 になった場合は仕様どおり 0xFFFF を入れる。0 は「未計算」の
 * 意味になってしまうため)。
 *
 * 引数:
 *   dst_ip / dst_mac      - 宛先
 *   src_port / dst_port   - ポート番号(ホストバイトオーダ)
 *   payload / payload_len - ペイロード
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_udptest()
 * ===============================================================*/
int udp_send(const uint8_t dst_ip[4], const uint8_t dst_mac[6],
             uint16_t src_port, uint16_t dst_port,
             const uint8_t *payload, uint16_t payload_len)
{
    unsigned core = smp_core_index();
    if (core >= smp_ncores()) core = 0;

    uint32_t total = (uint32_t)UDP_HDR_LEN + payload_len;
    if (total > NET_BUF_SIZE) {
        uart_printf("[!] UDP: ペイロード長超過 (%u)\n", payload_len);
        return -1;
    }

    uint8_t *buf = s_buf[core];
    wr16be(buf + UDP_OFF_SRC_PORT, src_port);
    wr16be(buf + UDP_OFF_DST_PORT, dst_port);
    wr16be(buf + UDP_OFF_LENGTH,   (uint16_t)total);
    wr16be(buf + UDP_OFF_CHECKSUM, 0);  /* 計算前に 0 クリア */
    for (uint16_t i = 0; i < payload_len; i++) {
        buf[UDP_HDR_LEN + i] = payload[i];
    }

    uint32_t self = net_active_ip();
    uint8_t src_ip[4] = { (uint8_t)(self >> 24), (uint8_t)(self >> 16),
                          (uint8_t)(self >> 8),  (uint8_t)self };
    uint16_t csum = pseudo_header_checksum(src_ip, dst_ip, IP_PROTO_UDP,
                                            buf, (uint16_t)total);
    if (csum == 0u) csum = 0xFFFFu;  /* 0 は「チェックサム未計算」の意味になる */
    wr16be(buf + UDP_OFF_CHECKSUM, csum);

    return ip_send(dst_ip, dst_mac, IP_PROTO_UDP, buf, (uint16_t)total);
}

/*=================================================================
 * IPv6 版の UDP 送信。IPv6 ではチェックサムが必須なので必ず計算する。
 *
 * 引数:
 *   dst / dst_mac         - 宛先(16 バイトアドレスと MAC)
 *   src_port / dst_port   - ポート番号(ホストバイトオーダ)
 *   payload / payload_len - ペイロード
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_udptest6()
 * ===============================================================*/
int udp_send6(const uint8_t dst[16], const uint8_t dst_mac[6],
              uint16_t src_port, uint16_t dst_port,
              const uint8_t *payload, uint16_t payload_len)
{
    unsigned core = smp_core_index();
    if (core >= smp_ncores()) core = 0;

    uint32_t total = (uint32_t)UDP_HDR_LEN + payload_len;
    if (total > NET_BUF_SIZE) {
        uart_printf("[!] UDP: ペイロード長超過 (%u)\n", payload_len);
        return -1;
    }

    uint8_t *buf = s_buf6[core];
    wr16be(buf + UDP_OFF_SRC_PORT, src_port);
    wr16be(buf + UDP_OFF_DST_PORT, dst_port);
    wr16be(buf + UDP_OFF_LENGTH,   (uint16_t)total);
    wr16be(buf + UDP_OFF_CHECKSUM, 0);
    for (uint16_t i = 0; i < payload_len; i++) {
        buf[UDP_HDR_LEN + i] = payload[i];
    }

    /* **疑似ヘッダの送信元は「実際に IPv6 ヘッダへ書かれる送信元」でなければ
     * ならない。** ipv6_send() は ipv6_source_for() で選ぶので、ここも同じ
     * 関数を使う。以前はリンクローカル固定で、グローバル宛のときだけ食い違って
     * いた -- **NIC の L4 チェックサムオフロードが正しい値へ上書きするので
     * 気付けなかった**。B4 で断片にはオフロードを掛けないようにした途端、
     * 「断片化された UDP だけ相手が捨てる」という形で表に出た。 */
    uint8_t src[16];
    ipv6_source_for(dst, src);
    uint16_t csum = ipv6_pseudo_checksum(src, dst, IPV6_NH_UDP, buf, (uint16_t)total);
    if (csum == 0u) csum = 0xFFFFu;
    wr16be(buf + UDP_OFF_CHECKSUM, csum);

    return ipv6_send(dst, dst_mac, IPV6_NH_UDP, buf, (uint16_t)total);
}

void udp_cmem(cmem_t *m)
{
    CMEM(m, s_udpq, m->ncores, "udp コアへの受け渡し");
    /* 中身を書いてから w を進めるので、書きかけで止まったものは無かったことになる */
    if (m->base) smp_lock_reg_n(&s_udpq[0].lock, m->ncores, (uint32_t)sizeof(s_udpq[0]), "udpq", NULL);
    CMEM(m, s_buf, m->ncores, "udp 送信の組み立て(v4)");
    CMEM(m, s_buf6, m->ncores, "udp 送信の組み立て(v6)");
}

/* 自己検査(`lktest`): 0 = コア core へ n を 1 つ渡す、1 = 読む(戻り値は中身。空なら -1、中身が揃っていなければ -2)*/
int udp_lktest(int op, unsigned core, unsigned n)
{
    __typeof__(&s_udpq[0]) q = &s_udpq[core];
    uint8_t d[64];
    const netaddr_t a = netaddr_v4(0x0A090001u);
    if (op == 0) {
        for (unsigned i = 0; i < sizeof(d); i++) d[i] = (uint8_t)n;
        udpq_push(core, 0, d, sizeof(d), &a, 1, &a, NULL);
        return 0;
    }
    if (q->r == q->w) return -1;
    const udpq_ent_t *const e = &q->e[q->r++ % UDPQ_DEPTH];
    for (unsigned i = 1; i < sizeof(d); i++) if (e->data[i] != e->data[0]) return -2;
    return e->len == sizeof(d) ? e->data[0] : -2;
}
