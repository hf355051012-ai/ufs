#include "ipsec.h"
#include "netif.h"
#include <stddef.h>
#include "timestamp.h"   /* 同上 */
#include "cache.h"
#include "uart.h"
#include "arp.h"
#include "ipv6.h"
#include "tcp.h"   /* tcp_ack_flush_deferred(): 相乗りできなかった ACK の返却 */
#include "udp.h"   /* ufs: udp_deliver_poll() */
#include "timer.h"

volatile uint32_t g_neigh_cache_ttl_ms = NEIGH_CACHE_TTL_DEFAULT_MS;

/* 実際に使う有効期間(RFC 4861 の ReachableTime)と、それを決めたときの基準値・時刻。 */
static volatile uint32_t s_reach_ms;
static volatile uint32_t s_reach_base;
static volatile uint64_t s_reach_at;

/*=================================================================
 * 実際に使う有効期間(ミリ秒)を返す。基準値(g_neigh_cache_ttl_ms、RFC 4861 の
 * BaseReachableTime)の 0.5〜1.5 倍の一様乱数で、基準値が変わったときと、
 * 3 時間ごとに引き直す(RFC 4861 6.3.2)。
 *
 * **乱数でずらすのは、同じ時刻に覚えた相手の期限が一斉に切れて、確認の
 * 問い合わせが同時に出るのを避けるため**(RFC 4861 6.3.2 の説明のとおり)。
 * 一度決めたら同じ値を使い続けるので、エントリごとに期限がばらつくのではなく、
 * 機器ごとにばらつく(リンク上の機器どうしが同期しない)。
 *
 * 引数:
 *   now - 現在時刻(timer_now() の ns)
 * コール元:
 *   neigh_expiry_from_now(), neigh_reachable_ms()
 * ===============================================================*/
static uint32_t neigh_reach_at(uint64_t now)
{
    uint32_t base = g_neigh_cache_ttl_ms;
    if (s_reach_ms != 0u && s_reach_base == base &&
        now - s_reach_at < 3ull * 3600ull * 1000000000ull) {
        return s_reach_ms;
    }
    /* 暗号の強さは要らない(同期を崩すだけ)ので、時刻を xorshift でかき混ぜる。 */
    uint64_t x = now ^ 0x9E3779B97F4A7C15ull;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    uint32_t ms = base / 2u + (uint32_t)(x % ((uint64_t)base + 1u));   /* base x [0.5, 1.5] */
    if (ms == 0u) ms = 1u;
    s_reach_base = base;
    s_reach_at   = now;
    s_reach_ms   = ms;
    return ms;
}

/* 今の有効期間(ミリ秒)。`arpage` の表示と、検査の待ち時間に使う。 */
uint32_t neigh_reachable_ms(void)
{
    return neigh_reach_at(timer_now());
}

/*=================================================================
 * 近隣キャッシュへ新しく入れる(または延命する)エントリの有効期限を返す。
 *
 * 戻り値:
 *   timer_now() と同じ単位(ns)の絶対時刻
 * コール元:
 *   arp_cache_insert(), ndp_cache_insert()
 * ===============================================================*/
uint64_t neigh_expiry_from_now(void)
{
    uint64_t now = timer_now();
    return now + (uint64_t)neigh_reach_at(now) * 1000000ull;
}

/*=================================================================
 * DELAY の長さと確認要求の間隔(ミリ秒)。どちらも TTL に連動する。
 *
 * コール元:
 *   neigh_check_age(), arp_cache_peek(), ndp_cache_peek(), shell_arpage()
 * ===============================================================*/
unsigned neigh_delay_ms(void)
{
    unsigned ms = g_neigh_cache_ttl_ms / NEIGH_DELAY_DIVISOR;
    return ms < 10u ? 10u : ms;
}

unsigned neigh_probe_interval_ms(void)
{
    unsigned ms = g_neigh_cache_ttl_ms / 60u;
    return ms < 10u ? 10u : ms;
}

/*=================================================================
 * 近隣キャッシュ 1 エントリの寿命を判定する(ARP/NDP 共通、RFC 4861 7.3)。
 * 失効しても**時間では捨てない**。使われたら DELAY を置き、その後は使われる
 * たびに間隔を空けて確認要求を出し、NEIGH_MAX_UNICAST_SOLICIT 回とも応答が
 * 無いまま間隔が過ぎたときだけ DEAD を返す(netif.h の説明を参照)。
 *
 * timer_now() が ns を返すので、除算の要る timeout_ms() ではなく絶対時刻の
 * 差で比較する。送信 1 セグメントごとに通る経路なので、fresh の判定より
 * 先では除算をしない。
 *
 * 引数:
 *   now        - 現在時刻(呼び出し元が 1 回だけ読んで渡す)
 *   expires_at - このエントリの有効期限
 *   probe_at   - 次に確認要求を出してよい時刻(0=失効後まだ使われていない)。
 *                出す番なら更新して返す
 *   probes     - 出した確認要求の数。DELAY に入るときに 0 へ戻す
 * 戻り値:
 *   NEIGH_FRESH / NEIGH_STALE / NEIGH_STALE_PROBE / NEIGH_DEAD
 * コール元:
 *   arp_cache_lookup_nud(), ndp_cache_lookup_nud()
 * ===============================================================*/
int neigh_check_age(uint64_t now, uint64_t expires_at, uint64_t *probe_at,
                    uint8_t *probes)
{
    if ((int64_t)(now - expires_at) < 0) return NEIGH_FRESH;

    /* **失効してから初めて使われたときは確認要求を出さない**(RFC 4861 の
     * DELAY 相)。probe_at==0 が「まだ一度も使われていない」印なので、ここで
     * DELAY の期限を入れて今回は黙って MAC を返す。この間に上位層
     * (TCP の累積 ACK 前進)が到達性を裏付ければ、確認要求は 1 個も出ない。 */
    if (*probe_at == 0u) {
        *probe_at = now + (uint64_t)neigh_delay_ms() * 1000000ull;
        *probes = 0;
        return NEIGH_STALE;
    }

    if ((int64_t)(now - *probe_at) < 0) return NEIGH_STALE;

    /* 出す番。すでに上限まで出して、最後の 1 個からも間隔ぶん応答が無い。 */
    if (*probes >= NEIGH_MAX_UNICAST_SOLICIT) return NEIGH_DEAD;

    (*probes)++;
    *probe_at = now + (uint64_t)neigh_probe_interval_ms() * 1000000ull;
    return NEIGH_STALE_PROBE;
}

/*=================================================================
 * エントリの状態を書き換えずに読む(arp_cache_peek() / ndp_cache_peek() 用)。
 *
 * 戻り値:
 *   0=fresh、1=stale、-1=確認要求がすべて無応答(次の lookup で破棄される)
 *   remain_ms は fresh なら失効まで、stale なら次の確認要求まで(0=まだ
 *   使われていない、または出す番)
 * コール元:
 *   arp_cache_peek(), ndp_cache_peek()
 * ===============================================================*/
int neigh_peek_state(uint64_t now, uint64_t expires_at, uint64_t probe_at,
                     uint8_t probes, uint32_t *remain_ms)
{
    if ((int64_t)(now - expires_at) < 0) {
        if (remain_ms) *remain_ms = (uint32_t)((expires_at - now) / 1000000ull);
        return 0;
    }
    int due = (probe_at == 0u) || (int64_t)(now - probe_at) >= 0;
    if (due && probe_at != 0u && probes >= NEIGH_MAX_UNICAST_SOLICIT) return -1;
    if (remain_ms) *remain_ms = due ? 0u : (uint32_t)((probe_at - now) / 1000000ull);
    return 1;
}

/*=================================================================
 * 宛先 addr へ最後に問い合わせ(ブロードキャストの ARP request / マルチキャストの
 * NS)を出した時刻の置き場を返す(アクティブなインターフェースの表)。無ければ
 * いちばん古い枠を addr 用に空けて返す(時刻 0 = まだ出していない)。
 *
 * 解決は同期で 1 つずつ行うので、8 枠で足りる。古い枠を潰しても、その宛先へ
 * 1 秒以内にもう一度出すおそれがあるだけで、動作は壊れない。
 *
 * 引数:
 *   addr - 解決したい宛先(次ホップ)
 * 戻り値:
 *   時刻の置き場(timer_now() と同じ ns)
 * コール元:
 *   arp_resolve(), ndp_resolve()
 * ===============================================================*/
uint64_t *neigh_req_stamp(const netaddr_t *addr)
{
    neigh_req_t *t = g_active_ctx->neigh_req;
    unsigned slot = 0;
    for (unsigned i = 0; i < NEIGH_REQ_SLOTS; i++) {
        if (t[i].at != 0u && netaddr_eq(&t[i].addr, addr)) return &t[i].at;
        if (t[i].at < t[slot].at) slot = i;
    }
    t[slot].addr = *addr;
    t[slot].at   = 0;
    return &t[slot].at;
}

/*=================================================================
 * 宛先 addr を、いま解決している最中(問い合わせを出して NEIGH_RETRANS_MS 以内)か。
 * RFC 4861 の INCOMPLETE 状態の代わり(このスタックは INCOMPLETE のエントリを
 * 作らず、ndp_resolve() が問い合わせを出して応答を待つ)。
 *
 * 引数:
 *   addr - 宛先
 * 戻り値:
 *   1=解決中、0=そうでない
 * コール元:
 *   ndp_cache_update_na()
 * ===============================================================*/
int neigh_req_pending(const netaddr_t *addr)
{
    const neigh_req_t *t = g_active_ctx->neigh_req;
    uint64_t now = timer_now();
    for (unsigned i = 0; i < NEIGH_REQ_SLOTS; i++) {
        if (t[i].at != 0u && netaddr_eq(&t[i].addr, addr)) {
            return now - t[i].at < (uint64_t)NEIGH_RETRANS_MS * 1000000ull;
        }
    }
    return 0;
}

/*=================================================================
 * IPv4 のゲートウェイ gw が死んだことを受けて、候補の次のものへ切り替える
 * (RFC 1122 3.3.1.4:dead gateway detection。3.3.1.2:デフォルトゲートウェイを
 * 複数持てること)。死んだと判断するのは、近隣キャッシュの確認要求がすべて無応答
 * だったときと、解決に失敗したとき(arp.c から呼ぶ)。**その gw を次ホップにして
 * いた Redirect の宛先も消す**(死んだルータへ向け続けないため)。
 *
 * 引数:
 *   ni - インターフェース
 *   gw - 死んだと分かったアドレス(ゲートウェイでなければ何もしない)
 * コール元:
 *   arp_cache_lookup_nud(), arp_resolve()
 * ===============================================================*/
void netif_gw4_dead(netif_t *ni, uint32_t gw)
{
    if (!ni || gw == 0u) return;
    for (unsigned i = 0; i < ni->dest4_cnt; ) {
        if (ni->dest4[i].nexthop == gw) {
            ni->dest4[i] = ni->dest4[--ni->dest4_cnt];
            continue;
        }
        i++;
    }
    if (ni->gateway != gw || ni->gw4_cnt < 2u) return;
    unsigned cur = 0;
    for (unsigned i = 0; i < ni->gw4_cnt; i++) if (ni->gw4_list[i] == gw) cur = i;
    uint32_t next = ni->gw4_list[(cur + 1u) % ni->gw4_cnt];
    ni->gateway = next;
    uart_printf("[ROUTE] %s: ゲートウェイ %u.%u.%u.%u に届かない -- %u.%u.%u.%u へ切り替え"
                "(RFC 1122 3.3.1.4)\n", ni->name ? ni->name : "?",
                (gw >> 24) & 0xFFu, (gw >> 16) & 0xFFu, (gw >> 8) & 0xFFu, gw & 0xFFu,
                (next >> 24) & 0xFFu, (next >> 16) & 0xFFu, (next >> 8) & 0xFFu, next & 0xFFu);
}

/*=================================================================
 * Redirect を受け入れて、宛先 dst の次ホップを nexthop にする(宛先ごとの経路、
 * RFC 1122 3.3.1.2 の route cache)。同じ宛先があれば置き換え、満杯なら古いものから
 * 順に上書きする。
 * コール元:
 *   icmp_handle()
 * ===============================================================*/
void netif_dest4_set(netif_t *ni, uint32_t dst, uint32_t nexthop)
{
    if (!ni) return;
    for (unsigned i = 0; i < ni->dest4_cnt; i++) {
        if (ni->dest4[i].dst == dst) { ni->dest4[i].nexthop = nexthop; return; }
    }
    unsigned slot;
    if (ni->dest4_cnt < NETIF_DEST4_MAX) {
        slot = ni->dest4_cnt;
        ni->dest4[slot].dst = dst;
        ni->dest4[slot].nexthop = nexthop;
        ni->dest4_cnt++;
        return;
    }
    slot = ni->dest4_next % NETIF_DEST4_MAX;
    ni->dest4_next = (uint8_t)((slot + 1u) % NETIF_DEST4_MAX);
    ni->dest4[slot].dst = dst;
    ni->dest4[slot].nexthop = nexthop;
}

/* ---- 確認要求の観測フック(`nudtest` 用)---- */
volatile uint32_t g_neigh_confirm_count;

static neigh_probe_observer_t s_neigh_probe_observer;

/*=================================================================
 * 確認要求(ARP request / NS)の観測フックを登録する(NULL で解除)。
 *
 * コール元:
 *   shell_nudtest()
 * ===============================================================*/
void neigh_set_probe_observer(neigh_probe_observer_t fn)
{
    s_neigh_probe_observer = fn;
}

/*=================================================================
 * 確認要求を出す直前に観測フックへ渡す。**ユニキャストで出ているか**は
 * 送信直前か相手側でしか分からない。
 *
 * 引数:
 *   is_v6      - 1=NDP、0=ARP
 *   is_unicast - 1=キャッシュ済み MAC へ直接、0=ブロードキャスト/マルチキャスト
 *   dst_mac    - 実際に使う L2 宛先
 * コール元:
 *   arp_send_request_to(), ndp_send_ns_to()
 * ===============================================================*/
void neigh_probe_notify(int is_v6, int is_unicast, const uint8_t dst_mac[ETH_ALEN])
{
    if (s_neigh_probe_observer) s_neigh_probe_observer(is_v6, is_unicast, dst_mac);
}

netif_t *g_netif_active_slots[SMP_MAX_CORES];

#define NETIF_MAX_TOTAL (NETIF_MAX_REGISTERED * SMP_MAX_CORES)

static netif_t     *s_registered[NETIF_MAX_TOTAL];
static unsigned        s_registered_count;
static smp_spinlock_t  s_registered_lock;

void netif_activate(netif_t *ctx)
{
    g_active_ctx = ctx;
}

/* ------------------------------------------------------------------ */
/* Ethernet フレーム層(旧 eth.c の共通ディスパッチ部)                  */
/* ------------------------------------------------------------------ */

#define HANDLER_MAX 8

static struct {
    uint16_t      ethertype;
    eth_handler_t handler;
    int           used;
} g_handlers[HANDLER_MAX];

/*=================================================================
 * EtherType 別の受信ハンドラを登録する。同一 EtherType への再登録は上書き、
 * handler=NULL で解除。
 *
 * 引数:
 *   ethertype - 対象の EtherType(0x0800=IPv4, 0x0806=ARP)
 *   handler   - eth_dispatch() から呼ばれる関数。NULL で登録解除
 * コール元:
 *   arp_init(), ip_init()
 * ===============================================================*/
void eth_register_handler(uint16_t ethertype, eth_handler_t handler)
{
    for (int i = 0; i < HANDLER_MAX; i++) {
        if (g_handlers[i].used && g_handlers[i].ethertype == ethertype) {
            g_handlers[i].handler = handler;
            if (!handler) g_handlers[i].used = 0;
            return;
        }
    }
    if (handler) {
        for (int i = 0; i < HANDLER_MAX; i++) {
            if (!g_handlers[i].used) {
                g_handlers[i].ethertype = ethertype;
                g_handlers[i].handler   = handler;
                g_handlers[i].used      = 1;
                return;
            }
        }
        uart_printf("[eth] handler table full\n");
    }
}

/* eth_dispatch() 呼び出しのネストは無い前提の per-core スカラー。 */
static int s_rx_hw_csum_ok[SMP_MAX_CORES];
static int s_rx_l2_mcast[SMP_MAX_CORES];

int eth_rx_l2_multicast(void)
{
    return s_rx_l2_mcast[smp_core_index()];
}

/*=================================================================
 * いま eth_dispatch() が処理中のフレームが、NIC で L3/L4 チェックサム検証
 * 済みかを返す。真ならソフトウェア再検証を省いてよい。
 *
 * 戻り値:
 *   1=HW 検証済み、0=未検証(ソフトウェアで検証すること)
 * コール元:
 *   ip_handle_frame(), tcp_input()
 * ===============================================================*/
int eth_rx_hw_csum_ok(void)
{
    return s_rx_hw_csum_ok[smp_core_index()];
}

/* ESP を復号した中身をもう一度 ip_handle_frame() へ入れるとき、NIC の検証結果
 * (外側の ESP に対するもの)を使わせないために 0 にする(ipsec.c)。 */
unsigned eth_tx_room_of(netif_t *nif)
{
    if (!nif || !nif->nic || !nif->nic->tx_room) return 0xFFFFFFFFu;
    return nif->nic->tx_room(nif->nic_priv);
}

void eth_rx_set_hw_csum_ok(int v)
{
    s_rx_hw_csum_ok[smp_core_index()] = v;
}

/*=================================================================
 * 受信フレームの EtherType を見て、登録済みハンドラへペイロードを渡す。
 * ハンドラ実行中だけ nb->hw_csum_ok を per-core スロットへ公開する
 * (eth_rx_hw_csum_ok() が読む)。nb の解放は呼び出し側の責任。
 *
 * 引数:
 *   nb - 受信フレーム(Ethernet ヘッダから)
 * コール元:
 *   net_poll_all_and_dispatch()
 * ===============================================================*/
void eth_dispatch(net_buf_t *nb)
{
    if (!nb || nb->len < ETH_HDR_LEN) return;
    uint16_t etype = (uint16_t)((nb->data[12] << 8) | nb->data[13]);
    const uint8_t *src_mac = &nb->data[6];
    const uint8_t *payload = &nb->data[ETH_HDR_LEN];
    size_t plen = nb->len - ETH_HDR_LEN;

    unsigned core = smp_core_index();
    s_rx_hw_csum_ok[core] = nb->hw_csum_ok;
    s_rx_l2_mcast[core] = nb->data[0] & 1u;   /* 宛先 MAC の I/G ビット */

    for (int i = 0; i < HANDLER_MAX; i++) {
        if (g_handlers[i].used && g_handlers[i].ethertype == etype) {
            g_handlers[i].handler(payload, plen, src_mac); // -> arp_handle_frame / ip_handle_frame
            break;
        }
    }
    s_rx_hw_csum_ok[core] = 0;
    s_rx_l2_mcast[core] = 0;
}

/*=================================================================
 * アクティブインターフェースの MAC アドレスを取得する。
 *
 * 引数:
 *   mac - 格納先(6 バイト)。未初期化ならゼロ MAC を返す
 * コール元:
 *   arp_handle_frame(), arp_send_request(), ip_build_header()
 * ===============================================================*/
void eth_get_mac(uint8_t mac[ETH_ALEN])
{
    for (int i = 0; i < ETH_ALEN; i++) {
        mac[i] = g_active_ctx ? g_active_ctx->mac[i] : 0u;
    }
}

/*=================================================================
 * 断片列を 1 フレームとして送信し、ハードウェアの送信完了まで待つ
 * (戻った時点で全断片のメモリを再利用してよい)。実体は
 * g_active_ctx->nic->send_frags = mlx5_net_send_frags()。
 *
 * 引数:
 *   frags      - 断片配列(連結して 1 フレームになる)
 *   frag_count - 断片数(1..ETH_TX_MAX_FRAGS)
 * 戻り値:
 *   0=送信完了、-1=アクティブインターフェース無し/送信失敗
 * コール元:
 *   eth_send()
 * ===============================================================*/
int eth_send_frags(const eth_frag_t *frags, unsigned frag_count)
{
    int rc;
    if (g_ipsec_npol && ipsec_out_frags(frags, frag_count, 0, &rc)) return rc;   /* ESP で包む相手 */
    return eth_send_frags_raw(frags, frag_count);
}

/* ESP を通らない素の送信(ipsec.c が包んだフレームを送るのに使う)。 */
int eth_send_frags_raw(const eth_frag_t *frags, unsigned frag_count)
{
    if (!g_active_ctx) {
        uart_printf("[eth] eth_send_frags: アクティブなインターフェースが無い\n");
        return -1;
    }
    return g_active_ctx->nic->send_frags(g_active_ctx->nic_priv, frags, frag_count); // -> mlx5_net_send_frags
}

/*=================================================================
 * eth_send_frags() と同じキューイングを行うが送信完了を待たずに返る。
 * 到達保証は呼び出し元(TCP の ACK ベース再送)が担保する。
 *
 * 引数:
 *   frags / frag_count - eth_send_frags() と同じ
 * 戻り値:
 *   0=キューイング成功、-1=失敗
 * コール元:
 *   tcp_send_segment(), tcp_send_bare_ack()
 * ===============================================================*/
int eth_send_frags_async(const eth_frag_t *frags, unsigned frag_count)
{
    int rc;
    if (g_ipsec_npol && ipsec_out_frags(frags, frag_count, 1, &rc)) return rc;
    return eth_send_frags_async_raw(frags, frag_count);
}

int eth_send_frags_async_raw(const eth_frag_t *frags, unsigned frag_count)
{
    if (!g_active_ctx) return -1;
    return g_active_ctx->nic->send_frags_async(g_active_ctx->nic_priv, frags, frag_count); // -> mlx5_net_send_frags_async
}

/*=================================================================
 * LSO(TCP Segmentation Offload)送信。hdr をテンプレートとして payload を
 * HW が mss 単位に分割送出する。非対応バックエンドでは -1。
 *
 * 引数:
 *   hdr / hdr_len         - L2+L3+L4 ヘッダのテンプレート
 *   payload / payload_len - 分割対象のペイロード(複数 MSS 分でよい)
 *   mss                   - 分割単位
 * 戻り値:
 *   0=キューイング成功、-1=非対応/失敗
 * コール元:
 *   tcp_send_segment_lso()
 * ===============================================================*/
int eth_send_lso_async(const void *hdr, uint16_t hdr_len,
                       const void *payload, uint32_t payload_len, uint16_t mss)
{
    int rc;
    if (g_ipsec_npol && ipsec_out_lso(hdr, hdr_len, payload, payload_len, mss, &rc)) return rc;
    if (!g_active_ctx || !g_active_ctx->nic->send_lso) return -1;
    return g_active_ctx->nic->send_lso(g_active_ctx->nic_priv, hdr, hdr_len, payload, payload_len, mss); // -> mlx5_net_send_lso_async
}

/*=================================================================
 * 次に eth_send_frags_async() が使う TX スロット番号を返す。そのスロットの
 * 前回のフレームが未完了なら完了までブロックする。呼び出し元は戻ってから
 * 初めて、そのスロット専用の送信バッファへ書き込んでよい。
 *
 * 戻り値:
 *   使用予定の TX スロット番号
 * コール元:
 *   tcp_send_segment(), tcp_send_segment_lso(), tcp_send_bare_ack()
 * ===============================================================*/
unsigned eth_tx_wait_free_slot(void)
{
    if (!g_active_ctx) return 0;
    return g_active_ctx->nic->tx_wait_free_slot(g_active_ctx->nic_priv); // -> mlx5_net_tx_wait_free_slot
}

/*=================================================================
 * net_buf 1 個を 1 フレームとして送信する。nb の所有権は本関数に渡り、
 * 成否によらず内部で net_buf_free() される。NIC の DMA ソースになるため、
 * 送信前に dcache_clean_range() でキャッシュをクリーンする。
 *
 * 引数:
 *   nb - 送信するフレーム(Ethernet ヘッダから、FCS 抜き)
 * 戻り値:
 *   0=送信完了、-1=フレーム長不正/送信失敗
 * コール元:
 *   arp_handle_frame(), arp_send_request(), ip_send_prepared()
 * ===============================================================*/
int eth_send(net_buf_t *nb)
{
    if (!nb) return -1;
    if (nb->len < ETH_HDR_LEN || nb->len > NET_BUF_SIZE) {
        uart_printf("[eth] eth_send: 不正なフレーム長 (%u)\n", (unsigned)nb->len);
        net_buf_free(nb);
        return -1;
    }
    dcache_clean_range(nb->data, nb->len);
    eth_frag_t frag = { nb->data, nb->len };
    int ret = eth_send_frags(&frag, 1);
    net_buf_free(nb);
    return ret;
}

/*=================================================================
 * インターフェースを受信ポーリングの巡回対象として登録する。登録した瞬間の
 * コアがそのハードウェアのポーリング担当(owner_core)になる。二重登録は無視。
 *
 * 引数:
 *   ctx - 登録するインターフェース
 * コール元:
 *   mlx5_net_register_dual()
 * ===============================================================*/
void netif_register(netif_t *ctx)
{
    smp_spin_lock(&s_registered_lock);
    for (unsigned i = 0; i < s_registered_count; i++) {
        if (s_registered[i] == ctx) {
            smp_spin_unlock(&s_registered_lock);
            return; // 既に登録済み
        }
    }
    if (s_registered_count < NETIF_MAX_TOTAL) {
        ctx->owner_core = smp_core_index();
        ctx->is_poll_owner = 1;
        /* 送信キューの番号: 同じ nic_priv の先客がいればその番号、いなければ次の番号。 */
        unsigned nq = 0;
        int found = 0;
        for (unsigned i = 0; i < s_registered_count; i++) {
            if (s_registered[i]->nic_priv == ctx->nic_priv) { ctx->txq_index = s_registered[i]->txq_index; found = 1; break; }
            if (s_registered[i]->txq_index + 1u > nq) nq = s_registered[i]->txq_index + 1u;
        }
        if (!found) ctx->txq_index = nq;
        __atomic_store_n(&s_registered[s_registered_count], ctx, __ATOMIC_RELEASE);
        __atomic_store_n(&s_registered_count, s_registered_count + 1u, __ATOMIC_RELEASE);
    }
    smp_spin_unlock(&s_registered_lock);
}

/* 止まったコアからロックを取り上げたとき: 外している途中だと、詰めかけた所に同じものが 2 つ並ぶ。1 つにする(段階 29.6d)*/
static void registered_fix(void)
{
    unsigned n = 0;
    const unsigned cnt = s_registered_count;
    for (unsigned i = 0; i < cnt; i++) {
        int dup = 0;
        for (unsigned k = 0; k < n && !dup; k++) dup = s_registered[k] == s_registered[i];
        if (!dup) { if (n != i) s_registered[n] = s_registered[i]; n++; }
    }
    if (n != cnt) __atomic_store_n(&s_registered_count, n, __ATOMIC_RELEASE);
}

volatile uint32_t g_netif_nalias;

void netif_register_alias(netif_t *ctx)
{
    __atomic_store_n(&g_netif_nalias, 1u, __ATOMIC_RELEASE);   /* 照合で宛先を比べ始める(外しても戻さない。比べて困ることは無い)*/
    smp_spin_lock(&s_registered_lock);
    for (unsigned i = 0; i < s_registered_count; i++) {
        if (s_registered[i] == ctx) { smp_spin_unlock(&s_registered_lock); return; }
    }
    if (s_registered_count < NETIF_MAX_TOTAL) {
        ctx->is_poll_owner = 0;   /* 巡回しない(受信キューは元のインターフェースが見る)*/
        for (unsigned i = 0; i < s_registered_count; i++)
            if (s_registered[i]->nic_priv == ctx->nic_priv) { ctx->txq_index = s_registered[i]->txq_index; ctx->owner_core = s_registered[i]->owner_core; break; }
        __atomic_store_n(&s_registered[s_registered_count], ctx, __ATOMIC_RELEASE);
        __atomic_store_n(&s_registered_count, s_registered_count + 1u, __ATOMIC_RELEASE);
    }
    smp_spin_unlock(&s_registered_lock);
}

/*=================================================================
 * インターフェースを登録一覧から外す。別サブネットの別名インターフェースを
 * 一時的に足して外す(`routetest`)ような用途のためのもので、常用の経路では
 * 呼ばれない。登録されていなければ何もしない。
 *
 * 引数:
 *   ctx - 外すインターフェース
 * コール元:
 *   shell_routetest()
 * ===============================================================*/
void netif_unregister(netif_t *ctx)
{
    smp_spin_lock(&s_registered_lock);
    for (unsigned i = 0; i < s_registered_count; i++) {
        if (s_registered[i] != ctx) continue;
        for (unsigned j = i + 1; j < s_registered_count; j++) {
            s_registered[j - 1] = s_registered[j];
        }
        s_registered_count--;
        ctx->is_poll_owner = 0;
        break;
    }
    smp_spin_unlock(&s_registered_lock);
}

/*=================================================================
 * インターフェースのポーリング担当コアを変更する(target を core1 へ移す等)。
 *
 * 引数:
 *   ctx  - 対象インターフェース
 *   core - 新しい担当コア番号
 * コール元:
 *   shell_dispatch(), shell_ensure_tcp_session()
 * ===============================================================*/
/* ---- 段階 12: 網のコアの停止の引き継ぎ(netif.h の説明)---- */
#include "smp.h"
volatile uint32_t g_net_dead_ms = 500u;
volatile uint64_t g_net_dead_mask;
volatile uint64_t g_net_adopt[SMP_MAX_CORES];
volatile uint8_t  g_net_alias[SMP_MAX_CORES];
void (*g_net_core_lost_hook)(unsigned dead, unsigned adopter, int again);
__thread int t_net_rxq = -1;
static volatile uint32_t s_net_claim[SMP_MAX_CORES];     /* 0 = 誰も引き継いでいない、c = core c が引き継ぐ */
static volatile uint64_t s_net_lost_at[SMP_MAX_CORES];   /* 引き継いだ時刻(表示用)*/
static volatile uint32_t s_net_lost_conns[SMP_MAX_CORES];
typedef struct {
    uint64_t hb[SMP_MAX_CORES], t[SMP_MAX_CORES], last;
    uint64_t pending;   /* 止めた、止まるのを待っている */
} __attribute__((aligned(64))) net_watch_t;
static net_watch_t s_watch[SMP_MAX_CORES];
static volatile uint64_t s_net_back_req;   /* 戻ったコア(預かっているコアが受信キューを返す)*/

int net_core_back(unsigned d)
{
    if (d >= smp_ncores() || !(__atomic_load_n(&g_net_dead_mask, __ATOMIC_ACQUIRE) & smp_bit(d))) return -1;
    __atomic_or_fetch(&s_net_back_req, smp_bit(d), __ATOMIC_ACQ_REL);
    return 0;
}
int net_core_taken(unsigned d) { return d < smp_ncores() && (__atomic_load_n(&g_net_dead_mask, __ATOMIC_ACQUIRE) & smp_bit(d)) != 0; }
int net_core_back_done(unsigned d) { return d < smp_ncores() && !(__atomic_load_n(&g_net_dead_mask, __ATOMIC_ACQUIRE) & smp_bit(d)); }

/* 預かっているコア me が、戻ったコア d に受信キューを返す(me のコアで、受信のポーリングの外)。d のキューから受けた自分の接続は RST で閉じる
 * (d はその接続を知らないので、残すと客の次のセグメントに d が RST を返すまで宙に浮く)。客は張り直し、d が受ける */
static void net_core_give_back(unsigned d, unsigned me)
{
    __atomic_and_fetch(&g_net_adopt[me], ~smp_bit(d), __ATOMIC_ACQ_REL);
    const unsigned n = tcp_core_rxq_abort(d);
    for (unsigned c = 0; c < smp_ncores(); c++) s_watch[c].t[d] = 0;
    g_net_alias[d] = (uint8_t)d;
    __atomic_store_n(&s_net_claim[d], 0u, __ATOMIC_RELEASE);
    __atomic_and_fetch(&g_net_dead_mask, ~smp_bit(d), __ATOMIC_ACQ_REL);
    __atomic_and_fetch(&s_net_back_req, ~smp_bit(d), __ATOMIC_ACQ_REL);
    net_rss_place_dirty();
    uart_printf("[網のコア] core%u が戻った。core%u が受信キューを返した(そのキューから受けた接続 %u 本を RST で閉じた)\n", d, me, n);
}

unsigned net_core_live(unsigned core)
{
    for (unsigned i = 0; i < smp_ncores() && core < smp_ncores(); i++) {
        if ((__atomic_load_n(&g_net_dead_mask, __ATOMIC_ACQUIRE) & smp_bit(core)) == 0u) return core;
        core = g_net_alias[core];
    }
    return core;
}

static void net_rss_place_adopt(unsigned d, unsigned me);   /* 段階 29.0b */

/* 止まったのを確かめた後の引き継ぎ(me のコアで)。 */
static void net_core_take(unsigned d, unsigned me)
{
    g_net_alias[d] = (uint8_t)me;
    for (unsigned c = 0; c < smp_ncores(); c++)   /* d が前に引き継いでいたものも me へ */
        if (c != d && (__atomic_load_n(&g_net_dead_mask, __ATOMIC_ACQUIRE) & smp_bit(c)) && g_net_alias[c] == d) g_net_alias[c] = (uint8_t)me;
    __atomic_or_fetch(&g_net_dead_mask, smp_bit(d), __ATOMIC_ACQ_REL);
    const unsigned nconn = tcp_core_abandon(d);
    if (g_net_core_lost_hook) g_net_core_lost_hook(d, me, 0);
    const uint64_t moved = __atomic_exchange_n(&g_net_adopt[d], 0u, __ATOMIC_ACQ_REL);
    __atomic_or_fetch(&g_net_adopt[me], smp_bit(d) | moved, __ATOMIC_ACQ_REL);
    s_net_lost_at[d] = timer_now();
    s_net_lost_conns[d] = nconn;
    net_rss_place_adopt(d, me);
    (void)smp_locks_recover(d);   /* ほかのロックも、持ったままなら直して空ける(段階 29.6d)*/
    net_rss_place_dirty();
    uart_printf("[網のコア] core%u を引き継いだ(core%u。受信キュー 0x%llx を見る、捨てた TCP の接続 %u)\n",
                d, me, (unsigned long long)g_net_adopt[me], nconn);
}

volatile uint32_t g_net_role_core;
int net_role_take(unsigned d, unsigned me)
{
    if (g_net_mt_cores <= 1u || !net_core_in(d) || !net_core_in(me)) return -1;
    __atomic_store_n(&s_net_claim[d], me + 1u, __ATOMIC_RELEASE);
    net_core_take(d, me);
    return 0;
}

/*=================================================================
 * 網のコアの見張り(各網のコアが 10 ms ごと)。ほかの網のコアの心拍が g_net_dead_ms 進まなければ、CAS で取った 1 つの
 * コアがそれを止め、止まったのを確かめた次の回に引き継ぐ。引き継いだものは 10 ms ごとに上の層に掃き直させる。
 * コール元:
 *   net_poll_all_and_dispatch()
 * ===============================================================*/
static void net_core_watch(unsigned me)
{
    net_watch_t *w = &s_watch[me];
    if (w->last != 0u && !timeout_ms(w->last, 10u)) return;
    const uint64_t now = timer_now();
    w->last = now;
    const uint32_t lim = g_net_dead_ms;
    const unsigned n = g_net_mt_cores;
    for (uint64_t b = __atomic_load_n(&s_net_back_req, __ATOMIC_ACQUIRE) & __atomic_load_n(&g_net_adopt[me], __ATOMIC_ACQUIRE); b != 0u; b &= b - 1u)
        net_core_give_back((unsigned)__builtin_ctzll(b), me);
    const uint64_t dead = __atomic_load_n(&g_net_dead_mask, __ATOMIC_ACQUIRE);
    for (unsigned k = g_net_mt_lo; k < g_net_mt_lo + n && k < smp_ncores(); k++) {
        if (k == me || k == g_net_role_core || (dead & smp_bit(k)) || s_net_claim[k] != 0u) continue;
        uint64_t hb = 0;
        (void)smp_core_progress(k, &hb);
        if (w->t[k] == 0u || hb != w->hb[k]) { w->hb[k] = hb; w->t[k] = now; continue; }
        if (lim == 0u || !timeout_ms(w->t[k], lim)) continue;
        uint32_t exp = 0u;
        if (!__atomic_compare_exchange_n(&s_net_claim[k], &exp, me + 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
        uart_printf("[網のコア] core%u の心拍が %u ms 進まない。core%u が止めて引き継ぐ\n", k, (unsigned)lim, me);
        smp_core_halt(k);
        w->pending |= smp_bit(k);
    }
    for (uint64_t p = w->pending; p != 0u; p &= p - 1u) {
        const unsigned d = (unsigned)__builtin_ctzll(p);
        if (!smp_core_halted(d)) continue;
        w->pending &= ~smp_bit(d);
        net_core_take(d, me);
    }
    if (dead != 0u && g_net_core_lost_hook) {
        for (uint64_t m = dead; m != 0u; m &= m - 1u) {
            const unsigned d = (unsigned)__builtin_ctzll(m);
            if (net_core_live(d) == me) g_net_core_lost_hook(d, me, 1);
        }
    }
}

void net_core_watch_dump(void)
{
    const uint64_t dead = __atomic_load_n(&g_net_dead_mask, __ATOMIC_ACQUIRE);
    uart_printf("網のコア: 見張り %u ms、止まって引き継いだ 0x%llx\n", (unsigned)g_net_dead_ms, (unsigned long long)dead);
    for (unsigned d = 0; d < smp_ncores(); d++) {
        if (dead & smp_bit(d))
            uart_printf("  core%u -> core%u(捨てた TCP の接続 %u)\n", d, net_core_live(d), (unsigned)s_net_lost_conns[d]);
    }
    for (unsigned c = 0; c < smp_ncores(); c++)
        if (g_net_adopt[c]) uart_printf("  core%u が見る止まったコアの受信キュー: 0x%llx\n", c, (unsigned long long)g_net_adopt[c]);
}

int net_core_has_rx(unsigned core)
{
    unsigned n = g_net_mt_cores;
    if (n > 1u) return net_core_in(core);
    for (unsigned i = 0; i < s_registered_count; i++) {
        if (s_registered[i]->is_poll_owner && s_registered[i]->owner_core == core) return 1;
    }
    return 0;
}

void netif_set_owner_core(netif_t *ctx, unsigned core)
{
    ctx->owner_core = core;
}

/*=================================================================
 * 登録済みインターフェースを名前("mlx5-pf0" 等)で引く。
 *
 * 引数:
 *   name - 探す名前
 * 戻り値:
 *   見つかったインターフェース。無ければ NULL
 * コール元:
 *   shell_dispatch(), shell_ensure_tcp_session(), rdma_cm_fill_addr()
 * ===============================================================*/
netif_t *netif_find(const char *name)
{
    for (unsigned i = 0; i < s_registered_count; i++) {
        const char *a = s_registered[i]->name;
        const char *b = name;
        unsigned j = 0;
        while (a[j] != '\0' && b[j] != '\0' && a[j] == b[j]) j++;
        if (a[j] == '\0' && b[j] == '\0') {
            return s_registered[i];
        }
    }
    return NULL;
}

/*=================================================================
 * 登録済みインターフェースを自機 IPv4 で引く。TCP がコネクションの
 * local_ip から送信元インターフェースを逆引きするのに使う。
 *
 * 引数:
 *   ip - 探す IPv4(ホストバイトオーダー)
 * 戻り値:
 *   見つかったインターフェース。無ければ NULL
 * コール元:
 *   tcp_send_segment(), tcp_send_segment_lso(), tcp_send_bare_ack(),
 *   tcp_send_async_ex(), tcp_priv_try_grant_mlx5_async_overflow()
 * ===============================================================*/
netif_t *netif_find_by_ip(uint32_t ip)
{
    for (unsigned i = 0; i < s_registered_count; i++) {
        if (s_registered[i]->ip == ip) {
            return s_registered[i];
        }
    }
    return NULL;
}

/*=================================================================
 * IPv6 リンクローカルアドレスから登録済みインターフェースを引く。IPv6 の
 * アドレスは netif_t に持たず MAC から EUI-64 で毎回導出するので、ここでも
 * 各インターフェースの MAC から組み立てて比較する。
 *
 * 引数:
 *   addr - 探すリンクローカルアドレス(16 バイト)
 * 戻り値:
 *   見つかった netif_t、無ければ NULL
 * コール元:
 *   tcp_send_segment() 系(v6 コネクションの送信元インターフェース特定)
 * ===============================================================*/
netif_t *netif_find_by_ip6(const uint8_t addr[16])
{
    for (unsigned i = 0; i < s_registered_count; i++) {
        const uint8_t *mac = s_registered[i]->mac;
        uint8_t ll[16];
        for (unsigned j = 0; j < 16; j++) ll[j] = 0;
        ll[0] = 0xFE; ll[1] = 0x80;
        ll[8]  = (uint8_t)(mac[0] ^ 0x02u);
        ll[9]  = mac[1];
        ll[10] = mac[2];
        ll[11] = 0xFF;
        ll[12] = 0xFE;
        ll[13] = mac[3];
        ll[14] = mac[4];
        ll[15] = mac[5];

        int same = 1;
        for (unsigned j = 0; j < 16; j++) {
            if (ll[j] != addr[j]) { same = 0; break; }
        }
        if (same) return s_registered[i];

        /* グローバルアドレスでも引けるようにする(リンクローカルは MAC から
         * 導出できるがグローバルは導出できないので netif_t の状態を見る)。 */
        if (s_registered[i]->ip6_global_set) {
            int gsame = 1;
            for (unsigned j = 0; j < 16; j++) {
                if (s_registered[i]->ip6_global[j] != addr[j]) { gsame = 0; break; }
            }
            if (gsame) return s_registered[i];
        }
        /* 2 つ目以降のグローバルアドレス(RA の複数のプレフィックスから作ったもの)。 */
        for (unsigned k = 0; k < s_registered[i]->ip6_extra_cnt; k++) {
            int esame = 1;
            for (unsigned j = 0; j < 16; j++) {
                if (s_registered[i]->ip6_extra[k].addr[j] != addr[j]) { esame = 0; break; }
            }
            if (esame) return s_registered[i];
        }
    }
    return NULL;
}

/*=================================================================
 * 受信フレームの宛先 IP(ARP なら tpa、IPv4 なら dst_ip)を見て、同じ物理
 * NIC を共有する別名インターフェースの中にその IP を名乗るものがあれば
 * それを返す。無ければポーリング主体をそのまま返す。
 *
 * 引数:
 *   poller - このフレームをポーリングしたインターフェース
 *   nb     - 受信フレーム
 * 戻り値:
 *   このフレームを処理すべきインターフェース
 * コール元:
 *   net_poll_all_and_dispatch()
 * ===============================================================*/
static netif_t *netif_resolve_frame_owner(netif_t *poller, const net_buf_t *nb)
{
    if (nb->len < 14u + 20u) return poller;  /* ARP/IPどちらの最小長にも満たない */

    uint16_t etype = (uint16_t)(((unsigned)nb->data[12] << 8) | (unsigned)nb->data[13]);
    const uint8_t *tgt;
    if (etype == 0x0806u && nb->len >= 14u + 28u) {
        tgt = &nb->data[14u + 24u];  /* ARP: Target Protocol Address */
    } else if (etype == 0x0800u) {
        tgt = &nb->data[14u + 16u]; /* IPv4: Destination Address */
    } else if (etype == 0x86DDu && nb->len >= 14u + 40u) {
        /* IPv6: 宛先アドレス(ヘッダ先頭から 24 バイト目)を見て、グローバル
         * アドレスを名乗っている別名インターフェースへ回す。**これが無いと
         * A1 の IPv6 エンドツーエンドが組めない** -- 別名の netif_t を
         * 一時登録しても、フレームは常にポーリング主体のものとして処理されて
         * しまう(IPv4 は上の分岐で振り分けている)。
         * リンクローカルとマルチキャストは対象外(下位 3 バイトが EUI-64 由来で
         * 一意なので、従来どおりポーリング主体で処理すればよい)。 */
        const uint8_t *d6 = &nb->data[14u + 24u];
        if (d6[0] != 0xFFu && !(d6[0] == 0xFEu && (d6[1] & 0xC0u) == 0x80u)) {
            for (unsigned i = 0; i < s_registered_count; i++) {
                netif_t *c = s_registered[i];
                if (!c->ip6_global_set || c->nic != poller->nic ||
                    c->nic_priv != poller->nic_priv) {
                    continue;
                }
                int same = 1;
                for (unsigned j = 0; j < 16u; j++) {
                    if (c->ip6_global[j] != d6[j]) { same = 0; break; }
                }
                if (same) return c;
                for (unsigned k = 0; k < c->ip6_extra_cnt; k++) {
                    int esame = 1;
                    for (unsigned j = 0; j < 16u; j++) {
                        if (c->ip6_extra[k].addr[j] != d6[j]) { esame = 0; break; }
                    }
                    if (esame) return c;
                }
            }
        }
        return poller;
    } else {
        return poller;
    }
    uint32_t target_ip = ((uint32_t)tgt[0] << 24) | ((uint32_t)tgt[1] << 16) |
                          ((uint32_t)tgt[2] << 8) | (uint32_t)tgt[3];
    if (target_ip == poller->ip) return poller;

    for (unsigned i = 0; i < s_registered_count; i++) {
        netif_t *c = s_registered[i];
        if (c != poller && c->nic == poller->nic && c->nic_priv == poller->nic_priv &&
            c->ip == target_ip) {
            return c;
        }
    }
    return poller;
}

/*=================================================================
 * 宛先アドレスから送信に使う宛先 MAC を解決する。宛先が自分のサブネット外
 * なら「宛先の MAC」ではなく「ゲートウェイの MAC」を引くのが要点で、
 * L3 の宛先アドレスはそのままにして L2 の宛先だけをルータへ向ける。
 *
 * TCP の送信ホットパスは同じ判定を tcp_resolve_mac() に持っており
 * (キャッシュ照合を挟むため)、こちらは UDP/シェルなどの冷たい経路が使う。
 *
 * 引数:
 *   dst     - 宛先アドレス(IPv4/IPv6)
 *   out_mac - 解決した MAC の格納先
 * 戻り値:
 *   0=解決できた、-1=失敗
 * コール元:
 *   shell_udptest(), shell_udptest6(), shell_routetest()
 * ===============================================================*/
int net_resolve_mac(const netaddr_t *dst, uint8_t out_mac[ETH_ALEN])
{
    if (dst->family == NETADDR_V6) {
        return ndp_resolve(netif_next_hop6(g_active_ctx, dst->a), out_mac);
    }
    return arp_resolve(netif_next_hop4(g_active_ctx, netaddr_v4_host(dst)), out_mac);
}

/*=================================================================
 * インターフェースの IPv4 アドレスと IPv6 リンクローカルについて重複
 * アドレス検出を行い、結果を netif_t へ記録する。IPv4 は RFC 5227 の
 * ARP Probe、IPv6 は RFC 4862 の DAD。
 *
 * どちらも「応答が返ってこないこと」で空きと判断するので、衝突が無い場合は
 * 待ち時間ぶん(既定で 1 アドレスあたり ARP_PROBE_NUM * ARP_PROBE_INTERVAL_MS)
 * を必ず消費する。起動時に全インターフェースへ 1 回ずつ走らせるので、
 * この値がそのまま起動時間に乗る。
 *
 * 引数:
 *   ctx - 検査するインターフェース
 * 戻り値:
 *   0=どちらも衝突なし、-1=いずれかで衝突を検出した
 * コール元:
 *   run_shell(), shell_dadtest()
 * ===============================================================*/
int net_dup_addr_detect(netif_t *ctx)
{
    if (!ctx) return -1;

    netif_t *prev = g_active_ctx;
    netif_activate(ctx);

    uint8_t mac[ETH_ALEN];
    int conflict = 0;

    int r4 = arp_probe(ctx->ip, ARP_PROBE_NUM, ARP_PROBE_INTERVAL_MS, mac);
    if (r4 == 1) {
        ctx->ipv4_dup = NETIF_DAD_CONFLICT;
        for (unsigned i = 0; i < ETH_ALEN; i++) ctx->dup_mac4[i] = mac[i];
        uart_printf("[!!] %s: IPv4 アドレス %u.%u.%u.%u は既に "
                    "%02x:%02x:%02x:%02x:%02x:%02x が使用しています(RFC 5227 ARP Probe)\n",
                    ctx->name,
                    (ctx->ip >> 24) & 0xFFu, (ctx->ip >> 16) & 0xFFu,
                    (ctx->ip >> 8) & 0xFFu, ctx->ip & 0xFFu,
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        conflict = 1;
    } else if (r4 == 0) {
        ctx->ipv4_dup = NETIF_DAD_PASSED;
    }

    /* リンクローカルは MAC から導出するので、activate 後に取る必要がある。 */
    uint8_t ll[16];
    ipv6_link_local_addr(ll);
    int r6 = ipv6_dad(ll, ARP_PROBE_NUM, ARP_PROBE_INTERVAL_MS, mac);
    if (r6 == 1) {
        ctx->dad_state = NETIF_DAD_CONFLICT;
        for (unsigned i = 0; i < ETH_ALEN; i++) ctx->dup_mac6[i] = mac[i];
        uart_printf("[!!] %s: IPv6 リンクローカルが既に "
                    "%02x:%02x:%02x:%02x:%02x:%02x に使われています(RFC 4862 DAD)\n",
                    ctx->name, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        conflict = 1;
    } else if (r6 == 0) {
        ctx->dad_state = NETIF_DAD_PASSED;
    }

    netif_activate(prev);
    return conflict ? -1 : 0;
}

/*=================================================================
 * 近隣キャッシュ(ARP / NDP)の有効なエントリを全部 STALE にする(R4)。
 * **消さない**: MAC は返し続け、次に使われたときに NUD の DELAY -> 確認要求で
 * 確かめ直す(RFC 4861 7.3。Linux もリンクが上がったときは消さない)。
 * 失効時刻を今にし、probe_at = 0(「失効後まだ使われていない」の印)に戻す。
 *
 * 引数:
 *   ni - 対象インターフェース
 * 戻り値:
 *   STALE にしたエントリの数
 * コール元:
 *   net_link_up()
 * ===============================================================*/
unsigned net_neigh_mark_stale(netif_t *ni)
{
    if (!ni) return 0;
    const uint64_t now = timer_now();
    unsigned n = 0;
    for (unsigned i = 0; i < ARP_CACHE_SIZE; i++) {
        arp_cache_entry_t *e = &ni->arp_cache[i];
        if (!e->valid || (int64_t)(now - e->expires_at) >= 0) continue;
        e->expires_at = now;
        e->probe_at   = 0;
        e->probes     = 0;
        n++;
    }
    for (unsigned i = 0; i < NDP_CACHE_SIZE; i++) {
        ndp_cache_entry_t *e = &ni->ndp_cache[i];
        if (!e->valid || (int64_t)(now - e->expires_at) >= 0) continue;
        e->expires_at = now;
        e->probe_at   = 0;
        e->probes     = 0;
        n++;
    }
    return n;
}

/*=================================================================
 * リンクが上がったときに、そのインターフェースのアドレスを確かめ直して
 * リンクへ知らせ直す(R4、PLAN_recovery.md 5 章)。リンクが落ちている間に
 * 別のスイッチへ挿し直されたかもしれないので:
 *
 *  1. MLD の非要請 Report(ipv6_link_up() の先頭。DAD の NS より先)
 *  2. IPv4 の ARP Probe -> Announcement(= Gratuitous ARP、RFC 5227 2.3)と、
 *     IPv6 リンクローカルの DAD(net_dup_addr_detect())
 *  3. グローバルアドレスの DAD と非要請 NA(ipv6_link_up())
 *  4. 近隣キャッシュを STALE にする(消さない)
 *
 * PMTU の学習値は残す(経路の性質で、リンクの上下では変わらない見込み)。
 * 受信を回すので**受信処理の中からは呼ばない**。そのインターフェースの受信を
 * 見るコアのジョブから呼ぶ(main.c のリンクの監視)。
 *
 * 引数:
 *   ni - 対象インターフェース
 * 戻り値:
 *   0=衝突なし、-1=いずれかのアドレスで衝突を検出した
 * コール元:
 *   main.c の app_link_relearn_fn()
 * ===============================================================*/
int net_link_up(netif_t *ni)
{
    if (!ni) return -1;
    netif_t *prev = g_active_ctx;
    netif_activate(ni);
    ipv6_mld_report_all(ni);
    int rc = net_dup_addr_detect(ni);
    int na = ipv6_link_up(ni);
    unsigned st = net_neigh_mark_stale(ni);
    uart_printf("[link] %s: アドレスを知らせ直しました(衝突=%s、非要請 NA %d 個、近隣キャッシュ %u 個を STALE に)\n",
                ni->name ? ni->name : "?", rc ? "あり" : "なし", na, st);
    netif_activate(prev);
    return rc;
}

#define NET_POLL_BATCH_MAX 64u

/* [計数] 受信の周回(`rxstat`)。コアごとに 1 つ(他のコアと行を共有しない)。
 * 1 回の net_poll_all_and_dispatch() の中で、インターフェース 1 つから拾ったフレームの数を
 * 0 / 1 / 2-3 / 4-7 / 8-15 / 16-31 / 32-63 / 64(上限)に分けて数え、拾う前に待っていた CQE の
 * おおよその数(rx_pending)と、周回の中で使った時間(TSC)も数える。 */
volatile int g_net_hw_dead;
volatile uint32_t g_rxstat_on;
typedef struct {
    uint64_t polls;            /* インターフェース 1 つを見た回数 */
    uint64_t frames;
    uint64_t hist[8];
    uint64_t pend[5];          /* 拾う前に待っていた CQE: 0 / >=32 / >=64 / >=128 / >=192 */
    uint64_t tsc_in;           /* net_poll_all_and_dispatch() の中にいた TSC */
    uint64_t calls;
    uint64_t tsc_first, tsc_last;
} __attribute__((aligned(64))) rxstat_t;
static rxstat_t s_rxstat[SMP_MAX_CORES];
static uint64_t s_rxstat_t0_ns;

static inline uint64_t rxstat_tsc(void) { return __builtin_ia32_rdtsc(); }

static inline unsigned rxstat_bucket(unsigned k)
{
    if (k == 0u) return 0u;
    if (k >= NET_POLL_BATCH_MAX) return 7u;
    unsigned b = 1u;
    while ((2u << (b - 1u)) <= k && b < 6u) b++;
    return b;   /* 1:1 2:2-3 3:4-7 4:8-15 5:16-31 6:32-63 */
}

/*=================================================================
 * シェルの `rxstat`。受信の周回の計数をコアごとに出す。
 * 引数:
 *   clear - 非 0 なら 0 に戻して数え直す
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
void netif_rxstat_show(int clear)
{
    if (clear) {
        for (unsigned c = 0; c < smp_ncores(); c++) {
            volatile uint8_t *p = (volatile uint8_t *)&s_rxstat[c];
            for (unsigned i = 0; i < sizeof(rxstat_t); i++) p[i] = 0;
        }
        s_rxstat_t0_ns = timer_now();
        uart_printf("rxstat: 0 に戻しました(計数は %s)\n", g_rxstat_on ? "on" : "off");
        return;
    }
    uint64_t ns = timer_now() - s_rxstat_t0_ns;
    uart_printf("rxstat: 計数 %s、基準から %llu ms\n", g_rxstat_on ? "on" : "off", (unsigned long long)(ns / 1000000u));
    for (unsigned c = 0; c < smp_ncores(); c++) {
        rxstat_t *s = &s_rxstat[c];
        if (!s->polls) continue;
        uint64_t span = s->tsc_last - s->tsc_first;
        uart_printf("  core%u: 周回 %llu(インターフェースを見た回数 %llu)/ フレーム %llu(1 回あたり %llu.%02llu)\n",
                    c, (unsigned long long)s->calls, (unsigned long long)s->polls, (unsigned long long)s->frames,
                    (unsigned long long)(s->frames / s->polls), (unsigned long long)(s->frames * 100u / s->polls % 100u));
        uart_printf("    拾った数の分布(0 / 1 / 2-3 / 4-7 / 8-15 / 16-31 / 32-63 / 64=上限): %llu / %llu / %llu / %llu / %llu / %llu / %llu / %llu\n",
                    (unsigned long long)s->hist[0], (unsigned long long)s->hist[1], (unsigned long long)s->hist[2],
                    (unsigned long long)s->hist[3], (unsigned long long)s->hist[4], (unsigned long long)s->hist[5],
                    (unsigned long long)s->hist[6], (unsigned long long)s->hist[7]);
        uart_printf("    拾う前に待っていた CQE(<32 / >=32 / >=64 / >=128 / >=192): %llu / %llu / %llu / %llu / %llu\n",
                    (unsigned long long)s->pend[0], (unsigned long long)s->pend[1], (unsigned long long)s->pend[2],
                    (unsigned long long)s->pend[3], (unsigned long long)s->pend[4]);
        if (span) {
            uart_printf("    周回の中の時間 %llu%%(TSC %llu / %llu)、周回 1 回 %llu TSC、フレーム 1 個 %llu TSC(中の時間)\n",
                        (unsigned long long)(s->tsc_in * 100u / span), (unsigned long long)s->tsc_in, (unsigned long long)span,
                        (unsigned long long)(span / (s->calls ? s->calls : 1u)),
                        (unsigned long long)(s->tsc_in / (s->frames ? s->frames : 1u)));
        }
    }
}

/* ---- 受信フレームのコア間配送(マルチコア分散) --------------------------
 *
 * **NIC の受信キューは PF に 1 本しか無い**ので、RQ を見るのは常に
 * netif の owner_core 1 コア。そこで 4-tuple のハッシュから担当コアを決め、
 * 自分の担当でなければ相手コアのリングへ積む。渡された側は
 * net_poll_all_and_dispatch() の先頭で自分のリングを消費する。
 *
 * **同じコネクションは必ず同じコアへ行く**ので、TCP の状態
 * (s_conns[core] / s_priv[core])をコアまたぎで触ることにはならない。
 * net_buf は所有コアを持つので、渡した先で解放してよい(net_buf.c)。 */
volatile uint32_t g_net_mt_cores = 1u;   /* 1 = 従来の単一コア(陰性対照) */
volatile uint32_t g_net_mt_lo = 1u;

/* RSS の鍵。**素性の分かっている標準の RSS 鍵を使う**(規則的な鍵だと入力ビットが出力の下位ビットへ効かず、
 * 全コネクションが同じバケツへ落ちた)。固定値なのは、起動ごとに分散先が変わると測定が再現しないため。
 * mlx5.c の TIR もこの鍵を使う。 */
const uint8_t g_net_rss_key[40] = {
    0x6du, 0x5au, 0x56u, 0xdau, 0x25u, 0x5bu, 0x0eu, 0xc2u,
    0x41u, 0x67u, 0x25u, 0x3du, 0x43u, 0xa3u, 0x8fu, 0xb0u,
    0xd0u, 0xcau, 0x2bu, 0xcbu, 0xaeu, 0x7bu, 0x30u, 0xb4u,
    0x77u, 0xcbu, 0x2du, 0xa3u, 0x80u, 0x30u, 0xf2u, 0x0cu,
    0x6au, 0x42u, 0xb7u, 0x3bu, 0xbeu, 0xacu, 0x01u, 0xfau,
};

static unsigned rss_hash_idx(uint32_t sip, uint32_t dip, uint16_t sport, uint16_t dport)
{
    /* ハッシュに入れる順は 送信元 IP / 宛先 IP / 送信元ポート / 宛先ポート(どれもネットワークのバイト順)。 */
    uint8_t in[12] = {
        (uint8_t)(sip >> 24), (uint8_t)(sip >> 16), (uint8_t)(sip >> 8), (uint8_t)sip,
        (uint8_t)(dip >> 24), (uint8_t)(dip >> 16), (uint8_t)(dip >> 8), (uint8_t)dip,
        (uint8_t)(sport >> 8), (uint8_t)sport, (uint8_t)(dport >> 8), (uint8_t)dport,
    };
    /* Toeplitz: 入力の 1 ビットごとに、鍵をそのビット位置から 32 ビット切り出したものを XOR する。 */
    uint32_t h = 0;
    uint32_t v = ((uint32_t)g_net_rss_key[0] << 24) | ((uint32_t)g_net_rss_key[1] << 16) |
                 ((uint32_t)g_net_rss_key[2] << 8) | g_net_rss_key[3];
    for (unsigned i = 0; i < sizeof(in); i++) {
        for (unsigned b = 0; b < 8u; b++) {
            if (in[i] & (0x80u >> b)) h ^= v;
            v <<= 1;
            if (g_net_rss_key[i + 4u] & (0x80u >> b)) v |= 1u;
        }
    }
    return h & (NET_RSS_TABLE_SIZE - 1u);   /* 表はハッシュの下位ビットで引く */
}

/* RSS の表の今の中身(マス -> コア番号。コア c は rxq[c - g_net_mt_lo] を見る)。書き換えるのは net_rss_place_poll() だけ */
static volatile uint8_t s_rss_tbl[NET_RSS_TABLE_SIZE];

int net_rss_core_v4(uint32_t sip, uint32_t dip, uint16_t sport, uint16_t dport)
{
    if (g_net_mt_cores <= 1u) return -1;
    return s_rss_tbl[rss_hash_idx(sip, dip, sport, dport)];
}

/* ---- 新しい接続を空いているコアへ向ける(段階 29.0b。netif.h の説明)---- */
volatile uint32_t g_net_rss_place = 1u;
int (*g_net_rss_table_step)(unsigned n, const uint8_t *core_of);
int (*g_net_rss_adopt)(unsigned dead, unsigned me);
_Static_assert(NET_RSS_TABLE_SIZE == 64u, "s_rss_moving は 64 ビット");
static volatile uint64_t s_rss_moving;                       /* 書き換えている途中のマス */
/* マスごとの接続の数(受けている途中の SYN を含む)。足し引きしたコアごとに持ち、見るときに足す(段階 29.6d: 数える途中で止まった
 * コアの分だけを 0 に戻せる。前は 1 つの数で、ずれるとそのマスを二度と動かせなかった)*/
static volatile uint32_t s_rss_cntc[SMP_MAX_CORES][NET_RSS_TABLE_SIZE] __attribute__((aligned(64)));
static uint32_t rss_cnt(unsigned b) { uint32_t n = 0; for (unsigned c = 0; c < smp_ncores(); c++) n += __atomic_load_n(&s_rss_cntc[c][b], __ATOMIC_SEQ_CST); return n; }
static volatile uint32_t s_rss_conns[SMP_MAX_CORES];         /* コアごとの接続の数 */
static volatile uint32_t s_core_duty[SMP_MAX_CORES];
static volatile uint32_t s_rss_dirty;                        /* 接続の数か役が変わった(配り直しを考える)*/
static smp_spinlock_t    s_rss_lock;
static uint64_t s_rss_last, s_rss_n, s_rss_fail, s_rss_busy, s_rss_max_us;   /* s_rss_lock の中で書く */
static uint32_t s_rss_credit;
#define RSS_MOVE_BURST  16u     /* 続けて書き換えてよい回数。使い切ったら 1 ms に 1 回(SYN が大量に来ても命令を出し続けない)*/

void net_rss_place_dirty(void) { __atomic_store_n(&s_rss_dirty, 1u, __ATOMIC_RELEASE); }

void net_core_duty(unsigned core, uint32_t bit, int on)
{
    if (core >= smp_ncores()) return;
    if (on) __atomic_or_fetch(&s_core_duty[core], bit, __ATOMIC_ACQ_REL);
    else __atomic_and_fetch(&s_core_duty[core], ~bit, __ATOMIC_ACQ_REL);
    net_rss_place_dirty();
}

int net_rss_bucket_v4(const uint8_t *remote, const uint8_t *local, uint16_t rport, uint16_t lport)
{
    if (g_net_mt_cores <= 1u) return -1;
    const uint32_t s = ((uint32_t)remote[0] << 24) | ((uint32_t)remote[1] << 16) | ((uint32_t)remote[2] << 8) | remote[3];
    const uint32_t d = ((uint32_t)local[0] << 24) | ((uint32_t)local[1] << 16) | ((uint32_t)local[2] << 8) | local[3];
    return (int)rss_hash_idx(s, d, rport, lport);
}

void net_rss_conn_add(unsigned b, unsigned core)
{
    __atomic_add_fetch(&s_rss_cntc[core][b], 1u, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&s_rss_conns[core], 1u, __ATOMIC_ACQ_REL);
    net_rss_place_dirty();
}

void net_rss_conn_del(unsigned b, unsigned core)
{
    __atomic_sub_fetch(&s_rss_conns[core], 1u, __ATOMIC_ACQ_REL);
    __atomic_sub_fetch(&s_rss_cntc[core][b], 1u, __ATOMIC_SEQ_CST);
    net_rss_place_dirty();
}

void net_rss_core_lost(unsigned core)
{
    for (unsigned b = 0; b < NET_RSS_TABLE_SIZE; b++) __atomic_store_n(&s_rss_cntc[core][b], 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&s_rss_conns[core], 0u, __ATOMIC_RELEASE);
    net_rss_place_dirty();
}

/* 数えてから「書き換え中か」を見る。書き換える側は「書き換え中」を立ててから数を見る。どちらかが必ず相手に気付く */
int net_rss_syn_enter(unsigned b, unsigned qcore)
{
    const unsigned me = smp_core_index();
    __atomic_add_fetch(&s_rss_cntc[me][b], 1u, __ATOMIC_SEQ_CST);
    if ((__atomic_load_n(&s_rss_moving, __ATOMIC_SEQ_CST) & (1ull << b)) == 0u && s_rss_tbl[b] == qcore) return 0;
    __atomic_sub_fetch(&s_rss_cntc[me][b], 1u, __ATOMIC_SEQ_CST);
    return -1;
}
void net_rss_syn_leave(unsigned b) { __atomic_sub_fetch(&s_rss_cntc[smp_core_index()][b], 1u, __ATOMIC_SEQ_CST); }

int net_rss_queue_of(unsigned b)
{
    if (__atomic_load_n(&s_rss_moving, __ATOMIC_SEQ_CST) & (1ull << b)) return -1;
    return s_rss_tbl[b];
}

void net_rss_place_reset(unsigned n)
{
    if (n < 2u) return;
    uint8_t t[NET_RSS_TABLE_SIZE];
    for (unsigned i = 0; i < NET_RSS_TABLE_SIZE; i++) s_rss_tbl[i] = t[i] = (uint8_t)(i % n + g_net_mt_lo);
    if (g_net_rss_table_step) {   /* 起動の途中(接続なし)なので、ここでは待つ */
        int r = g_net_rss_table_step(n, t);
        while (r > 0) r = g_net_rss_table_step(n, NULL);
        if (r != 0) {
            uart_printf("[!] RSS の表を戻せない。新しい接続の向け直しをやめる\n");
            g_net_rss_table_step = NULL;
        }
    }
    s_rss_credit = RSS_MOVE_BURST;
    net_rss_place_dirty();
}

/* 今いちばん空いている網のコアの集まり(ビット = コア番号)。止まったコアは入れない */
static uint64_t rss_best_cores(unsigned n)
{
    const uint64_t dead = __atomic_load_n(&g_net_dead_mask, __ATOMIC_ACQUIRE);
    uint32_t best = ~0u;
    uint64_t set = 0;
    for (unsigned c = g_net_mt_lo; c < g_net_mt_lo + n && c < smp_ncores(); c++) {
        if (dead & smp_bit(c)) continue;
        const uint32_t s = s_rss_conns[c] * 2u + (s_core_duty[c] != 0u ? 1u : 0u);
        if (s < best) { best = s; set = 0; }
        if (s == best) set |= smp_bit(c);
    }
    return set;
}

/* 書き換えの途中の状態。s_rss_lock を持ったまま周回をまたぐ(持ち主が止まったら net_rss_place_adopt() が移す)*/
static uint8_t  s_rss_cur[NET_RSS_TABLE_SIZE], s_rss_want[NET_RSS_TABLE_SIZE];
static uint64_t s_rss_t0;
static volatile uint32_t s_rss_busy_core;   /* NIC の返事を待っているコア + 1(0 = 途中のものは無い)*/
static int      s_rss_undo;                 /* 失敗して元の表を書き戻している */

/* 途中の書き換えを進める(返事を受け取れたら終える)*/
static void net_rss_place_step(unsigned n)
{
    const int r = g_net_rss_table_step(n, NULL);
    if (r > 0) return;
    if (r < 0 && !s_rss_undo) {   /* 片方のポートだけ書けたかもしれない: 元の表を書き戻す */
        s_rss_undo = 1;
        s_rss_fail++;
        if (g_net_rss_table_step(n, s_rss_cur) > 0) return;
    }
    if (s_rss_undo) {
        g_net_rss_table_step = NULL;
        uart_printf("[!] RSS の表を書き換えられない。新しい接続の向け直しをやめる\n");
    } else {
        for (unsigned b = 0; b < NET_RSS_TABLE_SIZE; b++) s_rss_tbl[b] = s_rss_want[b];
    }
    s_rss_n++;
    s_rss_last = timer_now();
    const uint64_t us = get_us_from(s_rss_t0);
    if (us > s_rss_max_us) s_rss_max_us = us;
    __atomic_store_n(&s_rss_moving, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&s_rss_busy_core, 0u, __ATOMIC_RELEASE);
    smp_spin_unlock(&s_rss_lock);
}

/* 網のコア d が書き換えの途中で止まった: me が続ける(net_core_take() から)*/
static void net_rss_place_adopt(unsigned d, unsigned me)
{
    if ((__atomic_load_n(&s_rss_lock, __ATOMIC_ACQUIRE) & 0xFFu) != d + 1u) return;
    if (__atomic_load_n(&s_rss_busy_core, __ATOMIC_ACQUIRE) == 0u) {   /* 命令を出す前(か、終えた後)に止まった */
        __atomic_store_n(&s_rss_moving, 0u, __ATOMIC_SEQ_CST);
        __atomic_store_n(&s_rss_lock, 0u, __ATOMIC_RELEASE);
        return;
    }
    __atomic_store_n(&s_rss_lock, smp_lock_word(me), __ATOMIC_RELEASE);
    if (g_net_rss_adopt && g_net_rss_adopt(d, me) == 0 && g_net_rss_table_step)   /* 出し直す(同じ表を 2 回書いても同じ)*/
        (void)g_net_rss_table_step(g_net_mt_cores, s_rss_undo ? s_rss_cur : s_rss_want);
    __atomic_store_n(&s_rss_busy_core, me + 1u, __ATOMIC_RELEASE);
}

/*=================================================================
 * 接続の数か役が変わっていれば、接続の無いマスをいちばん空いているコアへ向け直す。いちばん空いているコア自身が行う。
 * NIC の返事(1〜2 ms かかることがある)は待たず、後の周回で受け取る。
 * コール元:
 *   net_poll_all_and_dispatch()(網のコアだけ)
 * ===============================================================*/
static void net_rss_place_poll(unsigned me, unsigned n)
{
    const uint32_t bc = __atomic_load_n(&s_rss_busy_core, __ATOMIC_ACQUIRE);
    if (bc != 0u) { if (bc == me + 1u) net_rss_place_step(n); return; }
    if (g_net_rss_table_step == NULL) return;
    const uint64_t best = rss_best_cores(n);
    if (best == 0u || (unsigned)__builtin_ctzll(best) != me) return;
    if (!smp_spin_trylock(&s_rss_lock)) return;
    s_rss_t0 = timer_now();
    if (s_rss_credit < RSS_MOVE_BURST && s_rss_last != 0u) {
        const uint64_t ms = (s_rss_t0 - s_rss_last) / 1000000u;
        if (ms != 0u) { s_rss_credit = ms > RSS_MOVE_BURST - s_rss_credit ? RSS_MOVE_BURST : s_rss_credit + (uint32_t)ms; s_rss_last = s_rss_t0; }
    }
    if (s_rss_credit == 0u) { smp_spin_unlock(&s_rss_lock); return; }   /* 印は残す: 回数が戻ったら行う */
    __atomic_store_n(&s_rss_dirty, 0u, __ATOMIC_SEQ_CST);

    uint64_t mask = 0;
    uint64_t m = best;
    for (unsigned b = 0; b < NET_RSS_TABLE_SIZE; b++) {
        s_rss_cur[b] = s_rss_want[b] = s_rss_tbl[b];
        if (b == 0u || rss_cnt(b) != 0u) continue;
        if (!g_net_rss_place) s_rss_want[b] = (uint8_t)(b % n + g_net_mt_lo);
        else {
            if (m == 0u) m = best;
            s_rss_want[b] = (uint8_t)__builtin_ctzll(m);
            m &= m - 1u;
        }
        if (s_rss_want[b] != s_rss_cur[b]) mask |= 1ull << b;
    }
    if (mask == 0u) { smp_spin_unlock(&s_rss_lock); return; }
    __atomic_store_n(&s_rss_moving, mask, __ATOMIC_SEQ_CST);
    for (uint64_t k = mask; k != 0u; k &= k - 1u) {   /* 印を立てる前に SYN を受け始めたマスは動かさない */
        const unsigned b = (unsigned)__builtin_ctzll(k);
        if (rss_cnt(b) != 0u) { s_rss_want[b] = s_rss_cur[b]; s_rss_busy++; }
    }
    s_rss_undo = 0;
    s_rss_credit--;
    __atomic_store_n(&s_rss_busy_core, me + 1u, __ATOMIC_RELEASE);
    if (g_net_rss_table_step(n, s_rss_want) <= 0) net_rss_place_step(n);   /* 装置が 1 台も無いなど、その場で終わった */
}

void net_rss_place_show(void)
{
    uart_printf("rssplace: %u(1 = 新しい接続を空いているコアへ)、書き換え %llu 回(最大 %llu us、失敗 %llu、SYN と重なって残したマス %llu)、預かっている SYN %u\n",
                (unsigned)g_net_rss_place, (unsigned long long)s_rss_n, (unsigned long long)s_rss_max_us, (unsigned long long)s_rss_fail,
                (unsigned long long)s_rss_busy, (unsigned)g_tcp_syn_deferred);
    for (unsigned c = g_net_mt_lo; net_core_in(c) && c < smp_ncores() && g_net_mt_cores > 1u; c++) {
        unsigned k = 0, u = 0;
        for (unsigned b = 0; b < NET_RSS_TABLE_SIZE; b++) if (s_rss_tbl[b] == c) { k++; u += rss_cnt(b) != 0u; }
        uart_printf("  core%u: 接続 %u 本、ほかの役 0x%x、マス %u(接続あり %u)\n", c, (unsigned)s_rss_conns[c], (unsigned)s_core_duty[c], k, u);
    }
}
volatile net_mt_counter_t g_net_mt_consumed[SMP_MAX_CORES];




/*=================================================================
 * 自コアが担当する全インターフェースを巡回し、受信フレームを 1 インター
 * フェースあたり最大 NET_POLL_BATCH_MAX 個まで取り出して eth_dispatch()
 * へ流す。アクティブインターフェースは呼び出し前の値に復元して返る。
 *
 * 戻り値:
 *   1=1 フレーム以上受信した、0=何も来ていなかった
 * コール元:
 *   run_shell(), worker_main(), tcp_poll_once_ex(), arp_resolve(),
 *   shell_ensure_tcp_session()
 * ===============================================================*/
int net_poll_all_and_dispatch(void)
{
    unsigned core = smp_core_index();
    /* HCA の作り直し(R5)で全コアを止めている間は、待ちのループの中のワーカもここで止まる。 */
    if (g_smp_halt_req) smp_halt_point();
    /* ufs(SMP): 別のコアに届いた、このコアでバインドした UDP を渡す(受信を持たないコアでも)。 */
    udp_deliver_poll();
    netif_t *prev = g_active_ctx;
    int got_frame = 0;

    /* **RSS 有効時は、受信を見るコア(net_core_in)が自分の RQ だけを見る。**
     * NIC が 4-tuple のハッシュで配るので、同じコネクションのフレームは
     * 必ず同じコアへ届く -- ソフトウェアで配り直す必要はない。
     * 段階 29.5e: コア 0 も同じように見る(シェルは待たずに読み、命令の中の待ちでも受信を回す。main.c)。
     * 単一コアのときは従来どおり owner_core だけが見る。 */
    unsigned n = g_net_mt_cores;
    if (n > 1u) {
        if (!net_core_in(core)) {
            netif_activate(prev);
            return 0;
        }
        /* 段階 12: 止まって引き継がれたコアが戻った後、預かったコアが受信キューを返すまでは自分のキューを見ない */
        if (__builtin_expect((__atomic_load_n(&g_net_dead_mask, __ATOMIC_ACQUIRE) >> core) & 1u, 0)) {
            netif_activate(prev);
            return 0;
        }
    }

    /* **時間で進める IPv6 の仕事**(DAD の判定、MLD の再送、寿命切れの掃除)を、
     * 受信を見るコアの 256 周に 1 回だけ呼ぶ。IPv6 のフレームが来ないあいだも進める
     * ため。仕事が無ければ ipv6_timer_tick() は旗を 1 つ読んで戻る。 */
    {
        static uint32_t s_tick_div[SMP_MAX_CORES];
        if (((++s_tick_div[core]) & 0xFFu) == 0u) ipv6_timer_tick();
    }

    /* **受信フレーム数はローカルに溜めて、最後に 1 回だけ書く。**
     * volatile な 64bit の read-modify-write を**フレームごとに**回すと
     * read が目に見えて落ちる(512B read 264k -> 168k、4K read 184k -> 144k)。
     * `g_net_mt_cores > 1` にしただけで分散していなくても落ちるので、
     * 「分散が遅い」と誤読しかけた。**診断カウンタの代金は、診断したい
     * 効果と同じ桁になりうる。** */
    unsigned consumed = 0;
    const int rs_on = (int)g_rxstat_on;
    uint64_t rs_t0 = rs_on ? rxstat_tsc() : 0u;

    /* **前の巡回で応答へ相乗りできなかった ACK をここで返す。**
     * 借りが無ければ何もしない(コアごとの旗 1 個を見るだけ)。 */
    tcp_ack_flush_deferred();
    /* 待ち行列で確立した接続の引き渡しは持ち主のコアが行う(待っている
     * ジョブが別のコアに居ても、ここで受け皿へ渡して accept_ready を立てる)。 */
    tcp_backlog_service();

    /* 段階 12: 網のコアの見張り(1,024 回に 1 回だけ時計を読む)と、ロックを持ったまま止まる試験 */
    if (n > 1u) {
        static uint32_t s_watch_div[SMP_MAX_CORES];
        if (((++s_watch_div[core]) & 0x3FFu) == 0u) net_core_watch(core);
    }
    /* 段階 29.0b: 新しい接続の向き先を直す。預かった SYN のうち、このコアが受けるべきものを受ける */
    if (n > 1u) {
        if (__builtin_expect((s_rss_dirty | s_rss_busy_core) != 0u, 0)) net_rss_place_poll(core, n);
        if (__builtin_expect(g_tcp_syn_deferred != 0u, 0)) tcp_syn_defer_service();
        if (__builtin_expect(g_tcp_tickle_n != 0u, 0)) tcp_tickle_service();
    }
    uint64_t adopt = (n > 1u) ? __atomic_load_n(&g_net_adopt[core], __ATOMIC_ACQUIRE) : 0u;
    for (;;) {   /* 自分のキュー、続けて引き継いだキュー(段階 12)*/
    for (unsigned i = 0; i < s_registered_count; i++) {
        netif_t *ctx = s_registered[i];
        if (!ctx->is_poll_owner) {
            continue;
        }
        if (n <= 1u && ctx->owner_core != core) {
            continue;   /* 単一コア: 持ち主だけ */
        }
        netif_activate(ctx);
        if (rs_on && ctx->nic->rx_pending) {
            unsigned pv = ctx->nic->rx_pending(ctx->nic_priv);
            s_rxstat[core].pend[pv >= 192u ? 4u : pv >= 128u ? 3u : pv >= 64u ? 2u : pv >= 32u ? 1u : 0u]++;
        }
        unsigned k;
        for (k = 0; k < NET_POLL_BATCH_MAX; k++) {
            net_buf_t *nb = ctx->nic->poll_recv(ctx->nic_priv); // -> rp1_poll_recv / mlx5_net_poll_recv
            if (!nb) {
                break;
            }
            got_frame = 1;
            consumed++;
            netif_t *owner = netif_resolve_frame_owner(ctx, nb);
            if (owner != ctx) {
                netif_activate(owner);
            }
            eth_dispatch(nb);
            net_buf_free(nb);
            if (owner != ctx) {
                netif_activate(ctx);
            }
        }
        if (rs_on) {
            s_rxstat[core].polls++;
            s_rxstat[core].frames += k;
            s_rxstat[core].hist[rxstat_bucket(k)]++;
        }
    }
    if (adopt == 0u) break;
    const unsigned d = (unsigned)__builtin_ctzll(adopt);
    adopt &= adopt - 1u;
    t_net_rxq = (int)(d - g_net_mt_lo);
    }
    t_net_rxq = -1;
    if (rs_on) {
        uint64_t t1 = rxstat_tsc();
        rxstat_t *s = &s_rxstat[core];
        if (!s->tsc_first) s->tsc_first = rs_t0;
        s->tsc_last = t1;
        s->tsc_in += t1 - rs_t0;
        s->calls++;
    }

    if (n > 1u && consumed != 0u) {
        g_net_mt_consumed[core].v += consumed;
    }

    netif_activate(prev);
    return got_frame;
}

void netif_locks(void)
{
    smp_lock_reg(&s_registered_lock, "netif", registered_fix);
    smp_lock_reg_own(&s_rss_lock, "rss");   /* NIC の返事を待つ間も持つので、受信を引き継ぐコアが続きをする(net_rss_place_adopt)*/
}

/* 自己検査(`lktest`): 登録の並びに ctx が何個あるか */
unsigned netif_lktest_count(const netif_t *ctx)
{
    unsigned n = 0;
    for (unsigned i = 0; i < s_registered_count; i++) n += s_registered[i] == ctx;
    return n;
}
