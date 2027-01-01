#ifndef NETIF_H
#define NETIF_H

#include <stdint.h>
#include <stddef.h>
#include "net_buf.h"
#include "netaddr.h"
#include "smp.h"

#define ETH_ALEN            6
#define ETH_HDR_LEN         14      /* dst(6) + src(6) + ethertype(2) */
#define ETH_JUMBO_MAX_LEN   10240u  /* ジャンボフレームの最大長(ヘッダ+ペイロード+FCS) */

/* 送信フレームを構成する1個の断片(スキャッタ・ギャザー送信用)。 */
typedef struct {
    const void *data;
    uint16_t    len;
} eth_frag_t;

#define ETH_TX_MAX_FRAGS 2

#define ETH_RX_RING_SIZE 128
#define ETH_TX_RING_SIZE 256

/* 自機の MAC アドレス(アクティブインターフェースのもの)を取得する。 */
void eth_get_mac(uint8_t mac[ETH_ALEN]);

int eth_send(net_buf_t *nb);

int eth_send_frags(const eth_frag_t *frags, unsigned frag_count);

int eth_send_frags_async(const eth_frag_t *frags, unsigned frag_count);

int eth_send_lso_async(const void *hdr, uint16_t hdr_len,
                       const void *payload, uint32_t payload_len, uint16_t mss);

unsigned eth_tx_wait_free_slot(void);

/* ESP(ipsec.c)を通らない素の送信と、受信のチェックサム検証済みの印の書き換え。 */
int eth_send_frags_raw(const eth_frag_t *frags, unsigned frag_count);
int eth_send_frags_async_raw(const eth_frag_t *frags, unsigned frag_count);
void eth_rx_set_hw_csum_ok(int v);

typedef void (*eth_handler_t)(const uint8_t *payload, size_t len, const uint8_t *src_mac);

/* EtherType に対するハンドラを登録する(再登録は上書き、NULL で解除)。 */
void eth_register_handler(uint16_t ethertype, eth_handler_t handler);

/* nb の EtherType に応じて登録済みハンドラを呼ぶ。nb の解放は呼び出し側の責任。 */
void eth_dispatch(net_buf_t *nb);

int eth_rx_hw_csum_ok(void);
/* いま処理している受信フレームの宛先 MAC がブロードキャスト / マルチキャストか
 * (RFC 1122 2.4:リンク層はこれを上位へ知らせる MUST)。 */
int eth_rx_l2_multicast(void);

#define ARP_CACHE_SIZE 8u

typedef struct {
    uint32_t ip;
    uint8_t  mac[ETH_ALEN];
    int      valid;
    uint8_t  probes;      /* 今回の確認で出したユニキャストの確認要求の数 */
    uint64_t expires_at;  /* この時刻(timer_now() の ns)を過ぎたら stale */
    uint64_t probe_at;    /* stale 中、次に確認要求を出してよい時刻(0=まだ使われていない) */
} arp_cache_entry_t;

/* IPv6 の近隣キャッシュ。ARP と役割は同じだが、解決手段が ARP ではなく
 * ICMPv6 の Neighbor Solicitation/Advertisement(NDP)になる。 */
#define NDP_CACHE_SIZE 8u

typedef struct {
    uint8_t  addr[16];
    uint8_t  mac[ETH_ALEN];
    int      valid;
    uint8_t  probes;
    uint64_t expires_at;
    uint64_t probe_at;
} ndp_cache_entry_t;

/* ---- 近隣キャッシュ(ARP/NDP 共通)のエージング(RFC 4861 7.3)----
 *
 * 一度入れたら永久に有効だと、相手の NIC 交換や IP 移動に追従できない。
 * ただし **失効したエントリを時間で捨ててはいけない**。期限切れは「届かない」
 * ではなく「確かめ直していない」だけで、捨てると次の送信で arp_resolve()
 * (最大 900ms のポーリング待ち)が tcp_send() のバルク送信ループの内側で走り、
 * しかもその中の net_poll_all_and_dispatch() が tcp_input_addr() を再入させて
 * 別の送信 -> 再びキャッシュミス -> 入れ子の arp_resolve() という連鎖を作る
 * (深さに上限が無い)。
 *
 * そこで RFC 4861 の REACHABLE / STALE / DELAY / PROBE に合わせる。失効した
 * エントリは使われない限り STALE のまま**いつまでも残る**。使われたら MAC を
 * 返しつつ DELAY を置き、その後もまだ使われていればユニキャストの確認要求
 * (ARP request / NS)を間隔を空けて最大 NEIGH_MAX_UNICAST_SOLICIT 回出す。
 * 相手が応答すれば insert が呼ばれて fresh に戻り、**すべての確認要求に応答が
 * 無かったときだけ**破棄する。破棄は「届かない」と分かったときにしか起きない
 * ので、届く相手への送信がブロックすることは無い。
 *
 * RFC との違い: 確認要求はタイマではなく lookup(= 送信)のときに出す。
 * 送信が止まれば確認の手順もそこで止まり、次の送信で続きから進む。 */
#define NEIGH_FRESH        0   /* 有効期限内 */
#define NEIGH_STALE        1   /* 失効したが確認が尽きていない。使ってよい */
#define NEIGH_STALE_PROBE  2   /* 同上。加えて今回は確認要求を出す番 */
#define NEIGH_DEAD        -1   /* 確認要求がすべて無応答だった。破棄する */

/* ---- 到達不能検出(NUD、RFC 4861 7.3)----
 *
 * **失効したエントリを使った瞬間に確認要求を出してはいけない。** RFC 4861 の
 * DELAY 相がこれで、「使われたら少し待ち、そのあいだに上位層が到達性を
 * 裏付けたら確認要求は出さない」という猶予を置く。途切れていた TCP が再開した
 * ときは、再開した送信への ACK が往復時間のうちに返るので、確認要求は要らない。
 *
 * DELAY は TTL/12、確認要求の間隔は TTL/60。TTL に連動させてあるので `arpage`
 * で TTL を縮めれば検証時間も縮む(既定 60s なら DELAY 5 秒 = RFC 4861 の
 * DELAY_FIRST_PROBE_TIME、間隔 1 秒 = RETRANS_TIMER)。 */
#define NEIGH_DELAY_DIVISOR 12u
#define NEIGH_MAX_UNICAST_SOLICIT 3u   /* RFC 4861 の MAX_UNICAST_SOLICIT */

/* 送信する確認要求を覗くフック(`nudtest` の観測用)。**確認要求がユニキャスト
 * で出ているか**は、相手側か送信直前でしか見えない。冷たい経路でしか
 * 呼ばれないので性能には影響しない。 */
typedef void (*neigh_probe_observer_t)(int is_v6, int is_unicast,
                                        const uint8_t dst_mac[ETH_ALEN]);
void neigh_set_probe_observer(neigh_probe_observer_t fn);
void neigh_probe_notify(int is_v6, int is_unicast, const uint8_t dst_mac[ETH_ALEN]);

/* 上位層の到達確認が実際に適用された回数(`nudtest` の切り分け用)。
 * **「確認要求が出ていない」だけでは、確認が効いたのか単に DELAY 中なのかを
 * 区別できない。** この数が増えていることが効いた証拠になる。 */
extern volatile uint32_t g_neigh_confirm_count;

/* 有効期間の基準値(ミリ秒、RFC 4861 の BaseReachableTime)。実際の有効期間はこの 0.5〜1.5 倍
 * (neigh_reachable_ms())。DELAY は TTL/12、確認要求の間隔は TTL/60 として連動する。
 * シェルの `arpage` で変更できる(短くして検証するため)。 */
extern volatile uint32_t g_neigh_cache_ttl_ms;
#define NEIGH_CACHE_TTL_DEFAULT_MS 60000u

int neigh_check_age(uint64_t now, uint64_t expires_at, uint64_t *probe_at,
                    uint8_t *probes);
unsigned neigh_probe_interval_ms(void);
unsigned neigh_delay_ms(void);
int neigh_peek_state(uint64_t now, uint64_t expires_at, uint64_t probe_at,
                     uint8_t probes, uint32_t *remain_ms);
uint64_t neigh_expiry_from_now(void);
uint32_t neigh_reachable_ms(void);   /* 実際の有効期間(基準値の 0.5〜1.5 倍、RFC 4861 6.3.2) */
uint64_t *neigh_req_stamp(const netaddr_t *addr);
int neigh_req_pending(const netaddr_t *addr);

typedef struct {
    int (*send_frags)(void *priv, const eth_frag_t *frags, unsigned frag_count);
    int (*send_frags_async)(void *priv, const eth_frag_t *frags, unsigned frag_count);
    int (*send_lso)(void *priv, const void *hdr, uint16_t hdr_len,
                     const void *payload, uint32_t payload_len, uint16_t mss);
    unsigned (*tx_wait_free_slot)(void *priv);
    net_buf_t *(*poll_recv)(void *priv);
    /* 送信キュー(このコアのもの)の空き枠の数。終わった送信を**待たずに**刈り取ってから数える。
     * NULL なら「いつでも空いている」と見なす。 */
    unsigned (*tx_room)(void *priv);
    /* [計数] このコアの受信キューに、いま完了して待っている CQE がおおよそ何個あるか
     * (`rxstat` の溜まり具合。0 / 32 / 64 / 128 / 192 以上のどれか)。NULL なら数えない。 */
    unsigned (*rx_pending)(void *priv);
} nic_ops_t;

/* [計数] 受信の周回(`rxstat`)。g_rxstat_on のときだけ数える。 */
extern volatile uint32_t g_rxstat_on;
void netif_rxstat_show(int clear);

/* 問い合わせ(ブロードキャストの ARP request / マルチキャストの NS)を最後に出した時刻を、
 * 宛先ごとに覚える表。**同じ宛先へは RETRANS_TIMER(1 秒)に 1 回までしか出さない**
 * (RFC 4861 7.2.2 の MUST、RFC 1122 2.3.2.1 の ARP の連発防止)。 */
#define NEIGH_REQ_SLOTS   8u
#define NEIGH_RETRANS_MS  1000u   /* RFC 4861 の RETRANS_TIMER */
typedef struct {
    netaddr_t addr;
    uint64_t  at;      /* timer_now() と同じ ns。0=空き */
} neigh_req_t;

/* RFC 5227 の DEFEND_INTERVAL。自分の IPv4 を名乗る他人の ARP を受けてから、次に
 * 防御の Announcement を出すまでの最短間隔。 */
#define ARP_DEFEND_INTERVAL_MS 10000u

/* ---- IPv6 のアドレス・on-link のプレフィックス・ルータ・宛先キャッシュ ----
 * (RFC 4861 5.1 の Prefix List / Default Router List / Destination Cache と、
 *  RFC 4862 の複数のアドレス)。どれも数個しか持たない小さい配列で、先頭から
 * *_cnt 個だけが使われている(詰めて置く)。*_cnt が 0 なら走査そのものを飛ばす
 * ので、使っていないときの送受信のコストは比較 1 つ。 */
#define NETIF_IP6_EXTRA    3u   /* ip6_global(1 つ目)の他に持てる SLAAC のアドレス */
#define NETIF_PREFIX6_MAX  4u   /* RA の L=1 で覚える on-link のプレフィックス */
#define NETIF_ROUTER6_MAX  4u   /* デフォルトルータの一覧(RFC 4861 6.3.4 の MUST は 2 つ以上) */
#define NETIF_DEST6_MAX    4u   /* Redirect で覚える宛先ごとの次ホップ */

/* 2 つ目以降の SLAAC のアドレス(1 つ目は netif_t の ip6_global 一式)。 */
typedef struct {
    uint8_t  addr[16];
    uint8_t  plen;
    uint8_t  dad;          /* NETIF_DAD_*(TENTATIVE のあいだは自分のアドレスとして使わない) */
    uint64_t valid_until;  /* timer_now() と同じ ns。0=無期限 */
    uint64_t pref_until;   /* 推奨寿命の終わり。0=無期限。過ぎたら新しい通信の送信元にしない */
    uint64_t dad_until;    /* DAD の判定時刻(TENTATIVE のときだけ意味がある) */
} netif_ip6addr_t;

/* on-link のプレフィックス(RFC 4861 6.3.4。RA の Prefix Information で L=1 のもの)。 */
typedef struct {
    uint8_t  prefix[16];
    uint8_t  plen;
    uint64_t valid_until;  /* 0=無期限 */
} netif_prefix6_t;

/* デフォルトルータの一覧の 1 件(RA の送信元リンクローカルと Router Lifetime)。 */
typedef struct {
    uint8_t  addr[16];
    uint64_t valid_until;  /* 0=無期限 */
} netif_router6_t;

/* 宛先キャッシュの 1 件(RFC 4861 8.3。Redirect で教わった「この宛先はこの次ホップへ」)。 */
typedef struct {
    uint8_t  dst[16];
    uint8_t  nexthop[16];
} netif_dest6_t;

/* IPv4 のデフォルトゲートウェイの候補の数(RFC 1122 3.3.1.2:複数持てること)と、
 * Redirect で教わった宛先の数(RFC 1122 3.2.2.2 / 3.3.1.2 の route cache)。 */
#define NETIF_GW4_MAX   4u
#define NETIF_DEST4_MAX 8u
typedef struct {
    uint32_t dst;
    uint32_t nexthop;
} netif_dest4_t;

typedef struct netif {
    const char *name;   /* ログ/`net use`コマンド用の識別子("rp1","mlx5-pf0"等) */
    uint8_t     mac[ETH_ALEN];
    uint32_t    ip;      /* 自機IPv4(ホストバイトオーダー)。net.hのNET_SELF_IPが参照する */
    /* ルーティング(経路表は「デフォルトゲートウェイ 1 本」で足りる。宛先が
     * 自分のサブネット外なら、L2 の解決先を宛先ではなくゲートウェイにする)。
     * gateway=0 なら未設定で、全ての宛先を同一リンク上として扱う従来の挙動。 */
    uint32_t    netmask;        /* IPv4 サブネットマスク(ホストバイトオーダー) */
    uint32_t    gateway;        /* IPv4 デフォルトゲートウェイ。0=未設定 */
    uint8_t     gateway6[16];   /* IPv6 デフォルトルータ(通常はリンクローカル) */
    uint8_t     gateway6_set;   /* 1=gateway6 が有効。毎パケットの 16 バイト走査を避ける */
    /* 重複アドレス検出の結果。IPv6 のリンクローカルは MAC から毎回導出して
     * いて netif_t に持たないので、「検査したか」の状態はここに置くしかない。 */
    uint8_t     dad_state;      /* NETIF_DAD_*(IPv6 リンクローカル) */
    /* **IPv6 で初めて netif_t が持つ状態。** リンクローカルは MAC から毎回
     * 導出するが、グローバルアドレスは導出できないのでここに置く
     * (B1 の SLAAC はここへプレフィックス+EUI-64 を書き込む形になる)。 */
    uint8_t     ip6_global[16];
    uint8_t     ip6_global_set; /* 1=ip6_global が有効 */
    uint8_t     ip6_prefix_len; /* 表示用 */
    /* ---- SLAAC(RFC 4862)で自動設定したときだけ使う ----
     * **手動設定(`ip6addr`)は寿命を持たない**(valid_until=0)。RA から作った
     * ものだけが期限を持ち、満了したら解除する。判定は冷たい経路でしか
     * 行わない(理由は ipv6.c の ipv6_slaac_age() の説明を参照)。 */
    uint8_t     ip6_global_from_ra;  /* 1=SLAAC 由来。手動設定を RA で潰さない */
    uint8_t     ip6_global_dad;      /* NETIF_DAD_*(SLAAC で作ったアドレスの検査結果) */
    uint64_t    ip6_global_valid_until; /* timer_now() と同じ ns の絶対時刻。0=無期限 */
    uint8_t     gateway6_from_ra;    /* 1=RA 由来のデフォルトルータ */
    uint64_t    gateway6_valid_until;/* 同上。0=無期限(手動設定) */
    uint32_t    ra_link_mtu;         /* RA の MTU オプション。**記録するだけで適用しない** */
    uint8_t     ipv4_dup;       /* NETIF_DAD_*(IPv4 アドレス) */
    uint8_t     arp_quiet;      /* ufs の段階 13.4: この IP の ARP に答えず守らない(相方がまだ名乗っている。返してもらったら下ろす)*/
    uint8_t     dup_mac6[ETH_ALEN];  /* IPv6 で衝突した相手の MAC(表示用) */
    uint8_t     dup_mac4[ETH_ALEN];  /* IPv4 で衝突した相手の MAC(表示用) */
    const nic_ops_t *nic;
    void       *nic_priv;
    arp_cache_entry_t arp_cache[ARP_CACHE_SIZE];
    ndp_cache_entry_t ndp_cache[NDP_CACHE_SIZE];
    neigh_req_t       neigh_req[NEIGH_REQ_SLOTS];
    /* 使用中の IPv4 アドレスの衝突(RFC 5227 2.4)。最後に防御した時刻と、衝突を見た回数。 */
    uint64_t    arp_defend_at;
    uint32_t    arp_conflicts;
    uint16_t    mss_cap;
    /* IPv4 の total_length として送ってよい上限(= L3 の MTU)。IP 送信側の
     * 断片化がこの値を基準に分割する。mss_cap(TCP ペイロードの上限)+ TCP
     * ヘッダ 20 + IP ヘッダ 20 で決めてある -- mss_cap はこのリンクで実際に
     * 通ることが確認済みの値なので、そこから導けば新しい仮定を持ち込まない。 */
    uint16_t    mtu;
    uint16_t    rx_ring_size;
    uint8_t     hw_csum_offload;
    uint8_t     tx_zerocopy_2frag;
    uint32_t    hw_lso_max_bytes;
    /* LSO でインライン化できるヘッダ長の上限。mlx5 は WQE の中へヘッダを
     * まるごと写して各セグメントへ複製するので、WQE のサイズが上限になる。
     * **TCP オプションが増えるとここに当たる**(IPv6 + Timestamps = 86 バイトで
     * 超えた)。超える組み合わせでは LSO を使わず 1 セグメントずつ送る。 */
    uint16_t    hw_lso_max_hdr_bytes;
    unsigned    owner_core;
    int         is_poll_owner;
    /* 送信キュー(= NIC の実体 nic_priv)の番号(0 起点、登録順)。同じ PF を共有する別名の
     * インターフェースは同じ番号になる。**送信スロット番号で引く作業領域は、コアだけでなく
     * この番号でも分けること** -- 1 つのコアが 2 つの PF を扱うと、両方の送信キューから同じ
     * スロット番号が出て、NIC が読み終える前に互いのフレームを上書きする(2 ポートを 1 コアで
     * 受けたときに踏んだ。SPEC 27.14)。 */
    unsigned    txq_index;

    /* ---- IPv6 で RFC に合わせて足した状態(既存の欄の意味は変えていない)----
     * ip6_global 一式は「1 つ目のアドレス」、gateway6 一式は「いま選んでいる
     * デフォルトルータ」(手動設定ならそれ)のまま。2 つ目以降のアドレスと、ルータの
     * 一覧・プレフィックスの一覧・宛先キャッシュをここに置く。 */
    uint64_t        ip6_global_pref_until;  /* 1 つ目のアドレスの推奨寿命の終わり(0=無期限) */
    uint64_t        ip6_global_dad_until;   /* 1 つ目のアドレスの DAD の判定時刻 */
    netif_ip6addr_t ip6_extra[NETIF_IP6_EXTRA];
    uint8_t         ip6_extra_cnt;          /* ip6_extra の使用数(先頭から詰める) */
    uint8_t         prefix6_cnt;            /* prefix6 の使用数 */
    uint8_t         router6_cnt;            /* router6 の使用数 */
    uint8_t         dest6_cnt;              /* dest6 の使用数。0 なら次ホップの判定で引かない */
    uint8_t         ra_cur_hop_limit;       /* RA の Cur Hop Limit(0=未指定なら 64 を使う) */
    netif_prefix6_t prefix6[NETIF_PREFIX6_MAX];
    netif_router6_t router6[NETIF_ROUTER6_MAX];
    netif_dest6_t   dest6[NETIF_DEST6_MAX];
    /* MLD(RFC 3810 / 2710)。v1 互換モードはインターフェースごと(RFC 3810 8.2.1)。 */
    uint64_t        mld_v1_until;           /* 0=v2 で喋る */
    uint64_t        mld_rep_at;             /* 非要請 Report の次の再送時刻 */
    uint8_t         mld_rep_left;           /* 非要請 Report の残りの再送回数 */
    uint8_t         mld_leave_left;         /* 離脱通知の残りの再送回数 */
    uint8_t         mld_leave_group[16];    /* 離脱を再送するグループ */
    uint64_t        mld_leave_at;           /* 離脱通知の次の再送時刻 */

    /* ---- IPv4 で RFC 1122 に合わせて足した状態 ----
     * gateway は「いま使っているデフォルトゲートウェイ」のまま。候補の一覧と、
     * Redirect で教わった宛先ごとの次ホップをここに置く。 */
    uint32_t        gw4_list[NETIF_GW4_MAX];
    uint8_t         gw4_cnt;                /* gw4_list の使用数 */
    uint8_t         dest4_cnt;              /* dest4 の使用数。0 なら次ホップの判定で引かない */
    uint8_t         dest4_next;             /* 満杯のとき次に上書きする位置 */
    netif_dest4_t   dest4[NETIF_DEST4_MAX];
} netif_t;

#define NETIF_TXQ_MAX 2u   /* 送信キュー(PF)の数の上限。作業領域の添字に使う */

/* いま有効なインターフェースの送信キューの番号(NETIF_TXQ_MAX 未満)。 */
static inline unsigned netif_active_txq(void);

extern netif_t *g_netif_active_slots[SMP_MAX_CORES];

static inline netif_t **netif_active_slot(void)
{
    return &g_netif_active_slots[smp_core_index()];
}
#define g_active_ctx (*netif_active_slot())
static inline unsigned netif_active_txq(void)
{
    const netif_t *c = g_active_ctx;
    return (c && c->txq_index < NETIF_TXQ_MAX) ? c->txq_index : 0u;
}

void netif_activate(netif_t *ctx);

#define NETIF_MAX_REGISTERED 4u
void netif_register(netif_t *ctx);
/* 別名(同じ NIC で別の IP を名乗る。受けたフレームは宛先 IP でこれへ回る。巡回はしない)を足す / 外す(ufs の段階 13.4 の IP の引き取り)*/
void netif_register_alias(netif_t *ctx);
/* 足した別名の数(減らさない。tcp_input() が宛先を照合に使うかを決める)*/
extern volatile uint32_t g_netif_nalias;

void netif_set_owner_core(netif_t *ctx, unsigned core);
/* このコアが受信を見る(RSS の受信キューを持つ、または単一コアでインターフェースの持ち主)なら 1。 */
int net_core_has_rx(unsigned core);

netif_t *netif_find(const char *name);

netif_t *netif_find_by_ip(uint32_t ip);
/* インターフェース nif の送信キュー(呼んだコアのもの)の空き枠の数。待たない。
 * **1 つのコアが 2 つのポートを扱うとき、片方の送信キューが埋まったらもう片方の仕事へ回るため**に
 * 使う(SPEC 27.15)。nic が対応していなければ大きい値を返す。 */
unsigned eth_tx_room_of(netif_t *nif);

netif_t *netif_find_by_ip6(const uint8_t addr[16]);

void netif_unregister(netif_t *ctx);

int net_poll_all_and_dispatch(void);

/* **受信を複数コアへ分散するときの担当コア数**(1 = 従来の単一コア)。
 *
 * NIC の受信キューは PF に 1 本しか無いので、**RQ を見るのは常に 1 コア
 * (netif の owner_core)**。そのコアが TCP の 4-tuple ハッシュで担当コアを
 * 決め、自分の担当でなければそのコアのリングへ渡す。渡された側は
 * net_poll_all_and_dispatch() の中でリングを消費する。
 *
 * **同じコネクションは必ず同じコアへ行く**ので、TCP の状態(s_conns[core])を
 * コアをまたいで触ることにはならない。 */
extern volatile uint32_t g_net_mt_cores;
/* 受信を見るコアは g_net_mt_lo から g_net_mt_cores 個(g_net_mt_cores > 1 のとき)。0 = 全部のコア(段階 29.5e の形)、1 = コア 0 を
 * 除く前の形。コア c は受信キュー c - g_net_mt_lo を見る */
extern volatile uint32_t g_net_mt_lo;
static inline int net_core_in(unsigned c) { return c - g_net_mt_lo < g_net_mt_cores; }
/* HCA が死んだ(R5。作り直しを待っている)。送信も受信も進まないので、待ちのループはこれを見て早く抜ける。 */
extern volatile int g_net_hw_dead;

/* ufs(段階 12、2026-12-12): **網のコアの停止の引き継ぎ**。網のコアは互いの心拍を 10 ms ごとに見て、`g_net_dead_ms` 進まない
 * コアを見つけたら(CAS で 1 つのコアだけが)止め(osal_core_halt)、止まったのを確かめてから引き継ぐ:
 *   (1) 止まったコアの受信キューを自分のポーリングで見る(g_net_adopt。NIC の振り分けの表は変えない。ARP の届く rxq[0] も)、
 *   (2) そのコアの TCP の表を捨てる(tcp_core_abandon。相手の次のセグメントには、知らない接続として RST を返す → 客が張り直す)、
 *   (3) 上の層へ知らせる(g_net_core_lost_hook。tcpq が枠を自分へ付け替え、切れた扱いにする)。
 * 止まったコアがコアの間のロックを持っていたら、待った側がコントローラの障害にする(smp.h)。 */
extern volatile uint32_t g_net_dead_ms;            /* 心拍が止まったとみなす時間(0 = 見張らない)*/
extern volatile uint64_t g_net_dead_mask;          /* 引き継ぎ終えた網のコア(bit = コア番号)*/
extern volatile uint64_t g_net_adopt[SMP_MAX_CORES];   /* bit d = このコアが止まったコア d の受信キューも見る */
extern volatile uint8_t  g_net_alias[SMP_MAX_CORES];   /* 止まったコア -> 引き継いだコア */
extern volatile uint32_t g_net_stop_lock;          /* 試験: このコアがロックを取ったまま自分を止める(`netstop <コア> lock`)*/
/* 上の層への知らせ(引き継いだコアで呼ぶ。again = 1 は 10 ms ごとの掃き直し: 止める前に始まった受け付けの取りこぼしを拾う)*/
extern void (*g_net_core_lost_hook)(unsigned dead, unsigned adopter, int again);
/* 止まっていれば引き継いだコアを辿って、生きている網のコアを返す */
unsigned net_core_live(unsigned core);
/* `netcore` の表示 */
void net_core_watch_dump(void);
/* 止めたコア 0 の受信を me が引き継ぐ(core0.c。ほかのコアは網のコアどうしの見張りが引き継ぐ)。0 = 引き継いだ、-1 = コア 0 は受信を見ていない */
int  net_role_take(unsigned d, unsigned me);
int  net_core_taken(unsigned d);   /* 止まったコア d を、ほかのコアが引き継いだか */
extern volatile uint32_t g_net_role_core;   /* プロトコルのコア(core0.c が見張るので、ここの見張りから除く)*/
/* 段階 12: 止まった網のコア d が戻った。預かっていたコアに受信キューを返させる(返し終えたら 1 を返す net_core_back_done)*/
int  net_core_back(unsigned d);
int  net_core_back_done(unsigned d);
extern __thread int t_net_rxq;

/* RSS の鍵と表の長さ(mlx5.c の TIR / RQT と同じ値)。 */
#define NET_RSS_TABLE_SIZE 64u
extern const uint8_t g_net_rss_key[40];

/*=================================================================
 * IPv4 / TCP のフレーム(送信元 sip:sport -> 宛先 dip:dport)を、NIC の RSS がどのコアの受信キューへ
 * 配るかを返す。NIC と同じ Toeplitz のハッシュを計算し、表(rxq[0..n-1] の繰り返し)を引く。
 * 能動 open で、受信が自分のコアに来る送信元ポートを選ぶのに使う(tcp_connect_begin_addr())。
 * 戻り値: コア番号。RSS を使っていなければ -1
 * ===============================================================*/
int net_rss_core_v4(uint32_t sip, uint32_t dip, uint16_t sport, uint16_t dport);

/* ---- 新しい接続を空いているコアへ向ける(段階 29.0b)----
 * 接続の持ち主のコアは RSS の表(64 マス)で決まり、確立した後は動かせない。ハッシュのままだと、空いているコアがあるのに、
 * FS のノードやほかの接続で忙しいコアへ新しい接続が載る。そこで **接続が 1 本も無いマスだけ**を、いちばん空いているコアへ
 * 向け直しておき、次の SYN がそのコアに届くようにする。接続のあるマスは動かさない。
 *   空き具合 = 接続の数 x 2 + (ほかの役があれば 1)。小さいコアから使い、同点のコアには均等に配る。
 *   マス 0 は動かさない(ハッシュの立たないフレーム = ARP・UDP・IPv6 がここに落ちる)。
 * 書き換えと SYN の行き違いは、書き換え中のマスに来た SYN と、別のコアの受信キューに残っていた SYN を預かり(tcp.c の
 * tcp_syn_defer())、終わってから正しいコアが受けることで防ぐ。 */
extern volatile uint32_t g_net_rss_place;          /* 1 = 向け直す、0 = 元の表(陰性対照。`rssplace 0`)*/
/* NIC の表を書き換える(プラットフォームが入れる)。初めは core_of を渡し、1(途中)が返る間は NULL で呼ぶ。0 = 済んだ、-1 = 失敗 */
extern int (*g_net_rss_table_step)(unsigned n, const uint8_t *core_of);
extern int (*g_net_rss_adopt)(unsigned dead, unsigned me);   /* 書き換えの途中で止まったコアの命令を引き継ぐ。0 = 返事を待つものは無い */
#define NET_DUTY_FS   1u                           /* FS のノード */
#define NET_DUTY_BLK  2u                           /* ブロック側の模擬 */
#define NET_DUTY_HOME 4u                           /* 1 つだけの仕事(プロトコルのコア・シェル)*/
void net_core_duty(unsigned core, uint32_t bit, int on);   /* 接続の受け持ちのほかの役 */
void net_rss_place_reset(unsigned n);              /* 本数を決めたとき(接続が無いとき)。表を元の形に戻す */
void net_rss_place_dirty(void);                    /* コアが止まった・戻った */
void net_rss_place_show(void);
int  net_rss_bucket_v4(const uint8_t *remote, const uint8_t *local, uint16_t rport, uint16_t lport);   /* -1 = RSS なし */
void net_rss_conn_add(unsigned b, unsigned core);  /* 接続を表に入れた / 外した(tcp.c)*/
void net_rss_conn_del(unsigned b, unsigned core);
int  net_rss_syn_enter(unsigned b, unsigned qcore);   /* SYN を受ける前。0 = 受けてよい(net_rss_syn_leave() を呼ぶ)、-1 = 預ける */
void net_rss_syn_leave(unsigned b);
int  net_rss_queue_of(unsigned b);                 /* いまのマスの向き先(コア番号)。書き換え中なら -1 */
/* tcp.c: 預かった SYN(数と、このコアが受けるべきものを受ける処理)*/
extern volatile uint32_t g_tcp_syn_deferred;
void tcp_syn_defer_service(void);
extern volatile uint32_t g_tcp_tickle_n, g_tcp_no_tickle;   /* 止まったコアの接続の相手に言わせる ACK(tcp_core_abandon)*/
void tcp_tickle_service(void);

/* フレームを担当コアへ渡した回数と、リング満杯で捨てた数(`netmt` で表示)。 */
extern volatile uint64_t g_net_mt_handoff;
extern volatile uint64_t g_net_mt_dropped;
/* 各コアが処理した受信フレーム数(`netmt` で表示)。**1 コア 1 キャッシュライン
 * にする。** 素の配列だと 4 コアぶんが 1 ラインに同居し、診断カウンタ自身が
 * コア間でラインを往復させて、測ろうとしている分散の効果を潰す。 */
typedef struct {
    uint64_t v;
    uint8_t  pad[56];
} __attribute__((aligned(64))) net_mt_counter_t;
extern volatile net_mt_counter_t g_net_mt_consumed[SMP_MAX_CORES];


/*=================================================================
 * dst へ送るとき、実際に L2 アドレスを解決すべき相手(次ホップ)の IPv4 を
 * 返す。同一サブネットなら宛先そのもの、サブネット外ならゲートウェイ。
 *
 * 引数:
 *   ni  - 送信元インターフェース(NULL 可)
 *   dst - 宛先 IPv4(ホストバイトオーダー)
 * 戻り値:
 *   ARP を引くべき IPv4(ホストバイトオーダー)
 * コール元:
 *   tcp_resolve_mac(), net_resolve_mac(), shell_route()
 * ===============================================================*/
static inline uint32_t netif_next_hop4(const netif_t *ni, uint32_t dst)
{
    /* ゲートウェイ未設定なら従来どおり「宛先は必ず同一リンク上」。 */
    if (!ni || ni->gateway == 0u || ni->netmask == 0u) return dst;
    /* ブロードキャストとマルチキャストはルータへ渡さない。 */
    if (dst == 0xFFFFFFFFu) return dst;
    if ((dst & 0xF0000000u) == 0xE0000000u) return dst;
    /* 同一サブネットなら宛先を直接解決する(サブネットブロードキャストも
     * マスク内なのでこの判定に含まれる)。 */
    if (((dst ^ ni->ip) & ni->netmask) == 0u) return dst;
    /* Redirect で教わった宛先(RFC 1122 3.2.2.2)。空なら比較 1 つで飛ばす。 */
    if (ni->dest4_cnt) {
        for (unsigned i = 0; i < ni->dest4_cnt; i++) {
            if (ni->dest4[i].dst == dst) return ni->dest4[i].nexthop;
        }
    }
    return ni->gateway;
}

/* ゲートウェイ gw が死んだ(到達確認がすべて無応答 / 解決に失敗した)ことを知らせる。
 * 候補が他にあれば次へ切り替える(RFC 1122 3.3.1.4 の dead gateway detection)。 */
void netif_gw4_dead(netif_t *ni, uint32_t gw);

/* Redirect を受け入れて、dst の次ホップを nexthop にする(検査は呼び出し側)。 */
void netif_dest4_set(netif_t *ni, uint32_t dst, uint32_t nexthop);

/*=================================================================
 * a の先頭 plen ビットがプレフィックス p と一致するか(IPv6)。
 *
 * 引数:
 *   a    - 調べるアドレス
 *   p    - プレフィックス
 *   plen - プレフィックス長(0〜128)
 * 戻り値:
 *   1=一致、0=不一致
 * コール元:
 *   netif_next_hop6()、ipv6.c(送信元の選択・on-link の判定)
 * ===============================================================*/
static inline int netif_prefix6_match(const uint8_t a[16], const uint8_t p[16], unsigned plen)
{
    if (plen > 128u) return 0;
    unsigned full = plen >> 3;
    for (unsigned i = 0; i < full; i++) if (a[i] != p[i]) return 0;
    unsigned rem = plen & 7u;
    if (rem) {
        uint8_t m = (uint8_t)(0xFFu << (8u - rem));
        if ((a[full] & m) != (p[full] & m)) return 0;
    }
    return 1;
}

/*=================================================================
 * dst が on-link か(RFC 4861 5.2 の next-hop determination、RFC 5942)。
 *
 * **on-link とみなすのは 2 つだけ:**
 *   - `ip6addr` で手動設定したアドレスのプレフィックス(運用者が「このプレフィックスは
 *     このリンク上」と言ったのと同じ。手動設定は IPv4 の netmask と同じ扱い)
 *   - RA の Prefix Information で **L=1** と言われたプレフィックス(prefix6[])。
 *     ただしこれを見るのはデフォルトルータが RA 由来のときだけ。手動のゲートウェイが
 *     あるときは経路は手動の設定だけで決める(RA で手動の経路を変えない。`routetest`
 *     などが手動の gateway6 で「グローバル宛はゲートウェイへ」を確かめているところへ、
 *     前の試験の RA で覚えた広いプレフィックスが割り込むと、原因の分からない形で落ちる)。
 * **SLAAC で作ったアドレスのプレフィックス(A=1 だけで L=0)は on-link にしない**
 * (RFC 5942 4。アドレスを作ってよいことと、そのプレフィックスの相手に直接届くことは別)。
 *
 * コール元:
 *   netif_next_hop6()
 * ===============================================================*/
static inline int netif_onlink6(const netif_t *ni, const uint8_t dst[16])
{
    if (ni->ip6_global_set && !ni->ip6_global_from_ra && ni->ip6_prefix_len &&
        netif_prefix6_match(dst, ni->ip6_global, ni->ip6_prefix_len)) {
        return 1;
    }
    if (ni->gateway6_from_ra) {
        for (unsigned i = 0; i < ni->prefix6_cnt; i++) {
            if (netif_prefix6_match(dst, ni->prefix6[i].prefix, ni->prefix6[i].plen)) return 1;
        }
    }
    return 0;
}

/*=================================================================
 * netif_next_hop4() の IPv6 版(RFC 4861 5.2 の next-hop determination)。
 * 戻り値は dst、ni->gateway6、宛先キャッシュの次ホップのどれかを指すポインタで、
 * コピーは発生しない。
 *
 * 判定の順:
 *   1. 宛先キャッシュ(Redirect で教わった宛先、RFC 4861 8.3)。空なら比較 1 つで飛ばす。
 *   2. デフォルトルータが無ければ宛先を直接解決する(**従来どおり**。RFC 5942 4 の
 *      rule 4 は「ルータが無く on-link でもない宛先は届かない」だが、このスタックの
 *      試験(`udp6send` で Pi5 のグローバルアドレスへ送る、`ext6test`、`pmtutest`)は
 *      ルータの居ない 1 本のリンクで「グローバルアドレスへ直接 NDP する」ことに
 *      頼っている。ルータが居ないリンクで直接引いても、居なければ NDP が失敗する
 *      だけで、誤った相手へ送ることは無い)。
 *   3. マルチキャストとリンクローカルは宛先へ。
 *   4. on-link のプレフィックスに入る宛先は宛先へ(netif_onlink6())。
 *   5. それ以外はデフォルトルータ。
 *
 * 引数:
 *   ni  - 送信元インターフェース(NULL 可)
 *   dst - 宛先 IPv6(16 バイト)
 * 戻り値:
 *   NDP を引くべきアドレスへのポインタ
 * コール元:
 *   tcp_resolve_mac(), net_resolve_mac(), shell_route()
 * ===============================================================*/
static inline const uint8_t *netif_next_hop6(const netif_t *ni, const uint8_t dst[16])
{
    if (!ni) return dst;
    if (ni->dest6_cnt) {
        for (unsigned i = 0; i < ni->dest6_cnt; i++) {
            const uint8_t *d = ni->dest6[i].dst;
            unsigned j = 0;
            while (j < 16u && d[j] == dst[j]) j++;
            if (j == 16u) return ni->dest6[i].nexthop;
        }
    }
    if (!ni->gateway6_set) return dst;
    if (dst[0] == 0xFFu) return dst;                              /* ff00::/8 マルチキャスト */
    if (dst[0] == 0xFEu && (dst[1] & 0xC0u) == 0x80u) return dst; /* fe80::/10 リンクローカル */
    if (netif_onlink6(ni, dst)) return dst;                       /* on-link のプレフィックス */
    return ni->gateway6;
}

/* dst への送信に使う宛先 MAC を解決する(必要ならゲートウェイの MAC を引く)。
 * IPv4 は ARP、IPv6 は NDP。0=解決できた、-1=失敗。 */
int net_resolve_mac(const netaddr_t *dst, uint8_t out_mac[ETH_ALEN]);

/* ---- 重複アドレス検出の結果(netif_t.dad_state / ipv4_dup)---- */
#define NETIF_DAD_UNKNOWN   0   /* 未実施 */
#define NETIF_DAD_PASSED    1   /* 衝突なし */
#define NETIF_DAD_CONFLICT  2   /* 衝突を検出した */
#define NETIF_DAD_TENTATIVE 3   /* 検査中(RFC 4862 5.4 の tentative。まだ自分のアドレスとして使わない) */

/* インターフェースの IPv4 アドレスと IPv6 リンクローカルの両方について
 * 重複アドレス検出を行い、結果を netif_t へ記録する。0=どちらも衝突なし、
 * -1=いずれかで衝突を検出した(ログに大きく出す)。
 *
 * **衝突を見つけてもアドレスの使用は止めない。** この装置は 2 ポートを同一
 * プロセスで駆動しているので、誤検出でアドレスを封じると全部止まる。RFC の
 * 要求は「検出して警告する」までを満たし、停止の判断は運用に委ねる。 */
int net_dup_addr_detect(netif_t *ctx);

/* リンクが上がったときにアドレスを確かめ直して知らせ直す(R4: MLD Report、ARP Probe +
 * Announcement、DAD、非要請 NA、近隣キャッシュを STALE に)。受信を回すので、そのインター
 * フェースの受信を見るコアのジョブから呼ぶ。0=衝突なし、-1=衝突あり。 */
int net_link_up(netif_t *ni);
unsigned net_neigh_mark_stale(netif_t *ni);

static inline uint32_t net_active_ip(void)
{
    return g_active_ctx ? g_active_ctx->ip : 0u;
}

static inline uint16_t net_active_mss_cap(void)
{
    return g_active_ctx ? g_active_ctx->mss_cap : 1460u;
}

/* IPv4 の total_length の上限(L3 MTU)。未設定なら Ethernet の既定 1500。 */
static inline uint16_t net_active_ip_mtu(void)
{
    return (g_active_ctx && g_active_ctx->mtu) ? g_active_ctx->mtu : 1500u;
}

static inline uint16_t net_active_rx_ring_size(void)
{
    return (g_active_ctx && g_active_ctx->rx_ring_size) ? g_active_ctx->rx_ring_size
                                                        : (uint16_t)ETH_RX_RING_SIZE;
}

static inline int net_active_hw_csum_offload(void)
{
    return g_active_ctx ? g_active_ctx->hw_csum_offload : 0;
}

static inline int net_active_tx_zerocopy(void)
{
    return g_active_ctx ? g_active_ctx->tx_zerocopy_2frag : 0;
}

static inline uint32_t net_active_lso_max_bytes(void)
{
    return g_active_ctx ? g_active_ctx->hw_lso_max_bytes : 0u;
}

static inline uint16_t net_active_lso_max_hdr(void)
{
    return g_active_ctx ? g_active_ctx->hw_lso_max_hdr_bytes : 0u;
}

#endif /* NETIF_H */
