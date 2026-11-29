#ifndef IPSEC_H
#define IPSEC_H

/* **IPsec を外した版(ufs 独自)。** vfio_nvme の ipsec.c / ike.c(iSCSI 用の ESP と IKEv2)は
 * ファイル側では使わないので写さない。tcp.c / ip.c / netif.c を vfio_nvme と同じ中身に保つ
 * (直った不具合を手で取り込むときに差分がそのまま当たる)ため、呼ばれる名前だけをここで
 * 「方針が 0 件」として定義する。g_ipsec_npol が定数 0 なので、呼び出し側の分岐はコンパイラが消す。
 *
 * IPsec が要るようになったら(NFS / SMB には要らない見込み)、vfio_nvme の ipsec.h / ipsec.c / ike.c を写し、
 * このファイルを置き換える。NOTICE_vfio_nvme.md に記録すること。 */

#include <stdint.h>
#include <stddef.h>
#include "netif.h"

#define IP_PROTO_ESP 50u
#define IPSEC_ESP_OVERHEAD 40u

#define g_ipsec_npol 0u

static inline int ipsec_policy_match(uint32_t ip) { (void)ip; return 0; }

static inline int ipsec_out_frags(const eth_frag_t *frags, unsigned n, int async, int *rc)
{
    (void)frags; (void)n; (void)async; (void)rc;
    return 0;
}

static inline int ipsec_out_lso(const void *hdr, uint16_t hdr_len, const void *payload,
                                uint32_t payload_len, uint16_t mss, int *rc)
{
    (void)hdr; (void)hdr_len; (void)payload; (void)payload_len; (void)mss; (void)rc;
    return 0;
}

static inline void ipsec_esp_input(const uint8_t *ip, size_t len, const uint8_t *src_mac)
{
    (void)ip; (void)len; (void)src_mac;
}

static inline int ipsec_rx_drop_plain(uint32_t src_ip, uint8_t proto, const uint8_t *l4, size_t len)
{
    (void)src_ip; (void)proto; (void)l4; (void)len;
    return 0;
}

#endif /* IPSEC_H */
