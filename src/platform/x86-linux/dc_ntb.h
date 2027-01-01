/*
 * 段階 13.2: NTB の模擬(PLAN.md 7.2)。2 台のコントローラ(VM)の VF どうしの RC QP で、ブロック側の ic_* を実装する。
 *   メッセージ(ic_send)      = SEND / RECV(順に届き、失われない。受けた側はジョブが ufs_ic_recv() へ渡す)
 *   写し(ic_mirror_write)   = 相方の受け口(相方の DMA の領域)への RDMA_WRITE(完了を待たない)
 *   ダミーリード(ic_fence)  = 同じ QP の RDMA_READ の完了を待つ(READ の応答は先の WRITE が相方のメモリに置かれた後に返る)
 * QP の番号・PSN・MKey・GID・MAC・受け口の IOVA は、ブロック側の共有の領域の交換の欄で渡す(blk_emul_dc_area())。
 */
#ifndef DC_NTB_H
#define DC_NTB_H

#include <stdint.h>
#include "mlx5.h"

int  dc_ntb_start(mlx5_dev_t *dev, uint32_t own_ip, const uint8_t own_mac[6]);   /* NIC を立てた後、共有の領域があるとき */
int  dc_ntb_connected(void);
int  dc_ntb_send(const void *msg, uint32_t len);                 /* 0 = 積んだ、-1 = 相方なし / 長すぎる */
int  dc_ntb_mirror_write(uint32_t off, const void *src, uint32_t len);
int  dc_ntb_fence(void);                                          /* 0 = 先の書き込みが相方に届いた、-1 = 相方を失った */
const uint8_t *dc_ntb_peer_mirror(uint32_t *size);                /* 相方から受けた写し(引き継ぎで読む)*/
void dc_ntb_hold(int on);                                         /* プロトコルのコアの引き継ぎの間(段階 29.6b)*/
void dc_ntb_test_die(unsigned core);                              /* 試験: このコアを、錠を持ったところで止める(~0 = 取り消す)*/
void dc_ntb_cmd(const char *arg);                                 /* シェルの `dc ...` */

/* blk_emul.c */
int      blk_emul_dc_on(void);
unsigned blk_emul_dc_id(void);
uint64_t blk_emul_dc_inc(void);
void    *blk_emul_dc_area(unsigned k);
extern uint32_t g_dc_nofence;

#endif /* DC_NTB_H */
