#ifndef X86_VFIO_H
#define X86_VFIO_H

#include <stdint.h>

int vfio_init(const char *pci_bdf);

/* container が開き、少なくとも 1 デバイスを掴んでいるか(1=可)。 */
int vfio_is_ready(void);

void *vfio_map_bar(int dev, int bar, uint64_t *size_out);

/* BAR の [off, off+len) を同じ仮想アドレスのまま WC(wc=1)/ vfio の UC(wc=0)へ張り替える。 */
int vfio_bar_set_wc(int dev, int bar, void *bar_va, uint64_t off, uint64_t len, int wc);

/* デバイス dev の config space 32bit 読み書き。 */
uint32_t vfio_cfg_read32(int dev, uint32_t offset);
void     vfio_cfg_write32(int dev, uint32_t offset, uint32_t val);

/* デバイス dev の Command レジスタに Memory Space Enable | Bus Master Enable。 */
int vfio_enable_bus_master(int dev);

int vfio_dma_map(void *vaddr, uint64_t iova, uint64_t size);

/* 以下は障害からの立ち直りの部品(PLAN_recovery.md の R1)。 */

/* VFIO_DEVICE_RESET(FLR)。0=成功、-1=非対応か失敗。 */
int vfio_device_reset(int dev);

/* Bus Master Enable だけを落とす(Memory Space は残す)。 */
void vfio_disable_bus_master(int dev);

/* VFIO_PCI_REQ_IRQ_INDEX / VFIO_PCI_ERR_IRQ_INDEX に eventfd を登録して返す(非ブロッキング)。
 * -1=その割り込みが無いか登録できない。 */
int vfio_req_eventfd(int dev);
int vfio_err_eventfd(int dev);

/* **シグナルハンドラから呼んでよい**(pread / pwrite だけを使う)。掴んでいる全装置の
 * Bus Master Enable を落とし、NIC の DMA を止める。 */
void vfio_emergency_stop_dma(void);

/* 装置・グループ・コンテナの fd を全部閉じる(IOMMU のマップはここで外れる)。 */
void vfio_close_all(void);

#endif /* X86_VFIO_H */
