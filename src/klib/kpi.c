/*=================================================================
 * klib: T10-DIF の PI を付ける・照合する(ファイル側の実装。PLAN.md 5.6、D22)。
 *
 * 520 バイトの並び = [データ 512][guard 2][app tag 2][ref tag 4](ビッグエンディアン)。
 * guard は osal_crc16_t10dif()(x86 は PCLMULQDQ)。app tag は 0 で書き、照合しない(D25)。
 *
 * **照合はブロック側の模擬(blk_emul.c)が別の実装(1 ビットずつの CRC16)でも行う**ので、
 * ここでの付け間違いは模擬の統計に出る(自作どうしで同じ間違い方をしないため)。
 * ===============================================================*/
#include "klib.h"
#include "osal.h"

static inline void kpi_put(uint8_t *pi, uint16_t guard, uint64_t lba)
{
    kst_be16(pi, guard);
    kst_be16(pi + 2, 0u);
    kst_be32(pi + 4, (uint32_t)lba);
}

static inline int kpi_ok(const uint8_t *blk, uint64_t lba)
{
    const uint8_t *pi = blk + KPI_DATA;
    if (kld_be16(pi) != osal_crc16_t10dif(blk, KPI_DATA)) return KPI_ERR_GUARD;
    if (kld_be32(pi + 4) != (uint32_t)lba) return KPI_ERR_REF;
    return KPI_OK;
}

void kpi_copy_in(void *blk, const void *data, uint32_t nblk, uint64_t lba)
{
    uint8_t *b = (uint8_t *)blk;
    const uint8_t *d = (const uint8_t *)data;
    for (uint32_t i = 0; i < nblk; i++, b += KPI_STRIDE, d += KPI_DATA) {
        kmemcpy(b, d, KPI_DATA);
        /* 写した先(キャッシュに載っている)から CRC を取る */
        kpi_put(b + KPI_DATA, osal_crc16_t10dif(b, KPI_DATA), lba + i);
    }
}

int kpi_copy_out(void *data, const void *blk, uint32_t nblk, uint64_t lba, uint32_t *bad)
{
    const uint8_t *b = (const uint8_t *)blk;
    uint8_t *d = (uint8_t *)data;
    for (uint32_t i = 0; i < nblk; i++, b += KPI_STRIDE, d += KPI_DATA) {
        const int r = kpi_ok(b, lba + i);
        if (r != KPI_OK) {
            if (bad) *bad = i;
            return r;
        }
        kmemcpy(d, b, KPI_DATA);
    }
    return KPI_OK;
}

void kpi_gen(void *blk, uint32_t nblk, uint64_t lba)
{
    uint8_t *b = (uint8_t *)blk;
    for (uint32_t i = 0; i < nblk; i++, b += KPI_STRIDE)
        kpi_put(b + KPI_DATA, osal_crc16_t10dif(b, KPI_DATA), lba + i);
}

int kpi_check(const void *blk, uint32_t nblk, uint64_t lba, uint32_t *bad)
{
    const uint8_t *b = (const uint8_t *)blk;
    for (uint32_t i = 0; i < nblk; i++, b += KPI_STRIDE) {
        const int r = kpi_ok(b, lba + i);
        if (r != KPI_OK) {
            if (bad) *bad = i;
            return r;
        }
    }
    return KPI_OK;
}
