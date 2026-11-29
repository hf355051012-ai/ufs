#ifndef CRC16T10_H
#define CRC16T10_H

#include <stdint.h>
#include <stddef.h>

/* T10-DIF(SCSI SBC の保護情報)の CRC16。多項式 0x8BB7、初期値 0、反射なし、最後の反転なし。
 * "123456789" の値は 0xD0DB。 */
uint16_t crc16_t10dif(const volatile void *data, size_t len);
/* 1 バイトずつの基準計算(自己検査の照合用) */
uint16_t crc16_t10dif_ref(const volatile void *data, size_t len);
/* 畳み込みの定数を作る。最初の crc16_t10dif() より前に 1 回呼ぶ(起動時の自己検査が呼ぶ)。 */
void crc16_t10dif_init(void);
int  crc16_t10dif_ready(void);

#endif /* CRC16T10_H */
