#ifndef PART_TEST_H
#define PART_TEST_H
#include <stdint.h>
/* 段階 29.4: プロトコルの状態の表を、区画ごとに別のスレッドから同時に触って模型と突き合わせる。neg = 1 は陰性対照
 * (区画を守らずに同時に触る。不合格になれば試験が見ている)。0 = 合格 */
/* neg = 2: コアを操作の途中の乱数の点で止め、元へ戻して続ける(段階 29.6a)*/
int part_test(uint32_t seed, uint32_t ops, uint32_t threads, int neg);
/* 組を乱数でほかの区画へ渡し続ける(1 秒に n 個。0 = 止める)*/
void part_shake(uint32_t per_sec);
#endif
