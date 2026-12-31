#ifndef UNDO_TEST_H
#define UNDO_TEST_H
#include <stdint.h>
/* 段階 29.6a: 取り消しの記録。全部の点で止めて、元へ戻ったかを領域の全部で比べる。neg = 1 は陰性対照。0 = 合格 */
int undo_test(uint32_t seed, uint32_t units, int neg);
/* 控えの漏れの検査。every 個に 1 個の単位を調べる。0 = 結果を出して止める */
void undo_check(uint32_t every);
#endif
