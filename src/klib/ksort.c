/*=================================================================
 * klib: 整列(ヒープソート)。再帰も作業領域も使わない(スタックが小さい RTOS のタスクでも動く)。
 * 1 回で整列する件数が多いときは、呼び出し側が step を区切る(50 us、D18)。
 * ===============================================================*/
#include "klib.h"

static void kswap(uint8_t *a, uint8_t *b, size_t size)
{
    while (size--) {
        const uint8_t t = *a;
        *a++ = *b;
        *b++ = t;
    }
}

static void ksift(uint8_t *base, size_t root, size_t n, size_t size,
                  int (*cmp)(const void *, const void *))
{
    for (;;) {
        size_t child = root * 2u + 1u;
        if (child >= n) return;
        if (child + 1u < n && cmp(base + child * size, base + (child + 1u) * size) < 0) child++;
        if (cmp(base + root * size, base + child * size) >= 0) return;
        kswap(base + root * size, base + child * size, size);
        root = child;
    }
}

void ksort(void *base, size_t n, size_t size, int (*cmp)(const void *, const void *))
{
    uint8_t *b = (uint8_t *)base;
    if (n < 2u || size == 0) return;
    for (size_t i = n / 2u; i-- > 0;) ksift(b, i, n, size, cmp);
    for (size_t end = n - 1u; end > 0; end--) {
        kswap(b, b + end * size, size);
        ksift(b, 0, end, size, cmp);
    }
}
