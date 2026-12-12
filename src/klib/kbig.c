/*=================================================================
 * klib: 大きい I/O の置き場の貸し出し(段階 10、READ / WRITE の上限を上げる)。説明は klib.h。
 *
 * 置き場(静的な領域)を 2^unit_shift バイトの単位に分け、印の表(1 ビット = 1 単位)で連続した空きを頭から探す(first fit)。
 * 1 回の探索は単位の数(既定 1,024)のビットを舐めるだけで、50 us に比べて十分短い。
 * 公平: 借りられなかった者(owner)を 1 つ覚え、その者が借りるか諦める(kbig_forget)まで、ほかの者には貸さない
 * (大きい要求が小さい要求の流れに追い越され続けないように)。
 * 呼び出しは 1 つのコアから(錠を持たない)。
 * ===============================================================*/
#include "klib.h"

void kbig_init(kbig_t *b, void *base, uint64_t bytes, uint32_t unit_shift, uint64_t *map, uint32_t map_words)
{
    kmemset(b, 0, sizeof(*b));
    b->base = (uint8_t *)base;
    b->shift = unit_shift;
    b->units = (uint32_t)(bytes >> unit_shift);
    if (b->units > map_words * 64u) b->units = map_words * 64u;
    b->map = map;
    b->words = (b->units + 63u) / 64u;
    kmemset(map, 0, (size_t)b->words * 8u);
    /* 端の語の、単位の無いビットは使用中にしておく */
    if (b->units & 63u) map[b->words - 1u] = ~0ull << (b->units & 63u);
}

static inline int bit_used(const kbig_t *b, uint32_t i) { return (int)((b->map[i >> 6] >> (i & 63u)) & 1u); }

/* n 単位の連続した空きの頭(無ければ ~0)*/
static uint32_t find_run(const kbig_t *b, uint32_t n)
{
    uint32_t i = 0;
    while (i + n <= b->units) {
        if ((i & 63u) == 0u && b->map[i >> 6] == ~0ull) { i += 64u; continue; }
        if (bit_used(b, i)) { i++; continue; }
        uint32_t j = 1;
        while (j < n && !bit_used(b, i + j)) j++;
        if (j == n) return i;
        i += j + 1u;   /* i + j は使用中 */
    }
    return ~0u;
}

static void mark(kbig_t *b, uint32_t i, uint32_t n, int used)
{
    for (uint32_t k = i; k < i + n; k++) {
        if (used) b->map[k >> 6] |= 1ull << (k & 63u);
        else b->map[k >> 6] &= ~(1ull << (k & 63u));
    }
}

static uint32_t units_of(const kbig_t *b, uint32_t bytes) { return (bytes + (1u << b->shift) - 1u) >> b->shift; }

void *kbig_alloc(kbig_t *b, uint32_t bytes, const void *owner)
{
    const uint32_t n = units_of(b, bytes);
    if (n == 0 || n > b->units) { b->fails++; return NULL; }
    if (b->waiter != NULL && b->waiter != owner) { b->fails++; b->yielded++; return NULL; }
    const uint32_t i = find_run(b, n);
    if (i == ~0u) {
        b->fails++;
        if (b->waiter == NULL) b->waiter = owner;
        return NULL;
    }
    if (b->waiter == owner) b->waiter = NULL;
    mark(b, i, n, 1);
    b->used += n;
    if (b->used > b->max_used) b->max_used = b->used;
    b->allocs++;
    if (bytes > b->max_bytes) b->max_bytes = bytes;
    return b->base + ((uint64_t)i << b->shift);
}

int kbig_can(const kbig_t *b, uint32_t bytes, const void *owner)
{
    const uint32_t n = units_of(b, bytes);
    if (n == 0 || n > b->units) return 0;
    if (b->waiter != NULL && b->waiter != owner) return 0;
    return find_run(b, n) != ~0u;
}

void kbig_free(kbig_t *b, void *p, uint32_t bytes)
{
    if (p == NULL) return;
    const uint32_t i = (uint32_t)(((uint8_t *)p - b->base) >> b->shift), n = units_of(b, bytes);
    mark(b, i, n, 0);
    b->used -= n;
}

void kbig_forget(kbig_t *b, const void *owner)
{
    if (owner != NULL && b->waiter == owner) b->waiter = NULL;
}

int kbig_limit(kbig_t *b, uint32_t units)
{
    if (b->used != 0) return -1;
    const uint32_t all = b->words * 64u;
    /* いったん全部空け(端の語の単位の無いビットは init と同じく使用中)、limit から後ろを使用中にする */
    kmemset(b->map, 0, (size_t)b->words * 8u);
    if (b->all == 0) b->all = b->units;
    if (units == 0 || units > b->all) units = b->all;
    for (uint32_t k = units; k < all; k++) b->map[k >> 6] |= 1ull << (k & 63u);
    b->units = units;
    b->waiter = NULL;
    return 0;
}
