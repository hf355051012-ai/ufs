/*=================================================================
 * klib: 大きい I/O の置き場の貸し出し(段階 10、READ / WRITE の上限を上げる)。説明は klib.h。
 *
 * 置き場(静的な領域)を 2^unit_shift バイトの単位に分け、印の表(1 ビット = 1 単位)で連続した空きを頭から探す(first fit)。
 * 1 回の探索は単位の数(既定 1,024)のビットを舐めるだけで、50 us に比べて十分短い。
 * 公平: 借りられなかった者(owner)を 1 つ覚え、その者が借りるか諦める(kbig_forget)まで、ほかの者には貸さない
 * (大きい要求が小さい要求の流れに追い越され続けないように)。
 * どのコアからも呼べる(段階 29.5b)。錠は使わない: 見つけた空きの印を語ごとに原子的に立て、途中でほかのコアに取られていたら、立てた分を
 * 戻して探し直す。覚える者は CAS で 1 人に決まる。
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

static inline uint64_t word(const kbig_t *b, uint32_t w) { return __atomic_load_n(&b->map[w], __ATOMIC_RELAXED); }
static inline int bit_used(const kbig_t *b, uint32_t i) { return (int)((word(b, i >> 6) >> (i & 63u)) & 1u); }

/* n 単位の連続した空きの頭(無ければ ~0)*/
static uint32_t find_run(const kbig_t *b, uint32_t n)
{
    uint32_t i = 0;
    while (i + n <= b->units) {
        if ((i & 63u) == 0u && word(b, i >> 6) == ~0ull) { i += 64u; continue; }
        if (bit_used(b, i)) { i++; continue; }
        uint32_t j = 1;
        while (j < n && !bit_used(b, i + j)) j++;
        if (j == n) return i;
        i += j + 1u;   /* i + j は使用中 */
    }
    return ~0u;
}

/* 語 i / 64 の中で、[i, e) に入るビット */
static inline uint64_t wmask(uint32_t i, uint32_t e)
{
    const uint32_t lo = i & 63u, hi = (i | 63u) + 1u;
    return (~0ull << lo) & (e >= hi ? ~0ull : ~(~0ull << (e & 63u)));
}
static void unmark(kbig_t *b, uint32_t i, uint32_t e)
{
    for (; i < e; i = (i | 63u) + 1u) __atomic_fetch_and(&b->map[i >> 6], ~wmask(i, e), __ATOMIC_RELEASE);
}
/* [i, i + n) を取る。-1 = 途中がほかのコアに取られていた(立てた分は戻した)*/
static int claim(kbig_t *b, uint32_t i, uint32_t n)
{
    const uint32_t e = i + n;
    for (uint32_t k = i; k < e; k = (k | 63u) + 1u) {
        const uint64_t m = wmask(k, e);
        uint64_t v = word(b, k >> 6);
        do {
            if (v & m) { unmark(b, i, k); return -1; }
        } while (!__atomic_compare_exchange_n(&b->map[k >> 6], &v, v | m, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED));
    }
    return 0;
}
static inline void add64(uint64_t *p, uint64_t v) { __atomic_fetch_add(p, v, __ATOMIC_RELAXED); }
static void max32(uint32_t *p, uint32_t v)
{
    uint32_t o = __atomic_load_n(p, __ATOMIC_RELAXED);
    while (v > o && !__atomic_compare_exchange_n(p, &o, v, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) { }
}

static uint32_t units_of(const kbig_t *b, uint32_t bytes) { return (bytes + (1u << b->shift) - 1u) >> b->shift; }

void *kbig_alloc(kbig_t *b, uint32_t bytes, const void *owner)
{
    const uint32_t n = units_of(b, bytes);
    if (n == 0 || n > b->units) { add64(&b->fails, 1u); return NULL; }
    const void *const w = __atomic_load_n(&b->waiter, __ATOMIC_ACQUIRE);
    if (w != NULL && w != owner) { add64(&b->fails, 1u); add64(&b->yielded, 1u); return NULL; }
    uint32_t i;
    do { i = find_run(b, n); } while (i != ~0u && claim(b, i, n) != 0);   /* 取り合いに負けたら、相手が取った分だけ空きが減っている */
    if (i == ~0u) {
        const void *none = NULL;
        add64(&b->fails, 1u);
        if (owner != NULL) (void)__atomic_compare_exchange_n(&b->waiter, &none, owner, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        return NULL;
    }
    kbig_forget(b, owner);
    max32(&b->max_used, __atomic_add_fetch(&b->used, n, __ATOMIC_RELAXED));
    add64(&b->allocs, 1u);
    max32(&b->max_bytes, bytes);
    return b->base + ((uint64_t)i << b->shift);
}

int kbig_can(const kbig_t *b, uint32_t bytes, const void *owner)
{
    const uint32_t n = units_of(b, bytes);
    if (n == 0 || n > b->units) return 0;
    const void *const w = __atomic_load_n(&b->waiter, __ATOMIC_ACQUIRE);
    if (w != NULL && w != owner) return 0;
    return find_run(b, n) != ~0u;
}

void kbig_free(kbig_t *b, void *p, uint32_t bytes)
{
    if (p == NULL) return;
    const uint32_t i = (uint32_t)(((uint8_t *)p - b->base) >> b->shift), n = units_of(b, bytes);
    unmark(b, i, i + n);
    __atomic_fetch_sub(&b->used, n, __ATOMIC_RELAXED);
}

void kbig_forget(kbig_t *b, const void *owner)
{
    if (owner == NULL || __atomic_load_n(&b->waiter, __ATOMIC_RELAXED) != owner) return;
    const void *o = owner;
    (void)__atomic_compare_exchange_n(&b->waiter, &o, NULL, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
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
