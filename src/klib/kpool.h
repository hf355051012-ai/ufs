/* 項目の表の空きの管理と数え(段階 29.4)。どのコアからも呼べる。ロックは使わない。
 *
 * 空きは 1 ビット 1 個の印の表で、印を原子的に立てて取る。どこから探し始めるかを呼ぶ側が決めるので、コアごとに別の所から
 * 始めれば、同じ語を取り合わない。表が一杯に近いときだけほかのコアの所へ入る。**使える数は、分けた数に関係なく表の全部**である
 * (コアごとに分け前を決めておく形だと、1 つのコアに集まったときに、ほかが空いていても足りなくなる)。
 * 始める所が 0 なら、空いているいちばん小さい番号を取る。 */
#ifndef KPOOL_H
#define KPOOL_H
#include <stdint.h>

/* n 個(64 の倍数)の表から 1 つ取る。from = 探し始める語。無ければ n */
static inline uint32_t kpool_take(uint64_t *bm, uint32_t n, uint32_t from)
{
    const uint32_t nw = n / 64u;
    uint32_t w = from < nw ? from : 0u;
    for (uint32_t k = 0; k < nw; k++, w = w + 1u < nw ? w + 1u : 0u) {
        uint64_t v = __atomic_load_n(&bm[w], __ATOMIC_RELAXED);
        while (v != ~0ull) {
            const uint64_t b = ~v & (v + 1ull);   /* いちばん下の 0 */
            if (__atomic_compare_exchange_n(&bm[w], &v, v | b, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return w * 64u + (uint32_t)__builtin_ctzll(b);
        }
    }
    return n;
}
/* 決まった番号を取る。1 = 取れた、0 = 使われている */
static inline int kpool_claim(uint64_t *bm, uint32_t i)
{
    const uint64_t b = 1ull << (i & 63u);
    return (__atomic_fetch_or(&bm[i >> 6], b, __ATOMIC_ACQUIRE) & b) == 0;
}
static inline void kpool_put(uint64_t *bm, uint32_t i) { __atomic_fetch_and(&bm[i >> 6], ~(1ull << (i & 63u)), __ATOMIC_RELEASE); }
/* 空きではない印(使っている項目の並びの目印)を下ろす。取り消しの記録(vfs_undo.h)では、kpool_put と違ってすぐに下ろす */
static inline void kpool_off(uint64_t *bm, uint32_t i) { kpool_put(bm, i); }
static inline int  kpool_has(const uint64_t *bm, uint32_t i) { return (int)((__atomic_load_n(&bm[i >> 6], __ATOMIC_RELAXED) >> (i & 63u)) & 1u); }

/* 数え。コアごとに別のキャッシュ行へ足し、読むときに合計する。1 つの枠は負にもなる(足した枠と引いた枠が違うとき)が、合計は正しい */
#define KCNT_N 64u
typedef struct { int64_t v __attribute__((aligned(64))); } kcnt_t[KCNT_N];
static inline void kcnt_add(kcnt_t c, uint32_t at, int64_t d) { __atomic_fetch_add(&c[at % KCNT_N].v, d, __ATOMIC_RELAXED); }
static inline uint32_t kcnt_sum(const kcnt_t c)
{
    int64_t s = 0;
    for (uint32_t i = 0; i < KCNT_N; i++) s += __atomic_load_n(&c[i].v, __ATOMIC_RELAXED);
    return s > 0 ? (uint32_t)s : 0u;
}
#endif
