/* 持ったままコアが止まっても、ほかのコアが取り上げられる短い錠(段階 29.5b)。
 *
 * 語に「持っているコアの番号 + 1」を書く(0 = 空き)。待つ側は、持っているコアが止められていれば語を自分に書き換えて取り上げ、1 を返す。
 * 呼び手は 1 を受けたら、錠が守るものが書きかけかもしれないとして直す。止められたコアは、戻っても錠を取った所の続きをしない
 * (ループの頭から始める)ので、取り上げた後に 2 つのコアが中に居ることはない。守る仕事は 1 us に満たないものだけにする。 */
#ifndef KLOCK_H
#define KLOCK_H
#include "osal.h"

static inline int klock_take(volatile uint32_t *l)
{
    const uint32_t me = smp_core_index() + 1u;
    for (uint32_t spins = 0;; spins++) {
        uint32_t own = 0u;
        if (__atomic_load_n(l, __ATOMIC_RELAXED) == 0u && __atomic_compare_exchange_n(l, &own, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0;
        if ((spins & 1023u) != 1023u) continue;
        own = __atomic_load_n(l, __ATOMIC_RELAXED);
        if (own != 0u && own != me && smp_core_halted(own - 1u) &&
            __atomic_compare_exchange_n(l, &own, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 1;
    }
}
static inline void klock_give(volatile uint32_t *l) { __atomic_store_n(l, 0u, __ATOMIC_RELEASE); }
#endif
