/*=================================================================
 * コアの間のロックの遅い道と、持ったまま止まったコアからの取り上げ(段階 29.6d)。
 *
 * ロックの語には、持ち主のコア + 1 と、そのコアを立ち上げ直した回数が入る(smp_lock_word)。待っている側は、持ち主が止まっていれば、
 * 語を自分のものに書き換え(CAS)、**登録してある「直す関数」で守っているものを使える形に直してから**、ふつうに取れたのと同じに続ける。
 * 直す関数の決まり:
 *   - 守っているものだけを見て直す(どこで止まったかは知らない)。途中で止まっても、もう 1 度呼べば直り切る。
 *   - 待たない。ほかのロックを取らない。何も出力しない(出力のロックを直している途中かもしれない)。
 * 登録していないロックを持ったまま止まったときは、前と同じくコントローラの障害にする(直し方が分からないまま続けない)。
 * 動いているコアが g_smp_lock_dead_ms の間放さないときも障害にする(続けて書いているかもしれないものを、取り上げてはいけない)。
 * ===============================================================*/
#include "smp.h"
#include "timer.h"
#include "uart.h"
#include "osal.h"
#include <stddef.h>

#define LK_MAX 40u
typedef struct {
    smp_spinlock_t *base;
    uint32_t        n, stride;
    const char     *name;
    void          (*fix)(void);
    int             own_way;       /* 持ち主の側の仕組みで引き継ぐ(ここでは取り上げない)*/
    volatile uint32_t taken, told; /* 取り上げた回数と、知らせた回数 */
    volatile uint32_t from;
} lk_t;
static lk_t s_lk[LK_MAX];
static uint32_t s_nlk;
volatile uint32_t g_smp_lock_gen[SMP_MAX_CORES];
volatile uint32_t g_smp_lock_dead_ms = 3000u;   /* FW のコマンド 1 つの上限(2 秒)より長く */
int g_smp_lock_neg;                             /* 陰性対照: 1 = 取り上げない(前の形)、2 = 取り上げるが直さない */
int g_smp_lock_quiet;                           /* 自己検査: 取り上げを知らせない */
smp_spinlock_t *volatile g_smp_lk_stop;

static void reg(smp_spinlock_t *base, uint32_t n, uint32_t stride, const char *name, void (*fix)(void), int own_way)
{
    for (uint32_t i = 0; i < s_nlk; i++) if (s_lk[i].base == base) return;
    if (s_nlk >= LK_MAX) osal_panic("ロックの登録の表が足りない");
    s_lk[s_nlk++] = (lk_t){ .base = base, .n = n, .stride = stride, .name = name, .fix = fix, .own_way = own_way };
}
void smp_lock_reg(smp_spinlock_t *l, const char *name, void (*fix)(void)) { reg(l, 1u, 0u, name, fix, 0); }
void smp_lock_reg_n(smp_spinlock_t *l, uint32_t n, uint32_t stride, const char *name, void (*fix)(void)) { reg(l, n, stride, name, fix, 0); }
void smp_lock_reg_own(smp_spinlock_t *l, const char *name) { reg(l, 1u, 0u, name, NULL, 1); }

static inline smp_spinlock_t *lk_at(const lk_t *e, uint32_t i)
{
    return (smp_spinlock_t *)(uintptr_t)((uintptr_t)e->base + (uintptr_t)i * e->stride);
}
static lk_t *lk_find(const smp_spinlock_t *l)
{
    for (uint32_t i = 0; i < s_nlk; i++) {
        lk_t *const e = &s_lk[i];
        const uintptr_t d = (uintptr_t)l - (uintptr_t)e->base;
        if (d == 0u || (e->stride != 0u && d % e->stride == 0u && d / e->stride < e->n)) return e;
    }
    return NULL;
}
smp_spinlock_t *smp_lock_named(const char *name, uint32_t i)
{
    for (uint32_t k = 0; k < s_nlk; k++) {
        const char *a = s_lk[k].name, *b = name;
        while (*a && *a == *b) { a++; b++; }
        if (*a == 0 && *b == 0) return lk_at(&s_lk[k], i < s_lk[k].n ? i : 0u);
    }
    return NULL;
}
const char *smp_lock_name(uint32_t k) { return k < s_nlk ? s_lk[k].name : NULL; }

/* own(ロックの語の値)の持ち主が止まっていれば取り上げて直す。1 = 取れた、0 = 持ち主は動いている(か、先を越された)、-1 = 直し方が無い */
static int take_dead(smp_spinlock_t *lock, uint32_t own, uint32_t me)
{
    const uint32_t c = (own & 0xFFu) - 1u;
    if (c >= smp_ncores() || !smp_core_halted(c)) return 0;
    lk_t *const e = lk_find(lock);
    if (e == NULL || e->own_way || g_smp_lock_neg == 1) return -1;
    if (!__atomic_compare_exchange_n(lock, &own, me, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return 0;
    if (e->fix != NULL && g_smp_lock_neg != 2) e->fix();
    e->from = c;
    __atomic_add_fetch(&e->taken, 1u, __ATOMIC_ACQ_REL);
    return 1;
}

/* smp_spin_lock() の遅い道: 空くまで待つ */
void smp_lock_wait(smp_spinlock_t *lock, uint32_t me)
{
    uint64_t start = 0;
    uint32_t spins = 0;
    for (;;) {
        uint32_t exp = 0u;
        if (__atomic_load_n(lock, __ATOMIC_RELAXED) == 0u &&
            __atomic_compare_exchange_n(lock, &exp, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
        __builtin_ia32_pause();
        if (++spins < 1024u) continue;
        spins = 0;
        const uint32_t own = __atomic_load_n(lock, __ATOMIC_RELAXED);
        if (own == 0u) continue;
        if (start == 0u) start = timer_now();
        const int r = take_dead(lock, own, me);
        if (r > 0) return;
        if (r < 0 || timeout_ms(start, g_smp_lock_dead_ms)) {
            static __thread int t_in;
            static volatile uint32_t s_rep;
            if (t_in) osal_abort("\n[コントローラの障害] 書き出しのロックも取れない\n");   /* uart_printf の中で同じスレッドが再びここへ来た */
            /* ほかのコアが同時に見つけたときは、最初のコアが止め終えるのを待つ(DMA を止める前に終わらない)*/
            if (__atomic_fetch_add(&s_rep, 1u, __ATOMIC_ACQ_REL) != 0u) for (;;) __builtin_ia32_pause();
            t_in = 1;
            const lk_t *const e = lk_find(lock);
            uart_printf("\n[コントローラの障害] core%u がロック %s(%p)を持ったまま%s(待った core%u)\n", (own & 0xFFu) - 1u,
                        e ? e->name : "?", (const void *)(uintptr_t)lock, r < 0 ? "止まった" : "空けない", (me & 0xFFu) - 1u);
            osal_panic("ロックを持ったまま止まったコアがある(相手のコントローラへ切り替える)");
        }
    }
}

int smp_lock_try_slow(smp_spinlock_t *lock, uint32_t own, uint32_t me) { return own != 0u && take_dead(lock, own, me) > 0; }

/* 止まったコア d が持っているロックを全部、直して空ける(引き継ぐコアと、d を戻すコアが呼ぶ。誰も取りに来ないロックも残さない)*/
unsigned smp_locks_recover(unsigned d)
{
    const uint32_t me = smp_lock_word(smp_core_index());
    unsigned n = 0;
    if (d >= smp_ncores() || !smp_core_halted(d)) return 0;
    for (uint32_t i = 0; i < s_nlk; i++) {
        lk_t *const e = &s_lk[i];
        if (e->own_way) continue;
        for (uint32_t k = 0; k < e->n; k++) {
            smp_spinlock_t *const l = lk_at(e, k);
            const uint32_t own = __atomic_load_n(l, __ATOMIC_ACQUIRE);
            if ((own & 0xFFu) != d + 1u || take_dead(l, own, me) <= 0) continue;
            smp_spin_unlock(l);
            n++;
        }
    }
    if (g_smp_lock_quiet) return n;
    for (uint32_t i = 0; i < s_nlk; i++) {   /* 待っていたコアが取り上げた分も、ここで知らせる */
        lk_t *const e = &s_lk[i];
        const uint32_t t = e->taken;
        if (t == __atomic_exchange_n(&e->told, t, __ATOMIC_ACQ_REL)) continue;
        uart_printf("[ロック] core%u が %s を持ったまま止まっていた。取り上げて%s\n", (unsigned)e->from, e->name, e->fix ? "直した" : "続ける");
    }
    return n;
}

unsigned smp_locks_held(unsigned d)
{
    unsigned n = 0;
    for (uint32_t i = 0; i < s_nlk; i++)
        for (uint32_t k = 0; k < s_lk[i].n; k++) n += (*lk_at(&s_lk[i], k) & 0xFFu) == d + 1u;
    return n;
}

void smp_locks_show(void)
{
    for (uint32_t i = 0; i < s_nlk; i++) {
        uint32_t held = 0;
        for (uint32_t k = 0; k < s_lk[i].n; k++) if (*lk_at(&s_lk[i], k)) held = *lk_at(&s_lk[i], k) & 0xFFu;
        uart_printf("  %-12s 取り上げた %u 回%s%s", s_lk[i].name, (unsigned)s_lk[i].taken,
                    s_lk[i].own_way ? "、専用の引き継ぎ" : s_lk[i].fix ? "、直す関数あり" : "", held ? "、いま持っているコア " : "\n");
        if (held) uart_printf("%u\n", held - 1u);
    }
}
