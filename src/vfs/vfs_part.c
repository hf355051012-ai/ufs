/* プロトコルの状態の受け持ちの表。説明は vfs_part.h */
#include "vfs_part.h"
#define VUNDO_SELF
#include "vfs_undo.h"
#include "osal.h"
#include "vfs.h"
#include "vfs_stable.h"

vpart_t g_vpart;
#define VPART_MOVES 8u
static void (*s_move[VPART_MOVES])(uint32_t kind, uint32_t g, uint32_t from, uint32_t to);
static uint64_t s_moved;

/* ---- 区画のロック ---- */
/* own = 持っているコア + 1。depth は持っているコアだけが触る */
typedef struct { volatile uint32_t own; uint32_t depth; } __attribute__((aligned(64))) plock_t;
static plock_t s_lock[VPART_KINDS][VPART_MAX];
/* コアごと。in = 区間の深さ(独占を始めるコアが読む)*/
static struct { volatile uint32_t in; uint32_t want, nfile, xopen; uint64_t two; } __attribute__((aligned(64))) s_c[SMP_MAX_CORES];
static volatile uint32_t s_excl __attribute__((aligned(64)));   /* 独占しているコア + 1 */
static uint32_t s_excl_depth;
static volatile uint32_t s_broken, s_watched;
static uint64_t s_nexcl, s_excl_max_us, s_refused;
int g_vpart_nolock;
volatile uint32_t g_vsec_stop;

void vpart_lock(uint32_t kind, uint32_t p)
{
    if (g_vpart_nolock) return;
    plock_t *const l = &s_lock[kind][p];
    const uint32_t c = smp_core_index();
    if (__atomic_load_n(&l->own, __ATOMIC_RELAXED) == c + 1u && l->depth++ != 0u) return;   /* 深さ 0 = 放し残していた(vfs_undo.h)*/
    if (kind == VPART_FILE && s_c[c].nfile++ != 0u && !vsec_excl()) s_c[c].two++;   /* 決まりに反している(試験が見る)*/
    /* 持ったまま止まったコアから取り上げたとき: 途中の変更は元へ戻してある。戻せなかったときは、vsec_core_lost が見つけて全部を立て直す。
     * それまでの間も、鎖は途中まで書かれていても辿れる(番号は表の範囲を出ない)*/
    (void)vundo_lock(&l->own);
    l->depth = 1;
    if (__builtin_expect(g_vsec_stop != 0u && (g_vsec_stop & 0x7FFFFFFFu) == c && s_c[c].in != 0u, 0)) { g_vsec_stop = 0u; osal_core_halt(c); for (;;) { } }
}
void vpart_unlock(uint32_t kind, uint32_t p)
{
    if (g_vpart_nolock) return;
    plock_t *const l = &s_lock[kind][p];
    if (--l->depth != 0u) return;
    if (kind == VPART_FILE) s_c[smp_core_index()].nfile--;
    vundo_unlock(&l->own);
}

/* ---- 区間と独占 ----
 * 独占(段階 29.6c): 区間の外で始めたら、自分で区間に入り、終わりに出る(= 1 つの単位)。区間の中で始めたら、終わっても、その単位を確定するまで
 * ほかのコアを入れない(先に入れると、ほかのコアが書いた場所を元の値へ戻してしまう)。s_excl が自分で s_excl_depth が 0 = 確定を待っている */
static int sec_recover(uint32_t d);
static inline void excl_drop(uint32_t c)
{
    if (__builtin_expect(s_excl == c + 1u, 0) && s_excl_depth == 0u) __atomic_store_n(&s_excl, 0u, __ATOMIC_RELEASE);
}
int vsec_enter(void)
{
    const uint32_t c = smp_core_index();
    if (s_c[c].in != 0u) { s_c[c].in++; return 0; }
    __atomic_store_n(&s_c[c].in, 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* 印を付けてから見る(独占の側は、印を立ててから区間を見る)*/
    const uint32_t x = __atomic_load_n(&s_excl, __ATOMIC_ACQUIRE);
    if (x == 0u || x == c + 1u) { vundo_begin(); return 0; }
    __atomic_store_n(&s_c[c].in, 0u, __ATOMIC_RELEASE);
    __atomic_fetch_add(&s_refused, 1u, __ATOMIC_RELAXED);
    return -1;
}
int vsec_enter_wait(void)
{
    while (vsec_enter() != 0) {
        const uint32_t x = __atomic_load_n(&s_excl, __ATOMIC_ACQUIRE);
        if (x != 0u && smp_core_halted(x - 1u) && sec_recover(x - 1u) != 0) return -1;
    }
    return 0;
}
void vsec_leave(void)
{
    const uint32_t c = smp_core_index();
    if (s_c[c].in == 1u) { vundo_end(); excl_drop(c); }
    __atomic_store_n(&s_c[c].in, s_c[c].in - 1u, __ATOMIC_RELEASE);
    if (s_c[c].in == 0u && vundo_kicked()) vfs_snd_kick();
}
void vsec_point(void)
{
    const uint32_t c = smp_core_index();
    if (s_c[c].in == 1u) { vundo_commit(); excl_drop(c); if (vundo_kicked()) vfs_snd_kick(); }
}
/* 止まったコア d が区間の中なら、途中の変更を戻して、区間を出たことにする。-1 = 戻せない */
static int sec_recover(uint32_t d)
{
    if (__atomic_load_n(&s_c[d].in, __ATOMIC_ACQUIRE) == 0u) return 0;
    if (vundo_recover(d) != 0) return -1;
    s_c[d].want = s_c[d].nfile = s_c[d].xopen = 0;
    uint32_t x = d + 1u;   /* 独占していた(役のコア) */
    (void)__atomic_compare_exchange_n(&s_excl, &x, 0u, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    __atomic_store_n(&s_c[d].in, 0u, __ATOMIC_RELEASE);
    return 1;
}
void vsec_excl_begin(void)
{
    const uint32_t c = smp_core_index();
    if (s_excl == c + 1u) { s_excl_depth++; return; }
    const uint64_t t0 = timer_now();
    if (s_c[c].in == 0u) { (void)vsec_enter_wait(); if (s_c[c].in != 0u) s_c[c].xopen = 1; }
    for (uint32_t x = 0; !__atomic_compare_exchange_n(&s_excl, &x, c + 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE); x = 0)
        if (x != 0u && smp_core_halted(x - 1u) && sec_recover(x - 1u) != 0) { __atomic_store_n(&s_excl, c + 1u, __ATOMIC_RELEASE); break; }   /* 戻せない: 全体を立て直す */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for (uint32_t i = 0; i < smp_ncores(); i++)
        while (i != c && __atomic_load_n(&s_c[i].in, __ATOMIC_ACQUIRE) != 0u) if (smp_core_halted(i) && sec_recover(i) != 0) break;
    s_excl_depth = 1;
    s_nexcl++;
    const uint64_t us = get_us_from(t0);
    if (us > s_excl_max_us) s_excl_max_us = us;
}
void vsec_excl_end(void)
{
    if (--s_excl_depth != 0u) return;
    const uint32_t c = smp_core_index();
    if (s_c[c].xopen) { s_c[c].xopen = 0; vsec_leave(); }
    else if (s_c[c].in == 0u) excl_drop(c);
}
int vsec_excl(void) { return s_excl == smp_core_index() + 1u && s_excl_depth != 0u; }
void vsec_want(uint32_t w) { uint32_t *const v = &s_c[smp_core_index()].want; if (w > *v) *v = w; }
uint32_t vsec_wanted(void) { uint32_t *const v = &s_c[smp_core_index()].want; const uint32_t w = *v; *v = 0; return w; }

int vsec_inside(unsigned c) { return c < smp_ncores() && __atomic_load_n(&s_c[c].in, __ATOMIC_ACQUIRE) != 0u; }
uint32_t vsec_pending(void) { return s_c[smp_core_index()].want; }

void vsec_core_lost(unsigned d)
{
    const int r = sec_recover(d);
    if (r > 0) vfs_stable_resync();
    if (r > 0) osal_log(OSAL_LOG_WARN, "vpart: コア %u がプロトコルの状態を書いている途中で止まった。途中の変更を元へ戻した\n", d);
    if (r >= 0) return;
    if (!s_watched) osal_panic("プロトコルの状態を書いている途中のコアが止まり、立て直す役がいない");
    osal_log(OSAL_LOG_WARN, "vpart: コア %u がプロトコルの状態を書いている途中で止まった。プロトコルを立て直す\n", d);
    __atomic_store_n(&s_broken, 1u, __ATOMIC_RELEASE);
}
void vpart_net_core_lost(unsigned d) { vfs_core_lost(d); vsec_core_lost(d); }
int vsec_broken(void) { return (int)__atomic_load_n(&s_broken, __ATOMIC_ACQUIRE); }
void vsec_set_watched(int on) { s_watched = on ? 1u : 0u; }
/* 試験: *p はこのファイルの変数(ロックの語・区間の印)か、持たれているロックの数 */
int vpart_is_own(const void *p)
{
    const uintptr_t a = (uintptr_t)p;
    return a - (uintptr_t)s_lock < sizeof(s_lock) || a - (uintptr_t)s_c < sizeof(s_c);
}
uint32_t vpart_nexcl(void) { return __atomic_load_n(&s_excl, __ATOMIC_ACQUIRE) ? ~0u : (uint32_t)s_nexcl; }
uint32_t vpart_held(void)
{
    uint32_t n = 0;
    for (uint32_t k = 0; k < VPART_KINDS; k++) for (uint32_t i = 0; i < VPART_MAX; i++) n += s_lock[k][i].own != 0u;
    return n;
}
void vsec_reboot(void)
{
    kmemset(s_lock, 0, sizeof(s_lock));
    vundo_reset();
    for (uint32_t i = 0; i < smp_ncores(); i++) { s_c[i].in = 0; s_c[i].want = s_c[i].nfile = s_c[i].xopen = 0; }
    s_excl_depth = 0;
    s_broken = 0;
    __atomic_store_n(&s_excl, 0u, __ATOMIC_RELEASE);
}

int vpart_on_move(void (*fn)(uint32_t kind, uint32_t g, uint32_t from, uint32_t to))
{
    for (uint32_t i = 0; i < VPART_MOVES; i++) {
        if (s_move[i] == fn) return 0;
        if (s_move[i] == NULL) { s_move[i] = fn; return 0; }
    }
    return -1;
}

int vpart_move(uint32_t kind, uint32_t g, uint32_t to)
{
    if (kind >= VPART_KINDS || g >= VPART_GROUPS || to >= VPART_MAX) return -1;
    const uint32_t from = g_vpart.own[kind][g];
    if (from == to) return 0;
    vsec_excl_begin();
    for (uint32_t i = 0; i < VPART_MOVES && s_move[i]; i++) s_move[i](kind, g, from, to);
    g_vpart.own[kind][g] = (uint8_t)to;
    s_moved++;
    vsec_excl_end();
    return 0;
}

int vpart_set(uint32_t n)
{
    if (n == 0 || n > VPART_MAX) return -1;
    const uint64_t m0 = s_moved;
    vsec_excl_begin();
    if (n > g_vpart.n) g_vpart.n = n;   /* 増やすときは先に広げる(鎖の頭を見る範囲に、受け取る区画が入っているように)*/
    for (uint32_t k = 0; k < VPART_KINDS; k++)
        for (uint32_t g = 0; g < VPART_GROUPS; g++) (void)vpart_move(k, g, g % n);
    g_vpart.n = n;
    vsec_excl_end();
    return (int)(s_moved - m0);
}

void vpart_show(void)
{
    for (uint32_t k = 0; k < VPART_KINDS; k++) {
        uint32_t c[VPART_MAX], mn = VPART_GROUPS, mx = 0;
        kmemset(c, 0, sizeof(c));
        for (uint32_t g = 0; g < VPART_GROUPS; g++) c[g_vpart.own[k][g]]++;
        for (uint32_t p = 0; p < vpart_n(); p++) { if (c[p] < mn) mn = c[p]; if (c[p] > mx) mx = c[p]; }
        osal_log(OSAL_LOG_INFO, "vpart: %s: %u 区画、組 %u(1 区画 %u〜%u)、渡した組の合計 %llu\n", k == VPART_FILE ? "ファイルの状態" : "客の状態",
                 vpart_n(), VPART_GROUPS, mn, mx, (unsigned long long)s_moved);
    }
    uint64_t two = 0;
    for (uint32_t i = 0; i < smp_ncores(); i++) two += s_c[i].two;
    osal_log(OSAL_LOG_INFO, "vpart: 独占 %llu 回(始めるまでの待ちの最大 %llu us、その間に渡された要求 %llu)%s\n",
             (unsigned long long)s_nexcl, (unsigned long long)s_excl_max_us, (unsigned long long)s_refused,
             two ? "、!! ファイルのロックを 2 つの区画で持った" : "");
    vundo_show();
}
