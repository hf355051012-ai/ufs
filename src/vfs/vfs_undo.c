/* 取り消しの記録。説明は vfs_undo.h */
#define VUNDO_SELF
#include "vfs_undo.h"
#include "vfs.h"

/* 控えの 1 つ。a = 番地(下 48 ビット。x86-64 と AArch64 の利用者の番地は収まる)| 大きさ << 48 | 種類 << 56 */
typedef struct { uint64_t a, v, w; } vu_ent_t;
enum { VE_OLD = 0 /* v = 元の値 */, VE_ADD /* v を足す */, VE_OR, VE_AND, VE_CAS /* 値が w のままなら v へ */ };
#define VU_LOG   4096u
#define VU_LOCKS 16u
#define VU_LATE  64u
typedef struct { uint64_t *bm; uint8_t *p; uint32_t i; uint8_t v, old; void *op, *sh; } vu_late_t;   /* op = FS への操作 */
enum { VU_OFF = 0, VU_ON, VU_SPLIT, VU_COMMIT };

/* コアごと。書くのはそのコアだけで、止まった後は、rec を取ったコアだけ */
typedef struct {
    volatile uint32_t st;
    volatile uint32_t n;                 /* 控えの数 */
    volatile uint32_t nl, nlate, ilate;
    volatile uint32_t rec;               /* 戻しているコア + 1 */
    uint32_t kick;                       /* 確定で操作を出した(区間を出た後に送る)*/
    uint32_t seq, rb;                    /* 単位の番号と、最後に元へ戻した単位の番号 */
    uint32_t nneg;
    uint32_t stop;                       /* 試験: あと何点で止まるか(0 = 止まらない)*/
    void (*stop_fn)(void);
    volatile uint32_t *volatile lk[VU_LOCKS];
    volatile uint32_t *volatile want;    /* 取ろうとしているロック(取ってから並びに入れるまでの間に止まっても放せるように)*/
    uint8_t   held[VU_LOCKS];            /* 1 = 使っている、0 = 放し残している */
    vu_late_t late[VU_LATE];
    uint64_t  units, ents, splits, waits, overs, undone, undone_ents, n_max;
    vu_ent_t *log;
} __attribute__((aligned(64))) vu_t;

static vu_t s_u[SMP_MAX_CORES];
static vu_ent_t *s_log;
static struct { uintptr_t b; size_t n; } s_rg[2];
int g_vundo_off, g_vundo_neg, g_vundo_leak;
static uintptr_t s_over_a[3];   /* 最後に溢れた単位の、初め・中ほど・終わりに書いた番地 */
void (*g_vundo_probe)(int when);

void vundo_cmem(cmem_t *m)
{
    CMEM(m, s_log, (size_t)m->ncores * VU_LOG, "プロトコル: 取り消しの記録");
    if (m->base) for (unsigned c = 0; c < m->ncores; c++) s_u[c].log = s_log + (size_t)c * VU_LOG;
}
void vundo_region(void *base, size_t len)
{
    for (unsigned i = 0; i < 2u; i++) if (s_rg[i].n == 0u) { s_rg[i].b = (uintptr_t)base; s_rg[i].n = len; return; }
}
#ifdef VUNDO_BUILD
int vundo_ready(void) { return s_rg[0].n != 0u && !g_vundo_off; }
#else
int vundo_ready(void) { return 0; }   /* 書き込みの直前の関数が入っていない作り方(SAN=…)*/
#endif

#define BAR() __atomic_signal_fence(__ATOMIC_SEQ_CST)
static inline vu_t *me_u(void) { return &s_u[smp_core_index()]; }
static __attribute__((noinline, cold)) void stop_hit(vu_t *u)
{
    if (--u->stop != 0u) return;
    if (u->stop_fn) { u->stop_fn(); return; }
    osal_core_halt(smp_core_index());
    for (;;) { }
}
static inline void pt(vu_t *u) { if (__builtin_expect(u->stop != 0u, 0) && u->st != VU_OFF) stop_hit(u); }
void vundo_stop_at(unsigned c, uint32_t n, void (*fn)(void)) { s_u[c].stop_fn = fn; __atomic_store_n(&s_u[c].stop, n, __ATOMIC_RELEASE); }

/* 単位の外での書き込み(包み忘れ)を、呼んだ番地ごとに数える */
#define VU_LEAKS 64u
static struct { void *pc; uintptr_t a; uint64_t n; } s_leak[VU_LEAKS];
static __attribute__((noinline, cold)) void leak_note(uintptr_t a, void *pc)
{
    for (uint32_t i = 0; i < VU_LEAKS; i++) {
        void *z = NULL;
        if (s_leak[i].pc == NULL && !__atomic_compare_exchange_n(&s_leak[i].pc, &z, pc, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) && z != pc) continue;
        if (s_leak[i].pc == pc) { s_leak[i].a = a; s_leak[i].n++; return; }
    }
}
#define LEAK(u, a) do { if (__builtin_expect(g_vundo_leak, 0) && (u)->st == VU_OFF) leak_note((a), __builtin_return_address(0)); } while (0)
void vundo_leak_show(void)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < VU_LEAKS && s_leak[i].pc; i++, n++)
        osal_log(OSAL_LOG_WARN, "vundo: 単位の外の書き込み: vundo_begin%+lld から %llu 回(領域の頭から 0x%llx)\n", (long long)((intptr_t)s_leak[i].pc - (intptr_t)&vundo_begin),
                 (unsigned long long)s_leak[i].n, (unsigned long long)(s_leak[i].a - s_rg[0].b));
    osal_log(OSAL_LOG_INFO, "vundo: 単位の外の書き込みをした所 %u\n", n);
    kmemset(s_leak, 0, sizeof(s_leak));
}

/* 放し残しているロックを全部放す */
static void drop_pending(vu_t *u)
{
    uint32_t k = 0;
    for (uint32_t i = 0; i < u->nl; i++) {
        if (u->held[i]) { u->lk[k] = u->lk[i]; u->held[k] = 1; k++; continue; }
        klock_give(u->lk[i]);
    }
    u->nl = k;
}
void vundo_split(void)
{
    vu_t *const u = me_u();
    if (u->st != VU_ON) return;
    __atomic_store_n(&u->st, VU_SPLIT, __ATOMIC_RELEASE);
    u->splits++;
    drop_pending(u);
}

static inline int ent_put(vu_t *u, uint32_t type, uintptr_t a, uint32_t sz, uint64_t v, uint64_t w)
{
    const uint32_t n = u->n;
    if (__builtin_expect(n >= VU_LOG, 0)) {
        s_over_a[0] = (uintptr_t)(u->log[0].a & 0xFFFFFFFFFFFFull);
        s_over_a[1] = (uintptr_t)(u->log[n / 2u].a & 0xFFFFFFFFFFFFull);
        s_over_a[2] = a;
        u->overs++;
        vundo_split();
        return -1;
    }
    vu_ent_t *const e = &u->log[n];
    e->a = (uint64_t)a | (uint64_t)sz << 48 | (uint64_t)type << 56;
    e->v = v;
    e->w = w;
    __atomic_store_n(&u->n, n + 1u, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);   /* 控えが見えてから、書き込みが見える */
    return 0;
}
static inline uint64_t rd(uintptr_t a, uint32_t sz)
{
    switch (sz) {
    case 8: return *(const volatile uint64_t *)a;
    case 4: return *(const volatile uint32_t *)a;
    case 2: return *(const volatile uint16_t *)a;
    default: return *(const volatile uint8_t *)a;
    }
}
static inline void wr(uintptr_t a, uint32_t sz, uint64_t v)
{
    switch (sz) {
    case 8: *(volatile uint64_t *)a = v; break;
    case 4: *(volatile uint32_t *)a = (uint32_t)v; break;
    case 2: *(volatile uint16_t *)a = (uint16_t)v; break;
    default: *(volatile uint8_t *)a = (uint8_t)v; break;
    }
}
static inline int in_rg(uintptr_t a) { return a - s_rg[0].b < s_rg[0].n || a - s_rg[1].b < s_rg[1].n; }

static void rec_range(uintptr_t a, size_t n)
{
    vu_t *const u = me_u();
    if (u->st != VU_ON) { pt(u); return; }
    const uintptr_t e = a + n;
    while (a < e) {
        uint32_t sz = 8;
        while (sz > 1u && ((a & (sz - 1u)) != 0u || a + sz > e)) sz >>= 1;
        if (__builtin_expect(g_vundo_neg, 0) && (++u->nneg & 15u) == 7u) { }
        else if (ent_put(u, VE_OLD, a, sz, rd(a, sz), 0) != 0) return;
        a += sz;
    }
    pt(u);
}
void vundo_keep(void *p, size_t n) { rec_range((uintptr_t)p, n); }
void vundo_note(void *p, size_t n) { if (n && in_rg((uintptr_t)p)) rec_range((uintptr_t)p, n); }

/* ---- コンパイラが書き込みの直前に呼ぶ ---- */
#define HOOK(sz) void __asan_store##sz##_noabort(uintptr_t a); \
    void __asan_store##sz##_noabort(uintptr_t a) { if (__builtin_expect(in_rg(a), 0)) { LEAK(me_u(), a); rec_range(a, sz); } }
HOOK(1) HOOK(2) HOOK(4) HOOK(8) HOOK(16)
void __asan_storeN_noabort(uintptr_t a, size_t n);
void __asan_storeN_noabort(uintptr_t a, size_t n) { if (in_rg(a)) { LEAK(me_u(), a); rec_range(a, n); } }
void __asan_handle_no_return(void);
void __asan_handle_no_return(void) { }

#define MLEAK(d) do { if (__builtin_expect(g_vundo_leak, 0) && in_rg((uintptr_t)(d))) LEAK(me_u(), (uintptr_t)(d)); } while (0)
void *vundo_memcpy(void *d, const void *s, size_t n) { MLEAK(d); vundo_note(d, n); return kmemcpy(d, s, n); }
void *vundo_memmove(void *d, const void *s, size_t n) { MLEAK(d); vundo_note(d, n); return kmemmove(d, s, n); }
void *vundo_memset(void *d, int c, size_t n) { MLEAK(d); vundo_note(d, n); return kmemset(d, c, n); }

/* ---- 原子的な操作。増やす・取るは「してから控える」、減らす・外すは「控えてからする」(vfs_undo.h の決まり)---- */
#define BY_SZ(op, p, sz, v, o) ((sz) == 8u ? op((volatile uint64_t *)(p), (uint64_t)(v), o) : (sz) == 4u ? op((volatile uint32_t *)(p), (uint32_t)(v), o) \
                               : (sz) == 2u ? op((volatile uint16_t *)(p), (uint16_t)(v), o) : op((volatile uint8_t *)(p), (uint8_t)(v), o))
static inline uint64_t neg(uint64_t v) { return 0ull - v; }
static uint64_t add(volatile void *p, uint32_t sz, uint64_t d, int up)
{
    vu_t *const u = me_u();
    const int on = u->st == VU_ON;
    if (on && !up) (void)ent_put(u, VE_ADD, (uintptr_t)p, sz, neg(d), 0);
    pt(u);
    const uint64_t r = BY_SZ(__atomic_fetch_add, p, sz, d, __ATOMIC_ACQ_REL);
    pt(u);
    if (on && up) (void)ent_put(u, VE_ADD, (uintptr_t)p, sz, neg(d), 0);
    return r;
}
uint64_t vundo_add(volatile void *p, uint32_t sz, uint64_t d) { return add(p, sz, d, (int64_t)d > 0); }
uint64_t vundo_sub(volatile void *p, uint32_t sz, uint64_t d) { return add(p, sz, neg(d), 0); }
uint64_t vundo_or(volatile void *p, uint32_t sz, uint64_t m)
{
    vu_t *const u = me_u();
    MLEAK(p);
    const uint64_t r = BY_SZ(__atomic_fetch_or, p, sz, m, __ATOMIC_ACQ_REL);
    pt(u);
    if (u->st == VU_ON && (m & ~r)) (void)ent_put(u, VE_AND, (uintptr_t)p, sz, ~(m & ~r), 0);
    return r;
}
/* 外す印は、自分がロックを持っている項目のもの(ほかのコアは同じ印を変えない)*/
uint64_t vundo_and(volatile void *p, uint32_t sz, uint64_t m)
{
    vu_t *const u = me_u();
    const uint64_t c = rd((uintptr_t)p, sz) & ~m & (~0ull >> (64u - 8u * sz));
    if (u->st == VU_ON && c) (void)ent_put(u, VE_OR, (uintptr_t)p, sz, c, 0);
    pt(u);
    return BY_SZ(__atomic_fetch_and, p, sz, m, __ATOMIC_ACQ_REL);
}
static int cas(volatile void *p, uint32_t sz, void *exp, uint64_t want)
{
#define C1(T) __atomic_compare_exchange_n((volatile T *)p, (T *)exp, (T)want, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)
    return sz == 8u ? C1(uint64_t) : sz == 4u ? C1(uint32_t) : sz == 2u ? C1(uint16_t) : C1(uint8_t);
#undef C1
}
/* 通し番号: 元へ戻しても番号は返さない(返すと、ほかのコアが取った番号や、使い終えた nonce をもう一度使う)*/
static const void *s_seqp[16];   /* 試験用: 番号の置き場 */
static void seq_note(const void *p) { for (unsigned i = 0; i < 16u; i++) { if (s_seqp[i] == p) return; if (s_seqp[i] == NULL) { s_seqp[i] = p; return; } } }
int vundo_is_seq(const void *p) { for (unsigned i = 0; i < 16u; i++) if (((uintptr_t)s_seqp[i] ^ (uintptr_t)p) < 8u) return 1; return 0; }
int vundo_on(void) { return me_u()->st != VU_SPLIT && me_u()->st != VU_OFF; }
uint64_t vundo_others(void)
{
    uint64_t t = 0;
    const unsigned me = smp_core_index();
    for (unsigned c = 0; c < smp_ncores(); c++) {
        if (c == me) continue;
        if (__atomic_load_n(&s_u[c].n, __ATOMIC_ACQUIRE) != 0u || __atomic_load_n(&s_u[c].st, __ATOMIC_ACQUIRE) == VU_SPLIT) return ~0ull;
        t += __atomic_load_n(&s_u[c].units, __ATOMIC_ACQUIRE);
    }
    return t;
}
uint64_t vundo_undone(unsigned c) { return s_u[c].undone; }
uint64_t vundo_seq(uint64_t *p) { if (__builtin_expect(me_u()->stop != 0u || g_vundo_probe != NULL, 0)) seq_note(p); return __atomic_add_fetch(p, 1u, __ATOMIC_RELAXED); }
uint32_t vundo_seq32(uint32_t *p) { if (__builtin_expect(me_u()->stop != 0u || g_vundo_probe != NULL, 0)) seq_note(p); return __atomic_add_fetch(p, 1u, __ATOMIC_RELAXED); }
/* 書く値が、このコアが書いたと分かる値なら、操作の前後のどこで止まっても正しく戻る */
int vundo_cas(volatile void *p, uint32_t sz, void *exp, uint64_t want)
{
    vu_t *const u = me_u();
    const uint32_t n = u->n;
    MLEAK(p);
    if (u->st == VU_ON) (void)ent_put(u, VE_CAS, (uintptr_t)p, sz, rd((uintptr_t)exp, sz), want);
    pt(u);
    const int r = cas(p, sz, exp, want);
    if (!r && u->st == VU_ON) u->n = n;
    pt(u);
    return r;
}

/* ---- 表の空き ---- */
uint32_t vundo_pool_take(uint64_t *bm, uint32_t n, uint32_t from)
{
    vu_t *const u = me_u();
    const uint32_t i = kpool_take(bm, n, from);
    if (i < n) {
        pt(u);
        if (u->st == VU_ON) (void)ent_put(u, VE_AND, (uintptr_t)&bm[i >> 6], 8u, ~(1ull << (i & 63u)), 0);
        return i;
    }
    /* 一杯: この単位で空けて、まだ返していないものを使う */
    if (u->st == VU_ON || u->st == VU_SPLIT)
        for (uint32_t k = 0; k < u->nlate; k++) if (u->late[k].bm == bm) { const uint32_t j = u->late[k].i; __atomic_store_n(&u->late[k].bm, NULL, __ATOMIC_RELEASE); return j; }
    return n;
}
void vundo_pool_put(uint64_t *bm, uint32_t i)
{
    vu_t *const u = me_u();
    if (u->st == VU_ON && u->nlate < VU_LATE) {
        u->late[u->nlate] = (vu_late_t){ .bm = bm, .i = i };
        __atomic_store_n(&u->nlate, u->nlate + 1u, __ATOMIC_RELEASE);
        pt(u);
        return;
    }
    if (u->st == VU_ON) { u->overs++; vundo_split(); }
    kpool_put(bm, i);
}
void vundo_late8(uint8_t *p, uint8_t v)
{
    vu_t *const u = me_u();
    if (u->st == VU_ON && u->nlate < VU_LATE) {
        u->late[u->nlate] = (vu_late_t){ .p = p, .v = v, .old = __atomic_load_n(p, __ATOMIC_RELAXED) };
        __atomic_store_n(&u->nlate, u->nlate + 1u, __ATOMIC_RELEASE);
        pt(u);
        return;
    }
    if (u->st == VU_ON) { u->overs++; vundo_split(); }
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
}
int vundo_late_submit(void *sh, void *op, uint32_t snap)
{
    vu_t *const u = me_u();
    if (u->st != VU_ON) return 0;
    if (u->nlate == VU_LATE) { u->overs++; vundo_split(); return 0; }
    u->late[u->nlate] = (vu_late_t){ .i = snap, .op = op, .sh = sh };
    __atomic_store_n(&u->nlate, u->nlate + 1u, __ATOMIC_RELEASE);
    pt(u);
    return 1;
}
int vundo_kicked(void)
{
    vu_t *const u = me_u();
    if (__builtin_expect(u->kick == 0u, 1)) return 0;
    u->kick = 0;
    return 1;
}
/* 確定するときの仕事を続きから。止まったコアの分を引き継いでもよい。空きは「済んだ」と書いてから返す(間で止まれば 1 つ失う)*/
static void late_run(vu_t *u, int mine)
{
    while (u->ilate < u->nlate) {
        const vu_late_t e = u->late[u->ilate];
        if (e.bm) {
            __atomic_store_n(&u->ilate, u->ilate + 1u, __ATOMIC_RELEASE);
            if (mine) pt(u);
            kpool_put(e.bm, e.i);
        } else if (e.op) {   /* 二度行っても、表に載るのは 1 度 */
            vfs_submit_late((unsigned)(u - s_u), e.sh, (vfs_op_t *)e.op, e.i, mine);
            if (mine) { u->kick = 1; pt(u); }
            __atomic_store_n(&u->ilate, u->ilate + 1u, __ATOMIC_RELEASE);
        } else {
            uint8_t o = e.old;
            if (e.p) (void)__atomic_compare_exchange_n(e.p, &o, e.v, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
            if (mine) pt(u);
            __atomic_store_n(&u->ilate, u->ilate + 1u, __ATOMIC_RELEASE);
        }
        if (mine) pt(u);
    }
}

/* ---- ロック ---- */
int vundo_pending(volatile uint32_t *l)
{
    const vu_t *const u = me_u();
    for (uint32_t i = 0; i < u->nl; i++) if (u->lk[i] == l) return !u->held[i];
    return 0;
}
static inline void lk_add(vu_t *u, volatile uint32_t *l)
{
    if (u->st != VU_ON) return;
    if (u->nl == VU_LOCKS) { u->overs++; vundo_split(); return; }
    u->lk[u->nl] = l;
    u->held[u->nl] = 1;
    __atomic_store_n(&u->nl, u->nl + 1u, __ATOMIC_RELEASE);
    pt(u);
}
int vundo_lock(volatile uint32_t *l)
{
    const uint32_t me = smp_core_index() + 1u;
    vu_t *const u = &s_u[me - 1u];
    if (__atomic_load_n(l, __ATOMIC_RELAXED) == me)
        for (uint32_t i = 0; i < u->nl; i++) if (u->lk[i] == l) { u->held[i] = 1; return 0; }
    u->want = l;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    for (uint32_t spins = 0;; spins++) {
        uint32_t own = 0u;
        if (__atomic_load_n(l, __ATOMIC_RELAXED) == 0u && __atomic_compare_exchange_n(l, &own, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            pt(u);
            lk_add(u, l);
            return 0;
        }
        if (spins == 0u) u->waits++;
        /* 少し待っても空かなければ、放し残しているロックを放す(相手も同じことをするので、待ち合ったままにはならない)*/
        if (spins == 512u && u->st == VU_ON) {
            uint32_t np = 0;
            for (uint32_t i = 0; i < u->nl; i++) np += !u->held[i];
            if (np) vundo_split();
        }
        if ((spins & 1023u) != 1023u) continue;
        own = __atomic_load_n(l, __ATOMIC_RELAXED);
        if (own == 0u || own == me || !smp_core_halted(own - 1u)) continue;
        /* 持ち主が止まっている: 途中の変更を戻せば、ロックも空く。戻せなければ取り上げる(1 = 中身は書きかけかもしれない)*/
        const int r = vundo_recover(own - 1u);
        if (__atomic_compare_exchange_n(l, &own, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) { lk_add(u, l); return r != 0; }
    }
}
void vundo_unlock(volatile uint32_t *l)
{
    vu_t *const u = me_u();
    for (uint32_t i = 0; i < u->nl; i++) {
        if (u->lk[i] != l) continue;
        if (u->st == VU_ON) { u->held[i] = 0; pt(u); return; }
        for (uint32_t k = i + 1u; k < u->nl; k++) { u->lk[k - 1u] = u->lk[k]; u->held[k - 1u] = u->held[k]; }
        u->nl--;
        break;
    }
    klock_give(l);
}

/* ---- 単位 ---- */
void vundo_begin(void)
{
    vu_t *const u = me_u();
    u->n = u->nlate = u->ilate = u->nl = 0;
    u->want = NULL;
    u->rb = 0;
    if (++u->seq == 0u) u->seq = 1;
    BAR();
    if (!vundo_ready()) { u->st = VU_SPLIT; return; }
    __atomic_store_n(&u->st, VU_ON, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(g_vundo_probe != NULL, 0)) g_vundo_probe(0);
}
static void commit(vu_t *u)
{
    if (__builtin_expect(g_vundo_probe != NULL, 0) && u->st == VU_ON) g_vundo_probe(1);
    pt(u);
    u->units++;
    u->ents += u->n;
    if (u->n > u->n_max) u->n_max = u->n;
    __atomic_store_n(&u->st, VU_COMMIT, __ATOMIC_RELEASE);   /* ここから先で止まったら、続きを行う */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    pt(u);
    late_run(u, 1);
    drop_pending(u);
    pt(u);
}
void vundo_commit(void)
{
    vu_t *const u = me_u();
    if (u->st != VU_ON && u->st != VU_SPLIT) return;
    if (u->n == 0u && u->nlate == 0u && u->nl == 0u && u->st == VU_ON) return;
    commit(u);
    u->n = 0;
    BAR();
    u->nlate = 0;   /* ilate を先に 0 にすると、間で止まったときに同じ仕事をもう一度行う */
    BAR();
    u->ilate = 0;
    if (++u->seq == 0u) u->seq = 1;
    BAR();
    __atomic_store_n(&u->st, vundo_ready() ? VU_ON : VU_SPLIT, __ATOMIC_RELEASE);
    if (__builtin_expect(g_vundo_probe != NULL, 0)) g_vundo_probe(0);
}
void vundo_end(void)
{
    vu_t *const u = me_u();
    if (u->st == VU_OFF) return;
    if (u->n || u->nlate || u->nl || u->st == VU_SPLIT) commit(u);
    __atomic_store_n(&u->st, VU_OFF, __ATOMIC_RELEASE);
}

/* ---- 止まったコアの分 ---- */
static void ent_undo(const vu_ent_t *e)
{
    const uintptr_t a = (uintptr_t)(e->a & 0xFFFFFFFFFFFFull);
    const uint32_t sz = (uint32_t)(e->a >> 48) & 0xFFu;
    volatile void *const p = (volatile void *)a;
    switch ((uint32_t)(e->a >> 56)) {
    case VE_OLD: wr(a, sz, e->v); break;
    case VE_ADD: (void)BY_SZ(__atomic_fetch_add, p, sz, e->v, __ATOMIC_ACQ_REL); break;
    case VE_OR:  (void)BY_SZ(__atomic_fetch_or, p, sz, e->v, __ATOMIC_ACQ_REL); break;
    case VE_AND: (void)BY_SZ(__atomic_fetch_and, p, sz, e->v, __ATOMIC_ACQ_REL); break;
    default: {
        uint64_t o8 = e->w; uint32_t o4 = (uint32_t)e->w; uint16_t o2 = (uint16_t)e->w; uint8_t o1 = (uint8_t)e->w;
        (void)cas(p, sz, sz == 8u ? (void *)&o8 : sz == 4u ? (void *)&o4 : sz == 2u ? (void *)&o2 : (void *)&o1, e->v);
    }
    }
}
int vundo_units(unsigned d, uint32_t *seq, uint32_t *rb)
{
    const int off = __atomic_load_n(&s_u[d].st, __ATOMIC_ACQUIRE) == VU_OFF && __atomic_load_n(&s_u[d].rec, __ATOMIC_ACQUIRE) == 0u;
    *seq = s_u[d].seq;
    *rb = s_u[d].rb;
    return off ? 0 : -1;
}
int vundo_recover(unsigned d)
{
    if (d >= smp_ncores()) return -1;
    vu_t *const u = &s_u[d];
    const uint32_t me = smp_core_index() + 1u;
    for (;;) {
        const uint32_t st = __atomic_load_n(&u->st, __ATOMIC_ACQUIRE);
        if (st == VU_OFF) return 0;
        if (st == VU_SPLIT) return -1;
        uint32_t w = __atomic_load_n(&u->rec, __ATOMIC_ACQUIRE);
        if (w != 0u && w != me && !smp_core_halted(w - 1u)) continue;   /* ほかのコアが戻している(数十 us)*/
        if (w == me || __atomic_compare_exchange_n(&u->rec, &w, me, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) break;
    }
    if (__atomic_load_n(&u->st, __ATOMIC_ACQUIRE) == VU_OFF) { __atomic_store_n(&u->rec, 0u, __ATOMIC_RELEASE); return 0; }
    if (u->st == VU_COMMIT) late_run(u, 0);
    else {
        u->undone++;
        u->rb = u->seq;
        while (u->n != 0u) {   /* 新しい順。戻す側も途中で止まりうる: 元の値は何度書いてもよい。差は、先に数を減らしてから */
            const vu_ent_t *const e = &u->log[u->n - 1u];
            const int plain = (e->a >> 56) == VE_OLD;
            if (plain) { ent_undo(e); __atomic_store_n(&u->n, u->n - 1u, __ATOMIC_RELEASE); }
            else { __atomic_store_n(&u->n, u->n - 1u, __ATOMIC_RELEASE); ent_undo(e); }
            u->undone_ents++;
        }
    }
    for (uint32_t i = 0; i < u->nl; i++) { uint32_t o = d + 1u; (void)__atomic_compare_exchange_n(u->lk[i], &o, 0u, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED); }
    if (u->want) { uint32_t o = d + 1u; (void)__atomic_compare_exchange_n(u->want, &o, 0u, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED); }
    u->want = NULL;
    u->nl = u->n = 0;
    __atomic_store_n(&u->st, VU_OFF, __ATOMIC_RELEASE);
    __atomic_store_n(&u->rec, 0u, __ATOMIC_RELEASE);
    return 0;
}
void vundo_reset(void)
{
    for (unsigned c = 0; c < smp_ncores(); c++) { s_u[c].n = s_u[c].nl = s_u[c].nlate = s_u[c].ilate = 0; s_u[c].rec = 0; __atomic_store_n(&s_u[c].st, VU_OFF, __ATOMIC_RELEASE); }
}

int vundo_covers(const void *p)
{
    const vu_t *const u = me_u();
    const uintptr_t a = (uintptr_t)p;
    for (uint32_t i = 0; i < u->n; i++) {
        const uintptr_t b = (uintptr_t)(u->log[i].a & 0xFFFFFFFFFFFFull);
        if (a - b < ((u->log[i].a >> 48) & 0xFFu)) return 1;
    }
    for (uint32_t i = 0; i < u->nl; i++) if (a - (uintptr_t)u->lk[i] < 4u) return 1;   /* 確定のときに放すロック */
    return 0;
}
void vundo_show(void)
{
    uint64_t un = 0, en = 0, sp = 0, wa = 0, ov = 0, ud = 0, ue = 0, mx = 0;
    for (unsigned c = 0; c < smp_ncores(); c++) {
        const vu_t *const u = &s_u[c];
        un += u->units; en += u->ents; sp += u->splits; wa += u->waits; ov += u->overs; ud += u->undone; ue += u->undone_ents;
        if (u->n_max > mx) mx = u->n_max;
    }
    osal_log(OSAL_LOG_INFO, "vundo: %s、単位 %llu(控え 平均 %llu・最大 %llu)、戻せない単位 %llu(溢れ %llu)、ロックの待ち %llu、止まったコアの分を戻した %llu 回(%llu 個)\n",
             vundo_ready() ? "取っている" : "取っていない", (unsigned long long)un, (unsigned long long)(un ? en / un : 0), (unsigned long long)mx,
             (unsigned long long)sp, (unsigned long long)ov, (unsigned long long)wa, (unsigned long long)ud, (unsigned long long)ue);
    if (s_over_a[2]) osal_log(OSAL_LOG_INFO, "vundo: 最後に溢れた単位が書いた番地(vundo_begin から): 初め %lld・中ほど %lld・終わり %lld\n", (long long)(s_over_a[0] - (uintptr_t)&vundo_begin),
                              (long long)(s_over_a[1] - (uintptr_t)&vundo_begin), (long long)(s_over_a[2] - (uintptr_t)&vundo_begin));
}
