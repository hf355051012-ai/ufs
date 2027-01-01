/*=================================================================
 * 段階 29.6a の自己検査(`undotest <seed> <単位の数> [neg]`)。取り消しの記録(vfs_undo.h)。
 *
 * 乱数で選んだ操作 1〜5 個を 1 つの単位(vfs_part.h の区間)として行い、
 *   1. 止めずに終わりまで行って、プロトコルの領域の全部を控える(S1)。初めの状態(S0)へ写し戻す
 *   2. 同じ単位を、**書き込み・ロック・確定の 1 段ずつの全部の点で**止め、ほかのコアとして元へ戻し、領域の全部を S0・S1 と比べる
 * 記録の漏れ(控えずに書いた場所)があれば、S0 と違うままになる。許すずれは、原子的な操作 1 つの前後で止まったときの、数え 1 つが
 * 1 だけ多い / 使っていない印が 1 つ立ったまま、の 1 か所だけ(vfs_undo.h)。
 * 陰性対照(neg): 控えを 16 個に 1 個落とす。食い違いが見つからなければ、試験が見ていない。
 * ===============================================================*/
#include "undo_test.h"
#include "vfs.h"
#include "vfs_lock.h"
#include "vfs_part.h"
#include "vfs_share.h"
#include "vfs_stable.h"
#include "nfs4_int.h"
#define VUNDO_SELF
#include "vfs_undo.h"
#include "uart.h"
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define PG 4096u
#define UT_ME 1u
extern uint8_t __start_ufs_pbss[], __stop_ufs_pbss[];
extern uint8_t __start_ufs_pdata[] __attribute__((weak)), __stop_ufs_pdata[] __attribute__((weak));

static struct { uint8_t **pg; uint8_t *s0, *s1; uint32_t n; } s_im;
static sigjmp_buf s_jb;
static uint32_t s_rng;
static uint32_t rnd(void) { s_rng ^= s_rng << 13; s_rng ^= s_rng >> 17; s_rng ^= s_rng << 5; return s_rng; }
static void jump(void) { siglongjmp(s_jb, 1); }

/* 使われているページの一覧。単位の間に初めて使われたページは、控えの初めの状態を 0 として足す */
static void pages(void)
{
    static uint8_t *seen;
    static size_t tot;
    uint8_t *const a[2] = { __start_ufs_pbss, __start_ufs_pdata }, *const b[2] = { __stop_ufs_pbss, __stop_ufs_pdata };
    static unsigned char *vec;
    if (seen == NULL) {
        for (int i = 0; i < 2; i++) if (a[i]) tot += (size_t)(b[i] - a[i]) / PG + 2u;
        seen = calloc(tot, 1); vec = malloc(tot); s_im.pg = malloc(tot * sizeof(*s_im.pg));
    }
    size_t at = 0;
    const uint32_t n0 = s_im.n;
    for (int i = 0; i < 2; i++) {
        if (a[i] == NULL) continue;
        uint8_t *const p = (uint8_t *)((uintptr_t)a[i] & ~(uintptr_t)(PG - 1u));
        const size_t n = ((size_t)(b[i] - p) + PG - 1u) / PG;
        if (mincore(p, n * PG, vec) != 0) memset(vec, 1, n);
        for (size_t k = 0; k < n; k++) if ((vec[k] & 1u) && !seen[at + k]) { seen[at + k] = 1; s_im.pg[s_im.n++] = p + k * PG; }
        at += n;
    }
    if (s_im.n == n0) return;
    s_im.s0 = realloc(s_im.s0, (size_t)s_im.n * PG);
    s_im.s1 = realloc(s_im.s1, (size_t)s_im.n * PG);
    memset(s_im.s0 + (size_t)n0 * PG, 0, (size_t)(s_im.n - n0) * PG);
}
static int in_region(const uint8_t *p) { return (p >= __start_ufs_pbss && p < __stop_ufs_pbss) || (__start_ufs_pdata && p >= __start_ufs_pdata && p < __stop_ufs_pdata); }
static void save(uint8_t *s) { for (uint32_t i = 0; i < s_im.n; i++) memcpy(s + (size_t)i * PG, s_im.pg[i], PG); }
static void load(const uint8_t *s)
{
    for (uint32_t i = 0; i < s_im.n; i++) if (memcmp(s_im.pg[i], s + (size_t)i * PG, PG)) for (uint32_t k = 0; k < PG; k++) if (in_region(s_im.pg[i] + k)) s_im.pg[i][k] = s[(size_t)i * PG + k];
}
/* 違う 8 バイトの語の数。許すずれ(1 つ多い数え・立ったままの印)は *soft に */
static uint64_t s_dv, s_do;   /* 最後に比べたときの、初めに違った語(今・控え)*/
static uint32_t diff(const uint8_t *s, uint32_t *soft, const uint8_t **first)
{
    uint32_t n = 0;
    *soft = 0;
    for (uint32_t i = 0; i < s_im.n; i++) {
        const uint8_t *const p = s_im.pg[i], *const q = s + (size_t)i * PG;
        if (memcmp(p, q, PG) == 0) continue;
        for (uint32_t k = 0; k < PG; k += 8u) {
            uint64_t v, o;
            memcpy(&v, p + k, 8); memcpy(&o, q + k, 8);
            if (v == o || !in_region(p + k) || vpart_is_own(p + k) || vfs_stable_is_own(p + k) || vundo_is_seq(p + k)) continue;
            const uint64_t d = v - o;
            if (d == 1u || d == 1ull << 32 || d == 1ull << 16 || d == 1ull << 48 || ((o & ~v) == 0 && __builtin_popcountll(v ^ o) == 1)) (*soft)++;
            else if (n++ == 0u) { *first = p + k; s_dv = v; s_do = o; }
        }
    }
    return n;
}

/* ---- 操作 ---- */
#define UF 6u
static vfs_lkey_t fkey(uint32_t f) { const vfs_lkey_t k = { 91u, ((uint64_t)(f * 7u) << VPART_INO_SHIFT) | (300u + f) }; return k; }
static uint32_t s_cl;            /* NFSv4 の client の番号 */
static n4_state_t *s_st4[16];
static n4_session_t *s_ses;
static int pred_own(uint64_t o, void *arg) { return o == *(const uint64_t *)arg; }
static void one(uint32_t r)
{
    const vfs_lkey_t k = fkey(r % UF);
    const uint32_t a = r >> 8, o = (a >> 3) % 5u, s = (a >> 7) % 40u, e = s + (a >> 13) % 12u;
    const uint64_t lo = VFS_LOWN_NLM | (uint64_t)(o + 1u) << 32 | 5u;
    switch (r % 11u) {
    case 0: case 1: (void)vfs_lock_set(&k, lo, a & 1u ? VFS_LK_READ : VFS_LK_WRITE, s, e, NULL); break;
    case 2: (void)vfs_lock_unlock(&k, lo, s, e); break;
    case 3: { uint64_t w = lo; (void)vfs_lock_release_if(pred_own, &w); break; }
    case 4: case 5: {
        vfs_op_t op;
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_SHARE; op.fh.fsid = k.fsid; op.fh.ino = k.ino; op.lk_owner = (9ull << 56) | VFS_LOWN_PEER | (o + 1u);
        op.lk_type = (a & 3u) | (((a >> 5) & 1u) << 8);
        vfs_share_exec(&op);
        break;
    }
    case 6: case 7: {   /* 持ち主を引いて state を作る(OPEN と同じ順)*/
        n4_state_t **const t = &s_st4[(a >> 2) % 16u];
        if (*t) break;
        uint8_t nm[8] = { (uint8_t)o, 1, 2, 3, 4, 5, 6, 7 };
        const uint32_t oi = n4s_owner_get(s_cl, N4S_OPEN, nm, 8, 1);
        const uint32_t p = vpart_flock(&k);
        *t = n4s_state_new(N4S_OPEN, s_cl, oi, &k, N4_STATES);
        vpart_funlock(p);
        n4s_owner_put(s_cl, oi);
        break;
    }
    case 8: {
        n4_state_t **const t = &s_st4[(a >> 2) % 16u];
        if (*t == NULL) break;
        const vfs_lkey_t tk = (*t)->key;
        const uint32_t p = vpart_flock(&tk);
        n4s_state_free(*t);
        vpart_funlock(p);
        *t = NULL;
        break;
    }
    case 9: { uint8_t *const b = n4s_rc_get(&s_ses->slot[a % 4u]); if (b) { vundo_note(b, 100); memset(b, (int)o + 1, 100); } break; }
    default: n4s_rc_put(&s_ses->slot[a % 4u]); break;
    }
}
static void unit(const uint32_t *r, uint32_t n)
{
    if (vsec_enter_wait() != 0) return;
    for (uint32_t i = 0; i < n; i++) one(r[i]);
    vsec_leave();
}

int undo_test(uint32_t seed, uint32_t units, int neg)
{
    if (smp_ncores() < 2u) { uart_printf("[undotest] コアが 2 つ要る\n"); return -1; }
    if (!vundo_ready()) { uart_printf("[undotest] 記録を取らない作り方なので流さない\n"); return 0; }
    s_rng = seed * 2654435761u + 1u;
    vsec_set_watched(1);
    n4_client_t *const c = n4s_client_new();
    if (c == NULL) return -1;
    s_cl = n4s_client_index(c);
    s_ses = n4s_session_new(s_cl);
    if (s_ses == NULL) return -1;
    memset(s_st4, 0, sizeof(s_st4));
    smp_test_core_index(UT_ME);
    uint32_t w[5];
    for (uint32_t i = 0; i < 400u; i++) { w[0] = rnd(); unit(w, 1); }   /* 使うページと、状態の初め */
    pages();
    g_vundo_neg = neg;
    uint32_t bad = 0, pts = 0, back = 0, fwd = 0, softs = 0;
    static n4_state_t *st0[16], *st1[16];
    for (uint32_t u = 0; u < units && bad == 0u; u++) {
        const uint32_t n = 1u + rnd() % 5u;
        for (uint32_t i = 0; i < n; i++) w[i] = rnd();
        memcpy(st0, s_st4, sizeof(st0));
        save(s_im.s0);
        unit(w, n);
        pages();
        memcpy(st1, s_st4, sizeof(st1));
        save(s_im.s1);
        for (volatile uint32_t k = 1;; k++) {
            load(s_im.s0);
            memcpy(s_st4, st0, sizeof(st0));
            int stopped = 0;
            vundo_stop_at(UT_ME, k, jump);
            if (sigsetjmp(s_jb, 0) == 0) { unit(w, n); vundo_stop_at(UT_ME, 0, NULL); } else stopped = 1;
            if (!stopped) break;   /* 単位の終わりまで来た */
            smp_test_core_index(0);
            vsec_core_lost(UT_ME);
            uint32_t q0, q1;
            const uint8_t *f0 = NULL, *f1 = NULL;
            const uint32_t d0 = diff(s_im.s0, &q0, &f0), d1 = diff(s_im.s1, &q1, &f1);
            const int r0 = d0 == 0u && q0 <= 1u, r1 = d1 == 0u && q1 <= 1u;
            pts++;
            if (r0) { back++; softs += q0; } else if (r1) { fwd++; softs += q1; }
            if ((!r0 && !r1) || vsec_broken() || vpart_held() != 0u) {
                if (!neg) uart_printf("[undotest] 単位 %u(操作 %u 個)の点 %u: 元とも後とも違う(元と %u 語 + ずれ %u、後と %u 語 + ずれ %u)、残ったロック %u、番地 bss+0x%llx・+0x%llx(後と違う語 今 %llx 後 %llx)\n",
                                      u, n, k, d0, q0, d1, q1, vpart_held(), (unsigned long long)(f0 ? f0 - __start_ufs_pbss : 0), (unsigned long long)(f1 ? f1 - __start_ufs_pbss : 0),
                                      (unsigned long long)s_dv, (unsigned long long)s_do);
                bad++;
                smp_test_core_index(UT_ME);
                break;
            }
            smp_test_core_index(UT_ME);
        }
        load(s_im.s1);   /* 次の単位は、行い終えた状態から */
        memcpy(s_st4, st1, sizeof(st1));
    }
    g_vundo_neg = 0;
    vundo_stop_at(UT_ME, 0, NULL);
    if (neg) load(s_im.s1);
    smp_test_core_index(0);
    vfs_lock_clear();
    vfs_share_clear();
    n4s_client_free(c);
    vsec_set_watched(0);
    const int ok = neg ? bad != 0u : bad == 0u;
    uart_printf("[undotest] %s(seed %u、止めた点 %u: 元へ戻した %u・確定を続けた %u、数えのずれ %u、比べたページ %u)%s\n", ok ? "合格" : "不合格", seed, pts, back, fwd,
                softs, s_im.n, neg ? "陰性対照" : "");
    return ok ? 0 : -1;
}

/*=================================================================
 * 控えの漏れの検査(`undo check <N>`。実機で客の要求を流しながら)。N 個に 1 個の単位で、初めに領域の全部を写し、確定の直前に
 * 比べて、変わったのに控えていない番地を集める。ほかのコアが同時に変えた統計なども出るので、番地を変数の名前に直して人が見る
 * (nm で __start_ufs_pbss からの差を引く)。1 回に数十 ms 掛かるので、試験のときだけ。
 * ===============================================================*/
#define CK_N 256u
static struct { uint32_t every, cnt, units, nhit, skip; volatile uint32_t lock; struct { uint64_t off; uint32_t n; uint64_t o, v; } h[CK_N]; } s_ck;
static struct { uint8_t *s; uint32_t n, cap, on, ex; uint64_t oth; } s_cc[SMP_MAX_CORES];   /* 写しはコアごと(1 つだと、空回りのコアが握り続ける)*/
static void ck_lock(void) { while (__atomic_exchange_n(&s_ck.lock, 1u, __ATOMIC_ACQUIRE) != 0u) { } }
static void ck_unlock(void) { __atomic_store_n(&s_ck.lock, 0u, __ATOMIC_RELEASE); }
static void probe(int when)
{
    __typeof__(&s_cc[0]) const c = &s_cc[smp_core_index()];
    if (when == 0) {
        c->on = 0;   /* 前の単位は、控えが空か、戻せない単位だった: 比べない */
        if (s_ck.every == 0u || __atomic_add_fetch(&s_ck.cnt, 1u, __ATOMIC_RELAXED) % s_ck.every != 0u) return;
        ck_lock();
        if (c->n == 0u || s_ck.cnt % 64u == 0u) pages();
        const uint32_t n = s_im.n;
        ck_unlock();
        if (n > c->cap) { free(c->s); c->cap = n + 256u; c->s = malloc((size_t)c->cap * PG); }
        c->oth = vundo_others();
        c->ex = vpart_nexcl();
        for (uint32_t i = 0; i < n; i++) memcpy(c->s + (size_t)i * PG, s_im.pg[i], PG);
        c->n = n;
        c->on = 1;
        return;
    }
    if (!c->on) return;
    c->on = 0;
    if (c->oth == ~0ull || c->ex == ~0u) { s_ck.skip++; return; }
    ck_lock();
    const uint32_t nh0 = s_ck.nhit;
    for (uint32_t i = 0; i < c->n; i++) {
        const uint8_t *const p = s_im.pg[i], *const q = c->s + (size_t)i * PG;
        if (memcmp(p, q, PG) == 0) continue;
        for (uint32_t k = 0; k < PG; k++) {
            if (p[k] == q[k] || !in_region(p + k) || vpart_is_own(p + k) || vfs_stable_is_own(p + k) || vundo_is_seq(p + k) || vundo_covers(p + k)) continue;
            const uint64_t off = (uint64_t)(p + (k & ~7u) - __start_ufs_pbss);
            uint32_t j = 0;
            while (j < s_ck.nhit && s_ck.h[j].off != off) j++;
            if (j == CK_N) break;
            if (j == s_ck.nhit) { s_ck.nhit++; s_ck.h[j].off = off; s_ck.h[j].n = 0; memcpy(&s_ck.h[j].o, q + (k & ~7u), 8); memcpy(&s_ck.h[j].v, p + (k & ~7u), 8); }
            s_ck.h[j].n++;
            k |= 7u;
        }
    }
    /* 比べている間にほかのコアが状態を変えていれば、その分が混ざる: この単位は数えない */
    if (vundo_others() != c->oth || vpart_nexcl() != c->ex) { s_ck.skip++; s_ck.nhit = nh0; } else s_ck.units++;
    ck_unlock();
}
void undo_check(uint32_t every)
{
    if (every) { s_ck.nhit = s_ck.units = s_ck.skip = 0; s_ck.every = every; g_vundo_probe = probe; return; }
    s_ck.every = 0;
    uart_printf("[undo check] 調べた単位 %u(ほかのコアの変更と重なって外した %u)、控えていない変更のあった番地 %u\n", s_ck.units, s_ck.skip, s_ck.nhit);
    for (uint32_t j = 0; j < s_ck.nhit; j++) uart_printf("  UNCOV 0x%llx %u %llx %llx\n", (unsigned long long)s_ck.h[j].off, s_ck.h[j].n, (unsigned long long)s_ck.h[j].o, (unsigned long long)s_ck.h[j].v);
}
