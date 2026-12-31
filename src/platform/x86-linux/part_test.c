/*=================================================================
 * 段階 29.4・29.5c の自己検査(`parttest <seed> <回数> <スレッド> [neg]`)。
 *
 * 状態の表(vfs_part.h)を、それぞれ別のコアのふりをしたスレッドから、同時に乱数で触る。スレッドごとの模型と、毎回と最後に突き合わせる。
 * スレッドはそれぞれ自分のファイルを使い、2 通りで行う:
 *   分ける  : スレッドごとに区画を受け持つ
 *   混ぜる  : 同じ区画を全部のスレッドが触る(区画のロックが守る)。スレッド 0 は独占に入って組を渡し続け、ほかは区間の中で触る
 *   lock  : 範囲ロック。持ち主は全部のスレッドで同じもの(持ち主の数え・空きの表・合計が、同時に変わっても合うこと)
 *   share : 共有モード(相方の客の予約)
 *   一杯  : 1 つの組に集めても、分けた数に関係なく同じ数まで置けること
 * 陰性対照(neg): 混ぜる形で、区画のロックを取らない。子のプロセスで行い、不合格・異常終了・時間切れの
 * どれかになれば、試験が壊れを見つけられる。
 * ===============================================================*/
#include "part_test.h"
#include "vfs.h"
#include "vfs_lock.h"
#include "vfs_part.h"
#include "vfs_share.h"
#define VUNDO_SELF
#include "vfs_undo.h"
#include "job.h"
#include "smp.h"
#include "timer.h"
#include "uart.h"
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define PT_THR    16u
#define PT_FILES  8u
#define PT_OWN    6u
#define PT_BYTES  32u
typedef struct {
    uint32_t t, nt, rng, ops;
    volatile int *go;
    int      bad;
    char     why[96];
    vfs_lkey_t f[PT_FILES];
    uint8_t  m[PT_FILES][PT_OWN][PT_BYTES];        /* 範囲ロックの模型 */
    uint8_t  sa[PT_FILES][PT_OWN], sd[PT_FILES][PT_OWN];   /* 共有の模型 */
    double   sec;
} thr_t;
static thr_t s_t[PT_THR];
static int s_mix;

static uint32_t rn(thr_t *t) { t->rng ^= t->rng << 13; t->rng ^= t->rng >> 17; t->rng ^= t->rng << 5; return t->rng; }
static uint64_t lown(uint32_t o) { return VFS_LOWN_NLM | ((uint64_t)(o + 1u) << 32) | 7u; }
#define PT_TAG (9ull << 56)
static uint64_t sown(uint32_t o) { return PT_TAG | VFS_LOWN_PEER | (o + 1u); }
#define NG(...) do { if (!t->bad) { t->bad = 1; snprintf(t->why, sizeof(t->why), __VA_ARGS__); } } while (0)

static int pred_own(uint64_t o, void *arg) { return o == *(const uint64_t *)arg; }
static int pred_all(uint64_t o, void *arg) { (void)o; (void)arg; return 1; }

static int lk_conf(const thr_t *t, uint32_t f, uint32_t o, uint32_t ty, uint32_t s, uint32_t e)
{
    for (uint32_t x = 0; x < PT_OWN; x++)
        for (uint32_t b = s; x != o && b <= e; b++) if (t->m[f][x][b] && (ty == VFS_LK_WRITE || t->m[f][x][b] == VFS_LK_WRITE)) return 1;
    return 0;
}

static void one_lock(thr_t *t)
{
    const uint32_t f = rn(t) % PT_FILES, o = rn(t) % PT_OWN, k = rn(t) % 64u;
    uint32_t s = rn(t) % PT_BYTES, e = s + rn(t) % 8u;
    if (e >= PT_BYTES) e = PT_BYTES - 1u;
    const uint32_t ty = rn(t) % 2u ? VFS_LK_READ : VFS_LK_WRITE;
    if (k == 0 && !s_mix) {   /* 持ち主 1 人のロックを、自分の区画の分だけ外す */
        uint64_t ow = lown(o);
        for (uint32_t p = 0; p < vpart_n(); p++) if (p % t->nt == t->t) (void)vfs_lock_release_part(p, pred_own, &ow);
        for (uint32_t x = 0; x < PT_FILES; x++) memset(t->m[x][o], 0, PT_BYTES);
        for (uint32_t x = 0; x < PT_FILES; x++) if (vfs_lock_owner_has(&t->f[x], ow)) NG("release の後に持ち主 %u が残った", o);
    } else if (k < 36u) {
        const int c = lk_conf(t, f, o, ty, s, e), r = vfs_lock_set(&t->f[f], lown(o), ty, s, e, NULL);
        if (r != c) NG("置く: 表 %d 模型 %d", r, c);
        if (r == 0) memset(&t->m[f][o][s], (int)ty, e - s + 1u);
    } else if (k < 56u) {
        if (vfs_lock_unlock(&t->f[f], lown(o), s, e) != 0) NG("外すが失敗");
        memset(&t->m[f][o][s], 0, e - s + 1u);
    } else {
        const int c = lk_conf(t, f, o, ty, s, e), r = vfs_lock_test(&t->f[f], lown(o), ty, s, e, NULL);
        if (r != c) NG("調べる: 表 %d 模型 %d", r, c);
    }
    for (uint32_t b = 0; b < PT_BYTES; b += 5u) {
        const uint32_t m = t->m[f][o][b];
        const int w = vfs_lock_held(&t->f[f], lown(o), b, b, VFS_LK_WRITE), r = vfs_lock_held(&t->f[f], lown(o), b, b, VFS_LK_READ);
        if (w != (m == VFS_LK_WRITE) || r != (m == VFS_LK_READ)) NG("バイト %u: 表 書き %d 読み %d、模型 %u", b, w, r, m);
    }
    if (vfs_lock_owner_has(&t->f[f], lown(o)) && !vfs_lock_owner_any(lown(o))) NG("持っているのに owner_any が 0");
}

static void one_share(thr_t *t)
{
    const uint32_t f = rn(t) % PT_FILES, o = rn(t) % PT_OWN;
    const uint32_t a = rn(t) % 4u, d = a ? rn(t) % 4u : 0u;
    vfs_op_t op;
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_SHARE;
    op.fh.fsid = t->f[f].fsid;
    op.fh.ino = t->f[f].ino;
    op.lk_owner = sown(o);
    op.lk_type = a | (d << 8);
    int c = 0;
    if (a && ((a & ~t->sa[f][o]) || (d & ~t->sd[f][o])))
        for (uint32_t x = 0; x < PT_OWN; x++) if (x != o && ((t->sd[f][x] & a) || (t->sa[f][x] & d))) c = 1;
    vfs_share_exec(&op);
    if ((op.status == VFS_EAGAIN) != c || (op.status != VFS_OK && op.status != VFS_EAGAIN)) NG("共有: 表 %d 模型 %d", op.status, c);
    if (op.status == VFS_OK) { t->sa[f][o] = (uint8_t)a; t->sd[f][o] = (uint8_t)d; }
    uint32_t n = 0, ac[PT_OWN + 2u];
    uint64_t ow[PT_OWN + 2u];
    for (uint32_t x = 0; x < PT_OWN; x++) n += t->sa[f][x] != 0;
    const uint32_t g = vfs_share_peer_list(&t->f[f], PT_TAG, ow, ac, PT_OWN + 2u);
    if (g != n) NG("共有の数: 表 %u 模型 %u", g, n);
    for (uint32_t i = 0; i < g; i++) {
        const uint32_t x = (uint32_t)(ow[i] & 0xFFu) - 1u;
        if (x >= PT_OWN || t->sa[f][x] != ac[i]) NG("共有の中身: 持ち主 %u", x);
    }
}

static void (*s_one)(thr_t *t);
/* 止める(段階 29.6a): 区間の中の乱数の点で処理を捨て、引き継ぐコアの代わりに元へ戻す。戻したら、模型も操作の前へ戻す */
static int s_stopping;
static uint32_t s_nstop, s_nback;
static __thread sigjmp_buf t_jb;
static void stop_jump(void) { if (vundo_on()) siglongjmp(t_jb, 1); }   /* 戻せない単位では止めない(全体の立て直しになる)*/
static void one_stop(thr_t *t)
{
    static thr_t sv[PT_THR];
    thr_t *const s = &sv[t->t];
    memcpy(s, t, sizeof(*s));
    const uint64_t u0 = vundo_undone(t->t);
    vundo_stop_at(t->t, 1u + rn(t) % 60u, stop_jump);
    if (sigsetjmp(t_jb, 0) == 0) {
        if (vsec_enter_wait() != 0) { NG("区間に入れない"); return; }
        s_one(t);
        vsec_leave();
        vundo_stop_at(t->t, 0, NULL);
        return;
    }
    vsec_core_lost(t->t);
    __atomic_fetch_add(&s_nstop, 1u, __ATOMIC_RELAXED);
    if (vundo_undone(t->t) == u0) return;   /* 確定の途中だった: 行ったことになる */
    __atomic_fetch_add(&s_nback, 1u, __ATOMIC_RELAXED);
    if (t->bad) return;
    memcpy(t->m, s->m, sizeof(t->m));
    memcpy(t->sa, s->sa, sizeof(t->sa));
    memcpy(t->sd, s->sd, sizeof(t->sd));
}
static void *worker(void *arg)
{
    thr_t *t = (thr_t *)arg;
    smp_test_core_index(t->t);
    while (!*t->go) { }
    const uint64_t t0 = timer_now();
    for (uint32_t i = 0; i < t->ops && !t->bad; i++) {
        if (!s_mix) { s_one(t); continue; }
        if (t->t == 0u) {   /* プロトコルのコアの役 */
            if (rn(t) % 512u == 0u) (void)vpart_move(VPART_FILE, rn(t) % VPART_GROUPS, rn(t) % vpart_n());
            s_one(t);
            continue;
        }
        if (s_stopping) { one_stop(t); continue; }
        if (vsec_enter_wait() != 0) { NG("区間に入れない"); break; }
        s_one(t);
        vsec_leave();
    }
    t->sec = (double)get_us_from(t0) / 1e6;
    return NULL;
}

/* スレッド t の受け持つ区画のファイルを選ぶ(レーンを変えて探す)*/
static void pick_files(thr_t *t)
{
    uint32_t n = 0;
    for (uint64_t lane = t->t; n < PT_FILES; lane++) {
        const vfs_lkey_t k = { 77u, (lane << VPART_INO_SHIFT) | (100u + n + 1000u * t->t) };
        if (s_mix || vpart_file(&k) % t->nt == t->t || vpart_n() == 1u) t->f[n++] = k;
    }
}

static int run(const char *name, void (*one)(thr_t *t), uint32_t seed, uint32_t ops, uint32_t nt)
{
    static volatile int go;
    pthread_t th[PT_THR];
    memset(s_t, 0, sizeof(s_t));
    s_one = one;
    go = 0;
    for (uint32_t i = 0; i < nt; i++) {
        s_t[i].t = i; s_t[i].nt = nt; s_t[i].rng = seed * 2654435761u + i * 40503u + 1u; s_t[i].ops = ops; s_t[i].go = &go;
        pick_files(&s_t[i]);
        if (pthread_create(&th[i], NULL, worker, &s_t[i]) != 0) { uart_printf("[parttest] スレッドを作れない\n"); exit(1); }
    }
    go = 1;
    int bad = 0;
    double sec = 0;
    for (uint32_t i = 0; i < nt; i++) {
        pthread_join(th[i], NULL);
        if (s_t[i].bad) { bad = 1; uart_printf("[parttest] %s: スレッド %u: %s\n", name, i, s_t[i].why); }
        if (s_t[i].sec > sec) sec = s_t[i].sec;
    }
    if (!bad) uart_printf("[parttest] %s: %u スレッド x %u 回、%u 千回/秒\n", name, nt, ops, sec > 0 ? (uint32_t)((double)nt * ops / sec / 1e3) : 0u);
    return bad;
}

static uint32_t model_locks(uint32_t nt)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < nt; i++)
        for (uint32_t f = 0; f < PT_FILES; f++)
            for (uint32_t o = 0; o < PT_OWN; o++)
                for (uint32_t b = 0; b < PT_BYTES; b++) n += s_t[i].m[f][o][b] && (b == 0 || s_t[i].m[f][o][b] != s_t[i].m[f][o][b - 1u]);
    return n;
}

static int part_body(uint32_t seed, uint32_t ops, uint32_t nt)
{
    int bad = 0;
    vfs_lock_clear();
    vfs_share_clear();
    bad |= run("lock", one_lock, seed, ops, nt);
    const uint32_t want = model_locks(nt), got = vfs_lock_count();
    if (want != got) { bad = 1; uart_printf("[parttest] lock: 最後の数 表 %u 模型 %u\n", got, want); }
    if (vfs_lock_release_if(pred_all, NULL) != got || vfs_lock_count() != 0) { bad = 1; uart_printf("[parttest] lock: 全部外した後に %u 残った\n", vfs_lock_count()); }
    for (uint32_t o = 0; o < PT_OWN; o++) if (vfs_lock_owner_any(lown(o)) || vfs_lock_group_any(lown(o))) { bad = 1; uart_printf("[parttest] lock: 持ち主 %u の鎖が空でない\n", o); }
    bad |= run("share", one_share, seed + 1u, ops, nt);
    uint32_t sw = 0;
    for (uint32_t i = 0; i < nt; i++) for (uint32_t f = 0; f < PT_FILES; f++) for (uint32_t o = 0; o < PT_OWN; o++) sw += s_t[i].sa[f][o] != 0;
    if (sw != vfs_share_count()) { bad = 1; uart_printf("[parttest] share: 最後の数 表 %u 模型 %u\n", vfs_share_count(), sw); }
    vfs_share_clear();
    /* 一杯: 1 つのファイルに離れたロックを置けるだけ置く(分けた数で変わらないこと)*/
    const vfs_lkey_t k = { 5u, (3ull << VPART_INO_SHIFT) | 9u };
    uint32_t n = 0;
    for (; n < VFS_LOCKS + 2u; n++) {
        const vfs_lkey_t kk = { k.fsid, k.ino + n / 8u };   /* 鎖が長くならないように 8 個ずつ */
        if (vfs_lock_set(&kk, lown(n % 8u), VFS_LK_READ, 2u * (n % 8u), 2u * (n % 8u), NULL) != 0) break;
    }
    if (n != VFS_LOCKS - 1u) { bad = 1; uart_printf("[parttest] 一杯: %u 個まで置けた(%u のはず)\n", n, VFS_LOCKS - 1u); }
    vfs_lock_clear();
    return bad;
}

int part_test(uint32_t seed, uint32_t ops, uint32_t threads, int neg)
{
    const uint32_t n0 = vpart_n();
    if (threads == 0 || threads > PT_THR) threads = 4u;
    if (threads > smp_ncores()) threads = smp_ncores();
    int bad;
    if (neg == 2) {
        if (!vundo_ready()) { uart_printf("[parttest] 取り消しの記録がない作り方なので流さない\n"); return 0; }
        vsec_set_watched(1);
        s_stopping = s_mix = 1;
        s_nstop = s_nback = 0;
        bad = 0;
        const uint32_t parts[2] = { 2u, VPART_MAX };
        for (uint32_t i = 0; i < 2u; i++) {
            (void)vpart_set(parts[i]);
            vfs_lock_clear();
            vfs_share_clear();
            bad |= run("lock(止める)", one_lock, seed + i, ops, threads);
            bad |= run("share(止める)", one_share, seed + i + 9u, ops, threads);
            bad |= vsec_broken() || vpart_held() != 0u;
        }
        vfs_lock_clear();
        vfs_share_clear();
        s_stopping = 0;
        vsec_set_watched(0);
        (void)vpart_set(n0);
        uart_printf("[parttest] %s(途中で止めた %u 回、元へ戻した %u 回、seed %u)\n", bad ? "不合格(止める)" : "合格(止める)", s_nstop, s_nback, seed);
        return bad ? -1 : 0;
    }
    if (!neg) {
        bad = 0;
        const uint32_t parts[3] = { 1u, threads, VPART_MAX };
        for (uint32_t i = 0; i < 3u; i++) {
            (void)vpart_set(parts[i]);
            s_mix = 0;
            bad |= part_body(seed + i, ops, parts[i] == 1u ? 1u : threads);
            s_mix = 1;
            bad |= part_body(seed + i + 100u, ops, threads);
        }
        (void)vpart_set(n0);
        uart_printf("[parttest] %s(seed %u、区画 1 / %u / %u)\n", bad ? "不合格" : "合格", seed, threads, VPART_MAX);
        return bad ? -1 : 0;
    }
    const pid_t pid = fork();
    if (pid == 0) {
        signal(SIGSEGV, SIG_DFL);
        signal(SIGALRM, SIG_DFL);
        signal(SIGABRT, SIG_DFL);
        alarm(20);
        (void)vpart_set(1);
        s_mix = 1;
        g_vpart_nolock = 1;
        _exit(part_body(seed, ops, threads) ? 1 : 0);
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid) { uart_printf("[parttest] 陰性対照を始められない\n"); return -1; }
    const int caught = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    uart_printf("[parttest] %s: ロックを取らない同時の操作 → %s\n", caught ? "合格(陰性対照)" : "不合格(陰性対照)",
                !caught ? "気づかなかった" : WIFSIGNALED(st) ? "異常終了・時間切れ" : "模型と食い違った");
    return caught ? 0 : -1;
}

/* ---- 動いたまま組を渡し続ける ---- */
static uint32_t s_shake, s_shrng = 88172645u;
static uint64_t s_sh_t;
static job_t   *s_sh_job;
static job_result_t shake_step(job_t *j)
{
    (void)j;
    if (s_shake == 0 || vpart_n() < 2u) return JOB_WAITING;
    if (get_us_from(s_sh_t) < 1000000u / s_shake) return JOB_WAITING;
    s_sh_t = timer_now();
    s_shrng ^= s_shrng << 13; s_shrng ^= s_shrng >> 17; s_shrng ^= s_shrng << 5;
    (void)vpart_move((s_shrng >> 8) & 1u, (s_shrng >> 9) % VPART_GROUPS, (s_shrng >> 20) % vpart_n());
    return JOB_WAITING;
}
void part_shake(uint32_t per_sec)
{
    s_shake = per_sec;
    s_sh_t = timer_now();
    if (s_sh_job == NULL && per_sec) s_sh_job = job_spawn(shake_step, NULL, "vpart-shake");
}
