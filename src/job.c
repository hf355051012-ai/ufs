#include "job.h"
#include "uart.h"
#include "timer.h"
#include "smp.h"
#include "kcmem.h"
#include <stddef.h>

/* 枠の置き場と、コアごとの印の表(ビット i = 枠 i のジョブをこのコアが回す)。印を変えるのは s_job_lock の中だけ、読むのは持ち主の
 * コアがロックなしで。ジョブはいつも 1 つのコアに付いている(JOB_CORE_NOWHERE に移したものは、どの表にも無い)。 */
#define JOB_PER_CORE 10u     /* 1 コアに付くジョブ(tcpq・RPC の接続・SMB の接続・fs-node・完了・手伝いなど)*/
#define JOB_FIXED    64u     /* 1 つだけのジョブ(殻・見張り・2 台の間の通信など)*/
#define JOB_W        ((JOB_FIXED + JOB_PER_CORE * SMP_MAX_CORES + 63u) / 64u)
typedef struct { uint64_t w[JOB_W]; } __attribute__((aligned(64))) job_mine_t;
static job_t      *s_jobs;
static job_mine_t *s_mine;
static uint32_t    s_job_n, s_job_w;    /* 枠の数、使う語の数 */
static smp_spinlock_t s_job_lock;

void job_cmem(cmem_t *m)
{
    const uint32_t n = JOB_FIXED + JOB_PER_CORE * m->ncores;
    if (m->base) { s_job_n = n; s_job_w = (n + 63u) / 64u; }
    CMEM(m, s_jobs, n, "ジョブの枠");
    CMEM(m, s_mine, m->ncores, "コアごとのジョブの印");
}

/* 止まったコアから s_job_lock を取り上げたときの直し(段階 29.6d)。枠の中身が正で、コアごとの印は枠から作り直せる。
 *   - edge が立っている枠は、作りかけ(作った側がまだ受け取っていない)か消しかけ。どちらも空きにする
 *   - 印は、使っている枠の pinned_core のコアだけに立てる。ほかのコアはロックなしで印を読むので、違う所だけを書く */
static void job_lock_fix(void)
{
    for (uint32_t i = 0; i < s_job_n; i++) {
        job_t *const j = &s_jobs[i];
        if (!j->edge) continue;
        j->claimed = 0;
        j->idle = 0;
        __atomic_store_n(&j->pinned_core, -1, __ATOMIC_RELEASE);
        __atomic_store_n(&j->in_use, 0, __ATOMIC_RELEASE);
        j->edge = 0;
    }
    for (uint32_t w = 0; w < s_job_w; w++)
        for (unsigned c = 0; c < smp_ncores(); c++) {
            uint64_t bad = 0;
            for (uint64_t b = __atomic_load_n(&s_mine[c].w[w], __ATOMIC_ACQUIRE); b; b &= b - 1u) {
                const job_t *const j = &s_jobs[w * 64u + (uint32_t)__builtin_ctzll(b)];
                if (!j->in_use || j->pinned_core != (int)c) bad |= b & -b;
            }
            if (bad) __atomic_and_fetch(&s_mine[c].w[w], ~bad, __ATOMIC_ACQ_REL);
        }
    for (uint32_t i = 0; i < s_job_n; i++) {
        const int c = s_jobs[i].pinned_core;
        const uint64_t b = 1ull << (i & 63u);
        if (s_jobs[i].in_use && c >= 0 && !(s_mine[c].w[i / 64u] & b)) __atomic_or_fetch(&s_mine[c].w[i / 64u], b, __ATOMIC_ACQ_REL);
    }
}
void job_locks(void) { smp_lock_reg(&s_job_lock, "job", job_lock_fix); }
/* 自己検査: 枠と印の食い違いの数 */
unsigned job_check(void)
{
    unsigned bad = 0;
    for (uint32_t i = 0; i < s_job_n; i++) {
        bad += s_jobs[i].edge != 0;
        for (unsigned c = 0; c < smp_ncores(); c++)
            bad += ((s_mine[c].w[i / 64u] >> (i & 63u)) & 1u) != (unsigned)(s_jobs[i].in_use && s_jobs[i].pinned_core == (int)c);
    }
    return bad;
}

/* ctx を渡した、この step のジョブ(無ければ NULL)*/
job_t *job_find(job_step_fn step, const void *ctx)
{
    for (uint32_t i = 0; i < s_job_n; i++)
        if (__atomic_load_n(&s_jobs[i].in_use, __ATOMIC_ACQUIRE) && !s_jobs[i].edge && s_jobs[i].step == step && s_jobs[i].ctx == ctx) return &s_jobs[i];
    return NULL;
}

/* s_job_lock を持って呼ぶ: 枠 i を core の表へ(JOB_CORE_NOWHERE = どの表からも外す)*/
static void job_place(uint32_t i, unsigned core)
{
    const uint64_t b = 1ull << (i & 63u);
    const int old = s_jobs[i].pinned_core;
    if (old >= 0) __atomic_and_fetch(&s_mine[old].w[i / 64u], ~b, __ATOMIC_ACQ_REL);
    if (core >= smp_ncores()) { __atomic_store_n(&s_jobs[i].pinned_core, -1, __ATOMIC_RELEASE); return; }
    __atomic_store_n(&s_jobs[i].pinned_core, (int)core, __ATOMIC_RELEASE);
    __atomic_or_fetch(&s_mine[core].w[i / 64u], b, __ATOMIC_ACQ_REL);
}

/* park(眠っているジョブをロック無しで飛ばす)を効かせるか。**0 にすると
 * park を入れる前とまったく同じ挙動**になる恒久的な陰性対照(`jobpark off`)。
 * この環境の A/B は交互に測らないと当てにならないので、ビルドを差し替えずに
 * 同一セッション内で切り替えられるようにしてある。 */
volatile int g_job_park_enable = 1;

/* park で飛ばした step の回数と、実際に呼んだ step の回数(`jobpark` で表示)。
 * **「本当に飛んでいるか」を見る唯一の手段**なので消さないこと。
 *
 * **コアごとに 64 バイト空けて置く。** 共有の 1 変数にすると、この計装自身が
 * コア間でキャッシュラインを往復させて、測ろうとしている効果を潰す
 * (`tcp_copy_stats` と同じ理由)。 */
typedef struct {
    /* **volatile が要る。** 素の uint64_t にすると、コンパイラが巡回ループの
     * 中の連続した `++` をレジスタにまとめて最後に 1 回だけ書き戻す。
     * すると `jobpark clear` で 0 にした直後に、他コアが**古い値を書き戻して
     * 復活させる**(実機で「clear した直後に 4.8 億」と表示されて気付いた)。 */
    volatile uint64_t park_skips;
    volatile uint64_t steps;
    volatile uint64_t busy_ns;      /* `cpustat`: 仕事をした step(JOB_BUSY_NS 以上かかった)の時間の和 */
    volatile uint64_t busy_steps;
    volatile uint64_t poll_ns;      /* `cpustat`: ジョブの外の受信の処理(段階 29.5e)*/
    uint8_t           pad[24];
} job_stat_t;
static job_stat_t s_job_stat[SMP_MAX_CORES] __attribute__((aligned(64)));

/* 段階 12: コアの稼働率(`cpustat`)。ジョブは眠らずに回るので OS から見ると常に 100 %。step の時間を計り、JOB_BUSY_NS 以上
 * かかった step を「仕事をした」として足す(何もしない巡回の step は数十 ns)。計るのは `cpustat start` の後だけ
 * (計ると step ごとに時計を 2 回読む)。 */
#define JOB_BUSY_NS 300u
volatile int g_job_cpustat;
static uint64_t s_cpustat_t0, s_cpustat_t1;
static inline job_result_t job_step_timed(job_t *j, unsigned core)
{
    if (!g_job_cpustat) return j->step(j);
    const uint64_t t0 = timer_now();
    const job_result_t r = j->step(j);
    const uint64_t d = timer_now() - t0;
    if (d >= JOB_BUSY_NS) { s_job_stat[core].busy_ns += d; s_job_stat[core].busy_steps++; }
    return r;
}

job_t *job_spawn(job_step_fn step, void *ctx, const char *name)
{
    smp_spin_lock(&s_job_lock);
    for (uint32_t i = 0; i < s_job_n; i++) {
        job_t *j = &s_jobs[i];
        if (j->in_use) continue;
        __atomic_store_n(&j->edge, 1, __ATOMIC_RELEASE);   /* 作りかけ: 途中で止まったら空きに戻す(job_lock_fix)*/
        /* 欄を全部書いてから in_use を立て、最後にコアの表へ載せる(巡回はロックを取らずに読む)*/
        j->step   = step;
        j->state  = 0;
        j->ctx    = ctx;
        j->name   = name;
        j->cancel_requested = 0;
        j->claimed = 0;
        j->pinned_core = -1;
        j->idle   = 0;
        j->wake_a = NULL;
        j->wake_b = NULL;
        __atomic_store_n(&j->in_use, 1, __ATOMIC_RELEASE);
        job_place(i, smp_core_index());
        __atomic_store_n(&j->edge, 0, __ATOMIC_RELEASE);
        smp_spin_unlock(&s_job_lock);
        return j;
    }
    smp_spin_unlock(&s_job_lock);
    return NULL;
}

/*=================================================================
 * ジョブを特定のコアに固定する。以後そのコアの job_scheduler_tick() だけが
 * このジョブを実行する。
 *
 * 引数:
 *   job  - 対象ジョブ
 *   core - 固定先のコア番号
 * コール元:
 *   nvmet_job_start(), nvmer_pin_target_to_core1()
 * ===============================================================*/
void job_pin_to_core(job_t *job, unsigned core)
{
    if (!job) return;
    smp_spin_lock(&s_job_lock);
    if (job->in_use) job_place((uint32_t)(job - s_jobs), core);
    smp_spin_unlock(&s_job_lock);
}

/*=================================================================
 * 自分を眠らせる。以後スケジューラは、起床条件(wake_a != wake_b)が立つか
 * JOB_IDLE_TICK_DIVISOR 回に 1 回になるまで step を呼ばない。
 *
 * **ジョブ自身の step() から呼ぶこと。** そのジョブは claim 済み
 * (= 他コアは触らない)かつ 1 コアに pin されているので、ロック無しの
 * 素の書き込みでよい。**idle は最後に立てる** -- 先に立てると、
 * まだ古い wake ポインタを指したままの瞬間をスケジューラが読みうる。
 *
 * 引数:
 *   job            - 対象ジョブ(step の self)
 *   wake_a, wake_b - 即時起床条件。両方非 NULL で値が違えば起こす(不要なら NULL)
 * コール元:
 *   nvmet_io_job_step_impl()
 * ===============================================================*/
void job_park(job_t *job, const volatile uint32_t *wake_a, const volatile uint32_t *wake_b)
{
    if (!job) return;
    job->wake_a = wake_a;
    job->wake_b = wake_b;
    __asm__ volatile("" ::: "memory");
    job->idle = 1;
}

/*=================================================================
 * 自分を起こす(毎 tick step される状態へ戻す)。眠っていないときは何も
 * 書かない -- 毎 tick 呼ばれる想定なので、無駄にキャッシュラインを
 * 汚さないようにしてある。
 *
 * 引数:
 *   job - 対象ジョブ(step の self)
 * コール元:
 *   nvmet_io_job_step_impl()
 * ===============================================================*/
void job_unpark(job_t *job)
{
    if (!job || !job->idle) return;
    job->idle   = 0;
    job->wake_a = NULL;
    job->wake_b = NULL;
}

/* ufs: コアごとの巡回の状態は 1 コア 1 キャッシュ行に置く。全部のコアが毎周書くので、詰めて並べると巡回のたびに
 * 行がコアの間を往復する(段階 10)。 */
typedef struct {
    volatile int ticking;
    uint32_t     tick_count;
} __attribute__((aligned(64))) job_core_t;
static job_core_t s_core[SMP_MAX_CORES];
#define s_ticking(c)    (s_core[(c)].ticking)
#define s_tick_count(c) (s_core[(c)].tick_count)

/*=================================================================
 * 眠っているジョブを今回の tick で走らせるかを、ロックを取らずに判定する。
 *
 * 引数:
 *   j    - 対象ジョブ
 *   tick - このコアの tick 通番
 * 戻り値:
 *   1=走らせる、0=飛ばす
 * コール元:
 *   job_scheduler_tick()
 * ===============================================================*/
static int job_idle_should_run(const job_t *j, uint32_t tick)
{
    if (j->cancel_requested) return 1;
    const volatile uint32_t *a = j->wake_a;
    const volatile uint32_t *b = j->wake_b;
    if (a && b && *a != *b) return 1;
    return (tick & (JOB_IDLE_TICK_DIVISOR - 1u)) == 0u;
}

/*=================================================================
 * ジョブの step() の中から job_scheduler_tick() を入れ子で呼べるようにする / 戻す。
 * 通常は入れ子の呼び出しは何もしない。長く走るジョブ(2 ポートのイニシエータの PF1 側の操作を
 * コア 1 で行うシェルのジョブ)の中で、同じコアの別のジョブ(RDMA の接続管理など)を回すために使う。
 * 呼んだジョブ自身は claim 済みなので入れ子の巡回では走らない。必ず組で呼ぶこと。
 * ===============================================================*/
unsigned job_repin_halted(unsigned from, unsigned to, const char *const *names, unsigned n)
{
    unsigned moved = 0;
    smp_spin_lock(&s_job_lock);
    for (uint32_t i = 0; i < s_job_n; i++) {
        job_t *j = &s_jobs[i];
        if (!j->in_use || j->pinned_core != (int)from || j->name == NULL) continue;
        int hit = 0;
        for (unsigned k = 0; k < n && !hit; k++) {
            const char *a = j->name, *b = names[k];
            while (*a && *a == *b) { a++; b++; }
            hit = *a == 0 && *b == 0;
        }
        if (!hit) continue;
        j->idle = 0;
        __atomic_store_n(&j->claimed, 0, __ATOMIC_RELEASE);
        job_place(i, to);
        moved++;
    }
    smp_spin_unlock(&s_job_lock);
    return moved;
}

/* core に固定した名前のあるジョブを順に渡す(段階 29.6b。core0.c の表の照らし)*/
void job_pinned_each(unsigned core, void (*fn)(const char *name, void *arg), void *arg)
{
    for (uint32_t i = 0; i < s_job_n; i++) {
        const job_t *j = &s_jobs[i];
        if (j->in_use && j->pinned_core == (int)core && j->name != NULL) fn(j->name, arg);
    }
}

void job_discard_halted(job_t *job)
{
    if (!job) return;
    smp_spin_lock(&s_job_lock);
    if (job->in_use) {
        __atomic_store_n(&job->edge, 1, __ATOMIC_RELEASE);
        job_place((uint32_t)(job - s_jobs), JOB_CORE_NOWHERE);
        job->claimed = 0;   /* 止まったときに step の途中だった印。in_use を落とす前に下ろす */
        job->idle    = 0;
        __atomic_store_n(&job->in_use, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&job->edge, 0, __ATOMIC_RELEASE);
    }
    smp_spin_unlock(&s_job_lock);
}

/* 止まったコアが戻る(そのコアのスレッドで、ループの頭へ跳ぶ前)。止まったときに step の途中だったジョブは claimed が立ったまま
 * なので下ろす(このコアに pin されたジョブを取るのはこのコアだけ)。その step の続きはしない(ジョブの状態は step の頭からやり直せる
 * 形であることを前提にする: 網のコアの tcpq と完了のジョブは、止まった時点で状態を引き継がれ、空になっている)*/
void job_core_rejoin(unsigned core)
{
    if (core >= smp_ncores()) return;
    s_ticking(core) = 0;
    for (uint32_t w = 0; w < s_job_w; w++)
        for (uint64_t b = __atomic_load_n(&s_mine[core].w[w], __ATOMIC_ACQUIRE); b; b &= b - 1u) {
            job_t *j = &s_jobs[w * 64u + (uint32_t)__builtin_ctzll(b)];
            j->idle = 0;
            __atomic_store_n(&j->claimed, 0, __ATOMIC_RELEASE);
        }
}

uint32_t job_tick_count(unsigned core) { return core < smp_ncores() ? __atomic_load_n(&s_tick_count(core), __ATOMIC_RELAXED) : 0u; }

void job_tick_reenter_begin(void) { s_ticking(smp_core_index()) = 0; }
void job_tick_reenter_end(void)   { s_ticking(smp_core_index()) = 1; }

int job_core_has_jobs(unsigned core)
{
    for (uint32_t w = 0; w < s_job_w; w++) if (__atomic_load_n(&s_mine[core].w[w], __ATOMIC_ACQUIRE)) return 1;
    return 0;
}

__thread void (*t_job_tick_hook)(void);

/* 自分のコアの表にあるジョブを、枠の番号の順に 1 回ずつ進める。**ロックは取らない**(JOB_DONE で枠を返すときだけ取る。前は毎 step
 * 取っていて、ファイル側のコアの時間の 3〜4 割がロックの待ちになった。2026-12-06)。付け替え(job_pin_to_core)の直後に 2 つの
 * コアが同時に step を呼ばないことは、claimed の CAS で守る。 */
void job_scheduler_tick(void)
{
    const unsigned core = smp_core_index();
    if (s_ticking(core)) return;
    s_ticking(core) = 1;
    const uint32_t tick = ++s_tick_count(core);

    for (uint32_t w = 0; w < s_job_w; w++) {
        uint64_t todo = __atomic_load_n(&s_mine[core].w[w], __ATOMIC_ACQUIRE);
        while (todo) {
            const uint32_t bit = (uint32_t)__builtin_ctzll(todo);
            job_t *const j = &s_jobs[w * 64u + bit];
            /* step の中でジョブが増えたり移ったりする: 表を読み直し、見終えた枠より後ろだけを続ける(前と同じ見え方)*/
            const uint64_t rest = bit == 63u ? 0u : ~0ull << (bit + 1u);
            if (j->idle && g_job_park_enable && !job_idle_should_run(j, tick)) {
                s_job_stat[core].park_skips++;
                todo &= rest;
                continue;
            }
            int z = 0;
            if (__atomic_compare_exchange_n(&j->claimed, &z, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                if (!__atomic_load_n(&j->in_use, __ATOMIC_ACQUIRE) || __atomic_load_n(&j->pinned_core, __ATOMIC_ACQUIRE) != (int)core) {
                    __atomic_store_n(&j->claimed, 0, __ATOMIC_RELEASE);
                } else {
                    s_job_stat[core].steps++;
                    if (job_step_timed(j, core) == JOB_DONE) {
                        smp_spin_lock(&s_job_lock);
                        __atomic_store_n(&j->edge, 1, __ATOMIC_RELEASE);
                        job_place((uint32_t)(j - s_jobs), JOB_CORE_NOWHERE);
                        j->claimed = 0;   /* in_use を落とす前に(落とした後に書くと、使い回した枠の claim を消しうる)*/
                        j->idle   = 0;
                        __atomic_store_n(&j->in_use, 0, __ATOMIC_RELEASE);
                        __atomic_store_n(&j->edge, 0, __ATOMIC_RELEASE);
                        smp_spin_unlock(&s_job_lock);
                    } else {
                        __atomic_store_n(&j->claimed, 0, __ATOMIC_RELEASE);
                    }
                }
            }
            todo = __atomic_load_n(&s_mine[core].w[w], __ATOMIC_ACQUIRE) & rest;
        }
    }

    s_ticking(core) = 0;
    if (__builtin_expect(t_job_tick_hook != NULL, 0)) t_job_tick_hook();
}

/*=================================================================
 * 現在ジョブテーブルに登録されている(=完了していない)ジョブ数を返す。
 *
 * 戻り値:
 *   アクティブなジョブ数
 * コール元:
 *   nvme_connect_job_start(), nvmet_job_start()
 * ===============================================================*/
unsigned job_active_count(void)
{
    smp_spin_lock(&s_job_lock);
    unsigned n = 0;
    for (uint32_t i = 0; i < s_job_n; i++) {
        if (s_jobs[i].in_use) n++;
    }
    smp_spin_unlock(&s_job_lock);
    return n;
}

/*=================================================================
 * 指定の ctx を参照しているジョブへ停止を要求する。
 *
 * **ジョブの ctx をゼロクリア/再初期化する前にこれを呼び、job_count_by_ctx()
 * が 0 になるまで待つこと。** RDMA の CM ジョブは他コア(core1)で走っている
 * ので、待たずに ctx を潰すと gsi_qp が NULL になった瞬間を踏んで落ちる
 * (実機で segfault: mlx5_qp_poll_cqe_gsi+0xf)。
 *
 * 引数:
 *   ctx - job_spawn() に渡したコンテキストのアドレス
 * 戻り値:
 *   停止を要求したジョブ数
 * コール元:
 *   nvmer_quiesce_jobs()
 * ===============================================================*/
unsigned job_cancel_by_ctx(const void *ctx)
{
    smp_spin_lock(&s_job_lock);
    unsigned n = 0;
    for (uint32_t i = 0; i < s_job_n; i++) {
        if (s_jobs[i].in_use && s_jobs[i].ctx == ctx) {
            s_jobs[i].cancel_requested = 1;
            n++;
        }
    }
    smp_spin_unlock(&s_job_lock);
    return n;
}

/*=================================================================
 * 指定の ctx を参照しているアクティブなジョブ数。
 *
 * 引数:
 *   ctx - job_spawn() に渡したコンテキストのアドレス
 * 戻り値:
 *   まだ居るジョブ数(0 なら ctx を触ってよい)
 * コール元:
 *   nvmer_quiesce_jobs()
 * ===============================================================*/
unsigned job_count_by_ctx(const void *ctx)
{
    smp_spin_lock(&s_job_lock);
    unsigned n = 0;
    for (uint32_t i = 0; i < s_job_n; i++) {
        if (s_jobs[i].in_use && s_jobs[i].ctx == ctx) n++;
    }
    smp_spin_unlock(&s_job_lock);
    return n;
}

/*=================================================================
 * park の効き具合を表示する(シェルの `jobpark`)。飛ばした回数と実際に
 * step した回数の比が、そのまま「未接続の IO キューがどれだけ空回りして
 * いたか」になる。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
void job_park_stats_dump(void)
{
    uint64_t skips = 0, steps = 0;
    for (unsigned c = 0; c < smp_ncores(); c++) {
        skips += s_job_stat[c].park_skips;
        steps += s_job_stat[c].steps;
    }
    uart_printf("jobpark: %s (周期=%u tick)\n",
                g_job_park_enable ? "on" : "off", (unsigned)JOB_IDLE_TICK_DIVISOR);
    uint64_t total = steps + skips;
    uart_printf("  step 実行 %llu 回 / park で回避 %llu 回 (回避率 %llu.%llu%%)\n",
                (unsigned long long)steps, (unsigned long long)skips,
                (unsigned long long)(total ? skips * 100u / total : 0u),
                (unsigned long long)(total ? (skips * 1000u / total) % 10u : 0u));
    for (unsigned c = 0; c < smp_ncores(); c++) {
        if (s_job_stat[c].steps || s_job_stat[c].park_skips) {
            uart_printf("  core%u: step %llu / 回避 %llu\n", c,
                        (unsigned long long)s_job_stat[c].steps,
                        (unsigned long long)s_job_stat[c].park_skips);
        }
    }
}

/*=================================================================
 * park の統計を 0 に戻す(A/B の一方を測り始める前に叩く)。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
void job_cpustat_start(void)
{
    g_job_cpustat = 0;
    for (unsigned c = 0; c < smp_ncores(); c++) { s_job_stat[c].busy_ns = 0; s_job_stat[c].busy_steps = 0; s_job_stat[c].poll_ns = 0; }
    s_cpustat_t0 = timer_now();
    g_job_cpustat = 1;
}

void job_cpustat_stop(void) { if (g_job_cpustat) s_cpustat_t1 = timer_now(); g_job_cpustat = 0; }

/* ジョブの外で回す受信の巡回(tcp_poll)も、仕事をした分を数える */
void job_cpustat_poll(void (*fn)(void))
{
    if (!g_job_cpustat) { fn(); return; }
    const uint64_t t0 = timer_now();
    fn();
    const uint64_t d = timer_now() - t0;
    if (d >= JOB_BUSY_NS) s_job_stat[smp_core_index()].poll_ns += d;
}

void job_cpustat_dump(void)
{
    const uint64_t el = (g_job_cpustat ? timer_now() : s_cpustat_t1) - s_cpustat_t0;
    uart_printf("cpustat: %s、%llu ms の間(%u ns 以上かかった step を仕事とした)\n", g_job_cpustat ? "計っている" : "止めた",
                (unsigned long long)(el / 1000000u), JOB_BUSY_NS);
    if (el == 0) return;
    for (unsigned c = 0; c < smp_ncores(); c++) {
        if (!s_job_stat[c].busy_steps) continue;
        const uint64_t pm = (s_job_stat[c].busy_ns + s_job_stat[c].poll_ns) * 1000u / el, pr = s_job_stat[c].poll_ns * 1000u / el;
        uart_printf("  core%u: 稼働 %llu.%llu %%(うち受信 %llu.%llu %%、仕事をした step %llu 回、平均 %llu ns)\n", c, (unsigned long long)(pm / 10u),
                    (unsigned long long)(pm % 10u), (unsigned long long)(pr / 10u), (unsigned long long)(pr % 10u), (unsigned long long)s_job_stat[c].busy_steps,
                    (unsigned long long)(s_job_stat[c].busy_ns / s_job_stat[c].busy_steps));
    }
}

void job_park_stats_clear(void)
{
    for (unsigned c = 0; c < smp_ncores(); c++) {
        s_job_stat[c].park_skips = 0;
        s_job_stat[c].steps      = 0;
    }
}

/*=================================================================
 * アクティブなジョブの一覧(名前と state)を表示する。シェルの `jobs`。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
void job_list_dump(void)
{
    smp_spin_lock(&s_job_lock);
    unsigned n = 0;
    for (uint32_t i = 0; i < s_job_n; i++) {
        if (s_jobs[i].in_use) n++;
    }
    uart_printf("jobs: %u/%u active\n", n, s_job_n);
    for (uint32_t i = 0; i < s_job_n; i++) {
        if (s_jobs[i].in_use) {
            uart_printf("  [%u] %s (state=%d%s%s, core=%d)\n", i, s_jobs[i].name, s_jobs[i].state,
                        s_jobs[i].claimed ? ", running" : "",
                        s_jobs[i].idle ? ", idle" : "", s_jobs[i].pinned_core);
        }
    }
    smp_spin_unlock(&s_job_lock);
}
