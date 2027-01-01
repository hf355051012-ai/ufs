#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "smp.h"
#include "timer.h"
#include "job.h"
#include "netif.h"
#include "tcp.h"
#include "uart.h"
#include <setjmp.h>
extern sigjmp_buf    g_smp_rejoin[];      /* 段階 12: 止めたコアを戻すときに跳ぶ所(下の halt_handler)*/
extern volatile int  g_smp_rejoin_ok[];

#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

static __thread unsigned t_core_index = 0u;

unsigned smp_core_index(void)
{
    return t_core_index;
}

unsigned g_smp_ncores = 1u;            /* smp_cores_init() が決める */
static uint16_t s_cpu[SMP_MAX_CORES];  /* コア -> ホストの CPU */

/* 終了のときにワーカを止める旗(smp_halt_workers())と、止まったことの返事。 */
volatile int g_smp_halt_req __attribute__((aligned(64))) = 0;
static volatile int s_halt_ack[SMP_MAX_CORES];

/* 性能分析用のコア別注入遅延(smp.h 参照)。 */
volatile uint32_t g_sim_delay_us[SMP_MAX_CORES] = { 0 };

/*=================================================================
 * 律速要因の切り分け用に、呼び出しコアのメインループへ人為的な遅延を
 * 注入する(シェルの `simdelay <core> <us>` で設定した値ぶんビジーウェイト)。
 * 0 なら何もしない。
 *
 * コール元:
 *   worker_main(), nvme_rdma_run_bench(), nvme_read_pipelined_run(),
 *   nvme_write_pipelined_run()
 * ===============================================================*/
void sim_delay_tick(void)
{
    unsigned core = smp_core_index();
    if (core >= smp_ncores()) {
        return;
    }
    uint32_t us = g_sim_delay_us[core];
    if (us == 0u) {
        return;
    }
    uint64_t start = timer_now();
    while (!timeout_us(start, us)) {
        /* 純粋なビジーウェイト(ネットワークポーリング等は呼ばない) */
    }
}

/* ------------------------------------------------------------------ */
/* ワーカスレッド起動(pthread + CPU affinity)                          */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned core_index;      /* このワーカのコア番号(TLS へ設定) */
    volatile uint64_t *hb;    /* ハートビートカウンタ */
    volatile int      *alive; /* 生存フラグ */
} worker_arg_t;

/*=================================================================
 * 呼び出しスレッドを指定 CPU へ pin する(pthread_setaffinity_np)。
 *
 * 引数:
 *   cpu - 固定先の論理 CPU 番号
 * コール元:
 *   worker_main()
 * ===============================================================*/
/* 使えるコアの集合を決める(段階 29.2)。
 *   UFS_CPUMAP="7,6,2-5"  コア 0 から順に載せるホストの CPU。並びの長さがコアの数になる
 *   (無し)                 プロセスに許されている CPU(sched_getaffinity)の全部。番号の若い順
 *   UFS_CORES=N            そのうち先頭の N 個だけを使う。CPU より大きい数なら、CPU に重ねて載せる(試験用)
 * ホストのカーネルの定期の仕事が載る CPU から外すために、並びを選べるようにしてある(区切り F)。
 * 同じ CPU を 2 度書くと、2 つのコアが時間を分け合う(誤りとして断る)。 */
static int cpus_parse(const char *m, unsigned *n)
{
    *n = 0;
    for (const char *p = m; *p; ) {
        char *e;
        const unsigned long a = strtoul(p, &e, 10);
        if (e == p) return -1;
        unsigned long b = a;
        if (*e == '-') { p = e + 1; b = strtoul(p, &e, 10); if (e == p || b < a) return -1; }
        if (b >= CPU_SETSIZE) return -1;
        for (unsigned long c = a; c <= b; c++) {
            for (unsigned i = 0; i < *n; i++) if (s_cpu[i] == c) return -1;
            if (*n >= SMP_MAX_CORES) return -1;
            s_cpu[(*n)++] = (uint16_t)c;
        }
        if (*e == ',') e++;
        else if (*e != '\0') return -1;
        p = e;
    }
    return *n ? 0 : -1;
}

int smp_cores_init(void)
{
    unsigned n = 0;
    const char *m = getenv("UFS_CPUMAP"), *lim = getenv("UFS_CORES");
    cpu_set_t ok;
    CPU_ZERO(&ok);
    if (sched_getaffinity(0, sizeof(ok), &ok) != 0) return -1;
    if (m != NULL && *m != '\0') {
        if (cpus_parse(m, &n) != 0) { uart_printf("[コア] UFS_CPUMAP=%s を読めない(番号の重なり・%u 個より多いものも断る)\n", m, SMP_MAX_CORES); return -1; }
        const long np = sysconf(_SC_NPROCESSORS_CONF);
        for (unsigned i = 0; i < n; i++)
            if (np > 0 && s_cpu[i] >= (unsigned long)np) { uart_printf("[コア] UFS_CPUMAP の CPU %u は無い\n", s_cpu[i]); return -1; }
    } else {
        for (unsigned c = 0; c < CPU_SETSIZE && n < SMP_MAX_CORES; c++) if (CPU_ISSET(c, &ok)) s_cpu[n++] = (uint16_t)c;
    }
    if (lim != NULL && *lim != '\0') {
        const unsigned long v = strtoul(lim, NULL, 10);
        if (v == 0 || v > SMP_MAX_CORES) { uart_printf("[コア] UFS_CORES=%s は 1..%u で指定する\n", lim, SMP_MAX_CORES); return -1; }
        if (v > n) uart_printf("[コア] CPU %u 個にコア %lu 個を重ねる(試験用。速さは測れない)\n", n, v);
        for (unsigned i = n; n && i < v; i++) s_cpu[i] = s_cpu[i % n];
        if (n) n = (unsigned)v;
    }
    if (n == 0) return -1;
    g_smp_ncores = n;
    smp_locks_init();
    uart_printf("[コア] %u 個を使う(CPU", n);
    for (unsigned i = 0; i < n; i++) uart_printf(" %u", s_cpu[i]);
    uart_printf(")%s\n", n < SMP_MIN_CORES ? "。約束する下限の 4 個より少ない" : "");
    return 0;
}

unsigned smp_core_cpu(unsigned core) { return core < smp_ncores() ? s_cpu[core] : 0u; }

static void set_affinity(unsigned core)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(s_cpu[core], &set);
    if (pthread_setaffinity_np(pthread_self(), sizeof(set), &set) != 0) uart_printf("[コア] core%u を CPU %u に固定できない\n", core, s_cpu[core]);
}
void smp_test_core_index(unsigned c) { t_core_index = c; set_affinity(c); }

/*=================================================================
 * core1 ワーカスレッドの本体。自分の CPU へ pin した後、
 * job_scheduler_tick() と net_poll_all_and_dispatch() を回し続ける
 * (core1 に pin されたジョブと、core1 が owner のインターフェースを処理する)。
 *
 * 引数:
 *   argp - コア番号を渡す引数ブロック
 * 戻り値:
 *   常に NULL(戻らない)
 * コール元:
 *   smp_boot_core1() から pthread_create の関数ポインタとして
 * ===============================================================*/
static void *worker_main(void *argp)
{
    worker_arg_t *a = (worker_arg_t *)argp;
    t_core_index = a->core_index;
    set_affinity(a->core_index);

    *a->alive = 1;
    /* 段階 12: 止めたコアを戻すと、ここから立ち上げ直す(止まる前の続きはしない)*/
    if (sigsetjmp(g_smp_rejoin[a->core_index], 1)) uart_printf("[コアを戻す] core%u が動き出した\n", a->core_index);
    g_smp_rejoin_ok[a->core_index] = 1;
    /* **手の空いたワーカは眠らせる。** ジョブも受信も持たないコアが回り続けると、CPU の数より多くコアを
     * 起こしたとき(OptiPlex の core4 = CPU 0)に同じ CPU のコアの時間を半分奪う(イニシエータの x<N> の後に
     * 従来の 2 ポートが半分に落ちた)。働いている間は 256 周に 1 回だけ確かめる。眠っている間は毎周確かめ、
     * ジョブが pin されれば 100us 以内に起きる。 */
    unsigned idle_chk = 0;
    int sleeping = 0;
    for (;;) {
        /* 終了の手順が装置を止める前に、このコアが装置に触らない状態へ入る(1 周に 1 回だけ読む)。 */
        if (g_smp_halt_req) {
            s_halt_ack[a->core_index] = 1;
            usleep(1000);
            continue;
        }
        if (sleeping || ++idle_chk >= 256u) {
            idle_chk = 0;
            sleeping = !job_core_has_jobs(a->core_index) && !net_core_has_rx(a->core_index);
            if (sleeping) { (*a->hb)++; usleep(100); continue; }   /* 眠っていても進める(監視が固まりと見ない)*/
        }
        (*a->hb)++;
        sim_delay_tick();  /* 性能切り分け用(g_sim_delay_us[1]=core1、原因特定後は0のまま無害) */
        job_scheduler_tick();
        /* ufs: 受信に加えて、このコアの TCP の接続の時間で進む処理(非同期送信の再送・閉じる途中の FIN の
         * 再送・TIME_WAIT の掃除など)も回す(tcp_poll() は net_poll_all_and_dispatch() を含む)。vfio_nvme は
         * 接続のジョブが tcp_recv() の中でポーリングするので要らなかったが、ufs の網のコアのジョブ(tcpq)は
         * 待たない受信しか使わない。 */
        job_cpustat_poll(tcp_poll);
    }
    return 0; /* 到達しない */
}

/* コアごとに 1 度だけ起動する(二重起動しても実害は無いが再起動しない)。ハートビートは各コアが巡回の毎周書くので、
 * 1 つずつ別のキャッシュ行に置く(詰めて並べると、行がコアの間を往復して巡回が延びる。段階 10)。 */
static worker_arg_t      s_core_arg[SMP_MAX_CORES];
static pthread_t         s_core_thr[SMP_MAX_CORES];
static int               s_main_thr_ok;   /* s_core_thr[0] = メインのスレッド(smp_pin_main)*/
typedef struct { volatile uint64_t hb; volatile int alive; } __attribute__((aligned(64))) core_slot_t;
static core_slot_t       s_core_slot[SMP_MAX_CORES];

static void core_slots(unsigned core, volatile uint64_t **hb, volatile int **alive)
{
    *hb = &s_core_slot[core].hb;
    *alive = &s_core_slot[core].alive;
}

/*=================================================================
 * 指定コアのワーカスレッドを起動する(既に起動済みなら何もしない冪等関数)。
 * 起動後、生存フラグが立つまで最大 2 秒待つ(RPi5 の smp_boot_core1 と同じ規約)。
 *
 * 引数:
 *   core - 1..smp_ncores()-1(0 はシェル自身なので起こさない)
 * 戻り値:
 *   0=起動済み/成功、-1=範囲外 / pthread 作成失敗 / 起動待ちのタイムアウト
 * コール元:
 *   smp_boot_cores_upto()、main.c、fs_test.c
 * ===============================================================*/
/* 区切り J: メインのスレッド(コア 0 = ファイル側のコア)も UFS_CPUMAP の 0 番目の CPU に固定する。
 * 前は固定しておらず、ホストが網のコアや blkcore の HT の相方(例 CPU 13 = CPU 5 の相方)へ載せると、
 * 1 つの物理コアを 2 つのスレッドで分け合って 1 割〜3 割遅くなり、測るたびに数字が揺れた。UFS_PINMAIN=0 で前の形。 */
void smp_pin_main(void)
{
    s_core_thr[0] = pthread_self();   /* 段階 12: コア 0 も止められるように(smp_core_halt)*/
    s_main_thr_ok = 1;
    const char *e = getenv("UFS_PINMAIN");
    if (e != NULL && *e == '0') return;
    set_affinity(0);
}

int smp_boot_core(unsigned core)
{
    if (core == 0u || core >= smp_ncores()) {
        return -1;
    }
    volatile uint64_t *hb;
    volatile int *alive;
    core_slots(core, &hb, &alive);
    if (*alive) {
        return 0; /* 既に起動済み */
    }
    s_core_arg[core].core_index = core;
    s_core_arg[core].hb    = hb;
    s_core_arg[core].alive = alive;
    if (pthread_create(&s_core_thr[core], 0, worker_main, &s_core_arg[core]) != 0) {
        return -1;
    }
    uint64_t start = timer_now();
    while (!*alive) {
        if (timeout_sec(start, 2u)) {
            return -1;
        }
    }
    return 0;
}

/*=================================================================
 * 起きている全ワーカに「止まれ」を出し、全員が止まるまで待つ(終了の手順用)。
 * 止まったワーカはジョブも受信も回さず、眠って待つだけになる(再開はしない)。
 * ジョブの step の中で長く待っているワーカは、その step を抜けるまで止まらない。
 *
 * 引数:
 *   limit_ms - 待つ上限
 * 戻り値:
 *   止まらなかったワーカの数(0=全員止まった)
 * コール元:
 *   app_shutdown()(main.c)
 * ===============================================================*/
unsigned smp_halt_workers(unsigned limit_ms)
{
    g_smp_halt_req = 1;
    uint64_t start = timer_now();
    for (;;) {
        unsigned left = 0;
        for (unsigned c = 1u; c < smp_ncores(); c++) {
            volatile uint64_t *hb;
            volatile int *alive;
            core_slots(c, &hb, &alive);
            if (*alive && !s_halt_ack[c]) left++;
        }
        if (left == 0u || timeout_ms(start, limit_ms)) return left;
        usleep(100);
    }
}

/*=================================================================
 * smp_halt_workers() で止めたワーカを動かし直す(PLAN_recovery.md の R5)。HCA を作り直す
 * 間だけ全コアを止め、作り直したら再開する。止まっている間のワーカは 1 ms ごとに旗を
 * 見ているので、再開は 1 ms 以内。
 *
 * コール元:
 *   main.c の app_hca_recover()
 * ===============================================================*/
void smp_resume_workers(void)
{
    for (unsigned c = 0; c < smp_ncores(); c++) s_halt_ack[c] = 0;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    g_smp_halt_req = 0;
}

/*=================================================================
 * core1..coreN のワーカをまとめて起こす(`netmt N` / `rdmacores N` 用)。
 * **散らす先のコアは、その上にジョブや受信キューを載せる前に起こしておくこと**
 * (起きていないコアへ pin したジョブは誰にも回されず黙って止まる)。
 *
 * 引数:
 *   n - 最後に起こすコア番号(0 / 1 なら core1 だけ)
 * 戻り値:
 *   0=全部成功、-1=どれかが失敗
 * コール元:
 *   shell_dispatch() の netmt / rdmacores、nvmet_rdma_run_standalone()
 * ===============================================================*/
int smp_boot_cores_upto(unsigned n)
{
    if (n < 1u) n = 1u;
    if (n >= smp_ncores()) return -1;
    for (unsigned c = 1u; c <= n; c++) {
        if (smp_boot_core(c) != 0) return -1;
    }
    return 0;
}

/*=================================================================
 * 待ちのループの中で止まる点(R5)。ワーカがジョブの中で受信を回しながら待っている
 * (死んだ装置への送信の窓待ちなど)と、worker_main() の止まる点まで戻ってこないので、
 * 受信の入口(net_poll_all_and_dispatch())でも止まる。装置の操作の途中ではない点なので、
 * ここで止まっても作り直しと食い違わない。core0(作り直す側)では何もしない。
 * 呼ぶ側は g_smp_halt_req を見てから呼ぶ(普段は旗を 1 回読むだけ)。
 *
 * コール元:
 *   net_poll_all_and_dispatch()
 * ===============================================================*/
void smp_halt_point(void)
{
    const unsigned c = smp_core_index();
    if (c == 0u || c >= smp_ncores()) return;
    while (g_smp_halt_req) {
        s_halt_ack[c] = 1;
        usleep(1000);
    }
}

/*=================================================================
 * ワーカのハートビート(R6 の監視)。worker_main() の 1 周ごと(眠っている間も)に増える。
 * 止めている間(smp_halt_workers())は増えない。
 *
 * 引数:
 *   core - 0..smp_ncores()-1(0 = 初めのスレッド。スケジューラの周回の数を見る)
 *   hb   - ハートビートの格納先
 * 戻り値:
 *   1=そのコアのワーカが起きている、0=起きていない
 * コール元:
 *   main.c の app_watch_main()
 * ===============================================================*/
int smp_core_progress(unsigned core, uint64_t *hb)
{
    if (core >= smp_ncores()) return 0;
    if (core == 0u) { if (hb) *hb = job_tick_count(0u); return 1; }
    volatile uint64_t *h;
    volatile int *alive;
    core_slots(core, &h, &alive);
    if (hb) *hb = *h;
    return *alive ? 1 : 0;
}

/*=================================================================
 * コアを止める(段階 12 の試験と引き継ぎ)。そのコアのスレッドへシグナルを送り、ハンドラの中で回り続けさせる
 * (RTOS ではプロセッサ間割り込みで止める)。止めたコアのジョブは二度と進まない。
 * 引数:
 *   core - 0..smp_ncores()-1(0 = 殻とプロトコルのコア。段階 12 で止められるようにした: ほかのコアが立て直す。core0.c)
 * コール元:
 *   osal_core_halt()(fs_node.c の引き継ぎ・試験の止め)
 * ===============================================================*/
#include <signal.h>
#include <ucontext.h>
#include <setjmp.h>
static volatile uint64_t s_halted;
/* 段階 12: 戻す。止めたスレッドはハンドラの中で s_resume を待ち、立ったらループの頭(s_rejoin。sigsetjmp で覚えた)へ跳ぶ。
 * siglongjmp は止める前の信号の覆いも戻す(ハンドラの中のまま回り続けると、2 度目の SIGUSR2 が届かない)*/
sigjmp_buf               g_smp_rejoin[SMP_MAX_CORES];
volatile int             g_smp_rejoin_ok[SMP_MAX_CORES];
static volatile int      s_resume[SMP_MAX_CORES];
static void halt_here(void)
{
    const unsigned c = smp_core_index();
    __atomic_or_fetch(&s_halted, smp_bit(c), __ATOMIC_ACQ_REL);
    for (;;) {
        if (c < smp_ncores() && __atomic_load_n(&s_resume[c], __ATOMIC_ACQUIRE) && g_smp_rejoin_ok[c]) {
            __atomic_store_n(&s_resume[c], 0, __ATOMIC_RELEASE);
            job_core_rejoin(c);
            g_smp_lock_gen[c] += 256u;   /* 止まる前に取ったロックの語と区別する */
            __atomic_and_fetch(&s_halted, ~smp_bit(c), __ATOMIC_ACQ_REL);
            siglongjmp(g_smp_rejoin[c], 1);
        }
        usleep(1000);
    }
}

static void halt_handler(int sig) { (void)sig; halt_here(); }

int smp_core_resume(unsigned core)
{
    if (core >= smp_ncores() || !(__atomic_load_n(&s_halted, __ATOMIC_ACQUIRE) & smp_bit(core)) || !g_smp_rejoin_ok[core]) return -1;
    (void)smp_locks_recover(core);   /* 誰も取りに来なかったロックも空けてから戻す */
    if (smp_locks_held(core) != 0u) return -1;   /* 専用の引き継ぎがまだ */
    __atomic_store_n(&s_resume[core], 1, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < 1000u; i++) {
        if (!(__atomic_load_n(&s_halted, __ATOMIC_ACQUIRE) & smp_bit(core))) return 0;
        usleep(1000);
    }
    return -1;
}
void smp_core_halt(unsigned core)
{
    if (core >= smp_ncores() || (core == 0u && !s_main_thr_ok)) return;
    static int s_inst;
    if (!s_inst) {
        struct sigaction sa;
        __builtin_memset(&sa, 0, sizeof(sa));
        sa.sa_handler = halt_handler;
        sigaction(SIGUSR2, &sa, 0);
        s_inst = 1;
    }
    if (core < smp_ncores() && (__atomic_load_n(&s_halted, __ATOMIC_ACQUIRE) & smp_bit(core))) return;
    /* 起動していないコアは止めない(スレッドが無く、pthread_kill がプロセスごと落とした: netmt 1 のまま `netstop 1`、2026-12-13)*/
    if (core != 0u) {
        volatile uint64_t *h;
        volatile int *alive;
        core_slots(core, &h, &alive);
        if (!*alive) { uart_printf("[!] core%u は起動していない(止めない)\n", core); return; }
    }
    pthread_kill(s_core_thr[core], SIGUSR2);
}
int smp_core_halted(unsigned core) { return core < smp_ncores() && (__atomic_load_n(&s_halted, __ATOMIC_ACQUIRE) & smp_bit(core)) != 0; }

/* ロックの登録(段階 29.6d)。ロックを持つ部品は、自分のロックと直し方を登録する関数をここに並べる */
void smp_locks_init(void)
{
    extern void uart_locks(void), osal_locks(void), blk_emul_locks(void), job_locks(void), netif_locks(void), tcp_locks(void), ipfrag_locks(void),
        ipv6_locks(void), pmtu_locks(void), mlx5_locks(void), mlx5_qp_locks(void), fs_locks(void);
    uart_locks(); osal_locks(); blk_emul_locks(); job_locks(); netif_locks(); tcp_locks(); ipfrag_locks(); ipv6_locks(); pmtu_locks();
    mlx5_locks(); mlx5_qp_locks(); fs_locks();   /* UDP の待ち行列は、置き場を受け取った所で登録する(udp_cmem)*/
}

/*=================================================================
 * 試験: ロックを取ったコアを、取ってから n 命令進んだ所で止める(段階 29.6d)。
 *
 * ロックを取った直後にプロセッサの 1 命令ずつの割り込み(TF。Linux では SIGTRAP)を入れ、1 命令ごとにロックの語を見る。自分の
 * ものの間だけ数え、n 個目で止まる。**作り方を変えずに、中の全部の命令の間で止められる**(手で置いた点は、置き忘れた所を見ない)。
 * n 個目より前にロックが空いたら、once でなければ半分の n で次に取ったときに止める(必ず中で止まる)。
 * ===============================================================*/
static struct { smp_spinlock_t *lk; void (*fn)(void); uint32_t word, n, k; unsigned core; int once; volatile int st; } s_sp;
static void trap_handler(int sig, siginfo_t *si, void *ucv)
{
    (void)sig; (void)si;
    ucontext_t *const uc = (ucontext_t *)ucv;
    if (s_sp.st != 2 || t_core_index != s_sp.core) { uc->uc_mcontext.gregs[REG_EFL] &= ~0x100ll; return; }
    if (*s_sp.lk != s_sp.word) {   /* 空けた */
        uc->uc_mcontext.gregs[REG_EFL] &= ~0x100ll;
        if (s_sp.once) { s_sp.st = 3; if (s_sp.once == 2 && s_sp.fn) s_sp.fn(); return; }   /* 2 = 空けた直後でも試験が跳んで戻る */
        s_sp.n = s_sp.k / 2u + 1u;
        s_sp.st = 1;
        g_smp_lk_stop = s_sp.lk;
        return;
    }
    if (++s_sp.k < s_sp.n) return;
    s_sp.st = 4;
    if (s_sp.fn) s_sp.fn();   /* 試験が跳んで戻る */
    halt_here();
}

__attribute__((noinline)) void smp_lk_stop_hit(smp_spinlock_t *lock, uint32_t me)
{
    if (s_sp.st != 1 || lock != s_sp.lk || t_core_index != s_sp.core) return;
    g_smp_lk_stop = NULL;
    s_sp.word = me;
    s_sp.k = 0;
    s_sp.st = 2;
    __asm__ volatile("lea -128(%%rsp), %%rsp; pushfq; orq $0x100, (%%rsp); popfq; lea 128(%%rsp), %%rsp" ::: "cc", "memory");
}

int smp_lk_stop_at(smp_spinlock_t *lock, unsigned core, uint32_t n, int once, void (*fn)(void))
{
    static int s_inst;
    g_smp_lk_stop = NULL;
    const int was = s_sp.st;
    s_sp.st = 0;
    if (lock == NULL) return was;
    if (!s_inst) {
        struct sigaction sa;
        __builtin_memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = trap_handler;
        sa.sa_flags = SA_SIGINFO;
        sigaction(SIGTRAP, &sa, 0);
        s_inst = 1;
    }
    s_sp.lk = lock; s_sp.core = core; s_sp.n = n ? n : 1u; s_sp.once = once; s_sp.fn = fn; s_sp.k = 0;
    __atomic_store_n(&s_sp.st, 1, __ATOMIC_RELEASE);
    g_smp_lk_stop = lock;
    return 0;
}
uint32_t smp_lk_stop_count(void) { return s_sp.k; }

/* 自己検査: コア c が止まったことにする / 戻したことにする(スレッドは止めない)*/
void smp_test_halted(unsigned c, int on)
{
    if (on) __atomic_or_fetch(&s_halted, smp_bit(c), __ATOMIC_ACQ_REL);
    else { g_smp_lock_gen[c] += 256u; __atomic_and_fetch(&s_halted, ~smp_bit(c), __ATOMIC_ACQ_REL); }
}
