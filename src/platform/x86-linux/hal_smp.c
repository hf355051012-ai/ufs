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

/* smp.h 契約の可視状態(単一ライタ=当該コア、複数リーダ=smpstat 等)。 */
/* ufs: ハートビートは各コアが巡回の毎周書くので、1 つずつ別のキャッシュ行に置く(詰めて並べると網のコアの
 * 間で行が往復し、巡回が延びる。段階 10)。 */
volatile uint64_t g_core1_heartbeat __attribute__((aligned(64))) = 0;
volatile int      g_core1_alive     = 0;
volatile uint64_t g_core2_heartbeat __attribute__((aligned(64))) = 0;
volatile int      g_core2_alive     = 0;
volatile uint64_t g_core3_heartbeat __attribute__((aligned(64))) = 0;
volatile int      g_core3_alive     = 0;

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
    if (core >= SMP_MAX_CORES) {
        return; /* core2(コピー専任、SMP_MAX_CORES 外)は注入対象にしない */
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
/* 区切り F: 論理のコア番号 → ホストの CPU の表(環境変数 UFS_CPUMAP="0,7,2,3,4,5" のように、コア 0 から順に並べる)。
 * ホストのカーネルの定期の仕事(psi_avgs_work・pci_pme_list_scan)が CPU1 に住み着いて網の core1 の step を
 * 伸ばす(PLAN.md 7.1 の区切り C)ので、網のコアをその CPU から外せるようにする。無ければ同じ番号。 */
static unsigned cpumap_of(unsigned core)
{
    const char *m = getenv("UFS_CPUMAP");
    if (m == NULL || *m == '\0') return core;
    unsigned idx = 0, v = 0;
    int have = 0;
    for (const char *p = m;; p++) {
        if (*p >= '0' && *p <= '9') { v = v * 10u + (unsigned)(*p - '0'); have = 1; continue; }
        if (idx == core) return have ? v : core;
        if (*p == '\0') break;
        idx++; v = 0; have = 0;
    }
    return core;
}

static void set_affinity(unsigned cpu)
{
    cpu = cpumap_of(cpu);
    /* **コア番号が論理 CPU の数を超えたら折り返す。** OptiPlex(4 CPU)で
     * core4..core8 を起こしたとき、存在しない CPU へ pin しようとして失敗し
     * どこへでも流れるより、決まった CPU に載るほうが測定が再現する
     * (ただし core0..core3 と同じ CPU を分け合うので速くはならない)。 */
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu > 0 && cpu >= (unsigned)ncpu) cpu %= (unsigned)ncpu;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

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
        tcp_poll();
    }
    return 0; /* 到達しない */
}

/* コアごとに 1 度だけ起動する(二重起動しても実害は無いが再起動しない)。
 * core1..core3 のハートビートと生存フラグは従来の大域変数(smpstat などが読む)、
 * core4 以降はこの配列に持つ。 */
static worker_arg_t      s_core_arg[SMP_MAX_CORES];
static pthread_t         s_core_thr[SMP_MAX_CORES];
static int               s_main_thr_ok;   /* s_core_thr[0] = メインのスレッド(smp_pin_main)*/
typedef struct { volatile uint64_t hb; volatile int alive; } __attribute__((aligned(64))) core_slot_t;
static core_slot_t       s_core_slot[SMP_MAX_CORES];

/*=================================================================
 * コア番号からハートビートと生存フラグの置き場を引く。
 *
 * 引数:
 *   core      - 1..SMP_MAX_CORES-1
 *   hb/alive  - 置き場の格納先
 * コール元:
 *   smp_boot_core()
 * ===============================================================*/
static void core_slots(unsigned core, volatile uint64_t **hb, volatile int **alive)
{
    switch (core) {
    case 1u: *hb = &g_core1_heartbeat; *alive = &g_core1_alive; break;
    case 2u: *hb = &g_core2_heartbeat; *alive = &g_core2_alive; break;
    case 3u: *hb = &g_core3_heartbeat; *alive = &g_core3_alive; break;
    default: *hb = &s_core_slot[core].hb; *alive = &s_core_slot[core].alive; break;
    }
}

/*=================================================================
 * 指定コアのワーカスレッドを起動する(既に起動済みなら何もしない冪等関数)。
 * 起動後、生存フラグが立つまで最大 2 秒待つ(RPi5 の smp_boot_core1 と同じ規約)。
 *
 * 引数:
 *   core - 1..SMP_MAX_CORES-1(0 はシェル自身なので起こさない)
 * 戻り値:
 *   0=起動済み/成功、-1=範囲外 / pthread 作成失敗 / 起動待ちのタイムアウト
 * コール元:
 *   smp_boot_core1/2/3(), smp_boot_cores_upto()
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
    if (core == 0u || core >= SMP_MAX_CORES) {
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
        for (unsigned c = 1u; c < SMP_MAX_CORES; c++) {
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
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) s_halt_ack[c] = 0;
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
    if (n >= SMP_MAX_CORES) return -1;
    for (unsigned c = 1u; c <= n; c++) {
        if (smp_boot_core(c) != 0) return -1;
    }
    return 0;
}

/*=================================================================
 * core1 ワーカスレッドを起動する(smp_boot_core(1) の別名)。
 *
 * 戻り値:
 *   0=起動済み/成功、-1=pthread 作成失敗
 * コール元:
 *   smp_selftest(), shell_dispatch(), shell_ensure_tcp_session(),
 *   nvmer_pin_target_to_core1()
 * ===============================================================*/
int smp_boot_core1(void)
{
    return smp_boot_core(1u);
}

/*=================================================================
 * core2 ワーカスレッドを起動する(smp_boot_core(2) の別名)。
 * **未使用に見えても削除しないこと** -- 一度、未到達関数の一括削除で消して
 * しまい復活させた経緯がある(いまは 2 ポート / iSER / RDMA が呼ぶ)。
 *
 * 戻り値:
 *   0=起動済み/成功、-1=pthread 作成失敗
 * コール元:
 *   nvmet_rdma_run_standalone(), iscsit_iser の起動、2 ポートの起動
 * ===============================================================*/
int smp_boot_core2(void)
{
    return smp_boot_core(2u);
}

/*=================================================================
 * core3 ワーカスレッドを起動する(smp_boot_core(3) の別名)。
 * 削除しない理由は smp_boot_core2() のコメント参照。
 *
 * 戻り値:
 *   0=起動済み/成功、-1=pthread 作成失敗
 * コール元:
 *   (いまは直接の呼び出し元は無い。smp_boot_cores_upto() 経由で起きる)
 * ===============================================================*/
int smp_boot_core3(void)
{
    return smp_boot_core(3u);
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
    if (c == 0u || c >= SMP_MAX_CORES) return;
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
 *   core - 1..SMP_MAX_CORES-1
 *   hb   - ハートビートの格納先
 * 戻り値:
 *   1=そのコアのワーカが起きている、0=起きていない
 * コール元:
 *   main.c の app_watch_main()
 * ===============================================================*/
int smp_core_progress(unsigned core, uint64_t *hb)
{
    if (core == 0u || core >= SMP_MAX_CORES) return 0;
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
 *   core - 0..SMP_MAX_CORES-1(0 = 殻とプロトコルのコア。段階 12 で止められるようにした: ほかのコアが立て直す。core0.c)
 * コール元:
 *   osal_core_halt()(fs_node.c の引き継ぎ・試験の止め)
 * ===============================================================*/
#include <signal.h>
#include <setjmp.h>
static volatile uint32_t s_halted;
/* 段階 12: 戻す。止めたスレッドはハンドラの中で s_resume を待ち、立ったらループの頭(s_rejoin。sigsetjmp で覚えた)へ跳ぶ。
 * siglongjmp は止める前の信号の覆いも戻す(ハンドラの中のまま回り続けると、2 度目の SIGUSR2 が届かない)*/
sigjmp_buf               g_smp_rejoin[SMP_MAX_CORES];
volatile int             g_smp_rejoin_ok[SMP_MAX_CORES];
static volatile int      s_resume[SMP_MAX_CORES];
static void halt_handler(int sig)
{
    (void)sig;
    const unsigned c = smp_core_index();
    if (c < 32u) __atomic_or_fetch(&s_halted, 1u << c, __ATOMIC_ACQ_REL);
    for (;;) {
        if (c < SMP_MAX_CORES && __atomic_load_n(&s_resume[c], __ATOMIC_ACQUIRE) && g_smp_rejoin_ok[c]) {
            __atomic_store_n(&s_resume[c], 0, __ATOMIC_RELEASE);
            job_core_rejoin(c);
            __atomic_and_fetch(&s_halted, ~(1u << c), __ATOMIC_ACQ_REL);
            siglongjmp(g_smp_rejoin[c], 1);
        }
        usleep(1000);
    }
}

int smp_core_resume(unsigned core)
{
    if (core >= SMP_MAX_CORES || !(__atomic_load_n(&s_halted, __ATOMIC_ACQUIRE) & (1u << core)) || !g_smp_rejoin_ok[core]) return -1;
    __atomic_store_n(&s_resume[core], 1, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < 1000u; i++) {
        if (!(__atomic_load_n(&s_halted, __ATOMIC_ACQUIRE) & (1u << core))) return 0;
        usleep(1000);
    }
    return -1;
}
void smp_core_halt(unsigned core)
{
    if (core >= SMP_MAX_CORES || (core == 0u && !s_main_thr_ok)) return;
    static int s_inst;
    if (!s_inst) {
        struct sigaction sa;
        __builtin_memset(&sa, 0, sizeof(sa));
        sa.sa_handler = halt_handler;
        sigaction(SIGUSR2, &sa, 0);
        s_inst = 1;
    }
    if (core < 32u && (__atomic_load_n(&s_halted, __ATOMIC_ACQUIRE) & (1u << core))) return;
    /* 起動していないコアは止めない(スレッドが無く、pthread_kill がプロセスごと落とした: netmt 1 のまま `netstop 1`、2026-12-13)*/
    if (core != 0u) {
        volatile uint64_t *h;
        volatile int *alive;
        core_slots(core, &h, &alive);
        if (!*alive) { uart_printf("[!] core%u は起動していない(止めない)\n", core); return; }
    }
    pthread_kill(s_core_thr[core], SIGUSR2);
}
int smp_core_halted(unsigned core) { return core < 32u && (__atomic_load_n(&s_halted, __ATOMIC_ACQUIRE) & (1u << core)) != 0; }

/*=================================================================
 * smp_spin_lock() の遅い道: ロックが空くまで待つ(段階 12)。持ち主のコアが止められている、または
 * `g_smp_lock_dead_ms` 待っても空かないときは、コントローラの障害として止まる(ロックが守る表は途中の形かもしれず、
 * ほかのコアで作り直す仕組みは持たない。製品では相手のコントローラへの切り替えに任せる)。
 * 引数:
 *   lock - ロックの語(持ち主のコア + 1、0 = 空き)
 *   me   - 自分のコア + 1
 * コール元:
 *   smp_spin_lock()
 * ===============================================================*/
#include "uart.h"
#include "osal.h"
volatile uint32_t g_smp_lock_dead_ms = 3000u;   /* FW のコマンド 1 つの上限(2 秒)より長く */
void smp_lock_wait(smp_spinlock_t *lock, uint32_t me)
{
    uint64_t start = 0;
    uint32_t spins = 0;
    for (;;) {
        uint32_t exp = 0u;
        if (__atomic_load_n(lock, __ATOMIC_RELAXED) == 0u &&
            __atomic_compare_exchange_n(lock, &exp, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
        __builtin_ia32_pause();
        if (++spins < 4096u) continue;
        spins = 0;
        const uint32_t own = __atomic_load_n(lock, __ATOMIC_RELAXED);
        if (own == 0u) continue;
        if (start == 0u) start = timer_now();
        const int halted = own <= SMP_MAX_CORES && smp_core_halted(own - 1u);
        if (halted || timeout_ms(start, g_smp_lock_dead_ms)) {
            /* 書き出しのロック自体を止まったコアが持っていると、uart_printf の中で同じスレッドが再びここへ来る。そのときは直に書いて
             * 止まる。ほかのコアが同時に見つけたときは、最初のコアが止め終えるのを待つ(DMA を止める前に abort しない)。 */
            static __thread int t_in;
            static volatile uint32_t s_rep;
            if (t_in) {
                static const char m[] = "\n[コントローラの障害] 書き出しのロックも止まったコアが持っている\n";
                (void)!write(2, m, sizeof(m) - 1u);
                abort();
            }
            if (__atomic_fetch_add(&s_rep, 1u, __ATOMIC_ACQ_REL) != 0u) for (;;) usleep(100000);
            t_in = 1;
            uart_printf("\n[コントローラの障害] core%u がロック %p を持ったまま%s(待った core%u)\n",
                        own - 1u, (void *)lock, halted ? "止まった" : "空けない", me - 1u);
            osal_panic("ロックを持ったまま止まったコアがある(相手のコントローラへ切り替える)");
        }
    }
}
