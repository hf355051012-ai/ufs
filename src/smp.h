#ifndef SMP_H
#define SMP_H

#include <stdint.h>

/* ---- コアの数(段階 29.2)----
 * 使えるコアの集合は起動時に受け取る(smp_cores_init)。**コアの数を書いた定数は、上限の SMP_MAX_CORES だけ**
 * (tools/core_const_check.sh が機械的に確かめる)。
 *   - 小さい表は [SMP_MAX_CORES] で持ってよい。回る範囲と番号の検査には smp_ncores() を使う。
 *   - 大きい表(1 コア 16 KiB 以上)は、起動時に受け取る領域からコアの数の分だけ取る(kcmem.h)。
 *   - コアの集まりをビットで持つときは 64 ビットにする(smp_bit)。 */
#define SMP_MAX_CORES 64u
#define SMP_MIN_CORES 4u        /* 製品で約束する下限。少なくても起動はする(試験のため)*/
extern unsigned g_smp_ncores;   /* 起動時に 1 度だけ決まる(1..SMP_MAX_CORES)。読むときは smp_ncores() */
static inline unsigned smp_ncores(void) { return g_smp_ncores; }
static inline uint64_t smp_bit(unsigned core) { return 1ull << core; }   /* core < SMP_MAX_CORES */
/* 使えるコアの集合を決め、呼んだスレッドをコア 0 にする(プラットフォームが main の始めに 1 度だけ呼ぶ)。0 = 決まった、-1 = 指定が誤り */
int smp_cores_init(void);
unsigned smp_core_cpu(unsigned core);   /* そのコアが載るホストの CPU(表示用)*/

/* 任意のコア(1..smp_ncores()-1)のワーカを起こす。0=起動済み/成功、-1=失敗(範囲外を含む)。 */
int smp_boot_core(unsigned core);
/* core1..coreN をまとめて起こす(N=0/1 なら core1 だけ)。0=全部成功。 */
int smp_boot_cores_upto(unsigned n);
/* 終了の手順用: 全ワーカを止めて待つ。戻り値は止まらなかったワーカの数。 */
unsigned smp_halt_workers(unsigned limit_ms);
/* smp_halt_workers() で止めたワーカを動かし直す(HCA の作り直しの後。R5)。 */
void smp_resume_workers(void);
/* 待ちのループの中で止まる点(R5)。g_smp_halt_req が立っているときだけ呼ぶ。 */
extern volatile int g_smp_halt_req;
void smp_halt_point(void);
/* ワーカのハートビート(R6 の監視)。戻り値 1 = 起きている。 */
int smp_core_progress(unsigned core, uint64_t *hb);
/* 段階 12: コアを止める(試験と引き継ぎ。シグナルで回り続けさせる)*/
void smp_core_halt(unsigned core);
int  smp_core_halted(unsigned core);
/* 段階 12(止まったコアを戻す): 止めたコアを動かし直す。そのコアは止まる前の続きをせず、ループの頭から(コアを立ち上げ直したのと
 * 同じ)。戻り値 0 = 動き出した、-1 = 止まっていない / 戻れない(1 秒で動き出さない)*/
int  smp_core_resume(unsigned core);

unsigned smp_core_index(void);
void smp_test_core_index(unsigned c);   /* 自己検査のスレッドが、コア c のふりをする */

extern volatile uint32_t g_sim_delay_us[SMP_MAX_CORES];

void sim_delay_tick(void);

typedef volatile uint32_t smp_spinlock_t;

/* ufs(段階 12、2026-12-12): ロックの語に**持ち主のコア + 1** を書く(0 = 空き)。網のコアが止まっても、ほかのコアが
 * 引き継げるのはロックの外で止まったときだけ(ロックが守る表を作り直す仕組みは持たない。利用者の判断)。
 * ロックの中で止まった(持ち主のコアが止められた、または `g_smp_lock_dead_ms` 待っても空かない)ときは、待った側が
 * smp_lock_stuck() で**コントローラの障害**にする(記録を出して止まる。製品では相手のコントローラへの切り替えに任せる)。
 * 前は 1 を書くだけで、待つ側は上限なしに回っていた(持ち主が固まると、ほかのコアも全部固まった)。 */
extern volatile uint32_t g_smp_lock_dead_ms;
void smp_lock_wait(smp_spinlock_t *lock, uint32_t me);   /* 空くまで待つ(遅い道。hal_smp.c) */
unsigned smp_core_index(void);

static inline void smp_spin_lock(smp_spinlock_t *lock)
{
    const uint32_t me = smp_core_index() + 1u;
    uint32_t exp = 0u;
    if (__builtin_expect(__atomic_compare_exchange_n(lock, &exp, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1)) return;
    smp_lock_wait(lock, me);
}

static inline void smp_spin_unlock(smp_spinlock_t *lock)
{
    __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
}

#endif /* SMP_H */
