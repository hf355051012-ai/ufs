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

/* ロックの語 = **持ち主のコア + 1**(下の 8 ビット。0 = 空き)と、そのコアを立ち上げ直した回数。
 * 持ったまま止まったコア(smp_core_halted)からは、待った側が取り上げ、登録してある関数で守っているものを直してから使う(段階 29.6d。
 * smplock.c の説明)。立ち上げ直した回数は、止まったのを見てから取り上げるまでの間にそのコアが戻って同じロックを取り直したとき、
 * 取り違えないためのもの。
 * 前(段階 12)は、持ったまま止まったらいつもコントローラの障害にしていた。 */
extern volatile uint32_t g_smp_lock_dead_ms;
extern volatile uint32_t g_smp_lock_gen[SMP_MAX_CORES];   /* 立ち上げ直した回数 x 256 */
extern int g_smp_lock_neg, g_smp_lock_quiet;
void smp_lock_wait(smp_spinlock_t *lock, uint32_t me);   /* 空くまで待つ(遅い道)*/
int  smp_lock_try_slow(smp_spinlock_t *lock, uint32_t own, uint32_t me);

/* ロックの登録(ほかのコアを起こす前に)。fix = 止まったコアから取り上げたときに直す関数(NULL = 直すものが無い書き方)*/
void smp_lock_reg(smp_spinlock_t *lock, const char *name, void (*fix)(void));
void smp_lock_reg_n(smp_spinlock_t *lock, uint32_t n, uint32_t stride, const char *name, void (*fix)(void));
void smp_lock_reg_own(smp_spinlock_t *lock, const char *name);   /* 使う側に専用の引き継ぎがある */
void smp_locks_init(void);                  /* 全部の部品の登録を呼ぶ(smp_cores_init から)*/
unsigned smp_locks_recover(unsigned d);     /* 止まったコア d が持っているロックを全部、直して空ける */
unsigned smp_locks_held(unsigned d);
void smp_locks_show(void);
smp_spinlock_t *smp_lock_named(const char *name, uint32_t i);
const char *smp_lock_name(uint32_t k);

/* 試験: このロックを取ったところから n 命令進んだ所で、取ったコアを止める(hal_smp.c)*/
extern smp_spinlock_t *volatile g_smp_lk_stop;
void smp_lk_stop_hit(smp_spinlock_t *lock, uint32_t me);
int  smp_lk_stop_at(smp_spinlock_t *lock, unsigned core, uint32_t n, int once, void (*fn)(void));   /* lock = NULL で取りやめ(戻り値: 3 = 先に空いた、4 = 止めた)*/
uint32_t smp_lk_stop_count(void);
void smp_test_halted(unsigned c, int on);

static inline uint32_t smp_lock_word(unsigned core) { return (core < SMP_MAX_CORES ? g_smp_lock_gen[core] : 0u) | (core + 1u); }

static inline void smp_spin_lock(smp_spinlock_t *lock)
{
    const uint32_t me = smp_lock_word(smp_core_index());
    uint32_t exp = 0u;
    if (__builtin_expect(!__atomic_compare_exchange_n(lock, &exp, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0)) smp_lock_wait(lock, me);
    if (__builtin_expect(g_smp_lk_stop == lock, 0)) smp_lk_stop_hit(lock, me);
}

/* 待たずに取る。1 = 取れた(止まったコアからの取り上げも含む)*/
static inline int smp_spin_trylock(smp_spinlock_t *lock)
{
    const uint32_t me = smp_lock_word(smp_core_index());
    uint32_t exp = 0u;
    if (!__atomic_compare_exchange_n(lock, &exp, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED) && !smp_lock_try_slow(lock, exp, me)) return 0;
    if (__builtin_expect(g_smp_lk_stop == lock, 0)) smp_lk_stop_hit(lock, me);
    return 1;
}

static inline void smp_spin_unlock(smp_spinlock_t *lock)
{
    __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
}

#endif /* SMP_H */
