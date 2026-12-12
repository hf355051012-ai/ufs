#ifndef SMP_H
#define SMP_H

#include <stdint.h>

void secondary_main(void);

extern volatile uint64_t g_core1_heartbeat;

extern volatile int g_core1_alive;

int smp_boot_core1(void);

/* core2/core3用。g_core1_*と同じ規約(単一ライタ=そのコア、複数リーダ)。 */
extern volatile uint64_t g_core2_heartbeat;
extern volatile int      g_core2_alive;

extern volatile uint64_t g_core3_heartbeat;
extern volatile int      g_core3_alive;

/* core2/core3 は現時点で呼び出し元が無い。複数コネクションの受信を複数コアへ
 * 振り分ける scale-out で使う部品として意図的に残してある(bench/tcpbench は
 * core0+core1 の2コアで動くため配線していない)。未使用に見えても削除しないこと
 * -- 詳細は hal_smp.c の smp_boot_core2() のコメント参照。 */
int smp_boot_core2(void);
int smp_boot_core3(void);

/* 任意のコア(1..SMP_MAX_CORES-1)のワーカを起こす。smp_boot_core1/2/3 はこれの
 * 薄いラッパ。0=起動済み/成功、-1=失敗(範囲外を含む)。 */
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

#if defined(__x86_64__)
/* **core0(シェル)+ RSS で受信を配る core1..core8 の 9 本。**
 * `netmt` / `rdmacores` が最大 8 コアまで散らせる。**1 コア増やすと .bss が
 * 約 135MB 増える**(大半は tcp.c の s_priv[コア][TCP_MAX_CONNS])。.bss は
 * 起動時に VFIO が丸ごとピン留めするので、その分だけ常駐する。 */
#define SMP_MAX_CORES 9u
#else
#define SMP_MAX_CORES 2u
#endif

unsigned smp_core_index(void);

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
