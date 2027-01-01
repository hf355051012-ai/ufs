#ifndef JOB_H
#define JOB_H

#include <stdint.h>

/* ジョブの枠の数はコアの数から決まる(job_cmem。段階 29.2)。枠は全体で 1 つの置き場にあり、番地は変わらない。
 * どのコアが回すかは、コアごとの印の表(別のキャッシュ行)で持つ: コアは自分の表だけを見るので、ほかのコアのジョブの数は
 * 巡回の長さに響かない。 */

/* 眠っている(park した)ジョブを念のため step する周期。job_scheduler_tick()
 * の呼び出し回数で数える。**2 の冪であること**(マスクで判定する)。
 *
 * 起床条件を取りこぼしても必ずこの周期で拾えるので、park は「見落とすと
 * 二度と起きない」形にはならない。逆に言えば park で失われるのは最大
 * この周期ぶんの反応時間だけ(受信ループ 1 周が 60〜100ns 程度なので
 * 256 周でも 25us 前後。接続確立やタイムアウトの ms スケールに対して無害)。 */
#define JOB_IDLE_TICK_DIVISOR 256u

typedef enum {
    JOB_WAITING = 0,  /* まだ完了していない、次tickでまたstep()を呼んでほしい */
    JOB_DONE    = 1,  /* このtickで完了した(呼び出し元がJOB_DONEを返した時点でスケジューラが自動的にキューから外す) */
} job_result_t;

typedef struct job job_t;

typedef job_result_t (*job_step_fn)(job_t *self);

/* ufs: **巡回で読む欄(1 行目)と、step のたびに書く欄(2 行目)を別のキャッシュ行に置く。** 全部のコアの
 * job_scheduler_tick() が全部のジョブの in_use / pinned_core / idle を読む。網のコア(netmt N)のジョブの claimed
 * (毎 step の CAS)が同じ行にあると、ファイル側のコアの巡回が毎周その行を取り直していた(段階 10)。
 * 構造体ごと 64 バイトに揃え、隣のジョブとも行を分ける。 */
struct job {
    /* 1 行目: 立てるとき・止めるとき・眠るときだけ書く */
    int         in_use;
    int         pinned_core;
    volatile int edge;   /* 1 = 枠を作りかけ / 消しかけ(ここで止まったら空きに戻す。job_lock_fix)*/
    /* 1=眠っている。スケジューラは起床条件が立つか JOB_IDLE_TICK_DIVISOR 回に
     * 1 回になるまで step を呼ばない。**判定はロックを取らずに行う**ので、
     * 眠っているジョブのコストは 2〜3 回のロードだけになる。
     *
     * これが無いと、接続していない IO キュー(nvmet は上限ぶんジョブを
     * spawn して余りを待機させる)が毎 tick s_job_lock を 2 回取り、
     * そのキャッシュラインがコア間を往復して**受信ポーリングの周期が
     * ジョブ本数に比例して延びる**。 */
    volatile int idle;
    volatile int cancel_requested;
    job_step_fn step;   /* 次に呼ぶステップ関数 */
    void       *ctx;    /* ジョブ固有のコンテキスト(呼び出し元がstatic領域等で確保すること -- mallocなし環境) */
    /* 即時の起床条件。両方が非 NULL で値が食い違えば次の tick で必ず起こす。
     * ready-ring の head/tail を指させると「コマンドが届いた」で起きる
     * (取りこぼしても JOB_IDLE_TICK_DIVISOR で拾えるので lost wakeup は無い)。 */
    const volatile uint32_t *wake_a;
    const volatile uint32_t *wake_b;
    /* 2 行目: step を呼ぶコアが毎回書く */
    volatile int claimed __attribute__((aligned(64)));
    int         state;  /* ジョブ固有のstate(呼び出し元がswitchで解釈する、0で初期化される) */
    const char *name;   /* `jobs`コマンド等の診断表示用 */
} __attribute__((aligned(64)));

job_t *job_spawn(job_step_fn step, void *ctx, const char *name);

void job_pin_to_core(job_t *job, unsigned core);
/* 段階 12: 止まったコア from に pin されていて名前が names の 1 つのジョブを to へ移す(止まったときに step の途中だった
 * ジョブの claimed も下ろす)。戻り値 = 移した数 */
unsigned job_repin_halted(unsigned from, unsigned to, const char *const *names, unsigned n);
void     job_pinned_each(unsigned core, void (*fn)(const char *name, void *arg), void *arg);
uint32_t job_tick_count(unsigned core);
/* 段階 12: 止まったコアが戻った(そのコアの中で、ループの頭へ跳ぶ前に呼ぶ)。止まったときに tick の途中だった印を下ろす */
void job_core_rejoin(unsigned core);
job_t *job_find(job_step_fn step, const void *ctx);   /* この step・ctx のジョブ(無ければ NULL)*/
unsigned job_check(void);                              /* 自己検査: 枠と印の食い違いの数 */
/* どのコアの表にも載っていない(終わったジョブ・捨てたジョブ)*/
#define JOB_CORE_NOWHERE (~0u)
/* **止めた後の**コアに残ったジョブを捨てて、枠を返す(段階 29.2。前は載せないだけで、止めるたびに枠が 1 つ減った)。
 * 止まったコアは step の途中で止まっていてよい: 戻るときはループの頭へ跳ぶので、途中だった step の続きも、この枠への書き込みもしない */
void job_discard_halted(job_t *job);
void job_tick_reenter_begin(void);
void job_tick_reenter_end(void);
/* このコアに pin されたジョブが 1 本でもあれば 1(手の空いたワーカを眠らせる判定に使う)。 */
int job_core_has_jobs(unsigned core);

/* 自分を眠らせる / 起こす。**ジョブ自身の step() から呼ぶこと**(呼び出し中は
 * そのジョブを claim しているので、ロック無しで書いてよい)。
 * wake_a/wake_b は即時に起こしたい条件(不要なら両方 NULL)。 */
void job_park(job_t *job, const volatile uint32_t *wake_a, const volatile uint32_t *wake_b);
void job_unpark(job_t *job);

void job_scheduler_tick(void);
/* 巡回の後に呼ぶもの(コアごと。シェルの命令が待っている間も受信を回すため。段階 29.5e)*/
extern __thread void (*t_job_tick_hook)(void);

/* 現在アクティブなジョブ数。 */
unsigned job_active_count(void);

/* 指定の ctx を参照しているアクティブなジョブへ停止を要求する(戻り値=要求した数)。
 * **ジョブの ctx を作り直したりゼロクリアする前に必ず呼ぶこと。** 他コアで
 * 走っているジョブが古い ctx を触り続けると NULL を踏んで落ちる。 */
unsigned job_cancel_by_ctx(const void *ctx);

/* 指定の ctx を参照しているアクティブなジョブの数(0 になれば触ってよい)。 */
unsigned job_count_by_ctx(const void *ctx);

void job_list_dump(void);

/* park の有効/無効(`jobpark on|off`)。**0 が park を入れる前の挙動**という
 * 恒久的な陰性対照。**戻し忘れると未接続の IO キューが毎 tick 空回りする。** */
extern volatile int g_job_park_enable;

void job_park_stats_dump(void);
void job_park_stats_clear(void);
void job_cpustat_start(void);
void job_cpustat_stop(void);
void job_cpustat_dump(void);
void job_cpustat_poll(void (*fn)(void));

#endif /* JOB_H */
