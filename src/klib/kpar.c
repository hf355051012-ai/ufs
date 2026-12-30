/*=================================================================
 * klib: PI を付けながら写す仕事を手伝いのコアへ配る(段階 10 の区切り J)。
 *
 * 大きい WRITE では、ファイル側のコア 0 が要求のデータを入出力の置き場へ写しながら PI(T10-DIF の guard の CRC)を
 * 付ける仕事(kpi_copy_in)が上限になっていた(perf でコア 0 の 7 割)。これを手伝いのコアのジョブへ配る。
 *
 *   ファイル側のコア 0 : kpar_pi_copy_in() で仕事を手伝いごとのリング(書き手 1・読み手 1)へ入れ、
 *                        呼び出し側の数(left) が 0 になるのを待つ(FS は毎 step で待っている要求の条件を見る)。
 *   手伝いのコア        : ジョブ "kpar" がリングから取って kpi_copy_in を行い、left を atomic に 1 減らす。
 *
 * 写し元(受信のリングに留めた要求のデータ)と写し先(入出力の置き場)は、left が 0 になるまで呼び出し側が持つ。
 * 手伝いを立てない(kpar_start を呼ばない、`kpar 0`)ときは kpar_workers() = 0 で、呼び出し側は今までどおり自分で写す。
 * ===============================================================*/
#include "klib.h"
#include "osal.h"
#include "job.h"
#include "smp.h"
#include "kcmem.h"

#define KPAR_RING  256u          /* 2 の冪 */
#define KPAR_STEP_US 40u

typedef struct {
    void          *blk;
    const void    *data;
    volatile uint32_t *left;
    uint32_t       nblk;
    uint64_t       lba;
} kpar_task_t;

typedef struct {
    volatile uint32_t w __attribute__((aligned(64)));   /* コア 0 が書く */
    volatile uint32_t r __attribute__((aligned(64)));   /* 手伝いが書く */
    kpar_task_t       t[KPAR_RING] __attribute__((aligned(64)));
    job_t            *job;
    uint64_t          tasks, blocks;                     /* 手伝いが書く(表示だけ)*/
} kpar_q_t;

static kpar_q_t *s_q;          /* 手伝いはコアの数まで(kpar_cmem)*/
static unsigned s_cap;         /* 置き場の数 = コアの数 */
void kpar_cmem(cmem_t *m) { if (m->base) s_cap = m->ncores; CMEM(m, s_q, m->ncores, "写しの手伝いの待ち行列"); }
static unsigned s_n;           /* 立てた手伝いの数 */
static unsigned s_rr;          /* 次に入れる手伝い(コア 0 だけが使う)*/
static uint64_t s_full;        /* リングが一杯で断った数 */

static job_result_t kpar_step(job_t *self)
{
    kpar_q_t *q = (kpar_q_t *)self->ctx;
    uint32_t r = q->r;
    const uint32_t w = __atomic_load_n(&q->w, __ATOMIC_ACQUIRE);
    if (r == w) return JOB_WAITING;
    const uint64_t t0 = timer_now();
    while (r != w) {
        kpar_task_t *t = &q->t[r & (KPAR_RING - 1u)];
        volatile uint32_t *g = t->left;
        kpi_copy_in(t->blk, t->data, t->nblk, t->lba);
        q->tasks++;
        q->blocks += t->nblk;
        r++;
        __atomic_store_n(&q->r, r, __ATOMIC_RELEASE);
        __atomic_sub_fetch(g, 1u, __ATOMIC_RELEASE);   /* この後は t も g も触らない */
        if (get_us_from(t0) >= KPAR_STEP_US) break;
    }
    return JOB_WAITING;
}

int kpar_start(const unsigned *cores, unsigned n)
{
    if (s_n != 0u) return s_n == n ? 0 : -1;   /* 立て直しはしない(試作) */
    if (n > s_cap) n = s_cap;
    for (unsigned i = 0; i < n; i++) {
        kpar_q_t *q = &s_q[i];
        q->w = q->r = 0;
        q->job = job_spawn(kpar_step, q, "kpar");
        if (q->job == NULL) return -1;
        job_pin_to_core(q->job, cores[i]);
        s_n = i + 1u;
    }
    return 0;
}

unsigned kpar_workers(void) { return s_n; }

int kpar_pi_copy_in(volatile uint32_t *g, void *blk, const void *data, uint32_t nblk, uint64_t lba)
{
    if (s_n == 0u) return -1;
    for (unsigned k = 0; k < s_n; k++) {
        kpar_q_t *q = &s_q[s_rr];
        s_rr = s_rr + 1u >= s_n ? 0u : s_rr + 1u;
        const uint32_t w = q->w;
        if (w - __atomic_load_n(&q->r, __ATOMIC_ACQUIRE) >= KPAR_RING) continue;
        kpar_task_t *t = &q->t[w & (KPAR_RING - 1u)];
        t->blk = blk;
        t->data = data;
        t->left = g;
        t->nblk = nblk;
        t->lba = lba;
        __atomic_add_fetch(g, 1u, __ATOMIC_RELAXED);   /* 入れる前に数える(手伝いがすぐ減らしても負にならない)*/
        __atomic_store_n(&q->w, w + 1u, __ATOMIC_RELEASE);
        return 0;
    }
    s_full++;
    return -1;
}

void kpar_show(void)
{
    osal_log(OSAL_LOG_INFO, "kpar: 手伝い %u、リングが一杯で自分で写した %llu\n", s_n, (unsigned long long)s_full);
    for (unsigned i = 0; i < s_n; i++)
        osal_log(OSAL_LOG_INFO, "kpar-%u: 仕事 %llu、ブロック %llu、残り %u\n", i, (unsigned long long)s_q[i].tasks,
                 (unsigned long long)s_q[i].blocks, s_q[i].w - s_q[i].r);
}
