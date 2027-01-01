/*=================================================================
 * ブロック側の模擬(PLAN.md 6.1)。説明は blk_emul.h。
 *
 * 作りの約束:
 *   - 要求を受けた関数の中では cb を呼ばない(待ち行列に積むだけ)。実行と cb は "blk-emul" ジョブの step の中。
 *   - 待ち行列は 1 本の FIFO。遅延は全部の要求に同じだけ掛けるので、完了の順は受けた順と同じ。
 *   - 1 回の step は 書き込み 16 LBA / 読み出し 128 LBA / 64 件 / 25 us のどれかで区切る(大きい要求は途中で区切って
 *     次の step へ回す。PLAN.md 4.3 の 50 us)。cb の時間も step に含めて測る。
 *   - スナップショットの作成と write log の作り直しは全体を一度に写す(模擬なので区切らない。step の
 *     計測からは外す)。
 *   - 書き込みの PI は、ファイル側の klib(kpi.c、PCLMULQDQ の CRC16)とは**別の実装**(1 バイトずつの表引き)で照合する。
 * ===============================================================*/
#include "blk_emul.h"
#include "dc_ntb.h"
#include "osal.h"
#include "klib.h"
#include "uart.h"
#include "job.h"
#include "smp.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#define EV_QD_MAX        256u
/* 1 回の step の費用の上限。書き込み 1 ブロック(PI の照合 + 写し)= EV_COST_WRITE、読み出し 1 ブロック = 1。
 * Precision で書き込み 1 ブロックが約 1.7 us(表引きの CRC16 + 520 バイトの写し)だったので、書き込み 16 ブロック
 * (FS のブロック 2 個)で約 27 us、残りを cb(ファイル側の続き)に残す。大きい要求は途中で区切って次の step へ回す。
 * 2026-12-08: CRC16 を 8 バイトずつの表引きにして書き込み 1 ブロックが軽くなったので、費用の上限は粗い歯止めに下げ、
 * 区切りは主に時間(EV_STEP_US)で決める(書き込み 256 / 読み出し 512 ブロックまで)。 */
#define EV_STEP_COST     512u
#define EV_COST_WRITE    2u
/* **時間の上限**(費用の上限と両方で区切る)。Precision は cpufreq が powersave で 1.2〜4.7 GHz を動き、
 * 費用だけで区切ると遅いときに 75〜116 us の step が出た(2026-11-29)。時刻は書き込み 1 ブロックごと・
 * 読み出し 8 ブロックごとに読む(clock_gettime は約 20 ns で、書き込み 1 ブロックの 1〜2 % 程度)。 */
#define EV_STEP_US       25u
#define EV_STEP_REQS     64u
#define EV_MAX_FAIL      8u
#define EV_MAX_TORN      8u
#define EV_WL_MAX_RECS   65536u
#define EV_WL_DATA_MIB   64u
#define EV_MIRROR_BYTES  (1u << 20)

/* ---- ボリューム ---- */
typedef struct {
    int       in_use;
    uint8_t  *mem;          /* nblk * 520 */
    size_t    bytes;
    size_t    map_bytes;    /* 取ってある番地の広さ(ボリュームを大きくする分を含む。段階 16.4)*/
    uint64_t  nblk;
    /* まばらなボリューム(段階 16.3。10 PiB は 1 本の仮想アドレスに入らない): 256 MiB の区画ごとに、初めて書くときに mem の中の
     * 場所を割り当てる。触った 4 KiB の一覧を持ち、複製と再生はそこだけを写す。触っていない LBA の ref は 0 のまま */
    int       sparse;
    uint32_t *dir;          /* 区画 → mem の中の場所 + 1(0 = まだ無い)*/
    size_t    dir_bytes;
    uint32_t  nch;          /* 割り当てた区画の数 */
    uint32_t  ch_max;       /* 番地を取ってある区画の数(要る分と拡張の余りだけ。256 個を並べると番地が足りない。段階 17.1e)*/
    uint8_t  *tb;           /* 触った 4 KiB の印(1 区画 8 KiB)*/
    uint64_t *tl;           /* 触った 4 KiB の番号(LBA / 8)の並び */
    uint64_t  ntl;
    int       ro;
    int       is_snap;
    blk_vol_t parent;
    char      name[BLK_SNAP_NAME_MAX];
    uint64_t  created_ns;
    int       shm;          /* /dev/shm のファイルを写している(プロセスが落ちても残る。段階 6)*/
} ev_vol_t;

enum { OP_READ = 1, OP_WRITE, OP_FLUSH, OP_UNMAP, OP_CGET, OP_CPUT, OP_SNAP };
static const char *const s_opname[] = { "?", "read", "write", "flush", "unmap", "cget", "cput", "snap" };

typedef struct {
    uint8_t          op;
    blk_vol_t        vol;
    uint64_t         lba;
    uint64_t         nblk;
    const blk_sgl_t *sgl;      /* 呼び出し側が完了まで持つ */
    blk_done_fn      cb;
    void            *arg;
    uint64_t         t0;       /* 受けた時刻(ティック) */
    uint32_t         delay_us;
    uint32_t         mode;
    int              dirty;
    blk_cref_t      *cref;
    char             name[BLK_SNAP_NAME_MAX];
    /* 実行の途中の状態(ev_run。受けたときは 0)*/
    uint8_t          started;
    uint8_t          scanned;  /* strict の書き込み: 書く前の照合が済んだ */
    int              torn;
    int              status;
    uint64_t         n_eff;    /* 実際に扱う LBA の数(torn なら少ない)*/
    uint64_t         prog;     /* 済んだ LBA の数 */
    uint64_t         scan_prog;
    unsigned         pibad;
    int64_t          wl_idx;   /* write log の記録の番号(-1 = 記録しない)*/
    uint64_t         wl_gen;
    uint8_t          wl_begun;
    uint8_t          fin;      /* 実行は済んだ。完了はまだ呼んでいない(ev_self_step)*/
    uint8_t          sub_core; /* 要求を出したコア(完了をそこで呼ぶ。段階 12)*/
} ev_req_t;

typedef struct { uint64_t lba; uint32_t count; blk_vol_t vol; } ev_fail_t;
typedef struct { uint64_t lba; uint32_t k; blk_vol_t vol; int armed; } ev_torn_t;

/* write log の 1 件(完了した書き込み。torn は実際に書いた分だけ)*/
typedef struct {
    uint64_t seq;
    uint8_t  op;        /* OP_WRITE / OP_UNMAP / OP_CPUT */
    int      status;
    uint64_t lba;
    uint64_t nblk;
    uint64_t data_off;  /* s_wl_data の中(OP_UNMAP は使わない)*/
} ev_wlrec_t;

typedef struct {
    uint64_t submitted, completed[8], busy_rejects, einval;
    uint64_t fail_hits, torn_hits;
    uint64_t pi_err_guard, pi_err_ref, pi_rejects;
    uint64_t pi_last_lba;
    uint64_t steps, steps_over50, step_max_us, split, time_cut;
    uint64_t step_hist[6];   /* <5 <10 <20 <50 <100 >=100 us */
    uint64_t ic_send_nopeer, mirror_writes, mirror_bytes, fences, mirror_pending;
    uint64_t mirror_applied, mirror_overflow;
    uint64_t ic_sends, ic_mirror_lost, ic_fence_fail;   /* 段階 13.2(NTB の模擬)*/
} ev_stat_t;

static ev_vol_t   s_vol[BLKEMUL_MAX_VOLS];
static ev_req_t   s_q[EV_QD_MAX];
static unsigned   s_q_head, s_q_count;
static unsigned   s_q_cap = EV_QD_MAX;
static smp_spinlock_t s_lock;
static volatile uint32_t s_delay_us;
/* **完了の順の入れ替え**(`blkemul reorder <最大 us> [種]`): 受けた要求ごとに 0〜最大 us の乱数の遅れを足し、
 * 期限の来たものから(受けた順ではなく)実行して完了させる。書き込みの中身が載るのも write log に載るのも完了の順。
 * 0 = 入れ替えない(受けた順。既定)。 */
static volatile uint32_t s_reorder_us;
static uint32_t s_reorder_rng = 0x9E3779B9u;
static int s_active = -1;          /* 入れ替えのとき、途中まで実行した要求の位置(待ち行列の中の物理の番号)*/
static uint64_t s_reorder_overtakes;   /* 先に受けた要求より先に完了した回数 */
static ev_fail_t  s_fail[EV_MAX_FAIL];
static ev_torn_t  s_torn[EV_MAX_TORN];
static int        s_pistrict;
/* 書き込みの PI をブロック側でも照合するか(`blkemul picheck on|off`、既定 off)。PI はファイル側が付けて渡し
 * (kpi_copy_in / kpi_gen)、読むときにファイル側と fsck が照合するので、ここを飛ばしても壊れた PI は見つかる。
 * 失うのは「別の実装でも照合する」ことだけなので、模擬の自己検査と pistrict on のときは照合する。
 * 2026-12-08: 照合が書き込みの上限を作っていた(knfsd / Samba との比べ、段階 10 の区切り G・H)ので既定を off にした。 */
static int        s_picheck;
/* 書き込みをボリュームの置き場へ写すとき、キャッシュを通さずに書くか(`blkemul nt on|off`、既定 on。段階 10 の区切り R)。
 * ボリュームの置き場はすぐには読まれないので、ふつうの写しでは書く前に行を読み込む(RFO)ぶんメモリの読みが 1 回余計で、
 * L3 も追い出す。p5820 はメモリが 2 チャネルしかなく、大きい I/O の上限(約 3.6 GB/s)はメモリの帯域だった。
 * movnti で書き、要求の完了を返す前に sfence で書き終わりを揃える(完了の cb は別のコアで、CGET はボリュームを直に読む)。 */
static int        s_nt = 1;
static ev_stat_t  s_st;
/* 要求を出したコアがその場で実行する形(段階 29.5e、`blkcore self`)。ブロック側の製品はファイル側と同じコアで回る(D8)ので、
 * 模擬も 1 つのコアに集めず、READ・WRITE・UNMAP はコアごとの待ち行列(書き手も読み手もそのコアだけ。ロックは無い)で進める。
 * 注入・遅れ・順の入れ替え・write log・2 台で分け合う領域を使っている間と、ほかの要求は、前からの待ち行列 s_q を
 * s_exec_core が実行する(同時に出ている要求の間に順番の約束は無いので、2 つの道に分かれてよい)。
 * コアが止まったら、op_core_fence() を呼んだコアが、始めていた要求を終わらせて残りを捨てる。 */
typedef struct {
    ev_req_t *q;               /* EV_QD_MAX 個 */
    volatile uint32_t head, n;
    ev_stat_t st;              /* このコアの分の統計(表示で足す)*/
    job_t    *job;
} __attribute__((aligned(64))) ev_self_t;
static ev_self_t s_self[SMP_MAX_CORES];
static volatile int s_self_on;
static volatile int s_inj;     /* fail / torn の注入を入れた(clear まで)*/
static __thread ev_stat_t *t_st;
#define ST (t_st ? t_st : &s_st)

/* 1 LBA(520 バイト、8 バイト境界)をキャッシュを通さずに写す。 */
static inline void ev_copy_nt(uint8_t *dst, const uint8_t *src)
{
    long long *d = (long long *)(void *)dst;
    const long long *s = (const long long *)(const void *)src;
    for (unsigned i = 0; i < BLK_LBA_STRIDE / 8u; i++) __builtin_ia32_movnti64(d + i, s[i]);
}
static job_t     *s_job;
/* 実行と完了のコア(SMP、段階 10)。同じなら実行のジョブがその場で cb を呼ぶ(前と同じ)。違えば完了を s_cq へ積み、
 * done_core のジョブ s_djob が cb を呼ぶ。s_cq は書き手 1 つ(実行のコア)・読み手 1 つ(done_core)。
 * 中身のある数(s_q + s_cq)は s_q_cap を超えない(ev_submit が両方を数える)ので、EV_QD_MAX 個で溢れない */
/* 段階 12: 完了は要求を出したコアの待ち行列へ(そのコアに完了のジョブがあれば。無ければ done_core)。
 * FS のノードはコアごとに状態を持つので、別のコアで cb を呼ぶと壊れる */
typedef struct { blk_done_fn cb; void *arg; int status; } ev_cq_t;
typedef struct {
    volatile uint32_t w __attribute__((aligned(64)));
    volatile uint32_t r __attribute__((aligned(64)));
    ev_cq_t e[EV_QD_MAX];
} ev_cqc_t;
static ev_cqc_t           s_cqc[SMP_MAX_CORES];
static unsigned           s_done_core, s_exec_core;
static job_t             *s_djob[SMP_MAX_CORES];
static volatile uint64_t  s_fenced;          /* 締め出したコアのビット(段階 12)*/
static uint64_t           s_fence_drops, s_fence_rejects;
static inline uint32_t ev_cq_n(void)
{
    uint32_t n = 0;
    for (unsigned c = 0; c < smp_ncores(); c++)
        n += __atomic_load_n(&s_cqc[c].w, __ATOMIC_ACQUIRE) - __atomic_load_n(&s_cqc[c].r, __ATOMIC_ACQUIRE);
    return n;
}
static inline unsigned ev_done_target(unsigned sub) { return (sub < smp_ncores() && s_djob[sub]) ? sub : s_done_core; }
static uint8_t    s_mirror[EV_MIRROR_BYTES] __attribute__((aligned(64)));   /* 自分の側(プロセスの中。落ちると消える)*/
/* 相方の側の代わり(段階 6): /dev/shm のファイル。ic_mirror_write は溜めるだけで、ic_fence で初めてここへ写す
 * (ダミーリードより後のライトは落ちたときに消える = ダミーリードを忘れた箇所が分かる)。起動時は自分の側をここから作る */
#define EV_SHM_DIR "/dev/shm"
static uint8_t   *s_peer;
#define EV_PEND_RECS 4096u
static struct { uint32_t off, len, data; } s_pend[EV_PEND_RECS];
static uint8_t    s_pend_data[EV_MIRROR_BYTES];
static uint32_t   s_pend_n, s_pend_used;
static int64_t    s_crash_after = -1;   /* 0 になったら次の書き込みを始める前に落ちる(`blkemul crash after <n>`)*/

static int         s_wl_on;
static blk_vol_t   s_wl_vol;
static uint8_t    *s_wl_base;      /* log を始めた時点のボリュームの写し */
static size_t      s_wl_base_bytes;
static size_t      s_wl_base_map;       /* s_wl_base の大きさ(まばらなボリュームは触った所だけを詰めて持つ)*/
static uint64_t   *s_wl_bl;             /* まばらなボリューム: 詰めた 4 KiB の番号の並び */
static uint64_t    s_wl_bn;
static ev_wlrec_t *s_wl_rec;
static uint8_t    *s_wl_data;
static uint64_t    s_wl_n, s_wl_data_used, s_wl_seq;
static int         s_wl_overflow;

/*=================================================================
 * 1 バイトずつ(表引き)の CRC16(T10-DIF、多項式 0x8BB7、初期値 0)。**klib / crc16t10.c
 * (PCLMULQDQ の畳み込み)とは別の実装**(ファイル側の PI の付け間違いを、ファイル側の照合とは
 * 別の実装で捕まえる。PLAN.md 6.1)。表は 1 ビットずつの定義(ev_crc16_bitwise)から作る。
 * 1 ビットずつのままだと 4 KiB で約 30 us かかり、模擬の step が 50 us に迫った(2026-11-29、Precision)。
 * ===============================================================*/
static uint16_t ev_crc16_bitwise(const uint8_t *p, size_t n)
{
    uint16_t crc = 0;
    while (n--) {
        crc ^= (uint16_t)((uint16_t)*p++ << 8);
        for (int b = 0; b < 8; b++)
            crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x8BB7u) : (uint16_t)(crc << 1);
    }
    return crc;
}

/* 8 バイトずつの表引き(slice-by-8)。s_crc16_tab[k][x] = バイト x の後に 0 が k バイト続く並びの CRC(初期値 0)。
 * CRC は線形なので、8 バイトの塊の CRC は各バイトの寄与の xor。頭の 2 バイトに前の crc を混ぜる。
 * 1 バイトずつの表引きでは 1 ブロック(512 バイト)に約 1 us かかり、模擬の書き込みが約 430 MiB/s で頭打ちになって
 * ファイル側の速さを測れなかった(2026-12-08、段階 10 の knfsd / Samba との比べ)。 */
static uint16_t s_crc16_tab[8][256];
static void ev_crc16_init(void)
{
    for (unsigned i = 0; i < 256u; i++) {
        uint16_t c = (uint16_t)(i << 8);
        for (int b = 0; b < 8; b++) c = (c & 0x8000u) ? (uint16_t)((c << 1) ^ 0x8BB7u) : (uint16_t)(c << 1);
        s_crc16_tab[0][i] = c;
    }
    for (unsigned k = 1; k < 8u; k++)
        for (unsigned i = 0; i < 256u; i++) {
            const uint16_t p = s_crc16_tab[k - 1][i];
            s_crc16_tab[k][i] = (uint16_t)((p << 8) ^ s_crc16_tab[0][p >> 8]);
        }
}

static uint16_t ev_crc16(const uint8_t *p, size_t n)
{
    uint16_t crc = 0;
    while (n >= 8u) {
        crc = (uint16_t)(s_crc16_tab[7][p[0] ^ (crc >> 8)] ^ s_crc16_tab[6][p[1] ^ (crc & 0xFFu)] ^
                         s_crc16_tab[5][p[2]] ^ s_crc16_tab[4][p[3]] ^ s_crc16_tab[3][p[4]] ^
                         s_crc16_tab[2][p[5]] ^ s_crc16_tab[1][p[6]] ^ s_crc16_tab[0][p[7]]);
        p += 8;
        n -= 8u;
    }
    while (n--) crc = (uint16_t)((crc << 8) ^ s_crc16_tab[0][((crc >> 8) ^ *p++) & 0xFFu]);
    return crc;
}

#define EV_CH_SHIFT  19u                                   /* 1 区画 = 2^19 LBA = 256 MiB */
#define EV_CH_LBAS   (1ull << EV_CH_SHIFT)
#define EV_CH_BYTES  ((size_t)EV_CH_LBAS * BLK_LBA_STRIDE)
#define EV_CH_MAX    65536u                                 /* 1 ボリュームの区画の上限(10 PiB の AG の先頭が 41,283 個)*/
#define EV_CH_TB     ((size_t)EV_CH_LBAS / 64u)
#define EV_TL_MAX    (1ull << 24)                           /* 触れる 4 KiB の数の上限(64 GiB)*/
static uint8_t s_ev_none[BLK_LBA_STRIDE] __attribute__((aligned(64)));   /* 実体の無い LBA(読むだけ)*/
/* 1 LBA の置き場(読むだけ。まばらなボリュームで実体が無ければ 0 の並び)*/
static inline uint8_t *ev_blk(const ev_vol_t *v, uint64_t lba)
{
    if (v->dir == NULL) return v->mem + lba * BLK_LBA_STRIDE;
    const uint32_t ch = v->dir[lba >> EV_CH_SHIFT];
    return ch ? v->mem + (size_t)(ch - 1u) * EV_CH_BYTES + (size_t)(lba & (EV_CH_LBAS - 1u)) * BLK_LBA_STRIDE : s_ev_none;
}
/* 書くための置き場(まばらなボリュームなら実体を割り当てて、触った印を付ける)*/
static smp_spinlock_t s_sp;
static uint8_t *ev_blk_w(ev_vol_t *v, uint64_t lba)
{
    if (v->dir == NULL) return v->mem + lba * BLK_LBA_STRIDE;
    uint32_t *d = &v->dir[lba >> EV_CH_SHIFT];
    const uint32_t o = (uint32_t)(lba & (EV_CH_LBAS - 1u)) >> 3;
    uint32_t c = __atomic_load_n(d, __ATOMIC_ACQUIRE);
    if (c != 0 && (__atomic_load_n(&v->tb[(size_t)(c - 1u) * EV_CH_TB + (o >> 3)], __ATOMIC_ACQUIRE) >> (o & 7u) & 1u)) goto have;
    smp_spin_lock(&s_sp);
    if (*d == 0) {
        if (v->nch >= v->ch_max) { uart_printf("[blkemul] !! まばらなボリュームの区画を使い切った\n"); uart_flush(); _exit(3); }
        __atomic_store_n(d, ++v->nch, __ATOMIC_RELEASE);
    }
    c = *d;
    uint8_t *t = &v->tb[(size_t)(*d - 1u) * EV_CH_TB + (o >> 3)];
    if (!(*t & (1u << (o & 7u)))) {
        if (v->ntl >= EV_TL_MAX) { uart_printf("[blkemul] !! まばらなボリュームに触れる量を使い切った\n"); uart_flush(); _exit(3); }
        v->tl[v->ntl++] = lba >> 3;
        __atomic_store_n(t, (uint8_t)(*t | (1u << (o & 7u))), __ATOMIC_RELEASE);
    }
    smp_spin_unlock(&s_sp);
have:
    return v->mem + (size_t)(c - 1u) * EV_CH_BYTES + (size_t)(lba & (EV_CH_LBAS - 1u)) * BLK_LBA_STRIDE;
}

/* 「書いていない」ブロック: データ 0、guard 0(0 の並びの CRC16 は 0)、app 0、ref = LBA */
static void ev_set_zero(uint8_t *blk, uint64_t lba)
{
    memset(blk, 0, BLK_LBA_STRIDE);
    kst_be32(blk + BLK_LBA_DATA + 4, (uint32_t)lba);
}

/* 照合: 0 = 合う、1 = guard、2 = ref */
static int ev_pi_bad(const uint8_t *blk, uint64_t lba)
{
    const uint8_t *pi = blk + BLK_LBA_DATA;
    if (kld_be16(pi) != ev_crc16(blk, BLK_LBA_DATA)) return 1;
    if (kld_be32(pi + 4) != (uint32_t)lba) return 2;
    return 0;
}

/* ---- /dev/shm(段階 6: プロセスが落ちても残るボリュームと写しの領域)----
 * 戻り値: 写した先頭、*had = 同じ大きさのファイルが既にあった */
/* 置き場(既定 /dev/shm。環境変数 UFS_SHM_DIR で変える: 自己試験が常駐の ufs と取り合わないように)*/
static const char *ev_shm_dir(void)
{
    const char *d = getenv("UFS_SHM_DIR");
    return d && *d ? d : EV_SHM_DIR;
}

/* ---- 段階 13: 2 台のコントローラで分け合うブロック側(ivshmem)----
 * UFS_DC_SHARED = 共有の領域(VM の中では ivshmem の BAR2 の sysfs の resource2、ホストでは /dev/shm/ufs_dc_shared)、
 * UFS_DC_ID = 自分のコントローラの番号(0 / 1)。置くと、ボリュームと写しの領域を /dev/shm の代わりにこの領域から名前で取る
 * (写しの領域はコントローラごとに "ufs_mirror<ID>")。頭(2 MiB)の作りは tools/dc_watch.py と同じ:
 *   0: magic、8: 割り当ての錠、16: 大きさ、24: 次に割り当てる位置
 *   64 + 64*k: コントローラ k の欄(心拍 / 起動の世代 / 締め出した世代 / 知らせの番号・種類・引数)
 *   256 + 48*i: 名前の表(名前 32 バイト、位置、大きさ)
 * 締め出し: 見張り(ブロック側の役)が欄の「締め出した世代」に死んだ世代を書く。自分の世代と同じなら、要求を全部断る
 * (始めていた書き込みも次の単位で打ち切る)。新しく起動した ufs は世代が上がるので、締め出されない。 */
#define DC_MAGIC     0x3148534344534655ull   /* "UFSDCSH1" */
#define DC_HDR_BYTES (2u << 20)
#define DC_NENT      32u
typedef struct {
    volatile uint64_t hb, inc, fence_inc;
    volatile uint32_t ev_seq, ev_type;
    volatile uint64_t ev_arg;
    uint64_t pad[3];
} dc_ctl_t;
typedef struct { char name[32]; uint64_t off, bytes; } dc_ent_t;
typedef struct {
    uint64_t magic;
    volatile uint32_t lock, ver;
    uint64_t size, next;
    uint64_t pad[4];
    dc_ctl_t ctl[2];
    uint8_t  pad2[256 - 64 - 2 * sizeof(dc_ctl_t)];
    dc_ent_t ent[DC_NENT];
} dc_hdr_t;
_Static_assert(sizeof(dc_ctl_t) == 64, "dc_ctl_t");
_Static_assert(__builtin_offsetof(dc_hdr_t, ent) == 256, "dc_hdr_t");
static dc_hdr_t *s_dc;            /* NULL = 分け合わない(今までどおり /dev/shm)*/
static unsigned  s_dc_id;
static uint64_t  s_dc_inc;        /* 自分の起動の世代 */
static uint32_t  s_dc_ev_seen;
static uint64_t  s_dc_hb_t;
static uint64_t  s_dc_rejects, s_dc_events;

static int dc_fenced(void) { return s_dc != NULL && s_dc->ctl[s_dc_id].fence_inc == s_dc_inc; }

/* 段階 13.2: NTB の模擬(dc_ntb.c)が使う。頭の 4 KiB から、コントローラごとに 512 バイトの交換の欄 */
int      blk_emul_dc_on(void) { return s_dc != NULL; }
unsigned blk_emul_dc_id(void) { return s_dc_id; }
uint64_t blk_emul_dc_inc(void) { return s_dc_inc; }
void    *blk_emul_dc_area(unsigned k) { return s_dc ? (uint8_t *)s_dc + 4096u + 512u * (k & 1u) : NULL; }

static int dc_attach(void)
{
    const char *spec = getenv("UFS_DC_SHARED"), *ids = getenv("UFS_DC_ID");
    if (spec == NULL || !*spec) return 0;
    if (ids == NULL || (*ids != '0' && *ids != '1')) { uart_printf("[dc] UFS_DC_ID が 0 / 1 でない\n"); return -1; }
    /* 「ファイル」か「ファイル@位置+大きさ」(VM の中の /dev/mem。共有の領域を RAM の予約した範囲として見せる形)*/
    char path[160];
    snprintf(path, sizeof(path), "%s", spec);
    off_t off = 0;
    size_t bytes = 0;
    char *at = strchr(path, '@');
    if (at != NULL) {
        *at = '\0';
        char *e = NULL;
        off = (off_t)strtoull(at + 1, &e, 0);
        if (e == NULL || *e != '+') { uart_printf("[dc] UFS_DC_SHARED が読めない: %s\n", spec); return -1; }
        bytes = (size_t)strtoull(e + 1, NULL, 0);
    }
    const int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) { uart_printf("[dc] %s を開けない\n", path); return -1; }
    struct stat st;
    if (bytes == 0 && fstat(fd, &st) == 0) bytes = (size_t)st.st_size;
    if (bytes == 0) { close(fd); uart_printf("[dc] %s の大きさが分からない\n", path); return -1; }
    void *m = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, off);
    close(fd);
    if (m == MAP_FAILED) { uart_printf("[dc] %s を写せない\n", path); return -1; }
    dc_hdr_t *h = (dc_hdr_t *)m;
    if (h->magic != DC_MAGIC || h->size != bytes) {
        uart_printf("[dc] 共有の領域の頭が無い(magic %llx、大きさ %llu / %llu。tools/dc_watch.py init で作る)\n",
                    (unsigned long long)h->magic, (unsigned long long)h->size, (unsigned long long)bytes);
        munmap(m, bytes); return -1;
    }
    s_dc = h;
    s_dc_id = (unsigned)(*ids - '0');
    s_dc_inc = __atomic_add_fetch(&h->ctl[s_dc_id].inc, 1u, __ATOMIC_ACQ_REL);
    s_dc_ev_seen = h->ctl[s_dc_id].ev_seq;
    /* 心拍はジョブの巡回が始まってから(dc_poll)。ここで進めると、NIC の立ち上げの数秒の間に見張りが「死んだ」と見る */
    uart_printf("[dc] 共有の領域 %s(%llu MiB)、コントローラ %u、起動の世代 %llu\n", spec, (unsigned long long)(bytes >> 20), s_dc_id,
                (unsigned long long)s_dc_inc);
    return 0;
}

/* 名前で取る。同じ名前・大きさがあればそれ(*had = 1)、無ければ末尾に足す。消すことはしない */
static void *dc_map(const char *name, size_t bytes, int *had)
{
    dc_hdr_t *h = s_dc;
    *had = 0;
    while (__atomic_exchange_n(&h->lock, 1u, __ATOMIC_ACQUIRE)) { }
    void *r = NULL;
    unsigned i;
    for (i = 0; i < DC_NENT && h->ent[i].name[0]; i++) {
        if (strncmp(h->ent[i].name, name, sizeof(h->ent[i].name)) != 0) continue;
        if (h->ent[i].bytes == bytes) { r = (uint8_t *)h + h->ent[i].off; *had = 1; }
        else uart_printf("[dc] %s の大きさが違う(%llu / %llu)\n", name, (unsigned long long)h->ent[i].bytes, (unsigned long long)bytes);
        goto out;
    }
    if (i < DC_NENT && h->next + bytes <= h->size) {
        snprintf(h->ent[i].name, sizeof(h->ent[i].name), "%s", name);
        h->ent[i].off = h->next;
        h->ent[i].bytes = bytes;
        h->next = (h->next + bytes + (2u << 20) - 1u) & ~(uint64_t)((2u << 20) - 1u);
        r = (uint8_t *)h + h->ent[i].off;
        memset(r, 0, bytes);
    } else {
        uart_printf("[dc] %s(%llu バイト)を置く場所が無い\n", name, (unsigned long long)bytes);
    }
out:
    __atomic_store_n(&h->lock, 0u, __ATOMIC_RELEASE);
    return r;
}

/* step ごと: 心拍(1 ms ごと)と、見張りからの知らせ */
static void dc_poll(void)
{
    if (s_dc == NULL) return;
    const uint64_t now = timer_now();
    if (now - s_dc_hb_t >= timer_freq() / 1000u) { s_dc_hb_t = now; s_dc->ctl[s_dc_id].hb++; }
    const uint32_t seq = __atomic_load_n(&s_dc->ctl[s_dc_id].ev_seq, __ATOMIC_ACQUIRE);
    if (seq == s_dc_ev_seen) return;
    s_dc_ev_seen = seq;
    s_dc_events++;
    ufs_event_t ev = { s_dc->ctl[s_dc_id].ev_type, 0, s_dc->ctl[s_dc_id].ev_arg };
    uart_printf("[dc] 見張りからの知らせ: %s(コントローラ %llu)\n",
                ev.type == UFS_EV_PEER_DOWN ? "相方の死" : ev.type == UFS_EV_PEER_UP ? "相方の復帰" : "?", (unsigned long long)ev.arg);
    ufs_event(&ev);
}

#define EV_GROW ((size_t)4 << 30)   /* まばらでないボリュームを大きくできる分 */
static void *ev_shm_map(const char *name, size_t bytes, size_t extra, int *had)
{
    if (s_dc != NULL) {
        char nm[32];
        if (!strcmp(name, "ufs_mirror")) { snprintf(nm, sizeof(nm), "ufs_mirror%u", s_dc_id); name = nm; }
        return dc_map(name, bytes, had);
    }
    char path[160];
    snprintf(path, sizeof(path), "%s/%s", ev_shm_dir(), name);
    *had = 0;
    const int fd = open(path, O_RDWR | O_CREAT, 0600);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) == 0 && (size_t)st.st_size == bytes) *had = 1;
    else if (ftruncate(fd, 0) != 0 || ftruncate(fd, (off_t)bytes) != 0) { close(fd); return NULL; }
    void *m = mmap(NULL, bytes + extra, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_NORESERVE, fd, 0);
    close(fd);
    return m == MAP_FAILED ? NULL : m;
}

static void ev_shm_unlink(const char *name)
{
    if (s_dc != NULL) return;   /* 分け合う領域は消さない(同じ名前・大きさで作り直すと同じ場所を使う)*/
    char path[160];
    snprintf(path, sizeof(path), "%s/%s", ev_shm_dir(), name);
    (void)unlink(path);
}

/* /dev/shm に置くボリューム。同じ大きさのものが残っていればそのまま使う(1)、新しく作れば 0、失敗は負 */
static int ev_vol_create_shm(blk_vol_t id, uint64_t nblk)
{
    if (id == 0 || id >= BLKEMUL_MAX_VOLS || nblk == 0 || s_vol[id].in_use) return -1;
    const size_t bytes = (size_t)nblk * BLK_LBA_STRIDE;
    char name[32];
    snprintf(name, sizeof(name), "ufs_vol%u", (unsigned)id);
    int had = 0;
    uint8_t *m = (uint8_t *)ev_shm_map(name, bytes, EV_GROW, &had);
    if (m == NULL) return -1;
    ev_vol_t *v = &s_vol[id];
    memset(v, 0, sizeof(*v));
    v->mem = m;
    v->bytes = bytes;
    v->nblk = nblk;
    v->parent = id;
    v->created_ns = osal_wallclock_ns();
    v->shm = 1;
    v->map_bytes = s_dc != NULL ? bytes : bytes + EV_GROW;
    if (!had) for (uint64_t l = 0; l < nblk; l++) kst_be32(v->mem + l * BLK_LBA_STRIDE + BLK_LBA_DATA + 4, (uint32_t)l);
    v->in_use = 1;
    return had;
}

/* ---- ボリュームの作成・削除 ---- */
static void *ev_map(size_t bytes)
{
    void *m = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return m == MAP_FAILED ? NULL : m;
}
static void ev_unmap_all(ev_vol_t *v)
{
    if (v->mem) munmap(v->mem, v->dir || v->sparse ? (size_t)v->ch_max * EV_CH_BYTES : v->map_bytes);
    if (v->dir) munmap(v->dir, v->dir_bytes);
    if (v->tb) munmap(v->tb, (size_t)v->ch_max * EV_CH_TB);
    if (v->tl) munmap(v->tl, (size_t)EV_TL_MAX * 8u);
}
static int ev_vol_create_ex(blk_vol_t id, uint64_t nblk, int sparse)
{
    if (id >= BLKEMUL_MAX_VOLS || nblk == 0 || s_vol[id].in_use) return -1;
    const size_t bytes = (size_t)nblk * BLK_LBA_STRIDE;
    ev_vol_t *v = &s_vol[id];
    memset(v, 0, sizeof(*v));
    v->sparse = sparse;
    v->bytes = bytes;
    v->map_bytes = bytes + EV_GROW;
    /* 拡張の余り: 若い番号は 1 TiB(fsresize が AG を 3,000 個足す)、ほかは 64 GiB(FS 256 個の試験)*/
    const uint64_t ch = ((nblk + EV_CH_LBAS - 1u) >> EV_CH_SHIFT) + (id < 16u ? 4096u : 256u);
    v->ch_max = ch < EV_CH_MAX ? (uint32_t)ch : EV_CH_MAX;
    v->mem = (uint8_t *)ev_map(sparse ? (size_t)v->ch_max * EV_CH_BYTES : v->map_bytes);
    if (sparse) {
        v->dir_bytes = (size_t)((nblk + EV_CH_LBAS - 1u) >> EV_CH_SHIFT) * 4u;
        if (v->dir_bytes < ((size_t)256 << 20)) v->dir_bytes = (size_t)256 << 20;   /* 16 PiB まで大きくできる(番地だけ取る)*/
        v->dir = (uint32_t *)ev_map(v->dir_bytes);
        v->tb = (uint8_t *)ev_map((size_t)v->ch_max * EV_CH_TB);
        v->tl = (uint64_t *)ev_map((size_t)EV_TL_MAX * 8u);
    }
    if (v->mem == NULL || (sparse && (v->dir == NULL || v->tb == NULL || v->tl == NULL))) {
        ev_unmap_all(v);
        memset(v, 0, sizeof(*v));
        return -1;
    }
    /* 2 MiB のページで受けると、4 KiB 触るたびに 2 MiB 使う */
    if (sparse) (void)madvise(v->mem, (size_t)v->ch_max * EV_CH_BYTES, MADV_NOHUGEPAGE);
    v->nblk = nblk;
    v->parent = id;
    v->created_ns = osal_wallclock_ns();
    if (!sparse) for (uint64_t l = 0; l < nblk; l++) kst_be32(v->mem + l * BLK_LBA_STRIDE + BLK_LBA_DATA + 4, (uint32_t)l);
    v->in_use = 1;
    return 0;
}
static int ev_vol_grow(blk_vol_t id, uint64_t nblk)
{
    if (id >= BLKEMUL_MAX_VOLS || !s_vol[id].in_use || nblk < s_vol[id].nblk) return -1;
    ev_vol_t *v = &s_vol[id];
    const size_t bytes = (size_t)nblk * BLK_LBA_STRIDE;
    if (v->sparse ? ((nblk + EV_CH_LBAS - 1u) >> EV_CH_SHIFT) * 4u > v->dir_bytes : bytes > v->map_bytes) return -1;
    if (v->shm) {
        char path[160];
        snprintf(path, sizeof(path), "%s/ufs_vol%u", ev_shm_dir(), (unsigned)id);
        if (s_dc != NULL || truncate(path, (off_t)bytes) != 0) return -1;
    }
    if (!v->sparse) for (uint64_t l = v->nblk; l < nblk; l++) kst_be32(v->mem + l * BLK_LBA_STRIDE + BLK_LBA_DATA + 4, (uint32_t)l);
    v->bytes = bytes;
    __atomic_store_n(&v->nblk, nblk, __ATOMIC_RELEASE);
    return 0;
}
/* 中身を写す(同じ大きさ・同じ種類)。まばらなら、写し先の触った所を消してから、元の触った所だけを写す */
static int ev_vol_copy(ev_vol_t *d, const ev_vol_t *a)
{
    if (d->bytes != a->bytes || d->sparse != a->sparse) return -1;
    if (!a->sparse) { memcpy(d->mem, a->mem, a->bytes); return 0; }
    for (uint64_t i = 0; i < d->ntl; i++) memset(ev_blk_w(d, d->tl[i] << 3), 0, 8u * BLK_LBA_STRIDE);
    for (uint64_t i = 0; i < a->ntl; i++) memcpy(ev_blk_w(d, a->tl[i] << 3), ev_blk(a, a->tl[i] << 3), 8u * BLK_LBA_STRIDE);
    return 0;
}
static int ev_vol_create(blk_vol_t id, uint64_t nblk) { return ev_vol_create_ex(id, nblk, 0); }
/* まばらなボリュームで、まだ触っていない LBA か(書いた LBA の ref は 0 にならない。下 32 ビットが 0 の LBA は同じ形なので見なくてよい)*/
static inline int ev_untouched(const ev_vol_t *v, const uint8_t *blk, uint64_t lba)
{
    return v->sparse && (uint32_t)lba != 0u && kld_be32(blk + BLK_LBA_DATA + 4) == 0u;
}

static void ev_vol_delete(blk_vol_t id)
{
    if (id >= BLKEMUL_MAX_VOLS || !s_vol[id].in_use) return;
    ev_unmap_all(&s_vol[id]);
    if (s_vol[id].shm) {
        char name[32];
        snprintf(name, sizeof(name), "ufs_vol%u", (unsigned)id);
        ev_shm_unlink(name);
    }
    memset(&s_vol[id], 0, sizeof(s_vol[id]));
}

static int ev_free_slot(void)
{
    for (unsigned i = 1; i < BLKEMUL_MAX_VOLS; i++)
        if (!s_vol[i].in_use) return (int)i;
    return -1;
}

static ev_vol_t *ev_vol(blk_vol_t v)
{
    return (v < BLKEMUL_MAX_VOLS && s_vol[v].in_use) ? &s_vol[v] : NULL;
}

/* ---- SGL ---- */
static int ev_sgl_ok(const blk_sgl_t *s, uint64_t nblk)
{
    if (s == NULL || s->sge == NULL || s->n == 0) return 0;
    uint64_t tot = 0;
    for (uint32_t i = 0; i < s->n; i++) {
        if (s->sge[i].addr == NULL || s->sge[i].len % BLK_LBA_STRIDE) return 0;
        tot += s->sge[i].len;
    }
    return tot >= nblk * BLK_LBA_STRIDE;
}

/* i 番目のブロックの先頭(各 sge は 520 の倍数なのでブロックは跨がない) */
static uint8_t *ev_sgl_blk(const blk_sgl_t *s, uint64_t i)
{
    uint64_t off = i * BLK_LBA_STRIDE;
    for (uint32_t k = 0; k < s->n; k++) {
        if (off < s->sge[k].len) return (uint8_t *)s->sge[k].addr + off;
        off -= s->sge[k].len;
    }
    return NULL;
}

/* ---- write log ----
 * 実行は待ち行列の先頭の 1 件ずつなので、記録の途中のものは常に 1 件だけ(番号 s_wl_n)。
 * begin でデータの場所を取り、put で 1 ブロックずつ写し(区切られた step をまたいでよい)、end で数に入れる。
 * 「k 番目までの像」に入るのは end まで済んだもの(= 完了した書き込み)だけ。
 * 失敗した書き込み(fail / EROFS / strict で断った)は begin しないので記録されない。 */
static uint64_t s_wl_gen;   /* log on のたびに増やす(古い記録の途中のものを捨てる)*/

static int64_t ev_wl_begin(uint8_t op, blk_vol_t vol, uint64_t lba, uint64_t nblk, uint64_t *gen)
{
    *gen = s_wl_gen;
    if (!s_wl_on || vol != s_wl_vol || s_wl_overflow) return -1;
    const uint64_t need = (op == OP_UNMAP) ? 0 : nblk * BLK_LBA_STRIDE;
    if (s_wl_n >= EV_WL_MAX_RECS || s_wl_data_used + need > (uint64_t)EV_WL_DATA_MIB << 20) {
        s_wl_overflow = 1;
        uart_printf("[blkemul] write log が溢れた(%llu 件)。以後は記録しない\n", (unsigned long long)s_wl_n);
        return -1;
    }
    ev_wlrec_t *r = &s_wl_rec[s_wl_n];
    r->seq = s_wl_seq + 1u;
    r->op = op;
    r->status = 0;
    r->lba = lba;
    r->nblk = nblk;
    r->data_off = s_wl_data_used;
    s_wl_data_used += need;
    return (int64_t)s_wl_n;
}

static void ev_wl_put(int64_t idx, uint64_t gen, uint64_t i, const uint8_t *blk)
{
    if (idx < 0 || gen != s_wl_gen || (uint64_t)idx != s_wl_n) return;
    memcpy(s_wl_data + s_wl_rec[idx].data_off + i * BLK_LBA_STRIDE, blk, BLK_LBA_STRIDE);
}

static void ev_wl_end(int64_t idx, uint64_t gen, int status)
{
    if (idx < 0 || gen != s_wl_gen || (uint64_t)idx != s_wl_n) return;
    s_wl_rec[idx].status = status;
    s_wl_seq++;
    s_wl_n++;
}

static int ev_wl_alloc(void)
{
    if (s_wl_rec != NULL) return 0;
    void *r = mmap(NULL, sizeof(ev_wlrec_t) * EV_WL_MAX_RECS, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    void *d = mmap(NULL, (size_t)EV_WL_DATA_MIB << 20, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (r == MAP_FAILED || d == MAP_FAILED) return -1;
    s_wl_rec = (ev_wlrec_t *)r;
    s_wl_data = (uint8_t *)d;
    return 0;
}

static int ev_wl_start(blk_vol_t vol)
{
    ev_vol_t *v = ev_vol(vol);
    if (v == NULL || ev_wl_alloc() != 0) return -1;
    if (s_wl_base) munmap(s_wl_base, s_wl_base_map);
    if (s_wl_bl) munmap(s_wl_bl, (size_t)s_wl_bn * 8u);
    s_wl_bl = NULL;
    s_wl_bn = v->ntl;
    s_wl_base_bytes = v->bytes;
    s_wl_base_map = v->sparse ? (size_t)(v->ntl ? v->ntl : 1u) * 8u * BLK_LBA_STRIDE : v->bytes;
    s_wl_base = (uint8_t *)ev_map(s_wl_base_map);
    if (s_wl_base == NULL) return -1;
    if (!v->sparse) memcpy(s_wl_base, v->mem, v->bytes);
    else if (v->ntl) {
        s_wl_bl = (uint64_t *)ev_map((size_t)v->ntl * 8u);
        if (s_wl_bl == NULL) return -1;
        memcpy(s_wl_bl, v->tl, (size_t)v->ntl * 8u);
        for (uint64_t k = 0; k < v->ntl; k++) memcpy(s_wl_base + k * 8u * BLK_LBA_STRIDE, ev_blk(v, v->tl[k] << 3), 8u * BLK_LBA_STRIDE);
    }
    s_wl_vol = vol;
    s_wl_n = s_wl_data_used = s_wl_seq = 0;
    s_wl_gen++;
    s_wl_overflow = 0;
    s_wl_on = 1;
    return 0;
}

/* 「k 番目までの書き込みだけが残った像」を dst に作る。dst は log のボリュームと同じ大きさで、別のもの。 */
static int ev_wl_replay(uint64_t k, blk_vol_t dst)
{
    ev_vol_t *d = ev_vol(dst);
    if (s_wl_base == NULL || d == NULL || dst == s_wl_vol || d->bytes < s_wl_base_bytes || k > s_wl_n) return -1;
    if (!d->sparse) {
        memcpy(d->mem, s_wl_base, s_wl_base_bytes);
        for (uint64_t l = s_wl_base_bytes / BLK_LBA_STRIDE; l < d->nblk; l++) {   /* 記録を始めた後に大きくした分は、作ったときの形に */
            memset(d->mem + l * BLK_LBA_STRIDE, 0, BLK_LBA_STRIDE);
            kst_be32(d->mem + l * BLK_LBA_STRIDE + BLK_LBA_DATA + 4, (uint32_t)l);
        }
    }
    else {
        for (uint64_t i = 0; i < d->ntl; i++) memset(ev_blk_w(d, d->tl[i] << 3), 0, 8u * BLK_LBA_STRIDE);
        for (uint64_t i = 0; i < s_wl_bn; i++) memcpy(ev_blk_w(d, s_wl_bl[i] << 3), s_wl_base + i * 8u * BLK_LBA_STRIDE, 8u * BLK_LBA_STRIDE);
    }
    for (uint64_t i = 0; i < k; i++) {
        const ev_wlrec_t *r = &s_wl_rec[i];
        if (r->op == OP_UNMAP) {
            for (uint64_t l = 0; l < r->nblk; l++) ev_set_zero(ev_blk_w(d, r->lba + l), r->lba + l);
        } else {
            for (uint64_t l = 0; l < r->nblk; l++) memcpy(ev_blk_w(d, r->lba + l), s_wl_data + r->data_off + l * BLK_LBA_STRIDE, BLK_LBA_STRIDE);
        }
    }
    return 0;
}

/* ---- 要求を受ける(cb は呼ばない)---- */
static int ev_submit(const ev_req_t *r)
{
    const unsigned me = smp_core_index();
    if (me < smp_ncores() && (__atomic_load_n(&s_fenced, __ATOMIC_ACQUIRE) & smp_bit(me))) { s_fence_rejects++; return BLK_EIO; }
    if (dc_fenced()) { s_dc_rejects++; return BLK_EIO; }   /* 段階 13: 見張りに締め出された */
    if (s_self_on && me < smp_ncores() && (r->op == OP_READ || r->op == OP_WRITE || r->op == OP_UNMAP) && !s_inj && !s_delay_us && !s_reorder_us && !s_wl_on &&
        s_crash_after < 0 && s_dc == NULL && s_q_cap == EV_QD_MAX) {
        ev_self_t *const c = &s_self[me];
        if (c->n >= EV_QD_MAX) { c->st.busy_rejects++; return BLK_EBUSY; }
        ev_req_t *q = &c->q[(c->head + c->n) % EV_QD_MAX];
        *q = *r;
        q->sub_core = (uint8_t)me;
        q->wl_begun = 1;       /* write log には載せない(log を始める前に出した要求)*/
        c->n++;
        c->st.submitted++;
        return BLK_OK;
    }
    smp_spin_lock(&s_lock);
    if (s_q_count + ev_cq_n() >= s_q_cap) {   /* 完了を待ち行列に積んで cb を待つ分も数える(SMP)*/
        s_st.busy_rejects++;
        smp_spin_unlock(&s_lock);
        return BLK_EBUSY;
    }
    ev_req_t *q = &s_q[(s_q_head + s_q_count) % EV_QD_MAX];
    *q = *r;
    q->sub_core = (uint8_t)me;
    q->t0 = timer_now();
    q->delay_us = s_delay_us;
    if (s_reorder_us) {
        s_reorder_rng ^= s_reorder_rng << 13; s_reorder_rng ^= s_reorder_rng >> 17; s_reorder_rng ^= s_reorder_rng << 5;
        q->delay_us += s_reorder_rng % (s_reorder_us + 1u);
    }
    s_q_count++;
    s_st.submitted++;
    smp_spin_unlock(&s_lock);
    return BLK_OK;
}

static int ev_check_range(blk_vol_t vol, uint64_t lba, uint64_t nblk)
{
    const ev_vol_t *v = ev_vol(vol);
    if (v == NULL || nblk == 0 || lba >= v->nblk || nblk > v->nblk - lba) {
        s_st.einval++;
        return 0;
    }
    return 1;
}

static int op_vol_info(blk_vol_t vol, blk_vol_info_t *out)
{
    const ev_vol_t *v = ev_vol(vol);
    if (v == NULL || out == NULL) return BLK_EINVAL;
    memset(out, 0, sizeof(*out));
    out->nblk = v->nblk;
    out->lba_data = BLK_LBA_DATA;
    out->lba_pi = BLK_LBA_PI;
    out->atomic_lbas = 1;
    out->max_xfer_lbas = 2048;   /* 1 MiB */
    out->can_unmap = 1;
    out->read_only = (uint32_t)v->ro;
    out->pi_checked = 1;
    return BLK_OK;
}

static int op_read(blk_vol_t v, uint64_t lba, uint32_t nblk, const blk_sgl_t *dst, blk_done_fn cb, void *arg)
{
    if (cb == NULL || !ev_check_range(v, lba, nblk) || nblk > 2048u || !ev_sgl_ok(dst, nblk)) return BLK_EINVAL;
    ev_req_t r = { .op = OP_READ, .vol = v, .lba = lba, .nblk = nblk, .sgl = dst, .cb = cb, .arg = arg };
    return ev_submit(&r);
}

static int op_write(blk_vol_t v, uint64_t lba, uint32_t nblk, const blk_sgl_t *src, uint32_t flags,
                    blk_done_fn cb, void *arg)
{
    (void)flags;
    if (cb == NULL || !ev_check_range(v, lba, nblk) || nblk > 2048u || !ev_sgl_ok(src, nblk)) return BLK_EINVAL;
    ev_req_t r = { .op = OP_WRITE, .vol = v, .lba = lba, .nblk = nblk, .sgl = src, .cb = cb, .arg = arg };
    return ev_submit(&r);
}

static int op_flush(blk_vol_t v, blk_done_fn cb, void *arg)
{
    if (cb == NULL || ev_vol(v) == NULL) return BLK_EINVAL;
    ev_req_t r = { .op = OP_FLUSH, .vol = v, .cb = cb, .arg = arg };
    return ev_submit(&r);
}

static int op_unmap(blk_vol_t v, uint64_t lba, uint64_t nblk, blk_done_fn cb, void *arg)
{
    if (cb == NULL || !ev_check_range(v, lba, nblk)) return BLK_EINVAL;
    ev_req_t r = { .op = OP_UNMAP, .vol = v, .lba = lba, .nblk = nblk, .cb = cb, .arg = arg };
    return ev_submit(&r);
}

static int op_cache_get(blk_vol_t v, uint64_t lba, uint32_t nblk, uint32_t mode, blk_cref_t *out,
                        blk_done_fn cb, void *arg)
{
    if (cb == NULL || out == NULL || !ev_check_range(v, lba, nblk) || nblk > 2048u) return BLK_EINVAL;
    ev_req_t r = { .op = OP_CGET, .vol = v, .lba = lba, .nblk = nblk, .mode = mode, .cref = out, .cb = cb, .arg = arg };
    return ev_submit(&r);
}

static int op_cache_put(blk_cref_t *ref, int dirty, blk_done_fn cb, void *arg)
{
    if (ref == NULL || ref->addr == NULL) return BLK_EINVAL;
    if (!dirty) { ref->addr = NULL; return BLK_OK; }
    if (cb == NULL) return BLK_EINVAL;
    ev_req_t r = { .op = OP_CPUT, .vol = ref->vol, .lba = ref->lba, .nblk = ref->nblk, .dirty = 1,
                   .cref = ref, .cb = cb, .arg = arg };
    return ev_submit(&r);
}

static int op_snap_create(blk_vol_t v, const char *name, blk_done_fn cb, void *arg)
{
    if (cb == NULL || ev_vol(v) == NULL || s_vol[v].is_snap) return BLK_EINVAL;
    ev_req_t r = { .op = OP_SNAP, .vol = v, .cb = cb, .arg = arg };
    kstrlcpy(r.name, name ? name : "", sizeof(r.name));
    return ev_submit(&r);
}

static int op_snap_list(blk_vol_t v, blk_snap_t *out, unsigned max)
{
    unsigned n = 0;
    for (unsigned i = 0; i < BLKEMUL_MAX_VOLS && n < max; i++) {
        if (!s_vol[i].in_use || !s_vol[i].is_snap || s_vol[i].parent != v) continue;
        out[n].id = i;
        kstrlcpy(out[n].name, s_vol[i].name, sizeof(out[n].name));
        out[n].created_ns = s_vol[i].created_ns;
        n++;
    }
    return (int)n;
}

static int op_snap_open(blk_vol_t v, blk_snap_id_t s, blk_vol_t *ro_out)
{
    if (s >= BLKEMUL_MAX_VOLS || !s_vol[s].in_use || !s_vol[s].is_snap || s_vol[s].parent != v) return BLK_EINVAL;
    *ro_out = s;
    return BLK_OK;
}

/* ---- 二重化(1 コントローラ)---- */
static int op_self_id(void) { return s_dc ? (int)s_dc_id : 0; }
static int op_peer_alive(void) { return dc_ntb_connected(); }
static int op_ic_send(const void *msg, uint32_t len, blk_done_fn cb, void *arg)
{
    const int r = dc_ntb_connected() ? dc_ntb_send(msg, len) : -1;
    if (r == 0) {   /* 段階 13.2: 相方へ SEND(送り出しの環へ写したので、すぐ完了)*/
        s_st.ic_sends++;
        if (cb) cb(arg, BLK_OK);
        return BLK_OK;
    }
    if (r == -2) return BLK_EBUSY;   /* 段階 13.3: 相方の受け枠が空くまで待つ */
    s_st.ic_send_nopeer++;
    return BLK_ENOPEER;
}
static void *op_ic_mirror_base(uint32_t *size)
{
    if (size) *size = EV_MIRROR_BYTES;
    return s_mirror;
}
static void ev_pend_apply(void)
{
    for (uint32_t i = 0; i < s_pend_n; i++) memcpy(s_peer + s_pend[i].off, s_pend_data + s_pend[i].data, s_pend[i].len);
    s_st.mirror_applied += s_pend_n;
    s_pend_n = 0;
    s_pend_used = 0;
}
static int op_ic_mirror_write(uint32_t off, const void *src, uint32_t len)
{
    if (off > EV_MIRROR_BYTES || len > EV_MIRROR_BYTES - off) return BLK_EINVAL;
    s_st.mirror_writes++;
    s_st.mirror_bytes += len;
    s_st.mirror_pending++;
    if (dc_ntb_connected()) {   /* 段階 13.2: 相方の受け口へ RDMA_WRITE(待たない)*/
        if (dc_ntb_mirror_write(off, src, len) != 0) s_st.ic_mirror_lost++;
        return BLK_OK;
    }
    if (s_peer == NULL) return BLK_OK;
    /* posted write: 溜めるだけ(相方に届いたかはダミーリードまで分からない)。溢れたら先に届いたことにする */
    if (s_pend_n >= EV_PEND_RECS || len > EV_MIRROR_BYTES - s_pend_used) { s_st.mirror_overflow++; ev_pend_apply(); }
    if (len > EV_MIRROR_BYTES) return BLK_EINVAL;
    memcpy(s_pend_data + s_pend_used, src, len);
    s_pend[s_pend_n].off = off;
    s_pend[s_pend_n].len = len;
    s_pend[s_pend_n].data = s_pend_used;
    s_pend_n++;
    s_pend_used += len;
    return BLK_OK;
}
uint32_t g_dc_nofence;   /* 段階 13.2 の陰性対照(`dc nofence 1`): ic_fence でダミーリードをしない */
static void op_ic_fence(void)
{
    s_st.fences++;
    s_st.mirror_pending = 0;
    if (dc_ntb_connected()) {
        if (!g_dc_nofence && dc_ntb_fence() != 0) s_st.ic_fence_fail++;
        return;
    }
    if (s_peer) ev_pend_apply();
}

static int op_core_fence(unsigned core);
static void op_core_unfence(unsigned core);
static const blk_ops_t s_ops = {
    .vol_info = op_vol_info,
    .read = op_read,
    .write = op_write,
    .flush = op_flush,
    .unmap = op_unmap,
    .cache_get = op_cache_get,
    .cache_put = op_cache_put,
    .snap_create = op_snap_create,
    .snap_list = op_snap_list,
    .snap_open = op_snap_open,
    .self_id = op_self_id,
    .peer_alive = op_peer_alive,
    .ic_send = op_ic_send,
    .ic_mirror_base = op_ic_mirror_base,
    .ic_mirror_write = op_ic_mirror_write,
    .ic_fence = op_ic_fence,
    .core_fence = op_core_fence,
    .core_unfence = op_core_unfence,
};

const blk_ops_t *blk_emul_ops(void) { return &s_ops; }

/* ---- 注入の判定(s_lock の中で)---- */
static int ev_take_fail(blk_vol_t vol, uint64_t lba, uint64_t nblk)
{
    for (unsigned i = 0; i < EV_MAX_FAIL; i++) {
        ev_fail_t *f = &s_fail[i];
        if (f->count && f->vol == vol && (f->lba == UINT64_MAX || (f->lba >= lba && f->lba < lba + nblk))) {
            f->count--;
            s_st.fail_hits++;
            return 1;
        }
    }
    return 0;
}

/* 戻り値: 書く LBA の数(torn でなければ nblk)。*torn = 1 なら途中で止める */
static uint64_t ev_take_torn(blk_vol_t vol, uint64_t lba, uint64_t nblk, int *torn)
{
    *torn = 0;
    for (unsigned i = 0; i < EV_MAX_TORN; i++) {
        ev_torn_t *t = &s_torn[i];
        if (t->armed && t->vol == vol && t->lba >= lba && t->lba < lba + nblk) {
            t->armed = 0;
            s_st.torn_hits++;
            *torn = 1;
            const uint64_t n = (t->lba - lba) + t->k;
            return n < nblk ? n : nblk;
        }
    }
    return nblk;
}

/* 書き込みの 1 ブロックの PI を別の実装で照合し、合わなければ数える。戻り値 = 0 / 1(guard)/ 2(ref) */
static int ev_pi_note(const uint8_t *blk, uint64_t lba)
{
    const int e = ev_pi_bad(blk, lba);
    if (e) {
        if (e == 1) ST->pi_err_guard++; else ST->pi_err_ref++;
        ST->pi_last_lba = lba;
    }
    return e;
}

/*=================================================================
 * 実行(ジョブの step から。s_lock の外)。**1 件の要求を途中で区切れる**: *budget を使い切ったら 0 を返し、
 * 続きは次の step で同じ要求から行う(要求は待ち行列の先頭に残したまま。受ける側は末尾にしか書かないので
 * 先頭を触ってよい)。注入の判定(fail / torn)は最初の 1 回だけ。終わったら r->status を入れて 1 を返す。
 *
 * 費用: 書き込み 1 ブロック = EV_COST_WRITE(PI の照合 + 写し)、読み出し・unmap 1 ブロック = 1。
 * 時間: step の始めから EV_STEP_US を過ぎたら区切る(その step で 1 ブロックも済んでいなければ区切らない)。
 * ===============================================================*/
static __thread uint64_t s_step_deadline;
static __thread unsigned s_step_units;   /* この step で済ませたブロックの数 */

static int ev_more(const unsigned *budget, unsigned cost, int check_time)
{
    if (*budget < cost) return 0;
    if (check_time && s_step_units && timer_now() >= s_step_deadline) { ST->time_cut++; return 0; }
    return 1;
}

static int ev_run(ev_req_t *r, unsigned *budget)
{
    ev_vol_t *v = ev_vol(r->vol);
    if (dc_fenced()) {   /* 段階 13: 締め出された後は、始めていた要求も打ち切る(一部だけ書いたなら EABORT)*/
        s_dc_rejects++;
        r->status = r->prog ? BLK_EABORT : BLK_EIO;
        return 1;
    }
    if (!r->started) {
        r->started = 1;
        r->n_eff = r->nblk;
        r->wl_idx = -1;
        if (v == NULL) { r->status = BLK_EINVAL; return 1; }
        const int data = r->op == OP_READ || r->op == OP_WRITE || r->op == OP_UNMAP || r->op == OP_CGET || r->op == OP_CPUT;
        const int writes = r->op == OP_WRITE || r->op == OP_UNMAP || r->op == OP_CPUT ||
                           (r->op == OP_CGET && (r->mode & BLK_CACHE_WRITE));
        int fail = 0;
        if (data && s_inj) {
            smp_spin_lock(&s_lock);
            fail = ev_take_fail(r->vol, r->lba, r->nblk);
            if (!fail && r->op == OP_WRITE && !v->ro) r->n_eff = ev_take_torn(r->vol, r->lba, r->nblk, &r->torn);
            smp_spin_unlock(&s_lock);
        }
        if (fail) { r->status = BLK_EIO; return 1; }
        if (writes && v->ro) { r->status = BLK_EROFS; return 1; }
        r->scanned = !(r->op == OP_WRITE && s_pistrict);   /* strict なら書く前に全部を照合する */
    }
    const uint64_t n = r->n_eff;
    switch (r->op) {
    case OP_READ:
        while (r->prog < n && ev_more(budget, 1u, (r->prog & 7u) == 0)) {
            uint8_t *dst = ev_sgl_blk(r->sgl, r->prog);
            const uint8_t *sb = ev_blk(v, r->lba + r->prog);
            if (ev_untouched(v, sb, r->lba + r->prog)) ev_set_zero(dst, r->lba + r->prog);
            else memcpy(dst, sb, BLK_LBA_STRIDE);
            r->prog++;
            *budget -= 1u;
            s_step_units++;
        }
        if (r->prog < n) return 0;
        r->status = BLK_OK;
        return 1;
    case OP_WRITE:
        if (r->prog == 0 && r->scan_prog == 0 && s_crash_after >= 0 && s_crash_after-- == 0) {
            uart_printf("[blkemul] 注入: 書き込み(vol %u lba %llu、%llu LBA)を始める前に落ちる\n", (unsigned)r->vol,
                        (unsigned long long)r->lba, (unsigned long long)n);
            uart_flush();
            _exit(137);   /* 完了を返していない書き込みと、ダミーリードより後の写しは残らない */
        }
        while (!r->scanned && r->scan_prog < n && ev_more(budget, EV_COST_WRITE, 1)) {
            if (ev_pi_note(ev_sgl_blk(r->sgl, r->scan_prog), r->lba + r->scan_prog)) r->pibad++;
            r->scan_prog++;
            *budget -= EV_COST_WRITE;
            s_step_units++;
        }
        if (!r->scanned) {
            if (r->scan_prog < n) return 0;
            r->scanned = 1;
            if (r->pibad) { ST->pi_rejects++; r->status = BLK_EPI; return 1; }
        }
        if (!r->wl_begun && n) r->wl_begun = 1, r->wl_idx = ev_wl_begin(OP_WRITE, r->vol, r->lba, n, &r->wl_gen);
        while (r->prog < n && ev_more(budget, EV_COST_WRITE, 1)) {
            const uint8_t *src = ev_sgl_blk(r->sgl, r->prog);
            if (s_picheck && !s_pistrict) (void)ev_pi_note(src, r->lba + r->prog);   /* strict なら照合は済んでいる */
            if (s_nt) ev_copy_nt(ev_blk_w(v, r->lba + r->prog), src);
            else memcpy(ev_blk_w(v, r->lba + r->prog), src, BLK_LBA_STRIDE);
            ev_wl_put(r->wl_idx, r->wl_gen, r->prog, src);
            r->prog++;
            *budget -= EV_COST_WRITE;
            s_step_units++;
        }
        if (s_nt) __builtin_ia32_sfence();   /* 途中で返すときも揃える(同じ LBA の後の読みは別の要求で、別のコアのこともある)*/
        if (r->prog < n) return 0;
        r->status = r->torn ? BLK_EABORT : BLK_OK;
        ev_wl_end(r->wl_idx, r->wl_gen, r->status);
        return 1;
    case OP_FLUSH:
        r->status = BLK_OK;   /* D2: キャッシュは不揮発なので即完了 */
        return 1;
    case OP_UNMAP:
        if (!r->wl_begun) r->wl_begun = 1, r->wl_idx = ev_wl_begin(OP_UNMAP, r->vol, r->lba, n, &r->wl_gen);
        while (r->prog < n && ev_more(budget, 1u, (r->prog & 7u) == 0)) {
            if (!ev_untouched(v, ev_blk(v, r->lba + r->prog), r->lba + r->prog)) ev_set_zero(ev_blk_w(v, r->lba + r->prog), r->lba + r->prog);
            r->prog++;
            *budget -= 1u;
            s_step_units++;
        }
        if (r->prog < n) return 0;
        r->status = BLK_OK;
        ev_wl_end(r->wl_idx, r->wl_gen, r->status);
        return 1;
    case OP_CGET:
        if (v->sparse && (r->lba ^ (r->lba + r->nblk - 1u)) >> EV_CH_SHIFT) { r->status = BLK_EINVAL; return 1; }   /* 区画をまたぐと続いた番地にならない */
        for (uint64_t i = 0; v->sparse && i < r->nblk; i++)
            if (ev_untouched(v, ev_blk_w(v, r->lba + i), r->lba + i)) ev_set_zero(ev_blk_w(v, r->lba + i), r->lba + i);
        r->cref->addr = ev_blk(v, r->lba);
        r->cref->lba = r->lba;
        r->cref->nblk = (uint32_t)r->nblk;
        r->cref->mode = r->mode;
        r->cref->vol = r->vol;
        r->cref->priv = 0;
        r->status = BLK_OK;
        return 1;
    case OP_CPUT:
        /* 借りた領域は記憶域そのもの。PI が合わなくても中身は既に変わっている(模擬の限界。strict でも記録だけ)*/
        if (!r->wl_begun) r->wl_begun = 1, r->wl_idx = ev_wl_begin(OP_CPUT, r->vol, r->lba, n, &r->wl_gen);
        while (r->prog < n && ev_more(budget, EV_COST_WRITE, 1)) {
            const uint8_t *b = ev_blk(v, r->lba + r->prog);
            if (s_picheck) (void)ev_pi_note(b, r->lba + r->prog);
            ev_wl_put(r->wl_idx, r->wl_gen, r->prog, b);
            r->prog++;
            *budget -= EV_COST_WRITE;
            s_step_units++;
        }
        if (r->prog < n) return 0;
        r->cref->addr = NULL;
        r->status = BLK_OK;
        ev_wl_end(r->wl_idx, r->wl_gen, r->status);
        return 1;
    case OP_SNAP: {
        /* 模擬なので全体を一度に写す(step の計測からは外す)*/
        const int id = ev_free_slot();
        if (id < 0 || ev_vol_create_ex((blk_vol_t)id, v->nblk, v->sparse) != 0) { r->status = BLK_ENOSPC; return 1; }
        ev_vol_t *s = &s_vol[id];
        (void)ev_vol_copy(s, v);
        s->ro = 1;
        s->is_snap = 1;
        s->parent = r->vol;
        kstrlcpy(s->name, r->name, sizeof(s->name));
        r->status = BLK_OK;
        return 1;
    }
    default:
        r->status = BLK_EINVAL;
        return 1;
    }
}

/* 実行した要求を待ち行列から外し、完了を出したコアの列へ積む。2 つの列と 3 つの数を書くので、する事を先に控え(s_rm)、止まったコアから
 * ロックを取り上げたとき(ev_lock_fix)は控えの続きを行う。途中からもう 1 度行っても同じ結果になる順で書く(段階 29.6d)*/
static struct { volatile int on; int shift, cross; unsigned li, head, cnt, tgt; uint32_t w; ev_cq_t e; } s_rm;
static void ev_rm_apply(void)
{
    if (s_rm.shift) {   /* 途中から外す: 後ろを 1 つずつ前へ詰める(受ける側は末尾にしか書かない)*/
        for (; s_rm.li < s_rm.cnt; __atomic_store_n(&s_rm.li, s_rm.li + 1u, __ATOMIC_RELEASE))
            s_q[(s_rm.head + s_rm.li) % EV_QD_MAX] = s_q[(s_rm.head + s_rm.li + 1u) % EV_QD_MAX];
    }
    if (s_rm.cross) {
        s_cqc[s_rm.tgt].e[s_rm.w % EV_QD_MAX] = s_rm.e;
        __atomic_store_n(&s_cqc[s_rm.tgt].w, s_rm.w + 1u, __ATOMIC_RELEASE);
    }
    s_q_head = s_rm.head;
    s_q_count = s_rm.cnt;
    __atomic_store_n(&s_rm.on, 0, __ATOMIC_RELEASE);
}
static void ev_lock_fix(void) { if (s_rm.on) ev_rm_apply(); }
static smp_spinlock_t s_sp;   /* まばらなボリュームの割り当てと印は、どのコアからも来る(段階 29.5e)。途中で止まっても区画が 1 つ余るだけ */
void blk_emul_locks(void)
{
    smp_lock_reg(&s_lock, "blkemul", ev_lock_fix);
    smp_lock_reg(&s_sp, "blkemul-map", NULL);
}

static job_result_t ev_step(job_t *self)
{
    (void)self;
    const uint64_t t0 = timer_now();
    unsigned budget = EV_STEP_COST;
    unsigned n = 0;
    int worked = 0, untimed = 0;
    s_step_deadline = t0 + timer_freq() * EV_STEP_US / 1000000u;
    s_step_units = 0;
    dc_poll();
    while (n < EV_STEP_REQS && budget > 0 && !(s_step_units && timer_now() >= s_step_deadline)) {
        smp_spin_lock(&s_lock);
        if (s_q_count == 0) { smp_spin_unlock(&s_lock); break; }
        unsigned idx = s_q_head;
        if (s_active >= 0) {
            idx = (unsigned)s_active;
        } else if (s_reorder_us) {
            /* 期限の来た最初のもの(受けた順に見る)*/
            unsigned found = EV_QD_MAX;
            for (unsigned i = 0; i < s_q_count; i++) {
                const unsigned p = (s_q_head + i) % EV_QD_MAX;
                const ev_req_t *q = &s_q[p];
                if (!q->delay_us || get_us_from(q->t0) >= q->delay_us) { found = p; if (i) s_reorder_overtakes++; break; }
            }
            if (found == EV_QD_MAX) { smp_spin_unlock(&s_lock); break; }
            idx = found;
        }
        ev_req_t *h = &s_q[idx];
        const int dropped = !h->started && h->sub_core < smp_ncores() && (__atomic_load_n(&s_fenced, __ATOMIC_ACQUIRE) & smp_bit(h->sub_core));
        if (!dropped && !h->started && h->delay_us && get_us_from(h->t0) < h->delay_us) { smp_spin_unlock(&s_lock); break; }
        smp_spin_unlock(&s_lock);
        if (h->op == OP_SNAP) untimed = 1;
        worked = 1;
        if (!dropped && !ev_run(h, &budget)) { s_st.split++; s_active = s_reorder_us ? (int)idx : -1; break; }   /* 続きは次の step */
        s_active = -1;
        const ev_req_t r = *h;
        /* 締め出したコアの要求: 始めていなければ捨て、始めていたものは終えて完了を捨てる(受け取るコアは止まっている)*/
        const int fenced = r.sub_core < smp_ncores() && (__atomic_load_n(&s_fenced, __ATOMIC_ACQUIRE) & smp_bit(r.sub_core));
        const unsigned tgt = ev_done_target(r.sub_core);
        const int cross = !fenced && tgt != s_exec_core;
        smp_spin_lock(&s_lock);
        s_rm.shift = idx != s_q_head;
        s_rm.li = (idx + EV_QD_MAX - s_q_head) % EV_QD_MAX;
        s_rm.head = s_rm.shift ? s_q_head : (s_q_head + 1u) % EV_QD_MAX;
        s_rm.cnt = s_q_count - 1u;
        s_rm.cross = cross;
        if (fenced) s_fence_drops++;
        if (cross) {
            /* 完了は s_q から外すのと同じロックの中で s_cq へ積む。前は外して(s_q_count--)ロックを放してから積んだので、
             * その間に ev_submit が 1 つ多く受け、s_cq が EV_QD_MAX 個を 1 つ超えて done_core がまだ読んでいない
             * 完了を上書きした(完了が 1 つ消え、別の 1 つが 2 回呼ばれる。段階 10 で 1 つの READ が区間を並べて
             * 出すようにしたら NFS の 1 MiB の READ が止まった)*/
            s_rm.tgt = tgt;
            s_rm.w = s_cqc[tgt].w;
            s_rm.e.cb = r.cb;
            s_rm.e.arg = r.arg;
            s_rm.e.status = r.status;
        }
        __atomic_store_n(&s_rm.on, 1, __ATOMIC_RELEASE);
        ev_rm_apply();
        smp_spin_unlock(&s_lock);
        s_st.completed[r.op & 7u]++;
        if (!cross && !fenced) r.cb(r.arg, r.status);
        n++;
    }
    if (worked && !untimed) {
        const uint64_t us = get_us_from(t0);
        s_st.steps++;
        if (us > s_st.step_max_us) s_st.step_max_us = us;
        if (us > 50u) s_st.steps_over50++;
        const unsigned b = us < 5 ? 0 : us < 10 ? 1 : us < 20 ? 2 : us < 50 ? 3 : us < 100 ? 4 : 5;
        s_st.step_hist[b]++;
    }
    return JOB_WAITING;
}

/* 自分のコアが出した要求を、その場で実行する(段階 29.5e)*/
static job_result_t ev_self_step(job_t *self)
{
    ev_self_t *const c = (ev_self_t *)self->ctx;
    if (c->n == 0u) return JOB_WAITING;
    if (__builtin_expect((__atomic_load_n(&s_fenced, __ATOMIC_ACQUIRE) & smp_bit(smp_core_index())) != 0u, 0)) {
        s_fence_drops += c->n;   /* 止まっていたコアが戻った: 止まる前の要求は実行しない(FS は引き継いだ側で進んでいる)*/
        c->n = 0;
        return JOB_WAITING;
    }
    const uint64_t t0 = timer_now();
    unsigned budget = EV_STEP_COST, n = 0;
    s_step_deadline = t0 + timer_freq() * EV_STEP_US / 1000000u;
    s_step_units = 0;
    t_st = &c->st;
    while (n < EV_STEP_REQS && budget > 0 && c->n != 0u && !(s_step_units && timer_now() >= s_step_deadline)) {
        ev_req_t *h = &c->q[c->head];
        if (!h->fin) {
            if (!ev_run(h, &budget)) { c->st.split++; break; }
            h->fin = 1;
            if (timer_now() >= s_step_deadline) break;   /* 完了の先(FS の続き)も長いことがある。次の step で呼ぶ */
        }
        const blk_done_fn cb = h->cb;
        void *const arg = h->arg;
        const int status = h->status;
        c->st.completed[h->op & 7u]++;
        c->head = (c->head + 1u) % EV_QD_MAX;
        c->n--;
        cb(arg, status);       /* この中から次の要求を出してよい */
        n++;
    }
    t_st = NULL;
    const uint64_t us = get_us_from(t0);
    c->st.steps++;
    if (us > c->st.step_max_us) c->st.step_max_us = us;
    if (us > 50u) c->st.steps_over50++;
    c->st.step_hist[us < 5 ? 0 : us < 10 ? 1 : us < 20 ? 2 : us < 50 ? 3 : us < 100 ? 4 : 5]++;
    return JOB_WAITING;
}

int blk_emul_set_self(int on)
{
    if (s_job == NULL) return -1;
    if (on) for (unsigned c = 0; c < smp_ncores(); c++) {
        ev_self_t *const s = &s_self[c];
        if (s->q == NULL) {
            void *p = mmap(NULL, sizeof(ev_req_t) * EV_QD_MAX, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
            if (p == MAP_FAILED) return -1;
            s->q = (ev_req_t *)p;
        }
        if (s->job == NULL) {
            s->job = job_spawn(ev_self_step, s, "blk-emul-self");
            if (s->job == NULL) return -1;
            job_pin_to_core(s->job, c);
        }
        if (blk_emul_done_on(c) != 0) return -1;
    }
    __atomic_store_n(&s_self_on, on != 0, __ATOMIC_RELEASE);
    return 0;
}
int blk_emul_self(void) { return s_self_on; }

/* 止まったコア from が実行のコアなら、to で続ける(core0.c)。途中の要求は、済んだ LBA の続きから書き直す */
void blk_emul_exec_lost(unsigned from, unsigned to)
{
    unsigned c = from;
    /* 引き継ぐコアが 2 つ(FS のノードの引き継ぎと、受信の引き継ぎ)のことがある: 書き換えた方だけがジョブを移す */
    if (__atomic_compare_exchange_n(&s_exec_core, &c, to, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        static const char *const nm[] = { "blk-emul" };
        (void)job_repin_halted(from, to, nm, 1u);
        uart_printf("[blkemul] 1 つのコアで実行する分を core%u から core%u へ移した\n", from, to);
    }
    c = from;
    if (__atomic_compare_exchange_n(&s_done_core, &c, to, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) (void)blk_emul_done_on(to);
}

/* 完了の cb を done_core で呼ぶ(実行のコアが別のとき)。空なら眠り、s_cq_w と s_cq_r が食い違えば起きる */
static job_result_t ev_done_step(job_t *self)
{
    ev_cqc_t *q = &s_cqc[(unsigned)(uintptr_t)self->ctx];
    if (!self->idle) job_park(self, &q->w, &q->r);
    const uint64_t t0 = timer_now();
    while (get_us_from(t0) < EV_STEP_US) {
        const uint32_t r = q->r;
        if (__atomic_load_n(&q->w, __ATOMIC_ACQUIRE) == r) break;
        const ev_cq_t e = q->e[r % EV_QD_MAX];
        __atomic_store_n(&q->r, r + 1u, __ATOMIC_RELEASE);
        e.cb(e.arg, e.status);
    }
    return JOB_WAITING;
}

/* コア core に完了のジョブを置く(FS のノードのコア。段階 12)*/
int blk_emul_done_on(unsigned core)
{
    if (core >= smp_ncores() || s_job == NULL) return -1;
    if (s_djob[core]) return 0;
    job_t *j = job_spawn(ev_done_step, (void *)(uintptr_t)core, "blk-emul-done");
    if (j == NULL) return -1;
    job_pin_to_core(j, core);
    __atomic_store_n(&s_djob[core], j, __ATOMIC_RELEASE);
    return 0;
}

/* コアの締め出し(段階 12)。そのコアの要求が待ち行列から無くなるまで BLK_EBUSY */
static int op_core_fence(unsigned core)
{
    if (core >= smp_ncores()) return BLK_EINVAL;
    __atomic_or_fetch(&s_fenced, smp_bit(core), __ATOMIC_ACQ_REL);
    if (s_self_on) {
        /* 止める知らせはすぐには届かない: 止まったのを見てから、そのコアの待ち行列に触る */
        if (!smp_core_halted(core)) return BLK_EBUSY;
        blk_emul_exec_lost(core, smp_core_index());   /* 1 つのコアで実行する分の担当も移す(コア 0 が一度止まった後は、ほかのコアが担当している)*/
    }
    if (core == s_exec_core) {
        uart_printf("[!] blkemul: 締め出すコア %u がブロック側の実行のコア(待ち行列が進まない)\n", core);
        return BLK_EIO;
    }
    ev_self_t *const c = &s_self[core];
    if (c->n != 0u) {   /* そのコアは止まっている: 始めていた要求だけを終わらせ(完了は呼ばない)、残りは捨てる */
        unsigned budget = EV_STEP_COST;
        s_step_deadline = timer_now() + timer_freq() * EV_STEP_US / 1000000u;
        s_step_units = 0;
        ev_req_t *h = &c->q[c->head];
        if (h->started && !h->fin && !ev_run(h, &budget)) return BLK_EBUSY;
        s_fence_drops += c->n;
        c->n = 0;
    }
    smp_spin_lock(&s_lock);
    int left = 0;
    for (unsigned i = 0; i < s_q_count; i++) if (s_q[(s_q_head + i) % EV_QD_MAX].sub_core == core) left = 1;
    smp_spin_unlock(&s_lock);
    if (left) return BLK_EBUSY;
    /* 止まったコアが読まない完了を捨てる(待ち行列の数えに入っているので)*/
    if (core < smp_ncores() && s_djob[core]) __atomic_store_n(&s_cqc[core].r, __atomic_load_n(&s_cqc[core].w, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
    return BLK_OK;
}

static void op_core_unfence(unsigned core) { if (core < smp_ncores()) __atomic_and_fetch(&s_fenced, ~smp_bit(core), __ATOMIC_ACQ_REL); }

/* 自己検査(`lktest`): 0 = 要求を 1 つ受ける(無いボリュームなので、実行するとすぐ BLK_EINVAL で終わる)、1 = 実行する、2 = 実行のコアを n へ、
 * 3 = 全部のコアの完了を呼ぶ、4 = 順の入れ替え(途中から外す)を使う / 使わない。戻り値は待ち行列と完了の列に残る数 */
unsigned blk_emul_lktest(int op, unsigned n, blk_done_fn cb, void *arg)
{
    if (op == 0) {
        ev_req_t r;
        memset(&r, 0, sizeof(r));
        r.op = OP_FLUSH;
        r.vol = 0xFFFFu;
        r.cb = cb;
        r.arg = arg;
        (void)ev_submit(&r);
    } else if (op == 1) (void)ev_step(NULL);
    else if (op == 2) s_exec_core = n;
    else if (op == 3) {
        for (unsigned c = 0; c < smp_ncores(); c++)
            while (s_cqc[c].r != s_cqc[c].w) { const ev_cq_t e = s_cqc[c].e[s_cqc[c].r++ % EV_QD_MAX]; e.cb(e.arg, e.status); }
    } else if (op == 4) s_reorder_us = n;
    return s_q_count + ev_cq_n();
}

void blk_emul_set_done_core(unsigned core)
{
    if (core < smp_ncores() && blk_emul_done_on(core) == 0) __atomic_store_n(&s_done_core, core, __ATOMIC_RELEASE);
}

int blk_emul_set_exec_core(unsigned core)
{
    if (s_job == NULL || core >= smp_ncores()) return -1;
    smp_spin_lock(&s_lock);
    const int busy = s_q_count != 0u || ev_cq_n() != 0u || s_active >= 0;
    smp_spin_unlock(&s_lock);
    if (busy) { uart_printf("[!] blkemul: 要求が残っている(待ち行列が空のときだけ変えられる)\n"); return -1; }
    job_pin_to_core(s_job, core);
    __atomic_store_n(&s_exec_core, core, __ATOMIC_RELEASE);
    return 0;
}

unsigned blk_emul_exec_core(void) { return s_exec_core; }

int blk_emul_init(uint64_t vol0_mib, unsigned done_core)
{
    if (s_job != NULL) return 0;
    ev_crc16_init();
    if (dc_attach() != 0) return -1;
    if (ev_vol_create(0, (vol0_mib << 20) / BLK_LBA_DATA) != 0) {
        uart_printf("[blkemul] ボリューム 0(%llu MiB)を作れない\n", (unsigned long long)vol0_mib);
        return -1;
    }
    int had = 0;
    s_peer = (uint8_t *)ev_shm_map("ufs_mirror", EV_MIRROR_BYTES, 0, &had);
    if (s_peer) memcpy(s_mirror, s_peer, EV_MIRROR_BYTES);   /* 落ちる前に確定した分から始める */
    uart_printf("[blkemul] 写しの領域: %s(%s/ufs_mirror、%u KiB)\n",
                s_peer == NULL ? "相方の代わりを作れない(数えるだけ)" : had ? "前の中身を読んだ" : "新しく作った", ev_shm_dir(),
                EV_MIRROR_BYTES / 1024u);
    s_job = job_spawn(ev_step, NULL, "blk-emul");
    if (s_job == NULL) return -1;
    job_pin_to_core(s_job, done_core);
    s_done_core = s_exec_core = done_core;
    if (blk_emul_done_on(done_core) != 0) return -1;
    uart_printf("[blkemul] ボリューム 0: %llu MiB(%llu LBA x 520 バイト)、完了はコア %u のジョブ\n",
                (unsigned long long)vol0_mib, (unsigned long long)s_vol[0].nblk, done_core);
    return 0;
}

/*=================================================================
 * シェル: blkemul ...
 * ===============================================================*/
static void ev_show(void)
{
    ev_stat_t s_st_all = s_st;
    for (unsigned c = 0; c < smp_ncores(); c++) {
        const ev_stat_t *a = &s_self[c].st;
        s_st_all.submitted += a->submitted; s_st_all.busy_rejects += a->busy_rejects;
        for (unsigned i = 0; i < 8u; i++) s_st_all.completed[i] += a->completed[i];
        s_st_all.pi_err_guard += a->pi_err_guard; s_st_all.pi_err_ref += a->pi_err_ref; s_st_all.pi_rejects += a->pi_rejects;
        if (a->pi_last_lba) s_st_all.pi_last_lba = a->pi_last_lba;
        s_st_all.steps += a->steps; s_st_all.steps_over50 += a->steps_over50; s_st_all.split += a->split; s_st_all.time_cut += a->time_cut;
        if (a->step_max_us > s_st_all.step_max_us) s_st_all.step_max_us = a->step_max_us;
        for (unsigned i = 0; i < 6u; i++) s_st_all.step_hist[i] += a->step_hist[i];
        if (a->submitted) uart_printf("  コア %u がその場で実行: read %llu write %llu(いま %u)\n", c, (unsigned long long)a->completed[OP_READ],
                                      (unsigned long long)a->completed[OP_WRITE], (unsigned)s_self[c].n);
    }
    uart_printf("blkemul: delay %u us、待ち行列 %u / %u、picheck %s、pistrict %s\n", (unsigned)s_delay_us, s_q_count, s_q_cap,
                s_picheck ? "on" : "off", s_pistrict ? "on" : "off");
    if (s_dc != NULL)
        uart_printf("blkemul: 分け合う領域: コントローラ %u、世代 %llu(締め出し %llu)、心拍 %llu、締め出しで断った %llu、知らせ %llu\n",
                    s_dc_id, (unsigned long long)s_dc_inc, (unsigned long long)s_dc->ctl[s_dc_id].fence_inc,
                    (unsigned long long)s_dc->ctl[s_dc_id].hb, (unsigned long long)s_dc_rejects, (unsigned long long)s_dc_events);
    for (unsigned i = 0; i < BLKEMUL_MAX_VOLS; i++) {
        const ev_vol_t *v = &s_vol[i];
        if (!v->in_use) continue;
        uart_printf("  vol %u: %llu LBA%s%s%s\n", i, (unsigned long long)v->nblk, v->ro ? " ro" : "",
                    v->is_snap ? " snap of " : "", v->is_snap ? v->name : "");
    }
    uart_printf("  要求 %llu(read %llu write %llu flush %llu unmap %llu cget %llu cput %llu snap %llu)、busy %llu、einval %llu\n",
                (unsigned long long)s_st_all.submitted, (unsigned long long)s_st_all.completed[OP_READ],
                (unsigned long long)s_st_all.completed[OP_WRITE], (unsigned long long)s_st_all.completed[OP_FLUSH],
                (unsigned long long)s_st_all.completed[OP_UNMAP], (unsigned long long)s_st_all.completed[OP_CGET],
                (unsigned long long)s_st_all.completed[OP_CPUT], (unsigned long long)s_st_all.completed[OP_SNAP],
                (unsigned long long)s_st_all.busy_rejects, (unsigned long long)s_st_all.einval);
    uart_printf("  注入: fail %llu 回、torn %llu 回。PI の誤り: guard %llu ref %llu(最後 LBA %llu)、断った %llu\n",
                (unsigned long long)s_st_all.fail_hits, (unsigned long long)s_st_all.torn_hits,
                (unsigned long long)s_st_all.pi_err_guard, (unsigned long long)s_st_all.pi_err_ref,
                (unsigned long long)s_st_all.pi_last_lba, (unsigned long long)s_st_all.pi_rejects);
    for (unsigned i = 0; i < EV_MAX_FAIL; i++)
        if (s_fail[i].count) uart_printf("    fail vol %u lba %llu 残り %u 回\n", s_fail[i].vol,
                                         (unsigned long long)s_fail[i].lba, s_fail[i].count);
    for (unsigned i = 0; i < EV_MAX_TORN; i++)
        if (s_torn[i].armed) uart_printf("    torn vol %u lba %llu k %u\n", s_torn[i].vol,
                                         (unsigned long long)s_torn[i].lba, s_torn[i].k);
    uart_printf("  step %llu 回(要求の途中で区切った %llu 回、うち時間で %llu 回)、最大 %llu us、50 us 超 %llu 回(<5 %llu / <10 %llu / <20 %llu / <50 %llu / <100 %llu / >=100 %llu)\n",
                (unsigned long long)s_st_all.steps, (unsigned long long)s_st_all.split, (unsigned long long)s_st_all.time_cut,
                (unsigned long long)s_st_all.step_max_us,
                (unsigned long long)s_st_all.steps_over50,
                (unsigned long long)s_st_all.step_hist[0], (unsigned long long)s_st_all.step_hist[1],
                (unsigned long long)s_st_all.step_hist[2], (unsigned long long)s_st_all.step_hist[3],
                (unsigned long long)s_st_all.step_hist[4], (unsigned long long)s_st_all.step_hist[5]);
    uart_printf("  ic: send(相方なし)%llu、mirror_write %llu 回 %llu バイト、fence %llu 回、fence 待ち %llu、相方の側へ写した %llu、溢れて先に写した %llu\n",
                (unsigned long long)s_st_all.ic_send_nopeer, (unsigned long long)s_st_all.mirror_writes,
                (unsigned long long)s_st_all.mirror_bytes, (unsigned long long)s_st_all.fences,
                (unsigned long long)s_st_all.mirror_pending, (unsigned long long)s_st_all.mirror_applied,
                (unsigned long long)s_st_all.mirror_overflow);
    if (s_dc != NULL)
        uart_printf("  NTB: 繋がり %s、send %llu、写しを送れなかった %llu、fence の失敗 %llu、fence を省く %s\n",
                    dc_ntb_connected() ? "あり" : "無し", (unsigned long long)s_st_all.ic_sends,
                    (unsigned long long)s_st_all.ic_mirror_lost, (unsigned long long)s_st_all.ic_fence_fail, g_dc_nofence ? "はい" : "いいえ");
    uart_printf("  write log: %s vol %u、%llu 件、データ %llu バイト%s\n", s_wl_on ? "on" : "off", s_wl_vol,
                (unsigned long long)s_wl_n, (unsigned long long)s_wl_data_used, s_wl_overflow ? "(溢れた)" : "");
}

static void ev_clear_inject(void)
{
    s_inj = 0;
    smp_spin_lock(&s_lock);
    s_delay_us = 0;
    memset(s_fail, 0, sizeof(s_fail));
    memset(s_torn, 0, sizeof(s_torn));
    s_q_cap = EV_QD_MAX;
    s_pistrict = 0;
    s_reorder_us = 0;
    smp_spin_unlock(&s_lock);
}

static uint64_t ev_num(char **p)
{
    while (**p == ' ') (*p)++;
    char *e;
    const uint64_t v = strtoull(*p, &e, 0);
    *p = e;
    return v;
}

static int ev_word(char **p, const char *w)
{
    while (**p == ' ') (*p)++;
    const size_t n = strlen(w);
    if (strncmp(*p, w, n) == 0 && ((*p)[n] == 0 || (*p)[n] == ' ')) { *p += n; return 1; }
    return 0;
}

static int ev_add_fail(blk_vol_t vol, uint64_t lba, uint32_t count)
{
    s_inj = 1;
    smp_spin_lock(&s_lock);
    for (unsigned i = 0; i < EV_MAX_FAIL; i++) {
        if (s_fail[i].count == 0) {
            s_fail[i] = (ev_fail_t){ .lba = lba, .count = count, .vol = vol };
            smp_spin_unlock(&s_lock);
            return 0;
        }
    }
    smp_spin_unlock(&s_lock);
    return -1;
}

static int ev_add_torn(blk_vol_t vol, uint64_t lba, uint32_t k)
{
    s_inj = 1;
    smp_spin_lock(&s_lock);
    for (unsigned i = 0; i < EV_MAX_TORN; i++) {
        if (!s_torn[i].armed) {
            s_torn[i] = (ev_torn_t){ .lba = lba, .k = k, .vol = vol, .armed = 1 };
            smp_spin_unlock(&s_lock);
            return 0;
        }
    }
    smp_spin_unlock(&s_lock);
    return -1;
}

/* 記憶の PI を壊す(guard の 1 ビットを反転)。データは変えない。 */
static int ev_pibad(blk_vol_t vol, uint64_t lba)
{
    ev_vol_t *v = ev_vol(vol);
    if (v == NULL || lba >= v->nblk) return -1;
    ev_blk_w(v, lba)[BLK_LBA_DATA] ^= 0x01u;
    return 0;
}

void blk_emul_cmd(const char *args)
{
    char buf[256];
    kstrlcpy(buf, args ? args : "", sizeof(buf));
    char *p = buf;
    if (ev_word(&p, "") && *p == 0) { ev_show(); return; }
    if (ev_word(&p, "stat")) { ev_show(); return; }
    if (ev_word(&p, "delay")) { s_delay_us = (uint32_t)ev_num(&p); uart_printf("blkemul: delay %u us\n", (unsigned)s_delay_us); return; }
    if (ev_word(&p, "busy")) {
        const uint64_t q = ev_num(&p);
        s_q_cap = (q == 0 || q > EV_QD_MAX) ? EV_QD_MAX : (unsigned)q;
        uart_printf("blkemul: 待ち行列の上限 %u\n", s_q_cap);
        return;
    }
    if (ev_word(&p, "reorder")) {
        const uint64_t us = ev_num(&p);
        const uint64_t seed = ev_num(&p);
        if (s_q_count) { uart_printf("blkemul: 要求が残っている間は変えない\n"); return; }
        s_reorder_us = (uint32_t)us;
        if (seed) s_reorder_rng = (uint32_t)seed;
        uart_printf("blkemul: 完了の順の入れ替え 0〜%u us(追い越し %llu 回)\n", (unsigned)s_reorder_us,
                    (unsigned long long)s_reorder_overtakes);
        return;
    }
    if (ev_word(&p, "crash")) {
        /* blkemul crash: すぐ落ちる。blkemul crash after <n>: n 個の書き込みを済ませ、次の書き込みを始める前に落ちる(段階 6)*/
        if (ev_word(&p, "after")) { s_crash_after = (int64_t)ev_num(&p); uart_printf("blkemul: 書き込み %lld 個の後に落ちる\n", (long long)s_crash_after); return; }
        if (ev_word(&p, "off")) { s_crash_after = -1; uart_printf("blkemul: 落ちる注入を外した\n"); return; }
        uart_printf("[blkemul] 注入: いま落ちる\n");
        uart_flush();
        _exit(137);
    }
    if (ev_word(&p, "picheck")) { s_picheck = ev_word(&p, "on"); uart_printf("blkemul: picheck %s\n", s_picheck ? "on" : "off"); return; }
    if (ev_word(&p, "nt")) { s_nt = ev_word(&p, "on"); uart_printf("blkemul: nt %s(書き込みをキャッシュを通さずに写す)\n", s_nt ? "on" : "off"); return; }
    if (ev_word(&p, "pistrict")) { s_pistrict = ev_word(&p, "on"); uart_printf("blkemul: pistrict %s\n", s_pistrict ? "on" : "off"); return; }
    if (ev_word(&p, "fail")) {
        if (ev_word(&p, "clear")) { smp_spin_lock(&s_lock); memset(s_fail, 0, sizeof(s_fail)); smp_spin_unlock(&s_lock); return; }
        const uint64_t lba = ev_word(&p, "any") ? UINT64_MAX : ev_num(&p);   /* any = そのボリュームのどの I/O も(段階 17.1d)*/
        const uint64_t cnt = ev_num(&p);
        const uint64_t vol = ev_num(&p);
        if (cnt == 0 || ev_add_fail((blk_vol_t)vol, lba, (uint32_t)cnt) != 0) uart_printf("blkemul fail <lba | any> <回数> [vol]\n");
        else uart_printf("blkemul: vol %u lba %llu を含む I/O を %llu 回 EIO にする\n", (unsigned)vol,
                         (unsigned long long)lba, (unsigned long long)cnt);
        return;
    }
    if (ev_word(&p, "torn")) {
        if (ev_word(&p, "clear")) { smp_spin_lock(&s_lock); memset(s_torn, 0, sizeof(s_torn)); smp_spin_unlock(&s_lock); return; }
        const uint64_t lba = ev_num(&p);
        const uint64_t k = ev_num(&p);
        const uint64_t vol = ev_num(&p);
        if (k >= BLK_FSB_LBAS || ev_add_torn((blk_vol_t)vol, lba, (uint32_t)k) != 0)
            uart_printf("blkemul torn <lba> <k = 0..7> [vol](lba を含む次の書き込みを lba から k 個だけ書いて止める)\n");
        else uart_printf("blkemul: vol %u lba %llu を含む次の書き込みを lba から %llu 個で止める\n", (unsigned)vol,
                         (unsigned long long)lba, (unsigned long long)k);
        return;
    }
    if (ev_word(&p, "find")) {
        /* blkemul find <vol> <文字列>: データの先頭がその文字列で始まる LBA を 4 つまで(試験でファイルの置き場を探す。段階 3)*/
        const uint64_t vol = ev_num(&p);
        while (*p == ' ') p++;
        const size_t n = strlen(p);
        ev_vol_t *v = ev_vol((blk_vol_t)vol);
        if (v == NULL || n == 0 || n > BLK_LBA_DATA) { uart_printf("blkemul find <vol> <文字列>\n"); return; }
        unsigned hit = 0;
        for (uint64_t k = 0; k < (v->sparse ? v->ntl * 8u : v->nblk) && hit < 4; k++) {
            const uint64_t l = v->sparse ? (v->tl[k >> 3] << 3) + (k & 7u) : k;
            if (memcmp(ev_blk(v, l), p, n) == 0) { uart_printf("blkemul: vol %u lba %llu\n", (unsigned)vol, (unsigned long long)l); hit++; }
        }
        if (!hit) uart_printf("blkemul: 見つからない\n");
        return;
    }
    if (ev_word(&p, "pibad")) {
        const uint64_t lba = ev_num(&p);
        const uint64_t vol = ev_num(&p);
        if (ev_pibad((blk_vol_t)vol, lba) != 0) uart_printf("blkemul pibad <lba> [vol]\n");
        else uart_printf("blkemul: vol %u lba %llu の記憶の guard を 1 ビット壊した\n", (unsigned)vol, (unsigned long long)lba);
        return;
    }
    if (ev_word(&p, "create")) {
        const uint64_t vol = ev_num(&p);
        const uint64_t mib = ev_num(&p);
        if (mib == 0 || ev_vol_create((blk_vol_t)vol, (mib << 20) / BLK_LBA_DATA) != 0) uart_printf("blkemul create <vol> <MiB>\n");
        return;
    }
    if (ev_word(&p, "delete")) {
        const uint64_t vol = ev_num(&p);
        if (vol == 0) { uart_printf("blkemul: vol 0 は消さない\n"); return; }
        ev_vol_delete((blk_vol_t)vol);
        return;
    }
    if (ev_word(&p, "log")) {
        if (ev_word(&p, "on")) {
            const uint64_t vol = ev_num(&p);
            uart_printf("blkemul: write log %s\n", ev_wl_start((blk_vol_t)vol) == 0 ? "on" : "を始められない");
        } else if (ev_word(&p, "off")) {
            s_wl_on = 0;
        } else if (ev_word(&p, "show")) {
            for (uint64_t i = 0; i < s_wl_n; i++) {
                const ev_wlrec_t *r = &s_wl_rec[i];
                uart_printf("  #%llu %s lba %llu n %llu st %d\n", (unsigned long long)r->seq, s_opname[r->op],
                            (unsigned long long)r->lba, (unsigned long long)r->nblk, r->status);
            }
        } else if (ev_word(&p, "replay")) {
            const uint64_t k = ev_num(&p);
            const uint64_t dst = ev_num(&p);
            uart_printf("blkemul: replay %llu -> vol %llu: %s\n", (unsigned long long)k, (unsigned long long)dst,
                        ev_wl_replay(k, (blk_vol_t)dst) == 0 ? "OK" : "NG(大きさの同じ別のボリュームを作っておく)");
        } else {
            uart_printf("blkemul log on [vol] | off | show | replay <k> <dstvol>\n");
        }
        return;
    }
    if (ev_word(&p, "clear")) { ev_clear_inject(); memset(&s_st, 0, sizeof(s_st)); return; }
    if (ev_word(&p, "selftest")) { (void)blk_emul_selftest(); return; }
    if (ev_word(&p, "resize")) {
        /* resize <vol> <MiB>: 今より大きければボリュームを大きくしてから、FS へ容量の変更を知らせる(段階 16.4)*/
        char *e1;
        const unsigned long vol = strtoul(p, &e1, 0), mib = strtoul(e1, NULL, 0);
        const uint64_t nb = ((uint64_t)mib << 20) / BLK_LBA_DATA;
        if (vol >= BLKEMUL_MAX_VOLS || !s_vol[vol].in_use || mib == 0) { uart_printf("blkemul resize <vol> <MiB>\n"); return; }
        if (nb > s_vol[vol].nblk && ev_vol_grow((blk_vol_t)vol, nb) != 0) { uart_printf("blkemul: ボリューム %lu を大きくできない\n", vol); return; }
        const ufs_event_t ev = { UFS_EV_VOL_RESIZE, (blk_vol_t)vol, nb };
        ufs_event(&ev);
        return;
    }
    uart_printf("blkemul [stat] | delay <us> | fail <lba> <n> [vol] | fail clear | pibad <lba> [vol] |\n"
                "        torn <lba> <k> [vol] | torn clear | busy <qd> | picheck on|off | pistrict on|off |\n"
                "        create <vol> <MiB> | delete <vol> | log on [vol]|off|show|replay <k> <dst> | clear | selftest\n");
}

/*=================================================================
 * 自己検査: 注入が効くことを陽性 / 陰性の対で確かめる(PLAN.md 7 章の段階 0)。
 *
 * ファイル側の立場で blk_ops_t を通して I/O を出し、klib の kpi_* で PI を付け・照合する。
 * 専用の小さいボリューム(T = 4 MiB)と作り直し先(R)を作って使い、終わったら消す(vol 0 には触らない)。
 * ===============================================================*/
typedef struct { volatile int done; int status; uint64_t t_done; } st_io_t;

static void st_cb(void *arg, int status)
{
    st_io_t *io = (st_io_t *)arg;
    io->status = status;
    io->t_done = timer_now();
    io->done = 1;
}

static int st_wait(st_io_t *io, uint32_t ms)
{
    const uint64_t t0 = timer_now();
    while (!io->done) {
        job_scheduler_tick();
        if (timeout_ms(t0, ms)) return -1;
    }
    return 0;
}

static void st_tick_us(uint32_t us)
{
    const uint64_t t0 = timer_now();
    while (!timeout_us(t0, us)) job_scheduler_tick();
}

#define ST_MAXBLK 16u
static uint8_t s_st_data[ST_MAXBLK * BLK_LBA_DATA];
static uint8_t s_st_buf[ST_MAXBLK * BLK_LBA_STRIDE];
static uint8_t s_st_buf2[ST_MAXBLK * BLK_LBA_STRIDE];

/* LBA ごとに中身の決まる模様(seed が違えば違う中身) */
static void st_pattern(uint8_t *d, uint64_t lba, uint32_t nblk, uint32_t seed)
{
    for (uint32_t b = 0; b < nblk; b++) {
        uint32_t x = (uint32_t)(lba + b) * 2654435761u ^ seed * 40503u ^ 0x9E3779B9u;
        for (uint32_t i = 0; i < BLK_LBA_DATA; i++) {
            x = x * 1103515245u + 12345u;
            d[b * BLK_LBA_DATA + i] = (uint8_t)(x >> 16);
        }
    }
}

static int st_write_buf(blk_vol_t v, uint64_t lba, uint32_t nblk, uint8_t *buf)
{
    blk_sge_t sge = { buf, nblk * BLK_LBA_STRIDE };
    blk_sgl_t sgl = { &sge, 1 };
    st_io_t io = { 0 };
    const int rc = s_ops.write(v, lba, nblk, &sgl, BLK_WF_NONE, st_cb, &io);
    if (rc != BLK_OK) return rc;
    if (st_wait(&io, 2000) != 0) return -100;
    return io.status;
}

static int st_write(blk_vol_t v, uint64_t lba, uint32_t nblk, uint32_t seed)
{
    st_pattern(s_st_data, lba, nblk, seed);
    kpi_copy_in(s_st_buf, s_st_data, nblk, lba);
    return st_write_buf(v, lba, nblk, s_st_buf);
}

static int st_read_raw(blk_vol_t v, uint64_t lba, uint32_t nblk, uint8_t *buf)
{
    blk_sge_t sge = { buf, nblk * BLK_LBA_STRIDE };
    blk_sgl_t sgl = { &sge, 1 };
    st_io_t io = { 0 };
    const int rc = s_ops.read(v, lba, nblk, &sgl, st_cb, &io);
    if (rc != BLK_OK) return rc;
    if (st_wait(&io, 2000) != 0) return -100;
    return io.status;
}

/* 読んで照合し、LBA ごとに seed[i] の模様か(seed 0 = 書いていない = 0)を見る。
 * 戻り値: 0 = 全部合う、1 = PI の誤り(*bad に番号)、2 = 中身が違う(*bad に番号)、負 = I/O の失敗 */
static int st_verify(blk_vol_t v, uint64_t lba, uint32_t nblk, const uint32_t *seed, uint32_t *bad)
{
    const int rc = st_read_raw(v, lba, nblk, s_st_buf2);
    if (rc != BLK_OK) return rc;
    static uint8_t got[ST_MAXBLK * BLK_LBA_DATA];
    if (kpi_copy_out(got, s_st_buf2, nblk, lba, bad) != KPI_OK) return 1;
    for (uint32_t i = 0; i < nblk; i++) {
        uint8_t want[BLK_LBA_DATA];
        if (seed[i]) st_pattern(want, lba + i, 1, seed[i]);
        else memset(want, 0, sizeof(want));
        if (memcmp(got + i * BLK_LBA_DATA, want, BLK_LBA_DATA) != 0) { *bad = i; return 2; }
    }
    return 0;
}

static void st_fill(uint32_t *s, uint32_t n, uint32_t v) { for (uint32_t i = 0; i < n; i++) s[i] = v; }

static int s_st_fail;
static void st_report(const char *name, int ok, const char *detail)
{
    uart_printf("  %s %s%s%s\n", ok ? "OK" : "NG", name, detail ? " -- " : "", detail ? detail : "");
    if (!ok) s_st_fail++;
}

int blk_emul_selftest(void)
{
    if (s_job == NULL) { uart_printf("blkemul: 初期化されていない\n"); return -1; }
    const int T = ev_free_slot();
    if (T < 0 || ev_vol_create((blk_vol_t)T, (4u << 20) / BLK_LBA_DATA) != 0) { uart_printf("blkemul: 試験のボリュームを作れない\n"); return -1; }
    const int R = ev_free_slot();
    if (R < 0 || ev_vol_create((blk_vol_t)R, (4u << 20) / BLK_LBA_DATA) != 0) { ev_vol_delete((blk_vol_t)T); return -1; }
    const blk_vol_t t = (blk_vol_t)T, rv = (blk_vol_t)R;
    ev_clear_inject();
    const int picheck0 = s_picheck;
    s_picheck = 1;   /* 照合の陽性 / 陰性の対を見るので、既定(off)に関わらず照合する */
    const ev_stat_t st0 = s_st;
    s_st_fail = 0;
    char msg[160];
    uint32_t seed[ST_MAXBLK], bad = 0;
    uart_printf("[blkemul selftest] 試験のボリューム %u、作り直し先 %u\n", t, rv);

    /* 0. 照合の実装どうし(1 ビットずつ / PCLMULQDQ)が合う */
    {
        int ok = ev_crc16((const uint8_t *)"123456789", 9) == 0xD0DBu &&
                 ev_crc16_bitwise((const uint8_t *)"123456789", 9) == 0xD0DBu;
        uint8_t b[BLK_LBA_DATA];
        for (unsigned k = 0; k < 64 && ok; k++) {
            st_pattern(b, k, 1, 77);
            const uint16_t g = ev_crc16(b, sizeof(b));
            ok = g == ev_crc16_bitwise(b, sizeof(b)) && g == osal_crc16_t10dif(b, sizeof(b));
        }
        for (unsigned k = 1; k <= 40u && ok; k++)   /* 8 バイトの塊と端の残りの組み合わせ */
            ok = ev_crc16(b + 3, k) == ev_crc16_bitwise(b + 3, k);
        st_report("CRC16: 表引き(8 バイトずつ)・1 ビットずつ・osal_crc16_t10dif の 3 つが一致(\"123456789\" = 0xD0DB と 64 ブロック、1〜40 バイト)", ok, NULL);
    }

    /* 1. 非同期: 受けた関数の中では cb を呼ばない */
    {
        st_pattern(s_st_data, 0, 8, 1);
        kpi_copy_in(s_st_buf, s_st_data, 8, 0);
        blk_sge_t sge = { s_st_buf, 8 * BLK_LBA_STRIDE };
        blk_sgl_t sgl = { &sge, 1 };
        st_io_t io = { 0 };
        const int rc = s_ops.write(t, 0, 8, &sgl, 0, st_cb, &io);
        const int sync_done = io.done;
        const int w = st_wait(&io, 2000);
        snprintf(msg, sizeof(msg), "rc %d、受けた直後の done %d、完了 %d", rc, sync_done, io.status);
        st_report("非同期の完了(受けた直後は未完了、ジョブの step で完了)", rc == 0 && !sync_done && w == 0 && io.status == 0, msg);
    }

    /* 2. delay: 陰性(0 us)/ 陽性(3000 us) */
    {
        uint64_t lat[2];
        int early_done = 1;
        for (int k = 0; k < 2; k++) {
            s_delay_us = k ? 3000u : 0u;
            st_pattern(s_st_data, 8, 8, 2);
            kpi_copy_in(s_st_buf, s_st_data, 8, 8);
            blk_sge_t sge = { s_st_buf, 8 * BLK_LBA_STRIDE };
            blk_sgl_t sgl = { &sge, 1 };
            st_io_t io = { 0 };
            const uint64_t t0 = timer_now();
            (void)s_ops.write(t, 8, 8, &sgl, 0, st_cb, &io);
            if (k) { st_tick_us(1000); early_done = io.done; }
            (void)st_wait(&io, 2000);
            lat[k] = ticks_to_us(io.t_done - t0);
        }
        s_delay_us = 0;
        snprintf(msg, sizeof(msg), "delay 0: %llu us、delay 3000: %llu us(1 ms の時点で完了 %d)",
                 (unsigned long long)lat[0], (unsigned long long)lat[1], early_done);
        st_report("delay(陰性 < 1000 us / 陽性 >= 3000 us かつ 1 ms では未完了)", lat[0] < 1000u && lat[1] >= 3000u && !early_done, msg);
    }

    /* 3. fail: 対象の LBA を含む I/O だけが n 回 EIO になり、失敗した書き込みは中身を変えない */
    {
        int ok = st_write(t, 100, 8, 3) == BLK_OK;                 /* 元の中身 A */
        ok = ok && ev_add_fail(t, 104, 2) == 0;
        const int r_other = st_write(t, 200, 8, 9);               /* 陰性: 104 を含まない */
        const int r1 = st_write(t, 100, 8, 4);                    /* 陽性: EIO(残り 1)*/
        const int r2 = st_read_raw(t, 100, 8, s_st_buf2);         /* 陽性: EIO(残り 0)*/
        st_fill(seed, 8, 3);
        const int v1 = st_verify(t, 100, 8, seed, &bad);          /* 使い切った: 読める、中身は A のまま */
        const int r3 = st_write(t, 100, 8, 4);
        st_fill(seed, 8, 4);
        const int v2 = st_verify(t, 100, 8, seed, &bad);
        snprintf(msg, sizeof(msg), "対象外 %d、1 回目 %d、2 回目 %d、使い切った後の照合 %d、書き直し %d / %d",
                 r_other, r1, r2, v1, r3, v2);
        st_report("fail(陰性: 対象外の LBA は成功 / 陽性: 2 回だけ EIO、失敗した書き込みは中身を変えない)",
                  ok && r_other == BLK_OK && r1 == BLK_EIO && r2 == BLK_EIO && v1 == 0 && r3 == BLK_OK && v2 == 0, msg);
    }

    /* 4. pibad: 記憶の PI を壊すと、ファイル側の照合(kpi)がその LBA で落ちる */
    {
        int ok = st_write(t, 300, 8, 5) == BLK_OK;
        st_fill(seed, 8, 5);
        const int v0 = st_verify(t, 300, 8, seed, &bad);          /* 陰性 */
        ok = ok && ev_pibad(t, 303) == 0;
        uint32_t bad1 = 99;
        const int v1 = st_verify(t, 300, 8, seed, &bad1);         /* 陽性: 番号 3 で PI の誤り */
        const int w = st_write(t, 300, 8, 5);                     /* 書き直せば直る */
        const int v2 = st_verify(t, 300, 8, seed, &bad);
        snprintf(msg, sizeof(msg), "壊す前 %d、壊した後 %d(番号 %u)、書き直した後 %d", v0, v1, bad1, v2);
        st_report("pibad(陰性: 照合が通る / 陽性: LBA 303 = 番号 3 で guard の誤り)",
                  ok && v0 == 0 && v1 == 1 && bad1 == 3 && w == BLK_OK && v2 == 0, msg);
    }

    /* 5. 模擬の PI の照合(別の実装): 正しい PI は数えず、壊した PI は数える。pistrict なら断って中身を変えない */
    {
        const uint64_t g0 = s_st.pi_err_guard, r0 = s_st.pi_err_ref;
        const int w0 = st_write(t, 400, 8, 6);                    /* 陰性 */
        const uint64_t g1 = s_st.pi_err_guard, r1 = s_st.pi_err_ref;
        st_pattern(s_st_data, 400, 8, 7);
        kpi_copy_in(s_st_buf, s_st_data, 8, 400);
        s_st_buf[2 * BLK_LBA_STRIDE + 10] ^= 0x40u;               /* 番号 2 のデータを PI を付けた後で壊す */
        const int w1 = st_write_buf(t, 400, 8, s_st_buf);
        const uint64_t g2 = s_st.pi_err_guard, last_g = s_st.pi_last_lba;
        kpi_copy_in(s_st_buf, s_st_data, 8, 401);                 /* ref を 1 つずらして付ける */
        const int w2 = st_write_buf(t, 400, 8, s_st_buf);
        const uint64_t r2 = s_st.pi_err_ref;
        /* pistrict: 断る(BLK_EPI)。中身は前の書き込み(seed 7 の ref ずれ)のまま */
        st_pattern(s_st_data, 400, 8, 6);
        kpi_copy_in(s_st_buf, s_st_data, 8, 400);
        const int w3 = st_write_buf(t, 400, 8, s_st_buf);         /* 正しい PI で seed 6 に戻す */
        s_pistrict = 1;
        st_pattern(s_st_data, 400, 8, 8);
        kpi_copy_in(s_st_buf, s_st_data, 8, 400);
        s_st_buf[5 * BLK_LBA_STRIDE] ^= 0x01u;
        const int w4 = st_write_buf(t, 400, 8, s_st_buf);
        s_pistrict = 0;
        st_fill(seed, 8, 6);
        const int v4 = st_verify(t, 400, 8, seed, &bad);
        snprintf(msg, sizeof(msg), "正しい PI: guard +%llu ref +%llu / 壊したデータ: guard +%llu(LBA %llu)/ ref ずれ: ref +%llu / strict: %d、中身 %d",
                 (unsigned long long)(g1 - g0), (unsigned long long)(r1 - r0), (unsigned long long)(g2 - g1),
                 (unsigned long long)last_g, (unsigned long long)(r2 - r1), w4, v4);
        st_report("書き込みの PI の照合(陰性: 0 件 / 陽性: guard 1 件 LBA 402・ref 8 件 / strict は BLK_EPI で中身を変えない)",
                  w0 == 0 && g1 == g0 && r1 == r0 && w1 == 0 && g2 - g1 == 1 && last_g == 402 && w2 == 0 &&
                  r2 - r1 == 8 && w3 == 0 && w4 == BLK_EPI && v4 == 0, msg);
    }

    /* 6. torn: 8 LBA の先頭 k 個だけ書いて BLK_EABORT。注入しなければ全部書ける */
    {
        int ok = st_write(t, 500, 8, 10) == BLK_OK;               /* 古い中身 D */
        const int w0 = st_write(t, 500, 8, 11);                   /* 陰性: 全部 E */
        st_fill(seed, 8, 11);
        const int v0 = st_verify(t, 500, 8, seed, &bad);
        ok = ok && st_write(t, 500, 8, 10) == BLK_OK;             /* D に戻す */
        ok = ok && ev_add_torn(t, 500, 3) == 0;
        const int w1 = st_write(t, 500, 8, 11);                   /* 陽性 */
        for (int i = 0; i < 8; i++) seed[i] = i < 3 ? 11u : 10u;
        const int v1 = st_verify(t, 500, 8, seed, &bad);
        const int w2 = st_write(t, 500, 8, 11);                   /* 1 回で外れる */
        st_fill(seed, 8, 11);
        const int v2 = st_verify(t, 500, 8, seed, &bad);
        snprintf(msg, sizeof(msg), "注入なし %d / %d、torn k=3 %d / %d、次の書き込み %d / %d", w0, v0, w1, v1, w2, v2);
        st_report("torn(陰性: 8 個とも新しい / 陽性: 先頭 3 個だけ新しく BLK_EABORT、1 回で外れる)",
                  ok && w0 == 0 && v0 == 0 && w1 == BLK_EABORT && v1 == 0 && w2 == 0 && v2 == 0, msg);
    }

    /* 7. busy: 待ち行列の上限を超えたら BLK_EBUSY(cb は呼ばない)。上限の中なら受ける */
    {
        s_delay_us = 2000u;
        s_q_cap = 4u;
        st_io_t io[5] = { 0 };
        int rc[5];
        st_pattern(s_st_data, 600, 1, 12);
        kpi_copy_in(s_st_buf, s_st_data, 1, 600);
        blk_sge_t sge = { s_st_buf, BLK_LBA_STRIDE };
        blk_sgl_t sgl = { &sge, 1 };
        for (int i = 0; i < 5; i++) rc[i] = s_ops.write(t, 600, 1, &sgl, 0, st_cb, &io[i]);
        for (int i = 0; i < 4; i++) (void)st_wait(&io[i], 2000);
        st_tick_us(100);
        const int rc5_cb = io[4].done;
        const int again = st_write(t, 600, 1, 12);
        s_delay_us = 0;
        s_q_cap = EV_QD_MAX;
        snprintf(msg, sizeof(msg), "rc %d %d %d %d / 5 件目 %d(cb %d)、空いた後 %d", rc[0], rc[1], rc[2], rc[3], rc[4], rc5_cb, again);
        st_report("busy(陰性: 上限 4 まで受ける・空けば受ける / 陽性: 5 件目は BLK_EBUSY で cb を呼ばない)",
                  rc[0] == 0 && rc[1] == 0 && rc[2] == 0 && rc[3] == 0 && rc[4] == BLK_EBUSY && !rc5_cb && again == 0, msg);
    }

    /* 8. write log: k 番目までの書き込みだけが残った像を作り直し、模型と一字一句比べる */
    {
        const uint64_t L = 700, N = 16;   /* 700..715 */
        static uint8_t model[5][16 * BLK_LBA_STRIDE];
        int ok = st_read_raw(t, L, (uint32_t)N, model[0]) == BLK_OK;
        ok = ok && ev_wl_start(t) == 0;
        /* W1: 700..707 seed 20 */
        memcpy(model[1], model[0], sizeof(model[0]));
        st_pattern(s_st_data, 700, 8, 20);
        kpi_copy_in(model[1] + 0 * BLK_LBA_STRIDE, s_st_data, 8, 700);
        ok = ok && st_write(t, 700, 8, 20) == BLK_OK;
        /* W2: 704..711 seed 21(W1 と重なる)*/
        memcpy(model[2], model[1], sizeof(model[0]));
        st_pattern(s_st_data, 704, 8, 21);
        kpi_copy_in(model[2] + 4 * BLK_LBA_STRIDE, s_st_data, 8, 704);
        ok = ok && st_write(t, 704, 8, 21) == BLK_OK;
        /* W3: unmap 700..701 */
        memcpy(model[3], model[2], sizeof(model[0]));
        for (uint64_t l = 700; l < 702; l++) ev_set_zero(model[3] + (l - L) * BLK_LBA_STRIDE, l);
        {
            st_io_t io = { 0 };
            ok = ok && s_ops.unmap(t, 700, 2, st_cb, &io) == BLK_OK && st_wait(&io, 2000) == 0 && io.status == 0;
        }
        /* W4: 708..715 seed 22 を torn k=2(708, 709 だけ)*/
        memcpy(model[4], model[3], sizeof(model[0]));
        st_pattern(s_st_data, 708, 8, 22);
        kpi_copy_in(model[4] + 8 * BLK_LBA_STRIDE, s_st_data, 2, 708);
        ok = ok && ev_add_torn(t, 708, 2) == 0;
        ok = ok && st_write(t, 708, 8, 22) == BLK_EABORT;
        /* 失敗した書き込み(fail)は記録されない */
        ok = ok && ev_add_fail(t, 712, 1) == 0 && st_write(t, 712, 4, 23) == BLK_EIO;
        s_wl_on = 0;
        const uint64_t nrec = s_wl_n;
        int match = 1, distinct = 1;
        char per[64] = "";
        for (uint64_t k = 0; k <= 4; k++) {
            if (ev_wl_replay(k, rv) != 0) { match = 0; break; }
            const int m = memcmp(ev_blk(&s_vol[rv], L), model[k], N * BLK_LBA_STRIDE) == 0;
            /* 範囲の外は log を始めた時点のまま(= 試験のボリュームの今の中身と同じ)*/
            const int outside = memcmp(s_vol[rv].mem, s_vol[t].mem, L * BLK_LBA_STRIDE) == 0 &&
                                memcmp(ev_blk(&s_vol[rv], L + N), ev_blk(&s_vol[t], L + N),
                                       (s_vol[t].nblk - L - N) * BLK_LBA_STRIDE) == 0;
            if (!m || !outside) match = 0;
            if (k > 0 && memcmp(model[k], model[k - 1], sizeof(model[0])) == 0) distinct = 0;
            size_t len = strlen(per);
            snprintf(per + len, sizeof(per) - len, "%s%d", k ? " " : "", m && outside);
        }
        const int full = ev_wl_replay(nrec, rv) == 0 && memcmp(s_vol[rv].mem, s_vol[t].mem, s_vol[t].bytes) == 0;
        /* 陰性: 1 件少ない像は今の中身と違う */
        const int differs = ev_wl_replay(nrec - 1, rv) == 0 && memcmp(s_vol[rv].mem, s_vol[t].mem, s_vol[t].bytes) != 0;
        snprintf(msg, sizeof(msg), "記録 %llu 件、k = 0..4 の一致 [%s]、全件 = 今の中身 %d、1 件少ない像は違う %d",
                 (unsigned long long)nrec, per, full, differs);
        st_report("write log(k ごとの像が模型と一致、torn は書いた 2 個だけ、失敗は記録しない)",
                  ok && nrec == 4 && match && distinct && full && differs, msg);
    }

    /* 9. スナップショット: その時点の中身を読み出し専用で見せる */
    {
        st_io_t io = { 0 };
        int ok = st_write(t, 800, 8, 30) == BLK_OK;
        ok = ok && s_ops.snap_create(t, "st1", st_cb, &io) == BLK_OK && st_wait(&io, 5000) == 0 && io.status == 0;
        blk_snap_t list[4];
        const int n = s_ops.snap_list(t, list, 4);
        blk_vol_t sv = 0;
        ok = ok && n == 1 && strcmp(list[0].name, "st1") == 0 && s_ops.snap_open(t, list[0].id, &sv) == BLK_OK;
        ok = ok && st_write(t, 800, 8, 31) == BLK_OK;
        st_fill(seed, 8, 30);
        const int vs = ok ? st_verify(sv, 800, 8, seed, &bad) : -1;    /* 古い中身 */
        st_fill(seed, 8, 31);
        const int vt = st_verify(t, 800, 8, seed, &bad);               /* 新しい中身 */
        const int ws = ok ? st_write(sv, 800, 8, 32) : 0;              /* 書けない */
        snprintf(msg, sizeof(msg), "スナップショット %d 個、古い中身 %d、元は新しい中身 %d、スナップショットへの書き込み %d", n, vs, vt, ws);
        st_report("snapshot(取った後の書き込みが見えない・書くと BLK_EROFS)", ok && vs == 0 && vt == 0 && ws == BLK_EROFS, msg);
        if (n == 1) ev_vol_delete(list[0].id);
    }

    /* 10. unmap: 0 のデータと ref = LBA の PI で読める */
    {
        int ok = st_write(t, 900, 8, 40) == BLK_OK;
        st_io_t io = { 0 };
        ok = ok && s_ops.unmap(t, 900, 8, st_cb, &io) == BLK_OK && st_wait(&io, 2000) == 0 && io.status == 0;
        st_fill(seed, 8, 0);
        const int v = st_verify(t, 900, 8, seed, &bad);
        snprintf(msg, sizeof(msg), "照合 %d", v);
        st_report("unmap(0 で読め、PI が通る)", ok && v == 0, msg);
    }

    /* 11. 二重化(1 コントローラ): 相方なし、ダミーリードは数えるだけ */
    {
        uint64_t f0 = s_st.fences, m0 = s_st.mirror_writes;
        uint32_t sz = 0;
        void *base = s_ops.ic_mirror_base(&sz);
        const int a = s_ops.ic_mirror_write(0, base, 64);
        const int b = s_ops.ic_mirror_write(sz - 8u, base, 16);   /* 範囲外 */
        s_ops.ic_fence();
        const int snd = s_ops.ic_send("x", 1, st_cb, NULL);
        /* 段階 6: ダミーリードの前は相方の側(/dev/shm)が変わらず、後で変わる。領域の末尾 64 バイト(安定記憶の外)で試す */
        int held = 1, landed = 1;
        if (s_peer) {
            uint8_t *own = (uint8_t *)base + sz - 64u;
            uint8_t keep[64];
            memcpy(keep, own, 64);
            for (unsigned i = 0; i < 64; i++) own[i] = (uint8_t)(keep[i] ^ 0x5Au);
            (void)s_ops.ic_mirror_write(sz - 64u, own, 64);
            held = memcmp(s_peer + sz - 64u, keep, 64) == 0;
            s_ops.ic_fence();
            landed = memcmp(s_peer + sz - 64u, own, 64) == 0;
            memcpy(own, keep, 64);
            (void)s_ops.ic_mirror_write(sz - 64u, own, 64);
            s_ops.ic_fence();
            m0 += 2;
        }
        snprintf(msg, sizeof(msg), "self %d peer %d、mirror %d / 範囲外 %d、fence +%llu、send %d、確定前は届かない %d / 確定で届く %d",
                 s_ops.self_id(), s_ops.peer_alive(), a, b, (unsigned long long)(s_st.fences - f0), snd, held, landed);
        st_report("ic(self 0・相方なし・範囲外は BLK_EINVAL・fence を数える・send は BLK_ENOPEER)",
                  s_ops.self_id() == 0 && !s_ops.peer_alive() && a == 0 && b == BLK_EINVAL &&
                  s_st.fences - f0 == (s_peer ? 3u : 1u) && s_st.mirror_writes - m0 == 1 && s_st.mirror_pending == 0 &&
                  snd == BLK_ENOPEER && held && landed, msg);
    }

    /* 12. step の区切り(D18): (A) 8 LBA の書き込み 64 件を一度に積む、(B) 1,024 LBA(512 KiB)の書き込み 1 件を
     *     write log を取りながら、(C) 同じ大きさの pistrict の書き込み(途中に PI の誤り 1 つ)、(D) 1,024 LBA の読み出し。
     *     どれも 1 件の途中で区切って次の step へ回し、どの step も 50 us を超えない。区切っても中身は正しい
     *     (B は write log の作り直しが今の中身と一致、C は断って中身を変えない、D は全部の PI が通る)。
     *     陰性の見方: 区切りが無ければ (B) は 1 回の step で約 1.7 ms かかる(区切る前の版で 64 KiB に 216〜253 us)。 */
    {
        enum { BIG = 1024 };
        static st_io_t io[64];
        static uint8_t big[BIG * BLK_LBA_STRIDE], bigd[BIG * BLK_LBA_DATA];
        memset(io, 0, sizeof(io));
        st_pattern(s_st_data, 1000, 8, 50);
        kpi_copy_in(s_st_buf, s_st_data, 8, 1000);
        blk_sge_t sge = { s_st_buf, 8 * BLK_LBA_STRIDE };
        blk_sgl_t sgl = { &sge, 1 };
        const uint64_t steps0 = s_st.steps, over0 = s_st.steps_over50, split0 = s_st.split;
        const uint64_t max0 = s_st.step_max_us;
        s_st.step_max_us = 0;
        int okA = 1;
        for (int i = 0; i < 64 && okA; i++) okA = s_ops.write(t, 1000, 8, &sgl, 0, st_cb, &io[i]) == BLK_OK;
        for (int i = 0; i < 64 && okA; i++) okA = st_wait(&io[i], 2000) == 0 && io[i].status == 0;
        /* (B) */
        st_pattern(bigd, 2048, BIG, 51);
        kpi_copy_in(big, bigd, BIG, 2048);
        int okB = ev_wl_start(t) == 0 && st_write_buf(t, 2048, BIG, big) == BLK_OK;
        s_wl_on = 0;
        okB = okB && s_wl_n == 1 && ev_wl_replay(1, rv) == 0 && memcmp(s_vol[rv].mem, s_vol[t].mem, s_vol[t].bytes) == 0;
        /* (C) */
        st_pattern(bigd, 2048, BIG, 52);
        kpi_copy_in(big, bigd, BIG, 2048);
        big[700 * BLK_LBA_STRIDE + 3] ^= 0x80u;
        s_pistrict = 1;
        const int wc = st_write_buf(t, 2048, BIG, big);
        s_pistrict = 0;
        /* (D) 中身は (B) のまま */
        blk_sge_t bsge = { big, BIG * BLK_LBA_STRIDE };
        blk_sgl_t bsgl = { &bsge, 1 };
        st_io_t rio = { 0 };
        int okD = s_ops.read(t, 2048, BIG, &bsgl, st_cb, &rio) == BLK_OK && st_wait(&rio, 2000) == 0 && rio.status == 0;
        static uint8_t want[BIG * BLK_LBA_DATA];
        st_pattern(want, 2048, BIG, 51);
        okD = okD && kpi_copy_out(bigd, big, BIG, 2048, &bad) == KPI_OK && memcmp(bigd, want, sizeof(want)) == 0;
        const uint64_t steps = s_st.steps - steps0, over = s_st.steps_over50 - over0, mx = s_st.step_max_us;
        const uint64_t split = s_st.split - split0;
        if (max0 > s_st.step_max_us) s_st.step_max_us = max0;
        snprintf(msg, sizeof(msg), "A %d / B %d / C %d / D %d、step %llu 回(途中で区切った %llu 回)、最大 %llu us、50 us 超 %llu 回",
                 okA, okB, wc, okD, (unsigned long long)steps, (unsigned long long)split, (unsigned long long)mx,
                 (unsigned long long)over);
        st_report("step の区切り(大きい要求も途中で区切り、どの step も 50 us 以内、区切っても中身が正しい)",
                  /* 区切りの数: 1,024 LBA の 3 件(B・C の照合と写し・D)はどれも 1 step に収まらない(費用の上限で書き込み 256 /
                   * 読み出し 512 ブロック)。2026-12-08 に費用の上限を広げる前は 100 回以上、広げた後は約 60 回 */
                  okA && okB && wc == BLK_EPI && okD && split >= 10 && over == 0, msg);
    }

    snprintf(msg, sizeof(msg), "step %llu 回、最大 %llu us、50 us 超 %llu 回",
             (unsigned long long)(s_st.steps - st0.steps), (unsigned long long)s_st.step_max_us,
             (unsigned long long)(s_st.steps_over50 - st0.steps_over50));
    uart_printf("  (参考)%s\n", msg);

    ev_clear_inject();
    s_picheck = picheck0;
    ev_vol_delete(t);
    ev_vol_delete(rv);
    if (s_wl_vol == t) { s_wl_on = 0; s_wl_n = 0; }
    uart_printf("[blkemul selftest] %s(不合格 %d)\n", s_st_fail ? "不合格" : "合格", s_st_fail);
    return s_st_fail ? -1 : 0;
}

/*=================================================================
 * 試験から使う口(FS の試験: fs_test.c)。シェルのコマンドと同じことを関数で。
 * ===============================================================*/
int blk_emul_vol_create(blk_vol_t v, uint64_t mib) { return ev_vol_create(v, (mib << 20) / BLK_LBA_DATA); }
int blk_emul_vol_create_sparse(blk_vol_t v, uint64_t mib) { return ev_vol_create_ex(v, (mib << 20) / BLK_LBA_DATA, 1); }
int blk_emul_vol_create_shm(blk_vol_t v, uint64_t mib) { return ev_vol_create_shm(v, (mib << 20) / BLK_LBA_DATA); }
void blk_emul_vol_delete(blk_vol_t v) { if (v != 0) ev_vol_delete(v); }
int blk_emul_vol_grow(blk_vol_t v, uint64_t nblk) { return ev_vol_grow(v, nblk); }
int blk_emul_free_vol(void) { return ev_free_slot(); }
int blk_emul_wl_start(blk_vol_t v) { return ev_wl_start(v); }
void blk_emul_wl_stop(void) { s_wl_on = 0; }
uint64_t blk_emul_wl_count(void) { return s_wl_n; }
int blk_emul_wl_replay(uint64_t k, blk_vol_t dst) { return ev_wl_replay(k, dst); }
int blk_emul_wl_rec(uint64_t i, uint64_t *lba, uint64_t *nblk, int *status)
{
    if (i >= s_wl_n) return -1;
    *lba = s_wl_rec[i].lba;
    *nblk = s_wl_rec[i].nblk;
    *status = s_wl_rec[i].status;
    return 0;
}
int blk_emul_inject_torn(blk_vol_t v, uint64_t lba, uint32_t k) { return ev_add_torn(v, lba, k); }
int blk_emul_inject_fail(blk_vol_t v, uint64_t lba, uint32_t n) { return ev_add_fail(v, lba, n); }
void blk_emul_inject_clear(void) { ev_clear_inject(); }
int blk_emul_copy_vol(blk_vol_t src, blk_vol_t dst)
{
    ev_vol_t *a = ev_vol(src), *b = ev_vol(dst);
    return a == NULL || b == NULL ? -1 : ev_vol_copy(b, a);
}
uint64_t blk_emul_touched_at(blk_vol_t id, uint64_t i) { const ev_vol_t *v = ev_vol(id); return v && i < v->ntl ? v->tl[i] : 0; }
/* 使用量: 0 でない中身のブロックの数(UNMAP した所は 0 に戻る。段階 16.5)*/
uint64_t blk_emul_used(blk_vol_t id, uint64_t from, uint64_t to)
{
    const ev_vol_t *v = ev_vol(id);
    uint64_t n = 0;
    if (v == NULL) return 0;
    for (uint64_t i = 0; i < (v->sparse ? v->ntl : v->nblk / 8u); i++) {
        const uint64_t lba = (v->sparse ? v->tl[i] : i) << 3;
        int used = 0;
        if ((lba >> 3) < from || (lba >> 3) >= to) continue;
        for (uint32_t k = 0; k < 8u && !used; k++) {
            const uint64_t *p = (const uint64_t *)(const void *)ev_blk(v, lba + k);
            for (uint32_t j = 0; j < BLK_LBA_DATA / 8u && !used; j++) used = p[j] != 0;
        }
        n += (uint64_t)used;
    }
    return n;
}
uint64_t blk_emul_touched(blk_vol_t id) { const ev_vol_t *v = ev_vol(id); return v ? v->ntl : 0; }
void blk_emul_set_reorder(uint32_t max_us, uint32_t seed)
{
    s_reorder_us = max_us;
    if (seed) s_reorder_rng = seed;
}
uint64_t blk_emul_reorder_overtakes(void) { return s_reorder_overtakes; }
