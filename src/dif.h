#ifndef DIF_H
#define DIF_H
/*=================================================================
 * ターゲットの RAM ディスクの保護情報(T10-DIF、Type 1 と同じ形)。
 *
 * **RAM ディスクは 1 ブロック 520 バイト**(データ 512 + PI 8)で並べる(DIF_STRIDE)。PI は
 * guard = CRC16 / app tag = 0 / ref tag = LBA の下位 32 ビットで、どれもビッグエンディアン。
 *
 * **RAM ディスクを指すポインタは「データだけを数えた位置」**(論理位置)で扱う: 記憶域の先頭を
 * disk として、LBA lba のデータの o バイト目は disk + lba * 512 + o と書く(以前の連続した形と同じ式)。
 * そのポインタで直に読み書きしてはいけない(実際の場所は disk + lba * 520 + o)。写す・比べる・
 * CRC を取るときは dif_lcopy_in() / dif_lcopy_out() / dif_lmemcmp() / dif_lcrc32c() を使う。
 * これらは引数が登録した記憶域(dif_region_add())の中を指していれば読み替え、外ならふつうに写す。
 *
 * - 書き込み: データが RAM ディスクにそろい、成功を返す前に PI を付ける(dif_store())。
 * - 読み出し: 送る前に照合する(dif_load())。合わなければホストにはエラーを返す。
 * - RDMA(NVMe-oF RDMA / iSER)は、HCA の署名 mkey で「ワイヤ側 512 バイト / メモリ側 520 バイト」と
 *   読み替えさせる(mlx5_qp_post_rdma_sig())。ramdif on なら同時に HCA が PI を付け・照合する。
 * ===============================================================*/
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "crc16t10.h"
#include "smp.h"

#define DIF_BLOCK   512u
#define DIF_PI_SIZE 8u
/* 1 ブロックの間隔(既定 520 = データ 512 + PI 8)。試験のときだけビルドで変えられる
 * (例: EXTRA_CFLAGS=-DDIF_STRIDE_BYTES=576u で、データをキャッシュラインに揃え PI の後ろを詰め物にする)。 */
#ifndef DIF_STRIDE_BYTES
#define DIF_STRIDE_BYTES (DIF_BLOCK + DIF_PI_SIZE)
#endif
#define DIF_STRIDE  DIF_STRIDE_BYTES
/* nblk ブロックの記憶域に要るバイト数 */
#define DIF_DISK_BYTES(nblk) ((uint64_t)(nblk) * DIF_STRIDE)

enum { DIF_OK = 0, DIF_ERR_GUARD = 1, DIF_ERR_REF = 2 };

/* 0 = 付けない・照合しない / 1 = 付ける(RDMA は HCA で)/ 2 = 付ける(すべて CPU) */
enum { DIF_MODE_OFF = 0, DIF_MODE_ON = 1, DIF_MODE_CPU = 2 };
extern volatile uint32_t g_dif_mode;
/* 陰性対照: 次の照合を 1 回わざと失敗させる(データを壊したのと同じ扱い)。0 = 無し */
extern volatile uint32_t g_dif_fail_next;

/* コアごとの統計(1 コア 1 キャッシュライン) */
typedef struct {
    volatile uint64_t gen_blocks;      /* CPU で PI を付けたブロック数 */
    volatile uint64_t chk_blocks;      /* CPU で照合したブロック数 */
    volatile uint64_t hw_gen_blocks;   /* HCA に付けさせたブロック数 */
    volatile uint64_t hw_chk_blocks;   /* HCA に照合させたブロック数 */
    volatile uint64_t err_guard;
    volatile uint64_t err_ref;
    volatile uint64_t hw_err;          /* HCA が知らせた照合の失敗(SIGERR) */
    volatile uint64_t sig_wait;        /* 署名 mkey の空きを待った回数 */
} __attribute__((aligned(64))) dif_stat_t;
extern dif_stat_t g_dif_stat[SMP_MAX_CORES];

/* 登録した記憶域(先頭と大きさ)。論理位置の範囲は [disk, disk + nblk * 512)。 */
typedef struct { volatile uint8_t *disk; uint64_t nblk; } dif_region_t;
#define DIF_MAX_REGIONS 8u
extern dif_region_t g_dif_regions[DIF_MAX_REGIONS];
extern volatile uint32_t g_dif_nregions;

/* LBA lba のブロック(データ 512 + PI 8)の実際の先頭と、その PI */
static inline volatile uint8_t *dif_blk(const volatile uint8_t *disk, uint64_t lba)
{
    return (volatile uint8_t *)disk + lba * DIF_STRIDE;
}
static inline volatile uint8_t *dif_pi(const volatile uint8_t *disk, uint64_t lba)
{
    return dif_blk(disk, lba) + DIF_BLOCK;
}

/* p が登録した記憶域の論理位置ならその記憶域、そうでなければ NULL */
static inline const dif_region_t *dif_region_of(const volatile void *p)
{
    const uintptr_t a = (uintptr_t)p;
    const unsigned n = g_dif_nregions;
    for (unsigned i = 0; i < n; i++) {
        const uintptr_t b = (uintptr_t)g_dif_regions[i].disk;
        if (a >= b && a < b + g_dif_regions[i].nblk * DIF_BLOCK)
            return &g_dif_regions[i];
    }
    return NULL;
}

/* 論理位置 p を実際の場所へ読み替える。*contig = そこから PI の手前まで続くバイト数。
 * 記憶域の外なら p のまま(*contig = UINT32_MAX)。 */
static inline volatile uint8_t *dif_lmap(const volatile void *p, uint32_t *contig)
{
    const dif_region_t *r = dif_region_of(p);
    if (!r) { *contig = 0xFFFFFFFFu; return (volatile uint8_t *)p; }
    const uint64_t o = (uint64_t)((uintptr_t)p - (uintptr_t)r->disk);
    const uint32_t in = (uint32_t)(o % DIF_BLOCK);
    *contig = DIF_BLOCK - in;
    return r->disk + (o / DIF_BLOCK) * DIF_STRIDE + in;
}

/* dst(論理位置でもよい)へ n バイト写す */
static inline void dif_lcopy_in(volatile void *dst, const volatile void *src, uint32_t n)
{
    const uint8_t *s = (const uint8_t *)(uintptr_t)src;
    uint8_t *d = (uint8_t *)(uintptr_t)dst;
    while (n) {
        uint32_t c;
        uint8_t *q = (uint8_t *)(uintptr_t)dif_lmap(d, &c);
        if (c > n) c = n;
        memcpy(q, s, c);
        d += c; s += c; n -= c;
    }
}

/* src(論理位置でもよい)から n バイト写す */
static inline void dif_lcopy_out(volatile void *dst, const volatile void *src, uint32_t n)
{
    const uint8_t *s = (const uint8_t *)(uintptr_t)src;
    uint8_t *d = (uint8_t *)(uintptr_t)dst;
    while (n) {
        uint32_t c;
        const uint8_t *q = (const uint8_t *)(uintptr_t)dif_lmap(s, &c);
        if (c > n) c = n;
        memcpy(d, q, c);
        d += c; s += c; n -= c;
    }
}

/* p(論理位置でもよい)と buf を比べる(memcmp と同じ戻り値) */
static inline int dif_lmemcmp(const volatile void *p, const void *buf, uint32_t n)
{
    const uint8_t *s = (const uint8_t *)(uintptr_t)p;
    const uint8_t *b = (const uint8_t *)buf;
    while (n) {
        uint32_t c;
        const uint8_t *q = (const uint8_t *)(uintptr_t)dif_lmap(s, &c);
        if (c > n) c = n;
        const int r = memcmp(q, b, c);
        if (r) return r;
        b += c; s += c; n -= c;
    }
    return 0;
}

/* p(論理位置でもよい)のデータを 0 にする(PI は変えない) */
static inline void dif_lzero(volatile void *p, uint64_t n)
{
    uint8_t *s = (uint8_t *)(uintptr_t)p;
    while (n) {
        uint32_t c;
        uint8_t *q = (uint8_t *)(uintptr_t)dif_lmap(s, &c);
        if (c > n) c = (uint32_t)n;
        memset(q, 0, c);
        s += c; n -= c;
    }
}

/* p(論理位置でもよい)の n バイトの CRC32C を crc に積む(反転はしない。crc32c() と同じ規約) */
uint32_t dif_lcrc32c(uint32_t crc, const volatile void *p, uint32_t n);

/* PI を付ける / 照合する(blk = ブロックの実際の先頭、nblk 個が 520 バイトおきに並ぶ) */
void dif_gen(volatile uint8_t *blk, uint32_t nblk, uint32_t ref);
int  dif_check(const volatile uint8_t *blk, uint32_t nblk, uint32_t ref, uint32_t *bad);
/* 何も書いていない(0 で埋めた)ブロックの PI(guard = 0、ref = LBA)を置く。 */
void dif_set_zero(volatile uint8_t *disk, uint64_t slba, uint64_t nlb);
/* Copy: ブロックを PI ごと写し、写し先の ref を写し先の LBA にする(重なってよい)。 */
void dif_copy_blocks(volatile uint8_t *disk, uint64_t dst_lba, uint64_t src_lba, uint64_t nlb);
/* 統計の表示と消去(シェルの ramdif) */
void dif_stat_show(void);
void dif_stat_clear(void);
/* 記憶域の登録(今のデータから PI を作る。登録済みなら何もしない)と、全部の作り直し */
void dif_region_add(volatile uint8_t *disk, uint64_t nblk);
uint64_t dif_resync_all(void);
void dif_bench(void);
int  dif_corrupt(uint64_t lba);
void dif_verify_all(void);
/* 起動時の自己検査: 論理位置の写し・比較・CRC が PI を飛ばすか(0 = よい)。記憶域を登録する前に呼ぶ。 */
int  dif_selftest_lmap(void);

static inline dif_stat_t *dif_stat_here(void)
{
    unsigned c = smp_core_index();
    return &g_dif_stat[c < SMP_MAX_CORES ? c : 0u];
}

/*=================================================================
 * 書き込みの完了の前に、[slba, slba + nlb) の PI を付ける。切ってあれば何もしない。
 * 引数: disk - 記憶域の先頭、slba / nlb - 範囲
 * コール元: nvmet.c、scsi.c、nvmet_rdma.c、iscsit_iser.c の書き込みの完了
 * ===============================================================*/
static inline void dif_store(volatile uint8_t *disk, uint64_t slba, uint32_t nlb)
{
    if (!g_dif_mode || !disk || nlb == 0)
        return;
    dif_gen(dif_blk(disk, slba), nlb, (uint32_t)slba);
    dif_stat_here()->gen_blocks += nlb;
}

/*=================================================================
 * 書き込みを始める前に、[slba, slba + nlb) の PI を「照合しない」(app tag 0xFFFF、T10 の逃げ)にする。
 * この RAM ディスクは受け取ったデータをその場へ書き、そろってから PI を付ける(dif_store())ので、
 * 書いている途中に同じブロックを読むと「新しいデータ + 古い PI」で照合が誤って落ちる。
 * 完了で dif_store()(HCA が付けるときは HCA)が正しい PI に置き換える。書き込みが失敗したブロックは
 * 照合しないまま残る。
 * 引数: disk / slba / nlb - 範囲
 * コール元: 各ターゲットの書き込みの開始(RAM ディスクへ書き始める前)
 * ===============================================================*/
static inline void dif_busy(volatile uint8_t *disk, uint64_t slba, uint32_t nlb)
{
    if (!g_dif_mode || !disk)
        return;
    for (uint32_t b = 0; b < nlb; b++)
        *(volatile uint64_t *)dif_pi(disk, slba + b) =
            __builtin_bswap64((0xFFFFull << 32) | (uint32_t)(slba + b));
    __atomic_thread_fence(__ATOMIC_RELEASE);
}

/*=================================================================
 * 読み出しの前に [slba, slba + nlb) を照合する。
 * 引数: disk / slba / nlb - dif_store() と同じ、bad_lba - 合わなかった LBA(NULL 可)
 * 戻り値: DIF_OK / DIF_ERR_GUARD / DIF_ERR_REF
 * コール元: 読み出しの送信の前
 * ===============================================================*/
static inline int dif_load(const volatile uint8_t *disk, uint64_t slba, uint32_t nlb, uint64_t *bad_lba)
{
    if (!g_dif_mode || !disk || nlb == 0)
        return DIF_OK;
    uint32_t bad = 0;
    int rc = dif_check(dif_blk(disk, slba), nlb, (uint32_t)slba, &bad);
    if (__builtin_expect(rc != DIF_OK, 0)) {
        /* 照合の途中で同じブロックへの書き込みが始まったかもしれない(PI を先に読み、データを読む間に
         * dif_busy() と書き換えが入る)。もう 1 回照合し、そのときは「照合しない」の印で通る。 */
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        rc = dif_check(dif_blk(disk, slba), nlb, (uint32_t)slba, &bad);
    }
    dif_stat_t *s = dif_stat_here();
    s->chk_blocks += nlb;
    if (__builtin_expect(g_dif_fail_next != 0, 0) && rc == DIF_OK) {
        g_dif_fail_next = 0;
        rc = DIF_ERR_GUARD;
        bad = 0;
    }
    if (rc != DIF_OK) {
        if (rc == DIF_ERR_GUARD) s->err_guard++; else s->err_ref++;
        if (bad_lba) *bad_lba = slba + bad;
    }
    return rc;
}

#endif /* DIF_H */
