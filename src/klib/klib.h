#ifndef KLIB_H
#define KLIB_H
/*=================================================================
 * **klib: libc を使わない最小の部品**(PLAN.md 4.1)。
 *
 * src/fs/ src/vfs/ src/proto/ はここの関数を使い、<string.h> / <stdio.h> を include しない。
 * 依存は osal.h(kpi の CRC16)とコンパイラの freestanding のヘッダだけ。
 *
 * memcpy / memset / memmove / memcmp の 4 つは、GCC が構造体の代入などで暗黙に呼ぶので
 * 環境が用意する(GCC の freestanding の約束)。x86-linux では libc のもの、RTOS では
 * KLIB_PROVIDE_MEM を定義して kmem.c の版を出す。ファイル側のコードが明示的に呼ぶのは k* の名前のほう。
 * ===============================================================*/
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>

/* ---- メモリ・文字列 ---- */
void  *kmemcpy(void *dst, const void *src, size_t n);
void  *kmemmove(void *dst, const void *src, size_t n);
void  *kmemset(void *dst, int c, size_t n);
int    kmemcmp(const void *a, const void *b, size_t n);
size_t kstrlen(const char *s);
size_t kstrnlen(const char *s, size_t max);
int    kstrcmp(const char *a, const char *b);
int    kstrncmp(const char *a, const char *b, size_t n);
/* dst に最大 size - 1 文字を写し、必ず 0 で終える。戻り値 = src の長さ(切れたかは >= size で分かる)。 */
size_t kstrlcpy(char *dst, const char *src, size_t size);

/* ---- 書式出力 ----
 * C99 の snprintf と同じ戻り値(切れなければ書いたはずの長さ)。size > 0 なら必ず 0 で終える。
 * 対応: 変換 d i u x X o c s p %、旗 - 0 + 空白 #、幅(数 / *)、精度(数 / *。s と整数)、
 *       長さ hh h l ll z t j。浮動小数点は無い。 */
int kvsnprintf(char *buf, size_t size, const char *fmt, va_list ap);
int ksnprintf(char *buf, size_t size, const char *fmt, ...) __attribute__((format(printf, 3, 4)));

/* ---- 整列 ----
 * ヒープソート(再帰無し、作業領域無し、安定ではない)。O(n log n)。 */
void ksort(void *base, size_t n, size_t size, int (*cmp)(const void *, const void *));

/* ---- バイト順(ネットワーク / オンディスクの形)---- */
static inline uint16_t kld_be16(const void *p) { const uint8_t *b = (const uint8_t *)p; return (uint16_t)((b[0] << 8) | b[1]); }
static inline uint32_t kld_be32(const void *p) { const uint8_t *b = (const uint8_t *)p; return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3]; }
static inline uint64_t kld_be64(const void *p) { return ((uint64_t)kld_be32(p) << 32) | kld_be32((const uint8_t *)p + 4); }
static inline void kst_be16(void *p, uint16_t v) { uint8_t *b = (uint8_t *)p; b[0] = (uint8_t)(v >> 8); b[1] = (uint8_t)v; }
static inline void kst_be32(void *p, uint32_t v) { uint8_t *b = (uint8_t *)p; b[0] = (uint8_t)(v >> 24); b[1] = (uint8_t)(v >> 16); b[2] = (uint8_t)(v >> 8); b[3] = (uint8_t)v; }
static inline void kst_be64(void *p, uint64_t v) { kst_be32(p, (uint32_t)(v >> 32)); kst_be32((uint8_t *)p + 4, (uint32_t)v); }
static inline uint16_t kld_le16(const void *p) { const uint8_t *b = (const uint8_t *)p; return (uint16_t)(b[0] | (b[1] << 8)); }
static inline uint32_t kld_le32(const void *p) { const uint8_t *b = (const uint8_t *)p; return b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24); }
static inline uint64_t kld_le64(const void *p) { return kld_le32(p) | ((uint64_t)kld_le32((const uint8_t *)p + 4) << 32); }
static inline void kst_le16(void *p, uint16_t v) { uint8_t *b = (uint8_t *)p; b[0] = (uint8_t)v; b[1] = (uint8_t)(v >> 8); }
static inline void kst_le32(void *p, uint32_t v) { uint8_t *b = (uint8_t *)p; b[0] = (uint8_t)v; b[1] = (uint8_t)(v >> 8); b[2] = (uint8_t)(v >> 16); b[3] = (uint8_t)(v >> 24); }
static inline void kst_le64(void *p, uint64_t v) { kst_le32(p, (uint32_t)v); kst_le32((uint8_t *)p + 4, (uint32_t)(v >> 32)); }

/* ---- T10-DIF の PI(PLAN.md 5.6、D22 / D25)----
 * 520 バイトの並び(データ 512 + PI 8)と、データだけの 512 バイトの並びの間を写す。
 * PI = guard(CRC16、データ 512 バイト)/ app tag = 0 / ref tag = LBA の下位 32 ビット。ビッグエンディアン。
 * app tag は照合しない(D25)。 */
#define KPI_DATA   512u
#define KPI_PI     8u
#define KPI_STRIDE 520u
enum { KPI_OK = 0, KPI_ERR_GUARD = 1, KPI_ERR_REF = 2 };

/* data(nblk * 512)を blk(nblk * 520)へ写し、PI を付ける。LBA は lba, lba + 1, ... */
void kpi_copy_in(void *blk, const void *data, uint32_t nblk, uint64_t lba);
/* blk を照合しながら data へ写す。最初に合わなかったブロックで止め、*bad にその番号(0 起点)を入れて
 * KPI_ERR_* を返す(それより前のブロックは写してある)。全部合えば KPI_OK。 */
int  kpi_copy_out(void *data, const void *blk, uint32_t nblk, uint64_t lba, uint32_t *bad);
/* その場で付ける / 照合する */
void kpi_gen(void *blk, uint32_t nblk, uint64_t lba);
int  kpi_check(const void *blk, uint32_t nblk, uint64_t lba, uint32_t *bad);

/* ---- 手伝いのコアで PI を付けながら写す(kpar.c、段階 10 の区切り J)----
 * kpar_start: cores[0..n-1] にジョブを 1 本ずつ立てる(コアは呼び出し側が起こしておく)。kpar_workers = 立てた数(0 = 使わない)。
 * kpar_pi_copy_in: kpi_copy_in と同じ仕事を手伝いへ入れ、*left を 1 増やす。終わると手伝いが 1 減らす。
 * 0 = 入れた、-1 = 手伝いが無いか一杯(呼び出し側が自分で写す)。*left が 0 になるまで blk・data・left を持つこと。 */
int      kpar_start(const unsigned *cores, unsigned n);
unsigned kpar_workers(void);
int      kpar_pi_copy_in(volatile uint32_t *left, void *blk, const void *data, uint32_t nblk, uint64_t lba);
void     kpar_show(void);

/* ---- 大きい I/O の置き場の貸し出し(kbig.c、段階 10)----
 * 静的な領域を 2^unit_shift バイトの単位に分け、連続した領域を貸す。map は map_words 語(1 ビット = 1 単位)。
 * kbig_alloc: 借りる(NULL = 空きが無い)。借りられなかった owner を 1 つ覚え、その owner が借りるか kbig_forget するまで
 *             ほかの owner には貸さない(大きい要求が追い越され続けないように)。owner = 要求の枠など(NULL 可)。
 * kbig_can: いま owner が bytes を借りられるか。kbig_free: 返す(bytes は借りたときと同じ)。どのコアからも呼べる(段階 29.5b)。 */
typedef struct {
    uint8_t    *base;
    uint32_t    shift, units, words, all;   /* all = 初めの単位の数(kbig_limit で units を絞ったとき)*/
    uint64_t   *map;
    const void *waiter;
    uint32_t    used, max_used, max_bytes;
    uint64_t    allocs, fails, yielded;
} kbig_t;
void  kbig_init(kbig_t *b, void *base, uint64_t bytes, uint32_t unit_shift, uint64_t *map, uint32_t map_words);
void *kbig_alloc(kbig_t *b, uint32_t bytes, const void *owner);
int   kbig_can(const kbig_t *b, uint32_t bytes, const void *owner);
void  kbig_free(kbig_t *b, void *p, uint32_t bytes);
void  kbig_forget(kbig_t *b, const void *owner);
/* 試験用: 使える単位の数を絞る(0 = 全部に戻す)。借りているものがあれば -1 */
int   kbig_limit(kbig_t *b, uint32_t units);

/* 立っているビットの数(__builtin_popcountll は libgcc の関数を呼ぶので使わない)*/
static inline uint32_t kpopc64(uint64_t v)
{
    v -= (v >> 1) & 0x5555555555555555ull;
    v = (v & 0x3333333333333333ull) + ((v >> 2) & 0x3333333333333333ull);
    return (uint32_t)((((v + (v >> 4)) & 0x0F0F0F0F0F0F0F0Full) * 0x0101010101010101ull) >> 56);
}

/* ---- 鍵つきの 64 ビットのハッシュ(ksip.c、段階 17.2)---- */
uint64_t ksiphash24(const uint8_t key[16], const void *data, size_t len);

#endif /* KLIB_H */
