/*=================================================================
 * T10-DIF の CRC16(多項式 0x8BB7、初期値 0、反射なし)と、保護情報(PI)の付与・照合。
 *
 * 速い経路は PCLMULQDQ の畳み込み。16 バイトの塊をビッグエンディアンの 128 ビットの多項式として読み、
 * 距離 d ビット先へ畳むときは「上位 64 ビット x (x^(d+64) mod P) + 下位 64 ビット x (x^d mod P)」を
 * 先の塊へ xor する(積は高々 79 ビットなので還元しなくても 128 ビットに収まる)。1 ブロックの中を 4 本で
 * 回して clmul のレイテンシを隠し、最後に 1 本へまとめてから、x^16 を掛けた余りを Barrett で求める。
 * 定数は起動時に多項式の剰余で作る(手で写した定数を持たない)。正しさは起動時の自己検査
 * (1 バイトずつの基準計算との照合)が担保する。
 * ===============================================================*/
#include "crc16t10.h"

#if defined(__x86_64__)
#include <wmmintrin.h>
#include <tmmintrin.h>
#include <smmintrin.h>
#else
#error "crc16t10: no PCLMULQDQ backend for this architecture"
#endif

#define T10_POLY 0x18BB7u   /* x^16 + x^15 + x^11 + x^9 + x^8 + x^7 + x^5 + x^4 + x^2 + x + 1 */

static uint16_t s_tab[256];
static uint64_t s_k512hi, s_k512lo;   /* 64 バイト先へ畳む */
static uint64_t s_k384hi, s_k384lo, s_k256hi, s_k256lo, s_k128hi, s_k128lo;
static uint64_t s_k80, s_k64, s_k32, s_mu;
static int s_ready;

/*=================================================================
 * x^n mod P(16 ビット未満の多項式)。
 * 引数: n - 冪
 * 戻り値: 剰余
 * コール元: crc16_t10dif_init()
 * ===============================================================*/
static uint64_t xpow_mod(unsigned n)
{
    uint32_t r = 1u;
    for (unsigned i = 0; i < n; i++) {
        r <<= 1;
        if (r & 0x10000u)
            r ^= T10_POLY;
    }
    return r;
}

/*=================================================================
 * 畳み込みの定数・Barrett の mu・1 バイトずつの表を作る。
 * 引数: なし
 * 戻り値: なし
 * コール元: crc16t10_selftest()(main.c)
 * ===============================================================*/
void crc16_t10dif_init(void)
{
    s_k512hi = xpow_mod(512 + 64); s_k512lo = xpow_mod(512);
    s_k384hi = xpow_mod(384 + 64); s_k384lo = xpow_mod(384);
    s_k256hi = xpow_mod(256 + 64); s_k256lo = xpow_mod(256);
    s_k128hi = xpow_mod(128 + 64); s_k128lo = xpow_mod(128);
    s_k80 = xpow_mod(80); s_k64 = xpow_mod(64); s_k32 = xpow_mod(32);
    /* mu = floor(x^32 / P)(17 ビット) */
    uint64_t rem = 1ull << 32, q = 0;
    for (int b = 32; b >= 16; b--) {
        if (rem & (1ull << b)) {
            rem ^= (uint64_t)T10_POLY << (b - 16);
            q |= 1ull << (b - 16);
        }
    }
    s_mu = q;
    for (unsigned i = 0; i < 256; i++) {
        uint32_t c = i << 8;
        for (int k = 0; k < 8; k++)
            c = (c & 0x8000u) ? ((c << 1) ^ T10_POLY) : (c << 1);
        s_tab[i] = (uint16_t)c;
    }
    s_ready = 1;
}

/*=================================================================
 * 1 ビットずつの基準計算。
 * 引数: data, len - 対象
 * 戻り値: CRC16
 * コール元: crc16t10_selftest()
 * ===============================================================*/
uint16_t crc16_t10dif_ref(const volatile void *data, size_t len)
{
    const volatile uint8_t *p = (const volatile uint8_t *)data;
    uint32_t c = 0;
    for (size_t i = 0; i < len; i++) {
        c ^= (uint32_t)p[i] << 8;
        for (int k = 0; k < 8; k++)
            c = (c & 0x8000u) ? ((c << 1) ^ T10_POLY) : (c << 1);
        c &= 0xFFFFu;
    }
    return (uint16_t)c;
}

static inline uint16_t crc16_table(uint16_t c, const volatile uint8_t *p, size_t len)
{
    for (size_t i = 0; i < len; i++)
        c = (uint16_t)((c << 8) ^ s_tab[((c >> 8) ^ p[i]) & 0xFFu]);
    return c;
}

static inline __m128i load_be(const volatile uint8_t *p)
{
    const __m128i bswap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    return _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)p), bswap);
}

static inline __m128i fold(__m128i acc, __m128i next, __m128i k)
{
    return _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(acc, k, 0x11),
                                       _mm_clmulepi64_si128(acc, k, 0x00)), next);
}

static inline uint64_t clmul_lo(uint64_t a, uint64_t b)
{
    return (uint64_t)_mm_cvtsi128_si64(_mm_clmulepi64_si128(_mm_cvtsi64_si128((long long)a),
                                                            _mm_cvtsi64_si128((long long)b), 0x00));
}

/*=================================================================
 * 最後に残った 128 ビット R について (R * x^16) mod P を求める。
 * 引数: r - 畳み終えた値
 * 戻り値: CRC16
 * コール元: crc16_t10dif()
 * ===============================================================*/
static inline uint16_t reduce128(__m128i r)
{
    uint64_t rl = (uint64_t)_mm_cvtsi128_si64(r);
    uint64_t rh = (uint64_t)_mm_extract_epi64(r, 1);
    __m128i t = _mm_clmulepi64_si128(_mm_cvtsi64_si128((long long)rh), _mm_cvtsi64_si128((long long)s_k80), 0x00);
    uint64_t sl = (uint64_t)_mm_cvtsi128_si64(t) ^ (rl << 16);
    uint64_t sh = (uint64_t)_mm_extract_epi64(t, 1) ^ (rl >> 48);   /* 16 ビット以下 */
    uint64_t v = clmul_lo(sh, s_k64) ^ sl;                           /* 64 ビット */
    uint64_t w = clmul_lo(v >> 32, s_k32) ^ (v & 0xFFFFFFFFull);     /* 47 ビット以下 */
    uint64_t y = clmul_lo(w >> 32, s_k32) ^ (w & 0xFFFFFFFFull);     /* 32 ビット */
    uint64_t t1 = clmul_lo(y >> 16, s_mu);
    uint64_t t2 = clmul_lo(t1 >> 16, T10_POLY);
    return (uint16_t)((y ^ t2) & 0xFFFFu);
}

/*=================================================================
 * T10-DIF の CRC16。長さが 64 の倍数なら 4 本で畳む速い経路、16 の倍数なら 1 本、
 * それ以外は 1 バイトずつの表。
 * 引数: data, len - 対象
 * 戻り値: CRC16
 * コール元: dif_gen(), dif_check(), 自己検査
 * ===============================================================*/
uint16_t crc16_t10dif(const volatile void *data, size_t len)
{
    const volatile uint8_t *p = (const volatile uint8_t *)data;
    if (len < 16 || (len & 15u))
        return crc16_table(0, p, len);
    if (len >= 64 && (len & 63u) == 0) {
        const __m128i k512 = _mm_set_epi64x((long long)s_k512hi, (long long)s_k512lo);
        __m128i x0 = load_be(p), x1 = load_be(p + 16), x2 = load_be(p + 32), x3 = load_be(p + 48);
        for (size_t off = 64; off < len; off += 64) {
            x0 = fold(x0, load_be(p + off), k512);
            x1 = fold(x1, load_be(p + off + 16), k512);
            x2 = fold(x2, load_be(p + off + 32), k512);
            x3 = fold(x3, load_be(p + off + 48), k512);
        }
        const __m128i k384 = _mm_set_epi64x((long long)s_k384hi, (long long)s_k384lo);
        const __m128i k256 = _mm_set_epi64x((long long)s_k256hi, (long long)s_k256lo);
        const __m128i k128 = _mm_set_epi64x((long long)s_k128hi, (long long)s_k128lo);
        __m128i r = fold(x0, x3, k384);
        r = _mm_xor_si128(r, fold(x1, _mm_setzero_si128(), k256));
        r = _mm_xor_si128(r, fold(x2, _mm_setzero_si128(), k128));
        return reduce128(r);
    }
    const __m128i k128 = _mm_set_epi64x((long long)s_k128hi, (long long)s_k128lo);
    __m128i x = load_be(p);
    for (size_t off = 16; off < len; off += 16)
        x = fold(x, load_be(p + off), k128);
    return reduce128(x);
}
int crc16_t10dif_ready(void) { return s_ready; }
