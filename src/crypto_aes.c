/* AES-128 / AES-256 と GCM(TLS 1.3 の TLS_AES_128_GCM_SHA256 用、PLAN_auth_tls.md 段階 0' / G。
 * AES-256 は CNSA 2.0 のため、PLAN_cnsa2.md 段階 1)。
 *
 * **ラウンド数(10 / 14)を引数に取る内部関数を always_inline で展開し、公開関数が
 * c->nr で 2 通りに呼び分ける。** ラウンド数が定数のまま展開されるので、AES-128 の
 * 経路は AES-256 を足す前と同じ形のコードになる(ループの回数を実行時に読まない)。
 *
 * AES は AES-NI、GHASH は PCLMULQDQ。**段階 G で 8 ブロック単位にした**:
 *   - CTR: 独立な 8 本の AES を 1 ラウンドずつ交互に流す。aesenc は待ち 4 サイクル・
 *     1 サイクルに 1 個なので、1 本ずつだと 10 ラウンド x 4 サイクルを直列に待つ
 *     (CRC32C の 3 本インタリーブと同じ考え方)。
 *   - GHASH: H の 1〜8 乗を先に計算しておき、X = (X+C0)H^8 + C1 H^7 + ... + C7 H を
 *     **還元前の 256 ビットの積のまま足し合わせ、還元を 1 回だけ**にする
 *     (シフトと還元は GF(2) の上で線形なので、和の還元 = 還元の和)。
 * 段階 0' の 1 ブロックずつの実装は 1 コア約 480 MB/s で、TLS の速さの上限になっていた。
 * GHASH の乗算は Intel の白書
 * 「Intel Carry-Less Multiplication Instruction and its Usage for Computing the
 * GCM Mode」の Algorithm 5(ビット反転した表現のまま掛けて 1 ビットずらす形)。
 *
 * 命令拡張は関数ごとの target 属性で有効にする(tools/crypto_check.c から
 * -maes なしでもそのままビルドできるように)。
 */
#include "crypto.h"

#include <string.h>
#include <immintrin.h>

#define AESFN __attribute__((target("aes,pclmul,ssse3")))
#define AESINL __attribute__((target("aes,pclmul,ssse3"), always_inline)) inline

/* ---- 鍵の展開(FIPS 197 5.2)----
 * key_step: 前の鍵 k を 32 ビットずつ累積 XOR し、aeskeygenassist の結果 t の
 * 1 語(0xFF = RotWord+SubWord+Rcon、0xAA = SubWord だけ)を 4 語全部に足す。
 * AES-256 は 2 つおきに 0xAA の段(SubWord だけ、Rcon なし)を挟む。 */
AESFN static __m128i key_step(__m128i k, __m128i t) {
    t = _mm_shuffle_epi32(t, 0xFF);
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    return _mm_xor_si128(k, t);
}
AESFN static __m128i key_step_sub(__m128i k, __m128i t) {
    t = _mm_shuffle_epi32(t, 0xAA);
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    return _mm_xor_si128(k, t);
}

#define KEXP(i, rcon) rk[i] = key_step(rk[(i) - 1], _mm_aeskeygenassist_si128(rk[(i) - 1], rcon))
/* AES-256: rk[i] は 2 つ前の鍵から(Rcon あり)、rk[i+1] は 2 つ前から SubWord だけで。 */
#define KEXP256(i, rcon) do {                                                                     \
        rk[i] = key_step(rk[(i) - 2], _mm_aeskeygenassist_si128(rk[(i) - 1], rcon));             \
        if ((i) + 1 < 15) rk[(i) + 1] = key_step_sub(rk[(i) - 1], _mm_aeskeygenassist_si128(rk[i], 0)); \
    } while (0)

/* 鍵を展開してラウンド数(10 / 14)を返す。klen が 16 / 32 以外なら 0。 */
AESFN static unsigned aes_expand(__m128i rk[15], const uint8_t *key, size_t klen) {
    rk[0] = _mm_loadu_si128((const __m128i *)key);
    if (klen == 16u) {
        KEXP(1, 0x01); KEXP(2, 0x02); KEXP(3, 0x04); KEXP(4, 0x08); KEXP(5, 0x10);
        KEXP(6, 0x20); KEXP(7, 0x40); KEXP(8, 0x80); KEXP(9, 0x1B); KEXP(10, 0x36);
        return 10u;
    }
    if (klen == 32u) {
        rk[1] = _mm_loadu_si128((const __m128i *)(key + 16));
        KEXP256(2, 0x01); KEXP256(4, 0x02); KEXP256(6, 0x04); KEXP256(8, 0x08);
        KEXP256(10, 0x10); KEXP256(12, 0x20); KEXP256(14, 0x40);
        return 14u;
    }
    return 0u;
}

AESINL static __m128i aes_enc(const __m128i *rk, const unsigned nr, __m128i b) {
    b = _mm_xor_si128(b, rk[0]);
    for (unsigned i = 1; i < nr; i++) b = _mm_aesenc_si128(b, rk[i]);
    return _mm_aesenclast_si128(b, rk[nr]);
}

AESFN void crypto_aes_encrypt_block(const uint8_t *key, size_t klen, const uint8_t in[16], uint8_t out[16]) {
    __m128i rk[15];
    const unsigned nr = aes_expand(rk, key, klen);
    if (nr == 0u) { memset(out, 0, 16); return; }
    const __m128i b = _mm_loadu_si128((const __m128i *)in);
    _mm_storeu_si128((__m128i *)out, nr == 14u ? aes_enc(rk, 14u, b) : aes_enc(rk, 10u, b));
    crypto_wipe(rk, sizeof(rk));
}

/* ---- GHASH ---- */
AESFN static __m128i bswap128(__m128i x) {
    return _mm_shuffle_epi8(x, _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15));
}

/* 還元前の 256 ビットの積 a*b を (lo, hi) へ足し込む。 */
AESFN static inline void clmul_acc(__m128i a, __m128i b, __m128i *lo, __m128i *hi) {
    const __m128i t3 = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i t4 = _mm_clmulepi64_si128(a, b, 0x10);
    const __m128i t5 = _mm_clmulepi64_si128(a, b, 0x01);
    const __m128i t6 = _mm_clmulepi64_si128(a, b, 0x11);
    t4 = _mm_xor_si128(t4, t5);
    *lo = _mm_xor_si128(*lo, _mm_xor_si128(t3, _mm_slli_si128(t4, 8)));
    *hi = _mm_xor_si128(*hi, _mm_xor_si128(t6, _mm_srli_si128(t4, 8)));
}

/* 256 ビットの積 (t3 = 下位, t6 = 上位) を 1 ビット寄せて還元する。 */
AESFN static inline __m128i gf_reduce(__m128i t3, __m128i t6) {
    __m128i t2, t4, t5, t7, t8, t9;
    /* 256 ビットの積全体を 1 ビット左へ(反転した表現のための補正)*/
    t7 = _mm_srli_epi32(t3, 31);
    t8 = _mm_srli_epi32(t6, 31);
    t3 = _mm_slli_epi32(t3, 1);
    t6 = _mm_slli_epi32(t6, 1);
    t9 = _mm_srli_si128(t7, 12);
    t8 = _mm_slli_si128(t8, 4);
    t7 = _mm_slli_si128(t7, 4);
    t3 = _mm_or_si128(t3, t7);
    t6 = _mm_or_si128(t6, t8);
    t6 = _mm_or_si128(t6, t9);
    /* x^128 + x^7 + x^2 + x + 1 で還元 */
    t7 = _mm_slli_epi32(t3, 31);
    t8 = _mm_slli_epi32(t3, 30);
    t9 = _mm_slli_epi32(t3, 25);
    t7 = _mm_xor_si128(t7, t8);
    t7 = _mm_xor_si128(t7, t9);
    t8 = _mm_srli_si128(t7, 4);
    t7 = _mm_slli_si128(t7, 12);
    t3 = _mm_xor_si128(t3, t7);
    t2 = _mm_srli_epi32(t3, 1);
    t4 = _mm_srli_epi32(t3, 2);
    t5 = _mm_srli_epi32(t3, 7);
    t2 = _mm_xor_si128(t2, t4);
    t2 = _mm_xor_si128(t2, t5);
    t2 = _mm_xor_si128(t2, t8);
    t3 = _mm_xor_si128(t3, t2);
    return _mm_xor_si128(t6, t3);
}

/* GF(2^128) の積(バイト順を反転した表現どうし)。 */
AESFN static __m128i gfmul(__m128i a, __m128i b) {
    __m128i lo = _mm_setzero_si128(), hi = _mm_setzero_si128();
    clmul_acc(a, b, &lo, &hi);
    return gf_reduce(lo, hi);
}

/* Karatsuba 法で a*h の 3 つの部分積を (lo, hi, mid) へ足し込む。hk は h の上下
 * 64 ビットの XOR(下位 64 ビット)。中間項 mid は 8 ブロック分ためてから
 * kara_fold() で 1 回だけ lo / hi へ振り分ける(シフトを毎ブロックしない)。 */
AESFN static inline void kara_acc(__m128i a, __m128i h, __m128i hk, __m128i *lo, __m128i *hi, __m128i *mid) {
    *lo  = _mm_xor_si128(*lo, _mm_clmulepi64_si128(a, h, 0x00));
    *hi  = _mm_xor_si128(*hi, _mm_clmulepi64_si128(a, h, 0x11));
    const __m128i ak = _mm_xor_si128(a, _mm_shuffle_epi32(a, 0x4e));
    *mid = _mm_xor_si128(*mid, _mm_clmulepi64_si128(ak, hk, 0x00));
}

/* 中間項 = (a.lo^a.hi)(h.lo^h.hi) - lo - hi を 64 ビットずらして足し、還元する。 */
AESFN static inline __m128i kara_fold(__m128i lo, __m128i hi, __m128i mid) {
    mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
    lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    return gf_reduce(lo, hi);
}

/* 反転済みの 8 ブロックを H^8..H^1 で畳み、還元を 1 回だけする。 */
AESFN static inline __m128i ghash8(__m128i x, const crypto_aesgcm_t *c, const __m128i blk[8]) {
    __m128i lo = _mm_setzero_si128(), hi = _mm_setzero_si128(), mid = _mm_setzero_si128();
    kara_acc(_mm_xor_si128(x, blk[0]), _mm_loadu_si128((const __m128i *)c->hpow[7]),
             _mm_loadu_si128((const __m128i *)c->hkar[7]), &lo, &hi, &mid);
#pragma GCC unroll 7
    for (int i = 1; i < 8; i++) {
        kara_acc(blk[i], _mm_loadu_si128((const __m128i *)c->hpow[7 - i]),
                 _mm_loadu_si128((const __m128i *)c->hkar[7 - i]), &lo, &hi, &mid);
    }
    return kara_fold(lo, hi, mid);
}

/* メモリ上の 8 ブロック(暗号文)を読みながら畳む。レジスタに 8 本を持ち越さない
 * ため(書き終えた出力や入力をそのまま読み直す)。 */
AESFN static inline __m128i ghash8_mem(__m128i x, const crypto_aesgcm_t *c, const uint8_t *p) {
    __m128i lo = _mm_setzero_si128(), hi = _mm_setzero_si128(), mid = _mm_setzero_si128();
    kara_acc(_mm_xor_si128(x, bswap128(_mm_loadu_si128((const __m128i *)p))),
             _mm_loadu_si128((const __m128i *)c->hpow[7]), _mm_loadu_si128((const __m128i *)c->hkar[7]),
             &lo, &hi, &mid);
#pragma GCC unroll 7
    for (int i = 1; i < 8; i++) {
        kara_acc(bswap128(_mm_loadu_si128((const __m128i *)(p + 16 * i))),
                 _mm_loadu_si128((const __m128i *)c->hpow[7 - i]),
                 _mm_loadu_si128((const __m128i *)c->hkar[7 - i]), &lo, &hi, &mid);
    }
    return kara_fold(lo, hi, mid);
}

/* x に data を吸わせる(端数は 0 詰めした 1 ブロックとして扱う)。
 * 128 バイトずつは H^8..H^1 で畳んで還元 1 回、残りは 1 ブロックずつ。 */
AESFN static __m128i ghash_update(__m128i x, const crypto_aesgcm_t *c, const uint8_t *p, size_t n) {
    const __m128i h = _mm_loadu_si128((const __m128i *)c->hpow[0]);
    while (n >= 128u) {
        __m128i blk[8];
#pragma GCC unroll 8
        for (int i = 0; i < 8; i++) blk[i] = bswap128(_mm_loadu_si128((const __m128i *)(p + 16 * i)));
        x = ghash8(x, c, blk);
        p += 128; n -= 128u;
    }
    while (n >= 16u) {
        x = gfmul(_mm_xor_si128(x, bswap128(_mm_loadu_si128((const __m128i *)p))), h);
        p += 16; n -= 16u;
    }
    if (n) {
        uint8_t blk[16] = { 0 };
        memcpy(blk, p, n);
        x = gfmul(_mm_xor_si128(x, bswap128(_mm_loadu_si128((const __m128i *)blk))), h);
    }
    return x;
}

AESFN int crypto_aesgcm_init(crypto_aesgcm_t *c, const uint8_t *key, size_t klen) {
    __m128i rk[15];
    const unsigned nr = aes_expand(rk, key, klen);
    memset(c, 0, sizeof(*c));
    if (nr == 0u) return -1;
    c->nr = nr;
    memcpy(c->rk, rk, 16u * (nr + 1u));
    const __m128i z = _mm_setzero_si128();
    const __m128i h = bswap128(nr == 14u ? aes_enc(rk, 14u, z) : aes_enc(rk, 10u, z));
    __m128i p = h;
    for (int i = 0; i < 8; i++) {   /* H^1..H^8 */
        _mm_storeu_si128((__m128i *)c->hpow[i], p);
        _mm_storeu_si128((__m128i *)c->hkar[i], _mm_xor_si128(p, _mm_shuffle_epi32(p, 0x4e)));
        p = gfmul(p, h);
    }
    crypto_wipe(rk, sizeof(rk));
    return 0;
}

/* ---- 8 ブロック単位の CTR と GHASH(段階 G)----
 *
 * カウンタはバイト順を反転した形(cb)で持つ: 末尾 4 バイトの BE の数が 32 ビット
 * 要素 0 の LE の数になるので、_mm_add_epi32 がそのまま inc32(2^32 で回る)。 */

/* 8 本の AES を 1 ラウンドずつ交互に流して、鍵ストリーム 8 ブロックを作る。
 * cb はバイト順を反転した 1 本目のカウンタ(32 ビット要素 0 がカウンタの値)。
 *
 * カウンタは周回をまたいで持ち越さない(SSE のレジスタは 16 本しかなく、8 本の
 * カウンタを持ち越すと鍵や作業用の値がスタックへ追い出される)。**1 本目だけ
 * バイト順を入れ替え、2〜8 本目は末尾 1 バイトに 1〜7 を足して作る**。足して
 * よいのは 8 本目まで末尾のバイトが桁上がりしないとき(1 本目の末尾が 248 以下)で、
 * それ以外の周回は 8 本とも 32 ビットで足してから入れ替える。 */
AESINL static void aes8(const __m128i *rk, const unsigned nr, __m128i cb, __m128i b[8]) {
    if (((unsigned)_mm_cvtsi128_si32(cb) & 0xffu) <= 248u) {
        const __m128i c0 = bswap128(cb);
#pragma GCC unroll 8
        for (int i = 0; i < 8; i++)
            b[i] = _mm_xor_si128(_mm_add_epi8(c0, _mm_setr_epi8(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                                                (char)i)), rk[0]);
    } else {
#pragma GCC unroll 8
        for (int i = 0; i < 8; i++)
            b[i] = _mm_xor_si128(bswap128(_mm_add_epi32(cb, _mm_set_epi32(0, 0, 0, i))), rk[0]);
    }
#pragma GCC unroll 13
    for (unsigned r = 1; r < nr; r++) {
#pragma GCC unroll 8
        for (int i = 0; i < 8; i++) b[i] = _mm_aesenc_si128(b[i], rk[r]);
    }
#pragma GCC unroll 8
    for (int i = 0; i < 8; i++) b[i] = _mm_aesenclast_si128(b[i], rk[nr]);
}

/* 端数(128 バイト未満)の CTR。1 ブロックずつ。 */
AESINL static void ctr_tail(const __m128i *rk, const unsigned nr, __m128i *cb, const uint8_t *in, uint8_t *out,
                           size_t n) {
    while (n) {
        uint8_t ks[16];
        _mm_storeu_si128((__m128i *)ks, aes_enc(rk, nr, bswap128(*cb)));
        *cb = _mm_add_epi32(*cb, _mm_set_epi32(0, 0, 0, 1));
        const size_t take = n < 16u ? n : 16u;
        for (size_t i = 0; i < take; i++) out[i] = (uint8_t)(in[i] ^ ks[i]);
        in += take; out += take; n -= take;
    }
}

/* 長さのブロックを吸わせ、E(K, J0) と混ぜてタグにする。 */
AESINL static void gcm_finish(const crypto_aesgcm_t *c, const __m128i *rk, const unsigned nr, const uint8_t iv[12],
                             __m128i x, size_t alen, size_t n, uint8_t tag[16]) {
    uint8_t lens[16];
    const uint64_t ab = (uint64_t)alen * 8u, cbits = (uint64_t)n * 8u;
    for (int i = 0; i < 8; i++) {
        lens[i] = (uint8_t)(ab >> (56 - 8 * i));
        lens[8 + i] = (uint8_t)(cbits >> (56 - 8 * i));
    }
    x = ghash_update(x, c, lens, 16u);
    uint8_t j0[16];
    memcpy(j0, iv, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    const __m128i e = aes_enc(rk, nr, _mm_loadu_si128((const __m128i *)j0));
    _mm_storeu_si128((__m128i *)tag, _mm_xor_si128(e, bswap128(x)));
}

/* ---- 8 ブロックのループ本体のアセンブリ版(crypto_aes_x86.S。10 ラウンドと 14 ラウンドの 2 本)---- */
void crypto_aesgcm8_avx(const uint8_t *in, uint8_t *out, size_t iters, const crypto_aesgcm_t *c,
                        uint8_t x[16], const uint8_t ctr[16], const uint8_t *gh);
void crypto_aesgcm8_avx14(const uint8_t *in, uint8_t *out, size_t iters, const crypto_aesgcm_t *c,
                          uint8_t x[16], const uint8_t ctr[16], const uint8_t *gh);

int crypto_aes_asm = -1;

static int aes_asm_on(void) {
    if (crypto_aes_asm < 0) crypto_aes_asm = __builtin_cpu_supports("avx") ? 1 : 0;
    return crypto_aes_asm;
}

/* k 組(128k バイト)をアセンブリで回す。gh は畳む 8 ブロックの先頭(暗号化では
 * out - 128、復号では in)。cb を 8k 進め、新しい GHASH の値を返す。 */
AESINL static __m128i gcm8_asm(const crypto_aesgcm_t *c, const unsigned nr, const uint8_t *ip, uint8_t *op,
                               size_t k, __m128i x, __m128i *cb, const uint8_t *gh) {
    uint8_t xb[16], ctr[16];
    _mm_storeu_si128((__m128i *)xb, x);
    _mm_storeu_si128((__m128i *)ctr, bswap128(*cb));
    if (nr == 14u) crypto_aesgcm8_avx14(ip, op, k, c, xb, ctr, gh);
    else crypto_aesgcm8_avx(ip, op, k, c, xb, ctr, gh);
    *cb = _mm_add_epi32(*cb, _mm_set_epi32(0, 0, 0, (int)(8u * k)));
    return _mm_loadu_si128((const __m128i *)xb);
}

AESFN static __m128i ctr_start(const uint8_t iv[12]) {
    uint8_t j[16];
    memcpy(j, iv, 12);
    j[12] = 0; j[13] = 0; j[14] = 0; j[15] = 2;   /* データは inc32(J0) から */
    return bswap128(_mm_loadu_si128((const __m128i *)j));
}

/* 暗号化。**AES 8 本と、1 つ前の 8 ブロックの GHASH を同じ周回に並べる**
 * (AES と PCLMULQDQ は別の演算器なので重なる。今の 8 ブロックの GHASH は今の
 * AES の結果を待つので、1 周遅らせて依存を切る)。1 つ前の 8 ブロックは
 * レジスタに持ち越さず、書き終えた出力(op - 128)から読み直す。 */
AESINL static void seal_impl(const crypto_aesgcm_t *c, const unsigned nr, const uint8_t iv[12],
                             const void *aad, size_t alen, const void *in, size_t n,
                             void *out, uint8_t tag[16]) {
    __m128i rk[15];
    memcpy(rk, c->rk, 16u * (nr + 1u));
    const uint8_t *ip = (const uint8_t *)in;
    uint8_t *op = (uint8_t *)out;
    size_t left = n;
    __m128i cb = ctr_start(iv);
    __m128i x = ghash_update(_mm_setzero_si128(), c, (const uint8_t *)aad, alen);
    int have = 0;
    while (left >= 128u) {
        if (have && aes_asm_on()) {   /* 2 組目からはアセンブリで最後まで */
            const size_t k = left / 128u;
            x = gcm8_asm(c, nr, ip, op, k, x, &cb, op - 128);
            ip += 128u * k; op += 128u * k; left -= 128u * k;
            break;
        }
        __m128i b[8];
        aes8(rk, nr, cb, b);
        cb = _mm_add_epi32(cb, _mm_set_epi32(0, 0, 0, 8));
        if (have) x = ghash8_mem(x, c, op - 128);
#pragma GCC unroll 8
        for (int i = 0; i < 8; i++)
            _mm_storeu_si128((__m128i *)(op + 16 * i),
                             _mm_xor_si128(b[i], _mm_loadu_si128((const __m128i *)(ip + 16 * i))));
        have = 1;
        ip += 128; op += 128; left -= 128u;
    }
    if (have) x = ghash8_mem(x, c, op - 128);
    if (left) {
        ctr_tail(rk, nr, &cb, ip, op, left);
        x = ghash_update(x, c, op, left);
    }
    gcm_finish(c, rk, nr, iv, x, alen, n, tag);
}

/* 断片の列から、次の len バイトの読み出し先を返す。1 つの断片に収まっていれば
 * そこを直接指し、またぐときだけ tmp へ寄せる。 */
static const uint8_t *iov_take(const crypto_iov_t *v, int nv, int *vi, size_t *vo, size_t len, uint8_t *tmp) {
    while (*vi < nv && *vo == v[*vi].n) { (*vi)++; *vo = 0; }
    if (*vi < nv && *vo + len <= v[*vi].n) {
        const uint8_t *p = (const uint8_t *)v[*vi].p + *vo;
        *vo += len;
        return p;
    }
    size_t got = 0;
    while (got < len && *vi < nv) {
        size_t c = v[*vi].n - *vo;
        if (c > len - got) c = len - got;
        if (c) memcpy(tmp + got, (const uint8_t *)v[*vi].p + *vo, c);   /* 空の断片は p が NULL */
        got += c;
        *vo += c;
        if (*vo == v[*vi].n) { (*vi)++; *vo = 0; }
    }
    return tmp;
}

/* crypto_aesgcm_seal() の断片版(段階 G。TLS の送信が PDU のヘッダ・データ・
 * 内側の種別 1 バイトを、写さずに直接 TCP の再送スロットへ暗号化するため)。 */
AESINL static void seal_iov_impl(const crypto_aesgcm_t *c, const unsigned nr, const uint8_t iv[12],
                                 const void *aad, size_t alen, const crypto_iov_t *v, int nv,
                                 void *out, uint8_t tag[16]) {
    __m128i rk[15];
    memcpy(rk, c->rk, 16u * (nr + 1u));
    size_t n = 0;
    for (int i = 0; i < nv; i++) n += v[i].n;
    uint8_t *op = (uint8_t *)out;
    size_t left = n;
    int vi = 0;
    size_t vo = 0;
    uint8_t tmp[128];
    __m128i cb = ctr_start(iv);
    __m128i x = ghash_update(_mm_setzero_si128(), c, (const uint8_t *)aad, alen);
    int have = 0;
    while (left >= 128u) {
        if (have && aes_asm_on()) {   /* 1 つの断片の中で続く組はアセンブリで */
            while (vi < nv && vo == v[vi].n) { vi++; vo = 0; }
            size_t run = vi < nv ? v[vi].n - vo : 0;
            if (run > left) run = left;
            const size_t k = run / 128u;
            if (k) {
                x = gcm8_asm(c, nr, (const uint8_t *)v[vi].p + vo, op, k, x, &cb, op - 128);
                vo += 128u * k; op += 128u * k; left -= 128u * k;
                continue;
            }
        }
        const uint8_t *ip = iov_take(v, nv, &vi, &vo, 128u, tmp);
        __m128i b[8];
        aes8(rk, nr, cb, b);
        cb = _mm_add_epi32(cb, _mm_set_epi32(0, 0, 0, 8));
        if (have) x = ghash8_mem(x, c, op - 128);
#pragma GCC unroll 8
        for (int i = 0; i < 8; i++)
            _mm_storeu_si128((__m128i *)(op + 16 * i),
                             _mm_xor_si128(b[i], _mm_loadu_si128((const __m128i *)(ip + 16 * i))));
        have = 1;
        op += 128; left -= 128u;
    }
    if (have) x = ghash8_mem(x, c, op - 128);
    if (left) {
        const uint8_t *ip = iov_take(v, nv, &vi, &vo, left, tmp);
        ctr_tail(rk, nr, &cb, ip, op, left);
        x = ghash_update(x, c, op, left);
    }
    gcm_finish(c, rk, nr, iv, x, alen, n, tag);
}

/* 復号。暗号文は最初から分かっているので、同じ 8 ブロックの GHASH と AES を並べる。
 * **タグが合わなければ、書いた平文を消して -1**(in == out でもよい)。 */
AESINL static int open_impl(const crypto_aesgcm_t *c, const unsigned nr, const uint8_t iv[12],
                            const void *aad, size_t alen, const void *in, size_t n,
                            void *out, const uint8_t tag[16]) {
    __m128i rk[15];
    memcpy(rk, c->rk, 16u * (nr + 1u));
    const uint8_t *ip = (const uint8_t *)in;
    uint8_t *op = (uint8_t *)out;
    size_t left = n;
    __m128i cb = ctr_start(iv);
    __m128i x = ghash_update(_mm_setzero_si128(), c, (const uint8_t *)aad, alen);
    if (left >= 128u && aes_asm_on()) {
        const size_t k = left / 128u;
        x = gcm8_asm(c, nr, ip, op, k, x, &cb, ip);
        ip += 128u * k; op += 128u * k; left -= 128u * k;
    }
    while (left >= 128u) {
        /* GHASH は書き込む前に入力から読む(in == out のとき上書きされる)。 */
        __m128i b[8];
        x = ghash8_mem(x, c, ip);
        aes8(rk, nr, cb, b);
        cb = _mm_add_epi32(cb, _mm_set_epi32(0, 0, 0, 8));
#pragma GCC unroll 8
        for (int i = 0; i < 8; i++)
            _mm_storeu_si128((__m128i *)(op + 16 * i),
                             _mm_xor_si128(b[i], _mm_loadu_si128((const __m128i *)(ip + 16 * i))));
        ip += 128; op += 128; left -= 128u;
    }
    if (left) {
        x = ghash_update(x, c, ip, left);   /* 復号より先に(in == out のとき上書きされる)*/
        ctr_tail(rk, nr, &cb, ip, op, left);
    }
    uint8_t want[16];
    gcm_finish(c, rk, nr, iv, x, alen, n, want);
    if (!crypto_equal(want, tag, 16u)) {
        crypto_wipe(out, n);   /* 検証できなかった平文は残さない */
        return -1;
    }
    return 0;
}

/* ---- 公開関数: ラウンド数を定数にして内部関数を呼び分ける ---- */
AESFN void crypto_aesgcm_seal(const crypto_aesgcm_t *c, const uint8_t iv[12],
                              const void *aad, size_t alen, const void *in, size_t n,
                              void *out, uint8_t tag[16]) {
    if (c->nr == 14u) seal_impl(c, 14u, iv, aad, alen, in, n, out, tag);
    else seal_impl(c, 10u, iv, aad, alen, in, n, out, tag);
}

AESFN void crypto_aesgcm_seal_iov(const crypto_aesgcm_t *c, const uint8_t iv[12],
                                  const void *aad, size_t alen, const crypto_iov_t *v, int nv,
                                  void *out, uint8_t tag[16]) {
    if (c->nr == 14u) seal_iov_impl(c, 14u, iv, aad, alen, v, nv, out, tag);
    else seal_iov_impl(c, 10u, iv, aad, alen, v, nv, out, tag);
}

AESFN int crypto_aesgcm_open(const crypto_aesgcm_t *c, const uint8_t iv[12],
                             const void *aad, size_t alen, const void *in, size_t n,
                             void *out, const uint8_t tag[16]) {
    if (c->nr == 14u) return open_impl(c, 14u, iv, aad, alen, in, n, out, tag);
    return open_impl(c, 10u, iv, aad, alen, in, n, out, tag);
}

/* ---- AES-CMAC(RFC 4493。ufs の段階 9、SMB 3.x の署名。vfio_nvme には無い)----
 * CBC-MAC は前のブロックの結果を待つので 8 本の並列にはならない(1 ブロック約 40 サイクル)。
 * 長い要求でも 1 step を短く保てるように、update を何回にも分けて呼べる形にした。
 * 最後のブロックは K1 / K2 を混ぜるので、update は最後の 1〜16 バイトを buf に残しておく。 */
static void cmac_dbl(uint8_t o[16], const uint8_t in[16]) {
    const uint8_t carry = (uint8_t)(in[0] >> 7);
    for (unsigned i = 0; i < 15u; i++) o[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
    o[15] = (uint8_t)((in[15] << 1) ^ (carry ? 0x87u : 0u));
}

AESFN int crypto_aescmac_init(crypto_aescmac_t *c, const uint8_t *key, size_t klen) {
    __m128i rk[15];
    const unsigned nr = aes_expand(rk, key, klen);
    if (nr == 0u) return -1;
    memcpy(c->rk, rk, sizeof(rk[0]) * (nr + 1u));
    c->nr = nr;
    uint8_t l[16];
    const __m128i z = _mm_setzero_si128();
    _mm_storeu_si128((__m128i *)l, nr == 14u ? aes_enc(rk, 14u, z) : aes_enc(rk, 10u, z));
    cmac_dbl(c->k1, l);
    cmac_dbl(c->k2, c->k1);
    crypto_wipe(l, sizeof(l));
    crypto_wipe(rk, sizeof(rk));
    crypto_aescmac_reset(c);
    return 0;
}

void crypto_aescmac_reset(crypto_aescmac_t *c) {
    memset(c->x, 0, sizeof(c->x));
    c->fill = 0;
}

AESINL static void cmac_update_impl(crypto_aescmac_t *c, const unsigned nr, const uint8_t *p, size_t n) {
    __m128i rk[15];
    for (unsigned i = 0; i <= nr; i++) rk[i] = _mm_loadu_si128((const __m128i *)(c->rk + 16u * i));
    __m128i x = _mm_loadu_si128((const __m128i *)c->x);
    if (c->fill == 16u && n > 0u) {
        x = aes_enc(rk, nr, _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)c->buf)));
        c->fill = 0;
    }
    if (c->fill > 0u) {
        size_t k = 16u - c->fill;
        if (k > n) k = n;
        memcpy(c->buf + c->fill, p, k);
        c->fill += (uint32_t)k;
        p += k;
        n -= k;
        if (c->fill == 16u && n > 0u) {
            x = aes_enc(rk, nr, _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)c->buf)));
            c->fill = 0;
        }
    }
    /* ここで fill は 0(n > 0 のとき)。最後の 1〜16 バイトは残す */
    while (n > 16u) {
        x = aes_enc(rk, nr, _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)p)));
        p += 16;
        n -= 16u;
    }
    if (n > 0u) {
        memcpy(c->buf, p, n);
        c->fill = (uint32_t)n;
    }
    _mm_storeu_si128((__m128i *)c->x, x);
    crypto_wipe(rk, sizeof(rk));
}

AESFN void crypto_aescmac_update(crypto_aescmac_t *c, const void *data, size_t n) {
    if (n == 0u) return;
    if (c->nr == 14u) cmac_update_impl(c, 14u, (const uint8_t *)data, n);
    else cmac_update_impl(c, 10u, (const uint8_t *)data, n);
}

AESFN void crypto_aescmac_final(crypto_aescmac_t *c, uint8_t out[16]) {
    uint8_t last[16];
    if (c->fill == 16u) {
        for (unsigned i = 0; i < 16u; i++) last[i] = (uint8_t)(c->buf[i] ^ c->k1[i]);
    } else {
        memset(last, 0, sizeof(last));
        memcpy(last, c->buf, c->fill);
        last[c->fill] = 0x80u;
        for (unsigned i = 0; i < 16u; i++) last[i] ^= c->k2[i];
    }
    __m128i rk[15];
    const unsigned nr = c->nr;
    for (unsigned i = 0; i <= nr; i++) rk[i] = _mm_loadu_si128((const __m128i *)(c->rk + 16u * i));
    const __m128i b = _mm_xor_si128(_mm_loadu_si128((const __m128i *)c->x), _mm_loadu_si128((const __m128i *)last));
    _mm_storeu_si128((__m128i *)out, nr == 14u ? aes_enc(rk, 14u, b) : aes_enc(rk, 10u, b));
    crypto_wipe(rk, sizeof(rk));
    crypto_wipe(last, sizeof(last));
    crypto_aescmac_reset(c);
}

/* ---- 区切って進める GCM(ufs の段階 9。SMB の 64 KiB の応答を 1 step 50 us に収めるため。vfio_nvme には無い)----
 * begin → update(128 バイトの倍数ずつ、何回でも)→ final(残り。半端でよい)。中身は seal_impl / open_impl と同じで、
 * 区切りの境目で GHASH を畳み終える(アセンブリの組は区切りの中だけで使う)。 */
AESINL static void seal_seg(const crypto_aesgcm_t *c, const unsigned nr, __m128i *cbp, __m128i *xp,
                            const uint8_t *ip, uint8_t *op, size_t left) {
    __m128i rk[15];
    memcpy(rk, c->rk, 16u * (nr + 1u));
    __m128i cb = *cbp, x = *xp;
    int have = 0;
    while (left >= 128u) {
        if (have && aes_asm_on()) {
            const size_t k = left / 128u;
            x = gcm8_asm(c, nr, ip, op, k, x, &cb, op - 128);
            ip += 128u * k; op += 128u * k; left -= 128u * k;
            break;
        }
        __m128i b[8];
        aes8(rk, nr, cb, b);
        cb = _mm_add_epi32(cb, _mm_set_epi32(0, 0, 0, 8));
        if (have) x = ghash8_mem(x, c, op - 128);
#pragma GCC unroll 8
        for (int i = 0; i < 8; i++)
            _mm_storeu_si128((__m128i *)(op + 16 * i),
                             _mm_xor_si128(b[i], _mm_loadu_si128((const __m128i *)(ip + 16 * i))));
        have = 1;
        ip += 128; op += 128; left -= 128u;
    }
    if (have) x = ghash8_mem(x, c, op - 128);
    if (left) {
        ctr_tail(rk, nr, &cb, ip, op, left);
        x = ghash_update(x, c, op, left);
    }
    *cbp = cb;
    *xp = x;
    crypto_wipe(rk, sizeof(rk));
}

AESINL static void open_seg(const crypto_aesgcm_t *c, const unsigned nr, __m128i *cbp, __m128i *xp,
                            const uint8_t *ip, uint8_t *op, size_t left) {
    __m128i rk[15];
    memcpy(rk, c->rk, 16u * (nr + 1u));
    __m128i cb = *cbp, x = *xp;
    if (left >= 128u && aes_asm_on()) {
        const size_t k = left / 128u;
        x = gcm8_asm(c, nr, ip, op, k, x, &cb, ip);
        ip += 128u * k; op += 128u * k; left -= 128u * k;
    }
    while (left >= 128u) {
        __m128i b[8];
        x = ghash8_mem(x, c, ip);
        aes8(rk, nr, cb, b);
        cb = _mm_add_epi32(cb, _mm_set_epi32(0, 0, 0, 8));
#pragma GCC unroll 8
        for (int i = 0; i < 8; i++)
            _mm_storeu_si128((__m128i *)(op + 16 * i),
                             _mm_xor_si128(b[i], _mm_loadu_si128((const __m128i *)(ip + 16 * i))));
        ip += 128; op += 128; left -= 128u;
    }
    if (left) {
        x = ghash_update(x, c, ip, left);
        ctr_tail(rk, nr, &cb, ip, op, left);
    }
    *cbp = cb;
    *xp = x;
    crypto_wipe(rk, sizeof(rk));
}

AESFN void crypto_aesgcm_seal_begin(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const uint8_t iv[12],
                                    const void *aad, size_t alen) {
    memcpy(s->iv, iv, 12);
    s->alen = alen;
    s->n = 0;
    _mm_storeu_si128((__m128i *)s->cb, ctr_start(iv));
    _mm_storeu_si128((__m128i *)s->x, ghash_update(_mm_setzero_si128(), c, (const uint8_t *)aad, alen));
}

AESFN void crypto_aesgcm_open_begin(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const uint8_t iv[12],
                                    const void *aad, size_t alen) {
    crypto_aesgcm_seal_begin(s, c, iv, aad, alen);
}

AESFN static void seg_call(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n, int enc) {
    __m128i cb = _mm_loadu_si128((const __m128i *)s->cb), x = _mm_loadu_si128((const __m128i *)s->x);
    if (enc) {
        if (c->nr == 14u) seal_seg(c, 14u, &cb, &x, (const uint8_t *)in, (uint8_t *)out, n);
        else seal_seg(c, 10u, &cb, &x, (const uint8_t *)in, (uint8_t *)out, n);
    } else {
        if (c->nr == 14u) open_seg(c, 14u, &cb, &x, (const uint8_t *)in, (uint8_t *)out, n);
        else open_seg(c, 10u, &cb, &x, (const uint8_t *)in, (uint8_t *)out, n);
    }
    _mm_storeu_si128((__m128i *)s->cb, cb);
    _mm_storeu_si128((__m128i *)s->x, x);
    s->n += n;
}

AESFN void crypto_aesgcm_seal_update(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n) {
    seg_call(s, c, in, out, n & ~(size_t)127u, 1);
}

AESFN void crypto_aesgcm_open_update(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n) {
    seg_call(s, c, in, out, n & ~(size_t)127u, 0);
}

AESFN static void st_finish(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, uint8_t tag[16]) {
    __m128i rk[15];
    memcpy(rk, c->rk, 16u * (c->nr + 1u));
    const __m128i x = _mm_loadu_si128((const __m128i *)s->x);
    if (c->nr == 14u) gcm_finish(c, rk, 14u, s->iv, x, s->alen, s->n, tag);
    else gcm_finish(c, rk, 10u, s->iv, x, s->alen, s->n, tag);
    crypto_wipe(rk, sizeof(rk));
}

AESFN void crypto_aesgcm_seal_final(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n,
                                    uint8_t tag[16]) {
    if (n) seg_call(s, c, in, out, n, 1);
    st_finish(s, c, tag);
}

AESFN int crypto_aesgcm_open_final(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n,
                                   const uint8_t tag[16]) {
    if (n) seg_call(s, c, in, out, n, 0);
    uint8_t want[16];
    st_finish(s, c, want);
    return crypto_equal(want, tag, 16u) ? 0 : -1;
}

/* GMAC(平文の無い GCM。全部を追加認証データ AAD として GHASH にかけ、タグを MAC にする)を区切って計算する */
AESFN void crypto_aesgmac_begin(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const uint8_t iv[12]) {
    (void)c;
    memcpy(s->iv, iv, 12);
    s->alen = 0;
    s->n = 0;
    memset(s->x, 0, 16);
    _mm_storeu_si128((__m128i *)s->cb, ctr_start(iv));
}

AESFN void crypto_aesgmac_update(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *aad, size_t n) {
    n &= ~(size_t)15u;
    _mm_storeu_si128((__m128i *)s->x, ghash_update(_mm_loadu_si128((const __m128i *)s->x), c, (const uint8_t *)aad, n));
    s->alen += n;
}

AESFN void crypto_aesgmac_final(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *aad, size_t n, uint8_t tag[16]) {
    if (n) {
        _mm_storeu_si128((__m128i *)s->x, ghash_update(_mm_loadu_si128((const __m128i *)s->x), c, (const uint8_t *)aad, n));
        s->alen += n;
    }
    st_finish(s, c, tag);
}

/* ---- 区切って進める AES-CCM(RFC 3610 / NIST SP 800-38C。ufs の段階 9、SMB 3.1.1 の AES-128/256-CCM。vfio_nvme には無い)----
 * タグ 16 バイト(M = 16)、nonce 7〜13 バイト(L = 15 - nonce の長さ)。鍵は crypto_aesgcm_t の展開した鍵を使う
 * (同じ init で GCM と CCM の両方に使える)。平文の全長は begin で渡す(B0 に入るため)。
 * CBC-MAC は 1 ブロックずつ順にしか進まないので、update の n は 16 の倍数に切り下げて使い、何回にも分けて呼ぶ。 */
AESINL static void ccm_ctr_block(const crypto_aesccm_st_t *s, uint64_t i, uint8_t out[16]) {
    memcpy(out, s->a0, 16);
    for (unsigned k = 0; k < s->l && k < 8u; k++) out[15u - k] = (uint8_t)(i >> (8u * k));
}

AESINL static void ccm_load_rk(const crypto_aesgcm_t *c, __m128i rk[15]) {
    for (unsigned i = 0; i <= c->nr; i++) rk[i] = _mm_loadu_si128((const __m128i *)(c->rk + 16u * i));
}

AESFN void crypto_aesccm_begin(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const uint8_t *nonce, size_t nlen,
                               const void *aad, size_t alen, uint64_t mlen) {
    __m128i rk[15];
    ccm_load_rk(c, rk);
    const unsigned nr = c->nr;
    s->l = (uint32_t)(15u - nlen);
    uint8_t b[16];
    memset(b, 0, 16);
    b[0] = (uint8_t)((alen ? 0x40u : 0u) | (((16u - 2u) / 2u) << 3) | (s->l - 1u));
    memcpy(b + 1, nonce, nlen);
    for (unsigned k = 0; k < s->l && k < 8u; k++) b[15u - k] = (uint8_t)(mlen >> (8u * k));
    __m128i x = aes_enc(rk, nr, _mm_loadu_si128((const __m128i *)b));
    /* 追加の認証データ: 2 バイトの長さ + 中身を 16 バイトずつ(0xFF00 未満だけ扱う)*/
    if (alen) {
        const uint8_t *a = (const uint8_t *)aad;
        size_t done = 0;
        memset(b, 0, 16);
        b[0] = (uint8_t)(alen >> 8);
        b[1] = (uint8_t)alen;
        size_t k = alen < 14u ? alen : 14u;
        memcpy(b + 2, a, k);
        done = k;
        x = aes_enc(rk, nr, _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)b)));
        while (done < alen) {
            memset(b, 0, 16);
            k = alen - done < 16u ? alen - done : 16u;
            memcpy(b, a + done, k);
            done += k;
            x = aes_enc(rk, nr, _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)b)));
        }
    }
    _mm_storeu_si128((__m128i *)s->x, x);
    memset(s->a0, 0, 16);
    s->a0[0] = (uint8_t)(s->l - 1u);
    memcpy(s->a0 + 1, nonce, nlen);
    s->i = 1;
    crypto_wipe(rk, sizeof(rk));
    crypto_wipe(b, sizeof(b));
}

/* enc = 1: 平文 in を暗号にする(先に MAC)、0: 暗号文 in を開く(開いた平文で MAC)。n は半端でもよい(最後だけ)*/
AESINL static void ccm_run(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const uint8_t *in, uint8_t *out, size_t n, int enc) {
    __m128i rk[15];
    ccm_load_rk(c, rk);
    const unsigned nr = c->nr;
    __m128i x = _mm_loadu_si128((const __m128i *)s->x);
    uint8_t ctr[16], ks[16], blk[16];
    while (n > 0) {
        const size_t k = n < 16u ? n : 16u;
        ccm_ctr_block(s, s->i++, ctr);
        _mm_storeu_si128((__m128i *)ks, aes_enc(rk, nr, _mm_loadu_si128((const __m128i *)ctr)));
        memset(blk, 0, 16);
        if (enc) {
            memcpy(blk, in, k);
            for (size_t j = 0; j < k; j++) out[j] = (uint8_t)(in[j] ^ ks[j]);
        } else {
            for (size_t j = 0; j < k; j++) { blk[j] = (uint8_t)(in[j] ^ ks[j]); out[j] = blk[j]; }
        }
        x = aes_enc(rk, nr, _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)blk)));
        in += k;
        out += k;
        n -= k;
    }
    _mm_storeu_si128((__m128i *)s->x, x);
    crypto_wipe(rk, sizeof(rk));
    crypto_wipe(ks, sizeof(ks));
    crypto_wipe(blk, sizeof(blk));
}

AESFN void crypto_aesccm_seal_update(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n) {
    ccm_run(s, c, (const uint8_t *)in, (uint8_t *)out, n & ~(size_t)15u, 1);
}

AESFN void crypto_aesccm_open_update(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n) {
    ccm_run(s, c, (const uint8_t *)in, (uint8_t *)out, n & ~(size_t)15u, 0);
}

AESFN static void ccm_tag(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, uint8_t tag[16]) {
    __m128i rk[15];
    ccm_load_rk(c, rk);
    uint8_t a0[16];
    ccm_ctr_block(s, 0, a0);
    const __m128i e = aes_enc(rk, c->nr, _mm_loadu_si128((const __m128i *)a0));
    _mm_storeu_si128((__m128i *)tag, _mm_xor_si128(e, _mm_loadu_si128((const __m128i *)s->x)));
    crypto_wipe(rk, sizeof(rk));
}

AESFN void crypto_aesccm_seal_final(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n,
                                    uint8_t tag[16]) {
    ccm_run(s, c, (const uint8_t *)in, (uint8_t *)out, n, 1);
    ccm_tag(s, c, tag);
}

AESFN int crypto_aesccm_open_final(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n,
                                   const uint8_t tag[16]) {
    ccm_run(s, c, (const uint8_t *)in, (uint8_t *)out, n, 0);
    uint8_t want[16];
    ccm_tag(s, c, want);
    const int ok = crypto_equal(want, tag, 16u);
    crypto_wipe(want, sizeof(want));
    return ok ? 0 : -1;
}

/* ---- AES のブロックと CBC(Kerberos の AES-CTS、RFC 3962 / 8009。段階 14)----
 * 復号は「等価な逆暗号」(FIPS 197 5.3.5): 暗号化の鍵を逆順に並べ、両端以外に InvMixColumns(aesimc)を掛けた鍵で
 * aesdec を回す。CBC の復号はブロックどうしが独立なので 4 本を 1 ラウンドずつ交互に流す(CTR と同じ考え方)。
 * 暗号化の向きは前のブロックの結果を待つので 1 本ずつ。 */
AESFN int crypto_aes_init(crypto_aes_t *c, const uint8_t *key, size_t klen) {
    __m128i rk[15];
    const unsigned nr = aes_expand(rk, key, klen);
    if (nr == 0u) { memset(c, 0, sizeof(*c)); return -1; }
    for (unsigned i = 0; i <= nr; i++) {
        _mm_storeu_si128((__m128i *)(c->erk + 16u * i), rk[i]);
        const __m128i d = (i == 0u || i == nr) ? rk[nr - i] : _mm_aesimc_si128(rk[nr - i]);
        _mm_storeu_si128((__m128i *)(c->drk + 16u * i), d);
    }
    c->nr = nr;
    crypto_wipe(rk, sizeof(rk));
    return 0;
}

AESINL static __m128i aes_dec(const uint8_t *drk, const unsigned nr, __m128i b) {
    b = _mm_xor_si128(b, _mm_loadu_si128((const __m128i *)drk));
    for (unsigned i = 1; i < nr; i++) b = _mm_aesdec_si128(b, _mm_loadu_si128((const __m128i *)(drk + 16u * i)));
    return _mm_aesdeclast_si128(b, _mm_loadu_si128((const __m128i *)(drk + 16u * nr)));
}

AESINL static __m128i aes_enc_mem(const uint8_t *erk, const unsigned nr, __m128i b) {
    b = _mm_xor_si128(b, _mm_loadu_si128((const __m128i *)erk));
    for (unsigned i = 1; i < nr; i++) b = _mm_aesenc_si128(b, _mm_loadu_si128((const __m128i *)(erk + 16u * i)));
    return _mm_aesenclast_si128(b, _mm_loadu_si128((const __m128i *)(erk + 16u * nr)));
}

AESFN void crypto_aes_enc_block(const crypto_aes_t *c, const uint8_t in[16], uint8_t out[16]) {
    const __m128i b = _mm_loadu_si128((const __m128i *)in);
    _mm_storeu_si128((__m128i *)out, c->nr == 14u ? aes_enc_mem(c->erk, 14u, b) : aes_enc_mem(c->erk, 10u, b));
}

AESFN void crypto_aes_dec_block(const crypto_aes_t *c, const uint8_t in[16], uint8_t out[16]) {
    const __m128i b = _mm_loadu_si128((const __m128i *)in);
    _mm_storeu_si128((__m128i *)out, c->nr == 14u ? aes_dec(c->drk, 14u, b) : aes_dec(c->drk, 10u, b));
}

AESINL static void cbc_enc_impl(const uint8_t *erk, const unsigned nr, uint8_t iv[16], const uint8_t *in, uint8_t *out,
                                size_t nblk) {
    __m128i rk[15];
    for (unsigned i = 0; i <= nr; i++) rk[i] = _mm_loadu_si128((const __m128i *)(erk + 16u * i));
    __m128i x = _mm_loadu_si128((const __m128i *)iv);
    for (size_t b = 0; b < nblk; b++) {
        x = aes_enc(rk, nr, _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)(in + 16u * b))));
        _mm_storeu_si128((__m128i *)(out + 16u * b), x);
    }
    _mm_storeu_si128((__m128i *)iv, x);
    crypto_wipe(rk, sizeof(rk));
}

AESFN void crypto_aes_cbc_enc(const crypto_aes_t *c, uint8_t iv[16], const void *in, void *out, size_t nblk) {
    if (c->nr == 14u) cbc_enc_impl(c->erk, 14u, iv, (const uint8_t *)in, (uint8_t *)out, nblk);
    else cbc_enc_impl(c->erk, 10u, iv, (const uint8_t *)in, (uint8_t *)out, nblk);
}

AESINL static void cbc_dec_impl(const uint8_t *drk, const unsigned nr, uint8_t iv[16], const uint8_t *in, uint8_t *out,
                                size_t nblk) {
    __m128i rk[15];
    for (unsigned i = 0; i <= nr; i++) rk[i] = _mm_loadu_si128((const __m128i *)(drk + 16u * i));
    __m128i prev = _mm_loadu_si128((const __m128i *)iv);
    size_t b = 0;
    for (; b + 4u <= nblk; b += 4u) {
        /* 先に 4 つの暗号文を読んでおく(in == out でも、書く前に前のブロックを持っている) */
        const __m128i c0 = _mm_loadu_si128((const __m128i *)(in + 16u * b));
        const __m128i c1 = _mm_loadu_si128((const __m128i *)(in + 16u * (b + 1u)));
        const __m128i c2 = _mm_loadu_si128((const __m128i *)(in + 16u * (b + 2u)));
        const __m128i c3 = _mm_loadu_si128((const __m128i *)(in + 16u * (b + 3u)));
        __m128i p0 = _mm_xor_si128(c0, rk[0]), p1 = _mm_xor_si128(c1, rk[0]);
        __m128i p2 = _mm_xor_si128(c2, rk[0]), p3 = _mm_xor_si128(c3, rk[0]);
        for (unsigned i = 1; i < nr; i++) {
            p0 = _mm_aesdec_si128(p0, rk[i]); p1 = _mm_aesdec_si128(p1, rk[i]);
            p2 = _mm_aesdec_si128(p2, rk[i]); p3 = _mm_aesdec_si128(p3, rk[i]);
        }
        p0 = _mm_aesdeclast_si128(p0, rk[nr]); p1 = _mm_aesdeclast_si128(p1, rk[nr]);
        p2 = _mm_aesdeclast_si128(p2, rk[nr]); p3 = _mm_aesdeclast_si128(p3, rk[nr]);
        _mm_storeu_si128((__m128i *)(out + 16u * b), _mm_xor_si128(p0, prev));
        _mm_storeu_si128((__m128i *)(out + 16u * (b + 1u)), _mm_xor_si128(p1, c0));
        _mm_storeu_si128((__m128i *)(out + 16u * (b + 2u)), _mm_xor_si128(p2, c1));
        _mm_storeu_si128((__m128i *)(out + 16u * (b + 3u)), _mm_xor_si128(p3, c2));
        prev = c3;
    }
    for (; b < nblk; b++) {
        const __m128i cb = _mm_loadu_si128((const __m128i *)(in + 16u * b));
        __m128i p = _mm_xor_si128(cb, rk[0]);
        for (unsigned i = 1; i < nr; i++) p = _mm_aesdec_si128(p, rk[i]);
        p = _mm_aesdeclast_si128(p, rk[nr]);
        _mm_storeu_si128((__m128i *)(out + 16u * b), _mm_xor_si128(p, prev));
        prev = cb;
    }
    _mm_storeu_si128((__m128i *)iv, prev);
    crypto_wipe(rk, sizeof(rk));
}

AESFN void crypto_aes_cbc_dec(const crypto_aes_t *c, uint8_t iv[16], const void *in, void *out, size_t nblk) {
    if (c->nr == 14u) cbc_dec_impl(c->drk, 14u, iv, (const uint8_t *)in, (uint8_t *)out, nblk);
    else cbc_dec_impl(c->drk, 10u, iv, (const uint8_t *)in, (uint8_t *)out, nblk);
}
