/*=================================================================
 * ECDSA P-256(説明は crypto.h)。ufs で足した(段階 8。vfio_nvme から写したものではない)。
 *
 *  - 体の元とスカラーは 64 ビット 4 桁(桁はリトルエンディアン)。掛け算はモンゴメリ(CIOS、unsigned __int128)。
 *    法 p(座標)と法 n(スカラー)で同じ関数を使う。R^2 mod m と -m^-1 mod 2^64 は最初の呼び出しで求める
 *    (手で写した定数を持たない。写し間違いが入らない)。
 *  - 点の足し算は Renes-Costello-Batina の完全な式(a = -3、射影座標 x = X/Z, y = Y/Z、論文の Algorithm 4)。
 *    倍算も同じ式で行う。無限遠点 (0:1:0)・同じ点・逆の点の場合分けが要らない。
 *  - スカラー倍は 4 ビットの固定窓。表(0〜15 倍)からの選び出しは全部を舐める定数時間。
 *  - 署名の k は RFC 6979(HMAC-SHA-256 の DRBG)。乱数を使わず、同じ入力から同じ署名になる(検算できる)。
 *  - 定数時間にしているのは秘密(d・k)に触る部分: スカラー倍・法 n の演算。検証(公開の値だけ)は気にしない。
 * ===============================================================*/
#include "crypto.h"

#include <string.h>

typedef unsigned __int128 u128;
typedef uint64_t u64;

/* 法(リトルエンディアンの桁)と、その R^2 mod m・-m^-1 mod 2^64 */
typedef struct { u64 m[4]; u64 rr[4]; u64 minv; u64 one[4]; } modm_t;

static const u64 P_M[4] = { 0xFFFFFFFFFFFFFFFFull, 0x00000000FFFFFFFFull, 0x0000000000000000ull, 0xFFFFFFFF00000001ull };
static const u64 N_M[4] = { 0xF3B9CAC2FC632551ull, 0xBCE6FAADA7179E84ull, 0xFFFFFFFFFFFFFFFFull, 0xFFFFFFFF00000000ull };
/* 曲線 y^2 = x^3 - 3x + b の b と生成元 G(ビッグエンディアン)*/
static const uint8_t B_BE[32] = {
    0x5A,0xC6,0x35,0xD8,0xAA,0x3A,0x93,0xE7,0xB3,0xEB,0xBD,0x55,0x76,0x98,0x86,0xBC,
    0x65,0x1D,0x06,0xB0,0xCC,0x53,0xB0,0xF6,0x3B,0xCE,0x3C,0x3E,0x27,0xD2,0x60,0x4B };
static const uint8_t GX_BE[32] = {
    0x6B,0x17,0xD1,0xF2,0xE1,0x2C,0x42,0x47,0xF8,0xBC,0xE6,0xE5,0x63,0xA4,0x40,0xF2,
    0x77,0x03,0x7D,0x81,0x2D,0xEB,0x33,0xA0,0xF4,0xA1,0x39,0x45,0xD8,0x98,0xC2,0x96 };
static const uint8_t GY_BE[32] = {
    0x4F,0xE3,0x42,0xE2,0xFE,0x1A,0x7F,0x9B,0x8E,0xE7,0xEB,0x4A,0x7C,0x0F,0x9E,0x16,
    0x2B,0xCE,0x33,0x57,0x6B,0x31,0x5E,0xCE,0xCB,0xB6,0x40,0x68,0x37,0xBF,0x51,0xF5 };

static modm_t s_p, s_n;
static u64 s_b[4];                 /* b(モンゴメリ形)*/
static crypto_p256_pt_t s_g;       /* G(モンゴメリ形、Z = 1)*/
static int s_inited;

/* ---- 4 桁の整数 ---- */
static void be_to_limbs(u64 r[4], const uint8_t b[32])
{
    for (int i = 0; i < 4; i++) {
        u64 v = 0;
        for (int j = 0; j < 8; j++) v = (v << 8) | b[(3 - i) * 8 + j];
        r[i] = v;
    }
}

static void limbs_to_be(uint8_t b[32], const u64 r[4])
{
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++) b[(3 - i) * 8 + j] = (uint8_t)(r[i] >> (56 - 8 * j));
}

/* r = a - b、借りを返す(0 / 1)*/
static u64 sub4(u64 r[4], const u64 a[4], const u64 b[4])
{
    u64 borrow = 0;
    for (int i = 0; i < 4; i++) {
        const u128 d = (u128)a[i] - b[i] - borrow;
        r[i] = (u64)d;
        borrow = (u64)(d >> 64) & 1u;
    }
    return borrow;
}

/* r = a + b、繰り上がりを返す */
static u64 add4(u64 r[4], const u64 a[4], const u64 b[4])
{
    u64 carry = 0;
    for (int i = 0; i < 4; i++) {
        const u128 s = (u128)a[i] + b[i] + carry;
        r[i] = (u64)s;
        carry = (u64)(s >> 64);
    }
    return carry;
}

/* mask が全 1 なら a、0 なら b(定数時間)*/
static void sel4(u64 r[4], u64 mask, const u64 a[4], const u64 b[4])
{
    for (int i = 0; i < 4; i++) r[i] = (a[i] & mask) | (b[i] & ~mask);
}

static int is_zero4(const u64 a[4]) { return (a[0] | a[1] | a[2] | a[3]) == 0; }

/* a < b(公開の値だけに使う)*/
static int lt4(const u64 a[4], const u64 b[4])
{
    u64 t[4];
    return (int)sub4(t, a, b);
}

/* ---- 法 m の演算(a, b < m)---- */
static void mod_add(const modm_t *M, u64 r[4], const u64 a[4], const u64 b[4])
{
    u64 s[4], t[4];
    const u64 c = add4(s, a, b);
    const u64 br = sub4(t, s, M->m);
    /* 繰り上がりがあるか、引いて借りが無ければ引いたほう */
    const u64 use_t = (u64)0 - (c | (br ^ 1u));
    sel4(r, use_t, t, s);
}

static void mod_sub(const modm_t *M, u64 r[4], const u64 a[4], const u64 b[4])
{
    u64 d[4], t[4];
    const u64 br = sub4(d, a, b);
    (void)add4(t, d, M->m);
    sel4(r, (u64)0 - br, t, d);
}

/* r = a * b * R^-1 mod m(CIOS)*/
static void mont_mul(const modm_t *M, u64 r[4], const u64 a[4], const u64 b[4])
{
    u64 t[6] = { 0, 0, 0, 0, 0, 0 };
    for (int i = 0; i < 4; i++) {
        u128 c = 0;
        for (int j = 0; j < 4; j++) {
            c = (u128)a[j] * b[i] + t[j] + (u64)(c >> 64);
            t[j] = (u64)c;
        }
        c = (u128)t[4] + (u64)(c >> 64);
        t[4] = (u64)c;
        t[5] = (u64)(c >> 64);
        const u64 q = t[0] * M->minv;
        c = (u128)q * M->m[0] + t[0];
        for (int j = 1; j < 4; j++) {
            c = (u128)q * M->m[j] + t[j] + (u64)(c >> 64);
            t[j - 1] = (u64)c;
        }
        c = (u128)t[4] + (u64)(c >> 64);
        t[3] = (u64)c;
        t[4] = t[5] + (u64)(c >> 64);
    }
    /* t < 2m: 1 回引く */
    u64 s[4];
    const u64 br = sub4(s, t, M->m);
    const u64 use_s = (u64)0 - (t[4] | (br ^ 1u));
    sel4(r, use_s, s, t);
}

static void to_mont(const modm_t *M, u64 r[4], const u64 a[4]) { mont_mul(M, r, a, M->rr); }
static void from_mont(const modm_t *M, u64 r[4], const u64 a[4])
{
    static const u64 one[4] = { 1, 0, 0, 0 };
    mont_mul(M, r, a, one);
}

/* r = a^e(a はモンゴメリ形、e は公開の指数: m - 2)。上の桁から 2 乗と掛け算 */
static void mont_pow(const modm_t *M, u64 r[4], const u64 a[4], const u64 e[4])
{
    u64 x[4];
    memcpy(x, M->one, sizeof(x));
    for (int i = 255; i >= 0; i--) {
        mont_mul(M, x, x, x);
        if ((e[i / 64] >> (i % 64)) & 1u) mont_mul(M, x, x, a);
    }
    memcpy(r, x, sizeof(x));
}

/* r = a^-1(フェルマー、a^(m-2))。a はモンゴメリ形。a = 0 なら 0 */
static void mont_inv(const modm_t *M, u64 r[4], const u64 a[4])
{
    static const u64 two[4] = { 2, 0, 0, 0 };
    u64 e[4];
    (void)sub4(e, M->m, two);
    mont_pow(M, r, a, e);
}

static void modm_init(modm_t *M, const u64 m[4])
{
    memcpy(M->m, m, sizeof(M->m));
    /* -m^-1 mod 2^64(ニュートン法: 桁が倍々に合う)*/
    u64 inv = 1;
    for (int i = 0; i < 7; i++) inv *= 2u - m[0] * inv;
    M->minv = (u64)0 - inv;
    /* R mod m = 2^256 - m(m > 2^255 なので R mod m は 2^256 - m)。それを 256 回倍にすると R^2 mod m */
    static const u64 zero[4] = { 0, 0, 0, 0 };
    u64 x[4];
    (void)sub4(x, zero, m);
    memcpy(M->one, x, sizeof(x));   /* 1 のモンゴメリ形 = R mod m */
    for (int i = 0; i < 256; i++) mod_add(M, x, x, x);
    memcpy(M->rr, x, sizeof(x));
}

static void init(void)
{
    if (s_inited) return;
    modm_init(&s_p, P_M);
    modm_init(&s_n, N_M);
    u64 t[4];
    be_to_limbs(t, B_BE);
    to_mont(&s_p, s_b, t);
    be_to_limbs(t, GX_BE);
    to_mont(&s_p, s_g.x, t);
    be_to_limbs(t, GY_BE);
    to_mont(&s_p, s_g.y, t);
    memcpy(s_g.z, s_p.one, sizeof(s_g.z));
    s_inited = 1;
}

/* ---- 点 ---- */
static void pt_inf(crypto_p256_pt_t *r)
{
    memset(r->x, 0, sizeof(r->x));
    memcpy(r->y, s_p.one, sizeof(r->y));
    memset(r->z, 0, sizeof(r->z));
}

/* r = a + b(Renes-Costello-Batina 2015、Algorithm 4: 完全な足し算、a = -3)。r は a / b と同じでもよい */
static void pt_add(crypto_p256_pt_t *r, const crypto_p256_pt_t *P, const crypto_p256_pt_t *Q)
{
    const modm_t *M = &s_p;
    u64 t0[4], t1[4], t2[4], t3[4], t4[4], X3[4], Y3[4], Z3[4];
    mont_mul(M, t0, P->x, Q->x);          /* 1 */
    mont_mul(M, t1, P->y, Q->y);          /* 2 */
    mont_mul(M, t2, P->z, Q->z);          /* 3 */
    mod_add(M, t3, P->x, P->y);           /* 4 */
    mod_add(M, t4, Q->x, Q->y);           /* 5 */
    mont_mul(M, t3, t3, t4);              /* 6 */
    mod_add(M, t4, t0, t1);               /* 7 */
    mod_sub(M, t3, t3, t4);               /* 8 */
    mod_add(M, t4, P->y, P->z);           /* 9 */
    mod_add(M, X3, Q->y, Q->z);           /* 10 */
    mont_mul(M, t4, t4, X3);              /* 11 */
    mod_add(M, X3, t1, t2);               /* 12 */
    mod_sub(M, t4, t4, X3);               /* 13 */
    mod_add(M, X3, P->x, P->z);           /* 14 */
    mod_add(M, Y3, Q->x, Q->z);           /* 15 */
    mont_mul(M, X3, X3, Y3);              /* 16 */
    mod_add(M, Y3, t0, t2);               /* 17 */
    mod_sub(M, Y3, X3, Y3);               /* 18 */
    mont_mul(M, Z3, s_b, t2);             /* 19 */
    mod_sub(M, X3, Y3, Z3);               /* 20 */
    mod_add(M, Z3, X3, X3);               /* 21 */
    mod_add(M, X3, X3, Z3);               /* 22 */
    mod_sub(M, Z3, t1, X3);               /* 23 */
    mod_add(M, X3, t1, X3);               /* 24 */
    mont_mul(M, Y3, s_b, Y3);             /* 25 */
    mod_add(M, t1, t2, t2);               /* 26 */
    mod_add(M, t2, t1, t2);               /* 27 */
    mod_sub(M, Y3, Y3, t2);               /* 28 */
    mod_sub(M, Y3, Y3, t0);               /* 29 */
    mod_add(M, t1, Y3, Y3);               /* 30 */
    mod_add(M, Y3, t1, Y3);               /* 31 */
    mod_add(M, t1, t0, t0);               /* 32 */
    mod_add(M, t0, t1, t0);               /* 33 */
    mod_sub(M, t0, t0, t2);               /* 34 */
    mont_mul(M, t1, t4, Y3);              /* 35 */
    mont_mul(M, t2, t0, Y3);              /* 36 */
    mont_mul(M, Y3, X3, Z3);              /* 37 */
    mod_add(M, Y3, Y3, t2);               /* 38 */
    mont_mul(M, X3, X3, t3);              /* 39 */
    mod_sub(M, X3, X3, t1);               /* 40 */
    mont_mul(M, Z3, t4, Z3);              /* 41 */
    mont_mul(M, t1, t3, t0);              /* 42 */
    mod_add(M, Z3, Z3, t1);               /* 43 */
    memcpy(r->x, X3, sizeof(X3));
    memcpy(r->y, Y3, sizeof(Y3));
    memcpy(r->z, Z3, sizeof(Z3));
}

/* 表から w 番目を定数時間で選ぶ */
static void pt_select(crypto_p256_pt_t *r, const crypto_p256_pt_t tab[16], unsigned w)
{
    memset(r, 0, sizeof(*r));
    for (unsigned i = 0; i < 16; i++) {
        const u64 mask = (u64)0 - (u64)(((i ^ w) - 1u) >> 31 & 1u);   /* i == w なら全 1 */
        for (int j = 0; j < 4; j++) {
            r->x[j] |= tab[i].x[j] & mask;
            r->y[j] |= tab[i].y[j] & mask;
            r->z[j] |= tab[i].z[j] & mask;
        }
    }
}

/* アフィン座標へ(素の形、ビッグエンディアン)。無限遠点なら -1 */
static int pt_affine(const crypto_p256_pt_t *P, u64 x[4], u64 y[4])
{
    u64 zi[4], t[4];
    if (is_zero4(P->z)) return -1;
    mont_inv(&s_p, zi, P->z);
    mont_mul(&s_p, t, P->x, zi);
    from_mont(&s_p, x, t);
    mont_mul(&s_p, t, P->y, zi);
    from_mont(&s_p, y, t);
    return 0;
}

/* ---- スカラー倍(区切って進める)---- */
static void mul_begin(crypto_p256_mul_t *m, const crypto_p256_pt_t *P, const uint8_t k[32])
{
    pt_inf(&m->tab[0]);
    m->tab[1] = *P;
    m->ntab = 2;
    memcpy(m->k, k, 32);
    pt_inf(&m->acc);
    m->win = 0;
}

/* 1 = 済み(m->acc)、0 = まだ。表を作る足し算 1 回・窓 1 個(倍算 4 回 + 足し算 1 回)をそれぞれ 1 単位と数える */
static int mul_step(crypto_p256_mul_t *m, unsigned budget)
{
    if (budget == 0) budget = 1;
    while (budget > 0 && m->ntab < 16) {
        pt_add(&m->tab[m->ntab], &m->tab[m->ntab - 1], &m->tab[1]);
        m->ntab++;
        budget--;
    }
    while (budget > 0 && m->win < 64) {
        for (int i = 0; i < 4; i++) pt_add(&m->acc, &m->acc, &m->acc);
        const uint8_t byte = m->k[m->win / 2];
        const unsigned w = (m->win & 1) ? (byte & 0x0Fu) : (byte >> 4);
        crypto_p256_pt_t t;
        pt_select(&t, m->tab, w);
        pt_add(&m->acc, &m->acc, &t);
        m->win++;
        budget--;
    }
    return m->win >= 64;
}

static void mul_all(crypto_p256_mul_t *m, const crypto_p256_pt_t *P, const uint8_t k[32])
{
    mul_begin(m, P, k);
    while (!mul_step(m, 64)) { }
}

/* ---- 法 n のスカラー ---- */
/* 1 <= a < n か */
static int scalar_ok(const u64 a[4]) { return !is_zero4(a) && lt4(a, s_n.m); }

/* a mod n(a < 2^256 < 2n なので 1 回引けばよい。定数時間)*/
static void reduce_n(u64 r[4], const u64 a[4])
{
    u64 t[4];
    const u64 br = sub4(t, a, s_n.m);
    sel4(r, (u64)0 - (br ^ 1u), t, a);
}

/* ---- RFC 6979(qlen = 256、SHA-256)---- */
static void hmac2(const uint8_t K[32], const uint8_t *a, size_t an, const uint8_t *b, size_t bn,
                  const uint8_t *c, size_t cn, const uint8_t *d, size_t dn, uint8_t out[32])
{
    crypto_hmac_ctx_t h;
    (void)crypto_hmac_init(&h, CRYPTO_SHA256, K, 32);
    if (an) crypto_hmac_update(&h, a, an);
    if (bn) crypto_hmac_update(&h, b, bn);
    if (cn) crypto_hmac_update(&h, c, cn);
    if (dn) crypto_hmac_update(&h, d, dn);
    crypto_hmac_final(&h, out);
    crypto_wipe(&h, sizeof(h));
}

/* k(素の形)を作る。d は 1..n-1、h1 = bits2octets(h) = (h mod n) の 32 バイト */
static void rfc6979_k(u64 k[4], const uint8_t d[32], const uint8_t h1[32])
{
    uint8_t V[32], K[32], T[32];
    static const uint8_t z0 = 0x00, z1 = 0x01;
    memset(V, 0x01, sizeof(V));
    memset(K, 0x00, sizeof(K));
    hmac2(K, V, 32, &z0, 1, d, 32, h1, 32, K);
    hmac2(K, V, 32, NULL, 0, NULL, 0, NULL, 0, V);
    hmac2(K, V, 32, &z1, 1, d, 32, h1, 32, K);
    hmac2(K, V, 32, NULL, 0, NULL, 0, NULL, 0, V);
    for (;;) {
        hmac2(K, V, 32, NULL, 0, NULL, 0, NULL, 0, V);
        memcpy(T, V, 32);
        be_to_limbs(k, T);
        if (scalar_ok(k)) break;
        hmac2(K, V, 32, &z0, 1, NULL, 0, NULL, 0, K);
        hmac2(K, V, 32, NULL, 0, NULL, 0, NULL, 0, V);
    }
    crypto_wipe(V, sizeof(V));
    crypto_wipe(K, sizeof(K));
    crypto_wipe(T, sizeof(T));
}

/* ---- 署名 ---- */
int crypto_p256_sign_begin(crypto_p256_sign_t *c, const uint8_t d[32], const uint8_t hash[32])
{
    init();
    u64 dl[4], h[4];
    be_to_limbs(dl, d);
    if (!scalar_ok(dl)) return -1;
    memcpy(c->d, d, 32);
    be_to_limbs(h, hash);
    reduce_n(c->z, h);
    uint8_t h1[32];
    limbs_to_be(h1, c->z);
    rfc6979_k(c->k, d, h1);
    uint8_t kb[32];
    limbs_to_be(kb, c->k);
    mul_begin(&c->m, &s_g, kb);
    crypto_wipe(kb, sizeof(kb));
    crypto_wipe(dl, sizeof(dl));
    c->phase = 0;
    c->err = 0;
    return 0;
}

/* 区切って進める逆元: acc = base^(m-2)(どちらもモンゴメリ形)。bits ビットずつ。1 = 済み */
static void pow_begin(const modm_t *M, crypto_p256_sign_t *c, const u64 base[4])
{
    memcpy(c->pw_acc, M->one, sizeof(c->pw_acc));
    memcpy(c->pw_base, base, sizeof(c->pw_base));
    c->pw_i = 255;
}

static int pow_step(const modm_t *M, crypto_p256_sign_t *c, int bits)
{
    static const u64 two[4] = { 2, 0, 0, 0 };
    u64 e[4];
    (void)sub4(e, M->m, two);   /* 指数 m - 2 は公開の値(分岐してよい)*/
    while (bits-- > 0 && c->pw_i >= 0) {
        mont_mul(M, c->pw_acc, c->pw_acc, c->pw_acc);
        if ((e[c->pw_i / 64] >> (c->pw_i % 64)) & 1u) mont_mul(M, c->pw_acc, c->pw_acc, c->pw_base);
        c->pw_i--;
    }
    return c->pw_i < 0;
}

/* 1 単位 = スカラー倍の窓 1 個 / 表の足し算 1 回 / 逆元の 32 ビット(どれも約 3〜8 us)*/
int crypto_p256_sign_step(crypto_p256_sign_t *c, unsigned budget)
{
    if (budget == 0) budget = 1;
    switch (c->phase) {
    case 0:   /* kG */
        if (!mul_step(&c->m, budget)) return 0;
        if (is_zero4(c->m.acc.z)) c->err = 1;
        pow_begin(&s_p, c, c->m.acc.z);
        c->phase = 1;
        return 0;
    case 1: { /* Z^-1 → x → r = x mod n。続けて k^-1 を始める */
        if (!pow_step(&s_p, c, (int)budget * 32)) return 0;
        u64 t[4], x[4], km[4];
        mont_mul(&s_p, t, c->m.acc.x, c->pw_acc);
        from_mont(&s_p, x, t);
        reduce_n(c->rr, x);
        if (is_zero4(c->rr)) c->err = 1;
        to_mont(&s_n, km, c->k);
        pow_begin(&s_n, c, km);
        crypto_wipe(km, sizeof(km));
        crypto_wipe(&c->m, sizeof(c->m));
        c->phase = 2;
        return 0;
    }
    case 2: { /* s = k^-1 (z + r d) mod n */
        if (!pow_step(&s_n, c, (int)budget * 32)) return 0;
        u64 dl[4], rm[4], dm[4], zm[4], t[4], s[4];
        be_to_limbs(dl, c->d);
        to_mont(&s_n, rm, c->rr);
        to_mont(&s_n, dm, dl);
        to_mont(&s_n, zm, c->z);
        mont_mul(&s_n, t, rm, dm);           /* r d */
        mod_add(&s_n, t, t, zm);             /* z + r d */
        mont_mul(&s_n, t, t, c->pw_acc);     /* k^-1 (z + r d) */
        from_mont(&s_n, s, t);
        if (is_zero4(s)) c->err = 1;
        limbs_to_be(c->r, c->rr);
        limbs_to_be(c->s, s);
        crypto_wipe(dl, sizeof(dl));
        crypto_wipe(dm, sizeof(dm));
        crypto_wipe(c->k, sizeof(c->k));
        crypto_wipe(c->d, sizeof(c->d));
        crypto_wipe(c->pw_acc, sizeof(c->pw_acc));
        crypto_wipe(c->pw_base, sizeof(c->pw_base));
        c->phase = 3;
        return c->err ? -1 : 1;
    }
    default:
        return c->err ? -1 : 1;
    }
}

int crypto_p256_sign(const uint8_t d[32], const uint8_t hash[32], uint8_t r[32], uint8_t s[32])
{
    static crypto_p256_sign_t c;
    if (crypto_p256_sign_begin(&c, d, hash) != 0) return -1;
    int st;
    while ((st = crypto_p256_sign_step(&c, 64)) == 0) { }
    if (st < 0) return -1;
    memcpy(r, c.r, 32);
    memcpy(s, c.s, 32);
    return 0;
}

int crypto_p256_pubkey(const uint8_t d[32], uint8_t pub[65])
{
    init();
    u64 dl[4], x[4], y[4];
    be_to_limbs(dl, d);
    if (!scalar_ok(dl)) return -1;
    static crypto_p256_mul_t m;
    mul_all(&m, &s_g, d);
    const int a = pt_affine(&m.acc, x, y);
    crypto_wipe(&m, sizeof(m));
    crypto_wipe(dl, sizeof(dl));
    if (a != 0) return -1;
    pub[0] = 0x04;
    limbs_to_be(pub + 1, x);
    limbs_to_be(pub + 33, y);
    return 0;
}

/* ---- 検証 ---- */
int crypto_p256_verify(const uint8_t pub[65], const uint8_t hash[32], const uint8_t rb[32], const uint8_t sb[32])
{
    init();
    if (pub[0] != 0x04) return 0;
    u64 qx[4], qy[4], r[4], s[4], h[4], z[4];
    be_to_limbs(qx, pub + 1);
    be_to_limbs(qy, pub + 33);
    be_to_limbs(r, rb);
    be_to_limbs(s, sb);
    if (!lt4(qx, s_p.m) || !lt4(qy, s_p.m)) return 0;
    if (!scalar_ok(r) || !scalar_ok(s)) return 0;
    /* Q が曲線に乗るか: y^2 = x^3 - 3x + b */
    crypto_p256_pt_t Q;
    to_mont(&s_p, Q.x, qx);
    to_mont(&s_p, Q.y, qy);
    memcpy(Q.z, s_p.one, sizeof(Q.z));
    {
        u64 l[4], rr[4], t[4];
        mont_mul(&s_p, l, Q.y, Q.y);
        mont_mul(&s_p, rr, Q.x, Q.x);
        mont_mul(&s_p, rr, rr, Q.x);
        mod_add(&s_p, t, Q.x, Q.x);
        mod_add(&s_p, t, t, Q.x);
        mod_sub(&s_p, rr, rr, t);
        mod_add(&s_p, rr, rr, s_b);
        if (memcmp(l, rr, sizeof(l)) != 0) return 0;
    }
    be_to_limbs(h, hash);
    reduce_n(z, h);
    u64 sm[4], w[4], zm[4], rm[4], u1[4], u2[4], t[4];
    to_mont(&s_n, sm, s);
    mont_inv(&s_n, w, sm);
    to_mont(&s_n, zm, z);
    to_mont(&s_n, rm, r);
    mont_mul(&s_n, t, zm, w);
    from_mont(&s_n, u1, t);
    mont_mul(&s_n, t, rm, w);
    from_mont(&s_n, u2, t);
    uint8_t u1b[32], u2b[32];
    limbs_to_be(u1b, u1);
    limbs_to_be(u2b, u2);
    static crypto_p256_mul_t m1, m2;
    mul_all(&m1, &s_g, u1b);
    mul_all(&m2, &Q, u2b);
    crypto_p256_pt_t X;
    pt_add(&X, &m1.acc, &m2.acc);
    u64 x[4], y[4], xr[4];
    if (pt_affine(&X, x, y) != 0) return 0;
    reduce_n(xr, x);
    return memcmp(xr, r, sizeof(xr)) == 0;
}

/* ---- DER ---- */
static size_t der_int(uint8_t *o, const uint8_t v[32])
{
    size_t i = 0;
    while (i < 31 && v[i] == 0) i++;   /* 先頭の 0 を落とす(最後の 1 バイトは残す)*/
    const int pad = (v[i] & 0x80u) != 0;
    const size_t len = 32 - i + (size_t)pad;
    o[0] = 0x02;
    o[1] = (uint8_t)len;
    size_t n = 2;
    if (pad) o[n++] = 0x00;
    memcpy(o + n, v + i, 32 - i);
    return n + 32 - i;
}

size_t crypto_p256_sig_der(const uint8_t r[32], const uint8_t s[32], uint8_t out[72])
{
    uint8_t body[70];
    size_t n = der_int(body, r);
    n += der_int(body + n, s);
    out[0] = 0x30;
    out[1] = (uint8_t)n;
    memcpy(out + 2, body, n);
    return n + 2;
}

static int der_get_int(const uint8_t *in, size_t n, size_t *pos, uint8_t v[32])
{
    if (*pos + 2 > n || in[*pos] != 0x02) return -1;
    size_t len = in[*pos + 1];
    *pos += 2;
    if (len == 0 || len > 33 || *pos + len > n) return -1;
    const uint8_t *p = in + *pos;
    if (p[0] & 0x80u) return -1;                                  /* 負 */
    if (len > 1 && p[0] == 0 && !(p[1] & 0x80u)) return -1;      /* 余計な 0 */
    if (len == 33) { if (p[0] != 0) return -1; p++; len--; }
    memset(v, 0, 32);
    memcpy(v + 32 - len, p, len);
    *pos += (p - (in + *pos)) + len;
    return 0;
}

int crypto_p256_sig_from_der(const uint8_t *in, size_t n, uint8_t r[32], uint8_t s[32])
{
    if (n < 8 || in[0] != 0x30 || in[1] != n - 2) return -1;
    size_t pos = 2;
    if (der_get_int(in, n, &pos, r) != 0 || der_get_int(in, n, &pos, s) != 0) return -1;
    return pos == n ? 0 : -1;
}

/* ---- 自己検査(起動時)。値は tools/p256_check.py の参照実装(Python)が出し、OpenSSL が受けたもの ---- */
static int hexin(const char *s, uint8_t *o, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        for (int j = 0; j < 2; j++) {
            const char c = s[2 * i + (size_t)j];
            v = v * 16u + (unsigned)(c <= '9' ? c - '0' : c - 'a' + 10);
        }
        o[i] = (uint8_t)v;
    }
    return 0;
}

int crypto_p256_selftest(char *err, size_t errlen)
{
    static const struct { const char *d, *h, *r, *s; } v[2] = {
        { "0000000000000000000000000000000000000000000000000000000000000001",
          "0000000000000000000000000000000000000000000000000000000000000000",
          "0e6b3bb68d65aa645104de3abb94cbc6f568e2d55ea511d0e6d300e177002159",
          "167afc0b518bd63853ccc1b5292e27024c557c8924ca3dec81d59651b9021794" },
        { "0000000000000000000000000000000000000000000000000000000000000002",
          "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
          "9070ea7176986816cc32dc05059e0acd31969564df46d801173019c21b93e073",
          "115540505d69d17ddbeec4017c6744815b2ad7ab2bff690fea4f0dadfcc22484" },
    };
    const char *bad = NULL;
    for (int i = 0; i < 2 && bad == NULL; i++) {
        uint8_t d[32], h[32], r[32], s[32], er[32], es[32], pub[65];
        hexin(v[i].d, d, 32); hexin(v[i].h, h, 32); hexin(v[i].r, er, 32); hexin(v[i].s, es, 32);
        if (crypto_p256_sign(d, h, r, s) != 0 || memcmp(r, er, 32) || memcmp(s, es, 32)) bad = "p256 sign";
        else if (crypto_p256_pubkey(d, pub) != 0 || crypto_p256_verify(pub, h, r, s) != 1) bad = "p256 verify";
        else { h[31] ^= 1u; if (crypto_p256_verify(pub, h, r, s) != 0) bad = "p256 verify(変えた h)"; }
    }
    if (bad == NULL) {
        uint8_t one[32] = { 0 }, pub[65], gx[32];
        one[31] = 1;
        memcpy(gx, GX_BE, 32);
        if (crypto_p256_pubkey(one, pub) != 0 || memcmp(pub + 1, gx, 32) || memcmp(pub + 33, GY_BE, 32)) bad = "p256 1G";
    }
    if (bad && err && errlen) { size_t k = 0; while (bad[k] && k + 1 < errlen) { err[k] = bad[k]; k++; } err[k] = 0; }
    return bad ? -1 : 0;
}
