/* Kerberos 5 の暗号の型(段階 14.1、PLAN.md 7.3)。RFC 3961(枠組みと n-fold・DK)、RFC 3962(aes-sha1)、RFC 8009(aes-sha2)。
 * AES は crypto_aes_*(AES-NI)、HMAC と PBKDF2 は crypto_hmac_*。freestanding。
 *
 * AES-CTS(RFC 3962 5 節): IV は 0、平文が 1 ブロックなら普通の CBC。2 ブロックより長ければ、最後の 2 ブロックの手前まで CBC で
 * 進め、最後の 2 ブロックを「いつも入れ替える」形(NIST の CBC-CS3)で書く: 最後から 2 つ目の平文の暗号 E を作り、最後の
 * (欠けた)平文を 0 で埋めて E と XOR して暗号化したものを先に、E の頭を最後の長さだけ後に置く。
 * string-to-key(PBKDF2)は製品では使わない(keytab が鍵を持つ)が、RFC の値で DK / KDF の道を確かめるために持つ。 */
#include "krb5.h"
#include "klib.h"
#include "krb5_vectors.h"

int krb5_et_info(int32_t et, uint32_t *klen, uint32_t *hlen)
{
    uint32_t k, h;
    switch (et) {
    case KRB5_ET_AES128_SHA1: k = 16u; h = 12u; break;
    case KRB5_ET_AES256_SHA1: k = 32u; h = 12u; break;
    case KRB5_ET_AES128_SHA256: k = 16u; h = 16u; break;
    case KRB5_ET_AES256_SHA384: k = 32u; h = 24u; break;
    default: return -1;
    }
    if (klen) *klen = k;
    if (hlen) *hlen = h;
    return 0;
}

static int et_is_sha2(int32_t et) { return et == KRB5_ET_AES128_SHA256 || et == KRB5_ET_AES256_SHA384; }

/* ---- n-fold(RFC 3961 5.1)----
 * 入力を 13 ビットずつ右に回しながら lcm(入力, 出力) バイトまで並べ、出力の長さごとに 1 の補数の足し算で畳む。
 * MIT krb5 の krb5int_nfold と同じ書き方(ビットの位置を算術で求め、桁上げを最後に回す)。 */
static void nfold(uint32_t inbytes, const uint8_t *in, uint32_t outbytes, uint8_t *out)
{
    uint32_t a = outbytes, b = inbytes;
    while (b != 0u) { const uint32_t c = b; b = a % b; a = c; }
    const uint32_t lcm = outbytes * inbytes / a;
    kmemset(out, 0, outbytes);
    uint32_t byte = 0;
    const uint32_t inbits = inbytes << 3;
    for (int32_t i = (int32_t)lcm - 1; i >= 0; i--) {
        const uint32_t ui = (uint32_t)i;
        const uint32_t msbit = ((inbits - 1u) + ((inbits + 13u) * (ui / inbytes)) + ((inbytes - (ui % inbytes)) << 3)) % inbits;
        byte += (((uint32_t)in[((inbytes - 1u) - (msbit >> 3)) % inbytes] << 8 |
                  (uint32_t)in[(inbytes - (msbit >> 3)) % inbytes]) >> ((msbit & 7u) + 1u)) & 0xffu;
        byte += out[ui % outbytes];
        out[ui % outbytes] = (uint8_t)byte;
        byte >>= 8;
    }
    if (byte != 0u) {
        for (int32_t i = (int32_t)outbytes - 1; i >= 0; i--) {
            byte += out[i];
            out[i] = (uint8_t)byte;
            byte >>= 8;
        }
    }
}

/* ---- DK(RFC 3961 5.1、aes-sha1)----
 * DR(K, c) = E(K, n-fold(c)) を繰り返して鍵の長さまで並べる。AES の random-to-key は恒等。 */
static int dk(const uint8_t *key, uint32_t klen, const uint8_t *cst, uint32_t clen, uint8_t *out)
{
    crypto_aes_t a;
    if (crypto_aes_init(&a, key, klen) != 0) return -1;
    uint8_t blk[16];
    if (clen == 16u) kmemcpy(blk, cst, 16u);
    else nfold(clen, cst, 16u, blk);
    for (uint32_t o = 0; o < klen; o += 16u) {
        crypto_aes_enc_block(&a, blk, blk);
        kmemcpy(out + o, blk, 16u);
    }
    crypto_wipe(&a, sizeof(a));
    crypto_wipe(blk, sizeof(blk));
    return 0;
}

/* ---- KDF-HMAC-SHA2(RFC 8009 3 節)----
 * K = HMAC(key, 00000001 | label | 00 | k(ビット、4 バイト BE)) の頭 k ビット。 */
static int kdf_sha2(crypto_hash_id_t h, const uint8_t *key, uint32_t klen, const uint8_t *label, uint32_t llen,
                    uint32_t outbits, uint8_t *out)
{
    crypto_hmac_ctx_t c;
    uint8_t t[CRYPTO_HASH_MAX], be[4];
    if (crypto_hmac_init(&c, h, key, klen) != 0) return -1;
    kst_be32(be, 1u);
    crypto_hmac_update(&c, be, 4u);
    crypto_hmac_update(&c, label, llen);
    be[0] = 0;
    crypto_hmac_update(&c, be, 1u);
    kst_be32(be, outbits);
    crypto_hmac_update(&c, be, 4u);
    crypto_hmac_final(&c, t);
    kmemcpy(out, t, outbits / 8u);
    crypto_wipe(t, sizeof(t));
    crypto_wipe(&c, sizeof(c));
    return 0;
}

/* 使い道の定数 usage(4 バイト BE)| 種類(0x99 = Kc、0xAA = Ke、0x55 = Ki)から鍵を導出する。 */
static int derive(const krb5_key_t *base, uint32_t usage, uint8_t kind, uint8_t *out, uint32_t *outlen)
{
    uint32_t klen;
    if (krb5_et_info(base->et, &klen, NULL) != 0 || base->len != klen) return -1;
    uint8_t cst[5];
    kst_be32(cst, usage);
    cst[4] = kind;
    if (!et_is_sha2(base->et)) {
        *outlen = klen;
        return dk(base->key, klen, cst, 5u, out);
    }
    /* RFC 8009: aes128 は 3 つとも 128 ビット。aes256 は Ke が 256、Kc と Ki が 192 */
    const int big = base->et == KRB5_ET_AES256_SHA384;
    const uint32_t bits = !big ? 128u : kind == 0xAAu ? 256u : 192u;
    *outlen = bits / 8u;
    return kdf_sha2(big ? CRYPTO_SHA384 : CRYPTO_SHA256, base->key, klen, cst, 5u, bits, out);
}

int krb5_derive_ekey(const krb5_key_t *base, uint32_t usage, krb5_ekey_t *out)
{
    uint8_t ke[KRB5_KEY_MAX];
    uint32_t kelen;
    kmemset(out, 0, sizeof(*out));
    if (derive(base, usage, 0xAAu, ke, &kelen) != 0) return -1;
    if (derive(base, usage, 0x55u, out->ki, &out->kilen) != 0) return -1;
    if (crypto_aes_init(&out->ke, ke, kelen) != 0) return -1;
    crypto_wipe(ke, sizeof(ke));
    out->et = base->et;
    (void)krb5_et_info(base->et, NULL, &out->hlen);
    out->h = base->et == KRB5_ET_AES256_SHA384 ? CRYPTO_SHA384 : base->et == KRB5_ET_AES128_SHA256 ? CRYPTO_SHA256 : CRYPTO_SHA1;
    return 0;
}

/* ---- AES-CTS(RFC 3962 5 節)。buf の n バイト(16 以上)をその場で。next には次の IV(最後から 2 つ目の出力のブロック)。 */
static void cts_enc(const crypto_aes_t *a, uint8_t *buf, uint32_t n, uint8_t next[16])
{
    uint8_t iv[16] = { 0 };
    if (n == 16u) {
        crypto_aes_cbc_enc(a, iv, buf, buf, 1u);
        if (next) kmemcpy(next, buf, 16u);
        return;
    }
    const uint32_t nb = (n + 15u) / 16u;
    const uint32_t m = n - 16u * (nb - 1u);                  /* 最後のブロックの長さ 1〜16 */
    if (nb > 2u) crypto_aes_cbc_enc(a, iv, buf, buf, nb - 2u);   /* iv は C(nb-2) になる */
    uint8_t *p1 = buf + 16u * (nb - 2u), *p2 = buf + 16u * (nb - 1u);
    uint8_t e[16], t[16];
    for (uint32_t i = 0; i < 16u; i++) e[i] = (uint8_t)(p1[i] ^ iv[i]);
    crypto_aes_enc_block(a, e, e);                           /* E = 最後から 2 つ目の平文の暗号 */
    for (uint32_t i = 0; i < 16u; i++) t[i] = (uint8_t)((i < m ? p2[i] : 0u) ^ e[i]);
    crypto_aes_enc_block(a, t, t);
    kmemcpy(p1, t, 16u);
    kmemcpy(p2, e, m);
    if (next) kmemcpy(next, t, 16u);
    crypto_wipe(e, sizeof(e));
    crypto_wipe(t, sizeof(t));
}

static void cts_dec(const crypto_aes_t *a, uint8_t *buf, uint32_t n)
{
    uint8_t iv[16] = { 0 };
    if (n == 16u) {
        crypto_aes_cbc_dec(a, iv, buf, buf, 1u);
        return;
    }
    const uint32_t nb = (n + 15u) / 16u;
    const uint32_t m = n - 16u * (nb - 1u);
    if (nb > 2u) crypto_aes_cbc_dec(a, iv, buf, buf, nb - 2u);   /* iv は元の C(nb-2) */
    uint8_t *c1 = buf + 16u * (nb - 2u), *c2 = buf + 16u * (nb - 1u);
    uint8_t d[16], e[16];
    crypto_aes_dec_block(a, c1, d);                          /* D = (最後の平文 | 0) ^ E */
    for (uint32_t i = 0; i < 16u; i++) e[i] = i < m ? c2[i] : d[i];   /* E を組み直す */
    for (uint32_t i = 0; i < m; i++) c2[i] = (uint8_t)(d[i] ^ e[i]);  /* 最後の平文 */
    crypto_aes_dec_block(a, e, d);
    for (uint32_t i = 0; i < 16u; i++) c1[i] = (uint8_t)(d[i] ^ iv[i]);
    crypto_wipe(d, sizeof(d));
    crypto_wipe(e, sizeof(e));
}

/* 完全性: aes-sha1 は HMAC-SHA1(Ki, confounder | 平文)、aes-sha2 は HMAC(Ki, IV(0)| 暗号文)を hlen に切る。 */
static void mac(const krb5_ekey_t *k, const uint8_t *data, uint32_t len, uint8_t *out)
{
    crypto_hmac_ctx_t c;
    uint8_t t[CRYPTO_HASH_MAX];
    (void)crypto_hmac_init(&c, k->h, k->ki, k->kilen);
    if (et_is_sha2(k->et)) {
        static const uint8_t zero_iv[16];
        crypto_hmac_update(&c, zero_iv, 16u);
    }
    crypto_hmac_update(&c, data, len);
    crypto_hmac_final(&c, t);
    kmemcpy(out, t, k->hlen);
    crypto_wipe(t, sizeof(t));
    crypto_wipe(&c, sizeof(c));
}

int krb5_encrypt(const krb5_ekey_t *k, const uint8_t *conf, const void *pt, uint32_t len, uint8_t *out, uint32_t *outlen)
{
    if (k->hlen == 0u || len > 0x7fffffffu - KRB5_CONF_LEN - KRB5_HMAC_MAX) return -1;
    const uint32_t n = KRB5_CONF_LEN + len;
    kmemmove(out + KRB5_CONF_LEN, pt, len);
    if (conf) kmemcpy(out, conf, KRB5_CONF_LEN);
    else if (crypto_random(out, KRB5_CONF_LEN) != 0) return -1;
    if (!et_is_sha2(k->et)) mac(k, out, n, out + n);         /* 平文に掛ける */
    cts_enc(&k->ke, out, n, NULL);
    if (et_is_sha2(k->et)) mac(k, out, n, out + n);          /* 暗号文に掛ける */
    *outlen = n + k->hlen;
    return 0;
}

int krb5_decrypt(const krb5_ekey_t *k, const uint8_t *ct, uint32_t len, uint8_t *pt, uint32_t *ptlen)
{
    if (k->hlen == 0u || len < KRB5_CONF_LEN + k->hlen) return -1;
    const uint32_t n = len - k->hlen;
    uint8_t want[KRB5_HMAC_MAX], got[KRB5_HMAC_MAX];
    kmemcpy(got, ct + n, k->hlen);
    if (et_is_sha2(k->et)) mac(k, ct, n, want);              /* 解く前に確かめる */
    if (pt != ct) kmemmove(pt, ct, n);
    cts_dec(&k->ke, pt, n);
    if (!et_is_sha2(k->et)) mac(k, pt, n, want);
    const int ok = crypto_equal(want, got, k->hlen);
    crypto_wipe(want, sizeof(want));
    if (!ok) return -1;
    kmemmove(pt, pt + KRB5_CONF_LEN, n - KRB5_CONF_LEN);
    *ptlen = n - KRB5_CONF_LEN;
    return 0;
}

int krb5_checksum(const krb5_key_t *base, uint32_t usage, const void *data, uint32_t len, uint8_t *out, uint32_t *outlen)
{
    uint8_t kc[KRB5_KEY_MAX], t[CRYPTO_HASH_MAX];
    uint32_t kclen, hlen;
    if (krb5_et_info(base->et, NULL, &hlen) != 0 || derive(base, usage, 0x99u, kc, &kclen) != 0) return -1;
    const crypto_hash_id_t h = base->et == KRB5_ET_AES256_SHA384 ? CRYPTO_SHA384
                             : base->et == KRB5_ET_AES128_SHA256 ? CRYPTO_SHA256 : CRYPTO_SHA1;
    if (crypto_hmac(h, kc, kclen, data, len, t) != 0) return -1;
    kmemcpy(out, t, hlen);
    *outlen = hlen;
    crypto_wipe(kc, sizeof(kc));
    crypto_wipe(t, sizeof(t));
    return 0;
}

int krb5_checksum_verify(const krb5_key_t *base, uint32_t usage, const void *data, uint32_t len,
                         const uint8_t *ck, uint32_t cklen)
{
    uint8_t want[KRB5_HMAC_MAX];
    uint32_t wlen;
    if (krb5_checksum(base, usage, data, len, want, &wlen) != 0 || wlen != cklen) return -1;
    return crypto_equal(want, ck, wlen) ? 0 : -1;
}

/* ---- string-to-key(自己検査のためだけ)---- */
static int pbkdf2(crypto_hash_id_t h, const uint8_t *pw, uint32_t pwlen, const uint8_t *salt, uint32_t slen,
                  uint32_t iter, uint8_t *out, uint32_t olen)
{
    crypto_hmac_ctx_t base, c;
    uint8_t u[CRYPTO_HASH_MAX], t[CRYPTO_HASH_MAX], be[4];
    const uint32_t hl = (uint32_t)crypto_hash_len(h);
    if (hl == 0u || crypto_hmac_init(&base, h, pw, pwlen) != 0) return -1;
    for (uint32_t blk = 1, o = 0; o < olen; blk++, o += hl) {
        c = base;
        crypto_hmac_update(&c, salt, slen);
        kst_be32(be, blk);
        crypto_hmac_update(&c, be, 4u);
        crypto_hmac_final(&c, u);
        kmemcpy(t, u, hl);
        for (uint32_t i = 1; i < iter; i++) {
            c = base;
            crypto_hmac_update(&c, u, hl);
            crypto_hmac_final(&c, u);
            for (uint32_t j = 0; j < hl; j++) t[j] ^= u[j];
        }
        kmemcpy(out + o, t, olen - o < hl ? olen - o : hl);
    }
    crypto_wipe(&base, sizeof(base));
    crypto_wipe(&c, sizeof(c));
    crypto_wipe(u, sizeof(u));
    crypto_wipe(t, sizeof(t));
    return 0;
}

static int s2k_sha1(const uint8_t *pw, uint32_t pwlen, const uint8_t *salt, uint32_t slen, uint32_t iter,
                    uint32_t klen, uint8_t *key)
{
    uint8_t tkey[32];
    if (pbkdf2(CRYPTO_SHA1, pw, pwlen, salt, slen, iter, tkey, klen) != 0) return -1;
    const int rc = dk(tkey, klen, (const uint8_t *)"kerberos", 8u, key);
    crypto_wipe(tkey, sizeof(tkey));
    return rc;
}

static int s2k_sha2(int big, const uint8_t *pw, uint32_t pwlen, const uint8_t *saltp, uint32_t slen, uint32_t iter, uint8_t *key)
{
    uint8_t tkey[32];
    const crypto_hash_id_t h = big ? CRYPTO_SHA384 : CRYPTO_SHA256;
    const uint32_t klen = big ? 32u : 16u;
    if (pbkdf2(h, pw, pwlen, saltp, slen, iter, tkey, klen) != 0) return -1;
    const int rc = kdf_sha2(h, tkey, klen, (const uint8_t *)"kerberos", 8u, klen * 8u, key);
    crypto_wipe(tkey, sizeof(tkey));
    return rc;
}

/* ---- 区切って進める暗号化と復号(段階 14.3。krb5p の 1 MiB の本体を 1 step 50 us に収める)----
 * CTS は「最後の 2 ブロックの手前までは素の CBC」なので、そこまでを max バイトずつ CBC で進め、最後に CTS の 2 ブロックを処理する。
 * HMAC は aes-sha1 なら平文、aes-sha2 なら IV(0)と暗号文に、進めた分ずつ足す。 */
int krb5_derive_kc(const krb5_key_t *base, uint32_t usage, uint8_t *out, uint32_t *outlen)
{
    return derive(base, usage, 0x99u, out, outlen);
}

/* CTS の最後の r バイト(16 か 17〜32)を、ここまでの CBC の iv から暗号化 / 復号する(cts_enc / cts_dec の後半と同じ)*/
static void cts_tail_enc(const crypto_aes_t *a, uint8_t iv[16], uint8_t *p, uint32_t r)
{
    if (r == 16u) { crypto_aes_cbc_enc(a, iv, p, p, 1u); return; }
    const uint32_t m = r - 16u;
    uint8_t e[16], t[16];
    for (uint32_t i = 0; i < 16u; i++) e[i] = (uint8_t)(p[i] ^ iv[i]);
    crypto_aes_enc_block(a, e, e);
    for (uint32_t i = 0; i < 16u; i++) t[i] = (uint8_t)((i < m ? p[16 + i] : 0u) ^ e[i]);
    crypto_aes_enc_block(a, t, t);
    kmemcpy(p, t, 16u);
    kmemcpy(p + 16, e, m);
    crypto_wipe(e, sizeof(e));
    crypto_wipe(t, sizeof(t));
}

static void cts_tail_dec(const crypto_aes_t *a, uint8_t iv[16], uint8_t *p, uint32_t r)
{
    if (r == 16u) { crypto_aes_cbc_dec(a, iv, p, p, 1u); return; }
    const uint32_t m = r - 16u;
    uint8_t *c1 = p, *c2 = p + 16;
    uint8_t d[16], e[16];
    crypto_aes_dec_block(a, c1, d);
    for (uint32_t i = 0; i < 16u; i++) e[i] = i < m ? c2[i] : d[i];
    for (uint32_t i = 0; i < m; i++) c2[i] = (uint8_t)(d[i] ^ e[i]);
    crypto_aes_dec_block(a, e, d);
    for (uint32_t i = 0; i < 16u; i++) c1[i] = (uint8_t)(d[i] ^ iv[i]);
    crypto_wipe(d, sizeof(d));
    crypto_wipe(e, sizeof(e));
}

static void stream_begin(krb5_stream_t *s, const krb5_ekey_t *k, uint8_t *buf, uint32_t n)
{
    s->k = k;
    s->buf = buf;
    s->n = n;
    s->off = 0;
    kmemset(s->iv, 0, sizeof(s->iv));
    const uint32_t nb = (n + 15u) / 16u;
    s->body = n <= 16u ? 0u : 16u * (nb - 2u);
    (void)crypto_hmac_init(&s->h, k->h, k->ki, k->kilen);
    if (et_is_sha2(k->et)) {
        static const uint8_t zero_iv[16];
        crypto_hmac_update(&s->h, zero_iv, 16u);
    }
}

static uint32_t stream_chunk(const krb5_stream_t *s, uint32_t max)
{
    uint32_t c = max & ~15u;
    if (c < 16u) c = 16u;
    if (c > s->body - s->off) c = s->body - s->off;
    return c;
}

int krb5_enc_begin(krb5_stream_t *s, const krb5_ekey_t *k, uint8_t *buf, uint32_t n)
{
    if (k->hlen == 0u || n < KRB5_CONF_LEN) return -1;
    stream_begin(s, k, buf, n);
    return 0;
}

int krb5_enc_step(krb5_stream_t *s, uint32_t max)
{
    const int sha2 = et_is_sha2(s->k->et);
    if (s->off < s->body) {
        const uint32_t c = stream_chunk(s, max);
        uint8_t *p = s->buf + s->off;
        if (!sha2) crypto_hmac_update(&s->h, p, c);
        crypto_aes_cbc_enc(&s->k->ke, s->iv, p, p, c / 16u);
        if (sha2) crypto_hmac_update(&s->h, p, c);
        s->off += c;
        return 1;
    }
    uint8_t *p = s->buf + s->body;
    const uint32_t r = s->n - s->body;
    uint8_t t[CRYPTO_HASH_MAX];
    if (!sha2) crypto_hmac_update(&s->h, p, r);
    cts_tail_enc(&s->k->ke, s->iv, p, r);
    if (sha2) crypto_hmac_update(&s->h, p, r);
    crypto_hmac_final(&s->h, t);
    kmemcpy(s->buf + s->n, t, s->k->hlen);
    crypto_wipe(t, sizeof(t));
    crypto_wipe(&s->h, sizeof(s->h));
    return 0;
}

int krb5_dec_begin(krb5_stream_t *s, const krb5_ekey_t *k, uint8_t *buf, uint32_t n)
{
    if (k->hlen == 0u || n < KRB5_CONF_LEN) return -1;
    stream_begin(s, k, buf, n);
    return 0;
}

int krb5_dec_step(krb5_stream_t *s, uint32_t max)
{
    const int sha2 = et_is_sha2(s->k->et);
    if (s->off < s->body) {
        const uint32_t c = stream_chunk(s, max);
        uint8_t *p = s->buf + s->off;
        if (sha2) crypto_hmac_update(&s->h, p, c);
        crypto_aes_cbc_dec(&s->k->ke, s->iv, p, p, c / 16u);
        if (!sha2) crypto_hmac_update(&s->h, p, c);
        s->off += c;
        return 1;
    }
    uint8_t *p = s->buf + s->body;
    const uint32_t r = s->n - s->body;
    uint8_t t[CRYPTO_HASH_MAX];
    if (sha2) crypto_hmac_update(&s->h, p, r);
    cts_tail_dec(&s->k->ke, s->iv, p, r);
    if (!sha2) crypto_hmac_update(&s->h, p, r);
    crypto_hmac_final(&s->h, t);
    const int ok = crypto_equal(t, s->buf + s->n, s->k->hlen);
    crypto_wipe(t, sizeof(t));
    crypto_wipe(&s->h, sizeof(s->h));
    return ok ? 0 : -1;
}

/* ---- 自己検査 ---- */
static int fail(char *err, size_t errlen, const char *what, uint32_t i)
{
    ksnprintf(err, errlen, "%s %u", what, i);
    return -1;
}

int krb5_crypto_selftest(char *err, size_t errlen)
{
    static uint8_t buf[256];
    uint8_t k[32], next[16];
    uint32_t n;

    /* n-fold(RFC 3961) */
    for (uint32_t i = 0; i < sizeof(kv_nfold) / sizeof(kv_nfold[0]); i++) {
        nfold(kv_nfold[i].inlen, kv_nfold[i].in, kv_nfold[i].bits / 8u, k);
        if (kmemcmp(k, kv_nfold[i].out, kv_nfold[i].bits / 8u) != 0) return fail(err, errlen, "n-fold", i);
    }
    /* AES-CTS(RFC 3962 付録 B): 暗号化・次の IV・復号 */
    crypto_aes_t a;
    (void)crypto_aes_init(&a, kv_cts_key, 16u);
    for (uint32_t i = 0; i < sizeof(kv_cts) / sizeof(kv_cts[0]); i++) {
        kmemcpy(buf, kv_cts[i].in, kv_cts[i].len);
        cts_enc(&a, buf, kv_cts[i].len, next);
        if (kmemcmp(buf, kv_cts[i].out, kv_cts[i].len) != 0) return fail(err, errlen, "CTS enc", i);
        if (kmemcmp(next, kv_cts[i].next, 16u) != 0) return fail(err, errlen, "CTS next", i);
        cts_dec(&a, buf, kv_cts[i].len);
        if (kmemcmp(buf, kv_cts[i].in, kv_cts[i].len) != 0) return fail(err, errlen, "CTS dec", i);
    }
    /* 長い CTS(CBC の 4 本並びの道を通る): 暗号化して戻ること */
    for (uint32_t i = 0; i < 200u; i++) buf[i] = (uint8_t)(i * 7u + 1u);
    cts_enc(&a, buf, 197u, NULL);
    cts_dec(&a, buf, 197u);
    for (uint32_t i = 0; i < 197u; i++) if (buf[i] != (uint8_t)(i * 7u + 1u)) return fail(err, errlen, "CTS 197", i);
    /* string-to-key(RFC 3962 = PBKDF2-HMAC-SHA1 + DK、RFC 8009 = PBKDF2-HMAC-SHA2 + KDF) */
    for (uint32_t i = 0; i < sizeof(kv_s2k) / sizeof(kv_s2k[0]); i++) {
        if (s2k_sha1(kv_s2k[i].pw, kv_s2k[i].pwlen, kv_s2k[i].salt, kv_s2k[i].saltlen, kv_s2k[i].iter, 16u, k) != 0 ||
            kmemcmp(k, kv_s2k[i].k128, 16u) != 0) return fail(err, errlen, "s2k aes128-sha1", i);
        if (s2k_sha1(kv_s2k[i].pw, kv_s2k[i].pwlen, kv_s2k[i].salt, kv_s2k[i].saltlen, kv_s2k[i].iter, 32u, k) != 0 ||
            kmemcmp(k, kv_s2k[i].k256, 32u) != 0) return fail(err, errlen, "s2k aes256-sha1", i);
    }
    for (uint32_t i = 0; i < 2u; i++) {
        if (s2k_sha2((int)i, (const uint8_t *)"password", 8u, kv_s8[i].saltp, kv_s8[i].saltlen, KV_S8_ITER, k) != 0 ||
            kmemcmp(k, kv_s8[i].key, i ? 32u : 16u) != 0) return fail(err, errlen, "s2k sha2", i);
    }
    /* RFC 8009 の鍵の導出(使い道 2)・暗号化(confounder を固定)・チェックサム */
    static krb5_ekey_t ek;
    for (uint32_t i = 0; i < 2u; i++) {
        krb5_key_t b = { .et = i ? KRB5_ET_AES256_SHA384 : KRB5_ET_AES128_SHA256, .len = i ? 32u : 16u };
        kmemcpy(b.key, kv_kd[i].base, b.len);
        uint32_t kl;
        if (derive(&b, 2u, 0x99u, k, &kl) != 0 || kmemcmp(k, kv_kd[i].kc, kl) != 0) return fail(err, errlen, "8009 Kc", i);
        if (krb5_derive_ekey(&b, 2u, &ek) != 0) return fail(err, errlen, "8009 derive", i);
        if (kmemcmp(ek.ke.erk, kv_kd[i].ke, 16u) != 0 || (i && kmemcmp(ek.ke.erk + 16, kv_kd[i].ke + 16, 16u) != 0))
            return fail(err, errlen, "8009 Ke", i);
        if (kmemcmp(ek.ki, kv_kd[i].ki, ek.kilen) != 0) return fail(err, errlen, "8009 Ki", i);
        for (uint32_t j = 0; j < sizeof(kv_enc) / sizeof(kv_enc[0]); j++) {
            if (kv_enc[j].et != i) continue;
            if (krb5_encrypt(&ek, kv_enc[j].conf, kv_enc[j].pt, kv_enc[j].ptlen, buf, &n) != 0 || n != kv_enc[j].ctlen ||
                kmemcmp(buf, kv_enc[j].ct, n) != 0) return fail(err, errlen, "8009 enc", j);
            uint32_t pl;
            if (krb5_decrypt(&ek, buf, n, buf, &pl) != 0 || pl != kv_enc[j].ptlen || kmemcmp(buf, kv_enc[j].pt, pl) != 0)
                return fail(err, errlen, "8009 dec", j);
            /* 陰性対照: 暗号文の 1 ビットを壊すと断る */
            kmemcpy(buf, kv_enc[j].ct, kv_enc[j].ctlen);
            buf[kv_enc[j].ctlen / 2u] ^= 0x10u;
            if (krb5_decrypt(&ek, buf, kv_enc[j].ctlen, buf, &pl) == 0) return fail(err, errlen, "8009 改ざんを通した", j);
        }
        for (uint32_t j = 0; j < 2u; j++) {
            if (kv_cks[j].et != i) continue;
            if (krb5_checksum(&b, 2u, kv_cks[j].pt, kv_cks[j].ptlen, k, &n) != 0 || n != kv_cks[j].cklen ||
                kmemcmp(k, kv_cks[j].ck, n) != 0) return fail(err, errlen, "8009 cksum", j);
            if (krb5_checksum_verify(&b, 2u, kv_cks[j].pt, kv_cks[j].ptlen, kv_cks[j].ck, kv_cks[j].cklen) != 0)
                return fail(err, errlen, "8009 cksum verify", j);
            k[0] = (uint8_t)(kv_cks[j].ck[0] ^ 1u);
            kmemcpy(k + 1, kv_cks[j].ck + 1, kv_cks[j].cklen - 1u);
            if (krb5_checksum_verify(&b, 2u, kv_cks[j].pt, kv_cks[j].ptlen, k, kv_cks[j].cklen) == 0)
                return fail(err, errlen, "8009 壊した cksum を通した", j);
        }
    }
    /* aes-sha1(RFC 3962 には暗号化の値が無い。本物のチケットで確かめる。ここは往復と陰性対照だけ) */
    for (uint32_t i = 0; i < 2u; i++) {
        krb5_key_t b = { .et = i ? KRB5_ET_AES256_SHA1 : KRB5_ET_AES128_SHA1, .len = i ? 32u : 16u };
        for (uint32_t j = 0; j < b.len; j++) b.key[j] = (uint8_t)(j * 3u + i);
        if (krb5_derive_ekey(&b, 11u, &ek) != 0) return fail(err, errlen, "sha1 derive", i);
        for (uint32_t len = 0; len <= 40u; len += 5u) {
            for (uint32_t j = 0; j < len; j++) buf[128 + j] = (uint8_t)(j ^ len);
            uint32_t pl;
            if (krb5_encrypt(&ek, NULL, buf + 128, len, buf, &n) != 0 || n != 16u + len + 12u) return fail(err, errlen, "sha1 enc", len);
            if (krb5_decrypt(&ek, buf, n, buf, &pl) != 0 || pl != len || kmemcmp(buf, buf + 128, len) != 0)
                return fail(err, errlen, "sha1 dec", len);
            if (krb5_encrypt(&ek, NULL, buf + 128, len, buf, &n) != 0) return fail(err, errlen, "sha1 enc2", len);
            buf[n - 1u] ^= 0x80u;
            if (krb5_decrypt(&ek, buf, n, buf, &pl) == 0) return fail(err, errlen, "sha1 改ざんを通した", len);
        }
    }
    /* 区切って進める形(段階 14.3): 4 つの型で、1 回の形と同じ暗号文になり、区切って解けること。陰性対照は 1 ビットを壊す */
    {
        static uint8_t big[5200], ref[5200];
        static krb5_stream_t st;
        static const uint32_t lens[] = { 16u, 17u, 31u, 32u, 33u, 48u, 100u, 4096u, 5000u };
        static const uint32_t steps[] = { 16u, 48u, 1000u, 65536u };
        for (uint32_t i = 0; i < 4u; i++) {
            const int32_t et = i == 0 ? KRB5_ET_AES128_SHA1 : i == 1 ? KRB5_ET_AES256_SHA1 : i == 2 ? KRB5_ET_AES128_SHA256 : KRB5_ET_AES256_SHA384;
            krb5_key_t b = { .et = et, .len = (et == KRB5_ET_AES256_SHA1 || et == KRB5_ET_AES256_SHA384) ? 32u : 16u };
            for (uint32_t j = 0; j < b.len; j++) b.key[j] = (uint8_t)(j * 5u + i + 1u);
            if (krb5_derive_ekey(&b, 22u, &ek) != 0) return fail(err, errlen, "stream derive", i);
            for (uint32_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
                const uint32_t n0 = lens[li];
                for (uint32_t si = 0; si < sizeof(steps) / sizeof(steps[0]); si++) {
                    for (uint32_t j = 0; j < n0; j++) big[j] = (uint8_t)(j * 13u + li + si);
                    /* 1 回の形: conf = big[0..16)、平文 = big[16..n0) */
                    if (krb5_encrypt(&ek, big, big + 16, n0 - 16u, ref, &n) != 0 || n != n0 + ek.hlen) return fail(err, errlen, "stream ref", n0);
                    if (krb5_enc_begin(&st, &ek, big, n0) != 0) return fail(err, errlen, "stream enc begin", n0);
                    uint32_t guard = 0;
                    while (krb5_enc_step(&st, steps[si]) == 1) if (++guard > 10000u) return fail(err, errlen, "stream enc loop", n0);
                    if (kmemcmp(big, ref, n) != 0) return fail(err, errlen, "stream enc", n0 * 10u + i);
                    if (krb5_dec_begin(&st, &ek, big, n0) != 0) return fail(err, errlen, "stream dec begin", n0);
                    int r;
                    while ((r = krb5_dec_step(&st, steps[si])) == 1) {}
                    if (r != 0) return fail(err, errlen, "stream dec", n0 * 10u + i);
                    for (uint32_t j = 0; j < n0; j++) if (big[j] != (uint8_t)(j * 13u + li + si)) return fail(err, errlen, "stream dec data", n0);
                    kmemcpy(big, ref, n);
                    big[n0 / 3u] ^= 0x04u;
                    (void)krb5_dec_begin(&st, &ek, big, n0);
                    while ((r = krb5_dec_step(&st, steps[si])) == 1) {}
                    if (r == 0) return fail(err, errlen, "stream 改ざんを通した", n0);
                }
            }
        }
    }
    crypto_wipe(&ek, sizeof(ek));
    crypto_wipe(&a, sizeof(a));
    return 0;
}
