/* SMB 3.1.1 のための暗号部品(ufs の段階 9。vfio_nvme には無い)。
 *
 *   - MD4(RFC 1320): NTLM の NT ハッシュ = MD4(UTF-16LE のパスワード)。
 *   - RC4: NTLMSSP の鍵の交換(NTLMSSP_NEGOTIATE_KEY_EXCH。MS-NLMP 3.4.5.3 の
 *     EncryptedRandomSessionKey を KeyExchangeKey で解く)。
 *   - SP800-108 のカウンタ方式の KDF(PRF は HMAC-SHA256): SMB 3.x の署名鍵・暗号鍵
 *     (MS-SMB2 3.1.4.2)。
 * AES-CMAC は AES-NI の展開鍵を使うので crypto_aes.c に置いた。
 *
 * 正しさは crypto_smb_selftest()(既知の値)と tools/smbcrypto_check.py
 * (OpenSSL と Python の cryptography に乱数の入力で突き合わせる)で担保する。
 * MD4 と RC4 は古くて弱いが、NTLMv2 の仕様がそれを求めるので使う(新しい用途には使わないこと)。
 */
#include "crypto.h"

#include <string.h>

/* ---- MD4(RFC 1320)---- */
static inline uint32_t rol32(uint32_t x, unsigned n) { return (x << n) | (x >> (32u - n)); }

static void md4_block(uint32_t h[4], const uint8_t *p) {
    uint32_t x[16];
    for (unsigned i = 0; i < 16; i++)
        x[i] = (uint32_t)p[4 * i] | ((uint32_t)p[4 * i + 1] << 8) | ((uint32_t)p[4 * i + 2] << 16) |
               ((uint32_t)p[4 * i + 3] << 24);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    static const uint8_t S1[4] = { 3, 7, 11, 19 }, S2[4] = { 3, 5, 9, 13 }, S3[4] = { 3, 9, 11, 15 };
    static const uint8_t K2[16] = { 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15 };
    static const uint8_t K3[16] = { 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 };
    for (unsigned i = 0; i < 16; i++) {
        const uint32_t t = rol32(a + ((b & c) | (~b & d)) + x[i], S1[i & 3u]);
        a = d; d = c; c = b; b = t;
    }
    for (unsigned i = 0; i < 16; i++) {
        const uint32_t t = rol32(a + ((b & c) | (b & d) | (c & d)) + x[K2[i]] + 0x5A827999u, S2[i & 3u]);
        a = d; d = c; c = b; b = t;
    }
    for (unsigned i = 0; i < 16; i++) {
        const uint32_t t = rol32(a + (b ^ c ^ d) + x[K3[i]] + 0x6ED9EBA1u, S3[i & 3u]);
        a = d; d = c; c = b; b = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
}

void crypto_md4(const void *data, size_t len, uint8_t out[16]) {
    uint32_t h[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
    const uint8_t *p = (const uint8_t *)data;
    size_t n = len;
    while (n >= 64u) { md4_block(h, p); p += 64; n -= 64u; }
    uint8_t blk[128];
    memset(blk, 0, sizeof(blk));
    memcpy(blk, p, n);
    blk[n] = 0x80u;
    const size_t tot = (n < 56u) ? 64u : 128u;
    const uint64_t bits = (uint64_t)len * 8u;
    for (unsigned i = 0; i < 8; i++) blk[tot - 8u + i] = (uint8_t)(bits >> (8u * i));
    md4_block(h, blk);
    if (tot == 128u) md4_block(h, blk + 64);
    for (unsigned i = 0; i < 4; i++) {
        out[4 * i] = (uint8_t)h[i];
        out[4 * i + 1] = (uint8_t)(h[i] >> 8);
        out[4 * i + 2] = (uint8_t)(h[i] >> 16);
        out[4 * i + 3] = (uint8_t)(h[i] >> 24);
    }
    crypto_wipe(blk, sizeof(blk));
}

/* ---- RC4 ---- */
void crypto_rc4(const uint8_t *key, size_t klen, const void *in, void *out, size_t n) {
    uint8_t s[256];
    for (unsigned i = 0; i < 256; i++) s[i] = (uint8_t)i;
    uint8_t j = 0;
    for (unsigned i = 0; i < 256; i++) {
        j = (uint8_t)(j + s[i] + key[i % klen]);
        const uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    }
    const uint8_t *ip = (const uint8_t *)in;
    uint8_t *op = (uint8_t *)out;
    uint8_t a = 0, b = 0;
    for (size_t k = 0; k < n; k++) {
        a = (uint8_t)(a + 1u);
        b = (uint8_t)(b + s[a]);
        const uint8_t t = s[a]; s[a] = s[b]; s[b] = t;
        op[k] = (uint8_t)(ip[k] ^ s[(uint8_t)(s[a] + s[b])]);
    }
    crypto_wipe(s, sizeof(s));
}

/* ---- SP800-108 カウンタ方式(HMAC-SHA256)----
 * K(i) = HMAC(Ki, [i]_32be || Label || 0x00 || Context || [L]_32be)、L は出力のビット数。 */
int crypto_kdf_ctr_hmac256(const uint8_t *key, size_t klen, const void *label, size_t llen,
                           const void *ctx, size_t clen, uint8_t *out, size_t olen) {
    if (olen == 0u || olen > 8u * 32u) return -1;
    const uint32_t lbits = (uint32_t)(olen * 8u);
    const uint8_t lb[4] = { (uint8_t)(lbits >> 24), (uint8_t)(lbits >> 16), (uint8_t)(lbits >> 8), (uint8_t)lbits };
    static const uint8_t zero = 0;
    size_t done = 0;
    for (uint32_t i = 1; done < olen; i++) {
        const uint8_t ib[4] = { (uint8_t)(i >> 24), (uint8_t)(i >> 16), (uint8_t)(i >> 8), (uint8_t)i };
        crypto_hmac_ctx_t h;
        uint8_t t[32];
        if (crypto_hmac_init(&h, CRYPTO_SHA256, key, klen) != 0) return -1;
        crypto_hmac_update(&h, ib, 4);
        crypto_hmac_update(&h, label, llen);
        crypto_hmac_update(&h, &zero, 1);
        crypto_hmac_update(&h, ctx, clen);
        crypto_hmac_update(&h, lb, 4);
        crypto_hmac_final(&h, t);
        const size_t k = (olen - done < 32u) ? olen - done : 32u;
        memcpy(out + done, t, k);
        done += k;
        crypto_wipe(t, sizeof(t));
        crypto_wipe(&h, sizeof(h));
    }
    return 0;
}

/* ---- 自己検査 ----
 * 期待値: MD4 は RFC 1320 A.5、RC4 は RFC 6229 の鍵 0102030405 の先頭 16 バイト、
 * AES-CMAC は RFC 4493 の 4 例、KDF は OpenSSL の KBKDF で作った値。 */
static int hexeq(const uint8_t *got, const char *hex, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        for (unsigned j = 0; j < 2; j++) {
            const char ch = hex[2 * i + j];
            v = (v << 4) | (unsigned)((ch <= '9') ? ch - '0' : ch - 'a' + 10);
        }
        if (got[i] != (uint8_t)v) return 0;
    }
    return hex[2 * n] == 0;
}

static void unhex(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        for (int j = 0; j < 2; j++) {
            const char ch = hex[2 * i + (size_t)j];
            v = v * 16u + (unsigned)(ch <= '9' ? ch - '0' : (ch | 0x20) - 'a' + 10);
        }
        out[i] = (uint8_t)v;
    }
}

static int fail(char *err, size_t errlen, const char *what) {
    if (err && errlen) {
        strncpy(err, what, errlen - 1u);
        err[errlen - 1u] = 0;
    }
    return -1;
}

int crypto_smb_selftest(char *err, size_t errlen) {
    static const struct { const char *m; const char *h; } md4v[] = {
        { "", "31d6cfe0d16ae931b73c59d7e0c089c0" },
        { "abc", "a448017aaf21d8525fc10ae87aa6729d" },
        { "message digest", "d9130a8164549fe818874806e1c7014b" },
        { "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
          "e33b4ddc9c38f2199c3e7b164fcc0536" },
    };
    uint8_t o[64];
    for (unsigned i = 0; i < sizeof(md4v) / sizeof(md4v[0]); i++) {
        crypto_md4(md4v[i].m, strlen(md4v[i].m), o);
        if (!hexeq(o, md4v[i].h, 16)) return fail(err, errlen, "md4");
    }
    {
        static const uint8_t k[5] = { 1, 2, 3, 4, 5 };
        uint8_t z[16];
        memset(z, 0, sizeof(z));
        crypto_rc4(k, 5, z, o, 16);
        if (!hexeq(o, "b2396305f03dc027ccc3524a0a1118a8", 16)) return fail(err, errlen, "rc4");
    }
    {
        /* RFC 4493 4 章 */
        static const char *const msg =
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
        static const struct { size_t n; const char *t; } cv[] = {
            { 0, "bb1d6929e95937287fa37d129b756746" },
            { 16, "070a16b46b4d4144f79bdd9dd04a287c" },
            { 40, "dfa66747de9ae63030ca32611497c827" },
            { 64, "51f0bebf7e3b9d92fc49741779363cfe" },
        };
        uint8_t key[16], m[64];
        unhex("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
        unhex(msg, m, 64);
        static crypto_aescmac_t c;
        if (crypto_aescmac_init(&c, key, 16) != 0) return fail(err, errlen, "cmac init");
        for (unsigned i = 0; i < 4; i++) {
            crypto_aescmac_reset(&c);
            /* 1 バイトずつと一度にの両方を通す */
            for (size_t b = 0; b < cv[i].n; b++) crypto_aescmac_update(&c, m + b, 1);
            crypto_aescmac_final(&c, o);
            if (!hexeq(o, cv[i].t, 16)) return fail(err, errlen, "cmac (1 byte)");
            crypto_aescmac_reset(&c);
            crypto_aescmac_update(&c, m, cv[i].n);
            crypto_aescmac_final(&c, o);
            if (!hexeq(o, cv[i].t, 16)) return fail(err, errlen, "cmac");
        }
    }
    {
        /* openssl kdf -keylen 16 -kdfopt mac:HMAC -kdfopt digest:SHA256
         *   -kdfopt hexkey:00112233 -kdfopt salt:lab -kdfopt info:ctx KBKDF */
        static const uint8_t k[4] = { 0x00, 0x11, 0x22, 0x33 };
        if (crypto_kdf_ctr_hmac256(k, 4, "lab", 3, "ctx", 3, o, 16) != 0 ||
            !hexeq(o, "a09b725ef8e4126d00d9c792ad5ab908", 16))
            return fail(err, errlen, "kdf");
    }
    return 0;
}
