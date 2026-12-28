/*=================================================================
 * SipHash-2-4(鍵つきの 64 ビットのハッシュ。Aumasson / Bernstein 2012)。
 * 段階 17.2: NFS のファイルハンドルの検査値(nfs_export.c)に使う。短い入力(48 バイト)で約 20 ns。
 * ===============================================================*/
#include "klib.h"

static inline uint64_t rotl(uint64_t x, unsigned b) { return (x << b) | (x >> (64u - b)); }
static inline uint64_t ld_le(const uint8_t *p, size_t n)
{
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) v |= (uint64_t)p[i] << (8u * i);
    return v;
}
#define SIPROUND do { \
    v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32); \
    v2 += v3; v3 = rotl(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = rotl(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32); } while (0)

uint64_t ksiphash24(const uint8_t key[16], const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    const uint64_t k0 = ld_le(key, 8), k1 = ld_le(key + 8, 8);
    uint64_t v0 = k0 ^ 0x736f6d6570736575ull, v1 = k1 ^ 0x646f72616e646f6dull;
    uint64_t v2 = k0 ^ 0x6c7967656e657261ull, v3 = k1 ^ 0x7465646279746573ull;
    size_t n = len;
    for (; n >= 8u; n -= 8u, p += 8) {
        const uint64_t m = ld_le(p, 8);
        v3 ^= m;
        SIPROUND; SIPROUND;
        v0 ^= m;
    }
    const uint64_t b = ((uint64_t)(len & 0xFFu) << 56) | ld_le(p, n);
    v3 ^= b;
    SIPROUND; SIPROUND;
    v0 ^= b;
    v2 ^= 0xFFu;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}
