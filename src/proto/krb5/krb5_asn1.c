/* Kerberos と SPNEGO のための DER の最小限(段階 14.1)。freestanding。
 * 読む側は「残り」を表す kder_t を前から削って進む。長さは短い形と 0x81〜0x84 の長い形だけ(不定長は DER に無い)。 */
#include "krb5.h"
#include "klib.h"

int kder_get(kder_t *d, uint8_t *tag, kder_t *body)
{
    if (d->n < 2u) return -1;
    const uint8_t t = d->p[0];
    if ((t & 0x1fu) == 0x1fu) return -1;            /* 番号 31 以上の長いタグは使わない */
    uint32_t len = d->p[1], h = 2u;
    if (len & 0x80u) {
        const uint32_t nb = len & 0x7fu;
        if (nb == 0u || nb > 4u || d->n < 2u + nb) return -1;
        len = 0;
        for (uint32_t i = 0; i < nb; i++) len = (len << 8) | d->p[2u + i];
        h += nb;
    }
    if (len > d->n - h) return -1;
    /* body と d が同じものでもよい(「中へ入る」読み方)ので、d を進めてから body を書く */
    const uint8_t *bp = d->p + h;
    *tag = t;
    d->p += h + len;
    d->n -= h + len;
    body->p = bp;
    body->n = len;
    return 0;
}

int kder_opt(kder_t *d, uint8_t tag, kder_t *body)
{
    if (d->n == 0u || d->p[0] != tag) return 1;
    uint8_t t;
    return kder_get(d, &t, body) == 0 ? 0 : -1;
}

int kder_want(kder_t *d, uint8_t tag, kder_t *body)
{
    uint8_t t;
    if (kder_get(d, &t, body) != 0 || t != tag) return -1;
    return 0;
}

int kder_int(kder_t *d, int64_t *v)
{
    kder_t b;
    if (kder_want(d, 0x02u, &b) != 0 || b.n == 0u || b.n > 8u) return -1;
    int64_t x = (b.p[0] & 0x80u) ? -1 : 0;
    for (uint32_t i = 0; i < b.n; i++) x = (int64_t)(((uint64_t)x << 8) | b.p[i]);
    *v = x;
    return 0;
}

int kder_octets(kder_t *d, kder_t *v)
{
    uint8_t t;
    return kder_get(d, &t, v);
}

/* 1970-01-01 からの日数(先発グレゴリオ暦。H. Hinnant の days_from_civil)。 */
static int64_t days_from_civil(int64_t y, uint32_t m, uint32_t dd)
{
    y -= m <= 2u;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const uint32_t yoe = (uint32_t)(y - era * 400);
    const uint32_t doy = (153u * (m + (m > 2u ? (uint32_t)-3 : 9u)) + 2u) / 5u + dd - 1u;
    const uint32_t doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

int kder_time(kder_t *d, int64_t *sec)
{
    kder_t b;
    if (kder_want(d, 0x18u, &b) != 0 || b.n != 15u || b.p[14] != 'Z') return -1;
    uint32_t f[6];
    static const uint8_t w[6] = { 4, 2, 2, 2, 2, 2 };
    uint32_t o = 0;
    for (uint32_t i = 0; i < 6u; i++) {
        uint32_t x = 0;
        for (uint32_t j = 0; j < w[i]; j++, o++) {
            if (b.p[o] < '0' || b.p[o] > '9') return -1;
            x = x * 10u + (uint32_t)(b.p[o] - '0');
        }
        f[i] = x;
    }
    if (f[1] < 1u || f[1] > 12u || f[2] < 1u || f[2] > 31u || f[3] > 23u || f[4] > 59u || f[5] > 60u) return -1;
    *sec = days_from_civil(f[0], f[1], f[2]) * 86400 + (int64_t)f[3] * 3600 + (int64_t)f[4] * 60 + f[5];
    return 0;
}

static uint32_t hdr_len(uint32_t len) { return len < 0x80u ? 2u : len < 0x100u ? 3u : len < 0x10000u ? 4u : len < 0x1000000u ? 5u : 6u; }

uint32_t kder_wrap(uint8_t *buf, uint32_t len, uint32_t cap, uint8_t tag)
{
    const uint32_t h = hdr_len(len);
    if (len + h > cap) return 0;
    kmemmove(buf + h, buf, len);
    buf[0] = tag;
    if (h == 2u) buf[1] = (uint8_t)len;
    else {
        buf[1] = (uint8_t)(0x80u | (h - 2u));
        for (uint32_t i = 0; i < h - 2u; i++) buf[2u + i] = (uint8_t)(len >> (8u * (h - 3u - i)));
    }
    return len + h;
}

uint32_t kder_put_int(uint8_t *buf, uint32_t cap, int64_t v)
{
    uint8_t t[9];
    uint32_t n = 0;
    /* 最短の 2 の補数(先頭の 0x00 / 0xff は次のバイトの符号ビットが同じなら省く) */
    for (int i = 7; i >= 0; i--) t[n++] = (uint8_t)((uint64_t)v >> (8 * i));
    uint32_t s = 0;
    while (s < 7u && ((t[s] == 0x00u && !(t[s + 1u] & 0x80u)) || (t[s] == 0xffu && (t[s + 1u] & 0x80u)))) s++;
    const uint32_t len = 8u - s;
    if (len + 2u > cap) return 0;
    buf[0] = 0x02u;
    buf[1] = (uint8_t)len;
    kmemcpy(buf + 2, t + s, len);
    return len + 2u;
}

uint32_t kder_put_octets(uint8_t *buf, uint32_t cap, uint8_t tag, const void *v, uint32_t len)
{
    if (len > cap) return 0;
    kmemmove(buf, v, len);
    return kder_wrap(buf, len, cap, tag);
}

uint32_t kder_put_time(uint8_t *buf, uint32_t cap, int64_t sec)
{
    /* civil_from_days(H. Hinnant)*/
    int64_t z = (sec >= 0 ? sec : sec - 86399) / 86400;
    const int64_t s = sec - z * 86400;
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const uint32_t doe = (uint32_t)(z - era * 146097);
    const uint32_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    const int64_t y0 = (int64_t)yoe + era * 400;
    const uint32_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    const uint32_t mp = (5u * doy + 2u) / 153u;
    const uint32_t dd = doy - (153u * mp + 2u) / 5u + 1u;
    const uint32_t m = mp < 10u ? mp + 3u : mp - 9u;
    const int64_t y = y0 + (m <= 2u);
    char t[16];
    ksnprintf(t, sizeof(t), "%04u%02u%02u%02u%02u%02uZ", (unsigned)y, m, dd, (unsigned)(s / 3600), (unsigned)(s / 60 % 60),
              (unsigned)(s % 60));
    return kder_put_octets(buf, cap, 0x18u, t, 15u);
}
