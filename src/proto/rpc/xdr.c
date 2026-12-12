/*=================================================================
 * XDR(RFC 4506)の読み書き。説明は xdr.h。
 *
 * 詰め物(4 バイトに揃える 0)の中身は読むときに見ない(RFC 4506 3.9 は 0 と決めているが、
 * Linux の sunrpc も見ないので合わせる)。
 * ===============================================================*/
#include "xdr.h"
#include "klib.h"

static inline int dec_need(xdr_dec_t *d, uint32_t n)
{
    if (d->err) return 0;
    if (n > d->len - d->off) { d->err = 1; return 0; }
    return 1;
}

/* off から n バイトが続いて見えるアドレス(区切り O)。2 片をまたぐなら tmp(NULL なら scr)へ集める */
static const uint8_t *dec_at(xdr_dec_t *d, uint32_t n, uint8_t *tmp)
{
    const uint32_t off = d->off;
    if (d->p2 == NULL || off + n <= d->split) return d->p + off;
    if (off >= d->split) return d->p2 + (off - d->split);
    uint8_t *dst = tmp;
    if (dst == NULL) {
        if (d->scr == NULL || n > d->scr_cap - d->scr_len) { d->err = 1; return NULL; }
        dst = d->scr + d->scr_len;
        d->scr_len += (n + 7u) & ~7u;
        if (d->scr_len > d->scr_cap) d->scr_len = d->scr_cap;
    }
    const uint32_t a = d->split - off;
    kmemcpy(dst, d->p + off, a);
    kmemcpy(dst + a, d->p2, n - a);
    return dst;
}

void xdr_dec_rest(xdr_dec_t *dst, const xdr_dec_t *src)
{
    *dst = *src;
    dst->off = 0;
    dst->len = src->len - src->off;
    if (src->p2 != NULL && src->off >= src->split) {
        dst->p = src->p2 + (src->off - src->split);
        dst->p2 = NULL;
        dst->split = dst->len;
    } else {
        dst->p = src->p + src->off;
        dst->split = src->p2 != NULL ? src->split - src->off : dst->len;
    }
}

uint32_t xdr_get_u32(xdr_dec_t *d)
{
    if (!dec_need(d, 4)) return 0;
    uint8_t t[4];
    const uint32_t v = kld_be32(dec_at(d, 4, t));
    d->off += 4;
    return v;
}

uint64_t xdr_get_u64(xdr_dec_t *d)
{
    if (!dec_need(d, 8)) return 0;
    uint8_t t[8];
    const uint64_t v = kld_be64(dec_at(d, 8, t));
    d->off += 8;
    return v;
}

int xdr_get_bool(xdr_dec_t *d)
{
    const uint32_t v = xdr_get_u32(d);
    if (v > 1u) { d->err = 1; return 0; }
    return (int)v;
}

const uint8_t *xdr_get_fixed(xdr_dec_t *d, uint32_t n)
{
    if (n > 0xFFFFFFF0u) { d->err = 1; return NULL; }
    const uint32_t pn = XDR_PAD4(n);
    if (!dec_need(d, pn)) return NULL;
    const uint8_t *p = n ? dec_at(d, n, NULL) : d->p;
    if (d->err) return NULL;
    d->off += pn;
    return p;
}

uint32_t xdr_get_opaque_split(xdr_dec_t *d, const uint8_t **p1, uint32_t *n1, const uint8_t **p2, uint32_t max)
{
    *p1 = *p2 = NULL;
    *n1 = 0;
    const uint32_t n = xdr_get_u32(d);
    if (d->err) return 0;
    if (n > max) { d->err = 1; return 0; }
    if (!dec_need(d, XDR_PAD4(n))) return 0;
    const uint32_t off = d->off;
    if (d->p2 == NULL || off + n <= d->split) { *p1 = d->p + off; *n1 = n; }
    else if (off >= d->split) { *p1 = d->p2 + (off - d->split); *n1 = n; }
    else { *p1 = d->p + off; *n1 = d->split - off; *p2 = d->p2; }
    d->off += XDR_PAD4(n);
    return n;
}

uint32_t xdr_get_opaque(xdr_dec_t *d, const uint8_t **out, uint32_t max)
{
    *out = NULL;
    const uint32_t n = xdr_get_u32(d);
    if (d->err) return 0;
    if (n > max) { d->err = 1; return 0; }
    const uint8_t *p = xdr_get_fixed(d, n);
    if (d->err) return 0;
    *out = p;
    return n;
}

uint32_t xdr_get_string(xdr_dec_t *d, char *buf, uint32_t bufsz, uint32_t max)
{
    const uint8_t *p;
    if (bufsz == 0) { d->err = 1; return 0; }
    buf[0] = 0;
    const uint32_t n = xdr_get_opaque(d, &p, max);
    if (d->err) return 0;
    if (n >= bufsz) { d->err = 1; return 0; }
    kmemcpy(buf, p, n);
    buf[n] = 0;
    return n;
}

static inline int enc_need(xdr_enc_t *e, uint32_t n)
{
    if (e->err) return 0;
    if (n > e->cap - e->len) { e->err = 1; return 0; }
    return 1;
}

void xdr_put_u32(xdr_enc_t *e, uint32_t v)
{
    if (!enc_need(e, 4)) return;
    kst_be32(e->p + e->len, v);
    e->len += 4;
}

void xdr_put_u64(xdr_enc_t *e, uint64_t v)
{
    if (!enc_need(e, 8)) return;
    kst_be64(e->p + e->len, v);
    e->len += 8;
}

void xdr_put_fixed(xdr_enc_t *e, const void *p, uint32_t n)
{
    if (n > 0xFFFFFFF0u) { e->err = 1; return; }
    const uint32_t pn = XDR_PAD4(n);
    if (!enc_need(e, pn)) return;
    if (n) kmemcpy(e->p + e->len, p, n);
    kmemset(e->p + e->len + n, 0, pn - n);
    e->len += pn;
}

void xdr_put_opaque(xdr_enc_t *e, const void *p, uint32_t n)
{
    xdr_put_u32(e, n);
    xdr_put_fixed(e, p, n);
}

void xdr_put_string(xdr_enc_t *e, const char *s)
{
    xdr_put_opaque(e, s, (uint32_t)kstrlen(s));
}

uint32_t xdr_reserve_u32(xdr_enc_t *e)
{
    if (!enc_need(e, 4)) return 0xFFFFFFFFu;
    const uint32_t pos = e->len;
    kst_be32(e->p + pos, 0);
    e->len += 4;
    return pos;
}

void xdr_patch_u32(xdr_enc_t *e, uint32_t pos, uint32_t v)
{
    if (e->err || pos > e->len || e->len - pos < 4u) return;
    kst_be32(e->p + pos, v);
}
