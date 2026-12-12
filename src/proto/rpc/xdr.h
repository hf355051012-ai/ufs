#ifndef XDR_H
#define XDR_H
/*=================================================================
 * XDR(RFC 4506)の読み書き。ビッグエンディアン、4 バイト単位(足りない分は 0 で詰める)。
 *
 * 読む側(xdr_dec_t)も書く側(xdr_enc_t)も、**誤りを err に溜めて最後に 1 回だけ見る**形にする
 * (途中の 1 つ 1 つで戻り値を見なくてよい。err が立った後の読み出しは 0 / 空を返し、位置は進めない)。
 * 長さは呼び出し側が決めた上限で必ず切る(相手の書いた長さを信じて読み越さない)。
 *
 * freestanding(klib だけを使う)。
 * ===============================================================*/
#include <stdint.h>
#include <stddef.h>

/* 読む側。ふつうは p から len バイトが続いている。区切り O: 受信のリングの端で折り返した記録は 2 片で、[0, split) が p、
 * [split, len) が p2(リングの先頭)にある。2 片をまたぐ値は、数なら手元へ、opaque / 固定長なら scr(要求の枠の置き場。
 * 呼び手が渡す)へ集めて返す。scr が無いか足りなければ誤り。WRITE のデータは xdr_get_opaque_split で 2 片のまま受ける */
typedef struct {
    const uint8_t *p;
    uint32_t       len;
    uint32_t       off;
    int            err;
    const uint8_t *p2;       /* NULL = 1 片 */
    uint32_t       split;
    uint8_t       *scr;
    uint32_t       scr_cap, scr_len;
} xdr_dec_t;

typedef struct {
    uint8_t  *p;
    uint32_t  cap;
    uint32_t  len;
    int       err;
} xdr_enc_t;

#define XDR_PAD4(n) (((n) + 3u) & ~3u)

static inline void xdr_dec_init(xdr_dec_t *d, const void *p, uint32_t len)
{
    d->p = (const uint8_t *)p; d->len = len; d->off = 0; d->err = 0;
    d->p2 = NULL; d->split = len; d->scr = NULL; d->scr_cap = d->scr_len = 0;
}
/* 2 片の記録(区切り O): [0, split) が p、[split, len) が p2。scr はまたぐ値を集める置き場 */
static inline void xdr_dec_init_split(xdr_dec_t *d, const void *p, uint32_t split, const void *p2, uint32_t len,
                                      uint8_t *scr, uint32_t scr_cap)
{
    xdr_dec_init(d, p, len);
    if (p2 != NULL && split < len) { d->p2 = (const uint8_t *)p2; d->split = split; }
    d->scr = scr; d->scr_cap = scr_cap;
}
/* src の読んだ位置から後ろを、新しい読み手 dst にする(2 片も引き継ぐ)*/
void xdr_dec_rest(xdr_dec_t *dst, const xdr_dec_t *src);
static inline void xdr_enc_init(xdr_enc_t *e, void *p, uint32_t cap)
{
    e->p = (uint8_t *)p; e->cap = cap; e->len = 0; e->err = 0;
}
static inline uint32_t xdr_dec_left(const xdr_dec_t *d) { return d->err ? 0u : d->len - d->off; }

uint32_t xdr_get_u32(xdr_dec_t *d);
uint64_t xdr_get_u64(xdr_dec_t *d);
static inline int32_t xdr_get_i32(xdr_dec_t *d) { return (int32_t)xdr_get_u32(d); }
/* bool: 0 / 1 以外は誤り */
int      xdr_get_bool(xdr_dec_t *d);
/* 可変長の opaque / string。長さが max を超えたら誤り。*out は d の中を指す(写さない)。
 * 戻り値 = 長さ(誤りなら 0)。 */
uint32_t xdr_get_opaque(xdr_dec_t *d, const uint8_t **out, uint32_t max);
/* opaque を 2 片のまま受ける(区切り O。写さない)。*p1 から *n1 バイト、残り(長さ - *n1)は *p2 から。1 片なら *p2 = NULL。 */
uint32_t xdr_get_opaque_split(xdr_dec_t *d, const uint8_t **p1, uint32_t *n1, const uint8_t **p2, uint32_t max);
/* string を buf(0 で終える。bufsz は 0 を含む大きさ)へ写す。max は XDR の長さの上限。
 * 長さが bufsz - 1 を超えたら誤り。戻り値 = 長さ。 */
uint32_t xdr_get_string(xdr_dec_t *d, char *buf, uint32_t bufsz, uint32_t max);
/* 固定長の opaque(n バイト + 詰め物)。*/
const uint8_t *xdr_get_fixed(xdr_dec_t *d, uint32_t n);

void xdr_put_u32(xdr_enc_t *e, uint32_t v);
void xdr_put_u64(xdr_enc_t *e, uint64_t v);
static inline void xdr_put_bool(xdr_enc_t *e, int v) { xdr_put_u32(e, v ? 1u : 0u); }
void xdr_put_opaque(xdr_enc_t *e, const void *p, uint32_t n);    /* 長さ + 中身 + 詰め物 */
void xdr_put_string(xdr_enc_t *e, const char *s);
void xdr_put_fixed(xdr_enc_t *e, const void *p, uint32_t n);     /* 中身 + 詰め物 */
/* 後で値を書き込む 4 バイトの場所を取る(戻り値は位置。誤りなら UINT32_MAX)。 */
uint32_t xdr_reserve_u32(xdr_enc_t *e);
void     xdr_patch_u32(xdr_enc_t *e, uint32_t pos, uint32_t v);

#endif /* XDR_H */
