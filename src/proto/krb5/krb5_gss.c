/* GSS-API の krb5 の方式(RFC 4121 の CFX の形、段階 14.3)。NFS の RPCSEC_GSS が使う: 客の MIC を確かめる、
 * こちらの MIC を作る、客の Wrap を解く、こちらの Wrap を作る。説明は krb5.h。freestanding。
 *
 * 鍵: 文脈の鍵 1 つ(authenticator のサブキーか、無ければチケットのセッション鍵。サーバはサブキーを出さないので flags の
 * AcceptorSubkey は 0)から、使い道ごとに導出する。MIC = Kc(25 客 / 23 サーバ)、Wrap = Ke / Ki(24 客 / 22 サーバ)。 */
#include "krb5.h"
#include "klib.h"

enum { U_INIT_SEAL = 24u, U_INIT_SIGN = 25u, U_ACC_SEAL = 22u, U_ACC_SIGN = 23u };
enum { F_SENT_BY_ACCEPTOR = 0x01u, F_SEALED = 0x02u, F_ACCEPTOR_SUBKEY = 0x04u };

static const uint8_t OID_KRB5[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02 };     /* 1.2.840.113554.1.2.2 */
static const uint8_t OID_MSKRB5[] = { 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02 };   /* 1.2.840.48018.1.2.2 */

int krb5_gss_init(krb5_gss_t *g, const krb5_key_t *key)
{
    kmemset(g, 0, sizeof(*g));
    uint32_t klen, hlen, l2;
    if (krb5_et_info(key->et, &klen, &hlen) != 0 || key->len != klen) return -1;
    g->et = key->et;
    g->hlen = hlen;
    g->h = key->et == KRB5_ET_AES256_SHA384 ? CRYPTO_SHA384 : key->et == KRB5_ET_AES128_SHA256 ? CRYPTO_SHA256 : CRYPTO_SHA1;
    if (krb5_derive_kc(key, U_INIT_SIGN, g->kc[0], &g->kclen) != 0 || krb5_derive_kc(key, U_ACC_SIGN, g->kc[1], &l2) != 0 ||
        krb5_derive_ekey(key, U_INIT_SEAL, &g->seal[0]) != 0 || krb5_derive_ekey(key, U_ACC_SEAL, &g->seal[1]) != 0) {
        krb5_gss_wipe(g);
        return -1;
    }
    return 0;
}

void krb5_gss_wipe(krb5_gss_t *g) { crypto_wipe(g, sizeof(*g)); }

static uint8_t flags_of(int d) { return d ? (uint8_t)F_SENT_BY_ACCEPTOR : 0u; }

/* 向き d のトークンとして flags を確かめる(サーバのサブキーは使わないので AcceptorSubkey は 0 であること)*/
static int flags_ok(uint8_t f, int d, int sealed)
{
    if (((f & F_SENT_BY_ACCEPTOR) != 0) != (d != 0)) return 0;
    if (f & F_ACCEPTOR_SUBKEY) return 0;
    if (sealed && !(f & F_SEALED)) return 0;
    return (f & ~(uint8_t)(F_SENT_BY_ACCEPTOR | F_SEALED | F_ACCEPTOR_SUBKEY)) == 0u;
}

static uint64_t next_seq(krb5_gss_t *g) { return __atomic_fetch_add(&g->snd_seq, 1u, __ATOMIC_RELAXED); }

void krb5_gss_mic_start(const krb5_gss_t *g, int d, crypto_hmac_ctx_t *h)
{
    (void)crypto_hmac_init(h, g->h, g->kc[d ? 1 : 0], g->kclen);
}

int krb5_gss_mic_check(const krb5_gss_t *g, int d, crypto_hmac_ctx_t *h, const uint8_t *tok, uint32_t toklen)
{
    uint8_t t[CRYPTO_HASH_MAX];
    int ok = toklen == KRB5_GSS_HDR + g->hlen && tok[0] == 0x04u && tok[1] == 0x04u && flags_ok(tok[2], d, 0);
    for (uint32_t i = 3; ok && i < 8u; i++) if (tok[i] != 0xffu) ok = 0;
    crypto_hmac_update(h, tok, KRB5_GSS_HDR < toklen ? KRB5_GSS_HDR : toklen);
    crypto_hmac_final(h, t);
    if (ok) ok = crypto_equal(t, tok + KRB5_GSS_HDR, g->hlen);
    crypto_wipe(t, sizeof(t));
    crypto_wipe(h, sizeof(*h));
    return ok ? 0 : -1;
}

uint32_t krb5_gss_mic_make(krb5_gss_t *g, int d, crypto_hmac_ctx_t *h, uint8_t *tok)
{
    uint8_t t[CRYPTO_HASH_MAX];
    tok[0] = 0x04u;
    tok[1] = 0x04u;
    tok[2] = flags_of(d);
    kmemset(tok + 3, 0xff, 5u);
    kst_be64(tok + 8, next_seq(g));
    crypto_hmac_update(h, tok, KRB5_GSS_HDR);
    crypto_hmac_final(h, t);
    kmemcpy(tok + KRB5_GSS_HDR, t, g->hlen);
    crypto_wipe(t, sizeof(t));
    crypto_wipe(h, sizeof(*h));
    return KRB5_GSS_HDR + g->hlen;
}

int krb5_gss_verify_mic(const krb5_gss_t *g, int d, const void *msg, uint32_t len, const uint8_t *tok, uint32_t toklen)
{
    crypto_hmac_ctx_t h;
    krb5_gss_mic_start(g, d, &h);
    crypto_hmac_update(&h, msg, len);
    return krb5_gss_mic_check(g, d, &h, tok, toklen);
}

uint32_t krb5_gss_get_mic(krb5_gss_t *g, int d, const void *msg, uint32_t len, uint8_t *tok)
{
    crypto_hmac_ctx_t h;
    krb5_gss_mic_start(g, d, &h);
    crypto_hmac_update(&h, msg, len);
    return krb5_gss_mic_make(g, d, &h, tok);
}

uint32_t krb5_gss_wrap_begin(krb5_gss_t *g, int d, krb5_stream_t *s, uint8_t *tok, uint32_t ptlen)
{
    tok[0] = 0x05u;
    tok[1] = 0x04u;
    tok[2] = (uint8_t)(flags_of(d) | F_SEALED);
    tok[3] = 0xffu;
    kst_be16(tok + 4, 0);          /* EC: AES-CTS は詰めが要らない */
    kst_be16(tok + 6, 0);          /* RRC */
    kst_be64(tok + 8, next_seq(g));
    kmemcpy(tok + 2u * KRB5_GSS_HDR + ptlen, tok, KRB5_GSS_HDR);   /* 暗号化する頭の写し */
    if (crypto_random(tok + KRB5_GSS_HDR, KRB5_CONF_LEN) != 0) return 0;
    if (krb5_enc_begin(s, &g->seal[d ? 1 : 0], tok + KRB5_GSS_HDR, KRB5_CONF_LEN + ptlen + KRB5_GSS_HDR) != 0) return 0;
    return 2u * KRB5_GSS_HDR + ptlen + KRB5_GSS_HDR + g->hlen;
}

static void reverse(uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0, j = n; i + 1u < j; i++, j--) {
        const uint8_t t = p[i];
        p[i] = p[j - 1u];
        p[j - 1u] = t;
    }
}

int krb5_gss_unwrap_begin(const krb5_gss_t *g, int d, krb5_stream_t *s, uint8_t *tok, uint32_t toklen)
{
    if (toklen < 3u * KRB5_GSS_HDR + g->hlen) return -1;
    if (tok[0] != 0x05u || tok[1] != 0x04u || !flags_ok(tok[2], d, 1) || tok[3] != 0xffu) return -1;
    const uint32_t body = toklen - KRB5_GSS_HDR;
    uint32_t rrc = kld_be16(tok + 6);
    if (rrc != 0u) {
        /* 右へ rrc 回したもの(RFC 4121 4.2.5): 左へ rrc 戻す(3 回の反転)*/
        rrc %= body;
        uint8_t *b = tok + KRB5_GSS_HDR;
        reverse(b, rrc);
        reverse(b + rrc, body - rrc);
        reverse(b, body);
    }
    return krb5_dec_begin(s, &g->seal[d ? 1 : 0], tok + KRB5_GSS_HDR, body - g->hlen);
}

int krb5_gss_unwrap_end(const krb5_gss_t *g, const uint8_t *tok, uint32_t toklen, uint8_t **pt, uint32_t *ptlen)
{
    const uint32_t n = toklen - KRB5_GSS_HDR - g->hlen;               /* confounder | 平文 | 詰め | 頭の写し */
    const uint32_t ec = kld_be16(tok + 4);
    if (n < KRB5_CONF_LEN + KRB5_GSS_HDR + ec) return -1;
    const uint8_t *cp = tok + KRB5_GSS_HDR + n - KRB5_GSS_HDR;        /* 頭の写し(RRC の 2 バイトは比べない)*/
    if (kmemcmp(cp, tok, 6u) != 0 || kmemcmp(cp + 8, tok + 8, 8u) != 0) return -1;
    *pt = (uint8_t *)(uintptr_t)(tok + KRB5_GSS_HDR + KRB5_CONF_LEN);
    *ptlen = n - KRB5_CONF_LEN - KRB5_GSS_HDR - ec;
    return 0;
}

int krb5_gss_apreq(const uint8_t *tok, uint32_t len, const uint8_t **req, uint32_t *rl)
{
    kder_t d = { tok, len }, b, oid;
    uint8_t tag;
    if (kder_get(&d, &tag, &b) != 0 || tag != 0x60u) return -1;
    if (kder_want(&b, 0x06u, &oid) != 0) return -1;
    const int krb = (oid.n == sizeof(OID_KRB5) && kmemcmp(oid.p, OID_KRB5, oid.n) == 0) ||
                    (oid.n == sizeof(OID_MSKRB5) && kmemcmp(oid.p, OID_MSKRB5, oid.n) == 0);
    if (!krb || b.n < 3u || b.p[0] != 0x01u || b.p[1] != 0x00u) return -1;
    *req = b.p + 2;
    *rl = b.n - 2u;
    return 0;
}

uint32_t krb5_gss_aprep(const uint8_t *rep, uint32_t replen, uint8_t *out, uint32_t cap)
{
    const uint32_t body = 2u + sizeof(OID_KRB5) + 2u + replen;
    const uint32_t lh = body < 0x80u ? 1u : body < 0x100u ? 2u : body < 0x10000u ? 3u : 4u;
    if (1u + lh + body > cap) return 0;
    uint32_t o = 0;
    out[o++] = 0x60u;
    if (lh == 1u) out[o++] = (uint8_t)body;
    else {
        out[o++] = (uint8_t)(0x80u | (lh - 1u));
        for (uint32_t i = lh - 1u; i > 0; i--) out[o++] = (uint8_t)(body >> (8u * (i - 1u)));
    }
    out[o++] = 0x06u;
    out[o++] = sizeof(OID_KRB5);
    kmemcpy(out + o, OID_KRB5, sizeof(OID_KRB5));
    o += sizeof(OID_KRB5);
    out[o++] = 0x02u;
    out[o++] = 0x00u;
    kmemcpy(out + o, rep, replen);
    return o + replen;
}

/* ---- 自己検査: 往復・向きの取り違え・改ざん・RRC。4 つの型で ---- */
static int gfail(char *err, size_t errlen, const char *what, uint32_t i)
{
    ksnprintf(err, errlen, "gss %s %u", what, i);
    return -1;
}

int krb5_gss_selftest(char *err, size_t errlen)
{
    static krb5_gss_t g;
    static krb5_stream_t st;
    static uint8_t tok[3000], tmp[3000];
    static const int32_t ets[] = { KRB5_ET_AES128_SHA1, KRB5_ET_AES256_SHA1, KRB5_ET_AES128_SHA256, KRB5_ET_AES256_SHA384 };
    for (uint32_t i = 0; i < 4u; i++) {
        krb5_key_t k = { .et = ets[i], .len = (ets[i] == KRB5_ET_AES256_SHA1 || ets[i] == KRB5_ET_AES256_SHA384) ? 32u : 16u };
        for (uint32_t j = 0; j < k.len; j++) k.key[j] = (uint8_t)(0x30u + j * 7u + i);
        if (krb5_gss_init(&g, &k) != 0) return gfail(err, errlen, "init", i);
        /* MIC: 作って確かめる。向き違い・中身の改ざんは断る */
        static const char msg[] = "rpcsec_gss header";
        const uint32_t ml = krb5_gss_get_mic(&g, 1, msg, sizeof(msg) - 1u, tok);
        if (ml != KRB5_GSS_HDR + g.hlen) return gfail(err, errlen, "mic len", i);
        if (krb5_gss_verify_mic(&g, 1, msg, sizeof(msg) - 1u, tok, ml) != 0) return gfail(err, errlen, "mic", i);
        if (krb5_gss_verify_mic(&g, 0, msg, sizeof(msg) - 1u, tok, ml) == 0) return gfail(err, errlen, "mic 向き違いを通した", i);
        if (krb5_gss_verify_mic(&g, 1, msg, sizeof(msg) - 2u, tok, ml) == 0) return gfail(err, errlen, "mic 改ざんを通した", i);
        /* Wrap: 長さを変えて往復。客(0)として包み、客のトークンとして解く */
        for (uint32_t len = 0; len < 2100u; len += 233u) {
            for (uint32_t j = 0; j < len; j++) tok[32 + j] = (uint8_t)(j * 11u + len);
            const uint32_t tl = krb5_gss_wrap_begin(&g, 0, &st, tok, len);
            if (tl == 0) return gfail(err, errlen, "wrap", len);
            while (krb5_enc_step(&st, 64u) == 1) {}
            kmemcpy(tmp, tok, tl);
            if (krb5_gss_unwrap_begin(&g, 0, &st, tok, tl) != 0) return gfail(err, errlen, "unwrap begin", len);
            int r;
            while ((r = krb5_dec_step(&st, 4096u)) == 1) {}
            uint8_t *pt;
            uint32_t pl;
            if (r != 0 || krb5_gss_unwrap_end(&g, tok, tl, &pt, &pl) != 0 || pl != len) return gfail(err, errlen, "unwrap", len);
            for (uint32_t j = 0; j < len; j++) if (pt[j] != (uint8_t)(j * 11u + len)) return gfail(err, errlen, "unwrap data", len);
            /* 向き違い */
            kmemcpy(tok, tmp, tl);
            if (krb5_gss_unwrap_begin(&g, 1, &st, tok, tl) == 0) return gfail(err, errlen, "wrap 向き違いを通した", len);
            /* RRC: 本体を右へ 28 回した形(DCE の客)も解ける */
            const uint32_t body = tl - KRB5_GSS_HDR, rrc = 28u % body;
            for (uint32_t j = 0; j < body; j++) tok[KRB5_GSS_HDR + (j + rrc) % body] = tmp[KRB5_GSS_HDR + j];
            kst_be16(tok + 6, (uint16_t)rrc);
            if (krb5_gss_unwrap_begin(&g, 0, &st, tok, tl) != 0) return gfail(err, errlen, "rrc begin", len);
            while ((r = krb5_dec_step(&st, 4096u)) == 1) {}
            if (r != 0 || krb5_gss_unwrap_end(&g, tok, tl, &pt, &pl) != 0 || pl != len) return gfail(err, errlen, "rrc", len);
            /* 改ざん */
            kmemcpy(tok, tmp, tl);
            tok[KRB5_GSS_HDR + 20u + len / 2u] ^= 0x01u;
            if (krb5_gss_unwrap_begin(&g, 0, &st, tok, tl) == 0) {
                while ((r = krb5_dec_step(&st, 4096u)) == 1) {}
                if (r == 0) return gfail(err, errlen, "wrap 改ざんを通した", len);
            }
        }
        /* 初めの塊と AP-REP の包み */
        static const uint8_t fake_rep[] = { 0x6f, 0x03, 0x02, 0x01, 0x05 };
        const uint32_t rl = krb5_gss_aprep(fake_rep, sizeof(fake_rep), tok, sizeof(tok));
        if (rl != 2u + 2u + sizeof(OID_KRB5) + 2u + sizeof(fake_rep)) return gfail(err, errlen, "aprep", i);
        tok[2u + 2u + sizeof(OID_KRB5)] = 0x01u;   /* 02 00 → 01 00 にすれば初めの塊の形 */
        const uint8_t *rq;
        uint32_t rql;
        if (krb5_gss_apreq(tok, rl, &rq, &rql) != 0 || rql != sizeof(fake_rep) || kmemcmp(rq, fake_rep, rql) != 0)
            return gfail(err, errlen, "apreq", i);
        krb5_gss_wipe(&g);
    }
    return 0;
}
