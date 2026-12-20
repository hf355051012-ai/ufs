/*=================================================================
 * SMB の認証(段階 9): SPNEGO(RFC 4178 / MS-SPNG)で包んだ NTLMSSP(MS-NLMP)。NTLMv2 だけを受ける
 * (NTLMv1 / LM は断る)。客の形に合わせて、SPNEGO で来たら SPNEGO で、裸の NTLMSSP(Linux の cifs)なら裸で答える。
 *
 *   客                                   サーバ
 *   NEGOTIATE_MESSAGE(型 1)      →
 *                                  ←    CHALLENGE_MESSAGE(型 2: サーバの challenge 8 バイト、TargetInfo)
 *   AUTHENTICATE_MESSAGE(型 3)   →     NTProofStr = HMAC_MD5(NTOWFv2, challenge || blob) を照合
 *                                       ExportedSessionKey(KEY_EXCH なら RC4 で解く)を SMB の鍵の元にする
 * MIC(型 3 の中、MsvAvFlags の 0x2): HMAC_MD5(ExportedSessionKey, 型 1 || 型 2 || 型 3(MIC を 0 にして))。
 * mechListMIC(SPNEGO): NTLMSSP の署名(MS-NLMP 3.4.4.2、拡張セッションセキュリティ)で、客の mechTypes の DER に付ける。
 * 客が送ってきたら照合し、こちらのも返す。
 *
 * Kerberos(段階 14.2、MS-KILE / RFC 4121): keytab があれば NegTokenInit の mechTypes に MS の krb5・krb5 も並べる。客の mechTypes の
 * 先頭が krb5 なら、楽観的な塊(GSS の包み 60 { OID, 01 00, AP-REQ })の AP-REQ を krb5_ap_req_verify で検証し、相互認証を求められて
 * いれば AP-REP(02 00)を包んで accept-completed で 1 往復で終える。セッション鍵は authenticator のサブキー、無ければチケットの鍵
 * (サーバからはサブキーを出さない)。身元は客の名前(realm を除く)で利用者の表を引く(D33: 対応は固定の表のまま)。
 * ===============================================================*/
#include "smb_int.h"
#include "smb2.h"
#include "osal.h"
#include "klib.h"
#include "krb5.h"

/* NegotiateFlags(MS-NLMP 2.2.2.5)*/
enum {
    NF_UNICODE = 0x00000001u, NF_OEM = 0x00000002u, NF_REQUEST_TARGET = 0x00000004u, NF_SIGN = 0x00000010u,
    NF_SEAL = 0x00000020u, NF_LM_KEY = 0x00000080u, NF_NTLM = 0x00000200u, NF_ANONYMOUS = 0x00000800u,
    NF_ALWAYS_SIGN = 0x00008000u, NF_TARGET_TYPE_SERVER = 0x00020000u, NF_ESS = 0x00080000u,
    NF_TARGET_INFO = 0x00800000u, NF_VERSION = 0x02000000u, NF_128 = 0x20000000u, NF_KEY_EXCH = 0x40000000u,
    NF_56 = 0x80000000u,
};
#define NF_SUPPORTED (NF_UNICODE | NF_REQUEST_TARGET | NF_SIGN | NF_SEAL | NF_NTLM | NF_ANONYMOUS | NF_ALWAYS_SIGN | \
                      NF_ESS | NF_TARGET_INFO | NF_VERSION | NF_128 | NF_KEY_EXCH | NF_56)

static const uint8_t OID_SPNEGO[] = { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02 };
static const uint8_t OID_NTLM[] = { 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a };
static const uint8_t OID_KRB5[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02 };      /* 1.2.840.113554.1.2.2 */
static const uint8_t OID_MSKRB5[] = { 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02 };    /* 1.2.840.48018.1.2.2(MS の書き誤りの形)*/
static const char NB_NAME[] = "UFS";
static const char DNS_NAME[] = "ufs";

#define USERS 16u
static struct {
    int      in_use;
    char     name[64];
    uint8_t  nt[16];
    uint32_t uid, gid;
} s_users[USERS];

static struct {
    uint32_t negotiate, challenge, auth_ok, auth_fail, anonymous, v1_refused, no_user, bad_proof, bad_mic,
             spnego_mic_ok, spnego_mic_bad, malformed;
    uint32_t krb_ok, krb_fail, krb_no_user, krb_mic_ignored, krb_last_err, krb_prepped, krb_raw;
} s_st;

static int mech_of(const uint8_t *oid, uint32_t len)
{
    if (len == sizeof(OID_NTLM) && kmemcmp(oid, OID_NTLM, len) == 0) return SMB_MECH_NTLM;
    if (len == sizeof(OID_KRB5) && kmemcmp(oid, OID_KRB5, len) == 0) return SMB_MECH_KRB5;
    if (len == sizeof(OID_MSKRB5) && kmemcmp(oid, OID_MSKRB5, len) == 0) return SMB_MECH_MSKRB5;
    return SMB_MECH_NONE;
}

static void mech_oid(int mech, const uint8_t **oid, uint32_t *len)
{
    if (mech == SMB_MECH_KRB5) { *oid = OID_KRB5; *len = sizeof(OID_KRB5); }
    else if (mech == SMB_MECH_MSKRB5) { *oid = OID_MSKRB5; *len = sizeof(OID_MSKRB5); }
    else { *oid = OID_NTLM; *len = sizeof(OID_NTLM); }
}

/* ---- 利用者 ---- */
int smb2_user_add(const char *name, const char *password, uint32_t uid, uint32_t gid)
{
    const size_t nl = kstrlen(name);
    if (nl == 0 || nl >= sizeof(s_users[0].name)) return -1;
    int slot = -1;
    for (unsigned i = 0; i < USERS; i++) {
        if (s_users[i].in_use && kstrcmp(s_users[i].name, name) == 0) { slot = (int)i; break; }
        if (!s_users[i].in_use && slot < 0) slot = (int)i;
    }
    if (slot < 0) return -1;
    static uint8_t u16[512];
    const int pl = smb_utf8_to_utf16(password, u16, sizeof(u16));
    if (pl < 0) return -1;
    kstrlcpy(s_users[slot].name, name, sizeof(s_users[slot].name));
    crypto_md4(u16, (size_t)pl, s_users[slot].nt);
    crypto_wipe(u16, sizeof(u16));
    s_users[slot].uid = uid;
    s_users[slot].gid = gid;
    s_users[slot].in_use = 1;
    return slot;
}

void smb2_user_clear(void) { kmemset(s_users, 0, sizeof(s_users)); }

static int ascii_ieq(const char *a, const char *b)
{
    for (;; a++, b++) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
        if (x == 0) return 1;
    }
}

/* ---- DER の最小限 ---- */
/* p[0..n) から TLV を 1 つ読む。戻り値 = 全長(0 = 壊れている)*/
static uint32_t der_get(const uint8_t *p, uint32_t n, uint8_t *tag, const uint8_t **body, uint32_t *blen)
{
    if (n < 2u) return 0;
    *tag = p[0];
    uint32_t len = p[1], h = 2u;
    if (len & 0x80u) {
        const uint32_t k = len & 0x7fu;
        if (k == 0 || k > 3u || n < 2u + k) return 0;
        len = 0;
        for (uint32_t i = 0; i < k; i++) len = (len << 8) | p[2u + i];
        h = 2u + k;
    }
    if (len > n - h) return 0;
    *body = p + h;
    *blen = len;
    return h + len;
}

static uint32_t der_hlen(uint32_t len) { return len < 0x80u ? 2u : len < 0x100u ? 3u : len < 0x10000u ? 4u : 5u; }

static uint32_t der_put_hdr(uint8_t *o, uint8_t tag, uint32_t len)
{
    o[0] = tag;
    if (len < 0x80u) { o[1] = (uint8_t)len; return 2u; }
    if (len < 0x100u) { o[1] = 0x81u; o[2] = (uint8_t)len; return 3u; }
    if (len < 0x10000u) { o[1] = 0x82u; o[2] = (uint8_t)(len >> 8); o[3] = (uint8_t)len; return 4u; }
    o[1] = 0x83u; o[2] = (uint8_t)(len >> 16); o[3] = (uint8_t)(len >> 8); o[4] = (uint8_t)len;
    return 5u;
}

/* NegTokenInit(サーバから。NEGOTIATE の応答の SecurityBuffer)。keytab があれば Kerberos を先に並べる(Windows・Samba と同じ順)*/
uint32_t smb_ntlm_neg_token(uint8_t *out, uint32_t cap)
{
    /* 60 { 06 spnego, a0 { 30 { a0 { 30 { 06 oid ... } } } } } */
    int mechs[3], nm = 0;
    if (krb5_keytab_count() > 0u) { mechs[nm++] = SMB_MECH_MSKRB5; mechs[nm++] = SMB_MECH_KRB5; }
    mechs[nm++] = SMB_MECH_NTLM;
    uint32_t seqof = 0;
    for (int i = 0; i < nm; i++) { const uint8_t *o; uint32_t l; mech_oid(mechs[i], &o, &l); seqof += 2u + l; }
    const uint32_t list = der_hlen(seqof) + seqof;       /* 30 { oid .. } */
    const uint32_t a0m = der_hlen(list) + list;          /* a0 { 30 .. } */
    const uint32_t seq = der_hlen(a0m) + a0m;            /* 30 { a0 .. } */
    const uint32_t a0 = der_hlen(seq) + seq;             /* a0 { 30 .. } */
    const uint32_t body = 2u + sizeof(OID_SPNEGO) + a0;
    const uint32_t total = der_hlen(body) + body;
    if (total > cap) return 0;
    uint32_t o = der_put_hdr(out, 0x60, body);
    out[o++] = 0x06; out[o++] = sizeof(OID_SPNEGO);
    kmemcpy(out + o, OID_SPNEGO, sizeof(OID_SPNEGO)); o += sizeof(OID_SPNEGO);
    o += der_put_hdr(out + o, 0xa0, seq);
    o += der_put_hdr(out + o, 0x30, a0m);
    o += der_put_hdr(out + o, 0xa0, list);
    o += der_put_hdr(out + o, 0x30, seqof);
    for (int i = 0; i < nm; i++) {
        const uint8_t *oid; uint32_t l;
        mech_oid(mechs[i], &oid, &l);
        out[o++] = 0x06; out[o++] = (uint8_t)l;
        kmemcpy(out + o, oid, l); o += l;
    }
    return o;
}

/* NegTokenResp: a1 { 30 { a0 { 0a 01 state } [a1 { 06 mech }] [a2 { 04 token }] [a3 { 04 mic }] } }。mech は SMB_MECH_*(NONE = 書かない)*/
static uint32_t neg_resp(uint8_t *out, uint32_t cap, int state, int mech, const uint8_t *tok, uint32_t tlen,
                         const uint8_t *mic, uint32_t mlen)
{
    uint32_t inner = 5u;                                    /* a0 03 0a 01 xx */
    const uint8_t *moid;
    uint32_t mol;
    mech_oid(mech, &moid, &mol);
    if (mech) inner += 2u + 2u + mol;
    const uint32_t t4 = tok ? der_hlen(tlen) + tlen : 0, m4 = mic ? der_hlen(mlen) + mlen : 0;
    if (tok) inner += der_hlen(t4) + t4;
    if (mic) inner += der_hlen(m4) + m4;
    const uint32_t seq = der_hlen(inner) + inner;
    const uint32_t total = der_hlen(seq) + seq;
    if (total > cap) return 0;
    uint32_t o = der_put_hdr(out, 0xa1, seq);
    o += der_put_hdr(out + o, 0x30, inner);
    out[o++] = 0xa0; out[o++] = 3; out[o++] = 0x0a; out[o++] = 1; out[o++] = (uint8_t)state;
    if (mech) {
        out[o++] = 0xa1; out[o++] = (uint8_t)(2u + mol);
        out[o++] = 0x06; out[o++] = (uint8_t)mol;
        kmemcpy(out + o, moid, mol); o += mol;
    }
    if (tok) {
        o += der_put_hdr(out + o, 0xa2, t4);
        o += der_put_hdr(out + o, 0x04, tlen);
        kmemcpy(out + o, tok, tlen); o += tlen;
    }
    if (mic) {
        o += der_put_hdr(out + o, 0xa3, m4);
        o += der_put_hdr(out + o, 0x04, mlen);
        kmemcpy(out + o, mic, mlen); o += mlen;
    }
    return o;
}

enum { NEG_COMPLETED = 0, NEG_INCOMPLETE = 1, NEG_REJECT = 2, NEG_REQUEST_MIC = 3 };

/* SPNEGO を開いて、中の NTLMSSP の塊と mechListMIC を取り出す。0 = 開けた、-1 = 壊れている */
static int spnego_open(smb_ntlm_t *n, const uint8_t *in, uint32_t inlen, const uint8_t **tok, uint32_t *tlen,
                       const uint8_t **mic, uint32_t *mlen)
{
    uint8_t tag;
    const uint8_t *b;
    uint32_t bl;
    *tok = NULL; *tlen = 0; *mic = NULL; *mlen = 0;
    if (der_get(in, inlen, &tag, &b, &bl) == 0) return -1;
    if (tag == 0x60) {
        /* 06 spnego, a0 { 30 { a0 mechTypes, a1 reqFlags, a2 mechToken, a3 mechListMIC } } */
        uint8_t t2; const uint8_t *b2; uint32_t l2;
        uint32_t k = der_get(b, bl, &t2, &b2, &l2);
        if (k == 0 || t2 != 0x06 || l2 != sizeof(OID_SPNEGO) || kmemcmp(b2, OID_SPNEGO, l2) != 0) return -1;
        const uint8_t *p = b + k; uint32_t left = bl - k;
        if (der_get(p, left, &t2, &b2, &l2) == 0 || t2 != 0xa0) return -1;
        if (der_get(b2, l2, &t2, &p, &left) == 0 || t2 != 0x30) return -1;
        while (left > 0) {
            uint8_t ft; const uint8_t *fb; uint32_t fl;
            const uint32_t fk = der_get(p, left, &ft, &fb, &fl);
            if (fk == 0) return -1;
            if (ft == 0xa0) {
                /* mechTypes: 30 { 06 .. } をそのまま覚える(mechListMIC の対象)*/
                uint8_t st; const uint8_t *sb; uint32_t sl;
                const uint32_t sk = der_get(fb, fl, &st, &sb, &sl);
                if (sk == 0 || st != 0x30 || sk > sizeof(n->mechs)) return -1;
                kmemcpy(n->mechs, fb, sk);
                n->mechs_len = sk;
                uint8_t ot; const uint8_t *ob; uint32_t ol;
                n->first_mech = der_get(sb, sl, &ot, &ob, &ol) != 0 && ot == 0x06 ? (uint8_t)mech_of(ob, ol) : (uint8_t)SMB_MECH_NONE;
                n->first_mech_ntlm = n->first_mech == SMB_MECH_NTLM;
            } else if (ft == 0xa2 || ft == 0xa3) {
                uint8_t ot; const uint8_t *ob; uint32_t ol;
                if (der_get(fb, fl, &ot, &ob, &ol) == 0 || ot != 0x04) return -1;
                if (ft == 0xa2) { *tok = ob; *tlen = ol; } else { *mic = ob; *mlen = ol; }
            }
            p += fk; left -= fk;
        }
        /* 先頭の mech が NTLMSSP でも(keytab のある)krb5 でもなければ、その楽観的な塊は使わない(RFC 4178 3.2)。
         * krb5 を受けられないときは NTLMSSP を選んだと答える */
        const int krb = (n->first_mech == SMB_MECH_KRB5 || n->first_mech == SMB_MECH_MSKRB5) && krb5_keytab_count() > 0u;
        if (!n->first_mech_ntlm && !krb) { *tok = NULL; *tlen = 0; n->first_mech = SMB_MECH_NONE; }
        return 0;
    }
    if (tag == 0xa1) {
        uint8_t t2; const uint8_t *p; uint32_t left;
        if (der_get(b, bl, &t2, &p, &left) == 0 || t2 != 0x30) return -1;
        while (left > 0) {
            uint8_t ft; const uint8_t *fb; uint32_t fl;
            const uint32_t fk = der_get(p, left, &ft, &fb, &fl);
            if (fk == 0) return -1;
            if (ft == 0xa2 || ft == 0xa3) {
                uint8_t ot; const uint8_t *ob; uint32_t ol;
                if (der_get(fb, fl, &ot, &ob, &ol) == 0 || ot != 0x04) return -1;
                if (ft == 0xa2) { *tok = ob; *tlen = ol; } else { *mic = ob; *mlen = ol; }
            }
            p += fk; left -= fk;
        }
        return 0;
    }
    return -1;
}

/* ---- NTLMSSP ---- */
static void put_field(uint8_t *msg, uint32_t at, uint32_t len, uint32_t off)
{
    kst_le16(msg + at, (uint16_t)len);
    kst_le16(msg + at + 2, (uint16_t)len);
    kst_le32(msg + at + 4, off);
}

static int get_field(const uint8_t *msg, uint32_t mlen, uint32_t at, const uint8_t **p, uint32_t *len)
{
    if (at + 8u > mlen) return -1;
    const uint32_t l = kld_le16(msg + at), off = kld_le32(msg + at + 4);
    if (l == 0) { *p = msg; *len = 0; return 0; }
    if (off > mlen || l > mlen - off) return -1;
    *p = msg + off;
    *len = l;
    return 0;
}

static uint32_t av_put(uint8_t *o, uint16_t id, const char *ascii)
{
    const int l = smb_utf8_to_utf16(ascii, o + 4, 256);
    kst_le16(o, id);
    kst_le16(o + 2, (uint16_t)l);
    return 4u + (uint32_t)l;
}

static void put_version(uint8_t *v)
{
    /* 6.1(7600)、NTLMSSP_REVISION_W2K3 = 15 */
    v[0] = 6; v[1] = 1; kst_le16(v + 2, 7600); v[4] = v[5] = v[6] = 0; v[7] = 15;
}

static int build_challenge(smb_ntlm_t *n, const uint8_t *neg, uint32_t nlen)
{
    if (nlen < 16u || nlen > sizeof(n->neg) || kmemcmp(neg, "NTLMSSP\0", 8) != 0 || kld_le32(neg + 8) != 1u) return -1;
    kmemcpy(n->neg, neg, nlen);
    n->neg_len = nlen;
    const uint32_t cf = kld_le32(neg + 12);
    uint32_t f = (cf & NF_SUPPORTED) | NF_UNICODE | NF_TARGET_INFO | NF_NTLM;
    if (cf & NF_REQUEST_TARGET) f |= NF_REQUEST_TARGET | NF_TARGET_TYPE_SERVER;
    n->flags = f;
    (void)osal_random(n->chal, sizeof(n->chal));
    uint8_t *m = n->chm;
    kmemset(m, 0, 56);
    kmemcpy(m, "NTLMSSP\0", 8);
    kst_le32(m + 8, 2u);
    uint32_t o = 56;
    const int tl = smb_utf8_to_utf16(NB_NAME, m + o, 64);
    put_field(m, 12, (uint32_t)tl, o);
    o += (uint32_t)tl;
    kst_le32(m + 20, f);
    kmemcpy(m + 24, n->chal, 8);
    const uint32_t ti = o;
    o += av_put(m + o, 2, NB_NAME);      /* MsvAvNbDomainName */
    o += av_put(m + o, 1, NB_NAME);      /* MsvAvNbComputerName */
    o += av_put(m + o, 4, DNS_NAME);     /* MsvAvDnsDomainName */
    o += av_put(m + o, 3, DNS_NAME);     /* MsvAvDnsComputerName */
    kst_le16(m + o, 7); kst_le16(m + o + 2, 8); kst_le64(m + o + 4, smb_now_filetime()); o += 12u;   /* MsvAvTimestamp */
    kst_le16(m + o, 0); kst_le16(m + o + 2, 0); o += 4u;                                           /* MsvAvEOL */
    put_field(m, 40, o - ti, ti);
    if (f & NF_VERSION) put_version(m + 48);
    n->chm_len = o;
    s_st.challenge++;
    return 0;
}

static void upper16(uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i + 1u < n; i += 2u)
        if (p[i + 1] == 0 && p[i] >= 'a' && p[i] <= 'z') p[i] = (uint8_t)(p[i] - 32);
}

/* NTLMSSP の署名(拡張セッションセキュリティ、seq 0)。sign / seal は 16 バイトの鍵 */
static void ntlm_sig(const uint8_t key[16], const char *magic_sign, const char *magic_seal, uint32_t flags,
                     const uint8_t *data, uint32_t len, uint8_t out[16])
{
    uint8_t sk[16], ek[16], h[16];
    crypto_hash_ctx_t c;
    crypto_hash_init(&c, CRYPTO_MD5);
    crypto_hash_update(&c, key, 16);
    crypto_hash_update(&c, magic_sign, kstrlen(magic_sign) + 1u);
    crypto_hash_final(&c, sk);
    crypto_hash_init(&c, CRYPTO_MD5);
    crypto_hash_update(&c, key, 16);
    crypto_hash_update(&c, magic_seal, kstrlen(magic_seal) + 1u);
    crypto_hash_final(&c, ek);
    crypto_hmac_ctx_t hm;
    static const uint8_t seq0[4] = { 0, 0, 0, 0 };
    crypto_hmac_init(&hm, CRYPTO_MD5, sk, 16);
    crypto_hmac_update(&hm, seq0, 4);
    crypto_hmac_update(&hm, data, len);
    crypto_hmac_final(&hm, h);
    kst_le32(out, 1u);
    if (flags & NF_KEY_EXCH) crypto_rc4(ek, 16, h, out + 4, 8);
    else kmemcpy(out + 4, h, 8);
    kst_le32(out + 12, 0u);
    crypto_wipe(sk, sizeof(sk));
    crypto_wipe(ek, sizeof(ek));
}

/* 型 3 を照合する。0 = 通った、-1 = 断る、-2 = 壊れている */
static int check_auth(smb_ntlm_t *n, const uint8_t *a, uint32_t al)
{
    if (al < 64u || kmemcmp(a, "NTLMSSP\0", 8) != 0 || kld_le32(a + 8) != 3u) return -2;
    const uint8_t *lm, *nt, *dom, *usr, *ws, *ek;
    uint32_t lml, ntl, doml, usrl, wsl, ekl;
    if (get_field(a, al, 12, &lm, &lml) || get_field(a, al, 20, &nt, &ntl) || get_field(a, al, 28, &dom, &doml) ||
        get_field(a, al, 36, &usr, &usrl) || get_field(a, al, 44, &ws, &wsl) || get_field(a, al, 52, &ek, &ekl))
        return -2;
    (void)lm; (void)ws; (void)wsl;
    const uint32_t af = kld_le32(a + 60);
    if (usrl == 0 && ntl == 0) {
        /* 名前の無い客(MS-NLMP 3.2.5.1.2)*/
        n->anonymous = 1;
        /* SessionBaseKey = KeyExchangeKey = 0 の 16 バイト。KEY_EXCH なら客の乱数の鍵をそれで解いたものが
         * ExportedSessionKey(MS-NLMP 3.2.5.1.2 / 3.1.5.1.2。名前の無いセッションの署名・暗号はこの鍵から。session.anon-*)*/
        static const uint8_t zk[16];
        const uint32_t f = n->flags & (af | NF_UNICODE | NF_TARGET_INFO | NF_NTLM);
        n->flags = f;
        if ((f & NF_KEY_EXCH) && ekl == 16u) crypto_rc4(zk, 16, ek, n->key, 16);
        else kmemset(n->key, 0, sizeof(n->key));
        n->uid = n->gid = 65534u;
        n->user[0] = 0;
        n->keylen = 16u;
        n->mech = SMB_MECH_NTLM;
        n->endtime = 0;
        s_st.anonymous++;
        return 0;
    }
    if (ntl == 24u) { s_st.v1_refused++; return -1; }   /* NTLMv1 は受けない */
    if (ntl < 16u + 28u || usrl > 128u || doml > 256u) return -2;
    char uname[96];
    if (smb_utf16_to_utf8(usr, usrl, uname, sizeof(uname)) < 0) return -2;
    const uint8_t *blob = nt + 16;
    const uint32_t bl = ntl - 16u;
    {
        /* NTLMv2_CLIENT_CHALLENGE(MS-NLMP 2.2.2.7)の形を先に確かめる: RespType = HiRespType = 1、28 バイト目からの
         * AV の並びが中に収まり MsvAvEOL で終わること。崩れていれば INVALID_PARAMETER(smbtorture session.ntlmssp_bug14932)*/
        int eol = 0;
        if (blob[0] != 1u || blob[1] != 1u) return -2;
        for (uint32_t o = 28; o + 4u <= bl;) {
            const uint16_t id = kld_le16(blob + o), l = kld_le16(blob + o + 2);
            if (o + 4u + l > bl) return -2;
            if (id == 0) { eol = 1; break; }
            o += 4u + l;
        }
        if (!eol) return -2;
    }
    /* 利用者の表は形を確かめた後で引く(Samba と同じ順。表に無い名前でも、崩れた塊は INVALID_PARAMETER。
     * Kerberos の資格で流す session.ntlmssp_bug14932)*/
    int ui = -1;
    for (unsigned i = 0; i < USERS; i++) if (s_users[i].in_use && ascii_ieq(s_users[i].name, uname)) { ui = (int)i; break; }
    if (ui < 0) { s_st.no_user++; return -1; }
    uint8_t ub[128 + 256];
    kmemcpy(ub, usr, usrl);
    upper16(ub, usrl);
    uint8_t ntowf[16], proof[16];
    int ok = 0;
    for (int pass = 0; pass < 2 && !ok; pass++) {
        /* NTOWFv2 = HMAC_MD5(NT ハッシュ, UPPER(User) || UserDom)。客によっては領域の名前を空で計算する */
        const uint32_t dl = pass == 0 ? doml : 0u;
        if (pass == 1 && doml == 0) break;
        kmemcpy(ub + usrl, dom, dl);
        crypto_hmac(CRYPTO_MD5, s_users[ui].nt, 16, ub, usrl + dl, ntowf);
        crypto_hmac_ctx_t h;
        crypto_hmac_init(&h, CRYPTO_MD5, ntowf, 16);
        crypto_hmac_update(&h, n->chal, 8);
        crypto_hmac_update(&h, blob, bl);
        crypto_hmac_final(&h, proof);
        ok = crypto_equal(proof, nt, 16);
    }
    if (!ok) { s_st.bad_proof++; crypto_wipe(ntowf, sizeof(ntowf)); return -1; }
    uint8_t sbk[16];
    crypto_hmac(CRYPTO_MD5, ntowf, 16, proof, 16, sbk);   /* SessionBaseKey = KeyExchangeKey(NTLMv2)*/
    crypto_wipe(ntowf, sizeof(ntowf));
    const uint32_t f = n->flags & (af | NF_UNICODE | NF_TARGET_INFO | NF_NTLM);
    n->flags = f;
    if ((f & NF_KEY_EXCH) && ekl == 16u) crypto_rc4(sbk, 16, ek, n->key, 16);
    else kmemcpy(n->key, sbk, 16);
    crypto_wipe(sbk, sizeof(sbk));
    /* MIC: blob の AV の並び(28 バイト目から)に MsvAvFlags の 0x2 があれば、型 3 の 72 バイト目に 16 バイト */
    uint32_t avf = 0;
    for (uint32_t o = 28; o + 4u <= bl;) {
        const uint16_t id = kld_le16(blob + o), l = kld_le16(blob + o + 2);
        if (id == 0 || o + 4u + l > bl) break;
        if (id == 6 && l == 4) avf = kld_le32(blob + o + 4);
        o += 4u + l;
    }
    if (avf & 0x2u) {
        static uint8_t tmp[4096];
        if (al < 88u || al > sizeof(tmp)) return -2;
        uint8_t mic[16];
        kmemcpy(tmp, a, al);
        kmemset(tmp + 72, 0, 16);
        crypto_hmac_ctx_t h;
        crypto_hmac_init(&h, CRYPTO_MD5, n->key, 16);
        crypto_hmac_update(&h, n->neg, n->neg_len);
        crypto_hmac_update(&h, n->chm, n->chm_len);
        crypto_hmac_update(&h, tmp, al);
        crypto_hmac_final(&h, mic);
        if (!crypto_equal(mic, a + 72, 16)) { s_st.bad_mic++; return -1; }
    }
    kstrlcpy(n->user, s_users[ui].name, sizeof(n->user));
    n->uid = s_users[ui].uid;
    n->gid = s_users[ui].gid;
    n->anonymous = 0;
    n->keylen = 16u;
    n->mech = SMB_MECH_NTLM;
    n->endtime = 0;
    return 0;
}

static char *str_chr(const char *s, char c)
{
    for (; *s; s++) if (*s == c) return (char *)s;
    return NULL;
}

/* GSS の初めの塊 60 { 06 krb5, 01 00, AP-REQ } から AP-REQ を取り出す */
static int gss_apreq(const uint8_t *tok, uint32_t tlen, const uint8_t **req, uint32_t *rl)
{
    uint8_t tag, t2;
    const uint8_t *b, *ob;
    uint32_t bl, ol;
    const uint32_t k = der_get(tok, tlen, &tag, &b, &bl);
    if (k == 0 || tag != 0x60) return -1;
    const uint32_t k2 = der_get(b, bl, &t2, &ob, &ol);
    if (k2 == 0 || t2 != 0x06 || (mech_of(ob, ol) != SMB_MECH_KRB5 && mech_of(ob, ol) != SMB_MECH_MSKRB5)) return -1;
    if (bl - k2 < 2u || b[k2] != 0x01u || b[k2 + 1u] != 0x00u) return -1;
    *req = b + k2 + 2u;
    *rl = bl - k2 - 2u;
    return 0;
}

int smb_krb5_apreq(const uint8_t *sec, uint32_t len, const uint8_t **req, uint32_t *rl)
{
    static smb_ntlm_t tmp;   /* mechTypes の写しの置き場(プロトコルのコアだけが使う)*/
    const uint8_t *tok, *mic;
    uint32_t tlen, mlen;
    if (krb5_keytab_count() == 0u || len < 2u || sec[0] != 0x60u) return -1;
    if (gss_apreq(sec, len, req, rl) == 0) return 0;   /* SPNEGO で包まない GSS の塊 */
    kmemset(&tmp, 0, sizeof(tmp));
    if (spnego_open(&tmp, sec, len, &tok, &tlen, &mic, &mlen) != 0 || tok == NULL ||
        (tmp.first_mech != SMB_MECH_KRB5 && tmp.first_mech != SMB_MECH_MSKRB5)) return -1;
    return gss_apreq(tok, tlen, req, rl);
}

/* ---- Kerberos ----
 * tok は GSS の初めの塊: 60 { 06 krb5(か MS の krb5), 01 00(KRB_AP_REQ), AP-REQ }。0 = 通った、-1 = 断る、-2 = 壊れている */
static int krb5_accept(smb_ntlm_t *n, const uint8_t *tok, uint32_t tlen, uint8_t *out, uint32_t cap, uint32_t *outlen, int raw)
{
    const uint8_t *req;
    uint32_t rl;
    if (gss_apreq(tok, tlen, &req, &rl) != 0) return -2;
    /* 準備(smb2_prep_begin / step)で同じ AP-REQ の検証を段に分けて済ませていればそれを使う。無ければここで続けて回す */
    int h = n->pre_krb - 1;
    const uint8_t *preq = NULL;
    uint32_t plen = 0;
    if (h >= 0) {
        (void)krb5_ap_result(h, &preq, &plen, NULL, NULL, NULL);
        if (preq != req || plen != rl) h = -1;
        else s_st.krb_prepped++;
    }
    if (h < 0) {
        h = krb5_ap_begin(req, rl, (int64_t)(osal_wallclock_ns() / 1000000000ull));
        if (h < 0) { s_st.krb_fail++; s_st.krb_last_err = KRB5_ERR_GENERIC; return -1; }
        n->pre_krb = h + 1;   /* 呼び手が krb5_ap_end で返す */
        while (krb5_ap_step(h)) { }
    }
    const krb5_ap_t *app;
    const uint8_t *rep;
    uint32_t repl;
    const int r = krb5_ap_result(h, NULL, NULL, &app, &rep, &repl);
    if (r != 0) { s_st.krb_fail++; s_st.krb_last_err = (uint32_t)-r; return -1; }
    const krb5_ap_t *ap = app;
    int rc = -1;
    uint8_t gss[600];
    /* 客の名前 "user@REALM" の realm がサービスの realm と同じで、名前が利用者の表にあること */
    char name[KRB5_NAME_MAX];
    kstrlcpy(name, ap->cname, sizeof(name));
    char *at = str_chr(name, '@');
    const char *srealm = str_chr(ap->sname, '@');
    if (at == NULL || srealm == NULL || kstrcmp(at + 1, srealm + 1) != 0 || str_chr(name, '/') != NULL) {
        s_st.krb_no_user++; s_st.krb_fail++; return -1;
    }
    *at = 0;
    int ui = -1;
    for (unsigned i = 0; i < USERS; i++) if (s_users[i].in_use && ascii_ieq(s_users[i].name, name)) { ui = (int)i; break; }
    if (ui < 0) { s_st.krb_no_user++; s_st.krb_fail++; return -1; }
    /* 相互認証の AP-REP(検証の段で作ってある)を GSS で包む: 60 { 06 krb5, 02 00(KRB_AP_REP), AP-REP } */
    uint32_t gl = 0;
    if (repl) {
        const uint32_t body = 2u + sizeof(OID_KRB5) + 2u + repl;
        if (body + 6u > sizeof(gss)) return -2;
        uint32_t o = der_put_hdr(gss, 0x60, body);
        gss[o++] = 0x06; gss[o++] = sizeof(OID_KRB5);
        kmemcpy(gss + o, OID_KRB5, sizeof(OID_KRB5)); o += sizeof(OID_KRB5);
        gss[o++] = 0x02; gss[o++] = 0x00;
        kmemcpy(gss + o, rep, repl);
        gl = o + repl;
    }
    /* セッション鍵(MS-KILE 3.1.1.2: 相手のサブキー > 自分のサブキー > チケットの鍵。サーバはサブキーを出さない)*/
    const krb5_key_t *sk = ap->subkey.len ? &ap->subkey : &ap->skey;
    kmemset(n->key, 0, sizeof(n->key));
    kmemcpy(n->key, sk->key, sk->len);
    n->keylen = sk->len;
    kstrlcpy(n->user, s_users[ui].name, sizeof(n->user));
    n->uid = s_users[ui].uid;
    n->gid = s_users[ui].gid;
    n->anonymous = 0;
    n->mech = n->first_mech;
    n->flags = 0;
    n->endtime = ap->endtime;
    if (raw) {
        /* SPNEGO で包まずに来たら、AP-REP の GSS の塊をそのまま返す(相互認証が無ければ空)*/
        if (gl > cap) return -2;
        kmemcpy(out, gss, gl);
        *outlen = gl;
        rc = 0;
    } else {
        *outlen = neg_resp(out, cap, NEG_COMPLETED, n->first_mech, gl ? gss : NULL, gl, NULL, 0);
        rc = *outlen ? 0 : -2;
    }
    if (rc == 0) s_st.krb_ok++;
    return rc;
}

static const char MAGIC_C2S_SIGN[] = "session key to client-to-server signing key magic constant";
static const char MAGIC_C2S_SEAL[] = "session key to client-to-server sealing key magic constant";
static const char MAGIC_S2C_SIGN[] = "session key to server-to-client signing key magic constant";
static const char MAGIC_S2C_SEAL[] = "session key to server-to-client sealing key magic constant";

static int ntlm_step(smb_ntlm_t *n, const uint8_t *in, uint32_t inlen, uint8_t *out, uint32_t cap, uint32_t *outlen);

/* 壊れていると断った塊の頭を 10 回まで記録する(調べ用)*/
int smb_ntlm_step(smb_ntlm_t *n, const uint8_t *in, uint32_t inlen, uint8_t *out, uint32_t cap, uint32_t *outlen)
{
    const int r = ntlm_step(n, in, inlen, out, cap, outlen);
    static unsigned nlog;
    if (r == -2 && nlog < 10u) {
        char hx[100];
        uint32_t o = 0;
        for (uint32_t i = 0; i < inlen && i < 40u && o + 3u < sizeof(hx); i++) {
            static const char d[] = "0123456789abcdef";
            hx[o++] = d[in[i] >> 4]; hx[o++] = d[in[i] & 15u];
        }
        hx[o] = 0;
        nlog++;
        osal_log(OSAL_LOG_INFO, "smb: 認証の塊を壊れていると断った(状態 %d、長さ %u、先頭の mech %u): %s\n", n->state, inlen,
                 n->first_mech, hx);
    }
    return r;
}

static int ntlm_step(smb_ntlm_t *n, const uint8_t *in, uint32_t inlen, uint8_t *out, uint32_t cap, uint32_t *outlen)
{
    const uint8_t *tok = in, *mic = NULL;
    uint32_t tlen = inlen, mlen = 0;
    *outlen = 0;
    {
        /* SPNEGO で包まない GSS の krb5 の塊(Samba と同じく受ける。smbtorture session.expire* の gensec の krb5)*/
        const uint8_t *rq;
        uint32_t rql;
        if (n->state == 0 && krb5_keytab_count() > 0u && gss_apreq(in, inlen, &rq, &rql) == 0) {
            n->spnego = 0;
            n->first_mech = SMB_MECH_KRB5;
            s_st.krb_raw++;
            const int r = krb5_accept(n, in, inlen, out, cap, outlen, 1);
            if (r == -2) { s_st.malformed++; return -2; }
            if (r != 0) { s_st.auth_fail++; return -1; }
            n->state = 2;
            s_st.auth_ok++;
            return 0;
        }
    }
    if (inlen >= 8u && kmemcmp(in, "NTLMSSP\0", 8) == 0) {
        n->spnego = 0;
    } else {
        if (spnego_open(n, in, inlen, &tok, &tlen, &mic, &mlen) != 0) { s_st.malformed++; return -2; }
        n->spnego = 1;
    }
    if (n->state == 0 && n->spnego && tok != NULL && (n->first_mech == SMB_MECH_KRB5 || n->first_mech == SMB_MECH_MSKRB5)) {
        /* Kerberos は 1 往復。客の mechListMIC(RFC 4121 の MIC)はまだ照合しない(数えるだけ。14.3 で GSS の MIC を作る)*/
        if (mic != NULL) s_st.krb_mic_ignored++;
        const int r = krb5_accept(n, tok, tlen, out, cap, outlen, 0);
        if (r == -2) { s_st.malformed++; return -2; }
        if (r != 0) { s_st.auth_fail++; return -1; }
        n->state = 2;
        s_st.auth_ok++;
        return 0;
    }
    if (n->state == 0) {
        if (tok == NULL) {
            /* 先頭の mech が NTLMSSP でない: NTLMSSP を選んだことを知らせ、型 1 を待つ */
            if (!n->spnego) return -2;
            *outlen = neg_resp(out, cap, NEG_INCOMPLETE, SMB_MECH_NTLM, NULL, 0, NULL, 0);
            return *outlen ? 1 : -2;
        }
        s_st.negotiate++;
        if (build_challenge(n, tok, tlen) != 0) { s_st.malformed++; return -2; }
        n->state = 1;
        if (n->spnego) {
            *outlen = neg_resp(out, cap, n->first_mech_ntlm ? NEG_INCOMPLETE : NEG_REQUEST_MIC, SMB_MECH_NTLM, n->chm, n->chm_len, NULL, 0);
        } else {
            if (n->chm_len > cap) return -2;
            kmemcpy(out, n->chm, n->chm_len);
            *outlen = n->chm_len;
        }
        return *outlen ? 1 : -2;
    }
    if (n->state != 1 || tok == NULL) { s_st.malformed++; return -2; }
    const int r = check_auth(n, tok, tlen);
    if (r == -2) { s_st.malformed++; return -2; }
    if (r != 0) { s_st.auth_fail++; return -1; }
    n->state = 2;
    s_st.auth_ok++;
    if (!n->spnego) return 0;
    uint8_t mymic[16];
    const int want_mic = !n->anonymous && (mic != NULL || !n->first_mech_ntlm) && n->mechs_len > 0;
    if (mic != NULL && !n->anonymous && n->mechs_len > 0) {
        uint8_t exp[16];
        ntlm_sig(n->key, MAGIC_C2S_SIGN, MAGIC_C2S_SEAL, n->flags, n->mechs, n->mechs_len, exp);
        if (mlen != 16u || !crypto_equal(exp, mic, 16)) { s_st.spnego_mic_bad++; s_st.auth_fail++; s_st.auth_ok--; return -1; }
        s_st.spnego_mic_ok++;
    }
    if (want_mic) ntlm_sig(n->key, MAGIC_S2C_SIGN, MAGIC_S2C_SEAL, n->flags, n->mechs, n->mechs_len, mymic);
    *outlen = neg_resp(out, cap, NEG_COMPLETED, SMB_MECH_NONE, NULL, 0, want_mic ? mymic : NULL, want_mic ? 16u : 0u);
    return *outlen ? 0 : -2;
}

void smb_ntlm_show(void)
{
    unsigned nu = 0;
    for (unsigned i = 0; i < USERS; i++) nu += s_users[i].in_use != 0;
    osal_log(OSAL_LOG_INFO, "smb: NTLMSSP: 利用者 %u、型 1 %u、型 2 %u、通った %u、断った %u(名前が無い %u / NTProofStr %u / "
             "MIC %u / NTLMv1 %u)、名前の無い客 %u、mechListMIC 合った %u / 違う %u、壊れている %u\n",
             nu, s_st.negotiate, s_st.challenge, s_st.auth_ok, s_st.auth_fail, s_st.no_user, s_st.bad_proof, s_st.bad_mic,
             s_st.v1_refused, s_st.anonymous, s_st.spnego_mic_ok, s_st.spnego_mic_bad, s_st.malformed);
    osal_log(OSAL_LOG_INFO, "smb: Kerberos: keytab %u 項目、通った %u、断った %u(表に無い利用者 %u、最後の KRB-ERROR %u)、"
             "準備で検証を済ませた %u、SPNEGO なしの GSS %u、照合しなかった mechListMIC %u\n", krb5_keytab_count(), s_st.krb_ok,
             s_st.krb_fail, s_st.krb_no_user, s_st.krb_last_err, s_st.krb_prepped, s_st.krb_raw, s_st.krb_mic_ignored);
}
