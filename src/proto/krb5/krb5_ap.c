/* Kerberos 5 のサービスの側(段階 14.1、PLAN.md 7.3): keytab、AP-REQ の検証、AP-REP、リプレイの表、PAC。freestanding。
 *
 * AP-REQ(RFC 4120 5.5.1): チケットの enc-part をサービスの鍵(keytab、使い道 2)で解き、セッション鍵で authenticator(使い道 11)を
 * 解く。客の名前がチケットと authenticator で同じか、authenticator の時刻のずれが 5 分以内か、チケットの期限の中か、同じ
 * authenticator を前に受けていないか(暗号文の SHA-256 の頭 16 バイトを 10 分覚える)を見る。
 * PAC(MS-PAC): チケットの authorization-data の AD-IF-RELEVANT の中の AD-WIN2K-PAC。KERB_VALIDATION_INFO(NDR)から利用者と
 * グループの RID・ドメインの SID を取り、サーバの署名(サービスの鍵、使い道 17)を確かめる。KDC の署名は krbtgt の鍵が要るので見ない。
 * 1 step 50 us のため、検証は段に分ける(krb5_ap_step): 0 = チケットを解く、1 = authenticator を解いて確かめる、2 = PAC と
 * リプレイの表、3 = 相互認証なら AP-REP を作る。途中の状態と解く場所(16 KiB × 2)は文脈(krb5_apctx_t)に持つ。文脈は表から借りる
 * (KRB5_APCTX 個)。同期の krb5_ap_req_verify はコアごとの文脈で段を続けて回す。 */
#include "krb5.h"
#include "klib.h"
#include "osal.h"
#include "smp.h"   /* smp_core_index だけ(錠はここで持つ)*/
#include "kcmem.h"

/* 錠: 持つ間は短い(表を写す・8 つを比べる)ので、空くまで回る */
static inline void kr_lock(uint32_t *l) { while (__atomic_exchange_n(l, 1u, __ATOMIC_ACQUIRE) != 0u) while (__atomic_load_n(l, __ATOMIC_RELAXED) != 0u) { } }
static inline void kr_unlock(uint32_t *l) { __atomic_store_n(l, 0u, __ATOMIC_RELEASE); }

#define KT_MAX      64u
#define WORK_MAX    16384u      /* チケット(PAC を含む)と authenticator を解く場所の大きさ */
#define RC_BUCKETS  1024u
#define RC_WAYS     8u
#define RC_KEEP     (2 * KRB5_SKEW_SEC)

typedef struct {
    char name[KRB5_NAME_MAX];
    uint32_t kvno;
    krb5_key_t key;
    uint8_t peer;        /* 相手側のコントローラの IP の名前(段階 14.4)。s_peer_on の間だけ使う */
} kt_ent_t;

static kt_ent_t s_kt[KT_MAX];
static uint32_t s_nkt;
static volatile uint32_t s_peer_on;
static uint32_t s_kt_lock;

typedef struct {
    uint8_t h[16];
    int64_t until;
} rc_ent_t;
static rc_ent_t s_rc[RC_BUCKETS][RC_WAYS];
static uint32_t s_rc_lock;
static uint32_t s_st_ok, s_st_fail, s_st_replay, s_st_evict;
static uint32_t s_err_line;     /* 最後に断ったときの読みの行(調べ用。krb5_ap_last_error)*/

/* 検証の文脈 */
typedef struct {
    uint32_t in_use;
    int phase;                   /* 次に進める段。4 = 済み */
    int rc;                      /* 済みのときの結果(0 / -KRB5_*)*/
    const uint8_t *req;
    uint32_t len;
    int64_t now;
    kder_t cipher, acipher;      /* チケットと authenticator の暗号文(req の中)*/
    int32_t aet;
    krb5_key_t svc;              /* チケットを解いたサービスの鍵 */
    kder_t ad;                   /* チケットの authorization-data(tk の中)*/
    int64_t starttime;
    char tcname[KRB5_NAME_MAX], tcrealm[KRB5_NAME_MAX];
    uint32_t replen;
    uint8_t rep[512];            /* AP-REP(DER)*/
    krb5_ap_t ap;
    uint8_t tk[WORK_MAX];        /* 解いたチケット */
    uint8_t au[WORK_MAX];        /* 解いた authenticator。後で PAC の署名の計算の写しにも使う */
} krb5_apctx_t;

#define KRB5_APCTX 16u
static krb5_apctx_t s_ctx[KRB5_APCTX];
static krb5_apctx_t *s_sync;    /* 同期の検証(krb5_ap_req_verify)はコアごと(krb5_ap_cmem)。呼び出しごとに初めから作る */
void krb5_ap_cmem(cmem_t *m) { CMEM(m, s_sync, m->ncores, "Kerberos の検証の作業域"); }

/* ---- keytab(MIT の形 0x0502。数は全部 BE)---- */
static int kt_str(const uint8_t *p, uint32_t n, uint32_t *o, char *dst, uint32_t *dlen, uint32_t cap)
{
    if (*o + 2u > n) return -1;
    const uint32_t l = kld_be16(p + *o);
    *o += 2u;
    if (*o + l > n || *dlen + l + 1u >= cap) return -1;
    kmemcpy(dst + *dlen, p + *o, l);
    *dlen += l;
    dst[*dlen] = 0;
    *o += l;
    return 0;
}

int krb5_keytab_load(const uint8_t *buf, uint32_t len, int append)
{
    if (len < 2u || buf[0] != 0x05u || buf[1] != 0x02u) return -1;
    static kt_ent_t tmp[KT_MAX];
    uint32_t nt = 0;
    kr_lock(&s_kt_lock);
    if (append) { kmemcpy(tmp, s_kt, sizeof(kt_ent_t) * s_nkt); nt = s_nkt; }
    kr_unlock(&s_kt_lock);
    uint32_t o = 2u;
    int bad = 0;
    while (o + 4u <= len) {
        const int32_t sz = (int32_t)kld_be32(buf + o);
        o += 4u;
        if (sz == 0) break;
        if (sz < 0) { if ((uint32_t)-sz > len - o) { bad = 1; break; } o += (uint32_t)-sz; continue; }
        if ((uint32_t)sz > len - o) { bad = 1; break; }
        const uint8_t *e = buf + o;
        const uint32_t en = (uint32_t)sz;
        o += en;
        uint32_t q = 0, nl = 0;
        char realm[KRB5_NAME_MAX], name[KRB5_NAME_MAX];
        uint32_t rl = 0;
        if (en < 2u) { bad = 1; break; }
        const uint32_t nc = kld_be16(e);
        q = 2u;
        if (kt_str(e, en, &q, realm, &rl, sizeof(realm)) != 0) { bad = 1; break; }
        name[0] = 0;
        for (uint32_t c = 0; c < nc; c++) {
            if (c) { if (nl + 2u >= sizeof(name)) { bad = 1; break; } name[nl++] = '/'; name[nl] = 0; }
            if (kt_str(e, en, &q, name, &nl, sizeof(name)) != 0) { bad = 1; break; }
        }
        if (bad) break;
        if (q + 4u + 4u + 1u + 2u + 2u > en) { bad = 1; break; }
        q += 8u;                                   /* name_type・timestamp */
        uint32_t kvno = e[q++];
        const int32_t et = (int32_t)kld_be16(e + q);
        q += 2u;
        const uint32_t kl = kld_be16(e + q);
        q += 2u;
        if (q + kl > en) { bad = 1; break; }
        const uint8_t *key = e + q;
        q += kl;
        if (q + 4u <= en) { const uint32_t v = kld_be32(e + q); if (v != 0u) kvno = v; }
        uint32_t want;
        if (krb5_et_info(et, &want, NULL) != 0 || want != kl) continue;   /* AES の 4 つだけ */
        if (nl + 1u + rl + 1u > KRB5_NAME_MAX || nt >= KT_MAX) continue;
        kt_ent_t *t = &tmp[nt++];
        kmemset(t, 0, sizeof(*t));
        ksnprintf(t->name, sizeof(t->name), "%s@%s", name, realm);
        t->kvno = kvno;
        t->key.et = et;
        t->key.len = kl;
        kmemcpy(t->key.key, key, kl);
    }
    if (bad) { crypto_wipe(tmp, sizeof(tmp)); return -1; }
    kr_lock(&s_kt_lock);
    kmemcpy(s_kt, tmp, sizeof(kt_ent_t) * nt);
    if (nt < s_nkt) crypto_wipe(&s_kt[nt], sizeof(kt_ent_t) * (s_nkt - nt));
    s_nkt = nt;
    kr_unlock(&s_kt_lock);
    crypto_wipe(tmp, sizeof(tmp));
    return (int)nt;
}

int krb5_keytab_load_conf(const char *key, int append)
{
    static uint8_t buf[16384];
    size_t len = sizeof(buf);
    if (osal_conf_get(key, buf, &len) != 0) return -1;
    const int r = krb5_keytab_load(buf, (uint32_t)len, append);
    crypto_wipe(buf, len);
    return r;
}

uint32_t krb5_keytab_count(void) { return s_nkt; }

uint32_t krb5_keytab_mark_peer(uint32_t first)
{
    uint32_t n = 0;
    kr_lock(&s_kt_lock);
    for (uint32_t i = first; i < s_nkt; i++) { s_kt[i].peer = 1u; n++; }
    kr_unlock(&s_kt_lock);
    return n;
}

void krb5_keytab_peer_enable(int on) { __atomic_store_n(&s_peer_on, on ? 1u : 0u, __ATOMIC_RELEASE); }
int krb5_keytab_peer_enabled(void) { return (int)__atomic_load_n(&s_peer_on, __ATOMIC_ACQUIRE); }

int krb5_keytab_entry(uint32_t i, char *name, uint32_t cap, uint32_t *kvno, int32_t *et)
{
    int r = -1;
    kr_lock(&s_kt_lock);
    if (i < s_nkt) {
        kstrlcpy(name, s_kt[i].name, cap);
        *kvno = s_kt[i].kvno;
        *et = s_kt[i].key.et;
        r = 0;
    }
    kr_unlock(&s_kt_lock);
    return r;
}

/* 名前と型で鍵を引く。kvno が 0 なら一番大きい kvno。戻り: 0 = 見つけた、-NOT_US = 名前が無い、-BADKEYVER = kvno が違う、-NOKEY = 型が無い。 */
static int kt_find(const char *name, int32_t et, uint32_t kvno, krb5_key_t *out)
{
    int r = -KRB5_AP_ERR_NOT_US;
    uint32_t best = 0;
    kr_lock(&s_kt_lock);
    for (uint32_t i = 0; i < s_nkt; i++) {
        if (kstrcmp(s_kt[i].name, name) != 0) continue;
        if (s_kt[i].peer && !__atomic_load_n(&s_peer_on, __ATOMIC_ACQUIRE)) continue;   /* 相手側の IP を名乗っていない間は無い名前 */
        if (r == -KRB5_AP_ERR_NOT_US) r = -KRB5_AP_ERR_NOKEY;
        if (s_kt[i].key.et != et) continue;
        if (kvno != 0u && s_kt[i].kvno != kvno) { if (r == -KRB5_AP_ERR_NOKEY) r = -KRB5_AP_ERR_BADKEYVER; continue; }
        if (r == 0 && s_kt[i].kvno <= best) continue;
        *out = s_kt[i].key;
        best = s_kt[i].kvno;
        r = 0;
    }
    kr_unlock(&s_kt_lock);
    return r;
}

/* ---- DER の部品 ---- */
/* [n] の中の INTEGER */
static int ctx_int(kder_t *d, uint8_t n, int64_t *v)
{
    kder_t b;
    if (kder_want(d, KDER_CTX(n), &b) != 0) return -1;
    return kder_int(&b, v);
}

/* PrincipalName(SEQUENCE { [0] name-type, [1] SEQUENCE OF KerberosString })を "a/b" へ。 */
static int princ_name(kder_t *d, uint8_t n, char *out, uint32_t cap, uint32_t *len)
{
    kder_t b, s, l;
    int64_t nt;
    if (kder_want(d, KDER_CTX(n), &b) != 0 || kder_want(&b, KDER_SEQ, &s) != 0 || ctx_int(&s, 0, &nt) != 0 ||
        kder_want(&s, KDER_CTX(1), &b) != 0 || kder_want(&b, KDER_SEQ, &l) != 0) return -1;
    uint32_t o = 0;
    while (l.n > 0u) {
        kder_t c;
        if (kder_want(&l, 0x1bu, &c) != 0) return -1;
        if (o + (o ? 1u : 0u) + c.n + 1u > cap) return -1;
        if (o) out[o++] = '/';
        kmemcpy(out + o, c.p, c.n);
        o += c.n;
    }
    out[o] = 0;
    *len = o;
    return 0;
}

static int ctx_realm(kder_t *d, uint8_t n, char *out, uint32_t cap)
{
    kder_t b, r;
    if (kder_want(d, KDER_CTX(n), &b) != 0 || kder_want(&b, 0x1bu, &r) != 0 || r.n + 1u > cap) return -1;
    kmemcpy(out, r.p, r.n);
    out[r.n] = 0;
    return 0;
}

/* EncryptedData: SEQUENCE { [0] etype, [1] kvno OPTIONAL, [2] cipher } */
static int enc_data(kder_t *d, uint8_t n, int32_t *et, uint32_t *kvno, kder_t *cipher)
{
    kder_t b, s, c;
    int64_t v;
    if (kder_want(d, KDER_CTX(n), &b) != 0 || kder_want(&b, KDER_SEQ, &s) != 0 || ctx_int(&s, 0, &v) != 0) return -1;
    *et = (int32_t)v;
    *kvno = 0;
    const int r = kder_opt(&s, KDER_CTX(1), &c);
    if (r < 0) return -1;
    if (r == 0) { if (kder_int(&c, &v) != 0) return -1; *kvno = (uint32_t)v; }
    if (kder_want(&s, KDER_CTX(2), &c) != 0 || kder_want(&c, 0x04u, cipher) != 0) return -1;
    return 0;
}

/* EncryptionKey: SEQUENCE { [0] keytype, [1] keyvalue } */
static int enc_key(kder_t *b, krb5_key_t *k)
{
    kder_t s, v;
    int64_t t;
    uint32_t want;
    if (kder_want(b, KDER_SEQ, &s) != 0 || ctx_int(&s, 0, &t) != 0 || kder_want(&s, KDER_CTX(1), &v) != 0 ||
        kder_want(&v, 0x04u, &v) != 0) return -1;
    if (krb5_et_info((int32_t)t, &want, NULL) != 0 || want != v.n) return -1;
    k->et = (int32_t)t;
    k->len = v.n;
    kmemcpy(k->key, v.p, v.n);
    return 0;
}

static int dec_with(const krb5_key_t *k, uint32_t usage, const kder_t *cipher, uint8_t *buf, uint32_t *len)
{
    krb5_ekey_t ek;
    if (cipher->n > WORK_MAX) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    if (krb5_derive_ekey(k, usage, &ek) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    const int r = krb5_decrypt(&ek, cipher->p, cipher->n, buf, len);
    crypto_wipe(&ek, sizeof(ek));
    return r == 0 ? 0 : -KRB5_AP_ERR_BAD_INTEGRITY;
}

/* ---- PAC(MS-PAC)---- */
static void utf16_ascii(const uint8_t *p, uint32_t nch, char *out, uint32_t cap)
{
    uint32_t o = 0;
    for (uint32_t i = 0; i < nch && o + 1u < cap; i++) {
        const uint16_t c = kld_le16(p + 2u * i);
        out[o++] = (c >= 0x20u && c < 0x7fu) ? (char)c : '?';
    }
    out[o] = 0;
}

/* NDR を前から読む(4 バイトに揃える)。 */
typedef struct { const uint8_t *p; uint32_t n, o; int bad; } ndr_t;
static void ndr_align(ndr_t *r) { r->o = (r->o + 3u) & ~3u; if (r->o > r->n) r->bad = 1; }
static uint32_t ndr_u32(ndr_t *r) { ndr_align(r); if (r->o + 4u > r->n) { r->bad = 1; return 0; } const uint32_t v = kld_le32(r->p + r->o); r->o += 4u; return v; }
/* 遅れて来る文字列(conformant varying の WCHAR 配列)。 */
static void ndr_string(ndr_t *r, char *out, uint32_t cap)
{
    (void)ndr_u32(r);                               /* MaxCount */
    (void)ndr_u32(r);                               /* Offset */
    const uint32_t n = ndr_u32(r);                  /* ActualCount */
    if (r->bad || n > (r->n - r->o) / 2u) { r->bad = 1; return; }
    if (out) utf16_ascii(r->p + r->o, n, out, cap);
    r->o += 2u * n;
}
/* 遅れて来る SID(conformant): MaxCount、Revision、数、権限 6、下位の権限 4 × 数 */
static void ndr_sid(ndr_t *r, uint8_t *out, uint32_t *olen)
{
    (void)ndr_u32(r);
    if (r->bad || r->o + 8u > r->n) { r->bad = 1; return; }
    const uint32_t cnt = r->p[r->o + 1u];
    const uint32_t l = 8u + 4u * cnt;
    if (cnt > 15u || r->o + l > r->n) { r->bad = 1; return; }
    if (out) { kmemcpy(out, r->p + r->o, l); *olen = l; }
    r->o += l;
}

static void pac_logon_info(const uint8_t *p, uint32_t n, krb5_pac_t *pac)
{
    /* 型の直列化の見出し(共通 8 バイト + 個別 8 バイト)の後、最上位のポインタ(4)、固定の部分 216 バイト */
    if (n < 16u + 4u + 216u || p[0] != 1u || p[1] != 0x10u) return;
    ndr_t r = { p + 16, n - 16u, 4u, 0 };
    const uint8_t *f = r.p + 4;
    /* 固定の部分の中のポインタ(0 なら中身が無い) */
    uint32_t ptr_str[6];
    for (uint32_t i = 0; i < 6u; i++) ptr_str[i] = kld_le32(f + 48u + 8u * i + 4u);
    pac->user_rid = kld_le32(f + 100);
    pac->group_rid = kld_le32(f + 104);
    const uint32_t gcount = kld_le32(f + 108), gptr = kld_le32(f + 112);
    const uint32_t ptr_srv = kld_le32(f + 136 + 4), ptr_dom = kld_le32(f + 144 + 4), ptr_domsid = kld_le32(f + 152);
    const uint32_t sidcount = kld_le32(f + 196), ptr_extra = kld_le32(f + 200);
    const uint32_t ptr_rgsid = kld_le32(f + 204), rgcount = kld_le32(f + 208), ptr_rg = kld_le32(f + 212);
    r.o = 4u + 216u;
    /* 遅れて来る中身は固定の部分のポインタの順 */
    for (uint32_t i = 0; i < 6u; i++) if (ptr_str[i]) ndr_string(&r, i == 0u ? pac->user : NULL, sizeof(pac->user));
    if (gptr) {
        const uint32_t mc = ndr_u32(&r);
        if (mc != gcount || mc > (r.n - r.o) / 8u) { r.bad = 1; }
        for (uint32_t i = 0; !r.bad && i < mc; i++) {
            const uint32_t rid = ndr_u32(&r);
            (void)ndr_u32(&r);                      /* Attributes */
            if (pac->ngroups < KRB5_PAC_GROUPS) pac->groups[pac->ngroups++] = rid;
        }
    }
    if (ptr_srv) ndr_string(&r, NULL, 0);
    if (ptr_dom) ndr_string(&r, pac->domain, sizeof(pac->domain));
    if (ptr_domsid) ndr_sid(&r, pac->dom_sid, &pac->dom_sid_len);
    if (ptr_extra) {
        const uint32_t mc = ndr_u32(&r);
        if (mc != sidcount || mc > (r.n - r.o) / 8u) r.bad = 1;
        uint32_t ptrs = 0;
        for (uint32_t i = 0; !r.bad && i < mc; i++) { if (ndr_u32(&r)) ptrs++; (void)ndr_u32(&r); }
        for (uint32_t i = 0; !r.bad && i < ptrs; i++) ndr_sid(&r, NULL, NULL);
        pac->nextra = mc;
    }
    if (ptr_rgsid) ndr_sid(&r, NULL, NULL);
    if (ptr_rg) { const uint32_t mc = ndr_u32(&r); if (mc != rgcount) r.bad = 1; }
    if (!r.bad && pac->dom_sid_len != 0u) pac->ok = 1;
}

/* PAC の全体: cBuffers・Version・PAC_INFO_BUFFER[](型・大きさ・位置 8 バイト)。skey はチケットを解いたサービスの鍵。 */
static void pac_parse(const uint8_t *p, uint32_t n, const krb5_key_t *skey, krb5_pac_t *pac, uint8_t *cp)
{
    if (n < 8u) return;
    const uint32_t nb = kld_le32(p);
    if (kld_le32(p + 4) != 0u || nb > 64u || 8u + 16u * nb > n) return;
    uint32_t srv_off = 0, srv_len = 0, kdc_off = 0, kdc_len = 0;
    for (uint32_t i = 0; i < nb; i++) {
        const uint8_t *e = p + 8u + 16u * i;
        const uint32_t type = kld_le32(e), size = kld_le32(e + 4);
        const uint64_t off = kld_le64(e + 8);
        if (off > n || size > n - off) return;
        if (type == 1u) pac_logon_info(p + off, size, pac);
        else if (type == 6u) { srv_off = (uint32_t)off; srv_len = size; }
        else if (type == 7u) { kdc_off = (uint32_t)off; kdc_len = size; }
    }
    if (srv_len < 4u + 12u || kdc_len < 4u || n > WORK_MAX) return;
    /* サーバの署名: 両方の署名の中身を 0 にした PAC に、サービスの鍵で使い道 17(KERB_NON_KERB_CKSUM_SALT)のチェックサム */
    const int32_t st = (int32_t)kld_le32(p + srv_off);
    const int32_t want = skey->et == KRB5_ET_AES256_SHA1 ? 16 : skey->et == KRB5_ET_AES128_SHA1 ? 15
                       : skey->et == KRB5_ET_AES128_SHA256 ? 19 : 20;
    if (st != want) return;
    kmemcpy(cp, p, n);
    kmemset(cp + srv_off + 4u, 0, srv_len - 4u);
    kmemset(cp + kdc_off + 4u, 0, kdc_len - 4u);
    uint32_t hl;
    (void)krb5_et_info(skey->et, NULL, &hl);
    if (srv_len - 4u >= hl && krb5_checksum_verify(skey, 17u, cp, n, p + srv_off + 4u, hl) == 0) pac->server_sig_ok = 1;
}

/* AuthorizationData: SEQUENCE OF SEQUENCE { [0] ad-type, [1] ad-data }。AD-IF-RELEVANT(1)は中へ、AD-WIN2K-PAC(128)を PAC として。 */
static void authz(kder_t d, const krb5_key_t *skey, krb5_pac_t *pac, int depth, uint8_t *scratch)
{
    kder_t s;
    if (depth > 2 || kder_want(&d, KDER_SEQ, &s) != 0) return;
    while (s.n > 0u) {
        kder_t e, v;
        int64_t t;
        if (kder_want(&s, KDER_SEQ, &e) != 0 || ctx_int(&e, 0, &t) != 0 || kder_want(&e, KDER_CTX(1), &v) != 0 ||
            kder_want(&v, 0x04u, &v) != 0) return;
        if (t == 1) authz(v, skey, pac, depth + 1, scratch);
        else if (t == 128 && !pac->ok) pac_parse(v.p, v.n, skey, pac, scratch);
    }
}

/* ---- リプレイの表 ---- */
static int replay_check(const uint8_t *cipher, uint32_t len, int64_t now)
{
    uint8_t h[32];
    (void)crypto_hash(CRYPTO_SHA256, cipher, len, h);
    rc_ent_t *b = s_rc[kld_le32(h) % RC_BUCKETS];
    int r = 0;
    kr_lock(&s_rc_lock);
    uint32_t vict = 0;
    for (uint32_t i = 0; i < RC_WAYS; i++) {
        if (b[i].until > now && kmemcmp(b[i].h, h, 16u) == 0) { r = -KRB5_AP_ERR_REPEAT; break; }
        if (b[i].until < b[vict].until) vict = i;
    }
    if (r == 0) {
        if (b[vict].until > now) __atomic_add_fetch(&s_st_evict, 1u, __ATOMIC_RELAXED);
        kmemcpy(b[vict].h, h, 16u);
        b[vict].until = now + RC_KEEP;
    }
    kr_unlock(&s_rc_lock);
    return r;
}

void krb5_replay_clear(void)
{
    kr_lock(&s_rc_lock);
    kmemset(s_rc, 0, sizeof(s_rc));
    kr_unlock(&s_rc_lock);
}

void krb5_ap_stats(uint32_t *ok, uint32_t *fail, uint32_t *replay, uint32_t *evict)
{
    *ok = s_st_ok; *fail = s_st_fail; *replay = s_st_replay; *evict = s_st_evict;
}

/* ---- AP-REQ(段に分けた検証)---- */
/* 段 0: AP-REQ の外側を読み、keytab の鍵でチケットを解く(使い道 2)*/
static int ph_ticket(krb5_apctx_t *c)
{
    kder_t d = { c->req, c->len }, a, s, b, t, ts;
    int64_t v;
    krb5_ap_t *out = &c->ap;
    if (kder_want(&d, KDER_APP(14), &a) != 0 || kder_want(&a, KDER_SEQ, &s) != 0) return s_err_line = __LINE__, -KRB5_AP_ERR_MSG_TYPE;
    if (ctx_int(&s, 0, &v) != 0 || v != 5) return -KRB5_AP_ERR_BADVERSION;
    if (ctx_int(&s, 1, &v) != 0 || v != 14) return s_err_line = __LINE__, -KRB5_AP_ERR_MSG_TYPE;
    if (kder_want(&s, KDER_CTX(2), &b) != 0 || kder_octets(&b, &b) != 0 || b.n < 1u) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    for (uint32_t i = 1; i < 5u; i++) out->ap_options = (out->ap_options << 8) | (i < b.n ? b.p[i] : 0u);
    /* Ticket ::= [APPLICATION 1] SEQUENCE { [0] tkt-vno, [1] realm, [2] sname, [3] enc-part } */
    if (kder_want(&s, KDER_CTX(3), &b) != 0 || kder_want(&b, KDER_APP(1), &t) != 0 || kder_want(&t, KDER_SEQ, &ts) != 0)
        return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    if (ctx_int(&ts, 0, &v) != 0 || v != 5) return -KRB5_AP_ERR_BADVERSION;
    char realm[KRB5_NAME_MAX], sn[KRB5_NAME_MAX];
    uint32_t snl;
    if (ctx_realm(&ts, 1, realm, sizeof(realm)) != 0 || princ_name(&ts, 2, sn, sizeof(sn), &snl) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    ksnprintf(out->sname, sizeof(out->sname), "%s@%s", sn, realm);
    int32_t tet;
    uint32_t kvno, akvno;
    if (enc_data(&ts, 3, &tet, &kvno, &c->cipher) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    if (enc_data(&s, 4, &c->aet, &akvno, &c->acipher) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    int r = kt_find(out->sname, tet, kvno, &c->svc);
    if (r != 0) return r;
    uint32_t tl;
    r = dec_with(&c->svc, 2u, &c->cipher, c->tk, &tl);
    if (r != 0) return r;
    /* EncTicketPart ::= [APPLICATION 3] SEQUENCE { [0] flags, [1] key, [2] crealm, [3] cname, [4] transited, [5] authtime,
     *   [6] starttime OPT, [7] endtime, [8] renew-till OPT, [9] caddr OPT, [10] authorization-data OPT } */
    kder_t e = { c->tk, tl }, ep, es;
    uint32_t tcl;
    int64_t authtime;
    if (kder_want(&e, KDER_APP(3), &ep) != 0 || kder_want(&ep, KDER_SEQ, &es) != 0 || kder_want(&es, KDER_CTX(0), &b) != 0 ||
        kder_want(&es, KDER_CTX(1), &b) != 0 || enc_key(&b, &out->skey) != 0 || ctx_realm(&es, 2, c->tcrealm, sizeof(c->tcrealm)) != 0 ||
        princ_name(&es, 3, c->tcname, sizeof(c->tcname), &tcl) != 0 || kder_want(&es, KDER_CTX(4), &b) != 0 ||
        kder_want(&es, KDER_CTX(5), &b) != 0 || kder_time(&b, &authtime) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    c->starttime = authtime;
    if (kder_opt(&es, KDER_CTX(6), &b) == 0 && kder_time(&b, &c->starttime) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    if (kder_want(&es, KDER_CTX(7), &b) != 0 || kder_time(&b, &out->endtime) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    (void)kder_opt(&es, KDER_CTX(8), &b);
    (void)kder_opt(&es, KDER_CTX(9), &b);
    c->ad.p = NULL;
    c->ad.n = 0;
    (void)kder_opt(&es, KDER_CTX(10), &c->ad);
    ksnprintf(out->cname, sizeof(out->cname), "%s@%s", c->tcname, c->tcrealm);
    return 0;
}

/* 段 1: authenticator をセッション鍵で解き(使い道 11)、名前と時刻を確かめる */
static int ph_auth(krb5_apctx_t *c)
{
    krb5_ap_t *out = &c->ap;
    kder_t b;
    int64_t v;
    if (c->aet != out->skey.et) return s_err_line = __LINE__, -KRB5_AP_ERR_BAD_INTEGRITY;
    uint32_t al;
    const int r = dec_with(&out->skey, 11u, &c->acipher, c->au, &al);
    if (r != 0) return s_err_line = __LINE__, r;
    /* Authenticator ::= [APPLICATION 2] SEQUENCE { [0] vno, [1] crealm, [2] cname, [3] cksum OPT, [4] cusec, [5] ctime,
     *   [6] subkey OPT, [7] seq-number OPT, [8] authorization-data OPT } */
    kder_t x = { c->au, al }, xp, xs;
    char acrealm[KRB5_NAME_MAX], acname[KRB5_NAME_MAX];
    uint32_t acl;
    if (kder_want(&x, KDER_APP(2), &xp) != 0 || kder_want(&xp, KDER_SEQ, &xs) != 0 || ctx_int(&xs, 0, &v) != 0 || v != 5 ||
        ctx_realm(&xs, 1, acrealm, sizeof(acrealm)) != 0 || princ_name(&xs, 2, acname, sizeof(acname), &acl) != 0)
        return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    if (kder_opt(&xs, KDER_CTX(3), &b) == 0) {
        kder_t cs, cv;
        if (kder_want(&b, KDER_SEQ, &cs) != 0 || ctx_int(&cs, 0, &v) != 0 || kder_want(&cs, KDER_CTX(1), &cv) != 0 ||
            kder_want(&cv, 0x04u, &cv) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
        out->cksumtype = (int32_t)v;
        out->cksumlen = cv.n < sizeof(out->cksum) ? cv.n : (uint32_t)sizeof(out->cksum);
        kmemcpy(out->cksum, cv.p, out->cksumlen);
    }
    if (ctx_int(&xs, 4, &v) != 0 || v < 0 || v > 999999) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    out->cusec = (uint32_t)v;
    if (kder_want(&xs, KDER_CTX(5), &b) != 0 || kder_time(&b, &out->ctime) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    if (kder_opt(&xs, KDER_CTX(6), &b) == 0 && enc_key(&b, &out->subkey) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
    if (kder_opt(&xs, KDER_CTX(7), &b) == 0) {
        if (kder_int(&b, &v) != 0) return s_err_line = __LINE__, -KRB5_ERR_GENERIC;
        out->has_seq = 1;
        out->seq = (uint32_t)v;
    }
    if (kstrcmp(c->tcname, acname) != 0 || kstrcmp(c->tcrealm, acrealm) != 0) return s_err_line = __LINE__, -KRB5_AP_ERR_BADMATCH;
    const int64_t now = c->now;
    if (out->ctime > now + KRB5_SKEW_SEC || out->ctime < now - KRB5_SKEW_SEC) return s_err_line = __LINE__, -KRB5_AP_ERR_SKEW;
    if (c->starttime - KRB5_SKEW_SEC > now) return s_err_line = __LINE__, -KRB5_AP_ERR_TKT_NYV;
    if (out->endtime + KRB5_SKEW_SEC < now) return s_err_line = __LINE__, -KRB5_AP_ERR_TKT_EXPIRED;
    return 0;
}

/* 段 3: 相互認証を求められていれば AP-REP を作る(GSS のチェックサム 0x8003 の flags の MUTUAL か ap-options の mutual-required)*/
static int ph_rep(krb5_apctx_t *c)
{
    const krb5_ap_t *ap = &c->ap;
    int mutual = (ap->ap_options & KRB5_AP_MUTUAL) != 0u;
    if (ap->cksumtype == 0x8003 && ap->cksumlen >= 24u) mutual |= (kld_le32(ap->cksum + 20) & 0x2u) != 0u;
    c->replen = 0;
    if (!mutual) return 0;
    uint32_t seq;
    (void)osal_random(&seq, sizeof(seq));
    seq &= 0x3fffffffu;
    return krb5_ap_rep_build(ap, NULL, &seq, c->rep, sizeof(c->rep), &c->replen) == 0 ? 0 : -KRB5_ERR_GENERIC;
}

static void ctx_finish(krb5_apctx_t *c, int r)
{
    c->rc = r;
    c->phase = 4;
    crypto_wipe(&c->svc, sizeof(c->svc));
    /* 解いた平文は暗号文より短い。使った分だけ消す(16 KiB を 1 バイトずつ消すと 10 us を超える)*/
    crypto_wipe(c->tk, c->cipher.n);
    crypto_wipe(c->au, c->acipher.n > c->cipher.n ? c->acipher.n : c->cipher.n);
    if (r != 0) { crypto_wipe(&c->ap, sizeof(c->ap)); crypto_wipe(c->rep, sizeof(c->rep)); c->replen = 0; }
    if (r == 0) __atomic_add_fetch(&s_st_ok, 1u, __ATOMIC_RELAXED);
    else if (r == -KRB5_AP_ERR_REPEAT) __atomic_add_fetch(&s_st_replay, 1u, __ATOMIC_RELAXED);
    else __atomic_add_fetch(&s_st_fail, 1u, __ATOMIC_RELAXED);
}

static void ctx_init(krb5_apctx_t *c, const uint8_t *req, uint32_t len, int64_t now)
{
    c->phase = 0;
    c->rc = 0;
    c->req = req;
    c->len = len;
    c->now = now;
    c->cipher.n = c->acipher.n = 0;
    c->replen = 0;
    kmemset(&c->ap, 0, sizeof(c->ap));
}

static int ctx_step(krb5_apctx_t *c)
{
    int r;
    switch (c->phase) {
    case 0: r = ph_ticket(c); break;
    case 1: r = ph_auth(c); break;
    case 2:
        if (c->ad.p) authz(c->ad, &c->svc, &c->ap.pac, 0, c->au);
        r = replay_check(c->acipher.p, c->acipher.n, c->now);   /* 全部の確かめが通ってから覚える */
        break;
    case 3: r = ph_rep(c); break;
    default: return 0;
    }
    if (r != 0) { ctx_finish(c, r); return 0; }
    if (++c->phase == 4) { ctx_finish(c, 0); return 0; }
    return 1;
}

int krb5_ap_begin(const uint8_t *req, uint32_t len, int64_t now)
{
    for (uint32_t i = 0; i < KRB5_APCTX; i++) {
        if (__atomic_exchange_n(&s_ctx[i].in_use, 1u, __ATOMIC_ACQUIRE) == 0u) {
            ctx_init(&s_ctx[i], req, len, now);
            return (int)i;
        }
    }
    return -1;
}

int krb5_ap_step(int h)
{
    if (h < 0 || (uint32_t)h >= KRB5_APCTX || !s_ctx[h].in_use) return 0;
    return ctx_step(&s_ctx[h]);
}

int krb5_ap_result(int h, const uint8_t **req, uint32_t *len, const krb5_ap_t **ap, const uint8_t **rep, uint32_t *replen)
{
    if (h < 0 || (uint32_t)h >= KRB5_APCTX || !s_ctx[h].in_use || s_ctx[h].phase != 4) return -KRB5_ERR_GENERIC;
    const krb5_apctx_t *c = &s_ctx[h];
    if (req) *req = c->req;
    if (len) *len = c->len;
    if (ap) *ap = &c->ap;
    if (rep) *rep = c->rep;
    if (replen) *replen = c->replen;
    return c->rc;
}

void krb5_ap_end(int h)
{
    if (h < 0 || (uint32_t)h >= KRB5_APCTX || !s_ctx[h].in_use) return;
    krb5_apctx_t *c = &s_ctx[h];
    if (c->phase != 4) ctx_finish(c, -KRB5_ERR_GENERIC);
    crypto_wipe(&c->ap, sizeof(c->ap));
    crypto_wipe(c->rep, sizeof(c->rep));
    __atomic_store_n(&c->in_use, 0u, __ATOMIC_RELEASE);
}

int krb5_ap_req_verify(const uint8_t *req, uint32_t len, int64_t now, krb5_ap_t *out)
{
    krb5_apctx_t *c = &s_sync[smp_core_index()];
    ctx_init(c, req, len, now);
    while (c->phase < 3 && ctx_step(c)) { }
    if (c->phase == 3) ctx_finish(c, 0);   /* AP-REP は呼び手が作る(krb5_ap_rep_build)*/
    const int r = c->rc;
    if (r == 0) *out = c->ap;
    else kmemset(out, 0, sizeof(*out));
    crypto_wipe(&c->ap, sizeof(c->ap));
    return r;
}

/* ---- AP-REP ----
 * AP-REP ::= [APPLICATION 15] SEQUENCE { [0] pvno 5, [1] msg-type 15, [2] enc-part EncryptedData }
 * EncAPRepPart ::= [APPLICATION 27] SEQUENCE { [0] ctime, [1] cusec, [2] subkey OPT, [3] seq-number OPT } */
static uint32_t put_ctx(uint8_t *b, uint32_t o, uint32_t cap, uint8_t n, uint32_t l)
{
    if (l == 0u) return 0;
    const uint32_t w = kder_wrap(b + o, l, cap - o, KDER_CTX(n));
    return w;
}

int krb5_ap_rep_build(const krb5_ap_t *ap, const krb5_key_t *subkey, const uint32_t *seq,
                      uint8_t *out, uint32_t cap, uint32_t *outlen)
{
    uint8_t enc[256];
    uint32_t o = 0, l;
    if ((l = put_ctx(enc, o, sizeof(enc), 0, kder_put_time(enc + o, sizeof(enc) - o, ap->ctime))) == 0) return -1;
    o += l;
    if ((l = put_ctx(enc, o, sizeof(enc), 1, kder_put_int(enc + o, sizeof(enc) - o, ap->cusec))) == 0) return -1;
    o += l;
    if (subkey) {
        uint32_t k = 0, kl;
        uint8_t *kb = enc + o;
        const uint32_t kc = (uint32_t)sizeof(enc) - o;
        if ((kl = put_ctx(kb, k, kc, 0, kder_put_int(kb + k, kc - k, subkey->et))) == 0) return -1;
        k += kl;
        if ((kl = put_ctx(kb, k, kc, 1, kder_put_octets(kb + k, kc - k, 0x04u, subkey->key, subkey->len))) == 0) return -1;
        k += kl;
        if ((k = kder_wrap(kb, k, kc, KDER_SEQ)) == 0 || (l = put_ctx(enc, o, sizeof(enc), 2, k)) == 0) return -1;
        o += l;
    }
    if (seq) {
        if ((l = put_ctx(enc, o, sizeof(enc), 3, kder_put_int(enc + o, sizeof(enc) - o, *seq))) == 0) return -1;
        o += l;
    }
    if ((o = kder_wrap(enc, o, sizeof(enc), KDER_SEQ)) == 0 || (o = kder_wrap(enc, o, sizeof(enc), KDER_APP(27))) == 0) return -1;
    /* セッション鍵で暗号化(使い道 12) */
    krb5_ekey_t ek;
    uint8_t ct[256 + KRB5_CONF_LEN + KRB5_HMAC_MAX];
    uint32_t cl;
    if (krb5_derive_ekey(&ap->skey, 12u, &ek) != 0 || krb5_encrypt(&ek, NULL, enc, o, ct, &cl) != 0) return -1;
    crypto_wipe(&ek, sizeof(ek));
    crypto_wipe(enc, sizeof(enc));
    /* EncryptedData { [0] etype, [2] cipher } */
    uint32_t p = 0;
    if ((l = put_ctx(out, p, cap, 0, kder_put_int(out + p, cap - p, ap->skey.et))) == 0) return -1;
    p += l;
    if (cap - p < cl + 8u) return -1;
    if ((l = put_ctx(out, p, cap, 2, kder_put_octets(out + p, cap - p, 0x04u, ct, cl))) == 0) return -1;
    p += l;
    if ((p = kder_wrap(out, p, cap, KDER_SEQ)) == 0) return -1;
    /* 前に pvno と msg-type を置くため、enc-part を [2] で包んでから前に足す */
    if ((p = kder_wrap(out, p, cap, KDER_CTX(2))) == 0) return -1;
    uint8_t hd[16];
    uint32_t h = 0;
    if ((l = put_ctx(hd, h, sizeof(hd), 0, kder_put_int(hd + h, sizeof(hd) - h, 5))) == 0) return -1;
    h += l;
    if ((l = put_ctx(hd, h, sizeof(hd), 1, kder_put_int(hd + h, sizeof(hd) - h, 15))) == 0) return -1;
    h += l;
    if (p + h > cap) return -1;
    kmemmove(out + h, out, p);
    kmemcpy(out, hd, h);
    p += h;
    if ((p = kder_wrap(out, p, cap, KDER_SEQ)) == 0 || (p = kder_wrap(out, p, cap, KDER_APP(15))) == 0) return -1;
    *outlen = p;
    return 0;
}

uint32_t krb5_ap_last_error(void) { return s_err_line; }
