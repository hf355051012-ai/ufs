/*=================================================================
 * NFS のエクスポートとファイルハンドル(段階 3)。説明は nfs_export.h。
 * ===============================================================*/
#include "nfs_export.h"
#include "vfs_part.h"
#include "klib.h"
#include "osal.h"

static nfs_export_t s_exp[NFS_EXPORTS];
static uint16_t     s_hash[NFS_EXPORTS];
static uint64_t     s_used[NFS_EXPORTS / 64u];
static uint32_t     s_cfg_gen;
static uint32_t     s_secmask;        /* 使ったことのある sec= のビット(擬似の根の SECINFO。余分に答えても、入る所で断る)*/
static const uint32_t s_flv[4] = { RPC_AUTH_SYS, RPC_PSEUDO_KRB5, RPC_PSEUDO_KRB5 + 1u, RPC_PSEUDO_KRB5 + 2u };
static volatile uint32_t s_seq = 2;   /* 偶数 = 変えていない(0 は使わない)*/
static uint32_t     s_edit;           /* 囲みの深さ(プロトコルのコアだけ)*/
void nfs_export_edit_begin(void)
{
    if (s_edit++ != 0u) return;
    vsec_excl_begin();   /* NFSv4 / NLM は区間の中で読む。NFSv3 は番号で確かめる(段階 29.5c)*/
    __atomic_store_n(&s_seq, s_seq + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}
void nfs_export_edit_end(void)
{
    if (--s_edit != 0u) return;
    const uint32_t n = s_seq + 1u;
    __atomic_store_n(&s_seq, n ? n : 2u, __ATOMIC_RELEASE);
    vsec_excl_end();
}
void nfs_export_edit_reset(void) { if (s_edit) { s_edit = 0; nfs_export_edit_begin(); nfs_export_edit_end(); } }
uint32_t nfs_export_rd_begin(void) { const uint32_t v = __atomic_load_n(&s_seq, __ATOMIC_ACQUIRE); return v & 1u ? 0u : v; }
int nfs_export_rd_ok(uint32_t seq) { __atomic_thread_fence(__ATOMIC_ACQUIRE); return __atomic_load_n(&s_seq, __ATOMIC_RELAXED) == seq; }
int g_nfs_test_fh_nomac;              /* 陰性対照: 検査値を見ない */
uint32_t g_nfs_fh_bad_mac;

static uint32_t path_hash(const char *p, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) h = (h ^ (uint8_t)p[i]) * 16777619u;
    return (h ^ (h >> 15)) % NFS_EXPORTS;
}

static const nfs_export_t *find_n(const char *path, size_t n)
{
    if (n >= NFS_EXPORT_PATH) return NULL;
    for (uint32_t c = s_hash[path_hash(path, n)]; c; c = s_exp[c - 1u].hnext) {
        const nfs_export_t *e = &s_exp[c - 1u];
        if (e->in_use && kstrnlen(e->path, NFS_EXPORT_PATH) == n && kmemcmp(e->path, path, n) == 0) return e;
    }
    return NULL;
}

static void unlink_path(uint32_t id)
{
    uint16_t *p = &s_hash[s_exp[id - 1u].bkt];
    while (*p && *p != id) p = &s_exp[*p - 1u].hnext;
    if (*p) *p = s_exp[id - 1u].hnext;
}

/* 途中でコアが止まっても使えるように、in_use は最後に立て、消すときは初めに下ろす(鎖に残った項目は in_use で見分け、次に使うときに
 * 外す)*/
int nfs_export_add_at(uint32_t id, const char *path, vfs_fs_t fs, const vfs_fh_t *root)
{
    const size_t n = path ? kstrnlen(path, NFS_EXPORT_PATH) : 0;
    uint8_t key[16];
    if (n < 2u || n >= NFS_EXPORT_PATH || path[0] != '/' || id > NFS_EXPORTS || find_n(path, n) != NULL) return -1;
    for (size_t i = 1; i < n; i++) if (path[i] == '/') return -1;   /* 公開する名前は 1 段(NFSv4 の擬似の根の項目になる)*/
    if (vfs_fh_key(fs, key) != 0) return -1;
    if (id == 0) for (uint32_t w = 0; w < NFS_EXPORTS / 64u; w++) if (s_used[w] != ~0ull) { id = w * 64u + (uint32_t)__builtin_ctzll(~s_used[w]) + 1u; break; }
    if (id == 0 || s_exp[id - 1u].in_use) return -1;
    nfs_export_t *e = &s_exp[id - 1u];
    nfs_export_edit_begin();
    unlink_path(id);
    kmemset(e, 0, sizeof(*e));
    e->id = (uint16_t)id;
    e->gen = s_cfg_gen + 1u;
    kstrlcpy(e->path, path, sizeof(e->path));
    e->fs = fs;
    e->root = *root;
    kmemcpy(e->fh_key, key, 16);
    e->root_squash = 1;
    e->anon_uid = 65534u;
    e->anon_gid = 65534u;
    e->nsec = 1;
    e->sec[0] = RPC_AUTH_SYS;
    s_secmask |= 1u;
    e->bkt = (uint16_t)path_hash(path, n);
    e->hnext = s_hash[e->bkt];
    __atomic_store_n(&s_hash[e->bkt], (uint16_t)id, __ATOMIC_RELEASE);
    s_used[(id - 1u) / 64u] |= 1ull << ((id - 1u) & 63u);
    s_cfg_gen++;
    __atomic_store_n(&e->in_use, 1, __ATOMIC_RELEASE);
    nfs_export_edit_end();
    return (int)id;
}
int nfs_export_add(const char *path, vfs_fs_t fs, const vfs_fh_t *root) { return nfs_export_add_at(0, path, fs, root); }

int nfs_export_del(uint32_t id)
{
    nfs_export_t *e = nfs_export_mut(id);
    if (e == NULL) return -1;
    nfs_export_edit_begin();
    __atomic_store_n(&e->in_use, 0, __ATOMIC_RELEASE);
    s_used[(id - 1u) / 64u] &= ~(1ull << ((id - 1u) & 63u));
    s_cfg_gen++;
    nfs_export_edit_end();
    return 0;
}

const nfs_export_t *nfs_export_get_gen(uint32_t id, uint32_t gen)
{
    const nfs_export_t *e = nfs_export_get(id);
    return e && e->gen == gen ? e : NULL;
}

uint32_t nfs_export_next(uint32_t id)
{
    for (uint32_t w = id / 64u; w < NFS_EXPORTS / 64u; w++) {   /* 番号 id の後ろ = 位置 id から */
        const uint64_t b = w == id / 64u ? s_used[w] & (~0ull << (id & 63u)) : s_used[w];
        if (b) return w * 64u + (uint32_t)__builtin_ctzll(b) + 1u;
    }
    return 0;
}

uint32_t nfs_export_del_fs(vfs_fs_t fs)
{
    uint32_t n = 0;
    for (uint32_t id = 0; (id = nfs_export_next(id)) != 0;) if (s_exp[id - 1u].fs == fs) n += nfs_export_del(id) == 0;
    return n;
}

int nfs_export_set_root(uint32_t id, vfs_fs_t fs, const vfs_fh_t *root)
{
    nfs_export_t *e = nfs_export_mut(id);
    uint8_t key[16];
    if (e == NULL || vfs_fh_key(fs, key) != 0) return -1;
    nfs_export_edit_begin();
    kmemcpy(e->fh_key, key, 16);
    e->fs = fs;
    e->root = *root;
    s_cfg_gen++;
    nfs_export_edit_end();
    return 0;
}

uint32_t nfs_export_count(void)
{
    uint32_t n = 0;
    for (uint32_t w = 0; w < NFS_EXPORTS / 64u; w++) n += kpopc64(s_used[w]);
    return n;
}
uint32_t nfs_export_cfg_gen(void) { return s_cfg_gen; }

nfs_export_t *nfs_export_mut(uint32_t id)
{
    if (id == 0 || id > NFS_EXPORTS || !s_exp[id - 1u].in_use) return NULL;
    return &s_exp[id - 1u];
}

const nfs_export_t *nfs_export_get(uint32_t id) { return nfs_export_mut(id); }

int nfs_export_allow(int id, const netaddr_t *addr, uint8_t prefix)
{
    nfs_export_t *e = nfs_export_mut((uint32_t)id);
    if (e == NULL || e->nclients >= NFS_EXPORT_CLIENTS) return -1;
    nfs_export_edit_begin();
    nfs_client_rule_t *r = &e->clients[e->nclients++];
    kmemset(r, 0, sizeof(*r));
    if (addr) r->addr = *addr;
    r->prefix = prefix;
    if (addr == NULL) r->prefix = 0;
    nfs_export_edit_end();
    return 0;
}

void nfs_export_clear(void)
{
    nfs_export_edit_begin();
    kmemset(s_exp, 0, sizeof(s_exp));
    kmemset(s_hash, 0, sizeof(s_hash));
    kmemset(s_used, 0, sizeof(s_used));
    s_secmask = 0;
    s_cfg_gen++;
    nfs_export_edit_end();
}

/* 末尾の '/' は無視して比べる(MOUNT の "/ufs/" も "/ufs" と同じ)*/
const nfs_export_t *nfs_export_find(const char *path)
{
    if (path == NULL) return NULL;
    size_t n = kstrnlen(path, 1024);
    while (n > 1 && path[n - 1u] == '/') n--;
    return find_n(path, n);
}

int nfs_export_client_ok(const nfs_export_t *e, const netaddr_t *remote)
{
    if (e == NULL || remote == NULL) return 0;
    for (uint32_t i = 0; i < e->nclients; i++) {
        if (netaddr_in_net(remote, &e->clients[i])) return 1;
    }
    return 0;
}

uint32_t g_nfs_xprtsec_denied;

int nfs_export_tls_ok(const nfs_export_t *e, int tls)
{
    if (e == NULL || !e->xprtsec_tls || tls) return 1;
    __atomic_fetch_add(&g_nfs_xprtsec_denied, 1u, __ATOMIC_RELAXED);
    return 0;
}

uint32_t g_nfs_wrongsec_denied;

static int sec_has(const nfs_export_t *e, uint32_t f)
{
    for (uint32_t i = 0; i < e->nsec; i++) if (e->sec[i] == f) return 1;
    return 0;
}

int nfs_export_sec_ok(const nfs_export_t *e, const rpc_ctx_t *ctx)
{
    if (!nfs_export_tls_ok(e, ctx->tls)) return 0;
    if (e == NULL) return 1;
    uint32_t f = rpc_cred_pseudo(&ctx->cred);
    if (f == RPC_AUTH_NONE) f = RPC_AUTH_SYS;
    if (sec_has(e, f)) return 1;
    __atomic_fetch_add(&g_nfs_wrongsec_denied, 1u, __ATOMIC_RELAXED);
    return 0;
}

int nfs_export_set_sec(nfs_export_t *e, const char *spec)
{
    uint32_t v[4], n = 0;
    const char *p = spec;
    while (*p) {
        const char *q = p;
        while (*q && *q != ':') q++;
        const uint32_t l = (uint32_t)(q - p);
        uint32_t f;
        if (l == 3u && kmemcmp(p, "sys", 3u) == 0) f = RPC_AUTH_SYS;
        else if (l == 4u && kmemcmp(p, "krb5", 4u) == 0) f = RPC_PSEUDO_KRB5;
        else if (l == 5u && kmemcmp(p, "krb5i", 5u) == 0) f = RPC_PSEUDO_KRB5 + 1u;
        else if (l == 5u && kmemcmp(p, "krb5p", 5u) == 0) f = RPC_PSEUDO_KRB5 + 2u;
        else return -1;
        if (n >= 4u) return -1;
        v[n++] = f;
        p = *q ? q + 1 : q;
    }
    if (n == 0) return -1;
    nfs_export_edit_begin();
    e->nsec = n;
    for (uint32_t i = 0; i < n; i++) {
        e->sec[i] = v[i];
        for (uint32_t k = 0; k < 4u; k++) if (s_flv[k] == v[i]) s_secmask |= 1u << k;
    }
    nfs_export_edit_end();
    return 0;
}

static void put_one_secinfo(xdr_enc_t *x, uint32_t f)
{
    static const uint8_t oid[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02 };   /* krb5 */
    if (f == RPC_AUTH_SYS) { xdr_put_u32(x, RPC_AUTH_SYS); return; }
    xdr_put_u32(x, RPC_AUTH_GSS);
    xdr_put_opaque(x, oid, sizeof(oid));
    xdr_put_u32(x, 0);                         /* qop */
    xdr_put_u32(x, f - RPC_PSEUDO_KRB5 + 1u);  /* rpc_gss_svc_t */
}

void nfs_export_put_secinfo(xdr_enc_t *x, const nfs_export_t *e)
{
    if (e != NULL) {
        xdr_put_u32(x, e->nsec);
        for (uint32_t i = 0; i < e->nsec; i++) put_one_secinfo(x, e->sec[i]);
        return;
    }
    /* 擬似の根: 全部のエクスポートの和(一番若い番号のものの順、その後ろにほかで使うもの)*/
    uint32_t v[8], n = 0;
    const uint32_t id = nfs_export_next(0);
    for (uint32_t k = 0; id && k < s_exp[id - 1u].nsec; k++) v[n++] = s_exp[id - 1u].sec[k];
    for (uint32_t k = 0; k < 4u; k++) {
        uint32_t j = 0;
        if (!(s_secmask >> k & 1u)) continue;
        while (j < n && v[j] != s_flv[k]) j++;
        if (j == n) v[n++] = s_flv[k];
    }
    if (n == 0) v[n++] = RPC_AUTH_SYS;
    xdr_put_u32(x, n);
    for (uint32_t i = 0; i < n; i++) put_one_secinfo(x, v[i]);
}

void nfs_export_put_flavors(xdr_enc_t *x, const nfs_export_t *e)
{
    xdr_put_u32(x, e->nsec);
    for (uint32_t i = 0; i < e->nsec; i++) xdr_put_u32(x, e->sec[i]);
}

static void st64(uint8_t *p, uint64_t v) { kst_be32(p, (uint32_t)(v >> 32)); kst_be32(p + 4, (uint32_t)v); }
static uint64_t ld64(const uint8_t *p) { return ((uint64_t)kld_be32(p) << 32) | kld_be32(p + 4); }

static uint64_t fh_mac(const nfs_export_t *e, const uint8_t *p)
{
    uint8_t b[48];
    kmemcpy(b, p, 32);
    st64(b + 32, e->root.ino);
    st64(b + 40, e->root.gen);
    return ksiphash24(e->fh_key, b, sizeof(b));
}

void nfs_fh_encode(uint8_t out[NFS_FH_SIZE], const nfs_export_t *e, const vfs_fh_t *fh)
{
    if (e == NULL) { kmemset(out, 0, NFS_FH_SIZE); return; }   /* 途中でエクスポートが消えた: 通らないハンドル */
    kst_be32(out, NFS_FH_MAGIC);
    kst_be32(out + 4, (NFS_FH_VERSION << 24) | e->id);
    st64(out + 8, fh->fsid);
    st64(out + 16, fh->ino);
    st64(out + 24, fh->gen);
    st64(out + 32, fh_mac(e, out));
}

int nfs_fh_decode(const uint8_t *p, uint32_t len, const nfs_export_t **ep, vfs_fh_t *fh)
{
    if (len != NFS_FH_SIZE || kld_be32(p) != NFS_FH_MAGIC) return -1;
    const uint32_t w = kld_be32(p + 4);
    if (w >> 16 != NFS_FH_VERSION << 8) return -1;
    const nfs_export_t *e = nfs_export_get(w & 0xFFFFu);
    if (e == NULL) return -2;
    if (ld64(p + 32) != fh_mac(e, p) && !g_nfs_test_fh_nomac) { __atomic_fetch_add(&g_nfs_fh_bad_mac, 1u, __ATOMIC_RELAXED); return -2; }
    fh->fsid = ld64(p + 8);
    fh->ino = ld64(p + 16);
    fh->gen = ld64(p + 24);
    /* エクスポートの FS か、その下に mount したスナップショット(読み出し専用。段階 7)*/
    if (fh->fsid != e->root.fsid && !vfs_fsid_ok(e->fs, fh->fsid)) return -2;
    *ep = e;
    return 0;
}

void nfs_export_show(void)
{
    osal_log(OSAL_LOG_INFO, "nfs: エクスポート %u 個(上限 %u)、検査値が違って断ったハンドル %u\n", nfs_export_count(), NFS_EXPORTS, g_nfs_fh_bad_mac);
    uint32_t shown = 0;
    for (uint32_t id = 0; (id = nfs_export_next(id)) != 0 && shown < 16u; shown++) {
        const nfs_export_t *e = &s_exp[id - 1u];
        char sb[64];
        uint32_t so = 0;
        for (uint32_t k = 0; k < e->nsec && so + 8u < sizeof(sb); k++) {
            const char *nm = e->sec[k] == RPC_AUTH_SYS ? "sys" : e->sec[k] == RPC_PSEUDO_KRB5 ? "krb5"
                           : e->sec[k] == RPC_PSEUDO_KRB5 + 1u ? "krb5i" : "krb5p";
            if (k) sb[so++] = ':';
            kstrlcpy(sb + so, nm, sizeof(sb) - so);
            so += kstrnlen(nm, 8);
        }
        sb[so] = 0;
        osal_log(OSAL_LOG_INFO, "nfs: エクスポート %u: %s(FS %u、fsid %llx、根 %llu、%s、%s、anon %u:%u、xprtsec=%s、sec=%s)、許す接続元 %u 件"
                 "(TLS でないので断った %u、資格の強さが足りず断った %u)\n", e->id,
                 e->path, e->fs, (unsigned long long)e->root.fsid, (unsigned long long)e->root.ino, e->ro ? "ro" : "rw",
                 e->root_squash ? "root_squash" : "no_root_squash", e->anon_uid, e->anon_gid,
                 e->xprtsec_tls ? "tls" : "none", sb, e->nclients, g_nfs_xprtsec_denied, g_nfs_wrongsec_denied);
        for (uint32_t k = 0; k < e->nclients; k++) {
            const nfs_client_rule_t *r = &e->clients[k];
            if (r->prefix == 0) osal_log(OSAL_LOG_INFO, "nfs:   *\n");
            else if (r->addr.family == NETADDR_V4)
                osal_log(OSAL_LOG_INFO, "nfs:   %u.%u.%u.%u/%u\n", r->addr.a[0], r->addr.a[1], r->addr.a[2], r->addr.a[3], r->prefix);
            else osal_log(OSAL_LOG_INFO, "nfs:   (IPv6)/%u\n", r->prefix);
        }
    }
}
