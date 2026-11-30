/*=================================================================
 * NFS のエクスポートとファイルハンドル(段階 3)。説明は nfs_export.h。
 * ===============================================================*/
#include "nfs_export.h"
#include "klib.h"
#include "osal.h"

static nfs_export_t s_exp[NFS_EXPORTS];

int nfs_export_add(const char *path, vfs_fs_t fs, const vfs_fh_t *root)
{
    if (path == NULL || path[0] != '/' || kstrnlen(path, NFS_EXPORT_PATH) >= NFS_EXPORT_PATH) return -1;
    if (nfs_export_find(path) != NULL) return -1;
    for (unsigned i = 0; i < NFS_EXPORTS; i++) {
        nfs_export_t *e = &s_exp[i];
        if (e->in_use) continue;
        kmemset(e, 0, sizeof(*e));
        e->in_use = 1;
        e->id = (uint8_t)(i + 1u);
        kstrlcpy(e->path, path, sizeof(e->path));
        e->fs = fs;
        e->root = *root;
        e->root_squash = 1;
        e->anon_uid = 65534u;
        e->anon_gid = 65534u;
        return (int)e->id;
    }
    return -1;
}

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
    nfs_client_rule_t *r = &e->clients[e->nclients++];
    kmemset(r, 0, sizeof(*r));
    if (addr) r->addr = *addr;
    r->prefix = prefix;
    if (addr == NULL) r->prefix = 0;
    return 0;
}

void nfs_export_clear(void) { kmemset(s_exp, 0, sizeof(s_exp)); }

/* 末尾の '/' は無視して比べる(MOUNT の "/ufs/" も "/ufs" と同じ)*/
const nfs_export_t *nfs_export_find(const char *path)
{
    if (path == NULL) return NULL;
    size_t n = kstrnlen(path, 1024);
    while (n > 1 && path[n - 1u] == '/') n--;
    for (unsigned i = 0; i < NFS_EXPORTS; i++) {
        const nfs_export_t *e = &s_exp[i];
        if (!e->in_use) continue;
        const size_t m = kstrnlen(e->path, NFS_EXPORT_PATH);
        if (m == n && kmemcmp(e->path, path, n) == 0) return e;
    }
    return NULL;
}

static int prefix_match(const netaddr_t *a, const netaddr_t *b, unsigned bits)
{
    if (a->family != b->family) return 0;
    const unsigned max = a->family == NETADDR_V4 ? 32u : 128u;
    if (bits > max) bits = max;
    for (unsigned i = 0; i < bits / 8u; i++) if (a->a[i] != b->a[i]) return 0;
    if (bits % 8u) {
        const uint8_t m = (uint8_t)(0xFFu << (8u - bits % 8u));
        if ((a->a[bits / 8u] & m) != (b->a[bits / 8u] & m)) return 0;
    }
    return 1;
}

int nfs_export_client_ok(const nfs_export_t *e, const netaddr_t *remote)
{
    if (e == NULL || remote == NULL) return 0;
    for (uint32_t i = 0; i < e->nclients; i++) {
        const nfs_client_rule_t *r = &e->clients[i];
        if (r->prefix == 0 || prefix_match(&r->addr, remote, r->prefix)) return 1;
    }
    return 0;
}

uint32_t g_nfs_xprtsec_denied;

int nfs_export_tls_ok(const nfs_export_t *e, int tls)
{
    if (e == NULL || !e->xprtsec_tls || tls) return 1;
    g_nfs_xprtsec_denied++;
    return 0;
}

static void st64(uint8_t *p, uint64_t v) { kst_be32(p, (uint32_t)(v >> 32)); kst_be32(p + 4, (uint32_t)v); }
static uint64_t ld64(const uint8_t *p) { return ((uint64_t)kld_be32(p) << 32) | kld_be32(p + 4); }

void nfs_fh_encode(uint8_t out[NFS_FH_SIZE], const nfs_export_t *e, const vfs_fh_t *fh)
{
    kst_be32(out, NFS_FH_MAGIC);
    out[4] = NFS_FH_VERSION;
    out[5] = e->id;
    out[6] = out[7] = 0;
    st64(out + 8, fh->fsid);
    st64(out + 16, fh->ino);
    st64(out + 24, fh->gen);
}

int nfs_fh_decode(const uint8_t *p, uint32_t len, const nfs_export_t **ep, vfs_fh_t *fh)
{
    if (len != NFS_FH_SIZE || kld_be32(p) != NFS_FH_MAGIC || p[4] != NFS_FH_VERSION || p[6] || p[7]) return -1;
    const nfs_export_t *e = nfs_export_get(p[5]);
    if (e == NULL) return -2;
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
    for (unsigned i = 0; i < NFS_EXPORTS; i++) {
        const nfs_export_t *e = &s_exp[i];
        if (!e->in_use) continue;
        osal_log(OSAL_LOG_INFO, "nfs: エクスポート %u: %s(FS %u、fsid %llx、%s、%s、anon %u:%u、xprtsec=%s)、許す接続元 %u 件"
                 "(TLS でないので断った %u)\n", e->id,
                 e->path, e->fs, (unsigned long long)e->root.fsid, e->ro ? "ro" : "rw",
                 e->root_squash ? "root_squash" : "no_root_squash", e->anon_uid, e->anon_gid,
                 e->xprtsec_tls ? "tls" : "none", e->nclients, g_nfs_xprtsec_denied);
        for (uint32_t k = 0; k < e->nclients; k++) {
            const nfs_client_rule_t *r = &e->clients[k];
            if (r->prefix == 0) osal_log(OSAL_LOG_INFO, "nfs:   *\n");
            else if (r->addr.family == NETADDR_V4)
                osal_log(OSAL_LOG_INFO, "nfs:   %u.%u.%u.%u/%u\n", r->addr.a[0], r->addr.a[1], r->addr.a[2], r->addr.a[3], r->prefix);
            else osal_log(OSAL_LOG_INFO, "nfs:   (IPv6)/%u\n", r->prefix);
        }
    }
}
