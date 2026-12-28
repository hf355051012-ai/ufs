/*=================================================================
 * SMB の共有の表(段階 17.2)。説明は smb_share.h。freestanding(klib だけ)。
 * ===============================================================*/
#include "smb_share.h"
#include "klib.h"
#include "osal.h"

static smb_share_t s_share[SMB_SHARES];
static uint16_t    s_hash[SMB_SHARES];
static uint64_t    s_used[SMB_SHARES / 64u];
static uint32_t    s_gen;

static inline uint8_t lc(char c) { return (uint8_t)(c >= 'A' && c <= 'Z' ? c + 32 : c); }

static uint32_t name_hash(const char *n)
{
    uint32_t h = 2166136261u;
    for (; *n; n++) h = (h ^ lc(*n)) * 16777619u;
    return (h ^ (h >> 15)) % SMB_SHARES;
}

static int name_eq(const char *a, const char *b)
{
    while (*a && lc(*a) == lc(*b)) { a++; b++; }
    return lc(*a) == lc(*b);
}

static void unlink_name(uint32_t i)
{
    uint16_t *p = &s_hash[s_share[i].bkt];
    while (*p && *p != i + 1u) p = &s_share[*p - 1u].hnext;
    if (*p) *p = s_share[i].hnext;
}

int smb_share_find(const char *name)
{
    if (name == NULL || kstrnlen(name, SMB_SHARE_NAME) >= SMB_SHARE_NAME) return -1;
    for (uint32_t c = s_hash[name_hash(name)]; c; c = s_share[c - 1u].hnext)
        if (s_share[c - 1u].in_use && name_eq(s_share[c - 1u].name, name)) return (int)(c - 1u);
    return -1;
}

int smb_share_add(const char *name, vfs_fs_t fs, const vfs_fh_t *root)
{
    if (name == NULL || name[0] == 0 || kstrnlen(name, SMB_SHARE_NAME) >= SMB_SHARE_NAME || smb_share_find(name) >= 0) return -1;
    for (const char *p = name; *p; p++) if (*p == '\\' || *p == '/' || (uint8_t)*p < 0x20u) return -1;
    for (uint32_t w = 0; w < SMB_SHARES / 64u; w++) {
        if (s_used[w] == ~0ull) continue;
        const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(~s_used[w]);
        smb_share_t *s = &s_share[i];
        unlink_name(i);
        kmemset(s, 0, sizeof(*s));
        kstrlcpy(s->name, name, sizeof(s->name));
        s->fs = fs;
        if (root) s->root = *root;
        s->gen = ++s_gen;
        s->bkt = (uint16_t)name_hash(name);
        s->hnext = s_hash[s->bkt];
        __atomic_store_n(&s_hash[s->bkt], (uint16_t)(i + 1u), __ATOMIC_RELEASE);
        s_used[w] |= 1ull << (i & 63u);
        __atomic_store_n(&s->in_use, 1, __ATOMIC_RELEASE);
        return (int)i;
    }
    return -1;
}

smb_share_t *smb_share_get(int id) { return id >= 0 && id < (int)SMB_SHARES && s_share[id].in_use ? &s_share[id] : NULL; }

int smb_share_del(int id)
{
    smb_share_t *s = smb_share_get(id);
    if (s == NULL || s->ipc) return -1;
    __atomic_store_n(&s->in_use, 0, __ATOMIC_RELEASE);
    s_used[(uint32_t)id / 64u] &= ~(1ull << ((uint32_t)id & 63u));
    return 0;
}

uint32_t smb_share_del_fs(vfs_fs_t fs)
{
    uint32_t n = 0;
    for (uint32_t w = 0; w < SMB_SHARES / 64u; w++)
        for (uint64_t b = s_used[w]; b; b &= b - 1u) {
            const int i = (int)(w * 64u + (uint32_t)__builtin_ctzll(b));
            if (s_share[i].in_use && !s_share[i].ipc && s_share[i].fs == fs) n += smb_share_del(i) == 0;
        }
    return n;
}

int smb_share_allow(int id, const netaddr_t *addr, uint8_t prefix)
{
    smb_share_t *s = smb_share_get(id);
    if (s == NULL || addr == NULL || s->nclients >= SMB_SHARE_CLIENTS) return -1;
    s->clients[s->nclients] = (netaddr_net_t){ *addr, prefix };
    s->nclients++;
    return 0;
}

int smb_share_client_ok(const smb_share_t *s, uint32_t ip)
{
    if (s->nclients == 0) return 1;
    const netaddr_t a = netaddr_v4(ip);
    for (uint32_t i = 0; i < s->nclients; i++) if (netaddr_in_net(&a, &s->clients[i])) return 1;
    return 0;
}

uint32_t smb_share_count(void)
{
    uint32_t n = 0;
    for (uint32_t w = 0; w < SMB_SHARES / 64u; w++) n += kpopc64(s_used[w]);
    return n;
}

void smb_share_show(void)
{
    uint32_t n = 0;
    osal_log(OSAL_LOG_INFO, "smb: 共有 %u 個(上限 %u)\n", smb_share_count(), SMB_SHARES);
    for (uint32_t i = 0; i < SMB_SHARES && n < 16u; i++) {
        const smb_share_t *s = &s_share[i];
        if (!s->in_use) continue;
        n++;
        osal_log(OSAL_LOG_INFO, "smb:   %u: %s(FS %u、根 %llu、%s%s%s、許す接続元 %u 件)\n", i, s->name, s->fs, (unsigned long long)s->root.ino,
                 s->ipc ? "IPC" : s->ro ? "ro" : "rw", s->encrypt ? "、暗号" : "", "", s->nclients);
    }
}
