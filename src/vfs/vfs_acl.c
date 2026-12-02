/*=================================================================
 * ACL の共通の部品。説明は vfs_acl.h。
 * ===============================================================*/
#include "vfs_acl.h"
#include "klib.h"

int vfs_cred_in_group(const vfs_cred_t *c, uint32_t gid)
{
    if (c == NULL || c->gid == gid) return 1;
    for (uint32_t i = 0; i < c->ngids && i < VFS_CRED_GIDS; i++) if (c->gids[i] == gid) return 1;
    return 0;
}

uint32_t vfs_acl_allowed(const vfs_ace_t *a, uint32_t n, const vfs_cred_t *c, uint32_t uid, uint32_t gid, uint32_t need)
{
    uint32_t allowed = 0, decided = 0;
    for (uint32_t i = 0; i < n && decided != need; i++) {
        const vfs_ace_t *e = &a[i];
        if (e->type > VFS_ACE_DENY || (e->flag & VFS_ACEF_INHERIT_ONLY)) continue;
        int m;
        switch (e->who) {
        case VFS_ACE_WHO_OWNER: m = c->uid == uid; break;
        case VFS_ACE_WHO_GROUP: m = vfs_cred_in_group(c, gid); break;
        case VFS_ACE_WHO_EVERYONE: m = 1; break;
        default: m = (e->flag & VFS_ACEF_GROUP) ? vfs_cred_in_group(c, e->id) : c->uid == e->id; break;
        }
        if (!m) continue;
        const uint32_t bits = e->mask & need & ~decided;
        if (e->type == VFS_ACE_ALLOW) allowed |= bits;
        decided |= bits;
    }
    return allowed;
}

uint32_t vfs_acl_inherit(const vfs_ace_t *parent, uint32_t n, int dir, vfs_ace_t *out, uint32_t cap)
{
    const uint8_t inh = VFS_ACEF_FILE_INHERIT | VFS_ACEF_DIR_INHERIT | VFS_ACEF_NO_PROPAGATE | VFS_ACEF_INHERIT_ONLY;
    uint32_t k = 0;
    for (uint32_t i = 0; i < n && k < cap; i++) {
        const vfs_ace_t *e = &parent[i];
        if (e->type > VFS_ACE_ALARM) continue;
        vfs_ace_t x = *e;
        if (!dir) {
            /* ファイル: FILE_INHERIT のものを、継承の旗を落として効く ACE に */
            if (!(e->flag & VFS_ACEF_FILE_INHERIT)) continue;
            x.flag = (uint8_t)((e->flag & ~inh) | VFS_ACEF_INHERITED);
        } else if (e->flag & VFS_ACEF_DIR_INHERIT) {
            /* ディレクトリ: DIR_INHERIT は効く ACE に。NO_PROPAGATE でなければ孫へも続ける */
            x.flag = (uint8_t)((e->flag & VFS_ACEF_NO_PROPAGATE) ? ((e->flag & ~inh) | VFS_ACEF_INHERITED)
                                                                  : ((e->flag & ~VFS_ACEF_INHERIT_ONLY) | VFS_ACEF_INHERITED));
        } else if (e->flag & VFS_ACEF_FILE_INHERIT) {
            /* ディレクトリ: FILE_INHERIT だけのものは、中のファイルへ渡すためだけに持つ(INHERIT_ONLY)*/
            if (e->flag & VFS_ACEF_NO_PROPAGATE) continue;
            x.flag = (uint8_t)(e->flag | VFS_ACEF_INHERIT_ONLY | VFS_ACEF_INHERITED);
        } else {
            continue;
        }
        out[k++] = x;
    }
    return k;
}
