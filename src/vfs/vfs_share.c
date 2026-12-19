/*
 * 共有の予約を所有者で判定する(段階 13.3)。説明は vfs_share.h。
 *
 * この表は所有者が持つ「相方の客の予約」だけ。(ファイル, 持ち主) に 1 つで、ファイルのハッシュの鎖に掛ける。
 * 空きは鎖(s_free)。
 */
#include "vfs.h"
#include "vfs_fwd.h"
#include "vfs_share.h"
#include "klib.h"
#include "osal.h"

#define NIL 0xFFFFFFFFu

typedef struct {
    vfs_lkey_t key;
    uint64_t   owner;
    uint32_t   access, deny;
    uint32_t   next;          /* 鎖(使っていれば同じハッシュ、空きなら空きの鎖)*/
    uint32_t   used;
    uint64_t   t_recall;      /* NFS4DD: 最後に呼び戻しを頼んだ時(0 = まだ)*/
} sh_t;

static sh_t     s_sh[VFS_SHARES];
static uint32_t s_head[VFS_SHARE_HASH];
static uint32_t s_free = NIL, s_n;
static int      s_inited;
static struct { uint64_t tag; int (*fn)(const vfs_lkey_t *, uint32_t, uint32_t); } s_check[4];
static int  (*s_dlg_allow)(const vfs_lkey_t *k, uint32_t dtype);
static void (*s_dlg_recall)(const vfs_lkey_t *k, uint32_t access);
static uint32_t (*s_smb_allow)(const vfs_lkey_t *k, uint32_t want);
static void (*s_smb_recall)(const vfs_lkey_t *k, uint32_t flags);
static void (*s_smb_wrote)(const vfs_lkey_t *k);
static void (*s_dir_recall)(const vfs_lkey_t *k);
static uint64_t s_dd_recalls;

static uint32_t hash(const vfs_lkey_t *k)
{
    uint64_t h = (k->fsid * 0x9E3779B97F4A7C15ull) ^ (k->ino * 0xC2B2AE3D27D4EB4Full);
    return (uint32_t)(h >> 40) & (VFS_SHARE_HASH - 1u);
}

static void init(void)
{
    if (s_inited) return;
    for (uint32_t i = 0; i < VFS_SHARE_HASH; i++) s_head[i] = NIL;
    s_free = NIL;
    for (uint32_t i = VFS_SHARES; i-- > 0;) { s_sh[i].used = 0; s_sh[i].next = s_free; s_free = i; }
    s_n = 0;
    s_inited = 1;
}

void vfs_share_clear(void)
{
    s_inited = 0;
    init();
}

uint32_t vfs_share_count(void) { return s_n; }

void vfs_share_show(void)
{
    uint32_t n = 0;
    if (!s_inited) return;
    for (uint32_t h = 0; h < VFS_SHARE_HASH && n < 16u; h++)
        for (uint32_t i = s_head[h]; i != NIL && n < 16u; i = s_sh[i].next, n++)
            osal_log(OSAL_LOG_INFO, "vfs-share: [%u] ino %llu 持ち主 %016llx access %x deny %x\n", i, (unsigned long long)s_sh[i].key.ino,
                     (unsigned long long)s_sh[i].owner, s_sh[i].access, s_sh[i].deny);
}

void vfs_share_set_check(uint64_t tag, int (*fn)(const vfs_lkey_t *k, uint32_t access, uint32_t deny))
{
    for (uint32_t i = 0; i < 4u; i++)
        if (s_check[i].fn == NULL || s_check[i].tag == tag) { s_check[i].tag = tag; s_check[i].fn = fn; return; }
}

int vfs_share_remote(const vfs_lkey_t *k) { return vfs_fwd_fsid_fs(k->fsid) >= 0; }

void vfs_share_set_deleg(int (*allow)(const vfs_lkey_t *k, uint32_t dtype), void (*recall)(const vfs_lkey_t *k, uint32_t access))
{
    s_dlg_allow = allow;
    s_dlg_recall = recall;
}

void vfs_share_set_smb(uint32_t (*allow)(const vfs_lkey_t *k, uint32_t want), void (*recall)(const vfs_lkey_t *k, uint32_t flags),
                       void (*wrote)(const vfs_lkey_t *k))
{
    s_smb_allow = allow;
    s_smb_recall = recall;
    s_smb_wrote = wrote;
}

void vfs_share_set_dir(void (*recall)(const vfs_lkey_t *k)) { s_dir_recall = recall; }

#define DD_RESEND_US 100000u   /* 呼び戻しを頼み直す間隔(頼みと所有者の答えが行き違ったときのため)*/
int vfs_share_peer_dir_gate(uint64_t fsid, uint64_t ino)
{
    if (!s_inited || s_n == 0) return 0;
    const vfs_lkey_t k = { fsid, ino };
    int n = 0;
    for (uint32_t i = s_head[hash(&k)]; i != NIL; i = s_sh[i].next) {
        sh_t *s = &s_sh[i];
        if (s->key.fsid != fsid || s->key.ino != ino || VFS_SOWN_TAG(s->owner) != VFS_SOWN_NFS4DD) continue;
        n++;
        if (s->t_recall == 0 || get_us_from(s->t_recall) >= DD_RESEND_US) {
            s->t_recall = timer_now();
            if (s->t_recall == 0) s->t_recall = 1;
            s_dd_recalls++;
            vfs_fwd_recall_send(fsid, ino, VFS_SHARE_RECALL_DIR);
            break;   /* 1 回の頼みで相方はそのディレクトリの全部を呼び戻す */
        }
    }
    return n != 0;
}

void vfs_share_recall_local(const vfs_lkey_t *k, uint32_t access)
{
    if (access & VFS_SHARE_RECALL_SMB) { if (s_smb_recall) s_smb_recall(k, access & ~VFS_SHARE_RECALL_SMB); return; }
    if (access & VFS_SHARE_RECALL_DIR) { if (s_dir_recall) s_dir_recall(k); return; }
    if (s_dlg_recall) s_dlg_recall(k, access);
}

void vfs_share_peer_wrote(const vfs_lkey_t *k) { if (s_smb_wrote) s_smb_wrote(k); }

uint32_t vfs_share_peer_list(const vfs_lkey_t *k, uint64_t tag, uint64_t *owner, uint32_t *access, uint32_t max)
{
    uint32_t n = 0;
    if (!s_inited || s_n == 0) return 0;
    for (uint32_t i = s_head[hash(k)]; i != NIL && n < max; i = s_sh[i].next) {
        const sh_t *s = &s_sh[i];
        if (s->key.fsid != k->fsid || s->key.ino != k->ino || VFS_SOWN_TAG(s->owner) != tag) continue;
        if (owner) owner[n] = s->owner;
        if (access) access[n] = s->access;
        n++;
    }
    return n;
}

int vfs_share_peer_deleg_conflict(const vfs_lkey_t *k, uint32_t access)
{
    if (!s_inited || s_n == 0) return 0;
    for (uint32_t i = s_head[hash(k)]; i != NIL; i = s_sh[i].next) {
        const sh_t *s = &s_sh[i];
        if (s->key.fsid != k->fsid || s->key.ino != k->ino || VFS_SOWN_TAG(s->owner) != VFS_SOWN_NFS4D) continue;
        /* 読みの delegation には書きの open、書きの delegation には何でも */
        if (s->access == 2u || (access & 2u)) { vfs_fwd_recall_send(k->fsid, k->ino, access); return 1; }
    }
    return 0;
}

int vfs_share_peer_blocks_deleg(const vfs_lkey_t *k, uint32_t dtype)
{
    if (!s_inited || s_n == 0) return 0;
    for (uint32_t i = s_head[hash(k)]; i != NIL; i = s_sh[i].next) {
        const sh_t *s = &s_sh[i];
        if (s->key.fsid != k->fsid || s->key.ino != k->ino) continue;
        const uint64_t tag = VFS_SOWN_TAG(s->owner);
        if (tag == VFS_SOWN_NFS4 && (dtype == 2u || (s->access & 2u))) return 1;    /* 相方の客の open */
        if (tag == VFS_SOWN_NFS4D && (dtype == 2u || s->access == 2u)) return 1;   /* 相方の客の delegation */
    }
    return 0;
}

static uint32_t find(const vfs_lkey_t *k, uint64_t owner, uint32_t **link)
{
    uint32_t *l = &s_head[hash(k)];
    for (uint32_t i = *l; i != NIL; l = &s_sh[i].next, i = *l) {
        const sh_t *s = &s_sh[i];
        if (s->owner == owner && s->key.fsid == k->fsid && s->key.ino == k->ino) { if (link) *link = l; return i; }
    }
    return NIL;
}

static void drop(uint32_t *link, uint32_t i)
{
    *link = s_sh[i].next;
    s_sh[i].used = 0;
    s_sh[i].next = s_free;
    s_free = i;
    s_n--;
}

static int peer_conflict(const vfs_lkey_t *k, uint64_t tag, uint32_t access, uint32_t deny, uint64_t except)
{
    if (!s_inited || s_n == 0) return 0;
    for (uint32_t i = s_head[hash(k)]; i != NIL; i = s_sh[i].next) {
        const sh_t *s = &s_sh[i];
        if (s->key.fsid != k->fsid || s->key.ino != k->ino || s->owner == except || VFS_SOWN_TAG(s->owner) != tag) continue;
        if ((s->deny & access) || (s->access & deny)) return 1;
    }
    return 0;
}

int vfs_share_peer_conflict(const vfs_lkey_t *k, uint64_t tag, uint32_t access, uint32_t deny)
{
    return peer_conflict(k, tag, access, deny, NIL);
}

int vfs_share_submit(vfs_op_t *op)
{
    const int fs = vfs_fwd_fsid_fs(op->fh.fsid);
    if (fs < 0) return -VFS_EINVAL;
    op->type = VFS_OP_SHARE;
    return vfs_submit((vfs_fs_t)fs, op);
}

void vfs_share_send(const vfs_lkey_t *k, uint64_t owner, uint32_t access, uint32_t deny)
{
    vfs_fwd_post(k->fsid, k->ino, VFS_OP_SHARE, owner, access | (deny << 8), 0, 0);
}

void vfs_share_clear_send(uint64_t tag) { vfs_fwd_post_all(VFS_OP_SHARE, tag, VFS_SHARE_CLEAR); }

void vfs_share_exec(vfs_op_t *op)
{
    init();
    const vfs_lkey_t k = { op->fh.fsid, op->fh.ino };
    const uint64_t owner = op->lk_owner, tag = VFS_SOWN_TAG(owner);
    if (op->lk_type == VFS_SHARE_CLEAR) {   /* 相方の客の tag の予約を全部外す */
        for (uint32_t h = 0; h < VFS_SHARE_HASH; h++)
            for (uint32_t *l = &s_head[h]; *l != NIL;) {
                const uint32_t i = *l;
                const uint64_t t = VFS_SOWN_TAG(s_sh[i].owner);   /* NFSv4 の再起動は delegation の分も */
                if ((t == tag || (tag == VFS_SOWN_NFS4 && (t == VFS_SOWN_NFS4D || t == VFS_SOWN_NFS4DD)) || (tag == VFS_SOWN_SMB && t == VFS_SOWN_SMBL)) &&
                    (s_sh[i].owner & VFS_LOWN_PEER)) drop(l, i);
                else l = &s_sh[i].next;
            }
        op->status = VFS_OK;
        return;
    }
    const uint32_t access = op->lk_type & 0xFFu, deny = (op->lk_type >> 8) & 0xFFu;
    const uint32_t want_dlg = (op->lk_type >> VFS_SHARE_DLG_SH) & 0xFu;
    op->count = 0;
    uint32_t *link = NULL;
    const uint32_t me = find(&k, owner, &link);
    if ((tag == VFS_SOWN_NFS4D || tag == VFS_SOWN_SMBL || tag == VFS_SOWN_NFS4DD) && access != 0) {   /* 相方の客の delegation / リースを置く(照らすのは渡す前に済んでいる)*/
        /* ディレクトリの delegation: 所有者の側で門を通って変えている途中なら渡させない(変更が後から入る)*/
        if (tag == VFS_SOWN_NFS4DD && me == NIL && vfs_dir_busy(k.fsid, k.ino)) { op->status = VFS_EBUSY; return; }
        uint32_t i = me;
        if (i == NIL) {
            if (s_free == NIL) { op->status = VFS_ENOLCK; return; }
            i = s_free;
            s_free = s_sh[i].next;
            s_sh[i].key = k;
            s_sh[i].owner = owner;
            s_sh[i].used = 1;
            uint32_t *h = &s_head[hash(&k)];
            s_sh[i].next = *h;
            *h = i;
            s_n++;
        }
        if (me == NIL) s_sh[i].t_recall = 0;
        s_sh[i].access = access;
        s_sh[i].deny = 0;
        op->status = VFS_OK;
        return;
    }
    if (access == 0) {   /* 外す */
        if (me != NIL) drop(link, me);
        op->status = VFS_OK;
        return;
    }
    /* 弱める(今の合格の部分集合)は照らさない(OPEN_DOWNGRADE。衝突は起きえない)*/
    const int weaker = me != NIL && !(access & ~s_sh[me].access) && !(deny & ~s_sh[me].deny);
    if (!weaker) {
        for (uint32_t i = 0; i < 4u; i++) {
            if (s_check[i].fn == NULL || s_check[i].tag != tag) continue;
            const int r = s_check[i].fn(&k, access, deny);
            if (r) { op->status = r == 2 ? VFS_EBUSY : VFS_EAGAIN; return; }
        }
        if (peer_conflict(&k, tag, access, deny, owner)) { op->status = VFS_EAGAIN; return; }
    }
    uint32_t i = me;
    if (i == NIL) {
        if (s_free == NIL) { op->status = VFS_ENOLCK; return; }
        i = s_free;
        s_free = s_sh[i].next;
        sh_t *s = &s_sh[i];
        s->key = k;
        s->owner = owner;
        s->used = 1;
        uint32_t *h = &s_head[hash(&k)];
        s->next = *h;
        *h = i;
        s_n++;
    }
    s_sh[i].access = access;
    s_sh[i].deny = deny;
    op->status = VFS_OK;
    /* 段階 13.3: 相方の客へ delegation を渡してよいか(自分の客の open / delegation と照らす)。よければ表に置いて種類を返す */
    /* SMB(段階 13.3): 相方の客へ与えてよいリース / oplock の状態。0 でなければ表に置く(持ち主の番号は op->off)*/
    if (want_dlg && tag == VFS_SOWN_SMB) {
        /* 所有者で SMB を動かしていなければ、所有者の客の SMB の開きも持ち主も無いので、求めたものを認める */
        const uint32_t cap = (s_smb_allow ? s_smb_allow(&k, want_dlg) : want_dlg) & 7u;
        if (cap) {
            vfs_op_t d;
            kmemset(&d, 0, sizeof(d));
            d.fh = op->fh;
            d.lk_owner = VFS_SOWN_SMBL | VFS_LOWN_PEER | (op->off & ((1ull << 56) - 1u));
            uint32_t *l2 = NULL;
            const uint32_t j = find(&k, d.lk_owner, &l2);
            d.lk_type = cap | (j != NIL ? s_sh[j].access : 0u);   /* 同じリースの前の開きの分は残す(相方が送り直す)*/
            vfs_share_exec(&d);
            if (d.status == VFS_OK) op->count = cap;
        }
        return;
    }
    if (want_dlg && tag == VFS_SOWN_NFS4 && s_dlg_allow && s_dlg_allow(&k, want_dlg & 3u)) {
        vfs_op_t d;
        kmemset(&d, 0, sizeof(d));
        d.fh = op->fh;
        d.lk_owner = VFS_SOWN_NFS4D | VFS_LOWN_PEER | (op->off & 0xFFFFFFFFu);
        d.lk_type = want_dlg;
        vfs_share_exec(&d);
        if (d.status == VFS_OK) op->count = want_dlg;
    }
}
