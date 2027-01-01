/*
 * 共有の予約を所有者で判定する(段階 13.3)。説明は vfs_share.h。
 *
 * この表は所有者が持つ「相方の客の予約」だけ。(ファイル, 持ち主) に 1 つで、ファイルのハッシュの鎖に掛ける。
 * 段階 29.4: 鎖の頭は区画ごと(vfs_part.h)、空きは kpool。どの操作もファイルで決まるので、そのファイルの区画だけを触る。全部を見るのは
 * VFS_SHARE_CLEAR(相方のプロトコルの再起動)だけ。段階 29.5c: ここの関数が区画のロックを取る。
 */
#include "vfs_undo.h"   /* 一番初めに(書き込みの記録。段階 29.6a)*/
#include "vfs.h"
#include "vfs_fwd.h"
#include "vfs_share.h"
#include "vfs_part.h"
#include "kpool.h"
#include "klib.h"
#include "osal.h"

#define NONE VFS_SHARES   /* 番号: 無い */

typedef struct {
    vfs_lkey_t key;
    uint64_t   owner;
    uint32_t   access, deny;
    uint32_t   next;          /* 同じハッシュの鎖(番号 + 1。0 = 終わり)*/
    uint32_t   grp;           /* 組の番号 + 1(0 = 使っていない)*/
    uint64_t   t_recall;      /* NFS4DD: 最後に呼び戻しを頼んだ時(0 = まだ)*/
} sh_t;

static sh_t     s_sh[VFS_SHARES];
#define s_sh VU_ST(s_sh)
static uint16_t s_head[VPART_MAX][VFS_SHARE_HASH];
static uint64_t s_used[VFS_SHARES / 64u];
static struct { uint32_t n __attribute__((aligned(64))); } s_pn[VPART_MAX];   /* 区画ごとの数(その区画のコアだけが書く。0 なら鎖を見ない)*/
static int      s_inited;
#define s_inited VU_ST(s_inited)
_Static_assert(VFS_SHARES % 64u == 0u && VFS_SHARES < 0xFFFFu, "番号 + 1 が 16 ビットに入ること");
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

static uint16_t *head_of(const vfs_lkey_t *k) { return &s_head[vpart_file(k)][hash(k)]; }
/* そのファイルの鎖の頭(番号 + 1)。区画に 1 つも無ければ 0 */
static uint32_t first(const vfs_lkey_t *k)
{
    const uint32_t p = vpart_file(k);
    return s_pn[p].n ? s_head[p][hash(k)] : 0u;
}

/* 組 g を渡す(vfs_part.h)*/
static void share_move(uint32_t kind, uint32_t g, uint32_t from, uint32_t to)
{
    if (kind != VPART_FILE || s_pn[from].n == 0) return;
    for (uint32_t w = 0; w < VFS_SHARES / 64u; w++)
        for (uint64_t m = s_used[w]; m; m &= m - 1u) {
            const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(m);
            sh_t *s = &s_sh[i];
            if (s->grp != g + 1u) continue;
            uint16_t *l = &s_head[from][hash(&s->key)];
            if (*l == i + 1u) *l = (uint16_t)s->next;
            else {
                uint32_t j = *l;
                while (s_sh[j - 1u].next != i + 1u) j = s_sh[j - 1u].next;
                s_sh[j - 1u].next = s->next;
            }
            l = &s_head[to][hash(&s->key)];
            s->next = *l;
            *l = (uint16_t)(i + 1u);
            s_pn[from].n--;
            s_pn[to].n++;
        }
}

static void init(void)
{
    if (s_inited) return;
    (void)vpart_on_move(share_move);
    s_inited = 1;   /* 表は 0 で埋まっている */
}

void vfs_share_clear(void)
{
    init();
    vsec_excl_begin();
    for (uint32_t p = 0; p < vpart_n(); p++) kmemset(s_head[p], 0, sizeof(s_head[p]));
    kmemset(s_pn, 0, sizeof(s_pn));
    kmemset(s_used, 0, sizeof(s_used));
    for (uint32_t i = 0; i < VFS_SHARES; i++) s_sh[i].grp = 0;
    vfs_dir_deleg_clear(VFS_DD_PEER);
    vsec_excl_end();
}

uint32_t vfs_share_count(void)
{
    uint32_t n = 0;
    for (uint32_t p = 0; p < VPART_MAX; p++) n += s_pn[p].n;
    return n;
}

void vfs_share_show(void)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < VFS_SHARES && n < 16u; i++) {
        if (s_sh[i].grp == 0) continue;
        n++;
        osal_log(OSAL_LOG_INFO, "vfs-share: [%u] ino %llu 持ち主 %016llx access %x deny %x\n", i, (unsigned long long)s_sh[i].key.ino,
                 (unsigned long long)s_sh[i].owner, s_sh[i].access, s_sh[i].deny);
    }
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
    const vfs_lkey_t k = { fsid, ino };
    int n = 0;
    if (s_pn[vpart_file(&k)].n == 0u) return 0;
    const uint32_t lp = vpart_flock(&k);
    for (uint32_t c = first(&k); c; c = s_sh[c - 1u].next) {
        sh_t *s = &s_sh[c - 1u];
        if (s->key.fsid != fsid || s->key.ino != ino || VFS_SOWN_TAG(s->owner) != VFS_SOWN_NFS4DD) continue;
        n++;
        if (s->t_recall == 0 || get_us_from(s->t_recall) >= DD_RESEND_US) {
            s->t_recall = timer_now();
            if (s->t_recall == 0) s->t_recall = 1;
            __atomic_fetch_add(&s_dd_recalls, 1u, __ATOMIC_RELAXED);
            vfs_fwd_recall_send(fsid, ino, VFS_SHARE_RECALL_DIR);
            break;   /* 1 回の頼みで相方はそのディレクトリの全部を呼び戻す */
        }
    }
    vpart_funlock(lp);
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
    const uint32_t lp = vpart_flock(k);
    for (uint32_t c = first(k); c && n < max; c = s_sh[c - 1u].next) {
        const sh_t *s = &s_sh[c - 1u];
        if (s->key.fsid != k->fsid || s->key.ino != k->ino || VFS_SOWN_TAG(s->owner) != tag) continue;
        if (owner) owner[n] = s->owner;
        if (access) access[n] = s->access;
        n++;
    }
    vpart_funlock(lp);
    return n;
}

int vfs_share_peer_deleg_conflict(const vfs_lkey_t *k, uint32_t access)
{
    int r = 0;
    if (s_pn[vpart_file(k)].n == 0u) return 0;
    const uint32_t lp = vpart_flock(k);
    for (uint32_t c = first(k); c; c = s_sh[c - 1u].next) {
        const sh_t *s = &s_sh[c - 1u];
        if (s->key.fsid != k->fsid || s->key.ino != k->ino || VFS_SOWN_TAG(s->owner) != VFS_SOWN_NFS4D) continue;
        /* 読みの delegation には書きの open、書きの delegation には何でも */
        if (s->access == 2u || (access & 2u)) { vfs_fwd_recall_send(k->fsid, k->ino, access); r = 1; break; }
    }
    vpart_funlock(lp);
    return r;
}

int vfs_share_peer_blocks_deleg(const vfs_lkey_t *k, uint32_t dtype)
{
    int r = 0;
    const uint32_t lp = vpart_flock(k);
    for (uint32_t c = first(k); c && !r; c = s_sh[c - 1u].next) {
        const sh_t *s = &s_sh[c - 1u];
        if (s->key.fsid != k->fsid || s->key.ino != k->ino) continue;
        const uint64_t tag = VFS_SOWN_TAG(s->owner);
        if (tag == VFS_SOWN_NFS4 && (dtype == 2u || (s->access & 2u))) r = 1;    /* 相方の客の open */
        if (tag == VFS_SOWN_NFS4D && (dtype == 2u || s->access == 2u)) r = 1;   /* 相方の客の delegation */
    }
    vpart_funlock(lp);
    return r;
}

/* 番号(無ければ NONE)*/
static uint32_t find(const vfs_lkey_t *k, uint64_t owner)
{
    for (uint32_t c = first(k); c; c = s_sh[c - 1u].next) {
        const sh_t *s = &s_sh[c - 1u];
        if (s->owner == owner && s->key.fsid == k->fsid && s->key.ino == k->ino) return c - 1u;
    }
    return NONE;
}

/* 新しい項目を取って鎖の頭に入れる(access / deny は呼ぶ側)。NONE = 一杯 */
static uint32_t add(const vfs_lkey_t *k, uint64_t owner)
{
    const uint32_t p = vpart_file(k);
    const uint32_t i = kpool_take(s_used, VFS_SHARES, vpart_from(p, VFS_SHARES / 64u));
    if (i == NONE) return NONE;
    sh_t *s = &s_sh[i];
    s->key = *k;
    s->owner = owner;
    s->t_recall = 0;
    uint16_t *h = head_of(k);
    s->next = *h;
    *h = (uint16_t)(i + 1u);
    s_pn[p].n++;
    s->grp = vpart_kgrp(k) + 1u;
    if (VFS_SOWN_TAG(owner) == VFS_SOWN_NFS4DD) { vundo_split(); vfs_dir_deleg(VFS_DD_PEER, k->fsid, k->ino, 1); }
    return i;
}

static void drop(uint32_t i)
{
    sh_t *s = &s_sh[i];
    const uint32_t p = vpart_own(VPART_FILE, s->grp - 1u);
    uint16_t *h = &s_head[p][hash(&s->key)];
    if (*h == i + 1u) *h = (uint16_t)s->next;
    else {
        uint32_t j = *h;
        while (s_sh[j - 1u].next != i + 1u) j = s_sh[j - 1u].next;
        s_sh[j - 1u].next = s->next;
    }
    s_pn[p].n--;
    if (VFS_SOWN_TAG(s->owner) == VFS_SOWN_NFS4DD) { vundo_split(); vfs_dir_deleg(VFS_DD_PEER, s->key.fsid, s->key.ino, -1); }
    s->grp = 0;
    kpool_put(s_used, i);
}

static int peer_conflict(const vfs_lkey_t *k, uint64_t tag, uint32_t access, uint32_t deny, uint64_t except)
{
    for (uint32_t c = first(k); c; c = s_sh[c - 1u].next) {
        const sh_t *s = &s_sh[c - 1u];
        if (s->key.fsid != k->fsid || s->key.ino != k->ino || s->owner == except || VFS_SOWN_TAG(s->owner) != tag) continue;
        if ((s->deny & access) || (s->access & deny)) return 1;
    }
    return 0;
}

int vfs_share_peer_conflict(const vfs_lkey_t *k, uint64_t tag, uint32_t access, uint32_t deny)
{
    const uint32_t lp = vpart_flock(k);
    const int r = peer_conflict(k, tag, access, deny, ~0ull);
    vpart_funlock(lp);
    return r;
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

static void share_exec(vfs_op_t *op)
{
    const vfs_lkey_t k = { op->fh.fsid, op->fh.ino };
    const uint64_t owner = op->lk_owner, tag = VFS_SOWN_TAG(owner);
    if (op->lk_type == VFS_SHARE_CLEAR) {   /* 相方の客の tag の予約を全部外す(独占の中)*/
        for (uint32_t w = 0; w < VFS_SHARES / 64u; w++)
            for (uint64_t m = s_used[w]; m; m &= m - 1u) {
                const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(m);
                const uint64_t t = VFS_SOWN_TAG(s_sh[i].owner);   /* NFSv4 の再起動は delegation の分も */
                if ((t == tag || (tag == VFS_SOWN_NFS4 && (t == VFS_SOWN_NFS4D || t == VFS_SOWN_NFS4DD)) || (tag == VFS_SOWN_SMB && t == VFS_SOWN_SMBL)) &&
                    (s_sh[i].owner & VFS_LOWN_PEER)) drop(i);
            }
        op->status = VFS_OK;
        return;
    }
    const uint32_t access = op->lk_type & 0xFFu, deny = (op->lk_type >> 8) & 0xFFu;
    const uint32_t want_dlg = (op->lk_type >> VFS_SHARE_DLG_SH) & 0xFu;
    op->count = 0;
    const uint32_t me = find(&k, owner);
    if ((tag == VFS_SOWN_NFS4D || tag == VFS_SOWN_SMBL || tag == VFS_SOWN_NFS4DD) && access != 0) {   /* 相方の客の delegation / リースを置く(照らすのは渡す前に済んでいる)*/
        /* ディレクトリの delegation: 所有者の側で門を通って変えている途中なら渡させない(変更が後から入る)*/
        const int dd = tag == VFS_SOWN_NFS4DD && me == NONE;
        if (dd) {   /* 数を足してから見る(段階 29.5a、vfs_dir_deleg)*/
            vundo_split();   /* FS の側の数えは戻せない(段階 29.6a)*/
            vfs_dir_deleg(VFS_DD_PEER, k.fsid, k.ino, 1);
            if (vfs_dir_busy(k.fsid, k.ino)) { vfs_dir_deleg(VFS_DD_PEER, k.fsid, k.ino, -1); op->status = VFS_EBUSY; return; }
        }
        const uint32_t i = me != NONE ? me : add(&k, owner);
        if (dd) vfs_dir_deleg(VFS_DD_PEER, k.fsid, k.ino, -1);   /* 表に置いた分は add が足した */
        if (i == NONE) { op->status = VFS_ENOLCK; return; }
        s_sh[i].access = access;
        s_sh[i].deny = 0;
        op->status = VFS_OK;
        return;
    }
    if (access == 0) {   /* 外す */
        if (me != NONE) drop(me);
        op->status = VFS_OK;
        return;
    }
    /* 弱める(今の合格の部分集合)は照らさない(OPEN_DOWNGRADE。衝突は起きえない)*/
    const int weaker = me != NONE && !(access & ~s_sh[me].access) && !(deny & ~s_sh[me].deny);
    if (!weaker) {
        for (uint32_t i = 0; i < 4u; i++) {
            if (s_check[i].fn == NULL || s_check[i].tag != tag) continue;
            const int r = s_check[i].fn(&k, access, deny);
            if (r) { op->status = r == 2 ? VFS_EBUSY : VFS_EAGAIN; return; }
        }
        if (peer_conflict(&k, tag, access, deny, owner)) { op->status = VFS_EAGAIN; return; }
    }
    const uint32_t i = me != NONE ? me : add(&k, owner);
    if (i == NONE) { op->status = VFS_ENOLCK; return; }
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
            const uint32_t j = find(&k, d.lk_owner);
            d.lk_type = cap | (j != NONE ? s_sh[j].access : 0u);   /* 同じリースの前の開きの分は残す(相方が送り直す)*/
            share_exec(&d);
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
        share_exec(&d);
        if (d.status == VFS_OK) op->count = want_dlg;
    }
}

/* 所有者のプロトコルのコアで。照らす相手が lease の切れた NFSv4 の client なら、独占の中でやり直す(client を捨てるので。段階 29.5c)*/
void vfs_share_exec(vfs_op_t *op)
{
    init();
    const int clear = op->lk_type == VFS_SHARE_CLEAR;
    const vfs_lkey_t k = { op->fh.fsid, op->fh.ino };
    (void)vsec_wanted();
    if (!clear) {
        const uint32_t lp = vpart_flock(&k);
        share_exec(op);
        vpart_funlock(lp);
        if (vsec_wanted() == VSEC_NONE) return;
    }
    vsec_excl_begin();
    share_exec(op);
    vsec_excl_end();
    (void)vsec_wanted();
}

/* ---- プロトコルのコアの停止の間、相方の客の予約をよけておく(段階 29.6b。この表の項目は全部、相方の客のもの)---- */
static struct { vfs_lkey_t key; uint64_t owner; uint32_t access, deny; } s_keep[VFS_SHARES] VFS_KEEP;
static uint32_t s_nkeep VFS_KEEP;
int vfs_share_keep_save(uint32_t *pos)
{
    if (*pos == 0u) s_nkeep = 0;
    for (uint32_t n = 0; n < 8u && *pos < VFS_SHARES / 64u; n++, (*pos)++)
        for (uint64_t m = s_used[*pos]; m; m &= m - 1u) {
            const sh_t *const s = &s_sh[*pos * 64u + (uint32_t)__builtin_ctzll(m)];
            if (s->grp == 0u) continue;
            s_keep[s_nkeep].key = s->key;
            s_keep[s_nkeep].owner = s->owner;
            s_keep[s_nkeep].access = s->access;
            s_keep[s_nkeep++].deny = s->deny;
        }
    return *pos >= VFS_SHARES / 64u;
}
int vfs_share_keep_back(uint32_t *pos)
{
    if (*pos == 0u) { init(); vfs_dir_deleg_clear(VFS_DD_PEER); }   /* FS の側の数えは add がもう一度足す */
    for (uint32_t n = 0; n < 32u && *pos < s_nkeep; n++, (*pos)++) {
        const vfs_lkey_t k = s_keep[*pos].key;
        const uint32_t lp = vpart_flock(&k), i = add(&k, s_keep[*pos].owner);
        if (i != NONE) { s_sh[i].access = s_keep[*pos].access; s_sh[i].deny = s_keep[*pos].deny; }
        vpart_funlock(lp);
    }
    return *pos >= s_nkeep;
}
