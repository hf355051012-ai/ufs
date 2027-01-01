/*=================================================================
 * FS の操作(VFS の op_ctx を非同期で進める。段階 2)。
 *
 * 操作の関数は「揃える → 変える」(fs_int.h の約束)。戻り値 1 = 終わった(op->status)、0 = 待つ。
 * 揃える途中の FS_MISS は「読みを出した。完了で起こされたら最初からやり直す」。
 * 変えた操作は、入った txn が確定するまで答えない(fs_op_done が待たせる)。
 *
 * 錠: READ / WRITE / 切り詰め / orphan の解放のように**何 step にも跨がる操作**は inode の錠を持つ。
 *     1 回の呼び出しで終わるメタデータの操作は、関わる inode が錠を持たれていないことだけを確かめる。
 * トークン: 関わる inode / ディレクトリを変えるところで TOK_WRITE、読むところで TOK_READ を呼ぶ(この試作は常に許す)。
 *     今の位置は目印にとどまる: inode を読んだ後・txn に入った後に呼ぶ箇所があり、戻り値も見ていない。相手を待つ実装(製品の 6c)に
 *     するときは「揃える」の最初(読む前・txn の前)へ移し、取れなければ 0(待つ)を返す。ブロックの共有・相手の AG での解放・
 *     2 本のジャーナルの再生の順も先に決める(PLAN.md 5.3 の「6c の前に解くこと」)。6a の転送(FS 単位の所有者)ならトークンは要らない。
 * ===============================================================*/
#include "vfs_acl.h"
#include "vfs_fwd.h"
#include "vfs_share.h"
#include "fs_int.h"
#define VUNDO_SELF
#include "vfs_undo.h"

fs_t g_fs[FS_MAX_MOUNTS];

enum { W_NONE = 0, W_EVENT = 1, W_COMMIT = 2, W_IO = 3, W_PAR = 4, W_IOQ = 5, W_GATE = 6, W_MK = FS_W_MK, W_MKNM = FS_W_MKNM };
extern uint32_t g_fs_io_depth;
enum { ST_FINAL = 1000 };   /* 確定を待っている(答える直前)*/

void fs_jnl_reset(fs_t *fs);
int  fs_jsb_write_now(fs_t *fs, int clean);

/* 操作の名前。**種類で引く形で書く**: 前は並びの順だけに頼っていて、段階 13 で足した SHARE が抜け、後ろの名前が 1 つずつずれて
 * 最後の MKINO が NULL になり、その操作がいちばん長い step になると名前を写す所で落ちた(段階 15.1)。書き忘れは "?" になる。 */
#define N(x)  [VFS_OP_##x] = #x
#define N_(x) [VFS_OP_##x##_] = #x
static const char *const s_opname[VFS_OP_MAX_] = {
    N(LOOKUP), N(GETATTR), N(SETATTR), N(CREATE), N(MKDIR), N(SYMLINK), N(LINK), N(REMOVE), N(RMDIR),
    N(RENAME), N(READ), N(WRITE), N(READDIR), N(FSSTAT), N(READLINK), N(ALLOCATE), N(MKNOD), N(ACCESS),
    N(GETXATTR), N(SETXATTR), N(LISTXATTR), N(REMOVEXATTR), N(PUNCH), N(SEEK), N(GETACL), N(SETACL),
    N(STREAMDIR), N(LOCK), N(LOCKT), N(LOCKU), N(SHARE),
    N_(MOUNT), N_(UNMOUNT), N_(REAP), N_(FREEZE), N_(THAW), N_(FI), N_(MKINO), N_(RESIZE), N_(RSZTX),
};
#undef N
#undef N_
#define POLL(op) do { (op)->p.wait = W_NONE; return 0; } while (0)   /* ほかのノードを待つ(次の step でまた見る。段階 12)*/
static void ctl_done(vfs_op_t *op);
const char *vfs_op_name(int t) { return (t > 0 && t < VFS_OP_MAX_ && s_opname[t] != 0) ? s_opname[t] : "?"; }

#define WAIT_EVENT(fs, op) do { (op)->p.wait = W_EVENT; (op)->p.wait_gen = (fs)->event_gen; (op)->p.why = __LINE__; return 0; } while (0)
/* 揃える段: MISS なら待つ、誤りなら終わる */
#define TRY(fs, op, x) do { const int _r = (x); if (_r == FS_MISS) WAIT_EVENT(fs, op); \
                            if (_r < 0) { (op)->status = -_r; return 1; } } while (0)
#define FAIL(op, e) do { (op)->status = (e); if ((e) != VFS_OK) (op)->p.why = __LINE__; return 1; } while (0)
/* 空き: 複数コアで自分の AG が足りなければ譲り受けを待つ(段階 12)*/
#define SPACE(fs, op, n) do { const int _s = fs_space(fs, (n), 0u); if (_s > 0) POLL(op); if (_s < 0) FAIL(op, VFS_ENOSPC); } while (0)

/* ---- 錠とトークン ---- */
static vfs_op_t *lock_owner(fs_t *fs, uint64_t ino)
{
    for (unsigned i = 0; i < FS_LOCKS; i++) if (fs->locks[i].owner && fs->locks[i].ino == ino) return fs->locks[i].owner;
    return NULL;
}

/* 他の操作が錠を持っていれば FS_MISS(待つ)。hold = 1 なら自分が持つ */
static int lock_check(fs_t *fs, vfs_op_t *op, const uint64_t *inos, unsigned n, int hold)
{
    for (unsigned i = 0; i < n; i++) {
        if (inos[i] == 0) continue;
        vfs_op_t *o = lock_owner(fs, inos[i]);
        if (o != NULL && o != op) { fs->st.lock_waits++; return FS_MISS; }
    }
    if (fs->multi) {
        /* 複数コア(段階 12): inode のトークン(書き)。ほかのノードの錠に当たる(返してもらうまで待つ)*/
        for (unsigned i = 0; i < n; i++) {
            if (inos[i] == 0) continue;
            const int r = fs_tok_get(fs, fs_tok_slot_ino(fs->sh, inos[i]), TK_W, op);
            if (r) return r;
        }
    }
    if (!hold) return 0;
    for (unsigned i = 0; i < n; i++) {
        if (inos[i] == 0 || lock_owner(fs, inos[i]) == op || op->p.nlocks >= 4) continue;
        unsigned k = 0;
        while (k < FS_LOCKS && fs->locks[k].owner) k++;
        if (k == FS_LOCKS) return FS_MISS;
        fs->locks[k].ino = inos[i];
        fs->locks[k].owner = op;
        fs->locks[k].rng = 0;
        op->p.locks[op->p.nlocks++] = inos[i];
    }
    return 0;
}

int fs_lock(fs_t *fs, vfs_op_t *op, const uint64_t *inos, unsigned n) { return lock_check(fs, op, inos, n, 1); }

uint32_t g_fs_range_lock = 1u;   /* 0 = READ / WRITE も inode 全体を取る(前の形、`rangelock 0`)*/

/* READ / WRITE の範囲の錠(ブロック [lo, hi)、wr = 書く)。ぶつかれば FS_MISS */
int fs_lock_range(fs_t *fs, vfs_op_t *op, uint64_t ino, uint64_t lo, uint64_t hi, int wr)
{
    if (!g_fs_range_lock) return fs_lock(fs, op, &ino, 1);
    if (fs->multi) {   /* 同じファイルの READ / WRITE は同じノードへ送るので、ノードの間は読みで足りる(段階 12)。レーンを渡すときは、
                        * 始めた操作が全部終わるのを待つ(段階 29.3b)*/
        if (fs_route_ino(fs->sh, ino) != (uint32_t)fs->node && fs->ns.lane_viol++ < 4u)
            osal_log(OSAL_LOG_ERR, "fs%d: 受け持ちでないレーンの inode %llx を読み書きした\n", fs->node, (unsigned long long)ino);
        const int r = fs_tok_get(fs, fs_tok_slot_ino(fs->sh, ino), TK_R, op);
        if (r) return r;
    }
    int have = 0;
    for (unsigned i = 0; i < FS_LOCKS; i++) {
        const fs_lock_t *l = &fs->locks[i];
        if (l->owner == NULL || l->ino != ino) continue;
        if (l->owner == op) { have = 1; continue; }
        if (l->rng == 0 || (lo < l->hi && l->lo < hi && (wr || l->wr))) { fs->st.lock_waits++; return FS_MISS; }
    }
    if (have || op->p.nlocks >= 4) return 0;
    unsigned k = 0;
    while (k < FS_LOCKS && fs->locks[k].owner) k++;
    if (k == FS_LOCKS) return FS_MISS;
    fs_lock_t *l = &fs->locks[k];
    l->ino = ino; l->owner = op; l->lo = lo; l->hi = hi; l->rng = 1; l->wr = (uint8_t)(wr ? 1 : 0);
    op->p.locks[op->p.nlocks++] = ino;
    return 0;
}

void fs_unlock(fs_t *fs, vfs_op_t *op)
{
    if (!op->p.nlocks) return;
    for (unsigned i = 0; i < FS_LOCKS; i++) if (fs->locks[i].owner == op) fs->locks[i].owner = NULL;
    op->p.nlocks = 0;
    fs_wake(fs);
}

static uint64_t s_tok_calls;
int fs_tok_acquire(fs_t *fs, int kind, uint64_t id, int mode, vfs_op_t *op)
{
    (void)fs; (void)kind; (void)id; (void)mode; (void)op;
    s_tok_calls++;   /* 1 コントローラ: 常に自分に許す(PLAN.md 0.1。2 台目では相手に返してもらうまで待つ)*/
    return 0;
}
void fs_tok_release(fs_t *fs, int kind, uint64_t id) { (void)fs; (void)kind; (void)id; }

/* ---- inode ---- */
int fs_iget(fs_t *fs, uint64_t ino, fs_inode_t **ip, uint32_t *cb, vfs_op_t *op)
{
    fs_cur_t c;
    if (!fs_ino_ok(&fs->sbc, ino)) return -VFS_ESTALE;   /* 客のハンドルの番号がレーンの外 */
    fs_bt_t *it = fs_itree(fs, ino);
    /* 段階 12: inode を書き換えるだけなので、書きのトークンは葉だけ(前は葉が分かれるかもしれないと見て親の節まで書きで取り、
     * 別のノードの WRITE と親の節のトークンを往復させた。4k 書き 16k IOPS)。木の形を変える操作は fs_bt_prepare で取る */
    fs->tok_leaf_only = 1;
    const int r = fs_bt_lookup(it, ino, &c, op);
    fs->tok_leaf_only = 0;
    if (r < 0) return r;
    if (r == 0) return -VFS_ESTALE;
    *ip = (fs_inode_t *)fs_bt_val(it, &c);
    *cb = fs_bt_val_cb(&c);
    if ((*ip)->ino != ino) { FS_SET_RO(fs); return -VFS_EIO; }
    return 0;
}

/* ---- スナップショットに残る「外した」の記録(U22)----
 * ほかのノードが受け持つ inode の名前を外すと、nlink は記録が届いてから減る。その間に freeze した像には、当てていない記録が残る
 * (本体を mount すれば当てる)。読み出し専用の mount は書けないので、残りを数えておき、見せる nlink から引く */
#define RD_MAX   (FS_SETS_MAX * FS_FI_BLOCKS * (uint32_t)FS_FI_PER_BLOCK)
#define RD_HASH  4096u
_Static_assert(RD_MAX < 65535u, "鎖は 16 ビットの番号 + 1");
typedef struct { uint64_t ino; uint16_t next, n; } rdrop_t;
static struct { uint32_t n; uint16_t head[RD_HASH]; rdrop_t e[RD_MAX]; } s_rd[FS_SNAP_MOUNTS];
int g_fs_test_nordrop;   /* 陰性対照: 引かない(直す前の形)*/
static inline uint32_t rd_hash(uint64_t ino) { return (uint32_t)((ino * 0x9E3779B97F4A7C15ull) >> 52); }
static uint32_t rd_idx(const fs_t *fs) { return (uint32_t)(fs - g_fs) - FS_SHS; }   /* 本体なら FS_SNAP_MOUNTS 以上 */
static rdrop_t *rd_find(uint32_t k, uint64_t ino)
{
    for (uint32_t i = s_rd[k].head[rd_hash(ino)]; i; i = s_rd[k].e[i - 1u].next) if (s_rd[k].e[i - 1u].ino == ino) return &s_rd[k].e[i - 1u];
    return NULL;
}
static void rd_clear(const fs_t *fs)
{
    const uint32_t k = rd_idx(fs);
    if (k >= FS_SNAP_MOUNTS) return;
    kmemset(s_rd[k].head, 0, sizeof(s_rd[k].head));
    s_rd[k].n = 0;
}
static void rd_add(const fs_t *fs, uint64_t ino)
{
    const uint32_t k = rd_idx(fs);
    if (k >= FS_SNAP_MOUNTS) return;
    rdrop_t *e = rd_find(k, ino);
    if (e != NULL) { e->n++; return; }
    if (s_rd[k].n >= RD_MAX) return;   /* 記録の枠の全部と同じ数なので、起こらない */
    e = &s_rd[k].e[s_rd[k].n++];
    e->ino = ino;
    e->n = 1;
    e->next = s_rd[k].head[rd_hash(ino)];
    s_rd[k].head[rd_hash(ino)] = (uint16_t)s_rd[k].n;
}
/* 見せる nlink(0 = 消えている)*/
uint32_t fs_nlink_of(const fs_t *fs, const fs_inode_t *ip)
{
    if (!fs->rdonly) return ip->nlink;
    const uint32_t k = rd_idx(fs);
    if (k >= FS_SNAP_MOUNTS || s_rd[k].n == 0 || g_fs_test_nordrop) return ip->nlink;
    const rdrop_t *e = rd_find(k, ip->ino);
    if (e == NULL) return ip->nlink;
    return ip->type == FS_IT_DIR || ip->nlink <= e->n ? 0u : ip->nlink - e->n;
}

/* ハンドルから引く(世代が違えば ESTALE)*/
static int iget_fh(fs_t *fs, const vfs_fh_t *fh, fs_inode_t **ip, uint32_t *cb, vfs_op_t *op)
{
    if (fh->fsid != fs->sbc.fsid) return -VFS_ESTALE;
    const int r = fs_iget(fs, fh->ino, ip, cb, op);
    if (r < 0) {
        static uint32_t s_n;
        if (r == -VFS_ESTALE && fs->multi && s_n++ < 8u)
            osal_log(OSAL_LOG_WARN, "fs%d: ESTALE(inode %llx が無い、%s)\n", fs->node, (unsigned long long)fh->ino, vfs_op_name(op ? op->type : 0));
        return r;
    }
    if ((*ip)->gen != fh->gen || fs_nlink_of(fs, *ip) == 0) {
        static uint32_t s_n2;
        if (fs->multi && s_n2++ < 8u)
            osal_log(OSAL_LOG_WARN, "fs%d: ESTALE(inode %llx の世代 %llu / ハンドル %llu、nlink %u、flags %x)\n", fs->node,
                     (unsigned long long)fh->ino, (unsigned long long)(*ip)->gen, (unsigned long long)fh->gen, (*ip)->nlink, (*ip)->flags);
        return -VFS_ESTALE;
    }
    return 0;
}

void fs_attr_of(fs_t *fs, const fs_inode_t *ip, vfs_attr_t *a)
{
    a->type = ip->type;
    a->mode = ip->mode;
    a->nlink = fs_nlink_of(fs, ip);
    a->uid = ip->uid;
    a->gid = ip->gid;
    a->size = ip->size;
    a->used = ip->blocks * FS_BLOCK;
    a->fsid = fs->sbc.fsid;
    a->ino = ip->ino;
    a->gen = ip->gen;
    a->atime_ns = ip->atime_ns;
    a->mtime_ns = ip->mtime_ns;
    a->ctime_ns = ip->ctime_ns;
    a->btime_ns = ip->btime_ns;
    a->change = ip->change;
    a->rdev_major = (ip->type == FS_IT_CHR || ip->type == FS_IT_BLK) ? ip->rdev_major : 0;
    a->rdev_minor = (ip->type == FS_IT_CHR || ip->type == FS_IT_BLK) ? ip->rdev_minor : 0;
    a->has_acl = ip->acl_blk != 0;
    a->dosattr = ip->dosattr;
}

void fs_wcc_of(const fs_inode_t *ip, vfs_wcc_t *w)
{
    w->valid = 1;
    w->size = ip->size;
    w->mtime_ns = ip->mtime_ns;
    w->ctime_ns = ip->ctime_ns;
    w->change = ip->change;
}

/* ---- 権限(段階 3)----
 * 判定は Linux の generic_permission と同じ(持ち主 -> グループ -> ほか の順で 1 組だけ見る)。root(cred NULL / uid 0)は
 * 読み書きはいつも許し、実行はディレクトリか x がどこかに立っているときだけ許す(CAP_DAC_OVERRIDE)。
 * knfsd の「持ち主はいつも READ / WRITE できる」(NFSD_MAY_OWNER_OVERRIDE)と「x だけのファイルも READ できる」は
 * READ / WRITE / 切り詰めの側(fs_file.c)で足す。 */
int fs_cred_root(const vfs_cred_t *c) { return c == NULL || c->uid == 0; }

int fs_in_group(const vfs_cred_t *c, uint32_t gid)
{
    if (c == NULL || c->gid == gid) return 1;
    for (uint32_t i = 0; i < c->ngids && i < VFS_CRED_GIDS; i++) if (c->gids[i] == gid) return 1;
    return 0;
}

static uint32_t rwx_to_ace(uint32_t want);
static uint32_t acl_eval(const uint8_t *b, const vfs_cred_t *c, uint32_t uid, uint32_t gid, uint32_t cls, uint32_t need);

int fs_may(fs_t *fs, const vfs_cred_t *c, const fs_inode_t *ip, uint32_t want)
{
    if (fs_cred_root(c)) {
        if (!(want & 1u) || ip->type == FS_IT_DIR || (ip->mode & 0111u)) return 0;
        return -VFS_EACCES;
    }
    if (ip->acl_blk != 0) {   /* ACL で決める(段階 5)。当たりは追い出さないので、当たれば ip はまだ使える */
        const uint32_t uid = ip->uid, gid = ip->gid;
        const int r = fs_bget(fs, ip->acl_blk, NULL);
        if (r < 0) return r;
        const uint8_t *b = fs_bdata(fs, (uint32_t)r);
        if (((const fs_hdr_t *)(const void *)b)->magic != FS_MAGIC_ACL) { FS_SET_RO(fs); return -VFS_EIO; }
        const uint32_t need = rwx_to_ace(want);
        return acl_eval(b, c, uid, gid, 0, need) == need ? 0 : -VFS_EACCES;
    }
    uint32_t bits;
    if (c->uid == ip->uid) bits = (ip->mode >> 6) & 7u;
    else if (fs_in_group(c, ip->gid)) bits = (ip->mode >> 3) & 7u;
    else bits = ip->mode & 7u;
    return (bits & want) == want ? 0 : -VFS_EACCES;
}

/* sticky のディレクトリの中の項目を消せるか(Linux の check_sticky。だめなら EPERM)*/
static int sticky_ok(const vfs_cred_t *c, const fs_inode_t *dp, const fs_inode_t *ip)
{
    if (!(dp->mode & 01000u) || fs_cred_root(c)) return 1;
    return c->uid == ip->uid || c->uid == dp->uid;
}

/* SETATTR の権限(Linux の setattr_prepare と knfsd の nfsd_setattr)。大きさは持ち主か書ける人 */
int fs_setattr_check(fs_t *fs, const fs_inode_t *ip, const vfs_op_t *op)
{
    const vfs_sattr_t *s = &op->sattr;
    const vfs_cred_t *c = op->cred;
    const int root = fs_cred_root(c);
    const int owner = root || c->uid == ip->uid;
    if ((s->mask & VFS_SA_GUARD) && ip->ctime_ns != s->guard_ctime_ns) return -VFS_ENOTSYNC;
    if ((s->mask & VFS_SA_SIZE) && !owner) { const int r = fs_may(fs, c, ip, 2); if (r) return r; }
    if (!root) {
        if ((s->mask & VFS_SA_UID) && (s->uid != ip->uid || !owner)) return -VFS_EPERM;
        if ((s->mask & VFS_SA_GID) && (!owner || (s->gid != ip->gid && !fs_in_group(c, s->gid)))) return -VFS_EPERM;
        if ((s->mask & VFS_SA_MODE) && !owner) return -VFS_EPERM;
        if ((s->mask & (VFS_SA_ATIME | VFS_SA_MTIME | VFS_SA_BTIME)) && !owner) return -VFS_EPERM;
        /* DOS の属性は持ち主か書ける人(Samba が user.DOSATTRIB に置くのと同じ。上書きの CREATE でも変える)*/
        if ((s->mask & VFS_SA_DOSATTR) && !owner) { const int r = fs_may(fs, c, ip, 2); if (r) return r; }
        if ((s->mask & (VFS_SA_ATIME_NOW | VFS_SA_MTIME_NOW)) && !owner) { const int r = fs_may(fs, c, ip, 2); if (r) return r; }
    }
    return 0;
}

/* SETATTR の大きさ以外を入れる(txn の中。ctime と change を進める)*/
void fs_setattr_apply(fs_t *fs, fs_inode_t *ip, const vfs_op_t *op)
{
    const vfs_sattr_t *s = &op->sattr;
    const vfs_cred_t *c = op->cred;
    const uint64_t now = vfs_time_from_unix_ns(osal_wallclock_ns());
    if (s->mask & (VFS_SA_UID | VFS_SA_GID)) {
        if (s->mask & VFS_SA_UID) ip->uid = s->uid;
        if (s->mask & VFS_SA_GID) ip->gid = s->gid;
        /* 持ち主を変えたら suid を落とし、グループ実行つきの sgid も落とす(knfsd の nfsd_sanitize_attrs)*/
        if (!(s->mask & VFS_SA_MODE) && ip->type != FS_IT_DIR) {
            ip->mode &= ~04000u;
            if ((ip->mode & 02010u) == 02010u) ip->mode &= ~02000u;
        }
    }
    if ((s->mask & VFS_SA_MODE) && ip->acl_blk != 0) {   /* mode を変えたら ACL は捨てる(ZFS の aclmode=discard。段階 5)*/
        const uint64_t old = ip->acl_blk;
        ip->acl_blk = 0;
        fs_txn_free(fs, old, 1, 1);
        fs_bforget(fs, old);
    }
    if (s->mask & VFS_SA_MODE) {
        uint32_t m = s->mode & 07777u;
        if (!fs_cred_root(c) && !fs_in_group(c, ip->gid)) m &= ~02000u;   /* setattr_copy */
        ip->mode = m;
    }
    if (s->mask & VFS_SA_ATIME) ip->atime_ns = s->atime_ns;
    else if (s->mask & VFS_SA_ATIME_NOW) ip->atime_ns = now;
    if (s->mask & VFS_SA_MTIME) ip->mtime_ns = s->mtime_ns;
    else if (s->mask & VFS_SA_MTIME_NOW) ip->mtime_ns = now;
    if (s->mask & VFS_SA_BTIME) ip->btime_ns = s->btime_ns;
    if (s->mask & VFS_SA_DOSATTR) ip->dosattr = s->dosattr;
    ip->flags &= ~FS_IF_VERF;
    fs_touch(fs, ip, 0, 1);
}

static void fh_of(fs_t *fs, const fs_inode_t *ip, vfs_fh_t *fh)
{
    fh->fsid = fs->sbc.fsid;
    fh->ino = ip->ino;
    fh->gen = ip->gen;
}

/* ディレクトリが変わったときの口(段階 10、vfs_set_dir_hook)と、いま進めている操作の origin(op_step が入れる)*/
static vfs_dir_hook_t s_dir_hook;
#define s_cur_origin (fs->cur_origin)   /* いま進めている操作の origin(段階 12 でノードごと)*/
vfs_dir_hook_t vfs_set_dir_hook(vfs_dir_hook_t h) { const vfs_dir_hook_t o = s_dir_hook; s_dir_hook = h; return o; }

/* ディレクトリを変える前の門と、変えている途中のディレクトリの表(段階 10、vfs_set_dir_gate / vfs_dir_busy)*/
static vfs_dir_gate_t s_dir_gate;
/* 変えている途中のディレクトリの数: 送り手ごとの散らしの表(書くのはその送り手のコアだけ。段階 29.5a。前は送り手が 1 つで 64 個の表)。
 * 別のディレクトリが同じ所に当たると「変えている途中」に見えるが、その間 delegation を渡さないだけ */
#define GATE_H 4096u
typedef struct { volatile uint16_t n[GATE_H]; } gate_busy_t;
static gate_busy_t *s_busy;
static uint32_t s_busy_n;
/* delegation のあるディレクトリの数(vfs_dir_deleg)*/
static volatile uint32_t s_dd_n[VFS_DD_N][GATE_H];
/* 門(プロトコルの状態を見て、呼び戻しを出す)はプロトコルのコアでしか呼べない。ほかの送り手は、delegation がありそうなときだけ枠に置いて聞く。
 * 枠の状態は 1 = 聞いている → 2 = 通ってよい / 3 = 待て。答える側が途中で止まっても、枠は 1 のままなので次のコアが答える */
#define GATE_ASKS 16u
typedef struct {
    struct { vfs_op_t *volatile op; volatile uint32_t st; } a[GATE_ASKS];
} __attribute__((aligned(64))) gate_ask_t;
static gate_ask_t *s_ask;
static volatile uint64_t s_ask_w[(SMP_MAX_CORES + 63u) / 64u];   /* 聞いている送り手 */
static uint32_t gate_hash(uint64_t fsid, uint64_t ino) { return (uint32_t)(((fsid * 0x9E3779B97F4A7C15ull) ^ (ino * 0xC2B2AE3D27D4EB4Full)) >> 40) & (GATE_H - 1u); }
static uint64_t s_gate_waits;     /* 門で待たせた回数(fs の表示)*/
vfs_dir_gate_t vfs_set_dir_gate(vfs_dir_gate_t g) { const vfs_dir_gate_t o = s_dir_gate; s_dir_gate = g; return o; }
uint64_t vfs_dir_gate_waits(void) { return s_gate_waits; }

/* 操作が変えるディレクトリ(0〜2 個)*/
static uint32_t gate_keys(const vfs_op_t *op, const vfs_fh_t *k[2])
{
    switch (op->type) {
    case VFS_OP_CREATE: case VFS_OP_MKDIR: case VFS_OP_SYMLINK: case VFS_OP_MKNOD:
    case VFS_OP_REMOVE: case VFS_OP_RMDIR:
    case VFS_OP_SETATTR: case VFS_OP_SETACL: case VFS_OP_SETXATTR: case VFS_OP_REMOVEXATTR:
        k[0] = &op->fh; return 1;
    case VFS_OP_LINK: k[0] = &op->fh2; return 1;
    case VFS_OP_RENAME:
        k[0] = &op->fh;
        if (op->fh2.ino == op->fh.ino && op->fh2.fsid == op->fh.fsid) return 1;
        k[1] = &op->fh2; return 2;
    default: return 0;
    }
}

static int gate_blocked(const vfs_op_t *op)
{
    const vfs_fh_t *k[2];
    const uint32_t n = gate_keys(op, k);
    int b = 0;
    /* 段階 13.3: 所有者の FS は、相方の客の操作でなければ、相方の客のディレクトリの delegation も呼び戻して待つ
     * (相方の客の操作は、相方が自分の門で呼び戻してから送ってくる)*/
    const uint32_t o = op->p.origin;
    if (!(o != VFS_ORIGIN_GONE && (o & 0xC0000000u) == VFS_ORIGIN_REMOTE))
        for (uint32_t i = 0; i < n; i++) b |= vfs_share_peer_dir_gate(k[i]->fsid, k[i]->ino);
    if (s_dir_gate == NULL) return b;
    /* 相方の客の操作(段階 13.3)は、こちらの門には「分からない」として聞く。折り返しの形では頼む側で聞いた */
    int skip = 0;
    const uint32_t org = vfs_fwd_origin_local(op->p.origin, &skip);
    if (skip) return 0;
    for (uint32_t i = 0; i < n; i++) b |= s_dir_gate(k[i]->fsid, k[i]->ino, org);   /* 両方に呼び戻しを出す */
    return b;
}

static void busy_mark(const vfs_op_t *op, int add)
{
    const vfs_fh_t *k[2];
    const uint32_t n = gate_keys(op, k);
    for (uint32_t i = 0; i < n; i++) {
        volatile uint16_t *const b = &s_busy[op->p.snd].n[gate_hash(k[i]->fsid, k[i]->ino)];
        __atomic_store_n(b, (uint16_t)(add ? *b + 1u : *b - 1u), __ATOMIC_RELEASE);
    }
}

void vfs_dir_deleg(uint32_t who, uint64_t fsid, uint64_t ino, int d)
{
    __atomic_fetch_add(&s_dd_n[who][gate_hash(fsid, ino)], (uint32_t)d, __ATOMIC_SEQ_CST);
}
void vfs_dir_deleg_clear(uint32_t who)
{
    for (uint32_t i = 0; i < GATE_H; i++) __atomic_store_n(&s_dd_n[who][i], 0u, __ATOMIC_RELAXED);
}

/* 複数コア(段階 12): 送り手のコアで。プロトコルのコアの送り手は門を直に呼び、ほかの送り手(段階 29.5a)は、印を付けてから
 * delegation の数を見て、0 でなければプロトコルのコアに聞く(聞いている間は印を付けたままなので、通してよいと答えた後に渡されない)*/
int fs_ops_gate_take(vfs_op_t *op)
{
    const uint32_t s = op->p.snd;
    gate_ask_t *const q = &s_ask[s];
    /* 聞いた後で、聞いたコア自身がプロトコルのコアになっていることもある(答えは fs_ops_gate_serve が自分の分にも書く)*/
    if (op->p.gate == 2u) {
        volatile uint32_t *const st = &q->a[op->p.gslot].st;
        const uint32_t v = __atomic_load_n(st, __ATOMIC_ACQUIRE);
        if (v == 1u) return -1;
        __atomic_store_n(st, 0u, __ATOMIC_RELEASE);
        if (v == 2u) { op->p.gate = 1; return 0; }
        busy_mark(op, 0);
        op->p.gate = 0;
        return -1;   /* 次に見るときにまた聞く */
    }
    if (smp_core_index() == fs_node_sub_core()) {
        if (gate_blocked(op)) return -1;
        op->p.gate = 1;
        busy_mark(op, 1);
        return 0;
    }
    const vfs_fh_t *k[2];
    const uint32_t n = gate_keys(op, k);
    uint32_t dd = 0;
    busy_mark(op, 1);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for (uint32_t i = 0; i < n; i++) {
        const uint32_t h = gate_hash(k[i]->fsid, k[i]->ino);
        for (uint32_t w = 0; w < VFS_DD_N; w++) dd |= __atomic_load_n(&s_dd_n[w][h], __ATOMIC_ACQUIRE);
    }
    if (dd == 0u) { op->p.gate = 1; return 0; }
    for (uint32_t i = 0; i < GATE_ASKS; i++) {
        if (q->a[i].st) continue;
        op->p.gate = 2;
        op->p.gslot = (uint8_t)i;
        q->a[i].op = op;
        __atomic_store_n(&q->a[i].st, 1u, __ATOMIC_RELEASE);
        __atomic_fetch_or(&s_ask_w[s / 64u], 1ull << (s & 63u), __ATOMIC_ACQ_REL);
        return -1;
    }
    busy_mark(op, 0);
    return -1;
}
void fs_ops_gate_serve(int all)
{
    for (uint32_t w = 0; w < (s_busy_n + 63u) / 64u; w++) {
        if (!all && __atomic_load_n(&s_ask_w[w], __ATOMIC_RELAXED) == 0u) continue;
        uint64_t m = __atomic_exchange_n(&s_ask_w[w], 0u, __ATOMIC_ACQ_REL);
        if (all) m = ~0ull;
        for (; m; m &= m - 1u) {
            const uint32_t s = w * 64u + (uint32_t)__builtin_ctzll(m);
            if (s >= s_busy_n) break;
            for (uint32_t i = 0; i < GATE_ASKS; i++) {
                if (__atomic_load_n(&s_ask[s].a[i].st, __ATOMIC_ACQUIRE) != 1u) continue;
                uint32_t one = 1u;
                const uint32_t ans = gate_blocked(s_ask[s].a[i].op) ? 3u : 2u;
                (void)__atomic_compare_exchange_n(&s_ask[s].a[i].st, &one, ans, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);   /* 送り手が止まって枠が空いたら書かない */
            }
        }
    }
}
/* 次の fs_ops_gate_serve に、全部の送り手の枠を見させる */
void fs_ops_gate_ask_again(void) { for (uint32_t s = 0; s < s_busy_n; s++) __atomic_fetch_or(&s_ask_w[s / 64u], 1ull << (s & 63u), __ATOMIC_ACQ_REL); }
void vfs_gate_pass(void)
{
    for (uint32_t s = 0; s < s_busy_n; s++) for (uint32_t i = 0; i < GATE_ASKS; i++) {
        uint32_t one = 1u;
        (void)__atomic_compare_exchange_n(&s_ask[s].a[i].st, &one, 2u, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
}
/* 送り手のコアの停止(段階 12): 古い操作が付けた印を全部外す */
void fs_ops_gate_reset(uint32_t snd)
{
    for (uint32_t i = 0; i < GATE_H; i++) s_busy[snd].n[i] = 0;
    for (uint32_t i = 0; i < GATE_ASKS; i++) __atomic_store_n(&s_ask[snd].a[i].st, 0u, __ATOMIC_RELEASE);
}
void fs_ops_gate_release(vfs_op_t *op)
{
    if (op->p.gate == 1u) { busy_mark(op, 0); op->p.gate = 0; }
}
/* 転送中の操作の門の印を、引き継いだこのコアのものにする(止まったコアの印は fs_ops_gate_reset がまとめて外す。段階 29.6c)*/
void fs_ops_gate_move(vfs_op_t *op)
{
    op->p.snd = (uint8_t)smp_core_index();
    if (op->p.gate == 1u) busy_mark(op, 1);
}
/* 送り手のコアで呼ぶ。自分のプロトコルの口と、相方(段階 13.3、相方の客の delegation)へ */
void fs_ops_dir_hook(uint64_t fsid, uint64_t ino, uint32_t origin)
{
    int skip = 0;
    const uint32_t org = vfs_fwd_origin_local(origin, &skip);
    if (s_dir_hook && !skip) s_dir_hook(fsid, ino, org);
    vfs_fwd_dir_changed(fsid, ino, origin);
}
void fs_ops_proto_hook(uint64_t fsid, uint64_t ino, uint32_t origin) { if (s_dir_hook) s_dir_hook(fsid, ino, origin); }

int vfs_dir_busy(uint64_t fsid, uint64_t ino)
{
    const uint32_t h = gate_hash(fsid, ino);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for (uint32_t s = 0; s < s_busy_n; s++) if (__atomic_load_n(&s_busy[s].n[h], __ATOMIC_ACQUIRE)) return 1;
    return 0;
}

void fs_touch(fs_t *fs, fs_inode_t *ip, int m, int c)
{
    /* 消えたディレクトリ(fs_drop_link が nlink を 0 にした)は VFS_ORIGIN_GONE で知らせる(段階 10)*/
    if (ip->type == FS_IT_DIR && (s_dir_hook || vfs_fwd_hooking())) {
        const uint32_t org = ip->nlink == 0 ? VFS_ORIGIN_GONE : s_cur_origin;
        if (fs->multi) fs_node_hook(fs, fs->sbc.fsid, ip->ino, org);   /* 送り手のコアで呼ぶ(段階 12)*/
        else fs_ops_dir_hook(fs->sbc.fsid, ip->ino, org);
    }
    const uint64_t now = vfs_time_from_unix_ns(osal_wallclock_ns());
    if (m) ip->mtime_ns = now;
    if (c || m) ip->ctime_ns = now;
    ip->change++;
}

void fs_extent_bt(fs_t *fs, fs_bt_t *bt, fs_inode_t *ip, uint32_t icb)
{
    fs_bt_init(bt, fs, &ip->root, icb, ip->type == FS_IT_DIR ? FS_TREE_DIR : FS_TREE_EXTENT,
               ip->type == FS_IT_DIR ? (uint16_t)sizeof(fs_dslot_t) : (uint16_t)sizeof(fs_ext_t), ip->ino);
    if (ip->type == FS_IT_REG) bt->inl = ip;
}

/* ---- 名前 ---- */
static int name_ok(const char *name, uint32_t *len)
{
    if (name == NULL) return -VFS_EINVAL;
    const size_t n = kstrnlen(name, FS_NAME_MAX + 1u);
    if (n == 0) return -VFS_EINVAL;
    if (n > FS_NAME_MAX) return -VFS_ENAMETOOLONG;
    for (size_t i = 0; i < n; i++) if (name[i] == '/') return -VFS_EINVAL;
    *len = (uint32_t)n;
    return 0;
}

static int is_dot(const char *n, uint32_t len) { return (len == 1 && n[0] == '.') || (len == 2 && n[0] == '.' && n[1] == '.'); }

static inline uint8_t fold(int cf, uint8_t c)
{
    return (cf && c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32u) : c;
}

/* 名前の大小文字を区別しないディレクトリか: FS 全体の設定か、ストリームのディレクトリ(段階 9。SMB のストリーム名は
 * 大小文字を区別しない)*/
static int dir_cf(const fs_t *fs, const fs_inode_t *dp)
{
    return (fs->sbc.feat_incompat & FS_INCOMPAT_CASEFOLD) || (dp->flags & FS_IF_STREAMDIR);
}

/* 名前のハッシュ 47 ビット(0 にしない)。大小文字を区別しない FS では折りたたんでから。
 * 47 ビットなのは、<< 16 したクッキーの最上位ビットを 0 にするため(段階 3): Linux の NFS 客はクッキーを
 * そのまま telldir / seekdir の位置(符号付きの loff_t)に使い、負の位置へは seekdir できない(cthon04 special の
 * telldir で落ちた)。knfsd + ext4 のクッキーも 63 ビットに収まる。関数名は前のまま */
static uint64_t name_h48(int cf, const char *name, uint32_t len)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (uint32_t i = 0; i < len; i++) { h ^= fold(cf, (uint8_t)name[i]); h *= 0x100000001b3ull; }
    uint64_t v = (h ^ (h >> 47)) & 0x7FFFFFFFFFFFull;
    return v ? v : 1u;
}

static int name_eq(int cf, const fs_dslot_t *d, const uint8_t *dname, const char *name, uint32_t len)
{
    if (d->namelen != len) return 0;
    for (uint32_t i = 0; i < len; i++) if (fold(cf, dname[i]) != fold(cf, (uint8_t)name[i])) return 0;
    return 1;
}

/* ディレクトリの中で名前を探す。1 = あった(*cur / *dent)、0 = 無い(*free_seq = 空いている通し番号)、負 */
static int dir_find(fs_t *fs, const fs_inode_t *dp, fs_bt_t *dbt, const char *name, uint32_t len, fs_cur_t *cur, fs_dslot_t **dent,
                    uint64_t *cookie_out, vfs_op_t *op)
{
    const int cf = dir_cf(fs, dp);
    const uint64_t h = name_h48(cf, name, len);
    const fs_key_t k = h << 16;
    int r = fs_bt_seek(dbt, k, cur, op);
    uint64_t next_seq = 0;
    while (r == 1) {
        const fs_key_t key = fs_bt_key(dbt, cur);
        if ((key >> 16) != h) break;
        fs_dslot_t *d = (fs_dslot_t *)fs_bt_val(dbt, cur);
        if (name_eq(cf, d, fs_bt_dname(dbt, cur), name, len)) { *dent = d; *cookie_out = key; return 1; }
        const uint64_t seq = key & 0xFFFFu;
        if (seq == next_seq) next_seq++;
        r = fs_bt_next(dbt, cur, op);
    }
    if (r < 0) return r;
    if (next_seq > 0xFFFFu) return -VFS_ENOSPC;
    *cookie_out = (h << 16) | next_seq;
    return 0;
}

void fs_set_ro(fs_t *fs, const char *file, int line)
{
    if (!fs->ro && !fs->rdonly)   /* スナップショットは初めから読み出し専用 */
        osal_log(OSAL_LOG_ERR, "fs%d: 誤りを見つけて読み出し専用に落ちた(%s:%d、操作 %s)\n", fs->node, file, line,
                 fs->cur_op_name ? fs->cur_op_name : "?");
    fs->ro = 1;
}

/* ---- 操作の終わり ---- */
void fs_op_done(fs_t *fs, vfs_op_t *op, int status)
{
    op->status = status;
    fs_txn_end(fs, op);
    fs_unlock(fs, op);
}

/* ---- 各操作 ---- */
static int op_getattr(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t cb;
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &cb, op));
    (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_READ, op);
    fs_attr_of(fs, ip, &op->attr);
    FAIL(op, VFS_OK);
}

/* ---- 根の .snapshot(段階 7、PLAN.md 3.5)----
 * 本体の根の下の仮想のディレクトリ。名前で引いたときだけ見え(ZFS の snapdir=hidden と同じ。READDIR には出さない)、
 * 中には読み出し専用で mount したスナップショットの根が名前で並ぶ。スナップショットの根は fsid が違うので、
 * 客(Linux)はそこを mount の境目として扱い、自分で下に mount し直す(v3 / v4 とも)。 */
static int op_fsstat(fs_t *fs, vfs_op_t *op);

/* ---- 外から見える状態(段階 29.3c)----
 * mount してある FS の、外の入口(vfs_* と ufs_*)が見る分。前は g_fs[id] を直に読んでいたが、ノード 0 が送り手と別のコアに載るようになると、
 * そのコアが止まって引き継ぐ間は g_fs[id] が消えている。引き継ぎの間も mount してあることに変わりは無いので、ここに写しを置く */
static struct { volatile int on; uint32_t parent; uint64_t fsid, root_ino; int casefold; uint8_t key[16]; } s_pub[FS_MAX_MOUNTS];
static void pub_set(const fs_t *fs)
{
    const uint32_t i = (uint32_t)(fs - g_fs);
    s_pub[i].parent = fs->rdonly ? fs->parent : 0xFFFFFFFFu;
    s_pub[i].fsid = fs->sbc.fsid;
    s_pub[i].root_ino = fs->sbc.root_ino;
    s_pub[i].casefold = (fs->sbc.feat_incompat & FS_INCOMPAT_CASEFOLD) != 0;
    kmemcpy(s_pub[i].key, fs->sbc.fh_key, 16);
    __atomic_store_n(&s_pub[i].on, 1, __ATOMIC_RELEASE);
}
void fs_pub_clear(uint32_t id) { __atomic_store_n(&s_pub[id].on, 0, __ATOMIC_RELEASE); }
static inline int pub_on(uint32_t id) { return __atomic_load_n(&s_pub[id].on, __ATOMIC_ACQUIRE); }

static uint8_t s_snap_re[FS_SNAP_MOUNTS];   /* 載せ直す(番号は変えない)*/
int fs_snap_held(uint32_t i) { return i < FS_SNAP_MOUNTS && __atomic_load_n(&s_snap_re[i], __ATOMIC_ACQUIRE); }

/* k は本体 id のスナップショットで、mount してある */
static int snap_child(uint32_t id, uint32_t k) { return k >= FS_SHS && k < FS_MAX_MOUNTS && pub_on(k) && s_pub[k].parent == id; }
static int snap_wait(uint32_t id)   /* 載せ直している途中のものがある */
{
    for (uint32_t k = FS_SHS; k < FS_MAX_MOUNTS; k++) if (snap_child(id, k) && fs_snap_held(k - FS_SHS)) return 1;
    return 0;
}

static void snapdir_attr(const fs_t *fs, vfs_attr_t *a)
{
    fs = fs->sh->fsn[0];   /* 変わった回数と時刻はノード 0 が持つ(根の LOOKUP はほかのノードにも来る)*/
    kmemset(a, 0, sizeof(*a));
    a->type = VFS_DIR;
    a->mode = 0555u;
    a->nlink = 2;
    a->size = FS_BLOCK;
    a->used = FS_BLOCK;
    a->fsid = fs->sbc.fsid;
    a->ino = FS_SNAPDIR_INO;
    a->gen = 1;
    const uint64_t t = fs->snapdir_mtime ? fs->snapdir_mtime : fs->sbc.created_ns;
    a->atime_ns = a->mtime_ns = a->ctime_ns = a->btime_ns = t;
    a->change = fs->snapdir_change + 1u;
}

static void snapdir_fh(const fs_t *fs, vfs_fh_t *fh) { fh->fsid = fs->sbc.fsid; fh->ino = FS_SNAPDIR_INO; fh->gen = 1; }

static int is_snapdir_name(const char *n, uint32_t len) { return len == 9u && kmemcmp(n, VFS_SNAPDIR_NAME, 9) == 0; }

static int snapdir_op(fs_t *fs, vfs_op_t *op)
{
    if (op->fh.gen != 1) FAIL(op, VFS_ESTALE);
    if ((op->type == VFS_OP_LOOKUP || op->type == VFS_OP_READDIR) && snap_wait(fs->sh->id)) POLL(op);
    switch (op->type) {
    case VFS_OP_GETATTR:
        snapdir_attr(fs, &op->attr);
        FAIL(op, VFS_OK);
    case VFS_OP_ACCESS:
        op->count = (uint32_t)op->len & (VFS_ACC_READ | VFS_ACC_LOOKUP | VFS_ACC_EXECUTE);
        snapdir_attr(fs, &op->attr);
        FAIL(op, VFS_OK);
    case VFS_OP_LOOKUP: {
        uint32_t len;
        TRY(fs, op, name_ok(op->name, &len));
        snapdir_attr(fs, &op->dir_attr);
        if (len == 1 && op->name[0] == '.') { snapdir_fh(fs, &op->out_fh); snapdir_attr(fs, &op->attr); FAIL(op, VFS_OK); }
        if (len == 2 && op->name[0] == '.' && op->name[1] == '.') {
            fs_inode_t *ip;
            uint32_t icb;
            TRY(fs, op, fs_iget(fs, fs->sbc.root_ino, &ip, &icb, op));
            fh_of(fs, ip, &op->out_fh);
            fs_attr_of(fs, ip, &op->attr);
            FAIL(op, VFS_OK);
        }
        for (uint32_t k = FS_SHS; k < FS_MAX_MOUNTS; k++) {
            const fs_t *c = &g_fs[k];
            if (!snap_child(fs->sh->id, k) || kstrnlen(c->snap_name, sizeof(c->snap_name)) != len || kmemcmp(c->snap_name, op->name, len) != 0) continue;
            op->out_fh.fsid = c->sbc.fsid;
            op->out_fh.ino = c->sbc.root_ino;
            op->out_fh.gen = 1;
            op->attr = c->root_attr;
            FAIL(op, VFS_OK);
        }
        FAIL(op, VFS_ENOENT);
    }
    case VFS_OP_READDIR: {
        /* "."(1)、".."(2)、スナップショット(3 + 枠の番号)*/
        const int plus = (op->flags & VFS_RDF_PLUS) != 0;
        uint8_t *out = (uint8_t *)op->buf;
        uint64_t used = 0, n = 0;
        for (uint64_t ck = op->off + 1u; ck < 3u + FS_MAX_MOUNTS; ck++) {
            const char *name;
            uint64_t ino;
            const vfs_attr_t *a = NULL;
            vfs_attr_t self;
            if (ck == 1) { name = "."; ino = FS_SNAPDIR_INO; snapdir_attr(fs, &self); a = &self; }
            else if (ck == 2) { name = ".."; ino = fs->sbc.root_ino; }
            else {
                const uint32_t k = (uint32_t)(ck - 3u);
                if (!snap_child(fs->sh->id, k)) continue;
                name = g_fs[k].snap_name;
                ino = g_fs[k].sbc.root_ino;
                a = &g_fs[k].root_attr;
            }
            const uint32_t nl = (uint32_t)kstrnlen(name, 32);
            const uint32_t sz = plus ? (uint32_t)VFS_DIRENTP_SIZE(nl) : (uint32_t)VFS_DIRENT_SIZE(nl);
            if (used + sz > op->len || (plus && n >= VFS_RDPLUS_MAX)) { op->eof = 0; goto out; }
            if (plus) {
                vfs_direntp_t *e = (vfs_direntp_t *)(void *)(out + used);
                kmemset(e, 0, sizeof(*e));
                e->cookie = ck; e->ino = ino; e->type = FS_IT_DIR; e->namelen = (uint8_t)nl;
                kmemcpy(e->name, name, nl); e->name[nl] = 0;
                if (a) { e->has_attr = 1; e->gen = 1; e->attr = *a; }
            } else {
                vfs_dirent_t *e = (vfs_dirent_t *)(void *)(out + used);
                e->cookie = ck; e->ino = ino; e->type = FS_IT_DIR; e->namelen = (uint8_t)nl;
                kmemcpy(e->name, name, nl); e->name[nl] = 0;
            }
            used += sz;
            n++;
        }
        op->eof = 1;
    out:
        if (n == 0 && !op->eof) FAIL(op, VFS_EINVAL);
        op->count = n;
        snapdir_attr(fs, &op->dir_attr);
        FAIL(op, VFS_OK);
    }
    case VFS_OP_FSSTAT:   return op_fsstat(fs, op);
    case VFS_OP_GETXATTR: FAIL(op, VFS_ENODATA);
    case VFS_OP_LISTXATTR: op->count = 0; FAIL(op, VFS_OK);
    case VFS_OP_READ: case VFS_OP_SEEK: FAIL(op, VFS_EISDIR);
    case VFS_OP_READLINK: case VFS_OP_GETACL: FAIL(op, VFS_EINVAL);
    default:
        FAIL(op, VFS_EROFS);   /* 中に作る・消す・名前を変える・属性を変える、は全部断る */
    }
}

static int op_lookup(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *dp, *ip;
    uint32_t dcb, icb, len;
    TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
    if (dp->type != FS_IT_DIR) FAIL(op, VFS_ENOTDIR);
    TRY(fs, op, fs_may(fs, op->cred, dp, 1));
    TRY(fs, op, name_ok(op->name, &len));
    (void)fs_tok_acquire(fs, TOK_DIR, dp->ino, TOK_READ, op);
    if (dp->ino == fs->sbc.root_ino) {
        /* 本体の根の .snapshot / スナップショットの根の ..(= 親の .snapshot)(段階 7)*/
        if (!fs->rdonly && is_snapdir_name(op->name, len)) {
            snapdir_fh(fs, &op->out_fh);
            snapdir_attr(fs, &op->attr);
            fs_attr_of(fs, dp, &op->dir_attr);
            FAIL(op, VFS_OK);
        }
        if (fs->rdonly && fs->parent < FS_MAX_MOUNTS && len == 2 && op->name[0] == '.' && op->name[1] == '.') {
            snapdir_fh(&g_fs[fs->parent], &op->out_fh);
            snapdir_attr(&g_fs[fs->parent], &op->attr);
            fs_attr_of(fs, dp, &op->dir_attr);
            FAIL(op, VFS_OK);
        }
    }
    uint64_t ino;
    if (len == 1 && op->name[0] == '.') ino = dp->ino;
    else if (len == 2 && op->name[0] == '.' && op->name[1] == '.') ino = dp->parent;
    else {
        fs_bt_t dbt;
        fs_cur_t c;
        fs_dslot_t *d;
        uint64_t ck;
        fs_extent_bt(fs, &dbt, dp, dcb);
        const int r = dir_find(fs, dp, &dbt, op->name, len, &c, &d, &ck, op);
        TRY(fs, op, r);
        if (r == 0) FAIL(op, VFS_ENOENT);
        ino = d->ino;
    }
    TRY(fs, op, fs_iget(fs, ino, &ip, &icb, op));
    TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
    fh_of(fs, ip, &op->out_fh);
    fs_attr_of(fs, ip, &op->attr);
    fs_attr_of(fs, dp, &op->dir_attr);
    FAIL(op, VFS_OK);
}

static int op_readlink(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t cb;
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &cb, op));
    if (ip->type != FS_IT_LNK) FAIL(op, VFS_EINVAL);
    if (ip->flags & FS_IF_LONGLNK) {
        /* 長い行き先: root のブロックから。先に inode の欄を写す(ブロックを読むと inode の入れ物が追い出されうる)*/
        const uint64_t blk = ip->root;
        const uint32_t n = (uint32_t)ip->size;
        if (blk == 0 || n > FS_SYMLINK_LONG_MAX) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        if (op->buf == NULL || op->len < n + 1u) FAIL(op, VFS_EINVAL);
        const int bcb = fs_bget(fs, blk, op);
        TRY(fs, op, bcb);
        const uint8_t *src = fs_bdata(fs, (uint32_t)bcb);
        if (((const fs_hdr_t *)(const void *)src)->magic != FS_MAGIC_SYMLINK) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        kmemcpy(op->buf, src + sizeof(fs_hdr_t), n);
        ((char *)op->buf)[n] = 0;
        op->count = n;
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &cb, op));
        fs_attr_of(fs, ip, &op->attr);
        FAIL(op, VFS_OK);
    }
    const uint32_t n = (uint32_t)kstrnlen((const char *)ip->symlink, FS_SYMLINK_MAX);
    if (op->buf == NULL || op->len < n + 1u) FAIL(op, VFS_EINVAL);
    kmemcpy(op->buf, ip->symlink, n);
    ((char *)op->buf)[n] = 0;
    op->count = n;
    fs_attr_of(fs, ip, &op->attr);
    FAIL(op, VFS_OK);
}

static int op_fsstat(fs_t *fs, vfs_op_t *op)
{
    op->st.block_size = FS_BLOCK;
    const uint64_t tot = fs_size_total(fs), hid = fs_size_hidden(fs), rs = fs_reserved_blocks(fs);
    uint64_t fr = fs_free_blocks_total(fs);
    fr = fr > hid ? fr - hid : 0u;   /* 上限を下げて隠した分(段階 16.4)*/
    if (fr > tot) fr = tot;          /* 拡張を取り込む途中 */
    op->st.total_bytes = tot * FS_BLOCK;
    op->st.free_bytes = fr * FS_BLOCK;
    op->st.avail_bytes = (fr > rs ? fr - rs : 0) * FS_BLOCK;
    op->st.total_files = 0xFFFFFFFFull;
    op->st.free_files = 0xFFFFFFFFull;
    op->st.name_max = FS_NAME_MAX;
    op->st.flags = (fs->sbc.feat_incompat & FS_INCOMPAT_CASEFOLD) ? VFS_FS_CASEFOLD : 0u;
    FAIL(op, VFS_OK);
}

static int op_setattr(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t cb;
    if (op->sattr.mask & VFS_SA_SIZE) return fs_file_step(fs, op);   /* 大きさを変えるのは何 step にも跨がる */
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &cb, op));
    TRY(fs, op, fs_setattr_check(fs, ip, op));
    const uint64_t me[1] = { ip->ino };
    TRY(fs, op, lock_check(fs, op, me, 1, 0));
    TRY(fs, op, fs_txn_begin(fs, op, 8));   /* ACL を捨てるかもしれない */
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &cb, op));
    (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
    fs_dirty(fs, cb);
    fs_wcc_of(ip, &op->pre);
    fs_setattr_apply(fs, ip, op);
    fs_attr_of(fs, ip, &op->attr);
    FAIL(op, VFS_OK);
}

/* ---- 拡張属性(段階 5)----
 * 1 つのファイルの拡張属性を、メタデータのブロック 1 つ(FS_MAGIC_XATTR)に詰めて持つ。inode の xattr_blk がその番地。
 * ブロックの中: 頭(32)、使ったバイト数(be16)、数(be16)、項目 [名前の長さ 1][0][値の長さ be16][名前][値] の並び。
 * 変えるときは新しい中身を作業の場所に組み立ててから、ジャーナルを通して写す(全部消えたらブロックを返す)。*/
#define XA_HDR  (sizeof(fs_hdr_t) + 4u)
#define XA_ROOM (FS_BLOCK - XA_HDR)
#define s_xa_new (fs->cr->sc_xa)   /* 新しい中身を組み立てる場所(段階 12 でノードごと)*/

/* 名前の項目を探す。項目の先頭の位置(XA_HDR からの相対)、無ければ -1 */
static int xa_find(const uint8_t *b, const char *name, uint32_t nlen)
{
    const uint32_t used = kld_be16(b + sizeof(fs_hdr_t));
    uint32_t o = 0;
    while (o + 4u <= used) {
        const uint8_t *e = b + XA_HDR + o;
        const uint32_t nl = e[0], vl = kld_be16(e + 2);
        if (nl == nlen && kmemcmp(e + 4, name, nlen) == 0) return (int)o;
        o += 4u + nl + vl;
    }
    return -1;
}

static int op_xattr(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t icb;
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
    if (ip->type != FS_IT_REG && ip->type != FS_IT_DIR) FAIL(op, VFS_EPERM);   /* Linux の user. と同じ */
    const int wr = op->type == VFS_OP_SETXATTR || op->type == VFS_OP_REMOVEXATTR;
    /* 名前が VFS_XA_INTERNAL(0x01)で始まるものはサーバの内側で使う(SMB の NT のセキュリティ記述子など)。
     * 読むのに権限は要らず、書くのは持ち主か root だけ(SETACL と同じ)。LISTXATTR には出さない */
    const int internal = op->type != VFS_OP_LISTXATTR && op->name && (uint8_t)op->name[0] == VFS_XA_INTERNAL;
    if (internal) {
        if (wr && !fs_cred_root(op->cred) && op->cred->uid != ip->uid) FAIL(op, VFS_EPERM);
    } else {
        TRY(fs, op, fs_may(fs, op->cred, ip, wr ? 2 : 4));
    }
    uint32_t nlen = 0;
    if (op->type != VFS_OP_LISTXATTR) {
        nlen = op->name ? (uint32_t)kstrnlen(op->name, 256) : 0;
        if (nlen == 0) FAIL(op, VFS_EINVAL);
        if (nlen > 255u) FAIL(op, VFS_ENAMETOOLONG);
    }
    const uint64_t blk = ip->xattr_blk;
    static const uint8_t s_empty[FS_BLOCK];
    const uint8_t *b = s_empty;
    if (blk) {
        const int r = fs_bget(fs, blk, op);
        TRY(fs, op, r);
        b = fs_bdata(fs, (uint32_t)r);
        if (((const fs_hdr_t *)(const void *)b)->magic != FS_MAGIC_XATTR) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));   /* ブロックを読むと inode が追い出されうる */
    }
    const uint32_t used = kld_be16(b + sizeof(fs_hdr_t)), cnt = kld_be16(b + sizeof(fs_hdr_t) + 2u);
    if (op->type == VFS_OP_GETXATTR) {
        const int o = xa_find(b, op->name, nlen);
        if (o < 0) FAIL(op, VFS_ENODATA);
        const uint8_t *e = b + XA_HDR + (uint32_t)o;
        const uint32_t vl = kld_be16(e + 2);
        if (vl > op->len) FAIL(op, VFS_ERANGE);
        kmemcpy(op->buf, e + 4u + e[0], vl);
        op->count = vl;
        fs_attr_of(fs, ip, &op->attr);
        FAIL(op, VFS_OK);
    }
    if (op->type == VFS_OP_LISTXATTR) {
        uint32_t o = 0, idx = 0, w = 0, n = 0;
        uint8_t *out = (uint8_t *)op->buf;
        op->eof = 1;
        while (o + 4u <= used) {
            const uint8_t *e = b + XA_HDR + o;
            const uint32_t nl = e[0], vl = kld_be16(e + 2);
            if (nl && e[4] == VFS_XA_INTERNAL) { o += 4u + nl + vl; continue; }   /* 内側の名前は見せない(番号にも数えない)*/
            if (idx >= op->off) {
                if (w + 1u + nl > op->len) { op->eof = 0; break; }
                out[w] = (uint8_t)nl;
                kmemcpy(out + w + 1u, e + 4, nl);
                w += 1u + nl;
                n++;
            }
            idx++;
            o += 4u + nl + vl;
        }
        op->count = n;
        fs_attr_of(fs, ip, &op->attr);
        FAIL(op, VFS_OK);
    }
    /* SET / REMOVE: 新しい中身を組み立てる(ここまでで誤りを全部見る)*/
    const int o = xa_find(b, op->name, nlen);
    if (op->type == VFS_OP_REMOVEXATTR && o < 0) FAIL(op, VFS_ENODATA);
    if (op->type == VFS_OP_SETXATTR) {
        if ((op->flags & VFS_XA_CREATE) && o >= 0) FAIL(op, VFS_EEXIST);
        if ((op->flags & VFS_XA_REPLACE) && o < 0) FAIL(op, VFS_ENODATA);
        if (op->len > XA_ROOM - 4u - nlen) FAIL(op, VFS_E2BIG);
    }
    uint32_t w = 0, ncnt = 0, p = 0;
    while (p + 4u <= used) {
        const uint8_t *e = b + XA_HDR + p;
        const uint32_t l = 4u + e[0] + kld_be16(e + 2);
        if ((int)p != o) { kmemcpy(s_xa_new + XA_HDR + w, e, l); w += l; ncnt++; }
        p += l;
    }
    if (op->type == VFS_OP_SETXATTR) {
        if (w + 4u + nlen + op->len > XA_ROOM) FAIL(op, VFS_ENOSPC);
        uint8_t *e = s_xa_new + XA_HDR + w;
        e[0] = (uint8_t)nlen;
        e[1] = 0;
        kst_be16(e + 2, (uint16_t)op->len);
        kmemcpy(e + 4, op->name, nlen);
        kmemcpy(e + 4u + nlen, op->buf, op->len);
        w += 4u + nlen + (uint32_t)op->len;
        ncnt++;
    }
    (void)cnt;
    const uint64_t me[1] = { ip->ino };
    TRY(fs, op, lock_check(fs, op, me, 1, 0));
    SPACE(fs, op, 8u);
    TRY(fs, op, fs_txn_begin(fs, op, 8));
    /* ---- 変える(ここから先は待たない)---- */
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
    (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
    fs_dirty(fs, icb);
    fs_wcc_of(ip, &op->pre);
    const uint64_t ino = ip->ino;
    if (w == 0) {
        if (ip->xattr_blk) {
            const uint64_t old = ip->xattr_blk;
            ip->xattr_blk = 0;
            fs_txn_free(fs, old, 1, 1);
            fs_bforget(fs, old);
        }
    } else {
        int bcb;
        if (ip->xattr_blk == 0) {
            uint64_t pblk;
            uint32_t got;
            if (fs_alloc(fs, 0, 1, &pblk, &got, 1) != 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
            bcb = fs_bnew(fs, pblk);
            if (bcb < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
            if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
            ip->xattr_blk = pblk;
        } else {
            bcb = fs_bget(fs, ip->xattr_blk, op);
            if (bcb < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }   /* 揃えてある */
            if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        }
        uint8_t *d = fs_bdata(fs, (uint32_t)bcb);
        fs_hdr_t *h = (fs_hdr_t *)(void *)d;
        h->magic = FS_MAGIC_XATTR;
        h->blkno = ip->xattr_blk;
        h->owner = ino;
        kst_be16(d + sizeof(fs_hdr_t), (uint16_t)w);
        kst_be16(d + sizeof(fs_hdr_t) + 2u, (uint16_t)ncnt);
        kmemcpy(d + XA_HDR, s_xa_new + XA_HDR, w);
        kmemset(d + XA_HDR + w, 0, XA_ROOM - w);
        fs_dirty(fs, (uint32_t)bcb);
        fs_dirty(fs, icb);
    }
    fs_touch(fs, ip, 0, 1);
    fs_attr_of(fs, ip, &op->attr);
    FAIL(op, VFS_OK);
}

/* ---- NFSv4 の ACL(段階 5、D7)----
 * 1 つのファイルの ACL を、メタデータのブロック 1 つ(FS_MAGIC_ACL)に持つ。inode の acl_blk がその番地。
 * ブロックの中: 頭(32)、数(be16)、0(be16)、ACE [type 1][flag 1][who 1][0][mask be32][id be32] の並び。*/
#define ACL_HDR (sizeof(fs_hdr_t) + 4u)
#define ACE_SZ 12u
_Static_assert(ACL_HDR + VFS_ACL_MAX * ACE_SZ <= FS_BLOCK, "ACL が 1 ブロックに入ること");
#define ACE_RWX (VFS_ACEM_READ_DATA | VFS_ACEM_WRITE_DATA | VFS_ACEM_EXECUTE)

static uint32_t rwx_to_ace(uint32_t want)
{
    return ((want & 4u) ? VFS_ACEM_READ_DATA : 0u) | ((want & 2u) ? VFS_ACEM_WRITE_DATA : 0u) |
           ((want & 1u) ? VFS_ACEM_EXECUTE : 0u);
}

static uint32_t ace_to_rwx(uint32_t m)
{
    return ((m & VFS_ACEM_READ_DATA) ? 4u : 0u) | ((m & VFS_ACEM_WRITE_DATA) ? 2u : 0u) | ((m & VFS_ACEM_EXECUTE) ? 1u : 0u);
}

/* ACL で need のどのビットを許すか(RFC 8881 6.2.1: 先頭から、まだ決まっていないビットを ALLOW なら許し DENY なら拒む。
 * INHERIT_ONLY と AUDIT / ALARM は見ない。最後まで決まらないビットは拒む)。
 * c != NULL: 呼び出した人で照合する。c == NULL: who の種類だけで照合する(cls: 1 = OWNER@、2 = GROUP@、4 = EVERYONE@。mode を決める)*/
static uint32_t acl_eval(const uint8_t *b, const vfs_cred_t *c, uint32_t uid, uint32_t gid, uint32_t cls, uint32_t need)
{
    const uint32_t n = kld_be16(b + sizeof(fs_hdr_t));
    uint32_t allowed = 0, decided = 0;
    for (uint32_t i = 0; i < n && i < VFS_ACL_MAX && decided != need; i++) {
        const uint8_t *e = b + ACL_HDR + i * ACE_SZ;
        if (e[0] > VFS_ACE_DENY || (e[1] & VFS_ACEF_INHERIT_ONLY)) continue;
        int m;
        if (c == NULL) {
            m = (e[2] == VFS_ACE_WHO_OWNER && (cls & 1u)) || (e[2] == VFS_ACE_WHO_GROUP && (cls & 2u)) ||
                (e[2] == VFS_ACE_WHO_EVERYONE && (cls & 4u));
        } else {
            switch (e[2]) {
            case VFS_ACE_WHO_OWNER: m = c->uid == uid; break;
            case VFS_ACE_WHO_GROUP: m = fs_in_group(c, gid); break;
            case VFS_ACE_WHO_EVERYONE: m = 1; break;
            default: {
                const uint32_t id = kld_be32(e + 8);
                m = (e[1] & VFS_ACEF_GROUP) ? fs_in_group(c, id) : c->uid == id;
                break;
            }
            }
        }
        if (!m) continue;
        const uint32_t bits = kld_be32(e + 4) & need & ~decided;
        if (e[0] == VFS_ACE_ALLOW) allowed |= bits;
        decided |= bits;
    }
    return allowed;
}

/* ACL から mode の rwx を決める(suid / sgid / sticky は old のまま)*/
static uint32_t acl_mode(const uint8_t *b, uint32_t old)
{
    const uint32_t o = ace_to_rwx(acl_eval(b, NULL, 0, 0, 1u | 4u, ACE_RWX));
    const uint32_t g = ace_to_rwx(acl_eval(b, NULL, 0, 0, 2u | 4u, ACE_RWX));
    const uint32_t t = ace_to_rwx(acl_eval(b, NULL, 0, 0, 4u, ACE_RWX));
    return (old & 07000u) | (o << 6) | (g << 3) | t;
}

/* ACL のブロックの中身を作る */
static void acl_fill(uint8_t *d, uint64_t blkno, uint64_t ino, const vfs_ace_t *in, uint32_t nace)
{
    kmemset(d, 0, FS_BLOCK);
    fs_hdr_t *h = (fs_hdr_t *)(void *)d;
    h->magic = FS_MAGIC_ACL;
    h->blkno = blkno;
    h->owner = ino;
    kst_be16(d + sizeof(fs_hdr_t), (uint16_t)nace);
    for (uint32_t i = 0; i < nace; i++) {
        uint8_t *e = d + ACL_HDR + i * ACE_SZ;
        e[0] = in[i].type;
        e[1] = in[i].flag;
        e[2] = in[i].who;
        kst_be32(e + 4, in[i].mask);
        kst_be32(e + 8, in[i].who == VFS_ACE_WHO_ID ? in[i].id : 0u);
    }
}

/* ブロックの ACE を vfs_ace_t の並びへ(数を返す)*/
static uint32_t acl_read(const uint8_t *b, vfs_ace_t *out)
{
    const uint32_t n = kld_be16(b + sizeof(fs_hdr_t));
    for (uint32_t i = 0; i < n && i < VFS_ACL_MAX; i++) {
        const uint8_t *e = b + ACL_HDR + i * ACE_SZ;
        out[i].type = e[0];
        out[i].flag = e[1];
        out[i].who = e[2];
        out[i].rsv = 0;
        out[i].mask = kld_be32(e + 4);
        out[i].id = kld_be32(e + 8);
    }
    return n < VFS_ACL_MAX ? n : VFS_ACL_MAX;
}

static int op_acl(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t icb;
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
    if (op->type == VFS_OP_GETACL) {
        if (ip->acl_blk == 0) FAIL(op, VFS_ENODATA);
        const int r = fs_bget(fs, ip->acl_blk, op);
        TRY(fs, op, r);
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        const uint8_t *b = fs_bdata(fs, (uint32_t)r);
        const uint32_t n = kld_be16(b + sizeof(fs_hdr_t));
        if (((const fs_hdr_t *)(const void *)b)->magic != FS_MAGIC_ACL || n > VFS_ACL_MAX) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        if (n > op->len) FAIL(op, VFS_ERANGE);
        op->count = acl_read(b, (vfs_ace_t *)op->buf);
        fs_attr_of(fs, ip, &op->attr);
        FAIL(op, VFS_OK);
    }
    /* SETACL: ここまでで誤りを全部見る */
    if (ip->type != FS_IT_REG && ip->type != FS_IT_DIR) FAIL(op, VFS_EINVAL);
    if (!fs_cred_root(op->cred) && op->cred->uid != ip->uid) FAIL(op, VFS_EPERM);
    if (op->len > VFS_ACL_MAX) FAIL(op, VFS_E2BIG);
    const uint32_t nace = (uint32_t)op->len;
    const vfs_ace_t *in = (const vfs_ace_t *)op->buf;
    for (uint32_t i = 0; i < nace; i++)
        if (in[i].type > VFS_ACE_ALARM || in[i].who > VFS_ACE_WHO_EVERYONE) FAIL(op, VFS_EINVAL);
    if (ip->acl_blk) {
        TRY(fs, op, fs_bget(fs, ip->acl_blk, op));
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
    }
    const uint64_t me[1] = { ip->ino };
    TRY(fs, op, lock_check(fs, op, me, 1, 0));
    SPACE(fs, op, 8u);
    TRY(fs, op, fs_txn_begin(fs, op, 8));
    /* ---- 変える(ここから先は待たない)---- */
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
    (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
    fs_dirty(fs, icb);
    fs_wcc_of(ip, &op->pre);
    const uint64_t ino = ip->ino;
    int bcb;
    if (ip->acl_blk == 0) {
        uint64_t pblk;
        uint32_t got;
        if (fs_alloc(fs, 0, 1, &pblk, &got, 1) != 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        bcb = fs_bnew(fs, pblk);
        if (bcb < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        ip->acl_blk = pblk;
    } else {
        bcb = fs_bget(fs, ip->acl_blk, op);
        if (bcb < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }   /* 揃えてある */
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    }
    uint8_t *d = fs_bdata(fs, (uint32_t)bcb);
    acl_fill(d, ip->acl_blk, ino, in, nace);
    fs_dirty(fs, (uint32_t)bcb);
    fs_dirty(fs, icb);
    ip->mode = acl_mode(d, ip->mode);
    fs_touch(fs, ip, 0, 1);
    fs_attr_of(fs, ip, &op->attr);
    FAIL(op, VFS_OK);
}

/* CREATE / MKDIR / SYMLINK */
/* 新しい inode を受け持つノード(段階 12): 親と名前で散らす(1 つのディレクトリの中のファイルも、別々のノードで読み書きを
 * 並べる。区切り 3)。ほかのノードになるときは、そのノードへ作成を頼む(下の mk_*。トークンを受け渡さない)*/
static uint32_t make_target(fs_t *fs, int type, uint64_t parent, uint64_t cookie)
{
    (void)type;
    if (!fs->multi) return FS_INO_ANY;
    const uint64_t h = ((parent ^ cookie) * 0xD6E8FEB86659FD93ull) >> 32;
    const uint32_t nn = fs->sh->nt, k = (uint32_t)((h * nn) >> 32), n = fs->sbc.nlanes;
    /* mount したときの割り当てでノード k が受け持つレーンの 1 つを選び、それを今受け持つノードへ(段階 29.3b。渡した分だけ、作るのも移る)*/
    const uint32_t m = (n - k + nn - 1u) / nn;   /* k, k + nn, k + 2nn, … の数(lane_dflt と同じ配り方。nn <= 64 <= n)*/
    const uint32_t p = (uint32_t)((parent * 0x9E3779B97F4A7C15ull) >> 40) + (uint32_t)((cookie >> 16) & 7u);
    return fs_route_lane(fs->sh, k + nn * (p % m));
}

/* 作る inode の中身(番号・世代・受け継ぐ ACL のブロック・長いリンクのブロックの外)。ディレクトリのノードで決める */
static void make_fill(fs_t *fs, const vfs_op_t *op, const fs_inode_t *dp, int type, uint32_t lnk_len, fs_inode_t *ni)
{
    (void)fs;
    kmemset(ni, 0, sizeof(*ni));
    const uint64_t now = vfs_time_from_unix_ns(osal_wallclock_ns());
    ni->type = (uint32_t)type;
    /* 持ち主は呼んだ人(root だけが属性で別の持ち主を指せる。knfsd は root でないと uid / gid を落とす)。
     * sgid のディレクトリの中ではグループを受け継ぎ、子のディレクトリは sgid も受け継ぐ(inode_init_owner)*/
    const vfs_cred_t *cr = op->cred;
    const int root = fs_cred_root(cr);
    uint32_t mode = (op->sattr.mask & VFS_SA_MODE) ? (op->sattr.mode & 07777u) : (type == FS_IT_DIR ? 0755u : 0644u);
    ni->uid = cr ? cr->uid : 0;
    ni->gid = (dp->mode & 02000u) ? dp->gid : (cr ? cr->gid : 0);
    if (root && (op->sattr.mask & VFS_SA_UID)) ni->uid = op->sattr.uid;
    if (root && (op->sattr.mask & VFS_SA_GID)) ni->gid = op->sattr.gid;
    if (type == FS_IT_LNK) mode = 0777u;
    if (type == FS_IT_DIR && (dp->mode & 02000u)) mode |= 02000u;
    if (type != FS_IT_DIR && (mode & 02010u) == 02010u && !root && !fs_in_group(cr, dp->gid)) mode &= ~02000u;
    ni->mode = mode;
    if (op->sattr.mask & VFS_SA_DOSATTR) ni->dosattr = op->sattr.dosattr;
    if (type == FS_IT_CHR || type == FS_IT_BLK) { ni->rdev_major = op->rdev_major; ni->rdev_minor = op->rdev_minor; }
    if (op->type == VFS_OP_CREATE && (op->flags & VFS_CF_VERF)) { ni->flags |= FS_IF_VERF; ni->verf = op->verf; }
    ni->nlink = type == FS_IT_DIR ? 2u : 1u;
    ni->atime_ns = ni->mtime_ns = ni->ctime_ns = ni->btime_ns = now;
    ni->change = 1;
    ni->parent = dp->ino;
    if (type == FS_IT_LNK && lnk_len <= FS_SYMLINK_MAX) {
        kmemcpy(ni->symlink, op->name2, lnk_len);
        ni->size = lnk_len;
    }
}

/* この mount で作った inode の世代の覚え(U16)。ほかのノードが受け持つファイルを消す近道は inode を読まない(読むとトークンが
 * 往復し、SMB の削除が 16 % 遅くなった)ので、世代もここで照らす。
 *  - 書くのは inode を作ったノードだけ。レーンを渡すと(段階 29.3b)、前のノードの表に残ったものは引けなくなり、inode を読むだけになる。
 *    番号は使い回さないので、残った古い覚えが別のファイルに合うことは無い。
 *  - 照らす側は名前の項目のトークンを持つので、その間に ino が作り直されることはない(書きかけを見るのは別の番号のときだけ)。
 *  - 合えば確か。無い・違うときは分からないだけなので inode を読む(確定しなかった作成の覚えが残ることがある)*/
#define IG_BITS g_fs_sz.ig_bits
typedef struct { uint64_t ino, gen, mid, pad; } ig_t;
static ig_t *s_ig;   /* [コア << IG_BITS + 位置] */
static ig_t *ig_at(uint32_t node, uint64_t ino, uint64_t mid)
{
    return &s_ig[((size_t)node << IG_BITS) + (((ino + mid * 0x632BE59BD9B4E019ull) * 0x9E3779B97F4A7C15ull) >> (64u - IG_BITS))];
}
static void ig_put(fs_t *fs, uint64_t ino, uint64_t gen)
{
    if (!fs->multi) return;
    ig_t *e = ig_at(fs->cn, ino, fs->sh->mid);
    __atomic_store_n(&e->ino, 0u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&e->gen, gen, __ATOMIC_RELAXED);
    __atomic_store_n(&e->mid, fs->sh->mid, __ATOMIC_RELAXED);
    __atomic_store_n(&e->ino, ino, __ATOMIC_RELEASE);
}
static int ig_same(fs_t *fs, uint64_t ino, uint64_t gen)
{
    if (!fs->multi) return 0;
    const ig_t *e = ig_at(fs_node_cn(fs->sh, fs_route_ino(fs->sh, ino)), ino, fs->sh->mid);
    if (__atomic_load_n(&e->ino, __ATOMIC_ACQUIRE) != ino) return 0;
    const int ok = __atomic_load_n(&e->gen, __ATOMIC_RELAXED) == gen && __atomic_load_n(&e->mid, __ATOMIC_RELAXED) == fs->sh->mid;
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return ok && __atomic_load_n(&e->ino, __ATOMIC_RELAXED) == ino;
}

/* 変える段: 番号 ino で inode を入れる(受け継ぐ ACL と長いリンクのブロックも)。0 / -1(読み出し専用に落とす誤り)*/
static int make_inode(fs_t *fs, vfs_op_t *op, fs_inode_t *ni, uint64_t ino, const vfs_ace_t *inh, uint32_t n_inh,
                      const char *lnk, uint32_t lnk_len)
{
    ni->ino = ino;
    ni->gen = op->p.txn;
    ig_put(fs, ino, ni->gen);
    if (n_inh) {
        /* 受け継いだ ACL のブロック(txn_begin で 1 ブロック分の余裕を足してある)*/
        uint64_t pblk;
        uint32_t got;
        if (fs_alloc(fs, 0, 1, &pblk, &got, 1) != 0) return -1;
        const int acb = fs_bnew(fs, pblk);
        if (acb < 0) return -1;
        uint8_t *ad = fs_bdata(fs, (uint32_t)acb);
        acl_fill(ad, pblk, ino, inh, n_inh);
        fs_dirty(fs, (uint32_t)acb);
        ni->acl_blk = pblk;
        ni->mode = acl_mode(ad, ni->mode);
    }
    if (ni->type == FS_IT_LNK && lnk_len > FS_SYMLINK_MAX) {
        /* 長い行き先: メタデータのブロックを 1 つ取り、ジャーナルを通して書く(ext4 の長いシンボリックリンクと同じ扱い)*/
        uint64_t pblk;
        uint32_t got;
        if (fs_alloc(fs, 0, 1, &pblk, &got, 1) != 0) return -1;   /* 32 ブロックの余裕は見てある */
        const int lcb = fs_bnew(fs, pblk);
        if (lcb < 0) return -1;   /* txn_begin で場所を見てある */
        fs_dirty(fs, (uint32_t)lcb);
        uint8_t *bd = fs_bdata(fs, (uint32_t)lcb);
        fs_hdr_t *bh = (fs_hdr_t *)(void *)bd;
        bh->magic = FS_MAGIC_SYMLINK;
        bh->blkno = pblk;
        bh->owner = ino;
        kmemcpy(bd + sizeof(fs_hdr_t), lnk, lnk_len);
        bd[sizeof(fs_hdr_t) + lnk_len] = 0;
        ni->root = pblk;
        ni->blocks = 1;
        ni->flags |= FS_IF_LONGLNK;
        ni->size = lnk_len;
    }
    return fs_bt_insert(fs_itree(fs, ino), ino, ni, op) < 0 ? -1 : 0;
}

/* ---- 作成をほかのノードへ頼む(段階 12 の区切り 3)----
 * ディレクトリのノード D が、名前が無いのを確かめてから、inode を受け持つノード T へ VFS_OP_MKINO_ を送る。T は自分の
 * 範囲の番号で inode を作り(FS_IF_PEND)、確定してから返す。D は名前の項目と「つないだ」の記録(FS_FI_K_LINK、T 宛て)を
 * 1 つの txn で書く。記録は D の確定の後に T へ届き、T が FS_IF_PEND を下ろす。D が名前を書く前に落ちたら、inode は
 * FS_IF_PEND のまま残り、次の mount(全部の記録を当てた後)で捨てる。同じ名前を同時に作らせないよう、頼んでいる間の
 * (ディレクトリ, クッキー)を枠に持ち、同じものを作る操作を待たせる */
static fs_mkslot_t (*s_mk)[FS_MKSLOTS];   /* [コア] */
#define MK_MOVED 0x7FFF   /* 頼んだ先のノードが、受け持つレーンを全部渡し終えていた(抜けるところ。段階 29.3c): 頼み直す */
void fs_ops_cmem(cmem_t *m, const fs_sizes_t *z)
{
    CMEM(m, s_ig, (size_t)m->nnodes << z->ig_bits, "FS: inode の世代の覚え");
    CMEM(m, s_mk, m->nnodes, "FS: ほかのノードへの作成の頼み");
    CMEM(m, s_busy, m->ncores, "FS: 変えている途中のディレクトリ");
    CMEM(m, s_ask, m->ncores, "FS: 門への問い合わせ");
    if (m->base) s_busy_n = m->ncores;
}

/* 頼んだ操作が出し直された(引き継ぎ)などで、枠を見ている操作が居ない */
static int mk_orphan(const fs_mkslot_t *m) { return m->parent == NULL || m->parent->p.mk != (const void *)m; }
/* 頼んだ先のノードが引き継がれた(頼んだ操作は消えた。止まったコアは二度と走らない)*/
static int mk_lost(const fs_mkslot_t *m) { return m->state == 1u && fs_node_epoch(m->sh, m->tgt) != m->epoch; }   /* 枠はノードの全部の FS が分け合うので、頼んだ FS のものを見る(段階 17.1b)*/

static fs_mkslot_t *mk_get(fs_t *fs)
{
    fs_mkslot_t *t = s_mk[fs->cn];
    for (uint32_t i = 0; i < FS_MKSLOTS; i++) {
        fs_mkslot_t *m = &t[i];
        const uint32_t st = __atomic_load_n(&m->state, __ATOMIC_ACQUIRE);
        if (st != 0 && mk_orphan(m) && (st == 2u || mk_lost(m))) m->state = 0;   /* 置き去りの枠を空ける */
        if (m->state == 0) return m;
    }
    return NULL;
}

/* 頼んで返事を待っている先(抜けるノードの問い合わせに答える。段階 29.3c)*/
uint64_t fs_mk_targets(fs_t *fs)
{
    uint64_t m = 0;
    const fs_mkslot_t *t = s_mk[fs->cn];
    for (uint32_t i = 0; i < FS_MKSLOTS; i++) if (__atomic_load_n(&t[i].state, __ATOMIC_ACQUIRE) == 1u && t[i].sh == fs->sh && !mk_lost(&t[i])) m |= 1ull << t[i].tgt;
    return m;
}

static void mk_put(fs_t *fs, vfs_op_t *op)
{
    fs_mkslot_t *ms = (fs_mkslot_t *)op->p.mk;
    if (ms == NULL) return;
    ms->state = 0;
    ms->parent = NULL;
    op->p.mk = NULL;
    fs_wake(fs);   /* 同じ名前を待っているもの */
}

uint32_t g_fs_test_mkprio;   /* 試験: 1 = 同じ名前の作成を待つ操作も「一番古い操作」に数える(U23 の前の形、`fs mkprio 1`。陰性対照)*/
/* 同じ名前の作成を頼んでいる枠があれば、その番号 + 1 */
static uint32_t mk_busy(const fs_t *fs, uint64_t dino, uint64_t cookie, const vfs_op_t *op)
{
    const fs_mkslot_t *t = s_mk[fs->cn];
    for (uint32_t i = 0; i < FS_MKSLOTS; i++) {
        const fs_mkslot_t *m = &t[i];
        if (m->state != 0 && m->parent != op && !mk_orphan(m) && m->sh == fs->sh && m->dino == dino && m->cookie == cookie) return i + 1u;
    }
    return 0;
}

/* T のコアで呼ばれる(内側の操作の完了)。枠の状態だけを変える(D の操作には触らない: 引き継ぎで出し直されていることがある)。
 * D の操作は W_MK で枠を見ている */
static void mk_done(vfs_op_t *op)
{
    fs_mkslot_t *ms = (fs_mkslot_t *)op->ctx;
    ms->status = op->status;
    __atomic_store_n(&ms->state, 2u, __ATOMIC_RELEASE);
}

/* T: 頼まれた inode を作る */
static int op_mkino(fs_t *fs, vfs_op_t *op)
{
    fs_mkslot_t *ms = (fs_mkslot_t *)op->ctx;
    /* 引き継ぎの mount の途中(再生の後、AG を読み込む前)にも、ほかのノードからの頼みは届く: 終わるまで待つ */
    if (!fs->mounted) POLL(op);
    SPACE(fs, op, 32u);
    uint64_t ino_peek;
    const uint32_t lane = fs_lane_pick(fs, ms->dino, ms->cookie);
    if (lane == FS_LANES_MAX) FAIL(op, MK_MOVED);
    TRY(fs, op, fs_peek_ino(fs, &ino_peek, lane, op));
    const fs_key_t ik = ino_peek;
    TRY(fs, op, fs_bt_prepare(fs_itree(fs, ik), ik, op));
    TRY(fs, op, fs_orph_prep(fs, ik, op));
    TRY(fs, op, fs_txn_begin(fs, op, (ms->lnk_len > FS_SYMLINK_MAX ? 45 : 44) + (ms->n_inh ? 1 : 0)));
    /* ---- 変える ---- */
    uint64_t ino;
    if (fs_alloc_ino(fs, &ino, lane, op) != 0 || ino != ino_peek) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_inode_t ni = ms->ni;
    ni.flags |= FS_IF_PEND;
    if (make_inode(fs, op, &ni, ino, ms->inh, ms->n_inh, ms->lnk, ms->lnk_len) != 0 || fs_orph_put(fs, ino, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_inode_t *ip;
    uint32_t icb;
    if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    ms->ino = ino;
    fh_of(fs, ip, &ms->fh);
    fs_attr_of(fs, ip, &ms->attr);
    FAIL(op, VFS_OK);
}

/* 記録を当てる前に(T、txn の外): inode を読み、錠とトークンを見る。0 = 当てられる、FS_MISS = 待つ */
/* 錠はトークンより先に見る: 当てる操作は一番古い扱いなので、錠で進めないのにトークンだけを取ると、ほかのノードの当てる操作が
 * 要るトークンを取り返し続ける。その錠を持つ操作が解放の記録の枠の空きを待っていると、枠を空けるのは相手の当てる操作なので、
 * 両方が止まった(2 台構成で作成と削除を多重にし、コアの停止と復帰を繰り返した試験。U29、段階 29.6b)*/
int fs_fi_ino_prep(fs_t *fs, vfs_op_t *op, uint64_t ino)
{
    if (!g_fs_fi_oldlock) {
        const vfs_op_t *o = lock_owner(fs, ino);
        if (o != NULL && o != op) {
            fs_fi_lock_backoff(fs, ino);   /* 枠の空きを待っている持ち主には、錠を外させる */
            o = lock_owner(fs, ino);
            if (o != NULL && o != op) { fs->st.lock_waits++; return FS_FI_LOCKED; }
        }
    }
    fs_inode_t *ip;
    uint32_t cb;
    const int r = fs_iget(fs, ino, &ip, &cb, op);
    if (r == FS_MISS) return FS_MISS;
    if (r < 0) return 0;   /* 無い(もう消えた): 当てるときに飛ばす */
    if (fs_orph_prep(fs, ino, op) == FS_MISS) return FS_MISS;
    const uint64_t me[1] = { ino };
    return lock_check(fs, op, me, 1, 0) != 0 ? FS_MISS : 0;
}

/* 記録を当てる(T、txn の中)。FS_MISS = 今は当てられない(次の txn で)*/
int fs_fi_ino_apply(fs_t *fs, vfs_op_t *op, uint64_t ino, uint32_t kind)
{
    const vfs_op_t *lo = lock_owner(fs, ino);
    if (lo != NULL && lo != op) return FS_MISS;
    fs_inode_t *ip;
    uint32_t icb;
    const int r = fs_iget(fs, ino, &ip, &icb, op);
    if (r == FS_MISS) return FS_MISS;
    if (r < 0) return 0;   /* 無い: 当て済みと同じ */
    /* 同じ txn の中で前の記録が同じ葉を変えているので、道をもう一度確かめる(待つなら何も変えずに次の txn で)*/
    if (fs_orph_prep(fs, ino, op) == FS_MISS) return FS_MISS;
    if (kind == FS_FI_K_LINK) {
        if (ip->flags & FS_IF_PEND) {
            fs_dirty(fs, icb);
            ip->flags &= ~FS_IF_PEND;
            if (!(ip->flags & FS_IF_ORPHAN) && fs_orph_del(fs, ino, op) < 0) { FS_SET_RO(fs); return -VFS_EIO; }
        }
        return 0;
    }
    fs_dirty(fs, icb);
    const int was_pend = (ip->flags & FS_IF_PEND) != 0;
    ip->flags &= ~FS_IF_PEND;
    if (ip->nlink == 0) return 0;
    fs_drop_link(fs, op, ip, icb, kind == FS_FI_K_DROPDIR);
    if (was_pend && !(ip->flags & FS_IF_ORPHAN) && fs_orph_del(fs, ino, op) < 0) { FS_SET_RO(fs); return -VFS_EIO; }
    return 0;
}

static int op_make(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *dp, *ip;
    uint32_t dcb, icb, len;
    const int type = op->type == VFS_OP_MKDIR ? FS_IT_DIR : op->type == VFS_OP_SYMLINK ? FS_IT_LNK :
                     op->type == VFS_OP_MKNOD ? (int)op->mknod_type : FS_IT_REG;
    if (op->type == VFS_OP_MKNOD && (type < FS_IT_CHR || type > FS_IT_SOCK)) FAIL(op, VFS_EBADTYPE);
    TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
    if (dp->type != FS_IT_DIR) FAIL(op, VFS_ENOTDIR);
    TRY(fs, op, fs_may(fs, op->cred, dp, 1));
    fs_wcc_of(dp, &op->pre);
    TRY(fs, op, name_ok(op->name, &len));
    if (is_dot(op->name, len)) FAIL(op, VFS_EEXIST);
    if (type == FS_IT_LNK && (op->name2 == NULL || kstrnlen(op->name2, FS_SYMLINK_LONG_MAX + 1u) > FS_SYMLINK_LONG_MAX))
        FAIL(op, VFS_ENAMETOOLONG);
    const uint32_t lnk_len = type == FS_IT_LNK ? (uint32_t)kstrnlen(op->name2, FS_SYMLINK_LONG_MAX) : 0u;
    fs_bt_t dbt;
    fs_cur_t c;
    fs_dslot_t *d;
    uint64_t cookie;
    fs_extent_bt(fs, &dbt, dp, dcb);
    const int fr = dir_find(fs, dp, &dbt, op->name, len, &c, &d, &cookie, op);
    TRY(fs, op, fr);
    if (fr == 1 && op->p.mk != NULL) {
        /* 頼んでいる間にほかのノードの RENAME などが同じ名前を入れた: 作った inode は FS_IF_PEND のまま残り、次の mount で
         * 捨てる(まれ。数える)*/
        if (__atomic_load_n(&((fs_mkslot_t *)op->p.mk)->state, __ATOMIC_ACQUIRE) != 2u && !mk_lost((fs_mkslot_t *)op->p.mk)) {
            op->p.wait = W_MK;
            return 0;
        }
        fs->ns.mk_collide++;
        mk_put(fs, op);
    }
    if (fr == 1) {
        if (op->type == VFS_OP_CREATE && !(op->flags & VFS_CF_EXCL) && d->type == FS_IT_REG) {
            /* NFS の UNCHECKED: あるものを返す。EXCLUSIVE: verifier が同じ(再送)ときだけ */
            TRY(fs, op, fs_iget(fs, d->ino, &ip, &icb, op));
            if ((op->flags & VFS_CF_VERF) && !((ip->flags & FS_IF_VERF) && ip->verf == op->verf)) FAIL(op, VFS_EEXIST);
            op->existed = 1;
            fh_of(fs, ip, &op->out_fh);
            fs_attr_of(fs, ip, &op->attr);
            TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
            fs_attr_of(fs, dp, &op->dir_attr);
            FAIL(op, VFS_OK);
        }
        FAIL(op, VFS_EEXIST);
    }
    TRY(fs, op, fs_may(fs, op->cred, dp, 3));   /* 無いときだけ書き込みを見る(knfsd の nfsd3_create_file)*/
    if ((type == FS_IT_CHR || type == FS_IT_BLK) && !fs_cred_root(op->cred)) FAIL(op, VFS_EPERM);
    /* ACL の継承(段階 9、RFC 8881 6.4.3 / NT): 親の ACL に受け継ぐ ACE があれば、子はそれを ACL として持ち、mode は
     * その ACL から決める(作るときの mode は使わない)。計算はこの step の中で済ませ、待ってやり直したら計算し直す */
    vfs_ace_t *const s_par = fs->cr->sc_par, *const s_inh = fs->cr->sc_inh;   /* ノードごと(前は static で全部のノードが分け合った)*/
    uint32_t n_inh = 0;
    if ((type == FS_IT_REG || type == FS_IT_DIR) && dp->acl_blk != 0) {
        const int r = fs_bget(fs, dp->acl_blk, op);
        TRY(fs, op, r);
        const uint8_t *pb = fs_bdata(fs, (uint32_t)r);
        if (((const fs_hdr_t *)(const void *)pb)->magic != FS_MAGIC_ACL) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        const uint32_t np = acl_read(pb, s_par);
        n_inh = vfs_acl_inherit(s_par, np, type == FS_IT_DIR, s_inh, VFS_ACL_MAX);
        TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
        fs_extent_bt(fs, &dbt, dp, dcb);
    }
    const uint64_t me[1] = { dp->ino };
    TRY(fs, op, lock_check(fs, op, me, 1, 0));
    const fs_key_t dk = cookie;
    uint32_t itgt = make_target(fs, type, dp->ino, cookie);
    fs_mkslot_t *ms = (fs_mkslot_t *)op->p.mk;
    const uint32_t same = ms == NULL && fs->multi ? mk_busy(fs, dp->ino, cookie, op) : 0u;
    if (same) {
        /* 同じ名前を頼んでいる途中: その枠が空くまで待つ。前はどの知らせでも起き、起きるたびに古い番号でディレクトリのトークンを
         * 取り直しては待ちに戻って返していたので、ほかのノードが進めなくなった(U23)*/
        if (g_fs_test_mkprio) WAIT_EVENT(fs, op);
        op->p.wait = W_MKNM;
        op->p.wait_gen = same - 1u;
        op->p.wait_txn = cookie;
        op->p.why = __LINE__;
        return 0;
    }
    if (ms == NULL && itgt != FS_INO_ANY && itgt != (uint32_t)fs->node) {
        /* 受け持ちのノードへ頼む(区切り 3)。頼めなければ自分の範囲に作る */
        if (n_inh > FS_MK_ACES || !fs_node_up(fs->sh, itgt) || (ms = mk_get(fs)) == NULL) {
            itgt = (uint32_t)fs->node;
            fs->ns.mk_local++;
        } else {
            make_fill(fs, op, dp, type, lnk_len, &ms->ni);
            if (n_inh) kmemcpy(ms->inh, s_inh, n_inh * sizeof(vfs_ace_t));
            ms->n_inh = n_inh;
            ms->lnk = op->name2;
            ms->lnk_len = lnk_len;
            ms->parent = op;
            ms->sh = fs->sh;
            ms->dino = dp->ino;
            ms->cookie = cookie;
            ms->tgt = itgt;
            ms->epoch = fs_node_epoch(fs->sh, itgt);
            ms->status = 0;
            ms->ino = 0;
            kmemset(&ms->op, 0, sizeof(ms->op));
            ms->op.type = VFS_OP_MKINO_;
            ms->op.ctx = ms;
            ms->op.done = mk_done;
            ms->op.fh.fsid = fs->sbc.fsid;
            ms->op.p.t_submit = timer_now();
            ms->state = 1;
            op->p.mk = ms;
            if (fs_node_post_op(fs->sh, (uint32_t)fs->node, itgt, &ms->op) != 0) {
                mk_put(fs, op);
                POLL(op);   /* 輪が一杯: 次の step でまた */
            }
            fs->ns.mk_remote++;
            op->p.wait = W_MK;
            return 0;
        }
    }
    if (ms != NULL) {
        /* 頼んだ inode が返った: 名前の項目と「つないだ」の記録を書く */
        if (__atomic_load_n(&ms->state, __ATOMIC_ACQUIRE) != 2u) {
            if (mk_lost(ms)) { mk_put(fs, op); POLL(op); }   /* 頼んだ先が引き継がれた: 頼み直す */
            op->p.wait = W_MK;
            return 0;
        }
        if (ms->status == MK_MOVED) { mk_put(fs, op); POLL(op); }
        if (ms->status != VFS_OK) { const int st = ms->status; op->p.why = 200000u + ms->op.p.why; mk_put(fs, op); op->status = st; return 1; }
        SPACE(fs, op, 8u);
        TRY(fs, op, fs_bt_prepare(&dbt, dk, op));
        if (fs_fi_room(fs, 1u) != 0) WAIT_EVENT(fs, op);
        TRY(fs, op, fs_txn_begin(fs, op, 24));
        /* ---- 変える ---- */
        (void)fs_tok_acquire(fs, TOK_DIR, dp->ino, TOK_WRITE, op);
        fs_dent_t nd;
        kmemset(&nd, 0, sizeof(nd));
        nd.ino = ms->ino;
        nd.type = (uint8_t)type;
        nd.namelen = (uint8_t)len;
        kmemcpy(nd.name, op->name, len);
        if (fs_bt_insert(&dbt, dk, &nd, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        if (fs_fi_add_ino(fs, ms->ino, FS_FI_K_LINK, fs_route_ino(fs->sh, ms->ino)) != 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_dirty(fs, dcb);
        dp->dir_seq++;
        if (type == FS_IT_DIR) dp->nlink++;
        fs_touch(fs, dp, 1, 1);
        fs_attr_of(fs, dp, &op->dir_attr);
        op->out_fh = ms->fh;
        op->attr = ms->attr;
        mk_put(fs, op);
        FAIL(op, VFS_OK);
    }
    SPACE(fs, op, 32u);
    /* 揃える: 新しい inode の番号の道と、ディレクトリの項目の道 */
    uint64_t ino_peek;
    const uint32_t lane = fs_lane_pick(fs, dp->ino, cookie);
    if (lane == FS_LANES_MAX) POLL(op);   /* レーンを受け持っていない(参加・離脱の途中): 次に見るときは受け持つノードへ頼む */
    TRY(fs, op, fs_peek_ino(fs, &ino_peek, lane, op));
    const fs_key_t ik = ino_peek;
    TRY(fs, op, fs_bt_prepare(fs_itree(fs, ik), ik, op));
    TRY(fs, op, fs_bt_prepare(&dbt, dk, op));
    TRY(fs, op, fs_txn_begin(fs, op, (lnk_len > FS_SYMLINK_MAX ? 41 : 40) + (n_inh ? 1 : 0)));
    /* ---- 変える(ここから先は待たない)---- */
    (void)fs_tok_acquire(fs, TOK_DIR, dp->ino, TOK_WRITE, op);
    uint64_t ino;
    if (fs_alloc_ino(fs, &ino, lane, op) != 0 || ino != ino_peek) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_inode_t ni;   /* 前は static で全部のノードが分け合い、同時に作ると中身が入れ替わった(段階 12)*/
    make_fill(fs, op, dp, type, lnk_len, &ni);
    const uint64_t dino = dp->ino;
    if (make_inode(fs, op, &ni, ino, s_inh, n_inh, op->name2, lnk_len) != 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    /* inode の木を変えたので、ディレクトリの inode を引き直す(葉が分かれて動いたかもしれない)*/
    int r = fs_iget(fs, dino, &dp, &dcb, op);
    if (r < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_extent_bt(fs, &dbt, dp, dcb);
    fs_dent_t nd;
    kmemset(&nd, 0, sizeof(nd));
    nd.ino = ino;
    nd.type = (uint8_t)type;
    nd.namelen = (uint8_t)len;
    kmemcpy(nd.name, op->name, len);
    r = fs_bt_insert(&dbt, dk, &nd, op);
    if (r < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_dirty(fs, dcb);
    dp->dir_seq++;
    if (type == FS_IT_DIR) dp->nlink++;
    fs_touch(fs, dp, 1, 1);
    fs_attr_of(fs, dp, &op->dir_attr);
    r = fs_iget(fs, ino, &ip, &icb, op);
    if (r < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fh_of(fs, ip, &op->out_fh);
    fs_attr_of(fs, ip, &op->attr);
    FAIL(op, VFS_OK);
}

/* ---- ストリームのディレクトリ(段階 9。vfs.h の VFS_OP_STREAMDIR)---- */
static int op_streamdir(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *bp, *ip;
    uint32_t bcb, icb;
    TRY(fs, op, iget_fh(fs, &op->fh, &bp, &bcb, op));
    if ((bp->type != FS_IT_REG && bp->type != FS_IT_DIR) || (bp->flags & FS_IF_STREAMDIR)) FAIL(op, VFS_EPERM);
    if (op->flags & VFS_SD_DROP) {
        /* ストリームを全部捨てる: ディレクトリを切り離して orphan にする(中身は reap が片付ける)*/
        if (bp->sdir == 0) { fs_attr_of(fs, bp, &op->attr); FAIL(op, VFS_OK); }
        if (fs->ro || fs->failed) FAIL(op, fs->failed ? VFS_EIO : VFS_EROFS);
        const uint64_t sino = bp->sdir, bino = bp->ino;
        const uint64_t me[1] = { bino };
        TRY(fs, op, lock_check(fs, op, me, 1, 0));
        TRY(fs, op, fs_iget(fs, sino, &ip, &icb, op));
        TRY(fs, op, fs_orph_prep(fs, sino, op));
        TRY(fs, op, fs_txn_begin(fs, op, 12));
        /* ---- 変える(ここから先は待たない)---- */
        if (fs_iget(fs, bino, &bp, &bcb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        (void)fs_tok_acquire(fs, TOK_INODE, bino, TOK_WRITE, op);
        if (fs_iget(fs, sino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_drop_link(fs, op, ip, icb, 1);
        if (fs_iget(fs, bino, &bp, &bcb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_dirty(fs, bcb);
        bp->sdir = 0;
        fs_attr_of(fs, bp, &op->attr);
        FAIL(op, VFS_OK);
    }
    if (bp->sdir) {
        const uint64_t sino = bp->sdir;
        TRY(fs, op, fs_iget(fs, sino, &ip, &icb, op));
        TRY(fs, op, iget_fh(fs, &op->fh, &bp, &bcb, op));
        if (bp->sdir != sino) WAIT_EVENT(fs, op);
        TRY(fs, op, fs_iget(fs, sino, &ip, &icb, op));
        fh_of(fs, ip, &op->out_fh);
        fs_attr_of(fs, ip, &op->attr);
        TRY(fs, op, iget_fh(fs, &op->fh, &bp, &bcb, op));
        fs_attr_of(fs, bp, &op->dir_attr);
        FAIL(op, VFS_OK);
    }
    if (!(op->flags & VFS_SD_CREATE)) FAIL(op, VFS_ENOENT);
    if (fs->ro || fs->failed) FAIL(op, fs->failed ? VFS_EIO : VFS_EROFS);
    const uint64_t me[1] = { bp->ino };
    TRY(fs, op, lock_check(fs, op, me, 1, 0));
    SPACE(fs, op, 32u);
    uint64_t ino_peek;
    const uint32_t lane = fs_ino_lane(bp->ino);   /* ストリームのディレクトリはファイルと同じレーン(= 同じノード)*/
    TRY(fs, op, fs_peek_ino(fs, &ino_peek, lane, op));
    const fs_key_t ik = ino_peek;
    TRY(fs, op, fs_bt_prepare(fs_itree(fs, ik), ik, op));
    TRY(fs, op, fs_txn_begin(fs, op, 24));
    /* ---- 変える(ここから先は待たない)---- */
    if (fs_iget(fs, op->fh.ino, &bp, &bcb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    (void)fs_tok_acquire(fs, TOK_INODE, bp->ino, TOK_WRITE, op);
    uint64_t ino;
    if (fs_alloc_ino(fs, &ino, lane, op) != 0 || ino != ino_peek) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_inode_t ni;
    kmemset(&ni, 0, sizeof(ni));
    const uint64_t now = vfs_time_from_unix_ns(osal_wallclock_ns());
    ni.ino = ino;
    ni.gen = op->p.txn;
    ig_put(fs, ino, ni.gen);
    ni.type = FS_IT_DIR;
    ni.mode = 0777u;
    ni.uid = bp->uid;
    ni.gid = bp->gid;
    ni.nlink = 2;
    ni.flags = FS_IF_STREAMDIR;
    ni.atime_ns = ni.mtime_ns = ni.ctime_ns = ni.btime_ns = now;
    ni.change = 1;
    ni.parent = bp->ino;
    const uint64_t bino = bp->ino;
    int r = fs_bt_insert(fs_itree(fs, ik), ik, &ni, op);
    if (r < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    if (fs_iget(fs, bino, &bp, &bcb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }   /* 木が変わったので引き直す */
    fs_dirty(fs, bcb);
    bp->sdir = ino;
    fs_attr_of(fs, bp, &op->dir_attr);
    if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fh_of(fs, ip, &op->out_fh);
    fs_attr_of(fs, ip, &op->attr);
    FAIL(op, VFS_OK);
}

static int op_link(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *dp, *ip;
    uint32_t dcb, icb, len;
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
    if (ip->type == FS_IT_DIR) FAIL(op, VFS_EISDIR);
    if (ip->nlink >= 65000u) FAIL(op, VFS_EMLINK);
    const uint8_t itype = (uint8_t)ip->type;   /* 下で dp を読むと ip の入れ物が追い出されうる */
    TRY(fs, op, iget_fh(fs, &op->fh2, &dp, &dcb, op));
    if (dp->type != FS_IT_DIR) FAIL(op, VFS_ENOTDIR);
    TRY(fs, op, fs_may(fs, op->cred, dp, 3));
    fs_wcc_of(dp, &op->pre2);
    TRY(fs, op, name_ok(op->name, &len));
    if (is_dot(op->name, len)) FAIL(op, VFS_EEXIST);
    /* fs.protected_hardlinks は判定しない: Linux では linkat(2) の入口(may_linkat)にあり、knfsd が呼ぶ vfs_link には
     * 無い(knfsd + ext4 で他人の読めないファイルへのリンクが通ることを確かめた)。SMB で要るなら段階 4 で口を分ける */
    fs_bt_t dbt;
    fs_cur_t c;
    fs_dslot_t *d;
    uint64_t cookie;
    fs_extent_bt(fs, &dbt, dp, dcb);
    const int fr = dir_find(fs, dp, &dbt, op->name, len, &c, &d, &cookie, op);
    TRY(fs, op, fr);
    if (fr == 1) FAIL(op, VFS_EEXIST);
    const uint64_t me[2] = { dp->ino, op->fh.ino };
    TRY(fs, op, lock_check(fs, op, me, 2, 0));
    const fs_key_t dk = cookie;
    TRY(fs, op, fs_bt_prepare(&dbt, dk, op));
    TRY(fs, op, fs_txn_begin(fs, op, 24));
    TRY(fs, op, iget_fh(fs, &op->fh2, &dp, &dcb, op));
    (void)fs_tok_acquire(fs, TOK_DIR, dp->ino, TOK_WRITE, op);
    (void)fs_tok_acquire(fs, TOK_INODE, op->fh.ino, TOK_WRITE, op);
    fs_extent_bt(fs, &dbt, dp, dcb);
    fs_dent_t nd;
    kmemset(&nd, 0, sizeof(nd));
    nd.ino = op->fh.ino;
    nd.type = itype;
    nd.namelen = (uint8_t)len;
    kmemcpy(nd.name, op->name, len);
    if (fs_bt_insert(&dbt, dk, &nd, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_dirty(fs, dcb);
    dp->dir_seq++;
    fs_touch(fs, dp, 1, 1);
    fs_attr_of(fs, dp, &op->dir_attr);
    if (fs_iget(fs, op->fh.ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_dirty(fs, icb);
    ip->nlink++;
    fs_touch(fs, ip, 0, 1);
    fs_attr_of(fs, ip, &op->attr);
    FAIL(op, VFS_OK);
}

/* 消しかけの木の全部のレーンを見直す(一覧が溢れた・引き継いだ)。受け持ちでないレーンの、消したノードが片付ける印(FS_IF_RFAR)のものも
 * 拾う(段階 29.3b。前は、溢れた分と止まったノードの分が次の mount まで残った)。生きているノードが片付けている途中のものも拾うが、
 * 片付け(fs_reap_step)は 1 段ごとに書きの錠を取って inode を読み直すので、続きを進めるか「無い」で終わるだけ */
static void fs_orphan_scan_all(fs_t *fs)
{
    fs->orphan_ovf = 1;
    fs->lscan_far = 1;
    kmemset(fs->lscan, 0xFF, sizeof(fs->lscan));
}

void fs_orphan_add(fs_t *fs, uint64_t ino, int far)
{
    for (uint32_t i = 0; i < fs->norphan; i++) if (fs->orphan[i] == ino) return;
    if (fs->norphan < FS_ORPHANS) {
        fs->orphan_far[fs->norphan] = (uint8_t)(far != 0);
        fs->orphan[fs->norphan++] = ino;
    } else {   /* 一覧が空いたら消しかけの木から拾う(前は次の mount まで残った)*/
        fs_orphan_scan_all(fs);
        kmemset(fs->lneed, 0xFF, sizeof(fs->lneed));
    }
}

/* ---- 消しかけの木(版 4、段階 16.2 の区切り 3)----
 * FS_IF_ORPHAN(リンクが 0 で中身の解放がまだ)と FS_IF_PEND(頼まれて作り、名前の項目がまだ)の inode の番号。mount と引き継ぎは
 * inode の木を全部読まず、これだけを見る。inode の旗と同じ txn で書く */
uint32_t g_fs_test_noreap;   /* 試験: 片付けを始めない(`fsorph`)*/
uint32_t g_fs_test_noorph;   /* 陰性対照: 木に入れない(`fs noorph 1`)*/
int fs_orph_prep(fs_t *fs, uint64_t ino, vfs_op_t *op) { return fs_bt_prepare(fs_otree(fs, ino), ino, op); }
int fs_orph_put(fs_t *fs, uint64_t ino, vfs_op_t *op)
{
    if (g_fs_test_noorph) return 0;
    const int r = fs_bt_insert(fs_otree(fs, ino), ino, "", op);
    return r == -VFS_EEXIST ? 0 : r;
}
int fs_orph_del(fs_t *fs, uint64_t ino, vfs_op_t *op)
{
    const int r = fs_bt_delete(fs_otree(fs, ino), ino, op);
    return r == -VFS_ENOENT ? 0 : r;
}

/* 消しかけの木の根と葉を、これから見る 8 本分先に読んでおく(待たずにトークンを取れるものだけ)。先に読むのは窓 1 つにつき、根を 1 回・
 * 葉を 3 回まで: 待つたびに読み直すと、キャッシュが小さく FS が多いときに互いに追い出し合って進まない(FS 256 個の mount が 2 秒から 20 秒に
 * なった)。p.a = 読んだ窓の終わり、p.b = 葉を読む残りの回数 */
enum { LA_ALL = 0, LA_KNOWN /* 受け持つもの */, LA_SCAN /* 見直すもの */ };
static void lane_ahead(fs_t *fs, vfs_op_t *op, uint32_t lane, int which)
{
    const int fresh = lane >= op->p.a;
    if (!fresh && op->p.b == 0) return;
    const uint32_t end = fresh ? fs->sbc.nlanes : (uint32_t)op->p.a;
    uint32_t n = 0, k = lane;
    for (; k < end && n < 8u; k++) {
        if (which == LA_KNOWN && !fs_lane_known(fs, k)) continue;
        if (which == LA_SCAN && k != lane && (!(fs->lscan[k / 64u] >> (k & 63u) & 1u) || !(fs->lscan_far || fs_lane_mine(fs, k)))) continue;
        n++;
        const uint64_t rb = fs->sbc.lroot_start + k;
        if (fs->multi && !fs_tok_ahead(fs, fs_tok_slot_blk(fs->sh, rb))) continue;
        const int lr = fs_bget(fs, rb, NULL);
        if (lr < 0) continue;
        const uint64_t ob = ((const fs_lroot_t *)(const void *)fs_bdata(fs, (uint32_t)lr))->orph_root;
        if (ob == 0 || ob >= fs->sbc.nblocks || (fs->multi && !fs_tok_ahead(fs, fs_tok_slot_blk(fs->sh, ob)))) continue;
        (void)fs_bget(fs, ob, NULL);
    }
    if (fresh) { op->p.a = k; op->p.b = 3; }
    else op->p.b--;
}

/* 一覧に載らなかったもの・新しく受けたレーン(段階 29.3b)のものを、消しかけの木から拾う(片付けの操作の 1 つ。番号 0 の REAP)。
 * どのレーンを見るかは lscan の印で持ち、orphan_ovf は印が残っている間立っている。印は見始めるときに下ろす(見ている間に溢れた・受けたら
 * また立つので、もう 1 度見る)。16 本ごとに操作を終える: 1 つの操作で続けると、レーンを受け続ける間終わらず、一番古い操作として
 * ノードがトークンを返さなくなる(30 us ごとに渡し続けて止まった)。p.d = 見ているレーン + 1、p.e = 続きの番号、p.f = 見た数 */
int fs_orph_refill(fs_t *fs, vfs_op_t *op)
{
    const uint32_t nl = fs->sbc.nlanes;
    if (fs->multi) fs->tok_intent = TK_R;   /* 見るだけ: 片付けの操作は書きの向きなので、ほかのノードのレーンの木を取り上げてしまう */
    for (uint32_t k = 0; op->p.d == 0; k++) {
        const uint32_t l = (fs->lscan_pos + k) % nl;
        const uint64_t bit = 1ull << (l & 63u);
        if (k == nl) { fs->orphan_ovf = fs->lscan_far = 0; FAIL(op, VFS_OK); }
        if (!(fs->lscan[l / 64u] & bit)) continue;
        if (!fs->lscan_far && !fs_lane_mine(fs, l)) { fs->lscan[l / 64u] &= ~bit; continue; }
        if (op->p.f >= 16) { fs->lscan_pos = l; FAIL(op, VFS_OK); }
        if (l < fs->lscan_pos) op->p.a = 0;   /* 端を回った */
        fs->lscan[l / 64u] &= ~bit;
        fs->lneed[l / 64u] &= ~bit;
        fs->lscan_pos = l;
        op->p.f++;
        op->p.d = l + 1u;
        op->p.e = 0;
    }
    const uint32_t lane = (uint32_t)op->p.d - 1u;
    const int mine = fs_lane_mine(fs, lane);
    if (op->p.e == 0) lane_ahead(fs, op, lane, LA_SCAN);
    fs_cur_t c;
    fs_bt_t *ot = fs_lane_otree(fs, lane);
    int r = fs_bt_seek(ot, op->p.e, &c, op);
    for (unsigned n = 0; r == 1 && n < 32u; n++) {
        const uint64_t ino = fs_bt_key(ot, &c);
        fs_inode_t *ip;
        uint32_t icb;
        const int ir = fs_iget(fs, ino, &ip, &icb, op);
        if (ir == FS_MISS) WAIT_EVENT(fs, op);
        const int far = fs->multi && ir == 0 && (ip->flags & FS_IF_RFAR);
        if (ir == 0 && (ip->flags & FS_IF_ORPHAN) && (far ? fs->lscan_far : mine)) {
            if (fs->norphan >= FS_ORPHANS) {   /* 一杯: 残りは次に空いたとき */
                fs->lscan[lane / 64u] |= 1ull << (lane & 63u);
                fs->lneed[lane / 64u] |= 1ull << (lane & 63u);
                FAIL(op, VFS_OK);
            }
            fs_orphan_add(fs, ino, far);
        }
        op->p.e = ino + 1u;
        r = fs_bt_next(ot, &c, op);
    }
    if (r == FS_MISS) WAIT_EVENT(fs, op);
    if (r < 0) FAIL(op, -r);
    if (r == 0) op->p.d = 0;
    return 0;
}

/* inode の nlink を 1 減らし、0 になったら orphan にする(中身は後で解放)*/
void fs_drop_link(fs_t *fs, vfs_op_t *op, fs_inode_t *ip, uint32_t icb, int is_dir)
{
    fs_dirty(fs, icb);
    if (is_dir) ip->nlink = 0;
    else if (ip->nlink) ip->nlink--;
    fs_touch(fs, ip, 0, 1);
    if (ip->nlink == 0) {
        ip->flags |= FS_IF_ORPHAN;
        /* ほかのノードが受け持つ(渡す途中も)レーンのもの(RMDIR・上書きの RENAME)も、消したこのノードが片付ける */
        const int far = !fs_lane_mine(fs, fs_ino_lane(ip->ino));
        if (far) ip->flags |= FS_IF_RFAR;
        if (fs_orph_put(fs, ip->ino, op) < 0) FS_SET_RO(fs);
        fs_orphan_add(fs, ip->ino, far);
    }
}

/* U16: 名前の指すもの ino が、頼んだ人の思っているものか(only_ino が 0 なら条件なし)。inode の番号は使い回すので世代も照らす。
 * 読みが要れば FS_MISS(何も変えていない)。inode を引くので、呼んだ後はディレクトリの枠を引き直す */
static int only_ok(fs_t *fs, vfs_op_t *op, uint64_t ino)
{
    if (op->p.only_ino == 0) return 0;
    if (op->p.only_ino != ino) return -VFS_ENOENT;
    if (ig_same(fs, ino, op->p.only_gen)) { fs->ns.only_fast++; return 0; }
    fs->ns.only_read++;
    fs_inode_t *ip;
    uint32_t cb;
    const int r = fs_iget(fs, ino, &ip, &cb, op);
    if (r < 0) return r;
    return ip->gen == op->p.only_gen ? 0 : -VFS_ENOENT;
}

/* REMOVE / RMDIR */
static int op_remove(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *dp, *ip;
    uint32_t dcb, icb, len;
    const int rmdir = op->type == VFS_OP_RMDIR;
    TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
    if (dp->type != FS_IT_DIR) FAIL(op, VFS_ENOTDIR);
    TRY(fs, op, fs_may(fs, op->cred, dp, 3));
    TRY(fs, op, name_ok(op->name, &len));
    if (is_dot(op->name, len)) FAIL(op, VFS_EACCES);   /* knfsd の nfsd_unlink と同じ */
    fs_bt_t dbt;
    fs_cur_t c;
    fs_dslot_t *d;
    uint64_t cookie;
    fs_extent_bt(fs, &dbt, dp, dcb);
    const int fr = dir_find(fs, dp, &dbt, op->name, len, &c, &d, &cookie, op);
    TRY(fs, op, fr);
    if (fr == 0) FAIL(op, VFS_ENOENT);
    const uint64_t tino = d->ino;
    const uint32_t ttype = d->type;
    const uint32_t towner = fs->multi ? fs_route_ino(fs->sh, tino) : (uint32_t)fs->node;
    if (op->p.only_ino != 0) {
        TRY(fs, op, only_ok(fs, op, tino));
        TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
        fs_extent_bt(fs, &dbt, dp, dcb);
    }
    if (!rmdir && ttype != FS_IT_DIR && !(dp->mode & 01000u) && towner != (uint32_t)fs->node && fs_node_up(fs->sh, towner)) {
        /* 区切り 3: inode はほかのノードが受け持つ。名前の項目を外し、「外した」の記録(FS_FI_K_DROP)を同じ txn で書く。
         * nlink は記録が届いたノードが減らす(inode を触らないのでトークンを受け渡さない)。sticky のディレクトリは
         * 持ち主を見るので前の形 */
        const uint64_t me1[1] = { dp->ino };
        TRY(fs, op, lock_check(fs, op, me1, 1, 0));
        fs_wcc_of(dp, &op->pre);
        const fs_key_t dk = cookie;
        TRY(fs, op, fs_bt_prepare_del(&dbt, dk, op));
        if (fs_fi_room(fs, 1u) != 0) WAIT_EVENT(fs, op);
        TRY(fs, op, fs_txn_begin(fs, op, 24));
        (void)fs_tok_acquire(fs, TOK_DIR, dp->ino, TOK_WRITE, op);
        (void)fs_tok_acquire(fs, TOK_INODE, tino, TOK_WRITE, op);
        if (fs_bt_delete(&dbt, dk, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        if (fs_fi_add_ino(fs, tino, FS_FI_K_DROP, towner) != 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_dirty(fs, dcb);
        if (dp->dir_seq) dp->dir_seq--;
        fs_touch(fs, dp, 1, 1);
        fs_attr_of(fs, dp, &op->dir_attr);
        fs->ns.rm_remote++;
        FAIL(op, VFS_OK);
    }
    TRY(fs, op, fs_iget(fs, tino, &ip, &icb, op));
    TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
    if (!sticky_ok(op->cred, dp, ip)) FAIL(op, VFS_EPERM);
    TRY(fs, op, fs_iget(fs, tino, &ip, &icb, op));
    if (rmdir && ip->type != FS_IT_DIR) FAIL(op, VFS_ENOTDIR);
    if (!rmdir && ip->type == FS_IT_DIR) FAIL(op, VFS_EISDIR);
    if (rmdir && ip->dir_seq != 0) FAIL(op, VFS_ENOTEMPTY);
    const uint64_t me[2] = { dp->ino, tino };
    TRY(fs, op, lock_check(fs, op, me, 2, 0));
    TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
    fs_wcc_of(dp, &op->pre);
    fs_extent_bt(fs, &dbt, dp, dcb);
    const fs_key_t dk = cookie;
    TRY(fs, op, fs_bt_prepare_del(&dbt, dk, op));
    TRY(fs, op, fs_orph_prep(fs, tino, op));
    TRY(fs, op, fs_txn_begin(fs, op, 28));
    (void)fs_tok_acquire(fs, TOK_DIR, dp->ino, TOK_WRITE, op);
    (void)fs_tok_acquire(fs, TOK_INODE, tino, TOK_WRITE, op);
    if (fs_bt_delete(&dbt, dk, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_dirty(fs, dcb);
    if (dp->dir_seq) dp->dir_seq--;
    if (rmdir && dp->nlink > 2u) dp->nlink--;
    fs_touch(fs, dp, 1, 1);
    fs_attr_of(fs, dp, &op->dir_attr);
    if (fs_iget(fs, tino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_drop_link(fs, op, ip, icb, rmdir);
    FAIL(op, VFS_OK);
}

static int op_rename(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *sd, *dd, *si, *di = NULL;
    uint32_t sdcb, ddcb, sicb, dicb = 0, slen, dlen;
    TRY(fs, op, iget_fh(fs, &op->fh, &sd, &sdcb, op));
    TRY(fs, op, iget_fh(fs, &op->fh2, &dd, &ddcb, op));
    if (sd->type != FS_IT_DIR || dd->type != FS_IT_DIR) FAIL(op, VFS_ENOTDIR);
    TRY(fs, op, fs_may(fs, op->cred, dd, 3));
    TRY(fs, op, iget_fh(fs, &op->fh, &sd, &sdcb, op));
    TRY(fs, op, fs_may(fs, op->cred, sd, 3));
    TRY(fs, op, name_ok(op->name, &slen));
    TRY(fs, op, name_ok(op->name2, &dlen));
    if (is_dot(op->name, slen) || is_dot(op->name2, dlen)) FAIL(op, VFS_EINVAL);
    fs_bt_t sbt, dbt;
    fs_cur_t c;
    fs_dslot_t *sdent, *ddent = NULL;
    uint64_t scookie, dcookie;
    fs_extent_bt(fs, &sbt, sd, sdcb);
    int r = dir_find(fs, sd, &sbt, op->name, slen, &c, &sdent, &scookie, op);
    TRY(fs, op, r);
    if (r == 0) FAIL(op, VFS_ENOENT);
    const uint64_t sino = sdent->ino;
    TRY(fs, op, only_ok(fs, op, sino));
    TRY(fs, op, iget_fh(fs, &op->fh2, &dd, &ddcb, op));
    fs_extent_bt(fs, &dbt, dd, ddcb);
    r = dir_find(fs, dd, &dbt, op->name2, dlen, &c, &ddent, &dcookie, op);
    TRY(fs, op, r);
    const int dexists = r == 1;
    const uint64_t dino = dexists ? ddent->ino : 0;
    TRY(fs, op, fs_iget(fs, sino, &si, &sicb, op));
    const int sdir = si->type == FS_IT_DIR;
    TRY(fs, op, iget_fh(fs, &op->fh, &sd, &sdcb, op));
    if (!sticky_ok(op->cred, sd, si)) FAIL(op, VFS_EPERM);
    if (sdir && op->fh.ino != op->fh2.ino) TRY(fs, op, fs_may(fs, op->cred, si, 2));   /* ".." を書き換える */
    TRY(fs, op, fs_iget(fs, sino, &si, &sicb, op));
    if (dexists) {
        if (dino == sino) {   /* 同じ inode(ハードリンクどうし / 同じ名前): 何もしない */
            TRY(fs, op, iget_fh(fs, &op->fh2, &dd, &ddcb, op));
            fs_attr_of(fs, dd, &op->dir2_attr);
            fs_wcc_of(dd, &op->pre2);   /* 変えていない: 前と後が同じ(NFSv4 の change_info)*/
            TRY(fs, op, iget_fh(fs, &op->fh, &sd, &sdcb, op));
            fs_attr_of(fs, sd, &op->dir_attr);
            fs_wcc_of(sd, &op->pre);
            FAIL(op, VFS_OK);
        }
        TRY(fs, op, fs_iget(fs, dino, &di, &dicb, op));
        TRY(fs, op, iget_fh(fs, &op->fh2, &dd, &ddcb, op));
        if (!sticky_ok(op->cred, dd, di)) FAIL(op, VFS_EPERM);
        TRY(fs, op, fs_iget(fs, dino, &di, &dicb, op));
        if (sdir && di->type != FS_IT_DIR) FAIL(op, VFS_ENOTDIR);
        if (!sdir && di->type == FS_IT_DIR) FAIL(op, VFS_EISDIR);
        if (di->type == FS_IT_DIR && di->dir_seq != 0) FAIL(op, VFS_ENOTEMPTY);
    }
    if (sdir && op->fh.ino != op->fh2.ino) {
        /* 自分の下へは動かせない: 行き先から根まで親をたどる */
        uint64_t x = op->fh2.ino;
        for (unsigned depth = 0; depth < 4096u; depth++) {
            if (x == sino) FAIL(op, VFS_EINVAL);
            if (x == fs->sbc.root_ino) break;
            fs_inode_t *xp;
            uint32_t xcb;
            TRY(fs, op, fs_iget(fs, x, &xp, &xcb, op));
            x = xp->parent;
        }
    }
    const uint64_t me[4] = { op->fh.ino, op->fh2.ino, sino, dino };
    TRY(fs, op, lock_check(fs, op, me, 4, 0));
    /* 揃える: 元の項目の道、行き先の項目の道 */
    TRY(fs, op, iget_fh(fs, &op->fh, &sd, &sdcb, op));
    fs_wcc_of(sd, &op->pre);
    fs_extent_bt(fs, &sbt, sd, sdcb);
    const fs_key_t sk = scookie, dk = dcookie;
    TRY(fs, op, fs_bt_prepare_del(&sbt, sk, op));
    TRY(fs, op, iget_fh(fs, &op->fh2, &dd, &ddcb, op));
    fs_wcc_of(dd, &op->pre2);
    fs_extent_bt(fs, &dbt, dd, ddcb);
    TRY(fs, op, fs_bt_prepare(&dbt, dk, op));
    if (dexists) TRY(fs, op, fs_orph_prep(fs, dino, op));
    TRY(fs, op, fs_txn_begin(fs, op, 44));
    /* ---- 変える ---- */
    (void)fs_tok_acquire(fs, TOK_DIR, op->fh.ino, TOK_WRITE, op);
    (void)fs_tok_acquire(fs, TOK_DIR, op->fh2.ino, TOK_WRITE, op);
    (void)fs_tok_acquire(fs, TOK_INODE, sino, TOK_WRITE, op);
    if (dexists) {
        /* 行き先の項目を書き換える(key はそのまま = その名前のクッキーは変わらない)*/
        fs_cur_t dc;
        if (fs_bt_lookup(&dbt, dk, &dc, op) != 1) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_dirty(fs, fs_bt_val_cb(&dc));
        fs_dslot_t *x = (fs_dslot_t *)fs_bt_val(&dbt, &dc);
        x->ino = sino;
        x->type = (uint8_t)si->type;
    } else {
        fs_dent_t nd;
        kmemset(&nd, 0, sizeof(nd));
        nd.ino = sino;
        nd.type = (uint8_t)si->type;
        nd.namelen = (uint8_t)dlen;
        kmemcpy(nd.name, op->name2, dlen);
        if (fs_bt_insert(&dbt, dk, &nd, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    }
    /* 元の項目を消す(同じディレクトリなら、入れた後の木で引き直す)*/
    if (fs_iget(fs, op->fh.ino, &sd, &sdcb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_extent_bt(fs, &sbt, sd, sdcb);
    if (fs_bt_delete(&sbt, sk, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_dirty(fs, sdcb);
    if (sd->dir_seq) sd->dir_seq--;
    if (sdir && op->fh.ino != op->fh2.ino && sd->nlink > 2u) sd->nlink--;
    fs_touch(fs, sd, 1, 1);
    fs_attr_of(fs, sd, &op->dir_attr);
    if (fs_iget(fs, op->fh2.ino, &dd, &ddcb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_dirty(fs, ddcb);
    if (!dexists) dd->dir_seq++;
    if (sdir && op->fh.ino != op->fh2.ino) dd->nlink++;          /* 子のディレクトリが移ってきた */
    if (dexists && di != NULL && di->type == FS_IT_DIR && dd->nlink > 2u) dd->nlink--;   /* 上書きで消えた子のディレクトリ */
    fs_touch(fs, dd, 1, 1);
    fs_attr_of(fs, dd, &op->dir2_attr);
    if (op->fh.ino == op->fh2.ino) op->dir_attr = op->dir2_attr;
    if (fs_iget(fs, sino, &si, &sicb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_dirty(fs, sicb);
    if (sdir) si->parent = op->fh2.ino;
    fs_touch(fs, si, 0, 1);
    fs_attr_of(fs, si, &op->attr);
    if (dexists) {
        if (fs_iget(fs, dino, &di, &dicb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_drop_link(fs, op, di, dicb, di->type == FS_IT_DIR);
    }
    FAIL(op, VFS_OK);
}

/* READDIRPLUS の形: 項目ごとに inode を引いて属性と世代を添える。1 回に VFS_RDPLUS_MAX 項目まで(inode を引く分だけ
 * 重いので、1 回の呼び出しを 50 us に収める)。inode を引くのに読みが要れば、最初からやり直す(何も変えていない)*/
static int readdir_plus(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *dp;
    uint32_t dcb;
    TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
    uint8_t *out = (uint8_t *)op->buf;
    uint64_t used = 0, n = 0;
    const uint64_t cookie = op->off;
    const uint64_t self = dp->ino, parent = dp->parent;
    /* 読みが要った項目から先は書かずに、先の項目の inode の読みも出してから待つ(冷えたときに 1 項目ずつ待たない)*/
    int missed = 0, in_loop = 0;
    uint32_t ahead_n = 0, miss_n = 0;
#define EMITP(ck, ino_, type_, name_, len_) do { \
        const uint32_t _sz = (uint32_t)VFS_DIRENTP_SIZE(len_); \
        if (used + _sz > op->len || n >= VFS_RDPLUS_MAX) goto full; \
        fs_inode_t *_ip; uint32_t _icb; \
        const int _r = fs_iget(fs, (ino_), &_ip, &_icb, op); \
        if (_r == FS_MISS || missed) { miss_n += _r == FS_MISS; missed = 1; if (!in_loop) WAIT_EVENT(fs, op); goto ahead; } \
        vfs_direntp_t *_e = (vfs_direntp_t *)(void *)(out + used); \
        kmemset(_e, 0, sizeof(*_e)); \
        _e->cookie = (ck); _e->ino = (ino_); _e->type = (uint8_t)(type_); _e->namelen = (uint8_t)(len_); \
        kmemcpy(_e->name, (name_), (len_)); _e->name[(len_)] = 0; \
        if (_r == 0 && _ip->nlink != 0) { _e->has_attr = 1; _e->gen = _ip->gen; fs_attr_of(fs, _ip, &_e->attr); } \
        used += _sz; n++; } while (0)
    if (cookie == 0) EMITP(1, self, FS_IT_DIR, ".", 1u);
    if (cookie <= 1) EMITP(2, parent, FS_IT_DIR, "..", 2u);
    {
        TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
        fs_bt_t dbt;
        fs_cur_t c;
        fs_extent_bt(fs, &dbt, dp, dcb);
        const fs_key_t k = cookie < 3 ? 3 : cookie + 1u;
        int r = fs_bt_seek(&dbt, k, &c, op);
        TRY(fs, op, r);
        in_loop = 1;
        while (r == 1) {
            const fs_key_t key = fs_bt_key(&dbt, &c);
            /* 項目を写してから inode を引く(引いた後の項目の場所は使わない)*/
            fs_dent_t dc;
            fs_bt_dent(&dbt, &c, &dc);
            EMITP(key, dc.ino, dc.type, dc.name, dc.namelen);
            if (0) {
ahead:
                if (++ahead_n >= VFS_RDPLUS_AHEAD || miss_n >= VFS_RDPLUS_AHEAD_MISS) WAIT_EVENT(fs, op);
            }
            r = fs_bt_next(&dbt, &c, op);
            if (r != 1 && missed) WAIT_EVENT(fs, op);
            TRY(fs, op, r);
        }
    }
    if (missed) WAIT_EVENT(fs, op);
    op->eof = 1;
    op->count = n;
    TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
    fs_attr_of(fs, dp, &op->dir_attr);
    FAIL(op, VFS_OK);
full:
    op->eof = 0;
    op->count = n;
    if (n == 0) FAIL(op, VFS_EINVAL);
    TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
    fs_attr_of(fs, dp, &op->dir_attr);
    FAIL(op, VFS_OK);
#undef EMITP
}

/* ACCESS(knfsd の nfsd_access と同じ対応: ディレクトリの MODIFY / EXTEND / DELETE は w + x、ファイルは w)*/
static int op_access(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t cb;
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &cb, op));
    const vfs_cred_t *c = op->cred;
    const uint32_t want = (uint32_t)op->len;
    uint32_t got = 0;
    const int dir = ip->type == FS_IT_DIR;
    /* fs_may が FS_MISS / EIO なら(ACL のブロックを読む)戻ってやり直す */
#define ACC(bit, w) do { if (want & (bit)) { const int _m = fs_may(fs, c, ip, (w)); \
                         if (_m == 0) got |= (bit); else if (_m != -VFS_EACCES) TRY(fs, op, _m); } } while (0)
    ACC(VFS_ACC_READ, 4u);
    if (dir) {
        ACC(VFS_ACC_LOOKUP, 1u);
        ACC(VFS_ACC_MODIFY, 3u);
        ACC(VFS_ACC_EXTEND, 3u);
        ACC(VFS_ACC_DELETE, 3u);
    } else {
        ACC(VFS_ACC_MODIFY, 2u);
        ACC(VFS_ACC_EXTEND, 2u);
        ACC(VFS_ACC_EXECUTE, 1u);
    }
#undef ACC
    op->count = got;
    fs_attr_of(fs, ip, &op->attr);
    FAIL(op, VFS_OK);
}

/* READDIR: "."(1)、".."(2)、項目(クッキー = key)。1 回に 256 項目まで */
static int op_readdir(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *dp;
    uint32_t dcb;
    TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
    if (dp->type != FS_IT_DIR) FAIL(op, VFS_ENOTDIR);
    TRY(fs, op, fs_may(fs, op->cred, dp, 4));
    (void)fs_tok_acquire(fs, TOK_DIR, dp->ino, TOK_READ, op);
    if (op->flags & VFS_RDF_PLUS) return readdir_plus(fs, op);
    uint8_t *out = (uint8_t *)op->buf;
    uint64_t used = 0, n = 0;
    const uint64_t cookie = op->off;
    const uint64_t self = dp->ino, parent = dp->parent;
#define EMIT(ck, ino_, type_, name_, len_) do { \
        const uint32_t _sz = (uint32_t)VFS_DIRENT_SIZE(len_); \
        if (used + _sz > op->len) goto full; \
        vfs_dirent_t *_e = (vfs_dirent_t *)(void *)(out + used); \
        _e->cookie = (ck); _e->ino = (ino_); _e->type = (uint8_t)(type_); _e->namelen = (uint8_t)(len_); \
        kmemcpy(_e->name, (name_), (len_)); _e->name[(len_)] = 0; \
        used += _sz; n++; } while (0)
    if (cookie == 0) EMIT(1, self, FS_IT_DIR, ".", 1u);
    if (cookie <= 1) EMIT(2, parent, FS_IT_DIR, "..", 2u);
    {
        fs_bt_t dbt;
        fs_cur_t c;
        fs_extent_bt(fs, &dbt, dp, dcb);
        const fs_key_t k = cookie < 3 ? 3 : cookie + 1u;
        int r = fs_bt_seek(&dbt, k, &c, op);
        TRY(fs, op, r);
        while (r == 1) {
            if (n >= 256u) goto full;
            const fs_key_t key = fs_bt_key(&dbt, &c);
            const fs_dslot_t *d = (const fs_dslot_t *)fs_bt_val(&dbt, &c);
            EMIT(key, d->ino, d->type, fs_bt_dname(&dbt, &c), d->namelen);
            r = fs_bt_next(&dbt, &c, op);
            TRY(fs, op, r);
        }
    }
    op->eof = 1;
    op->count = n;
    fs_attr_of(fs, dp, &op->dir_attr);
    FAIL(op, VFS_OK);
full:
    op->eof = 0;
    op->count = n;
    if (n == 0) FAIL(op, VFS_EINVAL);   /* 1 項目も入らない */
    fs_attr_of(fs, dp, &op->dir_attr);
    FAIL(op, VFS_OK);
#undef EMIT
}

/* ---- mount / unmount ---- */
enum { MS_SB = 0, MS_REPLAY, MS_LOAD, MS_JSB, MS_ORPHAN, MS_DIRTY, MS_DIRTY_WAIT, MS_ROOT,
       MS_FI_READ, MS_FI_APPLY, MS_FI_CLEAR, MS_FI_NEXT, MS_CKPT, MS_CKPT_WAIT, MS_FI_LOAD0, MS_BC_RESET, MS_FI_DROP, MS_AGMAP, MS_JSB_PUT, MS_FI_RO };
#define FI_CHUNK 32u   /* 解放の記録とノードの記録を 1 step に見る数(64 組なら 256 + 64 ブロックある)*/

int g_fs_test_replay_few;   /* 陰性対照: 今のノードの数の組だけを再生する(段階 29.1)*/
static int load_static(fs_t *fs, vfs_op_t *op)
{
    int sb = fs_bget(fs, 0, op);
    if (sb == FS_MISS) return FS_MISS;
    if (sb < 0 || fs_bcheck(fs, fs_bdata(fs, (uint32_t)sb), FS_MAGIC_SB, 0) != 0) {
        if (fs->multi) return -VFS_EIO;
        /* 主が壊れている: 控え(ブロック 4,095)から主を作り直す(番地を 0 に直して封じ直す。mount の txn で主として書かれる)*/
        const int m = fs_bget(fs, (uint64_t)FS_SB2_BLK, op);
        if (m == FS_MISS) return FS_MISS;
        if (m < 0 || fs_bcheck(fs, fs_bdata(fs, (uint32_t)m), FS_MAGIC_SB, (uint64_t)FS_SB2_BLK) != 0) return -VFS_EIO;
        sb = fs_bnew(fs, 0);
        if (sb < 0) return FS_MISS;
        kmemcpy(fs_bdata(fs, (uint32_t)sb), fs_bdata(fs, (uint32_t)m), FS_BLOCK);
        const fs_hdr_t *h = (const fs_hdr_t *)(const void *)fs_bdata(fs, (uint32_t)m);
        fs_bseal(fs, fs_bdata(fs, (uint32_t)sb), FS_MAGIC_SB, 0, h->gen, 0);
        fs->ro = 0;   /* 主を読んだ誤りで読み出し専用に落としたのを戻す(写しで直した)*/
        osal_log(OSAL_LOG_WARN, "fs: スーパーブロックの主を写しから作り直した\n");
    }
    /* 全部揃った: 印を付け(pinned)、形を確かめる */
    const int sbi = fs_bget(fs, 0, op);
    if (sbi < 0 || fs_bcheck(fs, fs_bdata(fs, (uint32_t)sbi), FS_MAGIC_SB, 0)) return -VFS_EIO;
    fs->cbs[sbi].pinned = 1;
    fs->sb_cb = (uint32_t)sbi;
    kmemcpy(&fs->sbc, fs_bdata(fs, (uint32_t)sbi), sizeof(fs_sb_t));
    /* レーンの記録は、作るときに要る分だけを読む(fs_alloc.c の lown_get)*/
    fs_bt_init(&fs->itree, fs, NULL, 0xFFFFFFFFu, FS_TREE_INODE, (uint16_t)sizeof(fs_inode_t), 0);
    fs_bt_init(&fs->otree, fs, NULL, 0xFFFFFFFFu, FS_TREE_ORPH, 0, 0);
    return 0;
}

/* 組 k のノードの記録(当てた番号)を揃える。キャッシュの番号 / FS_MISS / 負 */
static int nrec_get(fs_t *fs, uint32_t k, vfs_op_t *op)
{
    const int r = fs_bget(fs, fs->sbc.nrec_start + k, op);
    if (r < 0) return r;
    const fs_nrec_t *n = (const fs_nrec_t *)(const void *)fs_bdata(fs, (uint32_t)r);
    return n->h.magic == FS_MAGIC_NREC && n->node == k ? r : -VFS_EIO;
}
/* 組 b / FS_FI_BLOCKS の解放の記録のブロック */
static int fiblk_get(fs_t *fs, uint32_t b, vfs_op_t *op)
{
    const int r = fs_bget(fs, fs->sbc.fi_start + b, op);
    if (r < 0) return r;
    const fs_fiblk_t *f = (const fs_fiblk_t *)(const void *)fs_bdata(fs, (uint32_t)r);
    return f->h.magic == FS_MAGIC_FI && f->node == b / FS_FI_BLOCKS ? r : -VFS_EIO;
}
/* 持ち主の組 o が、組 src の記録 seq をもう当てたか。1 = 当てた、0 = まだ、FS_MISS / 負 */
static int fi_done(fs_t *fs, uint32_t o, uint32_t src, uint64_t seq, vfs_op_t *op)
{
    const int r = nrec_get(fs, o, op);
    return r < 0 ? r : seq <= ((const fs_nrec_t *)(const void *)fs_bdata(fs, (uint32_t)r))->fi_hw[src];
}

static int op_mount(fs_t *fs, vfs_op_t *op)
{
    if (fs->bc_attach) {   /* 前の mount の残りを返し、資源の組を使い始める(区切って進む。段階 17.1b)*/
        if (fs_core_attach(fs)) POLL(op);
        fs->bc_attach = 0;
    }
    if (fs->tbl_clr) {   /* 共有の表を区切って消す(ノード 0 の mount だけ。段階 17.1c)*/
        if (fs_node_tables_clear(fs)) POLL(op);
        fs->tbl_clr = 0;
    }
    /* 引き継ぎと参加の途中で、この FS が止まった(shut): 止まったノードはトークンを返さないので、待たずにやめる(段階 29.3c)*/
    if (fs->multi && fs->sh->shut) FAIL(op, VFS_EIO);
    switch (op->off) {
    case MS_SB: {
        int r = fs_bget(fs, 0, op);
        if (r == FS_MISS) WAIT_EVENT(fs, op);
        int bad = r < 0 || fs_bcheck(fs, fs_bdata(fs, (uint32_t)r), FS_MAGIC_SB, 0) != 0;
        if (bad) {
            /* 主が壊れていれば控え(ブロック 4,095)*/
            r = fs_bget(fs, (uint64_t)FS_SB2_BLK, op);
            if (r == FS_MISS) WAIT_EVENT(fs, op);
            if (r < 0 || fs_bcheck(fs, fs_bdata(fs, (uint32_t)r), FS_MAGIC_SB, (uint64_t)FS_SB2_BLK) != 0) {
                osal_log(OSAL_LOG_ERR, "fs: スーパーブロックが主も写しも読めない\n");
                FAIL(op, VFS_EIO);
            }
            osal_log(OSAL_LOG_WARN, "fs: スーパーブロックの主が壊れている。写しを使う\n");
        }
        kmemcpy(&fs->sbc, fs_bdata(fs, (uint32_t)r), sizeof(fs_sb_t));
        const int sbr = fs_sb_check(&fs->sbc, fs->rdonly);
        if (sbr != 0) FAIL(op, -sbr);
        const fs_sb_t *g = &fs->sbc;
        if (g->nblocks > fs->nblocks || g->cap_blocks > g->nblocks || g->fixed_blocks >= g->cap_blocks || g->ag_count == 0 || g->ag_count > FS_MAX_AGS || g->ag_blocks < FS_AG_MIN_BLOCKS ||
            g->ag_nbm != (g->ag_blocks + FS_BMAP_BITS - 1u) / FS_BMAP_BITS || g->ag_nsum > 8u ||
            g->ag_nsum != (g->ag_nbm + FS_SUM_PER_BLOCK - 1u) / FS_SUM_PER_BLOCK ||
            (uint64_t)(g->ag_count - 1u) * g->ag_blocks >= g->nblocks || g->fixed_blocks >= g->nblocks) {
            osal_log(OSAL_LOG_ERR, "fs: スーパーブロックの中身が合わない(ブロック %llu)\n",
                     (unsigned long long)fs->sbc.nblocks);
            FAIL(op, VFS_EIO);
        }
        /* 同じ fsid の FS を 2 つ同時に mount しない: ファイルハンドル・ロック・delegation は fsid で FS を見分ける(ブロック側で写した
         * ボリュームなど。段階 17.1c)*/
        /* 別のコアで同時に mount しているものどうしは、どちらも自分の fsid を書いてから相手のを読む(少なくとも一方が気付く。段階 29.3c)*/
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (fs->node == 0 && !fs->rdonly && !fs->recover) for (uint32_t k = 0; k < FS_MAX_MOUNTS; k++) {
            const fs_t *x = &g_fs[k];
            if (x == fs || !((pub_on(k) && s_pub[k].fsid == fs->sbc.fsid) || (x->in_use && x->nops && x->sbc.fsid == fs->sbc.fsid))) continue;
            osal_log(OSAL_LOG_ERR, "fs: 同じ fsid(%llx)の FS %u がもう mount してある\n", (unsigned long long)fs->sbc.fsid, k);
            FAIL(op, VFS_EBUSY);
        }
        fs->fix_end = g->lroot_start + g->nlanes;
        for (uint32_t k = 0; k < g->nsets; k++) if (g->jnl[k].start + g->jnl[k].len > fs->fix_end) fs->fix_end = g->jnl[k].start + g->jnl[k].len;
        if (fs->node == 0 && !fs->rdonly && !fs->recover) {
            /* 組をノードに割り当てる(段階 29.1): mount のたびに 1 つずつずらし、組の番号とノードの番号が同じだという思い込みを残さない */
            fs->sh->set0 = (uint32_t)(g->mount_count % g->nsets);
            fs->sh->nlanes = g->nlanes;
            fs_part_limit(fs->sh, g->nsets < g->ag_count ? g->nsets : g->ag_count);   /* 1 つのノードに組と AG が 1 つは要る(段階 29.3)*/
            fs_lanes_init(fs->sh);
        }
        fs->set = fs->rdonly ? 0u : fs_set_of(fs, (uint32_t)fs->node);
        /* ノード 0 の mount(とスナップショット)は、今のノードの数に関係なく全部の組のジャーナルを再生する(stamp で新旧を比べる)。
         * 参加・引き継ぎのノードは自分の組だけ */
        const fs_jloc_t *j = &fs->sbc.jnl[fs->set];
        fs->jstart = j->start;
        fs->jlog = j->start + 2u;
        fs->jlen = j->len - 2u;
        fs->jhead = 0;
        fs->replay_set = fs->node == 0 && !fs->recover ? 0u : fs->set;
        fs->replay_stamp = 0;
        op->off = fs->node == 0 && !fs->rdonly && !fs->recover ? MS_AGMAP : MS_REPLAY;
        op->p.state = 0;
        return 0;
    }
    case MS_AGMAP: {   /* AG の表の置き場を取る(段階 17.1e)*/
        const int r = fs_node_ag_map(fs->sh, fs->sbc.ag_count);
        if (r > 0) POLL(op);
        if (r < 0) FAIL(op, -r);
        op->off = MS_REPLAY;
        return 0;
    }
    case MS_BC_RESET: {
        /* 再生の後: 本来の場所が変わったのでキャッシュを捨てて読み直す。区切って消す(1 step 50 us。段階 12)。
         * 消し終わるまではトークンを返さない(返す処理がキャッシュを見る)。捨てるのはこの FS の分だけ */
        if (fs_bc_drop_all(fs)) POLL(op);
        fs->tok_ready = 1;   /* 再生が済んだ: 求められたトークンを返してよい(段階 12)*/
        fs->sb_cb = 0xFFFFFFFFu;
        fs_alloc_reset(fs);
        op->off = MS_LOAD;
        return 0;
    }
    case MS_REPLAY: {
        const int r = fs_replay_step(fs, op);
        if (r < 0) FAIL(op, -r);
        if (r == 0) { op->p.wait = W_EVENT; op->p.wait_gen = fs->event_gen; if (!fs->io_inflight) op->p.wait = W_NONE; return 0; }
        if (fs->node == 0 && !fs->recover && fs->replay_set + 1u < fs->sbc.nsets) {
            fs->replay_set++;   /* 次の組のジャーナル */
            if (g_fs_test_replay_few) while (fs->replay_set + 1u < fs->sbc.nsets && fs_node_of_set(fs, fs->replay_set) >= fs->sh->nn) fs->replay_set++;
            op->p.state = 0;
            return 0;
        }
        fs->replay_set = fs->set;
        fs->replayed_seq = fs->committed_seq;   /* 自分のジャーナルの再生の終わり(fs_replay_step が決めた)*/
        fs_stamp_raise(fs->sh, fs->replay_stamp + 1u);
        fs_jbuf_put(fs);
        op->off = MS_BC_RESET;   /* 次の step からキャッシュを消す */
        return 0;
    }
    case MS_LOAD: {
        /* 枠を消す・AG の表を読む途中は、SB を毎回は見直さない。終わりに 1 度見直す */
        const int mid = fs->sb_cb != 0xFFFFFFFFu && ((fs->bf_pos > 0u && fs->bf_pos < g_fs_sz.bfr) || (fs->agl_pos > 0u && fs->agl_pos < fs->sbc.ag_count));
        const int r = mid ? 0 : load_static(fs, op);
        if (r == FS_MISS) WAIT_EVENT(fs, op);
        if (r < 0) FAIL(op, -r);
        const int a = fs_agt_load(fs, op);   /* AG の表(版 4: ビットマップと要約は読まない)*/
        if (a == FS_POLL) POLL(op);
        if (a == FS_MISS) WAIT_EVENT(fs, op);
        if (a < 0) FAIL(op, -a);
        if (mid) POLL(op);
        if (fs->multi) {
            const int f = fs->fi_loaded ? 0 : fs_fi_load(fs, op);
            if (f == FS_POLL) POLL(op);
            if (f == FS_MISS) WAIT_EVENT(fs, op);
            if (f < 0) FAIL(op, -f);
            if (fs->recover) {
                const int b = fs_alloc_recover(fs, op);
                if (b == FS_POLL) POLL(op);
                if (b == FS_MISS) WAIT_EVENT(fs, op);
                if (b < 0) FAIL(op, -b);
            }
        }
        if (!fs->rdonly) fs_size_mounted(fs);
        fs->ag_ready = 1;
        /* 確定済み = 走らせる txn の 1 つ前(前は fs_jnl_reset の後に txn_seq - 1 としていて、走っている txn そのものを確定済みと
         * 見ていた。1 つのときは mount 自身の txn が最初に入るので表に出なかったが、参加・引き継ぎのノードでは利用者の操作が
         * 最初の txn に入り、写しを書く前に答えた。段階 12 の fscrash で見つけた)*/
        fs->committed_seq = fs->txn_seq - 1u;
        fs_jnl_reset(fs);
        fs->ckpt_inflight = 0;
        if (fs->rdonly) {
            /* 読み出し専用(スナップショット): 何も書かない。orphan も拾わない(解放は本体の仕事)。
             * 見せる fsid に置き換える(同じ inode 番号が本体と別の中身を指すので、ファイルハンドルを分ける)*/
            fs->fsid_disk = fs->sbc.fsid;
            fs->sbc.fsid = fs->fsid_view;
            FS_SET_RO(fs);
            rd_clear(fs);
            op->off = MS_FI_READ;   /* 残っている記録を数えてから(U22)*/
            op->p.d = 0;
            return 0;
        }
        op->off = MS_JSB_PUT;
        return 0;
    }
    case MS_JSB_PUT:
        /* 枠が無いだけならやり直す(前は EIO にしていて、256 個を同時に mount すると参加できないノードが出た。段階 17.1e)*/
        if (fs->failed) FAIL(op, VFS_EIO);
        if (fs_jsb_write_now(fs, 0) != 0) POLL(op);
        op->off = MS_JSB;
        return 0;
    case MS_JSB:
        if (fs->ckpt_inflight) { op->p.wait = W_EVENT; op->p.wait_gen = fs->event_gen; return 0; }
        if (fs->failed) FAIL(op, VFS_EIO);
        /* 引き継ぎは orphan だけ。mount は先に全部の記録を当て(区切り 3: inode の記録で nlink と FS_IF_PEND が変わる)、
         * それから orphan を拾う */
        op->off = fs->recover || fs->node != 0 ? MS_ORPHAN : MS_FI_READ;
        op->p.a = op->p.b = op->p.d = op->p.e = 0;
        return 0;
    case MS_ORPHAN: {
        /* 消しかけの木(版 4)に残った inode を拾う(inode の木は読まない)。1 回に 64 項目まで。
         *  - ノード 0 の mount: 自分が受け持つことになるレーンと、受け持ちでないノードが片付けていた印(FS_IF_RFAR)のもの
         *  - 参加・引き継ぎ: 自分のレーンの、印の無いもの(印のあるものは、生きているノードかノード 0 の mount が片付ける)
         * 全部の記録を当てた後に FS_IF_PEND が残っているもの(頼まれて作ったが、名前の項目が書かれる前に落ちた。区切り 3)も
         * 拾って捨てる。引き継ぎでは、まだ届いていない記録がありうるので次の mount に任せる。
         * 一覧が埋まったらそこで止め、残りは空いてから拾う(fs_orph_refill)*/
        const uint32_t lane = (uint32_t)op->p.d;
        const int first = fs->node == 0 && !fs->recover;
        /* 受け持ちを取り込むのは 1 度だけ。この後に受けたレーンは、mount の後に拾う(段階 29.3b)*/
        if (fs->lane_seen == 0) fs_lanes_sync(fs);
        if (lane < fs->sbc.nlanes && !fs->orphan_ovf) {
            const int mine = fs_lane_known(fs, lane);
            if (!mine && !first) { op->p.d++; op->p.e = 0; return 0; }
            /* ほとんどのレーンは空で、根と葉の 2 回の読みだけ。1 本ずつ待つと 256 本で数十 ms かかるので先に読んでおく */
            if (op->p.e == 0) lane_ahead(fs, op, lane, first ? LA_ALL : LA_KNOWN);
            fs_cur_t c;
            fs_bt_t *ot = fs_lane_otree(fs, lane);
            int r = fs_bt_seek(ot, op->p.e, &c, op);
            if (r == FS_MISS) WAIT_EVENT(fs, op);
            unsigned n = 0;
            while (r == 1 && n < 64u) {
                const uint64_t ino = fs_bt_key(ot, &c);
                fs_inode_t *ip;
                uint32_t icb;
                const int ir = fs_iget(fs, ino, &ip, &icb, op);
                if (ir == FS_MISS) WAIT_EVENT(fs, op);   /* p.e はこの項目のまま */
                if (ir < 0) FAIL(op, VFS_EIO);
                const int far = (ip->flags & FS_IF_RFAR) != 0;
                if (first ? (mine || far) : !far) {
                    if (ip->flags & FS_IF_ORPHAN) fs_orphan_add(fs, ino, far);
                    else if ((ip->flags & FS_IF_PEND) && !fs->recover) { fs_orphan_add(fs, ino, 1); fs->st.pend_dropped++; }
                }
                fs->st.orph_scanned++;
                if (fs->orphan_ovf) break;
                op->p.e = ino + 1u;
                n++;
                r = fs_bt_next(ot, &c, op);
                if (r == FS_MISS) WAIT_EVENT(fs, op);
            }
            if (r < 0) FAIL(op, -r);
            if (r == 1) return 0;   /* 次の step で続き */
            op->p.d++;
            op->p.e = 0;
            return 0;
        }
        if (fs->recover) fs_orphan_scan_all(fs);   /* 止まったノードが片付けていた、ほかのノードのレーンのもの */
        if (!first) { fs->mounted = 1; FAIL(op, VFS_OK); }
        op->off = MS_DIRTY;
        op->p.d = 0;
        return 0;
    }
    case MS_FI_READ: {
        /* 全部の組の解放の記録(段階 12): 残っている項目をここで当て、記録と当てた番号を空にする(ノードの数や組の割り当てが変わると
         * 持ち主が変わるため)。ノード 0 はまだ 1 つで動いていて、全部の AG を持っている。まず全部が読めることを確かめる */
        const uint32_t nfi = fs->sbc.nsets * FS_FI_BLOCKS, end = nfi + fs->sbc.nsets, x0 = (uint32_t)op->p.d;
        const uint32_t x1 = x0 + FI_CHUNK < end ? x0 + FI_CHUNK : end;
        int miss = 0;
        for (uint32_t x = x0; x < x1; x++) {
            const int r = x < nfi ? fiblk_get(fs, x, op) : nrec_get(fs, x - nfi, op);
            if (r == FS_MISS) miss = 1; else if (r < 0) FAIL(op, VFS_EIO);
        }
        if (miss) WAIT_EVENT(fs, op);
        op->p.d = x1;
        if (x1 >= end) { op->off = fs->rdonly ? MS_FI_RO : MS_FI_APPLY; op->p.d = 0; }
        return 0;
    }
    case MS_FI_RO: {
        /* 読み出し専用(スナップショット): 当てていない「外した」の記録を数える(書かない)。1 step に 512 枠まで */
        const uint64_t total = (uint64_t)fs->sbc.nsets * FS_FI_BLOCKS * FS_FI_PER_BLOCK;
        for (uint32_t n = 0; op->p.d < total && n < 512u;) {
            const uint32_t b = (uint32_t)(op->p.d / FS_FI_PER_BLOCK);
            const int cb = fiblk_get(fs, b, op);
            TRY(fs, op, cb);
            const fs_fiblk_t *fb = (const fs_fiblk_t *)(const void *)fs_bdata(fs, (uint32_t)cb);
            for (; op->p.d / FS_FI_PER_BLOCK == b && n < 512u; op->p.d++, n++) {
                const fs_fient_t e = fb->e[op->p.d % FS_FI_PER_BLOCK];
                const uint32_t kind = FS_FI_KIND(e.meta), owner = (e.meta >> 8) & 0xFFu;
                if (e.len == 0 || (kind != FS_FI_K_DROP && kind != FS_FI_K_DROPDIR) || owner >= fs->sbc.nsets) continue;
                const int dn = fi_done(fs, owner, b / FS_FI_BLOCKS, e.seq, op);
                TRY(fs, op, dn);
                if (!dn) rd_add(fs, e.pblk);
                n += 3u;
            }
        }
        if (op->p.d >= total) op->off = MS_ROOT;
        return 0;
    }
    case MS_FI_APPLY: {
        const uint32_t nfi = fs->sbc.nsets * FS_FI_BLOCKS;
        uint32_t b0 = (uint32_t)(op->p.d / FS_FI_PER_BLOCK);
        const fs_fiblk_t *pb = NULL;
        for (unsigned n = 0; b0 < nfi; n++) {   /* 残りの無いブロックは txn を始めずに飛ばす */
            if (n >= 8u) return 0;
            const int pcb = fiblk_get(fs, b0, op);   /* 変える前に揃える(txn の中で読まない)*/
            TRY(fs, op, pcb);
            pb = (const fs_fiblk_t *)(const void *)fs_bdata(fs, (uint32_t)pcb);
            while (op->p.d / FS_FI_PER_BLOCK == b0 && pb->e[op->p.d % FS_FI_PER_BLOCK].len == 0) op->p.d++;
            if (op->p.d / FS_FI_PER_BLOCK == b0) break;
            b0++;
        }
        if (b0 >= nfi) { op->off = MS_FI_CLEAR; op->p.d = 0; return 0; }
        const uint32_t src = b0 / FS_FI_BLOCKS;
        const uint64_t total = (uint64_t)(b0 + 1u) * FS_FI_PER_BLOCK;
        {
            /* 持ち主の記録・空けるビットマップ・inode の記録(区切り 3)の inode も先に読む */
            int pmiss = 0;
            unsigned pk = 0;
            for (uint64_t x = op->p.d; x < total && pk < 32u; x++) {
                const fs_fient_t *e = &pb->e[x % FS_FI_PER_BLOCK];
                const uint32_t po = (e->meta >> 8) & 0xFFu;
                if (e->len == 0 || po >= fs->sbc.nsets) continue;
                const int dn = fi_done(fs, po, src, e->seq, op);
                if (dn == FS_MISS) { pmiss = 1; continue; }
                if (dn < 0) FAIL(op, -dn);
                if (dn) continue;   /* 当て済み(枠に残っているだけ)のものは読まない */
                if (FS_FI_KIND(e->meta) == FS_FI_K_BLK) {
                    if (e->pblk + e->len > fs->nblocks) continue;
                    const int fp = fs_free_prep(fs, e->pblk, e->len, op);
                    if (fp == FS_POLL) POLL(op);
                    if (fp == FS_MISS) pmiss = 1; else if (fp < 0) FAIL(op, -fp);
                    pk++;
                    continue;
                }
                fs_inode_t *pip;
                uint32_t picb;
                if (fs_iget(fs, e->pblk, &pip, &picb, op) == FS_MISS) pmiss = 1;
                if (fs_ino_ok(&fs->sbc, e->pblk) && fs_orph_prep(fs, e->pblk, op) == FS_MISS) pmiss = 1;
                pk++;
            }
            if (pmiss) WAIT_EVENT(fs, op);
        }
        TRY(fs, op, fs_txn_begin(fs, op, 104));
        const int cb = fs_bget(fs, fs->sbc.fi_start + b0, op);
        fs_fiblk_t *fb = (fs_fiblk_t *)(void *)fs_bdata(fs, (uint32_t)cb);
        unsigned k = 0;
        int dirtied = 0;
        while (op->p.d < total && k < 32u) {
            fs_fient_t *e = &fb->e[op->p.d % FS_FI_PER_BLOCK];
            const uint32_t owner = (e->meta >> 8) & 0xFFu;
            if (e->len) {
                const int blk = FS_FI_KIND(e->meta) == FS_FI_K_BLK;
                if (owner < fs->sbc.nsets && (!blk || e->pblk + e->len <= fs->nblocks)) {
                    const int dn = fi_done(fs, owner, src, e->seq, op);
                    if (dn < 0) break;   /* 次の step で揃えてから */
                    if (!dn) {
                        if (blk) {
                            if (!fs_free_ok(fs, e->pblk, e->len)) break;
                            fs_txn_free(fs, e->pblk, e->len, (int)(e->meta & 1u));
                        } else if (fs_fi_ino_apply(fs, op, e->pblk, FS_FI_KIND(e->meta)) == FS_MISS) break;
                        k++;
                        fs->st.fi_mount_applied++;
                    }
                }
                if (!dirtied) { fs_dirty(fs, (uint32_t)cb); dirtied = 1; }
                e->len = 0;
            }
            op->p.d++;
        }
        fs_txn_end(fs, op);
        return 0;
    }
    case MS_FI_CLEAR: case MS_FI_NEXT: {
        /* 当てた番号を 0 に、払い出しの番号を 1 に戻す(違うものだけ)。項目はもう残っていないので、途中で落ちても次の mount が続ける */
        const int nx = op->off == MS_FI_NEXT;
        const uint32_t end = fs->sbc.nsets * (nx ? FS_FI_BLOCKS : 1u), x0 = (uint32_t)op->p.d;
        const uint32_t x1 = x0 + FI_CHUNK < end ? x0 + FI_CHUNK : end;
        uint32_t cbs[FI_CHUNK], n = 0;
        int miss = 0;
        for (uint32_t x = x0; x < x1; x++) {
            const int cb = nx ? fiblk_get(fs, x, op) : nrec_get(fs, x, op);
            if (cb == FS_MISS) { miss = 1; continue; }
            if (cb < 0) FAIL(op, -cb);
            uint8_t *d = fs_bdata(fs, (uint32_t)cb);
            const uint64_t *v = nx ? ((const fs_fiblk_t *)(const void *)d)->next_seq : ((const fs_nrec_t *)(const void *)d)->fi_hw, want = nx ? 1u : 0u;
            uint64_t df = 0;
            for (uint32_t i = 0; i < FS_SETS_MAX; i++) df |= v[i] ^ want;
            if (df) cbs[n++] = (uint32_t)cb;
        }
        if (miss) WAIT_EVENT(fs, op);
        if (n) {
            TRY(fs, op, fs_txn_begin(fs, op, n + 2u));
            for (uint32_t i = 0; i < n; i++) {
                uint8_t *d = fs_bdata(fs, cbs[i]);
                uint64_t *v = nx ? ((fs_fiblk_t *)(void *)d)->next_seq : ((fs_nrec_t *)(void *)d)->fi_hw;
                fs_dirty(fs, cbs[i]);
                for (uint32_t q = 0; q < FS_SETS_MAX; q++) v[q] = nx ? 1u : 0u;
            }
            fs_txn_end(fs, op);
        }
        op->p.d = x1;
        if (x1 < end) return 0;
        op->off = nx ? MS_ORPHAN : MS_FI_NEXT;
        op->p.d = 0;
        op->p.e = 0;
        return 0;
    }
    case MS_DIRTY: {
        if (fs_node_cfg_count() <= 1u && !fs->fi_loaded) {   /* 自分宛ての記録に使う(版 4)*/
            const int f = fs_fi_load(fs, op);
            if (f == FS_POLL) POLL(op);
            TRY(fs, op, f);
        }
        TRY(fs, op, fs_txn_begin(fs, op, 2));
        fs_dirty(fs, fs->sb_cb);
        fs_sb_t *sb = (fs_sb_t *)(void *)fs_bdata(fs, fs->sb_cb);
        sb->state = FS_SB_DIRTY;
        sb->mount_count++;
        fs_txn_end(fs, op);
        if (fs->norphan) osal_log(OSAL_LOG_INFO, "fs: orphan %u 個の解放を続ける\n", fs->norphan);
        if (fs_node_cfg_count() > 1u) { op->off = MS_CKPT; return 0; }
        fs->mounted = 1;
        FAIL(op, VFS_OK);   /* 確定は fs_op_done の後の待ちで */
    }
    case MS_CKPT:
        /* 複数コア: ほかのノードが本来の場所から AG を読むので、ここまでを確定して本来の場所へ書く */
        if (fs->committing >= 0 || fs->tx[fs->run].nblocks || fs->tx[fs->run].handles) WAIT_EVENT(fs, op);
        if (fs->committed_seq < op->p.txn) WAIT_EVENT(fs, op);
        fs->ckpt_req = 1;
        op->off = MS_CKPT_WAIT;
        WAIT_EVENT(fs, op);
    case MS_CKPT_WAIT:
        if (fs->ckpt_req || fs->ckpt_state || fs->ckpt_inflight) WAIT_EVENT(fs, op);
        if (fs->failed) FAIL(op, VFS_EIO);
        /* この段で解放したほかのノードの AG のブロックも、使えるようになるまで待つ(枠はノードごとなので引き渡せない)*/
        fs_busy_release(fs, fs->committed_seq, 1);
        if (fs->nbusy) POLL(op);
        fs->multi = 1;
        fs_alloc_own_only(fs);
        op->off = MS_FI_LOAD0;
        return 0;
    case MS_FI_LOAD0: {
        const int f = fs_fi_load(fs, op);
        if (f == FS_POLL) POLL(op);
        if (f == FS_MISS) WAIT_EVENT(fs, op);
        if (f < 0) FAIL(op, -f);
        fs_bc_drop_start(fs);
        op->off = MS_FI_DROP;
        return 0;
    }
    case MS_FI_DROP: {
        /* トークンを持たずに揃えたブロックを捨てる(SB は次に使うときにトークンを取って読み直す)。区切る(全部で約 230 us)*/
        if (fs_bc_drop_unpinned(fs)) POLL(op);
        fs->mounted = 1;
        FAIL(op, VFS_OK);
    }
    case MS_ROOT: {
        /* 読み出し専用(スナップショット): 根の属性を覚えて(親の .snapshot の LOOKUP / READDIR が返す)親に知らせる */
        fs_inode_t *ip;
        uint32_t icb;
        TRY(fs, op, fs_iget(fs, fs->sbc.root_ino, &ip, &icb, op));
        fs_attr_of(fs, ip, &fs->root_attr);
        fs->mounted = 1;
        if (fs->parent < FS_MAX_MOUNTS) {
            fs_t *pf = &g_fs[fs->parent];
            pf->snapdir_change++;
            pf->snapdir_mtime = vfs_time_from_unix_ns(osal_wallclock_ns());
            fs_node_hook(pf, pf->sbc.fsid, FS_SNAPDIR_INO, 0);
        }
        FAIL(op, VFS_OK);
    }
    default:
        FAIL(op, VFS_EIO);
    }
}

/* 障害で止めた(読み出し専用に落ちた)FS を下ろす(段階 17.1d): 何も書かずに捨てる(スーパーブロックは dirty のまま。次の mount が
 * ジャーナルを再生する)。操作と資源は shut_step が片付ける */
static int op_unmount_shut(fs_t *fs, vfs_op_t *op)
{
    fs_sh_t *const sh = fs->sh;
    sh->shut = 1;
    fs->failed = 1;
    if (fs->node == 0 && fs->multi) {
        if (op->p.f < 10u) { fs_node_unmount_begin(sh); op->p.f = 10; }
        if (!fs_node_idle(sh)) POLL(op);
        if (op->p.f == 10u) {
            if (!fs_node_settled(sh)) POLL(op);
            for (uint32_t k = 1; k < sh->nn; k++) {
                fs_node_set_off(sh, k);
                if (__atomic_load_n(&sh->fsn[k]->jon, __ATOMIC_ACQUIRE)) { sh->fsn[k]->abandon = 1; fs_kick(sh->fsn[k]); }
            }
            op->p.f = 11;
        }
        for (uint32_t k = 1; k < sh->nn; k++) if (!fs_node_gone(sh, k)) POLL(op);
        fs_node_trim(sh, 1);
        sh->nt = 1;
        fs->multi = 0;
    }
    if (!fs->dead) POLL(op);
    fs->mounted = 0;
    osal_log(OSAL_LOG_WARN, "fs%d: 障害で止めた FS %u を、書かずに下ろした(次の mount がジャーナルを再生する)\n", fs->node, sh->id);
    FAIL(op, VFS_EIO);
}

static int op_unmount(fs_t *fs, vfs_op_t *op)
{
    if (fs->rdonly) {   /* 書いていないので、出ている操作と I/O を待つだけ */
        if (fs->nops > 1 || fs->io_inflight) WAIT_EVENT(fs, op);
        fs->mounted = 0;
        if (fs->parent < FS_MAX_MOUNTS) {
            g_fs[fs->parent].snapdir_change++;
            g_fs[fs->parent].snapdir_mtime = vfs_time_from_unix_ns(osal_wallclock_ns());
            fs_node_hook(&g_fs[fs->parent], g_fs[fs->parent].sbc.fsid, FS_SNAPDIR_INO, 0);
        }
        FAIL(op, VFS_OK);
    }
    /* 抜けるだけのノード(段階 29.3c)は、読み出し専用に落ちた FS でも普通に下りる(確定した分は書ける。FS は止めない)*/
    if (fs->failed || fs->sh->shut || ((fs->ro || fs->sh->ro) && (fs->node == 0 || fs->sh->unmounting))) return op_unmount_shut(fs, op);
    switch (op->off) {
    case 0:
        if (fs->frozen) FAIL(op, VFS_EBUSY);
        if (fs->node == 0 && fs->multi) {
            /* 複数コア(段階 12): 送るのを止め、出ている操作を待ち、ほかのノードを先に下ろす(確定して本来の場所へ書く)*/
            if (op->p.f == 0) {
                if (!fs->sh->unmounting && !fs_part_ready(fs->sh)) POLL(op);   /* 参加・離脱が落ち着いてから(段階 29.3c)*/
                fs_node_unmount_begin(fs->sh);
                op->p.f = 1;
            }
            if (!fs_node_idle(fs->sh)) POLL(op);
            /* ほかのノードの仕事(orphan の解放・解放の記録)が終わるまで待つ。先に下りたノードの持つトークンや、持ち主として
             * 空ける記録を、まだ動いているノードが待たないように */
            if (op->p.f == 1) {
                if (!fs_node_quiet(fs->sh)) POLL(op);
            }
            op->p.f = 2;
            /* ほかのノードを下ろす。途中で止まって引き継がれたノードには、もう 1 度頼む(段階 17.1d)*/
            int left = 0;
            for (uint32_t k = 1; k < fs->sh->nn; k++) {
                fs_sh_t *const sh = fs->sh;
                fs_t *nf = sh->fsn[k];
                if (fs_node_gone(sh, k)) continue;
                left = 1;
                const uint32_t ep = fs_node_epoch(sh, k) + 1u;
                if (!fs_node_up(sh, k) || !nf->mounted || sh->um_ep[k] == ep) continue;
                kmemset(&nf->ctl_op, 0, sizeof(nf->ctl_op));
                nf->ctl_cb = NULL;
                nf->ctl_op.type = VFS_OP_UNMOUNT_;
                nf->ctl_op.done = ctl_done;
                nf->ctl_op.p.t_submit = timer_now();
                if (fs_node_post_op(sh, 0, k, &nf->ctl_op) == 0) sh->um_ep[k] = ep;
            }
            if (left) POLL(op);
            fs_node_trim(fs->sh, 1);
            fs->sh->nt = 1;
            fs->multi = 0;   /* ほかのノードは下りた(表のトークンはもう見ない)*/
        }
        if (fs->nops > 1 || fs->reap_busy || fs->norphan || fs->orphan_ovf || fs->fi_busy) WAIT_EVENT(fs, op);
        if (fs->node == 0 && (fs->nfiq_out || fs->nfiq_in)) POLL(op);   /* 自分宛ての解放の記録を当て終える */
        if (fs->node != 0) { op->off = 1; return 0; }   /* ノード 1..: SB はノード 0 が書く */
        TRY(fs, op, fs_bget(fs, 0, op));   /* SB(トークンを返した後なら読み直す)*/
        TRY(fs, op, fs_txn_begin(fs, op, 2));
        fs_dirty(fs, fs->sb_cb);
        ((fs_sb_t *)(void *)fs_bdata(fs, fs->sb_cb))->state = FS_SB_CLEAN;
        fs_txn_end(fs, op);
        op->off = 1;
        return 0;
    case 1:
        if (fs->committing >= 0 || fs->tx[fs->run].nblocks) WAIT_EVENT(fs, op);
        fs->ckpt_req = 1;
        op->off = 2;
        WAIT_EVENT(fs, op);
    case 2:
        if (fs->ckpt_req || fs->ckpt_state || fs->io_inflight) WAIT_EVENT(fs, op);
        if (fs->nbusy && !fs->failed) {   /* 解放したメタデータの UNMAP を出し終える(段階 16.5)*/
            fs_busy_release(fs, fs->committed_seq, 2);
            if (fs->nbusy) POLL(op);
        }
        fs->mounted = 0;
        FAIL(op, fs->failed ? VFS_EIO : VFS_OK);
    default:
        FAIL(op, VFS_EIO);
    }
}

/* ---- freeze / thaw(段階 7、PLAN.md 3.5)----
 * freeze: 新しい txn を止める → 走っている txn に SB の clean を入れて確定 → checkpoint(キャッシュを本来の場所へ書き、
 *         ジャーナルを空にする)→ 完了。ここで取った像は再生が要らない(SB が clean、ジャーナルの頭に続きの txn が無い)。
 *         止めた操作は txn_begin で待つ(読みは止めない)。freeze の間はほかの checkpoint も起きない。
 * thaw:   SB を dirty に戻す txn を入れてから、止めていた操作を起こす(確定は待たない。後の txn は同じか後ろに入る)。*/
static int op_freeze(fs_t *fs, vfs_op_t *op)
{
    switch (op->off) {
    case 0:
        if (fs->frozen) FAIL(op, VFS_EBUSY);
        if (fs->multi && !fs->ro && !fs_part_ready(fs->sh)) POLL(op);   /* 参加・離脱が落ち着いてから(段階 29.3c)*/
        fs->t_freeze = timer_now();
        if (!g_fs_test_freeze_nostop) fs->frozen = 1;
        if (fs->multi) {
            /* 複数コア(段階 12): ほかのノードも止めて確定・checkpoint させる */
            static uint32_t s_fgen;
            uint32_t g = __atomic_add_fetch(&s_fgen, 1u, __ATOMIC_ACQ_REL);
            if (g == 0) g = __atomic_add_fetch(&s_fgen, 1u, __ATOMIC_ACQ_REL);
            op->p.f = g;
            fs_node_freeze_req(fs->sh, g);
            op->off = 10;
            return 0;
        }
        op->off = 1;
        /* fallthrough */
    case 1: {
        if (fs->multi) TRY(fs, op, fs_bget(fs, 0, op));
        TRY(fs, op, fs_txn_begin(fs, op, 2));
        fs_dirty(fs, fs->sb_cb);
        ((fs_sb_t *)(void *)fs_bdata(fs, fs->sb_cb))->state = FS_SB_CLEAN;
        fs_txn_end(fs, op);
        op->off = 2;
        return 0;
    }
    case 2:
        /* 止める前に入った操作(handle を持ったままデータを書いている WRITE など)が txn を閉じ、確定し終えるまで */
        if (fs->committing >= 0 || fs->tx[fs->run].nblocks || fs->tx[fs->run].handles) WAIT_EVENT(fs, op);
        if (fs->committed_seq < op->p.txn) WAIT_EVENT(fs, op);
        fs->ckpt_req = 1;
        op->off = 3;
        WAIT_EVENT(fs, op);
    case 10:
        if (!fs_node_freeze_acked(fs->sh, (uint32_t)op->p.f)) POLL(op);
        op->off = 1;
        return 0;
    case 3:
        if (fs->ckpt_req || fs->ckpt_state || fs->ckpt_inflight) WAIT_EVENT(fs, op);
        if (fs->failed) { fs->frozen = 0; if (fs->multi) fs_node_freeze_req(fs->sh, 0); fs_wake(fs); FAIL(op, VFS_EIO); }
        fs->st.freezes++;
        {
            const uint64_t u = get_us_from(fs->t_freeze);
            if (u > fs->st.freeze_max_us) fs->st.freeze_max_us = u;
        }
        FAIL(op, VFS_OK);
    default:
        FAIL(op, VFS_EIO);
    }
}

static int op_thaw(fs_t *fs, vfs_op_t *op)
{
    if (!fs->frozen && !g_fs_test_freeze_nostop) FAIL(op, VFS_EINVAL);
    if (fs->multi) TRY(fs, op, fs_bget(fs, 0, op));
    TRY(fs, op, fs_txn_begin(fs, op, 2));
    fs_dirty(fs, fs->sb_cb);
    ((fs_sb_t *)(void *)fs_bdata(fs, fs->sb_cb))->state = FS_SB_DIRTY;
    fs_txn_end(fs, op);
    fs->frozen = 0;
    if (fs->multi) fs_node_freeze_req(fs->sh, 0);
    fs_wake(fs);
    FAIL(op, VFS_OK);
}

/* ---- 振り分け ---- */
static int op_run(fs_t *fs, vfs_op_t *op)
{
    if (op->p.state == ST_FINAL) {
        if (fs->committed_seq >= op->p.txn) return 1;
        if (fs->failed) { op->status = VFS_EIO; return 1; }
        op->p.wait = W_COMMIT;
        op->p.wait_txn = op->p.txn;
        return 0;
    }
    if (op->type < VFS_OP_MOUNT_ && !fs->rdonly) {   /* 根の .snapshot(段階 7)*/
        if (op->fh.ino == FS_SNAPDIR_INO) {
            if (op->fh.fsid != fs->sbc.fsid) FAIL(op, VFS_ESTALE);
            return snapdir_op(fs, op);
        }
        if (op->fh2.ino == FS_SNAPDIR_INO && (op->type == VFS_OP_LINK || op->type == VFS_OP_RENAME)) FAIL(op, VFS_EROFS);
    }
    if ((fs->failed || fs->ro) && op->type != VFS_OP_MOUNT_ && op->type != VFS_OP_UNMOUNT_ &&
        op->type != VFS_OP_GETATTR && op->type != VFS_OP_LOOKUP && op->type != VFS_OP_READ &&
        op->type != VFS_OP_READDIR && op->type != VFS_OP_READLINK && op->type != VFS_OP_FSSTAT &&
        op->type != VFS_OP_ACCESS && op->type != VFS_OP_GETXATTR && op->type != VFS_OP_LISTXATTR &&
        op->type != VFS_OP_SEEK && op->type != VFS_OP_GETACL &&
        !(op->type == VFS_OP_STREAMDIR && !(op->flags & (VFS_SD_CREATE | VFS_SD_DROP)))) {
        op->status = fs->failed ? VFS_EIO : VFS_EROFS;
        return 1;
    }
    switch (op->type) {
    case VFS_OP_GETATTR:  return op_getattr(fs, op);
    case VFS_OP_LOOKUP:   return op_lookup(fs, op);
    case VFS_OP_SETATTR:  return op_setattr(fs, op);
    case VFS_OP_CREATE:
    case VFS_OP_MKDIR:
    case VFS_OP_SYMLINK:
    case VFS_OP_MKNOD:    return op_make(fs, op);
    case VFS_OP_ACCESS:   return op_access(fs, op);
    case VFS_OP_LINK:     return op_link(fs, op);
    case VFS_OP_REMOVE:
    case VFS_OP_RMDIR:    return op_remove(fs, op);
    case VFS_OP_RENAME:   return op_rename(fs, op);
    case VFS_OP_READDIR:  return op_readdir(fs, op);
    case VFS_OP_FSSTAT:   return op_fsstat(fs, op);
    case VFS_OP_READLINK: return op_readlink(fs, op);
    case VFS_OP_GETXATTR: case VFS_OP_SETXATTR: case VFS_OP_LISTXATTR: case VFS_OP_REMOVEXATTR: return op_xattr(fs, op);
    case VFS_OP_GETACL: case VFS_OP_SETACL: return op_acl(fs, op);
    case VFS_OP_STREAMDIR: return op_streamdir(fs, op);
    case VFS_OP_READ:
    case VFS_OP_WRITE:
    case VFS_OP_ALLOCATE:
    case VFS_OP_PUNCH:
    case VFS_OP_SEEK:     return fs_file_step(fs, op);
    case VFS_OP_MOUNT_:   return op_mount(fs, op);
    case VFS_OP_UNMOUNT_: return op_unmount(fs, op);
    case VFS_OP_REAP_:    return fs_reap_step(fs, op);
    case VFS_OP_FREEZE_:  return op_freeze(fs, op);
    case VFS_OP_THAW_:    return op_thaw(fs, op);
    case VFS_OP_FI_:      return fs_fi_apply_step(fs, op);
    case VFS_OP_MKINO_:   return op_mkino(fs, op);
    case VFS_OP_RESIZE_:  return fs_resize_step(fs, op);
    case VFS_OP_RSZTX_:   return fs_rsztx_step(fs, op);
    default:
        op->status = VFS_ENOTSUP;
        return 1;
    }
}

static int runnable(fs_t *fs, vfs_op_t *op)
{
    switch (op->p.wait) {
    case W_EVENT:  return op->p.wait_gen != fs->event_gen;
    case W_MKNM: {
        const fs_mkslot_t *m = &s_mk[fs->cn][op->p.wait_gen];
        return m->state == 0 || mk_orphan(m) || m->sh != fs->sh || m->cookie != op->p.wait_txn;
    }
    case W_COMMIT: return fs->committed_seq >= op->p.wait_txn || fs->failed;
    case W_IO:     return op->p.io_pending == 0;
    case W_IOQ:    return op->p.io_pending < g_fs_io_depth;   /* 出している区間の I/O が深さより少なくなった(段階 10)*/
    case W_PAR:    return __atomic_load_n(&op->p.par_left, __ATOMIC_ACQUIRE) == 0u;
    case W_GATE:   return !gate_blocked(op);
    case W_MK: {   /* 区切り 3: 頼んだ inode が返るか、頼んだ先が引き継がれるまで */
        const fs_mkslot_t *m = (const fs_mkslot_t *)op->p.mk;
        return m == NULL || __atomic_load_n(&m->state, __ATOMIC_ACQUIRE) == 2u || mk_lost(m);
    }   /* ディレクトリの delegation が返るか取り消されるまで(段階 10)*/
    default:       return 1;
    }
}

static void list_remove(fs_t *fs, vfs_op_t *op)
{
    if (op->p.gate && !op->p.routed) { busy_mark(op, 0); op->p.gate = 0; }   /* 送った操作は送り手が外す */
    if (op->p.prev) op->p.prev->p.next = op->p.next; else fs->ops_head = op->p.next;
    if (op->p.next) op->p.next->p.prev = op->p.prev; else fs->ops_tail = op->p.prev;
    op->p.in_list = 0;
    fs->nops--;
}

/* 並べ方。0 = 来た順(末尾に足す)。1 = 新しい順(先頭に足す。段階 15.2 より前の形、`fsoporder lifo`)。
 * step は毎回一覧の頭から回り、FS_STEP_US で打ち切る。新しい順だと、混んでいる間は後から来た操作が先に時間を使い切り、
 * 古い操作に番が来ない(NFS の krb5 の 1 MiB の書きで、負荷が止むまで数秒置き去りになった)*/
uint32_t g_fs_op_lifo;

/* 用事ができた: ノードのジョブに進めさせる(段階 17.1c)*/
void fs_hot(fs_t *fs)
{
    if (smp_core_index() != fs->cr->core) { fs_kick(fs); return; }
    const uint32_t x = (uint32_t)(fs->use - fs->cr->use);
    fs->cr->hot[x / 64u] |= 1ull << (x & 63u);
}

static void list_add(fs_t *fs, vfs_op_t *op)
{
    if (g_fs_op_lifo) {
        op->p.prev = NULL;
        op->p.next = fs->ops_head;
        if (fs->ops_head) fs->ops_head->p.prev = op; else fs->ops_tail = op;
        fs->ops_head = op;
    } else {
        op->p.next = NULL;
        op->p.prev = fs->ops_tail;
        if (fs->ops_tail) fs->ops_tail->p.next = op; else fs->ops_head = op;
        fs->ops_tail = op;
    }
    op->p.in_list = 1;
    fs->nops++;
    fs_hot(fs);
}

void fs_op_enqueue(fs_t *fs, vfs_op_t *op) { list_add(fs, op); }


/* 出し直す前に内側の状態を消す(送り手の印は残す。段階 12)*/
void fs_ops_priv_reset(vfs_op_t *op)
{
    const uint8_t fnode = op->p.fnode, gate = op->p.gate, snap = op->p.snap, snd = op->p.snd;
    const uint16_t reg = op->p.reg;
    void *const sh = op->p.sh;
    const uint32_t origin = op->p.origin;
    const uint64_t t = op->p.t_submit, ftag = op->p.fwd_tag, oino = op->p.only_ino, ogen = op->p.only_gen;
    kmemset(&op->p, 0, sizeof(op->p));
    op->p.fwd_tag = ftag;
    op->p.only_ino = oino;
    op->p.only_gen = ogen;
    op->p.routed = 1;
    op->p.fnode = fnode;
    op->p.snap = snap;
    op->p.snd = snd;
    op->p.reg = reg;
    op->p.sh = sh;
    op->p.gate = gate;
    op->p.origin = origin;
    op->p.t_submit = t;
    op->p.in_list = 1;
    op->status = 0;
    op->count = 0;
    op->eof = 0;
}

/* 操作が変えるか(トークンの向き。段階 12)*/
static int op_mutates(const fs_t *fs, const vfs_op_t *op)
{
    switch (op->type) {
    case VFS_OP_SETATTR: case VFS_OP_CREATE: case VFS_OP_MKDIR: case VFS_OP_SYMLINK: case VFS_OP_LINK:
    case VFS_OP_REMOVE: case VFS_OP_RMDIR: case VFS_OP_RENAME: case VFS_OP_WRITE: case VFS_OP_ALLOCATE:
    case VFS_OP_MKNOD: case VFS_OP_SETXATTR: case VFS_OP_REMOVEXATTR: case VFS_OP_PUNCH: case VFS_OP_SETACL:
    case VFS_OP_REAP_: case VFS_OP_FREEZE_: case VFS_OP_THAW_: case VFS_OP_UNMOUNT_: case VFS_OP_FI_: case VFS_OP_MKINO_:
    case VFS_OP_RESIZE_: case VFS_OP_RSZTX_:
        return 1;
    case VFS_OP_STREAMDIR: return (op->flags & (VFS_SD_CREATE | VFS_SD_DROP)) != 0;
    case VFS_OP_MOUNT_: return fs->node == 0;
    default: return 0;
    }
}

/* 1 つの操作を 1 回進める */
static void op_step(fs_t *fs, vfs_op_t *op)
{
    op->p.mrd = 0;
    fs->cr->lru_tick++;
    fs->cur_op_name = vfs_op_name(op->type);
    op->p.wait = W_NONE;
    if (fs->multi) fs->tok_intent = op_mutates(fs, op) ? TK_W : TK_R;
    if (!op->p.gate && !op->p.routed) {
        /* ディレクトリを変える操作は、始める前にディレクトリの delegation の門を通る(段階 10)。通ったら変えている途中の
         * ディレクトリの表に載せ(その間は delegation を渡さない)、操作が終わるまで載せておく */
        if (gate_blocked(op)) {
            s_gate_waits++;
            op->p.wait = W_GATE;
            return;
        }
        op->p.gate = 1;
        busy_mark(op, 1);
    }
    s_cur_origin = op->p.origin;
    const int done = op_run(fs, op);
    s_cur_origin = 0;
    if (!done) return;
    if (op->p.state != ST_FINAL) {
        fs_op_done(fs, op, op->status);
        if (op->p.dirtied && !op->p.lazy && op->status == VFS_OK && fs->committed_seq < op->p.txn && !fs->failed) {
            /* 変えた: 入った txn が確定するまで答えない */
            op->p.state = ST_FINAL;
            op->p.wait = W_COMMIT;
            op->p.wait_txn = op->p.txn;
            return;
        }
    }
    if (op->p.state == ST_FINAL && fs->failed && fs->committed_seq < op->p.txn) op->status = VFS_EIO;
    {
        extern uint32_t g_fs_replay_verbose;
        if (g_fs_replay_verbose > 1u && op->type < VFS_OP_MOUNT_)
            osal_log(OSAL_LOG_INFO, "fs%d: 答える %s 状態 %d txn %llu 確定 %llu dirtied %u lazy %u final %d\n", fs->node, vfs_op_name(op->type),
                     op->status, (unsigned long long)op->p.txn, (unsigned long long)fs->committed_seq, op->p.dirtied, op->p.lazy,
                     op->p.state == ST_FINAL);
    }
    if (op->p.mk != NULL && __atomic_load_n(&((fs_mkslot_t *)op->p.mk)->state, __ATOMIC_ACQUIRE) == 2u) mk_put(fs, op);
    list_remove(fs, op);
    if (op->type == VFS_OP_READ || op->type == VFS_OP_WRITE) {
        const unsigned k = op->type == VFS_OP_WRITE;
        const uint64_t u = get_us_from(op->p.t_submit);
        fs->st.lat_sum_us[k] += u;
        fs->st.lat_n[k]++;
        if (u > fs->st.lat_max_us[k]) fs->st.lat_max_us[k] = u;
    }
    fs_wake(fs);   /* 操作が減ったのを待つもの(unmount など)を起こす */
    fs->st.op_count[op->type]++;
    if (op->status != VFS_OK) fs->st.op_err[op->type]++;
    if (op->p.routed) fs_node_op_done(fs, op);   /* 送り手のコアで op->done を呼ぶ(段階 12)*/
    else if (op->done) op->done(op);
}

static fs_t *fs_of_member(const void *p, size_t off) { return (fs_t *)(void *)((uint8_t *)(uintptr_t)p - off); }
static void reap_done(vfs_op_t *op)
{
    fs_t *fs = fs_of_member(op, __builtin_offsetof(fs_t, reap_op));
    fs->reap_busy = 0;
    fs_wake(fs);
}

static void join_poll(fs_sh_t *sh);
enum { EXT_FREE = 0, EXT_REQ, EXT_RUN, EXT_DONE };
static struct { volatile uint32_t st; int type, status; blk_done_fn cb; void *arg; uint64_t rsz; } s_ext[FS_MAX_MOUNTS];   /* 運用の操作の受け渡し(下の ext_*)*/
static void ext_take(fs_t *fs);

/* ---- 1 つの FS の障害(段階 17.1d)----
 * 書き込みが止まった FS(failed)は、変えたブロックを書けないので、キャッシュと枠を抱えたままになる。分け合う資源をほかの FS から
 * 奪わないように、その FS だけを止める: どれかのノードで起きたら全部のノードに広げ(sh->shut)、出ている I/O を待って、操作に EIO を
 * 答え、資源を全部返す。その後は unmount されるまで EIO だけを返す(読みも。XFS の shutdown と同じ)。
 * 誤りを見つけて読み出し専用に落ちたとき(ro)は、確定した分は書けるので、読みを続ける。これも全部のノードに広げる */
static int shut_check(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    if (fs->failed || sh->shut) {
        if (!sh->shut) {
            sh->shut = 1;
            osal_log(OSAL_LOG_ERR, "fs%d: FS %u の書き込みが止まった。この FS だけを止める(操作には EIO を返す)\n", fs->node, sh->id);
            if (fs->multi) fs_kick_all(sh);
        }
        fs->failed = 1;
        return 1;
    }
    if (fs->ro != sh->ro) {
        if (!sh->ro && fs->multi) { sh->ro = 1; fs_kick_all(sh); }
        sh->ro = fs->ro = 1;
    }
    return 0;
}

static void shut_answer(fs_t *fs, vfs_op_t *op)
{
    if (!(op->p.state == ST_FINAL && fs->committed_seq >= op->p.txn)) op->status = VFS_EIO;
    fs_unlock(fs, op);
    list_remove(fs, op);
    fs->st.op_count[op->type]++;
    if (op->status != VFS_OK) fs->st.op_err[op->type]++;
    if (op->p.routed) fs_node_op_done(fs, op);
    else if (op->done) op->done(op);
}

static void shut_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    if (fs == sh->fsn[0]) join_poll(sh);
    if (fs->frozen) {
        fs->frozen = 0;
        if (fs->node == 0 && fs->multi) fs_node_freeze_req(sh, 0);
    }
    if (!fs->dead && (fs->io_inflight || fs->use->fly)) return;   /* 完了は操作と組の中を指す */
    unsigned n = 0;
    int left = 0;
    for (vfs_op_t *op = fs->ops_head, *next; op != NULL; op = next) {
        next = op->p.next;
        if (op->type == VFS_OP_UNMOUNT_) { if (runnable(fs, op)) op_step(fs, op); continue; }
        if (n >= 32u || __atomic_load_n(&op->p.par_left, __ATOMIC_ACQUIRE)) { left = 1; continue; }
        if (op->p.mk != NULL) {   /* 頼んだ先が枠に書き終えるまで */
            const fs_mkslot_t *m = (const fs_mkslot_t *)op->p.mk;
            if (__atomic_load_n(&m->state, __ATOMIC_ACQUIRE) == 1u && !mk_lost(m)) { left = 1; continue; }
            mk_put(fs, op);
        }
        shut_answer(fs, op);
        n++;
    }
    if (left || fs->dead || !fs->mounted) return;
    if (fs_core_release(fs)) return;
    fs->committing = -1;
    kmemset(fs->tx, 0, sizeof(fs->tx));
    fs->ckpt_state = fs->ckpt_req = 0;
    fs->ckpt_inflight = 0;
    fs->nwant = fs->nyld = fs->nbusy = fs->npool = fs->nhot = fs->nfiq_out = fs->nfiq_in = fs->norphan = 0;
    fs->orphan_ovf = 0;
    fs->nlg = 0;
    sh->prio[fs->node] = 0;
    fs->dead = 1;
    fs_wake(fs);
}

/* FS を 1 回進める(ノードのジョブから)。1 = 下りて資源を返し終えた(載せない)*/
static int fs_step1(fs_t *fs, int *busy)
{
    if (fs->detach) {
        /* 下りた(mount の失敗も): 使っていたブロックと枠を返す */
        if (fs->tok_rel && fs_node_release_step(fs)) return 0;
        fs->tok_rel = 0;
        if (fs_core_release(fs)) return 0;
        fs->detach = 0;
    }
    if (fs->mounted && fs->node == 0 && s_ext[fs - g_fs].st == EXT_REQ) ext_take(fs);
    if (fs->mounted && !fs->rdonly && !fs->abandon && shut_check(fs)) { shut_step(fs); return 0; }
    if (!fs->mounted && fs->multi && fs->sh->shut && fs->ops_head) fs_wake(fs);   /* 載せる途中: op_mount がやめる */
    if (!fs->use->on && fs->ops_head == NULL) { if (fs->abandon) fs->abandon = fs->mounted = fs->tok_ready = 0; return 1; }
    if (fs->abandon) {
        /* 捨てる: 操作を捨て、出した I/O の完了を待つ(ufs_abandon が待つ)*/
        while (fs->ops_head) {
            if (fs->ops_head->p.routed) fs->cr->sdone[fs->ops_head->p.snd]++;   /* 受けた数と合わせる */
            list_remove(fs, fs->ops_head);
        }
        fs->failed = 1;
        fs->mounted = 0;
        fs->tok_ready = 0;
        if (fs->io_inflight || fs_core_release(fs)) return 0;
        fs->abandon = 0;
        return 1;
    }
    if (fs->node != 0 || fs->multi) {
        const uint64_t tn = timer_now();
        fs_node_step(fs);
        const uint64_t un = get_us_from(tn);
        if (un > 5u) *busy = 1;
        if (un > 50u) fs->ns.nstep_over50++;
        if (un > fs->ns.nstep_max_us) fs->ns.nstep_max_us = un;
    }
    else if (fs->fi_loaded && fs->mounted) fs_fi_self_step(fs);
    if (!fs->rdonly && fs == fs->sh->fsn[0]) { join_poll(fs->sh); fs_size_event_poll(fs); }
    const uint64_t t0 = timer_now();
    int worked = 0;
    uint64_t part_max = 0;
    const char *part_name = "jnl";
    uint64_t last_pre = 0, last_u = 0;   /* 最後に進めた操作の前までの時間と、その操作の時間(区切り Q)*/
    /* ブロック側に断られた待ち: ブロック側の待ち行列は全部の FS で共有なので、どの FS の I/O が終わっても空きの知らせ。
     * 製品のブロック側は FS 以外(ブロックの客)とも共有で知らせが無いこともあるので、時間でもやり直す */
    if (fs->blk_busy && !g_fs_test_busy_nowake &&
        (fs->blk_busy_gen != g_fs_io_done_gen || timeout_us(fs->blk_busy_t, FS_BLK_BUSY_RETRY_US))) {
        fs->blk_busy = 0;
        fs->st.blk_busy_wakes++;
        fs_wake(fs);
    }
    /* 分け合う資源(枠・キャッシュ)が足りずに待っている: どれかの FS が返したか、時間で起こす(段階 17.1b)*/
    if (fs->use->wait && !g_fs_test_share_nowake &&
        (fs->use->wait_gen != fs->cr->rel_gen || timeout_us(fs->use->wait_t, FS_BLK_BUSY_RETRY_US))) {
        fs->use->wait = 0;
        fs_wake(fs);
    }
    /* 追い出せるブロックの数(4,096 個を見て約 3 us)は、この step で最初に txn を始めるときに数える(fs_txn_begin)。
     * 前は操作のある step で毎回数え、読むだけの負荷でもファイル側のコアの 6 % を使っていた(perf、段階 10)*/
    fs->free_est_ok = 0;
    fs->free_res = 0;
    fs_alloc_step(fs);
    fs_jnl_poll(fs);
    {
        const uint64_t u = get_us_from(t0);
        if (u > fs->st.jnl_max_us) fs->st.jnl_max_us = u;
        part_max = u;
    }
    /* orphan の解放を始める */
    if (fs->mounted && (fs->norphan || fs->orphan_ovf) && !fs->reap_busy && !fs->failed && !g_fs_test_noreap) {
        kmemset(&fs->reap_op, 0, sizeof(fs->reap_op));
        fs->reap_op.type = VFS_OP_REAP_;
        fs->reap_op.fh.ino = fs->norphan ? fs->orphan[0] : 0;   /* 0 = 木から拾う */
        fs->reap_op.done = reap_done;   /* 確定まで済んで一覧から外れたときに reap_busy を下ろす */
        fs->reap_busy = 1;
        list_add(fs, &fs->reap_op);
    }
    if (fs->nops) { fs->st.nops_sum += fs->nops; fs->st.nops_samples++; }
    vfs_op_t *op = fs->ops_head;
    while (op != NULL) {
        vfs_op_t *next = op->p.next;
        if (runnable(fs, op)) {
            const uint64_t ts = timer_now();
            const int type = op->type;
            const unsigned wst = type == VFS_OP_WRITE && (unsigned)op->p.state < 8u ? (unsigned)op->p.state : 8u;
            const uint64_t pre = get_us_from(t0);
            op_step(fs, op);
            const uint64_t u = get_us_from(ts);
            last_pre = pre;
            last_u = u;
            if (wst < 8u) {
                if (u > fs->st.wst_max_us[wst]) fs->st.wst_max_us[wst] = u;
                if (u > 50u) fs->st.wst_over50[wst]++;
            }
            if (u > fs->st.op_max_us[type]) fs->st.op_max_us[type] = u;
            if (u > part_max) { part_max = u; part_name = vfs_op_name(type); }
            worked = 1;
            if (get_us_from(t0) >= FS_STEP_US) { if (next != NULL) fs->st.steps_cut++; break; }
        }
        op = next;
    }
    if (get_us_from(t0) < FS_STEP_US - 10u) {
        /* 終わりの 2 回目は、step の残りがあるときだけ(ジャーナルの 1 回は最大 30 us 近い。段階 3)*/
        const uint64_t tj = timer_now();
        fs_jnl_poll(fs);
        const uint64_t u = get_us_from(tj);
        if (u > fs->st.jnl_max_us) fs->st.jnl_max_us = u;
        if (u > part_max) { part_max = u; part_name = "jnl"; }
    }
    const uint64_t us = get_us_from(t0);
    if (worked || us > 5u) {
        *busy = 1;
        fs->st.steps++;
        if (us > fs->st.step_max_us) {
            fs->st.step_max_us = us;
            kstrlcpy(fs->st.slow_name, part_name, sizeof(fs->st.slow_name));
        }
        if (us > 50u) {
            fs->st.steps_over50++;
            if (last_u > 50u) fs->st.over50_single++;
            else if (part_max > 50u && last_u <= 50u && kstrcmp(part_name, "jnl") == 0) fs->st.over50_jnl++;
            else {
                fs->st.over50_accum++;
                if (last_pre > fs->st.over50_pre_max_us) fs->st.over50_pre_max_us = last_pre;
            }
        }
        const unsigned b = us < 5 ? 0 : us < 10 ? 1 : us < 20 ? 2 : us < 50 ? 3 : us < 100 ? 4 : 5;
        fs->st.step_hist[b]++;
    }
    return 0;
}

/* 仕事をした step の時間を数える(参加の数を決めるのに使う。何もせずに見に来ただけの step は数えない。段階 29.3c)*/
static int fs_step(fs_t *fs)
{
    int busy = 0;
    const uint64_t t = timer_now();
    const int r = fs_step1(fs, &busy);
    if (busy && !fs->rdonly) {
        const uint64_t d = timer_now() - t;
        volatile uint64_t *const l = &fs->sh->ld[fs->node];
        __atomic_store_n(l, *l + d, __ATOMIC_RELAXED);
        __atomic_store_n(&fs->cr->busy, fs->cr->busy + d, __ATOMIC_RELAXED);
    }
    return r;
}

/* ---- ノードのジョブ(段階 17.1c)----
 * 前は FS ごとに 1 つのジョブで、FS の数だけスケジューラが毎周呼んでいた。FS が 256 個になると、暇な FS を見るだけで 1 周が延びる。
 * ノードごとに 1 つにして、用事のある FS だけを進める:
 *  - 用事がある(hot)= 操作・出した I/O・確定や checkpoint の途中・資源の待ち・ノードの間のやり取りの途中(fs_busy_now)。
 *    FS_IDLE_N 回続けて用事が無ければ外す。
 *  - 起こす: 操作を入れたとき(list_add)、知らせを受けたとき(fs_node_rx)、ほかのノードが共有の状態を変えたとき(fs_kick)。
 *  - 用事の無い FS も FS_IDLE_US ごとに 1 回は進める(時間で始まる仕事と、起こし忘れの備え)。
 * 1 回の呼び出しで進めるのは、時間が掛からなかった FS が続く間だけ(1 つの FS の step が 50 us まで使うので、続けて 2 つは進めない)。 */
#define NODE_CONT_US 5u
volatile int g_fs_test_noidle;

static int fs_busy_now(const fs_t *fs)
{
    if (fs->ops_head || fs->io_inflight || fs->use->fly || fs->use->wait || fs->blk_busy || fs->detach || fs->abandon) return 1;
    if (fs->mounted && !fs->rdonly && fs->failed && !fs->dead) return 1;   /* 障害で片付けている途中 */
    if (fs->rdonly || fs->failed) return 0;
    const fs_txn_t *t = &fs->tx[fs->run];
    if (fs->committing >= 0 || t->nblocks || t->nfree || t->handles || fs->ckpt_req || fs->ckpt_state || fs->ckpt_inflight || fs->um_rdy) return 1;
    if (fs->norphan || fs->orphan_ovf || fs->reap_busy) return 1;
    if (fs->multi) return fs_node_busy(fs);
    return fs->nfiq_out || fs->nfiq_in || fs->fi_busy;
}

int fs_core_active(const fs_core_t *cr)
{
    for (uint32_t w = 0; w < FS_USEW; w++) if (__atomic_load_n(&cr->act[w], __ATOMIC_ACQUIRE) || __atomic_load_n(&cr->boot[w], __ATOMIC_ACQUIRE)) return 1;
    return 0;
}

static uint32_t bit_from(const uint64_t *m, uint32_t from)
{
    for (uint32_t w = from / 64u; w < FS_USEW; w++) {
        const uint64_t b = w == from / 64u ? m[w] & (~0ull << (from & 63u)) : m[w];
        if (b) return w * 64u + (uint32_t)__builtin_ctzll(b);
    }
    return FS_USES;
}

static int boot_step(fs_core_t *cr, uint32_t x);
static job_result_t node_job_step(job_t *self)
{
    fs_core_t *cr = (fs_core_t *)self->ctx;
    const uint32_t node = (uint32_t)(cr - g_fs_core);
    uint64_t act[FS_USEW], any = 0, bany = 0;
    for (uint32_t w = 0; w < FS_USEW; w++) { any |= act[w] = __atomic_load_n(&cr->act[w], __ATOMIC_ACQUIRE); bany |= __atomic_load_n(&cr->boot[w], __ATOMIC_ACQUIRE); }
    /* 載せる側はコアを決めてから印を立てる: 印を見たなら、コアも新しい。自分のコアでだけ進める(pin する前に別のコアで走らない)*/
    const int many = fs_node_count() > 1u;   /* FS の載っていないコアも、輪は読む(抜けた直後に届いた操作を送り返す。段階 29.3c)*/
    if (((any | bany) == 0 && !many) || smp_core_index() != __atomic_load_n(&cr->core, __ATOMIC_ACQUIRE)) return JOB_WAITING;
    const uint64_t tj = timer_now();
    if (many) {
        fs_node_beat(node);
        if (__builtin_expect(cr->move_core1 != 0u, 0) && fs_node_move_step(node)) return JOB_WAITING;   /* 段階 12: 戻ったコアへ移す */
        fs_node_rx(node);
        fs_node_watch(node);
        if ((any | bany) == 0) return JOB_WAITING;
    }
    if (bany && boot_step(cr, bit_from((const uint64_t *)(uintptr_t)cr->boot, 0))) return JOB_WAITING;   /* 載せた FS は次の step から */
    const uint64_t t0 = timer_now();
    if (ticks_to_us(t0 - cr->sweep_t) >= FS_IDLE_US) {   /* 順に FS_SWEEP 個まで(全部を 1 度に見ると、256 個で 1 ms の数分の 1 を使う)*/
        cr->sweep_t = t0;
        uint32_t x = cr->sweep_x, n = 0;
        for (int wrap = 0; n < FS_SWEEP;) {
            x = bit_from(act, x);
            if (x >= FS_USES) { if (wrap) break; wrap = 1; x = 0; continue; }
            if (wrap && x >= cr->sweep_x) break;
            cr->hot[x / 64u] |= 1ull << (x & 63u);
            x++;
            n++;
        }
        cr->sweep_x = x >= FS_USES ? 0u : x;
    }
    uint64_t run[FS_USEW];
    for (uint32_t w = 0; w < FS_USEW; w++) {
        if (__atomic_load_n(&cr->wake[w], __ATOMIC_RELAXED)) cr->hot[w] |= __atomic_exchange_n(&cr->wake[w], 0u, __ATOMIC_ACQ_REL);
        if (g_fs_test_noidle) cr->hot[w] |= act[w];
        cr->hot[w] &= act[w];
        run[w] = cr->hot[w];
    }
    for (uint32_t i = cr->cur < FS_USES ? cr->cur : 0u;;) {
        uint32_t x = bit_from(run, i);
        if (x >= FS_USES && (x = bit_from(run, 0)) >= FS_USES) break;
        const uint64_t bit = 1ull << (x & 63u);
        run[x / 64u] &= ~bit;
        fs_t *fs = cr->use[x].fs;
        cr->use[x].st_steps++;
        if (fs_step(fs)) {
            cr->hot[x / 64u] &= ~bit;
            __atomic_fetch_and(&cr->act[x / 64u], ~bit, __ATOMIC_ACQ_REL);
            __atomic_store_n(&fs->jon, 0, __ATOMIC_RELEASE);   /* 最後に(次の mount がすぐ始まってよい)*/
        } else if (fs_busy_now(fs)) fs->idle_n = 0;
        else if (++fs->idle_n >= FS_IDLE_N) cr->hot[x / 64u] &= ~bit;
        cr->cur = i = x + 1u;
        if (get_us_from(t0) >= NODE_CONT_US) break;
    }
    const uint64_t dt = timer_now() - tj;
    if (dt > cr->jstep_max) { cr->jstep_max = dt; }
    if (ticks_to_us(dt) > 50u) cr->jstep_over50++;
    return JOB_WAITING;
}

/* ノードのコアを決め、ジョブを用意する(FS を載せる前に)。載っている FS があれば、その FS と同じコア */
static int node_job_ready(fs_core_t *cr, unsigned core)
{
    /* 作ってから cr->job に書くまでの間に止まったコアの分があれば、それを使う(2 つ作ると、同じ組を 2 つのジョブが進める。段階 29.6d)*/
    if (cr->job == NULL) cr->job = job_find(node_job_step, cr);
    if (!fs_core_active(cr)) {   /* コアの番号を書いてから付け替えるまでの間に止まっていても、もう 1 度行えば揃う */
        __atomic_store_n(&cr->core, core, __ATOMIC_RELEASE);
        if (cr->job && cr->job->pinned_core != (int)core) job_pin_to_core(cr->job, core);
    }
    if (cr->job == NULL) {
        job_t *j = job_spawn(node_job_step, cr, "fs-node");
        if (j == NULL) return -VFS_ENOSPC;
        job_pin_to_core(j, cr->core);
        cr->job = j;
    }
    return 0;
}

/* まだ FS を載せたことのないノードのジョブも用意する(U27: ジョブが無いと、FS の載ったただ 1 つのノードが止まったときに引き継ぐ者がいない)。
 * 引き継ぎの途中のノードと、止まっているコアの分は作らない。s_job_lock の中で呼ぶ */
static void nodes_ready(void)
{
    extern uint32_t g_fs_lead_any;
    unsigned c;
    for (uint32_t k = 0; g_fs_lead_any && fs_node_count() > 1u && k < fs_node_count(); k++)
        if (g_fs_core[k].job == NULL && !fs_core_active(&g_fs_core[k]) && fs_node_home_ok(k, &c)) (void)node_job_ready(&g_fs_core[k], c);
}

/* ---- 公開の入口 ---- */
int vfs_fsid_ok(vfs_fs_t id, uint64_t fsid)
{
    id = vfs_fwd_local(id);
    if (vfs_fwd_remote(id)) return vfs_fwd_fsid_ok(id, fsid);   /* 所有者でない FS(段階 13.3)*/
    if (id >= FS_MAX_MOUNTS || !pub_on(id)) return 0;
    if (s_pub[id].fsid == fsid) return 1;
    for (uint32_t k = FS_SHS; k < FS_MAX_MOUNTS; k++) if (snap_child(id, k) && s_pub[k].fsid == fsid) return 1;
    return 0;
}

int vfs_any_core(vfs_fs_t id) { return fs_node_count() > 1u && !vfs_fwd_remote(vfs_fwd_local(id)); }

int vfs_submit(vfs_fs_t id, vfs_op_t *op)
{
    id = vfs_fwd_local(id);   /* 段階 13.4: 引き継いだ FS は自分の FS へ */
    const int one = vfs_fwd_remote(id) || fs_node_count() <= 1u;
    if (one && smp_core_index() != fs_node_sub_core()) {   /* 転送と、ノードが 1 つの FS は、プロトコルのコアの状態を直に触る(段階 29.5a)*/
        static int warned;
        if (!warned) { warned = 1; osal_log(OSAL_LOG_ERR, "fs: vfs_submit がコア %u から呼ばれた(この FS はコア %u だけ)\n", smp_core_index(), fs_node_sub_core()); }
        return -VFS_EINVAL;
    }
    if (vfs_fwd_remote(id)) return vfs_fwd_submit(id, op);   /* 所有者でない FS: 所有者へ転送(段階 13.3)*/
    if (id >= FS_MAX_MOUNTS || op == NULL || op->type <= 0 || op->type >= VFS_OP_MOUNT_) return -VFS_EINVAL;
    if (op->type >= VFS_OP_LOCK && op->type <= VFS_OP_SHARE) return -VFS_EINVAL;   /* 自分の FS のロック・共有の予約は vfs_lock_* / vfs_share_* を直に */
    if (!pub_on(id)) return -VFS_EINVAL;
    if (op->p.in_list) return -VFS_EBUSY;
    const uint32_t origin = op->origin;
    const uint64_t ftag = op->fwd_tag, oino = op->only_ino, ogen = op->only_gen;
    op->origin = 0;
    op->fwd_tag = 0;
    op->only_ino = op->only_gen = 0;
    /* ハンドルがこの FS の下に mount したスナップショットのものなら、そちらへ(段階 7)*/
    if (op->fh.fsid != s_pub[id].fsid) {
        for (uint32_t k = FS_SHS; k < FS_MAX_MOUNTS; k++)
            if (snap_child(id, k) && s_pub[k].fsid == op->fh.fsid) { id = k; break; }
    }
    if (fs_node_count() > 1u) vundo_note(&op->p, sizeof(op->p));   /* 元へ戻されたら、出していないことになる */
    kmemset(&op->p, 0, sizeof(op->p));
    op->p.origin = origin;
    op->p.fwd_tag = ftag;
    op->p.only_ino = oino;
    op->p.only_gen = ogen;
    op->status = 0;
    op->count = 0;
    op->eof = 0;
    op->p.t_submit = timer_now();
    if (fs_node_count() > 1u)   /* 複数コア: inode の番号で決めたノードへ(段階 12)。スナップショットは親のノード 0 へ(段階 17.1d)*/
        return id < FS_SHS ? fs_node_submit(&g_fs_sh[id], op, 0) : fs_node_submit(&g_fs_sh[s_pub[id].parent], op, id - FS_SHS + 1u);
    if (!g_fs[id].mounted) return -VFS_EINVAL;
    list_add(&g_fs[id], op);
    return 0;
}

int vfs_fwd_committed(vfs_fs_t id, uint64_t tag)
{
    if (id >= FS_MAX_MOUNTS || tag == 0) return 0;
    for (uint32_t k = 0; k < (id < FS_SHS ? g_fs_sz.nodes : 1u); k++) {   /* 段階 29.6b: 止まったノードのジャーナルは、載せ直したノードが再生する */
        const fs_t *fs = k == 0u ? &g_fs[id] : g_fs_sh[id].fsn[k];
        if (fs == NULL) continue;
        const uint32_t n = fs->fwd_done_n < FS_FWD_DONE ? fs->fwd_done_n : FS_FWD_DONE;
        for (uint32_t i = 0; i < n; i++) if (fs->fwd_done[i] == tag) return 1;
    }
    return 0;
}

int vfs_root(vfs_fs_t id, vfs_fh_t *fh)
{
    id = vfs_fwd_local(id);
    if (vfs_fwd_remote(id)) return vfs_fwd_root(id, fh);
    if (id >= FS_MAX_MOUNTS || !pub_on(id)) return -VFS_EINVAL;
    fh->fsid = s_pub[id].fsid;
    fh->ino = s_pub[id].root_ino;
    fh->gen = 1;   /* mkfs が根を世代 1 で作る */
    return 0;
}
int vfs_casefold(vfs_fs_t id)
{
    id = vfs_fwd_local(id);
    if (vfs_fwd_remote(id) || id >= FS_MAX_MOUNTS || !pub_on(id)) return 0;
    return s_pub[id].casefold;
}
int vfs_fh_key(vfs_fs_t id, uint8_t key[16])
{
    id = vfs_fwd_local(id);
    if (vfs_fwd_remote(id)) return vfs_fwd_fh_key(id, key);
    if (id >= FS_MAX_MOUNTS || !pub_on(id)) return -VFS_EINVAL;
    kmemcpy(key, s_pub[id].key, 16);
    return 0;
}

static const blk_ops_t *s_blk_ops;
static ufs_config_t s_cfg;

int ufs_init(const blk_ops_t *ops, const ufs_config_t *cfg)
{
    s_blk_ops = ops;
    s_cfg = *cfg;
    fs_sh_init();
    /* mount していない間に見られても(状態の表示など)辿れるように */
    for (uint32_t i = 0; i < FS_MAX_MOUNTS; i++) if (g_fs[i].sh == NULL) { g_fs[i].sh = i < FS_SHS ? &g_fs_sh[i] : FS_SH0; fs_core_bind(&g_fs[i], 0); }
    return 0;
}

void ufs_poll(void) { job_scheduler_tick(); }

/* mount / unmount / freeze / thaw は FS ごとの ctl_op で 1 度に 1 つ(段階 7 で FS ごとに)*/
static void ctl_done(vfs_op_t *op)
{
    fs_t *fs = fs_of_member(op, __builtin_offsetof(fs_t, ctl_op));
    if (op->type == VFS_OP_MOUNT_ && op->status != VFS_OK) { fs->mounted = 0; fs->detach = 1; fs->tok_rel = fs->node != 0; }
    if (op->type == VFS_OP_MOUNT_ && op->status == VFS_OK && fs->node == 0) pub_set(fs);
    if (op->type == VFS_OP_UNMOUNT_ && !fs->mounted && fs->node == 0) fs_pub_clear((uint32_t)(fs - g_fs));
    if (op->type == VFS_OP_UNMOUNT_ && fs->node == 0 && !fs->rdonly) fs->sh->um_cb = NULL;
    if (op->type == VFS_OP_UNMOUNT_ && !fs->mounted) fs->detach = 1;   /* 使っていた資源を組へ返す(次の step から。段階 17.1b)*/
    if (op->type == VFS_OP_UNMOUNT_ && !fs->mounted && !fs->rdonly) {
        fs->tok_rel = fs->node != 0;   /* 持っていたトークンを返す(まだ下りていないノードが待たないように)*/
        fs_node_set_off(fs->sh, (uint32_t)fs->node);
        fs_node_stop_point(fs, FS_SP_LOFF);
    }
    if (op->type == VFS_OP_MOUNT_ && op->status == VFS_OK && !fs->rdonly && fs->node == 0 && fs->multi && !fs->recover) {   /* 引き継ぎ(プロトコルのコアの停止)は参加させない */
        /* 複数コア(段階 12): ノード 0 が mount した。ほかのノードは、要るときに参加する(段階 29.3c、fs_node.c の part_step)。最少の数が
         * 2 以上なら、揃ってから知らせる(join_poll)*/
        fs->sh->join_cb = fs->ctl_cb;
        fs->sh->join_arg = fs->ctl_arg;
        fs->ctl_cb = NULL;
        fs_node_start(fs);
        __atomic_store_n(&fs->sh->join_left, 1, __ATOMIC_RELEASE);
        return;
    }
    blk_done_fn cb = fs->ctl_cb;
    fs->ctl_cb = NULL;
    if (cb) cb(fs->ctl_arg, op->status == VFS_OK ? 0 : -op->status);
}

static int ctl_submit(fs_t *fs, int type, blk_done_fn cb, void *arg)
{
    if (fs->ctl_op.p.in_list) return -VFS_EBUSY;
    fs->ctl_cb = cb;
    fs->ctl_arg = arg;
    kmemset(&fs->ctl_op, 0, sizeof(fs->ctl_op));
    fs->ctl_op.type = type;
    fs->ctl_op.done = ctl_done;
    fs->ctl_op.p.t_submit = timer_now();
    list_add(fs, &fs->ctl_op);
    return 0;
}

void fs_leave_submit(fs_t *fs) { (void)ctl_submit(fs, VFS_OP_UNMOUNT_, NULL, NULL); }
int fs_ctl_resize(fs_t *fs, uint64_t nblk, blk_done_fn cb, void *arg)
{
    if (fs->ctl_op.p.in_list) return -VFS_EBUSY;
    fs->rsz_arg = nblk;
    return ctl_submit(fs, VFS_OP_RESIZE_, cb, arg);
}

/* ---- 運用の操作の受け渡し(段階 29.3c)----
 * 複数コアでは、ノード 0 が送り手と別のコアに載ることがある。mount・unmount・freeze・容量の変更は、頼む側(送り手のコア)が s_ext に置き、
 * ノード 0 が自分の step で取って始め、結果を書く。頼んだ側の関数は、送り手のコアで呼ぶ(前と同じコア)。FS ごとに 1 度に 1 つ。
 * ノード 0 のコアが止まったら: まだ取っていないものは引き継いだノード 0 が取る。unmount はやり直す。ほかは失敗で返す(fs_ext_fail)*/
static uint32_t s_ext_n;   /* 出ている数と、次に見る番号(送り手のコアだけが触る)*/
static uint32_t s_ext_pos;
static void ext_cb(void *arg, int status)
{
    const uint32_t i = (uint32_t)(uintptr_t)arg;
    s_ext[i].status = status;
    __atomic_store_n(&s_ext[i].st, EXT_DONE, __ATOMIC_RELEASE);
}
static void ext_take(fs_t *fs)
{
    const uint32_t i = (uint32_t)(fs - g_fs);
    if (fs->ctl_op.p.in_list) return;   /* 前の操作の後で */
    const int type = s_ext[i].type;
    __atomic_store_n(&s_ext[i].st, EXT_RUN, __ATOMIC_RELEASE);
    if (type == VFS_OP_RESIZE_) fs->rsz_arg = s_ext[i].rsz;
    (void)ctl_submit(fs, type, ext_cb, (void *)(uintptr_t)i);
    if (type == VFS_OP_UNMOUNT_ && i < FS_SHS) { fs->sh->um_arg = (void *)(uintptr_t)i; fs->sh->um_cb = ext_cb; }
}
/* 頼む。st = EXT_REQ(ノード 0 が取る)か EXT_RUN(mount: 呼ぶ側が始める)*/
static int ext_put(uint32_t i, int type, uint32_t st, blk_done_fn cb, void *arg, uint64_t rsz)
{
    if (__atomic_load_n(&s_ext[i].st, __ATOMIC_ACQUIRE) != EXT_FREE) return -VFS_EBUSY;
    s_ext[i].type = type;
    s_ext[i].cb = cb;
    s_ext[i].arg = arg;
    s_ext[i].rsz = rsz;
    s_ext_n++;
    __atomic_store_n(&s_ext[i].st, st, __ATOMIC_RELEASE);
    if (st == EXT_REQ) fs_kick(&g_fs[i]);
    return 0;
}
static uint8_t s_ext_again[FS_SHS];   /* mount の途中でコアが止まった: ほかのコアで初めからやり直す(回数 << 1 | 求め)*/
static int mount_again(uint32_t i);
static void ext_drop(uint32_t i) { if (s_ext[i].st != EXT_FREE) { s_ext[i].st = EXT_FREE; s_ext_n--; } }
void fs_ext_poll(void)
{
    for (uint32_t k = 0; s_ext_n && k < 32u; k++) {
        const uint32_t i = s_ext_pos;
        s_ext_pos = i + 1u < FS_MAX_MOUNTS ? i + 1u : 0u;
        if (__atomic_load_n(&s_ext[i].st, __ATOMIC_ACQUIRE) != EXT_DONE) continue;
        if (i < FS_SHS && (s_ext_again[i] & 1u) && mount_again(i) == 0) continue;
        if (i < FS_SHS) s_ext_again[i] = 0;
        const blk_done_fn cb = s_ext[i].cb;
        void *const arg = s_ext[i].arg;
        const int status = s_ext[i].status;
        ext_drop(i);   /* cb の中から次を頼める */
        if (cb) cb(arg, status);
    }
}
/* リーダから: 本体の FS i の mount の途中でコアが止まった(段階 29.3c。mount はどのコアでも行う)*/
void fs_ext_mount_again(uint32_t i)
{
    if (__atomic_load_n(&s_ext[i].st, __ATOMIC_ACQUIRE) == EXT_RUN && s_ext[i].type == VFS_OP_MOUNT_) s_ext_again[i] |= 1u;
    fs_ext_fail(i, 1);
}
void fs_ext_fail(uint32_t i, int also_mount)
{
    const uint32_t st = __atomic_load_n(&s_ext[i].st, __ATOMIC_ACQUIRE);
    if (st == EXT_RUN ? !also_mount && (s_ext[i].type == VFS_OP_MOUNT_ || s_ext[i].type == VFS_OP_UNMOUNT_) : st != EXT_REQ || !also_mount) return;
    ext_cb((void *)(uintptr_t)i, -VFS_EIO);
}
/* 頼む入口(freeze・thaw・unmount・容量)*/
static int ctl_request(uint32_t id, int type, blk_done_fn cb, void *arg, uint64_t rsz)
{
    fs_t *const fs = &g_fs[id];
    if (fs_node_count() > 1u) return ext_put(id, type, EXT_REQ, cb, arg, rsz);
    if (fs->ctl_op.p.in_list) return -VFS_EBUSY;
    fs->rsz_arg = rsz;
    const int r = ctl_submit(fs, type, cb, arg);
    if (r == 0 && type == VFS_OP_UNMOUNT_ && id < FS_SHS) { fs->sh->um_cb = cb; fs->sh->um_arg = arg; }
    return r;
}

/* fs_t の頭の、mount の消去で残す分 */
#define FS_KEEP __builtin_offsetof(fs_t, in_use)

static smp_spinlock_t s_job_lock;   /* コアの置き場とジョブを用意する間(別のコアが同時に参加を始める。段階 29.3c)*/
void fs_nodes_ready(void) { smp_spin_lock(&s_job_lock); nodes_ready(); smp_spin_unlock(&s_job_lock); }

/* ---- スナップショットの載せ直し(段階 17.1d)----
 * スナップショットの FS はノード 0 の組を使うので、ノード 0 のコアが止まると一緒に止まる。引き継ぎの前に外して覚えておき、親の FS の
 * ノード 0 を引き継いだ後に載せ直す。それまでプロトコルのコアの引き継ぎ(プロトコルの立て直し)は待つので、客からは続いて見える */
static fs_boot_t s_sboot[FS_SNAP_MOUNTS];
void fs_snaps_lost(uint32_t cn)
{
    for (uint32_t i = FS_SHS; i < FS_MAX_MOUNTS; i++) {
        fs_t *fs = &g_fs[i];
        fs_boot_t *b = &s_sboot[i - FS_SHS];
        if ((!fs->jon && !b->busy) || (b->busy ? fs_node_cn(&g_fs_sh[b->parent], 0) : fs->cn) != cn) continue;
        if (fs->mounted) __atomic_store_n(&s_snap_re[i - FS_SHS], 1u, __ATOMIC_RELEASE);
        if (s_ext[i].st == EXT_RUN) {
            if (s_ext[i].type == VFS_OP_UNMOUNT_ && fs->mounted) s_ext[i].st = EXT_REQ;   /* 載せ直した後で、もう 1 度下ろす */
            else fs_ext_fail(i, 1);
        }
        if (!fs->mounted && !fs_snap_held(i - FS_SHS)) fs_pub_clear(i);
        if (fs->mounted) osal_log(OSAL_LOG_WARN, "fs: スナップショット %s の mount を外した(コアが止まった)。引き継いだ後に載せ直す\n", fs->snap_name);
        b->busy = 0;
        fs->in_use = fs->mounted = 0;
        fs->ops_head = fs->ops_tail = NULL;
        fs->nops = 0;
        fs->ctl_op.p.in_list = 0;
        fs->jon = 0;
    }
}
int fs_snaps_pending(void)
{
    for (uint32_t i = 0; i < FS_SNAP_MOUNTS; i++) if (s_snap_re[i]) return 1;
    return 0;
}
static int boot_start(fs_sh_t *sh, fs_t *fs, fs_boot_t *b, uint32_t node, unsigned core, blk_vol_t v, blk_done_fn cb, void *arg);
static void snap_re_cb(void *arg, int status)
{
    const uint32_t i = (uint32_t)(uintptr_t)arg;
    if (status) { fs_pub_clear(FS_SHS + i); fs_ext_fail(FS_SHS + i, 1); }
    __atomic_store_n(&s_snap_re[i], 0u, __ATOMIC_RELEASE);
    if (status) osal_log(OSAL_LOG_ERR, "fs: スナップショット %s を載せ直せない(%d)\n", s_sboot[i].name, status);
    else osal_log(OSAL_LOG_INFO, "fs: スナップショット %s を載せ直した\n", s_sboot[i].name);
}
void fs_snaps_remount(fs_sh_t *sh, int ok)
{
    for (uint32_t i = 0; i < FS_SNAP_MOUNTS; i++) {
        fs_boot_t *b = &s_sboot[i];   /* 前の mount の引数が残っている */
        if (!s_snap_re[i] || b->parent != sh->id) continue;
        b->recover = 0;
        const int r = ok ? boot_start(sh, &g_fs[FS_SHS + i], b, 0, sh->host[0], b->vol, snap_re_cb, (void *)(uintptr_t)i) : -VFS_EIO;
        if (r != 0) snap_re_cb((void *)(uintptr_t)i, r);
    }
}

static int mount_on_node(fs_sh_t *sh, fs_t *fs, blk_vol_t v, int rdonly, uint64_t fsid_view, uint32_t parent, const char *name,
                         uint32_t node, unsigned core, int recover, blk_done_fn cb, void *arg)
{
    if (s_blk_ops == NULL || (!recover && (fs->mounted || (fs->in_use && fs->nops)))) return -VFS_EBUSY;   /* 引き継ぎ: 止まったノードの印は残っている */
    if (node != 0 && !recover && __atomic_load_n(&fs->jon, __ATOMIC_ACQUIRE)) return -VFS_EBUSY;   /* 前の mount が下りきっていない */
    blk_vol_info_t vi;
    if (s_blk_ops->vol_info(v, &vi) != BLK_OK) return -VFS_EINVAL;
    const int jon = recover ? 0 : fs->jon;
    const uint32_t cn = fs_node_cn(sh, node);
    if (!fs->boot_zeroed) kmemset(&fs->in_use, 0, sizeof(*fs) - FS_KEEP);   /* ノード 1.. は自分のコアで区切って消してある */
    fs->boot_zeroed = 0;
    fs->sh = sh;   /* スナップショットは親の FS のもの */
    fs_core_bind(fs, cn);
    fs->bc_attach = 1;
    fs->tbl_clr = node == 0 && !recover && !rdonly;
    fs->jon = jon;
    fs->rdonly = rdonly;
    fs->fsid_view = fsid_view;
    fs->parent = rdonly ? parent : 0xFFFFFFFFu;
    if (name) kstrlcpy(fs->snap_name, name, sizeof(fs->snap_name));
    fs->in_use = 1;
    fs->ops = s_blk_ops;
    fs->vol = v;
    fs->nblocks = vi.nblk / FS_BLOCK_LBAS;
    fs->self = s_blk_ops->self_id();
    fs->sb_cb = 0xFFFFFFFFu;
    fs->committing = -1;
    fs->node = (int)node;
    /* ノード 0 の引き継ぎ(プロトコルのコアが止まった、段階 12)は、ほかのノードの引き継ぎと同じく自分のジャーナルだけを再生し、初めから複数コアの形 */
    (void)core;   /* boot_start が決めてある */
    fs->core = fs->cr->core;
    fs->multi = node != 0 || recover;      /* ノード 0 は mount の終わりに(それまでは 1 つで全部の AG を持つ)*/
    fs->giving = -1;
    fs->space_t0 = fs->space_ng_t = fs->ag_hold_t = 0;
    fs->tok_ready = 0;   /* 再生が済むまではトークンを返さない(引き継ぎ: 止まったノードの印が残っていた)*/
    fs->recover = recover;
    fs->tok_intent = TK_R;
    const int rc = ctl_submit(fs, VFS_OP_MOUNT_, cb, arg);   /* 載せる前に入れる(操作が無いと下りたと見なす)*/
    if (rc != 0) return rc;
    if (!fs->jon) {
        const uint32_t x = (uint32_t)(fs->use - fs->cr->use);
        fs->jon = 1;
        __atomic_fetch_or(&fs->cr->act[x / 64u], 1ull << (x & 63u), __ATOMIC_ACQ_REL);
    }
    fs_kick(fs);
    return 0;
}

/* fs nodes の後、mount の前(殻の中。step の外): 全部のノードのキャッシュの置き場を取って触っておく(段階 12。ノード 0 も: 段階 16.3)*/
void fs_nodes_prepare(void)
{
    const uint32_t ncb = s_cfg.cache_bytes ? (uint32_t)(s_cfg.cache_bytes / FS_BLOCK) : 4096u;
    for (uint32_t k = 0; k < fs_node_cfg_count(); k++) {
        if (fs_core_active(&g_fs_core[k])) continue;
        if (fs_core_init(k, ncb) == 0) fs_core_prefault(k);
    }
}

void fs_boot_post(fs_boot_t *b)
{
    const uint32_t x = (uint32_t)(b->fs->use - b->fs->cr->use);
    __atomic_fetch_or(&b->fs->cr->boot[x / 64u], 1ull << (x & 63u), __ATOMIC_ACQ_REL);
}
int fs_boot_posted(const fs_boot_t *b)
{
    const uint32_t x = (uint32_t)(b->fs->use - b->fs->cr->use);
    return (b->fs->cr->boot[x / 64u] >> (x & 63u)) & 1u;
}
void fs_boot_cancel(fs_boot_t *b)
{
    const uint32_t x = (uint32_t)(b->fs->use - b->fs->cr->use);
    __atomic_fetch_and(&b->fs->cr->boot[x / 64u], ~(1ull << (x & 63u)), __ATOMIC_ACQ_REL);
    b->busy = b->arm = 0;
}
/* s_job_lock: 置き場とジョブの用意は、途中で止まっても、次に頼むコアが初めから行えば揃う(fs_core_init・node_job_ready)*/
void fs_ops_locks(void) { smp_lock_reg(&s_job_lock, "fs-job", NULL); }

/* mount を始める(ノード 0・参加・引き継ぎ・スナップショット)。fs_t を消すのは 1 step では長い(3 ノードの参加で 166 us)ので、
 * 載せるコアのノードのジョブが 16 KiB ずつ消してから mount_on_node を呼ぶ(段階 17.1d でノードのジョブの中に入れた。前は FS ごとに
 * 小さなジョブを作っていて、引き継ぐ FS が多いとジョブの表が足りない)。載せた後の失敗は cb で知らせる */
static int boot_start(fs_sh_t *sh, fs_t *fs, fs_boot_t *b, uint32_t node, unsigned core, blk_vol_t v, blk_done_fn cb, void *arg)
{
    blk_vol_info_t vi;
    if (s_blk_ops == NULL) return -VFS_EBUSY;
    if (s_blk_ops->vol_info(v, &vi) != BLK_OK) return -VFS_EINVAL;
    const uint32_t ncb = s_cfg.cache_bytes ? (uint32_t)(s_cfg.cache_bytes / FS_BLOCK) : 4096u;
    const uint32_t cn = fs_node_cn(sh, node);
    fs_core_t *cr = &g_fs_core[cn];
    b->sh = sh;
    b->fs = fs;
    b->node = node;
    b->vol = v;
    b->cb = cb;
    b->arg = arg;
    b->off = FS_KEEP;   /* 先頭の sh・cr・use は消さない(変わらないので、ほかのコアが途中で見てもよい)*/
    smp_spin_lock(&s_job_lock);
    const int r = fs_core_init(cn, ncb) != 0 || node_job_ready(cr, core) != 0 ? -VFS_ENOSPC : 0;
    if (r == 0) {
        nodes_ready();
        b->core = cr->core;
        __atomic_store_n(&b->busy, 1, __ATOMIC_RELEASE);
        fs_boot_post(b);
    }
    smp_spin_unlock(&s_job_lock);
    return r;
}

/* ノードのジョブから: 頼みを 1 つ、1 回分進める。1 = mount を載せた(この step はここまで)*/
static int boot_step(fs_core_t *cr, uint32_t x)
{
    fs_boot_t *b = x < FS_SHS ? &g_fs_sh[x].boot[fs_cn_node(&g_fs_sh[x], (uint32_t)(cr - g_fs_core))] : &s_sboot[x - FS_SHS];
    fs_t *fs = b->fs;
    b->arm = 0;   /* 受け取った(part_fix)*/
    if (fs->jon) return 0;   /* 前の mount がまだ資源を返している(同じジョブが返し終える)*/
    if (b->off < sizeof(fs_t)) {
        size_t n = sizeof(fs_t) - b->off;
        if (n > 16384u) n = 16384u;
        kmemset((uint8_t *)fs + b->off, 0, n);
        b->off += n;
        return 0;
    }
    fs->boot_zeroed = 1;
    const int r = mount_on_node(b->sh, fs, b->vol, b->rdonly, b->fsid_view, b->parent, b->rdonly ? b->name : NULL, b->node, cr->core, b->recover, b->cb, b->arg);
    __atomic_fetch_and(&cr->boot[x / 64u], ~(1ull << (x & 63u)), __ATOMIC_ACQ_REL);
    b->busy = 0;
    if (r != 0 && b->cb) b->cb(b->arg, r);
    return 1;
}

int fs_mount_node(fs_sh_t *sh, uint32_t node, unsigned core, int recover, blk_done_fn cb, void *arg)
{
    if (node >= sh->nn || (node == 0 && !recover)) return -VFS_EINVAL;
    fs_t *fs = sh->fsn[node];
    if (!recover && (fs->mounted || __atomic_load_n(&fs->jon, __ATOMIC_ACQUIRE))) return -VFS_EBUSY;
    fs_boot_t *b = &sh->boot[node];
    if (b->busy) return -VFS_EBUSY;
    b->recover = recover;
    b->rdonly = 0;
    b->fsid_view = 0;
    b->parent = 0xFFFFFFFFu;
    return boot_start(sh, fs, b, node, core, sh->vol, cb, arg);
}

/* ---- 複数コアの参加(段階 12)---- */
static void join_cb(void *arg, int status)
{
    const fs_boot_t *b = (const fs_boot_t *)arg;
    fs_sh_t *const sh = b->sh;
    const uint32_t k = b->node;
    if (status) {   /* ノード 0 が、このノードの手前まで減らす(part_step)*/
        osal_log(OSAL_LOG_WARN, "fs: FS %u にノード %u が参加できない(%d)\n", sh->id, k, status);
        fs_node_set_off(sh, k);
        __atomic_store_n(&sh->join_err, (int)k, __ATOMIC_RELEASE);
    } else {
        fs_node_stop_point(sh->fsn[k], FS_SP_JOIN);
        fs_node_set_state(sh, k, 1, sh->fsn[k]->core);
    }
    fs_kick(sh->fsn[0]);
}
int fs_join_start(fs_sh_t *sh, uint32_t node, unsigned core) { return fs_mount_node(sh, node, core, 0, join_cb, &sh->boot[node]); }
/* 参加の途中でコアが止まった: 別のコアで初めから(自分のジャーナルの再生から始めるので、途中まで進んでいてもよい)*/
int fs_join_again(fs_sh_t *sh, uint32_t node, unsigned core)
{
    const int r = fs_mount_node(sh, node, core, 1, join_cb, &sh->boot[node]);
    if (r != 0) join_cb(&sh->boot[node], r);
    return r;
}

/* ノード 0 の step から: 最少の数が参加し終えたら mount の呼び出し側へ知らせる */
static void join_poll(fs_sh_t *sh)
{
    if (__atomic_load_n(&sh->join_left, __ATOMIC_ACQUIRE) != 1) return;
    if (!sh->shut && !g_fs_part_shake && (!fs_part_settled(sh) || (sh->nn < fs_part_min(sh->nmax) && !sh->pt_fail_t))) return;
    sh->join_left = -1;
    blk_done_fn cb = sh->join_cb;
    sh->join_cb = NULL;
    osal_log(OSAL_LOG_INFO, "fs: FS %u を %u ノードで mount した(%u ノードまで増やせる)\n", sh->id, sh->nn, sh->nmax);
    if (cb) cb(sh->join_arg, 0);
}

/* mount を始める(ノード 0 とスナップショット)。複数コアでは、終わりを送り手のコアで知らせる(ext_cb)*/
static int mount_start(fs_sh_t *sh, uint32_t id, fs_boot_t *b, unsigned core, blk_vol_t v, blk_done_fn cb, void *arg)
{
    if (fs_node_count() <= 1u) return boot_start(sh, &g_fs[id], b, 0, core, v, cb, arg);
    int r = ext_put(id, VFS_OP_MOUNT_, EXT_RUN, cb, arg, 0);
    if (r != 0) return r;
    r = boot_start(sh, &g_fs[id], b, 0, core, v, ext_cb, (void *)(uintptr_t)id);
    if (r != 0) ext_drop(id);
    return r;
}

/* mount を別のコアで初めからやり直す(3 回まで)。0 = 始めた */
static int mount_again(uint32_t i)
{
    fs_sh_t *const sh = &g_fs_sh[i];
    blk_vol_info_t vi;
    s_ext_again[i] = (uint8_t)((s_ext_again[i] & ~1u) + 2u);
    if (s_ext_again[i] > 6u || s_blk_ops->vol_info(sh->vol, &vi) != BLK_OK || fs_node_reset_shared(sh, vi.nblk / FS_BLOCK_LBAS) != 0) return -1;
    const unsigned core = fs_node_place(fs_node_cn(sh, 0), s_cfg.done_core);
    osal_log(OSAL_LOG_WARN, "fs: FS %u の mount の途中でコアが止まった。コア %u でやり直す\n", i, core);
    __atomic_store_n(&s_ext[i].st, EXT_RUN, __ATOMIC_RELEASE);
    if (boot_start(sh, &g_fs[i], &sh->boot[0], 0, core, sh->vol, ext_cb, (void *)(uintptr_t)i) == 0) return 0;
    __atomic_store_n(&s_ext[i].st, EXT_DONE, __ATOMIC_RELEASE);
    return -1;
}

/* 番号 i の本体の FS が使われている(mount と unmount の途中を含む)*/
int fs_sh_taken(uint32_t i)
{
    const fs_t *f = &g_fs[i];
    return f->mounted || (f->in_use && f->nops) || g_fs_sh[i].boot[0].busy || pub_on(i) || s_ext[i].st != EXT_FREE;
}

/* 空いている本体の番号を選んで mount する(段階 17.1c。前は 1 つだけ)。同じボリュームを 2 度は mount しない */
int ufs_mount_ex(blk_vol_t v, ufs_fs_t *out, blk_done_fn cb, void *arg)
{
    uint32_t id = FS_SHS, cnt = 0;
    blk_vol_info_t vi;
    if (s_blk_ops == NULL) return -VFS_EBUSY;
    if (s_blk_ops->vol_info(v, &vi) != BLK_OK) return -VFS_EINVAL;
    for (uint32_t i = 0; i < FS_SHS; i++) {
        const fs_t *f = &g_fs[i];
        if (fs_sh_taken(i)) {
            if (g_fs_sh[i].vol == v) return -VFS_EBUSY;
            cnt++;
            continue;
        }
        int gone = 1;   /* ほかのノードが下りきっている */
        for (uint32_t k = 1; k < g_fs_sz.nodes; k++) if (__atomic_load_n(&g_fs_sh[i].fsn[k]->jon, __ATOMIC_ACQUIRE) || g_fs_sh[i].boot[k].busy) gone = 0;
        if (!gone) continue;
        if (id == FS_SHS) id = i;
        if ((g_fs_sh[i].tok_cn || g_fs_sh[i].agc_n) && !__atomic_load_n(&f->jon, __ATOMIC_ACQUIRE)) fs_node_tables_free(&g_fs_sh[i]);   /* 下りきった FS の表を返す */
    }
    if (id == FS_SHS) return -VFS_ENOSPC;
    /* 固定して持つブロックの合計が 1 ノードのキャッシュの 3/4 を超える数は載せない(空きが作れず、全部の FS が止まる)*/
    const uint32_t ncb = s_cfg.cache_bytes ? (uint32_t)(s_cfg.cache_bytes / FS_BLOCK) : 4096u;
    if (cnt > 0 && (uint64_t)(cnt + 1u) * fs_pin_est() > (uint64_t)ncb * 3u / 4u) {
        osal_log(OSAL_LOG_ERR, "fs: キャッシュ(1 ノード %u ブロック)が足りないので、%u 個目の FS は mount できない\n", ncb, cnt + 1u);
        return -VFS_ENOSPC;
    }
    fs_sh_t *const sh = &g_fs_sh[id];
    const int rt = fs_node_reset_shared(sh, vi.nblk / FS_BLOCK_LBAS);   /* 複数コアの共有の状態(段階 12)*/
    if (rt != 0) return rt;
    sh->vol = v;
    sh->boot[0].recover = sh->boot[0].rdonly = 0;
    sh->boot[0].parent = 0xFFFFFFFFu;
    const unsigned core = fs_node_place(fs_node_cn(sh, 0), s_cfg.done_core);
    int r = fs_node_sub_ready(s_cfg.done_core);
    if (r == 0) r = mount_start(sh, id, &sh->boot[0], core, v, cb, arg);
    if (r == 0 && out) *out = id;
    return r;
}

int ufs_mount(blk_vol_t v, ufs_fs_t *out, blk_done_fn cb, void *arg) { return ufs_mount_ex(v, out, cb, arg); }

/* スナップショットのボリュームを読み出し専用で mount する(段階 7)。fsid_view = ファイルハンドルに入れる fsid
 * (本体と同じ inode 番号が別の中身を指すので、本体の fsid と変える)。再生が要る像(freeze せずに取った)は
 * VFS_EROFS で断る(書けないので再生できない)*/
int ufs_mount_snap(blk_vol_t v, ufs_fs_t parent, const char *name, uint64_t fsid_view, ufs_fs_t *out, blk_done_fn cb, void *arg)
{
    for (uint32_t i = FS_SHS; i < FS_MAX_MOUNTS; i++) {
        fs_t *fs = &g_fs[i];
        fs_boot_t *b = &s_sboot[i - FS_SHS];
        if (fs->mounted || (fs->in_use && fs->nops) || b->busy || pub_on(i) || s_ext[i].st != EXT_FREE) continue;
        if (parent >= FS_SHS || !pub_on(parent) || g_fs[parent].failed) return -VFS_EINVAL;
        if (!g_fs[parent].mounted) return -VFS_EBUSY;   /* 引き継ぎの途中 */
        b->recover = 0;
        b->rdonly = 1;
        b->fsid_view = fsid_view;
        b->parent = parent;
        kstrlcpy(b->name, name, sizeof(b->name));
        const int r = mount_start(&g_fs_sh[parent], i, b, g_fs[parent].core, v, cb, arg);
        if (r == 0 && out) *out = i;
        return r;
    }
    return -VFS_ENOSPC;
}

int ufs_unmount_ex(ufs_fs_t id, blk_done_fn cb, void *arg)
{
    if (id >= FS_MAX_MOUNTS) return -VFS_EINVAL;
    if (!pub_on(id)) return -VFS_EINVAL;
    /* スナップショットを残して本体を下ろさない: 番号は次の FS が使うので、別の FS の .snapshot に見えてしまう(段階 17.1c)*/
    for (uint32_t k = FS_SHS; k < FS_MAX_MOUNTS; k++) if (snap_child(id, k) || (s_sboot[k - FS_SHS].busy && s_sboot[k - FS_SHS].parent == id)) return -VFS_EBUSY;
    return ctl_request(id, VFS_OP_UNMOUNT_, cb, arg, 0);
}
/* unmount の途中でノード 0 のコアが止まった: 引き継いだノード 0 で初めから(先に下りたノードはそのまま)*/
void fs_unmount_again(fs_sh_t *sh)
{
    osal_log(OSAL_LOG_INFO, "fs: FS %u の unmount を、引き継いだノード 0 で続ける\n", sh->id);
    (void)ctl_submit(sh->fsn[0], VFS_OP_UNMOUNT_, sh->um_cb, sh->um_arg);
}
const blk_ops_t *ufs_blk_ops(void) { return s_blk_ops; }

int ufs_unmount(ufs_fs_t id) { return ufs_unmount_ex(id, NULL, NULL); }

/* 試験用: 書き込みが止まった FS を捨てる(落ちたコントローラと同じ。キャッシュの中身は失う)*/
void ufs_abandon(ufs_fs_t id)
{
    fs_t *fs = &g_fs[id];
    fs_pub_clear(id);
    if (fs_node_count() > 1u) {
        /* 複数コア(段階 12): どのノードも、載っているコアの自分の step で捨てる。それが終わるのを待つ(次の mount が作り直す)*/
        fs_sh_t *const sh = fs->sh;
        const uint32_t n = id < FS_SHS ? sh->nn : 1u;
        const uint64_t t1 = timer_now();
        if (id < FS_SHS) {
            fs_node_unmount_begin(sh);
            while (!fs_node_settled(sh) && !timeout_ms(t1, 10000)) job_scheduler_tick();   /* 参加の途中のもの */
        }
        for (uint32_t k = 0; k < n; k++) {
            fs_t *const f = id < FS_SHS ? sh->fsn[k] : fs;
            if (id < FS_SHS) fs_node_set_off(sh, k);
            if (__atomic_load_n(&f->jon, __ATOMIC_ACQUIRE)) { __atomic_store_n(&f->abandon, 1, __ATOMIC_RELEASE); fs_kick(f); }
        }
        for (uint32_t k = 0; k < n; k++)
            while (__atomic_load_n(&(id < FS_SHS ? sh->fsn[k] : fs)->jon, __ATOMIC_ACQUIRE) && !timeout_ms(t1, 20000)) job_scheduler_tick();
        if (id < FS_SHS) { fs_node_trim(sh, 1); sh->nt = 1; sh->um_cb = NULL; }
        ext_drop(id);
        fs->multi = 0;
        fs->reap_busy = 0;
        fs->frozen = 0;
        return;
    }
    while (fs->ops_head) list_remove(fs, fs->ops_head);
    fs->failed = 1;          /* これ以上は書かない(確定も checkpoint も進めない)*/
    fs->mounted = 0;
    fs->reap_busy = 0;
    fs->frozen = 0;
    /* 出した I/O の完了を待つ(完了は fs の中の io を指すので、作り直す前に終わらせる)。管理の経路 */
    const uint64_t t0 = timer_now();
    while (fs->io_inflight && !timeout_ms(t0, 10000)) job_scheduler_tick();
    fs->detach = 1;
    fs_kick(fs);
}

int ufs_freeze(ufs_fs_t id, blk_done_fn cb, void *arg)
{
    if (id >= FS_SHS || !pub_on(id)) return -VFS_EINVAL;
    return ctl_request(id, VFS_OP_FREEZE_, cb, arg, 0);
}

int ufs_thaw_ex(ufs_fs_t id, blk_done_fn cb, void *arg)
{
    if (id >= FS_SHS || !pub_on(id)) return -VFS_EINVAL;
    return ctl_request(id, VFS_OP_THAW_, cb, arg, 0);
}

int ufs_thaw(ufs_fs_t id) { return ufs_thaw_ex(id, NULL, NULL); }

/* 容量を変える(段階 16.4)。nblk = 新しい容量(512 バイトの LBA の数。0 = ボリュームの今の大きさ)。拡張は、ブロック側がボリュームを
 * 大きくした後に呼ぶ。cb の状態: 0、-VFS_ENOSPC = 使用量より小さい、-VFS_EINVAL = ボリュームより大きい、-VFS_EFBIG = FS の上限を
 * 超える、-VFS_EBUSY = freeze の間・引き継ぎの途中 */
int ufs_resize(ufs_fs_t id, uint64_t nblk, blk_done_fn cb, void *arg)
{
    if (id >= FS_SHS || !pub_on(id)) return -VFS_EINVAL;
    return ctl_request(id, VFS_OP_RESIZE_, cb, arg, nblk);
}

int ufs_frozen(ufs_fs_t id) { return id < FS_MAX_MOUNTS && g_fs[id].frozen; }
/* ブロック側からの知らせ(段階 13: 相方の死 / 復帰)。引き継ぎは 13.4 で。今は記録するだけ */
void ufs_event(const ufs_event_t *ev)
{
    if (ev == NULL) return;
    osal_log(OSAL_LOG_WARN, "ufs: ブロック側の知らせ %u(%s、引数 %llu)\n", (unsigned)ev->type,
             ev->type == UFS_EV_PEER_DOWN ? "相方の死" : ev->type == UFS_EV_PEER_UP ? "相方の復帰" : ev->type == UFS_EV_VOL_RESIZE ? "容量の変更" : "その他",
             (unsigned long long)ev->arg);
    if (ev->type == UFS_EV_VOL_RESIZE) {   /* 段階 16.4: この FS のボリュームなら、ノード 0 の step が拡張・縮小を始める */
        for (uint32_t i = 0; i < FS_SHS; i++) if (pub_on(i) && g_fs_sh[i].vol == ev->vol) fs_size_event(&g_fs_sh[i], ev->arg);
        return;
    }
    vfs_fwd_event(ev->type, ev->arg);
}
void ufs_ic_recv(const void *msg, uint32_t len) { vfs_fwd_recv(msg, len); }   /* 段階 13.3: 所有者への転送 */

const fs_stat_t *ufs_fs_stat(ufs_fs_t id) { return &g_fs[id].st; }
void ufs_fs_stat_clear(ufs_fs_t id) { kmemset(&g_fs[id].st, 0, sizeof(g_fs[id].st)); }
uint64_t ufs_tok_calls(void) { return s_tok_calls; }
fs_t *ufs_fs_ptr(ufs_fs_t id) { return &g_fs[id]; }
