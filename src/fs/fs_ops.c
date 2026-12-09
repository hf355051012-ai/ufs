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
#include "fs_int.h"

fs_t g_fs[FS_MAX_MOUNTS];

enum { W_NONE = 0, W_EVENT = 1, W_COMMIT = 2, W_IO = 3, W_PAR = 4 };
enum { ST_FINAL = 1000 };   /* 確定を待っている(答える直前)*/

int  fs_alloc_mount(fs_t *fs, const uint32_t *bmap_cb, uint32_t n);
void fs_jnl_reset(fs_t *fs);
int  fs_jsb_write_now(fs_t *fs, int clean);

static const char *const s_opname[VFS_OP_MAX_] = {
    "?", "LOOKUP", "GETATTR", "SETATTR", "CREATE", "MKDIR", "SYMLINK", "LINK", "REMOVE", "RMDIR", "RENAME",
    "READ", "WRITE", "READDIR", "FSSTAT", "READLINK", "ALLOCATE", "MKNOD", "ACCESS", "GETXATTR", "SETXATTR",
    "LISTXATTR", "REMOVEXATTR", "PUNCH", "SEEK", "GETACL", "SETACL", "STREAMDIR", "MOUNT", "UNMOUNT", "REAP", "FREEZE", "THAW",
};
const char *vfs_op_name(int t) { return (t > 0 && t < VFS_OP_MAX_) ? s_opname[t] : "?"; }

#define WAIT_EVENT(fs, op) do { (op)->p.wait = W_EVENT; (op)->p.wait_gen = (fs)->event_gen; return 0; } while (0)
/* 揃える段: MISS なら待つ、誤りなら終わる */
#define TRY(fs, op, x) do { const int _r = (x); if (_r == FS_MISS) WAIT_EVENT(fs, op); \
                            if (_r < 0) { (op)->status = -_r; return 1; } } while (0)
#define FAIL(op, e) do { (op)->status = (e); return 1; } while (0)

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
    const fs_key_t k = { ino, 0 };
    const int r = fs_bt_lookup(&fs->itree, k, &c, op);
    if (r < 0) return r;
    if (r == 0) return -VFS_ESTALE;
    *ip = (fs_inode_t *)fs_bt_val(&fs->itree, &c);
    *cb = fs_bt_val_cb(&c);
    if ((*ip)->ino != ino) { fs->ro = 1; return -VFS_EIO; }
    return 0;
}

/* ハンドルから引く(世代が違えば ESTALE)*/
static int iget_fh(fs_t *fs, const vfs_fh_t *fh, fs_inode_t **ip, uint32_t *cb, vfs_op_t *op)
{
    if (fh->fsid != fs->sbc.fsid) return -VFS_ESTALE;
    const int r = fs_iget(fs, fh->ino, ip, cb, op);
    if (r < 0) return r;
    if ((*ip)->gen != fh->gen || (*ip)->nlink == 0) return -VFS_ESTALE;
    return 0;
}

void fs_attr_of(fs_t *fs, const fs_inode_t *ip, vfs_attr_t *a)
{
    a->type = ip->type;
    a->mode = ip->mode;
    a->nlink = ip->nlink;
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
        if (((const fs_hdr_t *)(const void *)b)->magic != FS_MAGIC_ACL) { fs->ro = 1; return -VFS_EIO; }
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

void fs_touch(fs_t *fs, fs_inode_t *ip, int m, int c)
{
    (void)fs;
    const uint64_t now = vfs_time_from_unix_ns(osal_wallclock_ns());
    if (m) ip->mtime_ns = now;
    if (c || m) ip->ctime_ns = now;
    ip->change++;
}

void fs_extent_bt(fs_t *fs, fs_bt_t *bt, fs_inode_t *ip, uint32_t icb)
{
    fs_bt_init(bt, fs, &ip->root, icb, ip->type == FS_IT_DIR ? FS_TREE_DIR : FS_TREE_EXTENT,
               ip->type == FS_IT_DIR ? (uint16_t)sizeof(fs_dent_t) : (uint16_t)sizeof(fs_ext_t), ip->ino);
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
    return (fs->sbc.flags & FS_SBF_CASEFOLD) || (dp->flags & FS_IF_STREAMDIR);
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

static int name_eq(int cf, const fs_dent_t *d, const char *name, uint32_t len)
{
    if (d->namelen != len) return 0;
    for (uint32_t i = 0; i < len; i++) if (fold(cf, d->name[i]) != fold(cf, (uint8_t)name[i])) return 0;
    return 1;
}

/* ディレクトリの中で名前を探す。1 = あった(*cur / *dent)、0 = 無い(*free_seq = 空いている通し番号)、負 */
static int dir_find(fs_t *fs, const fs_inode_t *dp, fs_bt_t *dbt, const char *name, uint32_t len, fs_cur_t *cur, fs_dent_t **dent,
                    uint64_t *cookie_out, vfs_op_t *op)
{
    const int cf = dir_cf(fs, dp);
    const uint64_t h = name_h48(cf, name, len);
    const fs_key_t k = { h << 16, 0 };
    int r = fs_bt_seek(dbt, k, cur, op);
    uint64_t next_seq = 0;
    while (r == 1) {
        const fs_key_t key = fs_bt_key(dbt, cur);
        if ((key.a >> 16) != h) break;
        fs_dent_t *d = (fs_dent_t *)fs_bt_val(dbt, cur);
        if (name_eq(cf, d, name, len)) { *dent = d; *cookie_out = key.a; return 1; }
        const uint64_t seq = key.a & 0xFFFFu;
        if (seq == next_seq) next_seq++;
        r = fs_bt_next(dbt, cur, op);
    }
    if (r < 0) return r;
    if (next_seq > 0xFFFFu) return -VFS_ENOSPC;
    *cookie_out = (h << 16) | next_seq;
    return 0;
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

static int snap_child(const fs_t *fs, uint32_t k)
{
    const fs_t *c = &g_fs[k];
    return k > 0 && k < FS_MAX_MOUNTS && c->mounted && c->rdonly && c->parent == (uint32_t)(fs - g_fs);
}

static void snapdir_attr(const fs_t *fs, vfs_attr_t *a)
{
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
        for (uint32_t k = 1; k < FS_MAX_MOUNTS; k++) {
            const fs_t *c = &g_fs[k];
            if (!snap_child(fs, k) || kstrnlen(c->snap_name, sizeof(c->snap_name)) != len || kmemcmp(c->snap_name, op->name, len) != 0) continue;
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
                if (!snap_child(fs, k)) continue;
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
        fs_dent_t *d;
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
        if (blk == 0 || n > FS_SYMLINK_LONG_MAX) { fs->ro = 1; FAIL(op, VFS_EIO); }
        if (op->buf == NULL || op->len < n + 1u) FAIL(op, VFS_EINVAL);
        const int bcb = fs_bget(fs, blk, op);
        TRY(fs, op, bcb);
        const uint8_t *src = fs_bdata(fs, (uint32_t)bcb);
        if (((const fs_hdr_t *)(const void *)src)->magic != FS_MAGIC_SYMLINK) { fs->ro = 1; FAIL(op, VFS_EIO); }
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
    op->st.total_bytes = (fs->nblocks - fs->sbc.data_start) * FS_BLOCK;
    const uint64_t fr = fs_free_blocks(fs), rs = fs_reserved_blocks(fs);
    op->st.free_bytes = fr * FS_BLOCK;
    op->st.avail_bytes = (fr > rs ? fr - rs : 0) * FS_BLOCK;
    op->st.total_files = 0xFFFFFFFFull;
    op->st.free_files = 0xFFFFFFFFull;
    op->st.name_max = FS_NAME_MAX;
    op->st.flags = (fs->sbc.flags & FS_SBF_CASEFOLD) ? VFS_FS_CASEFOLD : 0u;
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
static uint8_t s_xa_new[FS_BLOCK];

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
        if (((const fs_hdr_t *)(const void *)b)->magic != FS_MAGIC_XATTR) { fs->ro = 1; FAIL(op, VFS_EIO); }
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
    if (fs_free_blocks(fs) < 8u) FAIL(op, VFS_ENOSPC);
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
            if (fs_alloc(fs, 0, 1, &pblk, &got, 1) != 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
            bcb = fs_bnew(fs, pblk);
            if (bcb < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
            if (fs_iget(fs, ino, &ip, &icb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
            ip->xattr_blk = pblk;
        } else {
            bcb = fs_bget(fs, ip->xattr_blk, op);
            if (bcb < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }   /* 揃えてある */
            if (fs_iget(fs, ino, &ip, &icb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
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
        if (((const fs_hdr_t *)(const void *)b)->magic != FS_MAGIC_ACL || n > VFS_ACL_MAX) { fs->ro = 1; FAIL(op, VFS_EIO); }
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
    if (fs_free_blocks(fs) < 8u) FAIL(op, VFS_ENOSPC);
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
        if (fs_alloc(fs, 0, 1, &pblk, &got, 1) != 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
        bcb = fs_bnew(fs, pblk);
        if (bcb < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
        ip->acl_blk = pblk;
    } else {
        bcb = fs_bget(fs, ip->acl_blk, op);
        if (bcb < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }   /* 揃えてある */
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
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
/* 新しい inode の番号を割り当てる前に見る(fs_alloc_ino と同じ順で選ぶ)。0 = 見えた、-1 = 空きが無い */
static int peek_ino(fs_t *fs, uint64_t *out)
{
    for (int pass = 0; pass < 2; pass++) {
        for (uint32_t ag = 0; ag < fs->sbc.ag_count; ag++) {
            const fs_agd_t *a = (const fs_agd_t *)(void *)(fs_bdata(fs, fs->agd_cb[ag / FS_AGD_PER_BLOCK]) + sizeof(fs_hdr_t)) +
                                (ag % FS_AGD_PER_BLOCK);
            if (pass == 0 && a->owner != (uint32_t)fs->self) continue;
            if (a->next_ino >= 0xFFFFFFFFull) continue;
            *out = ((uint64_t)ag << 32) | a->next_ino;
            return 0;
        }
    }
    return -1;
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
    fs_dent_t *d;
    uint64_t cookie;
    fs_extent_bt(fs, &dbt, dp, dcb);
    const int fr = dir_find(fs, dp, &dbt, op->name, len, &c, &d, &cookie, op);
    TRY(fs, op, fr);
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
    static vfs_ace_t s_par[VFS_ACL_MAX], s_inh[VFS_ACL_MAX];
    uint32_t n_inh = 0;
    if ((type == FS_IT_REG || type == FS_IT_DIR) && dp->acl_blk != 0) {
        const int r = fs_bget(fs, dp->acl_blk, op);
        TRY(fs, op, r);
        const uint8_t *pb = fs_bdata(fs, (uint32_t)r);
        if (((const fs_hdr_t *)(const void *)pb)->magic != FS_MAGIC_ACL) { fs->ro = 1; FAIL(op, VFS_EIO); }
        const uint32_t np = acl_read(pb, s_par);
        n_inh = vfs_acl_inherit(s_par, np, type == FS_IT_DIR, s_inh, VFS_ACL_MAX);
        TRY(fs, op, iget_fh(fs, &op->fh, &dp, &dcb, op));
        fs_extent_bt(fs, &dbt, dp, dcb);
    }
    const uint64_t me[1] = { dp->ino };
    TRY(fs, op, lock_check(fs, op, me, 1, 0));
    if (fs_free_blocks(fs) < 32u) FAIL(op, VFS_ENOSPC);
    /* 揃える: 新しい inode の番号の道と、ディレクトリの項目の道 */
    uint64_t ino_peek;
    if (peek_ino(fs, &ino_peek) != 0) FAIL(op, VFS_ENOSPC);
    const fs_key_t ik = { ino_peek, 0 };
    TRY(fs, op, fs_bt_prepare(&fs->itree, ik, op));
    const fs_key_t dk = { cookie, 0 };
    TRY(fs, op, fs_bt_prepare(&dbt, dk, op));
    TRY(fs, op, fs_txn_begin(fs, op, (lnk_len > FS_SYMLINK_MAX ? 41 : 40) + (n_inh ? 1 : 0)));
    /* ---- 変える(ここから先は待たない)---- */
    (void)fs_tok_acquire(fs, TOK_DIR, dp->ino, TOK_WRITE, op);
    uint64_t ino;
    if (fs_alloc_ino(fs, &ino) != 0 || ino != ino_peek) { fs->ro = 1; FAIL(op, VFS_EIO); }
    static fs_inode_t ni;
    kmemset(&ni, 0, sizeof(ni));
    const uint64_t now = vfs_time_from_unix_ns(osal_wallclock_ns());
    ni.ino = ino;
    ni.gen = op->p.txn;
    ni.type = (uint32_t)type;
    {
        /* 持ち主は呼んだ人(root だけが属性で別の持ち主を指せる。knfsd は root でないと uid / gid を落とす)。
         * sgid のディレクトリの中ではグループを受け継ぎ、子のディレクトリは sgid も受け継ぐ(inode_init_owner)*/
        const vfs_cred_t *cr = op->cred;
        const int root = fs_cred_root(cr);
        uint32_t mode = (op->sattr.mask & VFS_SA_MODE) ? (op->sattr.mode & 07777u) : (type == FS_IT_DIR ? 0755u : 0644u);
        ni.uid = cr ? cr->uid : 0;
        ni.gid = (dp->mode & 02000u) ? dp->gid : (cr ? cr->gid : 0);
        if (root && (op->sattr.mask & VFS_SA_UID)) ni.uid = op->sattr.uid;
        if (root && (op->sattr.mask & VFS_SA_GID)) ni.gid = op->sattr.gid;
        if (type == FS_IT_LNK) mode = 0777u;
        if (type == FS_IT_DIR && (dp->mode & 02000u)) mode |= 02000u;
        if (type != FS_IT_DIR && (mode & 02010u) == 02010u && !root && !fs_in_group(cr, dp->gid)) mode &= ~02000u;
        ni.mode = mode;
        if (op->sattr.mask & VFS_SA_DOSATTR) ni.dosattr = op->sattr.dosattr;
        if (type == FS_IT_CHR || type == FS_IT_BLK) { ni.rdev_major = op->rdev_major; ni.rdev_minor = op->rdev_minor; }
        if (op->type == VFS_OP_CREATE && (op->flags & VFS_CF_VERF)) { ni.flags |= FS_IF_VERF; ni.verf = op->verf; }
    }
    if (n_inh) {
        /* 受け継いだ ACL のブロック(txn_begin で 1 ブロック分の余裕を足してある)*/
        uint64_t pblk;
        uint32_t got;
        if (fs_alloc(fs, 0, 1, &pblk, &got, 1) != 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
        const int acb = fs_bnew(fs, pblk);
        if (acb < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
        uint8_t *ad = fs_bdata(fs, (uint32_t)acb);
        acl_fill(ad, pblk, ino, s_inh, n_inh);
        fs_dirty(fs, (uint32_t)acb);
        ni.acl_blk = pblk;
        ni.mode = acl_mode(ad, ni.mode);
    }
    ni.nlink = type == FS_IT_DIR ? 2u : 1u;
    ni.atime_ns = ni.mtime_ns = ni.ctime_ns = ni.btime_ns = now;
    ni.change = 1;
    ni.parent = dp->ino;
    if (type == FS_IT_LNK && lnk_len <= FS_SYMLINK_MAX) {
        kmemcpy(ni.symlink, op->name2, lnk_len);
        ni.size = lnk_len;
    } else if (type == FS_IT_LNK) {
        /* 長い行き先: メタデータのブロックを 1 つ取り、ジャーナルを通して書く(ext4 の長いシンボリックリンクと同じ扱い)*/
        uint64_t pblk;
        uint32_t got;
        if (fs_alloc(fs, 0, 1, &pblk, &got, 1) != 0) { fs->ro = 1; FAIL(op, VFS_EIO); }   /* 32 ブロックの余裕は見てある */
        const int lcb = fs_bnew(fs, pblk);
        if (lcb < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }   /* txn_begin で場所を見てある */
        fs_dirty(fs, (uint32_t)lcb);
        uint8_t *bd = fs_bdata(fs, (uint32_t)lcb);
        fs_hdr_t *bh = (fs_hdr_t *)(void *)bd;
        bh->magic = FS_MAGIC_SYMLINK;
        bh->blkno = pblk;
        bh->owner = ino;
        kmemcpy(bd + sizeof(fs_hdr_t), op->name2, lnk_len);
        bd[sizeof(fs_hdr_t) + lnk_len] = 0;
        ni.root = pblk;
        ni.blocks = 1;
        ni.flags |= FS_IF_LONGLNK;
        ni.size = lnk_len;
    }
    const uint64_t dino = dp->ino;
    int r = fs_bt_insert(&fs->itree, ik, &ni, op);
    if (r < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    /* inode の木を変えたので、ディレクトリの inode を引き直す(葉が分かれて動いたかもしれない)*/
    r = fs_iget(fs, dino, &dp, &dcb, op);
    if (r < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_extent_bt(fs, &dbt, dp, dcb);
    static fs_dent_t nd;
    kmemset(&nd, 0, sizeof(nd));
    nd.ino = ino;
    nd.type = (uint8_t)type;
    nd.namelen = (uint8_t)len;
    kmemcpy(nd.name, op->name, len);
    r = fs_bt_insert(&dbt, dk, &nd, op);
    if (r < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_dirty(fs, dcb);
    dp->dir_seq++;
    if (type == FS_IT_DIR) dp->nlink++;
    fs_touch(fs, dp, 1, 1);
    fs_attr_of(fs, dp, &op->dir_attr);
    r = fs_iget(fs, ino, &ip, &icb, op);
    if (r < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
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
        TRY(fs, op, fs_txn_begin(fs, op, 8));
        /* ---- 変える(ここから先は待たない)---- */
        if (fs_iget(fs, bino, &bp, &bcb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
        (void)fs_tok_acquire(fs, TOK_INODE, bino, TOK_WRITE, op);
        if (fs_iget(fs, sino, &ip, &icb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
        fs_drop_link(fs, ip, icb, 1);
        if (fs_iget(fs, bino, &bp, &bcb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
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
    if (fs_free_blocks(fs) < 32u) FAIL(op, VFS_ENOSPC);
    uint64_t ino_peek;
    if (peek_ino(fs, &ino_peek) != 0) FAIL(op, VFS_ENOSPC);
    const fs_key_t ik = { ino_peek, 0 };
    TRY(fs, op, fs_bt_prepare(&fs->itree, ik, op));
    TRY(fs, op, fs_txn_begin(fs, op, 24));
    /* ---- 変える(ここから先は待たない)---- */
    if (fs_iget(fs, op->fh.ino, &bp, &bcb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    (void)fs_tok_acquire(fs, TOK_INODE, bp->ino, TOK_WRITE, op);
    uint64_t ino;
    if (fs_alloc_ino(fs, &ino) != 0 || ino != ino_peek) { fs->ro = 1; FAIL(op, VFS_EIO); }
    static fs_inode_t ni;
    kmemset(&ni, 0, sizeof(ni));
    const uint64_t now = vfs_time_from_unix_ns(osal_wallclock_ns());
    ni.ino = ino;
    ni.gen = op->p.txn;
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
    int r = fs_bt_insert(&fs->itree, ik, &ni, op);
    if (r < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    if (fs_iget(fs, bino, &bp, &bcb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }   /* 木が変わったので引き直す */
    fs_dirty(fs, bcb);
    bp->sdir = ino;
    fs_attr_of(fs, bp, &op->dir_attr);
    if (fs_iget(fs, ino, &ip, &icb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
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
    fs_dent_t *d;
    uint64_t cookie;
    fs_extent_bt(fs, &dbt, dp, dcb);
    const int fr = dir_find(fs, dp, &dbt, op->name, len, &c, &d, &cookie, op);
    TRY(fs, op, fr);
    if (fr == 1) FAIL(op, VFS_EEXIST);
    const uint64_t me[2] = { dp->ino, op->fh.ino };
    TRY(fs, op, lock_check(fs, op, me, 2, 0));
    const fs_key_t dk = { cookie, 0 };
    TRY(fs, op, fs_bt_prepare(&dbt, dk, op));
    TRY(fs, op, fs_txn_begin(fs, op, 24));
    TRY(fs, op, iget_fh(fs, &op->fh2, &dp, &dcb, op));
    (void)fs_tok_acquire(fs, TOK_DIR, dp->ino, TOK_WRITE, op);
    (void)fs_tok_acquire(fs, TOK_INODE, op->fh.ino, TOK_WRITE, op);
    fs_extent_bt(fs, &dbt, dp, dcb);
    static fs_dent_t nd;
    kmemset(&nd, 0, sizeof(nd));
    nd.ino = op->fh.ino;
    nd.type = itype;
    nd.namelen = (uint8_t)len;
    kmemcpy(nd.name, op->name, len);
    if (fs_bt_insert(&dbt, dk, &nd, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_dirty(fs, dcb);
    dp->dir_seq++;
    fs_touch(fs, dp, 1, 1);
    fs_attr_of(fs, dp, &op->dir_attr);
    if (fs_iget(fs, op->fh.ino, &ip, &icb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_dirty(fs, icb);
    ip->nlink++;
    fs_touch(fs, ip, 0, 1);
    fs_attr_of(fs, ip, &op->attr);
    FAIL(op, VFS_OK);
}

void fs_orphan_add(fs_t *fs, uint64_t ino)
{
    for (uint32_t i = 0; i < fs->norphan; i++) if (fs->orphan[i] == ino) return;
    if (fs->norphan < FS_ORPHANS) fs->orphan[fs->norphan++] = ino;
    /* 溢れたら次の mount の走査で拾う(inode に FS_IF_ORPHAN が残る)*/
}

/* inode の nlink を 1 減らし、0 になったら orphan にする(中身は後で解放)*/
void fs_drop_link(fs_t *fs, fs_inode_t *ip, uint32_t icb, int is_dir)
{
    fs_dirty(fs, icb);
    if (is_dir) ip->nlink = 0;
    else if (ip->nlink) ip->nlink--;
    fs_touch(fs, ip, 0, 1);
    if (ip->nlink == 0) {
        ip->flags |= FS_IF_ORPHAN;
        fs_orphan_add(fs, ip->ino);
    }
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
    fs_dent_t *d;
    uint64_t cookie;
    fs_extent_bt(fs, &dbt, dp, dcb);
    const int fr = dir_find(fs, dp, &dbt, op->name, len, &c, &d, &cookie, op);
    TRY(fs, op, fr);
    if (fr == 0) FAIL(op, VFS_ENOENT);
    const uint64_t tino = d->ino;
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
    const fs_key_t dk = { cookie, 0 };
    TRY(fs, op, fs_bt_prepare(&dbt, dk, op));
    TRY(fs, op, fs_txn_begin(fs, op, 24));
    (void)fs_tok_acquire(fs, TOK_DIR, dp->ino, TOK_WRITE, op);
    (void)fs_tok_acquire(fs, TOK_INODE, tino, TOK_WRITE, op);
    if (fs_bt_delete(&dbt, dk, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_dirty(fs, dcb);
    if (dp->dir_seq) dp->dir_seq--;
    if (rmdir && dp->nlink > 2u) dp->nlink--;
    fs_touch(fs, dp, 1, 1);
    fs_attr_of(fs, dp, &op->dir_attr);
    if (fs_iget(fs, tino, &ip, &icb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_drop_link(fs, ip, icb, rmdir);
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
    fs_dent_t *sdent, *ddent = NULL;
    uint64_t scookie, dcookie;
    fs_extent_bt(fs, &sbt, sd, sdcb);
    int r = dir_find(fs, sd, &sbt, op->name, slen, &c, &sdent, &scookie, op);
    TRY(fs, op, r);
    if (r == 0) FAIL(op, VFS_ENOENT);
    const uint64_t sino = sdent->ino;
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
    const fs_key_t sk = { scookie, 0 }, dk = { dcookie, 0 };
    TRY(fs, op, fs_bt_prepare(&sbt, sk, op));
    TRY(fs, op, iget_fh(fs, &op->fh2, &dd, &ddcb, op));
    fs_wcc_of(dd, &op->pre2);
    fs_extent_bt(fs, &dbt, dd, ddcb);
    TRY(fs, op, fs_bt_prepare(&dbt, dk, op));
    TRY(fs, op, fs_txn_begin(fs, op, 40));
    /* ---- 変える ---- */
    (void)fs_tok_acquire(fs, TOK_DIR, op->fh.ino, TOK_WRITE, op);
    (void)fs_tok_acquire(fs, TOK_DIR, op->fh2.ino, TOK_WRITE, op);
    (void)fs_tok_acquire(fs, TOK_INODE, sino, TOK_WRITE, op);
    if (dexists) {
        /* 行き先の項目を書き換える(key はそのまま = その名前のクッキーは変わらない)*/
        fs_cur_t dc;
        if (fs_bt_lookup(&dbt, dk, &dc, op) != 1) { fs->ro = 1; FAIL(op, VFS_EIO); }
        fs_dirty(fs, fs_bt_val_cb(&dc));
        fs_dent_t *x = (fs_dent_t *)fs_bt_val(&dbt, &dc);
        x->ino = sino;
        x->type = (uint8_t)si->type;
    } else {
        static fs_dent_t nd;
        kmemset(&nd, 0, sizeof(nd));
        nd.ino = sino;
        nd.type = (uint8_t)si->type;
        nd.namelen = (uint8_t)dlen;
        kmemcpy(nd.name, op->name2, dlen);
        if (fs_bt_insert(&dbt, dk, &nd, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    }
    /* 元の項目を消す(同じディレクトリなら、入れた後の木で引き直す)*/
    if (fs_iget(fs, op->fh.ino, &sd, &sdcb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_extent_bt(fs, &sbt, sd, sdcb);
    if (fs_bt_delete(&sbt, sk, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_dirty(fs, sdcb);
    if (sd->dir_seq) sd->dir_seq--;
    if (sdir && op->fh.ino != op->fh2.ino && sd->nlink > 2u) sd->nlink--;
    fs_touch(fs, sd, 1, 1);
    fs_attr_of(fs, sd, &op->dir_attr);
    if (fs_iget(fs, op->fh2.ino, &dd, &ddcb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_dirty(fs, ddcb);
    if (!dexists) dd->dir_seq++;
    if (sdir && op->fh.ino != op->fh2.ino) dd->nlink++;          /* 子のディレクトリが移ってきた */
    if (dexists && di != NULL && di->type == FS_IT_DIR && dd->nlink > 2u) dd->nlink--;   /* 上書きで消えた子のディレクトリ */
    fs_touch(fs, dd, 1, 1);
    fs_attr_of(fs, dd, &op->dir2_attr);
    if (op->fh.ino == op->fh2.ino) op->dir_attr = op->dir2_attr;
    if (fs_iget(fs, sino, &si, &sicb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_dirty(fs, sicb);
    if (sdir) si->parent = op->fh2.ino;
    fs_touch(fs, si, 0, 1);
    fs_attr_of(fs, si, &op->attr);
    if (dexists) {
        if (fs_iget(fs, dino, &di, &dicb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
        fs_drop_link(fs, di, dicb, di->type == FS_IT_DIR);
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
        const fs_key_t k = { cookie < 3 ? 3 : cookie + 1u, 0 };
        int r = fs_bt_seek(&dbt, k, &c, op);
        TRY(fs, op, r);
        in_loop = 1;
        while (r == 1) {
            const fs_key_t key = fs_bt_key(&dbt, &c);
            /* 項目を写してから inode を引く(引いた後の項目の場所は使わない)*/
            static fs_dent_t dc;
            dc = *(const fs_dent_t *)fs_bt_val(&dbt, &c);
            EMITP(key.a, dc.ino, dc.type, dc.name, dc.namelen);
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
        const fs_key_t k = { cookie < 3 ? 3 : cookie + 1u, 0 };
        int r = fs_bt_seek(&dbt, k, &c, op);
        TRY(fs, op, r);
        while (r == 1) {
            if (n >= 256u) goto full;
            const fs_key_t key = fs_bt_key(&dbt, &c);
            const fs_dent_t *d = (const fs_dent_t *)fs_bt_val(&dbt, &c);
            EMIT(key.a, d->ino, d->type, d->name, d->namelen);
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
enum { MS_SB = 0, MS_REPLAY, MS_LOAD, MS_JSB, MS_ORPHAN, MS_DIRTY, MS_DIRTY_WAIT, MS_ROOT };

static int load_static(fs_t *fs, vfs_op_t *op)
{
    int miss = 0;
    int sb = fs_bget(fs, 0, op);
    if (sb == FS_MISS) miss = 1;
    else if (sb < 0 || fs_hdr_check(fs_bdata(fs, (uint32_t)sb), FS_MAGIC_SB, 0) != 0) {
        /* 主が壊れている: 写し(末尾)から主を作り直す(番地を 0 に直して封じ直す。mount の txn で主として書かれる)*/
        const int m = fs_bget(fs, fs->nblocks - 1u, op);
        if (m == FS_MISS) return FS_MISS;
        if (m < 0 || fs_hdr_check(fs_bdata(fs, (uint32_t)m), FS_MAGIC_SB, fs->nblocks - 1u) != 0) return -VFS_EIO;
        sb = fs_bnew(fs, 0);
        if (sb < 0) return FS_MISS;
        kmemcpy(fs_bdata(fs, (uint32_t)sb), fs_bdata(fs, (uint32_t)m), FS_BLOCK);
        const fs_hdr_t *h = (const fs_hdr_t *)(const void *)fs_bdata(fs, (uint32_t)m);
        fs_hdr_seal(fs_bdata(fs, (uint32_t)sb), FS_MAGIC_SB, 0, h->gen, 0);
        fs->ro = 0;   /* 主を読んだ誤りで読み出し専用に落としたのを戻す(写しで直した)*/
        osal_log(OSAL_LOG_WARN, "fs: スーパーブロックの主を写しから作り直した\n");
    }
    for (uint32_t i = 0; i < fs->sbc.agd_n; i++) {
        const int r = fs_bget(fs, fs->sbc.agd_start + i, op);
        if (r == FS_MISS) miss = 1; else if (r < 0) return r;
    }
    for (uint32_t ag = 0; ag < fs->sbc.ag_count; ag++) {
        const int r = fs_bget(fs, fs->sbc.bmap_start + ag, op);
        if (r == FS_MISS) miss = 1; else if (r < 0) return r;
    }
    if (miss) return FS_MISS;
    /* 全部揃った: 印を付け(pinned)、形を確かめる */
    static uint32_t bm[4096];
    const int sbi = fs_bget(fs, 0, op);
    if (fs_hdr_check(fs_bdata(fs, (uint32_t)sbi), FS_MAGIC_SB, 0)) return -VFS_EIO;
    fs->cbs[sbi].pinned = 1;
    fs->sb_cb = (uint32_t)sbi;
    kmemcpy(&fs->sbc, fs_bdata(fs, (uint32_t)sbi), sizeof(fs_sb_t));
    for (uint32_t i = 0; i < fs->sbc.agd_n; i++) {
        const int r = fs_bget(fs, fs->sbc.agd_start + i, op);
        if (fs_hdr_check(fs_bdata(fs, (uint32_t)r), FS_MAGIC_AGD, fs->sbc.agd_start + i)) return -VFS_EIO;
        fs->cbs[r].pinned = 1;
        fs->agd_cb[i] = (uint32_t)r;
    }
    for (uint32_t ag = 0; ag < fs->sbc.ag_count; ag++) {
        const int r = fs_bget(fs, fs->sbc.bmap_start + ag, op);
        if (fs_hdr_check(fs_bdata(fs, (uint32_t)r), FS_MAGIC_BMAP, fs->sbc.bmap_start + ag)) return -VFS_EIO;
        fs->cbs[r].pinned = 1;
        bm[ag] = (uint32_t)r;
    }
    if (fs_alloc_mount(fs, bm, fs->sbc.ag_count) != 0) return -VFS_EIO;
    fs_sb_t *sbp = (fs_sb_t *)(void *)fs_bdata(fs, fs->sb_cb);
    fs_bt_init(&fs->itree, fs, &sbp->ino_root, fs->sb_cb, FS_TREE_INODE, (uint16_t)sizeof(fs_inode_t), 0);
    return 0;
}

static int op_mount(fs_t *fs, vfs_op_t *op)
{
    switch (op->off) {
    case MS_SB: {
        int r = fs_bget(fs, 0, op);
        if (r == FS_MISS) WAIT_EVENT(fs, op);
        int bad = r < 0 || fs_hdr_check(fs_bdata(fs, (uint32_t)r), FS_MAGIC_SB, 0) != 0;
        if (bad) {
            /* 主が壊れていれば写し(末尾)*/
            r = fs_bget(fs, fs->nblocks - 1u, op);
            if (r == FS_MISS) WAIT_EVENT(fs, op);
            if (r < 0 || fs_hdr_check(fs_bdata(fs, (uint32_t)r), FS_MAGIC_SB, fs->nblocks - 1u) != 0) {
                osal_log(OSAL_LOG_ERR, "fs: スーパーブロックが主も写しも読めない\n");
                FAIL(op, VFS_EIO);
            }
            osal_log(OSAL_LOG_WARN, "fs: スーパーブロックの主が壊れている。写しを使う\n");
        }
        kmemcpy(&fs->sbc, fs_bdata(fs, (uint32_t)r), sizeof(fs_sb_t));
        if (fs->sbc.version != FS_VERSION || !(fs->sbc.flags & FS_SBF_BIGTIME) || fs->sbc.nblocks != fs->nblocks ||
            fs->sbc.ag_count > 4096u || fs->sbc.agd_n > 64u) {
            osal_log(OSAL_LOG_ERR, "fs: スーパーブロックの中身が合わない(版 %u / ブロック %llu)\n", fs->sbc.version,
                     (unsigned long long)fs->sbc.nblocks);
            FAIL(op, VFS_EIO);
        }
        const fs_jloc_t *j = &fs->sbc.jnl[fs->self];
        fs->jstart = j->start;
        fs->jlog = j->start + 2u;
        fs->jlen = j->len - 2u;
        fs->jhead = 0;
        op->off = MS_REPLAY;
        op->p.state = 0;
        return 0;
    }
    case MS_REPLAY: {
        const int r = fs_replay_step(fs, op);
        if (r < 0) FAIL(op, -r);
        if (r == 0) { op->p.wait = W_EVENT; op->p.wait_gen = fs->event_gen; if (!fs->io_inflight) op->p.wait = W_NONE; return 0; }
        /* 再生で本来の場所が変わったので、キャッシュを捨てて読み直す */
        fs_bc_reset(fs);
        fs->sb_cb = 0xFFFFFFFFu;
        op->off = MS_LOAD;
        return 0;
    }
    case MS_LOAD: {
        const int r = load_static(fs, op);
        if (r == FS_MISS) WAIT_EVENT(fs, op);
        if (r < 0) FAIL(op, -r);
        fs_jnl_reset(fs);
        fs->committed_seq = fs->txn_seq - 1u;
        fs->ckpt_inflight = 0;
        if (fs->rdonly) {
            /* 読み出し専用(スナップショット): 何も書かない。orphan も拾わない(解放は本体の仕事)。
             * 見せる fsid に置き換える(同じ inode 番号が本体と別の中身を指すので、ファイルハンドルを分ける)*/
            fs->fsid_disk = fs->sbc.fsid;
            fs->sbc.fsid = fs->fsid_view;
            fs->ro = 1;
            op->off = MS_ROOT;
            return 0;
        }
        if (fs_jsb_write_now(fs, 0) != 0) FAIL(op, VFS_EIO);
        op->off = MS_JSB;
        return 0;
    }
    case MS_JSB:
        if (fs->ckpt_inflight) { op->p.wait = W_EVENT; op->p.wait_gen = fs->event_gen; return 0; }
        if (fs->failed) FAIL(op, VFS_EIO);
        op->off = MS_ORPHAN;
        op->p.d = 0;
        return 0;
    case MS_ORPHAN: {
        /* nlink 0 のまま残った inode を拾う(前に落ちたときに解放の途中だったもの)。1 回に 128 項目まで */
        fs_cur_t c;
        const fs_key_t k = { op->p.d, 0 };
        int r = fs_bt_seek(&fs->itree, k, &c, op);
        if (r == FS_MISS) WAIT_EVENT(fs, op);
        unsigned n = 0;
        while (r == 1 && n < 128u) {
            const fs_inode_t *ip = (const fs_inode_t *)fs_bt_val(&fs->itree, &c);
            if (ip->flags & FS_IF_ORPHAN) fs_orphan_add(fs, ip->ino);
            op->p.d = ip->ino + 1u;
            n++;
            r = fs_bt_next(&fs->itree, &c, op);
            if (r == FS_MISS) WAIT_EVENT(fs, op);
        }
        if (r < 0) FAIL(op, -r);
        if (r == 1) return 0;   /* 次の step で続き */
        op->off = MS_DIRTY;
        return 0;
    }
    case MS_DIRTY: {
        TRY(fs, op, fs_txn_begin(fs, op, 2));
        fs_dirty(fs, fs->sb_cb);
        fs_sb_t *sb = (fs_sb_t *)(void *)fs_bdata(fs, fs->sb_cb);
        sb->state = FS_SB_DIRTY;
        sb->mount_count++;
        fs_txn_end(fs, op);
        fs->mounted = 1;
        if (fs->norphan) osal_log(OSAL_LOG_INFO, "fs: orphan %u 個の解放を続ける\n", fs->norphan);
        FAIL(op, VFS_OK);   /* 確定は fs_op_done の後の待ちで */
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
        }
        FAIL(op, VFS_OK);
    }
    default:
        FAIL(op, VFS_EIO);
    }
}

static int op_unmount(fs_t *fs, vfs_op_t *op)
{
    if (fs->rdonly) {   /* 書いていないので、出ている操作と I/O を待つだけ */
        if (fs->nops > 1 || fs->io_inflight) WAIT_EVENT(fs, op);
        fs->mounted = 0;
        if (fs->parent < FS_MAX_MOUNTS) {
            g_fs[fs->parent].snapdir_change++;
            g_fs[fs->parent].snapdir_mtime = vfs_time_from_unix_ns(osal_wallclock_ns());
        }
        FAIL(op, VFS_OK);
    }
    switch (op->off) {
    case 0:
        if (fs->frozen) FAIL(op, VFS_EBUSY);
        if (fs->nops > 1 || fs->reap_busy || fs->norphan) WAIT_EVENT(fs, op);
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
        fs->t_freeze = timer_now();
        if (!g_fs_test_freeze_nostop) fs->frozen = 1;
        op->off = 1;
        /* fallthrough */
    case 1: {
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
    case 3:
        if (fs->ckpt_req || fs->ckpt_state || fs->ckpt_inflight) WAIT_EVENT(fs, op);
        if (fs->failed) { fs->frozen = 0; fs_wake(fs); FAIL(op, VFS_EIO); }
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
    TRY(fs, op, fs_txn_begin(fs, op, 2));
    fs_dirty(fs, fs->sb_cb);
    ((fs_sb_t *)(void *)fs_bdata(fs, fs->sb_cb))->state = FS_SB_DIRTY;
    fs_txn_end(fs, op);
    fs->frozen = 0;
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
    default:
        op->status = VFS_ENOTSUP;
        return 1;
    }
}

static int runnable(fs_t *fs, vfs_op_t *op)
{
    switch (op->p.wait) {
    case W_EVENT:  return op->p.wait_gen != fs->event_gen;
    case W_COMMIT: return fs->committed_seq >= op->p.wait_txn || fs->failed;
    case W_IO:     return op->p.io_pending == 0;
    case W_PAR:    return __atomic_load_n(&op->p.par_left, __ATOMIC_ACQUIRE) == 0u;
    default:       return 1;
    }
}

static void list_remove(fs_t *fs, vfs_op_t *op)
{
    if (op->p.prev) op->p.prev->p.next = op->p.next; else fs->ops_head = op->p.next;
    if (op->p.next) op->p.next->p.prev = op->p.prev;
    op->p.in_list = 0;
    fs->nops--;
}

static void list_add(fs_t *fs, vfs_op_t *op)
{
    op->p.prev = NULL;
    op->p.next = fs->ops_head;
    if (fs->ops_head) fs->ops_head->p.prev = op;
    fs->ops_head = op;
    op->p.in_list = 1;
    fs->nops++;
}

/* 1 つの操作を 1 回進める */
static void op_step(fs_t *fs, vfs_op_t *op)
{
    fs->lru_tick++;
    fs->cur_op_name = vfs_op_name(op->type);
    op->p.wait = W_NONE;
    const int done = op_run(fs, op);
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
    if (op->done) op->done(op);
}

static fs_t *fs_of_member(const void *p, size_t off) { return (fs_t *)(void *)((uint8_t *)(uintptr_t)p - off); }
static void reap_done(vfs_op_t *op)
{
    fs_t *fs = fs_of_member(op, __builtin_offsetof(fs_t, reap_op));
    fs->reap_busy = 0;
    fs_wake(fs);
}

static job_result_t fs_job_step(job_t *self)
{
    fs_t *fs = (fs_t *)self->ctx;
    const uint64_t t0 = timer_now();
    int worked = 0;
    uint64_t part_max = 0;
    const char *part_name = "jnl";
    /* ブロック側に断られた待ち: ブロック側の待ち行列は全部の FS で共有なので、どの FS の I/O が終わっても空きの知らせ。
     * 製品のブロック側は FS 以外(ブロックの客)とも共有で知らせが無いこともあるので、時間でもやり直す */
    if (fs->blk_busy && !g_fs_test_busy_nowake &&
        (fs->blk_busy_gen != g_fs_io_done_gen || timeout_us(fs->blk_busy_t, FS_BLK_BUSY_RETRY_US))) {
        fs->blk_busy = 0;
        fs->st.blk_busy_wakes++;
        fs_wake(fs);
    }
    /* 追い出せるブロックの数(4,096 個を見て約 3 us)は、この step で最初に txn を始めるときに数える(fs_txn_begin)。
     * 前は操作のある step で毎回数え、読むだけの負荷でもファイル側のコアの 6 % を使っていた(perf、段階 10)*/
    fs->free_est_ok = 0;
    fs->free_res = 0;
    fs_jnl_poll(fs);
    {
        const uint64_t u = get_us_from(t0);
        if (u > fs->st.jnl_max_us) fs->st.jnl_max_us = u;
        part_max = u;
    }
    /* orphan の解放を始める */
    if (fs->mounted && fs->norphan && !fs->reap_busy && !fs->failed) {
        kmemset(&fs->reap_op, 0, sizeof(fs->reap_op));
        fs->reap_op.type = VFS_OP_REAP_;
        fs->reap_op.fh.ino = fs->orphan[0];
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
            op_step(fs, op);
            const uint64_t u = get_us_from(ts);
            if (u > fs->st.op_max_us[type]) fs->st.op_max_us[type] = u;
            if (u > part_max) { part_max = u; part_name = vfs_op_name(type); }
            worked = 1;
            if (get_us_from(t0) >= FS_STEP_US) break;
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
        fs->st.steps++;
        if (us > fs->st.step_max_us) {
            fs->st.step_max_us = us;
            kstrlcpy(fs->st.slow_name, part_name, sizeof(fs->st.slow_name));
        }
        if (us > 50u) fs->st.steps_over50++;
        const unsigned b = us < 5 ? 0 : us < 10 ? 1 : us < 20 ? 2 : us < 50 ? 3 : us < 100 ? 4 : 5;
        fs->st.step_hist[b]++;
    }
    return JOB_WAITING;
}

/* ---- 公開の入口 ---- */
int vfs_fsid_ok(vfs_fs_t id, uint64_t fsid)
{
    if (id >= FS_MAX_MOUNTS || !g_fs[id].mounted) return 0;
    if (g_fs[id].sbc.fsid == fsid) return 1;
    for (uint32_t k = 1; k < FS_MAX_MOUNTS; k++)
        if (snap_child(&g_fs[id], k) && g_fs[k].sbc.fsid == fsid) return 1;
    return 0;
}

int vfs_submit(vfs_fs_t id, vfs_op_t *op)
{
    if (id >= FS_MAX_MOUNTS || op == NULL || op->type <= 0 || op->type >= VFS_OP_MOUNT_) return -VFS_EINVAL;
    fs_t *fs = &g_fs[id];
    if (!fs->in_use || !fs->mounted) return -VFS_EINVAL;
    if (op->p.in_list) return -VFS_EBUSY;
    /* ハンドルがこの FS の下に mount したスナップショットのものなら、そちらへ(段階 7)*/
    if (op->fh.fsid != fs->sbc.fsid) {
        for (uint32_t k = 1; k < FS_MAX_MOUNTS; k++)
            if (snap_child(fs, k) && g_fs[k].sbc.fsid == op->fh.fsid) { fs = &g_fs[k]; break; }
    }
    kmemset(&op->p, 0, sizeof(op->p));
    op->status = 0;
    op->count = 0;
    op->eof = 0;
    op->p.t_submit = timer_now();
    list_add(fs, op);
    return 0;
}

int vfs_root(vfs_fs_t id, vfs_fh_t *fh)
{
    if (id >= FS_MAX_MOUNTS || !g_fs[id].mounted) return -VFS_EINVAL;
    fh->fsid = g_fs[id].sbc.fsid;
    fh->ino = g_fs[id].sbc.root_ino;
    fh->gen = 1;   /* mkfs が根を世代 1 で作る */
    return 0;
}

static const blk_ops_t *s_blk_ops;
static ufs_config_t s_cfg;

int ufs_init(const blk_ops_t *ops, const ufs_config_t *cfg)
{
    s_blk_ops = ops;
    s_cfg = *cfg;
    return 0;
}

void ufs_poll(void) { job_scheduler_tick(); }

/* mount / unmount / freeze / thaw は FS ごとの ctl_op で 1 度に 1 つ(段階 7 で FS ごとに)*/
static void ctl_done(vfs_op_t *op)
{
    fs_t *fs = fs_of_member(op, __builtin_offsetof(fs_t, ctl_op));
    if (op->type == VFS_OP_MOUNT_ && op->status != VFS_OK) fs->mounted = 0;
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

static int mount_on(fs_t *fs, blk_vol_t v, int rdonly, uint64_t fsid_view, uint32_t parent, const char *name,
                    blk_done_fn cb, void *arg)
{
    if (s_blk_ops == NULL || fs->mounted || (fs->in_use && fs->nops)) return -VFS_EBUSY;
    blk_vol_info_t vi;
    if (s_blk_ops->vol_info(v, &vi) != BLK_OK) return -VFS_EINVAL;
    const uint32_t ncb = s_cfg.cache_bytes ? (uint32_t)(s_cfg.cache_bytes / FS_BLOCK) : 4096u;
    job_t *job = fs->job;
    kmemset(fs, 0, sizeof(*fs));
    fs->job = job;
    fs->rdonly = rdonly;
    fs->fsid_view = fsid_view;
    fs->parent = rdonly ? parent : 0xFFFFFFFFu;
    if (name) kstrlcpy(fs->snap_name, name, sizeof(fs->snap_name));
    if (fs_bc_init(fs, ncb) != 0) return -VFS_ENOSPC;
    fs->in_use = 1;
    fs->ops = s_blk_ops;
    fs->vol = v;
    fs->nblocks = vi.nblk / FS_BLOCK_LBAS;
    fs->self = s_blk_ops->self_id();
    fs->sb_cb = 0xFFFFFFFFu;
    fs->committing = -1;
    if (fs->job == NULL) {
        fs->job = job_spawn(fs_job_step, fs, "fs");
        if (fs->job == NULL) return -VFS_ENOSPC;
        job_pin_to_core(fs->job, s_cfg.done_core);
    }
    return ctl_submit(fs, VFS_OP_MOUNT_, cb, arg);
}

int ufs_mount_ex(blk_vol_t v, ufs_fs_t *out, blk_done_fn cb, void *arg)
{
    const int r = mount_on(&g_fs[0], v, 0, 0, 0, NULL, cb, arg);
    if (r == 0 && out) *out = 0;
    return r;
}

int ufs_mount(blk_vol_t v, ufs_fs_t *out, blk_done_fn cb, void *arg) { return ufs_mount_ex(v, out, cb, arg); }

/* スナップショットのボリュームを読み出し専用で mount する(段階 7)。fsid_view = ファイルハンドルに入れる fsid
 * (本体と同じ inode 番号が別の中身を指すので、本体の fsid と変える)。再生が要る像(freeze せずに取った)は
 * VFS_EROFS で断る(書けないので再生できない)*/
int ufs_mount_snap(blk_vol_t v, ufs_fs_t parent, const char *name, uint64_t fsid_view, ufs_fs_t *out, blk_done_fn cb, void *arg)
{
    for (uint32_t i = 1; i < FS_MAX_MOUNTS; i++) {
        fs_t *fs = &g_fs[i];
        if (fs->mounted || (fs->in_use && fs->nops)) continue;
        if (parent >= FS_MAX_MOUNTS || !g_fs[parent].mounted || g_fs[parent].rdonly) return -VFS_EINVAL;
        const int r = mount_on(fs, v, 1, fsid_view, parent, name, cb, arg);
        if (r == 0 && out) *out = i;
        return r;
    }
    return -VFS_ENOSPC;
}

int ufs_unmount_ex(ufs_fs_t id, blk_done_fn cb, void *arg)
{
    if (id >= FS_MAX_MOUNTS) return -VFS_EINVAL;
    fs_t *fs = &g_fs[id];
    if (!fs->mounted) return -VFS_EINVAL;
    return ctl_submit(fs, VFS_OP_UNMOUNT_, cb, arg);
}

int ufs_unmount(ufs_fs_t id) { return ufs_unmount_ex(id, NULL, NULL); }

/* 試験用: 書き込みが止まった FS を捨てる(落ちたコントローラと同じ。キャッシュの中身は失う)*/
void ufs_abandon(ufs_fs_t id)
{
    fs_t *fs = &g_fs[id];
    while (fs->ops_head) list_remove(fs, fs->ops_head);
    fs->failed = 1;          /* これ以上は書かない(確定も checkpoint も進めない)*/
    fs->mounted = 0;
    fs->reap_busy = 0;
    fs->frozen = 0;
    /* 出した I/O の完了を待つ(完了は fs の中の io を指すので、作り直す前に終わらせる)。管理の経路 */
    const uint64_t t0 = timer_now();
    while (fs->io_inflight && !timeout_ms(t0, 10000)) job_scheduler_tick();
}

int ufs_freeze(ufs_fs_t id, blk_done_fn cb, void *arg)
{
    if (id >= FS_MAX_MOUNTS || !g_fs[id].mounted || g_fs[id].rdonly) return -VFS_EINVAL;
    return ctl_submit(&g_fs[id], VFS_OP_FREEZE_, cb, arg);
}

int ufs_thaw_ex(ufs_fs_t id, blk_done_fn cb, void *arg)
{
    if (id >= FS_MAX_MOUNTS || !g_fs[id].mounted || g_fs[id].rdonly) return -VFS_EINVAL;
    return ctl_submit(&g_fs[id], VFS_OP_THAW_, cb, arg);
}

int ufs_thaw(ufs_fs_t id) { return ufs_thaw_ex(id, NULL, NULL); }

int ufs_frozen(ufs_fs_t id) { return id < FS_MAX_MOUNTS && g_fs[id].frozen; }
void ufs_event(const ufs_event_t *ev) { (void)ev; }
void ufs_ic_recv(const void *msg, uint32_t len) { (void)msg; (void)len; }

const fs_stat_t *ufs_fs_stat(ufs_fs_t id) { return &g_fs[id].st; }
void ufs_fs_stat_clear(ufs_fs_t id) { kmemset(&g_fs[id].st, 0, sizeof(g_fs[id].st)); }
uint64_t ufs_tok_calls(void) { return s_tok_calls; }
fs_t *ufs_fs_ptr(ufs_fs_t id) { return &g_fs[id]; }
