/*=================================================================
 * NFSv3(RFC 1813)。説明は nfs3.h。
 * ===============================================================*/
#include "nfs3.h"
#include "nfs4.h"
#include "rpcbind.h"
#include "klib.h"
#include "osal.h"

enum {
    NFSPROC3_NULL = 0, NFSPROC3_GETATTR, NFSPROC3_SETATTR, NFSPROC3_LOOKUP, NFSPROC3_ACCESS, NFSPROC3_READLINK,
    NFSPROC3_READ, NFSPROC3_WRITE, NFSPROC3_CREATE, NFSPROC3_MKDIR, NFSPROC3_SYMLINK, NFSPROC3_MKNOD,
    NFSPROC3_REMOVE, NFSPROC3_RMDIR, NFSPROC3_RENAME, NFSPROC3_LINK, NFSPROC3_READDIR, NFSPROC3_READDIRPLUS,
    NFSPROC3_FSSTAT, NFSPROC3_FSINFO, NFSPROC3_PATHCONF, NFSPROC3_COMMIT, NFSPROC3_NPROC
};

enum {
    NFS3_OK = 0, NFS3ERR_PERM = 1, NFS3ERR_NOENT = 2, NFS3ERR_IO = 5, NFS3ERR_NXIO = 6, NFS3ERR_ACCES = 13,
    NFS3ERR_EXIST = 17, NFS3ERR_XDEV = 18, NFS3ERR_NODEV = 19, NFS3ERR_NOTDIR = 20, NFS3ERR_ISDIR = 21,
    NFS3ERR_INVAL = 22, NFS3ERR_FBIG = 27, NFS3ERR_NOSPC = 28, NFS3ERR_ROFS = 30, NFS3ERR_MLINK = 31,
    NFS3ERR_NAMETOOLONG = 63, NFS3ERR_NOTEMPTY = 66, NFS3ERR_DQUOT = 69, NFS3ERR_STALE = 70, NFS3ERR_REMOTE = 71,
    NFS3ERR_BADHANDLE = 10001, NFS3ERR_NOT_SYNC = 10002, NFS3ERR_BAD_COOKIE = 10003, NFS3ERR_NOTSUPP = 10004,
    NFS3ERR_TOOSMALL = 10005, NFS3ERR_SERVERFAULT = 10006, NFS3ERR_BADTYPE = 10007, NFS3ERR_JUKEBOX = 10008,
};

enum { NF3REG = 1, NF3DIR = 2, NF3BLK = 3, NF3CHR = 4, NF3LNK = 5, NF3SOCK = 6, NF3FIFO = 7 };
enum { UNCHECKED = 0, GUARDED = 1, EXCLUSIVE = 2 };
enum { DONT_CHANGE = 0, SET_TO_SERVER_TIME = 1, SET_TO_CLIENT_TIME = 2 };
enum { FILE_SYNC = 2 };
enum { FSF3_LINK = 1u, FSF3_SYMLINK = 2u, FSF3_HOMOGENEOUS = 8u, FSF3_CANSETTIME = 16u };

#define NFS3_NAME_MAX   255u
#define NFS3_FATTR_SIZE 84u
#define NFS3_MAXFILESIZE ((1ull << 44) - 1u)

static const char *const s_pname[NFSPROC3_NPROC] = {
    "NULL", "GETATTR", "SETATTR", "LOOKUP", "ACCESS", "READLINK", "READ", "WRITE", "CREATE", "MKDIR", "SYMLINK",
    "MKNOD", "REMOVE", "RMDIR", "RENAME", "LINK", "READDIR", "READDIRPLUS", "FSSTAT", "FSINFO", "PATHCONF", "COMMIT",
};

/* 1 つの呼び出しの状態(rpc_call_t の proc の中に置く)*/
typedef struct {
    vfs_op_t      op;
    vfs_cred_t    cred;
    const nfs_export_t *exp;
    uint32_t      exp_gen;     /* exp->gen(処理の間に消えて番号が使い回されたら、ハンドルを渡さない)*/
    rpc_call_t   *call;
    uint32_t      proc;
    int           phase;
    uint32_t      start;       /* 応答の中の結果の先頭(SUCCESS の頭の後ろ)*/
    uint32_t      count;       /* READ / WRITE / READDIR の count、READDIRPLUS の maxcount */
    uint32_t      how;         /* CREATE の作り方 */
    uint32_t      data_pos;    /* READ: データの位置 */
    uint32_t      nent;        /* READDIR: 書いた項目の数 */
    uint64_t      cookie;      /* READDIR: 次に FS に渡すクッキー */
    vfs_sattr_t   sattr;       /* 引数の属性(CREATE の後の SETATTR に使う)*/
    vfs_attr_t    attr;        /* 前の操作の結果 */
    vfs_attr_t    dattr;
    vfs_wcc_t     pre;
    vfs_fh_t      fh;          /* 前の操作の結果のハンドル */
    int           have_dattr;
    uint32_t      cfg_seq;     /* エクスポートの表を読み始めたときの番号(段階 29.5b。0 = 確かめなくてよい)*/
    char          name[NFS3_NAME_MAX + 1u];
    char          name2[NFS3_NAME_MAX + 1u];
} nfs_call_t;
_Static_assert(sizeof(nfs_call_t) <= RPC_CALL_PROC_BYTES, "nfs_call_t は rpc_call_t の proc に入ること");

/* 統計(コアごと。段階 29.5b)*/
typedef struct {
    uint64_t calls[NFSPROC3_NPROC], errs[NFSPROC3_NPROC];
    uint64_t max_us[NFSPROC3_NPROC];
    uint64_t sum_us[NFSPROC3_NPROC];
    uint64_t submit_fail, bytes_read, bytes_written, readdir_ops;
    uint64_t last_err[NFSPROC3_NPROC];
} __attribute__((aligned(64))) nfs3_st_t;
static nfs3_st_t s_stc[SMP_MAX_CORES];
#define s_st (s_stc[smp_core_index()])
static uint64_t s_verf;

/* ---- 変換 ---- */
static uint32_t nfserr(int vfs)
{
    switch (vfs) {
    case VFS_OK: return NFS3_OK;
    case VFS_EPERM: return NFS3ERR_PERM;
    case VFS_ENOENT: return NFS3ERR_NOENT;
    case VFS_EIO: return NFS3ERR_IO;
    case VFS_EACCES: return NFS3ERR_ACCES;
    case VFS_EEXIST: return NFS3ERR_EXIST;
    case VFS_EXDEV: return NFS3ERR_XDEV;
    case VFS_ENOTDIR: return NFS3ERR_NOTDIR;
    case VFS_EISDIR: return NFS3ERR_ISDIR;
    case VFS_EINVAL: return NFS3ERR_INVAL;
    case VFS_EFBIG: return NFS3ERR_FBIG;
    case VFS_ENOSPC: return NFS3ERR_NOSPC;
    case VFS_EROFS: return NFS3ERR_ROFS;
    case VFS_EMLINK: return NFS3ERR_MLINK;
    case VFS_ENAMETOOLONG: return NFS3ERR_NAMETOOLONG;
    case VFS_ENOTEMPTY: return NFS3ERR_NOTEMPTY;
    case VFS_ESTALE: return NFS3ERR_STALE;
    case VFS_ENOTSUP: return NFS3ERR_NOTSUPP;
    case VFS_EBUSY: return NFS3ERR_JUKEBOX;
    case VFS_ENOTSYNC: return NFS3ERR_NOT_SYNC;
    case VFS_EBADTYPE: return NFS3ERR_BADTYPE;
    default: return NFS3ERR_SERVERFAULT;
    }
}

static uint32_t ftype3(uint32_t t)
{
    switch (t) {
    case VFS_REG: return NF3REG;
    case VFS_DIR: return NF3DIR;
    case VFS_LNK: return NF3LNK;
    case VFS_CHR: return NF3CHR;
    case VFS_BLK: return NF3BLK;
    case VFS_FIFO: return NF3FIFO;
    case VFS_SOCK: return NF3SOCK;
    default: return NF3REG;
    }
}

/* nfstime3 の秒は 32 ビット: Unix の秒の下 32 ビットを出す(1970 年より前は折り返す。Linux の knfsd と同じ)*/
static void put_time(xdr_enc_t *e, uint64_t t)
{
    xdr_put_u32(e, (uint32_t)vfs_time_sec(t));
    xdr_put_u32(e, vfs_time_nsec(t));
}

static void put_fattr(xdr_enc_t *e, const vfs_attr_t *a)
{
    xdr_put_u32(e, ftype3(a->type));
    xdr_put_u32(e, a->mode & 07777u);
    xdr_put_u32(e, a->nlink);
    xdr_put_u32(e, a->uid);
    xdr_put_u32(e, a->gid);
    /* ディレクトリの大きさ: FS は 0 を持つ。客(ls など)が 0 を嫌うので 4 KiB と見せる(ext4 と同じ見え方)*/
    xdr_put_u64(e, a->type == VFS_DIR && a->size == 0 ? 4096u : a->size);
    xdr_put_u64(e, a->type == VFS_DIR && a->used == 0 ? 4096u : a->used);
    xdr_put_u32(e, a->rdev_major);
    xdr_put_u32(e, a->rdev_minor);
    xdr_put_u64(e, a->fsid);
    xdr_put_u64(e, a->ino);
    put_time(e, a->atime_ns);
    put_time(e, a->mtime_ns);
    put_time(e, a->ctime_ns);
}

static void put_post(xdr_enc_t *e, int valid, const vfs_attr_t *a)
{
    xdr_put_bool(e, valid);
    if (valid) put_fattr(e, a);
}

static void put_pre(xdr_enc_t *e, const vfs_wcc_t *w)
{
    xdr_put_bool(e, w != NULL && w->valid);
    if (w == NULL || !w->valid) return;
    xdr_put_u64(e, w->size);
    put_time(e, w->mtime_ns);
    put_time(e, w->ctime_ns);
}

static void put_wcc(xdr_enc_t *e, const vfs_wcc_t *pre, int post_valid, const vfs_attr_t *post)
{
    put_pre(e, pre);
    put_post(e, post_valid, post);
}

static void put_fh(xdr_enc_t *e, const nfs_call_t *nc, const vfs_fh_t *fh)
{
    uint8_t b[NFS_FH_SIZE];
    nfs_fh_encode(b, nfs_export_get_gen(nc->exp->id, nc->exp_gen), fh);
    xdr_put_opaque(e, b, NFS_FH_SIZE);
}

/* ハンドルがエクスポートの根か。根の ".." は根自身にする(親はエクスポートの外。knfsd と同じ。段階 17.2)*/
static int at_root(const nfs_call_t *nc, const vfs_fh_t *fh) { return fh->ino == nc->exp->root.ino && fh->fsid == nc->exp->root.fsid; }

static uint64_t get_time(xdr_dec_t *d)
{
    const uint32_t s = xdr_get_u32(d);   /* 符号なし(1970〜2106 年)*/
    const uint32_t n = xdr_get_u32(d);
    return vfs_time_from_unix((int64_t)s, n);
}

/* sattr3 を読む */
static void get_sattr(xdr_dec_t *d, vfs_sattr_t *s)
{
    kmemset(s, 0, sizeof(*s));
    if (xdr_get_bool(d)) { s->mask |= VFS_SA_MODE; s->mode = xdr_get_u32(d) & 07777u; }
    if (xdr_get_bool(d)) { s->mask |= VFS_SA_UID; s->uid = xdr_get_u32(d); }
    if (xdr_get_bool(d)) { s->mask |= VFS_SA_GID; s->gid = xdr_get_u32(d); }
    if (xdr_get_bool(d)) { s->mask |= VFS_SA_SIZE; s->size = xdr_get_u64(d); }
    for (int k = 0; k < 2; k++) {
        const uint32_t how = xdr_get_u32(d);
        if (how == SET_TO_SERVER_TIME) s->mask |= k ? VFS_SA_MTIME_NOW : VFS_SA_ATIME_NOW;
        else if (how == SET_TO_CLIENT_TIME) {
            const uint64_t t = get_time(d);
            if (k) { s->mask |= VFS_SA_MTIME; s->mtime_ns = t; } else { s->mask |= VFS_SA_ATIME; s->atime_ns = t; }
        } else if (how != DONT_CHANGE) d->err = 1;
    }
}

/* ---- 応答 ---- */
static xdr_enc_t *enc(nfs_call_t *nc) { return &nc->call->enc; }

/* 状態だけ(+ 後ろに続けるものは呼び出し側)。結果の先頭から書き直す */
static void reply_begin(nfs_call_t *nc, uint32_t status)
{
    xdr_enc_t *e = enc(nc);
    e->len = nc->start;
    e->err = 0;
    xdr_put_u32(e, status);
    if (status != NFS3_OK) s_st.errs[nc->proc]++, s_st.last_err[nc->proc] = status;
}

static void finish(nfs_call_t *nc) { rpc_call_finish(nc->call, RPC_SUCCESS); }

/* 失敗の応答(手続きごとの「失敗の形」: 属性の欄を FALSE で埋める)*/
static void reply_fail(nfs_call_t *nc, uint32_t status)
{
    xdr_enc_t *e = enc(nc);
    reply_begin(nc, status);
    switch (nc->proc) {
    case NFSPROC3_GETATTR:
        break;
    case NFSPROC3_SETATTR: case NFSPROC3_WRITE: case NFSPROC3_CREATE: case NFSPROC3_MKDIR: case NFSPROC3_SYMLINK:
    case NFSPROC3_MKNOD: case NFSPROC3_REMOVE: case NFSPROC3_RMDIR: case NFSPROC3_COMMIT:
        put_wcc(e, NULL, 0, NULL);
        break;
    case NFSPROC3_RENAME:
        put_wcc(e, NULL, 0, NULL);
        put_wcc(e, NULL, 0, NULL);
        break;
    case NFSPROC3_LINK:
        put_post(e, 0, NULL);
        put_wcc(e, NULL, 0, NULL);
        break;
    default:   /* LOOKUP / ACCESS / READLINK / READ / READDIR / READDIRPLUS / FSSTAT / FSINFO / PATHCONF */
        put_post(e, 0, NULL);
        break;
    }
}

/* ---- 引数 ---- */
/* ハンドルを読む。0 = 読めた。1 = 失敗の応答を書いた。-1 = 引数が壊れている */
static int get_fh(nfs_call_t *nc, xdr_dec_t *d, vfs_fh_t *fh)
{
    const uint8_t *p;
    const uint32_t n = xdr_get_opaque(d, &p, 64u);
    if (d->err) return -1;
    const nfs_export_t *x = NULL;
    const int r = nfs_fh_decode(p, n, &x, fh);
    if (r == -1) { reply_fail(nc, NFS3ERR_BADHANDLE); return 1; }
    if (r != 0) { reply_fail(nc, NFS3ERR_STALE); return 1; }
    if (nc->exp != NULL && nc->exp != x) { reply_fail(nc, NFS3ERR_XDEV); return 1; }
    if (!nfs_export_client_ok(x, &nc->call->ctx.remote)) { reply_fail(nc, NFS3ERR_ACCES); return 1; }
    /* xprtsec=tls のエクスポートを TLS でない接続から・sec= に無い資格から: knfsd と同じく NFS3ERR_ACCES(段階 8 / 14.3)*/
    if (!nfs_export_sec_ok(x, &nc->call->ctx)) { reply_fail(nc, NFS3ERR_ACCES); return 1; }
    nc->exp = x;
    nc->exp_gen = x->gen;
    return 0;
}

/* 名前を読む(255 バイトを超える名前は引数が壊れている扱い = knfsd の XDR の復号と同じ。0 / '/' を含む名前・
 * 空の名前は ACCES = knfsd の check_filename)*/
static int get_name(nfs_call_t *nc, xdr_dec_t *d, char *out)
{
    const uint8_t *p;
    const uint32_t n = xdr_get_opaque(d, &p, 8192u);
    if (d->err) return -1;
    if (n > NFS3_NAME_MAX) return -1;
    if (n == 0) { reply_fail(nc, NFS3ERR_ACCES); return 1; }
    for (uint32_t i = 0; i < n; i++) if (p[i] == 0 || p[i] == '/') { reply_fail(nc, NFS3ERR_ACCES); return 1; }
    kmemcpy(out, p, n);
    out[n] = 0;
    return 0;
}

static void make_cred(nfs_call_t *nc)
{
    const rpc_cred_t *rc = &nc->call->ctx.cred;
    const nfs_export_t *x = nc->exp;
    vfs_cred_t *c = &nc->cred;
    kmemset(c, 0, sizeof(*c));
    if (rpc_cred_ids(rc)) {
        c->uid = rc->uid;
        c->gid = rc->gid;
        c->ngids = rc->ngids > VFS_CRED_GIDS ? VFS_CRED_GIDS : rc->ngids;
        for (uint32_t i = 0; i < c->ngids; i++) c->gids[i] = rc->gids[i];
    } else {
        c->uid = x->anon_uid;
        c->gid = x->anon_gid;
    }
    if (x->root_squash) {   /* knfsd の nfsd_setuser と同じく uid / gid / 補助グループを別々に置き換える */
        if (c->uid == 0) c->uid = x->anon_uid;
        if (c->gid == 0) c->gid = x->anon_gid;
        for (uint32_t i = 0; i < c->ngids; i++) if (c->gids[i] == 0) c->gids[i] = x->anon_gid;
    }
}

static void op_done(vfs_op_t *op);

/* 操作を出す。RPC_ASYNC / 失敗の応答を書いて RPC_SUCCESS */
static int submit(nfs_call_t *nc, int type)
{
    vfs_op_t *op = &nc->op;
    op->type = type;
    op->cred = &nc->cred;
    op->done = op_done;
    op->ctx = nc;
    /* プロトコルのコアでないコア(段階 29.5b): 出す前に、表を読んでいる間に設定が変わらなかったことと、この FS の操作をここから
     * 出せることを確かめる。だめなら、プロトコルのコアで初めからやり直す */
    if (nc->cfg_seq != 0u) {
        const int ok = nfs_export_rd_ok(nc->cfg_seq) && vfs_any_core(nc->exp->fs);
        nc->cfg_seq = 0;
        if (!ok) return RPC_HOME;
    }
    if (vfs_submit(nc->exp->fs, op) != 0) {
        s_st.submit_fail++;
        reply_fail(nc, NFS3ERR_JUKEBOX);
        return RPC_SUCCESS;
    }
    return RPC_ASYNC;
}

/* 続けて出す(FS の完了の中から)。失敗なら応答して終える */
static void resubmit(nfs_call_t *nc, int type)
{
    if (submit(nc, type) != RPC_ASYNC) finish(nc);
}

static void op_reset(nfs_call_t *nc)
{
    kmemset(&nc->op, 0, sizeof(nc->op));
}

/* ---- 引数を読んで最初の操作を出す ---- */
#define FH(fhp) do { const int _r = get_fh(nc, d, (fhp)); if (_r < 0) return RPC_GARBAGE_ARGS; if (_r > 0) return RPC_SUCCESS; } while (0)
#define NAME(buf) do { const int _r = get_name(nc, d, (buf)); if (_r < 0) return RPC_GARBAGE_ARGS; if (_r > 0) return RPC_SUCCESS; } while (0)

static int start(nfs_call_t *nc, xdr_dec_t *d)
{
    vfs_op_t *op = &nc->op;
    switch (nc->proc) {
    case NFSPROC3_GETATTR:
        FH(&op->fh);
        if (d->err) return RPC_GARBAGE_ARGS;
        make_cred(nc);
        return submit(nc, VFS_OP_GETATTR);
    case NFSPROC3_SETATTR: {
        FH(&op->fh);
        get_sattr(d, &op->sattr);
        if (xdr_get_bool(d)) { op->sattr.mask |= VFS_SA_GUARD; op->sattr.guard_ctime_ns = get_time(d); }
        if (d->err) return RPC_GARBAGE_ARGS;
        make_cred(nc);
        return submit(nc, VFS_OP_SETATTR);
    }
    case NFSPROC3_LOOKUP:
        FH(&op->fh);
        NAME(nc->name);
        make_cred(nc);
        if (kstrcmp(nc->name, "..") == 0 && at_root(nc, &op->fh)) nc->name[1] = 0;
        op->name = nc->name;
        return submit(nc, VFS_OP_LOOKUP);
    case NFSPROC3_ACCESS:
        FH(&op->fh);
        op->len = xdr_get_u32(d);
        if (d->err) return RPC_GARBAGE_ARGS;
        make_cred(nc);
        return submit(nc, VFS_OP_ACCESS);
    case NFSPROC3_READLINK:
        FH(&op->fh);
        make_cred(nc);
        op->buf = nc->call->scratch;   /* 行き先(NFS3_PATH_MAX + 1 まで)*/
        op->len = nc->call->scratch_cap < NFS3_PATH_MAX + 1u ? nc->call->scratch_cap : NFS3_PATH_MAX + 1u;
        return submit(nc, VFS_OP_READLINK);
    case NFSPROC3_READ: {
        FH(&op->fh);
        op->off = xdr_get_u64(d);
        uint32_t cnt = xdr_get_u32(d);
        if (d->err) return RPC_GARBAGE_ARGS;
        make_cred(nc);
        if (cnt > NFS3_IO_MAX) cnt = NFS3_IO_MAX;
        /* 応答: status, post_op_attr(TRUE + 84), count, eof, データの長さ, データ。データの位置は先に決まる */
        xdr_enc_t *e = enc(nc);
        nc->data_pos = nc->start + 4u + 4u + NFS3_FATTR_SIZE + 12u;
        /* 枠の応答に入らない(段階 10): 共有の置き場から借りる。借りられなければ入る分だけ読む(短い READ。客が続きを読む)*/
        if (nc->data_pos + cnt + 4u > e->cap) (void)rpc_call_grow(nc->call, nc->data_pos + cnt + 4u);
        if (nc->data_pos + cnt + 4u > e->cap) cnt = e->cap > nc->data_pos + 4u ? (e->cap - nc->data_pos - 4u) & ~4095u : 0;
        nc->count = cnt;
        op->len = cnt;
        op->buf = e->p + nc->data_pos;
        return submit(nc, VFS_OP_READ);
    }
    case NFSPROC3_WRITE: {
        FH(&op->fh);
        op->off = xdr_get_u64(d);
        const uint32_t cnt = xdr_get_u32(d);
        (void)xdr_get_u32(d);   /* stable: どれでも FILE_SYNC で答える(D3)*/
        const uint8_t *p, *p2;
        uint32_t n1;
        const uint32_t n = xdr_get_opaque_split(d, &p, &n1, &p2, NFS3_IO_MAX);   /* 2 片のまま(区切り O)*/
        if (d->err) return RPC_GARBAGE_ARGS;
        if (cnt > n) return RPC_GARBAGE_ARGS;   /* knfsd の nfs3svc_decode_writeargs と同じ */
        if (nc->exp->ro) { reply_fail(nc, NFS3ERR_ROFS); return RPC_SUCCESS; }
        make_cred(nc);
        nc->count = cnt;
        op->len = cnt;
        op->buf = (void *)(uintptr_t)p;   /* 要求の枠は応答を送り終えるまで残る */
        op->buf2 = p2;
        op->split = n1;
        if (cnt == 0) return submit(nc, VFS_OP_GETATTR);
        return submit(nc, VFS_OP_WRITE);
    }
    case NFSPROC3_CREATE: case NFSPROC3_MKDIR: case NFSPROC3_SYMLINK: case NFSPROC3_MKNOD: {
        FH(&op->fh);
        NAME(nc->name);
        op->name = nc->name;
        int type = VFS_OP_CREATE;
        if (nc->proc == NFSPROC3_CREATE) {
            nc->how = xdr_get_u32(d);
            if (nc->how == UNCHECKED || nc->how == GUARDED) get_sattr(d, &nc->sattr);
            else if (nc->how == EXCLUSIVE) {
                const uint8_t *v = xdr_get_fixed(d, 8);
                if (v) op->verf = kld_be64(v);
                op->flags |= VFS_CF_VERF;
            } else d->err = 1;
            if (nc->how == GUARDED) op->flags |= VFS_CF_EXCL;
        } else if (nc->proc == NFSPROC3_MKDIR) {
            type = VFS_OP_MKDIR;
            get_sattr(d, &nc->sattr);
        } else if (nc->proc == NFSPROC3_SYMLINK) {
            type = VFS_OP_SYMLINK;
            get_sattr(d, &nc->sattr);
            const uint8_t *p;
            const uint32_t n = xdr_get_opaque(d, &p, 65536u);
            if (d->err) return RPC_GARBAGE_ARGS;
            if (n > NFS3_PATH_MAX || n + 1u > nc->call->scratch_cap) { reply_fail(nc, NFS3ERR_NAMETOOLONG); return RPC_SUCCESS; }
            char *path = (char *)nc->call->scratch;   /* SYMLINK は scratch を他に使わない */
            kmemcpy(path, p, n);
            path[n] = 0;
            if (kstrnlen(path, n) != n || n == 0) { reply_fail(nc, NFS3ERR_INVAL); return RPC_SUCCESS; }
            op->name2 = path;
        } else {
            type = VFS_OP_MKNOD;
            const uint32_t t = xdr_get_u32(d);
            if (t == NF3CHR || t == NF3BLK) {
                get_sattr(d, &nc->sattr);
                op->rdev_major = xdr_get_u32(d);
                op->rdev_minor = xdr_get_u32(d);
                op->mknod_type = t == NF3CHR ? VFS_CHR : VFS_BLK;
            } else if (t == NF3SOCK || t == NF3FIFO) {
                get_sattr(d, &nc->sattr);
                op->mknod_type = t == NF3SOCK ? VFS_SOCK : VFS_FIFO;
            } else if (!d->err) { reply_fail(nc, NFS3ERR_BADTYPE); return RPC_SUCCESS; }
        }
        if (d->err) return RPC_GARBAGE_ARGS;
        if (nc->exp->ro) { reply_fail(nc, NFS3ERR_ROFS); return RPC_SUCCESS; }
        make_cred(nc);
        /* 作るときに入れる属性: mode と(root なら)uid / gid。大きさと時刻は作った後の SETATTR で */
        op->sattr = nc->sattr;
        op->sattr.mask &= VFS_SA_MODE | VFS_SA_UID | VFS_SA_GID;
        return submit(nc, type);
    }
    case NFSPROC3_REMOVE: case NFSPROC3_RMDIR:
        FH(&op->fh);
        NAME(nc->name);
        if (nc->exp->ro) { reply_fail(nc, NFS3ERR_ROFS); return RPC_SUCCESS; }
        make_cred(nc);
        op->name = nc->name;
        return submit(nc, nc->proc == NFSPROC3_REMOVE ? VFS_OP_REMOVE : VFS_OP_RMDIR);
    case NFSPROC3_RENAME:
        FH(&op->fh);
        NAME(nc->name);
        FH(&op->fh2);
        NAME(nc->name2);
        if (nc->exp->ro) { reply_fail(nc, NFS3ERR_ROFS); return RPC_SUCCESS; }
        make_cred(nc);
        op->name = nc->name;
        op->name2 = nc->name2;
        return submit(nc, VFS_OP_RENAME);
    case NFSPROC3_LINK:
        FH(&op->fh);
        FH(&op->fh2);
        NAME(nc->name);
        if (nc->exp->ro) { reply_fail(nc, NFS3ERR_ROFS); return RPC_SUCCESS; }
        make_cred(nc);
        op->name = nc->name;
        return submit(nc, VFS_OP_LINK);
    case NFSPROC3_READDIR: case NFSPROC3_READDIRPLUS: {
        FH(&op->fh);
        nc->cookie = xdr_get_u64(d);
        (void)xdr_get_fixed(d, 8);   /* cookieverf: クッキーは項目が変わっても変わらないので見ない(knfsd と同じ)*/
        if (nc->proc == NFSPROC3_READDIRPLUS) (void)xdr_get_u32(d);   /* dircount(knfsd と同じく maxcount だけで切る)*/
        nc->count = xdr_get_u32(d);
        if (d->err) return RPC_GARBAGE_ARGS;
        make_cred(nc);
        xdr_enc_t *e = enc(nc);
        if (nc->count > e->cap - nc->start) nc->count = e->cap - nc->start;
        if (nc->count > NFS3_DTPREF * 2u) nc->count = NFS3_DTPREF * 2u;
        /* status, post_op_attr(TRUE + 84), cookieverf(8)の後ろに項目を積む。count は項目と終わりの 8 バイトだけに
         * あてる(頭は数えない。knfsd と同じ)。小さすぎても TOOSMALL にせず、0 項目・eof 偽で答える(knfsd と同じ)*/
        e->len = nc->start + 4u + 4u + NFS3_FATTR_SIZE + 8u;
        if (nc->count > e->cap - e->len) nc->count = e->cap - e->len;
        op->off = nc->cookie;
        op->buf = nc->call->scratch;
        op->len = nc->call->scratch_cap;
        if (nc->proc == NFSPROC3_READDIRPLUS) op->flags = VFS_RDF_PLUS;
        s_st.readdir_ops++;
        return submit(nc, VFS_OP_READDIR);
    }
    case NFSPROC3_FSSTAT: case NFSPROC3_FSINFO: case NFSPROC3_PATHCONF: case NFSPROC3_COMMIT:
        FH(&op->fh);
        if (nc->proc == NFSPROC3_COMMIT) { (void)xdr_get_u64(d); (void)xdr_get_u32(d); }
        if (d->err) return RPC_GARBAGE_ARGS;
        make_cred(nc);
        return submit(nc, VFS_OP_GETATTR);
    default:
        return RPC_PROC_UNAVAIL;
    }
}

/* ---- READDIR / READDIRPLUS: FS の結果を応答へ積む ---- */
static void readdir_done(nfs_call_t *nc)
{
    vfs_op_t *op = &nc->op;
    xdr_enc_t *e = enc(nc);
    const int plus = nc->proc == NFSPROC3_READDIRPLUS;
    if (op->status != VFS_OK) {
        if (nc->nent == 0) { reply_fail(nc, nfserr(op->status)); finish(nc); return; }
        /* 途中まで積んだ: そこで切る(続きは次の呼び出しで)*/
        op->eof = 0;
        op->count = 0;
    }
    nc->dattr = op->dir_attr;
    const uint32_t limit = nc->start + 4u + 4u + NFS3_FATTR_SIZE + 8u + nc->count;
    const uint8_t *p = (const uint8_t *)nc->call->scratch;
    int full = 0;
    const int root = at_root(nc, &op->fh);
    for (uint64_t i = 0; i < op->count; i++) {
        uint32_t namelen, sz;
        const char *name;
        uint64_t ino, cookie;
        const vfs_direntp_t *ep = NULL;
        if (plus) {
            ep = (const vfs_direntp_t *)(const void *)p;
            namelen = ep->namelen; name = ep->name; ino = ep->ino; cookie = ep->cookie;
            sz = (uint32_t)VFS_DIRENTP_SIZE(namelen);
        } else {
            const vfs_dirent_t *de = (const vfs_dirent_t *)(const void *)p;
            namelen = de->namelen; name = de->name; ino = de->ino; cookie = de->cookie;
            sz = (uint32_t)VFS_DIRENT_SIZE(namelen);
        }
        const int up = root && namelen == 2u && name[0] == '.' && name[1] == '.';   /* 根の "..": 根自身を見せる(親のハンドルを渡さない)*/
        if (up) ino = nc->exp->root.ino;
        uint32_t need = 4u + 8u + 4u + XDR_PAD4(namelen) + 8u;
        if (plus) need += 4u + (ep->has_attr ? NFS3_FATTR_SIZE : 0u) + 4u + (ep->has_attr ? 4u + NFS_FH_SIZE : 0u);
        if (e->len + need + 8u > limit) { full = 1; break; }
        xdr_put_bool(e, 1);
        xdr_put_u64(e, ino);
        xdr_put_opaque(e, name, namelen);
        xdr_put_u64(e, cookie);
        if (plus) {
            put_post(e, ep->has_attr, up ? &op->dir_attr : &ep->attr);
            xdr_put_bool(e, ep->has_attr);
            if (ep->has_attr) {
                const vfs_fh_t ofh = { ep->attr.fsid, ep->ino, ep->gen };
                const vfs_fh_t fh = up ? nc->exp->root : ofh;
                put_fh(e, nc, &fh);
            }
        }
        nc->nent++;
        nc->cookie = cookie;
        p += sz;
    }
    if (!full && !op->eof && op->status == VFS_OK && op->count > 0) {
        /* まだ入る: 続きを FS へ */
        const uint64_t ck = nc->cookie;
        const vfs_fh_t fh = op->fh;
        op_reset(nc);
        op->fh = fh;
        op->off = ck;
        op->buf = nc->call->scratch;
        op->len = nc->call->scratch_cap;
        if (plus) op->flags = VFS_RDF_PLUS;
        s_st.readdir_ops++;
        resubmit(nc, VFS_OP_READDIR);
        return;
    }
    const int eof = !full && op->eof && op->status == VFS_OK;
    xdr_put_bool(e, 0);
    xdr_put_bool(e, eof);
    /* 頭を書く */
    const uint32_t end = e->len;
    e->len = nc->start;
    xdr_put_u32(e, NFS3_OK);
    put_post(e, 1, &nc->dattr);
    xdr_put_u64(e, 0);   /* cookieverf */
    e->len = end;
    finish(nc);
}

/* ---- 完了 ---- */
static void op_done(vfs_op_t *op)
{
    nfs_call_t *nc = (nfs_call_t *)op->ctx;
    xdr_enc_t *e = enc(nc);
    const int st = op->status;
    const uint32_t ns = nfserr(st);
    switch (nc->proc) {
    case NFSPROC3_GETATTR:
        reply_begin(nc, ns);
        if (st == VFS_OK) put_fattr(e, &op->attr);
        break;
    case NFSPROC3_SETATTR:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        put_wcc(e, &op->pre, 1, &op->attr);
        break;
    case NFSPROC3_LOOKUP:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        put_fh(e, nc, &op->out_fh);
        put_post(e, 1, &op->attr);
        put_post(e, 1, &op->dir_attr);
        break;
    case NFSPROC3_ACCESS:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        put_post(e, 1, &op->attr);
        xdr_put_u32(e, (uint32_t)op->count);
        break;
    case NFSPROC3_READLINK:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        put_post(e, 1, &op->attr);
        xdr_put_opaque(e, nc->call->scratch, (uint32_t)op->count);
        break;
    case NFSPROC3_READ: {
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        const uint32_t n = (uint32_t)op->count;
        reply_begin(nc, ns);
        put_post(e, 1, &op->attr);
        xdr_put_u32(e, n);
        xdr_put_bool(e, op->eof);
        xdr_put_u32(e, n);
        /* データは FS がもう data_pos に写した(PI を照合しながら)。詰め物だけ書く */
        for (uint32_t k = n; k < XDR_PAD4(n); k++) e->p[nc->data_pos + k] = 0;
        e->len = nc->data_pos + XDR_PAD4(n);
        s_st.bytes_read += n;
        break;
    }
    case NFSPROC3_WRITE:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        if (op->type == VFS_OP_WRITE) put_wcc(e, &op->pre, 1, &op->attr);
        else put_wcc(e, NULL, 1, &op->attr);   /* count 0: GETATTR だけ */
        xdr_put_u32(e, nc->count);
        xdr_put_u32(e, FILE_SYNC);
        xdr_put_u64(e, s_verf);
        s_st.bytes_written += nc->count;
        break;
    case NFSPROC3_CREATE: case NFSPROC3_MKDIR: case NFSPROC3_SYMLINK: case NFSPROC3_MKNOD:
        if (nc->phase == 0) {
            if (st != VFS_OK) { reply_fail(nc, ns); break; }
            /* 作った(あった): 残りの属性を SETATTR で入れる */
            vfs_sattr_t rest = nc->sattr;
            if (op->existed) rest.mask &= VFS_SA_SIZE;   /* UNCHECKED であったもの: 大きさだけ(knfsd)*/
            else rest.mask &= VFS_SA_SIZE | VFS_SA_ATIME | VFS_SA_MTIME | VFS_SA_ATIME_NOW | VFS_SA_MTIME_NOW;
            if (rest.mask & VFS_SA_SIZE && !op->existed && rest.size == 0) rest.mask &= ~VFS_SA_SIZE;
            nc->fh = op->out_fh;
            nc->attr = op->attr;
            nc->dattr = op->dir_attr;
            nc->pre = op->pre;
            if (rest.mask && nc->proc != NFSPROC3_SYMLINK) {
                nc->phase = 1;
                op_reset(nc);
                op->fh = nc->fh;
                op->sattr = rest;
                resubmit(nc, VFS_OP_SETATTR);
                return;
            }
        } else if (st == VFS_OK) {
            nc->attr = op->attr;
        } else {
            /* 作った後の SETATTR の失敗: 作ったものは残る(knfsd と同じく失敗を返す)*/
            reply_begin(nc, ns);
            put_wcc(e, &nc->pre, 1, &nc->dattr);
            break;
        }
        reply_begin(nc, NFS3_OK);
        xdr_put_bool(e, 1);
        put_fh(e, nc, &nc->fh);
        put_post(e, 1, &nc->attr);
        put_wcc(e, &nc->pre, 1, &nc->dattr);
        break;
    case NFSPROC3_REMOVE: case NFSPROC3_RMDIR:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        put_wcc(e, &op->pre, 1, &op->dir_attr);
        break;
    case NFSPROC3_RENAME:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        put_wcc(e, &op->pre, 1, &op->dir_attr);
        put_wcc(e, &op->pre2, 1, &op->dir2_attr);
        break;
    case NFSPROC3_LINK:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        put_post(e, 1, &op->attr);
        put_wcc(e, &op->pre2, 1, &op->dir_attr);
        break;
    case NFSPROC3_READDIR: case NFSPROC3_READDIRPLUS:
        readdir_done(nc);
        return;
    case NFSPROC3_FSSTAT:
        if (nc->phase == 0) {
            if (st != VFS_OK) { reply_fail(nc, ns); break; }
            nc->attr = op->attr;
            nc->phase = 1;
            const vfs_fh_t fh = op->fh;
            op_reset(nc);
            op->fh = fh;
            resubmit(nc, VFS_OP_FSSTAT);
            return;
        }
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        put_post(e, 1, &nc->attr);
        xdr_put_u64(e, op->st.total_bytes);
        xdr_put_u64(e, op->st.free_bytes);    /* fbytes */
        xdr_put_u64(e, op->st.avail_bytes);   /* abytes: root でない人の分 */
        xdr_put_u64(e, op->st.total_files);
        xdr_put_u64(e, op->st.free_files);
        xdr_put_u64(e, op->st.free_files);
        xdr_put_u32(e, 0);   /* invarsec */
        break;
    case NFSPROC3_FSINFO:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        put_post(e, 1, &op->attr);
        xdr_put_u32(e, NFS3_IO_MAX);   /* rtmax */
        xdr_put_u32(e, NFS3_IO_MAX);   /* rtpref */
        xdr_put_u32(e, 4096u);         /* rtmult */
        xdr_put_u32(e, NFS3_IO_MAX);   /* wtmax */
        xdr_put_u32(e, NFS3_IO_MAX);   /* wtpref */
        xdr_put_u32(e, 4096u);         /* wtmult */
        xdr_put_u32(e, NFS3_DTPREF);   /* dtpref */
        xdr_put_u64(e, NFS3_MAXFILESIZE);
        xdr_put_u32(e, 0);             /* time_delta: 1 ns */
        xdr_put_u32(e, 1);
        xdr_put_u32(e, FSF3_LINK | FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME);
        break;
    case NFSPROC3_PATHCONF:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        reply_begin(nc, ns);
        put_post(e, 1, &op->attr);
        xdr_put_u32(e, 65000u);        /* linkmax */
        xdr_put_u32(e, NFS3_NAME_MAX);
        xdr_put_bool(e, 0);            /* no_trunc: knfsd は 0 を返す(長い名前は切らずに引数の誤りにする)*/
        xdr_put_bool(e, 1);            /* chown_restricted */
        xdr_put_bool(e, 0);            /* case_insensitive */
        xdr_put_bool(e, 1);            /* case_preserving */
        break;
    case NFSPROC3_COMMIT:
        if (st != VFS_OK) { reply_fail(nc, ns); break; }
        if (op->attr.type == VFS_DIR) { reply_fail(nc, NFS3ERR_ISDIR); break; }
        if (op->attr.type != VFS_REG) { reply_fail(nc, NFS3ERR_INVAL); break; }
        reply_begin(nc, ns);
        put_wcc(e, NULL, 1, &op->attr);
        xdr_put_u64(e, s_verf);
        break;
    default:
        reply_fail(nc, NFS3ERR_SERVERFAULT);
        break;
    }
    finish(nc);
}

static int nfs3_dispatch(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r)
{
    const int away = ctx->call != NULL && ctx->call->away == RPC_AWAY;   /* プロトコルのコアでないコア(段階 29.5b)*/
    if (ctx->vers == 4u) return nfs4_dispatch(ctx, a, r);   /* 段階 5: 同じプログラムの版 4 */
    (void)r;
    if (ctx->proc == NFSPROC3_NULL) { s_st.calls[0]++; return RPC_SUCCESS; }   /* 引数も結果も void */
    if (ctx->proc >= NFSPROC3_NPROC) return RPC_PROC_UNAVAIL;
    if (ctx->call == NULL || ctx->xprt != RPC_XPRT_TCP) return RPC_SYSTEM_ERR;   /* NFS は TCP だけ(UDP は登録していない)*/
    nfs_call_t *nc = (nfs_call_t *)(void *)ctx->call->proc;
    kmemset(nc, 0, offsetof(nfs_call_t, name));
    nc->call = ctx->call;
    nc->proc = ctx->proc;
    nc->start = ctx->call->enc.len;
    if (away && (nc->cfg_seq = nfs_export_rd_begin()) == 0u) return RPC_HOME;   /* 設定を変えている途中 */
    const uint32_t seq = nc->cfg_seq;
    const int st = start(nc, a);
    if (st == RPC_HOME || (away && st != RPC_ASYNC && !nfs_export_rd_ok(seq))) return RPC_HOME;   /* 失敗の答えも、変わりかけの表で決めない */
    s_st.calls[nc->proc]++;
    return st;
}

rpc_program_t g_nfs3_program = { NFS_PROG, 3u, 3u, "nfs", nfs3_dispatch, 0, 1 };



/* 段階 12: プロトコルを像へ戻した後の立て直し(書きの検証子を変え、確定していない書きを客に出し直させる)*/
void nfs3_reboot(void) { s_verf = osal_wallclock_ns(); nfs_export_edit_reset(); }

int nfs3_init(void)
{
    s_verf = osal_wallclock_ns();
    if (rpc_find_program(NFS_PROG) == NULL && rpc_register(&g_nfs3_program) != 0) return -1;
    if (rpcb_add(NFS_PROG, 3u, RPC_XPRT_TCP, NFS_PORT, "superuser") != 0) return -1;
    return mount3_init();
}

void nfs3_show(void)
{
    nfs3_st_t t;
    kmemset(&t, 0, sizeof(t));
    for (unsigned c = 0; c < smp_ncores(); c++)
        for (uint32_t k = 0; k < sizeof(t) / 8u; k++) {
            const uint64_t v = ((const uint64_t *)(const void *)&s_stc[c])[k];
            uint64_t *const d = &((uint64_t *)(void *)&t)[k];
            if (k * 8u >= offsetof(nfs3_st_t, last_err) && k * 8u < offsetof(nfs3_st_t, last_err) + sizeof(t.last_err)) { if (v) *d = v; }
            else *d += v;
        }
    for (unsigned i = 0; i < NFSPROC3_NPROC; i++) {
        if (!t.calls[i]) continue;
        osal_log(OSAL_LOG_INFO, "nfs3: %-12s %8llu 回、失敗 %llu(最後 %llu)\n", s_pname[i], (unsigned long long)t.calls[i],
                 (unsigned long long)t.errs[i], (unsigned long long)t.last_err[i]);
    }
    osal_log(OSAL_LOG_INFO, "nfs3: 読んだ %llu バイト、書いた %llu バイト、READDIR の FS 操作 %llu、出せなかった操作 %llu、"
             "write verifier %llx\n", (unsigned long long)t.bytes_read, (unsigned long long)t.bytes_written,
             (unsigned long long)t.readdir_ops, (unsigned long long)t.submit_fail, (unsigned long long)s_verf);
    nfs_export_show();
}

void nfs3_stat_clear(void) { kmemset(s_stc, 0, sizeof(s_stc)); }
