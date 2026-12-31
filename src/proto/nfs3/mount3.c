/*=================================================================
 * MOUNT(RFC 1813 付録 I = v3。v1 の形も同じ手続きで答える)。プログラム 100005、TCP / UDP の 20048。
 *
 *   NULL / MNT(登録したエクスポートのパスか、その下のディレクトリ。接続元が許されていなければ ACCES)/ DUMP(空。
 *   誰が mount しているかは覚えない)/ UMNT(何もしない)/ UMNTALL(何もしない)/ EXPORT(エクスポートと許す接続元の並び)
 *   v1 / v2 の MNT は fhstatus(状態 + 32 バイトの固定のハンドル。ハンドルはちょうど 32 バイト)。
 * エクスポートの根はその場で答える(根のハンドルは登録のときに決めてある)。下のディレクトリ("/ufs/a/b")は knfsd の
 * mountd と同じく渡す: FS の LOOKUP を 1 段ずつ root の権限で出して辿り、後で答える(TCP だけ。UDP は NOENT)。
 * ".." と "." の段は辿らない(エクスポートの外へ出さない。knfsd は realpath してから外なら拒む)。
 * ===============================================================*/
#include "nfs3.h"
#include "rpcbind.h"
#include "klib.h"
#include "osal.h"

enum { MOUNTPROC_NULL = 0, MOUNTPROC_MNT = 1, MOUNTPROC_DUMP = 2, MOUNTPROC_UMNT = 3, MOUNTPROC_UMNTALL = 4,
       MOUNTPROC_EXPORT = 5 };
enum { MNT3_OK = 0, MNT3ERR_PERM = 1, MNT3ERR_NOENT = 2, MNT3ERR_ACCES = 13, MNT3ERR_NAMETOOLONG = 63 };
enum { MNT3ERR_NOTDIR = 20, MNT3ERR_IO = 5 };
#define MNTPATHLEN 1024u

/* 下のディレクトリを辿る間の状態(rpc_call_t の proc の中)*/
typedef struct {
    vfs_op_t      op;
    rpc_call_t   *call;
    const nfs_export_t *exp;
    uint32_t      exp_gen;
    uint32_t      pos, len;      /* path の中の次の段の位置 */
    char          name[256];
    char          path[MNTPATHLEN + 1u];
} mnt_walk_t;
_Static_assert(sizeof(mnt_walk_t) <= RPC_CALL_PROC_BYTES, "mnt_walk_t は rpc_call_t の proc に入ること");

/* EXPORT の一覧を区切って書く間の状態(段階 17.2: 4,096 個で約 200 KiB)*/
typedef struct {
    vfs_op_t      op;
    rpc_call_t   *call;
    uint32_t      id, bytes;     /* 見た番号、応答の大きさ(初めの 1 回りで数える)*/
    int           put;           /* 0 = 数えている、1 = 書いている */
} exp_walk_t;
_Static_assert(sizeof(exp_walk_t) <= RPC_CALL_PROC_BYTES, "exp_walk_t は rpc_call_t の proc に入ること");
#define EXP_STEP 64u             /* 1 step で見るエクスポート */

static uint32_t s_mnt, s_mnt_ok, s_mnt_denied, s_mnt_noent, s_export, s_umnt;

static void put_group(xdr_enc_t *e, const nfs_client_rule_t *r)
{
    char b[64];
    if (r->prefix == 0) kstrlcpy(b, "*", sizeof(b));
    else if (r->addr.family == NETADDR_V4)
        ksnprintf(b, sizeof(b), "%u.%u.%u.%u/%u", r->addr.a[0], r->addr.a[1], r->addr.a[2], r->addr.a[3], r->prefix);
    else kstrlcpy(b, "(ipv6)", sizeof(b));
    xdr_put_bool(e, 1);
    xdr_put_string(e, b);
}

static uint32_t mnt_errno(int vfs)
{
    switch (vfs) {
    case VFS_ENOENT: return MNT3ERR_NOENT;
    case VFS_ENOTDIR: return MNT3ERR_NOTDIR;
    case VFS_EACCES: case VFS_EPERM: return MNT3ERR_ACCES;
    case VFS_ENAMETOOLONG: return MNT3ERR_NAMETOOLONG;
    default: return MNT3ERR_IO;
    }
}

static void mnt_reply_ok(xdr_enc_t *r, uint32_t vers, const nfs_export_t *x, const vfs_fh_t *fh)
{
    uint8_t b[NFS_FH_SIZE];
    nfs_fh_encode(b, x, fh);
    xdr_put_u32(r, MNT3_OK);
    if (vers >= 3u) {
        xdr_put_opaque(r, b, NFS_FH_SIZE);
        nfs_export_put_flavors(r, x);   /* auth_flavors<>(sec= の順。段階 14.3)*/
    } else {
        xdr_put_fixed(r, b, NFS_FH_SIZE);
    }
}

/* 次の段を出す。0 = 出した、1 = もう段が無い(w->op.out_fh か根が答え)。"." と空の段は飛ばす。".." は -1 */
static void mnt_walk_done(vfs_op_t *op);
static int mnt_walk_next(mnt_walk_t *w)
{
    while (w->pos < w->len && w->path[w->pos] == '/') w->pos++;
    if (w->pos >= w->len) return 1;
    uint32_t e = w->pos;
    while (e < w->len && w->path[e] != '/') e++;
    const uint32_t n = e - w->pos;
    if (n == 1u && w->path[w->pos] == '.') { w->pos = e; return mnt_walk_next(w); }
    if (n == 2u && w->path[w->pos] == '.' && w->path[w->pos + 1u] == '.') return -1;
    if (n >= sizeof(w->name)) return -2;
    kmemcpy(w->name, &w->path[w->pos], n);
    w->name[n] = 0;
    w->pos = e;
    const vfs_fh_t dir = w->op.out_fh;
    kmemset(&w->op, 0, sizeof(w->op));
    w->op.type = VFS_OP_LOOKUP;
    w->op.fh = dir;
    w->op.name = w->name;
    w->op.cred = NULL;               /* mountd は root で辿る */
    w->op.done = mnt_walk_done;
    w->op.ctx = w;
    if (vfs_submit(w->exp->fs, &w->op) != 0) return -3;
    return 0;
}

static void mnt_walk_finish(mnt_walk_t *w, uint32_t st)
{
    xdr_enc_t *r = &w->call->enc;
    if (st == MNT3_OK && nfs_export_get_gen(w->exp->id, w->exp_gen) != w->exp) st = MNT3ERR_NOENT;   /* 辿る間に消えた */
    if (st == MNT3_OK) { s_mnt_ok++; mnt_reply_ok(r, w->call->ctx.vers, w->exp, &w->op.out_fh); }
    else { xdr_put_u32(r, st); if (st == MNT3ERR_NOENT) s_mnt_noent++; }
    if (st == MNT3_OK) osal_log(OSAL_LOG_INFO, "mount: %s を v%u で渡した\n", w->path, w->call->ctx.vers);
    rpc_call_finish(w->call, RPC_SUCCESS);
}

static void mnt_walk_step(mnt_walk_t *w)
{
    const int k = mnt_walk_next(w);
    if (k == 0) return;
    if (k == 1) mnt_walk_finish(w, MNT3_OK);
    else if (k == -1) mnt_walk_finish(w, MNT3ERR_ACCES);
    else if (k == -2) mnt_walk_finish(w, MNT3ERR_NAMETOOLONG);
    else mnt_walk_finish(w, MNT3ERR_IO);
}

static void mnt_walk_done(vfs_op_t *op)
{
    mnt_walk_t *w = (mnt_walk_t *)op->ctx;
    if (op->status != VFS_OK) { mnt_walk_finish(w, mnt_errno(op->status)); return; }
    if (op->attr.type != VFS_DIR) { mnt_walk_finish(w, MNT3ERR_NOTDIR); return; }
    mnt_walk_step(w);
}

/* path がエクスポートの下なら、そのエクスポートと残りの位置を返す。公開する名前は 1 段なので、初めの段だけで決まる */
static const nfs_export_t *export_under(const char *path, uint32_t n, uint32_t *rest)
{
    char top[NFS_EXPORT_PATH];
    uint32_t m = 1;
    while (m < n && path[m] != '/') m++;
    *rest = 0;
    if (n == 0 || path[0] != '/' || m >= n || m >= sizeof(top)) return NULL;
    kmemcpy(top, path, m);
    top[m] = 0;
    *rest = m;
    return nfs_export_find(top);
}

static void put_export(xdr_enc_t *r, const nfs_export_t *x)
{
    xdr_put_bool(r, 1);
    xdr_put_string(r, x->path);
    for (uint32_t k = 0; k < x->nclients; k++) put_group(r, &x->clients[k]);
    xdr_put_bool(r, 0);
}

/* 一覧を EXP_STEP 個ずつ進める。1 = 済んだ(*st = RPC_*)、0 = FS の GETATTR を 1 つ出して譲った(完了で続ける)*/
static void exp_walk_done(vfs_op_t *op);
static int exp_walk(exp_walk_t *w, int *st)
{
    xdr_enc_t *r = &w->call->enc;
    *st = RPC_SUCCESS;
    for (;;) {
        for (uint32_t k = 0; k < EXP_STEP; k++) {
            const uint32_t id = nfs_export_next(w->id);
            if (id == 0) {
                if (w->put) { xdr_put_bool(r, 0); return 1; }
                if (rpc_call_grow(w->call, r->len + w->bytes + 8u) != 0) { *st = RPC_SYSTEM_ERR; return 1; }
                w->put = 1;
                w->id = 0;
                continue;
            }
            const nfs_export_t *x = nfs_export_get(id);
            w->id = id;
            if (w->put) put_export(r, x);
            else w->bytes += 12u + XDR_PAD4((uint32_t)kstrnlen(x->path, NFS_EXPORT_PATH)) + x->nclients * 28u;
        }
        const nfs_export_t *x = nfs_export_get(w->id);
        if (x == NULL) continue;
        kmemset(&w->op, 0, sizeof(w->op));
        w->op.type = VFS_OP_GETATTR;
        w->op.fh = x->root;
        w->op.done = exp_walk_done;
        w->op.ctx = w;
        if (vfs_submit(x->fs, &w->op) == 0) return 0;
    }
}
static void exp_walk_done(vfs_op_t *op)
{
    exp_walk_t *w = (exp_walk_t *)op->ctx;
    int st;
    if (exp_walk(w, &st)) rpc_call_finish(w->call, st);
}

static int mount3_dispatch(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r)
{
    switch (ctx->proc) {
    case MOUNTPROC_NULL:
        return RPC_SUCCESS;
    case MOUNTPROC_MNT: {
        char path[MNTPATHLEN + 1u];
        const uint8_t *p;
        const uint32_t n = xdr_get_opaque(a, &p, MNTPATHLEN);
        if (a->err) return RPC_GARBAGE_ARGS;
        kmemcpy(path, p, n);
        path[n] = 0;
        s_mnt++;
        const nfs_export_t *x = nfs_export_find(path);
        uint32_t rest = 0;
        if (x == NULL) x = export_under(path, n, &rest);
        uint32_t st = MNT3_OK;
        if (x == NULL) { st = MNT3ERR_NOENT; s_mnt_noent++; }
        else if (!nfs_export_client_ok(x, &ctx->remote)) { st = MNT3ERR_ACCES; s_mnt_denied++; }
        else if (rest != 0 && ctx->call == NULL) { st = MNT3ERR_NOENT; s_mnt_noent++; }
        if (st != MNT3_OK) { xdr_put_u32(r, st); return RPC_SUCCESS; }
        if (rest != 0) {   /* 下のディレクトリ: 辿ってから答える */
            mnt_walk_t *w = (mnt_walk_t *)(void *)ctx->call->proc;
            kmemset(&w->op, 0, sizeof(w->op));
            w->call = ctx->call;
            w->exp = x;
            w->exp_gen = x->gen;
            w->op.out_fh = x->root;
            kmemcpy(w->path, path, n + 1u);
            w->pos = rest;
            w->len = n;
            const int k = mnt_walk_next(w);
            if (k == 0) return RPC_ASYNC;
            if (k != 1) {   /* k == 1: "." だけ = 根 */
                xdr_put_u32(r, k == -1 ? MNT3ERR_ACCES : k == -2 ? MNT3ERR_NAMETOOLONG : MNT3ERR_IO);
                return RPC_SUCCESS;
            }
        }
        s_mnt_ok++;
        mnt_reply_ok(r, ctx->vers, x, &x->root);
        osal_log(OSAL_LOG_INFO, "mount: %s を v%u で渡した\n", path, ctx->vers);
        return RPC_SUCCESS;
    }
    case MOUNTPROC_DUMP:
        xdr_put_bool(r, 0);
        return RPC_SUCCESS;
    case MOUNTPROC_UMNT: {
        const uint8_t *p;
        (void)xdr_get_opaque(a, &p, MNTPATHLEN);
        if (a->err) return RPC_GARBAGE_ARGS;
        s_umnt++;
        return RPC_SUCCESS;
    }
    case MOUNTPROC_UMNTALL:
        return RPC_SUCCESS;
    case MOUNTPROC_EXPORT:
        s_export++;
        if (ctx->call == NULL) {   /* UDP: 応答は 1 つの datagram なので、入らなければ誤りで答える(客は TCP で聞く)*/
            if (nfs_export_count() > EXP_STEP) return RPC_SYSTEM_ERR;
            for (uint32_t id = 0; (id = nfs_export_next(id)) != 0;) put_export(r, nfs_export_get(id));
            xdr_put_bool(r, 0);
            return r->err ? RPC_SYSTEM_ERR : RPC_SUCCESS;
        }
        {
            exp_walk_t *w = (exp_walk_t *)(void *)ctx->call->proc;
            int st;
            kmemset(w, 0, sizeof(*w));
            w->call = ctx->call;
            return exp_walk(w, &st) ? st : RPC_ASYNC;
        }
    default:
        return RPC_PROC_UNAVAIL;
    }
}

const rpc_program_t g_mount3_program = { MOUNT_PROG, 1u, 3u, "mountd", mount3_dispatch, 0, 0 };

int mount3_init(void)
{
    if (rpc_find_program(MOUNT_PROG) == NULL && rpc_register(&g_mount3_program) != 0) return -1;
    int rc = 0;
    for (uint32_t v = 1; v <= 3u; v++) {
        rc |= rpcb_add(MOUNT_PROG, v, RPC_XPRT_UDP, MOUNT_PORT, "superuser");
        rc |= rpcb_add(MOUNT_PROG, v, RPC_XPRT_TCP, MOUNT_PORT, "superuser");
    }
    return rc;
}

void mount3_show(void)
{
    osal_log(OSAL_LOG_INFO, "mount: MNT %u(渡した %u、無いパス %u、許さない接続元 %u)、UMNT %u、EXPORT %u\n", s_mnt, s_mnt_ok,
             s_mnt_noent, s_mnt_denied, s_umnt, s_export);
}
