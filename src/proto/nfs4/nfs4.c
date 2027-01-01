/*=================================================================
 * NFSv4.1 / v4.2 の COMPOUND と各操作(段階 5)。説明は nfs4.h。
 *
 * COMPOUND の進み方: 引数の頭(tag, minorversion, 操作の数)を読み、応答の頭を書き、操作を 1 つずつ読んで行う。
 * FS を要る操作は vfs_submit() して RPC_ASYNC で返り、FS の完了(op_done)から続き(c->cont)を呼んで次の操作へ進む。
 * 操作が失敗したらそこで止め、それまでの結果と止めた操作の結果を返す(RFC 8881 16.2.3)。
 * 状態の約束(先頭の SEQUENCE、スロット、応答のキャッシュ)は SEQUENCE と finish() が見る。
 * 1 つの呼び出しの状態(n4c_t)は rpc_call_t の proc の中に置く。
 *
 * 動かすコア(段階 29.5c、vfs_part.h): 接続を受けたコアが最後まで進める。状態に触る間は区間の中で、state はファイルの区画のロックを
 * 持って触る(with_file)。次のものはプロトコルのコアへ渡し、そこで最後まで進める(advance が見て、操作か続きを始めからやり直す):
 *   - client とセッションを変える操作(op_excl)と、lease の切れた client を捨てる衝突: 独占の中で行う
 *   - delegation の呼び戻し・取り消し・CB_GETATTR(back channel を使うので)
 *   - どのコアからも操作を出せる FS でないもの(相手のコントローラが所有者の FS、ノードが 1 つの FS)
 * ===============================================================*/
#include "vfs_undo.h"   /* 一番初めに(書き込みの記録。段階 29.6a)*/
#include "nfs4_int.h"
#include "vfs_part.h"
#include "rpc_svc.h"
#include "nfs3.h"
#include "vfs_share.h"
#include "rpcbind.h"
#include "klib.h"
#include "osal.h"
#include "job.h"

enum { N4_DONE = 0, N4_ASYNC = 1, N4_MOVE = 2 };   /* N4_MOVE = プロトコルのコアへ渡す(advance だけが返す)*/
enum { AT_NEXT = 0, AT_OP, AT_CONT };             /* 進める所: 次の操作 / いまの操作の始め / FS の完了の続き */

typedef struct {
    int      valid;
    int      pseudo;
    uint32_t exp_id, exp_gen;   /* エクスポートの番号と足した回 */
    vfs_fh_t fh;
} n4fh_t;

typedef struct n4c {
    vfs_op_t      op;
    vfs_cred_t    cred;
    rpc_call_t   *call;
    xdr_dec_t     d;
    uint32_t      minor, nops, opi, opnum;
    uint32_t      opst;            /* いまの操作の状態 */
    uint32_t      st_pos, cnt_pos, op_pos;
    uint32_t      reqlen;
    n4fh_t        cur, saved;
    nfs4_stateid_t cur_sid, saved_sid;
    int           cur_sid_valid, saved_sid_valid;
    int           sess, slot, cachethis, replayed;
    int           finished;
    int           redo;            /* 渡した先で進める所(AT_*)*/
    uint64_t      dup_t;           /* 処理中のスロットへの再送として待たせた時刻(0 = 待たせていない)*/
    int           dup_end;         /* 待たせたが、元の要求が終わらなかった */
    uint8_t      *dup_busy;        /* 見ているスロットの印 */
    uint32_t      sess_gen;        /* sess の世代 */
    uint32_t      o_ref;           /* OPEN: 所有者に聞いている間持っている open-owner + 1 */
    xdr_dec_t     d0;              /* いまの操作の引数の頭 */
    uint32_t      seqid;
    uint32_t      maxresp, maxresp_cached, maxops;
    int         (*cont)(struct n4c *c);
    int           phase;
    /* 操作ごとの作業 */
    uint32_t      bm[FATTR4_WORDS], sset[FATTR4_WORDS];
    vfs_sattr_t   sa;
    vfs_attr_t    attr, dattr;
    vfs_fsstat_t  fsst;
    int           have_fsst;
    int           have_acl;        /* GETATTR: 引いた ACL が scratch にある / SETATTR: 置く ACL が scratch にある */
    uint32_t      nacl;
    vfs_wcc_t     pre, pre2;
    uint64_t      u64a, u64b;
    uint32_t      u32a, u32b, u32c, u32d, u32e;
    const uint8_t *vp;            /* VERIFY / NVERIFY の attrlist(区切り O: 2 片をまたぐと要求の枠の置き場へ集めるので、位置でなく指す)*/
    nfs4_stateid_t sid;
    uint32_t      data_pos;
    char          name[256];
    char          name2[256];
    /* OPEN */
    uint32_t      o_access, o_deny, o_type, o_how, o_claim, o_ownerlen, o_created;
    uint32_t      o_share;        /* 段階 13.3: 所有者が共有の予約を認めた(0 = まだ聞いていない、1 = 認めた)*/
    uint32_t      o_dlg;          /* 段階 13.3: 所有者が相方の客(自分の客)へ渡すのを認めた delegation の種類(0 = 渡さない)*/
    const uint8_t *o_owner;
    uint8_t       o_verf[NFS4_VERIFIER];
    vfs_fh_t      o_dir;
} n4c_t;
_Static_assert(sizeof(n4c_t) <= RPC_CALL_PROC_BYTES, "n4c_t は rpc_call_t の proc に入ること");

/* 統計(コアごと)*/
typedef struct {
    uint64_t compounds, ops[OP_MAX_], errs[OP_MAX_], last_err[OP_MAX_];
    uint64_t replays, uncached_replays, minor_mismatch, submit_fail, cache_too_big, moved, moved_excl, refused, excl, lost, dup_wait, dup_late;
} __attribute__((aligned(64))) n4_st_t;
static n4_st_t s_stc[SMP_MAX_CORES];
#define s_st (s_stc[smp_core_index()])
#define A_GET(v) __atomic_load_n(&(v), __ATOMIC_RELAXED)
#define A_INC(v) (void)__atomic_fetch_add(&(v), 1u, __ATOMIC_RELAXED)
static job_t *s_job;

/* ---- 小物 ---- */
static xdr_enc_t *E(n4c_t *c) { return &c->call->enc; }
/* プロトコルのコアでないコアで進めているか。c = NULL は相方・FS からの問い合わせで、いつもプロトコルのコア */
static int away(const n4c_t *c) { return c != NULL && c->call->away == RPC_AWAY; }
/* SEQUENCE で決まったセッション(無い・間に捨てられたなら NULL)*/
static n4_session_t *cur_sess(const n4c_t *c)
{
    return c->sess >= 0 && g_n4_session[c->sess].in_use && g_n4_ses_gen[c->sess] == c->sess_gen ? &g_n4_session[c->sess] : NULL;
}
/* いまのファイルの区画のロックを持って行う */
static int with_file(n4c_t *c, int (*fn)(n4c_t *c))
{
    const vfs_lkey_t k = { c->cur.fh.fsid, c->cur.fh.ino };
    const uint32_t p = vpart_flock(&k);
    const int r = fn(c);
    vpart_funlock(p);
    return r;
}

static uint32_t err4(int v)
{
    switch (v) {
    case VFS_OK: return NFS4_OK;
    case VFS_EPERM: return NFS4ERR_PERM;
    case VFS_ENOENT: return NFS4ERR_NOENT;
    case VFS_EIO: return NFS4ERR_IO;
    case VFS_EACCES: return NFS4ERR_ACCESS;
    case VFS_EEXIST: return NFS4ERR_EXIST;
    case VFS_EXDEV: return NFS4ERR_XDEV;
    case VFS_ENOTDIR: return NFS4ERR_NOTDIR;
    case VFS_EISDIR: return NFS4ERR_ISDIR;
    case VFS_EINVAL: return NFS4ERR_INVAL;
    case VFS_EFBIG: return NFS4ERR_FBIG;
    case VFS_ENOSPC: return NFS4ERR_NOSPC;
    case VFS_EROFS: return NFS4ERR_ROFS;
    case VFS_EMLINK: return NFS4ERR_MLINK;
    case VFS_ENAMETOOLONG: return NFS4ERR_NAMETOOLONG;
    case VFS_ENOTEMPTY: return NFS4ERR_NOTEMPTY;
    case VFS_ESTALE: return NFS4ERR_STALE;
    case VFS_ENOTSUP: return NFS4ERR_NOTSUPP;
    case VFS_EBUSY: return NFS4ERR_DELAY;
    case VFS_EBADTYPE: return NFS4ERR_BADTYPE;
    case VFS_ENODATA: return NFS4ERR_NOXATTR;
    case VFS_ENXIO: return NFS4ERR_NXIO;
    case VFS_E2BIG: case VFS_ERANGE: return NFS4ERR_XATTR2BIG;
    default: return NFS4ERR_SERVERFAULT;
    }
}

/* 操作の結果: 状態を書く(体は呼び出し側がこの後に書く)。done_err は体を書かずに終える */
static int done(n4c_t *c, uint32_t st)
{
    xdr_patch_u32(E(c), c->op_pos, st);
    c->opst = st;
    return N4_DONE;
}

static int done_err(n4c_t *c, uint32_t st)
{
    E(c)->len = c->op_pos + 4u;
    return done(c, st);
}

static const nfs_export_t *exp_of(const n4fh_t *f) { return f->pseudo ? NULL : nfs_export_get_gen(f->exp_id, f->exp_gen); }

static void make_cred(n4c_t *c, const nfs_export_t *x)
{
    const rpc_cred_t *rc = &c->call->ctx.cred;
    vfs_cred_t *v = &c->cred;
    kmemset(v, 0, sizeof(*v));
    const uint32_t au = x ? x->anon_uid : 65534u, ag = x ? x->anon_gid : 65534u;
    if (rpc_cred_ids(rc)) {
        v->uid = rc->uid;
        v->gid = rc->gid;
        v->ngids = rc->ngids > VFS_CRED_GIDS ? VFS_CRED_GIDS : rc->ngids;
        for (uint32_t i = 0; i < v->ngids; i++) v->gids[i] = rc->gids[i];
    } else {
        v->uid = au;
        v->gid = ag;
    }
    if (x == NULL || x->root_squash) {
        if (v->uid == 0) v->uid = au;
        if (v->gid == 0) v->gid = ag;
        for (uint32_t i = 0; i < v->ngids; i++) if (v->gids[i] == 0) v->gids[i] = ag;
    }
}

static void op_done(vfs_op_t *op);
static void resume(n4c_t *c, int at);

/* FS へ出す。cont は完了の後の続き */
static int submit(n4c_t *c, int type, int (*cont)(n4c_t *c))
{
    const nfs_export_t *x = exp_of(&c->cur);
    if (x == NULL) return done_err(c, NFS4ERR_STALE);   /* 途中でエクスポートが消えた */
    vfs_op_t *op = &c->op;
    op->type = type;
    op->cred = &c->cred;
    op->done = op_done;
    op->ctx = c;
    c->cont = cont;
    /* 変えた人(段階 10): 持ち主の客自身の変更では、そのディレクトリの delegation を呼び戻さない */
    const n4_session_t *const ss = cur_sess(c);
    op->origin = ss ? ss->client + 1u : 0u;
    /* any_core は操作の始めに見てある(at_any_core)。間に変わったら、客に出し直させる */
    if ((away(c) && !vfs_any_core(x->fs)) || vfs_submit(x->fs, op) != 0) { s_st.submit_fail++; return done_err(c, NFS4ERR_DELAY); }
    return N4_ASYNC;
}

static void op_reset(n4c_t *c) { kmemset(&c->op, 0, sizeof(c->op)); }

static void op_done(vfs_op_t *op) { resume((n4c_t *)op->ctx, AT_CONT); }

/* ---- ハンドル ---- */
static void pseudo_fh_bytes(uint8_t out[NFS_FH_SIZE])
{
    kmemset(out, 0, NFS_FH_SIZE);
    kst_be32(out, NFS_FH_MAGIC);
    out[4] = NFS_FH_VERSION;
    out[5] = 0;          /* エクスポートの番号 0 = 擬似の根 */
    out[23] = 1;         /* ino 1 */
    out[31] = 1;         /* 世代 1 */
}

static void fh_bytes(const n4fh_t *f, uint8_t out[NFS_FH_SIZE])
{
    if (f->pseudo) { pseudo_fh_bytes(out); return; }
    nfs_fh_encode(out, exp_of(f), &f->fh);
}

/* 0 / NFS4ERR_BADHANDLE / NFS4ERR_STALE / NFS4ERR_ACCESS */
static uint32_t fh_parse(n4c_t *c, const uint8_t *p, uint32_t n, n4fh_t *f)
{
    uint8_t ps[NFS_FH_SIZE];
    pseudo_fh_bytes(ps);
    if (n == NFS_FH_SIZE && kmemcmp(p, ps, NFS_FH_SIZE) == 0) {
        kmemset(f, 0, sizeof(*f));
        f->valid = 1;
        f->pseudo = 1;
        return 0;
    }
    const nfs_export_t *x = NULL;
    vfs_fh_t fh;
    const int r = nfs_fh_decode(p, n, &x, &fh);
    if (r == -1) return NFS4ERR_BADHANDLE;
    if (r != 0) return NFS4ERR_STALE;
    if (!nfs_export_client_ok(x, &c->call->ctx.remote)) return NFS4ERR_ACCESS;
    /* xprtsec=tls のエクスポートのハンドルを TLS でない接続から: NFS4ERR_WRONGSEC(段階 8)。
     * RFC 8881 2.6.3.1.1 の「PUTFH の次が SECINFO なら PUTFH では断らない」はまだ見ていない(記録の残り)*/
    if (!nfs_export_sec_ok(x, &c->call->ctx)) return NFS4ERR_WRONGSEC;
    f->valid = 1;
    f->pseudo = 0;
    f->exp_id = x->id;
    f->exp_gen = x->gen;
    f->fh = fh;
    return 0;
}

static void pseudo_attr(vfs_attr_t *a)
{
    kmemset(a, 0, sizeof(*a));
    a->type = VFS_DIR;
    a->mode = 0555u;
    a->nlink = 2u;
    a->ino = 1u;
    a->change = g_n4_boot + nfs_export_cfg_gen();   /* 足す・消すと変わる(客が一覧を読み直す)*/
    a->size = 4096u;
}

/* 名前(component4)を読む。0 / NFS4ERR_* */
static uint32_t get_name(xdr_dec_t *d, char *out)
{
    const uint8_t *p;
    const uint32_t n = xdr_get_opaque(d, &p, 8192u);
    if (d->err) return NFS4ERR_BADXDR;
    if (n == 0) return NFS4ERR_INVAL;
    if (n > 255u) return NFS4ERR_NAMETOOLONG;
    for (uint32_t i = 0; i < n; i++) if (p[i] == '/' || p[i] == 0) return NFS4ERR_BADNAME;
    if ((n == 1 && p[0] == '.') || (n == 2 && p[0] == '.' && p[1] == '.')) return NFS4ERR_BADNAME;
    kmemcpy(out, p, n);
    out[n] = 0;
    return 0;
}

static void get_stateid(xdr_dec_t *d, nfs4_stateid_t *s)
{
    s->seqid = xdr_get_u32(d);
    const uint8_t *o = xdr_get_fixed(d, NFS4_OTHER);
    if (o) kmemcpy(s->other, o, NFS4_OTHER);
}

static void put_stateid(xdr_enc_t *e, const nfs4_stateid_t *s)
{
    xdr_put_u32(e, s->seqid);
    xdr_put_fixed(e, s->other, NFS4_OTHER);
}

static void put_cinfo(xdr_enc_t *e, uint64_t before, uint64_t after)
{
    xdr_put_bool(e, 1);
    xdr_put_u64(e, before);
    xdr_put_u64(e, after);
}

/* 「いまの stateid」(seqid 1、other 0。RFC 8881 16.2.3.1.2)を差し替える */
static uint32_t use_current(n4c_t *c, nfs4_stateid_t *s)
{
    int zero = 1;
    for (uint32_t i = 0; i < NFS4_OTHER; i++) if (s->other[i]) zero = 0;
    if (!zero || s->seqid != 1u) return 0;
    if (!c->cur_sid_valid) return NFS4ERR_BAD_STATEID;
    *s = c->cur_sid;
    return 0;
}

static void set_current(n4c_t *c, const nfs4_stateid_t *s) { c->cur_sid = *s; c->cur_sid_valid = 1; }

static n4_client_t *sess_client(n4c_t *c)
{
    const n4_session_t *const s = cur_sess(c);
    return s ? &g_n4_client[s->client] : NULL;
}

/* READ / WRITE / SETATTR(大きさ)の stateid を調べる。want = OPEN4_SHARE_ACCESS_READ / WRITE */
static uint32_t check_sid(n4c_t *c, nfs4_stateid_t *s, uint32_t want)   /* ファイルの区画のロックの中 */
{
    uint32_t st = use_current(c, s);
    if (st) return st;
    int bypass = 0;
    const vfs_lkey_t k = { c->cur.fh.fsid, c->cur.fh.ino };
    if (n4s_is_special(s, &bypass)) {
        if (bypass && want == OPEN4_SHARE_ACCESS_READ) return 0;
        /* 特別な stateid の I/O も、その向きを拒む open があれば LOCKED(knfsd と同じ)*/
        if (n4s_share_conflict(&k, want, 0, NULL)) return NFS4ERR_LOCKED;
        return 0;
    }
    n4_client_t *cl = sess_client(c);
    n4_state_t *ss;
    st = n4s_state_find(s, cl ? cl->clientid : 0, &ss);
    if (st) return st;
    if (ss->key.fsid != k.fsid || ss->key.ino != k.ino) return NFS4ERR_BAD_STATEID;
    if (ss->kind == N4S_DELEG) {
        if (ss->revoked) return NFS4ERR_DELEG_REVOKED;
        if (want == OPEN4_SHARE_ACCESS_WRITE && ss->dtype != 2u) return NFS4ERR_OPENMODE;
        return 0;
    }
    const n4_state_t *open = ss->kind == N4S_OPEN ? ss : &g_n4_state[ss->open];
    if (want == OPEN4_SHARE_ACCESS_WRITE && !(open->access & OPEN4_SHARE_ACCESS_WRITE)) return NFS4ERR_OPENMODE;
    if (want == OPEN4_SHARE_ACCESS_READ && !(open->access & OPEN4_SHARE_ACCESS_BOTH)) return NFS4ERR_OPENMODE;
    return 0;
}

static uint32_t check_stateid(n4c_t *c, nfs4_stateid_t *s, uint32_t want)
{
    const vfs_lkey_t k = { c->cur.fh.fsid, c->cur.fh.ino };
    const uint32_t p = vpart_flock(&k);
    const uint32_t st = check_sid(c, s, want);
    vpart_funlock(p);
    return st;
}

/* ---- 属性を返す: GETATTR / READDIR / VERIFY が使う ---- */
static void encode_attrs(n4c_t *c, const n4fh_t *f, const vfs_attr_t *a, const uint32_t req[FATTR4_WORDS])
{
    uint8_t fh[NFS_FH_SIZE];
    fh_bytes(f, fh);
    const n4_attrsrc_t src = { a, c->have_fsst ? &c->fsst : NULL, fh, NFS_FH_SIZE, f->pseudo, 0,
                               c->have_acl ? (const vfs_ace_t *)c->call->scratch : NULL, c->nacl, c->minor };
    n4a_encode(E(c), req, &src);
}

/* ================================================================
 * セッション・client の操作
 * ================================================================ */
enum { EXCHGID4_FLAG_SUPP_MOVED_REFER = 1u, EXCHGID4_FLAG_SUPP_MOVED_MIGR = 2u, EXCHGID4_FLAG_BIND_PRINC_STATEID = 0x100u,
       EXCHGID4_FLAG_USE_NON_PNFS = 0x10000u, EXCHGID4_FLAG_USE_PNFS_MDS = 0x20000u, EXCHGID4_FLAG_USE_PNFS_DS = 0x40000u,
       EXCHGID4_FLAG_MASK_PNFS = 0x70000u, EXCHGID4_FLAG_UPD_CONFIRMED_REC_A = 0x40000000u,
       EXCHGID4_FLAG_CONFIRMED_R = 0x80000000u };
#define EXCHGID4_FLAG_MASK_A (EXCHGID4_FLAG_SUPP_MOVED_REFER | EXCHGID4_FLAG_SUPP_MOVED_MIGR | \
                              EXCHGID4_FLAG_BIND_PRINC_STATEID | EXCHGID4_FLAG_MASK_PNFS | EXCHGID4_FLAG_UPD_CONFIRMED_REC_A)

static const char s_major[] = "ufs-nfs4-server";

static int op_exchange_id(n4c_t *c)
{
    xdr_dec_t *d = &c->d;
    const uint8_t *verf = xdr_get_fixed(d, NFS4_VERIFIER);
    const uint8_t *own;
    const uint32_t olen = xdr_get_opaque(d, &own, NFS4_OPAQUE_LIMIT);
    const uint32_t flags = xdr_get_u32(d);
    const uint32_t how = xdr_get_u32(d);
    if (how == 1u) {   /* SP4_MACH_CRED: must_enforce, must_allow */
        uint32_t b[FATTR4_WORDS];
        n4a_get_bitmap(d, b);
        n4a_get_bitmap(d, b);
    } else if (how == 2u) {
        return done_err(c, NFS4ERR_ENCR_ALG_UNSUPP);
    } else if (how != 0u) {
        return done_err(c, NFS4ERR_BADXDR);
    }
    const uint32_t nimpl = xdr_get_u32(d);
    if (nimpl > 1u) return done_err(c, NFS4ERR_BADXDR);
    for (uint32_t i = 0; i < nimpl; i++) {
        const uint8_t *s;
        (void)xdr_get_opaque(d, &s, NFS4_OPAQUE_LIMIT);
        (void)xdr_get_opaque(d, &s, NFS4_OPAQUE_LIMIT);
        (void)xdr_get_u64(d);
        (void)xdr_get_u32(d);
    }
    if (d->err || verf == NULL) return done_err(c, NFS4ERR_BADXDR);
    if (flags & ~EXCHGID4_FLAG_MASK_A) return done_err(c, NFS4ERR_INVAL);
    if (how == 1u) return done_err(c, NFS4ERR_INVAL);   /* MACH_CRED は RPCSEC_GSS だけ(AUTH_SYS では受けない)*/
    const rpc_cred_t *rc = &c->call->ctx.cred;
    const uint32_t uid = rpc_cred_ids(rc) ? rc->uid : 65534u;
    const uint32_t vs = n4s_vsrv_of(&c->call->ctx.local);
    n4_client_t *conf = n4s_client_by_owner(own, olen, 1, vs);
    n4_client_t *unconf = n4s_client_by_owner(own, olen, 0, vs);
    n4_client_t *cl = NULL;
    if (flags & EXCHGID4_FLAG_UPD_CONFIRMED_REC_A) {
        if (conf == NULL) return done_err(c, NFS4ERR_NOENT);
        if (kmemcmp(conf->verf, verf, NFS4_VERIFIER) != 0) return done_err(c, NFS4ERR_NOT_SAME);
        if (conf->uid != uid) return done_err(c, NFS4ERR_PERM);
        cl = conf;
    } else if (conf && kmemcmp(conf->verf, verf, NFS4_VERIFIER) == 0 && conf->uid == uid) {
        cl = conf;   /* 同じ client の繰り返し */
    } else {
        if (conf && conf->uid != uid && n4s_client_has_state(conf)) return done_err(c, NFS4ERR_CLID_INUSE);
        if (conf && conf->uid != uid) n4s_client_free(conf);   /* 別の principal で状態が無い: 古い記録を捨てる(case 3)*/
        if (unconf) n4s_client_free(unconf);
        cl = n4s_client_new();
        if (cl == NULL) return done_err(c, NFS4ERR_RESOURCE);
        kmemcpy(cl->verf, verf, NFS4_VERIFIER);
        n4s_client_set_owner(cl, own, olen, vs);   /* 持ち主の鎖と要約も(段階 10、PLAN.md 7.1 の区切り D)*/
        cl->uid = uid;
        cl->gid = rpc_cred_ids(rc) ? rc->gid : 65534u;
        cl->reclaim_ok = n4s_in_grace() && n4s_reclaimable(cl);
    }
    xdr_enc_t *e = E(c);
    xdr_put_u64(e, cl->clientid);
    xdr_put_u32(e, cl->seq);
    xdr_put_u32(e, EXCHGID4_FLAG_USE_NON_PNFS | (cl->confirmed ? EXCHGID4_FLAG_CONFIRMED_R : 0u));
    xdr_put_u32(e, 0);                         /* state_protect4_r: SP4_NONE */
    xdr_put_u64(e, 0);                         /* server_owner4.so_minor_id */
    /* 段階 13.4: 仮想サーバ 0 でなければ番号を付ける(客が 2 つの IP をまとめない)*/
    char maj[sizeof(s_major) + 4];
    kmemcpy(maj, s_major, sizeof(s_major) - 1u);
    uint32_t ml = sizeof(s_major) - 1u;
    if (vs) { maj[ml++] = '-'; maj[ml++] = (char)('0' + vs % 10u); }
    xdr_put_opaque(e, maj, ml);
    xdr_put_opaque(e, maj, ml);   /* server_scope */
    xdr_put_u32(e, 0);                         /* eir_server_impl_id<1>: 無し */
    return done(c, NFS4_OK);
}

/* callback_sec_parms4<> を読み、最初の AUTH_NONE / AUTH_SYS を覚える(RPCSEC_GSS は読み飛ばす)*/
typedef struct {
    uint32_t flavor, stamp, uid, gid, ngids, gids[16];
    char     machine[64];
    int      have;
} cbsec_t;

static int get_cb_sec(xdr_dec_t *d, cbsec_t *o)
{
    kmemset(o, 0, sizeof(*o));
    const uint32_t nsec = xdr_get_u32(d);
    if (nsec > 16u) return -1;
    for (uint32_t i = 0; i < nsec && !d->err; i++) {
        const uint32_t fl = xdr_get_u32(d);
        const uint8_t *s;
        if (fl == RPC_AUTH_SYS) {
            const uint32_t stamp = xdr_get_u32(d);
            const uint32_t ml = xdr_get_opaque(d, &s, 255u);
            const uint32_t uid = xdr_get_u32(d), gid = xdr_get_u32(d);
            const uint32_t ng = xdr_get_u32(d);
            if (ng > 16u) return -1;
            uint32_t g[16];
            for (uint32_t k = 0; k < ng; k++) g[k] = xdr_get_u32(d);
            if (!o->have && !d->err) {
                o->have = 1; o->flavor = RPC_AUTH_SYS; o->stamp = stamp; o->uid = uid; o->gid = gid; o->ngids = ng;
                for (uint32_t k = 0; k < ng; k++) o->gids[k] = g[k];
                const uint32_t n = ml < sizeof(o->machine) - 1u ? ml : (uint32_t)sizeof(o->machine) - 1u;
                kmemcpy(o->machine, s, n);
                o->machine[n] = 0;
            }
        } else if (fl == 6u) {   /* RPCSEC_GSS */
            (void)xdr_get_u32(d);
            (void)xdr_get_opaque(d, &s, NFS4_OPAQUE_LIMIT);
            (void)xdr_get_opaque(d, &s, NFS4_OPAQUE_LIMIT);
        } else if (fl == RPC_AUTH_NONE) {
            if (!o->have) { o->have = 1; o->flavor = RPC_AUTH_NONE; }
        } else return -1;
    }
    return d->err ? -1 : 0;
}

static void set_cb_sec(n4_session_t *s, const cbsec_t *o)
{
    s->cb_flavor = o->have ? o->flavor : RPC_AUTH_NONE;
    s->cb_stamp = o->stamp; s->cb_uid = o->uid; s->cb_gid = o->gid; s->cb_ngids = o->ngids;
    for (uint32_t k = 0; k < o->ngids; k++) s->cb_gids[k] = o->gids[k];
    kstrlcpy(s->cb_machine, o->machine, sizeof(s->cb_machine));
}

typedef struct { uint32_t pad, maxreq, maxresp, maxresp_cached, maxops, maxreqs; } chattr_t;

static int get_chattr(xdr_dec_t *d, chattr_t *a)
{
    a->pad = xdr_get_u32(d);
    a->maxreq = xdr_get_u32(d);
    a->maxresp = xdr_get_u32(d);
    a->maxresp_cached = xdr_get_u32(d);
    a->maxops = xdr_get_u32(d);
    a->maxreqs = xdr_get_u32(d);
    const uint32_t nird = xdr_get_u32(d);
    if (nird > 1u) { d->err = 1; return -1; }
    if (nird) (void)xdr_get_u32(d);
    return d->err ? -1 : 0;
}

static void put_chattr(xdr_enc_t *e, const chattr_t *a)
{
    xdr_put_u32(e, a->pad);
    xdr_put_u32(e, a->maxreq);
    xdr_put_u32(e, a->maxresp);
    xdr_put_u32(e, a->maxresp_cached);
    xdr_put_u32(e, a->maxops);
    xdr_put_u32(e, a->maxreqs);
    xdr_put_u32(e, 0);   /* rdma_ird: 無し */
}

static uint32_t umin(uint32_t a, uint32_t b) { return a < b ? a : b; }

static int op_create_session(n4c_t *c)
{
    xdr_dec_t *d = &c->d;
    const uint64_t clid = xdr_get_u64(d);
    const uint32_t seq = xdr_get_u32(d);
    uint32_t flags = xdr_get_u32(d);
    chattr_t fore, back;
    if (get_chattr(d, &fore) || get_chattr(d, &back)) return done_err(c, NFS4ERR_BADXDR);
    const uint32_t cbprog = xdr_get_u32(d);
    cbsec_t cbs;
    if (get_cb_sec(d, &cbs) || d->err) return done_err(c, NFS4ERR_BADXDR);
    n4_client_t *cl = n4s_client_by_id(clid);
    if (cl == NULL) return done_err(c, NFS4ERR_STALE_CLIENTID);
    const rpc_cred_t *rc = &c->call->ctx.cred;
    const uint32_t uid = rpc_cred_ids(rc) ? rc->uid : 65534u;
    if (!cl->confirmed && cl->uid != uid) return done_err(c, NFS4ERR_CLID_INUSE);   /* 確認の後は principal が変わってよい */
    xdr_enc_t *e = E(c);
    if (seq + 1u == cl->seq && cl->cs_len) {   /* 再送: 前の応答を返す */
        if (e->len + cl->cs_len > e->cap) return done_err(c, NFS4ERR_SERVERFAULT);
        kmemcpy(e->p + e->len, cl->cs_reply, cl->cs_len);
        e->len += cl->cs_len;
        return done(c, NFS4_OK);
    }
    if (seq != cl->seq) return done_err(c, NFS4ERR_SEQ_MISORDERED);
    if (flags & ~7u) return done_err(c, NFS4ERR_INVAL);   /* PERSIST / CONN_BACK_CHAN / CONN_RDMA のほかは無い */
    if (fore.maxreq < 128u || fore.maxresp < 96u) return done_err(c, NFS4ERR_TOOSMALL);
    if ((flags & 2u) || back.maxreqs) {
        /* back channel で CB_SEQUENCE + CB_RECALL が入らない大きさは TOOSMALL(knfsd の check_backchannel_attrs)*/
        if (back.maxreq < 256u || back.maxresp < 64u || back.maxops < 2u || back.maxreqs == 0) return done_err(c, NFS4ERR_TOOSMALL);
    }
    n4_session_t *s = n4s_session_new(n4s_client_index(cl));
    if (s == NULL) return done_err(c, NFS4ERR_NOSPC);
    if (!cl->confirmed) {
        /* 同じ持ち主の前の確認済みの記録(客が起動し直した)は、ここで捨てる */
        n4_client_t *old = n4s_client_by_owner(cl->owner, cl->ownerlen, 1, cl->vsrv);
        if (old && old != cl) n4s_client_free(old);
        cl->confirmed = 1;
    }
    chattr_t f;
    f.pad = 0;
    f.maxreq = umin(fore.maxreq, NFS4_MAX_REQ);
    f.maxresp = umin(fore.maxresp, NFS4_MAX_RESP);
    f.maxresp_cached = umin(fore.maxresp_cached, NFS4_CACHE_MAX);
    f.maxops = umin(fore.maxops, NFS4_MAX_OPS);
    f.maxreqs = umin(fore.maxreqs == 0 ? 1u : fore.maxreqs, NFS4_SLOTS);
    chattr_t b = back;
    b.pad = 0;
    if (b.maxreqs == 0) b.maxreqs = 1;
    s->nslots = f.maxreqs;
    s->maxops = f.maxops;
    s->maxreq = f.maxreq;
    s->maxresp = f.maxresp;
    s->maxresp_cached = f.maxresp_cached;
    flags &= 2u;   /* PERSIST / CONN_RDMA は無し、CONN_BACK_CHAN はそのまま */
    s->flags = flags;
    s->cb_prog = cbprog;
    s->minor = c->minor;
    set_cb_sec(s, &cbs);
    if (flags & 2u) s->back_conn = c->call->ctx.conn_id;   /* この接続を back channel にする */
    const uint32_t start = e->len;
    xdr_put_fixed(e, s->id, NFS4_SESSIONID);
    xdr_put_u32(e, seq);
    xdr_put_u32(e, flags);
    put_chattr(e, &f);
    put_chattr(e, &b);
    const uint32_t n = e->len - start;
    if (n <= sizeof(cl->cs_reply)) { kmemcpy(cl->cs_reply, e->p + start, n); cl->cs_len = n; }
    cl->seq++;
    n4s_renew(cl);
    return done(c, NFS4_OK);
}

static int op_destroy_session(n4c_t *c)
{
    const uint8_t *id = xdr_get_fixed(&c->d, NFS4_SESSIONID);
    if (c->d.err || id == NULL) return done_err(c, NFS4ERR_BADXDR);
    n4_session_t *s = n4s_session_by_id(id);
    if (s == NULL) return done_err(c, NFS4ERR_BADSESSION);
    if (c->sess >= 0 && s == &g_n4_session[c->sess]) {
        /* 自分の session を壊すのは COMPOUND の最後の操作だけ(RFC 8881 18.37.3)*/
        if (c->opi != c->nops) return done_err(c, NFS4ERR_NOT_ONLY_OP);
        c->sess = -1;
    }
    n4s_session_free(s);
    return done(c, NFS4_OK);
}

static int op_destroy_clientid(n4c_t *c)
{
    const uint64_t id = xdr_get_u64(&c->d);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    n4_client_t *cl = n4s_client_by_id(id);
    if (cl == NULL) return done_err(c, NFS4ERR_STALE_CLIENTID);
    if (n4s_client_sessions(cl) || n4s_client_has_state(cl)) return done_err(c, NFS4ERR_CLIENTID_BUSY);
    n4s_client_free(cl);
    return done(c, NFS4_OK);
}

static int op_bind_conn(n4c_t *c)
{
    const uint8_t *id = xdr_get_fixed(&c->d, NFS4_SESSIONID);
    uint32_t dir = xdr_get_u32(&c->d);
    (void)xdr_get_bool(&c->d);
    if (c->d.err || id == NULL) return done_err(c, NFS4ERR_BADXDR);
    n4_session_t *s = n4s_session_by_id(id);
    if (s == NULL) return done_err(c, NFS4ERR_BADSESSION);
    /* CDFC4_FORE 1 / BACK 2 / FORE_OR_BOTH 3 / BACK_OR_BOTH 7 -> CDFS4_FORE 1 / BACK 2 / BOTH 3 */
    if (dir == 3u || dir == 7u) dir = 3u;
    else if (dir != 1u && dir != 2u) return done_err(c, NFS4ERR_INVAL);
    if (dir & 2u) s->back_conn = c->call->ctx.conn_id;
    xdr_put_fixed(E(c), s->id, NFS4_SESSIONID);
    xdr_put_u32(E(c), dir);
    xdr_put_bool(E(c), 0);
    return done(c, NFS4_OK);
}

static int op_reclaim_complete(n4c_t *c)
{
    const int one_fs = xdr_get_bool(&c->d);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    n4_client_t *cl = sess_client(c);
    if (cl == NULL) return done_err(c, NFS4ERR_OP_NOT_IN_SESSION);
    if (one_fs) return done(c, c->cur.valid ? NFS4_OK : NFS4ERR_NOFILEHANDLE);   /* FS ごとの完了は扱わない(knfsd と同じ)*/
    if (cl->reclaim_done) return done_err(c, NFS4ERR_COMPLETE_ALREADY);
    cl->reclaim_done = 1;
    n4s_record(cl);   /* 安定記憶へ(応答の前に RPC が確定する。段階 6)*/
    return done(c, NFS4_OK);
}

/* SEQUENCE の続き: スロットを取ってある。新しい要求なら c->slot を入れる(finish が返す)*/
static int seq_slot(n4c_t *c, n4_session_t *s, n4_slot_t *sl, uint32_t seq, uint32_t slot, int cachethis)
{
    xdr_dec_t *d = &c->d;
    n4_client_t *cl = &g_n4_client[s->client];
    xdr_enc_t *e = E(c);
    if (seq == sl->seqid && sl->seqid != 0) {   /* 再送 */
        if (sl->cached == 2u && n4s_rc_data(sl) != NULL) {
            /* 前の応答をそのまま(COMPOUND の頭から)返す */
            s_st.replays++;
            if (c->st_pos + sl->len > e->cap) return done_err(c, NFS4ERR_SERVERFAULT);
            kmemcpy(e->p + c->st_pos, n4s_rc_data(sl), sl->len);
            e->len = c->st_pos + sl->len;
            c->replayed = 1;
            return N4_DONE;
        }
        s_st.uncached_replays++;
        c->sess = -1;   /* キャッシュに触らない */
        xdr_put_fixed(e, s->id, NFS4_SESSIONID);
        xdr_put_u32(e, seq);
        xdr_put_u32(e, slot);
        xdr_put_u32(e, s->nslots - 1u);
        xdr_put_u32(e, s->nslots - 1u);
        xdr_put_u32(e, 0);
        done(c, NFS4_OK);
        /* 次の操作を RETRY_UNCACHED_REP で終える */
        if (c->opi < c->nops) {
            xdr_put_u32(e, xdr_get_u32(d));
            c->op_pos = xdr_reserve_u32(e);
            c->opi++;
            return done(c, NFS4ERR_RETRY_UNCACHED_REP);
        }
        return N4_DONE;
    }
    if (seq != sl->seqid + 1u) return done_err(c, NFS4ERR_SEQ_MISORDERED);
    /* cachethis なのに、COMPOUND の頭と SEQUENCE の結果さえ入らない(knfsd の nfsd4_sequence と同じ)*/
    if (cachethis && s->maxresp_cached < (c->op_pos - c->st_pos) + 4u + 44u) return done_err(c, NFS4ERR_REP_TOO_BIG_TO_CACHE);
    if (c->nops > s->maxops) return done_err(c, NFS4ERR_TOO_MANY_OPS);
    if (c->reqlen > s->maxreq) return done_err(c, NFS4ERR_REQ_TOO_BIG);
    if (!cachethis) n4s_rc_put(sl);   /* 前の応答の塊を返す(cachethis なら同じ塊に書き直す。区切り E)*/
    sl->cached = 0;
    sl->seqid = seq;
    vundo_keep(&c->sess, sizeof(c->sess));   /* n4_lost が見る(枠は記録を取る領域の外)*/
    vundo_keep(&c->slot, sizeof(c->slot));
    c->sess = (int)(s - g_n4_session);
    c->sess_gen = g_n4_ses_gen[c->sess];
    c->slot = (int)slot;
    c->cachethis = cachethis;
    c->maxresp = s->maxresp;
    c->maxresp_cached = s->maxresp_cached;
    n4s_renew(cl);
    xdr_put_fixed(e, s->id, NFS4_SESSIONID);
    xdr_put_u32(e, seq);
    xdr_put_u32(e, slot);
    xdr_put_u32(e, s->nslots - 1u);
    xdr_put_u32(e, s->nslots - 1u);
    xdr_put_u32(e, cl->revoked ? 0x40u : 0u);   /* sr_status_flags: SEQ4_STATUS_RECALLABLE_STATE_REVOKED */
    return done(c, NFS4_OK);
}

/* ---- 処理中のスロットへの再送(段階 29.6c)----
 * コアが止まると客は繋ぎ直して同じ通番で送り直すが、止まったコアの要求の片付け(n4_lost)や、ほかのコアで続いている元の要求より先に
 * 届くことがある。DELAY を返すと、Linux の客は決まって 15 秒待つ。元の要求が終わるまで答えを保留し、終わってから SEQUENCE をやり直す
 * (済んでいれば前の応答、戻されていればもう一度行う)。DUP_WAIT_US を過ぎたら、今までどおり DELAY を返す。
 * 表に触るのはプロトコルのコアだけ(枠は渡されて来る)。表は取り消しの記録の対象なので、コアが止まっても次のコアが続ける */
#define DUP_N        256u
#define DUP_WAIT_US  5000000ull
int g_n4_dup_neg;    /* 陰性対照: 保留せずに DELAY を返す */
static n4c_t *s_dup[DUP_N];
static uint32_t s_ndup;
#define s_ndup VU_ST(s_ndup)
static int dup_park(n4c_t *c, uint8_t *busy)
{
    if (s_ndup == DUP_N) return 0;
    c->dup_t = timer_now();
    c->dup_busy = busy;
    s_dup[s_ndup] = c;
    s_ndup++;
    s_st.dup_wait++;
    return 1;
}
static void dup_unpark(n4c_t *c)
{
    for (uint32_t i = 0; i < s_ndup; i++) if (s_dup[i] == c) { s_ndup--; s_dup[i] = s_dup[s_ndup]; break; }
    c->dup_t = 0;
}
static void dup_step(void)
{
    for (uint32_t i = 0, n = 0; i < s_ndup && n < 4u; i++) {
        n4c_t *const c = s_dup[i];
        const int late = get_us_from(c->dup_t) >= DUP_WAIT_US;
        if (__atomic_load_n(c->dup_busy, __ATOMIC_ACQUIRE) != 0u && !late) continue;
        if (late) { c->dup_end = 1; s_st.dup_late++; }
        resume(c, AT_OP);   /* 表から外すのは中で */
        i--;
        n++;
    }
}

static int op_sequence(n4c_t *c)
{
    xdr_dec_t *d = &c->d;
    const uint8_t *id = xdr_get_fixed(d, NFS4_SESSIONID);
    const uint32_t seq = xdr_get_u32(d);
    const uint32_t slot = xdr_get_u32(d);
    (void)xdr_get_u32(d);   /* highest_slotid */
    const int cachethis = xdr_get_bool(d);
    if (d->err || id == NULL) return done_err(c, NFS4ERR_BADXDR);
    if (c->opi != 1u) return done_err(c, NFS4ERR_SEQUENCE_POS);
    n4_session_t *s = n4s_session_by_id(id);
    if (s == NULL) return done_err(c, NFS4ERR_BADSESSION);
    if (slot >= s->nslots) return done_err(c, NFS4ERR_BADSLOT);
    n4_slot_t *sl = &s->slot[slot];
    /* スロットは busy を取った側だけが触る(同じスロットの要求が、別のコアの接続に来うる。段階 29.5c)。取れない = 処理中: 同じ通番の
     * 再送は DELAY、ほかは SEQ_MISORDERED(knfsd の check_slot_seqid と同じ)*/
    uint8_t zero = 0;
    if (!__atomic_compare_exchange_n(&sl->busy, &zero, (uint8_t)(smp_core_index() + 1u), 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        if (__atomic_load_n(&sl->seqid, __ATOMIC_RELAXED) != seq) return done_err(c, NFS4ERR_SEQ_MISORDERED);
        if (g_n4_dup_neg || c->dup_end) return done_err(c, NFS4ERR_DELAY);
        if (away(c)) { vsec_want(VSEC_HOME); return done_err(c, NFS4ERR_DELAY); }   /* 待たせる表はプロトコルのコアだけが触る */
        return dup_park(c, &sl->busy) ? N4_ASYNC : done_err(c, NFS4ERR_DELAY);
    }
    const int r = seq_slot(c, s, sl, seq, slot, cachethis);
    if (c->slot < 0) vundo_late8(&sl->busy, 0);   /* 新しい要求でなかった: 返す */
    return r;
}

static uint32_t free_state(n4_client_t *cl, n4_state_t *s)
{
    if (s->kind == N4S_OPEN) return NFS4ERR_LOCKS_HELD;
    if (s->kind == N4S_DELEG) {
        if (!s->revoked) return NFS4ERR_LOCKS_HELD;   /* 生きている delegation は DELEGRETURN で */
        if (cl && A_GET(cl->revoked)) (void)__atomic_fetch_sub(&cl->revoked, 1u, __ATOMIC_RELAXED);
    } else if (vfs_lock_owner_has(&s->key, n4s_lock_owner_id(s->owner))) return NFS4ERR_LOCKS_HELD;
    n4s_state_free(s);
    return 0;
}

static int op_free_stateid(n4c_t *c)
{
    nfs4_stateid_t sid;
    get_stateid(&c->d, &sid);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    uint32_t st = use_current(c, &sid);
    if (st) return done_err(c, st);
    n4_client_t *cl = sess_client(c);
    n4_state_t *s;
    sid.seqid = 0;
    st = n4s_state_find(&sid, cl ? cl->clientid : 0, &s);
    if (st) return done_err(c, st);
    const vfs_lkey_t k = s->key;
    if (away(c) && vfs_share_remote(&k)) { vsec_want(VSEC_HOME); return done_err(c, NFS4ERR_DELAY); }
    const uint32_t p = vpart_flock(&k);
    st = n4s_state_find(&sid, cl ? cl->clientid : 0, &s);   /* ロックを取ってから見直す */
    if (st == 0 && (s->key.fsid != k.fsid || s->key.ino != k.ino)) st = NFS4ERR_BAD_STATEID;
    if (st == 0) st = free_state(cl, s);
    vpart_funlock(p);
    return st ? done_err(c, st) : done(c, NFS4_OK);
}

static int op_test_stateid(n4c_t *c)
{
    const uint32_t n = xdr_get_u32(&c->d);
    if (c->d.err || n > 1024u) return done_err(c, NFS4ERR_BADXDR);
    xdr_enc_t *e = E(c);
    xdr_put_u32(e, n);
    n4_client_t *cl = sess_client(c);
    for (uint32_t i = 0; i < n; i++) {
        nfs4_stateid_t sid;
        get_stateid(&c->d, &sid);
        n4_state_t *s;
        int bypass;
        uint32_t st;
        if (n4s_is_special(&sid, &bypass)) st = NFS4ERR_BAD_STATEID;
        else st = n4s_state_find(&sid, cl ? cl->clientid : 0, &s);
        if (st == 0 && s->kind == N4S_DELEG && s->revoked) st = NFS4ERR_DELEG_REVOKED;
        xdr_put_u32(e, st);
    }
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    return done(c, NFS4_OK);
}

/* ================================================================
 * ハンドル
 * ================================================================ */
static int op_putrootfh(n4c_t *c)
{
    kmemset(&c->cur, 0, sizeof(c->cur));
    c->cur.valid = 1;
    c->cur.pseudo = 1;
    return done(c, NFS4_OK);
}

static int op_putfh(n4c_t *c)
{
    const uint8_t *p;
    const uint32_t n = xdr_get_opaque(&c->d, &p, NFS4_FHSIZE);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    n4fh_t f;
    const uint32_t st = fh_parse(c, p, n, &f);
    if (st) return done_err(c, st);
    c->cur = f;
    return done(c, NFS4_OK);
}

static int op_getfh(n4c_t *c)
{
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    uint8_t fh[NFS_FH_SIZE];
    fh_bytes(&c->cur, fh);
    xdr_put_opaque(E(c), fh, NFS_FH_SIZE);
    return done(c, NFS4_OK);
}

static int op_savefh(n4c_t *c)
{
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    c->saved = c->cur;
    c->saved_sid = c->cur_sid;
    c->saved_sid_valid = c->cur_sid_valid;
    return done(c, NFS4_OK);
}

static int op_restorefh(n4c_t *c)
{
    if (!c->saved.valid) return done_err(c, NFS4ERR_RESTOREFH);
    c->cur = c->saved;
    c->cur_sid = c->saved_sid;
    c->cur_sid_valid = c->saved_sid_valid;
    return done(c, NFS4_OK);
}

/* LOOKUP / LOOKUPP / SECINFO の名前を引いた後 */
static int lookup_done(n4c_t *c)
{
    if (c->phase == 1)   /* 引こうとしたディレクトリの種類で SYMLINK / NOTDIR を分けた */
        return done_err(c, c->op.status == VFS_OK && c->op.attr.type == VFS_LNK ? NFS4ERR_SYMLINK : NFS4ERR_NOTDIR);
    if (c->op.status != VFS_OK) {
        if (c->op.status == VFS_ENOTDIR) {
            c->phase = 1;
            const vfs_fh_t dir = c->op.fh;
            op_reset(c);
            c->op.fh = dir;
            return submit(c, VFS_OP_GETATTR, lookup_done);
        }
        return done_err(c, err4(c->op.status));
    }
    c->cur.fh = c->op.out_fh;
    if (c->opnum == OP_SECINFO) {
        const nfs_export_t *sx = exp_of(&c->cur);
        kmemset(&c->cur, 0, sizeof(c->cur));   /* SECINFO はいまのハンドルを使い切る */
        nfs_export_put_secinfo(E(c), sx);
    }
    return done(c, NFS4_OK);
}

static int op_lookup(n4c_t *c)
{
    const uint32_t st = get_name(&c->d, c->name);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (st) return done_err(c, st);
    if (c->cur.pseudo) {
        /* 擬似の根: エクスポートのパスの最初の段と比べる */
        char p[260];
        p[0] = '/';
        kstrlcpy(p + 1, c->name, sizeof(p) - 1u);
        const nfs_export_t *x = nfs_export_find(p);
        if (x != NULL && nfs_export_client_ok(x, &c->call->ctx.remote)) {
            /* 擬似の根から xprtsec=tls のエクスポートへ、TLS でない接続から入る: knfsd と同じく NFS4ERR_WRONGSEC。
             * SECINFO はふつうに答える(客は答えを見て、それでも入れないので EPERM で mount を諦める)。段階 8 */
            if (c->opnum != OP_SECINFO && !nfs_export_sec_ok(x, &c->call->ctx)) return done_err(c, NFS4ERR_WRONGSEC);
            c->cur.pseudo = 0;
            c->cur.exp_id = x->id;
            c->cur.exp_gen = x->gen;
            c->cur.fh = x->root;
            if (c->opnum == OP_SECINFO) {
                kmemset(&c->cur, 0, sizeof(c->cur));
                nfs_export_put_secinfo(E(c), x);
            }
            return done(c, NFS4_OK);
        }
        return done_err(c, NFS4ERR_NOENT);
    }
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.name = c->name;
    c->phase = 0;
    return submit(c, VFS_OP_LOOKUP, lookup_done);
}

static int op_lookupp(n4c_t *c)
{
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) return done_err(c, NFS4ERR_NOENT);
    const nfs_export_t *x = exp_of(&c->cur);
    /* エクスポートの根の親 = 擬似の根(fsid も見る: スナップショットの根は同じ inode 番号で、親は .snapshot。段階 7)*/
    if (x && c->cur.fh.ino == x->root.ino && c->cur.fh.fsid == x->root.fsid) {
        kmemset(&c->cur, 0, sizeof(c->cur));
        c->cur.valid = 1;
        c->cur.pseudo = 1;
        return done(c, NFS4_OK);
    }
    make_cred(c, x);
    op_reset(c);
    c->op.fh = c->cur.fh;
    kstrlcpy(c->name, "..", sizeof(c->name));
    c->op.name = c->name;
    c->phase = 0;
    return submit(c, VFS_OP_LOOKUP, lookup_done);
}

static int op_secinfo(n4c_t *c)
{
    if (c->opnum == OP_SECINFO_NO_NAME) {
        const uint32_t style = xdr_get_u32(&c->d);
        if (c->d.err || style > 1u) return done_err(c, NFS4ERR_BADXDR);
        if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
        if (style == 1u && c->cur.pseudo) return done_err(c, NFS4ERR_NOENT);   /* 親: 擬似の根に親は無い */
        /* style 0 = いまのハンドル(擬似の根なら全部の和)、style 1 = 親(エクスポートの根の親は擬似の根)*/
        const nfs_export_t *sx = c->cur.pseudo ? NULL : exp_of(&c->cur);
        if (style == 1u && sx != NULL && c->cur.fh.ino == sx->root.ino && c->cur.fh.fsid == sx->root.fsid) sx = NULL;
        kmemset(&c->cur, 0, sizeof(c->cur));
        nfs_export_put_secinfo(E(c), sx);
        return done(c, NFS4_OK);
    }
    return op_lookup(c);
}

/* ================================================================
 * 属性
 * ================================================================ */
static int getattr_fsstat_done(n4c_t *c)
{
    if (c->op.status == VFS_OK) { c->fsst = c->op.st; c->have_fsst = 1; }
    encode_attrs(c, &c->cur, &c->attr, c->bm);
    return done(c, NFS4_OK);
}

static void cb_getattr_done(void *ctx, int ok, uint64_t change, uint64_t size)
{
    n4c_t *c = (n4c_t *)ctx;
    /* 持ち主が書き換えていれば(change が渡したときと違えば)、大きさは持ち主のもの、change は 1 進める(RFC 8881 10.4.3)*/
    if (ok && change != c->u64b) {
        c->attr.size = size;
        c->attr.change = c->attr.change + 1u;
    }
    resume(c, AT_CONT);
}

/* 残りを引いて返す: ACL(持っていて求められたら。scratch に引く)→ 空き → 組み立て */
static int getattr_acl_done(n4c_t *c);
static int getattr_encode(n4c_t *c)
{
    if (bm_has(c->bm, FATTR4_ACL) && c->attr.has_acl && !c->have_acl) {
        op_reset(c);
        c->op.fh = c->cur.fh;
        c->op.buf = c->call->scratch;
        c->op.len = VFS_ACL_MAX;
        return submit(c, VFS_OP_GETACL, getattr_acl_done);
    }
    if (n4a_needs_fsstat(c->bm) && !c->have_fsst) {
        op_reset(c);
        c->op.fh = c->cur.fh;
        return submit(c, VFS_OP_FSSTAT, getattr_fsstat_done);
    }
    encode_attrs(c, &c->cur, &c->attr, c->bm);
    return done(c, NFS4_OK);
}

static int getattr_acl_done(n4c_t *c)
{
    if (c->op.status == VFS_OK) { c->nacl = (uint32_t)c->op.count; c->have_acl = 1; }
    else if (c->op.status == VFS_ENODATA) c->attr.has_acl = 0;   /* 間に捨てられた: mode から */
    else return done_err(c, err4(c->op.status));
    return getattr_encode(c);
}

static int getattr_found(n4c_t *c)   /* ファイルの区画のロックの中 */
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    c->attr = c->op.attr;
    if (bm_has(c->bm, FATTR4_CHANGE) || bm_has(c->bm, FATTR4_SIZE)) {
        n4_client_t *me = sess_client(c);
        const uint32_t mi = me ? n4s_client_index(me) : N4_CLIENTS;
        /* そのファイルの鎖だけを見る。前と同じく番号の一番小さい書きの delegation を相手にする(段階 10、PLAN.md 7.1 の区切り D)*/
        const vfs_lkey_t fk = { c->cur.fh.fsid, c->cur.fh.ino };
        n4_state_t *d = NULL;
        for (n4_state_t *t = n4s_file_next(&fk, NULL); t; t = n4s_file_next(&fk, t)) {
            if (!t->in_use || t->kind != N4S_DELEG || t->dtype != 2u || t->revoked || t->client == mi) continue;
            if (d == NULL || t < d) d = t;
        }
        if (d) {
            if (away(c)) { vsec_want(VSEC_HOME); return done_err(c, NFS4ERR_DELAY); }
            c->u64b = d->d_change;
            c->cont = getattr_encode;
            if (n4cb_getattr(d, cb_getattr_done, c) == 0) return N4_ASYNC;
        }
    }
    return getattr_encode(c);
}

static int getattr_done(n4c_t *c) { return with_file(c, getattr_found); }

static int op_getattr(n4c_t *c)
{
    n4a_get_bitmap(&c->d, c->bm);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) {
        pseudo_attr(&c->attr);
        encode_attrs(c, &c->cur, &c->attr, c->bm);
        return done(c, NFS4_OK);
    }
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    return submit(c, VFS_OP_GETATTR, getattr_done);
}

/* VERIFY / NVERIFY: 渡された fattr4 と、同じビットで組み立てた自分の fattr4 を比べる */
static int verify_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    c->attr = c->op.attr;
    if (n4a_needs_fsstat(c->bm) && !c->have_fsst && c->phase == 0) {
        c->phase = 1;
        op_reset(c);
        c->op.fh = c->cur.fh;
        return submit(c, VFS_OP_FSSTAT, verify_done);
    }
    if (c->phase == 1 && c->op.status == VFS_OK && c->op.type == VFS_OP_FSSTAT) { c->fsst = c->op.st; c->have_fsst = 1; }
    /* 自分の attrlist を一度応答の後ろに書いて比べ、消す */
    xdr_enc_t *e = E(c);
    const uint32_t at = e->len;
    encode_attrs(c, &c->cur, &c->attr, c->bm);
    const uint8_t *mine = e->p + at;
    const uint32_t blen = 4u + 4u * kld_be32(mine);
    const uint32_t mlen = kld_be32(mine + blen);
    const int same = !e->err && mlen == c->u32b && kmemcmp(mine + blen + 4u, c->vp, mlen) == 0;
    e->len = at;
    if (c->opnum == OP_VERIFY) return done(c, same ? NFS4_OK : NFS4ERR_NOT_SAME);
    return done(c, same ? NFS4ERR_SAME : NFS4_OK);
}

static int op_verify(n4c_t *c)
{
    n4a_get_bitmap(&c->d, c->bm);
    const uint8_t *p;
    c->u32b = xdr_get_opaque(&c->d, &p, 65536u);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    c->vp = p;
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    uint32_t sup[FATTR4_WORDS];
    n4a_supported(sup, c->minor);
    for (uint32_t i = 0; i < FATTR4_WORDS; i++) if (c->bm[i] & ~sup[i]) return done_err(c, NFS4ERR_ATTRNOTSUPP);
    if (bm_has(c->bm, FATTR4_RDATTR_ERROR)) return done_err(c, NFS4ERR_INVAL);
    if (c->cur.pseudo) {
        pseudo_attr(&c->op.attr);
        c->op.status = VFS_OK;
        c->phase = 1;
        return verify_done(c);
    }
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->phase = 0;
    return submit(c, VFS_OP_GETATTR, verify_done);
}

enum { ACCESS4_XAREAD = 0x40u, ACCESS4_XAWRITE = 0x80u, ACCESS4_XALIST = 0x100u };

static int access_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    uint32_t ok = (uint32_t)c->op.count & 0x3Fu;
    /* 拡張属性: 読み・並べるは読める、書くは書ける(ファイルとディレクトリだけ)*/
    if (c->attr.type == VFS_REG || c->attr.type == VFS_DIR) {
        if (c->op.count & VFS_ACC_READ) ok |= ACCESS4_XAREAD | ACCESS4_XALIST;
        if (c->op.count & VFS_ACC_MODIFY) ok |= ACCESS4_XAWRITE;
    }
    xdr_put_u32(E(c), c->u32a);
    xdr_put_u32(E(c), ok & c->u32a);
    return done(c, NFS4_OK);
}

static int access_getattr_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    c->attr = c->op.attr;
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.len = (c->u32a & 0x3Fu) | ((c->u32a & (ACCESS4_XAREAD | ACCESS4_XALIST)) ? VFS_ACC_READ : 0u) |
                ((c->u32a & ACCESS4_XAWRITE) ? VFS_ACC_MODIFY : 0u);
    return submit(c, VFS_OP_ACCESS, access_done);
}

static int op_access(n4c_t *c)
{
    const uint32_t req = xdr_get_u32(&c->d);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    c->u32a = req & (c->minor >= 2u ? 0x1FFu : 0x3Fu);   /* READ / LOOKUP / MODIFY / EXTEND / DELETE / EXECUTE(+ 4.2 の xattr)*/
    if (c->cur.pseudo) {
        xdr_put_u32(E(c), c->u32a);
        xdr_put_u32(E(c), c->u32a & (VFS_ACC_READ | VFS_ACC_LOOKUP | VFS_ACC_EXECUTE));
        return done(c, NFS4_OK);
    }
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    return submit(c, VFS_OP_GETATTR, access_getattr_done);
}

/* ================================================================
 * 読み書き
 * ================================================================ */
static uint32_t room(n4c_t *c)
{
    const uint32_t used = E(c)->len - c->st_pos;
    uint32_t lim = E(c)->cap - c->st_pos;
    if (c->sess >= 0 && c->maxresp && c->maxresp < lim) lim = c->maxresp;
    return used + 128u >= lim ? 0u : lim - used - 128u;
}

static int read_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    xdr_enc_t *e = E(c);
    const uint32_t n = (uint32_t)c->op.count;
    xdr_patch_u32(e, c->data_pos - 8u, c->op.eof ? 1u : 0u);
    xdr_patch_u32(e, c->data_pos - 4u, n);
    e->len = c->data_pos + n;
    while (e->len & 3u) e->p[e->len++] = 0;
    return done(c, NFS4_OK);
}

static int op_read(n4c_t *c)
{
    get_stateid(&c->d, &c->sid);
    const uint64_t off = xdr_get_u64(&c->d);
    uint32_t cnt = xdr_get_u32(&c->d);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) return done_err(c, NFS4ERR_ISDIR);
    const uint32_t st = check_stateid(c, &c->sid, OPEN4_SHARE_ACCESS_READ);
    if (st) return done_err(c, st);
    if (cnt > NFS4_IO_MAX) cnt = NFS4_IO_MAX;
    /* 枠の応答に入らない(段階 10): 共有の置き場から借りる(後ろの GETATTR などの分を 1 KiB 余す)。借りられなければ入る分だけ読む */
    if (E(c)->len + 8u + cnt + 4u + 1024u > E(c)->cap) (void)rpc_call_grow(c->call, E(c)->len + 8u + cnt + 4u + 1024u);
    const uint32_t r = room(c) & ~3u;
    if (cnt > r) cnt = r;
    xdr_enc_t *e = E(c);
    (void)xdr_reserve_u32(e);   /* eof */
    (void)xdr_reserve_u32(e);   /* 長さ */
    c->data_pos = e->len;
    if (c->data_pos + cnt + 4u > e->cap) return done_err(c, NFS4ERR_RESOURCE);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.off = off;
    c->op.len = cnt;
    c->op.buf = e->p + c->data_pos;
    return submit(c, VFS_OP_READ, read_done);
}

static int write_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    xdr_put_u32(E(c), (uint32_t)c->op.count);
    xdr_put_u32(E(c), 2u);   /* FILE_SYNC4(D3)*/
    xdr_put_fixed(E(c), g_n4_write_verf, NFS4_VERIFIER);
    return done(c, NFS4_OK);
}

static int op_write(n4c_t *c)
{
    get_stateid(&c->d, &c->sid);
    const uint64_t off = xdr_get_u64(&c->d);
    (void)xdr_get_u32(&c->d);   /* stable: どれでも FILE_SYNC で答える */
    const uint8_t *p, *p2;
    uint32_t n1;
    const uint32_t n = xdr_get_opaque_split(&c->d, &p, &n1, &p2, NFS4_IO_MAX);   /* 2 片のまま(区切り O)*/
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) return done_err(c, NFS4ERR_ISDIR);
    const nfs_export_t *x = exp_of(&c->cur);
    const uint32_t st = check_stateid(c, &c->sid, OPEN4_SHARE_ACCESS_WRITE);
    if (st) return done_err(c, st);
    if (x == NULL) return done_err(c, NFS4ERR_STALE);
    if (x->ro) return done_err(c, NFS4ERR_ROFS);
    make_cred(c, x);
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.off = off;
    c->op.len = n;
    c->op.buf = (void *)(uintptr_t)p;
    c->op.buf2 = p2;
    c->op.split = n1;
    return submit(c, VFS_OP_WRITE, write_done);
}

static int commit_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    if (c->op.attr.type == VFS_DIR) return done_err(c, NFS4ERR_ISDIR);
    if (c->op.attr.type == VFS_LNK) return done_err(c, NFS4ERR_SYMLINK);
    if (c->op.attr.type != VFS_REG) return done_err(c, NFS4ERR_WRONG_TYPE);
    xdr_put_fixed(E(c), g_n4_write_verf, NFS4_VERIFIER);
    return done(c, NFS4_OK);
}

static int op_commit(n4c_t *c)
{
    (void)xdr_get_u64(&c->d);
    (void)xdr_get_u32(&c->d);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) return done_err(c, NFS4ERR_ISDIR);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    return submit(c, VFS_OP_GETATTR, commit_done);
}

static int readlink_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    xdr_put_opaque(E(c), c->call->scratch, (uint32_t)c->op.count);
    return done(c, NFS4_OK);
}

static int op_readlink(n4c_t *c)
{
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) return done_err(c, NFS4ERR_INVAL);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.buf = c->call->scratch;
    c->op.len = c->call->scratch_cap < 4097u ? c->call->scratch_cap : 4097u;
    return submit(c, VFS_OP_READLINK, readlink_done);
}

static int allocate_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    return done(c, NFS4_OK);
}

static uint32_t check_writable(n4c_t *c);

/* DEALLOCATE(穴あけ)/ SEEK(4.2)*/
static int dealloc_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    return done(c, NFS4_OK);
}

static int op_deallocate(n4c_t *c)
{
    get_stateid(&c->d, &c->sid);
    const uint64_t off = xdr_get_u64(&c->d);
    const uint64_t len = xdr_get_u64(&c->d);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) return done_err(c, NFS4ERR_ISDIR);
    if (len == 0 || off + len < off) return done_err(c, NFS4ERR_INVAL);
    uint32_t st = check_writable(c);
    if (st) return done_err(c, st);
    st = check_stateid(c, &c->sid, OPEN4_SHARE_ACCESS_WRITE);
    if (st) return done_err(c, st);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.off = off;
    c->op.len = len;
    return submit(c, VFS_OP_PUNCH, dealloc_done);
}

static int seek_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    xdr_put_bool(E(c), c->op.eof);
    xdr_put_u64(E(c), c->op.off);
    return done(c, NFS4_OK);
}

static int op_seek(n4c_t *c)
{
    get_stateid(&c->d, &c->sid);
    const uint64_t off = xdr_get_u64(&c->d);
    const uint32_t what = xdr_get_u32(&c->d);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) return done_err(c, NFS4ERR_ISDIR);
    if (what > 1u) return done_err(c, NFS4ERR_UNION_NOTSUPP);
    const uint32_t st = check_stateid(c, &c->sid, OPEN4_SHARE_ACCESS_READ);
    if (st) return done_err(c, st);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.off = off;
    c->op.flags = what;
    return submit(c, VFS_OP_SEEK, seek_done);
}

static int op_allocate(n4c_t *c)
{
    get_stateid(&c->d, &c->sid);
    const uint64_t off = xdr_get_u64(&c->d);
    const uint64_t len = xdr_get_u64(&c->d);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) return done_err(c, NFS4ERR_ISDIR);
    if (len == 0 || off + len < off) return done_err(c, NFS4ERR_INVAL);
    const uint32_t st = check_stateid(c, &c->sid, OPEN4_SHARE_ACCESS_WRITE);
    if (st) return done_err(c, st);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.off = off;
    c->op.len = len;
    return submit(c, VFS_OP_ALLOCATE, allocate_done);
}

/* ================================================================
 * READDIR
 * ================================================================ */
static int readdir_step(n4c_t *c);

static int readdir_fs_done(n4c_t *c)
{
    vfs_op_t *op = &c->op;
    xdr_enc_t *e = E(c);
    if (op->status != VFS_OK) {
        if (c->u32c == 0) return done_err(c, err4(op->status));
        op->eof = 0;
        op->count = 0;
    }
    const uint32_t limit = c->data_pos + c->u32b;   /* maxcount の終わり(最後の 8 バイトを除く)*/
    const uint8_t *p = (const uint8_t *)c->call->scratch;
    int full = 0;
    for (uint64_t i = 0; i < op->count; i++) {
        const vfs_direntp_t *ep = (const vfs_direntp_t *)(const void *)p;
        p += VFS_DIRENTP_SIZE(ep->namelen);
        c->u64a = ep->cookie;
        if ((ep->namelen == 1 && ep->name[0] == '.') || (ep->namelen == 2 && ep->name[0] == '.' && ep->name[1] == '.')) continue;
        if (!ep->has_attr) continue;   /* 引いている間に消えた */
        const uint32_t at = e->len;
        xdr_put_bool(e, 1);
        xdr_put_u64(e, ep->cookie);
        xdr_put_opaque(e, ep->name, ep->namelen);
        const n4fh_t f = { 1, 0, c->cur.exp_id, c->cur.exp_gen, { ep->attr.fsid, ep->ino, ep->gen } };
        encode_attrs(c, &f, &ep->attr, c->bm);
        if (e->err || e->len + 8u > limit) {   /* 入らない: この項目で切る */
            e->len = at;
            e->err = 0;
            full = 1;
            break;
        }
        c->u32c++;
        c->u64b = ep->cookie;
    }
    if (!full && !op->eof && op->status == VFS_OK && op->count > 0) {
        const uint64_t ck = c->u64a;
        op_reset(c);
        c->op.fh = c->cur.fh;
        c->op.off = ck;
        c->op.buf = c->call->scratch;
        c->op.len = c->call->scratch_cap;
        c->op.flags = VFS_RDF_PLUS;
        return submit(c, VFS_OP_READDIR, readdir_fs_done);
    }
    if (c->u32c == 0 && full) return done_err(c, NFS4ERR_TOOSMALL);
    xdr_put_bool(e, 0);
    xdr_put_bool(e, !full && op->eof && op->status == VFS_OK);
    return done(c, NFS4_OK);
}

static int readdir_fsstat_done(n4c_t *c)
{
    if (c->op.status == VFS_OK) { c->fsst = c->op.st; c->have_fsst = 1; }
    return readdir_step(c);
}

static int readdir_step(n4c_t *c)
{
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.off = c->u64a;
    c->op.buf = c->call->scratch;
    c->op.len = c->call->scratch_cap;
    c->op.flags = VFS_RDF_PLUS;
    return submit(c, VFS_OP_READDIR, readdir_fs_done);
}

/* 擬似の根の READDIR: エクスポートの根の属性を 1 つずつ引いて並べる */
static int pseudo_readdir_done(n4c_t *c)
{
    xdr_enc_t *e = E(c);
    const uint32_t limit = c->data_pos + c->u32b;
    const nfs_export_t *x = c->phase == 1 && c->op.status == VFS_OK ? nfs_export_get(c->u32d) : NULL;
    if (x != NULL) {
        const char *nm = x->path[0] == '/' ? x->path + 1 : x->path;
        const uint32_t at = e->len;
        xdr_put_bool(e, 1);
        xdr_put_u64(e, 2u + c->u32d);
        xdr_put_string(e, nm);
        const n4fh_t f = { 1, 0, x->id, x->gen, x->root };
        encode_attrs(c, &f, &c->op.attr, c->bm);
        if (e->err || e->len + 8u > limit) {
            e->len = at;
            e->err = 0;
            if (c->u32c == 0) return done_err(c, NFS4ERR_TOOSMALL);
            xdr_put_bool(e, 0);
            xdr_put_bool(e, 0);
            return done(c, NFS4_OK);
        }
        c->u32c++;
    }
    c->phase = 1;
    if (c->u64a > 2u && c->u32d < c->u64a - 2u) c->u32d = c->u64a - 2u > NFS_EXPORTS ? NFS_EXPORTS : (uint32_t)(c->u64a - 2u);   /* クッキー = 番号 + 2 */
    for (uint32_t id = c->u32d, k = 0; (id = nfs_export_next(id)) != 0; k++) {
        x = nfs_export_get(id);
        c->u32d = id;
        if (!nfs_export_client_ok(x, &c->call->ctx.remote)) {
            if (k < 128u) continue;
            c->phase = 2;   /* 見せないものが続く: 1 つ GETATTR を出して譲る(結果は使わない。段階 17.2)*/
        }
        make_cred(c, x);
        op_reset(c);
        c->op.fh = x->root;
        c->op.type = VFS_OP_GETATTR;
        c->op.cred = &c->cred;
        c->op.done = op_done;
        c->op.ctx = c;
        c->cont = pseudo_readdir_done;
        if (vfs_submit(x->fs, &c->op) != 0) continue;   /* その FS が無い(下ろしている途中)なら飛ばす */
        return N4_ASYNC;
    }
    xdr_put_bool(e, 0);
    xdr_put_bool(e, 1);
    return done(c, NFS4_OK);
}

static int op_readdir(n4c_t *c)
{
    xdr_dec_t *d = &c->d;
    c->u64a = xdr_get_u64(d);   /* cookie */
    (void)xdr_get_fixed(d, NFS4_VERIFIER);
    (void)xdr_get_u32(d);       /* dircount(knfsd と同じく maxcount だけで切る)*/
    uint32_t maxcount = xdr_get_u32(d);
    n4a_get_bitmap(d, c->bm);
    if (d->err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->u64a == 1u || c->u64a == 2u) return done_err(c, NFS4ERR_BAD_COOKIE);
    const uint32_t r = room(c);
    if (maxcount > r) maxcount = r;
    if (maxcount < 16u) return done_err(c, NFS4ERR_TOOSMALL);
    xdr_enc_t *e = E(c);
    xdr_put_u64(e, 0);          /* cookieverf */
    c->data_pos = e->len;
    c->u32b = maxcount - 16u;   /* 項目にあてる分(cookieverf と終わりの 8 バイトを除く)*/
    c->u32c = 0;
    c->u32d = 0;
    if (c->cur.pseudo) { c->phase = 0; return pseudo_readdir_done(c); }
    make_cred(c, exp_of(&c->cur));
    if (n4a_needs_fsstat(c->bm)) {
        op_reset(c);
        c->op.fh = c->cur.fh;
        return submit(c, VFS_OP_FSSTAT, readdir_fsstat_done);
    }
    return readdir_step(c);
}

/* ================================================================
 * 名前空間を変える操作
 * ================================================================ */
static uint32_t check_writable(n4c_t *c)
{
    if (!c->cur.valid) return NFS4ERR_NOFILEHANDLE;
    if (c->cur.pseudo) return NFS4ERR_ROFS;
    const nfs_export_t *x = exp_of(&c->cur);
    if (x == NULL) return NFS4ERR_STALE;
    if (x->ro) return NFS4ERR_ROFS;
    return 0;
}

/* 作った後に大きさ・時刻を置く SETATTR(knfsd と同じ 2 段)*/
static int create_finish(n4c_t *c)
{
    xdr_enc_t *e = E(c);
    put_cinfo(e, c->pre.change, c->dattr.change);
    n4a_put_bitmap(e, c->sset);
    return done(c, NFS4_OK);
}

static int create_setattr_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    return create_finish(c);
}

static int create_done(n4c_t *c)
{
    vfs_op_t *op = &c->op;
    if (op->status != VFS_OK) return done_err(c, err4(op->status));
    c->pre = op->pre;
    c->dattr = op->dir_attr;
    c->cur.fh = op->out_fh;
    const uint32_t later = c->sa.mask & (VFS_SA_SIZE | VFS_SA_ATIME | VFS_SA_MTIME | VFS_SA_ATIME_NOW | VFS_SA_MTIME_NOW);
    if (later) {
        const vfs_fh_t fh = op->out_fh;
        vfs_sattr_t sa = c->sa;
        sa.mask = later;
        op_reset(c);
        c->op.fh = fh;
        c->op.sattr = sa;
        return submit(c, VFS_OP_SETATTR, create_setattr_done);
    }
    return create_finish(c);
}

static int op_create(n4c_t *c)
{
    xdr_dec_t *d = &c->d;
    const uint32_t type = xdr_get_u32(d);
    uint32_t major = 0, minor = 0, ll = 0;
    const uint8_t *lp = NULL;
    if (type == NF4LNK) ll = xdr_get_opaque(d, &lp, 4096u);
    else if (type == NF4BLK || type == NF4CHR) { major = xdr_get_u32(d); minor = xdr_get_u32(d); }
    uint32_t st = get_name(d, c->name);
    if (d->err) return done_err(c, NFS4ERR_BADXDR);
    const uint32_t sst = n4a_decode_sattr(d, c->minor, &c->sa, c->sset, NULL);
    if (d->err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (st) return done_err(c, st);
    if (sst) return done_err(c, sst);
    if (type == NF4REG || type == NF4ATTRDIR || type == NF4NAMEDATTR || type < NF4REG || type > NF4NAMEDATTR)
        return done_err(c, NFS4ERR_BADTYPE);
    if (type == NF4LNK && ll == 0) return done_err(c, NFS4ERR_INVAL);
    st = check_writable(c);
    if (st) return done_err(c, st);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.name = c->name;
    c->op.sattr = c->sa;
    c->op.sattr.mask &= VFS_SA_MODE | VFS_SA_UID | VFS_SA_GID;
    int vt;
    if (type == NF4DIR) vt = VFS_OP_MKDIR;
    else if (type == NF4LNK) {
        char *t = (char *)c->call->scratch;
        kmemcpy(t, lp, ll);
        t[ll] = 0;
        c->op.name2 = t;
        vt = VFS_OP_SYMLINK;
    } else {
        vt = VFS_OP_MKNOD;
        c->op.mknod_type = type == NF4BLK ? VFS_BLK : type == NF4CHR ? VFS_CHR : type == NF4SOCK ? VFS_SOCK : VFS_FIFO;
        c->op.rdev_major = major;
        c->op.rdev_minor = minor;
    }
    return submit(c, vt, create_done);
}

static int remove_done(n4c_t *c)
{
    vfs_op_t *op = &c->op;
    if (op->status == VFS_EISDIR && op->type == VFS_OP_REMOVE) {   /* ディレクトリ: RMDIR で */
        op_reset(c);
        c->op.fh = c->cur.fh;
        c->op.name = c->name;
        return submit(c, VFS_OP_RMDIR, remove_done);
    }
    if (op->status != VFS_OK) return done_err(c, err4(op->status));
    put_cinfo(E(c), op->pre.change, op->dir_attr.change);
    return done(c, NFS4_OK);
}

static int op_remove(n4c_t *c)
{
    uint32_t st = get_name(&c->d, c->name);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (st) return done_err(c, st);
    st = check_writable(c);
    if (st) return done_err(c, st);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.name = c->name;
    return submit(c, VFS_OP_REMOVE, remove_done);
}

static int rename_done(n4c_t *c)
{
    vfs_op_t *op = &c->op;
    if (op->status != VFS_OK) return done_err(c, err4(op->status));
    put_cinfo(E(c), op->pre.change, op->dir_attr.change);
    put_cinfo(E(c), op->pre2.valid ? op->pre2.change : op->pre.change, op->dir2_attr.change);
    return done(c, NFS4_OK);
}

static int op_rename(n4c_t *c)
{
    uint32_t st = get_name(&c->d, c->name);
    const uint32_t st2 = get_name(&c->d, c->name2);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid || !c->saved.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (st || st2) return done_err(c, st ? st : st2);
    if (c->saved.pseudo != c->cur.pseudo || c->saved.exp_id != c->cur.exp_id) return done_err(c, NFS4ERR_XDEV);
    st = check_writable(c);
    if (st) return done_err(c, st);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->saved.fh;
    c->op.name = c->name;
    c->op.fh2 = c->cur.fh;
    c->op.name2 = c->name2;
    return submit(c, VFS_OP_RENAME, rename_done);
}

static int link_done(n4c_t *c)
{
    vfs_op_t *op = &c->op;
    if (op->status != VFS_OK) return done_err(c, err4(op->status));
    put_cinfo(E(c), op->pre2.change, op->dir_attr.change);
    return done(c, NFS4_OK);
}

static int op_link(n4c_t *c)
{
    uint32_t st = get_name(&c->d, c->name);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid || !c->saved.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (st) return done_err(c, st);
    if (c->saved.pseudo || c->saved.exp_id != c->cur.exp_id) return done_err(c, NFS4ERR_XDEV);
    st = check_writable(c);
    if (st) return done_err(c, st);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->saved.fh;
    c->op.fh2 = c->cur.fh;
    c->op.name = c->name;
    return submit(c, VFS_OP_LINK, link_done);
}

/* SETATTR: 結果はいつも attrsset のビットを持つ(失敗なら空)*/
static int setattr_fail(n4c_t *c, uint32_t st)
{
    E(c)->len = c->op_pos + 4u;
    const uint32_t z[FATTR4_WORDS] = { 0, 0, 0 };
    n4a_put_bitmap(E(c), z);
    return done(c, st);
}

static int setacl_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return setattr_fail(c, err4(c->op.status));
    n4a_put_bitmap(E(c), c->sset);
    return done(c, NFS4_OK);
}

/* ACL(段階 5、D7): ほかの属性の後に置く(mode を一緒に変えたら、mode で捨てた後に置き、mode は ACL から決め直す)*/
static int setattr_acl(n4c_t *c)
{
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.buf = c->call->scratch;
    c->op.len = c->nacl;
    return submit(c, VFS_OP_SETACL, setacl_done);
}

static int setattr_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return setattr_fail(c, err4(c->op.status));
    if (c->have_acl) return setattr_acl(c);
    n4a_put_bitmap(E(c), c->sset);
    return done(c, NFS4_OK);
}

static int op_setattr(n4c_t *c)
{
    get_stateid(&c->d, &c->sid);
    if (c->d.err) return setattr_fail(c, NFS4ERR_BADXDR);
    n4_aclin_t ai = { (vfs_ace_t *)c->call->scratch, VFS_ACL_MAX, 0, 0 };
    if (c->call->scratch_cap < VFS_ACL_MAX * sizeof(vfs_ace_t)) return setattr_fail(c, NFS4ERR_SERVERFAULT);
    const uint32_t sst = n4a_decode_sattr(&c->d, c->minor, &c->sa, c->sset, &ai);
    c->have_acl = ai.present;
    c->nacl = ai.n;
    if (c->d.err) return setattr_fail(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return setattr_fail(c, NFS4ERR_NOFILEHANDLE);
    if (sst) return setattr_fail(c, sst);
    uint32_t st = check_writable(c);
    if (st) return setattr_fail(c, st);
    if (c->sa.mask & VFS_SA_SIZE) {
        st = check_stateid(c, &c->sid, OPEN4_SHARE_ACCESS_WRITE);
        if (st) return setattr_fail(c, st);
    }
    make_cred(c, exp_of(&c->cur));
    if (c->sa.mask == 0 && c->have_acl) return setattr_acl(c);
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.sattr = c->sa;
    return submit(c, VFS_OP_SETATTR, setattr_done);
}

/* ================================================================
 * OPEN / CLOSE / OPEN_DOWNGRADE
 * ================================================================ */
enum { OPEN4_NOCREATE = 0, OPEN4_CREATE = 1 };
enum { UNCHECKED4 = 0, GUARDED4 = 1, EXCLUSIVE4 = 2, EXCLUSIVE4_1 = 3 };
enum { CLAIM_NULL = 0, CLAIM_PREVIOUS = 1, CLAIM_DELEGATE_CUR = 2, CLAIM_DELEGATE_PREV = 3, CLAIM_FH = 4,
       CLAIM_DELEG_CUR_FH = 5, CLAIM_DELEG_PREV_FH = 6 };
#define OPEN4_RESULT_LOCKTYPE_POSIX 4u

/* ---- delegation(段階 5)----
 * 渡すのは客が求めたときだけ(WANT_READ / WANT_WRITE / WANT_ANY。Linux の客は求めないので渡さない)。
 * 渡す条件: 普通の OPEN(CLAIM_PREVIOUS でない)、客に back channel がある、ほかの客の衝突する open / delegation が無い。
 * ほかの OPEN が衝突したら(読みの delegation に書きの OPEN、書きの delegation に何でも)CB_RECALL を送り DELAY で答える。
 * lease の間に DELEGRETURN が来なければ取り消す(revoked。その stateid の READ / TEST_STATEID は DELEG_REVOKED、
 * SEQUENCE の旗 RECALLABLE_STATE_REVOKED は FREE_STATEID まで立てる)。*/
/* peer = 1: 自分が所有者の FS なら、相方の客の delegation とも照らす(衝突すれば相方へ呼び戻しを頼んで DELAY。段階 13.3)*/
static uint32_t deleg_conflict(n4c_t *c, const vfs_lkey_t *k, uint32_t access, uint32_t client, int peer)
{
    uint32_t st = 0;
    if (peer && vfs_share_peer_deleg_conflict(k, access)) st = NFS4ERR_DELAY;
    /* そのファイルの鎖だけを見る(段階 10、PLAN.md 7.1 の区切り D)*/
    for (n4_state_t *d = n4s_file_next(k, NULL); d; d = n4s_file_next(k, d)) {
        if (!d->in_use || d->kind != N4S_DELEG || d->revoked) continue;
        /* 自分の delegation と自分の OPEN は衝突しない(DELEG23)。読みの delegation には書きの OPEN、書きには何でも */
        const int conflict = d->client != client && (d->dtype == 2u || (access & OPEN4_SHARE_ACCESS_WRITE) != 0);
        if (!conflict) continue;
        const int late = d->recall_t == 0 || get_us_from(d->recall_t) >= (uint64_t)NFS4_LEASE_S * 1000000ull;
        if (away(c) && (!d->recalled || late)) { vsec_want(VSEC_HOME); return NFS4ERR_DELAY; }   /* 呼び戻しと取り消しはプロトコルのコアで */
        if (!d->recalled) {
            d->recalled = 1;
            d->recall_t = timer_now();
            if (n4cb_recall(d) != 0) d->recall_t = 0;   /* back channel が無い: すぐ取り消す */
        }
        if (d->recall_t == 0 || get_us_from(d->recall_t) >= (uint64_t)NFS4_LEASE_S * 1000000ull) {
            d->revoked = 1;
            (void)__atomic_fetch_add(&g_n4_client[d->client].revoked, 1u, __ATOMIC_RELAXED);
            if (vfs_share_remote(k)) vfs_share_send(k, VFS_SOWN_NFS4D | d->client, 0, 0);   /* 段階 13.3: 所有者の表から外させる */
            osal_log(OSAL_LOG_INFO, "nfs4: 返らない delegation を取り消した(client %llx)\n",
                     (unsigned long long)g_n4_client[d->client].clientid);
            continue;
        }
        st = NFS4ERR_DELAY;
    }
    return st;
}

static n4_state_t *deleg_grant(n4c_t *c, const vfs_lkey_t *k, uint32_t client, uint32_t want)
{
    if (want != 0x100u && want != 0x200u && want != 0x300u) return NULL;
    if (c->o_claim == CLAIM_PREVIOUS || n4cb_session_of(client) == N4_SESSIONS) return NULL;
    const int wr = (want == 0x200u || want == 0x300u) && (c->o_access & OPEN4_SHARE_ACCESS_WRITE);
    if (want == 0x200u && !wr) return NULL;
    /* 決め手になる state(delegation か、衝突するほかの client の open)のうち番号の一番小さいもので決める。前は表を
     * 頭から舐めて最初に当たったもので決めていたので、ファイルの鎖を全部見て同じものを選ぶ(段階 10、PLAN.md 7.1 の区切り D)*/
    n4_state_t *first = NULL;
    for (n4_state_t *t = n4s_file_next(k, NULL); t; t = n4s_file_next(k, t)) {
        if (!t->in_use || t->closed) continue;
        const int decides = t->kind == N4S_DELEG ||
                            (t->kind == N4S_OPEN && t->client != client && (wr || (t->access & OPEN4_SHARE_ACCESS_WRITE)));
        if (decides && (first == NULL || t < first)) first = t;
    }
    if (first) {
        if (first->kind != N4S_DELEG || first->revoked || first->recalled) return NULL;
        if (first->client == client && first->dtype == (wr ? 2u : 1u)) return first;   /* もう持っている */
        return NULL;
    }
    /* 段階 13.3: 所有者でない FS は所有者が認めた種類まで。所有者の FS は相方の客の open / delegation が妨げないこと */
    if (vfs_share_remote(k) ? c->o_dlg < (wr ? 2u : 1u) : vfs_share_peer_blocks_deleg(k, wr ? 2u : 1u)) return NULL;
    n4_state_t *d = n4s_state_new(N4S_DELEG, client, N4_OWNERS, k, N4_STATES);
    if (d == NULL) return NULL;
    d->fh = c->cur.fh;
    d->exp_id = c->cur.exp_id;
    d->exp_gen = c->cur.exp_gen;
    d->dtype = wr ? 2u : 1u;
    d->d_change = c->attr.change;
    return d;
}

/* 段階 13.3: 所有者が認めた後に、こちらで断ることになった(認めた後に自分の表が変わった): 所有者の表を前の値へ戻させる */
static void open_share_undo(n4c_t *c, const vfs_lkey_t *k, const n4_state_t *s, uint32_t oi)
{
    if (!c->o_share) return;
    c->o_share = 0;
    vfs_share_send(k, n4s_share_owner(oi), s ? s->access : 0u, s ? s->deny : 0u);
}

static int open_finish(n4c_t *c);
static void open_unref(n4c_t *c)
{
    const n4_client_t *const cl = sess_client(c);
    if (c->o_ref && cl) n4s_owner_put(n4s_client_index(cl), c->o_ref - 1u);   /* セッションが無い = 持ち主ごと捨てられた */
    c->o_ref = 0;
}
static int open_share_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) open_unref(c);
    if (c->op.status == VFS_EAGAIN) return done_err(c, NFS4ERR_SHARE_DENIED);
    if (c->op.status != VFS_OK) return done_err(c, c->op.status == VFS_ENOLCK ? NFS4ERR_RESOURCE : NFS4ERR_DELAY);
    c->o_share = 1;
    c->o_dlg = (uint32_t)c->op.count;
    return open_finish(c);   /* もう一度、自分の表で照らしてから置く(聞いている間に変わったかもしれない)*/
}

static int open_put_state(n4c_t *c, uint32_t *oip)   /* ファイルの区画のロックの中 */
{
    n4_client_t *cl = sess_client(c);
    if (cl == NULL) return done_err(c, NFS4ERR_BADSESSION);
    const vfs_lkey_t k = { c->cur.fh.fsid, c->cur.fh.ino };
    const uint32_t ci = n4s_client_index(cl);
    const uint32_t oi = n4s_owner_get(ci, N4O_OPEN, c->o_owner, c->o_ownerlen, 1);
    if (oi == N4_OWNERS) return done_err(c, NFS4ERR_RESOURCE);
    *oip = oi;
    /* 同じ持ち主の open があれば広げる((持ち主, ファイル) に 1 つ。ファイルの鎖で探す。段階 10)*/
    n4_state_t *s = NULL;
    for (n4_state_t *t = n4s_file_next(&k, NULL); t; t = n4s_file_next(&k, t))
        if (t->in_use && !t->closed && t->kind == N4S_OPEN && t->owner == oi && (s == NULL || t < s)) s = t;
    const uint32_t dst = deleg_conflict(c, &k, c->o_access, ci, 1);
    if (dst) { open_share_undo(c, &k, s, oi); return done_err(c, dst); }
    if (n4s_share_conflict(&k, c->o_access, c->o_deny, s)) {
        if (!vsec_pending()) open_share_undo(c, &k, s, oi);   /* 独占の中でやり直すなら、まだ戻さない */
        return done_err(c, NFS4ERR_SHARE_DENIED);
    }
    if (!c->o_share && vfs_share_remote(&k)) {   /* 段階 13.3: 所有者でない FS: 合わせた access / deny を所有者に照らしてもらう */
        op_reset(c);
        c->op.fh = c->cur.fh;
        c->op.lk_owner = n4s_share_owner(oi);
        c->op.lk_type = ((s ? s->access : 0u) | c->o_access) | (((s ? s->deny : 0u) | c->o_deny) << 8);
        /* 渡したい delegation の種類(deleg_grant の前の条件と同じ)。client の番号は所有者の表の持ち主になる */
        const uint32_t want = c->u32e & 0xFF00u;
        const int wr = (want == 0x200u || want == 0x300u) && (c->o_access & OPEN4_SHARE_ACCESS_WRITE);
        if ((want == 0x100u || want == 0x300u || (want == 0x200u && wr)) && c->o_claim != CLAIM_PREVIOUS &&
            n4cb_session_of(ci) != N4_SESSIONS)
            c->op.lk_type |= (wr ? 2u : 1u) << VFS_SHARE_DLG_SH;
        c->op.off = ci;
        c->op.type = VFS_OP_SHARE;
        c->op.cred = &c->cred;
        c->op.done = op_done;
        c->op.ctx = c;
        c->cont = open_share_done;
        if (vfs_share_submit(&c->op) != 0) { s_st.submit_fail++; return done_err(c, NFS4ERR_DELAY); }
        return N4_ASYNC;
    }
    if (s) {
        s->access |= c->o_access;
        s->deny |= c->o_deny;
        if (++s->seqid == 0) s->seqid = 1;
    } else {
        s = n4s_state_new(N4S_OPEN, ci, oi, &k, N4_STATES);
        if (s == NULL) { open_share_undo(c, &k, NULL, oi); return done_err(c, NFS4ERR_RESOURCE); }
        s->fh = c->cur.fh;
        s->exp_id = c->cur.exp_id;
        s->exp_gen = c->cur.exp_gen;
        s->access = c->o_access;
        s->deny = c->o_deny;
    }
    cl->had_state = 1;
    nfs4_stateid_t sid;
    n4s_stateid_of(s, &sid);
    set_current(c, &sid);
    xdr_enc_t *e = E(c);
    put_stateid(e, &sid);
    put_cinfo(e, c->pre.change, c->dattr.change);
    xdr_put_u32(e, OPEN4_RESULT_LOCKTYPE_POSIX);
    n4a_put_bitmap(e, c->sset);
    const uint32_t want = c->u32e & 0xFF00u;
    n4_state_t *dl = deleg_grant(c, &k, ci, want);
    if (c->o_dlg && dl == NULL) {   /* 段階 13.3: 所有者は認めたが渡さなかった: 前から持つものが無ければ所有者の表から外させる */
        const n4_state_t *have = NULL;
        for (const n4_state_t *t = n4s_file_next(&k, NULL); t; t = n4s_file_next(&k, t))
            if (t->in_use && t->kind == N4S_DELEG && t->client == ci && !t->revoked) have = t;
        vfs_share_send(&k, VFS_SOWN_NFS4D | ci, have ? have->dtype : 0u, 0);
    }
    c->o_dlg = 0;
    if (dl) {
        nfs4_stateid_t ds;
        n4s_stateid_of(dl, &ds);
        xdr_put_u32(e, dl->dtype);   /* OPEN_DELEGATE_READ / WRITE */
        put_stateid(e, &ds);
        xdr_put_bool(e, 0);          /* recall */
        if (dl->dtype == 2u) { xdr_put_u32(e, 1u); xdr_put_u64(e, ~0ull); }   /* space_limit: NFS_LIMIT_SIZE、上限なし */
        xdr_put_u32(e, 0);           /* nfsace4 permissions: ALLOW、flag 0、mask 0、who "" */
        xdr_put_u32(e, 0);
        xdr_put_u32(e, 0);
        xdr_put_opaque(e, NULL, 0);
    } else if (want) {   /* OPEN_DELEGATE_NONE_EXT: 渡さない理由 */
        xdr_put_u32(e, 3u);
        xdr_put_u32(e, want == 0x400u ? 0u : 1u);   /* WND4_NOT_WANTED / WND4_CONTENTION */
        if (want != 0x400u) xdr_put_bool(e, 0);     /* ond_server_will_push_deleg */
    } else {
        xdr_put_u32(e, 0);   /* OPEN_DELEGATE_NONE */
    }
    return done(c, NFS4_OK);
}

/* 開いたものを置く。open-owner は、所有者に聞いている間(o_ref)も持っておく: 所有者の表の持ち主はその番号なので */
static int open_finish(n4c_t *c)
{
    const vfs_lkey_t k = { c->cur.fh.fsid, c->cur.fh.ino };
    const uint32_t p = vpart_flock(&k);
    uint32_t oi = N4_OWNERS;
    const int r = open_put_state(c, &oi);
    vpart_funlock(p);
    if (r == N4_ASYNC) { c->o_ref = oi + 1u; return r; }
    const n4_client_t *const cl = sess_client(c);
    if (oi != N4_OWNERS && cl) n4s_owner_put(n4s_client_index(cl), oi);
    if (!vsec_pending()) open_unref(c);
    return r;
}

static int open_access_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    /* knfsd の do_open_permission と同じ: 読みは「読めるか、実行できる」(NFSD_MAY_READ_IF_EXEC)、書きは書ける。
     * 持ち主を特別扱いするのは作ったばかりのときだけ(そこはこの判定に来ない)*/
    const uint32_t ok = (uint32_t)c->op.count;
    if ((c->o_access & OPEN4_SHARE_ACCESS_READ) && !(ok & (VFS_ACC_READ | VFS_ACC_EXECUTE))) return done_err(c, NFS4ERR_ACCESS);
    if ((c->o_access & OPEN4_SHARE_ACCESS_WRITE) && !(ok & VFS_ACC_MODIFY)) return done_err(c, NFS4ERR_ACCESS);
    return open_finish(c);
}

static int open_setattr_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    if (c->o_created) return open_finish(c);
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.len = VFS_ACC_READ | VFS_ACC_MODIFY | VFS_ACC_EXECUTE;
    return submit(c, VFS_OP_ACCESS, open_access_done);
}

/* ファイルが分かった後(LOOKUP / CREATE / GETATTR の結果)*/
static int open_have_file(n4c_t *c, const vfs_attr_t *a, const vfs_fh_t *fh)
{
    c->attr = *a;
    if (a->type == VFS_DIR) return done_err(c, NFS4ERR_ISDIR);
    if (a->type == VFS_LNK) return done_err(c, NFS4ERR_SYMLINK);
    if (a->type != VFS_REG) return done_err(c, NFS4ERR_WRONG_TYPE);
    c->cur.fh = *fh;
    /* 作ったら大きさ・時刻を後から置く。UNCHECKED であったものには大きさだけ(knfsd と同じ)*/
    uint32_t later = 0;
    if (c->o_type == OPEN4_CREATE) {
        if (c->o_created) later = c->sa.mask & (VFS_SA_SIZE | VFS_SA_ATIME | VFS_SA_MTIME | VFS_SA_ATIME_NOW | VFS_SA_MTIME_NOW);
        else if (c->o_how == UNCHECKED4) later = c->sa.mask & VFS_SA_SIZE;
    }
    if (later) {
        vfs_sattr_t sa = c->sa;
        sa.mask = later;
        op_reset(c);
        c->op.fh = *fh;
        c->op.sattr = sa;
        return submit(c, VFS_OP_SETATTR, open_setattr_done);
    }
    if (c->o_created) return open_finish(c);
    op_reset(c);
    c->op.fh = *fh;
    c->op.len = VFS_ACC_READ | VFS_ACC_MODIFY | VFS_ACC_EXECUTE;
    return submit(c, VFS_OP_ACCESS, open_access_done);
}

static int open_lookup_done(n4c_t *c)
{
    vfs_op_t *op = &c->op;
    if (op->status != VFS_OK) return done_err(c, err4(op->status));
    if (c->phase == 2) { c->pre.change = op->dir_attr.change; c->dattr = op->dir_attr; }   /* LOOKUP: 変わっていない */
    if (c->phase == 3) { c->pre.change = 0; c->dattr.change = 0; }                          /* CLAIM_FH / PREVIOUS */
    const vfs_attr_t a = op->attr;
    const vfs_fh_t fh = c->phase == 3 ? c->cur.fh : op->out_fh;
    return open_have_file(c, &a, &fh);
}

static int open_create_done(n4c_t *c)
{
    vfs_op_t *op = &c->op;
    if (op->status == VFS_EEXIST && c->o_how == UNCHECKED4) {
        /* あるのは普通のファイルでない(UNCHECKED の普通のファイルは FS が返す): 種類を引いて ISDIR などにする */
        c->phase = 2;
        op_reset(c);
        c->op.fh = c->o_dir;
        c->op.name = c->name;
        return submit(c, VFS_OP_LOOKUP, open_lookup_done);
    }
    if (op->status != VFS_OK) return done_err(c, err4(op->status));
    c->o_created = !op->existed;
    c->pre = op->pre;
    c->dattr = op->dir_attr;
    if (!c->o_created) { kmemset(c->sset, 0, sizeof(c->sset)); c->pre.change = op->dir_attr.change; }
    const vfs_attr_t a = op->attr;
    const vfs_fh_t fh = op->out_fh;
    return open_have_file(c, &a, &fh);
}

static int op_open(n4c_t *c)
{
    xdr_dec_t *d = &c->d;
    (void)xdr_get_u32(d);                   /* seqid(4.1 では使わない)*/
    const uint32_t acc = xdr_get_u32(d);
    c->o_deny = xdr_get_u32(d);
    (void)xdr_get_u64(d);                   /* open_owner の clientid(4.1 では session の client)*/
    c->o_ownerlen = xdr_get_opaque(d, &c->o_owner, NFS4_OPAQUE_LIMIT);
    c->o_type = xdr_get_u32(d);
    kmemset(&c->sa, 0, sizeof(c->sa));
    kmemset(c->sset, 0, sizeof(c->sset));
    uint32_t sst = 0;
    if (c->o_type == OPEN4_CREATE) {
        c->o_how = xdr_get_u32(d);
        if (c->o_how == UNCHECKED4 || c->o_how == GUARDED4) sst = n4a_decode_sattr(d, c->minor, &c->sa, c->sset, NULL);
        else if (c->o_how == EXCLUSIVE4) { const uint8_t *v = xdr_get_fixed(d, NFS4_VERIFIER); if (v) kmemcpy(c->o_verf, v, NFS4_VERIFIER); }
        else if (c->o_how == EXCLUSIVE4_1) {
            const uint8_t *v = xdr_get_fixed(d, NFS4_VERIFIER);
            if (v) kmemcpy(c->o_verf, v, NFS4_VERIFIER);
            sst = n4a_decode_sattr(d, c->minor, &c->sa, c->sset, NULL);
        } else d->err = 1;
    } else if (c->o_type != OPEN4_NOCREATE) d->err = 1;
    c->o_claim = xdr_get_u32(d);
    uint32_t nst = 0;
    nfs4_stateid_t dsid;
    switch (c->o_claim) {
    case CLAIM_NULL: case CLAIM_DELEGATE_PREV: nst = get_name(d, c->name); break;
    case CLAIM_PREVIOUS: (void)xdr_get_u32(d); break;
    case CLAIM_DELEGATE_CUR: get_stateid(d, &dsid); nst = get_name(d, c->name); break;
    case CLAIM_DELEG_CUR_FH: get_stateid(d, &dsid); break;
    case CLAIM_FH: case CLAIM_DELEG_PREV_FH: break;
    default: d->err = 1; break;
    }
    if (d->err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    c->u32e = acc;
    c->o_access = acc & 0xFFu;
    /* 旗: WANT_* と SIGNAL / PUSH(0x10000 / 0x20000)、RFC 9754 の DELEG_TIMESTAMPS / OPEN_XOR(0x100000 / 0x200000。受けて使わない)*/
    if (c->o_access == 0 || c->o_access > 3u || c->o_deny > 3u || (acc & ~0x31FFFFu)) return done_err(c, NFS4ERR_INVAL);
    if (nst) return done_err(c, nst);
    if (sst) return done_err(c, sst);
    if (c->o_claim == CLAIM_DELEGATE_CUR || c->o_claim == CLAIM_DELEG_CUR_FH) return done_err(c, NFS4ERR_BAD_STATEID);
    if (c->o_claim == CLAIM_DELEGATE_PREV || c->o_claim == CLAIM_DELEG_PREV_FH) return done_err(c, NFS4ERR_NOTSUPP);
    n4_client_t *cl = sess_client(c);
    if (cl == NULL) return done_err(c, NFS4ERR_OP_NOT_IN_SESSION);
    const int grace = n4s_in_grace();
    if (c->o_claim == CLAIM_PREVIOUS) {
        if (!grace || cl->reclaim_done) return done_err(c, NFS4ERR_NO_GRACE);
        if (!cl->reclaim_ok) return done_err(c, NFS4ERR_RECLAIM_BAD);
    } else if (grace || !cl->reclaim_done) {
        /* grace の間、または RECLAIM_COMPLETE の前の普通の OPEN は GRACE(RFC 8881 18.51.3、knfsd と同じ)*/
        return done_err(c, NFS4ERR_GRACE);
    }
    c->o_created = 0;
    c->o_share = 0;
    c->o_dlg = 0;
    kmemset(&c->pre, 0, sizeof(c->pre));
    kmemset(&c->dattr, 0, sizeof(c->dattr));
    if (c->o_claim == CLAIM_NULL) {
        if (c->cur.pseudo) return done_err(c, c->o_type == OPEN4_CREATE ? NFS4ERR_ROFS : NFS4ERR_ISDIR);
        const nfs_export_t *x = exp_of(&c->cur);
        if (x == NULL) return done_err(c, NFS4ERR_STALE);
        if (c->o_type == OPEN4_CREATE && x->ro) return done_err(c, NFS4ERR_ROFS);
        if ((c->o_access & OPEN4_SHARE_ACCESS_WRITE) && x->ro) return done_err(c, NFS4ERR_ROFS);
        make_cred(c, x);
        c->o_dir = c->cur.fh;
        op_reset(c);
        c->op.fh = c->cur.fh;
        c->op.name = c->name;
        if (c->o_type == OPEN4_CREATE) {
            c->op.sattr = c->sa;
            c->op.sattr.mask &= VFS_SA_MODE | VFS_SA_UID | VFS_SA_GID;
            if (!(c->op.sattr.mask & VFS_SA_MODE)) { c->op.sattr.mask |= VFS_SA_MODE; c->op.sattr.mode = 0666u; }
            if (c->o_how == GUARDED4) c->op.flags = VFS_CF_EXCL;
            if (c->o_how == EXCLUSIVE4 || c->o_how == EXCLUSIVE4_1) {
                c->op.flags = VFS_CF_VERF;
                uint64_t v = 0;
                for (uint32_t i = 0; i < NFS4_VERIFIER; i++) v = (v << 8) | c->o_verf[i];
                c->op.verf = v;
            }
            return submit(c, VFS_OP_CREATE, open_create_done);
        }
        c->phase = 2;
        return submit(c, VFS_OP_LOOKUP, open_lookup_done);
    }
    /* CLAIM_FH / CLAIM_PREVIOUS: いまのハンドルのファイル */
    if (c->cur.pseudo) return done_err(c, NFS4ERR_ISDIR);
    make_cred(c, exp_of(&c->cur));
    c->phase = 3;
    op_reset(c);
    c->op.fh = c->cur.fh;
    return submit(c, VFS_OP_GETATTR, open_lookup_done);
}

static const nfs4_stateid_t s_invalid_sid = { 0xFFFFFFFFu, { 0 } };

static int close_file(n4c_t *c)
{
    (void)xdr_get_u32(&c->d);
    nfs4_stateid_t sid;
    get_stateid(&c->d, &sid);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    uint32_t st = use_current(c, &sid);
    if (st) return done_err(c, st);
    n4_client_t *cl = sess_client(c);
    n4_state_t *s;
    st = n4s_state_find(&sid, cl ? cl->clientid : 0, &s);
    if (st) return done_err(c, st);
    if (s->kind != N4S_OPEN || s->key.ino != c->cur.fh.ino || s->key.fsid != c->cur.fh.fsid) return done_err(c, NFS4ERR_BAD_STATEID);
    if (n4s_open_has_locks(s)) return done_err(c, NFS4ERR_LOCKS_HELD);
    /* その open の lock の state を open ごとの鎖で捨てる(段階 10、PLAN.md 7.1 の区切り D)。捨てると鎖から外れるので頭から取る */
    for (n4_state_t *t = n4s_open_lock_next(s, NULL); t; t = n4s_open_lock_next(s, NULL)) n4s_state_free(t);
    n4s_state_free(s);
    put_stateid(E(c), &s_invalid_sid);
    c->cur_sid_valid = 0;
    return done(c, NFS4_OK);
}

static int open_downgrade_file(n4c_t *c)
{
    nfs4_stateid_t sid;
    get_stateid(&c->d, &sid);
    (void)xdr_get_u32(&c->d);
    const uint32_t acc = xdr_get_u32(&c->d) & 0xFFu;
    const uint32_t deny = xdr_get_u32(&c->d);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    uint32_t st = use_current(c, &sid);
    if (st) return done_err(c, st);
    n4_client_t *cl = sess_client(c);
    n4_state_t *s;
    st = n4s_state_find(&sid, cl ? cl->clientid : 0, &s);
    if (st) return done_err(c, st);
    if (s->kind != N4S_OPEN || s->key.ino != c->cur.fh.ino || s->key.fsid != c->cur.fh.fsid) return done_err(c, NFS4ERR_BAD_STATEID);
    if (acc == 0 || acc > 3u || deny > 3u || (acc & ~s->access) || (deny & ~s->deny)) return done_err(c, NFS4ERR_INVAL);
    s->access = acc;
    s->deny = deny;
    if (vfs_share_remote(&s->key)) vfs_share_send(&s->key, n4s_share_owner(s->owner), acc, deny);   /* 段階 13.3: 弱めたことを所有者へ */
    if (++s->seqid == 0) s->seqid = 1;
    n4s_stateid_of(s, &sid);
    set_current(c, &sid);
    put_stateid(E(c), &sid);
    return done(c, NFS4_OK);
}

/* ================================================================
 * 拡張属性(4.2、RFC 8276)
 * ================================================================ */
enum { SETXATTR4_EITHER = 0, SETXATTR4_CREATE = 1, SETXATTR4_REPLACE = 2 };

static int getxattr_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    xdr_enc_t *e = E(c);
    const uint32_t n = (uint32_t)c->op.count;
    xdr_patch_u32(e, c->data_pos - 4u, n);
    e->len = c->data_pos + n;
    while (e->len & 3u) e->p[e->len++] = 0;
    return done(c, NFS4_OK);
}

/* xattrkey4: 長さ 1〜255、0 を含まない('/' や "." も受ける。knfsd と同じ)*/
static uint32_t get_xname(xdr_dec_t *d, char *out)
{
    const uint8_t *p;
    const uint32_t n = xdr_get_opaque(d, &p, 8192u);
    if (d->err) return NFS4ERR_BADXDR;
    if (n == 0) return NFS4ERR_INVAL;
    if (n > 255u) return NFS4ERR_NAMETOOLONG;
    for (uint32_t i = 0; i < n; i++) if (p[i] == 0) return NFS4ERR_BADCHAR;
    if (p[0] == VFS_XA_INTERNAL) return NFS4ERR_INVAL;   /* サーバの内側で使う名前(SMB のセキュリティ記述子など)は触らせない */
    kmemcpy(out, p, n);
    out[n] = 0;
    return 0;
}

static int op_getxattr(n4c_t *c)
{
    const uint32_t st = get_xname(&c->d, c->name);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (st) return done_err(c, st);
    if (c->cur.pseudo) return done_err(c, NFS4ERR_NOXATTR);
    xdr_enc_t *e = E(c);
    (void)xdr_reserve_u32(e);
    c->data_pos = e->len;
    uint32_t cap = room(c) & ~3u;
    if (cap > 65536u) cap = 65536u;
    if (c->data_pos + cap + 4u > e->cap) cap = e->cap > c->data_pos + 4u ? (e->cap - c->data_pos - 4u) & ~3u : 0;
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.name = c->name;
    c->op.buf = e->p + c->data_pos;
    c->op.len = cap;
    return submit(c, VFS_OP_GETXATTR, getxattr_done);
}

static int setxattr_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    put_cinfo(E(c), c->op.pre.change, c->op.attr.change);
    return done(c, NFS4_OK);
}

/* SETXATTR / REMOVEXATTR */
static int op_setxattr(n4c_t *c)
{
    uint32_t opt = 0, vlen = 0;
    const uint8_t *val = NULL;
    if (c->opnum == OP_SETXATTR) opt = xdr_get_u32(&c->d);
    const uint32_t st = get_xname(&c->d, c->name);
    if (c->opnum == OP_SETXATTR) vlen = xdr_get_opaque(&c->d, &val, 65536u);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (st) return done_err(c, st);
    if (opt > SETXATTR4_REPLACE) return done_err(c, NFS4ERR_INVAL);
    const uint32_t wst = check_writable(c);
    if (wst) return done_err(c, wst);
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.name = c->name;
    if (c->opnum == OP_SETXATTR) {
        c->op.buf = (void *)(uintptr_t)val;
        c->op.len = vlen;
        c->op.flags = opt == SETXATTR4_CREATE ? VFS_XA_CREATE : opt == SETXATTR4_REPLACE ? VFS_XA_REPLACE : 0u;
        return submit(c, VFS_OP_SETXATTR, setxattr_done);
    }
    return submit(c, VFS_OP_REMOVEXATTR, setxattr_done);
}

static int listxattrs_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    xdr_enc_t *e = E(c);
    const uint8_t *p = (const uint8_t *)c->call->scratch;
    const uint32_t n = (uint32_t)c->op.count;
    if (n == 0 && !c->op.eof) return done_err(c, NFS4ERR_TOOSMALL);
    xdr_put_u64(e, c->u64a + n);   /* 次の cookie = 名前の番号 */
    xdr_put_u32(e, n);
    for (uint32_t i = 0; i < n; i++) {
        xdr_put_opaque(e, p + 1, p[0]);
        p += 1u + p[0];
    }
    xdr_put_bool(e, c->op.eof);
    return done(c, NFS4_OK);
}

static int op_listxattrs(n4c_t *c)
{
    c->u64a = xdr_get_u64(&c->d);
    const uint32_t maxcount = xdr_get_u32(&c->d);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) {
        xdr_put_u64(E(c), 0);
        xdr_put_u32(E(c), 0);
        xdr_put_bool(E(c), 1);
        return done(c, NFS4_OK);
    }
    /* maxcount は cookie(8)+ 数(4)+ 名前(4 + 詰め物)+ eof(4)。名前 1 つの [長さ][名前] は XDR で 4 + 詰め物になる */
    uint32_t cap = maxcount > 16u ? maxcount - 16u : 0u;
    if (cap > c->call->scratch_cap) cap = c->call->scratch_cap;
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.off = c->u64a;
    c->op.buf = c->call->scratch;
    c->op.len = cap / 4u * 3u;   /* 詰め物の分を見込む(名前の XDR は 1 + 長さ より大きい)*/
    return submit(c, VFS_OP_LISTXATTR, listxattrs_done);
}

/* ================================================================
 * LOCK / LOCKT / LOCKU(範囲ロックの表は NLM と共有)
 * ================================================================ */
enum { READ_LT = 1, WRITE_LT = 2, READW_LT = 3, WRITEW_LT = 4 };
#define N4_LEN_ALL 0xFFFFFFFFFFFFFFFFull

/* 0 / NFS4ERR_INVAL。長さ 0 は INVAL、全部 1 は終わりまで、あふれる範囲は INVAL(RFC 8881 18.10.3)*/
static uint32_t lock_range(uint64_t off, uint64_t len, uint64_t *s, uint64_t *e)
{
    if (len == 0) return NFS4ERR_INVAL;
    *s = off;
    if (len == N4_LEN_ALL) { *e = VFS_LEND; return 0; }
    if (off + len < off || off + len - 1u < off) return NFS4ERR_INVAL;
    *e = off + len - 1u;
    return 0;
}

static void put_denied(n4c_t *c, const vfs_lconf_t *k)
{
    xdr_enc_t *e = E(c);
    xdr_put_u64(e, k->start);
    xdr_put_u64(e, k->end == VFS_LEND ? N4_LEN_ALL : k->end - k->start + 1u);
    xdr_put_u32(e, k->type == VFS_LK_WRITE ? WRITE_LT : READ_LT);
    if ((k->owner >> 56) == (VFS_LOWN_NFS4 >> 56) && (uint32_t)k->owner < N4_OWNERS && g_n4_owner[(uint32_t)k->owner].in_use) {
        const n4_owner_t *o = &g_n4_owner[(uint32_t)k->owner];
        xdr_put_u64(e, g_n4_client[o->client].clientid);
        xdr_put_opaque(e, o->data, o->len);
    } else {   /* NLM などほかのプロトコルの持ち主 */
        xdr_put_u64(e, 0);
        xdr_put_opaque(e, NULL, 0);
    }
}

/* LOCK の終わり: r = 0 置けた / 1 衝突(*k)/ 負 = 表が満ちた */
static int lock_tail(n4c_t *c, n4_state_t *ls, int r, const vfs_lconf_t *k)
{
    if (r > 0) {
        if (ls->seqid == 0) n4s_state_free(ls);   /* 作ったばかりの stateid は捨てる */
        E(c)->len = c->op_pos + 4u;
        put_denied(c, k);
        return done(c, NFS4ERR_DENIED);
    }
    if (r < 0) { if (ls->seqid == 0) n4s_state_free(ls); return done_err(c, NFS4ERR_RESOURCE); }
    if (++ls->seqid == 0) ls->seqid = 1;
    n4_client_t *cl = sess_client(c);
    if (cl) cl->had_state = 1;
    nfs4_stateid_t sid;
    n4s_stateid_of(ls, &sid);
    set_current(c, &sid);
    put_stateid(E(c), &sid);
    return done(c, NFS4_OK);
}

/* 段階 13.3: 所有者でない FS のロックは所有者へ聞く(c->u32a = lock の state の番号、u32b = 書き、u32c = 置き直した回数、
 * u64a / u64b = 範囲)*/
static int lock_remote_cont(n4c_t *c);
static int lock_remote_submit(n4c_t *c)
{
    n4_state_t *ls = &g_n4_state[c->u32a];
    op_reset(c);
    c->op.fh = c->cur.fh;
    c->op.lk_owner = n4s_lock_owner_id(ls->owner);
    c->op.lk_type = c->u32b ? VFS_LK_WRITE : VFS_LK_READ;
    c->op.off = c->u64a;
    c->op.len = c->u64b;
    return submit(c, VFS_OP_LOCK, lock_remote_cont);
}
static int lock_remote_excl(n4c_t *c)
{
    n4_state_t *ls = &g_n4_state[c->u32a];
    const int r = c->op.status == VFS_OK ? 0 : c->op.status == VFS_EAGAIN ? 1 : -1;
    if (r == 0 && sess_client(c) == NULL) return done_err(c, NFS4ERR_BADSESSION);
    vfs_lconf_t k = { c->op.lkc_owner, c->op.lkc_type, c->op.lkc_start, c->op.lkc_end };
    /* courteous: 相手が自分の客で lease が切れていれば捨てて置き直す(捨てたロックの外しは、置き直しより先に所有者へ届く)*/
    if (r > 0 && c->u32c < N4_CLIENTS && (k.owner >> 56) == (VFS_LOWN_NFS4 >> 56) && (uint32_t)k.owner < N4_OWNERS) {
        const uint32_t who = g_n4_owner[(uint32_t)k.owner].client;
        if (who != ls->client && n4s_courtesy_expire(who)) { c->u32c++; return lock_remote_submit(c); }
    }
    return lock_tail(c, ls, r, &k);
}

/* 相手の持ち主を読み、lease が切れていれば捨てるので、独占の中で(プロトコルのコアでだけ来る)*/
static int lock_remote_cont(n4c_t *c)
{
    vsec_excl_begin();
    const int r = lock_remote_excl(c);
    vsec_excl_end();
    return r;
}

static int lockt_remote_cont(n4c_t *c)
{
    if (c->op.status == VFS_EAGAIN) {
        const vfs_lconf_t k = { c->op.lkc_owner, c->op.lkc_type, c->op.lkc_start, c->op.lkc_end };
        vsec_excl_begin();
        put_denied(c, &k);
        vsec_excl_end();
        return done(c, NFS4ERR_DENIED);
    }
    if (c->op.status != VFS_OK) return done_err(c, NFS4ERR_RESOURCE);
    return done(c, NFS4_OK);
}

static int lock_file(n4c_t *c)
{
    xdr_dec_t *d = &c->d;
    const uint32_t lt = xdr_get_u32(d);
    const int reclaim = xdr_get_bool(d);
    const uint64_t off = xdr_get_u64(d), len = xdr_get_u64(d);
    const int newo = xdr_get_bool(d);
    nfs4_stateid_t osid, lsid;
    const uint8_t *own = NULL;
    uint32_t olen = 0;
    if (newo) {
        (void)xdr_get_u32(d);
        get_stateid(d, &osid);
        (void)xdr_get_u32(d);
        (void)xdr_get_u64(d);
        olen = xdr_get_opaque(d, &own, NFS4_OPAQUE_LIMIT);
    } else {
        get_stateid(d, &lsid);
        (void)xdr_get_u32(d);
    }
    if (d->err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (lt < READ_LT || lt > WRITEW_LT) return done_err(c, NFS4ERR_INVAL);
    uint64_t s, e;
    uint32_t st = lock_range(off, len, &s, &e);
    if (st) return done_err(c, st);
    n4_client_t *cl = sess_client(c);
    if (cl == NULL) return done_err(c, NFS4ERR_OP_NOT_IN_SESSION);
    const int grace = n4s_in_grace();
    if (reclaim) {
        if (!grace || cl->reclaim_done) return done_err(c, NFS4ERR_NO_GRACE);
        if (!cl->reclaim_ok) return done_err(c, NFS4ERR_RECLAIM_BAD);
    } else if (grace) {
        return done_err(c, NFS4ERR_GRACE);
    }
    n4_state_t *ls = NULL, *open = NULL;
    if (newo) {
        st = use_current(c, &osid);
        if (st) return done_err(c, st);
        st = n4s_state_find(&osid, cl->clientid, &open);
        if (st) return done_err(c, st);
        if (open->kind != N4S_OPEN || open->key.ino != c->cur.fh.ino || open->key.fsid != c->cur.fh.fsid) return done_err(c, NFS4ERR_BAD_STATEID);
        const uint32_t oi = n4s_owner_get(n4s_client_index(cl), N4O_LOCK, own, olen, 1);
        if (oi == N4_OWNERS) return done_err(c, NFS4ERR_RESOURCE);
        /* (lock-owner, ファイル) の lock の state をファイルの鎖で探す(段階 10、PLAN.md 7.1 の区切り D)*/
        for (n4_state_t *t = n4s_file_next(&open->key, NULL); t; t = n4s_file_next(&open->key, t))
            if (t->in_use && t->kind == N4S_LOCK && t->owner == oi && (ls == NULL || t < ls)) ls = t;
        if (ls == NULL) {
            ls = n4s_state_new(N4S_LOCK, n4s_client_index(cl), oi, &open->key, n4s_state_index(open));
            if (ls == NULL) { n4s_owner_put(n4s_client_index(cl), oi); return done_err(c, NFS4ERR_RESOURCE); }
            ls->fh = open->fh;
            ls->exp_id = open->exp_id;
            ls->exp_gen = open->exp_gen;
            ls->seqid = 0;   /* 下で 1 にする */
        }
        n4s_owner_put(n4s_client_index(cl), oi);   /* この後は ls が持つ */
    } else {
        st = use_current(c, &lsid);
        if (st) return done_err(c, st);
        st = n4s_state_find(&lsid, cl->clientid, &ls);
        if (st) return done_err(c, st);
        if (ls->kind != N4S_LOCK) return done_err(c, NFS4ERR_BAD_STATEID);
        open = &g_n4_state[ls->open];
    }
    if (ls->key.ino != c->cur.fh.ino || ls->key.fsid != c->cur.fh.fsid) return done_err(c, NFS4ERR_BAD_STATEID);
    const int wr = lt == WRITE_LT || lt == WRITEW_LT;
    if (wr && !(open->access & OPEN4_SHARE_ACCESS_WRITE)) return done_err(c, NFS4ERR_OPENMODE);
    if (!wr && !(open->access & OPEN4_SHARE_ACCESS_BOTH)) return done_err(c, NFS4ERR_OPENMODE);
    if (vfs_lock_remote(&ls->key)) {   /* 段階 13.3: 所有者へ聞く */
        c->u32a = n4s_state_index(ls);
        c->u32b = (uint32_t)wr;
        c->u32c = 0;
        c->u64a = s;
        c->u64b = e;
        return lock_remote_submit(c);
    }
    vfs_lconf_t k;
    int r = vfs_lock_set(&ls->key, n4s_lock_owner_id(ls->owner), wr ? VFS_LK_WRITE : VFS_LK_READ, s, e, &k);
    /* courteous: 衝突の相手が lease の切れた client なら捨てて置き直す(相手が何人いても)*/
    for (uint32_t pass = 0; r > 0 && pass < N4_CLIENTS; pass++) {
        if ((k.owner >> 56) != (VFS_LOWN_NFS4 >> 56) || (uint32_t)k.owner >= N4_OWNERS) break;
        const uint32_t who = g_n4_owner[(uint32_t)k.owner].client;
        if (who == ls->client || !n4s_courtesy_expire(who)) break;
        r = vfs_lock_set(&ls->key, n4s_lock_owner_id(ls->owner), wr ? VFS_LK_WRITE : VFS_LK_READ, s, e, &k);
    }
    return lock_tail(c, ls, r, &k);
}

static int lockt_file(n4c_t *c)
{
    xdr_dec_t *d = &c->d;
    const uint32_t lt = xdr_get_u32(d);
    const uint64_t off = xdr_get_u64(d), len = xdr_get_u64(d);
    (void)xdr_get_u64(d);
    const uint8_t *own;
    const uint32_t olen = xdr_get_opaque(d, &own, NFS4_OPAQUE_LIMIT);
    if (d->err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (c->cur.pseudo) return done_err(c, NFS4ERR_ISDIR);
    if (lt < READ_LT || lt > WRITEW_LT) return done_err(c, NFS4ERR_INVAL);
    uint64_t s, e;
    uint32_t st = lock_range(off, len, &s, &e);
    if (st) return done_err(c, st);
    if (n4s_in_grace()) return done_err(c, NFS4ERR_GRACE);
    n4_client_t *cl = sess_client(c);
    const uint32_t oi = cl ? n4s_owner_get(n4s_client_index(cl), N4O_LOCK, own, olen, 0) : N4_OWNERS;
    const uint64_t ow = oi == N4_OWNERS ? (VFS_LOWN_NFS4 | 0xFFFFFFFFull) : n4s_lock_owner_id(oi);
    const vfs_lkey_t key = { c->cur.fh.fsid, c->cur.fh.ino };
    if (cl) n4s_owner_put(n4s_client_index(cl), oi);   /* 無くなっても、同じ番号の持ち主はこのファイルにまだロックを持てない */
    vfs_lconf_t k;
    const int wr = lt == WRITE_LT || lt == WRITEW_LT;
    if (vfs_lock_remote(&key)) {   /* 段階 13.3: 所有者へ聞く */
        op_reset(c);
        c->op.fh = c->cur.fh;
        c->op.lk_owner = ow;
        c->op.lk_type = wr ? VFS_LK_WRITE : VFS_LK_READ;
        c->op.off = s;
        c->op.len = e;
        return submit(c, VFS_OP_LOCKT, lockt_remote_cont);
    }
    if (vfs_lock_test(&key, ow, wr ? VFS_LK_WRITE : VFS_LK_READ, s, e, &k)) {
        put_denied(c, &k);
        return done(c, NFS4ERR_DENIED);
    }
    return done(c, NFS4_OK);
}

static int locku_file(n4c_t *c)
{
    xdr_dec_t *d = &c->d;
    const uint32_t lt = xdr_get_u32(d);
    (void)xdr_get_u32(d);
    nfs4_stateid_t sid;
    get_stateid(d, &sid);
    const uint64_t off = xdr_get_u64(d), len = xdr_get_u64(d);
    if (d->err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    if (lt < READ_LT || lt > WRITEW_LT) return done_err(c, NFS4ERR_INVAL);
    uint64_t s, e;
    uint32_t st = lock_range(off, len, &s, &e);
    if (st) return done_err(c, st);
    st = use_current(c, &sid);
    if (st) return done_err(c, st);
    n4_client_t *cl = sess_client(c);
    n4_state_t *ls;
    st = n4s_state_find(&sid, cl ? cl->clientid : 0, &ls);
    if (st) return done_err(c, st);
    if (ls->kind != N4S_LOCK || ls->key.ino != c->cur.fh.ino || ls->key.fsid != c->cur.fh.fsid) return done_err(c, NFS4ERR_BAD_STATEID);
    if (vfs_lock_unlock_any(&ls->key, n4s_lock_owner_id(ls->owner), s, e) < 0) return done_err(c, NFS4ERR_RESOURCE);
    if (++ls->seqid == 0) ls->seqid = 1;
    n4s_stateid_of(ls, &sid);
    set_current(c, &sid);
    put_stateid(E(c), &sid);
    return done(c, NFS4_OK);
}

/* ================================================================
 * そのほか
 * ================================================================ */
static int op_backchannel_ctl(n4c_t *c)
{
    const uint32_t prog = xdr_get_u32(&c->d);
    cbsec_t cbs;
    if (get_cb_sec(&c->d, &cbs) || c->d.err) return done_err(c, NFS4ERR_BADXDR);
    n4_session_t *const s = cur_sess(c);
    if (s) {
        s->cb_prog = prog;
        set_cb_sec(s, &cbs);
    }
    return done(c, NFS4_OK);
}

/* ---- ディレクトリの delegation(段階 10、RFC 8881 10.9 / 18.39)----
 * 客(Linux 7.0)は LOOKUP の後に GET_DIR_DELEGATION を求め、持っている間はそのディレクトリの属性と名前の引きを
 * 確かめ直さない(actimeo=0 でも stat 1 回が GETATTR 1 回で済む。前は道筋のディレクトリごとに確かめて 7 回)。
 * 知らせ(CB_NOTIFY)は出さない(gddr_notification は空)。ほかの人がディレクトリの中身か属性を変えるときは呼び戻す:
 *  - **変える前に待たせる**(FS の門 vfs_set_dir_gate。knfsd が相手に DELAY を返して返却を待つのと同じ考え)。FS は変える
 *    操作を始める前に門に聞き、ほかの客の delegation があれば呼び戻しを出して、返るか取り消すまで操作を待たせる。
 *    NFSv3・SMB・ほかの NFSv4 の客の全部が通る。持ち主の客自身の変更(vfs_op_t の origin)は待たせない
 *    (knfsd の nfsd_breaker_owns_lease と同じ)。
 *    変えてから呼び戻すのでは足りない: 客(Linux 7.0)は DELEGRETURN の COMPOUND の GETATTR で新しい change を受けても、
 *    まだ delegation を持っているので自分の変更と見て、名前の引き(無いという覚えも)を確かめ直さなくなる(実機で、NFSv3 で
 *    作ったファイルが 5 秒たっても見えなかった)。
 *  - 門を通って変えている途中のディレクトリ(vfs_dir_busy)と .snapshot には渡さない(変更が後から入るので)。
 *  - 門を通らない変更(子のディレクトリが移って .. が変わる、FS の内側)は、変えた後の口(vfs_set_dir_hook)で呼び戻す。
 *  - 口と門の中では印を付けて並べるだけ(1 つのディレクトリを多くの客が持つと CB_RECALL を作るのが 50 us を超えるので)、
 *    送るのは nfs4 のジョブ(1 step に DD_SEND_STEP 個まで)。
 *  - lease の間に DELEGRETURN が来なければ取り消す(ファイルの delegation と同じ。取り消すと門が開く)。
 * 渡さない(GDD4_UNAVAIL): 擬似の根、.snapshot、変えている途中、back channel が無い、数が DD_MAX に達した、
 * 同じ客の前のものが呼び戻し中。 */
#define DD_MAX       4096u   /* 生きているディレクトリの delegation の上限(state の表 16,384 の 1/4)*/
#define DD_QUEUE     1024u   /* 呼び戻しの待ち(送る前)と、返るのを待つもの */
#define DD_SEND_STEP 8u
static uint32_t s_dd_on = 1u;
typedef struct { uint32_t idx, gen; } dd_ent_t;
static struct {   /* ディレクトリの区画ごと(段階 29.4)*/
    dd_ent_t send[DD_QUEUE], wait[DD_QUEUE];
    uint32_t nsend, nwait;
} s_ddq[VPART_MAX];   /* その区画のロックを持って触る */
static struct { uint64_t asked, granted, unavail, recalls, revoked, inline_sent, hooks, gone, peer_asked, peer_denied, peer_recalls; } s_dd;

static void dd_recall_now(n4_state_t *d)
{
    d->recall_t = timer_now();
    A_INC(s_dd.recalls);
    if (n4cb_recall(d) != 0) d->recall_t = 0;   /* back channel が無い: 次の見回りで取り消す */
    const uint32_t p = vpart_file(&d->key);
    if (s_ddq[p].nwait < DD_QUEUE) s_ddq[p].wait[s_ddq[p].nwait++] = (dd_ent_t){ n4s_state_index(d), d->idx_gen };
}

/* 組 g を渡す(vfs_part.h): その組のディレクトリの分を、受け取る区画の列へ移す。入り切らない分は残す(前と同じく、入らなければ
 * DELEGRETURN を待つだけになる)*/
static void dd_move(uint32_t kind, uint32_t g, uint32_t from, uint32_t to)
{
    if (kind != VPART_FILE) return;
    for (uint32_t k = 0; k < 2u; k++) {
        dd_ent_t *a = k ? s_ddq[from].wait : s_ddq[from].send, *b = k ? s_ddq[to].wait : s_ddq[to].send;
        uint32_t *na = k ? &s_ddq[from].nwait : &s_ddq[from].nsend, *nb = k ? &s_ddq[to].nwait : &s_ddq[to].nsend;
        for (uint32_t i = 0; i < *na;) {
            if (vpart_kgrp(&g_n4_state[a[i].idx].key) != g || *nb == DD_QUEUE) { i++; continue; }
            b[(*nb)++] = a[i];
            a[i] = a[--*na];
        }
    }
}

/* fsid / ino のディレクトリの、origin でない客の生きている delegation に呼び戻しの印を付けて並べる。その数を返す
 * (呼び戻し中のものも数える。取り消したものは数えない)*/
static uint32_t dd_scan(uint64_t fsid, uint64_t ino, uint32_t origin)
{
    uint32_t n = 0;
    const vfs_lkey_t k = { fsid, ino };
    const uint32_t lp = vpart_flock(&k);
    for (n4_state_t *d = n4s_file_next(&k, NULL); d; d = n4s_file_next(&k, d)) {
        if (!d->in_use || d->kind != N4S_DELEG || d->dtype != N4_DT_DIR || d->revoked) continue;
        if (origin != 0 && d->client + 1u == origin) continue;
        n++;
        if (d->recalled) continue;
        d->recalled = 1;
        const uint32_t p = vpart_file(&k);
        if (s_ddq[p].nsend < DD_QUEUE) {
            s_ddq[p].send[s_ddq[p].nsend++] = (dd_ent_t){ n4s_state_index(d), d->idx_gen };
        } else {
            d->recalled = 0;   /* 待ちが一杯: 次に聞かれたとき(門は繰り返し聞く)に並べる。送れるのはプロトコルのコアだけ(段階 29.5c)*/
            A_INC(s_dd.inline_sent);
        }
    }
    vpart_funlock(lp);
    return n;
}

/* FS の門: 変える前(FS のジョブの step の中、待っている間は繰り返し)。1 = 待て */
static int dd_dir_gate(uint64_t fsid, uint64_t ino, uint32_t origin)
{
    if (A_GET(g_n4_ndirdeleg) == 0) return 0;
    return dd_scan(fsid, ino, origin) != 0;
}

/* FS の口: 変わった後(門を通らない変更の分)*/
static void dd_changed(uint64_t fsid, uint64_t ino, uint32_t origin)
{
    if (origin == VFS_ORIGIN_GONE) {
        /* ディレクトリが消えた: 客は PUTFH が STALE になって返せないので、持ち主のも含めて捨てる(残すと client が
         * DESTROY_CLIENTID で CLIENTID_BUSY になる)*/
        const vfs_lkey_t k = { fsid, ino };
        const uint32_t lp = vpart_flock(&k);
        n4_state_t *d = n4s_file_next(&k, NULL);
        while (d) {
            n4_state_t *nx = n4s_file_next(&k, d);
            if (d->in_use && d->kind == N4S_DELEG && d->dtype == N4_DT_DIR) {
                if (d->revoked && g_n4_client[d->client].revoked) (void)__atomic_fetch_sub(&g_n4_client[d->client].revoked, 1u, __ATOMIC_RELAXED);
                n4s_state_free(d);
                A_INC(s_dd.gone);
            }
            d = nx;
        }
        vpart_funlock(lp);
        return;
    }
    if (dd_scan(fsid, ino, origin)) A_INC(s_dd.hooks);   /* 門の後に変わった(呼び戻しが後になった)数 */
}

/* 操作を出したコアで呼ばれる: 区間の中で触る(段階 29.5c)*/
static void dd_dir_changed(uint64_t fsid, uint64_t ino, uint32_t origin)
{
    if (A_GET(g_n4_ndirdeleg) == 0 || vsec_enter_wait() != 0) return;
    dd_changed(fsid, ino, origin);
    vsec_leave();
}

/* nfs4 のジョブから: 呼び戻しを送り、返らないものを取り消す */
static void dd_step(void)
{
    static uint32_t part;   /* 全部の区画の合計で 1 step に DD_SEND_STEP 個まで。続きは同じ区画から */
    if (A_GET(g_n4_ndirdeleg) == 0) return;
    uint32_t n = 0;
    for (uint32_t k = 0; k < vpart_n(); k++) {
        const uint32_t p = part < vpart_n() ? part : 0u;
        if (A_GET(s_ddq[p].nsend) == 0) { part = p + 1u; continue; }
        vpart_lock(VPART_FILE, p);
        while (s_ddq[p].nsend > 0 && n < DD_SEND_STEP) {
            const dd_ent_t q = s_ddq[p].send[--s_ddq[p].nsend];   /* 後ろから(順は問わない)*/
            n4_state_t *d = &g_n4_state[q.idx];
            if (!d->in_use || d->idx_gen != q.gen || d->revoked) continue;
            dd_recall_now(d);
            n++;
        }
        vpart_unlock(VPART_FILE, p);
        if (n >= DD_SEND_STEP) return;
        part = p + 1u;
    }
}

static void dd_tick(void)
{
    for (uint32_t p = 0; p < vpart_n(); p++) {
    if (A_GET(s_ddq[p].nwait) == 0) continue;
    vpart_lock(VPART_FILE, p);
    for (uint32_t w = 0; w < s_ddq[p].nwait;) {
        n4_state_t *d = &g_n4_state[s_ddq[p].wait[w].idx];
        int drop = !d->in_use || d->idx_gen != s_ddq[p].wait[w].gen || d->revoked;
        if (!drop && (d->recall_t == 0 || get_us_from(d->recall_t) >= (uint64_t)NFS4_LEASE_S * 1000000ull)) {
            d->revoked = 1;
            (void)__atomic_fetch_add(&g_n4_client[d->client].revoked, 1u, __ATOMIC_RELAXED);
            A_INC(s_dd.revoked);
            if (vfs_share_remote(&d->key)) vfs_share_send(&d->key, VFS_SOWN_NFS4DD | d->client, 0, 0);   /* 段階 13.3: 所有者の門を開ける */
            osal_log(OSAL_LOG_INFO, "nfs4: 返らないディレクトリの delegation を取り消した(client %llx)\n",
                     (unsigned long long)g_n4_client[d->client].clientid);
            drop = 1;
        }
        if (drop) s_ddq[p].wait[w] = s_ddq[p].wait[--s_ddq[p].nwait];
        else w++;
    }
    vpart_unlock(VPART_FILE, p);
    }
}

static int gdd_share_done(n4c_t *c);
static int gdd_grant(n4c_t *c)   /* ディレクトリの区画のロックの中 */
{
    if (c->op.status != VFS_OK) return done_err(c, err4(c->op.status));
    if (c->op.attr.type != VFS_DIR) return done_err(c, NFS4ERR_NOTDIR);
    n4_client_t *cl = sess_client(c);
    if (cl == NULL) return done_err(c, NFS4ERR_BADSESSION);
    const uint32_t ci = n4s_client_index(cl);
    const vfs_lkey_t k = { c->cur.fh.fsid, c->cur.fh.ino };
    n4_state_t *dl = NULL;
    int busy = 0;
    for (n4_state_t *t = n4s_file_next(&k, NULL); t; t = n4s_file_next(&k, t)) {
        if (!t->in_use || t->kind != N4S_DELEG || t->dtype != N4_DT_DIR || t->client != ci) continue;
        if (t->recalled || t->revoked) busy = 1;
        else dl = t;   /* もう持っている: 同じものを返す */
    }
    const int asked = c->o_share == 2u;
    c->o_share = 0;
    if (dl == NULL && !busy && s_dd_on && A_GET(g_n4_ndirdeleg) < DD_MAX && c->cur.fh.ino != VFS_SNAPDIR_INO &&
        !vfs_dir_busy(c->cur.fh.fsid, c->cur.fh.ino) && n4cb_session_of(ci) != N4_SESSIONS) {
        if (!asked && vfs_share_remote(&k)) {   /* 段階 13.3: 所有者でない FS: 所有者の表に置いてもらってから渡す */
            op_reset(c);
            c->op.fh = c->cur.fh;
            c->op.lk_owner = VFS_SOWN_NFS4DD | ci;
            c->op.lk_type = 1u;
            c->op.type = VFS_OP_SHARE;
            c->op.cred = &c->cred;
            c->op.done = op_done;
            c->op.ctx = c;
            c->cont = gdd_share_done;
            A_INC(s_dd.peer_asked);
            if (vfs_share_submit(&c->op) == 0) return N4_ASYNC;
            s_st.submit_fail++;
            A_INC(s_dd.unavail);
            xdr_put_u32(E(c), 1u);
            xdr_put_bool(E(c), 0);
            return done(c, NFS4_OK);
        }
        /* 数を足してから、変えている途中のものが無いのを見る(段階 29.5a。ほかのコアから出す操作は、数が 0 なら門に聞かない)*/
        vundo_split();   /* FS の側の数えは戻せない */
        A_INC(g_n4_ndirdeleg);   /* 門(dd_dir_gate)はこの数が 0 なら見ないので、先に足す(段階 29.5c)*/
        vfs_dir_deleg(VFS_DD_NFS4, k.fsid, k.ino, 1);
        if (!vfs_dir_busy(k.fsid, k.ino)) dl = n4s_state_new(N4S_DELEG, ci, N4_OWNERS, &k, N4_STATES);
        if (dl == NULL) { vfs_dir_deleg(VFS_DD_NFS4, k.fsid, k.ino, -1); (void)__atomic_fetch_sub(&g_n4_ndirdeleg, 1u, __ATOMIC_RELAXED); }
        if (dl) {
            dl->fh = c->cur.fh;
            dl->exp_id = c->cur.exp_id;
            dl->exp_gen = c->cur.exp_gen;
            dl->dtype = N4_DT_DIR;
            dl->d_change = c->op.attr.change;
        }
    }
    if (asked && dl == NULL) vfs_share_send(&k, VFS_SOWN_NFS4DD | ci, 0, 0);   /* 所有者は認めたがこちらで渡さなかった */
    xdr_enc_t *e = E(c);
    if (dl == NULL) {
        A_INC(s_dd.unavail);
        xdr_put_u32(e, 1u);        /* GDD4_UNAVAIL */
        xdr_put_bool(e, 0);        /* gddrnf_will_signal_deleg_avail */
        return done(c, NFS4_OK);
    }
    A_INC(s_dd.granted);
    nfs4_stateid_t sid;
    n4s_stateid_of(dl, &sid);
    xdr_put_u32(e, 0);             /* GDD4_OK */
    xdr_put_u64(e, 0);             /* gddr_cookieverf(READDIR と同じ 0)*/
    put_stateid(e, &sid);
    xdr_put_u32(e, 0);             /* gddr_notification: 知らせは出さない */
    xdr_put_u32(e, 0);             /* gddr_child_attributes */
    xdr_put_u32(e, 0);             /* gddr_dir_attributes */
    return done(c, NFS4_OK);
}

static int gdd_done(n4c_t *c) { return with_file(c, gdd_grant); }

/* 段階 13.3: 所有者の答え。認めたら属性を読み直してもう一度(op を使ったので)*/
static int gdd_share_done(n4c_t *c)
{
    if (c->op.status != VFS_OK) {
        A_INC(s_dd.peer_denied);
        A_INC(s_dd.unavail);
        xdr_put_u32(E(c), 1u);
        xdr_put_bool(E(c), 0);
        return done(c, NFS4_OK);
    }
    c->o_share = 2u;
    op_reset(c);
    c->op.fh = c->cur.fh;
    return submit(c, VFS_OP_GETATTR, gdd_done);
}

static void dd_peer_recall(const vfs_lkey_t *k)
{
    A_INC(s_dd.peer_recalls);
    if (A_GET(g_n4_ndirdeleg)) (void)dd_scan(k->fsid, k->ino, 0);
}

static int op_get_dir_delegation(n4c_t *c)
{
    xdr_dec_t *d = &c->d;
    uint32_t bm[FATTR4_WORDS];
    (void)xdr_get_u32(d);          /* gdda_signal_deleg_avail */
    n4a_get_bitmap(d, bm);         /* gdda_notification_types */
    (void)xdr_get_u64(d); (void)xdr_get_u32(d);   /* gdda_child_attr_delay */
    (void)xdr_get_u64(d); (void)xdr_get_u32(d);   /* gdda_dir_attr_delay */
    n4a_get_bitmap(d, bm);         /* gdda_child_attributes */
    n4a_get_bitmap(d, bm);         /* gdda_dir_attributes */
    if (d->err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    A_INC(s_dd.asked);
    c->o_share = 0;
    if (c->cur.pseudo) {
        A_INC(s_dd.unavail);
        xdr_put_u32(E(c), 1u);
        xdr_put_bool(E(c), 0);
        return done(c, NFS4_OK);
    }
    make_cred(c, exp_of(&c->cur));
    op_reset(c);
    c->op.fh = c->cur.fh;
    return submit(c, VFS_OP_GETATTR, gdd_done);
}

void nfs4_set_dirdeleg(uint32_t on) { s_dd_on = on ? 1u : 0u; }

static int delegreturn_file(n4c_t *c)
{
    nfs4_stateid_t sid;
    get_stateid(&c->d, &sid);
    if (c->d.err) return done_err(c, NFS4ERR_BADXDR);
    if (!c->cur.valid) return done_err(c, NFS4ERR_NOFILEHANDLE);
    uint32_t st = use_current(c, &sid);
    if (st) return done_err(c, st);
    n4_client_t *cl = sess_client(c);
    n4_state_t *s;
    st = n4s_state_find(&sid, cl ? cl->clientid : 0, &s);
    if (st) return done_err(c, st);
    if (s->kind != N4S_DELEG || s->key.ino != c->cur.fh.ino || s->key.fsid != c->cur.fh.fsid) return done_err(c, NFS4ERR_BAD_STATEID);
    if (s->revoked) return done_err(c, NFS4ERR_DELEG_REVOKED);
    n4s_state_free(s);
    return done(c, NFS4_OK);
}

/* ================================================================
 * COMPOUND の進行
 * ================================================================ */
static int first_ok(uint32_t op)
{
    return op == OP_EXCHANGE_ID || op == OP_CREATE_SESSION || op == OP_DESTROY_SESSION || op == OP_DESTROY_CLIENTID ||
           op == OP_BIND_CONN_TO_SESSION;
}

/* 1 つの操作を行う。N4_DONE / N4_ASYNC */
static int do_op(n4c_t *c, uint32_t op)
{
    switch (op) {
    case OP_ACCESS: return op_access(c);
    case OP_CLOSE: return with_file(c, close_file);
    case OP_COMMIT: return op_commit(c);
    case OP_CREATE: return op_create(c);
    case OP_DELEGPURGE: return done_err(c, NFS4ERR_NOTSUPP);
    case OP_DELEGRETURN: return with_file(c, delegreturn_file);
    case OP_GET_DIR_DELEGATION: return op_get_dir_delegation(c);
    case OP_GETATTR: return op_getattr(c);
    case OP_GETFH: return op_getfh(c);
    case OP_LINK: return op_link(c);
    case OP_LOCK: return with_file(c, lock_file);
    case OP_LOCKT: return with_file(c, lockt_file);
    case OP_LOCKU: return with_file(c, locku_file);
    case OP_LOOKUP: return op_lookup(c);
    case OP_LOOKUPP: return op_lookupp(c);
    case OP_NVERIFY: case OP_VERIFY: return op_verify(c);
    case OP_OPEN: return op_open(c);
    case OP_OPENATTR: return done_err(c, NFS4ERR_NOTSUPP);
    case OP_OPEN_DOWNGRADE: return with_file(c, open_downgrade_file);
    case OP_PUTFH: return op_putfh(c);
    case OP_PUTPUBFH: case OP_PUTROOTFH: return op_putrootfh(c);
    case OP_READ: return op_read(c);
    case OP_READDIR: return op_readdir(c);
    case OP_READLINK: return op_readlink(c);
    case OP_REMOVE: return op_remove(c);
    case OP_RENAME: return op_rename(c);
    case OP_RESTOREFH: return op_restorefh(c);
    case OP_SAVEFH: return op_savefh(c);
    case OP_SECINFO: case OP_SECINFO_NO_NAME: return op_secinfo(c);
    case OP_SETATTR: return op_setattr(c);
    case OP_WRITE: return op_write(c);
    case OP_OPEN_CONFIRM: case OP_RENEW: case OP_SETCLIENTID: case OP_SETCLIENTID_CONFIRM: case OP_RELEASE_LOCKOWNER:
        return done_err(c, NFS4ERR_NOTSUPP);   /* 4.0 だけの操作 */
    case OP_BACKCHANNEL_CTL: return op_backchannel_ctl(c);
    case OP_BIND_CONN_TO_SESSION: return op_bind_conn(c);
    case OP_EXCHANGE_ID: return op_exchange_id(c);
    case OP_CREATE_SESSION: return op_create_session(c);
    case OP_DESTROY_SESSION: return op_destroy_session(c);
    case OP_FREE_STATEID: return op_free_stateid(c);
    case OP_SEQUENCE: return op_sequence(c);
    case OP_TEST_STATEID: return op_test_stateid(c);
    case OP_DESTROY_CLIENTID: return op_destroy_clientid(c);
    case OP_RECLAIM_COMPLETE: return op_reclaim_complete(c);
    case OP_ALLOCATE: return op_allocate(c);
    case OP_DEALLOCATE: return op_deallocate(c);
    case OP_SEEK: return op_seek(c);
    case OP_GETXATTR: return op_getxattr(c);
    case OP_SETXATTR: case OP_REMOVEXATTR: return op_setxattr(c);
    case OP_LISTXATTRS: return op_listxattrs(c);
    default: return done_err(c, NFS4ERR_NOTSUPP);   /* pNFS / delegation / SSV / 4.2 の残り */
    }
}

/* 全部終わった: 応答の頭を直し、スロットに覚えて返す */
static void finish(n4c_t *c)
{
    xdr_enc_t *e = E(c);
    if (!c->replayed) {
        xdr_patch_u32(e, c->st_pos, c->opst);
        xdr_patch_u32(e, c->cnt_pos, c->opi);
    }
    if (c->sess >= 0 && c->slot >= 0) {
        n4_session_t *const s = cur_sess(c);
        if (s && (uint32_t)c->slot < s->nslots) {
            n4_slot_t *sl = &s->slot[c->slot];
            const uint32_t n = e->len - c->st_pos;
            uint8_t *buf = NULL;
            if (c->cachethis && !e->err && n <= NFS4_CACHE_MAX && n <= c->maxresp_cached && (buf = n4s_rc_get(sl)) != NULL) {
                kmemcpy(buf, e->p + c->st_pos, n);
                sl->len = (uint16_t)n;
                sl->cached = 2;
            } else {
                /* 入らない・置き場が足りない(n4s_rc_get が数える): 写さない。再送には RETRY_UNCACHED_REP */
                if (c->cachethis && buf == NULL && (e->err || n > NFS4_CACHE_MAX || n > c->maxresp_cached)) s_st.cache_too_big++;
                n4s_rc_put(sl);
                sl->cached = 1;
            }
            vundo_late8(&sl->busy, 0);
        }
    }
    vundo_keep(&c->finished, sizeof(c->finished));
    c->finished = 1;   /* 答えるのは区間を出てから(resume / nfs4_dispatch)*/
}

/* 応答の大きさの見積もり(cachethis なら maxresponsesize_cached、なければ maxresponsesize を超えないか)*/
static uint32_t estimate(uint32_t op)
{
    switch (op) {
    case OP_READ: case OP_READDIR: return 0;   /* 操作の中で切る */
    case OP_GETATTR: return 512u;
    default: return 64u;
    }
}

/* 次の操作を読み、応答の頭を書く。1 = 行う操作がある、0 = 終わり */
static int next_op(n4c_t *c)
{
    xdr_enc_t *e = E(c);
    if (c->opst != NFS4_OK || c->replayed || c->opi >= c->nops) return 0;
    const uint32_t opn = xdr_get_u32(&c->d);
    if (c->d.err) { c->opst = NFS4ERR_BADXDR; return 0; }
    c->opi++;
    const int legal = (opn >= OP_ACCESS && opn < OP_MAX_ && !(c->minor < 2u && opn >= OP_ALLOCATE));
    c->opnum = legal ? opn : OP_ILLEGAL;
    xdr_put_u32(e, c->opnum);
    c->op_pos = xdr_reserve_u32(e);
    c->phase = 0;
    c->have_fsst = 0;
    c->have_acl = 0;
    if (!legal) { done_err(c, NFS4ERR_OP_ILLEGAL); return 0; }
    s_st.ops[opn]++;
    if (c->opi == 1u && opn != OP_SEQUENCE) {
        if (!first_ok(opn)) { done_err(c, NFS4ERR_OP_NOT_IN_SESSION); return 0; }
        if (c->nops > 1u) { done_err(c, NFS4ERR_NOT_ONLY_OP); return 0; }
    }
    if (c->opi > 1u && opn == OP_SEQUENCE) { done_err(c, NFS4ERR_SEQUENCE_POS); return 0; }
    if (c->sess >= 0) {
        const uint32_t lim = c->cachethis ? c->maxresp_cached : c->maxresp;
        if (e->len - c->st_pos + estimate(opn) > lim) {
            done_err(c, c->cachethis ? NFS4ERR_REP_TOO_BIG_TO_CACHE : NFS4ERR_REP_TOO_BIG);
            return 0;
        }
    }
    /* ハンドルを変える操作(OPEN のほか)は、いまの stateid を無効にする(RFC 8881 16.2.3.1.2)*/
    if (opn == OP_PUTFH || opn == OP_PUTROOTFH || opn == OP_PUTPUBFH || opn == OP_LOOKUP || opn == OP_LOOKUPP ||
        opn == OP_CREATE)
        c->cur_sid_valid = 0;
    c->d0 = c->d;
    return 1;
}

/* 段階 29.5c: client とセッションを変える操作。独占の中で行う(プロトコルのコア)*/
static int op_excl(uint32_t op)
{
    return op == OP_EXCHANGE_ID || op == OP_CREATE_SESSION || op == OP_DESTROY_SESSION || op == OP_DESTROY_CLIENTID ||
           op == OP_BIND_CONN_TO_SESSION || op == OP_BACKCHANNEL_CTL || op == OP_RECLAIM_COMPLETE;
}
/* 接続のコアで行えるか: いまのハンドルの FS がどのコアからも使えること。擬似の根の READDIR は、エクスポートごとに FS が違うので渡す */
static int at_any_core(n4c_t *c, uint32_t op)
{
    if (!c->cur.valid || op == OP_SEQUENCE || op == OP_PUTFH || op == OP_PUTROOTFH || op == OP_PUTPUBFH || op == OP_GETFH ||
        op == OP_SAVEFH || op == OP_RESTOREFH) return 1;
    if (c->cur.pseudo) return op != OP_READDIR;
    const nfs_export_t *const x = exp_of(&c->cur);
    return x == NULL || vfs_any_core(x->fs);
}

static int one(n4c_t *c, int at)
{
    if (at == AT_CONT) return c->cont(c);
    if (op_excl(c->opnum) && !vsec_excl()) { vsec_want(VSEC_EXCL); return N4_DONE; }
    if (away(c) && !at_any_core(c, c->opnum)) { vsec_want(VSEC_HOME); return N4_DONE; }
    return do_op(c, c->opnum);
}

/* at から進める。N4_DONE = 終わった(呼び出し側が答える)、N4_ASYNC = FS か客の答えを待つ(この後 c に触らない)、N4_MOVE = 渡す。
 * 操作の途中で vsec_want が立っていたら、その結果は捨て、応答と引数を戻してやり直す(立てる側は、それまでに外から見える変更をしない)*/
static int advance(n4c_t *c, int at)
{
    (void)vsec_wanted();
    for (;;) {
        if (at == AT_NEXT) {
            if (!next_op(c)) { finish(c); return N4_DONE; }
            at = AT_OP;
        }
        int r = one(c, at);
        const uint32_t w = vsec_wanted();
        if (r == N4_ASYNC) return r;
        if (w != VSEC_NONE) {
            E(c)->len = c->op_pos + 4u;
            c->opst = NFS4_OK;
            if (at == AT_OP) c->d = c->d0;
            if (away(c)) { c->redo = at; if (w == VSEC_EXCL) s_st.moved_excl++; else s_st.moved++; return N4_MOVE; }
            s_st.excl++;
            vsec_excl_begin();
            r = one(c, at);
            vsec_excl_end();
            (void)vsec_wanted();
            if (r == N4_ASYNC) return r;
        }
        if (c->opst != NFS4_OK) { s_st.errs[c->opnum]++; s_st.last_err[c->opnum] = c->opst; }
        at = AT_NEXT;
    }
}

static void n4_home(rpc_call_t *call) { n4c_t *const c = (n4c_t *)(void *)call->proc; resume(c, c->redo); }

int g_n4_stop_home VFS_KEEP;   /* 試験(U35): N 個目の、FS の完了を待ちに入った要求の、外側の単位が確定する前にこのコアを止める */
/* 後で答える COMPOUND を進める(FS の完了・CB_GETATTR の答え・渡された先)*/
static void resume(n4c_t *c, int at)
{
    int r = N4_MOVE;
    if (!away(c)) {
        const int m = rpc_svc_running(c->call);
        if (vsec_enter_wait() != 0) return;   /* 全部が立て直される */
        if (c->dup_t != 0u) { dup_unpark(c); E(c)->len = c->op_pos + 4u; c->opst = NFS4_OK; c->d = c->d0; }
        r = advance(c, at);
        vsec_leave();
        if (m) rpc_svc_running_end();
        if (__builtin_expect(g_n4_stop_home != 0, 0) && r == N4_ASYNC && vsec_inside(smp_core_index()) && --g_n4_stop_home == 0) vundo_stop_at(smp_core_index(), 1u, NULL);
    } else if (vsec_enter() == 0) { r = advance(c, at); vsec_leave(); }
    else { c->redo = at; s_st.refused++; }
    if (r == N4_MOVE) rpc_call_move(c->call, n4_home);
    else if (r == N4_DONE) rpc_call_finish(c->call, RPC_SUCCESS);
}

/* 接続のコアが止まり、進めていた COMPOUND を捨てる(引き継いだコアで)。答えていないので、スロットを受ける前へ戻す: 客が繋ぎ直して同じ
 * 通番で送り直せば、もう一度行う(戻さないと、処理中のままで DELAY を返し続ける)*/
int g_n4_lost_neg;    /* 陰性対照: 片付けた印を付けない(段階 29.6a の初めの形)*/
int g_n4_lost_stop;   /* 試験: 次に片付けるコアを、片付けの中の n 個目の点で止める */
static void n4_lost(rpc_call_t *call)
{
    n4c_t *const c = (n4c_t *)(void *)call->proc;
    if (c->dup_t != 0u && vsec_enter_wait() == 0) { dup_unpark(c); vsec_leave(); }   /* 待たせていた枠はプロトコルのコアが捨てる */
    if (c->finished || c->sess < 0 || c->slot < 0) return;
    if (vsec_enter_wait() != 0) return;
    if (__builtin_expect(g_n4_lost_stop != 0, 0) && smp_core_index() != 0u) { vundo_stop_at(smp_core_index(), (uint32_t)g_n4_lost_stop, NULL); g_n4_lost_stop = 0; }
    n4_session_t *const s = cur_sess(c);
    if (s) {
        n4_slot_t *const sl = &s->slot[c->slot];
        /* 片付けているコアも止まりうる。確定した後で枠を返す前に止まると、次のコアがもう一度ここへ来る: 二度戻すと、客の通番と
         * 合わなくなり、そのスロットの要求が終わらない */
        if (!g_n4_lost_neg) {
            vundo_keep(&c->finished, sizeof(c->finished));
            c->finished = 1;
        }
        n4s_rc_put(sl);
        sl->cached = 0;
        sl->seqid--;
        vundo_late8(&sl->busy, 0);
        s_st.lost++;
    }
    vsec_leave();
}

int nfs4_dispatch(rpc_ctx_t *ctx, xdr_dec_t *a, xdr_enc_t *r)
{
    (void)r;
    if (ctx->proc == 0u) return RPC_SUCCESS;
    if (ctx->proc != 1u) return RPC_PROC_UNAVAIL;
    if (ctx->call == NULL || ctx->xprt != RPC_XPRT_TCP) return RPC_SYSTEM_ERR;   /* NFSv4 は TCP だけ */
    n4c_t *c = (n4c_t *)(void *)ctx->call->proc;
    kmemset(c, 0, offsetof(n4c_t, name));
    c->call = ctx->call;
    c->sess = -1;
    c->slot = -1;
    const uint8_t *tag;
    const uint32_t tl = xdr_get_opaque(a, &tag, NFS4_OPAQUE_LIMIT);
    c->minor = xdr_get_u32(a);
    c->nops = xdr_get_u32(a);
    if (a->err) return RPC_GARBAGE_ARGS;
    const int aw = away(c);
    if (aw && vsec_enter() != 0) { s_st.refused++; return RPC_HOME; }
    s_st.compounds++;
    xdr_enc_t *e = &ctx->call->enc;
    c->st_pos = xdr_reserve_u32(e);
    xdr_put_opaque(e, tag, tl);
    c->cnt_pos = xdr_reserve_u32(e);
    c->d = *a;
    c->reqlen = a->len;
    if (c->minor != 1u && c->minor != 2u) {
        s_st.minor_mismatch++;
        xdr_patch_u32(e, c->st_pos, NFS4ERR_MINOR_VERS_MISMATCH);
        xdr_patch_u32(e, c->cnt_pos, 0);
        if (aw) vsec_leave();
        return RPC_SUCCESS;
    }
    c->opst = NFS4_OK;
    ctx->call->lost = n4_lost;
    const int rs = advance(c, AT_NEXT);
    if (aw) vsec_leave();
    if (rs == N4_MOVE) { ctx->call->home_fn = n4_home; return RPC_MOVE; }
    return rs == N4_DONE ? RPC_SUCCESS : RPC_ASYNC;
}

/* ---- ジョブ: lease ---- */
static job_result_t nfs4_step(job_t *self)
{
    static uint64_t last;
    (void)self;
    if (vsec_enter_wait() != 0) return JOB_WAITING;
    dd_step();   /* ディレクトリの delegation の呼び戻しを送る(段階 10)*/
    vsec_point();
    if (last == 0 || get_us_from(last) >= 20000ull) {   /* n4s_tick は 1 回に client 128 個ずつ(1,088 個で約 170 ms で一回り)*/
        last = timer_now();
        n4s_tick();
        vsec_point();
        n4cb_tick();
        vsec_point();
        dd_tick();
    }
    vsec_leave();
    if (s_ndup != 0u) dup_step();
    return JOB_WAITING;
}



/* ---- 段階 13.3: 所有者として相方の客の OPEN / delegation を照らす ---- */
/* 相方の客の OPEN: 自分の客の delegation と衝突すれば呼び戻して待たせる(2)、自分の客の open と共有の予約が衝突すれば断る(1)*/
static int peer_open_check(const vfs_lkey_t *k, uint32_t access, uint32_t deny)
{
    const uint32_t p = vpart_flock(k);
    const int r = deleg_conflict(NULL, k, access, N4_CLIENTS, 0) ? 2 : n4s_share_conflict_local(k, access, deny, NULL) ? 1 : 0;
    vpart_funlock(p);
    return r;
}

/* 相方の客へ dtype の delegation を渡してよいか: 自分の客の open と delegation と照らす(deleg_grant と同じ決まり)*/
static int peer_deleg_allow(const vfs_lkey_t *k, uint32_t dtype)
{
    if (n4s_in_grace()) return 0;
    const uint32_t p = vpart_flock(k);
    int ok = 1;
    for (const n4_state_t *t = n4s_file_next(k, NULL); t && ok; t = n4s_file_next(k, t)) {
        if (!t->in_use || t->closed) continue;
        if (t->kind == N4S_DELEG && !t->revoked && (dtype == 2u || t->dtype == 2u)) ok = 0;
        if (t->kind == N4S_OPEN && (dtype == 2u || (t->access & OPEN4_SHARE_ACCESS_WRITE))) ok = 0;
    }
    vpart_funlock(p);
    return ok;
}

/* 所有者から呼び戻しを頼まれた: 自分の客の delegation のうち access の open と衝突するものを呼び戻す(返らなければ lease で取り消す)*/
static void peer_recall(const vfs_lkey_t *k, uint32_t access)
{
    const uint32_t p = vpart_flock(k);
    (void)deleg_conflict(NULL, k, access, N4_CLIENTS, 0);
    vpart_funlock(p);
}

int nfs4_init(void)
{
    n4s_init();
    (void)vpart_on_move(dd_move);
    vfs_share_set_check(VFS_SOWN_NFS4, peer_open_check);   /* nfs4_state の差したもの(delegation を見ない)を置き換える */
    vfs_share_set_deleg(peer_deleg_allow, peer_recall);
    vfs_share_set_dir(dd_peer_recall);
    n4cb_init();
    (void)vfs_set_dir_hook(dd_dir_changed);
    (void)vfs_set_dir_gate(dd_dir_gate);
    g_nfs3_program.vers_hi = 4u;   /* 100003 の版 3 と 4 を同じ口で */
    int rc = rpcb_add(NFS_PROG, 4u, RPC_XPRT_TCP, NFS_PORT, "superuser");
    if (s_job == NULL) s_job = job_spawn(nfs4_step, NULL, "nfs4");
    return rc | (s_job == NULL);
}

void nfs4_restart(void) { n4s_restart(); }
void nfs4_boot(int fresh) { n4s_boot(fresh); }
void nfs4_reboot(void) { n4s_reboot(); }
void nfs4_set_grace(uint32_t sec) { n4s_set_grace(sec); }
void nfs4_set_rcache(uint32_t n) { n4s_rc_set_limit(n); }

static const char *op_name(uint32_t op)
{
    static const char *const n[OP_MAX_] = {
        [OP_ACCESS] = "ACCESS", [OP_CLOSE] = "CLOSE", [OP_COMMIT] = "COMMIT", [OP_CREATE] = "CREATE",
        [OP_DELEGRETURN] = "DELEGRETURN", [OP_GET_DIR_DELEGATION] = "GET_DIR_DELEGATION", [OP_GETATTR] = "GETATTR", [OP_GETFH] = "GETFH", [OP_LINK] = "LINK",
        [OP_LOCK] = "LOCK", [OP_LOCKT] = "LOCKT", [OP_LOCKU] = "LOCKU", [OP_LOOKUP] = "LOOKUP", [OP_LOOKUPP] = "LOOKUPP",
        [OP_NVERIFY] = "NVERIFY", [OP_OPEN] = "OPEN", [OP_OPEN_DOWNGRADE] = "OPEN_DOWNGRADE", [OP_PUTFH] = "PUTFH",
        [OP_PUTPUBFH] = "PUTPUBFH", [OP_PUTROOTFH] = "PUTROOTFH", [OP_READ] = "READ", [OP_READDIR] = "READDIR",
        [OP_READLINK] = "READLINK", [OP_REMOVE] = "REMOVE", [OP_RENAME] = "RENAME", [OP_RESTOREFH] = "RESTOREFH",
        [OP_SAVEFH] = "SAVEFH", [OP_SECINFO] = "SECINFO", [OP_SETATTR] = "SETATTR", [OP_VERIFY] = "VERIFY",
        [OP_WRITE] = "WRITE", [OP_BACKCHANNEL_CTL] = "BACKCHANNEL_CTL", [OP_BIND_CONN_TO_SESSION] = "BIND_CONN",
        [OP_EXCHANGE_ID] = "EXCHANGE_ID", [OP_CREATE_SESSION] = "CREATE_SESSION", [OP_DESTROY_SESSION] = "DESTROY_SESSION",
        [OP_FREE_STATEID] = "FREE_STATEID", [OP_SECINFO_NO_NAME] = "SECINFO_NO_NAME", [OP_SEQUENCE] = "SEQUENCE",
        [OP_TEST_STATEID] = "TEST_STATEID", [OP_DESTROY_CLIENTID] = "DESTROY_CLIENTID",
        [OP_RECLAIM_COMPLETE] = "RECLAIM_COMPLETE", [OP_ALLOCATE] = "ALLOCATE", [OP_DEALLOCATE] = "DEALLOCATE", [OP_SEEK] = "SEEK", [OP_GETXATTR] = "GETXATTR",
        [OP_SETXATTR] = "SETXATTR", [OP_LISTXATTRS] = "LISTXATTRS", [OP_REMOVEXATTR] = "REMOVEXATTR",
    };
    return op < OP_MAX_ && n[op] ? n[op] : "?";
}

void nfs4_show(void)
{
    n4_st_t st;
    kmemset(&st, 0, sizeof(st));
    for (uint32_t i = 0; i < smp_ncores(); i++) {
        for (uint32_t k = 0; k < sizeof(st) / 8u; k++) ((uint64_t *)(void *)&st)[k] += ((const uint64_t *)(const void *)&s_stc[i])[k];
        for (uint32_t k = 0; k < OP_MAX_; k++) if (s_stc[i].last_err[k]) st.last_err[k] = s_stc[i].last_err[k];
    }
    n4s_show();
    n4cb_show();
    uint32_t nsend = 0, nwait = 0;
    for (uint32_t p = 0; p < VPART_MAX; p++) { nsend += s_ddq[p].nsend; nwait += s_ddq[p].nwait; }
    osal_log(OSAL_LOG_INFO, "nfs4: ディレクトリの delegation(%s): 生きている %u、求め %llu・渡した %llu・渡さない %llu、"
             "門で待たせた %llu、変えた後に呼び戻した %llu、呼び戻し %llu(その場で %llu)、取り消し %llu、消えて捨てた %llu、待ち %u・返り待ち %u\n", s_dd_on ? "on" : "off",
             g_n4_ndirdeleg, (unsigned long long)s_dd.asked, (unsigned long long)s_dd.granted, (unsigned long long)s_dd.unavail,
             (unsigned long long)vfs_dir_gate_waits(), (unsigned long long)s_dd.hooks, (unsigned long long)s_dd.recalls, (unsigned long long)s_dd.inline_sent,
             (unsigned long long)s_dd.revoked, (unsigned long long)s_dd.gone, nsend, nwait);
    osal_log(OSAL_LOG_INFO, "nfs4: COMPOUND %llu、再送に前の応答 %llu(キャッシュ無し %llu)、版違い %llu、FS に出せない %llu、"
             "キャッシュに入らない %llu\n", (unsigned long long)st.compounds, (unsigned long long)st.replays,
             (unsigned long long)st.uncached_replays, (unsigned long long)st.minor_mismatch,
             (unsigned long long)st.submit_fail, (unsigned long long)st.cache_too_big);
    osal_log(OSAL_LOG_INFO, "nfs4: 接続のコアからプロトコルのコアへ渡した %llu(独占が要る %llu、独占の間に来た %llu)、独占でやり直した %llu、止まったコアから戻したスロット %llu、処理中のスロットへの再送を待たせた %llu(時間切れ %llu、いま %u)\n",
             (unsigned long long)(st.moved + st.moved_excl), (unsigned long long)st.moved_excl, (unsigned long long)st.refused,
             (unsigned long long)st.excl, (unsigned long long)st.lost, (unsigned long long)st.dup_wait, (unsigned long long)st.dup_late, s_ndup);
    char line[1024];
    uint32_t o = 0;
    for (uint32_t i = 0; i < OP_MAX_ && o + 64u < sizeof(line); i++) {
        if (!st.ops[i]) continue;
        o += (uint32_t)ksnprintf(line + o, sizeof(line) - o, " %s(%u) %llu", op_name(i), i, (unsigned long long)st.ops[i]);
        if (st.errs[i]) o += (uint32_t)ksnprintf(line + o, sizeof(line) - o, "(誤り %llu、最後 %llu)", (unsigned long long)st.errs[i],
                                                   (unsigned long long)st.last_err[i]);
    }
    osal_log(OSAL_LOG_INFO, "nfs4: 操作%s\n", line);
}

void nfs4_stat_clear(void) { kmemset(s_stc, 0, sizeof(s_stc)); kmemset(&s_dd, 0, sizeof(s_dd)); }
