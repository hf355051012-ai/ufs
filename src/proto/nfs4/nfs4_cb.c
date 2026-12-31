/*=================================================================
 * NFSv4.1 の back channel の呼び出し(段階 5): CB_RECALL / CB_GETATTR。
 *
 * 客が CREATE_SESSION(CONN_BACK_CHAN)か BIND_CONN_TO_SESSION で back channel にした接続の上で、
 * CB_COMPOUND(プログラム = cb_program、版 1、手続き 1)= [CB_SEQUENCE, CB_RECALL か CB_GETATTR] を送る(RFC 8881 20)。
 * 資格は CREATE_SESSION / BACKCHANNEL_CTL の callback_sec_parms の最初の項目(AUTH_NONE / AUTH_SYS)。
 * back channel のスロットは 0 番の 1 つだけ(sequenceid は送るたびに 1 進める)。
 * 答えは rpc_svc の REPLY の受け口から n4cb_reply() へ来る(xid で引く)。
 * CB_GETATTR は答えを待つ(呼んだ COMPOUND は答えか 5 秒の時間切れで続きへ)。CB_RECALL は答えを待たない(返すのは
 * 客の DELEGRETURN。返らなければ lease で取り消す = nfs4.c)。
 * ===============================================================*/
#include "vfs_undo.h"   /* 一番初めに(書き込みの記録。段階 29.6a)*/
#include "nfs4_int.h"
#include "rpc_svc.h"
#include "klib.h"
#include "osal.h"

enum { OP_CB_GETATTR = 3, OP_CB_RECALL = 4, OP_CB_SEQUENCE = 11 };
#define CB_PENDING 32u
#define CB_GETATTR_US 5000000ull

typedef struct {
    int       in_use;              /* 0 = 空き、1 = 組み立て中、2 = 答えを待っている(段階 29.4: 原子的に取る)*/
    uint32_t  xid;
    uint64_t  conn;
    uint32_t  kind;                /* OP_CB_RECALL / OP_CB_GETATTR */
    uint64_t  sent;
    void    (*done)(void *ctx, int ok, uint64_t change, uint64_t size);
    void     *ctx;
} cb_t;

static cb_t     s_cb[CB_PENDING];
static uint32_t s_xid;
#define CB_MSG 1024u
static struct { uint32_t recalls, getattrs, replies, errors, timeouts, nopath; } s_st;

static void cb_reply(uint64_t conn, const uint8_t *msg, uint32_t len);

void n4cb_init(void)
{
    if (s_xid == 0) { (void)osal_random(&s_xid, sizeof(s_xid)); s_xid |= 1u; }
    rpc_svc_set_reply_handler(cb_reply);
}

uint32_t n4cb_session_of(uint32_t client)
{
    for (uint32_t i = 0; i < N4_SESSIONS; i++) {
        if (g_n4_sess_cl[i] != client + 1u) continue;   /* 影で探す(段階 10)*/
        const n4_session_t *s = &g_n4_session[i];
        if (s->in_use && s->client == client && s->back_conn && rpc_svc_conn_alive(s->back_conn)) return i;
    }
    return N4_SESSIONS;
}

/* CB_COMPOUND の頭と CB_SEQUENCE を書く */
static void put_head(xdr_enc_t *e, n4_session_t *s, uint32_t xid, uint32_t nops)
{
    xdr_put_u32(e, xid);
    xdr_put_u32(e, RPC_CALL);
    xdr_put_u32(e, RPC_VERS);
    xdr_put_u32(e, s->cb_prog);
    xdr_put_u32(e, 1u);
    xdr_put_u32(e, 1u);                      /* CB_COMPOUND */
    if (s->cb_flavor == RPC_AUTH_SYS) {
        xdr_put_u32(e, RPC_AUTH_SYS);
        const uint32_t pos = xdr_reserve_u32(e);
        const uint32_t b0 = e->len;
        xdr_put_u32(e, s->cb_stamp);
        xdr_put_string(e, s->cb_machine);
        xdr_put_u32(e, s->cb_uid);
        xdr_put_u32(e, s->cb_gid);
        xdr_put_u32(e, s->cb_ngids);
        for (uint32_t i = 0; i < s->cb_ngids; i++) xdr_put_u32(e, s->cb_gids[i]);
        xdr_patch_u32(e, pos, e->len - b0);
    } else {
        xdr_put_u32(e, RPC_AUTH_NONE);
        xdr_put_u32(e, 0);
    }
    xdr_put_u32(e, RPC_AUTH_NONE);          /* verf */
    xdr_put_u32(e, 0);
    xdr_put_opaque(e, NULL, 0);              /* tag */
    xdr_put_u32(e, s->minor ? s->minor : 1u);
    xdr_put_u32(e, 0);                       /* callback_ident(4.1 では 0)*/
    xdr_put_u32(e, nops);
    xdr_put_u32(e, OP_CB_SEQUENCE);
    xdr_put_fixed(e, s->id, NFS4_SESSIONID);
    if (s->cb_seq == 0) s->cb_seq = 1;
    xdr_put_u32(e, s->cb_seq++);
    xdr_put_u32(e, 0);                       /* slotid */
    xdr_put_u32(e, 0);                       /* highest_slotid */
    xdr_put_bool(e, 0);                      /* cachethis */
    xdr_put_u32(e, 0);                       /* referring_call_lists */
}

static cb_t *cb_new(void)
{
    for (uint32_t i = 0; i < CB_PENDING; i++) {
        int z = 0;
        if (__atomic_load_n(&s_cb[i].in_use, __ATOMIC_RELAXED) == 0 && __atomic_compare_exchange_n(&s_cb[i].in_use, &z, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return &s_cb[i];
    }
    return NULL;
}

static int cb_send(n4_state_t *d, uint32_t kind, void (*done)(void *, int, uint64_t, uint64_t), void *ctx)
{
    const uint32_t si = n4cb_session_of(d->client);
    if (si == N4_SESSIONS) { s_st.nopath++; return -1; }
    n4_session_t *s = &g_n4_session[si];
    cb_t *cb = cb_new();
    if (cb == NULL) return -1;
    uint8_t msg[CB_MSG];
    xdr_enc_t e;
    xdr_enc_init(&e, msg, sizeof(msg));
    cb->xid = vundo_seq32(&s_xid);
    put_head(&e, s, cb->xid, 2u);
    const nfs_export_t *x = nfs_export_get_gen(d->exp_id, d->exp_gen);
    uint8_t fh[NFS_FH_SIZE];
    nfs_fh_encode(fh, x, &d->fh);
    if (kind == OP_CB_RECALL) {
        nfs4_stateid_t sid;
        n4s_stateid_of(d, &sid);
        xdr_put_u32(&e, OP_CB_RECALL);
        xdr_put_u32(&e, sid.seqid);
        xdr_put_fixed(&e, sid.other, NFS4_OTHER);
        xdr_put_bool(&e, 0);                 /* truncate */
        xdr_put_opaque(&e, fh, NFS_FH_SIZE);
    } else {
        xdr_put_u32(&e, OP_CB_GETATTR);
        xdr_put_opaque(&e, fh, NFS_FH_SIZE);
        uint32_t bm[FATTR4_WORDS] = { 0, 0, 0 };
        bm_set(bm, FATTR4_CHANGE);
        bm_set(bm, FATTR4_SIZE);
        n4a_put_bitmap(&e, bm);
    }
    vundo_split();   /* 送ったものは取り消せない */
    cb->conn = s->back_conn;
    cb->kind = kind;
    cb->sent = timer_now();
    cb->done = done;
    cb->ctx = ctx;
    __atomic_store_n(&cb->in_use, 2, __ATOMIC_RELEASE);   /* 送る前に埋めておく(答えは別のコアに来うる)*/
    if (e.err || rpc_svc_conn_call(s->back_conn, msg, e.len) != 0) { __atomic_store_n(&cb->in_use, 0, __ATOMIC_RELEASE); return -1; }
    return 0;
}

int n4cb_recall(n4_state_t *d)
{
    s_st.recalls++;
    return cb_send(d, OP_CB_RECALL, NULL, NULL);
}

int n4cb_getattr(n4_state_t *d, void (*done)(void *ctx, int ok, uint64_t change, uint64_t size), void *ctx)
{
    s_st.getattrs++;
    return cb_send(d, OP_CB_GETATTR, done, ctx);
}

static void finish(cb_t *cb, int ok, uint64_t change, uint64_t size)
{
    void (*fn)(void *, int, uint64_t, uint64_t) = cb->done;
    void *ctx = cb->ctx;
    if (fn) vundo_split();   /* 待っている処理を起こす: 二度起こさない */
    __atomic_store_n(&cb->in_use, 0, __ATOMIC_RELEASE);
    if (fn) fn(ctx, ok, change, size);
}

static void cb_reply(uint64_t conn, const uint8_t *msg, uint32_t len)
{
    xdr_dec_t d;
    xdr_dec_init(&d, msg, len);
    const uint32_t xid = xdr_get_u32(&d);
    (void)xdr_get_u32(&d);
    cb_t *cb = NULL;
    for (uint32_t i = 0; i < CB_PENDING; i++) if (__atomic_load_n(&s_cb[i].in_use, __ATOMIC_ACQUIRE) == 2 && s_cb[i].xid == xid && s_cb[i].conn == conn) cb = &s_cb[i];
    if (cb == NULL) return;
    s_st.replies++;
    const uint32_t rs = xdr_get_u32(&d);
    (void)xdr_get_u32(&d);
    const uint8_t *p;
    (void)xdr_get_opaque(&d, &p, 400u);
    const uint32_t as = xdr_get_u32(&d);
    if (d.err || rs != 0 || as != 0) { s_st.errors++; finish(cb, 0, 0, 0); return; }
    const uint32_t cst = xdr_get_u32(&d);
    (void)xdr_get_opaque(&d, &p, NFS4_OPAQUE_LIMIT);   /* tag */
    const uint32_t n = xdr_get_u32(&d);
    if (d.err || n == 0) { s_st.errors++; finish(cb, 0, 0, 0); return; }
    /* CB_SEQUENCE */
    const uint32_t op1 = xdr_get_u32(&d), st1 = xdr_get_u32(&d);
    if (op1 != OP_CB_SEQUENCE || st1 != 0) { s_st.errors++; finish(cb, 0, 0, 0); return; }
    (void)xdr_get_fixed(&d, NFS4_SESSIONID);
    for (int i = 0; i < 4; i++) (void)xdr_get_u32(&d);
    if (cb->kind != OP_CB_GETATTR || n < 2 || cst != 0) { finish(cb, cst == 0, 0, 0); return; }
    const uint32_t op2 = xdr_get_u32(&d), st2 = xdr_get_u32(&d);
    if (op2 != OP_CB_GETATTR || st2 != 0) { finish(cb, 0, 0, 0); return; }
    uint32_t bm[FATTR4_WORDS];
    n4a_get_bitmap(&d, bm);
    const uint32_t al = xdr_get_opaque(&d, &p, 4096u);
    xdr_dec_t a;
    xdr_dec_init(&a, p, al);
    uint64_t change = 0, size = 0;
    if (bm_has(bm, FATTR4_CHANGE)) change = xdr_get_u64(&a);
    if (bm_has(bm, FATTR4_SIZE)) size = xdr_get_u64(&a);
    const int ok = !d.err && !a.err && bm_has(bm, FATTR4_CHANGE) && bm_has(bm, FATTR4_SIZE);
    finish(cb, ok, change, size);
}

void n4cb_tick(void)
{
    for (uint32_t i = 0; i < CB_PENDING; i++) {
        cb_t *cb = &s_cb[i];
        if (__atomic_load_n(&cb->in_use, __ATOMIC_ACQUIRE) != 2) continue;
        if (get_us_from(cb->sent) < (cb->kind == OP_CB_GETATTR ? CB_GETATTR_US : 60000000ull) && rpc_svc_conn_alive(cb->conn)) continue;
        s_st.timeouts++;
        finish(cb, 0, 0, 0);
    }
}

void n4cb_show(void)
{
    uint32_t busy = 0;
    for (uint32_t i = 0; i < CB_PENDING; i++) busy += s_cb[i].in_use != 0;
    osal_log(OSAL_LOG_INFO, "nfs4: CB: RECALL %u、GETATTR %u、答え %u(誤り %u)、時間切れ %u、back channel が無い %u、待ち %u\n",
             s_st.recalls, s_st.getattrs, s_st.replies, s_st.errors, s_st.timeouts, s_st.nopath, busy);
}
