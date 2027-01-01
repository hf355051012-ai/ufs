/*
 * 所有者への転送(段階 13.3)。説明は vfs_fwd.h。
 *
 * 頼む側(所有者でない側)の枠 rq[i] と、受ける側(所有者)の枠 sv[i] は同じ番号で対になる(頼む側が空いた番号を選ぶので、
 * 受ける側で枠が足りないことが起きない)。メッセージの頭の gen で、前の使い方の残りを見分ける。
 * 送るのはジョブ(pump)だけで、送れなければ(BLK_EBUSY / 相方が居ない)次の step で続ける。1 step に送るのは数個まで
 * (64 KiB を 2 回写すので、50 us の内に収める)。
 *
 * 合わせ直し(段階 29.6b): プロトコルのコアが、元へ戻せない所で止まると、プロトコルの層は設定を終えた時点の像へ戻る。頼む側の状態(枠・待ちの列)は客の要求と一緒に
 * 消えるが、相方は消えたことを知らない。そこで、立て直した側は M_RESET(番号は立て直しごとに新しい)を送り、M_RESETA が返るまで操作の
 * メッセージを捨て、新しい操作を始めない。受けた相方は、
 *   - 頼まれて実行中の操作を答えない印にし、頼んだ側の客のロック・共有の予約を外す(客は grace の間に取り戻す)。実行中が無くなってから
 *     M_RESETA を返す(古い書きが新しい操作の後に入らないように)。
 *   - 自分が頼んでいた操作を、同じ枠・同じ番号(tag)のまま頼んだ順に頭から送り直す(again)。受ける側の枠(VFS_KEEP = 像へ戻さない)に
 *     その番号の結果が残っていれば、実行せずに答えだけを返す。結果は無いが FS が確定していたもの(vfs_fwd_committed)は、もう一度
 *     行って「もう済んでいた」誤りを成功に直す(段階 13.4 の出し直しと同じ)。
 * 立て直した側の客がロックを持っていた間は、その客が取り戻すまで相方も grace に入る(M_RESET の ino = 1。終わりは M_GREND)。
 *
 * 状態を残す引き継ぎ(段階 29.6c): プロトコルのコアが止まっても、途中の変更を元へ戻せれば(vfs_undo.h)、合わせ直しは要らない。
 * 新しいコアが、枠と列をそのまま使って続ける(vfs_fwd_moved)。送ることは取り消せないので、**同じメッセージを二度送ること・受けることがある**。
 * どちらの側も二度目を捨てる:
 *   - 送る前に、操作に番号(tag)と枠を与えたことを確定させる(vsec_point)。同じ操作は、必ず同じ枠・同じ番号で送り直される
 *   - 受ける側: 実行中・答えている途中の番号なら捨てる。もう答えた番号(dtag)なら、実行せずに答えだけを返す
 *   - 受ける側: 答えている途中の枠に別の番号の操作が来たら、答えはもう届いている(頼む側が枠を空けるのは、答えを受け終えたときだけ。
 *     送り終えた記録だけが戻された)。答えを捨てて新しい操作を受ける(U34。捨てると頼む側が永久に待つ)
 *   - 頼む側: 送り終えた記録が戻された枠(state 1)に答えが来たら、そのまま受け取る。位置の合わないデータの続きは捨てる
 */
#include "vfs_undo.h"   /* 一番初めに */
#include "vfs_fwd.h"
#include "vfs_part.h"
#include "vfs_lock.h"
#include "vfs_share.h"
#include "klib.h"
#include "klock.h"
#include "osal.h"
#include "timer.h"
#include "job.h"

#define FWD_SLOTS    256u
#define FWD_ARENA    (64u << 20)
#define FWD_UNIT_SH  16u
#define FWD_NAME2    4097u
#define FWD_HOOKQ    1024u
#define FWD_LOOP     (8u << 20)
#define FWD_PER_STEP 3u
#define FWD_ROOTQ_US 1000000u   /* 根の問い合わせの答えが来なければ聞き直す間隔 */
#define FWD_IOPS     2048u   /* 外しを送るための内側の操作(答えを待たない)*/
#ifndef FWD_POSTS
#define FWD_POSTS    65536u  /* それが足りないとき、外しを順に待たせる環(U19。所有者の表の 49,152 + ロック 16,384)*/
#endif

/* FS の内側(fs_ops.c)*/
int  fs_ops_gate_take(vfs_op_t *op);
void fs_ops_gate_release(vfs_op_t *op);
void fs_ops_gate_move(vfs_op_t *op);
void fs_ops_proto_hook(uint64_t fsid, uint64_t ino, uint32_t origin);   /* プロトコルの口へだけ渡す */

enum { M_OP = 0x46570001u, M_DATA, M_REPLY, M_RDATA, M_ROOTQ, M_ROOTA, M_HOOK, M_LKNOTE, M_RECALL, M_CTL, M_RESET, M_RESETA, M_GREND };

typedef struct { uint32_t type, len, slot, gen; } mhdr_t;
typedef struct {
    mhdr_t h;
    uint32_t fs, vtype, flags, has_cred, mknod_type, rdev_major, rdev_minor, origin, name_len, name2_len;
    vfs_fh_t fh, fh2;
    vfs_sattr_t sattr;
    vfs_cred_t cred;
    uint64_t verf, off, len;
    uint64_t in_bytes, in_off, out_cap, out_off;
    uint64_t lk_owner;
    uint32_t lk_type, again;   /* again: 合わせ直しの送り直し */
    uint64_t tag;            /* 段階 13.4: 頼む側が振る操作の番号(所有者は確定した txn に残す)*/
    uint64_t only_ino, only_gen;   /* U16: REMOVE / RMDIR / RENAME の条件 */
} m_op_t;   /* 続けて name、name2(0 で終える。無ければ長さ 0xFFFFFFFF)、データの頭 */
typedef struct { mhdr_t h; uint64_t off; } m_data_t;
typedef struct {
    mhdr_t h;
    int32_t status, existed, eof, pad;
    vfs_attr_t attr, dir_attr, dir2_attr;
    vfs_wcc_t pre, pre2;
    vfs_fh_t out_fh;
    uint64_t count, out_bytes;
    uint64_t off;            /* SEEK は結果を op->off に返す(入力の欄を書き換える唯一の操作)*/
    uint64_t lkc_owner, lkc_start, lkc_end;
    uint32_t lkc_type, pad2;
    vfs_fsstat_t st;
} m_rep_t;  /* 続けて結果のデータの頭 */
typedef struct { mhdr_t h; uint32_t fs, status; vfs_fh_t root; uint8_t fh_key[16]; } m_root_t;
typedef struct { mhdr_t h; uint32_t origin, pad; uint64_t fsid, ino; } m_hook_t;

#define NAME_NONE 0xFFFFFFFFu

/* 頼む側 */
typedef struct {
    vfs_op_t *op;
    uint32_t  gen, state;       /* 0 = 空き、1 = 送っている、2 = 答えを待つ、3 = 結果のデータを受けている */
    uint32_t  owner_fs;
    uint8_t  *area;             /* 相方の領域の割り当て(kbig の上の位置)*/
    uint32_t  area_bytes;
    uint64_t  in_bytes, out_cap, sent, out_bytes, got;
    uint8_t   hdr_sent;
    uint8_t   again;            /* 合わせ直しで送り直す(段階 29.6b)*/
    uint64_t  t0;
    uint64_t  tag;              /* 段階 13.4: 操作の番号(起動ごとの乱数 + 通し番号)*/
} rq_t;
/* 受ける側 */
typedef struct {
    vfs_op_t   op;
    vfs_cred_t cred;
    char       name[256], name2[FWD_NAME2];
    uint32_t   gen, state;      /* 0 = 空き、1 = データを受けている、2 = 実行中、3 = 答えを送っている、4 = grace の終わりを待つロック */
    uint32_t   fs;
    uint64_t   in_bytes, got, in_off, out_off, out_cap, out_bytes, sent;
    uint8_t    hdr_sent;
    uint8_t    orphan;          /* 段階 13.4: 頼んだ相方が死んだ(終わっても答えない)*/
    uint8_t    replay;          /* 段階 29.6b: データを受け終えたら、実行せずに残っている答えを返す */
    uint8_t    again, sub;      /* 送り直された操作 / FS へ出した */
    uint8_t    fix;             /* 1 = 確定済みのものをもう一度行っている、2 = その属性を引き直している */
    int        type;            /* 引き直しの間の元の種類 */
    uint64_t   tag, dtag;       /* 操作の番号 / 結果が残っている操作の番号(0 = 無い)*/
} sv_t;
typedef struct {
    uint32_t    used, open, owner_fs, opening;
    uint64_t    t_rootq;        /* 根を最後に聞いた時刻(U20: 所有者が転送を始める前に届いた問い合わせは捨てられる)*/
    uint32_t    taken, local;   /* 段階 13.4: 引き継いだ(以後は自分の FS local へ)*/
    vfs_fh_t    root;
    uint8_t     fh_key[16];
    blk_done_fn cb;
    void       *arg;
} rfs_t;

static const blk_ops_t *s_ops;
static int      s_on, s_loop;
static job_t   *s_job;
static rq_t     s_rq[FWD_SLOTS];
#define s_rq VU_ST(s_rq)
static sv_t     s_sv[FWD_SLOTS] VFS_KEEP;
static rfs_t    s_rfs[VFS_FWD_NFS] VFS_KEEP;
static uint8_t  s_arena[FWD_ARENA] __attribute__((aligned(4096))) VFS_KEEP;   /* 相方から頼まれた操作のデータ */
static kbig_t   s_peer_area;                                          /* 相方の s_arena の割り当て(頼む側で数える)*/
static uint64_t s_peer_map[(FWD_ARENA >> FWD_UNIT_SH) / 64u];
#define PEER_BASE ((uint8_t *)(uintptr_t)(1u << FWD_UNIT_SH))   /* kbig の上の位置の始まり(引けば s_arena の中の位置)*/
static uint8_t  s_msg[VFS_FWD_MSG] __attribute__((aligned(64))) VFS_KEEP;
static uint32_t s_next_slot;
#define s_next_slot VU_ST(s_next_slot)
static uint32_t s_gen VFS_KEEP;
/* 送る順(枠の番号。上位ビット = 受ける側)*/
static uint32_t s_sq[2u * FWD_SLOTS + 1u];
#define s_sq VU_ST(s_sq)
static uint32_t s_sq_h, s_sq_t;
#define s_sq_h VU_ST(s_sq_h)
#define s_sq_t VU_ST(s_sq_t)
#define SQ_N (2u * FWD_SLOTS + 1u)
/* 待つ操作の列(op->p.fnext で繋ぐ)。s_wait = 枠か領域を待つ(来た順)、s_gate = ディレクトリの delegation の門が開くのを待つ */
typedef struct { vfs_op_t *h, *t; } wq_t;
static wq_t s_wait, s_gate;
#define s_wait VU_ST(s_wait)
#define s_gate VU_ST(s_gate)
static uint32_t s_ngate, s_ngate_max;
#define s_ngate VU_ST(s_ngate)
#define s_ngate_max VU_ST(s_ngate_max)
static int s_hol;               /* 試験の陰性対照: 門で待つ操作が後ろを止める(前の形)*/
#define GATE_PER_STEP 8u        /* 1 step に門を見直す数・新しく門の列へ移す数 */
/* 操作の p は要求の枠の中(記録を取る領域の外)にあるので、書く前に控える */
#define KEEP(x) vundo_keep((void *)&(x), sizeof(x))
static void wq_push(wq_t *q, vfs_op_t *op) { KEEP(op->p); if (q->t) KEEP(q->t->p.fnext); op->p.fnext = NULL; if (q->t) q->t->p.fnext = op; else q->h = op; q->t = op; }
static void wq_push_front(wq_t *q, vfs_op_t *op) { KEEP(op->p.fnext); op->p.fnext = q->h; q->h = op; if (q->t == NULL) q->t = op; }
static vfs_op_t *wq_pop(wq_t *q)
{
    vfs_op_t *op = q->h;
    KEEP(op->p);
    q->h = op->p.fnext;
    if (q->h == NULL) q->t = NULL;
    op->p.fnext = NULL;
    return op;
}
static struct { uint64_t fsid, ino; uint32_t origin, kind; } s_hq[FWD_HOOKQ] VFS_KEEP;   /* kind: M_HOOK / M_LKNOTE / M_RECALL(origin = access)*/
static vfs_op_t s_iop[FWD_IOPS];
static uint32_t s_iop_free[FWD_IOPS], s_iop_nfree;
#define s_iop_free VU_ST(s_iop_free)
#define s_iop_nfree VU_ST(s_iop_nfree)
/* 外し(CLOSE・UNLOCK・状態の変化)を捨てると、所有者の表に閉じたものの共有モードやロックが残り続ける。何千も一度に閉じる
 * ときは s_iop が足りないので、小さい形で並べておき、頼んだ順(seq)を守って s_wait へ移す(U19)*/
typedef struct { uint64_t seq, fsid, ino, owner, off, len; uint32_t lk_type; uint16_t type; uint8_t k, dead; } post_t;
static post_t   s_post[FWD_POSTS];
static uint32_t s_post_h, s_post_n, s_post_max;
#define s_post_h VU_ST(s_post_h)
#define s_post_n VU_ST(s_post_n)
#define s_post_max VU_ST(s_post_max)
static uint64_t s_fseq;
#define s_fseq VU_ST(s_fseq)
static uint32_t s_hq_h VFS_KEEP, s_hq_t VFS_KEEP;
static volatile uint32_t s_hq_l VFS_KEEP;   /* 入れる側の klock(段階 29.5c)*/
static uint32_t s_rootq VFS_KEEP, s_roota_fs[VFS_FWD_NFS] VFS_KEEP, s_roota_n VFS_KEEP;   /* s_rootq = 聞く FS のビット */
/* 折り返しの形: [長さ 4 バイト][メッセージ] の環 */
static uint8_t  s_loopbuf[FWD_LOOP] __attribute__((aligned(64))) VFS_KEEP;
static uint64_t s_loop_h VFS_KEEP, s_loop_t VFS_KEEP;

static struct {
    uint64_t ops, done, by_type[VFS_OP_MAX_], msgs_tx, msgs_rx, bytes_tx, bytes_rx, busy, waits_slot, waits_area, waits_gate,
             served, hooks_tx, hooks_rx, hook_drop, stale, bad, lk_fwd, lk_served, lk_unlock_sent, lk_unlock_drop, lk_notes,
             sh_fwd, sh_served, sh_denied, sh_post, sh_busy, dlg_granted, recall_tx, recall_rx,
             downs, tk_reissued, tk_locks, tk_shares, tk_peer_locks, tk_dropped, tk_committed, tk_fixed, held, rootq_again;
    uint64_t lat_sum_ns, lat_max_ns;
    uint32_t inflight, inflight_max;
    uint64_t rs_sent, rs_got, rs_again, rs_replay, rs_drop, rs_saved, rs_committed, rs_fixed;   /* 段階 29.6b */
    uint64_t moved, dup, redone;     /* 段階 29.6c */
} s_st VFS_KEEP;

/* 受ける側の枠の、進み具合の欄(gen から後ろ)を控える。操作の中身は、始めた所からやり直すので控えなくてよい */
static void sv_note(sv_t *s) { vundo_keep(&s->gen, sizeof(sv_t) - offsetof(sv_t, gen)); }

/* ---- 送る ---- */
int g_fwd_old_u34 VFS_KEEP, g_fwd_stop_reply VFS_KEEP;   /* 試験: 直す前の形 / 答えを N 個送った所(送り終えた記録の途中)でこのコアを止める */
static int s_hold_type VFS_KEEP, s_nofix VFS_KEEP, s_noresync VFS_KEEP;   /* 試験(vfs_fwd_set_test)*/
static uint64_t s_tag_base VFS_KEEP;   /* 段階 13.4: 操作の番号の上位(起動ごとの乱数)*/
static uint32_t s_tag_seq VFS_KEEP;
static volatile uint32_t s_ev_down VFS_KEEP, s_ev_up VFS_KEEP;   /* ufs_event が立てる(ブロック側の模擬のコア)*/
static void (*s_ctl_fn)(uint32_t kind, uint32_t arg);
static uint32_t s_dead VFS_KEEP;      /* 相方を死んだと見た(以後の送りは捨てる)*/
static uint32_t s_take_req VFS_KEEP;  /* mount を待つ所有者でない FS の印 */
static uint64_t s_t_down VFS_KEEP;
/* 合わせ直し(段階 29.6b)。s_rs_wait: 立て直した側が M_RESETA を待つ番号、s_rs_ack: 相方が返す番号(実行中が無くなってから)、s_rs_done: 返し終えた番号 */
static uint64_t s_rs_wait VFS_KEEP, s_rs_ack VFS_KEEP, s_rs_done VFS_KEEP, s_rs_t VFS_KEEP;
static uint32_t s_gr_own VFS_KEEP, s_gr_peer VFS_KEEP;   /* 自分の客の取り戻しを相方にも待たせている / 相方の客の取り戻しを待つ grace */
#define FWD_GRACE_S 90u         /* 相方の知らせ(M_GREND)が来なくても終える */
/* 上の印は像へ戻さない領域にある。いくつかをまとめて変える前に控える */
static void flags_note(void)
{
    KEEP(s_ev_down); KEEP(s_ev_up); KEEP(s_dead); KEEP(s_take_req);
    KEEP(s_rs_wait); KEEP(s_rs_ack); KEEP(s_rs_done); KEEP(s_rs_t);
    KEEP(s_gr_own); KEEP(s_gr_peer);
    KEEP(s_rootq); KEEP(s_roota_n); KEEP(s_roota_fs); KEEP(s_rfs);
}
static uint64_t now_us(void) { return ticks_to_us(timer_now()); }

static int tx(const void *m, uint32_t len)
{
    if (s_dead) { s_st.tk_dropped++; return 0; }   /* 段階 13.4: 相方は死んだ。送ったことにして捨てる */
    if (s_loop) {
        const uint64_t need = 4u + ((len + 7u) & ~7u);
        uint64_t pos = s_loop_t;
        if (FWD_LOOP - (pos % FWD_LOOP) < need) pos += FWD_LOOP - (pos % FWD_LOOP);   /* 端を跨がない(残りは飛ばす印)*/
        if (pos + need - s_loop_h > FWD_LOOP) { s_st.busy++; return -1; }
        if (pos != s_loop_t) *(uint32_t *)(s_loopbuf + (s_loop_t % FWD_LOOP)) = 0xFFFFFFFFu;
        uint8_t *p = s_loopbuf + (pos % FWD_LOOP);
        *(uint32_t *)p = len;
        kmemcpy(p + 4, m, len);
        s_loop_t = pos + need;
    } else {
        const int r = s_ops->ic_send(m, len, NULL, NULL);
        if (r != BLK_OK) { s_st.busy++; return -1; }
    }
    s_st.msgs_tx++;
    s_st.bytes_tx += len;
    return 0;
}

static void sq_push(uint32_t v)
{
    s_sq[s_sq_t] = v;
    s_sq_t = (s_sq_t + 1u) % SQ_N;
}

/* 頼む操作の入るデータ / 返るデータの大きさ */
static uint64_t op_in_bytes(const vfs_op_t *op)
{
    switch (op->type) {
    case VFS_OP_WRITE: case VFS_OP_SETXATTR: return op->len;
    case VFS_OP_SETACL: return op->len * sizeof(vfs_ace_t);
    default: return 0;
    }
}
static uint64_t op_out_cap(const vfs_op_t *op)
{
    switch (op->type) {
    case VFS_OP_READ: case VFS_OP_READDIR: case VFS_OP_READLINK: case VFS_OP_GETXATTR: case VFS_OP_LISTXATTR: return op->len;
    case VFS_OP_GETACL: return op->len * sizeof(vfs_ace_t);
    default: return 0;
    }
}
/* 受ける側: 結果のデータの長さ */
static uint64_t op_out_bytes(const vfs_op_t *op, uint64_t cap)
{
    if (op->status != VFS_OK || op->buf == NULL) return 0;
    uint64_t n = 0;
    const uint8_t *b = (const uint8_t *)op->buf;
    switch (op->type) {
    case VFS_OP_READ: case VFS_OP_READLINK: case VFS_OP_GETXATTR: n = op->count; break;
    case VFS_OP_GETACL: n = op->count * sizeof(vfs_ace_t); break;
    case VFS_OP_READDIR:
        for (uint64_t i = 0; i < op->count && n < cap; i++)
            n += (op->flags & VFS_RDF_PLUS) ? VFS_DIRENTP_SIZE(((const vfs_direntp_t *)(b + n))->namelen)
                                             : VFS_DIRENT_SIZE(((const vfs_dirent_t *)(b + n))->namelen);
        break;
    case VFS_OP_LISTXATTR:
        for (uint64_t i = 0; i < op->count && n < cap; i++) n += 1u + b[n];
        break;
    default: break;
    }
    return n > cap ? cap : n;
}
/* 頼む側: WRITE は 2 片(buf / buf2)のことがある */
static void in_copy(const vfs_op_t *op, uint64_t off, uint8_t *dst, uint64_t n)
{
    if (op->type == VFS_OP_WRITE && op->buf2 != NULL && off + n > op->split) {
        if (off < op->split) {
            const uint64_t a = op->split - off;
            kmemcpy(dst, (const uint8_t *)op->buf + off, a);
            kmemcpy(dst + a, op->buf2, n - a);
        } else {
            kmemcpy(dst, (const uint8_t *)op->buf2 + (off - op->split), n);
        }
        return;
    }
    kmemcpy(dst, (const uint8_t *)op->buf + off, n);
}

/* 頼む側の枠 i の次のメッセージを送る。1 = この枠は送り終えた */
static int rq_send(uint32_t i)
{
    rq_t *r = &s_rq[i];
    vfs_op_t *op = r->op;
    if (r->state != 1u) return 1;   /* 送り直す前に答えが来た(段階 29.6c)*/
    if (!r->hdr_sent) {
        m_op_t *m = (m_op_t *)s_msg;
        kmemset(m, 0, sizeof(*m));
        m->h.type = M_OP;
        m->h.slot = i;
        m->h.gen = r->gen;
        m->fs = r->owner_fs;
        m->vtype = (uint32_t)op->type;
        m->flags = op->flags;
        m->has_cred = op->cred != NULL;
        if (op->cred) m->cred = *op->cred;
        m->mknod_type = op->mknod_type;
        m->rdev_major = op->rdev_major;
        m->rdev_minor = op->rdev_minor;
        /* 相方の客が変えた印。0(分からない)は 0 のまま */
        m->origin = op->p.origin ? (op->p.origin | VFS_ORIGIN_REMOTE) : 0u;
        m->fh = op->fh;
        m->fh2 = op->fh2;
        m->sattr = op->sattr;
        m->verf = op->verf;
        m->off = op->off;
        m->len = op->len;
        m->in_bytes = r->in_bytes;
        m->out_cap = r->out_cap;
        m->in_off = r->area ? (uint64_t)(r->area - PEER_BASE) : 0;
        m->lk_owner = op->lk_owner | VFS_LOWN_PEER;   /* 所有者の表では相方の客の持ち主 */
        m->lk_type = op->lk_type;
        m->tag = r->tag;
        m->again = r->again;
        m->only_ino = op->p.only_ino;
        m->only_gen = op->p.only_gen;
        m->out_off = m->in_off + r->in_bytes;
        uint32_t pos = sizeof(*m);
        const uint32_t n1 = op->name ? (uint32_t)kstrnlen(op->name, 255u) : NAME_NONE;
        const uint32_t n2 = op->name2 ? (uint32_t)kstrnlen(op->name2, FWD_NAME2 - 1u) : NAME_NONE;
        m->name_len = n1;
        m->name2_len = n2;
        if (n1 != NAME_NONE) { kmemcpy(s_msg + pos, op->name, n1); s_msg[pos + n1] = 0; pos += n1 + 1u; }
        if (n2 != NAME_NONE) { kmemcpy(s_msg + pos, op->name2, n2); s_msg[pos + n2] = 0; pos += n2 + 1u; }
        pos = (pos + 7u) & ~7u;
        uint64_t d = r->in_bytes;
        if (d > VFS_FWD_MSG - pos) d = VFS_FWD_MSG - pos;
        if (d) in_copy(op, 0, s_msg + pos, d);
        m->h.len = pos + (uint32_t)d;
        if (tx(m, m->h.len) != 0) return -1;
        r->hdr_sent = 1;
        r->sent = d;
    } else {
        m_data_t *m = (m_data_t *)s_msg;
        m->h.type = M_DATA;
        m->h.slot = i;
        m->h.gen = r->gen;
        m->off = r->sent;
        uint64_t d = r->in_bytes - r->sent;
        if (d > VFS_FWD_MSG - sizeof(*m)) d = VFS_FWD_MSG - sizeof(*m);
        in_copy(op, r->sent, s_msg + sizeof(*m), d);
        m->h.len = (uint32_t)(sizeof(*m) + d);
        if (tx(m, m->h.len) != 0) return -1;
        r->sent += d;
    }
    if (r->sent < r->in_bytes) return 0;
    r->state = 2;
    return 1;
}

static int sv_send(uint32_t i)
{
    sv_t *s = &s_sv[i];
    const vfs_op_t *op = &s->op;
    const uint8_t *data = s_arena + s->out_off;
    if (s->state != 3u) return 1;
    sv_note(s);
    if (!s->hdr_sent) {
        m_rep_t *m = (m_rep_t *)s_msg;
        kmemset(m, 0, sizeof(*m));
        m->h.type = M_REPLY;
        m->h.slot = i;
        m->h.gen = s->gen;
        m->status = op->status;
        m->existed = op->existed;
        m->eof = op->eof;
        m->attr = op->attr;
        m->dir_attr = op->dir_attr;
        m->dir2_attr = op->dir2_attr;
        m->pre = op->pre;
        m->pre2 = op->pre2;
        m->out_fh = op->out_fh;
        m->count = op->count;
        m->off = op->off;
        m->lkc_owner = op->lkc_owner;
        m->lkc_start = op->lkc_start;
        m->lkc_end = op->lkc_end;
        m->lkc_type = op->lkc_type;
        m->st = op->st;
        m->out_bytes = s->out_bytes;
        uint64_t d = s->out_bytes;
        if (d > VFS_FWD_MSG - sizeof(*m)) d = VFS_FWD_MSG - sizeof(*m);
        if (d) kmemcpy(s_msg + sizeof(*m), data, d);
        m->h.len = (uint32_t)(sizeof(*m) + d);
        if (tx(m, m->h.len) != 0) return -1;
        if (__builtin_expect(g_fwd_stop_reply != 0, 0) && --g_fwd_stop_reply == 0) vundo_stop_at(smp_core_index(), 1u, NULL);
        s->hdr_sent = 1;
        s->sent = d;
    } else {
        m_data_t *m = (m_data_t *)s_msg;
        m->h.type = M_RDATA;
        m->h.slot = i;
        m->h.gen = s->gen;
        m->off = s->sent;
        uint64_t d = s->out_bytes - s->sent;
        if (d > VFS_FWD_MSG - sizeof(*m)) d = VFS_FWD_MSG - sizeof(*m);
        kmemcpy(s_msg + sizeof(*m), data + s->sent, d);
        m->h.len = (uint32_t)(sizeof(*m) + d);
        if (tx(m, m->h.len) != 0) return -1;
        s->sent += d;
    }
    if (s->sent < s->out_bytes) return 0;
    s->state = 0;
    return 1;
}

/* ---- 受ける側: 実行 ---- */
static void sv_done1(vfs_op_t *op)
{
    sv_t *s = (sv_t *)op->ctx;
    if (s->state != 2u) return;
    sv_note(s);
    if (s->fix) KEEP(*op);
    if (s->orphan) { s->orphan = 0; s->state = 0; if (s->fix == 2u) op->type = s->type; s->fix = 0; return; }
    if (s->fix != 0u) {   /* 確定済みの操作のやり直し(段階 29.6b。fix_done と同じ直し方)*/
        const int t = s->fix == 2u ? s->type : op->type, st = op->status;
        if (s->fix == 1u) {
            if ((t == VFS_OP_REMOVE || t == VFS_OP_RMDIR || t == VFS_OP_RENAME) && st == VFS_ENOENT) { op->status = VFS_OK; s_st.rs_fixed++; }
            else if (t == VFS_OP_LINK && st == VFS_EEXIST) { op->status = VFS_OK; s_st.rs_fixed++; }
            else if ((t == VFS_OP_CREATE || t == VFS_OP_MKDIR || t == VFS_OP_SYMLINK || t == VFS_OP_MKNOD) && st == VFS_EEXIST) {
                s->type = t;
                s->fix = 2;
                op->type = VFS_OP_LOOKUP;
                if (vfs_submit(s->fs, op) == 0) return;
                op->status = VFS_EIO;
            }
        } else if (st == VFS_OK) s_st.rs_fixed++;
        op->type = t;
        s->fix = 0;
    }
    if (s_hold_type && op->type == s_hold_type) {   /* 試験: 確定させたが答えない(この枠はそのまま)*/
        s->state = 3;
        s_st.held++;
        osal_log(OSAL_LOG_WARN, "vfs-fwd: 試験: 種類 %d の答えを返さない(状態 %d)\n", op->type, op->status);
        return;
    }
    s->out_bytes = op_out_bytes(op, s->out_cap);
    __atomic_store_n(&s->dtag, s->tag, __ATOMIC_RELEASE);   /* 結果が残った(段階 29.6b)*/
    s->state = 3;
    s->hdr_sent = 0;
    s->sent = 0;
    sq_push(0x80000000u | (uint32_t)(s - s_sv));
}
static void sv_done(vfs_op_t *op)
{
    (void)vsec_enter_wait();
    sv_done1(op);
    vsec_leave();
}
/* データを受け終えた: 実行する。送り直された操作で結果が残っていれば、答えだけを返す(段階 29.6b)*/
static void sv_exec(sv_t *s);
static void sv_ready(sv_t *s)
{
    if (!s->replay) {
        if (s->again && s_gr_own && s->op.type == VFS_OP_LOCK) { s->state = 4; return; }   /* 前に頼まれた時の衝突の相手は、まだ取り戻していない */
        sv_exec(s);
        return;
    }
    s->replay = 0;
    s->state = 3;
    s->hdr_sent = 0;
    s->sent = 0;
    s_st.rs_replay++;
    sq_push(0x80000000u | (uint32_t)(s - s_sv));
}

static void sv_exec(sv_t *s)
{
    vfs_op_t *op = &s->op;
    s->state = 2;
    s_st.served++;
    if (op->type >= VFS_OP_LOCK && op->type <= VFS_OP_LOCKU) {   /* 範囲ロック: 自分の表で判定する */
        s_st.lk_served++;
        vfs_lock_exec(op);
        sv_done(op);
        return;
    }
    if (op->type == VFS_OP_SHARE) {   /* 共有の予約: 自分の表で判定する */
        s_st.sh_served++;
        vfs_share_exec(op);
        if (op->status == VFS_EAGAIN) s_st.sh_denied++;
        if (op->status == VFS_EBUSY) s_st.sh_busy++;
        if (op->count) s_st.dlg_granted++;
        sv_done(op);
        return;
    }
    /* 段階 13.3: 相方の客の書き込みは、所有者の客の SMB の R(読みのキャッシュ)を落とす */
    if (op->type == VFS_OP_WRITE || op->type == VFS_OP_ALLOCATE || op->type == VFS_OP_PUNCH ||
        (op->type == VFS_OP_SETATTR && (op->sattr.mask & VFS_SA_SIZE))) {
        const vfs_lkey_t k = { op->fh.fsid, op->fh.ino };
        vfs_share_peer_wrote(&k);
    }
    s->fix = s->again && !s_nofix && vfs_fwd_committed(s->fs, s->tag);
    if (s->fix) s_st.rs_committed++;
    s->sub = 1;
    const int rc = vfs_submit(s->fs, op);
    if (rc < 0) { op->status = -rc; sv_done(op); }
}

static void on_op(const m_op_t *m, uint32_t len)
{
    if (m->h.slot >= FWD_SLOTS || len < sizeof(*m)) { s_st.bad++; return; }
    sv_t *s = &s_sv[m->h.slot];
    if (s->state != 0 && m->tag != 0u && s->tag == m->tag) { s_st.dup++; return; }   /* 二度送られた(段階 29.6c。頭の説明)*/
    if (s->state == 3u && m->tag != 0u && !g_fwd_old_u34) { sv_note(s); s_st.redone++; s->state = 0; }   /* 答えは届いている(U34。頭の説明)。列に残る枠は sv_send が飛ばす */
    if (s->state > 1u) { s_st.bad++; return; }   /* 1 = 頼む側が、データを送り切る前にやめた */
    sv_note(s);
    if (m->in_off + m->in_bytes + m->out_cap > FWD_ARENA || (m->name_len > 255u && m->name_len != NAME_NONE) ||
        (m->name2_len >= FWD_NAME2 && m->name2_len != NAME_NONE)) { s_st.bad++; return; }
    if (m->tag != 0u && s->dtag == m->tag) {   /* もう行った操作(どちらかのプロトコルのコアが止まった)。答えだけを返す */
        s->state = 0;
        uint32_t p = (uint32_t)sizeof(*m) + (m->name_len != NAME_NONE ? m->name_len + 1u : 0u) + (m->name2_len != NAME_NONE ? m->name2_len + 1u : 0u);
        p = (p + 7u) & ~7u;
        s->gen = m->h.gen;
        s->replay = 1;
        s->got = len > p ? len - p : 0u;
        s->state = 1;
        if (s->got >= s->in_bytes) sv_ready(s);
        return;
    }
    __atomic_store_n(&s->dtag, 0ull, __ATOMIC_RELEASE);   /* 前の結果を上書きする前に */
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    s->tag = m->tag;
    s->replay = s->sub = s->fix = 0;
    s->again = m->again != 0u;
    kmemset(&s->op, 0, sizeof(s->op));
    s->gen = m->h.gen;
    s->fs = m->fs;
    s->in_bytes = m->in_bytes;
    s->in_off = m->in_off;
    s->out_off = m->out_off;
    s->out_cap = m->out_cap;
    s->got = 0;
    vfs_op_t *op = &s->op;
    op->type = (int)m->vtype;
    op->fh = m->fh;
    op->fh2 = m->fh2;
    op->sattr = m->sattr;
    op->flags = m->flags;
    if (m->has_cred) { s->cred = m->cred; op->cred = &s->cred; }
    op->verf = m->verf;
    op->mknod_type = m->mknod_type;
    op->rdev_major = m->rdev_major;
    op->rdev_minor = m->rdev_minor;
    op->off = m->off;
    op->len = m->len;
    op->origin = m->origin;
    op->lk_owner = m->lk_owner;
    op->fwd_tag = m->tag;   /* 段階 13.4: FS が確定した txn に残す */
    op->only_ino = m->only_ino;
    op->only_gen = m->only_gen;
    op->lk_type = m->lk_type;
    uint32_t pos = sizeof(*m);
    const uint8_t *b = (const uint8_t *)m;
    if (m->name_len != NAME_NONE) { kmemcpy(s->name, b + pos, m->name_len); s->name[m->name_len] = 0; op->name = s->name; pos += m->name_len + 1u; }
    if (m->name2_len != NAME_NONE) { kmemcpy(s->name2, b + pos, m->name2_len); s->name2[m->name2_len] = 0; op->name2 = s->name2; pos += m->name2_len + 1u; }
    pos = (pos + 7u) & ~7u;
    if (s->in_bytes) { op->buf = s_arena + s->in_off; op->split = op->len; op->buf2 = NULL; }
    else if (s->out_cap) op->buf = s_arena + s->out_off;
    op->done = sv_done;
    op->ctx = s;
    if (len > pos) {
        uint64_t d = len - pos;
        if (d > s->in_bytes) d = s->in_bytes;
        kmemcpy(s_arena + s->in_off, b + pos, d);
        s->got = d;
    }
    s->state = 1;
    if (s->got >= s->in_bytes) sv_ready(s);
}

static void on_data(const m_data_t *m, uint32_t len)
{
    if (m->h.slot >= FWD_SLOTS || len < sizeof(*m)) { s_st.bad++; return; }
    sv_t *s = &s_sv[m->h.slot];
    const uint64_t d = len - sizeof(*m);
    if (s->state != 1 || s->gen != m->h.gen || m->off != s->got || m->off + d > s->in_bytes) { s_st.dup++; return; }
    sv_note(s);
    if (m->off + d >= s->in_bytes) KEEP(s->op);   /* 出すと書き換わる */
    kmemcpy(s_arena + s->in_off + m->off, (const uint8_t *)m + sizeof(*m), d);
    s->got += d;
    if (s->got >= s->in_bytes) sv_ready(s);
}

/* ---- 頼む側: 答え ---- */
static void area_note(void) { vundo_note(&s_peer_area, sizeof(s_peer_area)); vundo_note(s_peer_map, sizeof(s_peer_map)); }
static void area_free(rq_t *r)
{
    if (r->area) { area_note(); kbig_free(&s_peer_area, r->area, r->area_bytes); }
    r->area = NULL;
}
static vfs_op_t *s_fin VFS_KEEP;   /* 受け終えた操作(区間を出た後に答える)*/
static void rq_finish(uint32_t i)
{
    rq_t *r = &s_rq[i];
    vfs_op_t *op = r->op;
    KEEP(op->p);
    area_free(r);
    r->state = 0;
    r->op = NULL;
    s_st.inflight--;
    s_st.done++;
    const uint64_t ns = (timer_now() - r->t0) * 1000000000ull / timer_freq();
    s_st.lat_sum_ns += ns;
    if (ns > s_st.lat_max_ns) s_st.lat_max_ns = ns;
    fs_ops_gate_release(op);
    if (op->type == VFS_OP_LOCK && op->status == VFS_OK) {   /* 置けた: 自分の表に写す(持ち主ごとの問い合わせと片付けのため)*/
        const vfs_lkey_t k = { op->fh.fsid, op->fh.ino };
        (void)vfs_lock_set(&k, op->lk_owner, op->lk_type, op->off, op->len, NULL);
    }
    vfs_done_begin(op);   /* 区間を出た後で止まっても、答えるのを忘れない */
    s_fin = op;
}

static void on_reply(const m_rep_t *m, uint32_t len)
{
    if (m->h.slot >= FWD_SLOTS || len < sizeof(*m)) { s_st.bad++; return; }
    rq_t *r = &s_rq[m->h.slot];
    if ((r->state != 2 && r->state != 1) || r->gen != m->h.gen) { s_st.stale++; return; }
    vfs_op_t *op = r->op;
    op->status = m->status;
    op->existed = m->existed;
    op->eof = m->eof;
    op->attr = m->attr;
    op->dir_attr = m->dir_attr;
    op->dir2_attr = m->dir2_attr;
    op->pre = m->pre;
    op->pre2 = m->pre2;
    op->out_fh = m->out_fh;
    op->count = m->count;
    if (op->type == VFS_OP_SEEK) op->off = m->off;
    if (op->type == VFS_OP_LOCK || op->type == VFS_OP_LOCKT) {
        /* 衝突の相手の持ち主: 所有者の表の印を裏返す(自分の客 = 印なし、所有者の客 = 印あり)*/
        op->lkc_owner = m->lkc_owner ^ VFS_LOWN_PEER;
        op->lkc_start = m->lkc_start;
        op->lkc_end = m->lkc_end;
        op->lkc_type = m->lkc_type;
    }
    op->st = m->st;
    r->out_bytes = m->out_bytes > r->out_cap ? r->out_cap : m->out_bytes;
    uint64_t d = len - sizeof(*m);
    if (d > r->out_bytes) d = r->out_bytes;
    /* データの中身は控えない(括弧つき = 控えを取らない kmemcpy)。途中で止まれば、同じメッセージがもう一度届いて写し直す。控えると、大きい READ で記録が溢れて元へ戻せなくなる */
    if (d) (kmemcpy)(op->buf, (const uint8_t *)m + sizeof(*m), d);
    r->got = d;
    r->state = 3;
    if (r->got >= r->out_bytes) rq_finish(m->h.slot);
}

static void on_rdata(const m_data_t *m, uint32_t len)
{
    if (m->h.slot >= FWD_SLOTS || len < sizeof(*m)) { s_st.bad++; return; }
    rq_t *r = &s_rq[m->h.slot];
    const uint64_t d = len - sizeof(*m);
    if (r->state != 3 || r->gen != m->h.gen || m->off != r->got || m->off + d > r->out_bytes) { s_st.stale++; return; }
    (kmemcpy)((uint8_t *)r->op->buf + m->off, (const uint8_t *)m + sizeof(*m), d);   /* 控えない(on_reply と同じ)*/
    r->got += d;
    if (r->got >= r->out_bytes) rq_finish(m->h.slot);
}


static void resync_peer(uint64_t no, int grace);
static void recv1(const void *msg, uint32_t len);
void vfs_fwd_recv(const void *msg, uint32_t len)
{
    if (!s_on || len < sizeof(mhdr_t)) return;
    const uint32_t t = ((const mhdr_t *)msg)->type;
    if (t == M_HOOK || t == M_RECALL || t == M_LKNOTE || t == M_CTL) { recv1(msg, len); return; }   /* 自分で区間に入る */
    (void)vsec_enter_wait();
    s_fin = NULL;
    if (t > M_RDATA) flags_note();
    recv1(msg, len);
    vfs_op_t *const op = s_fin;
    s_fin = NULL;
    vsec_leave();
    if (op != NULL) vfs_done_run(op);
}
static void recv1(const void *msg, uint32_t len)
{
    const mhdr_t *h = (const mhdr_t *)msg;
    if (h->len != len) { s_st.bad++; return; }
    s_st.msgs_rx++;
    s_st.bytes_rx += len;
    if (s_rs_wait != 0u && h->type >= M_OP && h->type <= M_RDATA) { s_st.rs_drop++; return; }   /* 相方が合わせ直す前に送ったもの(送り直してくる)*/
    switch (h->type) {
    case M_RESET: resync_peer(((const m_hook_t *)msg)->fsid, ((const m_hook_t *)msg)->ino != 0u); break;
    case M_GREND:
        if (s_gr_peer) { s_gr_peer = 0; vfs_lock_grace_end(); osal_log(OSAL_LOG_INFO, "vfs-fwd: 相方の客の取り戻しが終わった。grace を終える\n"); }
        break;
    case M_RESETA:
        if (((const m_hook_t *)msg)->fsid != s_rs_wait || s_rs_wait == 0u) break;
        osal_log(OSAL_LOG_WARN, "vfs-fwd: 相方と合わせ直した(番号 %llx、捨てたメッセージ %llu)。転送を再び始める\n", (unsigned long long)s_rs_wait,
                 (unsigned long long)s_st.rs_drop);
        s_rs_wait = 0;
        break;
    case M_OP: on_op((const m_op_t *)msg, len); break;
    case M_DATA: on_data((const m_data_t *)msg, len); break;
    case M_REPLY: on_reply((const m_rep_t *)msg, len); break;
    case M_RDATA: on_rdata((const m_data_t *)msg, len); break;
    case M_ROOTQ: {
        const m_root_t *m = (const m_root_t *)msg;
        uint32_t k = 0;
        while (k < s_roota_n && s_roota_fs[k] != m->fs) k++;   /* 聞き直しは 1 つにまとめる */
        if (k == s_roota_n && s_roota_n < VFS_FWD_NFS) s_roota_fs[s_roota_n++] = m->fs;
        break;
    }
    case M_ROOTA: {
        const m_root_t *m = (const m_root_t *)msg;
        for (uint32_t k = 0; k < VFS_FWD_NFS; k++) {
            rfs_t *f = &s_rfs[k];
            if (!f->used || !f->opening || f->owner_fs != m->fs) continue;
            f->opening = 0;
            if (m->status == 0) { f->root = m->root; kmemcpy(f->fh_key, m->fh_key, 16); f->open = 1; }
            if (f->cb) f->cb(f->arg, m->status == 0 ? 0 : -1);
        }
        break;
    }
    case M_HOOK: {
        const m_hook_t *m = (const m_hook_t *)msg;
        s_st.hooks_rx++;
        fs_ops_proto_hook(m->fsid, m->ino, m->origin);
        break;
    }
    case M_RECALL: {   /* 所有者の客の open と衝突した: 自分の客の delegation を呼び戻す */
        const m_hook_t *m = (const m_hook_t *)msg;
        const vfs_lkey_t k = { m->fsid, m->ino };
        s_st.recall_rx++;
        vfs_share_recall_local(&k, m->origin);
        break;
    }
    case M_CTL: {   /* 段階 13.4 の復帰の知らせ */
        const m_hook_t *m = (const m_hook_t *)msg;
        if (s_ctl_fn) s_ctl_fn((uint32_t)m->fsid, (uint32_t)m->ino);
        break;
    }
    case M_LKNOTE: {   /* 所有者の表でロックが外れた: 自分の客の待つロックを見直す */
        const m_hook_t *m = (const m_hook_t *)msg;
        const vfs_lkey_t k = { m->fsid, m->ino };
        s_st.lk_notes++;
        vfs_lock_notify_local(&k);
        break;
    }
    default: s_st.bad++; break;
    }
}

/* ---- ディレクトリの知らせ ---- */
static int is_remote_origin(uint32_t o) { return o != VFS_ORIGIN_GONE && (o & 0xC0000000u) == VFS_ORIGIN_REMOTE; }

uint32_t vfs_fwd_origin_local(uint32_t origin, int *skip)
{
    if (skip) *skip = 0;
    if (!is_remote_origin(origin)) return origin;
    if (skip && s_loop) *skip = 1;   /* 折り返しでは、相方へ送った知らせが同じ口へ届く */
    return 0u;
}

int vfs_fwd_hooking(void) { return s_on; }

/* 知らせの並びに入れる(段階 29.5c: どのコアからでも。取り出すのは転送のジョブだけ)*/
static int hq_put(uint64_t fsid, uint64_t ino, uint32_t origin, uint32_t kind)
{
    /* 並びは元へ戻さない。余分な知らせは「見直せ」と言うだけなので、変更が取り消されても害はない(段階 29.6c)*/
    (void)klock_take(&s_hq_l);
    const uint32_t t = s_hq_t, nt = (t + 1u) % FWD_HOOKQ;
    if (nt == __atomic_load_n(&s_hq_h, __ATOMIC_ACQUIRE)) { s_st.hook_drop++; klock_give(&s_hq_l); return -1; }
    s_hq[t].fsid = fsid;
    s_hq[t].ino = ino;
    s_hq[t].origin = origin;
    s_hq[t].kind = kind;
    __atomic_store_n(&s_hq_t, nt, __ATOMIC_RELEASE);
    klock_give(&s_hq_l);
    return 0;
}

void vfs_fwd_dir_changed(uint64_t fsid, uint64_t ino, uint32_t origin)
{
    if (!s_on) return;
    /* 相方の客の番号へ戻す。こちらの客のものは相方には「分からない」*/
    const uint32_t o = origin == VFS_ORIGIN_GONE ? origin : is_remote_origin(origin) ? (origin & ~VFS_ORIGIN_REMOTE) : 0u;
    (void)hq_put(fsid, ino, o, M_HOOK);
}

/* ---- 範囲ロック(段階 13.3)---- */
int vfs_fwd_fsid_fs(uint64_t fsid)
{
    if (!s_on || s_loop) return -1;   /* 折り返しの形では表が 1 つなので、ロックは自分の表で直に */
    for (uint32_t k = 0; k < VFS_FWD_NFS; k++)
        if (s_rfs[k].used && s_rfs[k].open && s_rfs[k].root.fsid == fsid) return (int)(VFS_FWD_FS0 + k);
    return -1;
}

void vfs_fwd_lock_changed(uint64_t fsid, uint64_t ino)
{
    if (!s_on || s_loop || vfs_fwd_fsid_fs(fsid) >= 0) return;   /* 写しの表の変化は知らせない(所有者が知らせる)*/
    (void)hq_put(fsid, ino, 0, M_LKNOTE);
}

void vfs_fwd_recall_send(uint64_t fsid, uint64_t ino, uint32_t access)
{
    if (!s_on || s_loop) return;
    (void)hq_put(fsid, ino, access, M_RECALL);
    s_st.recall_tx++;
}

static void iop_done(vfs_op_t *op)
{
    if (op->status != VFS_OK) s_st.lk_unlock_drop++;
    (void)vsec_enter_wait();
    s_iop_free[s_iop_nfree++] = (uint32_t)(op - s_iop);
    vsec_leave();
}

/* 答えを待たない操作を所有者へ送る(範囲ロックの外し・共有の予約の外し / 弱め)。ほかの操作と同じ待ちの列に入れるので、
 * 後の要求より先に届く */
static void post_fs1(int fs, uint64_t fsid, uint64_t ino, int type, uint64_t owner, uint32_t lk_type, uint64_t off, uint64_t len)
{
    if (!vfs_fwd_remote((vfs_fs_t)fs)) return;
    if (s_post_n == FWD_POSTS) {
        if (s_st.lk_unlock_drop++ == 0) osal_log(OSAL_LOG_ERR, "vfs-fwd: !! 外しの環が一杯で落とした(所有者の表に残る)\n");
        return;
    }
    post_t *p = &s_post[(s_post_h + s_post_n) % FWD_POSTS];
    p->seq = ++s_fseq;
    p->fsid = fsid;
    p->ino = ino;
    p->owner = owner;
    p->off = off;
    p->len = len;
    p->lk_type = lk_type;
    p->type = (uint16_t)type;
    p->k = (uint8_t)((uint32_t)fs - VFS_FWD_FS0);
    p->dead = 0;
    if (++s_post_n > s_post_max) s_post_max = s_post_n;
    if (type == VFS_OP_LOCKU) s_st.lk_unlock_sent++; else s_st.sh_post++;
}

static void post_fs(int fs, uint64_t fsid, uint64_t ino, int type, uint64_t owner, uint32_t lk_type, uint64_t off, uint64_t len)
{
    (void)vsec_enter_wait();
    post_fs1(fs, fsid, ino, type, owner, lk_type, off, len);
    vsec_leave();
}

/* 環の先頭の外しが、待っている操作(s_wait の先頭)より先に頼まれたものなら、s_wait の先頭へ移す。
 * 1 = s_wait の先頭を送ってよい、0 = 内側の操作が空くのを待つ(後の操作に追い越させない)*/
static int post_feed(void)
{
    while (s_post_n && s_post[s_post_h].dead) { s_post_h = (s_post_h + 1u) % FWD_POSTS; s_post_n--; }
    if (s_post_n == 0) return 1;
    const post_t *p = &s_post[s_post_h];
    if (s_wait.h && s_wait.h->p.fseq < p->seq) return 1;
    if (s_iop_nfree == 0) return 0;
    vfs_op_t *op = &s_iop[s_iop_free[--s_iop_nfree]];
    kmemset(op, 0, sizeof(*op));
    op->type = p->type;
    op->fh.fsid = p->fsid;
    op->fh.ino = p->ino;
    op->lk_owner = p->owner;
    op->lk_type = p->lk_type;
    op->off = p->off;
    op->len = p->len;
    op->done = iop_done;
    op->p.fnode = p->k;
    op->p.in_list = 1;
    op->p.t_submit = timer_now();
    op->p.fseq = p->seq;
    wq_push_front(&s_wait, op);
    s_st.ops++;
    s_st.by_type[op->type]++;
    if (op->type == VFS_OP_LOCKU) s_st.lk_fwd++;
    s_post_h = (s_post_h + 1u) % FWD_POSTS;
    s_post_n--;
    return 1;
}

void vfs_fwd_post(uint64_t fsid, uint64_t ino, int type, uint64_t owner, uint32_t lk_type, uint64_t off, uint64_t len)
{
    const int fs = vfs_fwd_fsid_fs(fsid);
    if (fs >= 0) post_fs(fs, fsid, ino, type, owner, lk_type, off, len);
}

void vfs_fwd_post_all(int type, uint64_t owner, uint32_t lk_type)
{
    if (!s_on || s_loop) return;
    for (uint32_t k = 0; k < VFS_FWD_NFS; k++)
        if (s_rfs[k].used && s_rfs[k].open) post_fs((int)(VFS_FWD_FS0 + k), s_rfs[k].root.fsid, s_rfs[k].root.ino, type, owner, lk_type, 0, 0);
}

void vfs_fwd_lock_unlock_send(uint64_t fsid, uint64_t ino, uint64_t owner, uint64_t start, uint64_t end)
{
    vfs_fwd_post(fsid, ino, VFS_OP_LOCKU, owner, 0, start, end);
}

void vfs_fwd_test_post(vfs_fs_t fs, uint64_t fsid, uint64_t ino, uint64_t owner, uint32_t lk_type)
{
    post_fs((int)fs, fsid, ino, VFS_OP_SHARE, owner, lk_type, 0, 0);
}

static void release_hook(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end)
{
    vfs_fwd_lock_unlock_send(k->fsid, k->ino, owner, start, end);
}

/* ---- 頼む側: 入口 ---- */
int vfs_fwd_remote(vfs_fs_t fs)
{
    return fs >= VFS_FWD_FS0 && fs < VFS_FWD_FS0 + VFS_FWD_NFS && s_rfs[fs - VFS_FWD_FS0].used && !s_rfs[fs - VFS_FWD_FS0].taken;
}

vfs_fs_t vfs_fwd_local(vfs_fs_t fs)
{
    if (fs >= VFS_FWD_FS0 && fs < VFS_FWD_FS0 + VFS_FWD_NFS && s_rfs[fs - VFS_FWD_FS0].taken) return (vfs_fs_t)s_rfs[fs - VFS_FWD_FS0].local;
    return fs;
}

int vfs_fwd_root(vfs_fs_t fs, vfs_fh_t *fh)
{
    if (!vfs_fwd_remote(fs) || !s_rfs[fs - VFS_FWD_FS0].open) return -VFS_EINVAL;
    *fh = s_rfs[fs - VFS_FWD_FS0].root;
    return 0;
}

int vfs_fwd_fh_key(vfs_fs_t fs, uint8_t key[16])
{
    if (!vfs_fwd_remote(fs) || !s_rfs[fs - VFS_FWD_FS0].open) return -VFS_EINVAL;
    kmemcpy(key, s_rfs[fs - VFS_FWD_FS0].fh_key, 16);
    return 0;
}

int vfs_fwd_fsid_ok(vfs_fs_t fs, uint64_t fsid)
{
    if (!vfs_fwd_remote(fs)) return 0;
    const uint64_t r = s_rfs[fs - VFS_FWD_FS0].root.fsid;
    return fsid == r || ((fsid ^ r) >> 56) == 0x53u;   /* スナップショット(所有者が見分けて、無ければ ESTALE)*/
}

static int submit1(vfs_fs_t fs, vfs_op_t *op)
{
    if (!vfs_fwd_remote(fs) || op == NULL || op->type <= 0 || op->type >= VFS_OP_MOUNT_) return -VFS_EINVAL;
    if (op->p.in_list) return -VFS_EBUSY;
    const uint32_t origin = op->origin;
    const uint64_t oino = op->only_ino, ogen = op->only_gen;
    op->origin = 0;
    op->only_ino = op->only_gen = 0;
    KEEP(op->p);
    kmemset(&op->p, 0, sizeof(op->p));
    op->p.origin = origin;
    op->p.only_ino = oino;
    op->p.only_gen = ogen;
    op->p.fnode = (uint8_t)(fs - VFS_FWD_FS0);
    op->p.in_list = 1;
    op->p.t_submit = timer_now();
    op->p.fseq = ++s_fseq;
    op->status = 0;
    op->count = 0;
    op->eof = 0;
    wq_push(&s_wait, op);
    s_st.ops++;
    s_st.by_type[op->type]++;
    if (op->type >= VFS_OP_LOCK && op->type <= VFS_OP_LOCKU) s_st.lk_fwd++;
    if (op->type == VFS_OP_SHARE && op->done != iop_done) s_st.sh_fwd++;
    return 0;
}

int vfs_fwd_submit(vfs_fs_t fs, vfs_op_t *op)
{
    (void)vsec_enter_wait();
    const int r = submit1(fs, op);
    vsec_leave();
    return r;
}

/* 操作に枠と領域を与えて送る列へ入れる(op はどの列からも外してある)。1 = 済んだ(断ったものも)、0 = 枠か領域が無い、
 * 2 = ディレクトリの delegation の門が閉じている */
static int launch(vfs_op_t *op)
{
    const rfs_t *f = &s_rfs[op->p.fnode];
    if (!f->open) return 0;
    uint32_t i = FWD_SLOTS;
    for (uint32_t k = 0; k < FWD_SLOTS; k++) {
        const uint32_t j = (s_next_slot + k) % FWD_SLOTS;
        if (s_rq[j].state == 0) { i = j; break; }
    }
    if (i == FWD_SLOTS) { s_st.waits_slot++; return 0; }
    const uint64_t in = op_in_bytes(op), out = op_out_cap(op);
    if (in + out > VFS_MAX_IO + 65536u || in + out > FWD_ARENA) {   /* 頼めない大きさ */
        op->p.in_list = 0;
        op->status = VFS_EINVAL;
        if (op->done) op->done(op);
        return 1;
    }
    /* ディレクトリの delegation の門(こちらの客の delegation)*/
    KEEP(op->p);
    op->p.snd = (uint8_t)smp_core_index();   /* 門の印を付けるコア */
    if (fs_ops_gate_take(op) != 0) { s_st.waits_gate++; return 2; }
    uint8_t *area = NULL;
    if (in + out) {
        area_note();
        area = (uint8_t *)kbig_alloc(&s_peer_area, (uint32_t)(in + out), op);
        if (area == NULL) { fs_ops_gate_release(op); s_st.waits_area++; return 0; }
    }
    s_next_slot = (i + 1u) % FWD_SLOTS;
    rq_t *r = &s_rq[i];
    kmemset(r, 0, sizeof(*r));
    r->op = op;
    r->gen = ++s_gen;
    r->tag = s_tag_base | (uint32_t)++s_tag_seq;
    r->state = 1;
    r->owner_fs = f->owner_fs;
    r->area = area;
    r->area_bytes = (uint32_t)(in + out);
    r->in_bytes = in;
    r->out_cap = out;
    r->t0 = timer_now();
    op->p.in_list = 0;
    s_st.inflight++;
    if (s_st.inflight > s_st.inflight_max) s_st.inflight_max = s_st.inflight;
    sq_push(i);
    return 1;
}

/* 待っている操作を始める(step ごと)。門で待つものは s_gate に移して後ろを先に送る(U18): 客は delegation を返す COMPOUND の
 * 中で GETATTR を頼むので、後ろを止めると返却が来ず、lease が切れて取り消すまで(90 秒)こちらの客の全部が止まった */
static void start_ops(void)
{
    for (uint32_t n = s_ngate < GATE_PER_STEP ? s_ngate : GATE_PER_STEP; n; n--) {   /* 先に待っていた方から */
        vfs_op_t *op = wq_pop(&s_gate);
        s_ngate--;
        const int r = launch(op);
        if (r == 1) { vsec_point(); continue; }
        s_ngate++;
        if (r == 0) { wq_push_front(&s_gate, op); return; }
        wq_push(&s_gate, op);
    }
    for (uint32_t parked = 0; post_feed() && s_wait.h && parked < GATE_PER_STEP;) {
        vfs_op_t *op = wq_pop(&s_wait);
        const int r = launch(op);
        if (r == 1) { vsec_point(); continue; }
        if (r == 0 || s_hol) { wq_push_front(&s_wait, op); return; }
        wq_push(&s_gate, op);
        if (++s_ngate > s_ngate_max) s_ngate_max = s_ngate;
        parked++;
        vsec_point();
    }
}

/* ---- ジョブ ---- */
static void loop_deliver(unsigned max)
{
    for (unsigned n = 0; n < max && s_loop_h != s_loop_t; n++) {
        uint8_t *p = s_loopbuf + (s_loop_h % FWD_LOOP);
        const uint32_t len = *(uint32_t *)p;
        if (len == 0xFFFFFFFFu) { s_loop_h += FWD_LOOP - (s_loop_h % FWD_LOOP); n--; continue; }
        vfs_fwd_recv(p + 4, len);
        s_loop_h += 4u + ((len + 7u) & ~7u);
    }
}

static void peer_lost(void);
static int tx_note(uint32_t type, uint64_t v, uint64_t v2)
{
    m_hook_t m;
    kmemset(&m, 0, sizeof(m));
    m.h.type = type;
    m.h.len = sizeof(m);
    m.fsid = v;
    m.ino = v2;
    return tx(&m, sizeof(m));
}
static void fwd_step1(void)
{
    unsigned budget = FWD_PER_STEP;
    if (s_ev_down | s_ev_up | s_gr_own) flags_note();
    if (s_ev_down && !s_dead) { s_ev_down = 0; peer_lost(); }
    if (s_ev_up) {   /* 段階 13.4: 相方が戻った。送りを再び通す(相方は所有者でない側として繋ぎ直してくる)*/
        s_ev_up = 0;
        s_ev_down = 0;
        if (s_dead) {
            s_dead = 0;
            osal_log(OSAL_LOG_WARN, "vfs-fwd: 相方が戻った。送りを再び通す\n");
        }
    }
    vsec_point();
    if (s_rs_wait != 0u && (s_rs_t == 0u || get_us_from(s_rs_t) >= FWD_ROOTQ_US)) {
        if (tx_note(M_RESET, s_rs_wait, s_gr_own && vfs_lock_in_grace(now_us())) == 0) { s_rs_t = timer_now(); s_st.rs_sent++; }
    }
    if (s_rs_ack != 0u) {
        uint32_t busy = 0;
        for (uint32_t i = 0; i < FWD_SLOTS; i++) busy += s_sv[i].state != 0u;
        if (busy == 0u && tx_note(M_RESETA, s_rs_ack, 0) == 0) { s_rs_done = s_rs_ack; s_rs_ack = 0; }
    }
    if (s_gr_own && s_rs_wait == 0u && !vfs_lock_in_grace(now_us()) && tx_note(M_GREND, 0, 0) == 0) {   /* 自分の客の取り戻しが終わった */
        s_gr_own = 0;
        for (uint32_t i = 0; i < FWD_SLOTS; i++) if (s_sv[i].state == 4u) { sv_note(&s_sv[i]); KEEP(s_sv[i].op); sv_exec(&s_sv[i]); }
    }
    vsec_point();
    /* 知らせ(軽い)を先に */
    while (s_hq_h != __atomic_load_n(&s_hq_t, __ATOMIC_ACQUIRE)) {
        m_hook_t m;
        kmemset(&m, 0, sizeof(m));
        m.h.type = s_hq[s_hq_h].kind;
        m.h.len = sizeof(m);
        m.fsid = s_hq[s_hq_h].fsid;
        m.ino = s_hq[s_hq_h].ino;
        m.origin = s_hq[s_hq_h].origin;
        if (tx(&m, sizeof(m)) != 0) break;
        if (m.h.type == M_HOOK) s_st.hooks_tx++;
        __atomic_store_n(&s_hq_h, (s_hq_h + 1u) % FWD_HOOKQ, __ATOMIC_RELEASE);
    }
    for (uint32_t k = 0; k < VFS_FWD_NFS; k++) {
        if (!(s_rootq & (1u << k))) {
            const rfs_t *f = &s_rfs[k];
            if (!f->used || !f->opening || f->taken || s_dead || get_us_from(f->t_rootq) < FWD_ROOTQ_US) continue;
            s_st.rootq_again++;
        }
        m_root_t m;
        kmemset(&m, 0, sizeof(m));
        m.h.type = M_ROOTQ;
        m.h.len = sizeof(m);
        m.fs = s_rfs[k].owner_fs;
        if (tx(&m, sizeof(m)) == 0) { s_rootq &= ~(1u << k); s_rfs[k].t_rootq = timer_now(); }
    }
    while (s_roota_n) {
        m_root_t m;
        kmemset(&m, 0, sizeof(m));
        m.h.type = M_ROOTA;
        m.h.len = sizeof(m);
        m.fs = s_roota_fs[s_roota_n - 1u];
        m.status = vfs_root(m.fs, &m.root) == 0 && vfs_fh_key(m.fs, m.fh_key) == 0 ? 0u : 1u;
        if (tx(&m, sizeof(m)) != 0) break;
        s_roota_n--;
    }
    if (s_rs_wait != 0u || s_rs_ack != 0u) return;   /* 合わせ直しが済むまで操作は送らない */
    start_ops();
    vsec_point();   /* 枠と番号を確定させてから送る(頭の説明)*/
    while (budget && s_sq_h != s_sq_t) {
        const uint32_t v = s_sq[s_sq_h];
        const int r = (v & 0x80000000u) ? sv_send(v & 0x7FFFFFFFu) : rq_send(v);
        if (r < 0) break;
        budget--;
        if (r == 1) s_sq_h = (s_sq_h + 1u) % SQ_N;
        vsec_point();
    }
}
static job_result_t fwd_step(job_t *self)
{
    (void)self;
    if (vsec_enter() != 0) return JOB_WAITING;   /* 独占の間は進めない */
    fwd_step1();
    vsec_leave();
    if (s_loop) loop_deliver(4u);
    return JOB_WAITING;
}

int vfs_fwd_attach(const blk_ops_t *ops, int loop, unsigned core)
{
    if (s_on) return 0;
    s_ops = ops;
    s_loop = loop;
    if (!loop && (ops == NULL || ops->ic_send == NULL)) return -1;
    kbig_init(&s_peer_area, PEER_BASE, FWD_ARENA, FWD_UNIT_SH, s_peer_map, (uint32_t)(sizeof(s_peer_map) / 8u));
    {
        uint32_t rnd = 0;
        (void)osal_random(&rnd, sizeof(rnd));
        s_tag_base = ((uint64_t)(rnd | 1u)) << 32;   /* 0 にしない(0 = 転送でない)*/
    }
    for (uint32_t i = 0; i < FWD_IOPS; i++) s_iop_free[i] = FWD_IOPS - 1u - i;
    s_iop_nfree = FWD_IOPS;
    if (!loop) vfs_lock_set_release_hook(release_hook);
    s_job = job_spawn(fwd_step, NULL, "vfs-fwd");
    if (s_job == NULL) return -1;
    job_pin_to_core(s_job, core);
    s_on = 1;
    osal_log(OSAL_LOG_INFO, "vfs-fwd: 転送を始めた(%s、領域 %u MiB、枠 %u)\n", loop ? "自分へ折り返す" : "相方へ", FWD_ARENA >> 20,
             FWD_SLOTS);
    return 0;
}

int vfs_fwd_on(void) { return s_on; }

int vfs_fwd_open(vfs_fs_t fs, uint32_t owner_fs, blk_done_fn cb, void *arg)
{
    if (!s_on || fs < VFS_FWD_FS0 || fs >= VFS_FWD_FS0 + VFS_FWD_NFS) return -1;
    rfs_t *f = &s_rfs[fs - VFS_FWD_FS0];
    f->used = 1;
    f->open = 0;
    f->opening = 1;
    f->owner_fs = owner_fs;
    f->cb = cb;
    f->arg = arg;
    s_rootq |= 1u << (fs - VFS_FWD_FS0);
    return 0;
}

void vfs_fwd_event(uint32_t type, uint64_t arg)
{
    (void)arg;
    if (!s_on || s_loop) return;
    osal_log(OSAL_LOG_WARN, "vfs-fwd: 相方の%s(転送中 %u、待ち %s)\n", type == UFS_EV_PEER_DOWN ? "死" : "復帰", s_st.inflight,
             s_wait.h || s_gate.h ? "あり" : "なし");
    if (type == UFS_EV_PEER_DOWN) s_ev_down = 1u;   /* 転送のジョブ(送り手のコア)が拾う */
    if (type == UFS_EV_PEER_UP) s_ev_up = 1u;
}

static int peer_owner(uint64_t owner, void *arg) { (void)arg; return (owner & VFS_LOWN_PEER) != 0; }

/* 相方が転送の状態を失った(相方のプロトコルのコアが止まって立て直した。段階 29.6b、頭の説明)。送り手のコア、受けたメッセージの中で */
static void resync_peer(uint64_t no, int grace)
{
    if (no == 0u || s_loop || s_dead || no == s_rs_ack) return;
    if (no == s_rs_done) { s_rs_ack = no; return; }   /* 答えが届いていない: 返し直すだけ */
    s_st.rs_got++;
    if (grace && !s_gr_peer && !vfs_lock_in_grace(now_us())) { s_gr_peer = 1; vfs_lock_grace_begin(now_us(), FWD_GRACE_S); }   /* 外すロックを自分の客に取らせない */
    const uint32_t nl = vfs_lock_release_if(peer_owner, NULL), ns = vfs_share_count();
    vfs_share_clear();
    uint32_t nrun = 0, nre = 0;
    for (uint32_t i = 0; i < FWD_SLOTS; i++) {
        sv_note(&s_sv[i]);
        s_sv[i].dtag = 0;
        if (s_sv[i].state == 2) { s_sv[i].orphan = 1; nrun++; }
        else s_sv[i].state = 0;
    }
    /* 頼んでいた操作を、頼んだ順(tag の順)に頭から送り直す */
    s_sq_h = s_sq_t = 0;
    uint64_t last = 0;
    for (;;) {
        uint32_t b = FWD_SLOTS;
        for (uint32_t i = 0; i < FWD_SLOTS; i++)
            if (s_rq[i].state != 0u && s_rq[i].tag > last && (b == FWD_SLOTS || s_rq[i].tag < s_rq[b].tag)) b = i;
        if (b == FWD_SLOTS) break;
        rq_t *const r = &s_rq[b];
        last = r->tag;
        r->state = 1;
        r->hdr_sent = 0;
        r->again = 1;
        r->sent = r->got = r->out_bytes = 0;
        sq_push(b);
        nre++;
    }
    s_st.rs_again += nre;
    s_rs_ack = no;
    osal_log(OSAL_LOG_WARN, "vfs-fwd: 相方が転送の状態を失った。合わせ直す(送り直す操作 %u、答えない実行中 %u、外した相方の客のロック %u・予約 %u%s)\n", nre, nrun, nl, ns, s_gr_peer ? "、相方の客が取り戻すまで grace" : "");
}

/* 段階 29.6b: プロトコルのコアが止まって、FS の古い操作の流し切りが済んだ(プロトコルの領域を像へ戻す前)。流し切りの間の完了は送り手が
 * 読み捨てるので、頼まれて FS へ出した操作のうち終わっていたものの結果を、ここで残す。頼んだ側の操作はもうすぐ消える(門の数えは
 * FS の側が 0 に戻した)*/
void vfs_fwd_lost(void)
{
    if (!s_on) return;
    for (uint32_t i = 0; i < FWD_SLOTS; i++) {
        sv_t *const s = &s_sv[i];
        if (s->state != 2u || s->orphan || s->fix || !s->sub || !s->op.p.routed || s->op.p.in_list) continue;
        s->out_bytes = op_out_bytes(&s->op, s->out_cap);
        s->dtag = s->tag;
        s->state = 3;
        s_st.rs_saved++;
    }
}
/* 戻した後(新しいコアで、ジョブを動かす前)。own_locks = 自分の客が持っていた範囲ロックの数 */
void vfs_fwd_reboot(uint32_t own_locks)
{
    if (!s_on) return;
    s_gr_own = own_locks != 0u && !s_loop && !s_dead;
    s_st.inflight = 0;
    for (uint32_t i = 0; i < FWD_SLOTS; i++) {   /* 実行を終えたものは結果を残す。途中のものは、送り直されたら初めから行う */
        sv_t *const s = &s_sv[i];
        if ((s->state == 1u && !s->replay) || s->state == 2u || s->state == 4u || s->orphan) s->dtag = 0;
        s->state = 0;
        s->orphan = s->replay = s->fix = 0;
    }
    if (s_loop || s_dead || s_noresync) return;
    uint64_t r = 0;
    (void)osal_random(&r, sizeof(r));
    s_rs_wait = r | 1u;
    s_rs_t = 0;
    s_st.rs_drop = 0;
}
/* 転送を待っている・転送中の操作の 1 つずつに fn を呼ぶ(プロトコルのコアを引き継ぐときだけ。段階 29.6c)*/
void vfs_fwd_ops_each(void (*fn)(vfs_op_t *op, void *arg), void *arg)
{
    if (!s_on) return;
    for (uint32_t i = 0; i < FWD_SLOTS; i++) if (s_rq[i].state != 0u && s_rq[i].op) fn(s_rq[i].op, arg);
    for (vfs_op_t *o = s_wait.h; o; o = o->p.fnext) fn(o, arg);
    for (vfs_op_t *o = s_gate.h; o; o = o->p.fnext) fn(o, arg);
}
static void has1(vfs_op_t *op, void *arg) { const void **const a = (const void **)arg; if (*a == op) *a = NULL; }
int vfs_fwd_has(const vfs_op_t *op)
{
    const void *a = op;
    vfs_fwd_ops_each(has1, &a);
    return a == NULL;
}
/* プロトコルのコアが、状態を残したままこのコアへ移った(段階 29.6c。頭の説明)。途中の変更は元へ戻してある */
void vfs_fwd_moved(void)
{
    if (!s_on) return;
    uint32_t n = 0, nw = 0, ns = 0;
    (void)vsec_enter_wait();
    for (uint32_t i = 0; i < FWD_SLOTS; i++) {
        if (s_sv[i].state != 0u) ns++;
        if (s_rq[i].state == 0u) continue;
        n++;
        if (s_rq[i].op) { KEEP(s_rq[i].op->p); fs_ops_gate_move(s_rq[i].op); }
    }
    for (const vfs_op_t *o = s_wait.h; o; o = o->p.fnext) nw++;
    s_st.inflight = n;
    s_st.moved++;
    vsec_leave();
    osal_log(OSAL_LOG_WARN, "vfs-fwd: 転送を引き継いだ(相方に頼んでいる %u、待っている %u、頼まれている %u)\n", n, nw + s_ngate, ns);
}
void vfs_fwd_set_noresync(int on) { s_noresync = on; }

/* 段階 13.4: 相方の死を見た(送り手のコア)*/
static void peer_lost(void)
{
    s_dead = 1;
    s_rs_wait = s_rs_ack = s_rs_done = 0;
    s_gr_own = 0;
    if (s_gr_peer) { s_gr_peer = 0; vfs_lock_grace_end(); }   /* 引き継ぎが自分の grace を始める */
    s_st.downs++;
    s_t_down = timer_now();
    /* 所有者として持っていた相方の客の状態を外す(相方の客は繋ぎ直して、引き取った IP で取り戻す)*/
    const uint32_t nl = vfs_lock_release_if(peer_owner, NULL);
    const uint32_t ns = vfs_share_count();
    vfs_share_clear();   /* 所有者の表は相方の客の分だけ */
    s_st.tk_peer_locks += nl;
    for (uint32_t k = 0; k < VFS_FWD_NFS; k++)
        if (s_rfs[k].used && !s_rfs[k].taken) s_take_req |= 1u << k;
    /* 受けていた操作の答えは捨てる(tx が捨てる)。根の問い合わせも */
    s_rootq = 0;
    s_roota_n = 0;
    /* 相方から受けていた操作: データを待っている枠は空け、実行中のものは終わっても答えない(戻った相方の新しい操作に枠を空ける)*/
    for (uint32_t i = 0; i < FWD_SLOTS; i++) {
        sv_note(&s_sv[i]);
        if (s_sv[i].state == 1 || s_sv[i].state >= 3) s_sv[i].state = 0;
        else if (s_sv[i].state == 2) s_sv[i].orphan = 1;
    }
    osal_log(OSAL_LOG_WARN, "vfs-fwd: 相方を死んだと見た。相方の客のロック %u・共有の予約と delegation %u を外した。引き継ぐ FS の印 %x\n",
             nl, ns, s_take_req);
}

uint32_t vfs_fwd_takeover_wanted(void) { return s_take_req; }

void vfs_fwd_set_ctl(void (*fn)(uint32_t kind, uint32_t arg)) { s_ctl_fn = fn; }
void vfs_fwd_set_test(int hold_type, int nofix) { s_hold_type = hold_type; s_nofix = nofix; }
void vfs_fwd_set_hol(int on) { s_hol = on; }

void vfs_fwd_ctl_send(uint32_t kind, uint32_t arg)
{
    (void)hq_put(kind, arg, 0, M_CTL);
}
int vfs_fwd_peer_dead(void) { return (int)s_dead; }

/* 段階 13.4: 前の所有者で確定済みだった操作の出し直し。作成・削除・名前の変更は二度目に「もう済んでいた」誤りになるので、
 * 成功に直す(作成は LOOKUP で属性を引き直す)。WRITE や SETATTR は同じ結果になるので直さない */
static struct { vfs_op_t *op; void (*done)(vfs_op_t *); int type; vfs_fs_t fs; uint8_t phase; } s_fix[FWD_SLOTS];

static int fix_done1(vfs_op_t *op)
{
    uint32_t i = 0;
    while (i < FWD_SLOTS && s_fix[i].op != op) i++;
    if (i == FWD_SLOTS) return 0;   /* 起きない */
    KEEP(*op);
    const int t = s_fix[i].type;
    if (s_fix[i].phase == 0) {
        const int st = op->status;
        if ((t == VFS_OP_REMOVE || t == VFS_OP_RMDIR || t == VFS_OP_RENAME) && st == VFS_ENOENT) { op->status = VFS_OK; s_st.tk_fixed++; }
        else if ((t == VFS_OP_CREATE || t == VFS_OP_MKDIR || t == VFS_OP_SYMLINK || t == VFS_OP_MKNOD) && st == VFS_EEXIST) {
            s_fix[i].phase = 1;   /* 属性を引き直す */
            op->type = VFS_OP_LOOKUP;
            if (vfs_submit(s_fix[i].fs, op) == 0) return 0;
            op->status = VFS_EIO;
        } else if (t == VFS_OP_LINK && st == VFS_EEXIST) { op->status = VFS_OK; s_st.tk_fixed++; }
    } else {
        if (op->status == VFS_OK) s_st.tk_fixed++;
        op->type = t;
    }
    op->done = s_fix[i].done;
    s_fix[i].op = NULL;
    return 1;
}
static void fix_done(vfs_op_t *op)
{
    (void)vsec_enter_wait();
    const int go = fix_done1(op);
    vsec_leave();
    if (go && op->done) op->done(op);
}

/* 出し直す(引き継いだ FS local へ。committed = 前の所有者で確定済み)*/
static void reissue(vfs_op_t *op, vfs_fs_t local, int committed)
{
    op->origin = op->p.origin;
    op->only_ino = op->p.only_ino;
    op->only_gen = op->p.only_gen;
    if (op->done == iop_done) {   /* 答えを待たない外し / 弱め: 自分の表はもう正しい */
        op->status = VFS_OK;
        iop_done(op);
        return;
    }
    kmemset(&op->p, 0, sizeof(op->p));
    if (op->type >= VFS_OP_LOCK && op->type <= VFS_OP_LOCKU) {   /* 範囲ロック: 自分の表で */
        s_st.tk_locks++;
        vfs_lock_exec(op);
        op->origin = 0;
        if (op->done) op->done(op);
        return;
    }
    if (op->type == VFS_OP_SHARE) {   /* 共有の予約の頼み: やり直させる(次は自分の表で照らす)*/
        s_st.tk_shares++;
        op->origin = 0;
        op->status = VFS_EBUSY;
        op->count = 0;
        if (op->done) op->done(op);
        return;
    }
    s_st.tk_reissued++;
    op->status = 0;
    if (committed && !s_nofix) {
        s_st.tk_committed++;
        uint32_t i = 0;
        while (i < FWD_SLOTS && s_fix[i].op) i++;
        if (i < FWD_SLOTS) {
            s_fix[i].op = op;
            s_fix[i].done = op->done;
            s_fix[i].type = op->type;
            s_fix[i].fs = local;
            s_fix[i].phase = 0;
            op->done = fix_done;
        }
    }
    if (vfs_submit(local, op) != 0) {
        op->origin = 0;
        op->status = VFS_EIO;
        if (op->done) op->done(op);
    }
}

static int takeover1(vfs_fs_t fs, vfs_fs_t local)
{
    if (fs < VFS_FWD_FS0 || fs >= VFS_FWD_FS0 + VFS_FWD_NFS) return -1;
    const uint32_t k = fs - VFS_FWD_FS0;
    rfs_t *f = &s_rfs[k];
    if (!f->used || f->taken) return -1;
    f->taken = 1;
    f->open = 0;
    f->local = local;
    s_take_req &= ~(1u << k);
    /* 送る列から頼む側の枠を外す(受ける側の答えは残す。tx が捨てる)*/
    uint32_t keep[SQ_N], nk = 0;
    while (s_sq_h != s_sq_t) {
        const uint32_t v = s_sq[s_sq_h];
        s_sq_h = (s_sq_h + 1u) % SQ_N;
        if (v & 0x80000000u) keep[nk++] = v;
        else if (s_rq[v].state && s_rq[v].op && s_rq[v].op->p.fnode != k) keep[nk++] = v;
    }
    for (uint32_t i = 0; i < nk; i++) { s_sq[s_sq_t] = keep[i]; s_sq_t = (s_sq_t + 1u) % SQ_N; }
    /* 待っている外しは要らない(自分の表はもう正しい)。残すと、相方が戻った後に新しい持ち主のものを外しかねない */
    for (uint32_t i = 0; i < s_post_n; i++) { post_t *p = &s_post[(s_post_h + i) % FWD_POSTS]; if (p->k == k) p->dead = 1; }
    uint32_t nre = 0, ncm = 0;
    for (uint32_t i = 0; i < FWD_SLOTS; i++) {
        rq_t *r = &s_rq[i];
        if (!r->state || r->op == NULL || r->op->p.fnode != k) continue;
        vfs_op_t *op = r->op;
        area_free(r);
        r->state = 0;
        r->op = NULL;
        s_st.inflight--;
        fs_ops_gate_release(op);
        const int committed = vfs_fwd_committed(local, r->tag);
        reissue(op, local, committed);
        nre++;
        ncm += committed;
    }
    /* 枠と門を待っていた操作。門は出し直した先(自分の FS)で見直す。出し直しがここの列へ戻ることはない(open を下ろしてある)*/
    uint32_t nw = 0;
    wq_t *const qs[2] = { &s_gate, &s_wait };
    for (uint32_t i = 0; i < 2u; i++) {
        vfs_op_t *h = qs[i]->h;
        qs[i]->h = qs[i]->t = NULL;
        while (h) {
            vfs_op_t *nx = h->p.fnext;
            h->p.fnext = NULL;
            if (h->p.fnode == k) { h->p.in_list = 0; if (i == 0) s_ngate--; reissue(h, local, 0); nw++; }
            else wq_push(qs[i], h);
            h = nx;
        }
    }
    const uint64_t us = s_t_down ? (timer_now() - s_t_down) * 1000000ull / timer_freq() : 0;
    osal_log(OSAL_LOG_WARN, "vfs-fwd: FS %u を引き継いだ(自分の FS %u へ。転送中 %u(うち前の所有者で確定済み %u)・待ち %u を出し直した。"
             "死を見てから %llu ms)\n", fs, local, nre, ncm, nw, (unsigned long long)(us / 1000u));
    return 0;
}

int vfs_fwd_takeover(vfs_fs_t fs, vfs_fs_t local)
{
    (void)vsec_enter_wait();
    vundo_split();   /* 大きい(枠と待ちの全部を出し直す)。この間に止まったら、像へ戻す */
    const int r = takeover1(fs, local);
    vsec_leave();
    return r;
}

void vfs_fwd_clear(void)
{
    const uint32_t inf = s_st.inflight, mx = s_st.inflight_max;
    kmemset(&s_st, 0, sizeof(s_st));
    s_st.inflight = inf;
    s_st.inflight_max = mx;
}

void vfs_fwd_show(void)
{
    if (!s_on) { osal_log(OSAL_LOG_INFO, "vfs-fwd: 使っていない\n"); return; }
    for (uint32_t k = 0; k < VFS_FWD_NFS; k++)
        if (s_rfs[k].used)
            osal_log(OSAL_LOG_INFO, "vfs-fwd: FS %u = 相方の FS %u(%s、fsid %llx)\n", VFS_FWD_FS0 + k, s_rfs[k].owner_fs,
                     s_rfs[k].open ? "使える" : s_rfs[k].opening ? "根を待つ" : "無い", (unsigned long long)s_rfs[k].root.fsid);
    osal_log(OSAL_LOG_INFO, "vfs-fwd: 頼んだ %llu・終わった %llu(転送中 %u、最大 %u、平均 %llu us・最大 %llu us)、受けて実行した %llu\n",
             (unsigned long long)s_st.ops, (unsigned long long)s_st.done, s_st.inflight, s_st.inflight_max,
             s_st.done ? (unsigned long long)(s_st.lat_sum_ns / s_st.done / 1000u) : 0ull, (unsigned long long)(s_st.lat_max_ns / 1000u),
             (unsigned long long)s_st.served);
    osal_log(OSAL_LOG_INFO, "vfs-fwd: メッセージ 送り %llu(%llu バイト)・受け %llu(%llu バイト)、送れず待った %llu\n",
             (unsigned long long)s_st.msgs_tx, (unsigned long long)s_st.bytes_tx, (unsigned long long)s_st.msgs_rx,
             (unsigned long long)s_st.bytes_rx, (unsigned long long)s_st.busy);
    osal_log(OSAL_LOG_INFO, "vfs-fwd: 範囲ロック 頼んだ %llu・受けて判定した %llu・外しを送った %llu(落とした %llu)・外れた知らせ %llu。外しの環 いま %u、最大 %u\n",
             (unsigned long long)s_st.lk_fwd, (unsigned long long)s_st.lk_served, (unsigned long long)s_st.lk_unlock_sent,
             (unsigned long long)s_st.lk_unlock_drop, (unsigned long long)s_st.lk_notes, s_post_n, s_post_max);
    osal_log(OSAL_LOG_INFO, "vfs-fwd: 共有の予約 頼んだ %llu・受けて判定した %llu(断った %llu・待たせた %llu)・外し / 弱めを送った %llu、"
             "相方の客の予約と delegation %u\n", (unsigned long long)s_st.sh_fwd, (unsigned long long)s_st.sh_served,
             (unsigned long long)s_st.sh_denied, (unsigned long long)s_st.sh_busy, (unsigned long long)s_st.sh_post, vfs_share_count());
    osal_log(OSAL_LOG_INFO, "vfs-fwd: delegation 相方の客へ渡すのを認めた %llu、呼び戻しを頼んだ %llu・頼まれた %llu\n",
             (unsigned long long)s_st.dlg_granted, (unsigned long long)s_st.recall_tx, (unsigned long long)s_st.recall_rx);
    osal_log(OSAL_LOG_INFO, "vfs-fwd: 引き継ぎ(13.4): 相方の死 %llu、出し直し %llu(うち確定済み %llu、成功に直した %llu)、ロック %llu、共有の予約 %llu、"
             "外した相方の客のロック %llu、捨てた送り %llu、試験で答えなかった %llu%s\n", (unsigned long long)s_st.downs,
             (unsigned long long)s_st.tk_reissued, (unsigned long long)s_st.tk_committed, (unsigned long long)s_st.tk_fixed,
             (unsigned long long)s_st.tk_locks, (unsigned long long)s_st.tk_shares, (unsigned long long)s_st.tk_peer_locks,
             (unsigned long long)s_st.tk_dropped, (unsigned long long)s_st.held, s_dead ? "、相方は死んでいる" : "");
    osal_log(OSAL_LOG_INFO, "vfs-fwd: 合わせ直し(29.6b): 頼んだ %llu・頼まれた %llu、送り直した操作 %llu、実行せずに答えた %llu(流し切りの間に終わったもの %llu)、確定済みのやり直し %llu(成功に直した %llu)、捨てたメッセージ %llu、状態を残した引き継ぎ %llu・二度届いたもの %llu・答えが届いていた枠 %llu%s\n",
             (unsigned long long)s_st.rs_sent, (unsigned long long)s_st.rs_got, (unsigned long long)s_st.rs_again, (unsigned long long)s_st.rs_replay,
             (unsigned long long)s_st.rs_saved, (unsigned long long)s_st.rs_committed, (unsigned long long)s_st.rs_fixed,
             (unsigned long long)s_st.rs_drop, (unsigned long long)s_st.moved, (unsigned long long)s_st.dup, (unsigned long long)s_st.redone, s_rs_wait ? "、相方の答えを待っている" : s_rs_ack ? "、実行中の操作を待っている" : "");
    vfs_share_show();
    osal_log(OSAL_LOG_INFO, "vfs-fwd: 待ち 枠 %llu・領域 %llu・門 %llu(いま %u、最大 %u)。知らせ 送り %llu・受け %llu・捨てた %llu。古い答え %llu、壊れた %llu。根を聞き直した %llu\n",
             (unsigned long long)s_st.waits_slot, (unsigned long long)s_st.waits_area, (unsigned long long)s_st.waits_gate, s_ngate, s_ngate_max,
             (unsigned long long)s_st.hooks_tx, (unsigned long long)s_st.hooks_rx, (unsigned long long)s_st.hook_drop,
             (unsigned long long)s_st.stale, (unsigned long long)s_st.bad, (unsigned long long)s_st.rootq_again);
}
