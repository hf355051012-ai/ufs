/*=================================================================
 * FS の試験(PLAN.md 7 章の段階 2)。シェルの `fs ...` / `fsmodel` / `fscrash` / `fstorn`。
 *
 *  (a) fsmodel <種> <回数>: 乱数の操作の列を FS と**単純なメモリのモデル**にかけ、答え(状態の値)を毎回、全部の
 *      名前・種類・nlink・大きさ・mode・中身・リンクの行き先をときどき比べる。最後に unmount -> fsck -> mount で比べ直す。
 *  (b) fscrash <種> <回数>: blk_emul の write log を取りながら操作を順に流し、**全部の k** について
 *      「k 番目までの書き込みだけが残った像」を作り、mount(ジャーナルの再生)-> モデルと比べる -> unmount -> fsck。
 *      k より前に答えた操作は全部残っていること(答えた時点の書き込みの数 <= k)。その次の操作は残っていても
 *      いなくてもよいが、半分だけは不可(データの操作だけはブロックごとに前後のどちらか)。
 *  (c) fstorn <種> <回数>: checkpoint の本来の場所への書き込み(inode の木の根)を「8 LBA の先頭 3 個だけ」で止め、
 *      再生しない像は fsck が CRC で見つけ、再生した像は fsck が誤り 0 でモデルと一致すること。
 *  (d) 陰性対照: `fs nojournal on`(ジャーナルを切る)/ `fs nowait on`(完了を待たずに確定)で (b) が落ちること。
 * ===============================================================*/
#include "fs_test.h"
#include "blk_emul.h"
#include "fs_int.h"
#include "fs_tool.h"
#include "vfs_fwd.h"
#include "vfs_share.h"
#include "uart.h"
#include "smp.h"
#include "netif.h"   /* net_core_duty()(段階 29.0b)*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdarg.h>

/* ---- 同期で動かす ---- */
static volatile int s_done;
static vfs_fs_t s_tfs;   /* 操作を出す FS(0 = 本体、スナップショットを比べるときはその番号。段階 7)*/
static int s_status;
static void op_cb(vfs_op_t *op) { (void)op; s_done = 1; }
static void blk_cb(void *arg, int st) { (void)arg; s_status = st; s_done = 1; }

static int wait_done(uint32_t ms)
{
    const uint64_t t0 = timer_now();
    while (!s_done) {
        job_scheduler_tick();
        if (timeout_ms(t0, ms)) return -1;
    }
    return 0;
}

static int run_op(vfs_op_t *op)
{
    op->done = op_cb;
    s_done = 0;
    if (vfs_submit(s_tfs, op) != 0) return -1000;
    if (wait_done(20000) != 0) {
        uart_printf("[fs] !! %s が 20 秒で終わらない(state %d wait %d)\n", vfs_op_name(op->type), op->p.state, op->p.wait);
        return -1001;
    }
    return op->status;
}

static int s_inited;
static uint32_t s_sets;            /* `fs sets <n>`: mkfs の組の数(0 = 容量から決める。段階 29.1)*/
static uint32_t s_cache_mib = 16;   /* `fs cache <MiB>`: 1 ノードのキャッシュ(最初の mount の前に指定する。段階 16.3)*/
static void fs_test_init(void)
{
    if (s_inited) return;
    ufs_config_t cfg = { .done_core = 0, .max_ops = 64, .cache_bytes = (size_t)s_cache_mib << 20 };
    ufs_init(blk_emul_ops(), &cfg);
    s_inited = 1;
}

static int do_mount(blk_vol_t v)
{
    fs_test_init();
    s_done = 0;
    s_status = -999;
    if (ufs_mount_ex(v, NULL, blk_cb, NULL) != 0) return -1;
    if (wait_done(30000) != 0) { uart_printf("[fs] !! mount が終わらない\n"); return -2; }
    return s_status;
}

static int do_unmount(void)
{
    s_done = 0;
    if (ufs_unmount_ex(0, blk_cb, NULL) != 0) return -1;
    if (wait_done(12000) != 0) {
        const fs_t *fs = &g_fs[0];
        uart_printf("[fs] !! unmount が終わらない(操作 %u、orphan %u 個 先頭 %llu、解放中 %d、解放の op: state %d wait %d 錠 %u、"
                    "ro %d failed %d、txn handles %u blocks %u、checkpoint 要求 %d 状態 %d、I/O %u)\n",
                    fs->nops, fs->norphan, (unsigned long long)(fs->norphan ? fs->orphan[0] : 0), fs->reap_busy,
                    fs->reap_op.p.state, fs->reap_op.p.wait, fs->reap_op.p.nlocks, fs->ro, fs->failed,
                    fs->tx[fs->run].handles, fs->tx[fs->run].nblocks, fs->ckpt_req, fs->ckpt_state, fs->io_inflight);
        if (fs_node_count() > 1u) {
            uart_printf("  unmount の op: 位置 %llu 印 %llu 待ち %d、送り手が空 %d\n", (unsigned long long)fs->ctl_op.off,
                        (unsigned long long)fs->ctl_op.p.f, fs->ctl_op.p.wait, fs_node_idle(FS_SH0));
            for (uint32_t k = 1; k < fs_node_count(); k++)
                uart_printf("  node %u: mounted %d 載っている %d 操作 %u ctl %s\n", k, fs_node_fs(FS_SH0, k)->mounted, fs_node_fs(FS_SH0, k)->jon,
                            fs_node_fs(FS_SH0, k)->nops, fs_node_fs(FS_SH0, k)->ctl_op.p.in_list ? "列に居る" : "-");
            fs_node_dump(FS_SH0, uart_printf);
            fs_node_dump_wait(FS_SH0, uart_printf);
        }
        return -2;
    }
    return s_status;
}


/* ---- モデル ---- */
#define M_NODES 160
#define M_ENTS  320
#define M_FMAX  (64u * 1024u)
#define M_NAME  32
typedef struct {
    int      used, type, nlink, parent;
    uint64_t ino, gen, size;
    uint32_t mode;
    char     target[64];
    uint8_t  data[M_FMAX];
} mnode_t;
typedef struct { int used, dir, node; char name[M_NAME]; } ment_t;
typedef struct { mnode_t n[M_NODES]; ment_t e[M_ENTS]; } model_t;

static model_t s_m, s_ma, s_mb;

static void model_reset(model_t *m)
{
    for (int i = 0; i < M_NODES; i++) m->n[i].used = 0;
    for (int i = 0; i < M_ENTS; i++) m->e[i].used = 0;
    mnode_t *r = &m->n[0];
    r->used = 1; r->type = VFS_DIR; r->nlink = 2; r->parent = 0; r->ino = 1; r->gen = 1; r->size = 0; r->mode = 0755;
}

static int ent_find(const model_t *m, int dir, const char *name)
{
    for (int i = 0; i < M_ENTS; i++) if (m->e[i].used && m->e[i].dir == dir && strcmp(m->e[i].name, name) == 0) return i;
    return -1;
}
static int dir_count(const model_t *m, int dir)
{
    int n = 0;
    for (int i = 0; i < M_ENTS; i++) n += m->e[i].used && m->e[i].dir == dir;
    return n;
}
static int node_new(model_t *m)
{
    for (int i = 1; i < M_NODES; i++) if (!m->n[i].used) { memset(&m->n[i], 0, offsetof(mnode_t, data)); m->n[i].used = 1; return i; }
    return -1;
}
static int ent_new(model_t *m, int dir, const char *name, int node)
{
    for (int i = 0; i < M_ENTS; i++) if (!m->e[i].used) {
        m->e[i].used = 1; m->e[i].dir = dir; m->e[i].node = node;
        snprintf(m->e[i].name, sizeof(m->e[i].name), "%s", name);
        return i;
    }
    return -1;
}

/* ---- 操作の記録(作り直しに使う)---- */
enum { MK_CREATE = 1, MK_MKDIR, MK_SYMLINK, MK_LINK, MK_REMOVE, MK_RMDIR, MK_RENAME, MK_WRITE, MK_TRUNC, MK_ALLOC, MK_MODE, MK_CREATEX,
       MK_PUNCH, MK_SEEK };
static const char *const s_mkname[] = { "?", "CREATE", "MKDIR", "SYMLINK", "LINK", "REMOVE", "RMDIR", "RENAME", "WRITE", "TRUNC", "ALLOC", "MODE", "CREATE(excl)",
                                        "PUNCH", "SEEK" };
typedef struct {
    int      kind;
    int      a, b;           /* モデルのノード(ディレクトリ / 対象)*/
    char     n1[M_NAME], n2[M_NAME];
    uint64_t off, len;
    uint32_t mode, seed;
    /* FS の結果 */
    int      status;
    uint64_t ino, gen;       /* 作ったもの */
    uint64_t res_off;        /* SEEK の結果 */
    int      res_eof;
    uint64_t w_before, w_ack;
} mop_t;

#define M_OPS 4096
static mop_t s_ops[M_OPS];
static int s_nops;

static void fill_pattern(uint8_t *d, uint64_t off, uint64_t len, uint32_t seed)
{
    for (uint64_t i = 0; i < len; i++) {
        const uint64_t x = (off + i) * 2654435761u ^ (uint64_t)seed * 40503u;
        d[i] = (uint8_t)(x >> 7) ^ (uint8_t)(x >> 17);
    }
}

static int is_desc(const model_t *m, int x, int anc)
{
    for (int d = 0; d < 1000; d++) {
        if (x == anc) return 1;
        if (x == 0) return 0;
        x = m->n[x].parent;
    }
    return 0;
}

static void unlink_node(model_t *m, int node)
{
    mnode_t *n = &m->n[node];
    if (n->type == VFS_DIR) { n->used = 0; return; }
    if (--n->nlink <= 0) n->used = 0;
}

/* モデルに当てる。戻り値 = 期待する状態の値 */
static int model_apply(model_t *m, const mop_t *o)
{
    mnode_t *dn = &m->n[o->a];
    switch (o->kind) {
    case MK_CREATE: case MK_CREATEX: case MK_MKDIR: case MK_SYMLINK: {
        if (!dn->used || dn->type != VFS_DIR) return VFS_ESTALE;
        const int e = ent_find(m, o->a, o->n1);
        if (e >= 0) {
            if (o->kind == MK_CREATE && m->n[m->e[e].node].type == VFS_REG) return VFS_OK;
            return VFS_EEXIST;
        }
        if (o->status != VFS_OK) return o->status;   /* 作れなかった(ENOSPC など): モデルも作らない */
        const int x = node_new(m);
        if (x < 0) return VFS_ENOSPC;
        mnode_t *n = &m->n[x];
        n->type = o->kind == MK_MKDIR ? VFS_DIR : o->kind == MK_SYMLINK ? VFS_LNK : VFS_REG;
        n->nlink = n->type == VFS_DIR ? 2 : 1;
        n->parent = o->a;
        n->ino = o->ino;
        n->gen = o->gen;
        n->mode = n->type == VFS_LNK ? 0777u : o->mode;   /* シンボリックリンクはいつも 0777(Linux と同じ。段階 3)*/
        n->size = 0;
        if (n->type == VFS_LNK) { snprintf(n->target, sizeof(n->target), "%s", o->n2); n->size = strlen(o->n2); }
        ent_new(m, o->a, o->n1, x);
        if (n->type == VFS_DIR) dn->nlink++;
        return VFS_OK;
    }
    case MK_LINK: {
        mnode_t *t = &m->n[o->b];
        if (!t->used) return VFS_ESTALE;
        if (t->type == VFS_DIR) return VFS_EISDIR;
        if (!dn->used || dn->type != VFS_DIR) return VFS_ESTALE;
        if (ent_find(m, o->a, o->n1) >= 0) return VFS_EEXIST;
        ent_new(m, o->a, o->n1, o->b);
        t->nlink++;
        return VFS_OK;
    }
    case MK_REMOVE: case MK_RMDIR: {
        if (!dn->used || dn->type != VFS_DIR) return VFS_ESTALE;
        const int e = ent_find(m, o->a, o->n1);
        if (e < 0) return VFS_ENOENT;
        const int x = m->e[e].node;
        const int isdir = m->n[x].type == VFS_DIR;
        if (o->kind == MK_REMOVE && isdir) return VFS_EISDIR;
        if (o->kind == MK_RMDIR && !isdir) return VFS_ENOTDIR;
        if (isdir && dir_count(m, x)) return VFS_ENOTEMPTY;
        m->e[e].used = 0;
        if (isdir) dn->nlink--;
        unlink_node(m, x);
        return VFS_OK;
    }
    case MK_RENAME: {
        mnode_t *dd = &m->n[o->b];
        if (!dn->used || dn->type != VFS_DIR || !dd->used || dd->type != VFS_DIR) return VFS_ESTALE;
        const int se = ent_find(m, o->a, o->n1);
        if (se < 0) return VFS_ENOENT;
        const int x = m->e[se].node;
        const int de = ent_find(m, o->b, o->n2);
        const int sdir = m->n[x].type == VFS_DIR;
        if (de >= 0) {
            const int y = m->e[de].node;
            if (y == x) return VFS_OK;
            const int ddir = m->n[y].type == VFS_DIR;
            if (sdir && !ddir) return VFS_ENOTDIR;
            if (!sdir && ddir) return VFS_EISDIR;
            if (ddir && dir_count(m, y)) return VFS_ENOTEMPTY;
        }
        if (sdir && o->a != o->b && is_desc(m, o->b, x)) return VFS_EINVAL;
        if (de >= 0) {
            const int y = m->e[de].node;
            if (m->n[y].type == VFS_DIR) dd->nlink--;
            m->e[de].used = 0;
            unlink_node(m, y);
        }
        m->e[se].used = 0;
        ent_new(m, o->b, o->n2, x);
        if (sdir && o->a != o->b) { dn->nlink--; dd->nlink++; m->n[x].parent = o->b; }
        return VFS_OK;
    }
    case MK_SEEK: {   /* 段階 5: 模型は穴とデータを分けないので、結果の性質だけを見る */
        const mnode_t *t = &m->n[o->b];
        if (!t->used) return VFS_ESTALE;
        if (t->type == VFS_DIR) return VFS_EISDIR;
        if (t->type != VFS_REG) return VFS_EINVAL;
        if (o->off >= t->size) return VFS_ENXIO;
        const int hole = (o->len & 1u) != 0;
        if (!hole && o->status == VFS_ENXIO) {   /* 後ろにデータが無い: 残りは全部 0 */
            for (uint64_t i = o->off; i < t->size; i++) if (t->data[i]) return -900;
            return VFS_ENXIO;
        }
        if (o->status != VFS_OK) return VFS_OK;   /* 違えば上で NG になる */
        const uint64_t r = o->res_off;
        if (r < o->off || r > t->size) return -901;
        if (!hole) { for (uint64_t i = o->off; i < r; i++) if (t->data[i]) return -902; }   /* 飛ばしたところは 0 */
        else if (r < t->size) {   /* 穴の始まりからそのブロックの終わりまでは 0 */
            const uint64_t e = (r / 4096u + 1u) * 4096u < t->size ? (r / 4096u + 1u) * 4096u : t->size;
            for (uint64_t i = r; i < e; i++) if (t->data[i]) return -903;
        }
        return VFS_OK;
    }
    case MK_WRITE: case MK_TRUNC: case MK_ALLOC: case MK_PUNCH: {
        mnode_t *t = &m->n[o->b];
        if (!t->used) return VFS_ESTALE;
        if (t->type == VFS_DIR) return VFS_EISDIR;
        if (t->type != VFS_REG) return VFS_EINVAL;
        if (o->status != VFS_OK) return o->status;
        if (o->kind == MK_WRITE) {
            if (o->off > t->size) memset(t->data + t->size, 0, o->off - t->size);
            fill_pattern(t->data + o->off, o->off, o->len, o->seed);
            if (o->off + o->len > t->size) t->size = o->off + o->len;
        } else if (o->kind == MK_TRUNC) {
            if (o->off > t->size) memset(t->data + t->size, 0, o->off - t->size);
            t->size = o->off;
        } else if (o->kind == MK_PUNCH) {   /* 大きさの中だけ 0 に、大きさは変えない */
            const uint64_t e = o->off + o->len < t->size ? o->off + o->len : t->size;
            if (o->off < e) memset(t->data + o->off, 0, e - o->off);
        } else {
            if (o->off + o->len > t->size) { memset(t->data + t->size, 0, o->off + o->len - t->size); t->size = o->off + o->len; }
        }
        return VFS_OK;
    }
    case MK_MODE: {
        mnode_t *t = &m->n[o->b];
        if (!t->used) return VFS_ESTALE;
        t->mode = o->mode;
        return VFS_OK;
    }
    default:
        return VFS_EINVAL;
    }
}

/* ---- 乱数で操作を作る ---- */
static uint32_t s_rng;
static uint32_t rnd(void) { s_rng ^= s_rng << 13; s_rng ^= s_rng >> 17; s_rng ^= s_rng << 5; return s_rng; }
static int pick_node(const model_t *m, int type)   /* type 0 = 何でも */
{
    int c[M_NODES], n = 0;
    for (int i = 0; i < M_NODES; i++) if (m->n[i].used && (type == 0 || m->n[i].type == type)) c[n++] = i;
    return n ? c[rnd() % (uint32_t)n] : -1;
}
static void pick_name(char *out, int dir, const model_t *m)
{
    /* 半分は今ある名前(EEXIST / 上書きを起こす)、半分は新しい名前 */
    if ((rnd() & 1u) && dir >= 0) {
        int c[M_ENTS], n = 0;
        for (int i = 0; i < M_ENTS; i++) if (m->e[i].used && m->e[i].dir == dir) c[n++] = i;
        if (n) { snprintf(out, M_NAME, "%s", m->e[c[rnd() % (uint32_t)n]].name); return; }
    }
    static const char *const base[] = { "a", "b", "c", "dir", "file", "x_long_name_for_hash_", "Z" };
    snprintf(out, M_NAME, "%s%u", base[rnd() % 7u], rnd() % 24u);
}

static void gen_op(const model_t *m, mop_t *o)
{
    memset(o, 0, sizeof(*o));
    const uint32_t r = rnd() % 100u;
    o->seed = rnd();
    o->mode = 0600u | (rnd() % 0100u);
    if (r < 14) { o->kind = (rnd() & 3u) == 0 ? MK_CREATEX : MK_CREATE; o->a = pick_node(m, VFS_DIR); pick_name(o->n1, o->a, m); }
    else if (r < 22) { o->kind = MK_MKDIR; o->a = pick_node(m, VFS_DIR); pick_name(o->n1, o->a, m); }
    else if (r < 25) { o->kind = MK_SYMLINK; o->a = pick_node(m, VFS_DIR); pick_name(o->n1, o->a, m); snprintf(o->n2, M_NAME, "../tgt%u", rnd() % 99u); }
    else if (r < 29) { o->kind = MK_LINK; o->b = pick_node(m, VFS_REG); o->a = pick_node(m, VFS_DIR); pick_name(o->n1, o->a, m); if (o->b < 0) o->b = 0; }
    else if (r < 38) { o->kind = MK_REMOVE; o->a = pick_node(m, VFS_DIR); pick_name(o->n1, o->a, m); }
    else if (r < 42) { o->kind = MK_RMDIR; o->a = pick_node(m, VFS_DIR); pick_name(o->n1, o->a, m); }
    else if (r < 52) { o->kind = MK_RENAME; o->a = pick_node(m, VFS_DIR); pick_name(o->n1, o->a, m); o->b = pick_node(m, VFS_DIR); pick_name(o->n2, o->b, m); }
    else if (r < 76) {
        o->kind = MK_WRITE; o->b = pick_node(m, VFS_REG);
        const uint32_t sh = rnd() % 4u;
        o->off = sh == 0 ? 0 : sh == 1 ? (rnd() % 16u) * 4096u : rnd() % (M_FMAX - 1u);
        o->len = 1u + rnd() % (sh == 3 ? 300u : 20000u);
        if (o->off + o->len > M_FMAX) o->len = M_FMAX - o->off;
    }
    else if (r < 80) { o->kind = MK_PUNCH; o->b = pick_node(m, VFS_REG); o->off = (rnd() & 1u) ? rnd() % M_FMAX : (rnd() % 16u) * 4096u;
                       o->len = 1u + ((rnd() & 1u) ? rnd() % 20000u : (rnd() % 4u) * 4096u); }
    else if (r < 83) { o->kind = MK_SEEK; o->b = pick_node(m, VFS_REG); o->off = rnd() % M_FMAX; o->len = rnd() & 1u; }
    else if (r < 88) { o->kind = MK_TRUNC; o->b = pick_node(m, VFS_REG); o->off = (rnd() & 1u) ? rnd() % M_FMAX : (rnd() % 8u) * 4096u; }
    else if (r < 92) { o->kind = MK_ALLOC; o->b = pick_node(m, VFS_REG); o->off = rnd() % (M_FMAX / 2u); o->len = 1u + rnd() % (M_FMAX / 2u); }
    else { o->kind = MK_MODE; o->b = pick_node(m, 0); }
    if (o->a < 0) o->a = 0;
    if (o->b < 0) o->b = 0;
    /* モデルの上限(ノード M_NODES 個・項目 M_ENTS 個)に近づいたら、作る操作の代わりに消す */
    int used = 0, ents = 0;
    for (int i = 0; i < M_NODES; i++) used += m->n[i].used;
    for (int i = 0; i < M_ENTS; i++) ents += m->e[i].used;
    if ((used >= M_NODES - 4 || ents >= M_ENTS - 4) &&
        (o->kind == MK_CREATE || o->kind == MK_CREATEX || o->kind == MK_MKDIR || o->kind == MK_SYMLINK || o->kind == MK_LINK)) {
        o->kind = (rnd() & 1u) ? MK_REMOVE : MK_RMDIR;
        o->a = pick_node(m, VFS_DIR);
        if (o->a < 0) o->a = 0;
        pick_name(o->n1, o->a, m);
    }
}

static vfs_fh_t fh_of_node(const model_t *m, int x)
{
    vfs_fh_t fh = { g_fs[s_tfs].sbc.fsid, m->n[x].ino, m->n[x].gen };
    return fh;
}

static uint8_t s_iobuf[M_FMAX + 4096];
static int s_verbose;   /* `fs verbose on`: 操作ごとに表示する */

/* 操作を組む(WRITE の中身は buf に作る)*/
static void fs_build(const model_t *m, mop_t *o, vfs_op_t *opp, uint8_t *buf)
{
    vfs_op_t *const p = opp;
    memset(p, 0, sizeof(*p));
#define op (*p)
    if (s_verbose) uart_printf("    op %s a=%d b=%d n1=%s n2=%s off=%llu len=%llu\n", s_mkname[o->kind], o->a, o->b, o->n1,
                               o->n2, (unsigned long long)o->off, (unsigned long long)o->len);
    switch (o->kind) {
    case MK_CREATE: case MK_CREATEX: case MK_MKDIR: case MK_SYMLINK:
        op.type = o->kind == MK_MKDIR ? VFS_OP_MKDIR : o->kind == MK_SYMLINK ? VFS_OP_SYMLINK : VFS_OP_CREATE;
        op.fh = fh_of_node(m, o->a); op.name = o->n1; op.name2 = o->n2;
        op.flags = o->kind == MK_CREATEX ? VFS_CF_EXCL : 0;
        op.sattr.mask = VFS_SA_MODE; op.sattr.mode = o->mode;
        break;
    case MK_LINK: op.type = VFS_OP_LINK; op.fh = fh_of_node(m, o->b); op.fh2 = fh_of_node(m, o->a); op.name = o->n1; break;
    case MK_REMOVE: op.type = VFS_OP_REMOVE; op.fh = fh_of_node(m, o->a); op.name = o->n1; break;
    case MK_RMDIR: op.type = VFS_OP_RMDIR; op.fh = fh_of_node(m, o->a); op.name = o->n1; break;
    case MK_RENAME: op.type = VFS_OP_RENAME; op.fh = fh_of_node(m, o->a); op.name = o->n1; op.fh2 = fh_of_node(m, o->b); op.name2 = o->n2; break;
    case MK_WRITE:
        op.type = VFS_OP_WRITE; op.fh = fh_of_node(m, o->b); op.off = o->off; op.len = o->len;
        fill_pattern(buf, o->off, o->len, o->seed); op.buf = buf;
        break;
    case MK_TRUNC: op.type = VFS_OP_SETATTR; op.fh = fh_of_node(m, o->b); op.sattr.mask = VFS_SA_SIZE; op.sattr.size = o->off; break;
    case MK_ALLOC: op.type = VFS_OP_ALLOCATE; op.fh = fh_of_node(m, o->b); op.off = o->off; op.len = o->len; break;
    case MK_PUNCH: op.type = VFS_OP_PUNCH; op.fh = fh_of_node(m, o->b); op.off = o->off; op.len = o->len; break;
    case MK_SEEK: op.type = VFS_OP_SEEK; op.fh = fh_of_node(m, o->b); op.off = o->off; op.flags = (uint32_t)o->len; break;
    case MK_MODE: op.type = VFS_OP_SETATTR; op.fh = fh_of_node(m, o->b); op.sattr.mask = VFS_SA_MODE; op.sattr.mode = o->mode; break;
    default: break;
    }
#undef op
}

/* 終わった操作の結果を o へ */
static void fs_result(mop_t *o, const vfs_op_t *op, int status)
{
    o->status = status;
    o->res_off = op->off;
    o->res_eof = op->eof;
    o->ino = op->attr.ino;
    o->gen = op->attr.gen;
    o->w_ack = blk_emul_wl_count();
}

/* FS に当てる。o->status / ino / gen を埋める */
static void fs_apply(const model_t *m, mop_t *o)
{
    static vfs_op_t op;
    o->w_before = blk_emul_wl_count();
    fs_build(m, o, &op, s_iobuf);
    const int st = run_op(&op);
    fs_result(o, &op, st);
}

/* ---- FS とモデルを全部比べる ---- */
static int s_cmp_bad;
/* 古い中身(書いた中身でも 0 でもないもの)が見えたブロックの数。ordered が破れると、確定した extent が
 * まだ書いていないブロック(前に別のファイルが使っていた中身が残っている)を指す */
static uint64_t s_stale_blocks;
static void bad(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void bad(const char *fmt, ...)
{
    if (s_cmp_bad++ < 6) {
        char b[256];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(b, sizeof(b), fmt, ap);
        va_end(ap);
        uart_printf("    差: %s\n", b);
    }
}

/* mix_node >= 0: そのノードの中身はブロックごとに mb(後)でもよい、大きさは ma / mb のどちらか */
static int compare_fs(const model_t *ma, const model_t *mb, int mix_node, int quiet)
{
    static vfs_op_t op;
    static uint8_t dbuf[16384];
    static uint8_t seen[M_NODES];
    const int save = s_cmp_bad;
    if (quiet) s_cmp_bad = 1000;
    else s_cmp_bad = 0;
    memset(seen, 0, sizeof(seen));
    int stack[M_NODES], sp = 0;
    stack[sp++] = 0;
    int errors = 0;
#define BAD(...) do { errors++; bad(__VA_ARGS__); } while (0)
    while (sp) {
        const int d = stack[--sp];
        /* READDIR で名前の集まりを比べる */
        uint64_t cookie = 0;
        int fs_names = 0;
        for (;;) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_READDIR; op.fh = fh_of_node(ma, d); op.off = cookie; op.buf = dbuf; op.len = sizeof(dbuf);
            const int st = run_op(&op);
            if (st != VFS_OK) { BAD("READDIR(ノード %d)= %d", d, st); break; }
            uint64_t used = 0;
            for (uint64_t i = 0; i < op.count; i++) {
                const vfs_dirent_t *e = (const vfs_dirent_t *)(const void *)(dbuf + used);
                used += VFS_DIRENT_SIZE(e->namelen);
                cookie = e->cookie;
                if (!strcmp(e->name, ".") || !strcmp(e->name, "..")) continue;
                fs_names++;
                const int me = ent_find(ma, d, e->name);
                if (me < 0) { BAD("ディレクトリ %d に余計な名前 %s", d, e->name); continue; }
                const int x = ma->e[me].node;
                if (ma->n[x].ino != e->ino) BAD("%s の inode %llu(モデル %llu)", e->name, (unsigned long long)e->ino, (unsigned long long)ma->n[x].ino);
                if (!seen[x]) {
                    seen[x] = 1;
                    if (ma->n[x].type == VFS_DIR) stack[sp++] = x;
                }
            }
            if (op.eof) break;
        }
        if (fs_names != dir_count(ma, d)) BAD("ディレクトリ %d の名前の数 %d(モデル %d)", d, fs_names, dir_count(ma, d));
    }
    seen[0] = 1;
    for (int x = 0; x < M_NODES; x++) {
        const mnode_t *n = &ma->n[x];
        if (!n->used) continue;
        if (!seen[x]) { BAD("ノード %d(inode %llu)が FS の木に無い", x, (unsigned long long)n->ino); continue; }
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_GETATTR; op.fh = fh_of_node(ma, x);
        if (run_op(&op) != VFS_OK) { BAD("GETATTR(ノード %d)= %d", x, op.status); continue; }
        const vfs_attr_t attr_copy = op.attr;   /* op は次の READ で 0 にするので写しておく */
        const vfs_attr_t *a = &attr_copy;
        const int mix = x == mix_node && mb != NULL && mb->n[x].used;
        if ((int)a->type != n->type) BAD("ノード %d の種類 %u(モデル %d)", x, a->type, n->type);
        if ((int)a->nlink != n->nlink) BAD("ノード %d の nlink %u(モデル %d)", x, a->nlink, n->nlink);
        if (a->mode != n->mode) BAD("ノード %d の mode %o(モデル %o)", x, a->mode, n->mode);
        const uint64_t sz_a = n->size, sz_b = mix ? mb->n[x].size : n->size;
        if (a->size != sz_a && a->size != sz_b) BAD("ノード %d の大きさ %llu(モデル %llu)", x, (unsigned long long)a->size, (unsigned long long)sz_a);
        if (n->type == VFS_REG && a->size <= M_FMAX) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_READ; op.fh = fh_of_node(ma, x); op.off = 0; op.len = a->size; op.buf = s_iobuf;
            if (run_op(&op) != VFS_OK) { BAD("READ(ノード %d)= %d", x, op.status); continue; }
            if (op.count != a->size) BAD("READ(ノード %d)の長さ %llu", x, (unsigned long long)op.count);
            for (uint64_t off = 0; off < a->size; off += 4096u) {
                const uint64_t L = a->size - off < 4096u ? a->size - off : 4096u;
                uint8_t za[4096], zb[4096];
                memset(za, 0, sizeof(za)); memset(zb, 0, sizeof(zb));
                if (off < sz_a) memcpy(za, n->data + off, (size_t)(sz_a - off < L ? sz_a - off : L));
                if (mix && off < sz_b) memcpy(zb, mb->n[x].data + off, (size_t)(sz_b - off < L ? sz_b - off : L));
                /* 大きさがもう後(mb)の値で、前と違うなら、中身も後と全部一致しなければならない(ordered: 大きさの
                 * 確定はデータを書き終えた後。0 のまま = データより先にメタデータが確定した、を通さない)*/
                const int size_is_b = mix && a->size == sz_b && sz_b != sz_a;
                const int ok = size_is_b ? memcmp(s_iobuf + off, zb, (size_t)L) == 0
                                         : (memcmp(s_iobuf + off, za, (size_t)L) == 0 || (mix && memcmp(s_iobuf + off, zb, (size_t)L) == 0));
                if (!ok) {
                    int nonzero = 0;
                    for (uint64_t q = 0; q < L; q++) if (s_iobuf[off + q]) { nonzero = 1; break; }
                    /* 書いた中身でも 0 でもない: 前に別のファイルが使っていたブロックの古い中身 */
                    const int stale = nonzero && memcmp(s_iobuf + off, za, (size_t)L) != 0 &&
                                      !(mix && memcmp(s_iobuf + off, zb, (size_t)L) == 0);
                    if (stale) s_stale_blocks++;
                    BAD("ノード %d の中身が %llu から違う%s", x, (unsigned long long)off, stale ? "(古い中身が見えた)" : "(0)");
                    break;
                }
            }
        } else if (n->type == VFS_LNK) {
            char t[300];
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_READLINK; op.fh = fh_of_node(ma, x); op.buf = t; op.len = sizeof(t);
            if (run_op(&op) != VFS_OK || strcmp(t, n->target) != 0) BAD("ノード %d のリンクの行き先", x);
        }
    }
#undef BAD
    if (quiet) s_cmp_bad = save;
    return errors;
}

static int fsck_vol(blk_vol_t v, int quiet, fs_fsck_t *r)
{
    fs_fsck_t tmp;
    if (r == NULL) r = &tmp;
    memset(r, 0, sizeof(*r));
    const int rc = fs_fsck(blk_emul_ops(), v, r);
    if (!quiet || rc != 0)
        uart_printf("  fsck vol %u: %s(誤り %u、注意 %u、inode %u = ディレクトリ %u / ファイル %u / リンク %u / orphan %u、"
                    "使用 %llu ブロック(一番後ろ %llu)、CRC 違い %llu、SB %s、再生の要る txn %u)\n", v, rc == 0 ? "誤り無し" : "誤りあり", r->errors, r->warnings, r->inodes,
                    r->dirs, r->files, r->symlinks, r->orphans, (unsigned long long)r->used_blocks, (unsigned long long)r->max_blk,
                    (unsigned long long)r->crc_errors, r->sb_clean ? "clean" : "dirty", r->jnl_pending);
    return rc;
}

static void stat_show(void)
{
    const fs_t *fs = &g_fs[0];
    const fs_stat_t *s = &fs->st;
    uart_printf("  fsstat: step %llu 回、最大 %llu us(%s)、50 us 超 %llu 回(<5 %llu / <10 %llu / <20 %llu / <50 %llu / <100 %llu / >=100 %llu)\n",
                (unsigned long long)s->steps, (unsigned long long)s->step_max_us, s->slow_name,
                (unsigned long long)s->steps_over50, (unsigned long long)s->step_hist[0], (unsigned long long)s->step_hist[1],
                (unsigned long long)s->step_hist[2], (unsigned long long)s->step_hist[3], (unsigned long long)s->step_hist[4],
                (unsigned long long)s->step_hist[5]);
    uart_printf("          50 us 超えの内訳: 1 回の操作で %llu、ジャーナルで %llu、積み重ねで %llu(最後の操作の前まで最大 %llu us)。"
                "詰めを時間で区切った %llu、一覧の途中で打ち切った step %llu。WRITE の状態ごとの 1 回の最大 / 50 us 超え: 始め %llu/%llu 区間 %llu/%llu 混ぜ %llu/%llu 詰め %llu/%llu 詰め待ち %llu/%llu 書き待ち %llu/%llu 終わり %llu/%llu\n",
                (unsigned long long)s->over50_single, (unsigned long long)s->over50_jnl, (unsigned long long)s->over50_accum,
                (unsigned long long)s->over50_pre_max_us, (unsigned long long)s->wr_slices, (unsigned long long)s->steps_cut,
                (unsigned long long)s->wst_max_us[0], (unsigned long long)s->wst_over50[0], (unsigned long long)s->wst_max_us[1], (unsigned long long)s->wst_over50[1],
                (unsigned long long)s->wst_max_us[2], (unsigned long long)s->wst_over50[2], (unsigned long long)s->wst_max_us[3], (unsigned long long)s->wst_over50[3],
                (unsigned long long)s->wst_max_us[4], (unsigned long long)s->wst_over50[4], (unsigned long long)s->wst_max_us[5], (unsigned long long)s->wst_over50[5],
                (unsigned long long)s->wst_max_us[6], (unsigned long long)s->wst_over50[6]);
    uart_printf("          do_write の 1 回の最大 / 30 us 超え: 始め %llu/%llu 区間 %llu/%llu 混ぜ %llu/%llu 詰め %llu/%llu 詰め待ち %llu/%llu 書き待ち %llu/%llu 終わり %llu/%llu\n",
                (unsigned long long)s->wcall_max_us[0], (unsigned long long)s->wcall_over30[0], (unsigned long long)s->wcall_max_us[1], (unsigned long long)s->wcall_over30[1],
                (unsigned long long)s->wcall_max_us[2], (unsigned long long)s->wcall_over30[2], (unsigned long long)s->wcall_max_us[3], (unsigned long long)s->wcall_over30[3],
                (unsigned long long)s->wcall_max_us[4], (unsigned long long)s->wcall_over30[4], (unsigned long long)s->wcall_max_us[5], (unsigned long long)s->wcall_over30[5],
                (unsigned long long)s->wcall_max_us[6], (unsigned long long)s->wcall_over30[6]);
    uart_printf("          1 回の最大: jnl %llu us", (unsigned long long)s->jnl_max_us);
    for (int t = 1; t < VFS_OP_MAX_; t++) if (s->op_max_us[t]) uart_printf("、%s %llu", vfs_op_name(t), (unsigned long long)s->op_max_us[t]);
    uart_printf(" us\n");
    uart_printf("          txn の確定 %llu 回(%llu ブロック、最大 %llu)、checkpoint %llu 回(%llu ブロック)、読みの待ち %llu、txn 待ち %llu、錠待ち %llu、"
                "メタデータの読み %llu、データ %llu 読み / %llu 書き(I/O %llu / %llu 回)、UNMAP %llu、再生 %llu txn、orphan の解放 %llu、トークン %llu 回、ジャーナルの書きの出し直し %llu\n",
                (unsigned long long)s->commits, (unsigned long long)s->commit_blocks, (unsigned long long)s->commit_max_blocks,
                (unsigned long long)s->ckpts, (unsigned long long)s->ckpt_blocks, (unsigned long long)s->misses,
                (unsigned long long)s->txn_waits, (unsigned long long)s->lock_waits, (unsigned long long)s->meta_reads,
                (unsigned long long)s->data_read_blocks, (unsigned long long)s->data_write_blocks,
                (unsigned long long)s->data_read_ios, (unsigned long long)s->data_write_ios, (unsigned long long)s->unmaps,
                (unsigned long long)s->replay_txns, (unsigned long long)s->reaped, (unsigned long long)ufs_tok_calls(),
                (unsigned long long)s->jnl_retries);
    uart_printf("          WRITE の区間: 書いてある %llu、書いてない印 %llu、穴 %llu\n", (unsigned long long)s->wr_seg[1],
                (unsigned long long)s->wr_seg[2], (unsigned long long)s->wr_seg[3]);
    uart_printf("          受けてから答えるまで: READ 平均 %llu us 最大 %llu us(%llu 回)、WRITE 平均 %llu us 最大 %llu us(%llu 回)、操作の数の平均 %llu\n",
                (unsigned long long)(s->lat_n[0] ? s->lat_sum_us[0] / s->lat_n[0] : 0), (unsigned long long)s->lat_max_us[0],
                (unsigned long long)s->lat_n[0], (unsigned long long)(s->lat_n[1] ? s->lat_sum_us[1] / s->lat_n[1] : 0),
                (unsigned long long)s->lat_max_us[1], (unsigned long long)s->lat_n[1],
                (unsigned long long)(s->nops_samples ? s->nops_sum / s->nops_samples : 0));
}

/* 試験のボリューム: T(FS)と R(作り直し先)*/
static blk_vol_t s_T = 3, s_R = 4;
static uint32_t s_huge_tib;   /* `fs huge <TiB>`: 試験のボリュームを、まばらな大きいボリュームにする(段階 16.3)*/
static int vols_fresh(uint32_t mib)
{
    blk_emul_vol_delete(s_T);
    blk_emul_vol_delete(s_R);
    if (s_sets > FS_SETS_MIN) mib += (s_sets - FS_SETS_MIN + 2u) / 3u * 8u + 8u;   /* 増えたジャーナルの分(8 MiB の AG に 3 本ずつ)*/
    if (s_huge_tib ? blk_emul_vol_create_sparse(s_T, (uint64_t)s_huge_tib << 20) != 0 || blk_emul_vol_create_sparse(s_R, (uint64_t)s_huge_tib << 20) != 0
                   : blk_emul_vol_create(s_T, mib) != 0 || blk_emul_vol_create(s_R, mib) != 0) {
        uart_printf("[fs] !! 試験のボリューム %u / %u を作れない\n", s_T, s_R);
        return -1;
    }
    return 0;
}

static fs_mkfs_opts_t s_mkopt = { 2048u, 520u, 0, 0, 0, 0 };   /* AG 8 MiB、ジャーナル 520 ブロック(checkpoint が頻繁に起きる)*/

/* ---- (a) fsmodel ---- */
int fs_model_test(uint32_t seed, int nops, int check_every)
{
    uart_printf("[fsmodel] 種 %u、操作 %d 回、全部の比較は %d 回ごと\n", seed, nops, check_every);
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0) { uart_printf("[fsmodel] !! mkfs\n"); return -1; }
    if (do_mount(s_T) != 0) { uart_printf("[fsmodel] !! mount\n"); return -1; }
    ufs_fs_stat_clear(0);
    model_reset(&s_m);
    s_rng = seed ? seed : 1u;
    int fails = 0, cmp_fail = 0;
    int kinds[16] = { 0 }, errs[16] = { 0 };
    for (int i = 0; i < nops && fails < 5; i++) {
        mop_t o;
        gen_op(&s_m, &o);
        fs_apply(&s_m, &o);
        const int want = model_apply(&s_m, &o);
        kinds[o.kind]++;
        if (o.status != VFS_OK) errs[o.kind]++;
        if (o.status != want) {
            uart_printf("  NG 操作 %d %s(%d, %s, %d, %s): FS %d / モデル %d\n", i, s_mkname[o.kind], o.a, o.n1, o.b, o.n2, o.status, want);
            fails++;
        }
        if (check_every > 0 && (i + 1) % check_every == 0) {
            const int e = compare_fs(&s_m, NULL, -1, 0);
            if (e) { uart_printf("  NG 操作 %d の後の比較で差 %d 個\n", i, e); cmp_fail++; fails++; }
        }
    }
    int e = compare_fs(&s_m, NULL, -1, 0);
    if (e) { uart_printf("  NG 最後の比較で差 %d 個\n", e); cmp_fail++; }
    stat_show();
    const int u = do_unmount();
    const int fk = fsck_vol(s_T, 0, NULL);
    const int m2 = do_mount(s_T);
    const int e2 = m2 == 0 ? compare_fs(&s_m, NULL, -1, 0) : -1;
    if (m2 == 0) (void)do_unmount();
    uart_printf("  操作の内訳:");
    for (int k = 1; k <= MK_CREATEX; k++) uart_printf(" %s %d(誤り %d)", s_mkname[k], kinds[k], errs[k]);
    uart_printf("\n  状態の値の食い違い %d、比較の差 %d 回、unmount %d、fsck %s、mount し直して比較の差 %d\n",
                fails - cmp_fail, cmp_fail, u, fk == 0 ? "誤り無し" : "誤りあり", e2);
    const int ok = fails == 0 && cmp_fail == 0 && u == 0 && fk == 0 && e2 == 0;
    uart_printf("[fsmodel] %s\n", ok ? "合格" : "不合格");
    return ok ? 0 : -1;
}

/* ---- (b) fscrash ---- */
static uint64_t s_last_stale_imgs;
static void model_rebuild(model_t *m, int n)
{
    model_reset(m);
    for (int i = 0; i < n; i++) (void)model_apply(m, &s_ops[i]);
}

/* 前の FS のメタデータが残ったボリュームを作る(U11): 作って使って消した後、ufs を起動し直したのと同じ stamp に戻す。
 * 続けて mkfs すると、同じ番地に「頭が正しく、世代の大きい」古いブロックが残っている */
static int s_crash_reuse;
static int vol_make_used(uint32_t seed, int nops)
{
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    model_reset(&s_m);
    s_rng = seed ? seed : 1u;
    for (int i = 0; i < nops; i++) {
        mop_t o;
        gen_op(&s_m, &o);
        fs_apply(&s_m, &o);
        (void)model_apply(&s_m, &o);
    }
    if (do_unmount() != 0) return -1;
    uart_printf("  前の FS を %d 回使った(stamp %llu)。stamp を戻して mkfs する\n", nops, (unsigned long long)fs_stamp_now(FS_SH0));
    fs_stamp_test_reset(FS_SH0);
    return 0;
}

/* 使い回したボリュームでの fscrash */
int fs_crash_reuse_test(uint32_t seed, int nops, int stride)
{
    s_crash_reuse = 1;
    const int r = fs_crash_test(seed, nops, stride);
    s_crash_reuse = 0;
    return r;
}

/* 拡張と縮小を挟む(段階 16.4): 操作の並びの途中で大きさを変える操作を出し、終わるのを待たずに次の操作を続ける。
 * 落ちた像の大きさは、終わっていれば新しいもの、途中なら前か後のどちらか */
#define RZ_BASE (67ull * 256u + 100u)
static const struct { uint64_t vol, cap; } s_rzp[3] = { { 90u * 256u + 700u, 90u * 256u + 700u }, { 90u * 256u + 700u, 80u * 256u }, { 100u * 256u, 100u * 256u } };
static struct { uint64_t w0, w1; int st; volatile int done; } s_rz[3];
static int s_crash_rsz;
static int wait_flag(volatile int *f, uint32_t ms);
static void rz_cb(void *arg, int status)
{
    const int j = (int)(intptr_t)arg;
    s_rz[j].st = status;
    s_rz[j].w1 = blk_emul_wl_count();
    s_rz[j].done = 1;
}
static int rz_start(int j)
{
    s_rz[j].done = 0;
    s_rz[j].w1 = ~0ull;
    s_rz[j].w0 = blk_emul_wl_count();
    if (blk_emul_vol_grow(s_T, s_rzp[j].vol * FS_BLOCK_LBAS) != 0) return -1;
    return ufs_resize(0, s_rzp[j].cap * FS_BLOCK_LBAS, rz_cb, (void *)(intptr_t)j);
}
static int rz_near(uint64_t k)
{
    for (int j = 0; s_crash_rsz && j < 3; j++) if (k + 2u >= s_rz[j].w0 && k <= s_rz[j].w1 + 2u) return 1;
    return 0;
}
/* 像の大きさが k までの書きと合うか */
static int rz_check(uint64_t k)
{
    int j = 0;
    while (j < 3 && s_rz[j].w1 <= k) j++;
    const uint64_t nb = g_fs[0].sbc.nblocks, cap = g_fs[0].sbc.cap_blocks;
    const uint64_t n0 = j ? s_rzp[j - 1].vol : RZ_BASE, c0 = j ? s_rzp[j - 1].cap : RZ_BASE;
    if (nb == n0 && cap == c0) return 0;
    if (j < 3 && s_rz[j].w0 < k && nb == s_rzp[j].vol && cap == s_rzp[j].cap) return 0;
    uart_printf("  NG k=%llu: 大きさ %llu / 上限 %llu ブロックが、変更 %d 回目の前とも後とも違う\n", (unsigned long long)k,
                (unsigned long long)nb, (unsigned long long)cap, j + 1);
    return 1;
}

static uint64_t fs_merges(void);
/* 節の合わせを起こす(段階 16.5): 記録を始める前に BAL_PRE 個を作り、記録の間は 6 割を、ある名前の REMOVE にする */
enum { BAL_PRE = 140 };
static int s_crash_bal;
static int bal_prefill(void)
{
    if (do_mount(s_T) != 0) return -1;
    for (int i = 0; i < BAL_PRE; i++) {
        mop_t *o = &s_ops[s_nops++];
        memset(o, 0, sizeof(*o));
        o->kind = MK_CREATE;
        o->mode = 0644u;
        snprintf(o->n1, M_NAME, "bal_a_rather_long_name_%04d", (i * 37) % BAL_PRE);
        fs_apply(&s_m, o);
        (void)model_apply(&s_m, o);
        o->w_before = o->w_ack = 0;   /* 記録の前: どの像でも済んでいる */
    }
    return do_unmount();
}
static void bal_gen(const model_t *m, mop_t *o)
{
    gen_op(m, o);
    if (rnd() % 10u >= 6u) return;
    int c[M_ENTS], n = 0;
    for (int i = 0; i < M_ENTS; i++) if (m->e[i].used && m->n[m->e[i].node].type != VFS_DIR) c[n++] = i;
    if (n == 0) return;
    const ment_t *e = &m->e[c[rnd() % (uint32_t)n]];
    memset(o, 0, sizeof(*o));
    o->kind = MK_REMOVE;
    o->a = e->dir;
    snprintf(o->n1, M_NAME, "%s", e->name);
}
/* 落とすときと、像を mount するときでノードの数を変える(段階 29.1)。0 = 変えない */
static uint32_t s_crash_n1, s_crash_n2;
static uint64_t s_chg_sets, s_chg_txns, s_chg_fi, s_chg_imgs;
static int nodes_set(uint32_t n)
{
    unsigned cores[FS_NODES_MAX];
    for (uint32_t k = 0; k < FS_NODES_MAX; k++) cores[k] = k;
    for (uint32_t k = 1; k < n; k++) if (smp_boot_core(k) != 0 || blk_emul_done_on(k) != 0) return -1;
    return fs_node_config(n, cores);
}
int fs_crash_test(uint32_t seed, int nops, int stride)
{
    if (stride < 1) stride = 1;
    uart_printf("[fscrash] 種 %u、操作 %d 回、k は %d ごと%s%s\n", seed, nops, stride,
                g_fs_test_nojournal ? "(陰性対照: ジャーナルを切る)" : "", g_fs_test_commit_nowait ? "(陰性対照: 完了を待たずに確定)" : "");
    if (nops > M_OPS) nops = M_OPS;
    if (vols_fresh(s_crash_rsz ? 67 : 64) != 0) return -1;
    if (s_crash_rsz && (blk_emul_vol_grow(s_T, RZ_BASE * FS_BLOCK_LBAS) != 0 || blk_emul_vol_grow(s_R, s_rzp[2].vol * FS_BLOCK_LBAS) != 0)) return -1;
    if (s_crash_reuse && vol_make_used(seed + 1000u, nops * 8) != 0) { uart_printf("[fscrash] !! 前の FS を作れない\n"); return -1; }
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0) return -1;
    model_reset(&s_m);
    s_rng = seed ? seed : 1u;
    s_nops = 0;
    if (s_crash_bal && bal_prefill() != 0) { uart_printf("[fscrash] !! 先に作る\n"); return -1; }
    if (s_crash_bal && nops > M_OPS - BAL_PRE) nops = M_OPS - BAL_PRE;
    if (blk_emul_wl_start(s_T) != 0) { uart_printf("[fscrash] !! write log\n"); return -1; }
    if (do_mount(s_T) != 0) { uart_printf("[fscrash] !! mount\n"); return -1; }
    for (int i = 0; i < nops; i++) {
        mop_t *o = &s_ops[s_nops];
        for (int j = 0; s_crash_rsz && j < 3; j++) {
            if (i != (j + 1) * nops / 4) continue;
            if (j && wait_flag(&s_rz[j - 1].done, 20000) != 0) { uart_printf("  NG 大きさの変更が終わらない\n"); return -1; }
            const int r = rz_start(j);
            if (r != 0) { uart_printf("  NG 大きさの変更 %d を始められない(%d)\n", j + 1, r); return -1; }
        }
        if (s_crash_bal) bal_gen(&s_m, o); else gen_op(&s_m, o);
        fs_apply(&s_m, o);
        (void)model_apply(&s_m, o);
        s_nops++;
    }
    if (s_crash_rsz) {
        if (wait_flag(&s_rz[2].done, 20000) != 0) { uart_printf("  NG 大きさの変更が終わらない\n"); return -1; }
        for (int j = 0; j < 3; j++) {
            uart_printf("  変更 %d: 書き %llu〜%llu、状態 %d\n", j + 1, (unsigned long long)s_rz[j].w0, (unsigned long long)s_rz[j].w1, s_rz[j].st);
            if (s_rz[j].st) return -1;
        }
    }
    const uint64_t mgs = fs_merges();
    (void)do_unmount();
    blk_emul_wl_stop();
    const uint64_t N = blk_emul_wl_count();
    uart_printf("  節を合わせた %llu 回\n", (unsigned long long)mgs);
    if (s_crash_bal && mgs < 5u) { uart_printf("  NG 節の合わせがほとんど起きていない\n"); return -1; }
    uart_printf("  書き込み %llu 回を記録した(操作 %d 回)\n", (unsigned long long)N, s_nops);
    if (s_verbose) {   /* 調べる: 操作と書きの順 */
        for (int i = 0; i < s_nops && i < 12; i++)
            uart_printf("    操作 %d %s: 前 %llu 答え %llu 状態 %d ino %llx\n", i, s_mkname[s_ops[i].kind], (unsigned long long)s_ops[i].w_before,
                        (unsigned long long)s_ops[i].w_ack, s_ops[i].status, (unsigned long long)s_ops[i].ino);
        for (uint64_t i = 0; i < N && i < 40u; i++) {
            uint64_t lba, nb;
            int st;
            if (blk_emul_wl_rec(i, &lba, &nb, &st) == 0) uart_printf("    書き %llu: ブロック %llu x %llu\n", (unsigned long long)i,
                                                                      (unsigned long long)(lba / 8u), (unsigned long long)(nb / 8u));
        }
    }
    if (s_crash_n2 && nodes_set(s_crash_n2) != 0) { uart_printf("  NG ノードの数を変えられない\n"); return -1; }
    const int save_nj = g_fs_test_nojournal, save_nw = g_fs_test_commit_nowait;
    g_fs_test_nojournal = 0;   /* 像を見る側(mount・fsck)はふつうに */
    g_fs_test_commit_nowait = 0;
    uint64_t checked = 0, mount_fail = 0, model_fail = 0, fsck_fail = 0, zone_new = 0, mixed = 0;
    const uint64_t stale0 = s_stale_blocks;
    uint64_t stale_imgs = 0;
    uint64_t first_bad = (uint64_t)-1;
    for (uint64_t k = 0; k <= N; k++) {
        if (k % (uint64_t)stride != 0 && k != N && !rz_near(k)) continue;
        checked++;
        if (blk_emul_wl_replay(k, s_R) != 0) { uart_printf("  !! replay %llu\n", (unsigned long long)k); break; }
        int idef = 0;
        while (idef < s_nops && s_ops[idef].w_ack <= k) idef++;
        const int zone = idef < s_nops && s_ops[idef].w_before < k;
        const int mr = do_mount(s_R);
        if (mr != 0) {
            mount_fail++;
            if (first_bad == (uint64_t)-1) first_bad = k;
            if (mount_fail <= 3) uart_printf("  NG k=%llu: mount %d\n", (unsigned long long)k, mr);
            ufs_abandon(0);
            continue;
        }
        const fs_stat_t *rs = &g_fs[0].st;
        s_chg_imgs += rs->replay_sets != 0;
        s_chg_txns += rs->replay_txns;
        s_chg_fi += rs->fi_mount_applied;
        if (rs->replay_sets > s_chg_sets) s_chg_sets = rs->replay_sets;
        if (s_crash_rsz && rz_check(k)) { fsck_fail++; if (first_bad == (uint64_t)-1) first_bad = k; }
        model_rebuild(&s_ma, idef);
        const uint64_t st_before = s_stale_blocks;
        int e = compare_fs(&s_ma, NULL, -1, 1);
        if (e && zone) {
            memcpy(&s_mb, &s_ma, sizeof(s_ma));
            (void)model_apply(&s_mb, &s_ops[idef]);
            e = compare_fs(&s_mb, NULL, -1, 1);
            if (e == 0) zone_new++;
            const int kd = s_ops[idef].kind;
            if (e && (kd == MK_WRITE || kd == MK_TRUNC || kd == MK_ALLOC || kd == MK_PUNCH)) {   /* PUNCH も途中ではブロックごとの混ざり(段階 5)*/
                e = compare_fs(&s_ma, &s_mb, s_ops[idef].b, 1);
                if (e == 0) mixed++;
            }
        }
        /* 古い中身は、最後に選んだ見方(前 / 後 / 混ざり)で見えたものだけ数える */
        if (e == 0) s_stale_blocks = st_before;
        if (e) {
            if (s_stale_blocks > st_before) stale_imgs++;
            model_fail++;
            if (first_bad == (uint64_t)-1) first_bad = k;
            if (model_fail <= 3) {
                uart_printf("  NG k=%llu: 答えた操作 %d 個のモデルと合わない(次の操作 %s %s)\n", (unsigned long long)k, idef,
                            idef < s_nops ? s_mkname[s_ops[idef].kind] : "-", zone ? "は途中" : "は未着手");
                (void)compare_fs(&s_ma, NULL, -1, 0);
            }
        }
        const int u = do_unmount();
        if (u != 0) ufs_abandon(0);
        fs_fsck_t fr;
        const int fk = fsck_vol(s_R, 1, &fr);
        if (fk != 0) {
            fsck_fail++;
            if (first_bad == (uint64_t)-1) first_bad = k;
            if (fsck_fail <= 3) uart_printf("  NG k=%llu: fsck の誤り %u\n", (unsigned long long)k, fr.errors);
        }
        if ((checked & 255u) == 0) uart_printf("  ... k=%llu / %llu\n", (unsigned long long)k, (unsigned long long)N);
    }
    g_fs_test_nojournal = save_nj;
    g_fs_test_commit_nowait = save_nw;
    uart_printf("  像 %llu 個: mount の失敗 %llu、モデルとの差 %llu(うち古い中身が見えた像 %llu)、fsck の誤り %llu"
                "(途中の操作が入っていた %llu、データの操作が混ざっていた %llu、完了の追い越し %llu 回)%s",
                (unsigned long long)checked, (unsigned long long)mount_fail, (unsigned long long)model_fail,
                (unsigned long long)stale_imgs, (unsigned long long)fsck_fail, (unsigned long long)zone_new,
                (unsigned long long)mixed, (unsigned long long)blk_emul_reorder_overtakes(),
                first_bad != (uint64_t)-1 ? "" : "\n");
    (void)stale0;
    s_last_stale_imgs = stale_imgs;
    if (first_bad != (uint64_t)-1) uart_printf("、最初の失敗 k=%llu\n", (unsigned long long)first_bad);
    const int ok = mount_fail == 0 && model_fail == 0 && fsck_fail == 0;
    uart_printf("[fscrash] %s\n", ok ? "合格(全部の像で再生 + fsck が誤り 0、答えた操作は全部残る)" : "不合格");
    return ok ? 0 : 1;
}

/* fsnodechg <種> <操作> <k の間隔> [few | big]: n1 ノードで使って落とした像を n2 ノードで mount する(段階 29.1)。few = 陰性対照: 今の
 * ノードの数の組だけを再生すると、使われていた残りの組の確定した変更が消えること。
 * big = 14 ノードと 4 ノードの間(段階 29.3。14 コア以上で起動し、64 組にして使う)*/
int fs_nodechg_test(uint32_t seed, int nops, int stride, int few, int big)
{
    static const uint8_t PS[4][2] = { { 8, 1 }, { 8, 4 }, { 1, 8 }, { 4, 8 } }, PB[2][2] = { { 14, 4 }, { 4, 14 } };
    const uint8_t (*P)[2] = big ? PB : PS;
    extern int g_fs_test_replay_few;
    int bad = 0;
    for (int i = 0; i < (few ? 1 : big ? 2 : 4); i++) {
        s_chg_sets = s_chg_txns = s_chg_fi = s_chg_imgs = 0;
        s_crash_n1 = P[i][0];
        s_crash_n2 = P[i][1];
        int r = nodes_set(s_crash_n1);
        if (i == 0) fs_test_init();
        if (r == 0) fs_nodes_prepare();
        uart_printf("[fsnodechg] %u ノードで落として %u ノードで mount%s\n", s_crash_n1, s_crash_n2, few ? "(陰性対照: 今のノードの組だけを再生)" : "");
        g_fs_test_replay_few = few;
        if (r == 0) r = fs_crash_test(seed + (uint32_t)i, nops, stride);
        g_fs_test_replay_few = 0;
        uart_printf("  再生のあった像 %llu、txn %llu、1 つの像で再生した組 最大 %llu、mount で当てた解放の記録 %llu\n", (unsigned long long)s_chg_imgs,
                    (unsigned long long)s_chg_txns, (unsigned long long)s_chg_sets, (unsigned long long)s_chg_fi);
        if (few) bad += r == 0;
        else if (r != 0) bad++;
        else if (s_chg_imgs == 0 || (P[i][0] > 1 && s_chg_sets < 2u)) { uart_printf("  NG 再生するものがほとんど無い\n"); bad++; }
    }
    s_crash_n1 = s_crash_n2 = 0;
    if (nodes_set(1) != 0) bad++;
    uart_printf("[fsnodechg] %s\n", few ? bad ? "合格してしまった(陰性対照が効いていない)" : "不合格 -- 陰性対照どおり" : bad ? "不合格" : "合格");
    return bad ? 1 : 0;
}

/* ---- (c) fstorn ---- */
int fs_torn_test(uint32_t seed, int nops)
{
    const int nj = g_fs_test_nojournal;
    uart_printf("[fstorn] 種 %u、操作 %d 回%s\n", seed, nops, nj ? "(陰性対照: ジャーナルを切る)" : "");
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0) return -1;
    if (do_mount(s_T) != 0) return -1;
    model_reset(&s_m);
    s_rng = seed ? seed : 1u;
    for (int i = 0; i < nops; i++) {
        mop_t o;
        gen_op(&s_m, &o);
        fs_apply(&s_m, &o);
        (void)model_apply(&s_m, &o);
    }
    /* 複数ノード(段階 12): ルートのディレクトリで作る操作はルートのノードで動く(ファイルも同じノードに置かれる)ので、
     * そのノードのキャッシュから狙う */
    fs_t *fs = fs_node_count() > 1u ? fs_node_fs(FS_SH0, fs_route_ino(FS_SH0, 1)) : &g_fs[0];
    /* ルートのディレクトリの inode を持つ inode の木の葉(中身が 8 LBA 全部に広がる)を狙う。ルートを変える操作
     * (作る)を 1 つ確定させてから(= その葉が「確定済みで本来の場所に無い」になる)、本来の場所への書き込みを
     * 8 LBA の先頭 1 個だけで止める(D17: LBA の途中では切れない)*/
    mop_t probe;
    memset(&probe, 0, sizeof(probe));
    probe.kind = MK_CREATE; probe.a = 0; probe.mode = 0644; snprintf(probe.n1, M_NAME, "torn_probe");
    uint64_t target = 0;
    {
        fs_cur_t c;
        const fs_key_t k = 1;
        if (fs_bt_lookup(fs_itree(fs, k), k, &c, NULL) == 1) target = fs->cbs[c.cb[0]].blkno;
    }
    blk_emul_inject_clear();
    if (nj) {
        /* ジャーナル無し: 次の確定で直に書かれる */
        (void)blk_emul_inject_torn(s_T, target * FS_BLOCK_LBAS, 1);
        fs_apply(&s_m, &probe);
    } else {
        fs_apply(&s_m, &probe);
        (void)model_apply(&s_m, &probe);
        {
            fs_cur_t c;
            const fs_key_t k = 1;
            if (fs_bt_lookup(fs_itree(fs, k), k, &c, NULL) == 1) target = fs->cbs[c.cb[0]].blkno;
        }
        /* 確定済みで本来の場所に無いブロックのうち、ディスクの古い中身と 2 番目以降の LBA が違うものを探し、
         * 最初に違う LBA の手前で止める(先頭の LBA だけが違うブロックでは、止めても切れにならない)*/
        extern int fs_sync_read(const blk_ops_t *ops, blk_vol_t vol, uint64_t blkno, void *blk);
        static uint8_t old[FS_BLOCK];
        uint32_t kk = 0;
        for (uint32_t i = 0; i < fs->ncb && kk == 0; i++) {
            const fs_cb_t *cb = &fs->cbs[i];
            if (cb->u != fs->use || !cb->ckpt || cb->state != CB_VALID || cb->blkno == 0) continue;
            if (fs_sync_read(blk_emul_ops(), s_T, cb->blkno, old) != 0) continue;
            for (uint32_t l = 1; l < FS_BLOCK_LBAS; l++) {
                if (memcmp(old + l * 512u, cb->data + l * 512u, 512u) != 0) { kk = l; target = cb->blkno; break; }
            }
        }
        if (kk == 0) { uart_printf("[fstorn] 判定できない(切れを作れるブロックが無い)\n"); ufs_abandon(0); return -1; }
        uart_printf("  止める書き込み: ブロック %llu の 8 LBA の先頭 %u 個だけ\n", (unsigned long long)target, kk);
        (void)blk_emul_inject_torn(s_T, target * FS_BLOCK_LBAS, kk);
        fs->ckpt_req = 1;   /* checkpoint で本来の場所へ書かれる */
        const uint64_t t0 = timer_now();
        while ((fs->ckpt_req || fs->ckpt_state) && !fs->failed && !timeout_ms(t0, 5000)) job_scheduler_tick();
    }
    const int hit = fs->failed;
    uart_printf("  書き込みが止まった(torn が当たった): %s(ブロック %llu)\n", hit ? "はい" : "いいえ", (unsigned long long)target);
    blk_emul_inject_clear();
    ufs_abandon(0);
    if (!hit) { uart_printf("[fstorn] 判定できない(当たらなかった)\n"); return -1; }
    {
        extern int fs_sync_read(const blk_ops_t *ops, blk_vol_t vol, uint64_t blkno, void *blk);
        static uint8_t b[FS_BLOCK];
        const int rr = fs_sync_read(blk_emul_ops(), s_T, target, b);
        uart_printf("  ブロック %llu の今の中身: 読み %d、頭の検査 %d(0 = 合う、3 = CRC32C)\n", (unsigned long long)target, rr,
                    rr == 0 ? fs_bcheck(fs, b, 0, target) : -1);
        blk_emul_cmd("stat");
    }
    /* 再生しない像(R へ写す)を fsck: CRC で見つかるはず */
    (void)blk_emul_copy_vol(s_T, s_R);
    fs_fsck_t fr;
    const int f1 = fsck_vol(s_R, 0, &fr);
    const uint64_t crc1 = fr.crc_errors;
    /* 再生する(mount)-> モデルと比べる -> unmount -> fsck */
    const int save = g_fs_test_nojournal;
    g_fs_test_nojournal = 0;
    const int mr = do_mount(s_T);
    const int e = mr == 0 ? compare_fs(&s_m, NULL, -1, 0) : -1;
    const int u = mr == 0 ? do_unmount() : -1;
    if (mr != 0) ufs_abandon(0);
    const int f2 = fsck_vol(s_T, 0, &fr);
    g_fs_test_nojournal = save;
    uart_printf("  再生しない像: fsck %s(CRC 違い %llu)/ 再生した像: mount %d、モデルとの差 %d、unmount %d、fsck %s(CRC 違い %llu)\n",
                f1 ? "誤りあり" : "誤り無し", (unsigned long long)crc1, mr, e, u, f2 ? "誤りあり" : "誤り無し",
                (unsigned long long)fr.crc_errors);
    int ok;
    if (!nj) ok = f1 != 0 && crc1 >= 1 && mr == 0 && e == 0 && f2 == 0;
    /* 陰性対照: ジャーナルが無いので直せない。CRC に出る(変わった LBA が止めた後ろにもあった)か、
     * 出なくても一部のブロックだけ新しい = モデルと合わない、のどちらかで壊れが見える */
    else ok = (f1 != 0 && crc1 >= 1) || mr != 0 || e != 0 || f2 != 0;
    uart_printf("[fstorn] %s\n", ok ? (nj ? "陰性対照どおり(ジャーナルが無いと直らない)" : "合格(CRC が見つけ、ジャーナルが直した)")
                                    : (nj ? "陰性対照が効かない" : "不合格"));
    return ok ? 0 : 1;
}

/* ---- group commit: 互いに関わらない操作を同時に出す ----
 * nfiles 個のファイルを作り、rounds 回、全部のファイルへの WRITE と、新しい名前の CREATE を一度に出して全部を待つ。
 * 確定の回数が操作の数より少ない(= まとめて確定した)こと、モデルと一致すること、fsck が誤り 0 であることを見る。 */
static volatile int s_conc_left;
static void conc_cb(vfs_op_t *op) { (void)op; s_conc_left--; }

/* 段階 12: 何回目の後にどのノードをどこで止めるか(fsmulti)*/
static int s_conc_stop_round = -1, s_conc_stop_node, s_conc_stop_point;
static uint64_t commits_all(void)
{
    uint64_t c = g_fs[0].st.commits;
    for (uint32_t k = 1; k < fs_node_count(); k++) c += fs_node_fs(FS_SH0, k)->st.commits;
    return c;
}

int fs_conc_test(uint32_t seed, int nfiles, int rounds)
{
    if (nfiles > 48) nfiles = 48;
    uart_printf("[fsconc] 種 %u、ファイル %d 個 x %d 回(WRITE と CREATE を同時に)\n", seed, nfiles, rounds);
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    model_reset(&s_m);
    s_rng = seed ? seed : 1u;
    int node[48];
    /* 複数ノード(段階 12): ファイルはディレクトリと同じノードに置かれ、ディレクトリは名前で散る。全部のノードに仕事が行くよう、
     * どのノードにも 2 つ以上(足りなければ 24 個まで)のディレクトリを作り、ファイルを順に分けて置く */
    int dirs[24], ndir = 0;
    const uint32_t nn = fs_node_count();
    if (nn > 1u) {
        uint32_t per[FS_NODES_MAX] = { 0 };
        for (int d = 0; d < 24; d++) {
            uint32_t lo = 0xFFFFFFFFu;
            for (uint32_t k = 0; k < nn; k++) if (per[k] < lo) lo = per[k];
            if (lo >= 2u && ndir >= (int)(2u * nn)) break;
            mop_t o;
            memset(&o, 0, sizeof(o));
            o.kind = MK_MKDIR; o.a = 0; o.mode = 0755; snprintf(o.n1, M_NAME, "cd%d", d);
            fs_apply(&s_m, &o);
            (void)model_apply(&s_m, &o);
            const int e = ent_find(&s_m, 0, o.n1);
            if (e < 0 || o.status != VFS_OK) continue;
            const int x = s_m.e[e].node;
            const uint32_t k = fs_route_ino(FS_SH0, s_m.n[x].ino);
            if (k < FS_NODES_MAX && per[k] >= 3u) continue;   /* 多いノードのものは使わない */
            if (k < FS_NODES_MAX) per[k]++;
            dirs[ndir++] = x;
        }
        uart_printf("  ディレクトリ %d 個(ノードごと", ndir);
        for (uint32_t k = 0; k < nn; k++) uart_printf(" %u", per[k]);
        uart_printf(")\n");
    }
    if (ndir == 0) dirs[ndir++] = 0;
    for (int i = 0; i < nfiles; i++) {
        mop_t o;
        memset(&o, 0, sizeof(o));
        const int dx = dirs[i % ndir];
        o.kind = MK_CREATEX; o.a = dx; o.mode = 0644; snprintf(o.n1, M_NAME, "conc%d", i);
        fs_apply(&s_m, &o);
        (void)model_apply(&s_m, &o);
        node[i] = ent_find(&s_m, dx, o.n1) >= 0 ? s_m.e[ent_find(&s_m, dx, o.n1)].node : -1;
    }
    ufs_fs_stat_clear(0);
    const uint64_t commits0 = commits_all();
    static vfs_op_t ops[144];
    static mop_t mo[144];
    static uint8_t bufs[48][8192];
    uint64_t nops_total = 0;
    int bad_status = 0;
    for (int r = 0; r < rounds; r++) {
        int n = 0;
        for (int i = 0; i < nfiles; i++) {
            const int do_create = r < 3;   /* モデルの上限(ノード 160 個)に収める */
            mop_t *o = &mo[n];
            memset(o, 0, sizeof(*o));
            o->kind = MK_WRITE; o->b = node[i]; o->off = (rnd() % 8u) * 1000u; o->len = 1u + rnd() % 8000u; o->seed = rnd();
            vfs_op_t *op = &ops[n++];
            memset(op, 0, sizeof(*op));
            op->type = VFS_OP_WRITE; op->fh = fh_of_node(&s_m, node[i]); op->off = o->off; op->len = o->len;
            fill_pattern(bufs[i], o->off, o->len, o->seed);
            op->buf = bufs[i];
            if (nn > 1u && r >= 1 && r <= 3) {
                /* 前の回に作ったものを次のディレクトリ(多くは別のノード)へ移す: 同じ木をほかのノードが書き、トークンが行き来する
                 * (版 4 でレーンに分けた後は、WRITE と CREATE だけでは 1 度も行き来しない)*/
                mop_t *v = &mo[n];
                memset(v, 0, sizeof(*v));
                v->kind = MK_RENAME; v->a = dirs[i % ndir]; v->b = dirs[(i + 1) % ndir];
                snprintf(v->n1, M_NAME, "r%dn%d", r - 1, i);
                snprintf(v->n2, M_NAME, "m%dn%d", r - 1, i);
                vfs_op_t *vop = &ops[n++];
                memset(vop, 0, sizeof(*vop));
                vop->type = VFS_OP_RENAME; vop->fh = fh_of_node(&s_m, v->a); vop->name = v->n1;
                vop->fh2 = fh_of_node(&s_m, v->b); vop->name2 = v->n2;
            }
            /* 同じ回に同じディレクトリへ別の名前で作る */
            if (!do_create) continue;
            mop_t *c = &mo[n];
            memset(c, 0, sizeof(*c));
            c->kind = MK_CREATEX; c->a = dirs[i % ndir]; c->mode = 0600; snprintf(c->n1, M_NAME, "r%dn%d", r, i);
            vfs_op_t *cop = &ops[n++];
            memset(cop, 0, sizeof(*cop));
            cop->type = VFS_OP_CREATE; cop->fh = fh_of_node(&s_m, dirs[i % ndir]); cop->name = c->n1; cop->flags = VFS_CF_EXCL;
            cop->sattr.mask = VFS_SA_MODE; cop->sattr.mode = c->mode;
        }
        s_conc_left = n;
        for (int k = 0; k < n; k++) { ops[k].done = conc_cb; if (vfs_submit(0, &ops[k]) != 0) s_conc_left--; }
        if (r == s_conc_stop_round) {
            /* 操作が出ている間にノードを止める。引き継ぎの後に全部が終わること */
            const int sr = fs_node_stop(FS_SH0, (uint32_t)s_conc_stop_node, s_conc_stop_point);
            uart_printf("  回 %d: ノード %d を止める(点 %d、%d)\n", r, s_conc_stop_node, s_conc_stop_point, sr);
        }
        const uint64_t t0 = timer_now();
        while (s_conc_left > 0 && !timeout_ms(t0, 20000)) job_scheduler_tick();
        if (s_conc_left > 0) { uart_printf("  !! %d 個の操作が終わらない\n", s_conc_left); fs_node_dump(FS_SH0, uart_printf); fs_node_dump_wait(FS_SH0, uart_printf); return -1; }
        for (int k = 0; k < n; k++) {
            mo[k].status = ops[k].status;
            mo[k].ino = ops[k].attr.ino;
            mo[k].gen = ops[k].attr.gen;
            if (ops[k].status != VFS_OK) {
                if (bad_status < 8) uart_printf("  NG 回 %d の操作 %d %s %s: %d(%u 行)\n", r, k, vfs_op_name(ops[k].type),
                                                ops[k].name ? ops[k].name : "", ops[k].status, ops[k].p.why);
                bad_status++;
            }
            (void)model_apply(&s_m, &mo[k]);
        }
        nops_total += (uint64_t)n;
    }
    /* 引き継いだノードの統計は 0 からになる: 引くと負になりうるので、そのときは全体の数で見る */
    const uint64_t commits1 = commits_all(), commits = commits1 >= commits0 ? commits1 - commits0 : commits1;
    const int e = compare_fs(&s_m, NULL, -1, 0);
    stat_show();
    if (fs_node_count() > 1u) fs_node_dump(FS_SH0, uart_printf);
    const uint32_t viol = fs_node_violations(FS_SH0);
    const uint32_t nn_up = FS_SH0->nn;   /* unmount すると 1 に戻る */
    const int u = do_unmount();
    const int fk = fsck_vol(s_T, 0, NULL);
    const unsigned long long per10 = commits ? (unsigned long long)(nops_total * 10u / commits) : 0ull;
    uart_printf("  操作 %llu 個(失敗 %d)、確定 %llu 回(1 回あたり %llu.%llu 個)、モデルとの差 %d、unmount %d、fsck %s\n",
                (unsigned long long)nops_total, bad_status, (unsigned long long)commits, per10 / 10u, per10 % 10u,
                e, u, fk ? "誤りあり" : "誤り無し");
    if (viol) uart_printf("  NG トークンの破れ %u 回\n", viol);
    /* まとめて確定したかは、1 ノードに 8 ファイル以上あるときだけ見る(少ないと、まとめる相手が居ない。段階 29.3。書き込みがその場で終わる形(29.5e)では 4 でも足りない)*/
    const int few = (uint32_t)nfiles < 8u * nn_up;
    const int ok = bad_status == 0 && e == 0 && u == 0 && fk == 0 && (few || commits < nops_total) && viol == 0;
    uart_printf("[fsconc] %s\n", !ok ? "不合格" : few ? "合格(まとめて確定したかは、ファイルが少ないので見ていない)" : "合格(まとめて確定した)");
    return ok ? 0 : 1;
}

/* ---- READDIR のクッキー: 読み進める途中で項目を足し・消しても、残った項目を 1 度ずつ全部返す ----
 * n 個の名前を作り、小さい buf(3 項目ほど)で READDIR を続けながら、ページの合間に「まだ読んでいない名前」と
 * 「読み終えた名前」を半々に消し、新しい名前を足す。最初からあって最後まで消さなかった名前は必ず 1 度だけ出ること、
 * 同じ名前が 2 度出ないこと、消した名前は消した後のページに出ないこと。クッキーをまたいで mount し直しても続けられること。 */
int fs_dir_test(uint32_t seed, int n)
{
    if (n > 140) n = 140;
    uart_printf("[fsdir] 種 %u、項目 %d 個\n", seed, n);
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    s_rng = seed ? seed : 1u;
    model_reset(&s_m);
    static vfs_op_t op;
    static char names[400][M_NAME];
    static uint8_t state[400];   /* 0 = 無い、1 = ある(最初から)、2 = 消した、3 = 途中で足した */
    static uint8_t seen[400];
    int total = 0;
    for (int i = 0; i < n; i++) {
        snprintf(names[total], M_NAME, "e%03d_%u", i, rnd() % 1000u);
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_CREATE; op.fh = fh_of_node(&s_m, 0); op.name = names[total]; op.flags = VFS_CF_EXCL;
        if (run_op(&op) != VFS_OK) { uart_printf("  !! CREATE %s\n", names[total]); return -1; }
        state[total] = 1;
        seen[total] = 0;
        total++;
    }
    static uint8_t dbuf[160];
    uint64_t cookie = 0;
    int dup = 0, ghost = 0, pages = 0, remounts = 0;
    for (;;) {
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_READDIR; op.fh = fh_of_node(&s_m, 0); op.off = cookie; op.buf = dbuf; op.len = sizeof(dbuf);
        if (run_op(&op) != VFS_OK) { uart_printf("  !! READDIR %d\n", op.status); return -1; }
        pages++;
        uint64_t used = 0;
        for (uint64_t i = 0; i < op.count; i++) {
            const vfs_dirent_t *e = (const vfs_dirent_t *)(const void *)(dbuf + used);
            used += VFS_DIRENT_SIZE(e->namelen);
            cookie = e->cookie;
            if (e->name[0] == '.') continue;
            int k = -1;
            for (int j = 0; j < total; j++) if (!strcmp(names[j], e->name)) { k = j; break; }
            if (k < 0) continue;
            if (state[k] == 2) ghost++;
            if (seen[k]++) dup++;
        }
        if (op.eof) break;
        /* ページの合間: 1 つ消し、1 つ足す */
        const int victim = (int)(rnd() % (uint32_t)total);
        if (state[victim] == 1 || state[victim] == 3) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_REMOVE; op.fh = fh_of_node(&s_m, 0); op.name = names[victim];
            if (run_op(&op) == VFS_OK) state[victim] = 2;
        }
        if (total < 400) {
            snprintf(names[total], M_NAME, "add%03d", total);
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_CREATE; op.fh = fh_of_node(&s_m, 0); op.name = names[total]; op.flags = VFS_CF_EXCL;
            if (run_op(&op) == VFS_OK) { state[total] = 3; seen[total] = 0; total++; }
        }
        if (pages % 10 == 0) {   /* クッキーを持ったまま mount し直す */
            if (do_unmount() != 0 || do_mount(s_T) != 0) { uart_printf("  !! mount し直し\n"); return -1; }
            remounts++;
        }
    }
    int missing = 0;
    for (int k = 0; k < total; k++) if (state[k] == 1 && !seen[k]) missing++;
    (void)do_unmount();
    const int fk = fsck_vol(s_T, 1, NULL);
    uart_printf("  ページ %d、mount し直し %d 回、最初からあって残った名前の取りこぼし %d、2 度出た %d、消した後に出た %d、fsck %s\n",
                pages, remounts, missing, dup, ghost, fk ? "誤りあり" : "誤り無し");
    const int ok = missing == 0 && dup == 0 && ghost == 0 && fk == 0;
    uart_printf("[fsdir] %s\n", ok ? "合格(クッキーが変わらない)" : "不合格");
    return ok ? 0 : 1;
}

/* ---- NFSv4 の ACL(段階 5、D7): 照合の順・mode の決め直し・mount し直し・chmod で捨てる・消したら返す ---- */
static int acl_access(const vfs_fh_t *fh, const vfs_cred_t *cr, uint32_t want, uint32_t *got)
{
    static vfs_op_t op;
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_ACCESS; op.fh = *fh; op.cred = cr; op.len = want;
    const int r = run_op(&op);
    *got = (uint32_t)op.count;
    return r;
}

static int acl_set(const vfs_fh_t *fh, const vfs_cred_t *cr, vfs_ace_t *a, uint32_t n, vfs_attr_t *attr)
{
    static vfs_op_t op;
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_SETACL; op.fh = *fh; op.cred = cr; op.buf = a; op.len = n;
    const int r = run_op(&op);
    if (attr) *attr = op.attr;
    return r;
}

int fs_acl_test(void)
{
    uart_printf("[fsacl] ACL の照合・mode・mount し直し・chmod・解放\n");
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    model_reset(&s_m);
    int bad = 0;
#define CHK(cond, ...) do { if (!(cond)) { bad++; uart_printf("  NG " __VA_ARGS__); uart_printf("\n"); } } while (0)
    static vfs_op_t op;
    const vfs_fh_t root = fh_of_node(&s_m, 0);
    /* 持ち主 1000:100 のファイル f とディレクトリ d、d/x */
    vfs_fh_t f, d;
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_CREATE; op.fh = root; op.name = "f"; op.flags = VFS_CF_EXCL;
    op.sattr.mask = VFS_SA_MODE | VFS_SA_UID | VFS_SA_GID; op.sattr.mode = 0600; op.sattr.uid = 1000; op.sattr.gid = 100;
    CHK(run_op(&op) == VFS_OK, "CREATE f %d", op.status);
    f = op.out_fh;
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_MKDIR; op.fh = root; op.name = "d";
    op.sattr.mask = VFS_SA_MODE | VFS_SA_UID | VFS_SA_GID; op.sattr.mode = 0755; op.sattr.uid = 1000; op.sattr.gid = 100;
    CHK(run_op(&op) == VFS_OK, "MKDIR d %d", op.status);
    d = op.out_fh;
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_CREATE; op.fh = d; op.name = "x"; op.flags = VFS_CF_EXCL;
    CHK(run_op(&op) == VFS_OK, "CREATE d/x %d", op.status);
    static const vfs_cred_t owner = { 1000, 100, 0, { 0 } }, alice = { 2000, 200, 0, { 0 } }, bob = { 3000, 100, 0, { 0 } },
                            carol = { 4000, 300, 1, { 500 } }, dave = { 5000, 999, 0, { 0 } };
    const uint32_t R = VFS_ACEM_READ_DATA, W = VFS_ACEM_WRITE_DATA, X = VFS_ACEM_EXECUTE;
    vfs_ace_t acl[8] = {
        { VFS_ACE_DENY,  0,              VFS_ACE_WHO_ID,       0, W,     3000 },   /* bob は書けない(GROUP@ より先)*/
        { VFS_ACE_ALLOW, 0,              VFS_ACE_WHO_OWNER,    0, R | W, 0 },
        { VFS_ACE_ALLOW, 0,              VFS_ACE_WHO_ID,       0, R,     2000 },   /* alice は読める */
        { VFS_ACE_ALLOW, VFS_ACEF_GROUP, VFS_ACE_WHO_ID,       0, R | W, 500 },    /* グループ 500 は読み書き */
        { VFS_ACE_ALLOW, VFS_ACEF_GROUP, VFS_ACE_WHO_GROUP,    0, R | W, 0 },
        { VFS_ACE_AUDIT, 0,              VFS_ACE_WHO_EVERYONE, 0, R | W, 0 },      /* 見ない */
        { VFS_ACE_ALLOW, VFS_ACEF_INHERIT_ONLY, VFS_ACE_WHO_EVERYONE, 0, R | W, 0 },   /* 見ない */
        { VFS_ACE_ALLOW, 0,              VFS_ACE_WHO_EVERYONE, 0, 0,     0 },
    };
    vfs_attr_t at;
    CHK(acl_set(&f, &alice, acl, 8, NULL) == VFS_EPERM, "持ち主でない SETACL が EPERM にならない");
    CHK(acl_set(&f, &owner, acl, 8, &at) == VFS_OK, "SETACL");
    CHK(at.has_acl == 1 && (at.mode & 07777u) == 0660u, "mode 0x%x has_acl %u(0x1b0 / 1 のはず)", at.mode, at.has_acl);
    const uint32_t RM = VFS_ACC_READ | VFS_ACC_MODIFY;
    for (int pass = 0; pass < 2; pass++) {   /* 2 回目は mount し直して(ACL のブロックを読み直して)*/
        const struct { const vfs_cred_t *c; uint32_t want; const char *who; } cs[] = {
            { &owner, RM, "持ち主" }, { &alice, VFS_ACC_READ, "alice" }, { &bob, VFS_ACC_READ, "bob" },
            { &carol, RM, "carol" }, { &dave, 0, "dave" },
        };
        for (unsigned i = 0; i < sizeof(cs) / sizeof(cs[0]); i++) {
            uint32_t got = 0;
            const int r = acl_access(&f, cs[i].c, RM, &got);
            CHK(r == VFS_OK && got == cs[i].want, "回 %d: %s の ACCESS %d 0x%x(0x%x のはず)", pass, cs[i].who, r, got, cs[i].want);
        }
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_READ; op.fh = f; op.cred = &dave; op.len = 1; static uint8_t rb[8]; op.buf = rb;
        CHK(run_op(&op) == VFS_EACCES, "回 %d: dave の READ %d(EACCES のはず)", pass, op.status);
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_WRITE; op.fh = f; op.cred = &carol; op.len = 4; op.buf = (void *)"abcd";
        CHK(run_op(&op) == VFS_OK, "回 %d: carol の WRITE %d", pass, op.status);
        if (pass == 0) CHK(do_unmount() == 0 && do_mount(s_T) == 0, "mount し直し");
    }
    /* 読み戻し */
    static vfs_ace_t back[VFS_ACL_MAX];
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_GETACL; op.fh = f; op.buf = back; op.len = VFS_ACL_MAX;
    CHK(run_op(&op) == VFS_OK && op.count == 8 && memcmp(back, acl, sizeof(acl)) == 0, "GETACL %d 数 %llu", op.status,
        (unsigned long long)op.count);
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_GETACL; op.fh = f; op.buf = back; op.len = 3;
    CHK(run_op(&op) == VFS_ERANGE, "入らない GETACL %d(ERANGE のはず)", op.status);
    /* ディレクトリ: alice だけ x を拒む */
    vfs_ace_t dacl[3] = {
        { VFS_ACE_DENY,  0, VFS_ACE_WHO_ID,       0, X,         2000 },
        { VFS_ACE_ALLOW, 0, VFS_ACE_WHO_OWNER,    0, R | W | X, 0 },
        { VFS_ACE_ALLOW, 0, VFS_ACE_WHO_EVERYONE, 0, R | X,     0 },
    };
    CHK(acl_set(&d, &owner, dacl, 3, &at) == VFS_OK && (at.mode & 0777u) == 0755u, "ディレクトリの SETACL mode 0x%x", at.mode);
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_LOOKUP; op.fh = d; op.name = "x"; op.cred = &alice;
    CHK(run_op(&op) == VFS_EACCES, "alice の LOOKUP %d(EACCES のはず)", op.status);
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_LOOKUP; op.fh = d; op.name = "x"; op.cred = &bob;
    CHK(run_op(&op) == VFS_OK, "bob の LOOKUP %d", op.status);
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_CREATE; op.fh = d; op.name = "y"; op.cred = &bob; op.flags = VFS_CF_EXCL;
    CHK(run_op(&op) == VFS_EACCES, "bob の CREATE %d(EACCES のはず)", op.status);
    /* 上限 */
    static vfs_ace_t many[VFS_ACL_MAX + 1u];
    for (uint32_t i = 0; i <= VFS_ACL_MAX; i++) { many[i] = acl[2]; many[i].id = 10000u + i; }
    CHK(acl_set(&d, &owner, many, VFS_ACL_MAX + 1u, NULL) == VFS_E2BIG, "上限を超えた SETACL が E2BIG にならない");
    CHK(acl_set(&d, &owner, many, VFS_ACL_MAX, &at) == VFS_OK, "上限の SETACL");
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_GETACL; op.fh = d; op.buf = back; op.len = VFS_ACL_MAX;
    CHK(run_op(&op) == VFS_OK && op.count == VFS_ACL_MAX && back[VFS_ACL_MAX - 1u].id == 10000u + VFS_ACL_MAX - 1u, "上限の GETACL");
    /* chmod で捨てる */
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_SETATTR; op.fh = f; op.cred = &owner; op.sattr.mask = VFS_SA_MODE; op.sattr.mode = 0644;
    CHK(run_op(&op) == VFS_OK && op.attr.has_acl == 0, "chmod %d has_acl %u", op.status, op.attr.has_acl);
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_GETACL; op.fh = f; op.buf = back; op.len = VFS_ACL_MAX;
    CHK(run_op(&op) == VFS_ENODATA, "chmod の後の GETACL %d(ENODATA のはず)", op.status);
    uint32_t got = 0;
    CHK(acl_access(&f, &dave, RM, &got) == VFS_OK && got == VFS_ACC_READ, "chmod の後の dave 0x%x(mode で読める)", got);
    /* 継承(段階 9): e に受け継ぐ ACE を置き、e/g(ファイル)・e/h(ディレクトリ)・e/h/z(孫のファイル)が受け継ぐ形 */
    {
        const uint8_t FI = VFS_ACEF_FILE_INHERIT, DI = VFS_ACEF_DIR_INHERIT, NP = VFS_ACEF_NO_PROPAGATE,
                      IO = VFS_ACEF_INHERIT_ONLY, IH = VFS_ACEF_INHERITED;
        vfs_ace_t pacl[4] = {
            { VFS_ACE_ALLOW, FI,           VFS_ACE_WHO_OWNER,    0, R | W,     0 },
            { VFS_ACE_ALLOW, DI,           VFS_ACE_WHO_EVERYONE, 0, R | X,     0 },
            { VFS_ACE_ALLOW, 0,            VFS_ACE_WHO_OWNER,    0, R | W | X, 0 },   /* 受け継がない */
            { VFS_ACE_ALLOW, FI | DI | NP, VFS_ACE_WHO_ID,       0, R,         2000 },
        };
        const vfs_ace_t want_g[2] = {
            { VFS_ACE_ALLOW, IH, VFS_ACE_WHO_OWNER, 0, R | W, 0 },
            { VFS_ACE_ALLOW, IH, VFS_ACE_WHO_ID,    0, R,     2000 },
        };
        const vfs_ace_t want_h[3] = {
            { VFS_ACE_ALLOW, (uint8_t)(FI | IO | IH), VFS_ACE_WHO_OWNER,    0, R | W, 0 },
            { VFS_ACE_ALLOW, (uint8_t)(DI | IH),      VFS_ACE_WHO_EVERYONE, 0, R | X, 0 },
            { VFS_ACE_ALLOW, IH,                      VFS_ACE_WHO_ID,       0, R,     2000 },
        };
        const vfs_ace_t want_z[1] = { { VFS_ACE_ALLOW, IH, VFS_ACE_WHO_OWNER, 0, R | W, 0 } };
        vfs_fh_t e, g, h, z;
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_MKDIR; op.fh = root; op.name = "e";
        op.sattr.mask = VFS_SA_MODE | VFS_SA_UID | VFS_SA_GID; op.sattr.mode = 0755; op.sattr.uid = 1000; op.sattr.gid = 100;
        CHK(run_op(&op) == VFS_OK, "MKDIR e %d", op.status);
        e = op.out_fh;
        CHK(acl_set(&e, &owner, pacl, 4, NULL) == VFS_OK, "e の SETACL");
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_CREATE; op.fh = e; op.name = "g"; op.flags = VFS_CF_EXCL; op.cred = &owner;
        op.sattr.mask = VFS_SA_MODE; op.sattr.mode = 0666;
        CHK(run_op(&op) == VFS_OK && op.attr.has_acl && (op.attr.mode & 0777u) == 0600u, "CREATE e/g %d acl %u mode 0%o",
            op.status, op.attr.has_acl, op.attr.mode);
        g = op.out_fh;
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_MKDIR; op.fh = e; op.name = "h"; op.cred = &owner;
        CHK(run_op(&op) == VFS_OK && (op.attr.mode & 0777u) == 0555u, "MKDIR e/h %d mode 0%o", op.status, op.attr.mode);
        h = op.out_fh;
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_CREATE; op.fh = h; op.name = "z"; op.flags = VFS_CF_EXCL;
        CHK(run_op(&op) == VFS_OK, "CREATE e/h/z %d", op.status);
        z = op.out_fh;
        const struct { const vfs_fh_t *fh; const vfs_ace_t *w; uint32_t n; const char *nm; } cs[] = {
            { &g, want_g, 2, "e/g" }, { &h, want_h, 3, "e/h" }, { &z, want_z, 1, "e/h/z" },
        };
        for (unsigned i = 0; i < 3; i++) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_GETACL; op.fh = *cs[i].fh; op.buf = back; op.len = VFS_ACL_MAX;
            CHK(run_op(&op) == VFS_OK && op.count == cs[i].n && memcmp(back, cs[i].w, cs[i].n * sizeof(vfs_ace_t)) == 0,
                "%s の受け継いだ ACL %d 数 %llu", cs[i].nm, op.status, (unsigned long long)op.count);
        }
        /* 受け継ぐものの無い親(d は ACL を持つが継承の旗が無い)の子は ACL を持たない */
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_CREATE; op.fh = d; op.name = "w"; op.flags = VFS_CF_EXCL;
        CHK(run_op(&op) == VFS_OK && op.attr.has_acl == 0, "CREATE d/w %d acl %u", op.status, op.attr.has_acl);
    }
    /* ストリームのディレクトリ(段階 9、VFS_OP_STREAMDIR): 作る・名前は大小文字を区別しない・捨てる・元を消すと reap が片付ける */
    {
        vfs_fh_t s, t, sd, st;
        for (int k = 0; k < 2; k++) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_CREATE; op.fh = root; op.name = k ? "t" : "s"; op.flags = VFS_CF_EXCL;
            op.sattr.mask = VFS_SA_MODE | VFS_SA_UID | VFS_SA_GID; op.sattr.mode = 0644; op.sattr.uid = 1000; op.sattr.gid = 100;
            CHK(run_op(&op) == VFS_OK, "CREATE %s %d", k ? "t" : "s", op.status);
            if (k) t = op.out_fh; else s = op.out_fh;
        }
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_STREAMDIR; op.fh = s;
        CHK(run_op(&op) == VFS_ENOENT, "無いストリームのディレクトリ %d(ENOENT のはず)", op.status);
        for (int k = 0; k < 2; k++) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_STREAMDIR; op.fh = k ? t : s; op.flags = VFS_SD_CREATE;
            CHK(run_op(&op) == VFS_OK && op.attr.type == VFS_DIR && op.attr.uid == 1000u, "STREAMDIR 作る %d", op.status);
            if (k) st = op.out_fh; else sd = op.out_fh;
        }
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_STREAMDIR; op.fh = s;
        CHK(run_op(&op) == VFS_OK && op.out_fh.ino == sd.ino && op.dir_attr.ino == s.ino, "STREAMDIR 引き直し %d", op.status);
        for (int k = 0; k < 2; k++) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_CREATE; op.fh = k ? st : sd; op.name = "Alpha"; op.flags = VFS_CF_EXCL; op.cred = &alice;
            CHK(run_op(&op) == VFS_OK, "ストリーム Alpha を作る %d", op.status);
        }
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_CREATE; op.fh = sd; op.name = "ALPHA"; op.flags = VFS_CF_EXCL;
        CHK(run_op(&op) == VFS_EEXIST, "大小文字だけ違うストリーム %d(EEXIST のはず)", op.status);
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_LOOKUP; op.fh = sd; op.name = "aLPHA";
        CHK(run_op(&op) == VFS_OK, "大小文字を変えた LOOKUP %d", op.status);
        const vfs_fh_t sa = op.out_fh;
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_WRITE; op.fh = sa; op.len = 4; op.buf = (void *)"strm";
        CHK(run_op(&op) == VFS_OK, "ストリームに書く %d", op.status);
        /* t: 捨てる(上書きの形)→ 無くなる */
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_STREAMDIR; op.fh = t; op.flags = VFS_SD_DROP;
        CHK(run_op(&op) == VFS_OK, "STREAMDIR 捨てる %d", op.status);
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_STREAMDIR; op.fh = t;
        CHK(run_op(&op) == VFS_ENOENT, "捨てた後 %d(ENOENT のはず)", op.status);
        /* s: 元を消す(reap がストリームのディレクトリと中身も返す)*/
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_REMOVE; op.fh = root; op.name = "s";
        CHK(run_op(&op) == VFS_OK, "REMOVE s %d", op.status);
    }
    /* 置き直してから消す(reap で返す)。d の ACL は残して fsck に見せる */
    CHK(acl_set(&f, &owner, acl, 2, NULL) == VFS_OK, "置き直し");
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_REMOVE; op.fh = root; op.name = "f";
    CHK(run_op(&op) == VFS_OK, "REMOVE f %d", op.status);
    const int u = do_unmount();
    fs_fsck_t fr;
    const int fk = fsck_vol(s_T, 1, &fr);
    CHK(u == 0 && fk == 0, "unmount %d fsck %d", u, fk);
#undef CHK
    uart_printf("[fsacl] %s\n", bad == 0 ? "合格" : "不合格");
    return bad == 0 ? 0 : 1;
}

/* ---- 版と機能の旗(版 4、段階 16.2): スーパーブロックを書き換えて、断る / 許すを見る ---- */
extern int fs_sync_read(const blk_ops_t *ops, blk_vol_t vol, uint64_t blkno, void *blk);
extern int fs_sync_write(const blk_ops_t *ops, blk_vol_t vol, uint64_t blkno, const void *blk);
static int sb_patch(blk_vol_t v, const fs_sb_t *base, void (*fn)(fs_sb_t *))
{
    static uint8_t b[FS_BLOCK];
    memset(b, 0, sizeof(b));
    memcpy(b, base, sizeof(*base));
    if (fn) fn((fs_sb_t *)(void *)b);
    const uint64_t last = FS_SB2_BLK;
    fs_hdr_seal(0, b, FS_MAGIC_SB, 0, base->h.gen, 0);
    if (fs_sync_write(blk_emul_ops(), v, 0, b) != 0) return -1;
    fs_hdr_seal(0, b, FS_MAGIC_SB, last, base->h.gen, 0);
    return fs_sync_write(blk_emul_ops(), v, last, b);
}
static int sb_get(blk_vol_t v, fs_sb_t *out)
{
    static uint8_t b[FS_BLOCK];
    if (fs_sync_read(blk_emul_ops(), v, 0, b) != 0 || fs_hdr_check(0, b, FS_MAGIC_SB, 0) != 0) return -1;
    memcpy(out, b, sizeof(*out));
    return 0;
}
static void fp_incompat(fs_sb_t *s) { s->feat_incompat |= 1ull << 63; }
static void fp_ro(fs_sb_t *s) { s->feat_ro_compat |= 1ull << 63; }
static void fp_compat(fs_sb_t *s) { s->feat_compat |= 1ull << 63; }
static void fp_ver(fs_sb_t *s) { s->version = 3u; }
static void fp_draft(fs_sb_t *s) { s->draft = FS_DRAFT + 1u; }
static void fp_cfver(fs_sb_t *s) { s->feat_incompat |= FS_INCOMPAT_CASEFOLD; s->casefold_ver = FS_CASEFOLD_VER + 1u; }
static void fp_sets(fs_sb_t *sb) { sb->nsets = 0; }
static void fp_lanes(fs_sb_t *sb) { sb->nlanes = FS_LANES_MAX + 1u; }
static void fp_jnl(fs_sb_t *sb) { sb->jnl[1].start = sb->nblocks - 1u; }
static void fp_seed(fs_sb_t *s) { s->crc_seed ^= 1u; }

int fs_feat_test(void)
{
    static const struct { const char *name; void (*fn)(fs_sb_t *); int mount, fsck; } C[] = {
        { "書き換えない(陰性)", NULL, 0, 0 },
        { "知らない incompat", fp_incompat, VFS_EINVAL, -1 },
        { "知らない ro_compat", fp_ro, VFS_EROFS, -1 },
        { "知らない compat", fp_compat, 0, 0 },
        { "版 3", fp_ver, VFS_EINVAL, -1 },
        { "違う下書き", fp_draft, VFS_EINVAL, -1 },
        { "対応表の版が違う", fp_cfver, VFS_EINVAL, -1 },
        { "crc_seed が違う", fp_seed, VFS_EIO, 1 },
        { "組の数が 0", fp_sets, VFS_EIO, -1 },
        { "レーンの数が多い", fp_lanes, VFS_EIO, -1 },
        { "ジャーナルが範囲の外", fp_jnl, VFS_EIO, -1 },
    };
    int bad = 0;
    for (unsigned i = 0; i < sizeof(C) / sizeof(C[0]); i++) {
        fs_sb_t base, want, got;
        if (vols_fresh(64) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || sb_get(s_T, &base) != 0 ||
            sb_patch(s_T, &base, C[i].fn) != 0 || sb_get(s_T, &want) != 0) { uart_printf("  NG %s: 用意できない\n", C[i].name); bad++; continue; }
        fs_fsck_t fr;
        const int fk = fsck_vol(s_T, 1, &fr);
        if (blk_emul_wl_start(s_T) != 0) { bad++; continue; }
        int m = do_mount(s_T);
        if (m < 0) m = -m;
        int same = 1;
        if (m == 0) (void)do_unmount();
        else {
            ufs_abandon(0);
            same = blk_emul_wl_count() == 0;   /* 断ったボリュームには何も書かない */
        }
        blk_emul_wl_stop();
        const int keep = sb_get(s_T, &got) == 0 && got.feat_compat == want.feat_compat && got.feat_incompat == want.feat_incompat &&
                         got.feat_ro_compat == want.feat_ro_compat && got.crc_seed == want.crc_seed;
        const int ok = m == C[i].mount && fk == C[i].fsck && same && keep;
        uart_printf("  %s %s: mount %d(はず %d)、fsck %d(はず %d)、断った後の書き込み %s、旗が残る %d\n", ok ? "OK" : "NG", C[i].name, m,
                    C[i].mount, fk, C[i].fsck, same ? "無し" : "あり", keep);
        if (!ok) bad++;
    }
    /* 知らない ro_compat でも、読み出し専用(スナップショット)なら mount できる。知らない incompat は読み出し専用でも断る */
    for (int k = 0; k < 2; k++) {
        fs_sb_t base;
        ufs_fs_t sid = 0;
        int m = -1;
        if (vols_fresh(64) == 0 && fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) == 0 && fs_mkfs(blk_emul_ops(), s_R, &s_mkopt) == 0 &&
            sb_get(s_R, &base) == 0 && sb_patch(s_R, &base, k ? fp_incompat : fp_ro) == 0 && do_mount(s_T) == 0) {
            s_done = 0;
            s_status = -999;
            m = ufs_mount_snap(s_R, 0, "feat", base.fsid, &sid, blk_cb, NULL);
            if (m == 0) m = wait_done(30000) == 0 ? s_status : -2;
            if (m == 0) {
                s_done = 0;
                if (ufs_unmount_ex(sid, blk_cb, NULL) != 0 || wait_done(30000) != 0) m = -3;
            } else if (sid) ufs_abandon(sid);
            (void)do_unmount();
        }
        if (m == -VFS_EINVAL) m = VFS_EINVAL;
        const int want = k ? VFS_EINVAL : 0;
        uart_printf("  %s %s を読み出し専用で: mount %d(はず %d)\n", m == want ? "OK" : "NG", k ? "知らない incompat" : "知らない ro_compat", m, want);
        if (m != want) bad++;
    }
    uart_printf("[fsfeat] %s\n", bad == 0 ? "合格" : "不合格");
    return bad == 0 ? 0 : 1;
}

/* ---- レーン(版 4、段階 16.2 の区切り 2)----
 * fslane <ファイル> 0: 1 つのディレクトリにファイルを作り、番号の散り方・葉の詰まり具合・fsck を見る。陰性対照として、
 *   レーンの次の番号を戻したボリュームを fsck が見つけること。
 * fslane <ファイル> 1: (fs nodes でノードの数を変えてから)同じボリュームを mount し、覚えたハンドルと名前で全部引けること、
 *   新しく作った番号が前のものと重ならないこと */
#define LANE_MAX 4000
static vfs_fh_t s_lane_fh[LANE_MAX + 200];
static int s_lane_n;
static vfs_fh_t s_lane_dir;
static int lane_create(const vfs_fh_t *dir, const char *name, int mkdir, vfs_fh_t *out)
{
    vfs_op_t op;
    memset(&op, 0, sizeof(op));
    op.type = mkdir ? VFS_OP_MKDIR : VFS_OP_CREATE;
    op.fh = *dir;
    op.name = name;
    op.flags = VFS_CF_EXCL;
    const int r = run_op(&op);
    if (r == VFS_OK) *out = op.out_fh;
    return r;
}
int fs_lane_test(int nfiles, int phase)
{
    int bad = 0;
    char nm[32];
    if (nfiles > LANE_MAX) nfiles = LANE_MAX;
    if (phase == 0) {
        if (vols_fresh(64) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0) return -1;
        s_lane_n = 0;
    }
    if (do_mount(s_T) != 0) { uart_printf("  NG mount\n[fslane] 不合格\n"); return -1; }
    if (phase == 0) {
        vfs_fh_t root;
        (void)vfs_root(0, &root);
        if (lane_create(&root, "d", 1, &s_lane_dir) != VFS_OK) bad++;
        for (int i = 0; i < nfiles && !bad; i++) {
            snprintf(nm, sizeof(nm), "file%05d", i);
            if (lane_create(&s_lane_dir, nm, 0, &s_lane_fh[i]) != VFS_OK) { uart_printf("  NG 作成 %d\n", i); bad++; }
            else s_lane_n++;
        }
    } else {
        for (int i = 0; i < s_lane_n && bad < 3; i++) {
            vfs_op_t op;
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_GETATTR;
            op.fh = s_lane_fh[i];
            const int g = run_op(&op);
            memset(&op, 0, sizeof(op));
            snprintf(nm, sizeof(nm), "file%05d", i);
            op.type = VFS_OP_LOOKUP;
            op.fh = s_lane_dir;
            op.name = nm;
            const int l = run_op(&op);
            if (g != VFS_OK || l != VFS_OK || op.out_fh.ino != s_lane_fh[i].ino || op.out_fh.gen != s_lane_fh[i].gen) {
                uart_printf("  NG %s: GETATTR %d LOOKUP %d\n", nm, g, l);
                bad++;
            }
        }
        const int old = s_lane_n;
        static int s_run;   /* 流すたびに別の名前 */
        s_run++;
        for (int i = 0; i < 100 && !bad; i++) {
            snprintf(nm, sizeof(nm), "new%d_%d", s_run, i);
            if (lane_create(&s_lane_dir, nm, 0, &s_lane_fh[s_lane_n]) != VFS_OK) { bad++; break; }
            for (int k = 0; k < s_lane_n; k++) if (s_lane_fh[k].ino == s_lane_fh[s_lane_n].ino) { uart_printf("  NG 番号が重なる\n"); bad++; }
            s_lane_n++;
            if (s_lane_n >= LANE_MAX + 200) break;
        }
        s_lane_n = old;
    }
    {   /* レーンの外の番号のハンドルは断る */
        vfs_op_t op;
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_GETATTR;
        op.fh = s_lane_fh[0];
        op.fh.ino |= 1ull << 63;
        if (run_op(&op) != VFS_ESTALE) { uart_printf("  NG レーンの外の番号: %d\n", op.status); bad++; }
    }
    uint32_t cnt[FS_LANES_MAX] = { 0 }, used = 0, mx = 0;
    for (int i = 0; i < s_lane_n; i++) cnt[fs_ino_lane(s_lane_fh[i].ino) % FS_LANES_MAX]++;
    for (uint32_t l = 0; l < FS_LANES_MAX; l++) { used += cnt[l] != 0; if (cnt[l] > mx) mx = cnt[l]; }
    if (do_unmount() != 0) bad++;
    fs_fsck_t fr;
    if (fsck_vol(s_T, 1, &fr) != 0) bad++;
    const uint32_t fill = fr.ino_leaves ? (uint32_t)(fr.inodes * 100u / (fr.ino_leaves * fs_bt_leaf_cap(sizeof(fs_inode_t)))) : 0u;
    uart_printf("  ノード %u: inode %u 個、レーン %u 本(1 本に最大 %u 個)、葉 %llu 枚、詰まり具合 %u %%\n", fs_node_cfg_count(), fr.inodes, used,
                mx, (unsigned long long)fr.ino_leaves, fill);
    if (used < 8u || (nfiles >= 1000 && fill < (g_fs_part_shake ? 75u : 85u))) { uart_printf("  NG 散り方 / 詰まり具合\n"); bad++; }
    if (phase == 0 && !bad) {
        /* 陰性対照: 次の番号を 1 に戻すと fsck が見つける(直して戻す)*/
        static uint8_t b[FS_BLOCK], keep[FS_BLOCK];
        fs_sb_t sb;
        const uint32_t l = fs_ino_lane(s_lane_fh[0].ino);
        fs_fsck_t f2;
        int r = sb_get(s_T, &sb);
        const uint64_t blk = sb.lown_start + l;
        r |= fs_sync_read(blk_emul_ops(), s_T, blk, b);
        memcpy(keep, b, sizeof(b));
        ((fs_lown_t *)(void *)b)->next_seq = 1;
        fs_hdr_seal(sb.crc_seed, b, FS_MAGIC_LOWN, blk, ((fs_hdr_t *)(void *)b)->gen, 0);
        r |= fs_sync_write(blk_emul_ops(), s_T, blk, b);
        const int neg = fsck_vol(s_T, 1, &f2);
        r |= fs_sync_write(blk_emul_ops(), s_T, blk, keep);
        const int back = fsck_vol(s_T, 1, &f2);
        if (r != 0 || neg != 1 || back != 0) { uart_printf("  NG 陰性対照: %d / 戻した後 %d\n", neg, back); bad++; }
        else uart_printf("  陰性対照: 次の番号を戻すと fsck が見つけた\n");
    }
    uart_printf("[fslane] %s\n", bad == 0 ? "合格" : "不合格");
    return bad == 0 ? 0 : 1;
}

/* ---- 可変長の名前と inode に置く extent(版 4、段階 16.2 の区切り 4)----
 * fsname <種> <回>: 1 つのディレクトリで、長さ 1〜255 の名前を作る・消す・改名する(葉が何度も分かれ、縮む)。覚えた一覧と
 *   READDIR・LOOKUP を比べる。陰性対照: 葉の名前の位置を 1 つずらすと fsck が見つける。
 * fsext <種> <回>: 1 つのファイルに小さい書き・穴あけ・切り詰め・割り当てを混ぜ、extent が 10 個の境を何度も行き来する。
 *   覚えた中身と比べる */
#define NM_MAX 2000
static char s_nm[NM_MAX][256];
static uint64_t s_nm_ino[NM_MAX];
static int s_nm_n;
static uint32_t nm_serial;
static void nm_make(char *out)   /* 重ならない名前。長さは短いものと長いものを混ぜる */
{
    char id[12];
    const int il = snprintf(id, sizeof(id), "%x", nm_serial++);
    const uint32_t k = rnd() % 10u;
    uint32_t len = k < 6u ? 8u + rnd() % 24u : k < 9u ? 1u + rnd() % 100u : 200u + rnd() % 56u;
    if (len < (uint32_t)il) len = (uint32_t)il;
    memcpy(out, id, (size_t)il);
    for (uint32_t i = (uint32_t)il; i < len; i++) out[i] = (char)('g' + rnd() % 20u);
    out[len] = 0;
}
static int nm_check(const vfs_fh_t *dir)
{
    static uint8_t buf[8192];
    static uint8_t seen[NM_MAX];
    memset(seen, 0, sizeof(seen));
    uint64_t ck = 0;
    int cnt = 0, bad = 0;
    for (int guard = 0; guard < 4000; guard++) {
        vfs_op_t op;
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_READDIR;
        op.fh = *dir;
        op.off = ck;
        op.buf = buf;
        op.len = sizeof(buf);
        if (run_op(&op) != VFS_OK) return 1;
        const uint8_t *p = buf;
        for (uint64_t i = 0; i < op.count; i++) {
            const vfs_dirent_t *e = (const vfs_dirent_t *)(const void *)p;
            p += VFS_DIRENT_SIZE(e->namelen);
            ck = e->cookie;
            if (e->namelen <= 2 && e->name[0] == '.') continue;
            int f = -1;
            for (int k = 0; k < s_nm_n; k++) if (s_nm_ino[k] == e->ino) { f = k; break; }
            if (f < 0 || seen[f] || strlen(s_nm[f]) != e->namelen || memcmp(s_nm[f], e->name, e->namelen)) { bad++; continue; }
            seen[f] = 1;
            cnt++;
        }
        if (op.eof) break;
    }
    if (bad || cnt != s_nm_n) { uart_printf("  NG 一覧: %d 個(覚えたのは %d 個)、違い %d\n", cnt, s_nm_n, bad); return 1; }
    for (int k = 0; k < s_nm_n; k += 7) {
        vfs_op_t op;
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_LOOKUP;
        op.fh = *dir;
        op.name = s_nm[k];
        if (run_op(&op) != VFS_OK || op.out_fh.ino != s_nm_ino[k]) { uart_printf("  NG LOOKUP %s\n", s_nm[k]); return 1; }
    }
    return 0;
}
int fs_name_test(uint32_t seed, int rounds)
{
    vfs_fh_t root, dir, fh;
    fs_fsck_t fr;
    int bad = 0;
    s_rng = seed ? seed : 1u;
    s_nm_n = 0;
    nm_serial = 0;
    uart_printf("[fsname] 種 %u、%d 回\n", seed, rounds);
    if (vols_fresh(64) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    (void)vfs_root(0, &root);
    if (lane_create(&root, "d", 1, &dir) != VFS_OK) return -1;
    uint64_t peak = 0;
    for (int i = 0; i < rounds && !bad; i++) {
        const int grow = (i / 1500) % 2 == 0;   /* 増やす時期と減らす時期 */
        const uint32_t r = rnd() % 100u;
        vfs_op_t op;
        memset(&op, 0, sizeof(op));
        if (s_nm_n == 0 || (r < (grow ? 75u : 15u) && s_nm_n < NM_MAX)) {
            nm_make(s_nm[s_nm_n]);
            if (lane_create(&dir, s_nm[s_nm_n], 0, &fh) != VFS_OK) { uart_printf("  NG 作成 %d\n", i); bad++; break; }
            s_nm_ino[s_nm_n++] = fh.ino;
        } else if (r < 85u) {
            const int k = (int)(rnd() % (uint32_t)s_nm_n);
            op.type = VFS_OP_REMOVE;
            op.fh = dir;
            op.name = s_nm[k];
            if (run_op(&op) != VFS_OK) { uart_printf("  NG 削除 %d: %d\n", i, op.status); bad++; break; }
            s_nm_n--;
            memcpy(s_nm[k], s_nm[s_nm_n], 256);
            s_nm_ino[k] = s_nm_ino[s_nm_n];
        } else {
            const int k = (int)(rnd() % (uint32_t)s_nm_n);
            char nn[256];
            nm_make(nn);
            op.type = VFS_OP_RENAME;
            op.fh = op.fh2 = dir;
            op.name = s_nm[k];
            op.name2 = nn;
            if (run_op(&op) != VFS_OK) { uart_printf("  NG 改名 %d: %d\n", i, op.status); bad++; break; }
            memcpy(s_nm[k], nn, 256);
        }
        if ((uint64_t)s_nm_n > peak) peak = (uint64_t)s_nm_n;
        if (i % 1000 == 999) bad += nm_check(&dir);
    }
    if (do_unmount() != 0) bad++;
    if (fsck_vol(s_T, 1, &fr) != 0) bad++;
    uint64_t bytes = 0;
    for (int k = 0; k < s_nm_n; k++) bytes += 20u + strlen(s_nm[k]);
    uart_printf("  最大 %llu 個、終わり %d 個、葉 %llu 枚、詰まり具合 %llu %%(固定長なら %d 枚以上)\n", (unsigned long long)peak, s_nm_n,
                (unsigned long long)fr.dir_leaves, (unsigned long long)(fr.dir_leaves ? bytes * 100u / (fr.dir_leaves * 4048u) : 0), (s_nm_n + 13) / 14);
    if (do_mount(s_T) != 0) return -1;
    bad += nm_check(&dir);
    if (do_unmount() != 0) bad++;
    /* 陰性対照: 葉を 1 枚探して、最初の項目の名前の位置を 1 ずらす */
    static uint8_t b[FS_BLOCK], keep[FS_BLOCK];
    fs_sb_t sb;
    int neg = -1;
    if (sb_get(s_T, &sb) == 0) {
        const uint64_t nt = blk_emul_touched(s_T);   /* まばらなボリュームは触った所だけを見る */
        for (uint64_t i = 1; i < (nt ? nt : sb.nblocks); i++) {
            const uint64_t x = nt ? blk_emul_touched_at(s_T, i) : i;
            if (fs_sync_read(blk_emul_ops(), s_T, x, b) != 0) continue;
            fs_btn_t *n = (fs_btn_t *)(void *)b;
            if (n->h.magic != FS_MAGIC_BT_LEAF || n->tree != FS_TREE_DIR || n->nkeys < 3 || fs_hdr_check(sb.crc_seed, b, FS_MAGIC_BT_LEAF, x) != 0) continue;
            memcpy(keep, b, sizeof(b));
            ((fs_dslot_t *)(void *)(b + FS_BT_HDR + FS_BT_KEY))->off++;
            fs_hdr_seal(sb.crc_seed, b, FS_MAGIC_BT_LEAF, x, n->h.gen, n->h.owner);
            (void)fs_sync_write(blk_emul_ops(), s_T, x, b);
            fs_fsck_t f2;
            neg = fsck_vol(s_T, 1, &f2);
            (void)fs_sync_write(blk_emul_ops(), s_T, x, keep);
            if (neg == 1) break;   /* 0 = 解放済みの古い葉だった: 次を探す */
        }
    }
    if (neg != 1) { uart_printf("  NG 陰性対照: 名前の位置のずれを fsck が見つけない(%d)\n", neg); bad++; }
    else uart_printf("  陰性対照: 名前の位置をずらすと fsck が見つけた\n");
    uart_printf("[fsname] %s\n", bad == 0 ? "合格" : "不合格");
    return bad == 0 ? 0 : 1;
}

#define EX_BLKS 48u
int fs_ext_test(uint32_t seed, int rounds)
{
    static uint8_t sh[EX_BLKS * 4096u], buf[EX_BLKS * 4096u];
    vfs_fh_t root, fh;
    fs_fsck_t fr;
    uint64_t size = 0;
    int bad = 0, cross = 0, was_tree = 0, mxi = 0;
    s_rng = seed ? seed : 1u;
    memset(sh, 0, sizeof(sh));
    uart_printf("[fsext] 種 %u、%d 回\n", seed, rounds);
    if (vols_fresh(64) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    (void)vfs_root(0, &root);
    if (lane_create(&root, "f", 0, &fh) != VFS_OK) return -1;
    for (int i = 0; i < rounds && !bad; i++) {
        vfs_op_t op;
        memset(&op, 0, sizeof(op));
        op.fh = fh;
        const uint32_t r = rnd() % 100u, b0 = rnd() % EX_BLKS, nb = 1u + rnd() % 3u;
        uint64_t off = (uint64_t)b0 * 4096u, len = (uint64_t)nb * 4096u;
        if (rnd() & 1u) { off += rnd() % 4096u; len = 1u + rnd() % 6000u; }
        if (off + len > sizeof(sh)) len = sizeof(sh) - off;
        const int fill = (i / 200) % 2 == 0;   /* 増やす時期と減らす時期 */
        if (r < (fill ? 60u : 15u)) {
            op.type = VFS_OP_WRITE;
            op.off = off;
            op.len = len;
            for (uint64_t x = 0; x < len; x++) buf[x] = (uint8_t)rnd();
            op.buf = buf;
            if (run_op(&op) != VFS_OK) bad++;
            memcpy(sh + off, buf, len);
            if (off + len > size) size = off + len;
        } else if (r < 80u) {
            op.type = VFS_OP_PUNCH;
            op.off = off;
            op.len = len;
            if (run_op(&op) != VFS_OK) bad++;
            if (off < size) memset(sh + off, 0, (size_t)(off + len > size ? size - off : len));
        } else if (r < (fill ? 82u : 92u)) {
            op.type = VFS_OP_SETATTR;
            op.sattr.mask = VFS_SA_SIZE;
            op.sattr.size = rnd() % sizeof(sh);
            if (run_op(&op) != VFS_OK) bad++;
            if (op.sattr.size < size) memset(sh + op.sattr.size, 0, (size_t)(size - op.sattr.size));
            size = op.sattr.size;
        } else {
            op.type = VFS_OP_ALLOCATE;
            op.off = off;
            op.len = len;
            if (run_op(&op) != VFS_OK) bad++;
            if (off + len > size) size = off + len;
        }
        if (bad) { uart_printf("  NG 操作 %d: %d\n", i, op.status); break; }
        if (size) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_READ;
            op.fh = fh;
            op.len = size;
            op.buf = buf;
            if (run_op(&op) != VFS_OK || op.count != size || memcmp(buf, sh, (size_t)size)) { uart_printf("  NG 中身が違う(操作 %d、大きさ %llu、読めた %llu)\n", i, (unsigned long long)size, (unsigned long long)op.count); bad++; }
        }
        /* 根の場所を見て、境を越えた回数を数える(1 ノードのときだけキャッシュを直に見る)*/
        if (fs_node_cfg_count() == 1u) {
            fs_t *fs = &g_fs[0];
            fs_inode_t *ip;
            uint32_t icb;
            if (fs_iget(fs, fh.ino, &ip, &icb, NULL) == 0) {
                if ((ip->root != 0) != was_tree) { cross++; was_tree = ip->root != 0; }
                if (ip->root == 0 && ip->inl.n > mxi) mxi = ip->inl.n;
            }
        }
        if (i % 400 == 399) { if (do_unmount() != 0 || fsck_vol(s_T, 1, &fr) != 0 || do_mount(s_T) != 0) { bad++; break; } }
    }
    if (do_unmount() != 0) bad++;
    if (fsck_vol(s_T, 1, &fr) != 0) bad++;
    uart_printf("  inode の中と木を %d 回行き来した(中の最大 %d 個)\n", cross, mxi);
    if (fs_node_cfg_count() == 1u && rounds >= 1000 && (cross < 2 || mxi != (int)FS_INL_EXTS)) { uart_printf("  NG 境を越えていない\n"); bad++; }
    uart_printf("[fsext] %s\n", bad == 0 ? "合格" : "不合格");
    return bad == 0 ? 0 : 1;
}

/* ---- 消しかけの木(版 4、段階 16.2 の区切り 3)----
 * fsorph [ファイル]: ① mount で読むメタデータがファイルの数で増えない ② 片付けを止めたまま一覧(256)より多く消し、その像を
 * 別のボリュームで mount すると全部片付く ③ 元のボリュームでも mount し直さずに全部片付く ④ 陰性対照: 木に入れないと fsck が
 * 見つける */
extern uint32_t g_fs_test_noorph, g_fs_test_noreap;
static volatile int s_snap_done;
static int s_snap_st;
static void snap_cb(void *arg, int status);
static int wait_flag(volatile int *f, uint32_t ms);
static int orph_remove_all(int n)
{
    static vfs_op_t ops[64];
    static char nm[64][24];
    int bad = 0;
    for (int i = 0; i < n; i += 64) {
        const int k = n - i < 64 ? n - i : 64;
        s_conc_left = k;
        for (int j = 0; j < k; j++) {
            memset(&ops[j], 0, sizeof(ops[j]));
            snprintf(nm[j], sizeof(nm[j]), "file%05d", i + j);
            ops[j].type = VFS_OP_REMOVE;
            ops[j].fh = s_lane_dir;
            ops[j].name = nm[j];
            ops[j].done = conc_cb;
            if (vfs_submit(0, &ops[j]) != 0) { s_conc_left--; bad++; }
        }
        const uint64_t t0 = timer_now();
        while (s_conc_left > 0 && !timeout_ms(t0, 10000)) job_scheduler_tick();
        if (s_conc_left > 0) { uart_printf("  NG 削除が終わらない(残り %d)\n", s_conc_left); return -1; }
        for (int j = 0; j < k; j++) bad += ops[j].status != VFS_OK;
    }
    return bad;
}
static int orph_image(void)   /* freeze して s_R へ写す */
{
    s_snap_done = 0;
    int r = ufs_freeze(0, snap_cb, NULL) != 0 || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0;
    r |= blk_emul_copy_vol(s_T, s_R) != 0;
    s_snap_done = 0;
    r |= ufs_thaw_ex(0, snap_cb, NULL) != 0 || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0;
    return r;
}
int fs_orph_test(int nfiles)
{
    int bad = 0;
    vfs_fh_t root;
    fs_fsck_t fr;
    char nm[32];
    if (nfiles > LANE_MAX) nfiles = LANE_MAX;
    uart_printf("[fsorph] ファイル %d 個、ノード %u\n", nfiles, fs_node_cfg_count());
    if (vols_fresh(64) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    const uint64_t rd0 = g_fs[0].st.meta_reads;
    (void)vfs_root(0, &root);
    if (lane_create(&root, "d", 1, &s_lane_dir) != VFS_OK) bad++;
    for (int i = 0; i < nfiles && !bad; i++) {
        snprintf(nm, sizeof(nm), "file%05d", i);
        if (lane_create(&s_lane_dir, nm, 0, &s_lane_fh[i]) != VFS_OK) bad++;
    }
    if (bad || do_unmount() != 0 || do_mount(s_T) != 0) { uart_printf("[fsorph] 不合格(用意)\n"); return -1; }
    const uint64_t rd1 = g_fs[0].st.meta_reads;
    if (rd1 > rd0 + 8u) { uart_printf("  NG mount の読みがファイルの数で増えた\n"); bad++; }
    uart_printf("  mount のメタデータの読み: 空 %llu、%d 個 %llu\n", (unsigned long long)rd0, nfiles, (unsigned long long)rd1);
    g_fs_test_noreap = 1;
    if (orph_remove_all(nfiles) != 0) { uart_printf("  NG 削除\n"); bad++; }
    if (orph_image() != 0) { uart_printf("  NG freeze と写し\n"); bad++; }
    g_fs_test_noreap = 0;
    if (do_unmount() != 0) bad++;
    if (fsck_vol(s_T, 1, &fr) != 0 || fr.orphans != 0 || fr.inodes != 2) { uart_printf("  NG 元のボリューム: orphan %u inode %u\n", fr.orphans, fr.inodes); bad++; }
    if (fsck_vol(s_R, 1, &fr) != 0) bad++;
    const uint32_t left = fr.orphans;
    if (do_mount(s_R) != 0 || do_unmount() != 0) { uart_printf("  NG 像の mount\n"); bad++; }
    if (fsck_vol(s_R, 1, &fr) != 0 || fr.orphans != 0 || fr.inodes != 2) { uart_printf("  NG 像: orphan %u inode %u\n", fr.orphans, fr.inodes); bad++; }
    uart_printf("  像に残っていた消しかけ %u 個 -> mount の後 %u 個\n", left, fr.orphans);
    if (left <= 256u && nfiles > 600) { uart_printf("  NG 一覧の上限を超えていない\n"); bad++; }
    /* 陰性対照 */
    int neg = 0;
    if (do_mount(s_T) != 0) return -1;
    if (lane_create(&s_lane_dir, "file00000", 0, &s_lane_fh[0]) != VFS_OK) bad++;
    g_fs_test_noreap = 1;
    g_fs_test_noorph = 1;
    if (orph_remove_all(1) != 0 || orph_image() != 0) bad++;
    neg = fsck_vol(s_R, 1, &fr);
    g_fs_test_noreap = 0;
    g_fs_test_noorph = 0;
    if (do_unmount() != 0) bad++;
    if (neg != 1) { uart_printf("  NG 陰性対照: 木に入れないのに fsck が見つけない\n"); bad++; }
    else uart_printf("  陰性対照: 木に入れないと fsck が見つけた\n");
    uart_printf("[fsorph] %s\n", bad == 0 ? "合格" : "不合格");
    return bad == 0 ? 0 : 1;
}

/* ---- スーパーブロックの写し: 主の PI を壊しても写しで mount でき、unmount で主が書き直される ---- */
int fs_sb_test(uint32_t seed, int nops)
{
    uart_printf("[fssb] 種 %u、操作 %d 回\n", seed, nops);
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    model_reset(&s_m);
    s_rng = seed ? seed : 1u;
    for (int i = 0; i < nops; i++) {
        mop_t o;
        gen_op(&s_m, &o);
        fs_apply(&s_m, &o);
        (void)model_apply(&s_m, &o);
    }
    if (do_unmount() != 0) return -1;
    extern int fs_sync_read(const blk_ops_t *ops, blk_vol_t vol, uint64_t blkno, void *blk);
    static uint8_t b[FS_BLOCK];
    const int before = fs_sync_read(blk_emul_ops(), s_T, 0, b);   /* 陰性: 壊す前は読める */
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "pibad 0 %u", s_T);
    blk_emul_cmd(cmd);
    const int after = fs_sync_read(blk_emul_ops(), s_T, 0, b);    /* 陽性: PI が合わない(1)*/
    const int mr = do_mount(s_T);
    const int e = mr == 0 ? compare_fs(&s_m, NULL, -1, 0) : -1;
    const int u = mr == 0 ? do_unmount() : -1;
    const int fixed = fs_sync_read(blk_emul_ops(), s_T, 0, b) == 0 && fs_hdr_check(0, b, FS_MAGIC_SB, 0) == 0;
    const int fk = fsck_vol(s_T, 0, NULL);
    uart_printf("  主の読み: 壊す前 %d / 壊した後 %d(1 = PI が合わない)、写しで mount %d、モデルとの差 %d、unmount %d、"
                "主が書き直された %d、fsck %s\n", before, after, mr, e, u, fixed, fk ? "誤りあり" : "誤り無し");
    const int ok = before == 0 && after == 1 && mr == 0 && e == 0 && u == 0 && fixed && fk == 0;
    uart_printf("[fssb] %s\n", ok ? "合格" : "不合格");
    return ok ? 0 : 1;
}

/* ---- ordered: 完了の順を入れ替え、解放したブロックを UNMAP せずに使い回させて、fscrash を種を変えて繰り返す ----
 * 陽性(既定): どの種でも落ちない。陰性(`fs unordered on`): 何回目の種で落ちたか(古い中身が見えたか)を出す。 */
int fs_order_test(uint32_t seed0, int count, int nops, uint32_t reorder_us)
{
    if (reorder_us == 0) reorder_us = 300;
    uart_printf("[fsorder] 種 %u から %d 回、操作 %d 回、完了の入れ替え 0〜%u us、UNMAP しない%s\n", seed0, count, nops, reorder_us,
                g_fs_test_unordered ? "(陰性対照: データの完了を待たずにメタデータを確定)" : "");
    const int save_nu = g_fs_test_nounmap;
    g_fs_test_nounmap = 1;
    int fails = 0, first_fail = -1, stale_runs = 0;
    for (int i = 0; i < count; i++) {
        blk_emul_set_reorder(reorder_us, seed0 + (uint32_t)i * 7919u + 1u);
        const int r = fs_crash_test(seed0 + (uint32_t)i, nops, 1);
        blk_emul_set_reorder(0, 0);
        if (r != 0) {
            fails++;
            if (first_fail < 0) first_fail = i + 1;
            if (s_last_stale_imgs) stale_runs++;
        }
    }
    g_fs_test_nounmap = save_nu;
    uart_printf("[fsorder] %d 回中 %d 回落ちた(最初は %d 回目、古い中身が見えた回 %d)%s\n", count, fails, first_fail, stale_runs,
                g_fs_test_unordered ? (fails ? " -- 陰性対照どおり" : " -- 陰性対照が効かない") : (fails ? " -- 不合格" : " -- 合格"));
    return g_fs_test_unordered ? (fails ? 0 : 1) : (fails ? 1 : 0);
}

/* ---- スナップショットの整合(段階 7、PLAN.md 3.5 / 7 章)----
 * fsmodel と同じ乱数の操作を流し、every 回ごとに 1 つの操作を出したまま(終わりを待たず)、乱数の間の後に
 * freeze → スナップショット → thaw する。freeze の完了から 2 ms 待って、その操作が終わっていれば「像に入る」、
 * 終わっていなければ「入らない」(止められて txn に入れない)とモデルから正しい中身を決める。像ごとに:
 *   fsck が誤り 0、SB が clean、ジャーナルに再生する txn が無い(= 再生が要らない)、
 *   読み出し専用で mount でき(再生が要る像は断る)、中身がモデルと一致する。
 * mode 1 = freeze せずに取る、mode 2 = freeze が新しい変更を止めない(陰性対照: 再生が要る像が出る)。
 * mode 3 = ほかのノードから受けた記録を当てるのを 100 ms 遅らせる(像に当てていない記録が残る。U22。複数ノードで流す)。*/
static volatile int s_snap_done;
static int s_snap_st;
static void snap_cb(void *arg, int st) { (void)arg; s_snap_st = st; s_snap_done = 1; }
static volatile int s_bg_done;
static void bg_cb(vfs_op_t *op) { (void)op; s_bg_done = 1; }
static int wait_flag(volatile int *f, uint32_t ms)
{
    const uint64_t t0 = timer_now();
    while (!*f) {
        job_scheduler_tick();
        if (timeout_ms(t0, ms)) return -1;
    }
    return 0;
}
static void tick_us(uint32_t us)
{
    const uint64_t t0 = timer_now();
    while (get_us_from(t0) < us) job_scheduler_tick();
}

int fs_snap_test(uint32_t seed, int nops, int every, int mode)
{
    static const char *const s_modename[] = { "", "(陰性対照: freeze せずに取る)", "(陰性対照: freeze が新しい変更を止めない)", "(記録を当てるのを遅らせる)" };
    if (every < 2) every = 2;
    uart_printf("[fssnap] 種 %u、操作 %d 回、%d 回ごとにスナップショット%s\n", seed, nops, every, s_modename[mode]);
    const int neg = mode == 1 || mode == 2;
    int recs = 0, pend_imgs = 0;
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0) { uart_printf("[fssnap] !! mkfs\n"); return -1; }
    if (do_mount(s_T) != 0) { uart_printf("[fssnap] !! mount\n"); return -1; }
    ufs_fs_stat_clear(0);
    model_reset(&s_m);
    s_rng = seed ? seed : 1u;
    g_fs_test_freeze_nostop = mode == 2;
    g_fs_test_filate_us = mode == 3 ? 100000u : 0u;
    const blk_ops_t *bo = blk_emul_ops();
    static vfs_op_t bop;
    static uint8_t bbuf[M_FMAX + 4096];
    int fails = 0, rounds = 0, clean = 0, inc = 0, notinc = 0, replay_need = 0, mount_refused = 0, cmp_bad = 0, fsck_bad = 0;
    int kinds_in[16] = { 0 }, kinds_out[16] = { 0 };
    for (int i = 0; i < nops && fails < 5; i++) {
        mop_t o;
        gen_op(&s_m, &o);
        if ((i + 1) % every != 0) {
            fs_apply(&s_m, &o);
            const int want = model_apply(&s_m, &o);
            if (o.status != want) { uart_printf("  NG 操作 %d %s: FS %d / モデル %d\n", i, s_mkname[o.kind], o.status, want); fails++; }
            continue;
        }
        /* 1 つ出したまま、乱数の間の後に freeze → スナップショット → thaw */
        rounds++;
        o.w_before = blk_emul_wl_count();
        fs_build(&s_m, &o, &bop, bbuf);
        bop.done = bg_cb;
        s_bg_done = 0;
        /* 半分は出してすぐ(操作が txn に入る前後)、半分は 0〜40 tick(確定を待つところ・終わった後)。
         * mode 2(止めない)は freeze の完了の後に出す(freeze の後の変更が像に入るのを見る)*/
        const uint32_t pre = (rnd() & 1u) ? rnd() % 4u : rnd() % 41u;
        if (mode != 2) {
            if (vfs_submit(0, &bop) != 0) { uart_printf("  NG 操作 %d を出せない\n", i); fails++; break; }
            for (uint32_t t = 0; t < pre; t++) job_scheduler_tick();
        }
        if (mode != 1) {
            s_snap_done = 0;
            if (ufs_freeze(0, snap_cb, NULL) != 0 || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0) {
                uart_printf("  NG 操作 %d: freeze が終わらない / 失敗(%d)\n", i, s_snap_st);
                fails++;
                break;
            }
        }
        if (mode == 2 && vfs_submit(0, &bop) != 0) { uart_printf("  NG 操作 %d を出せない\n", i); fails++; break; }
        tick_us(2000);
        const int in = s_bg_done;   /* freeze の後 2 ms で終わっていない = 止められている */
        memcpy(&s_ma, &s_m, sizeof(s_m));
        memcpy(&s_mb, &s_m, sizeof(s_m));
        char name[32];
        snprintf(name, sizeof(name), "s%d", rounds);
        s_snap_done = 0;
        if (bo->snap_create(s_T, name, snap_cb, NULL) != BLK_OK || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0) {
            uart_printf("  NG 操作 %d: スナップショットを取れない\n", i);
            fails++;
            break;
        }
        const int still = !s_bg_done;
        if (mode != 1) {
            s_snap_done = 0;
            if (ufs_thaw_ex(0, snap_cb, NULL) != 0 || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0) {
                uart_printf("  NG 操作 %d: thaw が終わらない\n", i);
                fails++;
                break;
            }
        }
        if (wait_flag(&s_bg_done, 20000) != 0) { uart_printf("  NG 操作 %d が thaw の後も終わらない\n", i); fails++; break; }
        fs_result(&o, &bop, bop.status);
        const int want = model_apply(&s_m, &o);
        if (o.status != want) { uart_printf("  NG 操作 %d %s: FS %d / モデル %d\n", i, s_mkname[o.kind], o.status, want); fails++; }
        /* 正しい中身: 入ったなら操作の後、入らなかったなら前。データの操作(WRITE / 切り詰め / PUNCH / ALLOCATE)は
         * 何 step にも跨がり(端のブロックを 0 で埋める書きは txn の外、extent は 1 つずつ外す)、途中で止められうるので、
         * 入らなかったものはブロックごとに前か後のどちらか(落ちたときと同じ。メタデータは txn ごとに整う)*/
        const int data_op = o.kind == MK_WRITE || o.kind == MK_TRUNC || o.kind == MK_PUNCH || o.kind == MK_ALLOC;
        if (in) { (void)model_apply(&s_ma, &o); inc++; kinds_in[o.kind]++; }
        else { (void)model_apply(&s_mb, &o); notinc++; kinds_out[o.kind]++; }
        if (in && still) { uart_printf("  NG 操作 %d: 終わったはずがまだ\n", i); fails++; }
        /* 像を見る */
        blk_snap_t list[8];
        const int ns = bo->snap_list(s_T, list, 8);
        blk_vol_t sv = 0;
        int found = 0;
        for (int k = 0; k < ns; k++) if (!strcmp(list[k].name, name)) { (void)bo->snap_open(s_T, list[k].id, &sv); found = 1; }
        if (!found) { uart_printf("  NG スナップショット %s が一覧に無い\n", name); fails++; break; }
        fs_fsck_t fr;
        const int fk = fsck_vol(sv, 1, &fr);
        int ok = fk == 0 && fr.sb_clean && fr.jnl_pending == 0;
        recs += (int)fr.fi_pending;
        pend_imgs += fr.fi_pending != 0;
        if (fk != 0) fsck_bad++;
        if (fr.jnl_pending || !fr.sb_clean) replay_need++;
        s_done = 0;
        s_status = -999;
        ufs_fs_t sid = 0;
        int ms = ufs_mount_snap(sv, 0, name, g_fs[0].sbc.fsid ^ (0x5300000000000000ull | (uint64_t)rounds), &sid, blk_cb, NULL);
        if (ms == 0) ms = wait_done(30000) == 0 ? s_status : -2;
        if (ms != 0) {
            mount_refused++;
            ok = 0;
        } else {
            s_tfs = sid;
            const int e = compare_fs(&s_ma, in ? NULL : &s_mb, (!in && data_op) ? o.b : -1, neg);
            s_tfs = 0;
            if (e) { cmp_bad++; ok = 0; if (!neg) uart_printf("  NG 像 %s(操作 %d %s、%s)の中身がモデルと %d 個違う\n", name, i, s_mkname[o.kind], in ? "入った" : "入らない", e); }
            s_done = 0;
            if (ufs_unmount_ex(sid, blk_cb, NULL) != 0 || wait_done(30000) != 0 || s_status != 0) { uart_printf("  NG 像の unmount\n"); fails++; }
        }
        if (ok) clean++;
        else if (!neg) {
            uart_printf("  NG 像 %s(操作 %d %s、%s): fsck %s、SB %s、再生の要る txn %u、mount %d\n", name, i, s_mkname[o.kind],
                        in ? "入った" : "入らない", fk == 0 ? "誤り無し" : "誤りあり", fr.sb_clean ? "clean" : "dirty", fr.jnl_pending, ms);
            fails++;
        }
        blk_emul_vol_delete(sv);
    }
    g_fs_test_freeze_nostop = 0;
    if (g_fs_test_filate_us) { g_fs_test_filate_us = 0; tick_us(20000); }   /* 遅らせた分を当て終える */
    const int e = compare_fs(&s_m, NULL, -1, 0);
    if (e) { uart_printf("  NG 最後の比較で差 %d 個\n", e); fails++; }
    const fs_stat_t *st = &g_fs[0].st;
    uart_printf("  freeze %llu 回(最長 %llu us)、止めた txn_begin %llu 回\n", (unsigned long long)st->freezes,
                (unsigned long long)st->freeze_max_us, (unsigned long long)st->freeze_waits);
    stat_show();
    const int u = do_unmount();
    const int fk = fsck_vol(s_T, 0, NULL);
    uart_printf("  像 %d 個: きれい %d、再生が要る %d、読み出し専用の mount を断った %d、中身が違う %d、fsck の誤り %d、"
                "操作が像に入った %d / 入らない %d\n", rounds, clean, replay_need, mount_refused, cmp_bad, fsck_bad, inc, notinc);
    uart_printf("  当てていない記録の残る像 %d 個(記録 %d 件)\n", pend_imgs, recs);
    uart_printf("  入った操作:");
    for (int k = 1; k <= MK_SEEK; k++) if (kinds_in[k]) uart_printf(" %s %d", s_mkname[k], kinds_in[k]);
    uart_printf("、入らない操作:");
    for (int k = 1; k <= MK_SEEK; k++) if (kinds_out[k]) uart_printf(" %s %d", s_mkname[k], kinds_out[k]);
    uart_printf("\n");
    if (!neg) {
        const int pass = fails == 0 && rounds > 0 && clean == rounds && u == 0 && fk == 0 && (mode != 3 || pend_imgs > 0);
        uart_printf("[fssnap] %s\n", pass ? "合格" : "不合格");
        return pass ? 0 : -1;
    }
    const int det = fails == 0 && u == 0 && fk == 0 && clean < rounds;
    uart_printf("[fssnap] 像 %d 個のうち %d 個がきれいでない -- %s\n", rounds, rounds - clean, det ? "陰性対照どおり" : "陰性対照にならない");
    return det ? 0 : -1;
}

/* ---- ハードリンクを消した直後の像の nlink(U22)----
 * ファイル 32 個に名前を 3 つずつ付け、1・2・3 個を消した直後(受け持ちのノードが記録を当てる前)に像を取る。読み出し専用で mount し、
 * nlink が 2・1・消えた(ESTALE)・3 と見えること。残りの記録を引かない形(陰性対照)では合わないこと。複数ノードで流す(参加の数を固定しないと、
 * 1 つのノードが全部を受け持って記録が残らない回がある。陰性対照の数は tools/selftest_nonic.sh が見る)*/
#define SL_N 32
static vfs_fh_t s_sl[SL_N];
static int sl_check(uint64_t fsid, int show)
{
    int ng = 0;
    for (int i = 0; i < SL_N; i++) {
        const int left = i % 4 == 3 ? 3 : 2 - i % 4;
        vfs_op_t op;
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_GETATTR; op.fh = s_sl[i]; op.fh.fsid = fsid;
        const int st = run_op(&op);
        if (left == 0 ? st == VFS_ESTALE : st == VFS_OK && (int)op.attr.nlink == left) continue;
        ng++;
        if (show) uart_printf("  NG ファイル %d: %d、nlink %u(正しくは %d)\n", i, st, st == VFS_OK ? op.attr.nlink : 0u, left);
    }
    return ng;
}
int fs_snap_link_test(void)
{
    static const char pre[3] = { 'f', 'l', 'm' };
    int bad = 0;
    vfs_fh_t root, dir;
    char nm[16];
    uart_printf("[fssnaplink] ファイル %d 個、ノード %u\n", SL_N, fs_node_cfg_count());
    if (vols_fresh(64) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) { uart_printf("[fssnaplink] 不合格(用意)\n"); return -1; }
    (void)vfs_root(0, &root);
    if (lane_create(&root, "d", 1, &dir) != VFS_OK) bad++;
    for (int i = 0; i < SL_N && !bad; i++) {
        snprintf(nm, sizeof(nm), "f%d", i);
        if (lane_create(&dir, nm, 0, &s_sl[i]) != VFS_OK) bad++;
        for (int k = 1; k < 3 && !bad; k++) {
            vfs_op_t op;
            memset(&op, 0, sizeof(op));
            snprintf(nm, sizeof(nm), "%c%d", pre[k], i);
            op.type = VFS_OP_LINK; op.fh = s_sl[i]; op.fh2 = dir; op.name = nm;
            if (run_op(&op) != VFS_OK) bad++;
        }
    }
    if (bad) uart_printf("  NG 用意\n");
    tick_us(20000);
    g_fs_test_filate_us = 5000000u;
    for (int i = 0; i < SL_N; i++)
        for (int k = 0; k < 3 && i % 4 != 3 && k <= i % 4; k++) {
            vfs_op_t op;
            memset(&op, 0, sizeof(op));
            snprintf(nm, sizeof(nm), "%c%d", pre[k], i);
            op.type = VFS_OP_REMOVE; op.fh = dir; op.name = nm;
            if (run_op(&op) != VFS_OK) { uart_printf("  NG 削除 %s\n", nm); bad++; }
        }
    /* 像を取る */
    const blk_ops_t *bo = blk_emul_ops();
    blk_snap_t list[8];
    blk_vol_t sv = 0;
    ufs_fs_t sid = 0;
    fs_fsck_t fr;
    s_snap_done = 0;
    if (ufs_freeze(0, snap_cb, NULL) != 0 || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0) { uart_printf("  NG freeze\n"); bad++; }
    s_snap_done = 0;
    if (bo->snap_create(s_T, "sl", snap_cb, NULL) != BLK_OK || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0) { uart_printf("  NG スナップショット\n"); bad++; }
    s_snap_done = 0;
    if (ufs_thaw_ex(0, snap_cb, NULL) != 0 || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0) { uart_printf("  NG thaw\n"); bad++; }
    g_fs_test_filate_us = 0;
    const int ns = bo->snap_list(s_T, list, 8);
    for (int k = 0; k < ns; k++) if (!strcmp(list[k].name, "sl")) (void)bo->snap_open(s_T, list[k].id, &sv);
    memset(&fr, 0, sizeof(fr));
    if (fsck_vol(sv, 1, &fr) != 0) { uart_printf("  NG 像の fsck\n"); bad++; }
    s_done = 0;
    s_status = -999;
    const uint64_t view = g_fs[0].sbc.fsid ^ 0x5300000000000001ull;
    if (ufs_mount_snap(sv, 0, "sl", view, &sid, blk_cb, NULL) != 0 || wait_done(30000) != 0 || s_status != 0) { uart_printf("  NG 像の mount %d\n", s_status); bad++; }
    else {
        s_tfs = sid;
        bad += sl_check(view, 1);
        g_fs_test_nordrop = 1;
        const int neg = sl_check(view, 0);
        g_fs_test_nordrop = 0;
        s_tfs = 0;
        uart_printf("  像に残った記録 %u 件。引かない形で合わないもの %d 個\n", fr.fi_pending, neg);
        s_done = 0;
        if (ufs_unmount_ex(sid, blk_cb, NULL) != 0 || wait_done(30000) != 0 || s_status != 0) { uart_printf("  NG 像の unmount\n"); bad++; }
    }
    blk_emul_vol_delete(sv);
    tick_us(20000);
    bad += sl_check(g_fs[0].sbc.fsid, 1);   /* 本体: 当て終えれば合う */
    /* 参考: 本体で、消した答えの直後に見た nlink(記録が届く前なら 1 多い)と、合うまでの時間 */
    int stale = 0, tries = 0;
    uint64_t wmax = 0;
    for (int i = 3; i < SL_N; i += 4, tries++) {
        vfs_op_t op;
        memset(&op, 0, sizeof(op));
        snprintf(nm, sizeof(nm), "f%d", i);
        op.type = VFS_OP_REMOVE; op.fh = dir; op.name = nm;
        if (run_op(&op) != VFS_OK) { bad++; continue; }
        const uint64_t t0 = timer_now();
        for (int n = 0;; n++) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_GETATTR; op.fh = s_sl[i];
            if (run_op(&op) != VFS_OK || timeout_ms(t0, 2000)) { uart_printf("  NG ファイル %d の nlink が減らない\n", i); bad++; break; }
            if (op.attr.nlink == 2u) break;
            if (n == 0) stale++;
        }
        const uint64_t us = get_us_from(t0);
        if (us > wmax) wmax = us;
    }
    uart_printf("  (参考)本体で消した直後に nlink が古かった %d / %d 個、合うまで最長 %llu us\n", stale, tries, (unsigned long long)wmax);
    if (do_unmount() != 0 || fsck_vol(s_T, 1, &fr) != 0) { uart_printf("  NG unmount / fsck\n"); bad++; }
    uart_printf("[fssnaplink] %s\n", bad == 0 ? "合格" : "不合格");
    return bad == 0 ? 0 : 1;
}

/* ---- 受けた解放の記録を当てる inode の錠を、記録の枠を待つ WRITE が持つとき(U29、段階 29.6b)----
 * 記録を当てるのを遅らせている間に、ディレクトリと違うノードが受け持つファイルを作り、全部のファイルへの WRITE を出す。枠の余裕を厳しくして
 * あるので、WRITE は錠を持ったまま枠の空きを待つ。遅らせるのをやめたとき、全部の WRITE が終わること。どのノードも、次に当てる記録の
 * inode の錠を WRITE が持つので、錠を外させない形(neg = 陰性対照)では互いに待って終わらない */
int fs_fi_lock_test(int neg)
{
    enum { N = 64, ND = 8 };
    static vfs_op_t ops[N];
    static uint8_t buf[8192];
    const uint32_t nn = fs_node_cfg_count();
    vfs_fh_t root, dir[ND], f[N];
    char nm[16];
    int bad = 0;
    uart_printf("[fsfilock] ノード %u%s\n", nn, neg ? "(陰性対照: 錠を外させない)" : "");
    if (nn < 2u || vols_fresh(64) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) { uart_printf("[fsfilock] 不合格(用意)\n"); return -1; }
    (void)vfs_root(0, &root);
    for (int i = 0; i < ND && !bad; i++) { snprintf(nm, sizeof(nm), "d%d", i); if (lane_create(&root, nm, 1, &dir[i]) != VFS_OK) bad++; }
    tick_us(20000);
    g_fs_test_filate_us = 60000000u;
    for (int i = 0; i < N && !bad; i++) { snprintf(nm, sizeof(nm), "f%d", i); if (lane_create(&dir[i % ND], nm, 0, &f[i]) != VFS_OK) bad++; }
    uint32_t lo = 0xFFFFFFFFu;
    for (uint32_t k = 0; k < nn; k++) { const uint32_t c = fs_node_fs(FS_SH0, k)->nfiq_in; if (c < lo) lo = c; uart_printf("  ノード %u: 当てていない記録 %u、出した記録 %u\n", k, c, fs_node_fs(FS_SH0, k)->nfiq_out); }
    if (bad || lo == 0u) { uart_printf("  NG 用意\n"); bad++; }
    const uint32_t room = g_fs_fi_room;
    g_fs_fi_room = FS_FI_BLOCKS * (uint32_t)FS_FI_PER_BLOCK;   /* 出した記録が 1 つでも残っていれば待つ */
    g_fs_fi_oldlock = neg ? 1u : 0u;
    fill_pattern(buf, 0, sizeof(buf), 5u);
    s_conc_left = N;
    for (int i = 0; i < N; i++) {
        memset(&ops[i], 0, sizeof(ops[i]));
        ops[i].type = VFS_OP_WRITE; ops[i].fh = f[i]; ops[i].len = sizeof(buf); ops[i].buf = buf; ops[i].done = conc_cb;
        if (vfs_submit(0, &ops[i]) != 0) { s_conc_left--; bad++; }
    }
    tick_us(20000);
    const int held = s_conc_left;
    g_fs_test_filate_us = 0;
    const uint64_t t0 = timer_now();
    while (s_conc_left > 0 && !timeout_ms(t0, 2000)) job_scheduler_tick();
    const int left = s_conc_left;
    const uint64_t us = get_us_from(t0);
    uint64_t bo = 0;
    for (uint32_t k = 0; k < nn; k++) bo += fs_node_fs(FS_SH0, k)->ns.fi_backoffs;
    uart_printf("  枠を待った WRITE %d、2 秒で終わらない %d(かかった時間 %llu us)、錠を外させた %llu 回\n", held, left, (unsigned long long)us, (unsigned long long)bo);
    g_fs_fi_oldlock = 0;
    g_fs_fi_room = room;
    for (int i = 0; i < ND && left; i++) { vfs_fh_t x; snprintf(nm, sizeof(nm), "w%d", i); if (lane_create(&dir[i], nm, 0, &x) != VFS_OK) bad++; }   /* 確定させて、待っている操作を起こす */
    while (s_conc_left > 0 && !timeout_ms(t0, 10000)) job_scheduler_tick();
    if (s_conc_left > 0) { uart_printf("  NG 元に戻しても終わらない\n"); fs_node_dump_wait(FS_SH0, uart_printf); return -1; }
    for (int i = 0; i < N; i++) if (ops[i].status != VFS_OK) { uart_printf("  NG WRITE %d: %d\n", i, ops[i].status); bad++; }
    fs_fsck_t fr;
    memset(&fr, 0, sizeof(fr));
    if (do_unmount() != 0 || fsck_vol(s_T, 1, &fr) != 0) { uart_printf("  NG unmount / fsck\n"); bad++; }
    if (held == 0) bad++;
    if (neg) { const int det = bad == 0 && left > 0; uart_printf("[fsfilock] %s\n", det ? "陰性対照どおり" : "陰性対照にならない"); return det ? 0 : -1; }
    uart_printf("[fsfilock] %s\n", bad == 0 && left == 0 && bo > 0 ? "合格" : "不合格");
    return bad == 0 && left == 0 && bo > 0 ? 0 : -1;
}

/* ---- (段階 7)ブロック側に断られた読みが止まらないこと ----
 * 実機で踏んだ止まり: 本体の書きで blk_emul の待ち行列(全部のボリュームで共有)が埋まり、スナップショットの FS の READ が
 * BLK_EBUSY で断られた。自分の I/O が 1 つも出ていないので誰にも起こされず、NFS の RPC の枠を 32 個とも握ったまま止まり、
 * 客(Linux)の NFS が丸ごと止まった。ここでは待ち行列の上限を 1 にし、FS の外の読み(ブロック側の別の客の代わり。
 * 完了しても FS は知らない)で枠を 3 ms 塞いでから、スナップショットの FS に READ を出す。
 * nowake(陰性対照)は断られた待ちを起こさないので、1 秒で終わらない */
static volatile int s_raw_done;
static void raw_cb(void *arg, int st) { (void)arg; (void)st; s_raw_done = 1; }
int fs_busy_test(int nowake)
{
    uart_printf("[fsbusy] ブロック側に断られた読みが止まらないか%s\n", nowake ? "(陰性対照: 断られた待ちを起こさない)" : "");
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) { uart_printf("[fsbusy] !! mkfs / mount\n"); return -1; }
    const blk_ops_t *bo = blk_emul_ops();
    static vfs_op_t op;
    static uint8_t wbuf[65536], rbuf[65536], raw[FS_BLOCK_LBAS * 520u];
    vfs_fh_t root;
    (void)vfs_root(0, &root);
    s_tfs = 0;
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_CREATE; op.fh = root; op.name = "f"; op.sattr.mask = VFS_SA_MODE; op.sattr.mode = 0644;
    int fails = run_op(&op) != 0;
    const vfs_fh_t f = { root.fsid, op.attr.ino, op.attr.gen };
    fill_pattern(wbuf, 0, sizeof(wbuf), 7u);
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_WRITE; op.fh = f; op.off = 0; op.len = sizeof(wbuf); op.buf = wbuf;
    if (!fails) fails += run_op(&op) != 0;
    /* freeze → スナップショット → thaw → 読み出し専用で mount */
    if (!fails) {
        s_snap_done = 0;
        fails += ufs_freeze(0, snap_cb, NULL) != 0 || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0;
    }
    if (!fails) {
        s_snap_done = 0;
        fails += bo->snap_create(s_T, "b", snap_cb, NULL) != BLK_OK || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0;
        s_snap_done = 0;
        fails += ufs_thaw_ex(0, snap_cb, NULL) != 0 || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0;
    }
    blk_vol_t sv = 0;
    ufs_fs_t sid = 0;
    int ms = -1;
    if (!fails) {
        blk_snap_t list[8];
        const int ns = bo->snap_list(s_T, list, 8);
        for (int k = 0; k < ns; k++) if (!strcmp(list[k].name, "b")) (void)bo->snap_open(s_T, list[k].id, &sv);
        s_done = 0;
        s_status = -999;
        ms = sv ? ufs_mount_snap(sv, 0, "b", root.fsid ^ 0x5300000000000000ull, &sid, blk_cb, NULL) : -1;
        if (ms == 0) ms = wait_done(30000) == 0 ? s_status : -2;
        if (ms != 0) { uart_printf("  NG スナップショットを mount できない(%d)\n", ms); fails++; }
    }
    int ok_wait = 0, data_ok = 0, rr = -1;
    uint64_t busy = 0, wakes = 0, us = 0;
    if (!fails) {
        const uint64_t busy0 = g_fs[sid].st.blk_busy, wakes0 = g_fs[sid].st.blk_busy_wakes;
        g_fs_test_busy_nowake = nowake;
        blk_emul_cmd("busy 1");
        blk_emul_cmd("delay 3000");
        blk_sge_t sge = { raw, sizeof(raw) };
        blk_sgl_t sgl = { &sge, 1 };
        s_raw_done = 0;
        rr = bo->read(s_T, 0, FS_BLOCK_LBAS, &sgl, raw_cb, NULL);   /* 唯一の枠を 3 ms 塞ぐ(FS の外)*/
        blk_emul_cmd("delay 0");
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_READ; op.fh = f; op.fh.fsid = g_fs[sid].sbc.fsid; op.off = 0; op.len = sizeof(rbuf); op.buf = rbuf;
        op.done = op_cb;
        memset(rbuf, 0xA5, sizeof(rbuf));
        s_done = 0;
        const uint64_t t0 = timer_now();
        const int sr = vfs_submit(0, &op);
        ok_wait = sr == 0 && wait_done(1000) == 0;
        us = get_us_from(t0);
        busy = g_fs[sid].st.blk_busy - busy0;
        wakes = g_fs[sid].st.blk_busy_wakes - wakes0;
        /* 後始末: 起こすのを戻し、上限を戻す(陰性対照で止まっていた READ もここで進む)*/
        g_fs_test_busy_nowake = 0;
        blk_emul_cmd("busy 0");
        if (sr == 0 && !ok_wait && wait_done(5000) != 0) { uart_printf("  NG 陰性対照の READ が戻しても終わらない\n"); fails++; }
        (void)wait_flag(&s_raw_done, 5000);
        data_ok = sr == 0 && op.status == VFS_OK && op.count == sizeof(rbuf) && memcmp(rbuf, wbuf, sizeof(rbuf)) == 0;
        if (!data_ok) { uart_printf("  NG スナップショットの READ: 状態 %d、%llu バイト、中身 %s\n", op.status,
                                    (unsigned long long)op.count, memcmp(rbuf, wbuf, sizeof(rbuf)) ? "違う" : "合う"); fails++; }
    }
    if (ms == 0) {
        s_done = 0;
        if (ufs_unmount_ex(sid, blk_cb, NULL) != 0 || wait_done(30000) != 0 || s_status != 0) { uart_printf("  NG 像の unmount\n"); fails++; }
    }
    if (sv) blk_emul_vol_delete(sv);
    const int u = do_unmount();
    const int fk = fsck_vol(s_T, 1, NULL);
    uart_printf("  塞いだ読み %d、断られた %llu 回、起こした %llu 回、READ が %s(%llu us)\n", rr, (unsigned long long)busy,
                (unsigned long long)wakes, ok_wait ? "1 秒の内に終わった" : "1 秒で終わらない", (unsigned long long)us);
    if (busy == 0) { uart_printf("  NG 断られなかった(試験にならない)\n"); fails++; }
    if (!nowake) {
        const int pass = fails == 0 && rr == BLK_OK && ok_wait && u == 0 && fk == 0;
        uart_printf("[fsbusy] %s\n", pass ? "合格" : "不合格");
        return pass ? 0 : -1;
    }
    const int det = fails == 0 && rr == BLK_OK && !ok_wait && u == 0 && fk == 0;
    uart_printf("[fsbusy] 断られた READ が止まった -- %s\n", det ? "陰性対照どおり" : "陰性対照にならない");
    return det ? 0 : -1;
}

/* ---- (段階 17.1b)1 つのノードの資源を FS の間で分け合う ----
 * 今は本体の FS が 1 つなので、本体とスナップショット 2 つで分け合う。
 *  (1) 枠を 256 個に減らし、最低限の取り分も付けずに、本体の 1 MiB の WRITE 32 本で枠を使い切った所へ、スナップショットの 1 MiB の
 *      READ を 1 つ出す。待っても 1 秒の内に終わること。nowake(陰性対照)は、枠が足りずに待った操作を起こさないので終わらない
 *  (2) 枠 256 個(取り分は付ける)、ジャーナルの組み立ての場所 1 つで、本体の WRITE と作成、スナップショットの READ、もう 1 つの
 *      スナップショットの mount と unmount の繰り返し(再生が組み立ての場所を使う)を混ぜて流す。中身・数え(fs_core_audit)が合うこと
 *  (3) スナップショットを下ろしたら、その分が全部返り、本体は続けて動くこと。下ろした後の fsck が誤り 0 */
#define SH_IO   (1024u * 1024u)
#define SH_FSZ  (4u * SH_IO)
#define SH_NF   8u
#define SH_WQ   32u
#define SH_RQ   8u
#define SH_SLOTS 256u
static volatile int s_sh_md, s_sh_mst;
static void sh_mcb(void *a, int st) { (void)a; s_sh_mst = st; s_sh_md = 1; }
typedef struct { vfs_op_t op; int busy; uint32_t fi, blk; uint64_t t0; } sh_req_t;
static sh_req_t s_shw[SH_WQ], s_shr[2][SH_RQ], s_shc;
static uint8_t s_sh_pat[4][SH_FSZ], s_sh_rb[2][SH_RQ][SH_IO];
static void sh_cb(vfs_op_t *op) { ((sh_req_t *)op->ctx)->busy = 2; }
static int sh_snap(const char *name, uint64_t fsid, blk_vol_t *sv, ufs_fs_t *sid)
{
    const blk_ops_t *bo = blk_emul_ops();
    s_snap_done = 0;
    if (ufs_freeze(0, snap_cb, NULL) != 0 || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0) return -1;
    s_snap_done = 0;
    int r = bo->snap_create(s_T, name, snap_cb, NULL) != BLK_OK || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0;
    s_snap_done = 0;
    r |= ufs_thaw_ex(0, snap_cb, NULL) != 0 || wait_flag(&s_snap_done, 20000) != 0 || s_snap_st != 0;
    blk_snap_t list[8];
    const int ns = r ? 0 : bo->snap_list(s_T, list, 8);
    *sv = 0;
    for (int k = 0; k < ns; k++) if (!strcmp(list[k].name, name)) (void)bo->snap_open(s_T, list[k].id, sv);
    if (*sv == 0) return -2;
    s_done = 0;
    s_status = -999;
    if (ufs_mount_snap(*sv, 0, name, fsid, sid, blk_cb, NULL) != 0 || wait_done(30000) != 0) return -3;
    return s_status;
}
static int sh_send(vfs_fs_t id, sh_req_t *q, int type, vfs_fh_t fh, uint64_t off, void *buf)
{
    memset(&q->op, 0, sizeof(q->op));
    q->op.type = type; q->op.fh = fh; q->op.off = off; q->op.len = SH_IO; q->op.buf = buf;
    q->op.done = sh_cb; q->op.ctx = q;
    q->busy = 1;
    q->t0 = timer_now();
    if (vfs_submit(id, &q->op) != 0) { q->busy = 0; return -1; }
    return 0;
}
int fs_share_test(int nowake)
{
    uart_printf("[fsshare] 1 つのノードの資源を 3 つの FS で分け合う%s\n", nowake ? "(陰性対照: 足りずに待った操作を起こさない)" : "");
    if (vols_fresh(256) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) { uart_printf("[fsshare] !! mkfs / mount\n"); return -1; }
    const fs_core_t *cr = g_fs[0].cr;
    static vfs_op_t op;
    vfs_fh_t root, f[SH_NF];
    blk_vol_t sv[2] = { 0, 0 };
    ufs_fs_t sid[2] = { 0, 0 };
    int fails = 0, got = 0;
    (void)vfs_root(0, &root);
    s_tfs = 0;
    for (uint32_t g = 0; g < 4u; g++) fill_pattern(s_sh_pat[g], 0, SH_FSZ, 101u + g);
    memset(s_shw, 0, sizeof(s_shw)); memset(s_shr, 0, sizeof(s_shr)); memset(&s_shc, 0, sizeof(s_shc));
    for (uint32_t i = 0; i < SH_NF && !fails; i++) {
        char nm[16];
        snprintf(nm, sizeof(nm), "f%u", i);
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_CREATE; op.fh = root; op.name = nm; op.sattr.mask = VFS_SA_MODE; op.sattr.mode = 0644;
        fails += run_op(&op) != 0;
        f[i] = (vfs_fh_t){ root.fsid, op.attr.ino, op.attr.gen };
    }
    for (uint32_t g = 0; g < 2u && !fails; g++) {   /* 世代 0 と 1 を書き、それぞれの像を取る */
        for (uint32_t i = 0; i < SH_NF && !fails; i++) for (uint32_t b = 0; b < 4u && !fails; b++) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_WRITE; op.fh = f[i]; op.off = b * (uint64_t)SH_IO; op.len = SH_IO; op.buf = s_sh_pat[g] + b * (size_t)SH_IO;
            fails += run_op(&op) != 0;
        }
        const int r = fails ? -9 : sh_snap(g ? "g1" : "g0", root.fsid ^ (0x5300000000000000ull + g), &sv[g], &sid[g]);
        if (r != 0) { uart_printf("  NG 像 %u を mount できない(%d)\n", g, r); fails++; } else got++;
    }
    /* 根の .snapshot から名前で引ける(複数ノードでは、ノード 0 以外へ回って見えなかった)*/
    for (int g = 0; g < got && !fails; g++) {
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_LOOKUP; op.fh = root; op.name = VFS_SNAPDIR_NAME;
        int r = run_op(&op);
        const uint64_t ch = op.attr.change;
        const vfs_fh_t sd = op.out_fh;
        if (r == 0) {
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_LOOKUP; op.fh = sd; op.name = g ? "g1" : "g0";
            r = run_op(&op);
        }
        if (r != 0 || op.out_fh.fsid != g_fs[sid[g]].sbc.fsid || op.dir_attr.change != ch || ch != 1u + (uint64_t)got) {
            uart_printf("  NG .snapshot/g%d を引けない(%d、変わった回数 %llu)\n", g, r, (unsigned long long)ch);
            fails++;
        }
    }
    uint32_t cur[SH_NF * 4u];
    for (uint32_t i = 0; i < SH_NF * 4u; i++) cur[i] = 1;
    int hog_ok = 0, bad_data = 0, audit = 0;
    uint32_t peak = 0;
    uint64_t one_us = 0;
    if (!fails) {
        /* (1) */
        const uint32_t pct0 = g_fs_use_max_pct;
        g_fs_use_max_pct = 100;
        fs_core_test_slots(g_fs[0].cr, SH_SLOTS, 1);
        g_fs_test_share_nowake = nowake;
        blk_emul_cmd("delay 3000");
        for (uint32_t i = 0; i < SH_WQ; i++) { fails += sh_send(0, &s_shw[i], VFS_OP_WRITE, f[i / 4u], (i % 4u) * (uint64_t)SH_IO, s_sh_pat[2] + (i % 4u) * (size_t)SH_IO) != 0; cur[i] = 2; }
        const uint64_t t0 = timer_now();
        while (!timeout_ms(t0, 1000)) { job_scheduler_tick(); if (cr->use[0].slot.used > peak) peak = cr->use[0].slot.used; if (peak + 16u > SH_SLOTS) break; }
        vfs_fh_t h = f[0];
        h.fsid = g_fs[sid[0]].sbc.fsid;
        fails += sh_send(0, &s_shr[0][0], VFS_OP_READ, h, 0, s_sh_rb[0][0]) != 0;
        const uint64_t t1 = timer_now();
        while (s_shr[0][0].busy == 1 && !timeout_ms(t1, 1000)) job_scheduler_tick();
        one_us = get_us_from(t1);
        hog_ok = s_shr[0][0].busy == 2;
        blk_emul_cmd("delay 0");
        g_fs_test_share_nowake = 0;
        const uint64_t t2 = timer_now();
        for (int left = 1; left && !timeout_ms(t2, 20000);) {
            job_scheduler_tick();
            left = s_shr[0][0].busy == 1;
            for (uint32_t i = 0; i < SH_WQ; i++) left |= s_shw[i].busy == 1;
        }
        for (uint32_t i = 0; i < SH_WQ; i++) { if (s_shw[i].busy != 2 || s_shw[i].op.status != VFS_OK) { fails++; uart_printf("  NG 本体の WRITE %u: %d\n", i, s_shw[i].op.status); } s_shw[i].busy = 0; }
        if (s_shr[0][0].busy != 2 || s_shr[0][0].op.status != VFS_OK || memcmp(s_sh_rb[0][0], s_sh_pat[0], SH_IO) != 0) { bad_data++; uart_printf("  NG 像の READ の中身\n"); }
        s_shr[0][0].busy = 0;
        g_fs_use_max_pct = pct0;
        fs_core_test_slots(g_fs[0].cr, SH_SLOTS, 0);
        audit += fs_core_audit(cr);
    }
    uint64_t nw = 0, nr = 0, nc = 0, nm2 = 0, rmax = 0;
    int mst = 0;   /* 2 つ目の像: 0 載っている、1 下ろす途中、2 下りた、3 載せる途中 */
    if (!fails && !nowake) {
        /* (2) */
        g_fs_jbufs = 1;
        blk_emul_cmd("delay 100");
        uint32_t rs = 12345u, ticks = 0;
        static char nm[24];
        const uint64_t t0 = timer_now();
        for (int stop = 0;;) {
            int left = 0;
            if (!stop && timeout_ms(t0, 2500)) stop = 1;
            for (uint32_t i = 0; i < SH_WQ; i++) {
                sh_req_t *q = &s_shw[i];
                if (q->busy == 2) { if (q->op.status != VFS_OK || q->op.count != SH_IO) fails++; q->busy = 0; nw++; }
                if (q->busy == 0 && !stop) { cur[i] = cur[i] == 2u ? 3u : 2u; fails += sh_send(0, q, VFS_OP_WRITE, f[i / 4u], (i % 4u) * (uint64_t)SH_IO, s_sh_pat[cur[i]] + (i % 4u) * (size_t)SH_IO) != 0; }
                left |= q->busy == 1;
            }
            if ((mst == 1 || mst == 3) && s_sh_md) { if (s_sh_mst != 0) { fails++; uart_printf("  NG 像の mount / unmount %d(%d)\n", mst, s_sh_mst); } mst = (mst + 1) & 3; nm2++; }
            if (mst == 0 && !stop) { s_sh_md = 0; fails += ufs_unmount_ex(sid[1], sh_mcb, NULL) != 0; mst = 1; }
            else if (mst == 2) { s_sh_md = 0; fails += ufs_mount_snap(sv[1], 0, "g1", root.fsid ^ 0x5300000000000001ull, &sid[1], sh_mcb, NULL) != 0; mst = 3; }
            left |= mst != 0;
            for (uint32_t s = 0; s < 1u; s++) for (uint32_t i = 0; i < SH_RQ; i++) {
                sh_req_t *q = &s_shr[s][i];
                if (q->busy == 2) {
                    const uint64_t u = get_us_from(q->t0);
                    if (u > rmax) rmax = u;
                    if (q->op.status != VFS_OK || q->op.count != SH_IO || memcmp(s_sh_rb[s][i], s_sh_pat[s] + q->blk * (size_t)SH_IO, SH_IO) != 0) bad_data++;
                    q->busy = 0; nr++;
                }
                if (q->busy == 0 && !stop) {
                    rs = rs * 1103515245u + 12345u;
                    q->fi = (rs >> 16) % SH_NF; q->blk = (rs >> 24) % 4u;
                    vfs_fh_t h = f[q->fi];
                    h.fsid = g_fs[sid[s]].sbc.fsid;
                    fails += sh_send(0, q, VFS_OP_READ, h, q->blk * (uint64_t)SH_IO, s_sh_rb[s][i]) != 0;
                }
                left |= q->busy == 1;
            }
            if (s_shc.busy == 2) { if (s_shc.op.status != VFS_OK) fails++; s_shc.busy = 0; nc++; }
            if (s_shc.busy == 0 && !stop) {   /* 作成: 変えたブロックを増やす */
                snprintf(nm, sizeof(nm), "c%llu", (unsigned long long)nc);
                memset(&s_shc.op, 0, sizeof(s_shc.op));
                s_shc.op.type = VFS_OP_CREATE; s_shc.op.fh = root; s_shc.op.name = nm; s_shc.op.sattr.mask = VFS_SA_MODE; s_shc.op.sattr.mode = 0644;
                s_shc.op.done = sh_cb; s_shc.op.ctx = &s_shc;
                s_shc.busy = 1;
                fails += vfs_submit(0, &s_shc.op) != 0;
            }
            left |= s_shc.busy == 1;
            job_scheduler_tick();
            if ((++ticks & 4095u) == 0) audit += fs_core_audit(cr);
            if ((stop && !left) || fails || audit) break;
            if (stop && timeout_ms(t0, 20000)) { uart_printf("  NG 残った操作が終わらない\n"); fails++; break; }
        }
        blk_emul_cmd("delay 0");
        g_fs_jbufs = FS_JBUFS_MAX;
        if (nw == 0 || nr == 0 || nc == 0 || nm2 < 4u) { uart_printf("  NG 進まない FS がある\n"); fails++; }
    }
    uart_printf("  (1) 本体が使った枠 %u / %u、像の READ が %s(%llu us)、待った回数 %llu\n", peak, SH_SLOTS, hog_ok ? "終わった" : "1 秒で終わらない",
                (unsigned long long)one_us, (unsigned long long)(cr->use[FS_SHS].st_waits + cr->use[FS_SHS + 1u].st_waits));
    if (!nowake) uart_printf("  (2) WRITE %llu、像の READ %llu(最大 %llu us)、作成 %llu、mount と unmount %llu、組み立ての場所を待った %llu、checkpoint %llu、数えの誤り %d、中身の誤り %d\n",
                (unsigned long long)nw, (unsigned long long)nr, (unsigned long long)rmax, (unsigned long long)nc, (unsigned long long)nm2,
                (unsigned long long)(cr->use[0].st_jwaits + cr->use[FS_SHS].st_jwaits + cr->use[FS_SHS + 1u].st_jwaits), (unsigned long long)g_fs[0].st.ckpts, audit, bad_data);
    fs_core_test_slots(g_fs[0].cr, 0, 0);
    /* (3) */
    for (int g = 0; g < got; g++) {
        s_done = 0;
        if (ufs_unmount_ex(sid[g], blk_cb, NULL) != 0 || wait_done(30000) != 0 || s_status != 0) { uart_printf("  NG 像の unmount\n"); fails++; }
        const uint64_t t0 = timer_now();
        while (cr->use[sid[g]].on && !timeout_ms(t0, 5000)) job_scheduler_tick();
        const fs_use_t *u = &cr->use[sid[g]];
        if (u->on || u->cb.used || u->slot.used || u->io.used) { uart_printf("  NG 像の FS が資源を返さない(%u %u %u)\n", u->cb.used, u->slot.used, u->io.used); fails++; }
        audit += fs_core_audit(cr);
    }
    for (uint32_t i = 0; i < SH_NF * 4u && !fails && !bad_data; i++) {
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_READ; op.fh = f[i / 4u]; op.off = (i % 4u) * (uint64_t)SH_IO; op.len = SH_IO; op.buf = s_sh_rb[0][0];
        if (run_op(&op) != 0 || memcmp(s_sh_rb[0][0], s_sh_pat[cur[i]] + (i % 4u) * (size_t)SH_IO, SH_IO) != 0) { uart_printf("  NG 本体の中身 %u\n", i); bad_data++; }
    }
    for (int g = 0; g < 2; g++) if (sv[g]) blk_emul_vol_delete(sv[g]);
    const int u = do_unmount(), fk = fsck_vol(s_T, 1, NULL);
    const uint64_t t3 = timer_now();
    while (cr->non && !timeout_ms(t3, 5000)) job_scheduler_tick();
    audit += fs_core_audit(cr);
    const uint32_t need = fs_node_count() > 1u ? 0u : SH_SLOTS - 16u;   /* 複数ノードでは、本体の WRITE はほかのノードの組も使う */
    const int rest = cr->non || cr->rcb.used || cr->rslot.used || cr->rio.used;
    if (u || fk || rest || audit || peak < need) uart_printf("  NG unmount %d fsck %d 残り %d 数え %d 枠の山 %u\n", u, fk, rest, audit, peak);
    const int base = fails == 0 && bad_data == 0 && u == 0 && fk == 0 && !rest && audit == 0 && peak >= need;
    if (!nowake) {
        const int pass = base && hog_ok;
        uart_printf("[fsshare] %s\n", pass ? "合格" : "不合格");
        return pass ? 0 : -1;
    }
    uart_printf("[fsshare] 待った READ が止まった -- %s\n", base && !hog_ok ? "陰性対照どおり" : "陰性対照にならない");
    return base && !hog_ok ? 0 : -1;
}

/* ---- (段階 17.1c)複数の本体の FS を同時に mount する ----
 *  (1) MF_N 個を待たずに続けて mount する(枠の鎖の作り直しが重なる)。空きが無い・同じボリューム・同じ fsid の mount を断ること
 *  (2) ほかの FS のファイルハンドルを断ること。2 つのハンドルを取る操作の 2 つ目も(同じ inode 番号がどの FS にもあるので、断らないと
 *      別の中身に当たる)
 *  (3) 全部の FS に、中身の違う WRITE と読み返し・作成・RENAME・削除を同時に流し、最後の 1 つは unmount と mount を繰り返す。中身・数えが合うこと
 *  (4) 1 つだけに負荷を掛け、ほかの FS の step が FS_IDLE_US ごとになること(noidle = 陰性対照: 毎回進めるので多い)
 *  (5) 1 つずつ下ろし、残りが動くこと。全部の fsck が誤り 0、資源が全部返ること */
#define MF_BLK  65536u
#define MF_NF   4u
#define MF_NQ   16u
#define MF_N    4u       /* fsmfs と fsmff の FS の数(256 個は fsmax)*/
typedef struct {
    ufs_fs_t id;
    blk_vol_t vol;
    vfs_fh_t root, f[MF_NF];
    sh_req_t q[MF_NQ], m;
    uint32_t gen[MF_NQ];
    uint8_t rd[MF_NQ];
    char n1[24], n2[24];
    uint32_t mn, mst;
    uint64_t nw, nr, nmeta, nmnt;
    int st, md, mstat;      /* st: 0 載っている、1 下ろす途中、2 載せる途中 */
    int fail;               /* 障害を起こした FS: EIO を誤りにしない(fsmff)*/
    uint8_t amb[MF_NQ];     /* EIO で終わった WRITE: 中身は前か後か分からない */
    uint64_t neio, nok;
    uint32_t seen;          /* 引き継ぎを見た(fsmax)*/
} mf_t;
static mf_t s_mf[FS_SHS];
static uint32_t s_mf_nq = MF_NQ;   /* 1 つの FS の同時の READ / WRITE の数(fsmax では 4)*/
static uint8_t s_mf_buf[FS_SHS * 4u][MF_BLK], s_mf_x[MF_BLK];
static uint8_t *mf_b(uint32_t x, uint32_t j) { return s_mf_buf[x * s_mf_nq + j]; }
static void mf_cb(void *a, int st) { mf_t *m = (mf_t *)a; m->mstat = st; __atomic_store_n(&m->md, 1, __ATOMIC_RELEASE); }
static uint32_t mf_seed(const mf_t *m, uint32_t j) { return ((uint32_t)(m - s_mf) + 1u) * 1000003u + j * 97u + m->gen[j] * 7919u; }
static int mf_bad;
/* 受け付けられない: 障害にした FS は、ノード 0 を引き継げないと外れる(ノード 0 はどのコアにも載る。段階 29.3c)*/
static void mf_sub_bad(mf_t *m) { if (m->fail) m->neio++; else if (mf_bad++ < 4) uart_printf("  NG FS %u が操作を受け付けない\n", (uint32_t)(m - s_mf)); }
/* 1 つの FS を進める。戻り値: まだ出ている操作がある */
static int mf_run(mf_t *m, int stop)
{
    const uint32_t x = (uint32_t)(m - s_mf);
    int left = 0;
    for (uint32_t j = 0; j < s_mf_nq; j++) {
        sh_req_t *q = &m->q[j];
        if (q->busy == 2 && m->fail && q->op.status != VFS_OK) {
            m->neio++;
            if (!m->rd[j]) m->amb[j] = 1;
            q->busy = 0;
        } else if (q->busy == 2) {
            m->nok++;
            if (!m->rd[j]) m->amb[j] = 0;
            if (q->op.status != VFS_OK || q->op.count != MF_BLK) { mf_bad++; uart_printf("  NG FS %u の %s %u: %d\n", x, m->rd[j] ? "READ" : "WRITE", j, q->op.status); }
            if (m->rd[j]) {
                fill_pattern(s_mf_x, (uint64_t)j * MF_BLK, MF_BLK, mf_seed(m, j));
                if (memcmp(s_mf_x, mf_b(x, j), MF_BLK) != 0) { if (mf_bad++ < 4) uart_printf("  NG FS %u の中身(%u)\n", x, j); }
                m->nr++;
            } else m->nw++;
            q->busy = 0;
        }
        if (q->busy == 0 && !stop && !m->amb[j]) {
            memset(&q->op, 0, sizeof(q->op));
            m->rd[j] = m->gen[j] != 0u && !m->rd[j];
            if (!m->rd[j]) { m->gen[j]++; fill_pattern(mf_b(x, j), (uint64_t)j * MF_BLK, MF_BLK, mf_seed(m, j)); }
            else memset(mf_b(x, j), 0, MF_BLK);
            q->op.type = m->rd[j] ? VFS_OP_READ : VFS_OP_WRITE;
            q->op.fh = m->f[j % MF_NF]; q->op.off = (uint64_t)j * MF_BLK; q->op.len = MF_BLK; q->op.buf = mf_b(x, j);
            q->op.done = sh_cb; q->op.ctx = q;
            q->busy = 1;
            if (vfs_submit(m->id, &q->op) != 0) { mf_sub_bad(m); q->busy = 0; }
        }
        left |= q->busy == 1;
    }
    sh_req_t *q = &m->m;
    if (q->busy == 2) {
        if (q->op.status != VFS_OK && m->fail) m->neio++;
        else if (q->op.status != VFS_OK) { mf_bad++; uart_printf("  NG FS %u の %s %s: %d(fs_ops.c:%u)\n", x, vfs_op_name(q->op.type), m->n1, q->op.status, (unsigned)q->op.p.why); }
        q->busy = 0; m->nmeta++; m->mst = (m->mst + 1u) % 3u;
        if (m->mst == 0) m->mn++;
    }
    if (q->busy == 0 && !stop) {   /* 作る → 名前を変える → 消す(4 つに 1 つは残す)*/
        if (m->mst == 2u && (m->mn & 3u) == 0u) { m->mst = 0; m->mn++; }
        snprintf(m->n1, sizeof(m->n1), "%c%u", m->mst == 2u ? 'd' : 'c', m->mn);
        snprintf(m->n2, sizeof(m->n2), "d%u", m->mn);
        memset(&q->op, 0, sizeof(q->op));
        q->op.type = m->mst == 0 ? VFS_OP_CREATE : m->mst == 1u ? VFS_OP_RENAME : VFS_OP_REMOVE;
        q->op.fh = m->root; q->op.name = m->n1;
        if (m->mst == 0) { q->op.sattr.mask = VFS_SA_MODE; q->op.sattr.mode = 0644; }
        if (m->mst == 1u) { q->op.fh2 = m->root; q->op.name2 = m->n2; }
        q->op.done = sh_cb; q->op.ctx = q;
        q->busy = 1;
        if (vfs_submit(m->id, &q->op) != 0) { mf_sub_bad(m); q->busy = 0; }
    }
    return left || q->busy == 1;
}
static int mf_wait(mf_t *m, uint32_t ms)
{
    const uint64_t t0 = timer_now();
    while (!__atomic_load_n(&m->md, __ATOMIC_ACQUIRE)) { job_scheduler_tick(); if (timeout_ms(t0, ms)) return -999; }
    return m->mstat;
}
static uint64_t mf_steps(uint32_t id)
{
    uint64_t s = 0;
    for (uint32_t k = 0; k < fs_node_count(); k++) s += g_fs_core[k].use[id].st_steps;
    return s;
}
static int mf_audit(void) { return fs_core_audit(&g_fs_core[0]); }   /* ほかのノードの組は、そのコアが変えているので下りた後に見る */
int fs_mfs_test(int noidle)
{
    static vfs_op_t op;
    int fails = 0;
    mf_bad = 0;
    uart_printf("[fsmfs] %u 個の FS を同時に mount する(%u ノード)%s\n", MF_N, fs_node_cfg_count(), noidle ? "(陰性対照: 暇な FS も毎回進める)" : "");
    memset(s_mf, 0, sizeof(s_mf));
    for (uint32_t i = 0; i < MF_N; i++) {
        s_mf[i].vol = 3u + i;
        blk_emul_vol_delete(s_mf[i].vol);
        if (blk_emul_vol_create(s_mf[i].vol, 128) != 0 || fs_mkfs(blk_emul_ops(), s_mf[i].vol, &s_mkopt) != 0) { uart_printf("[fsmfs] 不合格(mkfs)\n"); return -1; }
    }
    fs_test_init();
    /* (1) */
    for (uint32_t i = 0; i < MF_N; i++) if (ufs_mount_ex(s_mf[i].vol, &s_mf[i].id, mf_cb, &s_mf[i]) != 0) { uart_printf("  NG mount %u を始められない\n", i); fails++; s_mf[i].md = 1; s_mf[i].mstat = -1; }
    for (uint32_t i = 0; i < MF_N; i++) {
        const int r = mf_wait(&s_mf[i], 30000);
        if (r != 0) { uart_printf("  NG mount %u -> %d\n", i, r); fails++; }
        for (uint32_t j = 0; j < i; j++) if (s_mf[j].id == s_mf[i].id) { uart_printf("  NG 番号 %u が重なる\n", s_mf[i].id); fails++; }
    }
    if (fails) { uart_printf("[fsmfs] 不合格(mount)\n"); return -1; }
    const int same = ufs_mount_ex(s_mf[1].vol, NULL, mf_cb, &s_mf[0]);
    if (same != -VFS_EBUSY) { uart_printf("  NG 同じボリュームの mount %d\n", same); fails++; }
    for (uint32_t i = 0; i < MF_N; i++) {
        mf_t *m = &s_mf[i];
        (void)vfs_root(m->id, &m->root);
        s_tfs = m->id;
        for (uint32_t k = 0; k < MF_NF; k++) {
            char nm[8];
            snprintf(nm, sizeof(nm), "f%u", k);
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_CREATE; op.fh = m->root; op.name = nm; op.sattr.mask = VFS_SA_MODE; op.sattr.mode = 0644;
            fails += run_op(&op) != 0;
            m->f[k] = (vfs_fh_t){ m->root.fsid, op.attr.ino, op.attr.gen };
        }
    }
    /* (2) */
    int acc = 0;
    for (uint32_t a = 0; a < MF_N; a++) for (uint32_t b = 0; b < MF_N; b++) {
        if (a == b) continue;
        s_tfs = s_mf[a].id;
        for (int t = 0; t < 4; t++) {
            memset(&op, 0, sizeof(op));
            op.fh = t < 2 ? s_mf[b].f[0] : t == 2 ? s_mf[a].root : s_mf[a].f[0];
            op.type = t == 0 ? VFS_OP_GETATTR : t == 1 ? VFS_OP_WRITE : t == 2 ? VFS_OP_RENAME : VFS_OP_LINK;
            if (t == 1) { op.len = 4096; op.buf = s_mf_x; }
            if (t == 2) { op.name = "f1"; op.fh2 = s_mf[b].root; op.name2 = "z"; }
            if (t == 3) { op.name = "z"; op.fh2 = s_mf[b].root; }
            const int r = run_op(&op);
            if (r != VFS_ESTALE) { if (acc++ < 4) uart_printf("  NG FS %u が FS %u のハンドルを受けた(%s -> %d)\n", a, b, vfs_op_name(op.type), r); }
        }
        if (vfs_fsid_ok(s_mf[a].id, s_mf[b].root.fsid)) acc++;
    }
    fails += acc != 0;
    /* (3) */
    mf_t *const last = &s_mf[MF_N - 1u];
    blk_emul_cmd("delay 100");
    uint64_t t0 = timer_now();
    uint32_t ticks = 0;
    int audit = 0;
    for (int stop = 0, left = 1; left && !mf_bad && !audit;) {
        if (!stop && timeout_ms(t0, noidle ? 300 : 2500)) stop = 1;
        left = !stop;
        for (uint32_t i = 0; i < MF_N; i++) if (&s_mf[i] != last) left |= mf_run(&s_mf[i], stop);
        if (last->st == 0) {
            const int hold = stop || (last->nw + last->nr) / 100u > last->nmnt;   /* 100 回ごとに載せ直す */
            const int l = mf_run(last, hold);
            left |= l;
            if (hold && !l && !stop) { last->md = 0; if (ufs_unmount_ex(last->id, mf_cb, last) != 0) mf_bad++; last->st = 1; }
        } else if (__atomic_load_n(&last->md, __ATOMIC_ACQUIRE)) {
            if (last->mstat != 0) { mf_bad++; uart_printf("  NG 載せ直し(%d): %d\n", last->st, last->mstat); }
            else if (last->st == 1) {
                const ufs_fs_t o = last->id;
                last->md = 0;
                const int r = ufs_mount_ex(last->vol, &last->id, mf_cb, last);
                if (r != 0 || last->id != o) { mf_bad++; uart_printf("  NG 載せ直しの mount %d(番号 %u)\n", r, last->id); }
                last->st = 2;
            } else { last->st = 0; last->nmnt++; }
            left = 1;
        } else left = 1;
        job_scheduler_tick();
        if ((++ticks & 4095u) == 0) audit += mf_audit();
        if (timeout_ms(t0, 30000)) { uart_printf("  NG 残った操作が終わらない\n"); mf_bad++; }
    }
    blk_emul_cmd("delay 0");
    for (uint32_t i = 0; i < MF_N; i++)
        uart_printf("  FS %u: WRITE %llu、READ %llu、作成など %llu、載せ直し %llu\n", s_mf[i].id, (unsigned long long)s_mf[i].nw,
                    (unsigned long long)s_mf[i].nr, (unsigned long long)s_mf[i].nmeta, (unsigned long long)s_mf[i].nmnt);
    for (uint32_t i = 0; i < MF_N; i++) if (s_mf[i].nw == 0 || s_mf[i].nr == 0 || s_mf[i].nmeta == 0) { uart_printf("  NG 進まない FS がある\n"); fails++; }
    if (last->nmnt < 2u && !noidle) { uart_printf("  NG 載せ直しが起きていない\n"); fails++; }
    /* (4) */
    uint64_t s0[MF_N], idle_max = 0, busy_st = 0, ran_ms = 0;
    if (!mf_bad && !audit) {
        t0 = timer_now();
        /* 先に負荷を掛けておく: 負荷の側がキャッシュを空けるために、ほかの FS に checkpoint を頼む(fs_core_press。初めの 1 秒ほどに 1〜3 回)。それは
         * 本当の用事なので、0.8 秒の間どの FS にも用事が無かったのを見てから測る(6 秒まで)*/
        for (int calm = 0; calm < 8 && !timeout_ms(t0, 6000);) {
            const uint64_t tw = timer_now();
            for (uint32_t i = 1; i < MF_N; i++) s0[i] = mf_steps(s_mf[i].id);
            while (!timeout_ms(tw, 100)) { (void)mf_run(&s_mf[0], 0); job_scheduler_tick(); }
            calm++;
            for (uint32_t i = 1; i < MF_N; i++) if (mf_steps(s_mf[i].id) - s0[i] > 130u * fs_node_count()) calm = 0;
        }
        g_fs_test_noidle = noidle;
        for (uint32_t i = 0; i < MF_N; i++) s0[i] = mf_steps(s_mf[i].id);
        t0 = timer_now();
        while (!timeout_ms(t0, 300)) { (void)mf_run(&s_mf[0], 0); job_scheduler_tick(); }
        ran_ms = get_us_from(t0) / 1000u;
        for (uint32_t i = 0; i < MF_N; i++) {
            const uint64_t d = mf_steps(s_mf[i].id) - s0[i];
            if (i == 0) busy_st = d; else if (d > idle_max) idle_max = d;
        }
        g_fs_test_noidle = 0;
        while (mf_run(&s_mf[0], 1)) job_scheduler_tick();
    }
    const uint64_t lim = (ran_ms * 1000u / FS_IDLE_US + 1u) * fs_node_count() * 2u;   /* 1 回ずつの見込みの 2 倍まで */
    uart_printf("  暇な FS の step: 最大 %llu 回(%llu ms、上限 %llu)、負荷のある FS は %llu 回\n", (unsigned long long)idle_max, (unsigned long long)ran_ms,
                (unsigned long long)lim, (unsigned long long)busy_st);
    const int idle_ok = idle_max <= lim;
    /* (5) */
    for (uint32_t i = 0; i < MF_N; i++) {
        mf_t *m = &s_mf[i];
        for (uint32_t j = i; j < MF_N && !mf_bad; j++) {   /* 残っている FS の中身を見る */
            s_tfs = s_mf[j].id;
            for (uint32_t b = 0; b < MF_NQ; b++) {
                memset(&op, 0, sizeof(op));
                op.type = VFS_OP_READ; op.fh = s_mf[j].f[b % MF_NF]; op.off = (uint64_t)b * MF_BLK; op.len = MF_BLK; op.buf = s_mf_buf[0];
                fill_pattern(s_mf_x, op.off, MF_BLK, mf_seed(&s_mf[j], b));
                if (run_op(&op) != 0 || memcmp(s_mf_x, s_mf_buf[0], MF_BLK) != 0) { mf_bad++; uart_printf("  NG FS %u を下ろす前の、FS %u の中身(%u)\n", i, j, b); }
            }
        }
        m->md = 0;
        const int u = ufs_unmount_ex(m->id, mf_cb, m) != 0 ? -1 : mf_wait(m, 30000);
        if (u != 0) { uart_printf("  NG FS %u の unmount %d\n", i, u); fails++; }
        audit += mf_audit();
    }
    s_tfs = 0;
    t0 = timer_now();
    for (uint32_t k = 0; k < fs_node_count(); k++) {
        const fs_core_t *cr = &g_fs_core[k];
        while (fs_core_active(cr) && !timeout_ms(t0, 5000)) job_scheduler_tick();
        if (fs_core_active(cr) || cr->non || cr->rcb.used || cr->rslot.used || cr->rio.used) { uart_printf("  NG ノード %u の組に残り\n", k); fails++; }
        audit += fs_core_audit(cr);
    }
    for (uint32_t i = 0; i < MF_N; i++) if (fsck_vol(s_mf[i].vol, 1, NULL) != 0) fails++;
    /* 同じ fsid(写したボリューム)を 2 つ同時に mount しない */
    s_snap_done = 0;
    const blk_ops_t *bo = blk_emul_ops();
    int dup = -1000;
    blk_snap_t list[8];
    blk_emul_vol_delete(s_mf[3].vol);   /* 置き場の番号を空ける */
    if (bo->snap_create(s_mf[0].vol, "dup", snap_cb, NULL) == BLK_OK && wait_flag(&s_snap_done, 20000) == 0 && bo->snap_list(s_mf[0].vol, list, 8) == 1) {
        s_mf[0].md = s_mf[1].md = 0;
        if (ufs_mount_ex(s_mf[0].vol, &s_mf[0].id, mf_cb, &s_mf[0]) == 0 && mf_wait(&s_mf[0], 30000) == 0 &&
            ufs_mount_ex(list[0].id, NULL, mf_cb, &s_mf[1]) == 0) dup = mf_wait(&s_mf[1], 30000);
        s_mf[0].md = 0;
        if (ufs_unmount_ex(s_mf[0].id, mf_cb, &s_mf[0]) != 0 || mf_wait(&s_mf[0], 30000) != 0) fails++;
        blk_emul_vol_delete(list[0].id);
    }
    if (dup != -VFS_EBUSY) { uart_printf("  NG 同じ fsid の mount %d\n", dup); fails++; }
    for (uint32_t i = 0; i < MF_N; i++) blk_emul_vol_delete(s_mf[i].vol);
    const int base = fails == 0 && mf_bad == 0 && audit == 0;
    if (!base) uart_printf("  NG 失敗 %d、中身と状態の誤り %d、数えの誤り %d\n", fails, mf_bad, audit);
    if (!noidle) {
        if (!idle_ok && !g_fs_part_shake) uart_printf("  NG 暇な FS の step が多い\n");   /* 参加の増減を続ける間は暇にならない */
        uart_printf("[fsmfs] %s\n", base && (idle_ok || g_fs_part_shake) ? "合格" : "不合格");
        return base && idle_ok ? 0 : -1;
    }
    uart_printf("[fsmfs] 暇な FS の step が多い -- %s\n", base && !idle_ok ? "陰性対照どおり" : "陰性対照にならない");
    return base && !idle_ok ? 0 : -1;
}

static int sp_parse(const char *s);
/* ---- (段階 17.1d)複数の FS での引き継ぎと障害 ----
 *  fsmff stop <ノード> <点>  全部の FS に負荷を流し、最後の 1 つは載せ直しを繰り返しながら、ノードを止める。全部の FS が続き、中身が合うこと
 *  fsmff lost <ノード> <点> 同じだが、1 つの FS は引き継ぐ前からボリュームが EIO を返す。引き継げない FS だけが EIO を返すこと
 *  fsmff fail               1 つの FS のボリュームの I/O を全部 EIO にする。その FS だけが EIO を返し、ほかは続くこと。資源を返すこと。
 *                           下ろして(EIO)載せ直すと、答えた WRITE の中身が残っていること */
static int mf_fs_ready(mf_t *m)
{
    static vfs_op_t op;
    int bad = vfs_root(m->id, &m->root) != 0;
    s_tfs = m->id;
    for (uint32_t k = 0; k < MF_NF; k++) {
        char nm[8];
        snprintf(nm, sizeof(nm), "f%u", k);
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_CREATE; op.fh = m->root; op.name = nm; op.sattr.mask = VFS_SA_MODE; op.sattr.mode = 0644;
        bad += run_op(&op) != 0;
        m->f[k] = (vfs_fh_t){ m->root.fsid, op.attr.ino, op.attr.gen };
    }
    s_tfs = 0;
    return bad;
}
static int mf_check(mf_t *m, const char *when)
{
    static vfs_op_t op;
    int bad = 0;
    s_tfs = m->id;
    for (uint32_t b = 0; b < s_mf_nq; b++) {
        if (m->amb[b] || m->gen[b] == 0) continue;
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_READ; op.fh = m->f[b % MF_NF]; op.off = (uint64_t)b * MF_BLK; op.len = MF_BLK; op.buf = s_mf_buf[0];
        fill_pattern(s_mf_x, op.off, MF_BLK, mf_seed(m, b));
        const int r = run_op(&op);
        if (r != 0 || memcmp(s_mf_x, s_mf_buf[0], MF_BLK) != 0) { bad++; uart_printf("  NG %s FS %u の中身(%u): %d\n", when, (uint32_t)(m - s_mf), b, r); }
    }
    s_tfs = 0;
    return bad;
}
int fs_mff_test(const char *arg)
{
    char how[8] = "", pt[12] = "step";
    unsigned node = 0;
    (void)sscanf(arg, "%7s %u %11s", how, &node, pt);
    const int lost = !strcmp(how, "lost"), stop = lost || !strcmp(how, "stop"), fail = lost || !strcmp(how, "fail");
    if ((!stop && !fail) || (stop && (node == 0 || node >= fs_node_cfg_count()))) { uart_printf("fsmff stop|lost <ノード> <点> | fail\n"); return -1; }
    int fails = 0;
    mf_bad = 0;
    memset(s_mf, 0, sizeof(s_mf));
    uart_printf("[fsmff] FS %u 個、%u ノード、%s\n", MF_N, fs_node_cfg_count(), arg);
    fs_test_init();
    for (uint32_t i = 0; i < MF_N; i++) {
        mf_t *m = &s_mf[i];
        m->vol = 3u + i;
        blk_emul_vol_delete(m->vol);
        if (blk_emul_vol_create(m->vol, 128) != 0 || fs_mkfs(blk_emul_ops(), m->vol, &s_mkopt) != 0 || ufs_mount_ex(m->vol, &m->id, mf_cb, m) != 0) { uart_printf("[fsmff] 不合格(mkfs)\n"); return -1; }
    }
    for (uint32_t i = 0; i < MF_N; i++) fails += mf_wait(&s_mf[i], 30000) != 0 || mf_fs_ready(&s_mf[i]);
    if (fails) { uart_printf("[fsmff] 不合格(mount)\n"); return -1; }
    if (stop && g_fs_core[node].core == (unsigned)smp_core_index()) { uart_printf("[fsmff] 不合格(ノード %u は試験を流しているコアに載っている)\n", node); return -1; }
    mf_t *const last = &s_mf[MF_N - 1u], *const vic = &s_mf[1];
    blk_emul_cmd("delay 100");
    const uint64_t t0 = timer_now();
    uint64_t ok0[MF_N], t_hit = 0, mn0 = 0;
    int hit = 0;
    for (int end = 0, left = 1; left && !mf_bad;) {
        if (!hit && timeout_ms(t0, 400)) {
            hit = 1;
            t_hit = timer_now();
            for (uint32_t i = 0; i < MF_N; i++) ok0[i] = s_mf[i].nok;
            mn0 = last->nmnt;
            if (stop) fails += fs_node_stop(g_fs[s_mf[0].id].sh, node, sp_parse(pt)) != 0;
            if (fail) {
                char c[40];
                vic->fail = 1;
                snprintf(c, sizeof(c), "fail any 1000000 %u", vic->vol);
                blk_emul_cmd(c);
            }
        }
        if (!end && hit && timeout_ms(t_hit, 2500)) end = 1;
        left = !end;
        for (uint32_t i = 0; i < MF_N; i++) if (&s_mf[i] != last) left |= mf_run(&s_mf[i], end);
        if (last->st == 0) {
            const int hold = end || (last->nw + last->nr) / 50u > last->nmnt;
            const int l = mf_run(last, hold);
            left |= l;
            if (hold && !l && !end) { last->md = 0; if (ufs_unmount_ex(last->id, mf_cb, last) != 0) mf_bad++; last->st = 1; }
        } else {
            left = 1;
            if (__atomic_load_n(&last->md, __ATOMIC_ACQUIRE)) {
                if (last->mstat != 0) { mf_bad++; uart_printf("  NG 載せ直し(%d): %d\n", last->st, last->mstat); }
                else if (last->st == 1) { last->md = 0; const int r = ufs_mount_ex(last->vol, &last->id, mf_cb, last); if (r) { mf_bad++; uart_printf("  NG mount %d\n", r); } last->st = 2; }
                else { last->st = 0; last->nmnt++; }
            }
        }
        job_scheduler_tick();
        if (timeout_ms(t0, 20000)) { uart_printf("  NG 残った操作が終わらない\n"); mf_bad++; for (uint32_t i = 0; i < MF_N; i++) { fs_node_dump(&g_fs_sh[i], uart_printf); fs_node_dump_wait(&g_fs_sh[i], uart_printf); } }
    }
    blk_emul_cmd("delay 0");
    if (stop && fs_node_stop_pending(node)) { uart_printf("  NG 止める点に来なかった\n"); fails++; }
    for (uint32_t i = 0; i < MF_N; i++) {
        const uint64_t d = s_mf[i].nok - ok0[i];
        uart_printf("  FS %u: 後に終わった操作 %llu、EIO %llu、載せ直し %llu\n", i, (unsigned long long)d, (unsigned long long)s_mf[i].neio, (unsigned long long)s_mf[i].nmnt);
        if (s_mf[i].fail ? s_mf[i].neio == 0 : d < 100u) { uart_printf("  NG FS %u が続いていない / EIO を返さない\n", i); fails++; }
    }
    if (last->nmnt - mn0 < 2u) { uart_printf("  NG 後の載せ直しが %llu 回\n", (unsigned long long)(last->nmnt - mn0)); fails++; }
    if (fail && !mf_bad) {
        /* ノード 0 を引き継げなかった FS は、もう外れている(番号は、載せ直している FS が使っていることもある)。ほかのノードなら、障害のまま載っている */
        const int taken = g_fs_sh[vic->id].vol != vic->vol, off = lost && (taken || (g_fs_sh[vic->id].unmounting && !g_fs[vic->id].mounted));
        if (off) uart_printf("  障害の FS はノード 0 を失って外れた\n");
        for (uint32_t k = 0; k < fs_node_count() && !taken; k++) {
            const fs_use_t *u = &g_fs_core[k].use[vic->id];
            if (u->on || u->cb.used || u->slot.used || u->io.used) { uart_printf("  NG 障害の FS が、ノード %u の資源を持ったまま(ブロック %u、枠 %u)\n", k, u->cb.used, u->slot.used); fails++; }
        }
        vic->md = 0;
        const int u = off ? -VFS_EIO : ufs_unmount_ex(vic->id, mf_cb, vic) != 0 ? -1 : mf_wait(vic, 10000);
        blk_emul_cmd("fail clear");
        vic->md = 0;
        const int r = u == -999 ? -1 : ufs_mount_ex(vic->vol, &vic->id, mf_cb, vic) != 0 ? -1 : mf_wait(vic, 10000);
        uart_printf("  障害の FS: unmount %d、載せ直し %d(再生 %llu txn)\n", u, r, (unsigned long long)g_fs[vic->id].st.replay_txns);
        if (u != -VFS_EIO || r != 0) { uart_printf("  NG 障害の FS を下ろして載せ直す\n"); fails++; }
        vic->fail = 0;
    }
    uint64_t sm = 0, nm = 0;
    for (uint32_t i = 0; i < MF_N && !mf_bad && !fails; i++) {
        mf_bad += mf_check(&s_mf[i], "終わりの");
        for (uint32_t k = 0; k < fs_node_count(); k++) {
            const fs_t *f = fs_node_fs(&g_fs_sh[s_mf[i].id], k);
            if (f->st.step_max_us > sm) sm = f->st.step_max_us;
            if (f->ns.nstep_max_us > nm) nm = f->ns.nstep_max_us;
            if (f->st.step_max_us > 50u) uart_printf("  FS %u ノード %u: step 最大 %llu us(%s、50 us 超 %llu 回)\n", i, k, (unsigned long long)f->st.step_max_us, f->st.slow_name, (unsigned long long)f->st.steps_over50);
        }
        fails += fs_node_violations(&g_fs_sh[s_mf[i].id]) != 0;
    }
    for (uint32_t i = 0; i < MF_N && !mf_bad; i++) {
        s_mf[i].md = 0;
        const int u = ufs_unmount_ex(s_mf[i].id, mf_cb, &s_mf[i]) != 0 ? -1 : mf_wait(&s_mf[i], 20000);
        if (u != 0) { uart_printf("  NG FS %u の unmount %d\n", i, u); fails++; fs_node_dump(&g_fs_sh[s_mf[i].id], uart_printf); fs_node_dump_wait(&g_fs_sh[s_mf[i].id], uart_printf); }
    }
    const uint64_t t1 = timer_now();
    int audit = 0;
    for (uint32_t k = 0; k < fs_node_count() && !mf_bad; k++) {
        const fs_core_t *cr = &g_fs_core[k];
        while (fs_core_active(cr) && !timeout_ms(t1, 5000)) job_scheduler_tick();
        if (fs_core_active(cr) || cr->non || cr->rcb.used || cr->rslot.used || cr->rio.used) { uart_printf("  NG ノード %u の組に残り\n", k); fails++; }
        audit += fs_core_audit(cr);
    }
    for (uint32_t i = 0; i < MF_N && !mf_bad; i++) fails += fsck_vol(s_mf[i].vol, 1, NULL) != 0;
    for (uint32_t i = 0; i < MF_N; i++) blk_emul_vol_delete(s_mf[i].vol);
    const int ok = !fails && !mf_bad && !audit;
    if (!ok) uart_printf("  NG 失敗 %d、中身と状態の誤り %d、数えの誤り %d\n", fails, mf_bad, audit);
    uart_printf("  step 最大 %llu us、ノードの処理 最大 %llu us\n", (unsigned long long)sm, (unsigned long long)nm);
    uart_printf("[fsmff] %s\n", ok ? "合格" : "不合格");
    return ok ? 0 : -1;
}

/* ---- (段階 17.1e)FS を上限の数まで ----
 *  fsmax <FS の数> <ms> [止めるノード]   全部を続けて mount し、全部に READ / WRITE・作成・RENAME・削除を流し、(ノードを止めて引き継ぎ、)中身を
 *  見て、全部を unmount して fsck する。どの FS も進むこと、資源が返ること。メモリ・固定して持つブロック・step を出す */
static uint64_t rss_kib(void)
{
    char ln[128];
    uint64_t v = 0;
    FILE *f = fopen("/proc/self/status", "r");
    if (f == NULL) return 0;
    while (fgets(ln, sizeof(ln), f)) if (sscanf(ln, "VmRSS: %lu", &v) == 1) break;
    fclose(f);
    return v;
}
static void mf_pins(uint32_t nfs, const char *when)
{
    uint64_t pin = 0, used = 0, mx = 0;
    for (uint32_t k = 0; k < fs_node_count(); k++) {
        uint64_t p = 0;
        for (uint32_t i = 0; i < g_fs_core[k].ncb; i++) if (g_fs_core[k].cbs[i].state != CB_FREE) { used++; p += g_fs_core[k].cbs[i].pinned != 0; }
        pin += p;
        if (p > mx) mx = p;
    }
    uart_printf("  %s: 固定して持つブロック %llu(1 つの FS に %llu、全部で %llu MiB、1 ノードの最大 %llu / %u)、使っているブロック %llu、実メモリ %llu MiB\n", when,
                (unsigned long long)pin, (unsigned long long)(pin / nfs), (unsigned long long)(pin * 4u / 1024u), (unsigned long long)mx, g_fs_core[0].ncb,
                (unsigned long long)used, (unsigned long long)(rss_kib() / 1024u));
}
static void mf_job_steps(const char *when)
{
    for (uint32_t k = 0; k < fs_node_count(); k++) {
        uart_printf("  %s: ノード %u のジョブ 1 回の最長 %llu us、50 us 超 %llu 回\n", when, k, (unsigned long long)ticks_to_us(g_fs_core[k].jstep_max), (unsigned long long)g_fs_core[k].jstep_over50);
        g_fs_core[k].jstep_max = g_fs_core[k].jstep_over50 = 0;
    }
}
static int mf_wait_all(uint32_t n, uint32_t ms, int want)
{
    int bad = 0;
    for (uint32_t i = 0; i < n; i++) { const int r = mf_wait(&s_mf[i], ms); if (r != want) { if (bad++ < 4) uart_printf("  NG FS %u: %d\n", i, r); } }
    return bad;
}
int fs_max_test(uint32_t nfs, uint32_t ms, int stop)
{
    int fails = 0;
    if (nfs < 2u || nfs > FS_SHS) return -1;
    mf_bad = 0;
    s_mf_nq = 4;
    memset(s_mf, 0, sizeof(s_mf));
    fs_test_init();
    uart_printf("[fsmax] FS %u 個、%u ノード、キャッシュ 1 ノード %u MiB、fs_t %u、固定の表(FS の状態 %u MiB、トークン %u MiB、AG %u MiB)\n", nfs, fs_node_cfg_count(), s_cache_mib,
                (unsigned)sizeof(fs_t), (unsigned)((sizeof(fs_t) * g_fs_sz.nodes * FS_SHS) >> 20), (unsigned)(((size_t)FS_TOK_CHUNKS * FS_TOK_CHUNK * sizeof(fs_tok_t)) >> 20),
                (unsigned)(((size_t)FS_AGC_N * FS_AGC_AGS * (sizeof(fs_agt_t) + 1u)) >> 20));
    uint64_t t = timer_now();
    for (uint32_t i = 0; i < nfs; i++) {
        s_mf[i].vol = 3u + i;
        blk_emul_vol_delete(s_mf[i].vol);
        if (blk_emul_vol_create_sparse(s_mf[i].vol, 256) != 0 || fs_mkfs(blk_emul_ops(), s_mf[i].vol, &s_mkopt) != 0) { uart_printf("[fsmax] 不合格(mkfs %u)\n", i); return -1; }
    }
    uart_printf("  mkfs %llu ms、実メモリ %llu MiB\n", (unsigned long long)(get_us_from(t) / 1000u), (unsigned long long)(rss_kib() / 1024u));
    t = timer_now();
    uint64_t call_max = 0;
    for (uint32_t i = 0; i < nfs; i++) {
        const uint64_t tc = timer_now();
        const int r = ufs_mount_ex(s_mf[i].vol, &s_mf[i].id, mf_cb, &s_mf[i]);
        const uint64_t c = get_us_from(tc);
        if (c > call_max) call_max = c;
        if (r != 0) { uart_printf("[fsmax] 不合格(mount %u を始められない %d)\n", i, r); return -1; }
        job_scheduler_tick();
    }
    fails += mf_wait_all(nfs, 60000, 0);
    uart_printf("  mount %llu ms(1 つの呼び出しの最長 %llu us)\n", (unsigned long long)(get_us_from(t) / 1000u), (unsigned long long)call_max);
    if (fails) { uart_printf("[fsmax] 不合格(mount)\n"); return -1; }
    if (nfs == FS_SHS) {
        blk_emul_vol_delete(3u + nfs);
        (void)blk_emul_vol_create(3u + nfs, 64);
        const int r = ufs_mount_ex(3u + nfs, NULL, mf_cb, &s_mf[0]);
        blk_emul_vol_delete(3u + nfs);
        if (r != -VFS_ENOSPC) { uart_printf("  NG 上限を超えた mount %d\n", r); fails++; }
    }
    uint32_t tmin = 99, tmax = 0;
    for (uint32_t i = 0; i < nfs; i++) { const uint32_t b = g_fs_sh[s_mf[i].id].tok_bits; if (b < tmin) tmin = b; if (b > tmax) tmax = b; }
    uart_printf("  トークンの表 2^%u〜2^%u 枠\n", tmin, tmax);
    mf_pins(nfs, "mount の後");
    mf_job_steps("mount");
    for (uint32_t i = 0; i < nfs; i++) fails += mf_fs_ready(&s_mf[i]);
    /* 負荷 */
    blk_emul_cmd("delay 100");
    t = timer_now();
    uint64_t t_stop = 0, t_up = 0, last_ok[2] = { 0, 0 };
    (void)last_ok;
    for (int end = 0, left = 1; left && !mf_bad;) {
        if (!end && timeout_ms(t, ms)) end = 1;
        if (stop > 0 && t_stop == 0 && timeout_ms(t, ms / 3u)) { fails += fs_node_stop(&g_fs_sh[0], (uint32_t)stop, FS_SP_STEP) != 0; t_stop = timer_now(); }
        if (t_stop && !t_up && timeout_ms(t_stop, 300)) {
            uint32_t up = 0;
            for (uint32_t i = 0; i < nfs; i++) {   /* 起点は FS ごとに違う: 止めたコアに当たるノードを見る。参加していない FS は引き継ぐものが無い(段階 29.3c)*/
                const fs_sh_t *x = &g_fs_sh[i];
                const uint32_t k = fs_cn_node(x, fs_node_cn(&g_fs_sh[0], (uint32_t)stop));
                if (k >= x->nn || (fs_node_up((fs_sh_t *)(uintptr_t)x, k) && fs_node_epoch((fs_sh_t *)(uintptr_t)x, k) != 0)) s_mf[i].seen = 1;   /* 増減を続ける形では、全部が同時に落ち着くことは無い */
                up += s_mf[i].seen;
            }
            if (up == nfs) t_up = timer_now();
        }
        left = !end || (stop > 0 && !t_up);
        for (uint32_t i = 0; i < nfs; i++) { left |= mf_run(&s_mf[i], end); if ((i & 31u) == 31u) job_scheduler_tick(); }
        job_scheduler_tick();
        if (timeout_ms(t, ms + 40000u)) { uart_printf("  NG 残った操作が終わらない\n"); mf_bad++; for (uint32_t i = 0; i < nfs; i++) if (mf_run(&s_mf[i], 1)) { fs_node_dump(&g_fs_sh[i], uart_printf); fs_node_dump_wait(&g_fs_sh[i], uart_printf); break; } }
    }
    const uint64_t el = get_us_from(t);
    blk_emul_cmd("delay 0");
    uint64_t io = 0, me = 0, lo = UINT64_MAX, hi = 0, w = 0, jw = 0, sm = 0, o50 = 0;
    const char *sn = "";
    for (uint32_t i = 0; i < nfs; i++) {
        const uint64_t n = s_mf[i].nw + s_mf[i].nr;
        io += n; me += s_mf[i].nmeta;
        if (n < lo) lo = n;
        if (n > hi) hi = n;
        for (uint32_t k = 0; k < fs_node_count(); k++) {
            const fs_t *f = fs_node_fs(&g_fs_sh[s_mf[i].id], k);
            w += g_fs_core[k].use[s_mf[i].id].st_waits; jw += g_fs_core[k].use[s_mf[i].id].st_jwaits;
            if (f->st.step_max_us > sm) { sm = f->st.step_max_us; sn = f->st.slow_name; }
            o50 += f->st.steps_over50;
        }
    }
    uart_printf("  負荷 %llu ms: READ / WRITE %llu 回(FS ごとに %llu〜%llu)、作成など %llu 回、資源の待ち %llu、組み立ての場所の待ち %llu、FS の step 最大 %llu us(%s)、50 us 超 %llu 回(mount を含む)\n",
                (unsigned long long)(el / 1000u), (unsigned long long)io, (unsigned long long)lo, (unsigned long long)hi, (unsigned long long)me, (unsigned long long)w,
                (unsigned long long)jw, (unsigned long long)sm, sn, (unsigned long long)o50);
    if (lo == 0) { uart_printf("  NG 進まない FS がある\n"); fails++; }
    if (t_stop) uart_printf("  ノード %d を止めてから、%u 個の FS の全部を引き継ぐまで %llu ms\n", stop, nfs, (unsigned long long)(t_up ? ticks_to_us(t_up - t_stop) / 1000u : 0u));
    mf_pins(nfs, "負荷の後");
    mf_job_steps("負荷");
    for (uint32_t i = 0; i < nfs && !mf_bad; i++) { mf_bad += mf_check(&s_mf[i], "負荷の後の"); fails += fs_node_violations(&g_fs_sh[s_mf[i].id]) != 0; }
    /* 暇なときに、見回りだけで使う時間 */
    if (!mf_bad) {
        tick_us(1500000);
        uint64_t s0 = 0, s1 = 0;
        for (uint32_t i = 0; i < nfs; i++) s0 += mf_steps(s_mf[i].id);
        tick_us(200000);
        for (uint32_t i = 0; i < nfs; i++) s1 += mf_steps(s_mf[i].id);
        uart_printf("  暇なとき: FS の step は 1 ノード 1 ms に %llu 回\n", (unsigned long long)((s1 - s0) / 200u / fs_node_count()));
    }
    t = timer_now();
    for (uint32_t i = 0; i < nfs && !mf_bad; i++) { s_mf[i].md = 0; if (ufs_unmount_ex(s_mf[i].id, mf_cb, &s_mf[i]) != 0) { fails++; s_mf[i].md = 1; s_mf[i].mstat = -1; } }
    if (!mf_bad) fails += mf_wait_all(nfs, 60000, 0);
    uart_printf("  unmount %llu ms\n", (unsigned long long)(get_us_from(t) / 1000u));
    mf_job_steps("unmount");
    t = timer_now();
    int audit = 0;
    for (uint32_t k = 0; k < fs_node_count() && !mf_bad; k++) {
        const fs_core_t *cr = &g_fs_core[k];
        while (fs_core_active(cr) && !timeout_ms(t, 10000)) job_scheduler_tick();
        if (fs_core_active(cr) || cr->non || cr->rcb.used || cr->rslot.used || cr->rio.used) { uart_printf("  NG ノード %u の組に残り\n", k); fails++; }
        audit += fs_core_audit(cr);
    }
    for (uint32_t i = 0; i < nfs && !mf_bad; i++) fails += fsck_vol(s_mf[i].vol, 1, NULL) != 0;
    for (uint32_t i = 0; i < nfs; i++) blk_emul_vol_delete(s_mf[i].vol);
    s_mf_nq = MF_NQ;
    const int ok = !fails && !mf_bad && !audit;
    if (!ok) uart_printf("  NG 失敗 %d、中身と状態の誤り %d、数えの誤り %d\n", fails, mf_bad, audit);
    uart_printf("[fsmax] %s\n", ok ? "合格" : "不合格");
    return ok ? 0 : -1;
}

/* ---- (段階 29.3c)参加するノードの数 ----
 *  fspart <FS の数> [負荷を掛ける FS の数]
 *  (1) 全部を mount して放っておくと、どの FS も 1 ノードだけになり、載るコアが偏らないこと
 *  (2) 1 つの FS だけに負荷を掛けると、その FS は上限(組の数とノードの数の小さい方)まで広がり、ほかは 1 ノードのままであること。やめると 1 ノードに戻ること
 *  (3) 組が 8 の FS のいくつかに負荷を掛けて広げると、合わせて全部のコアに載ること(置き方を見るので、増やす目安を 1 % に下げる)
 *  中身が合うこと、fsck の誤りが 0 であること。fs partmin all を先に流すと (1) が不合格になる(陰性対照)*/
#define PT_FILES 32u
#define PT_Q     256u
typedef struct { vfs_op_t op; mf_t *m; volatile int busy; uint32_t n; } pt_q_t;
static pt_q_t s_ptq[PT_Q];
static vfs_fh_t s_ptf[16][PT_FILES];
static volatile int s_pt_stop, s_pt_bad;
static volatile uint64_t s_pt_n;
static void pt_submit(pt_q_t *q);
static void pt_cb(vfs_op_t *op)
{
    pt_q_t *q = (pt_q_t *)op->ctx;
    if (op->status != VFS_OK || op->count != MF_BLK) __atomic_fetch_add(&s_pt_bad, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&s_pt_n, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&q->busy, 2, __ATOMIC_RELEASE);
}
static void pt_submit(pt_q_t *q)
{
    const uint32_t i = (uint32_t)(q - s_ptq);
    memset(&q->op, 0, sizeof(q->op));
    q->op.type = VFS_OP_WRITE;
    q->op.fh = s_ptf[q->m - s_mf][i % PT_FILES];
    q->op.off = (uint64_t)(i / PT_FILES) * MF_BLK;
    q->op.len = MF_BLK;
    q->op.buf = s_mf_buf[i];
    q->op.done = pt_cb;
    q->op.ctx = q;
    q->busy = 1;
    if (vfs_submit(q->m->id, &q->op) != 0) { s_pt_bad++; q->busy = 0; }
}
/* 負荷を 1 周進める。戻り値: まだ出ている操作がある */
static int pt_run(uint32_t nq)
{
    int left = 0;
    for (uint32_t i = 0; i < nq; i++) {
        pt_q_t *q = &s_ptq[i];
        if (__atomic_load_n(&q->busy, __ATOMIC_ACQUIRE) == 2) q->busy = 0;
        if (q->busy == 0 && !s_pt_stop) pt_submit(q);
        left |= q->busy != 0;
    }
    return left;
}
static uint32_t pt_lim(const mf_t *m) { const uint32_t s = fs_node_fs(&g_fs_sh[m->id], 0)->sbc.nsets, n = fs_node_count(); return s < n ? s : n; }
/* FS の参加が want(0 = 上限)で落ち着いている数 */
static uint32_t pt_at(uint32_t nfs, uint32_t want)
{
    uint32_t c = 0;
    for (uint32_t i = 0; i < nfs; i++) c += __atomic_load_n(&g_fs_sh[s_mf[i].id].nn, __ATOMIC_ACQUIRE) == (want ? want : pt_lim(&s_mf[i])) && fs_part_ready(&g_fs_sh[s_mf[i].id]);
    return c;
}
int fs_part_test(uint32_t nfs, uint32_t nld)
{
    int fails = 0;
    if (nfs < 2u || nfs > FS_SHS || nld < 1u || nld > 16u || nld > nfs) return -1;
    memset(s_mf, 0, sizeof(s_mf));
    memset(s_ptq, 0, sizeof(s_ptq));
    s_pt_bad = s_pt_stop = 0;
    s_pt_n = 0;
    s_mf_nq = 4;
    fs_test_init();
    uart_printf("[fspart] FS %u 個、%u ノード\n", nfs, fs_node_cfg_count());
    for (uint32_t i = 0; i < nfs; i++) {
        s_mf[i].vol = 3u + i;
        blk_emul_vol_delete(s_mf[i].vol);
        if (blk_emul_vol_create_sparse(s_mf[i].vol, 256) != 0 || fs_mkfs(blk_emul_ops(), s_mf[i].vol, &s_mkopt) != 0 ||
            ufs_mount_ex(s_mf[i].vol, &s_mf[i].id, mf_cb, &s_mf[i]) != 0) { uart_printf("[fspart] 不合格(用意 %u)\n", i); return -1; }
        job_scheduler_tick();
    }
    if (mf_wait_all(nfs, 60000, 0)) { uart_printf("[fspart] 不合格(mount)\n"); return -1; }
    const uint32_t ncn = fs_node_count();
    /* (1) */
    tick_us(200000);
    uint32_t on[FS_NODES_MAX] = { 0 }, lo = ~0u, hi = 0, c1 = pt_at(nfs, 1u);
    for (uint32_t i = 0; i < nfs; i++) on[fs_node_cn(&g_fs_sh[s_mf[i].id], 0)]++;
    for (uint32_t k = 0; k < ncn; k++) { if (on[k] < lo) lo = on[k]; if (on[k] > hi) hi = on[k]; }
    uart_printf("  (1) 暇な FS: 1 ノードだけの FS %u / %u、1 つのコアに載る FS %u〜%u 個\n", c1, nfs, lo, hi);
    if (c1 != nfs || hi - lo > 1u) { uart_printf("  NG 暇な FS が 1 ノードだけにならない、またはコアが偏る\n"); fails++; }
    /* 用意: 負荷のファイル */
    static vfs_op_t op;
    for (uint32_t i = 0; i < nld; i++) {
        fails += mf_fs_ready(&s_mf[i]);
        s_tfs = s_mf[i].id;
        for (uint32_t k = 0; k < PT_FILES; k++) {
            char nm[8];
            snprintf(nm, sizeof(nm), "p%u", k);
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_CREATE; op.fh = s_mf[i].root; op.name = nm; op.sattr.mask = VFS_SA_MODE; op.sattr.mode = 0644;
            fails += run_op(&op) != 0;
            s_ptf[i][k] = (vfs_fh_t){ s_mf[i].root.fsid, op.attr.ino, op.attr.gen };
        }
    }
    for (uint32_t i = 0; i < PT_Q; i++) fill_pattern(s_mf_buf[i], (uint64_t)i * MF_BLK, MF_BLK, i + 1u);
    /* (2)(3) */
    for (int ph = 0; ph < 2 && !fails; ph++) {
        const uint32_t n = ph ? nld : 1u, up0 = g_fs_part_up;
        if (ph) g_fs_part_up = 1;
        for (uint32_t i = 0; i < PT_Q; i++) s_ptq[i].m = &s_mf[i % n];
        s_pt_stop = 0;
        const uint64_t t0 = timer_now(), n0 = s_pt_n;
        uint64_t t_full = 0;
        uint32_t cores = 0;
        while (!timeout_ms(t0, 4000) && !s_pt_bad) {
            (void)pt_run(PT_Q);
            job_scheduler_tick();
            if (!t_full && pt_at(n, 0) == n) {
                t_full = timer_now();
                uint64_t m = 0;
                for (uint32_t i = 0; i < n; i++) for (uint32_t k = 0; k < g_fs_sh[s_mf[i].id].nn; k++) m |= 1ull << fs_node_cn(&g_fs_sh[s_mf[i].id], k);
                cores = (uint32_t)__builtin_popcountll(m);
            }
            if (t_full && timeout_ms(t_full, 500)) break;
        }
        const uint32_t others = nfs > n ? pt_at(nfs, 1u) : 0u;
        const uint64_t us = get_us_from(t0), cnt = s_pt_n - n0;
        s_pt_stop = 1;
        const uint64_t t1 = timer_now();
        while (pt_run(PT_Q) && !timeout_ms(t1, 20000)) job_scheduler_tick();
        uart_printf("  (%d) 負荷 %u 個: 全部が上限(%u ノード)まで %lld ms、載ったコア %u / %u、ほかの 1 ノードのままの FS %u / %u、WRITE %llu 回/秒、誤り %d\n", ph + 2, n, pt_lim(&s_mf[0]),
                    t_full ? (long long)(ticks_to_us(t_full - t0) / 1000u) : -1ll, cores, ncn, others, nfs - n, (unsigned long long)(cnt * 1000000u / us), s_pt_bad);
        if (!t_full || others != nfs - n || s_pt_bad) { uart_printf("  NG 広がらない、またはほかの FS も広がった\n"); fails++; for (uint32_t i = 0; i < n && i < 2u; i++) fs_node_dump(&g_fs_sh[s_mf[i].id], uart_printf); }
        if (ph && n * pt_lim(&s_mf[0]) >= ncn && cores != ncn) { uart_printf("  NG 載らないコアがある\n"); fails++; }
        g_fs_part_up = up0;
        const uint64_t t2 = timer_now();
        while (pt_at(nfs, 1u) != nfs && !timeout_ms(t2, g_fs_part_idle_ms + 5000u)) job_scheduler_tick();
        uart_printf("      やめてから %llu ms で、1 ノードだけの FS %u / %u\n", (unsigned long long)(get_us_from(t2) / 1000u), pt_at(nfs, 1u), nfs);
        if (pt_at(nfs, 1u) != nfs) { uart_printf("  NG 1 ノードに戻らない\n"); fails++; }
        for (uint32_t i = 0; i < PT_Q && !fails; i++) {
            s_tfs = s_ptq[i].m->id;
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_READ; op.fh = s_ptf[s_ptq[i].m - s_mf][i % PT_FILES]; op.off = (uint64_t)(i / PT_FILES) * MF_BLK; op.len = MF_BLK; op.buf = s_mf_x;
            if (run_op(&op) != 0 || memcmp(s_mf_x, s_mf_buf[i], MF_BLK) != 0) { uart_printf("  NG 中身 %u\n", i); fails++; }
        }
    }
    s_tfs = 0;
    uint64_t um = 0;
    for (uint32_t i = 0; i < nfs; i++) if (g_fs_sh[s_mf[i].id].pt_down_us > um) um = g_fs_sh[s_mf[i].id].pt_down_us;
    uart_printf("  離脱の最長 %llu us\n", (unsigned long long)um);
    mf_job_steps("増減");
    for (uint32_t i = 0; i < nfs; i++) { fails += fs_node_violations(&g_fs_sh[s_mf[i].id]) != 0; s_mf[i].md = 0; if (ufs_unmount_ex(s_mf[i].id, mf_cb, &s_mf[i]) != 0) { fails++; s_mf[i].md = 1; s_mf[i].mstat = -1; } }
    fails += mf_wait_all(nfs, 60000, 0);
    for (uint32_t i = 0; i < nfs; i++) fails += fsck_vol(s_mf[i].vol, 1, NULL) != 0;
    for (uint32_t i = 0; i < nfs; i++) blk_emul_vol_delete(s_mf[i].vol);
    s_mf_nq = MF_NQ;
    uart_printf("[fspart] %s\n", fails ? "不合格" : "合格");
    return fails ? -1 : 0;
}

/* fspart lead <1 | 2>: 見張る役のノードが止まる(U27。3 ノード)。1 = FS の載ったノードがほかにもある、2 = 止まるノードにだけ FS が載っている。
 * どちらも、止めた後にその FS が使えること。`fs leadany 0` は直す前の形(陰性対照)*/
int fs_part_lead_test(int sole)
{
    enum { N = 3 };
    int fails = 0;
    extern uint32_t g_fs_lead_any;
    if (fs_node_cfg_count() != 3u) { uart_printf("[fspart lead] 3 ノードで流す\n"); return -1; }
    memset(s_mf, 0, sizeof(s_mf));
    s_mf_nq = 4;
    mf_bad = 0;
    fs_test_init();
    for (uint32_t i = 0; i < N; i++) {
        s_mf[i].vol = 3u + i;
        blk_emul_vol_delete(s_mf[i].vol);
        if (blk_emul_vol_create(s_mf[i].vol, 64) != 0 || fs_mkfs(blk_emul_ops(), s_mf[i].vol, &s_mkopt) != 0 || ufs_mount_ex(s_mf[i].vol, &s_mf[i].id, mf_cb, &s_mf[i]) != 0) { uart_printf("[fspart lead] 不合格(用意)\n"); return -1; }
    }
    if (mf_wait_all(N, 30000, 0)) { uart_printf("[fspart lead] 不合格(mount)\n"); return -1; }
    for (uint32_t i = 0; i < N; i++) fails += mf_fs_ready(&s_mf[i]);
    for (uint32_t i = 0; i < N; i += sole ? 2u : N) {   /* 起点は 0,1,2。ノード 0 の(sole なら 2 も)FS を下ろす */
        s_mf[i].md = 0;
        if (ufs_unmount_ex(s_mf[i].id, mf_cb, &s_mf[i]) != 0 || mf_wait(&s_mf[i], 30000) != 0) fails++;
    }
    tick_us(20000);
    const uint32_t c0 = fs_node_cn(&g_fs_sh[s_mf[1].id], 0);
    fails += c0 != 1u || fs_node_stop(&g_fs_sh[s_mf[1].id], 0, FS_SP_STEP) != 0;
    const uint64_t t = timer_now();
    while (!timeout_ms(t, 100)) { (void)mf_run(&s_mf[1], 0); job_scheduler_tick(); }
    while (mf_run(&s_mf[1], 1) && !timeout_ms(t, 4000)) job_scheduler_tick();
    const int hung = mf_run(&s_mf[1], 1);
    uart_printf("  止めたノード %u、操作 %s(%llu ms)\n", c0, hung ? "が終わらない" : "は全部終わった", (unsigned long long)(get_us_from(t) / 1000u));
    if (hung) { uart_printf("[fspart lead] %s\n", g_fs_lead_any ? "不合格" : "陰性対照どおり(止まる)"); return g_fs_lead_any ? -1 : 0; }
    fails += mf_check(&s_mf[1], "引き継いだ後の") + mf_bad;
    for (uint32_t i = 1; i < N; i += sole ? N : 1u) { s_mf[i].md = 0; if (ufs_unmount_ex(s_mf[i].id, mf_cb, &s_mf[i]) != 0 || mf_wait(&s_mf[i], 30000) != 0) fails++; }
    for (uint32_t i = 0; i < N; i++) fails += fsck_vol(s_mf[i].vol, 1, NULL) != 0;
    s_mf_nq = MF_NQ;
    uart_printf("[fspart lead] %s\n", fails || !g_fs_lead_any ? "不合格" : "合格");
    return fails ? -1 : 0;
}

/* fspart off: FS から抜けているノードのコアが止まり、その後そのノードがまた参加する(U30。3 ノード、`fs partmin 1`、段階 29.6c)。
 * 参加し直したノードへの操作も終わること。`fs oldu30 1` は直す前の形(陰性対照)*/
static void off_cb(vfs_op_t *op) { *(volatile int *)op->ctx = op->status == VFS_OK ? 1 : 2; }
int fs_part_off_test(void)
{
    enum { N = 3 };
    extern uint32_t g_fs_old_u30;
    int fails = 0;
    if (fs_node_cfg_count() != 3u) { uart_printf("[fspart off] 3 ノードで流す\n"); return -1; }
    memset(s_mf, 0, sizeof(s_mf));
    s_mf_nq = MF_NQ;
    mf_bad = 0;
    fs_test_init();
    for (uint32_t i = 0; i < N; i++) {
        s_mf[i].vol = 3u + i;
        blk_emul_vol_delete(s_mf[i].vol);
        if (blk_emul_vol_create(s_mf[i].vol, 64) != 0 || fs_mkfs(blk_emul_ops(), s_mf[i].vol, &s_mkopt) != 0 || ufs_mount_ex(s_mf[i].vol, &s_mf[i].id, mf_cb, &s_mf[i]) != 0) { uart_printf("[fspart off] 不合格(用意)\n"); return -1; }
    }
    if (mf_wait_all(N, 30000, 0)) { uart_printf("[fspart off] 不合格(mount)\n"); return -1; }
    for (uint32_t i = 0; i < N; i++) fails += mf_fs_ready(&s_mf[i]);
    fs_sh_t *const sh = &g_fs_sh[s_mf[0].id];
    /* 負荷のファイルは、ディレクトリを分けて作り、どのノードの受け持ちにも散らす */
    enum { ND = 24 };
    static vfs_op_t op, wop[ND];
    static volatile int wd[ND];
    vfs_fh_t wf[ND];
    const uint32_t up0 = g_fs_part_up;
    int hung = 0;
    for (int ph = 0; ph < 2 && !fails && !hung; ph++) {
        const uint32_t idle0 = g_fs_part_idle_ms;
        g_fs_part_idle_ms = 60000;   /* 確かめ終えるまで、暇になっても減らさない */
        g_fs_part_up = 1;
        const uint64_t t = timer_now();
        uint64_t tf = 0;
        while (!timeout_ms(t, 8000)) {   /* 負荷で 3 ノードへ広げ、少し続ける */
            (void)mf_run(&s_mf[0], 0);
            job_scheduler_tick();
            if (!tf && pt_at(1, 0) == 1u) tf = timer_now();
            if (tf && timeout_ms(tf, 300)) break;
        }
        if (tf) {   /* 3 ノードに広がってから作る(どのノードの受け持ちにも散る)*/
            s_tfs = s_mf[0].id;
            for (uint32_t k = 0; k < ND; k++) {
                char nm[8];
                snprintf(nm, sizeof(nm), "%c%u", ph ? 'y' : 'x', k);
                for (int f = 0; f < 2 - ph; f++) {   /* 2 度目はディレクトリだけ(作るのはルートの持ち主)*/
                    memset(&op, 0, sizeof(op));
                    op.type = f ? VFS_OP_CREATE : VFS_OP_MKDIR; op.fh = f ? wf[k] : s_mf[0].root; op.name = nm; op.sattr.mask = VFS_SA_MODE; op.sattr.mode = 0755;
                    fails += run_op(&op) != 0;
                    wf[k] = (vfs_fh_t){ s_mf[0].root.fsid, op.attr.ino, op.attr.gen };
                }
            }
            s_tfs = 0;
        }
        uint32_t cnt[3] = { 0 };
        const uint64_t ts = timer_now();
        g_fs_lane_shake = 200;   /* 受け持ちを渡し合わせ、ノード 2 がファイルを受け持ったところで止める */
        for (uint32_t c2 = 0; c2 < 4u && !timeout_ms(ts, 3000);) {
            job_scheduler_tick();
            c2 = 0;
            for (uint32_t k = 0; k < ND; k++) c2 += fs_route_ino(sh, wf[k].ino) == 2u;
        }
        g_fs_lane_shake = 0;
        g_fs_lane_nobal = 1;   /* 確かめる間は受け持ちを動かさない */
        for (uint32_t k = 0; k < ND; k++) {   /* どのノードの受け持ちのファイルも 1 度ずつ */
            cnt[fs_route_ino(sh, wf[k].ino) % 3u]++;
            wd[k] = 0;
            memset(&wop[k], 0, sizeof(wop[k]));
            wop[k].type = VFS_OP_GETATTR; wop[k].fh = wf[k]; wop[k].done = off_cb; wop[k].ctx = (void *)(uintptr_t)&wd[k];
            fails += vfs_submit(s_mf[0].id, &wop[k]) != 0;
        }
        const uint64_t t1 = timer_now();
        while (!timeout_ms(t1, 5000)) {
            hung = mf_run(&s_mf[0], 1);
            for (uint32_t k = 0; k < ND; k++) hung |= wd[k] == 0;
            if (!hung) break;
            job_scheduler_tick();
        }
        g_fs_lane_nobal = 0;
        g_fs_part_idle_ms = idle0;
        for (uint32_t k = 0; k < ND; k++) if (wd[k] > 1) { uart_printf("  NG GETATTR %u: %d\n", k, wop[k].status); fails++; }
        for (uint32_t k = 0; k < sh->nn; k++) uart_printf("  ノード %u: コア %u、epoch %u、送る先の epoch %u、受け持つファイル %u\n", k, sh->host[k], sh->epoch[k], sh->up_epoch[k], cnt[k % 3u]);
        if (cnt[2] == 0u) { uart_printf("  NG ノード 2 が受け持つファイルが無い\n"); fails++; }
        uart_printf("  %s: 参加 %u ノード、操作 %s\n", ph ? "止めた後" : "初め", sh->nn, hung ? "が終わらない" : "は全部終わった");
        if (!tf && !hung) { uart_printf("  NG 広がらない\n"); fails++; }
        g_fs_part_up = up0;
        if (ph || hung) break;
        const uint64_t t2 = timer_now();
        while (pt_at(1, 1u) != 1u && !timeout_ms(t2, g_fs_part_idle_ms + 5000u)) job_scheduler_tick();
        if (pt_at(1, 1u) != 1u) { uart_printf("  NG 1 ノードに戻らない\n"); fails++; }
        const uint32_t c = fs_node_cn(&g_fs_sh[s_mf[2].id], 0);   /* 起点 2 の FS が載っているコアを止める */
        fails += c != 2u || fs_node_stop(&g_fs_sh[s_mf[2].id], 0, FS_SP_STEP) != 0;
        const uint64_t t3 = timer_now();
        while (!timeout_ms(t3, 100)) { (void)mf_run(&s_mf[2], 0); job_scheduler_tick(); }
        while (mf_run(&s_mf[2], 1) && !timeout_ms(t3, 5000)) job_scheduler_tick();
        if (mf_run(&s_mf[2], 1)) { uart_printf("  NG 止めたコアの FS を引き継いでいない\n"); fails++; }
    }
    if (hung) { uart_printf("[fspart off] %s\n", g_fs_old_u30 ? "陰性対照どおり(止まる)" : "不合格"); return g_fs_old_u30 ? 0 : -1; }
    fails += mf_check(&s_mf[0], "参加し直した後の") + mf_bad;
    for (uint32_t i = 0; i < N; i++) { s_mf[i].md = 0; if (ufs_unmount_ex(s_mf[i].id, mf_cb, &s_mf[i]) != 0 || mf_wait(&s_mf[i], 30000) != 0) fails++; }
    for (uint32_t i = 0; i < N; i++) fails += fsck_vol(s_mf[i].vol, 1, NULL) != 0;
    uart_printf("[fspart off] %s\n", fails || g_fs_old_u30 ? "不合格" : "合格");
    return fails ? -1 : 0;
}

/* fspart stop: mount の途中で、それを行っているコアを止める。ほかのコアで初めからやり直して成功すること(3 ノード以上。段階 29.3c)*/
int fs_part_stop_test(void)
{
    enum { N = 5 };
    int fails = 0;
    if (fs_node_cfg_count() != 3u) { uart_printf("[fspart stop] 3 ノードで流す\n"); return -1; }
    memset(s_mf, 0, sizeof(s_mf));
    s_mf_nq = 4;
    mf_bad = 0;
    fs_test_init();
    for (uint32_t i = 0; i < N; i++) {
        s_mf[i].vol = 3u + i;
        blk_emul_vol_delete(s_mf[i].vol);
        if (blk_emul_vol_create(s_mf[i].vol, 64) != 0 || fs_mkfs(blk_emul_ops(), s_mf[i].vol, &s_mkopt) != 0 || ufs_mount_ex(s_mf[i].vol, &s_mf[i].id, mf_cb, &s_mf[i]) != 0) { uart_printf("[fspart stop] 不合格(用意)\n"); return -1; }
    }
    if (mf_wait_all(N, 30000, 0)) { uart_printf("[fspart stop] 不合格(mount)\n"); return -1; }
    for (uint32_t i = 0; i < N; i++) fails += mf_fs_ready(&s_mf[i]);
    /* 起点は 0,1,2,0,1。FS 1 を下ろして載せ直すと、またコア 1 で始まる。その途中で、同じコアに載る FS 4 の step で止める */
    s_mf[1].md = 0;
    if (ufs_unmount_ex(s_mf[1].id, mf_cb, &s_mf[1]) != 0 || mf_wait(&s_mf[1], 30000) != 0) fails++;
    tick_us(20000);
    blk_emul_cmd("delay 20000");
    s_mf[1].md = 0;
    const ufs_fs_t o = s_mf[1].id;
    if (ufs_mount_ex(s_mf[1].vol, &s_mf[1].id, mf_cb, &s_mf[1]) != 0 || s_mf[1].id != o) fails++;
    const fs_sh_t *sh = &g_fs_sh[o];
    const uint32_t c0 = fs_node_cn(sh, 0);
    tick_us(30000);
    const int mid = !s_mf[1].md;
    fails += fs_node_stop(&g_fs_sh[s_mf[4].id], 0, FS_SP_STEP) != 0;
    const int r = mf_wait(&s_mf[1], 20000);
    blk_emul_cmd("delay 0");
    const uint32_t c1 = fs_node_cn(sh, 0);
    uart_printf("  mount を始めたコア %u(止めたときに途中 %d)、終えたコア %u、結果 %d\n", c0, mid, c1, r);
    if (!mid || r != 0 || c0 != fs_node_cn(&g_fs_sh[s_mf[4].id], 0) || c1 == c0) { uart_printf("  NG やり直していない\n"); fails++; }
    if (r == 0) {
        for (uint32_t i = 0; i < N && !fails; i++) {   /* 全部の FS が使えること */
            const uint64_t t = timer_now();
            while (!timeout_ms(t, 100)) { (void)mf_run(&s_mf[i], 0); job_scheduler_tick(); }
            while (mf_run(&s_mf[i], 1) && !timeout_ms(t, 10000)) job_scheduler_tick();
            fails += mf_check(&s_mf[i], "やり直しの後の") + mf_bad;
        }
        for (uint32_t i = 0; i < N; i++) { s_mf[i].md = 0; if (ufs_unmount_ex(s_mf[i].id, mf_cb, &s_mf[i]) != 0) { fails++; s_mf[i].md = 1; s_mf[i].mstat = -1; } }
        fails += mf_wait_all(N, 30000, 0);
        for (uint32_t i = 0; i < N; i++) fails += fsck_vol(s_mf[i].vol, 1, NULL) != 0;
    }
    s_mf_nq = MF_NQ;
    uart_printf("[fspart stop] %s\n", fails ? "不合格" : "合格");
    return fails ? -1 : 0;
}

/* ---- 段階 12: 複数コア ----
 * fsmulti <種> <ファイル> <回> [止めるノード 止める点 止める回]。fs nodes で決めたノードの数で fsconc を流す。
 * 止めるノードを与えると、その回の操作を出した直後にそのノードを止める(引き継いで全部が終わり、モデルと一致し、fsck が
 * 誤り 0 であること)*/
int fs_multi_test(uint32_t seed, int nfiles, int rounds, int stop_node, int stop_point, int stop_round)
{
    uart_printf("[fsmulti] ノード %u 個%s\n", fs_node_cfg_count(), stop_node > 0 ? "、1 つを止める" : "");
    s_conc_stop_round = stop_node > 0 ? stop_round : -1;
    s_conc_stop_node = stop_node;
    s_conc_stop_point = stop_point;
    const int r = fs_conc_test(seed, nfiles, rounds);
    s_conc_stop_round = -1;
    uart_printf("[fsmulti] %s\n", r == 0 ? "合格" : "不合格");
    return r;
}

/* ---- 大きいボリューム(版 4、段階 16.2 の区切り 5)----
 * fsbig <GiB> [AG のブロック数]: まばらなボリュームで、mkfs が書くビットマップと mount が読むメタデータの量・何枚もの
 * ビットマップにまたがる確保と解放・mount し直した後の中身・fsck・空きの数が元に戻ること */
static uint64_t big_free(void)
{
    uint64_t f = 0;
    for (uint32_t k = 0; k < g_fs[0].sbc.ag_count; k++) f += fs_agt(FS_SH0, k)->free;
    return f;
}
static int big_io(const vfs_fh_t *fh, uint64_t off, uint32_t tag, int wr)
{
    static uint8_t b[65536];
    vfs_op_t op;
    memset(&op, 0, sizeof(op));
    op.type = wr ? VFS_OP_WRITE : VFS_OP_READ;
    op.fh = *fh;
    op.off = off;
    op.len = sizeof(b);
    op.buf = b;
    if (wr) for (uint32_t i = 0; i < sizeof(b); i += 4) { const uint32_t v = tag * 2654435761u + i; memcpy(b + i, &v, 4); }
    if (run_op(&op) != VFS_OK || op.count != sizeof(b)) return -1;
    if (!wr) for (uint32_t i = 0; i < sizeof(b); i += 4) { uint32_t v; memcpy(&v, b + i, 4); if (v != tag * 2654435761u + i) return -2; }
    return 0;
}
int fs_big_test(uint32_t gib, uint32_t ag)
{
    enum { NF = 200, NP = 48 };
    static vfs_fh_t fh[NF];
    vfs_fh_t root, big;
    fs_fsck_t fr;
    int bad = 0;
    char nm[24];
    vfs_op_t op;
    uart_printf("[fsbig] %u GiB、AG %u\n", gib, ag);
    blk_emul_vol_delete(s_T);
    blk_emul_vol_delete(s_R);
    fs_mkfs_opts_t o = { ag, 1024u, 0, 0, s_sets, 0 };
    uint64_t t0 = timer_now();
    if (blk_emul_vol_create_sparse(s_T, (uint64_t)gib << 10) != 0 || fs_mkfs(blk_emul_ops(), s_T, &o) != 0) { uart_printf("[fsbig] 不合格(mkfs)\n"); return -1; }
    const uint64_t t_mk = get_us_from(t0);
    uart_printf("  mkfs の step %llu 回、最大 %u us(50 us 以上 %u 回)、書き %llu 回(並べた数の最大 %u)\n", (unsigned long long)g_fs_mkfs_stat.steps,
                g_fs_mkfs_stat.step_max_us, g_fs_mkfs_stat.steps_over50, (unsigned long long)g_fs_mkfs_stat.writes, g_fs_mkfs_stat.max_inflight);
    t0 = timer_now();
    if (do_mount(s_T) != 0) { uart_printf("[fsbig] 不合格(mount)\n"); return -1; }
    const uint64_t t_mo = get_us_from(t0), rd0 = g_fs[0].st.meta_reads;
    uart_printf("  mkfs %llu us、mount %llu us・メタデータの読み %llu、AG %u 個 x %u(ビットマップ %u 枚、要約 %u 枚)、step の最大 %llu us\n", (unsigned long long)t_mk,
                (unsigned long long)t_mo, (unsigned long long)rd0, g_fs[0].sbc.ag_count, g_fs[0].sbc.ag_blocks, g_fs[0].sbc.ag_nbm, g_fs[0].sbc.ag_nsum, (unsigned long long)g_fs[0].st.step_max_us);
    if (rd0 > (uint64_t)g_fs[0].sbc.ag_count + g_fs[0].sbc.nsets * (FS_FI_BLOCKS + 1u) + g_fs[0].sbc.nlanes * 2u + 40u) { uart_printf("  NG mount の読みが多い\n"); bad++; }
    const uint64_t free0 = big_free();
    (void)vfs_root(0, &root);
    for (int i = 0; i < NF; i++) {
        snprintf(nm, sizeof(nm), "f%d", i);
        if (lane_create(&root, nm, 0, &fh[i]) != VFS_OK || big_io(&fh[i], 0, (uint32_t)i, 1) != 0) { uart_printf("  NG ファイル %d\n", i); bad++; break; }
    }
    /* 全体の 1/4(16 GiB まで)を確保し、あちこちへ書く */
    const uint64_t span = (gib / 4u < 16u ? (uint64_t)gib / 4u : 16u) << 30;
    if (lane_create(&root, "big", 0, &big) != VFS_OK) bad++;
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_ALLOCATE;
    op.fh = big;
    op.len = span;
    if (!bad && run_op(&op) != VFS_OK) { uart_printf("  NG 確保 %d\n", op.status); bad++; }
    for (uint32_t i = 0; i < NP && !bad; i++) if (big_io(&big, span / NP * i & ~65535ull, 1000u + i, 1) != 0) { uart_printf("  NG 書き %u\n", i); bad++; }
    for (int pass = 0; pass < 2 && !bad; pass++) {
        if (do_unmount() != 0 || fsck_vol(s_T, pass, &fr) != 0 || do_mount(s_T) != 0) { uart_printf("  NG unmount / fsck / mount\n"); bad++; break; }
        if (pass == 0) {
            for (int i = 0; i < NF; i++) if (big_io(&fh[i], 0, (uint32_t)i, 0) != 0) { uart_printf("  NG 中身 f%d\n", i); bad++; break; }
            for (uint32_t i = 0; i < NP; i++) if (big_io(&big, span / NP * i & ~65535ull, 1000u + i, 0) != 0) { uart_printf("  NG 中身 big %u\n", i); bad++; break; }
            for (int i = -1; i < NF; i++) {
                if (i < 0) snprintf(nm, sizeof(nm), "big"); else snprintf(nm, sizeof(nm), "f%d", i);
                memset(&op, 0, sizeof(op));
                op.type = VFS_OP_REMOVE;
                op.fh = root;
                op.name = nm;
                if (run_op(&op) != VFS_OK) { uart_printf("  NG 削除 %s\n", nm); bad++; break; }
            }
        } else {
            const uint64_t f1 = big_free();
            uart_printf("  消した後の空き %llu / 初め %llu、mount の読み %llu\n", (unsigned long long)f1, (unsigned long long)free0, (unsigned long long)g_fs[0].st.meta_reads);
            if (f1 + 64u < free0) { uart_printf("  NG 空きが戻らない\n"); bad++; }
        }
    }
    uart_printf("  組へ入れたビットマップ %llu 枚、step の最大 %llu us\n", (unsigned long long)g_fs[0].st.hot_loads, (unsigned long long)g_fs[0].st.step_max_us);
    uart_printf("  キャッシュ %u ブロック、置き場の残り %llu MiB\n", g_fs[0].ncb, (unsigned long long)(osal_region_avail() >> 20));
    if (do_unmount() != 0) bad++;
    blk_emul_vol_delete(s_T);
    uart_printf("[fsbig] %s\n", bad == 0 ? "合格" : "不合格");
    return bad ? 1 : 0;
}

/* fsgive [ノード 点]: 1 つのファイルへ 1 ノードの持ち分より多く書き、AG を譲り受けさせる。点(7 = give、8 = gift)を与えると、
 * そのノードが譲る途中で止まる。書いた中身・fsck・所有者の数え漏れを見る */
int fs_give_test(int node, int point)
{
    vfs_fh_t root, fh;
    fs_fsck_t fr;
    int bad = 0;
    uint32_t n = 0;
    uart_printf("[fsgive] ノード %u 個、止める %d 点 %d\n", fs_node_cfg_count(), node, point);
    if (vols_fresh(128) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    (void)vfs_root(0, &root);
    if (lane_create(&root, "f", 0, &fh) != VFS_OK) return -1;
    if (node > 0) (void)fs_node_stop(FS_SH0, (uint32_t)node, point);
    for (; n < 900u && !bad; n++) if (big_io(&fh, (uint64_t)n * 65536u, n, 1) != 0) { uart_printf("  NG 書き %u\n", n); bad++; }
    if (!bad) {   /* 残りの空きより多く書く: 空き無しで返ること(待ち続けない)*/
        const uint64_t t0 = timer_now();
        uint32_t x = n;
        while (x < 2100u && big_io(&fh, (uint64_t)x * 65536u, x, 1) == 0) x++;
        uart_printf("  %u 回目で空き無し(%llu ms)\n", x, (unsigned long long)(get_us_from(t0) / 1000u));
        if (x >= 2100u) { uart_printf("  NG 空き無しにならない\n"); bad++; }
    }
    for (uint32_t i = 0; i < n && !bad; i++) if (big_io(&fh, (uint64_t)i * 65536u, i, 0) != 0) { uart_printf("  NG 中身 %u\n", i); bad++; }
    uint64_t given = g_fs[0].ns.ag_given;
    for (uint32_t k = 1; k < fs_node_count(); k++) given += fs_node_fs(FS_SH0, k)->ns.ag_given;
    fs_node_dump(FS_SH0, uart_printf);
    uint32_t lost = 0;
    for (uint32_t k = 0; k < g_fs[0].sbc.ag_count; k++) lost += fs_agt(FS_SH0, k)->cnt != fs_node_ag_own(FS_SH0, k) + 1u;
    if (lost) { uart_printf("  NG 所有者が数えていない AG %u 個\n", lost); bad++; }
    if (given == 0) { uart_printf("  NG 譲り渡しが起きていない\n"); bad++; }
    if (do_unmount() != 0) bad++;
    if (fsck_vol(s_T, 0, &fr) != 0) bad++;
    uart_printf("  譲った回数 %llu\n[fsgive] %s\n", (unsigned long long)given, bad == 0 ? "合格" : "不合格");
    return bad ? 1 : 0;
}

/* fsfull [MiB] [neg]: 一杯に近い FS(U25)。32 個のファイルへ同時に、全部が空き無しになるまで書く。
 *  (1) root でない人: 書きが止まらないこと。答えが来ない時間、AG を譲った回数、残った空き(予約の 5% + ノードごとに AG 1 個まで)
 *  (2) root: 残りも使えること   (3) 一杯のまま消す・作る・書くができること   (4) 中身と fsck
 * neg = 直す前の形(fs agfair 0)で流し、不合格になること。 */
enum { FU_NF = 32, FU_IO = 65536 };
static struct { vfs_op_t op; vfs_fh_t fh; uint32_t n, busy, end; int st; uint8_t buf[FU_IO] __attribute__((aligned(64))); } s_fu[FU_NF];
static const vfs_cred_t s_fu_cred = { 1000u, 1000u, 0u, { 0 } };
static uint64_t s_fu_last;
static void fu_cb(vfs_op_t *op)
{
    const uint32_t i = (uint32_t)(uintptr_t)op->ctx;
    s_fu[i].busy = 0;
    s_fu[i].st = op->status;
    if (op->status == VFS_OK && op->count == FU_IO) s_fu[i].n++; else s_fu[i].end = 1;
    s_fu_last = timer_now();
}
static uint64_t fu_given(void)
{
    uint64_t g = 0;
    for (uint32_t k = 0; k < fs_node_count(); k++) g += fs_node_fs(FS_SH0, k)->ns.ag_given;
    return g;
}
/* 全部のファイルが終わるまで書く。0 = 終わった、-1 = 止まった(操作は出したまま)*/
static int fu_fill(const vfs_cred_t *cred, const char *what, uint64_t *left)
{
    uint64_t lo = ~0ull, dip = 0;   /* 全体の空きの最小と、そこから増えて見えた最大(書くだけなので増えないはず)*/
    const uint64_t t0 = timer_now(), g0 = fu_given();
    uint64_t gap = 0;
    uint32_t n0 = 0, n1 = 0, live = FU_NF, bad = 0;
    for (uint32_t i = 0; i < FU_NF; i++) { s_fu[i].end = 0; n0 += s_fu[i].n; }
    s_fu_last = t0;
    while (live) {
        live = 0;
        for (uint32_t i = 0; i < FU_NF; i++) {
            if (!s_fu[i].busy && !s_fu[i].end) {
                vfs_op_t *const op = &s_fu[i].op;
                memset(op, 0, sizeof(*op));
                op->type = VFS_OP_WRITE;
                op->fh = s_fu[i].fh;
                op->off = (uint64_t)s_fu[i].n * FU_IO;
                op->len = FU_IO;
                op->buf = s_fu[i].buf;
                op->cred = cred;
                op->ctx = (void *)(uintptr_t)i;
                op->done = fu_cb;
                for (uint32_t k = 0; k < FU_IO; k += 4) { const uint32_t v = (i << 20 | s_fu[i].n) * 2654435761u + k; memcpy(s_fu[i].buf + k, &v, 4); }
                s_fu[i].busy = 1;
                if (vfs_submit(0, op) != 0) { s_fu[i].busy = 0; s_fu[i].end = 1; s_fu[i].st = -1; }
            }
            live += s_fu[i].busy || !s_fu[i].end;
        }
        job_scheduler_tick();
        for (int k = 0; k < 16; k++) { const uint64_t f = fs_free_blocks_total(&g_fs[0]); if (f < lo) lo = f; else if (f - lo > dip) dip = f - lo; }
        const uint64_t g = ticks_to_us(timer_now() - s_fu_last);
        if (g > gap) gap = g;
        if (g > 10000000u || timeout_ms(t0, 60000u) || fu_given() - g0 > 100000u) break;   /* 譲り合いが続くだけなら早く切り上げる */
    }
    for (uint32_t i = 0; i < FU_NF; i++) { n1 += s_fu[i].n; if (!live && s_fu[i].st != VFS_ENOSPC) bad++; }
    *left = fs_free_blocks_total(&g_fs[0]);
    const uint64_t gv = fu_given() - g0;
    uart_printf("  %s: 書き %u MiB、%llu ms、答えの無い時間の最大 %llu ms、AG を譲った %llu 回、残った空き %llu ブロック(%llu.%llu%%)\n", what, (n1 - n0) / 16u,
                (unsigned long long)(get_us_from(t0) / 1000u), (unsigned long long)(gap / 1000u), (unsigned long long)gv, (unsigned long long)*left,
                (unsigned long long)(*left * 100u / g_fs[0].sbc.nblocks), (unsigned long long)(*left * 1000u / g_fs[0].sbc.nblocks % 10u));
    if (live) { uart_printf("  NG 書きが終わらない(残り %u 本)\n", live); return -1; }
    if (dip > 1024u) { uart_printf("  NG 全体の空きが一時 %llu ブロック少なく見えた(渡す途中の AG を数えていない)\n", (unsigned long long)dip); return 1; }
    if (bad) { uart_printf("  NG 空き無し以外で終わったファイル %u 個\n", bad); return 1; }
    if (gv > 200u + (uint64_t)g_fs[0].sbc.ag_count * 4u) { uart_printf("  NG AG を譲る回数が多い\n"); return 1; }
    return 0;
}
extern uint32_t g_fs_ag_fair;
int fs_full_test(uint32_t mib, int neg)
{
    static const fs_mkfs_opts_t o0;
    vfs_fh_t root;
    fs_fsck_t fr;
    uint64_t left = 0;
    char nm[24];
    vfs_op_t op;
    int bad = 0, r;
    memset(s_fu, 0, sizeof(s_fu));
    uart_printf("[fsfull] ノード %u 個、%u MiB%s\n", fs_node_cfg_count(), mib, neg ? "(陰性対照: 直す前の形)" : "");
    fs_test_init();
    blk_emul_vol_delete(s_T);
    if (blk_emul_vol_create_sparse(s_T, mib) != 0 || fs_mkfs(blk_emul_ops(), s_T, &o0) != 0 || do_mount(s_T) != 0) { uart_printf("[fsfull] 不合格(用意)\n"); return -1; }
    g_fs_ag_fair = !neg;
    (void)vfs_root(0, &root);
    for (uint32_t i = 0; i < FU_NF && !bad; i++) {
        snprintf(nm, sizeof(nm), "f%u", i);
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_CREATE;
        op.fh = root;
        op.name = nm;
        op.flags = VFS_CF_EXCL;
        op.sattr.mask = VFS_SA_MODE;
        op.sattr.mode = 0666;
        if (run_op(&op) != VFS_OK) { uart_printf("  NG 作成 %d\n", op.status); bad++; }
        s_fu[i].fh = op.out_fh;
    }
    const uint64_t agb = g_fs[0].sbc.ag_blocks, nn = fs_node_count(), rsv = g_fs[0].sbc.nblocks / 20u;
    r = bad ? 1 : fu_fill(&s_fu_cred, "root でない人", &left);
    if (r == 0 && left > rsv + (nn - 1u) * agb + 2048u) { uart_printf("  NG 予約より多く残った\n"); r = 1; }
    if (r == 0 && left + 1024u + 64u * nn < rsv * 9u / 10u) { uart_printf("  NG 予約に食い込んだ\n"); r = 1; }
    if (r) bad++;
    if (r >= 0) {
        r = fu_fill(NULL, "root", &left);
        if (r == 0 && left > (nn - 1u) * agb + 2048u) { uart_printf("  NG root が使い切れない\n"); r = 1; }
        if (r) bad++;
    }
    if (r < 0) {   /* 操作が出たまま: 直した形に戻せば進む */
        g_fs_ag_fair = 1;
        const uint64_t t0 = timer_now();
        uint32_t live = 1;
        while (live && !timeout_ms(t0, 20000u)) { job_scheduler_tick(); live = 0; for (uint32_t i = 0; i < FU_NF; i++) live += s_fu[i].busy; }
        if (live) { uart_printf("[fsfull] 不合格(片付かない)\n"); return -1; }
        uart_printf("  直した形に戻すと %llu ms で全部終わった\n", (unsigned long long)(get_us_from(t0) / 1000u));
    } else {
        for (uint32_t i = 0; i < FU_NF; i++) for (uint32_t k = 0; k < s_fu[i].n; k += 7u)
            if (big_io(&s_fu[i].fh, (uint64_t)k * FU_IO, i << 20 | k, 0) != 0) { uart_printf("  NG 中身 f%u の %u\n", i, k); bad++; break; }
        for (uint32_t i = 0; i < FU_NF; i += 2) {
            snprintf(nm, sizeof(nm), "f%u", i);
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_REMOVE;
            op.fh = root;
            op.name = nm;
            if (run_op(&op) != VFS_OK) { uart_printf("  NG 削除 %d\n", op.status); bad++; }
        }
        vfs_fh_t fh;
        const uint64_t t0 = timer_now();
        for (uint32_t i = 0; i < 8u; i++) {
            snprintf(nm, sizeof(nm), "g%u", i);
            if (lane_create(&root, nm, 0, &fh) != VFS_OK || big_io(&fh, 0, 7000u + i, 1) != 0) { uart_printf("  NG 消した後の作成と書き %u\n", i); bad++; break; }
        }
        uart_printf("  半分を消した直後の作成と書き 8 個: %llu ms\n", (unsigned long long)(get_us_from(t0) / 1000u));
    }
    g_fs_ag_fair = 1;
    for (uint32_t k = 0; k < nn; k++) if (fs_node_fs(FS_SH0, k)->ro || fs_node_fs(FS_SH0, k)->failed) { uart_printf("  NG ノード %u が読み出し専用になった\n", k); bad++; }
    if (do_unmount() != 0) { uart_printf("  NG unmount\n"); bad++; }
    if (fsck_vol(s_T, 0, &fr) != 0) { uart_printf("  NG fsck\n"); bad++; }
    blk_emul_vol_delete(s_T);
    if (neg) uart_printf("[fsfull] %s\n", bad ? "直す前の形は不合格 -- 陰性対照どおり" : "!! 陰性対照で落ちない");
    else uart_printf("[fsfull] %s\n", bad ? "不合格" : "合格");
    return bad ? 1 : 0;
}

/* fsfrag: ボリュームを一杯にし、1 ブロックおきに穴を空け、もう一度一杯になるまで書く。空きの残りが 1 度目と同じ程度まで
 * 使えること(割り当て中の組より多いビットマップに、細かい空きが散っているとき。`fs hot 2` と合わせて使う)*/
int fs_frag_test(void)
{
    vfs_fh_t root, a, b;
    fs_fsck_t fr;
    vfs_op_t op;
    int bad = 0;
    uart_printf("[fsfrag]\n");
    if (vols_fresh(128) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    (void)vfs_root(0, &root);
    if (lane_create(&root, "a", 0, &a) != VFS_OK || lane_create(&root, "b", 0, &b) != VFS_OK) return -1;
    uint32_t na = 0, nb = 0;
    while (na < 4000u && big_io(&a, (uint64_t)na * 65536u, na, 1) == 0) na++;
    const uint64_t f1 = big_free();
    for (uint32_t i = 0; i < na * 8u && !bad; i++) {
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_PUNCH;
        op.fh = a;
        op.off = (uint64_t)i * 8192u;
        op.len = 4096;
        if (run_op(&op) != VFS_OK) { uart_printf("  NG 穴 %u: %d\n", i, op.status); bad++; }
    }
    const uint64_t f2 = big_free();
    while (nb < 4000u && big_io(&b, (uint64_t)nb * 65536u, 5000u + nb, 1) == 0) nb++;
    const uint64_t f3 = big_free();
    for (uint32_t i = 0; i < nb && !bad; i++) if (big_io(&b, (uint64_t)i * 65536u, 5000u + i, 0) != 0) { uart_printf("  NG 中身 %u\n", i); bad++; }
    uart_printf("  空き: 一杯 %llu、穴の後 %llu、もう一度一杯 %llu(書き %u / %u 回、組へ入れた %llu 枚)\n", (unsigned long long)f1, (unsigned long long)f2,
                (unsigned long long)f3, na, nb, (unsigned long long)g_fs[0].st.hot_loads);
    if (f1 > 512u || f3 > 512u) {   /* 書き 1 回(16 ブロック)と予約の端数より十分多く残ったら誤り */ uart_printf("  NG 空きを使い切れない\n"); bad++; }
    if (do_unmount() != 0) bad++;
    if (fsck_vol(s_T, 0, &fr) != 0) bad++;
    uart_printf("[fsfrag] %s\n", bad == 0 ? "合格" : "不合格");
    return bad ? 1 : 0;
}

/* ---- 拡張と縮小(段階 16.4)---- */
int fs_resize_crash(uint32_t seed, int nops, int stride, int nodesc)
{
    uart_printf("[fsresize] 途中で落ちた像%s\n", nodesc ? "(陰性対照: 足す AG の記述子を書かない)" : "");
    s_crash_rsz = 1;
    g_fs_test_rsz_nodesc = nodesc;
    const int r = fs_crash_test(seed, nops, stride);
    g_fs_test_rsz_nodesc = 0;
    s_crash_rsz = 0;
    if (nodesc) uart_printf("[fsresize] %s\n", r ? "落ちた像が壊れた -- 陰性対照どおり" : "壊れない -- 陰性対照にならない");
    else uart_printf("[fsresize] 落ちた像: %s\n", r ? "不合格" : "合格");
    return r;
}

enum { RZ_NF = 12 };
extern uint32_t g_fs_test_tail;
static vfs_fh_t s_rf[RZ_NF];
static uint32_t s_rn;                 /* 書いた 64 KiB の数 */
static int rz_put(void)
{
    const int r = big_io(&s_rf[s_rn % RZ_NF], (uint64_t)(s_rn / RZ_NF) * 65536u, s_rn, 1);
    if (r == 0) s_rn++;
    return r;
}
static uint32_t rz_verify(void)
{
    uint32_t bad = 0;
    for (uint32_t i = 0; i < s_rn; i++) bad += big_io(&s_rf[i % RZ_NF], (uint64_t)(i / RZ_NF) * 65536u, i, 0) != 0;
    return bad;
}
static int rz_stat(uint64_t *total, uint64_t *freeb)
{
    vfs_op_t op;
    memset(&op, 0, sizeof(op));
    op.type = VFS_OP_FSSTAT;
    (void)vfs_root(0, &op.fh);
    if (run_op(&op) != VFS_OK) return -1;
    *total = op.st.total_bytes / FS_BLOCK;
    *freeb = op.st.free_bytes / FS_BLOCK;
    return 0;
}
static volatile int s_rdone;
static int s_rst;
static void rz_done(void *arg, int status) { (void)arg; s_rst = status; s_rdone = 1; }
/* 大きさを変えながら書く。戻り値 = 状態、*puts = その間に成功した書き */
static int rz_change(uint64_t cap, int by_event, uint32_t *puts, uint64_t *us)
{
    const uint64_t t0 = timer_now();
    s_rdone = 0;
    if (by_event) {
        const ufs_event_t ev = { UFS_EV_VOL_RESIZE, s_T, cap * FS_BLOCK_LBAS };
        ufs_event(&ev);
    } else {
        const int r = ufs_resize(0, cap * FS_BLOCK_LBAS, rz_done, NULL);
        if (r) return r;
    }
    *puts = 0;
    while (by_event ? fs_size_total(&g_fs[0]) + g_fs[0].sbc.fixed_blocks != cap || g_fs[0].ctl_op.p.in_list : !s_rdone) {
        if (rz_put() == 0) (*puts)++; else job_scheduler_tick();
        if (get_us_from(t0) > 20000000u) return -999;
    }
    *us = get_us_from(t0);
    return by_event ? 0 : s_rst;
}

int fs_resize_test(uint32_t agb, int point)
{
    const uint32_t save_ag = s_mkopt.ag_blocks, save_tail = g_fs_test_tail;
    const int small = agb < FS_BMAP_BITS;
    const uint32_t nag0 = small ? 9u : 5u;
    fs_fsck_t fr;
    int bad = 0, stopped = 0;
    uint64_t tot = 0, fre = 0, us = 0, vol = (uint64_t)nag0 * agb + 700u;
    uint32_t puts;
    char nm[16];
    vfs_fh_t root;
    uart_printf("[fsresize] ノード %u 個、AG %u ブロック%s\n", fs_node_cfg_count(), agb, point ? "、最後の AG の所有者を止める" : "");
    blk_emul_vol_delete(s_T);
    blk_emul_vol_delete(s_R);
    s_mkopt.ag_blocks = agb;
    g_fs_test_tail = 1;   /* 最後の AG から取り始める(伸ばす AG のビットマップを使っておく)*/
    int r = blk_emul_vol_create_sparse(s_T, 64);
    if (r == 0) r = blk_emul_vol_grow(s_T, vol * FS_BLOCK_LBAS);
    if (r == 0) r = fs_mkfs(blk_emul_ops(), s_T, &s_mkopt);
    if (r == 0) r = do_mount(s_T);
    if (r != 0) { uart_printf("  NG 始められない(%d)\n", r); bad++; goto out; }
    s_rn = 0;
    (void)vfs_root(0, &root);
    for (int i = 0; i < RZ_NF; i++) { snprintf(nm, sizeof(nm), "r%d", i); if (lane_create(&root, nm, 0, &s_rf[i]) != VFS_OK) bad++; }
    if (small) while (rz_put() == 0) { } else for (int i = 0; i < 300; i++) bad += rz_put() != 0;
    uart_printf("  始め: %llu ブロック、AG %u 個、64 KiB を %u 個書いた%s\n", (unsigned long long)vol, g_fs[0].sbc.ag_count, s_rn, small ? "(空き無しまで)" : "");
    /* 足す量: 最後の AG だけが少し / AG の先頭が入らない端数 / 端数を捨てて何個も / ちょうど AG の境 / 初めの数倍 */
    const uint64_t add[] = { 64, 700, agb / 2u, (uint64_t)agb * 2u - 1u, 3, (uint64_t)agb * 11u, small ? 40u * agb : 3000ull * agb };
    for (unsigned i = 0; i < sizeof(add) / sizeof(add[0]) && !bad; i++) {
        const uint64_t before = fs_free_blocks_total(&g_fs[0]) + 16u * s_rn;
        vol += add[i];
        if (i == 5u) vol -= vol % agb;
        if (blk_emul_vol_grow(s_T, vol * FS_BLOCK_LBAS) != 0) { uart_printf("  NG ボリューム\n"); bad++; break; }
        const uint32_t own = fs_node_ag_own(FS_SH0, g_fs[0].sbc.ag_count - 1u);
        const int stop = point && !stopped && own != 0u && i >= 1u;
        if (stop) { stopped = 1; bad += fs_node_stop(FS_SH0, own, point) != 0; }
        r = rz_change(vol, !stop && (i & 1u), &puts, &us);
        /* 引き継ぎの途中は断る決まり(ufs_resize)。増減を続ける形では、離脱を待つ間に引き継ぎへ入ることがある: 呼び出し側としてやり直す */
        for (const uint64_t tr = timer_now(); stop && r == -VFS_EBUSY && get_us_from(tr) < 10000000u;) r = rz_change(vol, 0, &puts, &us);
        if (r != 0) { uart_printf("  NG 拡張 %u: %d\n", i, r); fs_node_dump(FS_SH0, uart_printf); bad++; break; }
        if (rz_stat(&tot, &fre) != 0) bad++;
        uart_printf("  拡張 %u: %llu ブロック、AG %u 個、%llu us(その間の書き %u 個%s)、見せる容量 %llu・空き %llu\n", i, (unsigned long long)vol,
                    g_fs[0].sbc.ag_count, (unsigned long long)us, puts, stop ? "、ノードを止めた" : "", (unsigned long long)tot, (unsigned long long)fre);
        if (tot != vol - g_fs[0].sbc.fixed_blocks || g_fs[0].sbc.nblocks != vol) { uart_printf("  NG 容量\n"); bad++; }
        const uint64_t after = fs_free_blocks_total(&g_fs[0]) + 16u * s_rn;
        const uint64_t head = 1u + g_fs[0].sbc.ag_nsum + g_fs[0].sbc.ag_nbm;
        if (after + 64u < before || after > before + add[i] + agb || (i >= 5u && after + 64u < before + add[i] - agb - (add[i] / agb + 2u) * head)) {
            uart_printf("  NG 空きの増え方(前 %llu 後 %llu)\n", (unsigned long long)before, (unsigned long long)after); bad++;
        }
        /* 複数ノードで AG が少ないと、譲り手に 1/4 残す決まりで、全体に空きがあっても空き無しになる: 十分あるときだけ求める */
        const uint64_t slack = fs_node_count() > 1u && small ? 3u * (uint64_t)fs_node_count() * agb : 2000u;
        for (int k = 0; k < 40 && !bad && fre > slack + tot / 20u; k++) if (rz_put() != 0) { uart_printf("  NG 拡張の後の書き\n"); bad++; }
    }
    if (point && !stopped) { uart_printf("  NG 止めていない\n"); bad++; }
    if (!bad) {   /* 縮小 */
        (void)rz_stat(&tot, &fre);
        const uint64_t fixed = g_fs[0].sbc.fixed_blocks, used = tot - fre;
        const uint64_t t0 = tot;
        r = rz_change(fixed + used - 100u, 0, &puts, &us);
        if (r != -VFS_ENOSPC) { uart_printf("  NG 使用量より小さい縮小が %d\n", r); bad++; }
        (void)rz_stat(&tot, &fre);
        if (tot != t0) { uart_printf("  NG 断った後の容量\n"); bad++; }
        r = rz_change(vol + 1000u, 0, &puts, &us);
        if (r != -VFS_EINVAL) { uart_printf("  NG ボリュームより大きい容量が %d\n", r); bad++; }
        const uint64_t cap = fixed + (tot - fre) + 4096u;
        r = rz_change(cap, 1, &puts, &us);
        if (r != 0) { uart_printf("  NG 縮小 %d\n", r); fs_node_dump(FS_SH0, uart_printf); bad++; }
        const uint64_t tw = timer_now();
        uint32_t n = 0;
        while (n < 2000u && rz_put() == 0) n++;
        (void)rz_stat(&tot, &fre);
        const uint64_t u2 = g_fs[0].sbc.nblocks - fixed - fs_free_blocks_total(&g_fs[0]);
        uart_printf("  縮小: 上限 %llu(%llu us)、その後 %u 個書いて空き無し(%llu ms)、使用 %llu / 見せる容量 %llu、空き %llu\n", (unsigned long long)cap,
                    (unsigned long long)us, n, (unsigned long long)(get_us_from(tw) / 1000u), (unsigned long long)u2, (unsigned long long)tot, (unsigned long long)fre);
        if (n >= 2000u || tot != cap - fixed || u2 > tot + 64u) { uart_printf("  NG 上限を超えて書けた\n"); bad++; }
        if (g_fs[0].sbc.nblocks != vol) { uart_printf("  NG 縮小で形が変わった\n"); bad++; }
        /* mount し直しても上限が残り、広げ直せる */
        if (point) goto widen;   /* 止めたコアは戻らないので、mount し直せない */
        if (do_unmount() != 0 || fsck_vol(s_T, 0, &fr) != 0 || do_mount(s_T) != 0) { uart_printf("  NG mount し直し\n"); bad++; goto out; }
        (void)rz_stat(&tot, &fre);
        if (tot != cap - fixed || rz_put() == 0) { uart_printf("  NG mount し直した後の上限\n"); bad++; }
widen:
        r = rz_change(vol, 0, &puts, &us);
        for (int k = 0; k < 20; k++) bad += rz_put() != 0;
        if (r != 0) { uart_printf("  NG 上限を戻す %d\n", r); bad++; }
    }
    const uint32_t bv = rz_verify();
    if (bv) { uart_printf("  NG 中身の違う 64 KiB %u 個\n", bv); bad++; }
    uint32_t lost = 0;
    for (uint32_t k = 0; k < g_fs[0].sbc.ag_count; k++) lost += fs_agt(FS_SH0, k)->cnt != fs_node_ag_own(FS_SH0, k) + 1u;
    if (lost) { uart_printf("  NG 所有者が数えていない AG %u 個\n", lost); bad++; }
    uint64_t sm = g_fs[0].st.step_max_us, nm_ = g_fs[0].ns.nstep_max_us;
    for (uint32_t k = 1; k < fs_node_count(); k++) {
        if (fs_node_fs(FS_SH0, k)->st.step_max_us > sm) sm = fs_node_fs(FS_SH0, k)->st.step_max_us;
        if (fs_node_fs(FS_SH0, k)->ns.nstep_max_us > nm_) nm_ = fs_node_fs(FS_SH0, k)->ns.nstep_max_us;
    }
    uart_printf("  step の最大 %llu us、ノードの処理の最大 %llu us\n", (unsigned long long)sm, (unsigned long long)nm_);
    if (fs_node_violations(FS_SH0)) { uart_printf("  NG トークンの破れ\n"); bad++; }
    if (do_unmount() != 0) { uart_printf("  NG unmount\n"); bad++; }
    if (fsck_vol(s_T, 0, &fr) != 0) bad++;
out:
    s_mkopt.ag_blocks = save_ag;
    g_fs_test_tail = save_tail;
    uart_printf("[fsresize] %s\n", bad == 0 ? "合格" : "不合格");
    return bad ? 1 : 0;
}

/* ---- fsckbad(段階 16.3)---- 像の 1 か所だけを壊し(ヘッダは正しく付け直す)、fsck が見つけること。直すと誤り無しに戻ること */
static int bad_rd(uint64_t blk, uint8_t *b) { return fs_sync_read(blk_emul_ops(), s_T, blk, b) != 0; }
static int bad_wr(const fs_sb_t *sb, uint64_t blk, uint8_t *b)
{
    const fs_hdr_t h = *(const fs_hdr_t *)(const void *)b;
    fs_hdr_seal(sb->crc_seed, b, h.magic, blk, h.gen, h.owner);
    return fs_sync_write(blk_emul_ops(), s_T, blk, b) != 0;
}
int fs_fsckbad_test(void)
{
    static uint8_t b[FS_BLOCK], keep[FS_BLOCK];
    static const char *const nm[] = { "使っていない AG の空きの数", "要約の空きの数", "書いていないビットマップの要約", "ビットマップで余分に使用中",
                                      "使っているブロックを空きに", "extent が使っていない AG を指す", "extent が AG の先頭を指す", "extent が範囲の外を指す" };
    fs_sb_t sb;
    vfs_fh_t root, fh;
    fs_fsck_t fr;
    int bad = 0;
    uart_printf("[fsckbad]\n");
    if (vols_fresh(64) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    (void)vfs_root(0, &root);
    if (lane_create(&root, "f", 0, &fh) != VFS_OK || big_io(&fh, 0, 7, 1) != 0 || do_unmount() != 0) return -1;
    if (bad_rd(0, b)) return -1;
    memcpy(&sb, b, sizeof(sb));
    /* ファイルの inode を探す: 葉のブロックと、その中の extent の置き場 */
    uint64_t leaf = 0, data = 0;
    uint32_t voff = 0;
    if (bad_rd(sb.lroot_start + fs_ino_lane(fh.ino), b)) return -1;
    leaf = ((const fs_lroot_t *)(const void *)b)->ino_root;
    if (bad_rd(leaf, b)) return -1;
    const uint32_t nk = ((const fs_btn_t *)(const void *)b)->nkeys;
    for (uint32_t i = 0; i < nk; i++) {
        const uint32_t o = FS_BT_HDR + i * (FS_BT_KEY + (uint32_t)sizeof(fs_inode_t)) + FS_BT_KEY;
        const fs_inode_t *ip = (const fs_inode_t *)(const void *)(b + o);
        if (ip->ino != fh.ino || ip->inl.n == 0) continue;
        voff = o + (uint32_t)offsetof(fs_inode_t, inl) + (uint32_t)offsetof(fs_ext_t, pblk) + 16u + FS_BT_KEY;   /* n と rsv の 16 バイト、鍵 */
        memcpy(&data, b + voff, 8);
    }
    if (data == 0) { uart_printf("  NG inode が見つからない\n[fsckbad] 不合格\n"); return -1; }
    const uint32_t dag = (uint32_t)(data / sb.ag_blocks), doff = (uint32_t)(data % sb.ag_blocks), dj = doff / FS_BMAP_BITS;
    const uint32_t uag = dag + 1u < sb.ag_count ? dag + 1u : dag - 1u;   /* 使っていない AG */
    const uint64_t sumb = fs_sum_blk(&sb, dag, dj / (uint32_t)FS_SUM_PER_BLOCK), bmb = fs_bmap_blk(&sb, dag, dj);
    uart_printf("  データはブロック %llu(AG %u)、使っていない AG %u\n", (unsigned long long)data, dag, uag);
    if (fsck_vol(s_T, 1, &fr) != 0) { uart_printf("  NG 壊す前に誤りがある\n"); bad++; }
    for (int t = 0; t < 8; t++) {
        const uint64_t blk = t == 0 ? fs_agd_blk(&sb, uag) : t <= 2 ? sumb : t <= 4 ? bmb : leaf;
        if (t == 2 && sb.ag_nbm == 1u) continue;   /* 小さい AG はビットマップが 1 枚だけ */
        if (bad_rd(blk, b)) { bad++; continue; }
        memcpy(keep, b, sizeof(keep));
        uint8_t *p = b + sizeof(fs_hdr_t);
        fs_sument_t *e = (fs_sument_t *)(void *)p;
        uint64_t np = 0;
        if (t == 0) ((fs_agd_t *)(void *)p)->free -= 1u;
        if (t == 1) e[dj % FS_SUM_PER_BLOCK].free -= 1u;
        if (t == 2) {
            uint32_t k = 0;
            while (k < FS_SUM_PER_BLOCK - 1u && !((e[k].free & FS_SUM_UNINIT) && (e[k].free & FS_SUM_FREE))) k++;
            e[k].free -= 1u;
        }
        const uint32_t db = doff % FS_BMAP_BITS;
        if (t == 3) p[(db + 512u) % FS_BMAP_BITS >> 3] ^= (uint8_t)(1u << (db & 7u));
        if (t == 4) p[db >> 3] &= (uint8_t)~(1u << (db & 7u));
        if (t == 5) np = (uint64_t)uag * sb.ag_blocks + sb.ag_blocks / 2u;
        if (t == 6) np = fs_agd_blk(&sb, uag);
        if (t == 7) np = sb.nblocks - 1u;
        if (t >= 5) memcpy(b + voff, &np, 8);
        if (bad_wr(&sb, blk, b)) bad++;
        memset(&fr, 0, sizeof(fr));
        const int r = fs_fsck(blk_emul_ops(), s_T, &fr);
        uart_printf("  %s: fsck %s(誤り %u、CRC 違い %llu)\n", nm[t], r == 1 ? "見つけた" : "!! 見つけない", fr.errors, (unsigned long long)fr.crc_errors);
        if (r != 1 || fr.crc_errors) { uart_printf("  NG %s\n", nm[t]); bad++; }
        if (fs_sync_write(blk_emul_ops(), s_T, blk, keep) != 0) bad++;
    }
    if (fsck_vol(s_T, 0, &fr) != 0) { uart_printf("  NG 戻した後に誤りがある\n"); bad++; }
    uart_printf("[fsckbad] %s\n", bad == 0 ? "合格" : "不合格");
    return bad ? 1 : 0;
}

/* ---- fsmany(段階 16.3)---- 名前 24 文字の空のファイルを N 個作り、葉の詰まり具合、mount の読み、キャッシュに乗らないときの
 * 1 回の LOOKUP のメタデータの読みの数を見る(PLAN.md 3.6 の (8) の仮定と比べる)*/
int fs_many_test(uint32_t nfiles)
{
    enum { ND = 4, NL = 4000 };
    vfs_fh_t root, dir[ND];
    fs_fsck_t fr;
    vfs_op_t op;
    int bad = 0;
    char nm[32];
    uart_printf("[fsmany] %u 個\n", nfiles);
    if (vols_fresh(1024) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    (void)vfs_root(0, &root);
    for (int d = 0; d < ND; d++) {
        snprintf(nm, sizeof(nm), "d%d", d);
        if (lane_create(&root, nm, 1, &dir[d]) != VFS_OK) return -1;
    }
    uint64_t t0 = timer_now();
    vfs_fh_t fh;
    for (uint32_t i = 0; i < nfiles && !bad; i++) {
        snprintf(nm, sizeof(nm), "file-%08u-%010u", i, i * 2654435761u);   /* 24 文字 */
        if (lane_create(&dir[i % ND], nm, 0, &fh) != VFS_OK) { uart_printf("  NG 作成 %u\n", i); bad++; }
    }
    const uint64_t t_c = get_us_from(t0);
    const uint64_t smax = g_fs[0].st.step_max_us;
    if (do_unmount() != 0) bad++;
    t0 = timer_now();
    if (do_mount(s_T) != 0) return -1;
    const uint64_t t_m = get_us_from(t0), mr = g_fs[0].st.meta_reads;
    uint32_t rng = 1;
    uint64_t r0 = 0, r1 = 0;
    for (uint32_t k = 0; k < fs_node_count(); k++) r0 += k ? fs_node_fs(FS_SH0, k)->st.meta_reads : g_fs[0].st.meta_reads;
    t0 = timer_now();
    for (uint32_t i = 0; i < NL && !bad; i++) {
        rng = rng * 1664525u + 1013904223u;
        const uint32_t x = (uint32_t)(((uint64_t)rng * nfiles) >> 32);
        snprintf(nm, sizeof(nm), "file-%08u-%010u", x, x * 2654435761u);
        memset(&op, 0, sizeof(op));
        op.type = VFS_OP_LOOKUP;
        op.fh = dir[x % ND];
        op.name = nm;
        if (run_op(&op) != VFS_OK) { uart_printf("  NG LOOKUP %s: %d\n", nm, op.status); bad++; }
    }
    const uint64_t t_l = get_us_from(t0);
    for (uint32_t k = 0; k < fs_node_count(); k++) r1 += k ? fs_node_fs(FS_SH0, k)->st.meta_reads : g_fs[0].st.meta_reads;
    if (do_unmount() != 0) bad++;
    if (fsck_vol(s_T, 0, &fr) != 0 || fr.files != nfiles) { uart_printf("  NG fsck(ファイル %u 個)\n", fr.files); bad++; }
    const uint32_t dcap = (FS_BLOCK - FS_BT_HDR) / (FS_BT_KEY + (uint32_t)sizeof(fs_dslot_t) + 24u), icap = fs_bt_leaf_cap(sizeof(fs_inode_t));
    uart_printf("  作成 %llu 件/秒(step の最大 %llu us)、mount %llu us・メタデータの読み %llu、乱順の LOOKUP %u 回: 読み %llu.%02llu 回/件・平均 %llu us\n",
                (unsigned long long)((uint64_t)nfiles * 1000000u / (t_c ? t_c : 1u)), (unsigned long long)smax, (unsigned long long)t_m,
                (unsigned long long)mr, (unsigned)NL, (unsigned long long)((r1 - r0) / NL), (unsigned long long)((r1 - r0) * 100u / NL % 100u),
                (unsigned long long)(t_l / NL));
    if (fr.dir_leaves && fr.ino_leaves)
        uart_printf("  葉: ディレクトリ %llu 枚(1 枚に %u 個まで、詰まり %llu %%)、inode %llu 枚(詰まり %llu %%)、触ったブロック %llu 個\n",
                    (unsigned long long)fr.dir_leaves, dcap, (unsigned long long)((uint64_t)nfiles * 100u / (fr.dir_leaves * dcap)),
                    (unsigned long long)fr.ino_leaves, (unsigned long long)((uint64_t)fr.inodes * 100u / (fr.ino_leaves * icap)),
                    (unsigned long long)blk_emul_touched(s_T));
    uart_printf("[fsmany] %s\n", bad == 0 ? "合格" : "不合格");
    return bad ? 1 : 0;
}

int fs_crash_bal_test(uint32_t seed, int nops, int stride)
{
    s_crash_bal = 1;
    const int r = fs_crash_test(seed, nops, stride);
    s_crash_bal = 0;
    return r;
}
/* ---- fsbal(段階 16.5)---- 多数のファイル(名前 24 文字)と、extent の多い 1 つのファイルを作り、乱順に 3/4 を消して葉の詰まり具合、
 * 全部を消してブロック側の使用量が空の FS に戻るかを見る。途中で残りの全部を引いて確かめる。
 * nomerge(隣と合わせない)・nounmap(メタデータを UNMAP しない)は陰性対照 */
/* ブロック側の使用量。戻らないのが正しい固定の領域は分ける: ジャーナル(書いた所から埋まる。ノードごとに最大 jnl[k].len)と、
 * AG の先頭(初めて使った AG のビットマップと要約が書かれる)*/
static uint64_t bal_used(uint64_t *jnl)
{
    fs_sb_t sb;
    uint64_t j = 0;
    if (sb_get(s_T, &sb) != 0) return 0;
    for (uint32_t k = 0; k < sb.nsets; k++) j += blk_emul_used(s_T, sb.jnl[k].start, sb.jnl[k].start + sb.jnl[k].len);
    for (uint32_t a = 0; a < sb.ag_count; a++) j += blk_emul_used(s_T, fs_agd_blk(&sb, a), (uint64_t)a * sb.ag_blocks + fs_ag_head(&sb, a));
    *jnl = j;
    return blk_emul_used(s_T, 0, ~0ull) - j;
}
static uint64_t fs_merges(void)
{
    uint64_t c = g_fs[0].st.bt_merges;
    for (uint32_t k = 1; k < fs_node_count(); k++) c += fs_node_fs(FS_SH0, k)->st.bt_merges;
    return c;
}
int fs_bal_test(uint32_t nfiles, int mode)
{
    enum { ND = 4 };
    extern uint32_t g_fs_bt_merge;
    static uint8_t b4[4096];
    vfs_fh_t root, dir[ND], fh, big;
    fs_fsck_t fr;
    vfs_op_t op;
    char nm[32];
    int bad = 0;
    uint64_t used[4] = { 0 }, jn[4] = { 0 }, mg = 0;
    const uint32_t nx = nfiles * 2u;   /* extent の数 */
    uint32_t *ord = (uint32_t *)malloc((size_t)(nx + 1u) * 4u);
    if (ord == NULL || nfiles < 100u) { free(ord); return -1; }
    uart_printf("[fsbal] ファイル %u 個、extent %u 個%s\n", nfiles, nx, mode == 1 ? "(陰性対照: 合わせない)" : mode == 2 ? "(陰性対照: メタデータを UNMAP しない)" : "");
    s_rng = 7u;
    if (vols_fresh(1024) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) { free(ord); return -1; }
    g_fs_bt_merge = mode != 1;
    g_fs_test_nometaunmap = mode == 2;
    (void)vfs_root(0, &root);
    for (int d = 0; d < ND; d++) { snprintf(nm, sizeof(nm), "d%d", d); if (lane_create(&root, nm, 1, &dir[d]) != VFS_OK) bad++; }
    if (lane_create(&root, "big", 0, &big) != VFS_OK) bad++;
    if (do_unmount() != 0) bad++;
    used[0] = bal_used(&jn[0]);
    if (do_mount(s_T) != 0) { free(ord); return -1; }
    uint64_t t0 = timer_now();
    for (uint32_t i = 0; i < nfiles && !bad; i++) {
        snprintf(nm, sizeof(nm), "file-%08u-%010u", i, i * 2654435761u);
        if (lane_create(&dir[i % ND], nm, 0, &fh) != VFS_OK) { uart_printf("  NG 作成 %u\n", i); bad++; }
    }
    for (uint32_t i = 0; i < nx && !bad; i++) {   /* 1 ブロックおき */
        memset(&op, 0, sizeof(op));
        memcpy(b4, &i, 4);
        op.type = VFS_OP_WRITE; op.fh = big; op.off = (uint64_t)i * 8192u; op.len = 4096; op.buf = b4;
        if (run_op(&op) != VFS_OK) { uart_printf("  NG WRITE %u: %d\n", i, op.status); bad++; }
    }
    const uint64_t t_c = get_us_from(t0);
    if (do_unmount() != 0) bad++;
    used[1] = bal_used(&jn[1]);
    for (int ph = 0; ph < 2 && !bad; ph++) {
        if (do_mount(s_T) != 0) { bad++; break; }
        t0 = timer_now();
        const uint64_t m0 = fs_merges();
        for (int w = 0; w < 2 && !bad; w++) {   /* w 0 = ファイル、1 = extent。乱順の前から 3/4、次に残り */
            const uint32_t n = w ? nx : nfiles, cut = n / 4u * 3u;
            s_rng = 11u + (uint32_t)w;
            for (uint32_t i = 0; i < n; i++) ord[i] = i;
            for (uint32_t i = n - 1u; i > 0; i--) { const uint32_t j = rnd() % (i + 1u), x = ord[i]; ord[i] = ord[j]; ord[j] = x; }
            for (uint32_t i = ph ? cut : 0; i < (ph ? n : cut) && !bad; i++) {
                const uint32_t x = ord[i];
                memset(&op, 0, sizeof(op));
                if (w) { op.type = VFS_OP_PUNCH; op.fh = big; op.off = (uint64_t)x * 8192u; op.len = 4096; }
                else { snprintf(nm, sizeof(nm), "file-%08u-%010u", x, x * 2654435761u); op.type = VFS_OP_REMOVE; op.fh = dir[x % ND]; op.name = nm; }
                if (run_op(&op) != VFS_OK) { uart_printf("  NG 消す %d %u: %d\n", w, x, op.status); bad++; }
            }
            for (uint32_t i = 0; i < n && !bad && !ph; i++) {   /* 残したものは引ける、消したものは引けない */
                const uint32_t x = ord[i];
                memset(&op, 0, sizeof(op));
                int ok;
                if (w) {
                    uint32_t v;
                    op.type = VFS_OP_READ; op.fh = big; op.off = (uint64_t)x * 8192u; op.len = 4096; op.buf = b4;
                    ok = run_op(&op) == VFS_OK;
                    memcpy(&v, b4, 4);
                    ok = ok && (x == nx - 1u || op.count == 4096u) && (i < cut ? v == 0u : v == x);
                } else {
                    snprintf(nm, sizeof(nm), "file-%08u-%010u", x, x * 2654435761u);
                    op.type = VFS_OP_LOOKUP; op.fh = dir[x % ND]; op.name = nm;
                    ok = run_op(&op) == (i < cut ? VFS_ENOENT : VFS_OK);
                }
                if (!ok) { uart_printf("  NG 確かめ %d %u(%s): %d\n", w, x, i < cut ? "消した" : "残した", op.status); bad++; }
            }
        }
        const uint64_t t_d = get_us_from(t0);
        mg = fs_merges() - m0;
        if (ph && !bad) {   /* unmount しなくても、暇になれば解放したものが全部使えるように戻る */
            const uint64_t ti = timer_now();
            uint32_t nb = 1;
            while (nb && !timeout_us(ti, 6000000u)) {
                nb = g_fs[0].nbusy + g_fs[0].norphan + (uint32_t)g_fs[0].orphan_ovf;
                for (uint32_t k = 1; k < fs_node_count(); k++) nb += fs_node_fs(FS_SH0, k)->nbusy + fs_node_fs(FS_SH0, k)->norphan + (uint32_t)fs_node_fs(FS_SH0, k)->orphan_ovf;
                tick_us(1000);
            }
            uart_printf("  暇になってから %llu ms で、UNMAP 待ちが %u 個\n", (unsigned long long)(get_us_from(ti) / 1000u), nb);
            if (nb) { uart_printf("  NG 暇になっても UNMAP が終わらない\n"); bad++; }
        }
        const uint64_t smax = g_fs[0].st.step_max_us, sov = g_fs[0].st.steps_over50;
        char slow[24];
        snprintf(slow, sizeof(slow), "%s", g_fs[0].st.slow_name);
        if (do_unmount() != 0) bad++;
        used[2 + ph] = bal_used(&jn[2 + ph]);
        if (fsck_vol(s_T, 0, &fr) != 0) { uart_printf("  NG fsck\n"); bad++; }
        const uint32_t dcap = (FS_BLOCK - FS_BT_HDR) / (FS_BT_KEY + (uint32_t)sizeof(fs_dslot_t) + 24u), icap = fs_bt_leaf_cap(sizeof(fs_inode_t));
        uart_printf("  %s: 作成 %llu ms・消す %llu ms(step の最大 %llu us = %s、50 us 超 %llu 回)、合わせた %llu 回、使用 %llu -> %llu(空の FS は %llu。ほかに固定の領域 %llu -> %llu)\n",
                    ph ? "全部消した" : "3/4 消した", (unsigned long long)(t_c / 1000u), (unsigned long long)(t_d / 1000u), (unsigned long long)smax, slow, (unsigned long long)sov,
                    (unsigned long long)mg, (unsigned long long)used[1], (unsigned long long)used[2 + ph], (unsigned long long)used[0],
                    (unsigned long long)jn[0], (unsigned long long)jn[2 + ph]);
        if (!ph) {
            const uint32_t left = nfiles - nfiles / 4u * 3u;
            const uint32_t fd = (uint32_t)((uint64_t)left * 100u / (fr.dir_leaves * dcap + 1u)), fi = (uint32_t)((uint64_t)fr.inodes * 100u / (fr.ino_leaves * icap + 1u));
            /* extent の葉は管理のブロックの残りから: 全部のメタデータ - ディレクトリ - inode */
            const uint64_t xl = fr.meta_blocks - fr.dir_leaves - fr.ino_leaves;
            uart_printf("  葉の詰まり: ディレクトリ %u %%(%llu 枚)、inode %u %%(%llu 枚)、ほかのメタデータ %llu 枚(extent は 1 枚に %u 個まで、%u 個)\n", fd,
                        (unsigned long long)fr.dir_leaves, fi, (unsigned long long)fr.ino_leaves, (unsigned long long)xl, fs_bt_leaf_cap(sizeof(fs_ext_t)), nx - nx / 4u * 3u);
            if (fd < 45u || fi < 45u) { uart_printf("  NG 葉が疎なまま\n"); bad++; }
        } else if (used[3] > used[0] + 32u) { uart_printf("  NG 使用量が戻らない\n"); bad++; }
    }
    g_fs_bt_merge = 1;
    g_fs_test_nometaunmap = 0;
    free(ord);
    if (mode) uart_printf("[fsbal] %s\n", bad ? "不合格 -- 陰性対照どおり" : "壊れない -- 陰性対照にならない");
    else uart_printf("[fsbal] %s\n", bad == 0 ? "合格" : "不合格");
    return bad ? 1 : 0;
}

/* fshot <種> <操作の数> [neg]: 同じ 12 個のファイルに、読む・書く・切り詰め・穴あけ・属性・名前の変更・消す・作るを同時に出し続ける(2026-12-31)。
 * inode の錠を持つ操作がほかのノードの枠を待ち、その枠を持つノードの古い RENAME が錠の inode を待つ、の待ち合いを見る。どのファイルの中身も
 * 位置だけで決まるので、読んだブロックは決まった中身か 0。neg = WRITE のほかは錠を外さない(前の形。止まる)*/
enum { HT_OPS = 48, HT_F = 12, HT_D = 4, HT_IO = 16384, HT_BLKS = 16 };
typedef struct { vfs_op_t op; uint8_t buf[HT_IO]; char n1[12], n2[12]; int f, busy; } hot_t;
static uint32_t s_hot_done;
static void hot_cb(vfs_op_t *op) { ((hot_t *)op->ctx)->busy = 2; s_hot_done++; }
static void hot_fill(uint8_t *b, uint64_t off, uint32_t len) { for (uint32_t i = 0; i < len; i += 8u) { const uint64_t v = ((off + i) / FS_BLOCK + 1u) * 0x9E3779B97F4A7C15ull; memcpy(b + i, &v, 8); } }
int fs_hot_test(uint32_t seed, uint32_t nops, int neg)
{
    static hot_t q[HT_OPS];
    static uint8_t want[HT_IO];
    static const uint8_t zero[FS_BLOCK];
    extern uint32_t g_fs_wr_backoff;
    vfs_fh_t root, dir[HT_D], fh[HT_F];
    uint32_t bad = 0, cnt[VFS_OP_MAX_] = { 0 }, okn = 0, started = 0;
    int hang = 0;
    uart_printf("[fshot] ノード %u 個、種 %u、操作 %u%s\n", fs_node_cfg_count(), seed, nops, neg ? "、WRITE のほかは錠を外さない(陰性対照)" : "");
    s_rng = seed ? seed : 1u;
    if (vols_fresh(256) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    (void)vfs_root(0, &root);
    memset(q, 0, sizeof(q));
    for (int d = 0; d < HT_D; d++) { char nm[12]; snprintf(nm, sizeof(nm), "h%d", d); if (lane_create(&root, nm, 1, &dir[d]) != VFS_OK) bad++; }
    for (int f = 0; f < HT_F; f++) { char nm[12]; snprintf(nm, sizeof(nm), "f%d", f); if (lane_create(&dir[f % HT_D], nm, 0, &fh[f]) != VFS_OK) bad++; }
    g_fs_wr_backoff = neg ? 1u : 2u;
    uint64_t t_prog = timer_now();
    uint32_t last = s_hot_done = 0;
    for (;;) {
        int busy = 0;
        for (int i = 0; i < HT_OPS && !hang; i++) {
            hot_t *const h = &q[i];
            vfs_op_t *const op = &h->op;
            if (h->busy == 1) { busy++; continue; }
            if (h->busy == 2) {
                h->busy = 0;
                const int st = op->status;
                if (st == VFS_OK) okn++;
                else if (st != VFS_ENOENT && st != VFS_ESTALE && bad++ < 8u) uart_printf("  NG %s: %d\n", vfs_op_name(op->type), st);
                if (st == VFS_OK && op->type == VFS_OP_CREATE) { fh[h->f] = root; fh[h->f].ino = op->attr.ino; fh[h->f].gen = op->attr.gen; }
                if (st == VFS_OK && op->type == VFS_OP_READ) {
                    hot_fill(want, op->off, HT_IO);
                    for (uint32_t b = 0; b < op->count; b += FS_BLOCK) {
                        const uint32_t n = op->count - b < FS_BLOCK ? (uint32_t)op->count - b : FS_BLOCK;
                        uint32_t k = 0;   /* 切り詰めで後ろだけ 0 になったブロックもある */
                        while (k < n && h->buf[b + k] == want[b + k]) k++;
                        if (memcmp(h->buf + b + k, zero, n - k) != 0 && bad++ < 8u) uart_printf("  NG 読んだ中身が違う(位置 %llu)\n", (unsigned long long)(op->off + b + k));
                    }
                }
            }
            if (started >= nops) continue;
            started++;
            const uint32_t r = rnd() >> 4;
            const int f = (int)(rnd() >> 8) % HT_F;
            memset(op, 0, sizeof(*op));
            op->ctx = h; op->done = hot_cb;
            h->f = f; h->busy = 1;
            snprintf(h->n1, sizeof(h->n1), "f%d", f);
            snprintf(h->n2, sizeof(h->n2), "f%d", (int)(rnd() >> 8) % HT_F);
            op->fh = fh[f];
            op->off = (uint64_t)((r >> 8) % HT_BLKS) * FS_BLOCK;
            op->buf = h->buf; op->len = HT_IO;
            switch (r % 16u) {
            case 0: case 1: case 2: case 3: case 4: op->type = VFS_OP_READ; break;
            case 5: case 6: case 7: op->type = VFS_OP_WRITE; hot_fill(h->buf, op->off, HT_IO); break;
            case 8: op->type = VFS_OP_SETATTR; op->off = 0; op->buf = NULL; op->len = 0; op->sattr.mask = VFS_SA_SIZE; op->sattr.size = (uint64_t)((r >> 8) % HT_BLKS) * FS_BLOCK / 2u; break;
            case 9: op->type = VFS_OP_PUNCH; op->buf = NULL; op->len = 3u * FS_BLOCK; break;
            case 10: op->type = VFS_OP_GETATTR; op->off = 0; op->buf = NULL; op->len = 0; break;
            case 11: op->type = VFS_OP_REMOVE; op->off = 0; op->buf = NULL; op->len = 0; op->fh = dir[(r >> 8) % HT_D]; op->name = h->n1; break;
            case 12: op->type = VFS_OP_CREATE; op->off = 0; op->buf = NULL; op->len = 0; op->fh = dir[(r >> 8) % HT_D]; op->name = h->n1; op->sattr.mask = VFS_SA_MODE; op->sattr.mode = 0644; break;
            default: op->type = VFS_OP_RENAME; op->off = 0; op->buf = NULL; op->len = 0; op->fh = dir[(r >> 8) % HT_D]; op->name = h->n1; op->fh2 = dir[(r >> 12) % HT_D]; op->name2 = h->n2; break;
            }
            cnt[op->type]++;
            const int sr = vfs_submit(0, op);
            if (sr != 0) { h->busy = 0; if (bad++ < 8u) uart_printf("  NG vfs_submit %d\n", sr); } else busy++;
        }
        if (!busy && started >= nops) break;
        job_scheduler_tick();
        if (s_hot_done != last) { last = s_hot_done; t_prog = timer_now(); }
        else if (timeout_ms(t_prog, 3000)) { hang = 1; break; }
    }
    if (hang) {
        uart_printf("  %s 3 秒進まない(%u 個まで答えた)\n", neg ? "止まった:" : "NG", s_hot_done);
        if (!neg) { fs_node_dump(FS_SH0, uart_printf); fs_node_dump_wait(FS_SH0, uart_printf); }
        g_fs_wr_backoff = 2u;   /* 錠を外させて、残りを終わらせる */
        const uint64_t t1 = timer_now();
        for (int left = 1; left && !timeout_ms(t1, 5000);) { job_scheduler_tick(); left = 0; for (int i = 0; i < HT_OPS; i++) left += q[i].busy == 1; if (!left) uart_printf("  錠を外させると、残りが全部終わった\n"); }
    }
    g_fs_wr_backoff = 2u;
    uint64_t bo = 0, viol = fs_node_violations(FS_SH0);
    for (uint32_t k = 0; k < fs_node_count(); k++) bo += fs_node_fs(FS_SH0, k)->ns.wr_backoffs;
    fs_fsck_t fr;
    if (do_unmount() != 0 || fsck_vol(s_T, 0, &fr) != 0) { uart_printf("  NG unmount / fsck\n"); bad++; }
    if (viol) { uart_printf("  NG 違反 %llu\n", (unsigned long long)viol); bad++; }
    uart_printf("  成功 %u、途中の操作の錠を外した %llu 回(READ %u WRITE %u SETATTR %u PUNCH %u RENAME %u)\n", okn, (unsigned long long)bo,
                cnt[VFS_OP_READ], cnt[VFS_OP_WRITE], cnt[VFS_OP_SETATTR], cnt[VFS_OP_PUNCH], cnt[VFS_OP_RENAME]);
    if (neg) uart_printf("[fshot] %s\n", hang && !bad ? "不合格 -- 陰性対照どおり" : "止まらない -- 陰性対照にならない");
    else uart_printf("[fshot] %s\n", bad || hang ? "不合格" : "合格");
    return bad || hang ? 1 : 0;
}

/* fsbal stop <種> <ノード> <点> [ブロック側の遅れ us]: 多数を作り、128 個ずつ同時に REMOVE(4 個に 1 個はほかのディレクトリへの RENAME)を
 * 流して併合を起こしながら、途中でノードを止める。点は merge(併合の途中)・unmap(メタデータの UNMAP を出した直後)のほか、
 * step / dirty / copy / home / yield(併合が入った txn のときだけ止める)。全部の操作が成功し、残した名前だけが引け、fsck の誤りが 0 であること */
static int sp_parse(const char *s);
enum { BS_N = 6000, BS_D = 24, BS_B = 128 };
static vfs_op_t s_bsop[BS_B];
static int bs_flush(int n, const char *what, int want, uint32_t *bad)   /* 出して全部を待つ。want = 期待する答え */
{
    s_conc_left = n;
    for (int k = 0; k < n; k++) { s_bsop[k].done = conc_cb; if (vfs_submit(0, &s_bsop[k]) != 0) { s_conc_left--; (*bad)++; } }
    const uint64_t t0 = timer_now();
    while (s_conc_left > 0 && !timeout_ms(t0, 20000)) job_scheduler_tick();
    if (s_conc_left > 0) { uart_printf("  NG %s: %d 個の操作が終わらない\n", what, s_conc_left); fs_node_dump_wait(FS_SH0, uart_printf); return -1; }
    for (int k = 0; k < n; k++)
        if (s_bsop[k].status != want && (*bad)++ < 8u) uart_printf("  NG %s %s: %d\n", what, s_bsop[k].name, s_bsop[k].status);
    return 0;
}
int fs_bal_stop_test(uint32_t seed, int node, const char *point, int delay_us)
{
    static char nm[BS_B][M_NAME];
    static int8_t loc[BS_N];   /* いるディレクトリ、-1 = 消した */
    static uint32_t ord[BS_N];
    vfs_fh_t root, dir[BS_D];
    uint32_t bad = 0;
    int sp = sp_parse(point), armed = 0, n = 0;
    char cmd[32];
    if (sp != FS_SP_MERGE && sp != FS_SP_UNMAP) sp |= FS_SP_F_MERGED;
    extern uint32_t g_fs_bt_merge;
    const int nostop = !strcmp(point, "none") || !strcmp(point, "nomerge");   /* 止めない(切り分け)*/
    g_fs_bt_merge = strcmp(point, "nomerge") != 0;
    uart_printf("[fsbal] ノード %u 個、種 %u、ノード %d を %s で止める(ブロック側の遅れ %d us)\n", fs_node_cfg_count(), seed, node, point, delay_us);
    s_rng = seed ? seed : 1u;
    if (vols_fresh(512) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    (void)vfs_root(0, &root);
    for (int d = 0; d < BS_D; d++) { snprintf(nm[0], M_NAME, "sd%d", d); if (lane_create(&root, nm[0], 1, &dir[d]) != VFS_OK) bad++; }
#define BS_OP(t, i) do { snprintf(nm[n], M_NAME, "file-%06u-%010u", (unsigned)(i), (unsigned)(i) * 2654435761u); memset(&s_bsop[n], 0, sizeof(s_bsop[n])); \
        s_bsop[n].type = (t); s_bsop[n].fh = dir[loc[i]]; s_bsop[n].name = nm[n]; } while (0)
    for (uint32_t i = 0; i < BS_N && !bad; i++) {
        loc[i] = (int8_t)(i % BS_D);
        BS_OP(VFS_OP_CREATE, i);
        s_bsop[n].flags = VFS_CF_EXCL;
        s_bsop[n].sattr.mask = VFS_SA_MODE;
        s_bsop[n].sattr.mode = 0644;
        if (++n == BS_B || i + 1u == BS_N) { if (bs_flush(n, "作成", VFS_OK, &bad) != 0) return -1; n = 0; }
    }
    for (uint32_t i = 0; i < BS_N; i++) ord[i] = i;
    for (uint32_t i = BS_N - 1u; i > 0; i--) { const uint32_t j = rnd() % (i + 1u), x = ord[i]; ord[i] = ord[j]; ord[j] = x; }
    if (delay_us) { snprintf(cmd, sizeof(cmd), "delay %d", delay_us); blk_emul_cmd(cmd); }
    uint64_t m0 = 0;
    const uint32_t cut = BS_N / 10u * 9u;
    for (uint32_t i = 0; i < cut && !bad; i++) {
        const uint32_t x = ord[i];
        if ((i & 3u) == 3u) {
            const int to = (loc[x] + 1 + (int)(rnd() % (BS_D - 1u))) % BS_D;
            BS_OP(VFS_OP_RENAME, x);
            s_bsop[n].fh2 = dir[to];
            s_bsop[n].name2 = nm[n];
            loc[x] = (int8_t)to;
        } else { BS_OP(VFS_OP_REMOVE, x); loc[x] = -1; }
        if (++n < BS_B && i + 1u < cut) continue;
        if (!nostop && !armed && i >= cut / 2u) {   /* 半分を過ぎて、葉が疎になった所で */
            m0 = fs_merges();
            const int r = fs_node_stop(FS_SH0, (uint32_t)node, sp);
            uart_printf("  %u 個目で仕掛けた(%d)。それまでの併合 %llu 回\n", i, r, (unsigned long long)m0);
            armed = 1;
        }
        if (bs_flush(n, "消す・移す", VFS_OK, &bad) != 0) return -1;
        n = 0;
    }
    if (delay_us) blk_emul_cmd("delay 0");
    const uint64_t t0 = timer_now();
    while (fs_node_stop_pending((uint32_t)node) && !timeout_ms(t0, 5000)) job_scheduler_tick();
    if (fs_node_stop_pending((uint32_t)node)) { uart_printf("  NG ノードが止まらなかった(止める点に来ない)\n"); (void)fs_node_stop(FS_SH0, (uint32_t)node, 0); bad++; }
    if (!nostop) tick_us(1200000);   /* 心拍の途切れ(500 ms)に気付くまで */
    g_fs_bt_merge = 1;
    while (!fs_node_up(FS_SH0, (uint32_t)node) && !timeout_ms(t0, 15000)) job_scheduler_tick();
    if (!fs_node_up(FS_SH0, (uint32_t)node)) { uart_printf("  NG 引き継ぎが終わらない\n"); return -1; }
    for (int gone = 0; gone < 2; gone++) {   /* 残したものは引ける。消したものは引けない */
        n = 0;
        for (uint32_t i = 0; i < BS_N; i++) {
            const int8_t l = loc[i];
            if ((l < 0) != gone) continue;
            if (gone) loc[i] = (int8_t)(i % BS_D);
            BS_OP(VFS_OP_LOOKUP, i);
            loc[i] = l;
            if (++n == BS_B) { if (bs_flush(n, gone ? "消したもの" : "残したもの", gone ? VFS_ENOENT : VFS_OK, &bad) != 0) return -1; n = 0; }
        }
        if (n && bs_flush(n, gone ? "消したもの" : "残したもの", gone ? VFS_ENOENT : VFS_OK, &bad) != 0) return -1;
    }
#undef BS_OP
    const uint64_t mg = fs_merges();
    const uint32_t viol = fs_node_violations(FS_SH0);
    fs_fsck_t fr;
    const int u = do_unmount();
    const int fk = fsck_vol(s_T, 0, &fr);
    uart_printf("  併合: 仕掛けた後にほかのノードも含めて %llu(引き継いだノードの数えは 0 から)、トークンの破れ %u、unmount %d、fsck の誤り %u、葉 %llu + %llu 枚\n",
                (unsigned long long)mg, viol, u, fr.errors, (unsigned long long)fr.dir_leaves, (unsigned long long)fr.ino_leaves);
    if (viol || u || fk) { uart_printf("  NG 終わりの確かめ\n"); bad++; }
    uart_printf("[fsbal] %s\n", bad == 0 ? "合格" : "不合格");
    return bad ? 1 : 0;
}

/* ---- fsmkfs(段階 16.3)---- 使っていた FS の上に mkfs し、途中のどこで落ちても「前の FS のまま / mount できない / できあがっている」の
 * どれかになること。書きの失敗で誤りを返すこと、混んだブロック側でも終わること。noclear = 陰性対照(古い SB を消さない)*/
static int mk_mount_try(void)   /* s_R を mount してみる。0 = 断った、1 = 誤りの無い FS、-1 = 壊れた FS が mount できた */
{
    const int m = do_mount(s_R);
    if (m != 0) { ufs_abandon(0); return 0; }
    vfs_fh_t root, fh;
    (void)vfs_root(0, &root);
    const int w = lane_create(&root, "after", 0, &fh);
    const int u = do_unmount();
    fs_fsck_t fr;
    memset(&fr, 0, sizeof(fr));
    const int f = fs_fsck(blk_emul_ops(), s_R, &fr);
    /* 主だけが消えた像は、控えから mount できて主も直る */
    return w == VFS_OK && u == 0 && f == 0 ? 1 : -1;
}
int fs_mkfs_test(int noclear)
{
    extern int g_fs_test_mkfs_noclear;
    vfs_fh_t root, fh;
    fs_fsck_t fr;
    int bad = 0;
    uart_printf("[fsmkfs]%s\n", noclear ? " 陰性対照: 古い SB を消さない" : "");
    if (vols_fresh(64) != 0 || fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) return -1;
    (void)vfs_root(0, &root);
    for (int i = 0; i < 40; i++) {
        char nm[16];
        snprintf(nm, sizeof(nm), "old%d", i);
        if (lane_create(&root, nm, 0, &fh) != VFS_OK || big_io(&fh, 0, (uint32_t)i, 1) != 0) bad++;
    }
    if (do_unmount() != 0 || bad || blk_emul_wl_start(s_T) != 0) return -1;
    g_fs_test_mkfs_noclear = noclear;
    blk_emul_set_reorder(200, 7);   /* 完了の順を入れ替える */
    const int rc = fs_mkfs(blk_emul_ops(), s_T, &s_mkopt);
    blk_emul_set_reorder(0, 0);
    g_fs_test_mkfs_noclear = 0;
    blk_emul_wl_stop();
    const uint64_t N = blk_emul_wl_count();
    uint32_t cnt[3] = { 0 };   /* 壊れた / 断った / 誤り無し */
    if (N != g_fs_mkfs_stat.writes) {
        uart_printf("[fsmkfs] 不合格: 書き %llu 回のうち %llu 回しか記録できない(小さいボリュームで流すこと)\n",
                    (unsigned long long)g_fs_mkfs_stat.writes, (unsigned long long)N);
        return 1;
    }
    for (uint64_t k = 0; k <= N && rc == 0; k++) {
        if (blk_emul_wl_replay(k, s_R) != 0) { bad++; break; }
        const int m = mk_mount_try();
        cnt[m + 1]++;
        if (m < 0) uart_printf("  %s %llu / %llu 番目までで落ちた像: 壊れた FS が mount できた\n", noclear ? "(陰性対照)" : "NG", (unsigned long long)k, (unsigned long long)N);
        if (m != 1 && (k == 0 || k == N)) { uart_printf("  NG %llu 番目: %d\n", (unsigned long long)k, m); bad++; }
        if (m < 0 && noclear) break;
    }
    if (rc != 0) bad++;
    uart_printf("  書き %llu 回、像: 断った %u、誤り無し %u、壊れた %u\n", (unsigned long long)N, cnt[1], cnt[2], cnt[0]);
    if (noclear) {
        const int ok = !bad && cnt[0] != 0;
        uart_printf("[fsmkfs] %s\n", ok ? "不合格 -- 陰性対照どおり" : "合格してしまった(陰性対照が効いていない)");
        return ok ? 0 : 1;
    }
    if (cnt[0] || cnt[1] == 0) bad++;
    /* 書きの失敗: 古い SB を消す・AG の記述子・控えの SB のそれぞれで */
    fs_sb_t sb;
    if (sb_get(s_T, &sb) != 0) return -1;
    const uint64_t fb[3] = { 0, fs_agd_blk(&sb, sb.ag_count / 2u), FS_SB2_BLK };
    for (int i = 0; i < 3; i++) {
        (void)blk_emul_inject_fail(s_T, fb[i] * FS_BLOCK_LBAS, 1);
        const int e = fs_mkfs(blk_emul_ops(), s_T, &s_mkopt);
        blk_emul_inject_clear();
        const int m = i == 0 ? 0 : fs_fsck(blk_emul_ops(), s_T, &fr);
        if (e != -VFS_EIO || (i && m == 0)) { uart_printf("  NG 書きの失敗 %d: mkfs %d、fsck %d\n", i, e, m); bad++; }
    }
    blk_emul_cmd("busy 2");
    const int e = fs_mkfs(blk_emul_ops(), s_T, &s_mkopt);
    blk_emul_cmd("busy 0");
    if (e != 0 || fsck_vol(s_T, 1, &fr) != 0) { uart_printf("  NG 混んだブロック側: %d\n", e); bad++; }
    s_done = 0;
    s_status = -999;
    const int a1 = fs_mkfs_start(blk_emul_ops(), s_T, &s_mkopt, blk_cb, NULL), a2 = fs_mkfs_start(blk_emul_ops(), s_R, &s_mkopt, blk_cb, NULL);
    if (a1 != 0 || a2 != -VFS_EBUSY || wait_done(10000) != 0 || s_status != 0) { uart_printf("  NG 2 つ同時: %d %d %d\n", a1, a2, s_status); bad++; }
    uart_printf("  mkfs の step %llu 回、最大 %u us(50 us 以上 %u 回)、並べた書き 最大 %u\n", (unsigned long long)g_fs_mkfs_stat.steps,
                g_fs_mkfs_stat.step_max_us, g_fs_mkfs_stat.steps_over50, g_fs_mkfs_stat.max_inflight);
    uart_printf("[fsmkfs] %s\n", bad == 0 ? "合格" : "不合格");
    return bad ? 1 : 0;
}

static int sp_parse(const char *s)
{
    static const char *const nm[] = { "", "step", "dirty", "copy", "home", "yield", "any", "give", "gift", "size", "merge", "unmap", "join", "agb", "leave", "loff", "lgive", "lane", "laned" };
    for (int i = 1; i < FS_SP_N; i++) if (!strcmp(s, nm[i])) return i;
    return atoi(s);
}

/* ---- シェル ---- */
int fs_test_mkfs(uint32_t vol, int casefold)
{
    const fs_mkfs_opts_t o = { 0u, 0u, casefold ? 1u : 0u, 0u, s_sets, 0u };   /* AG は容量から決める、ジャーナル 1,024 ブロック */
    return fs_mkfs(blk_emul_ops(), (blk_vol_t)vol, &o);
}
/* プロトコルの見張りが長く返らない要求を見つけたとき(vfs_stall_hook)に、FS のノードの待ちを書き出す(調べ用)*/
static void stall_dump(void)
{
    uart_printf("==== 止まりを見つけた: FS の待ち ====\n");
    fs_node_dump(FS_SH0, uart_printf);
    fs_node_dump_wait(FS_SH0, uart_printf);
}

int fs_test_mount(uint32_t vol) { vfs_stall_hook = stall_dump; return do_mount((blk_vol_t)vol); }
int fs_test_umount(void) { return do_unmount(); }

void fs_cmd(const char *args)
{
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", args ? args : "");
    char *tok[FS_NODES_MAX + 4u];
    int n = 0;
    for (char *t = strtok(buf, " "); t && n < (int)(sizeof(tok) / sizeof(tok[0])); t = strtok(NULL, " ")) tok[n++] = t;
    if (n == 0 || !strcmp(tok[0], "help")) {
        uart_printf("fs mkfs | mount | umount | fsck | stat | nojournal on|off | nowait on|off   (試験のボリューム %u)\n"
                    "fsmodel <種> <回数> [比較の間隔]、fscrash <種> <回数> [k の間隔]、fstorn <種> <回数>\n", s_T);
        return;
    }
    if (!strcmp(tok[0], "mkfs")) {
        if (vols_fresh(64) == 0) uart_printf("fs mkfs: %d\n", fs_mkfs(blk_emul_ops(), s_T, &s_mkopt));
    } else if (!strcmp(tok[0], "mount")) uart_printf("fs mount: %d\n", do_mount(s_T));
    else if (!strcmp(tok[0], "umount")) uart_printf("fs umount: %d\n", do_unmount());
    else if (!strcmp(tok[0], "fsck")) (void)fsck_vol(n > 1 ? (blk_vol_t)atoi(tok[1]) : s_T, 0, NULL);
    else if (!strcmp(tok[0], "stat")) stat_show();
    else if (!strcmp(tok[0], "clear")) { ufs_fs_stat_clear(0); uart_printf("fs: 統計を消した\n"); }
    else if (!strcmp(tok[0], "wryield")) {   /* 区切り Q: WRITE で区間を 1 つ詰めたら次の周回へ(0 = 前の形)*/
        extern uint32_t g_fs_wr_yield;
        if (n > 1) g_fs_wr_yield = (uint32_t)atoi(tok[1]);
        uart_printf("fs: wryield %u\n", g_fs_wr_yield);
    }
    else if (!strcmp(tok[0], "leadany")) {   /* U27: 0 = 見張る役を、FS の載ったノードからだけ選ぶ(前の形)*/
        extern uint32_t g_fs_lead_any;
        if (n > 1) g_fs_lead_any = (uint32_t)atoi(tok[1]);
        uart_printf("fs: leadany %u\n", g_fs_lead_any);
    }
    else if (!strcmp(tok[0], "wrslice")) {   /* 区切り Q: 区間の詰めを区切る時間(us、0 = 区切らない)*/
        extern uint32_t g_fs_wr_slice_us;
        if (n > 1) g_fs_wr_slice_us = (uint32_t)atoi(tok[1]);
        uart_printf("fs: wrslice %u us\n", g_fs_wr_slice_us);
    }
    else if (!strcmp(tok[0], "nodes")) {   /* 段階 12: fs nodes <n> [コア ...](ノード 0 は殻のコア)*/
        unsigned cores[FS_NODES_MAX] = { 0 };
        const uint32_t nn = n > 1 ? (uint32_t)atoi(tok[1]) : 1u;
        for (int i = 2; i < n && i - 1 < (int)FS_NODES_MAX; i++) cores[i - 1] = (unsigned)atoi(tok[i]);
        int bad = 0;
        for (uint32_t k = 1; k < nn && k < FS_NODES_MAX; k++)
            if (smp_boot_core(cores[k]) != 0 || blk_emul_done_on(cores[k]) != 0) bad = 1;   /* NIC なしではワーカが起きていない */
        const int r = bad ? -1 : fs_node_config(nn, cores);
        for (unsigned c = 0; r == 0 && c < smp_ncores(); c++) {   /* 段階 29.0b: ノードの載ったコアには新しい接続を後回しにする */
            int on = 0;
            for (uint32_t k = 1; k < nn && k < FS_NODES_MAX; k++) on |= cores[k] == c;
            net_core_duty(c, NET_DUTY_FS, on);
        }
        fs_test_init();   /* キャッシュの大きさを先に決める(fs cache)*/
        if (r == 0) fs_nodes_prepare();   /* ノードのキャッシュの置き場に先に触る(参加の step で page fault を出さない)*/
        uart_printf("fs nodes: %u(%d)\n", fs_node_cfg_count(), r);
    }
    else if (!strcmp(tok[0], "nodestop") && n > 2) uart_printf("fs nodestop: %d\n", fs_node_stop(FS_SH0, (uint32_t)atoi(tok[1]), sp_parse(tok[2])));
    else if (!strcmp(tok[0], "cache") && n > 1) {   /* 段階 16.3: fs cache <MiB>(OSAL_ARENA_MIB も合わせてビルドする)*/
        if (!s_inited) s_cache_mib = (uint32_t)atoi(tok[1]);
        uart_printf("fs: キャッシュ 1 ノード %u MiB%s\n", s_cache_mib, s_inited ? "(最初の mount の後は変えられない)" : "");
    }
    else if (!strcmp(tok[0], "sets")) {   /* 段階 29.1: 次の mkfs の組の数(0 = 容量から決める)*/
        const uint32_t v = n > 1 ? (uint32_t)atoi(tok[1]) : 0u;
        if (v == 0 || (v >= FS_SETS_MIN && v <= FS_SETS_MAX)) s_sets = s_mkopt.sets = v;
        uart_printf("fs: 組の数 %u\n", s_sets);
    }
    else if (!strcmp(tok[0], "replayshort")) { g_fs_test_replay_short = n > 1 ? atoi(tok[1]) : 1; uart_printf("fs: 再生の読みを出せないことにする %d\n", g_fs_test_replay_short); }
    else if (!strcmp(tok[0], "huge")) {   /* 段階 16.3: fs huge <TiB>(0 = 元の 64 MiB)[後ろから取り始める AG の数] */
        extern uint32_t g_fs_test_tail;
        s_huge_tib = n > 1 ? (uint32_t)atoi(tok[1]) : 0u;
        g_fs_test_tail = n > 2 ? (uint32_t)atoi(tok[2]) : 0u;
        s_mkopt.ag_blocks = s_huge_tib ? 0u : 2048u;
        uart_printf("fs: 試験のボリューム %u TiB、後ろの AG %u 個から取り始める\n", s_huge_tib, g_fs_test_tail);
    }
    else if (!strcmp(tok[0], "hot")) {   /* 版 4: 割り当て中の組の枚数・解放待ちの枠・外したビットマップを捨てる・要約を直さない(陰性対照)*/
        extern uint32_t g_fs_hot_max, g_fs_bfr_max, g_fs_test_bmdrop, g_fs_test_nosum;
        if (n > 1) g_fs_hot_max = (uint32_t)atoi(tok[1]);
        if (n > 2) g_fs_bfr_max = (uint32_t)atoi(tok[2]);
        if (n > 3) g_fs_test_bmdrop = (uint32_t)atoi(tok[3]);
        if (n > 4) g_fs_test_nosum = (uint32_t)atoi(tok[4]);
        uart_printf("fs hot: 組 %u 枚、枠 %u 枚、捨てる %u、要約を直さない %u\n", g_fs_hot_max, g_fs_bfr_max, g_fs_test_bmdrop, g_fs_test_nosum);
    }
    else if (!strcmp(tok[0], "partmin")) { g_fs_part_min = n > 1 ? (!strcmp(tok[1], "all") ? FS_NODES_MAX : (uint32_t)atoi(tok[1])) : 1u; uart_printf("fs partmin %u\n", g_fs_part_min); }
    else if (!strcmp(tok[0], "partshake")) { g_fs_part_shake = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs partshake %u us\n", g_fs_part_shake); }
    else if (!strcmp(tok[0], "partidle")) { g_fs_part_idle_ms = n > 1 ? (uint32_t)atoi(tok[1]) : 3000u; uart_printf("fs partidle %u ms\n", g_fs_part_idle_ms); }
    else if (!strcmp(tok[0], "partup")) { g_fs_part_up = n > 1 ? (uint32_t)atoi(tok[1]) : 25u; uart_printf("fs partup %u %%\n", g_fs_part_up); }
    else if (!strcmp(tok[0], "partnocf")) { g_fs_part_nocf = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs partnocf %u\n", g_fs_part_nocf); }
    else if (!strcmp(tok[0], "firoom")) { if (n > 1) g_fs_fi_room = (uint32_t)atoi(tok[1]); uart_printf("fs firoom %u\n", g_fs_fi_room); }
    else if (!strcmp(tok[0], "filate")) { extern volatile uint32_t g_fs_test_filate_us; g_fs_test_filate_us = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs filate %u us\n", g_fs_test_filate_us); }
    else if (!strcmp(tok[0], "oldu30") || !strcmp(tok[0], "oldu31")) {   /* 1 = 直す前の形(U30・U31 の陰性対照。段階 29.6c)*/
        extern uint32_t g_fs_old_u30, g_fs_old_u31;
        *(tok[0][5] == '0' ? &g_fs_old_u30 : &g_fs_old_u31) = n > 1 ? (uint32_t)atoi(tok[1]) : 0u;
        uart_printf("fs: 前の形 U30 %u、U31 %u\n", g_fs_old_u30, g_fs_old_u31);
    }
    else if (!strcmp(tok[0], "fioldlock")) { g_fs_fi_oldlock = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs fioldlock %u\n", g_fs_fi_oldlock); }
    else if (!strcmp(tok[0], "fiqdrop")) { extern uint32_t g_fs_test_fiqdrop; g_fs_test_fiqdrop = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs fiqdrop %u\n", g_fs_test_fiqdrop); }
    else if (!strcmp(tok[0], "mkprio")) { extern uint32_t g_fs_test_mkprio; g_fs_test_mkprio = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs mkprio %u\n", g_fs_test_mkprio); }
    else if (!strcmp(tok[0], "laneshake")) { g_fs_lane_shake = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs laneshake %u us\n", g_fs_lane_shake); }
    else if (!strcmp(tok[0], "lanenodrain")) { g_fs_lane_nodrain = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs lanenodrain %u\n", g_fs_lane_nodrain); }
    else if (!strcmp(tok[0], "lanescan")) { g_fs_lane_scan = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs lanescan %u\n", g_fs_lane_scan); }
    else if (!strcmp(tok[0], "lanestale")) { g_fs_lane_stale = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs lanestale %u\n", g_fs_lane_stale); }
    else if (!strcmp(tok[0], "lanebal")) { g_fs_lane_nobal = n > 1 && atoi(tok[1]) == 0; uart_printf("fs lanebal %u\n", !g_fs_lane_nobal); }
    else if (!strcmp(tok[0], "toknoreg")) { extern uint32_t g_fs_tok_noreg; g_fs_tok_noreg = n > 1 ? (uint32_t)atoi(tok[1]) : 0u; uart_printf("fs toknoreg %u\n", g_fs_tok_noreg); }   /* 段階 29.3: 陰性対照 */
    else if (!strcmp(tok[0], "agfair")) { g_fs_ag_fair = n > 1 ? (uint32_t)atoi(tok[1]) : 1u; uart_printf("fs agfair %u\n", g_fs_ag_fair); }   /* U25: 陰性対照 */
    else if (!strcmp(tok[0], "agsettle")) {   /* 段階 12: 知らせる前に止まった譲り渡しを代わりに知らせるか */
        extern uint32_t g_fs_ag_settle;
        if (n > 1) g_fs_ag_settle = (uint32_t)atoi(tok[1]);
        uart_printf("fs: agsettle %u\n", g_fs_ag_settle);
    }
    else if (!strcmp(tok[0], "wrbackoff")) {   /* 段階 12: 書きかけの WRITE の錠を外させるか */
        extern uint32_t g_fs_wr_backoff;
        if (n > 1) g_fs_wr_backoff = (uint32_t)atoi(tok[1]);
        uart_printf("fs: wrbackoff %u\n", g_fs_wr_backoff);
    }
    else if (!strcmp(tok[0], "rplog")) { extern uint32_t g_fs_replay_verbose; g_fs_replay_verbose = n > 1 ? (uint32_t)atoi(tok[1]) : 1u; }
    else if (!strcmp(tok[0], "deadms")) { if (n > 1) g_fs_dead_ms = (uint32_t)atoi(tok[1]); uart_printf("fs: deadms %u\n", g_fs_dead_ms); }
    else if (!strcmp(tok[0], "nodestat")) { fs_node_dump(FS_SH0, uart_printf); if (n > 1 && !strcmp(tok[1], "wait")) fs_node_dump_wait(FS_SH0, uart_printf); }
    else if (!strcmp(tok[0], "multi") && n > 3) (void)fs_multi_test((uint32_t)atoi(tok[1]), atoi(tok[2]), atoi(tok[3]),
                                                                    n > 4 ? atoi(tok[4]) : 0, n > 5 ? sp_parse(tok[5]) : FS_SP_STEP,
                                                                    n > 6 ? atoi(tok[6]) : 1);
    else if (!strcmp(tok[0], "nojournal")) { g_fs_test_nojournal = n > 1 && !strcmp(tok[1], "on"); uart_printf("fs: nojournal %d\n", g_fs_test_nojournal); }
    else if (!strcmp(tok[0], "verbose")) s_verbose = n > 1 && !strcmp(tok[1], "on");
    else if (!strcmp(tok[0], "unordered")) { g_fs_test_unordered = n > 1 && !strcmp(tok[1], "on"); uart_printf("fs: unordered %d\n", g_fs_test_unordered); }
    else if (!strcmp(tok[0], "noseed")) { g_fs_test_noseed = n > 1 && !strcmp(tok[1], "on"); uart_printf("fs: noseed %d\n", g_fs_test_noseed); }
    else if (!strcmp(tok[0], "nounmap")) { g_fs_test_nounmap = n > 1 && !strcmp(tok[1], "on"); uart_printf("fs: nounmap %d\n", g_fs_test_nounmap); }
    else if (!strcmp(tok[0], "reorder")) {
        blk_emul_set_reorder(n > 1 ? (uint32_t)atoi(tok[1]) : 0u, n > 2 ? (uint32_t)atoi(tok[2]) : 0u);
        uart_printf("fs: 完了の入れ替え 0〜%d us\n", n > 1 ? atoi(tok[1]) : 0);
    }
    else if (!strcmp(tok[0], "jsbtag")) {
        extern uint32_t g_fs_test_no_jsbtag;
        g_fs_test_no_jsbtag = n > 1 && !strcmp(tok[1], "0");
        uart_printf("fs: jsbtag %s\n", g_fs_test_no_jsbtag ? "0(書かない、陰性対照)" : "1");
    }
    else if (!strcmp(tok[0], "ckpt")) {   /* 段階 13.4 の試験: 全部のノードで checkpoint を起こす(ジャーナルを空にし、jsb を書く)*/
        for (uint32_t k = 0; k < g_fs_sz.nodes; k++) { fs_t *f = fs_node_fs(FS_SH0, k); if (f->mounted || k == 0) f->ckpt_req = 1; }
        uart_printf("fs: ckpt を頼んだ\n");
    }
    else if (!strcmp(tok[0], "nowait")) { g_fs_test_commit_nowait = n > 1 && !strcmp(tok[1], "on"); uart_printf("fs: nowait %d\n", g_fs_test_commit_nowait); }
    else uart_printf("fs: 知らない(fs help)\n");
}

/* ---- ディレクトリの門と口(段階 10、NFSv4 のディレクトリの delegation)----
 * fsgate [nogate]: 門が閉じている間はディレクトリを変える操作が始まらないこと、開けたら終わること、変えている途中は
 * vfs_dir_busy が 1 になること、口に origin が渡ること、RENAME は両方のディレクトリの門を見ること、消したディレクトリは
 * VFS_ORIGIN_GONE で知らせること。nogate は陰性対照(門を付けない: 閉じたはずの門で待たずに終わるのを見つける)*/
static uint64_t s_g_block[2];        /* 閉じている門(ディレクトリの ino、0 = 無し)*/
static uint32_t s_g_asked, s_g_origin, s_g_busy_seen, s_g_hooks, s_g_gone;
static uint64_t s_g_gone_ino, s_g_watch;
static int g_gate(uint64_t fsid, uint64_t ino, uint32_t origin)
{
    (void)fsid;
    s_g_asked++;
    s_g_origin = origin;
    return ino != 0 && (ino == s_g_block[0] || ino == s_g_block[1]);
}
static void g_hook(uint64_t fsid, uint64_t ino, uint32_t origin)
{
    if (origin == VFS_ORIGIN_GONE) { s_g_gone++; s_g_gone_ino = ino; return; }
    s_g_hooks++;
    s_g_origin = origin;
    if (ino == s_g_watch && vfs_dir_busy(fsid, ino)) s_g_busy_seen++;
}

static int g_start(vfs_op_t *op)
{
    op->done = op_cb;
    s_done = 0;
    return vfs_submit(s_tfs, op);
}

/* U16: REMOVE / RMDIR / RENAME の条件(only_ino / only_gen)。名前が変わった後、古い名前に別のファイルがあっても触らない。
 * nocond = 陰性対照: 条件を付けない(別のファイルが消えて不合格になる)*/
int fs_only_test(int nocond)
{
    uart_printf("[fsonly] 同じファイルのときだけ消す・名前を変える%s\n", nocond ? "(陰性対照: 条件を付けない)" : "");
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) { uart_printf("[fsonly] !! mkfs / mount\n"); return -1; }
    int bad = 0;
    static vfs_op_t op;
    vfs_fh_t root, dir[2];
    (void)vfs_root(0, &root);
#define CHK(cond, ...) do { if (!(cond)) { if (bad++ < 8) { uart_printf("  NG " __VA_ARGS__); uart_printf("\n"); } } } while (0)
#define MK(ty, d, nm, out) do { memset(&op, 0, sizeof(op)); op.type = (ty); op.fh = (d); op.name = (nm); op.flags = (ty) == VFS_OP_CREATE ? VFS_CF_EXCL : 0u; \
        CHK(run_op(&op) == VFS_OK, "作成 %s %d", (nm), op.status); (out) = op.out_fh; } while (0)
#define ONLY(ty, d, nm, d2, nm2, f, dg) do { memset(&op, 0, sizeof(op)); op.type = (ty); op.fh = (d); op.name = (nm); op.fh2 = (d2); op.name2 = (nm2); \
        if (!nocond) { op.only_ino = (f).ino; op.only_gen = (f).gen + (dg); } (void)run_op(&op); } while (0)
#define IS(d, nm, f, what) do { memset(&op, 0, sizeof(op)); op.type = VFS_OP_LOOKUP; op.fh = (d); op.name = (nm); \
        CHK(run_op(&op) == VFS_OK && op.out_fh.ino == (f).ino && op.out_fh.gen == (f).gen, "%s: %s が違う(%d)", (what), (nm), op.status); } while (0)
#define NONE(d, nm, what) do { memset(&op, 0, sizeof(op)); op.type = VFS_OP_LOOKUP; op.fh = (d); op.name = (nm); \
        CHK(run_op(&op) == VFS_ENOENT, "%s: %s が残っている(%d)", (what), (nm), op.status); } while (0)
    MK(VFS_OP_MKDIR, root, "d0", dir[0]);
    MK(VFS_OP_MKDIR, root, "d1", dir[1]);
    const vfs_fh_t none = { 0, 0, 0 };
    for (uint32_t i = 0; i < 64u; i++) {   /* 複数ノードでは inode を受け持つノードがばらける */
        const vfs_fh_t d = dir[i & 1u], e = dir[(i >> 1) & 1u];
        char a[16], b[16], c[16];
        (void)snprintf(a, sizeof(a), "a%u", i);
        (void)snprintf(b, sizeof(b), "b%u", i);
        (void)snprintf(c, sizeof(c), "c%u", i);
        vfs_fh_t f, g, x, y;
        const int isdir = i % 4u == 3u, mk = isdir ? VFS_OP_MKDIR : VFS_OP_CREATE, rm = isdir ? VFS_OP_RMDIR : VFS_OP_REMOVE;
        MK(mk, d, a, f);
        ONLY(VFS_OP_RENAME, d, a, e, b, f, 0);
        CHK(op.status == VFS_OK && op.only_ino == 0, "合う条件の RENAME %d", op.status);
        MK(mk, d, a, g);   /* 古い名前に別のもの */
        ONLY(rm, d, a, none, NULL, f, 0);
        CHK(op.status == VFS_ENOENT, "別のものを指す名前の削除が %d(ENOENT のはず)", op.status);
        if (nocond) break;
        IS(d, a, g, "削除を断った後");
        ONLY(VFS_OP_RENAME, d, a, e, c, f, 0);
        CHK(op.status == VFS_ENOENT, "別のものを指す名前の RENAME が %d(ENOENT のはず)", op.status);
        IS(d, a, g, "RENAME を断った後");
        NONE(e, c, "RENAME を断った後");
        ONLY(rm, d, a, none, NULL, g, 1);
        CHK(op.status == VFS_ENOENT, "世代の違う削除が %d(ENOENT のはず)", op.status);
        ONLY(VFS_OP_RENAME, d, a, e, c, g, 1);
        CHK(op.status == VFS_ENOENT, "世代の違う RENAME が %d(ENOENT のはず)", op.status);
        IS(d, a, g, "世代の違う操作を断った後");
        IS(e, b, f, "断った後");
        ONLY(rm, e, b, none, NULL, f, 0);
        CHK(op.status == VFS_OK, "合う条件の削除 %d", op.status);
        NONE(e, b, "消した後");
        /* 消したものの番号を使い回した別のもの(世代が違う)*/
        MK(mk, e, b, x);
        if (x.ino == f.ino) CHK(x.gen != f.gen, "使い回した inode の世代が同じ");
        ONLY(rm, e, b, none, NULL, f, 0);
        CHK(op.status == VFS_ENOENT, "消えたものの条件の削除が %d(ENOENT のはず)", op.status);
        IS(e, b, x, "消えたものの条件の削除を断った後");
        MK(mk, e, c, y);
        (void)y;
    }
#undef MK
#undef ONLY
#undef IS
#undef NONE
    const int u = do_unmount();
    fs_fsck_t fr;
    const int fk = fsck_vol(s_T, 1, &fr);
    CHK(u == 0 && fk == 0, "unmount %d fsck %d", u, fk);
#undef CHK
    if (nocond) uart_printf("[fsonly] 不合格 %d 件 -- %s\n", bad, bad ? "陰性対照どおり" : "!! 陰性対照で落ちない");
    else uart_printf("[fsonly] %s\n", bad ? "不合格" : "合格");
    return bad ? -1 : 0;
}

/* U18: 転送(所有者でない側)で、ディレクトリの門で待つ操作が後ろの操作を止めないこと。自分へ折り返す形で、門は「そのディレクトリの
 * GETATTR が終わるまで閉じている」(delegation を返す客の形)。hol = 陰性対照: 前の形(先頭が待つと全部待つ)にする。
 * 転送を折り返しにしたままになるので、1 つのプロセスで 1 回、ほかの試験の後に流す */
static int s_fg_open, s_fg_st;
static void fg_open_cb(void *a, int st) { (void)a; s_fg_st = st; s_fg_open = 1; }
static uint32_t s_fg_n;
static void fg_done(vfs_op_t *op) { (void)op; s_fg_n++; }
int fs_fwd_gate_test(int hol)
{
    enum { NG = 100, NW = 20 };
    static vfs_op_t g[NG], w[NW], op;
    static char nm[NG + NW][16];
    uart_printf("[fwdgate] 転送の門で待つ操作が、後ろを止めない%s\n", hol ? "(陰性対照: 前の形)" : "");
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) { uart_printf("[fwdgate] !! mkfs / mount\n"); return -1; }
    if (vfs_fwd_attach(blk_emul_ops(), 1, 0) != 0 || vfs_fwd_open(VFS_FWD_FS0, 0, fg_open_cb, NULL) != 0) { uart_printf("[fwdgate] !! 転送\n"); return -1; }
    uint64_t t0 = timer_now();
    while (!s_fg_open && !timeout_ms(t0, 5000)) job_scheduler_tick();
    if (!s_fg_open || s_fg_st != 0) { uart_printf("[fwdgate] !! 根\n"); return -1; }
    int bad = 0;
#define CHK(cond, ...) do { if (!(cond)) { bad++; uart_printf("  NG " __VA_ARGS__); uart_printf("\n"); } } while (0)
    vfs_fh_t root, d1, d2;
    (void)vfs_root(VFS_FWD_FS0, &root);
    const vfs_dir_gate_t og = vfs_set_dir_gate(g_gate);
    s_g_block[0] = s_g_block[1] = 0;
    vfs_fwd_set_hol(hol);
    s_tfs = VFS_FWD_FS0;
    memset(&op, 0, sizeof(op)); op.type = VFS_OP_MKDIR; op.fh = root; op.name = "d1";
    CHK(run_op(&op) == VFS_OK, "MKDIR d1 %d", op.status);
    d1 = op.out_fh;
    memset(&op, 0, sizeof(op)); op.type = VFS_OP_MKDIR; op.fh = root; op.name = "d2";
    CHK(run_op(&op) == VFS_OK, "MKDIR d2 %d", op.status);
    d2 = op.out_fh;
    /* 1. 門を閉じて d1 に NG 個、続けて d2 に NW 個を作り、d1 の GETATTR を出す: 後の 2 つが先に終わる */
    s_g_block[0] = d1.ino;
    s_fg_n = 0;
    for (uint32_t i = 0; i < NG + NW; i++) {
        vfs_op_t *o = i < NG ? &g[i] : &w[i - NG];
        (void)snprintf(nm[i], sizeof(nm[i]), "f%u", i);
        memset(o, 0, sizeof(*o));
        o->type = VFS_OP_CREATE; o->flags = VFS_CF_EXCL; o->fh = i < NG ? d1 : d2; o->name = nm[i]; o->done = fg_done; o->status = -1;
        CHK(vfs_submit(VFS_FWD_FS0, o) == 0, "CREATE を出せない");
    }
    memset(&op, 0, sizeof(op)); op.type = VFS_OP_GETATTR; op.fh = d1;
    CHK(g_start(&op) == 0, "GETATTR を出せない");
    t0 = timer_now();
    while ((!s_done || s_fg_n < NW) && !timeout_ms(t0, 1000)) job_scheduler_tick();
    CHK(s_done && op.status == VFS_OK, "門で待つ操作の後ろの GETATTR が終わらない(%d)", op.status);
    CHK(s_fg_n == NW, "門で待たない CREATE が %u / %u", s_fg_n, (uint32_t)NW);
    for (uint32_t i = 0; i < NW; i++) CHK(hol || w[i].status == VFS_OK, "d2 の CREATE %u が %d", i, w[i].status);
    /* 2. 門を開ける: 全部終わる */
    s_g_block[0] = 0;
    t0 = timer_now();
    while (s_fg_n < NG + NW && !timeout_ms(t0, 5000)) job_scheduler_tick();
    CHK(s_fg_n == NG + NW, "門を開けても終わらない(%u / %u)", s_fg_n, (uint32_t)(NG + NW));
    for (uint32_t i = 0; i < NG; i++) CHK(g[i].status == VFS_OK, "d1 の CREATE %u が %d", i, g[i].status);
    CHK(!vfs_dir_busy(d1.fsid, d1.ino) && !vfs_dir_busy(d2.fsid, d2.ino), "変えている途中の印が残った");
    /* 2b. 共有の予約を NP 個置いて、続けて全部外す(答えを待たない)。後から頼んだ操作は追い越さず、1 つも残らない(U19)*/
    if (!hol) {
        enum { NP = 20000 };
        for (uint32_t i = 0; i < 2u * NP; i++) vfs_fwd_test_post(VFS_FWD_FS0, root.fsid, 1000000u + i % NP, VFS_SOWN_SMB | (i % NP + 1u), i < NP ? 1u : 0u);
        memset(&op, 0, sizeof(op)); op.type = VFS_OP_GETATTR; op.fh = d1;
        CHK(g_start(&op) == 0, "GETATTR を出せない");
        uint32_t mx = 0;
        t0 = timer_now();
        while (!s_done && !timeout_ms(t0, 10000)) { job_scheduler_tick(); const uint32_t c = vfs_share_count(); if (c > mx) mx = c; }
        CHK(s_done && op.status == VFS_OK, "外しの後ろの GETATTR が終わらない(%d)", op.status);
        CHK(vfs_share_count() == 0 && mx == NP, "共有の予約が %u 残った(最大 %u / %u)", vfs_share_count(), mx, (uint32_t)NP);
    }
    /* 3. 門で待っている間に引き継ぐ: 自分の FS へ出し直し、門が開けば終わる */
    if (!hol && !bad) {
        s_g_block[0] = d1.ino;
        s_fg_n = 0;
        for (uint32_t i = 0; i < NG; i++) {
            memset(&g[i], 0, sizeof(g[i]));
            g[i].type = VFS_OP_REMOVE; g[i].fh = d1; g[i].name = nm[i]; g[i].done = fg_done; g[i].status = -1;
            CHK(vfs_submit(VFS_FWD_FS0, &g[i]) == 0, "REMOVE を出せない");
        }
        t0 = timer_now();
        while (!timeout_ms(t0, 50)) job_scheduler_tick();
        CHK(s_fg_n == 0, "門が閉じているのに終わった(%u)", s_fg_n);
        CHK(vfs_fwd_takeover(VFS_FWD_FS0, 0) == 0, "引き継げない");
        t0 = timer_now();
        while (!timeout_ms(t0, 50)) job_scheduler_tick();
        CHK(s_fg_n == 0, "引き継いだ後、門が閉じているのに終わった(%u)", s_fg_n);
        s_g_block[0] = 0;
        t0 = timer_now();
        while (s_fg_n < NG && !timeout_ms(t0, 5000)) job_scheduler_tick();
        CHK(s_fg_n == NG, "引き継いだ後に終わらない(%u / %u)", s_fg_n, (uint32_t)NG);
        for (uint32_t i = 0; i < NG; i++) CHK(g[i].status == VFS_OK, "引き継いだ REMOVE %u が %d", i, g[i].status);
    }
    vfs_fwd_show();
    vfs_fwd_set_hol(0);
    (void)vfs_set_dir_gate(og);
    s_tfs = 0;
    const int u = do_unmount();
    fs_fsck_t fr;
    const int fk = fsck_vol(s_T, 1, &fr);
    CHK(u == 0 && fk == 0, "unmount %d fsck %d", u, fk);
#undef CHK
    if (hol) uart_printf("[fwdgate] 不合格 %d 件 -- %s\n", bad, bad ? "陰性対照どおり" : "!! 陰性対照で落ちない");
    else uart_printf("[fwdgate] %s\n", bad ? "不合格" : "合格");
    return bad ? -1 : 0;
}

int fs_gate_test(int nogate)
{
    uart_printf("[fsgate] ディレクトリの門と口%s\n", nogate ? "(陰性対照: 門を付けない)" : "");
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0 || do_mount(s_T) != 0) { uart_printf("[fsgate] !! mkfs / mount\n"); return -1; }
    int bad = 0;
#define CHK(cond, ...) do { if (!(cond)) { bad++; uart_printf("  NG " __VA_ARGS__); uart_printf("\n"); } } while (0)
    static vfs_op_t op;
    vfs_fh_t root, d1, d2, e;
    (void)vfs_root(0, &root);
    s_tfs = 0;
    const vfs_dir_gate_t og = vfs_set_dir_gate(nogate ? NULL : g_gate);
    const vfs_dir_hook_t oh = vfs_set_dir_hook(g_hook);
    s_g_block[0] = s_g_block[1] = 0;
    s_g_asked = s_g_hooks = s_g_gone = s_g_busy_seen = 0;
    memset(&op, 0, sizeof(op)); op.type = VFS_OP_MKDIR; op.fh = root; op.name = "d1";
    CHK(run_op(&op) == VFS_OK, "MKDIR d1 %d", op.status);
    d1 = op.out_fh;
    memset(&op, 0, sizeof(op)); op.type = VFS_OP_MKDIR; op.fh = root; op.name = "d2";
    CHK(run_op(&op) == VFS_OK, "MKDIR d2 %d", op.status);
    d2 = op.out_fh;
    memset(&op, 0, sizeof(op)); op.type = VFS_OP_MKDIR; op.fh = d1; op.name = "e";
    CHK(run_op(&op) == VFS_OK, "MKDIR d1/e %d", op.status);
    e = op.out_fh;
    /* 1. d1 の門を閉じて d1/x を作る: 始まらない */
    s_g_block[0] = d1.ino;
    s_g_watch = d1.ino;
    memset(&op, 0, sizeof(op)); op.type = VFS_OP_CREATE; op.fh = d1; op.name = "x"; op.flags = VFS_CF_EXCL; op.origin = 7;
    CHK(g_start(&op) == 0, "CREATE を出せない");
    const uint32_t a0 = s_g_asked;
    const uint64_t t0 = timer_now();
    while (!s_done && !timeout_ms(t0, 100)) job_scheduler_tick();
    CHK(!s_done, "門が閉じているのに CREATE が終わった");
    CHK(s_g_asked - a0 >= 2, "待っている間に門を聞き直していない(%u 回)", s_g_asked - a0);
    CHK(s_g_origin == 7, "門に origin が渡らない(%u)", s_g_origin);
    CHK(!vfs_dir_busy(d1.fsid, d1.ino), "門の前なのに変えている途中になっている");
    CHK(op.origin == 0, "vfs_submit が origin を 0 に戻していない");
    /* 2. 開ける: 終わる。口が呼ばれ、そのとき変えている途中になっていて、origin が渡る */
    s_g_block[0] = 0;
    CHK(wait_done(5000) == 0 && op.status == VFS_OK, "門を開けても CREATE が終わらない(%d)", op.status);
    CHK(s_g_hooks > 0 && s_g_origin == 7, "口が呼ばれない / origin が違う(%u 回、%u)", s_g_hooks, s_g_origin);
    CHK(s_g_busy_seen > 0, "変えている間に vfs_dir_busy が 1 にならない");
    CHK(!vfs_dir_busy(d1.fsid, d1.ino), "終わった後も変えている途中のまま");
    /* 3. RENAME d1/x -> d2/x: 行き先 d2 だけ閉じても待つ */
    s_g_block[0] = d2.ino;
    memset(&op, 0, sizeof(op)); op.type = VFS_OP_RENAME; op.fh = d1; op.name = "x"; op.fh2 = d2; op.name2 = "x";
    CHK(g_start(&op) == 0, "RENAME を出せない");
    const uint64_t t1 = timer_now();
    while (!s_done && !timeout_ms(t1, 100)) job_scheduler_tick();
    CHK(!s_done, "行き先の門が閉じているのに RENAME が終わった");
    s_g_block[0] = 0;
    CHK(wait_done(5000) == 0 && op.status == VFS_OK, "門を開けても RENAME が終わらない(%d)", op.status);
    /* 4. 門を見ない操作(読み)は閉じていても通る */
    s_g_block[0] = d1.ino;
    memset(&op, 0, sizeof(op)); op.type = VFS_OP_LOOKUP; op.fh = d1; op.name = "e";
    CHK(run_op(&op) == VFS_OK, "閉じた門で LOOKUP が止まった(%d)", op.status);
    s_g_block[0] = 0;
    /* 5. RMDIR d1/e: e は VFS_ORIGIN_GONE で知らせる */
    memset(&op, 0, sizeof(op)); op.type = VFS_OP_RMDIR; op.fh = d1; op.name = "e";
    CHK(run_op(&op) == VFS_OK, "RMDIR %d", op.status);
    CHK(s_g_gone > 0 && s_g_gone_ino == e.ino, "消したディレクトリの知らせが無い(%u、%llu)", s_g_gone, (unsigned long long)s_g_gone_ino);
    (void)vfs_set_dir_gate(og);
    (void)vfs_set_dir_hook(oh);
    const int u = do_unmount();
    fs_fsck_t fr;
    const int fk = fsck_vol(s_T, 1, &fr);
    CHK(u == 0 && fk == 0, "unmount %d fsck %d", u, fk);
#undef CHK
    if (nogate) uart_printf("[fsgate] 不合格 %d 件 -- %s\n", bad, bad ? "陰性対照どおり" : "!! 陰性対照で落ちない");
    else uart_printf("[fsgate] %s\n", bad == 0 ? "合格" : "不合格");
    return bad == 0 ? 0 : 1;
}

/* 固定のメモリの計算(段階 29.2、`memplan <コアの数> [ノードの数]`): 起動時の切り分けと同じ関数に数だけを渡す。cut = そのうち FS の分。
 * sh = FS ごとの共有の状態(ノードごとの配列を含む)*/
size_t fs_memplan(unsigned cores, unsigned nodes, size_t cut)
{
    fs_sizes_t z;
    fs_sizes(&z, cores, nodes, nodes);
    const size_t io = fs_core_io_bytes(&z) * nodes, st = sizeof(g_fs), tok = (size_t)FS_TOK_CHUNKS * FS_TOK_CHUNK * sizeof(fs_tok_t),
                 ag = (size_t)FS_AGC_N * FS_AGC_AGS * (sizeof(fs_agt_t) + 1u), keep = sizeof(g_fs_sh);
    uart_printf("  1 ノードの取り分: 枠 %u、I/O %u、組み立て %u、解放待ち %u、世代の覚え 2^%u、輪の深さ %u\n", z.slots, z.ios, z.jbufs, z.bfr, z.ig_bits, z.ring);
    uart_printf("  FS の固定のメモリ: 切り分け %llu + 枠と組み立て %llu + 本体の状態 %llu + トークン %llu + AG %llu + FS ごとの共有の状態 %llu = %llu MiB(キャッシュは別)\n",
                (unsigned long long)(cut >> 20), (unsigned long long)(io >> 20), (unsigned long long)(st >> 20), (unsigned long long)(tok >> 20),
                (unsigned long long)(ag >> 20), (unsigned long long)(keep >> 20), (unsigned long long)((cut + io + st + tok + ag + keep) >> 20));
    return cut + io + st + tok + ag + keep;
}

/* ---- 負荷を中から入れる(段階 29.2、`fsload [深さ] [ms] [ファイル数]`)----
 * 客の CPU が先に尽きて装置の側の伸びが測れないので、プロトコルの層が使うのと同じ口(vfs_submit)へ、コア 0 から操作を入れる。
 * 完了したものはその場で次を出す(出している数がいつも depth)。網とプロトコルは通らないので、値は FS から下だけのもの。
 * cores = 操作を出すコアの数(0 = コア 0 だけ。段階 29.5a: コアごとに深さ depth ずつ出し、完了も出したコアで受ける)。
 * ボリューム 3 に作り直すので、FS を mount していないときに使う。 */
#define LD_MAX   512u
#define LD_FILES 8192u
#define LD_DIRS  64u
enum { LD_FILL = 0, LD_WRITE, LD_READ, LD_ATTR, LD_CREATE, LD_REMOVE, LD_N };
/* 1 つのコアの分。番号は core, core + n, core + 2n … を受け持つ(コアの間で書く場所を分け合わない)*/
typedef struct {
    vfs_op_t op[LD_MAX];
    uint64_t t[LD_MAX];
    uint8_t  buf[LD_MAX][4096] __attribute__((aligned(64)));
    char     name[LD_MAX][24];
    uint32_t core, next, made, left, bad;   /* made = 作ったファイルの番号の終わり(消すのはここまで)*/
    uint64_t done, lat_sum, lat_max;
    job_t   *job;
    volatile uint32_t run, idle;       /* 始める段の番号と、終えた段の番号 */
} __attribute__((aligned(64))) ld_t;
static ld_t *s_ldc;                    /* 操作を出すコアの数だけ */
static struct {
    vfs_fh_t dir[LD_DIRS], fh[LD_FILES];
    uint32_t nf, n, depth, limit;      /* n = 操作を出すコアの数、limit = 出す数の上限(全部のコアで)*/
    int      kind;
    volatile int stop;
    volatile uint32_t run;
} s_ld;
static void ld_submit(ld_t *l, uint32_t i);
static void ld_cb(vfs_op_t *op)
{
    ld_t *const l = &s_ldc[(uintptr_t)op->ctx >> 40];
    const uint32_t i = (uint32_t)(op - l->op);
    const uint64_t d = timer_now() - l->t[i];
    if (op->status != VFS_OK && l->bad++ < 4u) uart_printf("  NG fsload %s: %d(%u 行)\n", vfs_op_name(op->type), op->status, op->p.why);
    if (smp_core_index() != l->core && l->bad++ < 4u) uart_printf("  NG fsload コア %u の操作の完了がコア %u で呼ばれた\n", l->core, smp_core_index());
    l->done++;
    l->lat_sum += d;
    if (d > l->lat_max) l->lat_max = d;
    l->left--;
    if (s_ld.kind == LD_FILL && op->type == VFS_OP_CREATE) s_ld.fh[(uint32_t)(uintptr_t)op->ctx] = op->out_fh;
    ld_submit(l, i);
}
static void ld_submit(ld_t *l, uint32_t i)
{
    const uint32_t n = l->next;
    if (s_ld.stop || n >= s_ld.limit || (s_ld.kind == LD_REMOVE && n >= l->made)) return;
    vfs_op_t *op = &l->op[i];
    l->next += s_ld.n;
    memset(op, 0, sizeof(*op));
    op->ctx = (void *)((uintptr_t)(l - s_ldc) << 40 | n);
    op->buf = l->buf[i];
    op->len = 4096;
    switch (s_ld.kind) {
    case LD_FILL: case LD_CREATE:
        op->type = VFS_OP_CREATE;
        op->fh = s_ld.dir[n % LD_DIRS];
        op->flags = VFS_CF_EXCL;
        op->sattr.mask = VFS_SA_MODE;
        op->sattr.mode = 0644;
        snprintf(l->name[i], sizeof(l->name[i]), "%c%u", s_ld.kind == LD_FILL ? 'f' : 'c', n);
        op->name = l->name[i];
        break;
    case LD_REMOVE:
        op->type = VFS_OP_REMOVE;
        op->fh = s_ld.dir[n % LD_DIRS];
        snprintf(l->name[i], sizeof(l->name[i]), "c%u", n);
        op->name = l->name[i];
        break;
    default:
        op->type = s_ld.kind == LD_WRITE ? VFS_OP_WRITE : s_ld.kind == LD_READ ? VFS_OP_READ : VFS_OP_GETATTR;
        op->fh = s_ld.fh[(uint32_t)(((uint64_t)n * 2654435761u) % s_ld.nf)];   /* 初めの nf 回で全部のファイルを 1 度は通す */
        break;
    }
    op->done = ld_cb;
    l->t[i] = timer_now();
    l->left++;
    if (vfs_submit(0, op) != 0) { l->left--; l->bad++; s_ld.stop = 1; }
}
static job_result_t ld_step(job_t *self)
{
    ld_t *const l = (ld_t *)self->ctx;
    const uint32_t r = __atomic_load_n(&s_ld.run, __ATOMIC_ACQUIRE);
    if (l->run != r) {
        l->run = r;
        if (r == 0xFFFFFFFFu) return JOB_DONE;
        l->made = l->next;
        l->next = (uint32_t)(l - s_ldc);
        l->done = l->lat_sum = l->lat_max = 0;
        for (uint32_t i = 0; i < s_ld.depth; i++) ld_submit(l, i);
    }
    if (l->left == 0 && l->idle != r) __atomic_store_n(&l->idle, r, __ATOMIC_RELEASE);
    return JOB_WAITING;
}
static int ld_phase(int kind, uint32_t ms, uint32_t limit, const char *what)
{
    s_ld.kind = kind;
    s_ld.limit = limit;
    s_ld.stop = 0;
    uint32_t bad0 = 0, bad = 0, idle = 0;
    uint64_t done = 0, sum = 0, mx = 0;
    for (uint32_t c = 0; c < s_ld.n; c++) bad0 += s_ldc[c].bad;
    job_cpustat_start();
    const uint64_t t0 = timer_now();
    const uint32_t r = __atomic_add_fetch(&s_ld.run, 1u, __ATOMIC_ACQ_REL);
    while (idle < s_ld.n && !timeout_ms(t0, ms + 20000u)) {
        job_scheduler_tick();
        if (ms && timeout_ms(t0, ms)) s_ld.stop = 1;
        for (idle = 0; idle < s_ld.n && __atomic_load_n(&s_ldc[idle].idle, __ATOMIC_ACQUIRE) == r; idle++) { }
    }
    const uint64_t us = get_us_from(t0);
    for (uint32_t c = 0; c < s_ld.n; c++) {
        done += s_ldc[c].done;
        sum += s_ldc[c].lat_sum;
        if (s_ldc[c].lat_max > mx) mx = s_ldc[c].lat_max;
        bad += s_ldc[c].bad;
    }
    uart_printf("  %-14s %8llu 件 %7llu ms %8llu 件/秒、平均 %llu us、最大 %llu us\n", what, (unsigned long long)done, (unsigned long long)(us / 1000u),
                (unsigned long long)(done * 1000000u / (us ? us : 1u)), (unsigned long long)ticks_to_us(sum / (done ? done : 1u)), (unsigned long long)ticks_to_us(mx));
    job_cpustat_dump();
    job_cpustat_stop();
    return idle != s_ld.n || bad != bad0 ? -1 : 0;
}
int fs_load_test(uint32_t depth, uint32_t ms, uint32_t nf, uint32_t cores)
{
    if (depth < 1u || depth > LD_MAX || nf < LD_DIRS || nf > LD_FILES || ms == 0) { uart_printf("usage: fsload [深さ 1..%u] [ms] [ファイル数 %u..%u] [操作を出すコアの数]\n", LD_MAX, LD_DIRS, LD_FILES); return -1; }
    memset(&s_ld, 0, sizeof(s_ld));
    s_ld.nf = nf;
    s_ld.depth = depth;
    s_ld.n = cores == 0 || fs_node_count() + fs_node_cfg_count() <= 2u ? 1u : cores < smp_ncores() ? cores : smp_ncores();
    s_ldc = (ld_t *)aligned_alloc(64, sizeof(ld_t) * s_ld.n);
    memset(s_ldc, 0, sizeof(ld_t) * s_ld.n);
    static const fs_mkfs_opts_t o0;   /* 組・ジャーナル・AG は容量から決める */
    model_reset(&s_m);
    fs_test_init();
    blk_emul_vol_delete(3);
    if (blk_emul_vol_create_sparse(3, 1024) != 0 || fs_mkfs(blk_emul_ops(), 3, &o0) != 0 || do_mount(3) != 0) { uart_printf("[fsload] 不合格(用意)\n"); return -1; }
    uart_printf("[fsload] コア %u、FS のノード %u、操作を出すコア %u、深さ %u、1 つ %u ms、ファイル %u 個\n", smp_ncores(), fs_node_count(), s_ld.n, depth, ms, nf);
    vfs_op_t *op = &s_ldc[0].op[0];
    int bad = 0;
    for (uint32_t k = 0; k < LD_DIRS; k++) {
        memset(op, 0, sizeof(*op));
        op->type = VFS_OP_MKDIR;
        op->fh = fh_of_node(&s_m, 0);
        snprintf(s_ldc[0].name[0], sizeof(s_ldc[0].name[0]), "d%u", k);
        op->name = s_ldc[0].name[0];
        op->sattr.mask = VFS_SA_MODE;
        op->sattr.mode = 0755;
        if (run_op(op) != VFS_OK) bad = 1;
        s_ld.dir[k] = op->out_fh;
    }
    for (uint32_t c = 0; c < s_ld.n && !bad; c++) {
        s_ldc[c].core = c;
        if (c && smp_boot_core(c) != 0) { bad = 1; break; }
        s_ldc[c].job = job_spawn(ld_step, &s_ldc[c], "fsload");
        if (s_ldc[c].job == NULL) { bad = 1; break; }
        job_pin_to_core(s_ldc[c].job, c);
    }
    if (bad == 0) {
        bad |= ld_phase(LD_FILL, 0, nf, "作成(用意)");
        bad |= ld_phase(LD_WRITE, 0, nf, "書き(用意)");
        bad |= ld_phase(LD_WRITE, ms, 0xF0000000u, "4K 上書き");
        bad |= ld_phase(LD_READ, ms, 0xF0000000u, "4K 読み");
        bad |= ld_phase(LD_ATTR, ms, 0xF0000000u, "GETATTR");
        bad |= ld_phase(LD_CREATE, ms, 0xF0000000u, "作成");
        bad |= ld_phase(LD_REMOVE, 0, 0xF0000000u, "削除");
    }
    __atomic_store_n(&s_ld.run, 0xFFFFFFFFu, __ATOMIC_RELEASE);
    for (const uint64_t t = timer_now(); !timeout_ms(t, 20);) job_scheduler_tick();   /* ジョブが終わる */
    const int u = do_unmount(), fk = fsck_vol(3, 0, NULL);
    blk_emul_vol_delete(3);
    uart_printf("[fsload] %s(unmount %d、fsck %d)\n", !bad && !u && !fk ? "合格" : "不合格", u, fk);
    return bad || u || fk ? 1 : 0;
}

/* snd_test.c から: ボリュームを作り直して mount する / fsck する */
int fs_test_vol(uint32_t vol, uint32_t mib)
{
    fs_test_init();
    blk_emul_vol_delete(vol);
    return blk_emul_vol_create(vol, mib) != 0 || fs_mkfs(blk_emul_ops(), vol, &s_mkopt) != 0 || do_mount(vol) != 0 ? -1 : 0;
}
int fs_test_fsck(uint32_t vol) { return fsck_vol(vol, 0, NULL); }
