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
#include "uart.h"
#include "smp.h"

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
static void fs_test_init(void)
{
    if (s_inited) return;
    ufs_config_t cfg = { .done_core = 0, .max_ops = 64, .cache_bytes = 16u << 20 };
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
    if (wait_done(30000) != 0) {
        const fs_t *fs = &g_fs[0];
        uart_printf("[fs] !! unmount が終わらない(操作 %u、orphan %u 個 先頭 %llu、解放中 %d、解放の op: state %d wait %d 錠 %u、"
                    "ro %d failed %d、txn handles %u blocks %u、checkpoint 要求 %d 状態 %d、I/O %u)\n",
                    fs->nops, fs->norphan, (unsigned long long)(fs->norphan ? fs->orphan[0] : 0), fs->reap_busy,
                    fs->reap_op.p.state, fs->reap_op.p.wait, fs->reap_op.p.nlocks, fs->ro, fs->failed,
                    fs->tx[fs->run].handles, fs->tx[fs->run].nblocks, fs->ckpt_req, fs->ckpt_state, fs->io_inflight);
        if (fs_node_count() > 1u) {
            uart_printf("  unmount の op: 位置 %llu 印 %llu 待ち %d、送り手が空 %d\n", (unsigned long long)fs->ctl_op.off,
                        (unsigned long long)fs->ctl_op.p.f, fs->ctl_op.p.wait, fs_node_idle());
            for (uint32_t k = 1; k < fs_node_count(); k++)
                uart_printf("  node %u: mounted %d job %p 操作 %u ctl %s\n", k, g_fs_node[k].mounted, (void *)g_fs_node[k].job,
                            g_fs_node[k].nops, g_fs_node[k].ctl_op.p.in_list ? "列に居る" : "-");
            fs_node_dump(uart_printf);
            fs_node_dump_wait(uart_printf);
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
                    "使用 %llu ブロック、CRC 違い %llu、SB %s、再生の要る txn %u)\n", v, rc == 0 ? "誤り無し" : "誤りあり", r->errors, r->warnings, r->inodes,
                    r->dirs, r->files, r->symlinks, r->orphans, (unsigned long long)r->used_blocks,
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
static int vols_fresh(uint32_t mib)
{
    blk_emul_vol_delete(s_T);
    blk_emul_vol_delete(s_R);
    if (blk_emul_vol_create(s_T, mib) != 0 || blk_emul_vol_create(s_R, mib) != 0) {
        uart_printf("[fs] !! 試験のボリューム %u / %u を作れない\n", s_T, s_R);
        return -1;
    }
    return 0;
}

static fs_mkfs_opts_t s_mkopt = { 2048u, 520u, 0 };   /* AG 8 MiB、ジャーナル 520 ブロック(checkpoint が頻繁に起きる)*/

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

int fs_crash_test(uint32_t seed, int nops, int stride)
{
    if (stride < 1) stride = 1;
    uart_printf("[fscrash] 種 %u、操作 %d 回、k は %d ごと%s%s\n", seed, nops, stride,
                g_fs_test_nojournal ? "(陰性対照: ジャーナルを切る)" : "", g_fs_test_commit_nowait ? "(陰性対照: 完了を待たずに確定)" : "");
    if (nops > M_OPS) nops = M_OPS;
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0) return -1;
    if (blk_emul_wl_start(s_T) != 0) { uart_printf("[fscrash] !! write log\n"); return -1; }
    if (do_mount(s_T) != 0) { uart_printf("[fscrash] !! mount\n"); return -1; }
    model_reset(&s_m);
    s_rng = seed ? seed : 1u;
    s_nops = 0;
    for (int i = 0; i < nops; i++) {
        mop_t *o = &s_ops[s_nops];
        gen_op(&s_m, o);
        fs_apply(&s_m, o);
        (void)model_apply(&s_m, o);
        s_nops++;
    }
    (void)do_unmount();
    blk_emul_wl_stop();
    const uint64_t N = blk_emul_wl_count();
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
    const int save_nj = g_fs_test_nojournal, save_nw = g_fs_test_commit_nowait;
    g_fs_test_nojournal = 0;   /* 像を見る側(mount・fsck)はふつうに */
    g_fs_test_commit_nowait = 0;
    uint64_t checked = 0, mount_fail = 0, model_fail = 0, fsck_fail = 0, zone_new = 0, mixed = 0;
    const uint64_t stale0 = s_stale_blocks;
    uint64_t stale_imgs = 0;
    uint64_t first_bad = (uint64_t)-1;
    for (uint64_t k = 0; k <= N; k++) {
        if (k % (uint64_t)stride != 0 && k != N) continue;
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
    fs_t *fs = fs_node_count() > 1u ? fs_node_fs(fs_route_ino(1)) : &g_fs[0];
    /* ルートのディレクトリの inode を持つ inode の木の葉(中身が 8 LBA 全部に広がる)を狙う。ルートを変える操作
     * (作る)を 1 つ確定させてから(= その葉が「確定済みで本来の場所に無い」になる)、本来の場所への書き込みを
     * 8 LBA の先頭 1 個だけで止める(D17: LBA の途中では切れない)*/
    mop_t probe;
    memset(&probe, 0, sizeof(probe));
    probe.kind = MK_CREATE; probe.a = 0; probe.mode = 0644; snprintf(probe.n1, M_NAME, "torn_probe");
    uint64_t target = 0;
    {
        fs_cur_t c;
        const fs_key_t k = fs_ikey(1);
        if (fs_bt_lookup(&fs->itree, k, &c, NULL) == 1) target = fs->cbs[c.cb[0]].blkno;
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
            const fs_key_t k = fs_ikey(1);
            if (fs_bt_lookup(&fs->itree, k, &c, NULL) == 1) target = fs->cbs[c.cb[0]].blkno;
        }
        /* 確定済みで本来の場所に無いブロックのうち、ディスクの古い中身と 2 番目以降の LBA が違うものを探し、
         * 最初に違う LBA の手前で止める(先頭の LBA だけが違うブロックでは、止めても切れにならない)*/
        extern int fs_sync_read(const blk_ops_t *ops, blk_vol_t vol, uint64_t blkno, void *blk);
        static uint8_t old[FS_BLOCK];
        uint32_t kk = 0;
        for (uint32_t i = 0; i < fs->ncb && kk == 0; i++) {
            const fs_cb_t *cb = &fs->cbs[i];
            if (!cb->ckpt || cb->state != CB_VALID || cb->blkno == 0) continue;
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
                    rr == 0 ? fs_hdr_check(b, 0, target) : -1);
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
    for (uint32_t k = 1; k < fs_node_count(); k++) c += g_fs_node[k].st.commits;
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
            const uint32_t k = fs_route_ino(s_m.n[x].ino);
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
    static vfs_op_t ops[96];
    static mop_t mo[96];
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
            const int sr = fs_node_stop((uint32_t)s_conc_stop_node, s_conc_stop_point);
            uart_printf("  回 %d: ノード %d を止める(点 %d、%d)\n", r, s_conc_stop_node, s_conc_stop_point, sr);
        }
        const uint64_t t0 = timer_now();
        while (s_conc_left > 0 && !timeout_ms(t0, 20000)) job_scheduler_tick();
        if (s_conc_left > 0) { uart_printf("  !! %d 個の操作が終わらない\n", s_conc_left); fs_node_dump(uart_printf); fs_node_dump_wait(uart_printf); return -1; }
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
    const uint64_t commits = commits_all() - commits0;
    const int e = compare_fs(&s_m, NULL, -1, 0);
    stat_show();
    if (fs_node_count() > 1u) fs_node_dump(uart_printf);
    const uint32_t viol = fs_node_violations();
    const int u = do_unmount();
    const int fk = fsck_vol(s_T, 0, NULL);
    const unsigned long long per10 = commits ? (unsigned long long)(nops_total * 10u / commits) : 0ull;
    uart_printf("  操作 %llu 個(失敗 %d)、確定 %llu 回(1 回あたり %llu.%llu 個)、モデルとの差 %d、unmount %d、fsck %s\n",
                (unsigned long long)nops_total, bad_status, (unsigned long long)commits, per10 / 10u, per10 % 10u,
                e, u, fk ? "誤りあり" : "誤り無し");
    if (viol) uart_printf("  NG トークンの破れ %u 回\n", viol);
    const int ok = bad_status == 0 && e == 0 && u == 0 && fk == 0 && commits < nops_total && viol == 0;
    uart_printf("[fsconc] %s\n", ok ? "合格(まとめて確定した)" : "不合格");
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
    const int fixed = fs_sync_read(blk_emul_ops(), s_T, 0, b) == 0 && fs_hdr_check(b, FS_MAGIC_SB, 0) == 0;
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
 * mode 1 = freeze せずに取る、mode 2 = freeze が新しい変更を止めない(陰性対照: 再生が要る像が出る)。*/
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
    static const char *const s_modename[] = { "", "(陰性対照: freeze せずに取る)", "(陰性対照: freeze が新しい変更を止めない)" };
    if (every < 2) every = 2;
    uart_printf("[fssnap] 種 %u、操作 %d 回、%d 回ごとにスナップショット%s\n", seed, nops, every, s_modename[mode & 3]);
    if (vols_fresh(64) != 0) return -1;
    if (fs_mkfs(blk_emul_ops(), s_T, &s_mkopt) != 0) { uart_printf("[fssnap] !! mkfs\n"); return -1; }
    if (do_mount(s_T) != 0) { uart_printf("[fssnap] !! mount\n"); return -1; }
    ufs_fs_stat_clear(0);
    model_reset(&s_m);
    s_rng = seed ? seed : 1u;
    g_fs_test_freeze_nostop = mode == 2;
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
            const int e = compare_fs(&s_ma, in ? NULL : &s_mb, (!in && data_op) ? o.b : -1, mode != 0);
            s_tfs = 0;
            if (e) { cmp_bad++; ok = 0; if (mode == 0) uart_printf("  NG 像 %s(操作 %d %s、%s)の中身がモデルと %d 個違う\n", name, i, s_mkname[o.kind], in ? "入った" : "入らない", e); }
            s_done = 0;
            if (ufs_unmount_ex(sid, blk_cb, NULL) != 0 || wait_done(30000) != 0 || s_status != 0) { uart_printf("  NG 像の unmount\n"); fails++; }
        }
        if (ok) clean++;
        else if (mode == 0) {
            uart_printf("  NG 像 %s(操作 %d %s、%s): fsck %s、SB %s、再生の要る txn %u、mount %d\n", name, i, s_mkname[o.kind],
                        in ? "入った" : "入らない", fk == 0 ? "誤り無し" : "誤りあり", fr.sb_clean ? "clean" : "dirty", fr.jnl_pending, ms);
            fails++;
        }
        blk_emul_vol_delete(sv);
    }
    g_fs_test_freeze_nostop = 0;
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
    uart_printf("  入った操作:");
    for (int k = 1; k <= MK_SEEK; k++) if (kinds_in[k]) uart_printf(" %s %d", s_mkname[k], kinds_in[k]);
    uart_printf("、入らない操作:");
    for (int k = 1; k <= MK_SEEK; k++) if (kinds_out[k]) uart_printf(" %s %d", s_mkname[k], kinds_out[k]);
    uart_printf("\n");
    if (mode == 0) {
        const int pass = fails == 0 && rounds > 0 && clean == rounds && u == 0 && fk == 0;
        uart_printf("[fssnap] %s\n", pass ? "合格" : "不合格");
        return pass ? 0 : -1;
    }
    const int det = fails == 0 && u == 0 && fk == 0 && clean < rounds;
    uart_printf("[fssnap] 像 %d 個のうち %d 個がきれいでない -- %s\n", rounds, rounds - clean, det ? "陰性対照どおり" : "陰性対照にならない");
    return det ? 0 : -1;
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

static int sp_parse(const char *s)
{
    static const char *const nm[] = { "", "step", "dirty", "copy", "home", "yield", "any", "give", "gift" };
    for (int i = 1; i <= FS_SP_GIFT; i++) if (!strcmp(s, nm[i])) return i;
    return atoi(s);
}

/* ---- シェル ---- */
int fs_test_mkfs(uint32_t vol, int casefold)
{
    const fs_mkfs_opts_t o = { 0u, 0u, casefold ? 1u : 0u };   /* AG 64 MiB、ジャーナル 1,024 ブロック */
    return fs_mkfs(blk_emul_ops(), (blk_vol_t)vol, &o);
}
/* プロトコルの見張りが長く返らない要求を見つけたとき(vfs_stall_hook)に、FS のノードの待ちを書き出す(調べ用)*/
static void stall_dump(void)
{
    uart_printf("==== 止まりを見つけた: FS の待ち ====\n");
    fs_node_dump(uart_printf);
    fs_node_dump_wait(uart_printf);
}

int fs_test_mount(uint32_t vol) { vfs_stall_hook = stall_dump; return do_mount((blk_vol_t)vol); }
int fs_test_umount(void) { return do_unmount(); }

void fs_cmd(const char *args)
{
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", args ? args : "");
    char *tok[8];
    int n = 0;
    for (char *t = strtok(buf, " "); t && n < 8; t = strtok(NULL, " ")) tok[n++] = t;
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
        if (r == 0) fs_nodes_prepare();   /* ノードのキャッシュの置き場に先に触る(参加の step で page fault を出さない)*/
        uart_printf("fs nodes: %u(%d)\n", fs_node_cfg_count(), r);
    }
    else if (!strcmp(tok[0], "nodestop") && n > 2) uart_printf("fs nodestop: %d\n", fs_node_stop((uint32_t)atoi(tok[1]), sp_parse(tok[2])));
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
    else if (!strcmp(tok[0], "nodestat")) { fs_node_dump(uart_printf); if (n > 1 && !strcmp(tok[1], "wait")) fs_node_dump_wait(uart_printf); }
    else if (!strcmp(tok[0], "multi") && n > 3) (void)fs_multi_test((uint32_t)atoi(tok[1]), atoi(tok[2]), atoi(tok[3]),
                                                                    n > 4 ? atoi(tok[4]) : 0, n > 5 ? sp_parse(tok[5]) : FS_SP_STEP,
                                                                    n > 6 ? atoi(tok[6]) : 1);
    else if (!strcmp(tok[0], "nojournal")) { g_fs_test_nojournal = n > 1 && !strcmp(tok[1], "on"); uart_printf("fs: nojournal %d\n", g_fs_test_nojournal); }
    else if (!strcmp(tok[0], "verbose")) s_verbose = n > 1 && !strcmp(tok[1], "on");
    else if (!strcmp(tok[0], "unordered")) { g_fs_test_unordered = n > 1 && !strcmp(tok[1], "on"); uart_printf("fs: unordered %d\n", g_fs_test_unordered); }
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
        for (uint32_t k = 0; k < FS_NODES_MAX; k++) { fs_t *f = fs_node_fs(k); if (f->mounted || k == 0) f->ckpt_req = 1; }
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
