/*=================================================================
 * 段階 29.5a の自己検査(`fssnd <seed> <1 コアの操作の数> [mode]`)。
 *
 * 全部のコアから同時に vfs_submit を呼ぶ。コアごとのジョブが、自分のファイルを共通のディレクトリの下に作り、書き、読み、名前を変え、消す。
 *  - 操作ごとに、答えと中身がモデルと合うこと。done が、出したコアで呼ばれること
 *  - 全部のコアが同じ名前を EXCL で作り合う: 成功するのは 1 つだけで、消した後は別のものが作れること
 *  - ディレクトリの delegation の代わり(コア 0): 「数を足す → 変えている途中でない → 渡す」と、返すまでディレクトリの change が進まないこと
 *  - 最後に unmount・fsck・mount し直して、全部のファイルの中身を確かめる
 * mode:
 *   gateneg   陰性対照: delegation の数を足さない(操作を出すコアが門に聞かないので、持っている間に change が進む)
 *   stop <k>  途中で FS のノード k のコアを止める。そのコアのジョブが出していた操作は答えが来ない(した / していないのどちらでもよい)。
 *             ほかのコアの操作は全部終わり、unmount できること
 * ===============================================================*/
#include "fs_int.h"
#include "fs_tool.h"
#include "blk_emul.h"
#include "uart.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SD_SLOTS 12u
#define SD_DIRS  24u    /* 変えている途中でないディレクトリが、いつもいくつかある数 */
#define SD_NAMES 8u     /* 作り合う名前 */
#define SD_IO    8192u
#define SD_VOL   3u
enum { A_CREATE = 1, A_WRITE, A_READ, A_LOOKUP, A_GONE, A_RENAME, A_REMOVE, A_RACE, A_UNRACE };
typedef struct {
    vfs_op_t op;
    uint8_t  buf[SD_IO] __attribute__((aligned(64)));
    char     nm[24], nm2[24];
    vfs_fh_t fh;
    uint32_t dir, seq, tag, len;   /* モデル: 名前 = w<コア>_<枠>_<seq>、中身 = tag のパターンが len バイト(tag 0 = まだ書いていない)*/
    uint32_t to_dir, to_tag, act, race;
    int      made, busy;
} slot_t;
typedef struct {
    slot_t   s[SD_SLOTS];
    uint32_t core, rng, left, bad;
    uint64_t n, acts[A_UNRACE + 1u];
    volatile uint32_t fin;
} __attribute__((aligned(64))) work_t;
static work_t *s_w;
static struct {
    vfs_fh_t dir[SD_DIRS];
    uint32_t nw;
    volatile uint32_t won[SD_NAMES] __attribute__((aligned(64)));   /* 作り合う名前: 作った者 + 1 */
    volatile uint64_t races, wins;
} s_c;

static uint32_t rnd(work_t *w) { w->rng ^= w->rng << 13; w->rng ^= w->rng >> 17; w->rng ^= w->rng << 5; return w->rng; }
static void ng(work_t *w, const slot_t *s, const char *what, long long v)
{
    if (w->bad++ < 4u) uart_printf("  NG コア %u の %s(%s): %s %lld\n", w->core, vfs_op_name(s->op.type), s->nm, what, v);
}
static void fill(uint8_t *b, uint32_t tag, uint32_t len) { for (uint32_t i = 0; i < len; i += 4) { const uint32_t v = tag * 2654435761u + i; memcpy(b + i, &v, 4); } }
static int same(const uint8_t *b, uint32_t tag, uint32_t len) { for (uint32_t i = 0; i < len; i += 4) { uint32_t v; memcpy(&v, b + i, 4); if (v != tag * 2654435761u + i) return 0; } return 1; }

static void sd_done(vfs_op_t *op)
{
    slot_t *const s = (slot_t *)op;
    work_t *const w = &s_w[(uintptr_t)op->ctx];
    /* 止まったコアの出した操作は、プロトコルのコアが引き取って答える(段階 29.6c)*/
    if (smp_core_index() != w->core && !(smp_core_halted(w->core) && smp_core_index() == fs_node_sub_core())) ng(w, s, "完了が別のコアで呼ばれた", smp_core_index());
    const int st = op->status;
    w->acts[s->act]++;
    switch (s->act) {
    case A_CREATE:
        if (st != VFS_OK) { ng(w, s, "状態", st); break; }
        s->fh = op->out_fh; s->made = 1; s->tag = s->len = 0;
        break;
    case A_WRITE:
        if (st != VFS_OK || op->count != op->len) { ng(w, s, "状態", st); break; }
        s->tag = s->to_tag; s->len = SD_IO;
        break;
    case A_READ:
        if (st != VFS_OK || op->count != s->len) { ng(w, s, "長さ", st ? st : (long long)op->count); break; }
        if (!same(s->buf, s->tag, s->len)) ng(w, s, "中身が違う", s->tag);
        break;
    case A_LOOKUP:
        if (st != VFS_OK || op->out_fh.ino != s->fh.ino || op->out_fh.gen != s->fh.gen || op->attr.size != s->len) ng(w, s, "見つからないか違う", st);
        break;
    case A_GONE:
        if (st != VFS_ENOENT) ng(w, s, "無いはずの名前", st);
        break;
    case A_RENAME:
        if (st != VFS_OK) { ng(w, s, "状態", st); break; }
        s->dir = s->to_dir; s->seq++;
        break;
    case A_REMOVE:
        if (st != VFS_OK) { ng(w, s, "状態", st); break; }
        s->made = 0; s->seq++;
        break;
    case A_RACE:
        __atomic_fetch_add(&s_c.races, 1u, __ATOMIC_RELAXED);
        if (st == VFS_OK) {
            uint32_t z = 0;
            if (!__atomic_compare_exchange_n(&s_c.won[s->race], &z, w->core + 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) ng(w, s, "同じ名前を 2 つが作った。相手はコア", (long long)z - 1);
            __atomic_fetch_add(&s_c.wins, 1u, __ATOMIC_RELAXED);
            s->busy = 2;   /* 次は消す */
            return;
        }
        if (st != VFS_EEXIST) ng(w, s, "状態", st);
        break;
    case A_UNRACE:
        if (st != VFS_OK) ng(w, s, "状態", st);
        break;
    default: break;
    }
    s->busy = 0;
}

static void sd_start(work_t *w, uint32_t i)
{
    slot_t *const s = &w->s[i];
    vfs_op_t *const op = &s->op;
    const uint32_t r = rnd(w);
    uint32_t act;
    if (s->busy == 2) act = A_UNRACE;
    else if (r % 16u == 0u) act = A_RACE;
    else if (!s->made) act = r % 8u == 1u && s->seq ? A_GONE : A_CREATE;
    else {
        static const uint8_t t[16] = { A_WRITE, A_WRITE, A_WRITE, A_WRITE, A_READ, A_READ, A_READ, A_READ, A_LOOKUP, A_LOOKUP, A_GONE, A_RENAME, A_RENAME, A_RENAME, A_REMOVE, A_REMOVE };
        act = t[(r >> 4) & 15u];
        if (act == A_GONE && s->seq == 0u) act = A_LOOKUP;
        if (act == A_REMOVE && (r >> 8) % 3u) act = A_WRITE;
    }
    memset(op, 0, sizeof(*op));
    op->ctx = (void *)(uintptr_t)(w - s_w);
    op->done = sd_done;
    op->fh = s_c.dir[s->dir];
    op->name = s->nm;
    snprintf(s->nm, sizeof(s->nm), "w%u_%u_%u", w->core, i, s->seq);
    s->act = act;
    s->to_dir = (r >> 12) % SD_DIRS;
    switch (act) {
    case A_CREATE:
        op->type = VFS_OP_CREATE; op->flags = VFS_CF_EXCL; op->sattr.mask = VFS_SA_MODE; op->sattr.mode = 0644;
        break;
    case A_WRITE:
        s->to_tag = r | 1u;
        fill(s->buf, s->to_tag, SD_IO);
        op->type = VFS_OP_WRITE; op->fh = s->fh; op->buf = s->buf; op->len = SD_IO;
        break;
    case A_READ:
        memset(s->buf, 0, SD_IO);
        op->type = VFS_OP_READ; op->fh = s->fh; op->buf = s->buf; op->len = SD_IO;
        break;
    case A_LOOKUP: op->type = VFS_OP_LOOKUP; break;
    case A_GONE:
        snprintf(s->nm, sizeof(s->nm), "w%u_%u_%u", w->core, i, s->seq - 1u);
        op->type = VFS_OP_LOOKUP;
        op->fh = s_c.dir[s->to_dir];
        break;
    case A_RENAME:
        snprintf(s->nm2, sizeof(s->nm2), "w%u_%u_%u", w->core, i, s->seq + 1u);
        op->type = VFS_OP_RENAME; op->name2 = s->nm2; op->fh2 = s_c.dir[s->to_dir];
        break;
    case A_REMOVE: op->type = VFS_OP_REMOVE; break;
    case A_RACE:
        s->race = (r >> 16) % SD_NAMES;
        snprintf(s->nm, sizeof(s->nm), "s%u", s->race);
        op->type = VFS_OP_CREATE; op->flags = VFS_CF_EXCL; op->sattr.mask = VFS_SA_MODE; op->sattr.mode = 0600; op->fh = s_c.dir[s->race % SD_DIRS];
        break;
    default:
        snprintf(s->nm, sizeof(s->nm), "s%u", s->race);
        op->type = VFS_OP_REMOVE; op->fh = s_c.dir[s->race % SD_DIRS];
        __atomic_store_n(&s_c.won[s->race], 0u, __ATOMIC_RELEASE);   /* 消えるのはこの後 */
        break;
    }
    s->busy = 1;
    const int r2 = vfs_submit(0, op);
    if (r2 != 0) { s->busy = 0; ng(w, s, "vfs_submit", r2); w->left = 0; }
}

static job_result_t sd_step(job_t *self)
{
    work_t *const w = (work_t *)self->ctx;
    uint32_t busy = 0;
    const uint64_t t0 = timer_now();
    for (uint32_t i = 0; i < SD_SLOTS; i++) {
        slot_t *const s = &w->s[i];
        if (s->busy == 1) { busy++; continue; }
        if (w->left == 0u && s->busy != 2) continue;
        if (w->left) w->left--;
        w->n++;
        sd_start(w, i);
        busy++;
        if (get_us_from(t0) > 20u) return JOB_WAITING;
    }
    if (busy || w->left) return JOB_WAITING;
    __atomic_store_n(&w->fin, 1u, __ATOMIC_RELEASE);
    return JOB_DONE;
}

/* ---- delegation の代わり(コア 0)---- */
static struct { volatile uint32_t held; int st, neg, stop; vfs_op_t op; uint32_t dir; uint64_t change, t; uint64_t grants, refused, asked, moved; } s_g;
static int dg_gate(uint64_t fsid, uint64_t ino, uint32_t origin)
{
    (void)origin;
    if (!s_g.held || s_c.dir[s_g.dir].fsid != fsid || s_c.dir[s_g.dir].ino != ino) return 0;
    s_g.asked++;
    return 1;
}
static void dg_done(vfs_op_t *op)
{
    if (op->status != VFS_OK) { uart_printf("  NG delegation の GETATTR %d\n", op->status); s_g.moved++; }
    if (s_g.st == 1) { s_g.change = op->attr.change; s_g.t = timer_now(); s_g.st = 2; return; }
    if (op->attr.change != s_g.change) s_g.moved++;
    __atomic_store_n(&s_g.held, 0u, __ATOMIC_RELEASE);
    if (!s_g.neg) vfs_dir_deleg(VFS_DD_NFS4, s_c.dir[s_g.dir].fsid, s_c.dir[s_g.dir].ino, -1);
    s_g.t = timer_now();
    s_g.st = 0;
}
static void dg_attr(int st)
{
    s_g.st = st;
    memset(&s_g.op, 0, sizeof(s_g.op));
    s_g.op.type = VFS_OP_GETATTR;
    s_g.op.fh = s_c.dir[s_g.dir];
    s_g.op.done = dg_done;
    (void)vfs_submit(0, &s_g.op);
}
static void dg_poll(uint32_t *rng)
{
    if (s_g.st == 0) {
        if (s_g.stop || get_us_from(s_g.t) < 300u) return;
        *rng = *rng * 1103515245u + 12345u;
        s_g.dir = (*rng >> 16) % SD_DIRS;
        const vfs_fh_t *d = &s_c.dir[s_g.dir];
        if (!s_g.neg) vfs_dir_deleg(VFS_DD_NFS4, d->fsid, d->ino, 1);
        if (vfs_dir_busy(d->fsid, d->ino)) {
            if (!s_g.neg) vfs_dir_deleg(VFS_DD_NFS4, d->fsid, d->ino, -1);
            s_g.refused++;
            return;
        }
        s_g.held = 1;
        s_g.grants++;
        dg_attr(1);
    } else if (s_g.st == 2 && get_us_from(s_g.t) >= 300u) dg_attr(3);
}

static volatile int s_sdone, s_sst;
static void one_cb(vfs_op_t *op) { (void)op; s_sdone = 1; }
static void st_cb(void *a, int st) { (void)a; s_sst = st; s_sdone = 1; }
static int wait_one(uint32_t ms)
{
    for (const uint64_t t = timer_now(); !s_sdone;) { job_scheduler_tick(); if (timeout_ms(t, ms)) return -1; }
    return 0;
}
static int run_one(vfs_op_t *op) { op->done = one_cb; s_sdone = 0; const int r = vfs_submit(0, op); return r ? r : wait_one(20000) ? -999 : op->status; }

int fs_snd_test(uint32_t seed, uint32_t n, const char *mode, uint32_t node)
{
    extern int fs_test_vol(uint32_t vol, uint32_t mib);
    extern int fs_test_fsck(uint32_t vol);
    const int neg = !strcmp(mode, "gateneg"), stop = !strcmp(mode, "stop");
    int bad = 0;
    uart_printf("[fssnd] seed %u、コア %u、FS のノード %u、1 コア %u 操作 %s\n", seed, smp_ncores(), fs_node_cfg_count(), n, mode);
    if (fs_test_vol(SD_VOL, 512) != 0) { uart_printf("[fssnd] 不合格(用意)\n"); return -1; }
    memset(&s_c, 0, sizeof(s_c));
    memset(&s_g, 0, sizeof(s_g));
    s_g.neg = neg;
    s_c.nw = smp_ncores();
    s_w = (work_t *)aligned_alloc(64, sizeof(work_t) * s_c.nw);
    memset(s_w, 0, sizeof(work_t) * s_c.nw);
    static vfs_op_t op;
    char nm[24];
    vfs_fh_t root;
    (void)vfs_root(0, &root);
    for (uint32_t i = 0; i < SD_DIRS; i++) {
        memset(&op, 0, sizeof(op));
        snprintf(nm, sizeof(nm), "d%u", i);
        op.type = VFS_OP_MKDIR; op.fh = root; op.name = nm; op.sattr.mask = VFS_SA_MODE; op.sattr.mode = 0755;
        if (run_one(&op) != VFS_OK) bad++;
        s_c.dir[i] = op.out_fh;
    }
    const vfs_dir_gate_t og = vfs_set_dir_gate(dg_gate);
    const unsigned dead = stop ? fs_node_cfg_core(node) : 0u;
    for (uint32_t c = 0; c < s_c.nw; c++) {
        work_t *const w = &s_w[c];
        w->core = c;
        w->rng = seed * 2654435761u + c * 40503u + 1u;
        w->left = n;
        for (uint32_t i = 0; i < SD_SLOTS; i++) w->s[i].dir = (c + i) % SD_DIRS;
        if (c && smp_boot_core(c) != 0) { bad++; w->fin = 1; continue; }
        job_t *const j = job_spawn(sd_step, w, "fssnd");
        if (j == NULL) { bad++; w->fin = 1; continue; }
        job_pin_to_core(j, c);
    }
    uint32_t rng = seed, fin = 0;
    int cut = 0;
    const uint64_t t0 = timer_now();
    while (fin < s_c.nw || s_g.st) {
        job_scheduler_tick();
        dg_poll(&rng);
        fin = 0;
        for (uint32_t c = 0; c < s_c.nw; c++) fin += s_w[c].fin != 0u || (cut && c == dead);
        s_g.stop = fin == s_c.nw;
        if (stop && !cut && s_w[0].n >= n / 3u) { if (fs_node_stop(&g_fs_sh[0], node, FS_SP_STEP) != 0) { uart_printf("  NG 止められない\n"); bad++; } cut = 1; }
        if (timeout_ms(t0, 12000)) {
            uart_printf("  NG 12 秒で終わらない\n");
            bad++;
            fs_node_dump_wait(&g_fs_sh[0], uart_printf);
            for (uint32_t c = 0; c < s_c.nw; c++) for (uint32_t i = 0; i < SD_SLOTS; i++) {
                const slot_t *s = &s_w[c].s[i];
                if (s->busy == 1 && !(cut && c == dead)) uart_printf("    コア %u の %s %s: ノード %u gate %u 列 %u state %d wait %d\n", c, vfs_op_name(s->op.type), s->nm,
                                                                      s->op.p.fnode, s->op.p.gate, s->op.p.in_list, s->op.p.state, s->op.p.wait);
            }
            break;
        }
    }
    const uint64_t us = get_us_from(t0);
    uint64_t tot = 0;
    for (uint32_t c = 0; c < s_c.nw; c++) { tot += s_w[c].n; bad += (int)s_w[c].bad; }
    uart_printf("  %llu 操作 %llu ms、作り合い %llu 回(成功 %llu)、delegation 渡した %llu 断った %llu 門に聞かれた %llu 持っている間に変わった %llu\n",
                (unsigned long long)tot, (unsigned long long)(us / 1000u), (unsigned long long)s_c.races, (unsigned long long)s_c.wins, (unsigned long long)s_g.grants,
                (unsigned long long)s_g.refused, (unsigned long long)s_g.asked, (unsigned long long)s_g.moved);
    if (s_g.moved) { uart_printf("  NG delegation を持っている間にディレクトリが変わった %llu 回\n", (unsigned long long)s_g.moved); bad++; }
    if (s_g.grants < 10u || s_c.wins < 10u || (!neg && s_g.asked == 0u)) { uart_printf("  NG 試した数が足りない\n"); bad++; }
    (void)vfs_set_dir_gate(og);
    fs_node_dump(&g_fs_sh[0], uart_printf);
    /* unmount → fsck → mount し直して中身 */
    for (int pass = 0; pass < 2; pass++) {
        s_sdone = 0;
        if (ufs_unmount_ex(0, st_cb, NULL) != 0 || wait_one(20000) != 0 || s_sst != 0) { uart_printf("  NG unmount(%d)\n", s_sst); bad++; break; }
        if (fs_test_fsck(SD_VOL) != 0) { uart_printf("  NG fsck\n"); bad++; }
        if (pass) break;
        s_sdone = 0;
        if (ufs_mount_ex(SD_VOL, NULL, st_cb, NULL) != 0 || wait_one(20000) != 0 || s_sst != 0) { uart_printf("  NG mount(%d)\n", s_sst); bad++; break; }
        uint32_t files = 0, skip = 0;
        for (uint32_t c = 0; c < s_c.nw; c++) for (uint32_t i = 0; i < SD_SLOTS; i++) {
            slot_t *const s = &s_w[c].s[i];
            static uint8_t b[SD_IO];
            if (s->busy) { skip++; continue; }   /* 止めたコアの、答えの来なかった操作 */
            snprintf(nm, sizeof(nm), "w%u_%u_%u", c, i, s->made ? s->seq : s->seq ? s->seq - 1u : 0u);
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_LOOKUP; op.fh = s_c.dir[s->dir]; op.name = nm;
            const int r = run_one(&op);
            if (r != (s->made ? VFS_OK : VFS_ENOENT) || (s->made && (op.out_fh.ino != s->fh.ino || op.attr.size != s->len))) { uart_printf("  NG mount し直した後の %s: %d\n", nm, r); bad++; continue; }
            if (!s->made) continue;
            files++;
            memset(&op, 0, sizeof(op));
            op.type = VFS_OP_READ; op.fh = s->fh; op.buf = b; op.len = SD_IO;
            if (run_one(&op) != VFS_OK || op.count != s->len || !same(b, s->tag, s->len)) { uart_printf("  NG mount し直した後の %s の中身\n", nm); bad++; }
        }
        uart_printf("  mount し直して中身を確かめた %u 個(飛ばした枠 %u)\n", files, skip);
        if (skip > (stop ? SD_SLOTS : 0u)) bad++;
    }
    blk_emul_vol_delete(SD_VOL);
    /* 止めたコアのジョブは s_w を指したままなので、置き場は返さない */
    if (neg) uart_printf("[fssnd] 不合格 %d 件 -- %s\n", bad, s_g.moved ? "陰性対照どおり" : "!! 陰性対照で落ちない");
    else uart_printf("[fssnd] %s\n", bad ? "不合格" : "合格");
    return bad;
}
