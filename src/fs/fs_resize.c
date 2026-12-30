/*=================================================================
 * ボリュームの拡張と縮小(PLAN.md 3.6 の (6)、D31、段階 16.4)。
 *
 * - **拡張**: 足す AG の記述子を「まだ初期化していない」の形でジャーナルの外に書き(スーパーブロックが指していないので、途中で
 *   落ちても無害)、全部書けてから 1 つの txn で、最後の短い AG の長さ・AG の数・容量・スーパーブロックの控えを変える。
 *   途中のどこで落ちても、前の大きさか後の大きさのどちらかになる。
 * - **縮小**: 使用量が新しい上限以下なら、容量の上限(cap_blocks)を書き換えるだけ。上回れば断る。データも AG も動かさない。
 *   上限を超える分は「隠した空き」(sh->live.hidden)として、空きの数・statfs・空き無しの判定から引く。
 *
 * 複数ノードの順番:
 *   1. ノード 0 の操作(fs_resize_step)が足す AG の記述子を書き、求め sh->rq を出す。
 *   2. 最後の AG の所有者のノードが、自分の内側の操作(fs_rsztx_step)で上の txn を確定させ、大きさ sh->sz を公開する。
 *      求めの間は最後の AG を譲らない。所有者が確定の前に止まれば引き継いだノードが求めを見てやり直し、確定の後に止まれば
 *      引き継ぎの mount がスーパーブロックの通番を見て公開する(fs_size_mounted)。
 *   3. 各ノードが自分の step で、足した AG のうち自分が所有するものを数えてから、手元の AG の数を広げる(fs_size_step)。
 *      公開より前に足した AG を使うノードは無い(使うと、確定しなかったときに範囲の外のブロックを指す)。
 *   4. 全部のノードが取り込んだら、ノード 0 が見せる容量(sh->live)を変えて終わる。
 * ===============================================================*/
#include "fs_int.h"

#define POLL(op) do { (op)->p.wait = 0; return 0; } while (0)
#define FAIL(op, e) do { (op)->status = (e); return 1; } while (0)
#define TRY(op, x) do { const int _r = (x); if (_r == FS_MISS || _r == FS_POLL) POLL(op); if (_r < 0) FAIL(op, -_r); } while (0)
#define RSZ_IOS   64u    /* 同時に出す記述子の書き */
#define RSZ_STEP  8u     /* 1 step に出す数 */
#define SZ_STEP   512u   /* 1 step に取り込む AG の数 */

/* 大きさの状態は FS ごと(fs_sh_t の sz = 公開した大きさ、rq = 求め、live = 見せる容量、sz_ack、sz_ev*)*/
int g_fs_test_rsz_nodesc;                       /* 陰性対照: 足す AG の記述子を書かずにスーパーブロックを変える */

static inline uint64_t ld(const volatile uint64_t *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
static inline void st(volatile uint64_t *p, uint64_t v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }

uint64_t fs_size_total(const fs_t *fs) { return fs->rdonly ? fs->sbc.cap_blocks - fs->sbc.fixed_blocks : ld(&fs->sh->live.total); }
uint64_t fs_size_hidden(const fs_t *fs) { return fs->rdonly ? fs->sbc.nblocks - fs->sbc.cap_blocks : ld(&fs->sh->live.hidden); }
int fs_size_current(const fs_t *fs) { return fs->sz_seq == ld(&fs->sh->sz.seq); }
int fs_size_covers(const fs_t *fs, uint64_t blk) { return !fs->rdonly && blk < ld(&fs->sh->sz.nblocks); }
/* 最後の AG の長さを変える求めが出ている(その AG は譲らない)*/
int fs_size_pending(fs_sh_t *sh) { return ld(&sh->rq.seq) > ld(&sh->sz.seq); }

static void live_set(fs_sh_t *sh, const fs_sb_t *sb)
{
    st(&sh->live.total, sb->cap_blocks - sb->fixed_blocks);
    st(&sh->live.hidden, sb->nblocks - sb->cap_blocks);
    st(&sh->live.seq, sb->resize_seq);
}
static void publish(fs_sh_t *sh, uint64_t seq, uint64_t nblocks, uint64_t fixed, uint32_t ag_count)
{
    if (seq <= ld(&sh->sz.seq)) return;
    st(&sh->sz.nblocks, nblocks);
    st(&sh->sz.fixed, fixed);
    __atomic_store_n(&sh->sz.ag_count, ag_count, __ATOMIC_RELEASE);
    st(&sh->sz.seq, seq);
    fs_kick_all(sh);
}

/* mount がスーパーブロックと AG の表を読み終えた */
void fs_size_mounted(fs_t *fs)
{
    const fs_sb_t *sb = &fs->sbc;
    if (fs->node == 0 && !fs->recover) {
        fs->sh->sz_ev = 0;
        fs->sh->sz_ev_t = 0;
        for (uint32_t k = 0; k < FS_NODES_MAX; k++) fs->sh->sz_ack[k] = ~0ull;
        fs->sh->sz = (fs_sz_t){ .seq = sb->resize_seq, .nblocks = sb->nblocks, .fixed = sb->fixed_blocks, .ag_count = sb->ag_count };
        st(&fs->sh->rq.seq, sb->resize_seq);
        live_set(fs->sh, sb);
    } else {
        publish(fs->sh, sb->resize_seq, sb->nblocks, sb->fixed_blocks, sb->ag_count);   /* 確定させたノードが、公開する前に止まっていた */
        if (fs->node == 0) st(&fs->sh->live.seq, ~0ull);   /* 全部のノードが取り込んでから、見せる容量を直す */
    }
    fs->sz_seq = sb->resize_seq;
    fs->sz_pos = 0;
    st(&fs->sh->sz_ack[fs->node], sb->resize_seq);
}

static void rsztx_done(vfs_op_t *op)
{
    fs_t *fs = (fs_t *)op->ctx;
    fs->rsz_busy = 0;
    if (op->status == VFS_OK) {
        if (fs->multi) fs_node_stop_point(fs, FS_SP_SIZE);   /* 試験: 確定した後、公開する前に止める */
        publish(fs->sh, ld(&fs->sh->rq.seq), fs->sh->rq.nblocks, fs->sh->rq.fixed, fs->sh->rq.ag_count);
    } else if (op->status != VFS_EAGAIN) __atomic_store_n(&fs->sh->rq.err, (uint32_t)op->status, __ATOMIC_RELEASE);
    fs_wake(fs);
}

/* 公開された大きさを取り込む(ノードの step ごと)。1 ノードでは拡張の操作から呼ぶ */
void fs_size_step(fs_t *fs)
{
    const uint64_t seq = ld(&fs->sh->sz.seq);
    if (seq != fs->sz_seq) {
        const uint32_t nag = fs->sh->sz.ag_count;
        const uint64_t nb = fs->sh->sz.nblocks;
        if (fs->sz_pos < fs->sbc.ag_count) fs->sz_pos = fs->sbc.ag_count;
        for (uint32_t n = 0; n < SZ_STEP && fs->sz_pos < nag; n++, fs->sz_pos++) fs_alloc_new_ag(fs, fs->sz_pos, nb);
        if (fs->sz_pos < nag) return;
        fs->sbc.nblocks = fs->sbc.cap_blocks = nb;
        fs->sbc.fixed_blocks = fs->sh->sz.fixed;
        fs->sbc.ag_count = nag;
        fs->sbc.resize_seq = seq;
        if (fs->nblocks < nb) fs->nblocks = nb;
        fs_alloc_grown(fs);
        fs->sz_pos = 0;
        fs->sz_seq = seq;
        st(&fs->sh->sz_ack[fs->node], seq);
        fs_kick(fs->sh->fsn[0]);
        fs_wake(fs);
    }
    if (ld(&fs->sh->rq.seq) > seq && fs->multi && !fs->rsz_busy && fs_alloc_can_grow(fs, fs->sbc.ag_count - 1u)) {
        kmemset(&fs->rsz_op, 0, sizeof(fs->rsz_op));
        fs->rsz_op.type = VFS_OP_RSZTX_;
        fs->rsz_op.done = rsztx_done;
        fs->rsz_op.ctx = fs;
        fs->rsz_op.p.tkt = 1;
        fs->rsz_op.p.t_submit = timer_now();
        fs->rsz_busy = 1;
        fs_op_enqueue(fs, &fs->rsz_op);
    }
    if (fs->node == 0 && ld(&fs->sh->live.seq) != fs->sz_seq && fs_size_current(fs)) {
        if (fs->multi) {
            if (!fs_node_all_up(fs->sh)) return;
            for (uint32_t k = 0; k < fs->sh->nn; k++) if (ld(&fs->sh->sz_ack[k]) != fs->sz_seq) return;
        }
        live_set(fs->sh, &fs->sbc);
    }
}

/* スーパーブロックの主と控えを揃える(書きのトークンも)*/
static int sb_res(fs_t *fs, vfs_op_t *op, uint32_t *cb2)
{
    const int a = fs_bget(fs, 0, op);
    const int b = fs_bget(fs, FS_SB2_BLK, op);
    if (a < 0) return a;
    if (b < 0) return b;
    *cb2 = (uint32_t)b;
    return 0;
}
static void sb_put(fs_t *fs, uint32_t cb2, uint64_t nblocks, uint64_t cap, uint64_t fixed, uint32_t ag_count, uint64_t seq)
{
    const uint32_t cb[2] = { fs->sb_cb, cb2 };
    for (int i = 0; i < 2; i++) {
        fs_dirty(fs, cb[i]);
        fs_sb_t *sb = (fs_sb_t *)(void *)fs_bdata(fs, cb[i]);
        sb->nblocks = nblocks;
        sb->cap_blocks = cap;
        sb->fixed_blocks = fixed;
        sb->ag_count = ag_count;
        sb->resize_seq = seq;
    }
}

/* 拡張の txn(最後の AG の所有者のノードで。1 ノードでは拡張の操作の続き)*/
int fs_rsztx_step(fs_t *fs, vfs_op_t *op)
{
    const uint32_t last = fs->sbc.ag_count - 1u;
    uint32_t cb2 = 0;
    if (!fs_size_pending(fs->sh)) FAIL(op, VFS_EAGAIN);
    TRY(op, sb_res(fs, op, &cb2));
    if (((const fs_sb_t *)(const void *)fs_bdata(fs, fs->sb_cb))->resize_seq >= fs->sh->rq.seq) FAIL(op, VFS_OK);   /* 止まったノードが確定させていた */
    if (!fs_alloc_can_grow(fs, last)) FAIL(op, VFS_EAGAIN);   /* 譲った: 新しい所有者がやる */
    TRY(op, fs_alloc_grow_prep(fs, last, fs->sh->rq.nblocks, op));
    TRY(op, fs_txn_begin(fs, op, 8));
    /* ---- 変える(ここから待たない)---- */
    fs_alloc_grow(fs, last, fs->sh->rq.nblocks);
    sb_put(fs, cb2, fs->sh->rq.nblocks, fs->sh->rq.nblocks, fs->sh->rq.fixed, fs->sh->rq.ag_count, fs->sh->rq.seq);
    fs_txn_end(fs, op);
    FAIL(op, VFS_OK);   /* 確定してから done(公開)*/
}

/* 足す AG の記述子を書く。1 = 出し終えた */
static int write_agds(fs_t *fs, vfs_op_t *op)
{
    static uint8_t s_b[FS_BLOCK] __attribute__((aligned(64)));
    fs_sb_t nb = fs->sbc;   /* 足した後の形で長さを計算する */
    nb.nblocks = fs->sh->rq.nblocks;
    for (uint32_t n = 0; n < RSZ_STEP && fs->rsz_pos < fs->sh->rq.ag_count && op->p.io_pending < RSZ_IOS && !op->p.io_err; n++) {
        const uint32_t ag = fs->rsz_pos;
        const uint64_t blk = fs_agd_blk(&nb, ag);
        fs_io_t *io = fs_io_alloc(fs, 1);
        if (io == NULL) break;
        kmemset(s_b, 0, sizeof(s_b));
        fs_agd_t *d = (fs_agd_t *)(void *)(s_b + sizeof(fs_hdr_t));
        d->len = fs_ag_len(&nb, ag);
        d->free = d->len - fs_ag_head(&nb, ag);
        d->flags = (1u << nb.ag_nsum) - 1u;
        fs_bseal(fs, s_b, FS_MAGIC_AGD, blk, 0, 0);
        io->kind = IO_RESIZE;
        io->op = op;
        kpi_copy_in(fs_io_buf(fs, io), s_b, FS_BLOCK_LBAS, blk * FS_BLOCK_LBAS);
        if (fs_io_submit_write(fs, io, blk, 1) != BLK_OK) { fs_io_free(fs, io); break; }
        op->p.io_pending++;
        fs->rsz_pos++;
    }
    return fs->rsz_pos >= fs->sh->rq.ag_count || op->p.io_err;
}
void fs_resize_io_done(fs_t *fs, fs_io_t *io, int status)
{
    vfs_op_t *op = io->op;
    if (status != BLK_OK) op->p.io_err = VFS_EIO;
    op->p.io_pending--;
    fs_io_free(fs, io);
}

enum { RS_START = 0, RS_AGD, RS_AGD_WAIT, RS_TXN, RS_ADOPT, RS_CAP, RS_CAP_TXN };

/* 大きさを変える操作(ノード 0)。fs->rsz_arg = 新しい容量(LBA。0 = ボリュームの今の大きさ)*/
int fs_resize_step(fs_t *fs, vfs_op_t *op)
{
    const uint64_t mib = 1048576u / FS_BLOCK;
    fs_sb_t *sb = &fs->sbc;
    switch (op->off) {
    case RS_START: {
        blk_vol_info_t vi;
        if (fs->multi && !fs->frozen && !fs->ro && !fs->sh->unmounting && (fs->sh->nn != fs->sh->nt || fs->sh->pt_chg)) POLL(op);   /* 参加・離脱の途中は待つ。引き継ぎの途中と取り違えて断らない(段階 29.3c)*/
        if (fs->frozen || (fs->multi && !fs_node_all_up(fs->sh))) FAIL(op, VFS_EBUSY);
        if (fs->multi && !fs->ro && !fs_part_ready(fs->sh)) POLL(op);
        if (ld(&fs->sh->live.seq) != ld(&fs->sh->sz.seq) || fs_size_pending(fs->sh)) FAIL(op, VFS_EBUSY);   /* 前の変更がまだ行き渡っていない(引き継ぎの後)*/
        if (fs->ops->vol_info(fs->vol, &vi) != BLK_OK) FAIL(op, VFS_EIO);
        const uint64_t vb = vi.nblk / FS_BLOCK_LBAS, t = fs->rsz_arg ? fs->rsz_arg / FS_BLOCK_LBAS : vb;
        if (t > vb) {
            osal_log(OSAL_LOG_ERR, "fs: 容量 %llu ブロックはボリューム(%llu ブロック)より大きい\n", (unsigned long long)t, (unsigned long long)vb);
            FAIL(op, VFS_EINVAL);
        }
        fs->rsz_t0 = timer_now();
        fs->rsz_arg = t;
        if (t == sb->cap_blocks) FAIL(op, VFS_OK);
        if (t <= sb->nblocks) { op->off = RS_CAP; return 0; }
        const uint32_t head = 1u + sb->ag_nsum + sb->ag_nbm;
        const uint64_t agc = fs_ag_calc(t, sb->ag_blocks, head);
        if (agc > FS_MAX_AGS || agc < sb->ag_count) {
            osal_log(OSAL_LOG_ERR, "fs: 容量 %llu ブロックは、この FS の上限(AG %u 個 x %u)を超える\n", (unsigned long long)t, FS_MAX_AGS, sb->ag_blocks);
            FAIL(op, VFS_EFBIG);
        }
        /* 固定の分: 入らない末尾(前と後)と、足した AG の先頭 */
        const uint64_t c0 = (uint64_t)sb->ag_count * sb->ag_blocks, c1 = agc * sb->ag_blocks;
        fs->sh->rq.nblocks = t;
        fs->sh->rq.ag_count = (uint32_t)agc;
        fs->sh->rq.fixed = sb->fixed_blocks - (sb->nblocks > c0 ? sb->nblocks - c0 : 0u) + (t > c1 ? t - c1 : 0u) + (agc - sb->ag_count) * head;
        fs->sh->rq.err = 0;
        fs->rsz_pos = sb->ag_count;
        op->off = RS_AGD;
        return 0;
    }
    case RS_AGD: {
        /* 数えていない印を先に付ける(前の大きい FS の表の残りを、取り込みが数え済みと見ないように)*/
        const uint32_t p0 = fs->rsz_pos;
        const int mr = fs_node_ag_map(fs->sh, fs->sh->rq.ag_count);   /* 足す AG の表の置き場 */
        if (mr > 0) POLL(op);
        if (mr < 0) FAIL(op, -mr);
        if (g_fs_test_rsz_nodesc) fs->rsz_pos = fs->sh->rq.ag_count;
        const int fin = write_agds(fs, op);
        for (uint32_t ag = p0; ag < fs->rsz_pos; ag++) { fs_alloc_clear_ag(fs->sh, ag); __atomic_store_n(fs_ago(fs->sh, ag), (uint8_t)(ag % fs->sh->nn), __ATOMIC_RELEASE); }   /* 参加するノードは変わる(段階 29.3c)*/
        if (fin) op->off = RS_AGD_WAIT;
        POLL(op);
    }
    case RS_AGD_WAIT:
        if (op->p.io_pending) POLL(op);
        if (op->p.io_err) FAIL(op, op->p.io_err);
        if (fs->failed) FAIL(op, VFS_EIO);
        st(&fs->sh->rq.seq, sb->resize_seq + 1u);   /* 求めを出す */
        fs_kick_all(fs->sh);
        op->off = RS_TXN;
        return 0;
    case RS_TXN:
        if (!fs->multi) {
            if (!fs_rsztx_step(fs, op)) return 0;
            if (op->status != VFS_OK) { st(&fs->sh->rq.seq, ld(&fs->sh->sz.seq)); return 1; }
            publish(fs->sh, fs->sh->rq.seq, fs->sh->rq.nblocks, fs->sh->rq.fixed, fs->sh->rq.ag_count);
        } else if (fs_size_pending(fs->sh)) {
            const uint32_t e = __atomic_load_n(&fs->sh->rq.err, __ATOMIC_ACQUIRE);
            if (e == 0) POLL(op);
            st(&fs->sh->rq.seq, ld(&fs->sh->sz.seq));
            FAIL(op, (int)e);
        }
        op->off = RS_ADOPT;
        return 0;
    case RS_ADOPT:
        if (!fs->multi) fs_size_step(fs);
        if (ld(&fs->sh->live.seq) != ld(&fs->sh->sz.seq)) POLL(op);
        osal_log(OSAL_LOG_INFO, "fs: 拡張した: %llu MiB、AG %u 個、%llu us\n", (unsigned long long)(sb->nblocks / mib), sb->ag_count,
                 (unsigned long long)get_us_from(fs->rsz_t0));
        FAIL(op, VFS_OK);
    case RS_CAP: {
        if (fs->failed || fs->sh->shut) FAIL(op, VFS_EIO);
        if (fs->sh->unmounting) FAIL(op, VFS_EBUSY);
        if (fs->multi && !fs_node_all_up(fs->sh)) POLL(op);   /* 引き継ぎの間は、止まったノードの AG の空きを数え直している: 使用量が多く見える */
        /* 先に見せる空きを減らしてから使用量を見る(並行する書きが、見た後に上限を超えないように)*/
        fs->rsz_hid = fs_size_hidden(fs);
        if (fs->rsz_arg <= sb->fixed_blocks) FAIL(op, VFS_ENOSPC);
        if (sb->nblocks - fs->rsz_arg > fs->rsz_hid) st(&fs->sh->live.hidden, sb->nblocks - fs->rsz_arg);
        op->off = RS_CAP_TXN;
        POLL(op);
    }
    case RS_CAP_TXN: {
        const uint64_t cap = fs->rsz_arg, hid = sb->nblocks - cap, fr = fs_free_blocks_total(fs);
        uint32_t cb2 = 0;
        if (cap < sb->cap_blocks && fr < hid) {
            st(&fs->sh->live.hidden, fs->rsz_hid);
            if (fs->multi && !fs_node_all_up(fs->sh)) { op->off = RS_CAP; POLL(op); }   /* 見ている間に引き継ぎが始まった: 済んでから見直す */
            osal_log(OSAL_LOG_WARN, "fs: 縮小を断る: 使用量が %llu MiB で、新しい上限 %llu MiB を超えている\n",
                     (unsigned long long)((sb->nblocks - fr) / mib), (unsigned long long)(cap / mib));
            FAIL(op, VFS_ENOSPC);
        }
        int r = sb_res(fs, op, &cb2);
        if (r == 0) r = fs_txn_begin(fs, op, 4);
        if (r == FS_MISS || r == FS_POLL) POLL(op);
        if (r < 0) { st(&fs->sh->live.hidden, fs->rsz_hid); FAIL(op, -r); }
        sb_put(fs, cb2, sb->nblocks, cap, sb->fixed_blocks, sb->ag_count, sb->resize_seq);
        fs_txn_end(fs, op);
        sb->cap_blocks = cap;
        live_set(fs->sh, sb);
        osal_log(OSAL_LOG_INFO, "fs: 容量の上限を %llu MiB にした(ボリュームの形は %llu MiB のまま)\n", (unsigned long long)(cap / mib),
                 (unsigned long long)(sb->nblocks / mib));
        fs_wake(fs);
        FAIL(op, VFS_OK);
    }
    default:
        FAIL(op, VFS_EIO);
    }
}

/* ---- ブロック側の知らせ(UFS_EV_VOL_RESIZE)---- 受けた所では覚えるだけ。ノード 0 の step が操作を始める。freeze の間や
 * ほかの管理の操作の間は待つ。断った結果はログに残す */
void fs_size_event(fs_sh_t *sh, uint64_t nblk) { st(&sh->sz_ev, nblk + 1u); fs_kick(sh->fsn[0]); }
static void ev_done(void *arg, int status)
{
    fs_sh_t *const sh = (fs_sh_t *)arg;
    if (status == -VFS_EBUSY) return;   /* sh->sz_ev は残っている: 少し待ってやり直す */
    uint64_t v = sh->sz_ev_run;              /* 途中で新しい知らせが来ていれば、それは残す */
    (void)__atomic_compare_exchange_n(&sh->sz_ev, &v, 0u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    sh->sz_ev_t = 0;
    if (status) osal_log(OSAL_LOG_ERR, "fs: ブロック側の求めた容量にできない(%d)\n", status);
}
void fs_size_event_poll(fs_t *fs)
{
    const uint64_t v = ld(&fs->sh->sz_ev);
    if (v == 0 || !fs->mounted || fs->frozen || fs->ctl_op.p.in_list || (fs->sh->sz_ev_t && !timeout_ms(fs->sh->sz_ev_t, 20))) return;
    fs->sh->sz_ev_t = timer_now();
    fs->sh->sz_ev_run = v;
    (void)fs_ctl_resize(fs, v - 1u, ev_done, fs->sh);
}
