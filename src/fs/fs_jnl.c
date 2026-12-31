/*=================================================================
 * ジャーナル: txn・group commit・確定・checkpoint・再生(PLAN.md 3.3 / 3.4、段階 2)。
 *
 * 流れ:
 *   1. 操作は fs_txn_begin() で走っている txn の handle を取り、fs_dirty() でブロックを txn に入れて変え、
 *      fs_txn_end() で返す(WRITE はデータの書き込みが終わってから返す = ordered)。
 *   2. fs_jnl_poll(): handle が 0 になった txn を閉じ(次の txn が走り出す)、写しを取る(1 回に 8 ブロックまで。
 *      写している間は新しい「変える」を待たせる)。写しは 520 バイトの形でジャーナルの置き場(jbuf)へ PI を付けて写す。
 *      記述子 + 写し + 確定のブロックをジャーナルへ書き、**完了したら確定**(待っていた操作が答える)。
 *   3. checkpoint: ジャーナルの残りが 1 txn 分を切る / 確定済みで本来の場所に無いブロックが多い / キャッシュが
 *      足りない、のどれかで始める。新しい handle を止め、走っている txn を確定させ、確定済みのブロックを本来の
 *      場所へ書き、ジャーナルのスーパーブロック(2 枠を交互)に「次はこの txn から」を書いて、ジャーナルを頭へ戻す。
 *   4. 再生(mount): ジャーナルのスーパーブロックの tail_txn から、記述子・写し・確定を順に読み、確定の CRC が
 *      合うものを本来の場所へ書く。最初に合わないもので止める(書きかけの txn は確定していない = 答えていない)。
 *
 * 陰性対照(試験用): g_fs_test_nojournal = ジャーナルを使わず本来の場所へ直に書く、
 *                   g_fs_test_commit_nowait = 書き込みの完了を待たずに確定とする。
 * ===============================================================*/
#include "fs_int.h"

#define SLOT_BYTES (FS_BLOCK_LBAS * KPI_STRIDE)
volatile int g_fs_test_nojournal;
volatile int g_fs_test_commit_nowait;
volatile int g_fs_test_unordered;
volatile int g_fs_test_noseed;
volatile int g_fs_test_nounmap;
volatile int g_fs_test_nometaunmap;
volatile int g_fs_test_freeze_nostop;

/* fs_dirty の回数は fs->dirty_gen(段階 12 でコアごとに)*/

static inline uint8_t *jslot(fs_t *fs, uint32_t i) { return fs->jbuf + (size_t)i * SLOT_BYTES; }
static inline uint64_t jblk(fs_t *fs, uint32_t pos) { return fs->jlog + pos; }
/* 再生するジャーナル(段階 12: mount はコア 0 が全部の組のジャーナルを順に、引き継ぎは止まったコアの組のものを再生する。
 * fs->replay_set で選ぶ)*/
static inline uint64_t rjstart(fs_t *fs) { return fs->sbc.jnl[fs->replay_set].start; }
static inline uint64_t rjblk(fs_t *fs, uint32_t pos) { return rjstart(fs) + 2u + pos; }
static inline uint32_t rjlen(fs_t *fs) { return (uint32_t)fs->sbc.jnl[fs->replay_set].len - 2u; }

uint32_t g_fs_test_no_jsbtag;   /* 試験(陰性対照、段階 13.4): jsb に転送された操作の番号を書かない(`fs jsbtag 0`)*/
uint32_t g_fs_replay_verbose;   /* 試験: 再生した txn をログに出す(`fs rplog 1`、2 = 確定と答えも)*/

/* ---- txn ---- */
void fs_dirty(fs_t *fs, uint32_t cb)
{
    if (fs->multi) fs_node_stop_point(fs, FS_SP_DIRTY);   /* 試験: 変える途中で止める(段階 12)*/
    fs_txn_t *t = &fs->tx[fs->run];
    fs_cb_t *c = &fs->cbs[cb];
    fs->dirty_gen++;
    if (fs->multi) fs_tok_check_dirty(fs, cb);   /* 書きのトークンを持たずに変えていないか(段階 12)*/
    if (c->txn == t->seq) return;
    if (t->nblocks >= FS_TXN_MAX_BLOCKS) {
        osal_log(OSAL_LOG_ERR, "fs: txn %llu が溢れた(見積もりの誤り)\n", (unsigned long long)t->seq);
        FS_SET_RO(fs);
        return;
    }
    t->blk[t->nblocks++] = cb;
    c->txn = t->seq;
    if (c->yhome) c->yredo = 1;   /* トークンを返す前の書きの最中に変わった: その書きの完了で ckpt を下ろさない(段階 12)*/
}

int fs_txn_begin(fs_t *fs, vfs_op_t *op, uint32_t est)
{
    if (fs->failed || fs->ro) return -VFS_EROFS;
    /* freeze 中は新しい変更を止める(thaw の fs_wake で起きてやり直す)。freeze / thaw 自身は通す(段階 7)*/
    if (fs->frozen && op->type != VFS_OP_FREEZE_ && op->type != VFS_OP_THAW_) { fs->st.freeze_waits++; return FS_MISS; }
    fs_txn_t *t = &fs->tx[fs->run];
    const int copying = fs->committing >= 0 && fs->tx[fs->committing].state == TX_COPYING;
    /* 追い出せるブロックの数: step で最初の txn のときに 256 個まで数える。足りないと出たら、そのときだけ全部を
     * 数え直す(上限で止めた数のせいで待たせない。待つか・チェックポイントを求めるかの判断は前と同じ)。
     * 前は全部を数えていて、ブロック側を別のコアにすると FS の step が細かくなり、write の負荷でファイル側のコアの
     * 2 割を使った(perf、段階 10)*/
    if (!fs->free_est_ok) { fs->free_est = fs_bc_free_estimate(fs, 256u); fs->free_est_ok = 1; }
    if (fs->free_est < est + 16u && fs->free_est_ok == 1u) {
        /* この step で先に見込んだ分を引く(汚し終えたブロックはもう数えられないので二重に引くが、待たせる側に倒れるだけ)*/
        const uint32_t all = fs_bc_free_estimate(fs, ~0u);
        fs->free_est = all > fs->free_res ? all - fs->free_res : 0u;
        fs->free_est_ok = 2;
    }
    /* 割り当て中の組に空きがあること(txn の途中でビットマップの読みを待たない。版 4)*/
    /* 抜けるノード(段階 29.3c)が AG を渡した後に受けた記録を当てるのは、新しい持ち主への記録に書き直すだけで、割り当てない */
    const int noalloc = op->type == VFS_OP_FI_ && fs->multi && (uint32_t)fs->node >= fs->sh->nt && (fs->gv_nt || fs->lv_st >= 3);
    if (!noalloc && fs_alloc_ready(fs, est) != 0) { fs->st.txn_waits++; return FS_MISS; }
    if ((fs->multi || fs->fi_loaded) && op->type != VFS_OP_MOUNT_ && op->type != VFS_OP_UNMOUNT_) {
        /* 複数コア(段階 12): メタデータに使う予備のブロック(書きのトークンを先に取ったもの)。解放の記録の空き。
         * 受けた記録を当てる操作は、相手の枠を空ける仕事なので 1 件分の空きで始める(残りは 1 件ごとに見る)。前は同じ数を求めて
         * いて、2 つのノードの枠が同時に埋まると互いに相手が当てるのを待って止まった(2026-12-28)*/
        if ((fs->multi && !noalloc && fs_pool_ready(fs, est) != 0) || fs_fi_room(fs, op->type == VFS_OP_FI_ ? FS_FI_ROOM1 : g_fs_fi_room) != 0) { fs->st.txn_waits++; return FS_MISS; }
    }
    if (fs->ckpt_req || copying || t->nblocks + est > FS_TXN_MAX_BLOCKS || t->nfree + 100u > FS_TXN_FREES ||
        fs_busy_room(fs) < 64 || fs->free_est < est + 16u) {
        if (fs->free_est < est + 16u) fs_core_press(fs);
        fs->st.txn_waits++;
        return FS_MISS;
    }
    fs->free_est -= est;   /* 同じ step の中のほかの操作の分を見込む(数え直すのは次の step の始め)*/
    fs->free_res += est;
    t->handles++;
    op->p.handle = 1;
    op->p.txn = t->seq;
    op->p.e = fs->dirty_gen;   /* 変えたかどうかを fs_txn_end で見る */
    return 0;
}

void fs_txn_end(fs_t *fs, vfs_op_t *op)
{
    if (!op->p.handle) return;
    fs_txn_t *t = &fs->tx[fs->run];
    if (t->seq == op->p.txn) t->handles--;
    else if (fs->committing >= 0 && fs->tx[fs->committing].seq == op->p.txn) fs->tx[fs->committing].handles--;
    op->p.handle = 0;
    if (fs->dirty_gen != op->p.e) op->p.dirtied = 1;
    /* 段階 13.4: 転送された操作が変えた: 番号を txn に残す(記述子に書き、引き継いだ側が再生で集める)*/
    if (op->p.fwd_tag && op->p.dirtied && t->seq == op->p.txn && t->state == TX_RUNNING) {
        if (t->ntags < FS_TXN_TAGS) t->tags[t->ntags++] = op->p.fwd_tag;
        else fs->fwd_tag_drop++;
    }
}

void fs_txn_free(fs_t *fs, uint64_t pblk, uint32_t len, int meta)
{
    fs_free(fs, pblk, len, meta);   /* 確定の後の UNMAP の一覧にも入れる */
    fs->dirty_gen++;
}

static void txn_open(fs_t *fs, int i)
{
    fs_txn_t *t = &fs->tx[i];
    kmemset(t, 0, sizeof(*t));
    t->state = TX_RUNNING;
    t->seq = fs->txn_seq++;
}

void fs_jnl_reset(fs_t *fs)
{
    fs->run = 0;
    fs->committing = -1;
    txn_open(fs, 0);
    fs->tx[1].state = TX_IDLE;
    fs->ckpt_req = 0;
    fs->ckpt_state = 0;
}

int fs_jnl_idle(fs_t *fs)
{
    const fs_txn_t *t = &fs->tx[fs->run];
    return fs->committing < 0 && t->nblocks == 0 && t->nfree == 0 && t->handles == 0 && fs->ckpt_state == 0 &&
           fs->io_inflight == 0;
}

/* ---- 確定 ----
 * commit_ack(): 確定した txn の番号を進めて、待っている操作を起こす(= 答えてよい)。
 * commit_done(): 後始末(ブロックの印、ジャーナルの頭、UNMAP、解放の待ち)。普段は書き込みの完了で両方。
 * 陰性対照の g_fs_test_commit_nowait は、書きを出した時点で commit_ack() だけ呼ぶ(後始末は完了で)。 */
static void commit_ack(fs_t *fs, fs_txn_t *t)
{
    if (t->seq > fs->committed_seq) fs->committed_seq = t->seq;
    if (g_fs_replay_verbose > 1u) osal_log(OSAL_LOG_INFO, "fs%d: txn %llu を確定(%u ブロック)\n", fs->node, (unsigned long long)t->seq, t->nblocks);
    fs_wake(fs);
}

static void commit_done(fs_t *fs, int ok)
{
    fs_txn_t *t = &fs->tx[fs->committing];
    if (!ok) {
        fs->failed = 1;
        osal_log(OSAL_LOG_ERR, "fs: txn %llu のジャーナルの書き込みが失敗した。書き込みを止める\n", (unsigned long long)t->seq);
    }
    for (uint32_t i = 0; i < t->nblocks; i++) {
        fs_cb_t *c = &fs->cbs[t->blk[i]];
        if (!g_fs_test_nojournal) fs_cb_ckpt_on(fs, t->blk[i]);
        if (c->txn == t->seq) c->txn = 0;
        c->in_commit = 0;
    }
    if (ok) {
        commit_ack(fs, t);
        if (!g_fs_test_nojournal) fs->jhead += t->nblocks + 2u;
        if (!g_fs_test_nounmap) {
            for (uint32_t i = 0; i < t->nfree; i++) {
                const int rc = fs_io_unmap(fs, t->frees[i].blk, t->frees[i].len, FS_UM_NONE);
                if (rc == BLK_OK || rc == BLK_EBUSY)   /* 断られたら後で出し直す(段階 16.5。前は出さずに終えていた)*/
                    fs_busy_mark_unmap(fs, t->seq, t->frees[i].blk, t->frees[i].len, rc == BLK_OK);
            }
        }
        fs_busy_release(fs, fs->committed_seq, 0);
        if (fs->fi_loaded) fs_fi_commit_done(fs, fs->committed_seq);   /* 確定した解放の記録を持ち主へ(段階 12)*/
        fs->st.commits++;
        fs->st.commit_blocks += t->nblocks;
        if (t->nblocks > fs->st.commit_max_blocks) fs->st.commit_max_blocks = t->nblocks;
    }
    t->state = TX_IDLE;
    fs->committing = -1;
    fs_jbuf_put(fs);
    if (fs->jlen - fs->jhead < FS_TXN_MAX_BLOCKS + 2u) fs->ckpt_req = 1;
    if (fs_core_dirty_over(fs)) fs_core_press(fs);
    fs_wake(fs);
}

/* 確定の書き込みの残りと誤りは fs->jw_pending / fs->jw_err(段階 12 でコアごとに)*/
#define s_write_pending (fs->jw_pending)
#define s_jw_err (fs->jw_err)

/* 0 = 出した、1 = いまは出せない(受け渡しの枠 / ブロック側の待ち行列が一杯。次の poll で出し直す)、-1 = 誤り */
static int submit_jwrite(fs_t *fs, uint64_t blk, uint8_t *buf, uint32_t n, int kind)
{
    fs_io_t *io = fs_io_alloc(fs, 0);
    if (io == NULL) return 1;
    io->kind = kind;
    io->dst = buf;
    const int rc = fs_io_submit_write(fs, io, blk, n);
    if (rc != BLK_OK) { fs_io_free(fs, io); return rc == BLK_EBUSY ? 1 : -1; }
    return 0;
}

/* 写し: 1 回に 8 ブロックまで(step の始めと終わりで 2 回呼ばれる)。終わったら書きを出す */
static void commit_copy(fs_t *fs)
{
    fs_txn_t *t = &fs->tx[fs->committing];
    unsigned k = 0;
    while (t->copied < t->nblocks && k < 6u) {   /* 1 ブロック約 4 us(CRC32C と PI の付け)。段階 3 で 8 -> 6 */
        const uint32_t i = t->copied;
        fs_cb_t *c = &fs->cbs[t->blk[i]];
        fs_hdr_t *h = (fs_hdr_t *)(void *)c->data;
        fs_bseal(fs, c->data, h->magic, c->blkno, t->stamp, h->owner);   /* gen = 全部のコアで通しの stamp(版 2)*/
        const uint64_t lba = g_fs_test_nojournal ? c->blkno * FS_BLOCK_LBAS : jblk(fs, t->jpos + 1u + i) * FS_BLOCK_LBAS;
        kpi_copy_in(jslot(fs, i + 1u), c->data, FS_BLOCK_LBAS, lba);
        t->data_crc = osal_crc32c(t->data_crc, c->data, FS_BLOCK);
        c->in_commit = 0;
        t->copied++;
        k++;
    }
    if (t->copied < t->nblocks) return;
    int bad = 0;
    if (t->jsub != 0xFFFFFFFFu) goto resubmit;   /* 前の poll で出し切れなかった続き */
    s_write_pending = 0;
    s_jw_err = 0;
    if (g_fs_test_nojournal) {
        /* 陰性対照: 本来の場所へ直に(順序も原子性も無い)*/
        for (uint32_t i = 0; i < t->nblocks; i++) {
            if (submit_jwrite(fs, fs->cbs[t->blk[i]].blkno, jslot(fs, i + 1u), 1, IO_JNL_WRITE) == 0) s_write_pending++;
            else bad = 1;
        }
    } else {
        /* 確定のブロック */
        uint8_t *s_cm = fs->cr->sc_cm;
        kmemset(s_cm, 0, FS_BLOCK);
        fs_jcommit_t *cm = (fs_jcommit_t *)(void *)s_cm;
        cm->fsid = fs->sbc.fsid;
        cm->txn = t->seq;
        cm->count = t->nblocks;
        cm->data_crc = ~t->data_crc;
        const uint32_t cpos = t->jpos + 1u + t->nblocks;
        fs_bseal(fs, s_cm, FS_MAGIC_JCOMMIT, jblk(fs, cpos), t->seq, 0);
        kpi_copy_in(jslot(fs, t->nblocks + 1u), s_cm, FS_BLOCK_LBAS, jblk(fs, cpos) * FS_BLOCK_LBAS);
        t->jsub = 0;
resubmit:;
        /* 記述子 + 写し + 確定を、256 ブロックずつに分けて出す。枠 / 待ち行列が一杯なら TX_COPYING のまま次の poll で続ける
         * (完了の側は TX_WRITING になるまで確定としない)。段階 3 で NFS の WRITE が 32 本重なったときに一杯を踏んだ */
        const uint32_t total = t->nblocks + 2u;
        while (t->jsub < total) {
            const uint32_t off = t->jsub;
            const uint32_t n = total - off < 256u ? total - off : 256u;
            const int r = submit_jwrite(fs, jblk(fs, t->jpos + off), jslot(fs, off), n, IO_JNL_WRITE);
            if (r == 1) { fs->st.jnl_retries++; return; }
            if (r < 0) { bad = 1; break; }
            s_write_pending++;
            t->jsub = off + n;
        }
    }
    t->state = TX_WRITING;
    if (bad) { fs->failed = 1; osal_log(OSAL_LOG_ERR, "fs: ジャーナルの書きを出せない\n"); }
    if (s_write_pending == 0) { commit_done(fs, !bad); return; }
    if (g_fs_test_commit_nowait) commit_ack(fs, t);   /* 陰性対照: 書き込みの完了を待たずに答える */
}

static void commit_close(fs_t *fs)
{
    const int ci = fs->run;
    if (fs->tx[ci].nblocks && fs_jbuf_get(fs) != 0) return;   /* 組み立てる場所が空くまで閉じない(次の poll でまた。段階 17.1b)*/
    fs_txn_t *t = &fs->tx[ci];
    fs->committing = ci;
    fs->run = ci ^ 1;
    txn_open(fs, fs->run);
    t->state = TX_COPYING;
    t->copied = 0;
    t->jsub = 0xFFFFFFFFu;
    t->jpos = fs->jhead;
    t->t_close = timer_now();
    /* stamp は閉じるときに取る: トークンを渡すのは確定の後なので、渡された側が後で閉じる txn の stamp は必ず大きい(段階 12)*/
    t->stamp = fs_stamp_next(fs->sh);
    for (uint32_t i = 0; i < t->nblocks; i++) fs->cbs[t->blk[i]].in_commit = 1;
    /* 記述子(写しの CRC の最初に積む)*/
    uint8_t *s_d = fs->cr->sc_d;
    kmemset(s_d, 0, FS_BLOCK);
    fs_jdesc_t *d = (fs_jdesc_t *)(void *)s_d;
    d->fsid = fs->sbc.fsid;
    d->txn = t->seq;
    d->count = t->nblocks;
    d->ctrl = fs->set;
    d->stamp = t->stamp;
    for (uint32_t i = 0; i < t->nblocks; i++) d->target[i] = fs->cbs[t->blk[i]].blkno;
    _Static_assert(FS_TXN_MAX_BLOCKS + FS_TXN_TAGS < FS_JDESC_MAX, "記述子の空いた場所に入ること");
    if (t->ntags) {   /* 段階 13.4 */
        for (uint32_t i = 0; i < t->ntags; i++) {
            d->target[FS_TXN_MAX_BLOCKS + i] = t->tags[i];
            fs->rtags[fs->rtag_n++ % 256u] = t->tags[i];   /* checkpoint の jsb にも残す */
        }
        d->target[FS_JDESC_MAX - 1u] = ((uint64_t)FS_JDESC_TAGS_MAGIC << 32) | t->ntags;
    }
    fs_bseal(fs, s_d, FS_MAGIC_JDESC, jblk(fs, t->jpos), t->seq, 0);
    kpi_copy_in(jslot(fs, 0), s_d, FS_BLOCK_LBAS, jblk(fs, t->jpos) * FS_BLOCK_LBAS);
    t->data_crc = osal_crc32c(0xFFFFFFFFu, s_d, FS_BLOCK);
    if (t->nblocks == 0) {
        /* 解放だけの txn(ブロックを変えない。あり得ないが念のため): 書かずに確定とする */
        t->state = TX_WRITING;
        commit_done(fs, 1);
        return;
    }
    /* 写しは次の poll から(閉じる + 写す を 1 回にすると 40 us を超えた。段階 3 の NFS の負荷で見つけた)*/
}

/* ---- checkpoint ---- */
enum { CK_IDLE = 0, CK_DRAIN, CK_WRITE, CK_WAIT, CK_JSB, CK_JSB_WAIT };

/* 本来の場所へ書く。kind = IO_HOME_WRITE(checkpoint。ckpt_inflight で数える)/ IO_YIELD_HOME(トークンを返す前。段階 12、
 * cb の yhome を完了で下ろす)。SB は控えも */
int fs_home_write(fs_t *fs, uint32_t cbi, int kind)
{
    if (fs->multi) fs_node_stop_point(fs, FS_SP_HOME);   /* 試験: 本来の場所へ書く途中で止める */
    fs_cb_t *c = &fs->cbs[cbi];
    if (c->blkno == 0) {
        /* SB の控え(ブロック 4,095)を先に。頭の自分の番地だけ違う。枠が無ければ主も書かずに出し直す(前は控えだけ黙って
         * 省いていて、枠が足りないと古い控えが残った。段階 17.1e)*/
        fs_io_t *io2 = fs_io_alloc(fs, 1);
        if (io2 == NULL) return -1;
        uint8_t *s_m = fs->cr->sc_m;
        kmemcpy(s_m, c->data, FS_BLOCK);
        const fs_hdr_t *h = (const fs_hdr_t *)(void *)c->data;
        fs_bseal(fs, s_m, FS_MAGIC_SB, (uint64_t)FS_SB2_BLK, h->gen, 0);
        io2->kind = kind;
        io2->cb = cbi;
        kpi_copy_in(fs_io_buf(fs, io2), s_m, FS_BLOCK_LBAS, ((uint64_t)FS_SB2_BLK) * FS_BLOCK_LBAS);
        if (fs_io_submit_write(fs, io2, (uint64_t)FS_SB2_BLK, 1) != BLK_OK) { fs_io_free(fs, io2); return -1; }
        if (kind == IO_HOME_WRITE) fs->ckpt_inflight++; else c->yhome++;
    }
    fs_io_t *io = fs_io_alloc(fs, 1);
    if (io == NULL) return -1;
    io->kind = kind;
    io->cb = cbi;
    kpi_copy_in(fs_io_buf(fs, io), c->data, FS_BLOCK_LBAS, c->blkno * FS_BLOCK_LBAS);
    if (fs_io_submit_write(fs, io, c->blkno, 1) != BLK_OK) { fs_io_free(fs, io); return -1; }
    if (kind == IO_HOME_WRITE) fs->ckpt_inflight++; else c->yhome++;
    return 0;
}
static int write_home(fs_t *fs, uint32_t cbi) { return fs_home_write(fs, cbi, IO_HOME_WRITE); }

/* 0 = 出した、-1 = 枠が無い・断られた(何も変えていない。後でやり直す)*/
static int write_jsb(fs_t *fs, int clean)
{
    /* 枠を先に取る。前は番号と置き場(2 つを交互に使う)を進めてから取っていて、取れずに 2 度やり直すと、今有効な方へ書いた
     * (そこで電源が落ちると、有効なものが 1 つも無い。段階 17.1e)*/
    fs_io_t *io = fs_io_alloc(fs, 1);
    if (io == NULL) return -1;
    uint8_t *s_j = fs->cr->sc_j;
    kmemset(s_j, 0, FS_BLOCK);
    fs_jsb_t *j = (fs_jsb_t *)(void *)s_j;
    j->fsid = fs->sbc.fsid;
    j->ctrl = fs->set;
    j->clean = (uint32_t)clean;
    j->stamp = fs_stamp_now(fs->sh);
    /* 次にジャーナルへ書かれる txn = **今走っている txn**(閉じたときに次の番号を開くので txn_seq は 1 つ先)。
     * txn_seq を書いていたら、再生が最初の記録を番号違いとして読み飛ばした(2026-11-29、fscrash で見つけた)*/
    j->tail_txn = fs->tx[fs->run].seq;
    _Static_assert(sizeof(fs_jsb_t) <= FS_BLOCK - 16u, "jsb が 1 ブロックに入ること");
    {   /* 段階 13.4: 最近の転送された操作の番号 */
        const uint32_t n = fs->rtag_n < 256u ? fs->rtag_n : 256u;
        for (uint32_t i = 0; i < n; i++) j->tags[i] = fs->rtags[(fs->rtag_n - n + i) % 256u];
        j->ntags = g_fs_test_no_jsbtag ? 0u : n;
    }
    fs->jsb_seq++;
    fs->jsb_slot ^= 1;
    const uint64_t blk = fs->jstart + (uint64_t)fs->jsb_slot;
    fs_bseal(fs, s_j, FS_MAGIC_JSB, blk, fs->jsb_seq, 0);
    io->kind = IO_JSB_WRITE;
    kpi_copy_in(fs_io_buf(fs, io), s_j, FS_BLOCK_LBAS, blk * FS_BLOCK_LBAS);
    if (fs_io_submit_write(fs, io, blk, 1) != BLK_OK) {
        fs_io_free(fs, io);
        fs->jsb_seq--;
        fs->jsb_slot ^= 1;
        return -1;
    }
    fs->ckpt_inflight++;
    return 0;
}

int fs_jsb_write_now(fs_t *fs, int clean) { return write_jsb(fs, clean); }

/* ほかのコアのジャーナルを空にした印(再生し終えた後。段階 12)。完了は再生の数(rp_pending)で待つ */
int fs_jsb_write_other(fs_t *fs, uint32_t set, int slot, uint64_t gen, uint64_t tail)
{
    uint8_t *s_j = fs->cr->sc_j;
    kmemset(s_j, 0, FS_BLOCK);
    fs_jsb_t *j = (fs_jsb_t *)(void *)s_j;
    j->fsid = fs->sbc.fsid;
    j->ctrl = set;
    j->clean = 1;
    j->stamp = fs_stamp_now(fs->sh);
    j->tail_txn = tail;
    const uint64_t blk = fs->sbc.jnl[set].start + (uint64_t)(slot & 1);
    fs_bseal(fs, s_j, FS_MAGIC_JSB, blk, gen, 0);
    fs_io_t *io = fs_io_alloc(fs, 1);
    if (io == NULL) return -1;
    io->kind = IO_REPLAY_WRITE;
    kpi_copy_in(fs_io_buf(fs, io), s_j, FS_BLOCK_LBAS, blk * FS_BLOCK_LBAS);
    if (fs_io_submit_write(fs, io, blk, 1) != BLK_OK) { fs_io_free(fs, io); return -1; }
    fs->rp_pending++;
    return 0;
}

static void ckpt_poll(fs_t *fs)
{
    if (fs->failed) return;
    switch (fs->ckpt_state) {
    case CK_IDLE:
        if (!fs->ckpt_req) return;
        fs->ckpt_state = CK_DRAIN;
        /* fallthrough */
    case CK_DRAIN: {
        const fs_txn_t *t = &fs->tx[fs->run];
        if (fs->committing >= 0 || t->handles || t->nblocks || t->nfree) return;   /* 確定を待つ */
        fs->ckpt_state = CK_WRITE;
        fs->use->dcur = fs->use->dh;
        fs->ckpt_err = 0;
        fs->ckpt_inflight = 0;
    }
        /* fallthrough */
    case CK_WRITE: {
        /* 1 回に 8 ブロック(PI を付けて写す分で 50 us に収める)。変えたブロックの列だけを辿る(前はキャッシュの全部を見て
         * いた。分け合うとほかの FS の分まで見ることになる。段階 17.1b)*/
        fs_use_t *u = fs->use;
        for (unsigned k = 0; u->dcur && k < 8u; k++) {
            const uint32_t i = u->dcur - 1u;
            fs_cb_t *c = &fs->cbs[i];
            if (c->state == CB_VALID) {
                if (write_home(fs, i) != 0) return;   /* 枠が空いたら続き */
                fs->st.ckpt_blocks++;
            }
            c->ckpt = 2;
            u->dcur = c->dnext;
        }
        if (u->dcur) return;
        fs->ckpt_state = CK_WAIT;
    }
        /* fallthrough */
    case CK_WAIT: {
        if (fs->ckpt_inflight) return;
        if (fs->ckpt_err) { fs->failed = 1; osal_log(OSAL_LOG_ERR, "fs: checkpoint の書きが失敗した\n"); }
        /* 印を消すのも区切る。書きを出した後に確定したもの(1 に戻っている)は残し、次の checkpoint で書く */
        fs_use_t *u = fs->use;
        for (unsigned k = 0; u->dh && fs->cbs[u->dh - 1u].ckpt == 2u; k++) {
            if (k >= FS_OWN_STEP) return;
            fs_cb_ckpt_off(fs, u->dh - 1u);
        }
    }
        if (write_jsb(fs, 0) != 0) return;
        fs->ckpt_state = CK_JSB_WAIT;
        return;
    case CK_JSB_WAIT:
        if (fs->ckpt_inflight) return;
        if (fs->ckpt_err) fs->failed = 1;
        fs->jhead = 0;
        fs_busy_release(fs, fs->committed_seq, 1);
        if (fs->multi) fs_node_ckpt_done(fs);   /* 解放したメタデータを使い回してよいかの見回り(段階 12)*/
        fs->ckpt_req = 0;
        fs->ckpt_state = CK_IDLE;
        fs->st.ckpts++;
        fs->ckpt_n++;
        fs->cr->rel_gen++;   /* 追い出せるブロックが増えた: 分け合って待っている FS も起こす */
        fs_wake(fs);
        return;
    default:
        return;
    }
}

/* 1 回に 1 つだけ進める(写す / 閉じる / checkpoint)。step の始めと終わりの 2 回呼ばれる */
void fs_jnl_poll(fs_t *fs)
{
    if (fs->nbusy) fs_busy_unmap_step(fs);
    if (fs->committing >= 0 && fs->tx[fs->committing].state == TX_COPYING) { commit_copy(fs); return; }
    fs_txn_t *t = &fs->tx[fs->run];
    if (fs->committing < 0 && t->handles == 0 && (t->nblocks || t->nfree) && !fs->failed) { commit_close(fs); return; }
    if (fs->committing < 0) ckpt_poll(fs);
}

/* ---- I/O の完了(ジャーナル・checkpoint・再生)---- */
#define s_replay_pending (fs->rp_pending)
#define s_replay_err (fs->rp_err)

void fs_jnl_io_done(fs_t *fs, fs_io_t *io, int status)
{
    const int kind = io->kind;
    if (kind == IO_REPLAY_HOME) {
        /* 本来の場所の頭の gen(= 最後に書いた写しの stamp)。読めない・頭が壊れている・メタデータでない = 0 */
        uint64_t g = 0;
        uint32_t bad;
        if (status == BLK_OK &&
            kpi_copy_out(fs->cr->sc_iotmp, fs_io_buf(fs, io), FS_BLOCK_LBAS, io->blkno * FS_BLOCK_LBAS, &bad) == KPI_OK &&
            fs_bcheck(fs, fs->cr->sc_iotmp, 0, io->blkno) == 0)
            g = ((const fs_hdr_t *)(void *)fs->cr->sc_iotmp)->gen;
        if (io->cb < FS_TXN_MAX_BLOCKS) fs->rp_home_gen[io->cb] = g;
    }
    if (kind == IO_YIELD_HOME && io->cb < fs->ncb) {
        fs_cb_t *c = &fs->cbs[io->cb];
        if (status != BLK_OK) { fs->failed = 1; fs->ckpt_err = 1; }
        if (c->yhome) c->yhome--;
        if (c->yhome == 0 && c->yredo) c->yredo = 0;   /* 書いた後に変わった: ckpt を残す(次の返す処理で書き直す)*/
        else if (c->yhome == 0 && c->txn == 0 && !c->in_commit && c->ckpt && status == BLK_OK) {
            fs_cb_ckpt_off(fs, io->cb);   /* 確定した中身が本来の場所に着いた(トークンを返す前の書き。段階 12)*/
        }
    }
    fs_io_free(fs, io);
    switch (kind) {
    case IO_JNL_WRITE:
        if (status != BLK_OK) { s_jw_err = 1; fs->failed = 1; }
        if (s_write_pending) s_write_pending--;
        if (s_write_pending == 0 && fs->committing >= 0 && fs->tx[fs->committing].state == TX_WRITING && fs->multi)
            fs_node_stop_point(fs, FS_SP_COPY);   /* 試験: 写しは書けたが、確定を知らせる前に止める(段階 12)*/
        if (s_write_pending == 0 && fs->committing >= 0 && fs->tx[fs->committing].state == TX_WRITING)
            commit_done(fs, s_jw_err == 0);
        break;
    case IO_HOME_WRITE:
    case IO_JSB_WRITE:
        if (status != BLK_OK) { fs->ckpt_err = 1; fs->failed = 1; }
        if (fs->ckpt_inflight) fs->ckpt_inflight--;
        break;
    case IO_REPLAY_READ:
    case IO_REPLAY_WRITE:
        if (status != BLK_OK) s_replay_err = 1;
        if (s_replay_pending) s_replay_pending--;
        break;
    case IO_REPLAY_HOME:
        if (s_replay_pending) s_replay_pending--;
        break;
    default:
        break;
    }
    fs_wake(fs);
}

/* ---- 再生(mount の中。fs_ops.c の mount の操作から 1 step ずつ呼ぶ)----
 * op->p.state: 0 = jsb を読む、1 = jsb を見る、2 = 記述子を読む、3 = 記述子を見る、4 = 写しと確定を読む、
 *              5 = 確かめる(16 ブロックずつ)、6 = 本来の場所の頭を読む、7 = 読み終わりを待つ、8 = 本来の場所へ書く、
 *              9 = 書き終わりを待つ、10 = 終わり、11 = ほかのコアのジャーナルを空にした印を書き終わるのを待つ
 * 版 2(段階 12): 同じブロックの写しが複数のコアのジャーナルにありうるので、写しの stamp(頭の gen)が本来の場所の
 * 頭の gen より古ければ書かない(新しい写しを先に再生した・確定の後に本来の場所へ書いた)。fs->replay_set のものを再生する。*/
enum { RP_JSB_READ = 0, RP_JSB_CHECK, RP_DESC_READ, RP_DESC_CHECK, RP_BODY_READ, RP_VERIFY, RP_HOME_READ, RP_HOME_WAIT,
       RP_APPLY, RP_APPLY_WAIT, RP_END, RP_RESET_WAIT, RP_BODY_SUB };

/* 0 = 全部出した(誤りは s_replay_err)、1 = 枠が無い・断られた(次の step で続きから)。前は途中で出せないと -1 を返し、本文の読みでは
 * それを「ジャーナルの終わり」としていた: 確定した txn を捨て、出した読みが残ったまま組み立ての場所をほかの FS へ渡した
 * (FS 256 個を一度に引き継ぐと枠が足りなくなって踏んだ。段階 17.1e)*/
int g_fs_test_replay_short;   /* 試験: 読みを 3 回に 2 回、枠が無いことにする */
static uint32_t s_test_n;
static int replay_read(fs_t *fs, uint64_t blk, uint32_t slot, uint32_t n)
{
    while (fs->rp_sub < n) {
        const uint32_t off = fs->rp_sub;
        const uint32_t m = n - off < 256u ? n - off : 256u;
        if (g_fs_test_replay_short && ++s_test_n % 3u) return 1;
        fs_io_t *io = fs_io_alloc(fs, 0);
        if (io == NULL) return 1;
        io->kind = IO_REPLAY_READ;
        io->dst = jslot(fs, slot + off);
        const int rc = fs_io_submit_read(fs, io, blk + off, m);
        if (rc != BLK_OK) {
            fs_io_free(fs, io);
            if (rc == BLK_EBUSY) return 1;
            s_replay_err = 1;   /* 出した分の完了を待ってから誤りにする */
            break;
        }
        s_replay_pending++;
        fs->rp_sub += m;
    }
    fs->rp_sub = 0;
    return 0;
}

/* 520 の形の 1 ブロックを 4,096 へ外して頭を見る */
static int slot_block(fs_t *fs, uint32_t slot, uint64_t blk, uint32_t magic, uint8_t *out)
{
    uint32_t bad;
    if (kpi_copy_out(out, jslot(fs, slot), FS_BLOCK_LBAS, blk * FS_BLOCK_LBAS, &bad) != KPI_OK) return -1;
    return fs_bcheck(fs, out, magic, blk) ? -1 : 0;
}

int fs_replay_step(fs_t *fs, vfs_op_t *op)
{
    uint8_t *s_tmp = fs->cr->sc_tmp;
    const int own = fs->replay_set == fs->set;   /* 自分のジャーナル(続けて使う)*/
    if (fs_jbuf_get(fs) != 0) return 0;   /* 再生はジャーナルの組み立ての場所に読む(段階 17.1b: 空くまで待つ)*/
    vfs_op_priv_t *p = &op->p;   /* a = 期待する txn、b = ログの位置、c = 数、d = 確かめた / 書いた位置、e = CRC */
    switch (p->state) {
    case RP_JSB_READ:
        if (fs->rp_sub == 0) s_replay_pending = s_replay_err = 0;
        if (replay_read(fs, rjstart(fs), 0, 2) != 0) return 0;
        p->state = RP_JSB_CHECK;
        return 0;
    case RP_JSB_CHECK: {
        if (s_replay_pending) return 0;
        if (s_replay_err) return -VFS_EIO;
        uint64_t best_gen = 0, tail = 0;
        int found = 0;
        int slot = 0;
        for (int s = 0; s < 2; s++) {
            if (slot_block(fs, (uint32_t)s, rjstart(fs) + (uint64_t)s, FS_MAGIC_JSB, s_tmp) != 0) continue;
            const fs_jsb_t *j = (const fs_jsb_t *)(void *)s_tmp;
            if (j->fsid != fs->sbc.fsid) continue;
            if (j->stamp > fs->replay_stamp) fs->replay_stamp = j->stamp;
            if (!found || j->h.gen > best_gen) {
                best_gen = j->h.gen; tail = j->tail_txn; slot = s; found = 1;
                fs->rp_nftags = 0;   /* 段階 13.4: jsb に残した転送された操作の番号(下で集める)*/
                const uint32_t nt = j->ntags < 256u ? j->ntags : 256u;   /* 新しいほうの FS_TXN_TAGS 個(並びは古い順)*/
                for (uint32_t i = nt > FS_TXN_TAGS ? nt - FS_TXN_TAGS : 0u; i < nt; i++) fs->rp_ftags[fs->rp_nftags++] = j->tags[i];
            }
        }
        if (fs->rp_nftags && g_fs_replay_verbose)
            osal_log(OSAL_LOG_INFO, "fs%d: ジャーナル %u のスーパーブロックから転送された操作の番号 %u 個(次の txn %llu)\n",
                     fs->node, fs->replay_set, fs->rp_nftags, (unsigned long long)tail);
        for (uint32_t i = 0; i < fs->rp_nftags; i++) fs->fwd_done[fs->fwd_done_n++ % FS_FWD_DONE] = fs->rp_ftags[i];
        p->c = fs->rp_nftags;       /* 0 なら、再生するものが無いときに印を書かなくてよい */
        fs->rp_nftags = 0;
        if (!found) {
            osal_log(OSAL_LOG_ERR, "fs: ジャーナル %u のスーパーブロックが 2 枠とも読めない\n", fs->replay_set);
            return -VFS_EIO;
        }
        if (own) { fs->jsb_seq = best_gen; fs->jsb_slot = slot; }
        p->f = best_gen;            /* ほかのコアのジャーナル: 空にした印を書くときの番号 */
        p->g = (uint64_t)slot;
        p->a = tail;
        p->b = 0;
        p->state = RP_DESC_READ;
        return 0;
    }
    case RP_DESC_READ:
        if (p->b + 2u > rjlen(fs)) { p->state = RP_END; return 0; }
        if (replay_read(fs, rjblk(fs, (uint32_t)p->b), 0, 1) != 0) return 0;
        p->state = RP_DESC_CHECK;
        return 0;
    case RP_DESC_CHECK: {
        if (s_replay_pending) return 0;
        const uint64_t blk = rjblk(fs, (uint32_t)p->b);
        if (s_replay_err) return -VFS_EIO;   /* 読めないのは終わりではない: 確定した txn を黙って捨てない */
        if (slot_block(fs, 0, blk, FS_MAGIC_JDESC, s_tmp) != 0) {
            if (g_fs_replay_verbose) osal_log(OSAL_LOG_INFO, "fs%d: ジャーナル %u は位置 %llu で終わり(記述子が読めない、次の txn %llu)\n",
                                              fs->node, fs->replay_set, (unsigned long long)p->b, (unsigned long long)p->a);
            p->state = RP_END;
            return 0;
        }
        const fs_jdesc_t *d = (const fs_jdesc_t *)(void *)s_tmp;
        if (d->fsid != fs->sbc.fsid || d->txn != p->a || d->h.gen != p->a || d->count == 0 ||
            d->count > FS_TXN_MAX_BLOCKS || p->b + d->count + 2u > rjlen(fs)) {
            if (g_fs_replay_verbose) osal_log(OSAL_LOG_INFO, "fs%d: ジャーナル %u は位置 %llu で終わり(txn %llu、期待 %llu)\n", fs->node,
                                              fs->replay_set, (unsigned long long)p->b, (unsigned long long)d->txn, (unsigned long long)p->a);
            p->state = RP_END;
            return 0;
        }
        p->c = d->count;
        p->e = osal_crc32c(0xFFFFFFFFu, s_tmp, FS_BLOCK);
        if (d->stamp > fs->replay_stamp) fs->replay_stamp = d->stamp;
        uint64_t *s_targets = fs->rp_targets;
        for (uint32_t i = 0; i < d->count; i++) s_targets[i] = d->target[i];
        fs->rp_nftags = 0;   /* 段階 13.4: 転送された操作の番号(確定を確かめてから集める)*/
        if ((d->target[FS_JDESC_MAX - 1u] >> 32) == FS_JDESC_TAGS_MAGIC) {
            const uint32_t nt = (uint32_t)d->target[FS_JDESC_MAX - 1u];
            for (uint32_t i = 0; i < nt && i < FS_TXN_TAGS; i++) fs->rp_ftags[fs->rp_nftags++] = d->target[FS_TXN_MAX_BLOCKS + i];
        }
        op->buf = s_targets;
        p->state = RP_BODY_SUB;
        return 0;
    }
    case RP_BODY_SUB:
        if (replay_read(fs, rjblk(fs, (uint32_t)p->b) + 1u, 1, (uint32_t)p->c + 1u) != 0) return 0;
        p->state = RP_BODY_READ;
        return 0;
    case RP_BODY_READ:
        if (s_replay_pending) return 0;
        if (s_replay_err) return -VFS_EIO;
        p->d = 0;
        p->state = RP_VERIFY;
        return 0;
    case RP_VERIFY: {
        const uint64_t blk = rjblk(fs, (uint32_t)p->b);
        unsigned k = 0;
        while (p->d < p->c && k < 8u) {
            uint32_t bad;
            const uint32_t i = (uint32_t)p->d;
            if (kpi_copy_out(s_tmp, jslot(fs, i + 1u), FS_BLOCK_LBAS, (blk + 1u + i) * FS_BLOCK_LBAS, &bad) != KPI_OK) {
                p->state = RP_END;
                return 0;
            }
            p->e = osal_crc32c((uint32_t)p->e, s_tmp, FS_BLOCK);
            p->d++;
            k++;
        }
        if (p->d < p->c) return 0;
        const uint64_t cblk = blk + 1u + p->c;
        if (slot_block(fs, (uint32_t)p->c + 1u, cblk, FS_MAGIC_JCOMMIT, s_tmp) != 0) { p->state = RP_END; return 0; }
        const fs_jcommit_t *cm = (const fs_jcommit_t *)(void *)s_tmp;
        if (cm->fsid != fs->sbc.fsid || cm->txn != p->a || cm->count != p->c || cm->data_crc != ~(uint32_t)p->e) {
            p->state = RP_END;   /* 書きかけの txn(確定していない)*/
            return 0;
        }
        if (fs->rdonly) {
            /* 読み出し専用(スナップショット)は書けない: 確定した txn が残っている = freeze せずに取った像(段階 7)*/
            fs->need_replay = 1;
            osal_log(OSAL_LOG_WARN, "fs: 読み出し専用で mount しようとした像に再生の要る txn %llu がある\n", (unsigned long long)p->a);
            return -VFS_EROFS;
        }
        for (uint32_t i = 0; i < fs->rp_nftags; i++) fs->fwd_done[fs->fwd_done_n++ % FS_FWD_DONE] = fs->rp_ftags[i];   /* 段階 13.4 */
        fs->rp_nftags = 0;
        p->d = 0;
        p->state = RP_HOME_READ;
        return 0;
    }
    case RP_HOME_READ: {
        /* 本来の場所の頭を読む(写しより新しい中身がもう書かれていないか。版 2)*/
        const uint64_t *tg = (const uint64_t *)op->buf;
        unsigned k = 0;
        while (p->d < p->c && k < 16u) {
            const uint32_t i = (uint32_t)p->d;
            fs_io_t *io = fs_io_alloc(fs, 1);
            if (io == NULL) return 0;
            io->kind = IO_REPLAY_HOME;
            io->cb = i;
            fs->rp_home_gen[i] = 0;
            const int rc = fs_io_submit_read(fs, io, tg[i], 1);
            if (rc != BLK_OK) { fs_io_free(fs, io); if (rc == BLK_EBUSY) return 0; s_replay_err = 1; break; }
            s_replay_pending++;
            p->d++;
            k++;
        }
        if (p->d < p->c && !s_replay_err) return 0;
        p->state = RP_HOME_WAIT;
        return 0;
    }
    case RP_HOME_WAIT:
        if (s_replay_pending) return 0;
        if (s_replay_err) return -VFS_EIO;
        p->d = 0;
        p->state = RP_APPLY;
        return 0;
    case RP_APPLY: {
        const uint64_t blk = rjblk(fs, (uint32_t)p->b);
        const uint64_t *tg = (const uint64_t *)op->buf;
        unsigned k = 0;
        while (p->d < p->c && k < 8u) {
            const uint32_t i = (uint32_t)p->d;
            const uint64_t target = tg[i];
            uint8_t *s = jslot(fs, i + 1u);
            uint32_t bad;
            if (kpi_copy_out(s_tmp, s, FS_BLOCK_LBAS, (blk + 1u + i) * FS_BLOCK_LBAS, &bad) != KPI_OK) s_replay_err = 1;   /* 確かめた後に変わった */
            if (s_replay_err) break;
            const uint64_t cstamp = ((const fs_hdr_t *)(void *)s_tmp)->gen;
            if (cstamp > fs->replay_stamp) fs->replay_stamp = cstamp;
            if (fs->rp_home_gen[i] > cstamp) {
                fs->st.replay_skips++;   /* 本来の場所のほうが新しい(ほかのコアの後の写し・確定の後の書き)*/
                p->d++;
                k++;
                continue;
            }
            /* 枠を先に取り、書く中身は枠に作る。前は読んだ場所(jslot)の PI をその場で書き換えてから枠を取っていて、取れずにやり直すと
             * PI が合わず、作業用の領域に残っていた別の中身(ほかの FS のジャーナルのブロックなど)を、本来の場所へ正しい PI を付けて
             * 書いた(FS 256 個の引き継ぎで踏んだ。段階 17.1e)*/
            if (g_fs_test_replay_short && ++s_test_n % 3u) return 0;
            fs_io_t *io = fs_io_alloc(fs, 1), *io2 = NULL;
            if (io == NULL) return 0;
            if (target == 0 && (io2 = fs_io_alloc(fs, 1)) == NULL) { fs_io_free(fs, io); return 0; }
            io->kind = IO_REPLAY_WRITE;
            kpi_copy_in(fs_io_buf(fs, io), s_tmp, FS_BLOCK_LBAS, target * FS_BLOCK_LBAS);   /* PI の ref を本来の場所の LBA に */
            int rc = fs_io_submit_write(fs, io, target, 1);
            if (rc != BLK_OK) fs_io_free(fs, io); else s_replay_pending++;
            if (io2 != NULL) {
                /* SB の控え(ブロック 4,095)も */
                const fs_hdr_t *h = (const fs_hdr_t *)(void *)s_tmp;
                fs_bseal(fs, s_tmp, FS_MAGIC_SB, (uint64_t)FS_SB2_BLK, h->gen, 0);
                io2->kind = IO_REPLAY_WRITE;
                kpi_copy_in(fs_io_buf(fs, io2), s_tmp, FS_BLOCK_LBAS, ((uint64_t)FS_SB2_BLK) * FS_BLOCK_LBAS);
                if (rc == BLK_OK) rc = fs_io_submit_write(fs, io2, (uint64_t)FS_SB2_BLK, 1); else { fs_io_free(fs, io2); io2 = NULL; }
                if (io2 != NULL && rc != BLK_OK) fs_io_free(fs, io2); else if (io2 != NULL) s_replay_pending++;
            }
            if (rc == BLK_EBUSY) return 0;   /* このブロックを初めから(同じ中身を 2 度書いてもよい)*/
            if (rc != BLK_OK) { s_replay_err = 1; break; }
            fs->st.replay_blocks++;
            p->d++;
            k++;
        }
        if (p->d < p->c && !s_replay_err) return 0;
        p->state = RP_APPLY_WAIT;
        return 0;
    }
    case RP_APPLY_WAIT:
        if (s_replay_pending) return 0;
        if (s_replay_err) return -VFS_EIO;
        fs->st.replay_txns++;
        if (g_fs_replay_verbose)
            osal_log(OSAL_LOG_INFO, "fs%d: ジャーナル %u の txn %llu を再生(%llu ブロック、位置 %llu、累計の飛ばし %llu)\n", fs->node,
                     fs->replay_set, (unsigned long long)p->a, (unsigned long long)p->c, (unsigned long long)p->b,
                     (unsigned long long)fs->st.replay_skips);
        p->a++;
        p->b += p->c + 2u;
        p->state = RP_DESC_READ;
        return 0;
    case RP_END:
        if (s_replay_pending) return 0;
        if (own) {
            fs->st.replay_sets += p->b != 0;
            fs->txn_seq = p->a;
            fs->committed_seq = p->a ? p->a - 1u : 0;
            return 1;
        }
        /* ほかのコアのジャーナル: 再生し終えたので空にする(次に使うコアは tail から始める)*/
        if (fs->rdonly || (p->b == 0 && p->c == 0)) return 1;   /* 初めから空: 書かない(組が 64 あるので、使っていない分の書きを省く)*/
        if (fs_jsb_write_other(fs, fs->replay_set, (int)(p->g ^ 1u), p->f + 1u, p->a) != 0) return 0;
        fs->st.replay_sets += p->b != 0;
        p->state = RP_RESET_WAIT;
        return 0;
    case RP_RESET_WAIT:
        if (s_replay_pending) return 0;
        if (s_replay_err) return -VFS_EIO;
        return 1;
    default:
        return -VFS_EIO;
    }
}
