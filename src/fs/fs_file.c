/*=================================================================
 * ファイルの中身: READ / WRITE / ALLOCATE / 切り詰め / orphan の解放(段階 2)。
 *
 * どれも何 step にも跨がるので inode の錠を持つ。1 回に扱うのは FS_CHUNK_BLOCKS ブロックの「区間」1 つ:
 *   区間の種類: 書いてある(上書き)/ 未書き込み(書いたら書いてあるに変える)/ 穴(割り当てる)
 * WRITE は ordered: 区間の割り当て・extent の変更(メタデータ)を txn に入れ、**handle を持ったまま**データを書き、
 * 書き終わってから handle を返す(txn はその後でしか閉じない = メタデータの確定はデータの後)。
 * 部分のブロック(先頭・末尾)は、書いてあるブロックなら読んで混ぜ、穴・未書き込みなら 0 で埋める。
 * 最後に大きさ・mtime・change を変えて、確定を待って答える(D3: いつも FILE_SYNC)。
 * ===============================================================*/
#include "fs_int.h"

#define SLOT_BYTES (FS_BLOCK_LBAS * KPI_STRIDE)
#define FS_MAX_FILE_BYTES (1ull << 44)

enum { W_NONE = 0, W_EVENT = 1, W_COMMIT = 2, W_IO = 3, W_PAR = 4, W_IOQ = 5 };
enum { SEG_WRITTEN = 1, SEG_UNWRITTEN = 2, SEG_HOLE = 3 };

#define WAIT_EVENT(fs, op) do { (op)->p.wait = W_EVENT; (op)->p.wait_gen = (fs)->event_gen; (op)->p.why = 100000u + __LINE__; return 0; } while (0)
#define WAIT_IO(op) do { (op)->p.wait = W_IO; return 0; } while (0)
#define WAIT_IOQ(op) do { (op)->p.wait = W_IOQ; return 0; } while (0)

/* 1 つの READ / WRITE の中で同時に出す区間(FS_CHUNK_BLOCKS ブロック)の I/O の数(段階 10、READ / WRITE の上限を上げたときに試した。
 * `iodepth <n>` で変える)。*/
uint32_t g_fs_io_depth = 1u;   /* 既定は 1: 16 では NFS の 1 MiB 読みが 2.7 → 2.0 GB/s に落ち、4 でも書きが 3 % 速いだけで FS の step の 50 us 超えが増えた */
#define TRY(fs, op, x) do { const int _r = (x); if (_r == FS_MISS) WAIT_EVENT(fs, op); \
                            if (_r < 0) { (op)->status = -_r; return 1; } } while (0)
#define FAIL(op, e) do { (op)->status = (e); return 1; } while (0)
/* WRITE の区間の中の TRY: 待たずに出した上書きの書き込みが残っていれば、誤りを覚えて全部待ってから答える(段階 10)*/
#define TRYW(fs, op, x) do { const int _r = (x); if (_r == FS_MISS) WAIT_EVENT(fs, op); \
                             if (_r < 0) { if ((op)->p.io_pending) { (op)->p.io_err = -_r; WAIT_IO(op); } \
                                           (op)->status = -_r; return 1; } } while (0)

static int iget_fh(fs_t *fs, const vfs_fh_t *fh, fs_inode_t **ip, uint32_t *cb, vfs_op_t *op)
{
    if (fh->fsid != fs->sbc.fsid) return -VFS_ESTALE;
    const int r = fs_iget(fs, fh->ino, ip, cb, op);
    if (r < 0) return r;
    if ((*ip)->gen != fh->gen || fs_nlink_of(fs, *ip) == 0) return -VFS_ESTALE;
    return 0;
}

/* ---- I/O の完了 ---- */
void fs_file_io_done(fs_t *fs, fs_io_t *io, int status)
{
    vfs_op_t *op = io->op;
    uint8_t *s_tmp = fs->cr->sc_iotmp;   /* 段階 12: ノードごと */
    if (status != BLK_OK) {
        op->p.io_err = VFS_EIO;
        if (io->kind == IO_DATA_WRITE) fs->failed = 1;   /* 書き込みが途中で止まった = コントローラが落ちたのと同じ */
    } else if (io->kind == IO_DATA_READ) {
        const uint8_t *src = io->nslots ? fs_io_buf(fs, io) : io->dst;
        for (uint32_t i = 0; i < io->dst_len; i++) {   /* dst_len = ブロック数 */
            uint32_t bad;
            if (io->nslots) {
                /* ブロック全体が READ の範囲に入るなら、照合しながら PI を飛ばして利用者の buf(NFS の応答)へ直に写す
                 * (5.6。段階 3 で中間の写しを 1 回減らした)*/
                const uint64_t bs = io->file_off + (uint64_t)i * FS_BLOCK;
                if (bs >= op->p.f && bs + FS_BLOCK <= op->p.g) {
                    if (kpi_copy_out((uint8_t *)op->buf + (bs - op->off), src + (size_t)i * SLOT_BYTES, FS_BLOCK_LBAS,
                                     (io->blkno + i) * FS_BLOCK_LBAS, &bad) != KPI_OK) {
                        fs->st.pi_err++;
                        op->p.io_err = VFS_EIO;
                        osal_log(OSAL_LOG_WARN, "fs: データのブロック %llu の PI が合わない\n", (unsigned long long)(io->blkno + i));
                        break;
                    }
                    continue;
                }
            }
            if (kpi_copy_out(s_tmp, src + (size_t)i * SLOT_BYTES, FS_BLOCK_LBAS, (io->blkno + i) * FS_BLOCK_LBAS, &bad) != KPI_OK) {
                fs->st.pi_err++;
                op->p.io_err = VFS_EIO;
                osal_log(OSAL_LOG_WARN, "fs: データのブロック %llu の PI が合わない\n", (unsigned long long)(io->blkno + i));
                break;
            }
            if (io->nslots == 0) continue;   /* 読んで混ぜる用: 枠の中に残す(照合だけ)*/
            /* 利用者の buf へ: このブロックのファイルの中の範囲と、READ の範囲 [op->p.f, op->p.g) の重なり */
            const uint64_t bs = io->file_off + (uint64_t)i * FS_BLOCK;
            uint64_t lo = bs > op->p.f ? bs : op->p.f;
            uint64_t hi = bs + FS_BLOCK < op->p.g ? bs + FS_BLOCK : op->p.g;
            if (lo < hi) kmemcpy((uint8_t *)op->buf + (lo - op->off), s_tmp + (lo - bs), (size_t)(hi - lo));
        }
        fs->st.data_read_blocks += io->dst_len;
        fs->st.data_read_ios++;
    } else {
        fs->st.data_write_blocks += io->dst_len;
        fs->st.data_write_ios++;
    }
    if (op->p.io_pending) op->p.io_pending--;
    if (io != (fs_io_t *)op->p.iop) fs_io_free(fs, io);
    fs_wake(fs);
}

/* ---- extent を引く ---- */
typedef struct {
    int      kind;
    uint64_t fb, n;      /* 区間(ファイルの中のブロック)*/
    uint64_t pblk;       /* SEG_WRITTEN / SEG_UNWRITTEN の置き場 */
    fs_key_t ekey;       /* その extent の key */
    fs_ext_t ext;
    int      have_prev;  /* 穴: 直前の extent(つなげられるか見る)*/
    fs_key_t pkey;
    fs_ext_t pext;
} seg_t;

uint32_t g_fs_seg_merge = 1u;   /* 0 = 続いた書いてある extent をまとめない(`segmerge 0`)*/

/* fb から始まる区間(最大 maxn)を調べる。0 / FS_MISS / 負 */
static int seg_find(fs_t *fs, fs_bt_t *bt, uint64_t fb, uint64_t maxn, seg_t *s, vfs_op_t *op)
{
    fs_cur_t c;
    (void)fs;
    kmemset(s, 0, sizeof(*s));
    s->fb = fb;
    const fs_key_t k = fb;
    int r = fs_bt_floor(bt, k, &c, op);
    if (r < 0) return r;
    if (r == 1) {
        const fs_key_t ek = fs_bt_key(bt, &c);
        const fs_ext_t *e = (const fs_ext_t *)fs_bt_val(bt, &c);
        if (fb < ek + e->len) {
            s->kind = (e->flags & FS_EXT_UNWRITTEN) ? SEG_UNWRITTEN : SEG_WRITTEN;
            s->ekey = ek;
            s->ext = *e;
            s->pblk = e->pblk + (fb - ek);
            const uint64_t left = ek + e->len - fb;
            s->n = left < maxn ? left : maxn;
            /* 区切り J: 書いてある extent の後ろに、論理でも置き場でも続いた書いてある extent があれば 1 つの区間にまとめる
             * (未書き込みの extent に 4 KiB ずつ書くと extent が細かく割れ、大きい READ / WRITE が 1〜2 ブロックずつの I/O に
             * なっていた)。続きの節を読む必要があるときはまとめない(待たない)*/
            if (s->kind == SEG_WRITTEN && g_fs_seg_merge) {
                uint64_t lend = ek + e->len, pend = e->pblk + e->len;
                while (s->n < maxn && fs_bt_next(bt, &c, op) == 1) {
                    const fs_key_t nk = fs_bt_key(bt, &c);
                    const fs_ext_t *ne = (const fs_ext_t *)fs_bt_val(bt, &c);
                    if (nk != lend || ne->pblk != pend || (ne->flags & FS_EXT_UNWRITTEN)) break;
                    lend += ne->len;
                    pend += ne->len;
                    s->n = lend - fb < maxn ? lend - fb : maxn;
                }
            }
            return 0;
        }
        s->have_prev = 1;
        s->pkey = ek;
        s->pext = *e;
        r = fs_bt_next(bt, &c, op);
        if (r < 0) return r;
    } else {
        r = fs_bt_seek(bt, k, &c, op);
        if (r < 0) return r;
    }
    s->kind = SEG_HOLE;
    uint64_t n = maxn;
    if (r == 1) {
        const fs_key_t nk = fs_bt_key(bt, &c);
        if (nk - fb < n) n = nk - fb;
    }
    s->n = n;
    return 0;
}

/* 未書き込みの extent の [a, a+n) を書いてあるに変える(左・真ん中・右に分ける)*/
static int ext_convert(fs_t *fs, fs_bt_t *bt, const seg_t *s, vfs_op_t *op)
{
    const uint64_t k = s->ekey, L = s->ext.len, a = s->fb, n = s->n;
    fs_cur_t c;
    if (fs_bt_lookup(bt, s->ekey, &c, op) != 1) return -VFS_EIO;
    fs_dirty(fs, fs_bt_val_cb(&c));
    fs_ext_t *e = (fs_ext_t *)fs_bt_val(bt, &c);
    fs_ext_t mid = { s->ext.pblk + (a - k), (uint32_t)n, 0 };
    fs_ext_t right = { s->ext.pblk + (a + n - k), (uint32_t)(k + L - (a + n)), FS_EXT_UNWRITTEN };
    int r = 0;
    if (a > k) {
        e->len = (uint32_t)(a - k);   /* 左はそのまま未書き込み */
        const fs_key_t mk = a;
        r = fs_bt_insert(bt, mk, &mid, op);
    } else {
        *e = mid;
    }
    if (r == 0 && a + n < k + L) {
        const fs_key_t rk = a + n;
        r = fs_bt_insert(bt, rk, &right, op);
    }
    return r;
}

/* 穴 [fb, fb+n) を割り当てて extent を入れる(直前の extent に続けられれば伸ばす)。*got に取れた数 */
static int ext_fill_hole(fs_t *fs, fs_bt_t *bt, fs_inode_t *ip, uint32_t icb, const seg_t *s, uint32_t flags,
                         uint64_t *pblk, uint32_t *got, vfs_op_t *op)
{
    const uint64_t goal = s->have_prev ? s->pext.pblk + s->pext.len + (s->fb - (s->pkey + s->pext.len)) : 0;
    if (fs_alloc_data(fs, goal, (uint32_t)s->n, pblk, got) != 0) return -VFS_ENOSPC;
    fs_dirty(fs, icb);
    ip->blocks += *got;
    if (s->have_prev && !(s->pext.flags & FS_EXT_UNWRITTEN) == !(flags & FS_EXT_UNWRITTEN) &&
        s->pkey + s->pext.len == s->fb && s->pext.pblk + s->pext.len == *pblk &&
        s->pext.len + *got <= FS_EXT_MAXLEN) {
        fs_cur_t c;
        if (fs_bt_lookup(bt, s->pkey, &c, op) != 1) return -VFS_EIO;
        fs_dirty(fs, fs_bt_val_cb(&c));
        ((fs_ext_t *)fs_bt_val(bt, &c))->len += *got;
        return 0;
    }
    const fs_ext_t ne = { *pblk, *got, flags };
    const fs_key_t nk = s->fb;
    return fs_bt_insert(bt, nk, &ne, op);
}

/* ---- READ ---- */
enum { RD_START = 0, RD_LOOP, RD_WAIT, RD_DONE };

static int do_read(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t icb;
    vfs_op_priv_t *p = &op->p;
    switch (p->state) {
    case RD_START: {
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        if (ip->type == FS_IT_DIR) FAIL(op, VFS_EISDIR);
        if (ip->type != FS_IT_REG) FAIL(op, VFS_EINVAL);
        if (op->len > VFS_MAX_IO) FAIL(op, VFS_EINVAL);
        /* knfsd: 持ち主はいつも読める、x だけでも読める */
        if (!fs_cred_root(op->cred) && op->cred->uid != ip->uid) {
            int m = fs_may(fs, op->cred, ip, 4);
            if (m == -VFS_EACCES) m = fs_may(fs, op->cred, ip, 1);
            TRY(fs, op, m);
        }
        /* 区切り J: 読む範囲のブロックだけを錠に(READ どうしはぶつからない)*/
        TRY(fs, op, fs_lock_range(fs, op, ip->ino, op->off / FS_BLOCK, (op->off + op->len + FS_BLOCK - 1u) / FS_BLOCK, 0));
        (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_READ, op);
        const uint64_t end = op->off + op->len < ip->size ? op->off + op->len : ip->size;
        p->f = op->off;
        p->g = end > op->off ? end : op->off;
        p->pos = p->f;
        p->io_pending = 0;
        p->io_err = 0;
        p->iop = NULL;
        p->state = RD_LOOP;
    }
        /* fallthrough */
    case RD_LOOP: {
        /* 区間の読みを待たずに g_fs_io_depth 個まで出す。全部出したら(または誤り)RD_WAIT で残りを待つ。
         * 誤りで止めるときも、出した読みが op->buf へ写し終えるまで待ってから答える */
        if (p->pos >= p->g || p->io_err) { p->state = RD_WAIT; return 0; }
        if (p->io_pending >= g_fs_io_depth) WAIT_IOQ(op);
        {
            const int r = iget_fh(fs, &op->fh, &ip, &icb, op);
            if (r == FS_MISS) WAIT_EVENT(fs, op);
            if (r < 0) { p->io_err = -r; p->state = RD_WAIT; return 0; }
        }
        fs_bt_t bt;
        fs_extent_bt(fs, &bt, ip, icb);
        const uint64_t fb = p->pos / FS_BLOCK;
        const uint64_t lb = (p->g - 1u) / FS_BLOCK;
        uint64_t left = lb - fb + 1u;
        if (left > FS_CHUNK_BLOCKS) left = FS_CHUNK_BLOCKS;
        seg_t s;
        {
            const int r = seg_find(fs, &bt, fb, left, &s, op);
            if (r == FS_MISS) WAIT_EVENT(fs, op);
            if (r < 0) { p->io_err = -r; p->state = RD_WAIT; return 0; }
        }
        const uint64_t seg_end = (fb + s.n) * FS_BLOCK < p->g ? (fb + s.n) * FS_BLOCK : p->g;
        if (s.kind != SEG_WRITTEN) {
            /* 穴・未書き込み: 0 */
            kmemset((uint8_t *)op->buf + (p->pos - op->off), 0, (size_t)(seg_end - p->pos));
            p->pos = seg_end;
            return 0;   /* 次の区間(同じ step でもう 1 回呼ばれる)*/
        }
        fs_io_t *io = fs_io_alloc(fs, (uint32_t)s.n);
        if (io == NULL) WAIT_EVENT(fs, op);
        io->kind = IO_DATA_READ;
        io->op = op;
        io->file_off = fb * FS_BLOCK;
        io->dst_len = (uint32_t)s.n;
        p->io_pending++;
        if (fs_io_submit_read(fs, io, s.pblk, (uint32_t)s.n) != BLK_OK) {
            fs_io_free(fs, io);
            p->io_pending--;
            WAIT_EVENT(fs, op);
        }
        p->pos = seg_end;
        return 0;   /* 次の区間(同じ step でもう 1 回呼ばれる)*/
    }
    case RD_WAIT:
        if (p->io_pending) WAIT_IO(op);
        if (p->io_err) FAIL(op, p->io_err);
        p->state = RD_DONE;
        return 0;
    case RD_DONE:
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        op->count = p->g - p->f;
        op->eof = p->g >= ip->size;
        fs_attr_of(fs, ip, &op->attr);
        FAIL(op, VFS_OK);
    default:
        FAIL(op, VFS_EIO);
    }
}

/* ---- WRITE / ALLOCATE ---- */

/* WRITE のデータ(区切り O): 受信のリングの端で折り返した要求は、[0, split) が buf、[split, len) が buf2 の 2 片で来る。
 * wr_cross = データの doff から n バイトが 2 片をまたぐか。wr_src = そこが続いて見えるアドレス(またぐなら tmp へ集める)*/
static inline int wr_cross(const vfs_op_t *op, uint64_t doff, uint32_t n)
{
    return op->buf2 != NULL && doff < op->split && doff + n > op->split;
}

static const uint8_t *wr_src(const vfs_op_t *op, uint64_t doff, uint32_t n, uint8_t *tmp)
{
    if (op->buf2 == NULL || doff + n <= op->split) return (const uint8_t *)op->buf + doff;
    if (doff >= op->split) return (const uint8_t *)op->buf2 + (doff - op->split);
    const uint32_t a = (uint32_t)(op->split - doff);
    kmemcpy(tmp, (const uint8_t *)op->buf + doff, a);
    kmemcpy(tmp + a, op->buf2, n - a);
    return tmp;
}
enum { WR_START = 0, WR_SEG, WR_RMW_WAIT, WR_FILL, WR_FILL_WAIT, WR_DATA_WAIT, WR_META, WR_DONE, WR_RELOCK };
/* 切り詰め(SETATTR の大きさ)と穴あけの段 */
enum { TR_START = 0, TR_ZERO_READ, TR_ZERO_WAIT, TR_ZERO_WWAIT, TR_FREE, TR_META, TR_RELOCK };
enum { PH_START = 0, PH_HEAD, PH_ZWAIT, PH_ZWWAIT, PH_TAIL, PH_FREE, PH_META, PH_RELOCK };

/* 段階 12: 途中の WRITE・READ・切り詰め・穴あけの錠を外させてよいか(fs_node.c の lock_backoff)。WRITE は、txn を開いておらず、出した書き込みも残っていない
 * ときだけ外す: 区間の頭(WR_SEG)か、データを書き終えて大きさ・時刻を変える前(WR_META の入口で inode のトークンを待つ)。
 * WR_RELOCK で錠を取り直してから同じ段へ戻る(書いた位置 p->pos と、割り当てたかの p->g はそのまま)。1 = 外した。
 * 前は書きかけの操作の錠を外さず、錠を持つ WRITE がより古い操作のノードの持つ枠を待ち、その古い操作(RENAME)が WRITE の錠の
 * 枠を待って止まった(2026-12-13、止めて戻す試験の片付けで書いている最中のファイルを消した)。
 * READ・切り詰め・穴あけも同じ形で止まる(2026-12-31、SMB の並行の試験。読み終えた READ が属性を取る所で待った)。これも、txn を
 * 開いておらず I/O が残っていないときに外す:
 *   READ      読む前 = 始めからやり直す。読み終えた後 = 錠はもう要らないので、外すだけ
 *   切り詰め  錠を取り直し、今の大きさを見て続ける(TR_RELOCK。権限は見直さない: 途中まで外した後に断ることになる)
 *   穴あけ    錠を取り直し、同じ段の頭へ戻る(PH_RELOCK) */
uint32_t g_fs_wr_backoff = 2u;   /* 0 = 外さない、1 = WRITE だけ(前の形。陰性対照)、2 = 全部。`fs wrbackoff <0|1|2>` */
int fs_file_backoff(fs_t *fs, vfs_op_t *op)
{
    if (!g_fs_wr_backoff) return 0;
    if (op->p.handle != 0 || op->p.io_pending != 0 || op->p.iop != NULL || op->p.io_err != 0) return 0;
    if (g_fs_wr_backoff > 1u) {
        if (op->type == VFS_OP_READ) {
            if (op->p.state == RD_LOOP) op->p.state = RD_START;
            else if (op->p.state != RD_DONE) return 0;
            fs_unlock(fs, op);
            return 1;
        }
        if (op->type == VFS_OP_SETATTR) {
            if (op->p.state != TR_ZERO_READ && op->p.state != TR_FREE && op->p.state != TR_META) return 0;
            op->p.state = TR_RELOCK;
            fs_unlock(fs, op);
            return 1;
        }
        if (op->type == VFS_OP_PUNCH) {
            if (op->p.state != PH_HEAD && op->p.state != PH_TAIL && op->p.state != PH_FREE && op->p.state != PH_META) return 0;
            op->p.e = op->p.state;   /* 戻る段(p->e は ZWAIT / ZWWAIT の間だけ使う)*/
            op->p.state = PH_RELOCK;
            fs_unlock(fs, op);
            return 1;
        }
    }
    if (op->type != VFS_OP_WRITE && op->type != VFS_OP_ALLOCATE) return 0;
    if (op->p.state != WR_SEG && op->p.state != WR_META) return 0;
    op->p.f = op->p.state;   /* 戻る段(WR_SEG は始めに p->f を置き直すので、ここで使ってよい)*/
    op->p.state = WR_RELOCK;
    fs_unlock(fs, op);
    return 1;
}

/* 段階 10 の区切り J: この数以上のブロックを書く区間は、PI を付ける写しを手伝いのコアへ配る(kpar。0 = 配らない)。
 * 1 つの仕事は続いたブロック FS_PAR_CHUNK 個まで。 */
uint32_t g_fs_par_min = 2u;
uint32_t g_fs_lazy_mtime = 1u;   /* 0 = 上書きでも時刻の確定を待つ(前の形、`lazymtime 0`)*/
#define FS_PAR_CHUNK 4u
/* 段階 10 の区切り Q: この呼び出しで区間を 1 つ詰めた(PI を付けて写した。64 KiB で約 26 us)。fs_file_step は続けずに返す
 * (前は待たずに進める間 do_write を 4 回まで続けて呼び、上書きでは 2 区間を詰めて 1 回が 60〜110 us になっていた)*/
#define s_wr_filled (fs->wr_filled)   /* 段階 12: ノードごと */
uint32_t g_fs_wr_yield = 1u;   /* 0 = 前の形(続けて詰める)。`fs wryield 0|1` */
/* 区切り Q: 1 つの区間を詰める時間の上限(us)。過ぎたら続きの位置(p->f)を覚えて次の呼び出しへ回す。0 = 区切らない。
 * `fs wrslice <us>`。64 KiB の詰めは普段 約 26 us だが、写す元 / 先がキャッシュに無いとき 80 us 前後になった */
uint32_t g_fs_wr_slice_us = 20u;
#define s_wr_sliced (fs->wr_sliced)


static int do_write(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t icb;
    vfs_op_priv_t *p = &op->p;
    const int alloc_only = op->type == VFS_OP_ALLOCATE;
    switch (p->state) {
    case WR_START: {
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        if (ip->type == FS_IT_DIR) FAIL(op, VFS_EISDIR);
        if (ip->type != FS_IT_REG) FAIL(op, VFS_EINVAL);
        if (op->len > VFS_MAX_IO && !alloc_only) FAIL(op, VFS_EINVAL);
        if (op->off + op->len > FS_MAX_FILE_BYTES) FAIL(op, VFS_EFBIG);
        if (!fs_cred_root(op->cred) && op->cred->uid != ip->uid) TRY(fs, op, fs_may(fs, op->cred, ip, 2));
        if (alloc_only) {
            const uint64_t me[1] = { ip->ino };
            TRY(fs, op, fs_lock(fs, op, me, 1));
        } else {
            /* 区切り J: 書く範囲のブロックだけを錠に(重ならない WRITE は同時に進む。部分のブロックの読んで混ぜるも範囲の中)*/
            TRY(fs, op, fs_lock_range(fs, op, ip->ino, op->off / FS_BLOCK, (op->off + op->len + FS_BLOCK - 1u) / FS_BLOCK, 1));
        }
        p->pos = op->off;
        p->g = 0;   /* 1 = データを引くのに要るメタデータを変えた(割り当て・変換・大きさ・権限)*/
        p->io_pending = 0;
        p->io_err = 0;
        p->state = op->len ? WR_SEG : WR_META;
        return 0;
    }
    case WR_SEG: {
        /* 区間を 1 つ: 揃える -> (txn に入って)割り当て・変換 -> データ */
        if (p->pos >= op->off + op->len) { p->state = WR_META; return 0; }
        /* 前の上書きの区間のデータの書き込みを待たずに来ている(段階 10)。深さを超えないように */
        if (p->io_pending >= g_fs_io_depth) WAIT_IOQ(op);
        if (p->io_err) { if (p->io_pending) WAIT_IO(op); FAIL(op, p->io_err); }
        TRYW(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        fs_bt_t bt;
        fs_extent_bt(fs, &bt, ip, icb);
        const uint64_t fb = p->pos / FS_BLOCK;
        const uint64_t lb = (op->off + op->len - 1u) / FS_BLOCK;
        uint64_t left = lb - fb + 1u;
        if (left > FS_CHUNK_BLOCKS) left = FS_CHUNK_BLOCKS;
        seg_t s;
        TRYW(fs, op, seg_find(fs, &bt, fb, left, &s, op));
        /* txn に入る区間(割り当て・変換)は、前の上書きの書き込みを全部待ってから(失敗で答えるときに出した書き込みを残さない)*/
        if (s.kind != SEG_WRITTEN && p->io_pending) WAIT_IO(op);
        fs->st.wr_seg[s.kind & 3u]++;
        if (alloc_only && s.kind != SEG_HOLE) {   /* 割り当て済み: 飛ばす */
            p->pos = (fb + s.n) * FS_BLOCK;
            return 0;
        }
        const fs_key_t k = fb;
        TRYW(fs, op, fs_bt_prepare(&bt, k, op));
        /* データの枠は**変える前に**取る(変えた後に枠を待つと、やり直しで新しいブロックを「書いてある」と見て
         * 古い中身を読んで混ぜてしまう)*/
        fs_io_t *wio = NULL;
        if (!alloc_only) {
            wio = fs_io_alloc(fs, (uint32_t)s.n);
            if (wio == NULL) WAIT_EVENT(fs, op);
        }
        if (s.kind != SEG_WRITTEN) {
            /* root でない人は予約(全体の 5%)に食い込めない(ext4 と同じ)*/
            const uint64_t need = s.n + 16u, rsv = fs_cred_root(op->cred) ? 0u : fs_reserved_blocks(fs);
            const int sp = fs_space(fs, need, rsv);   /* 複数コア: 自分の AG が足りなければほかのノードから譲り受けて待つ(段階 12)*/
            if (sp != 0) {
                if (wio) fs_io_free(fs, wio);
                if (sp > 0) { op->p.wait = W_NONE; return 0; }
                FAIL(op, VFS_ENOSPC);
            }
            p->g = 1;
            const int tb = fs_txn_begin(fs, op, 24);
            if (tb != 0) {
                if (wio) fs_io_free(fs, wio);
                if (tb == FS_MISS) WAIT_EVENT(fs, op);
                FAIL(op, -tb);
            }
            (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
            if (s.kind == SEG_UNWRITTEN) {
                if (ext_convert(fs, &bt, &s, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
            } else {
                uint64_t pb;
                uint32_t got;
                const int r = ext_fill_hole(fs, &bt, ip, icb, &s, alloc_only ? FS_EXT_UNWRITTEN : 0, &pb, &got, op);
                if (r == -VFS_ENOSPC) {
                    if (wio) fs_io_free(fs, wio);
                    fs_txn_end(fs, op);
                    /* 割り当て中の組の補充・解放して確定 / UNMAP を待っているブロック・自分宛ての解放の記録があれば、使えるように
                     * なるのを待つ(大きなファイルを消した直後に、空きの数には入っているのに取れない間がある。ext4 は待たずに使える。
                     * xfstests generic/112・113)。周回や checkpoint では起こされないので、次の step でまた見る(2026-12-13)*/
                    const int sw = fs_space_short(fs, need + rsv);
                    if (sw > 0 && (fs->multi || p->restarts++ < 1000000u)) { op->p.wait = W_NONE; return 0; }
                    FAIL(op, VFS_ENOSPC);
                }
                if (r < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
                s.pblk = pb;
                s.n = got;
            }
        }
        if (alloc_only) {
            fs_txn_end(fs, op);
            p->pos = (fb + s.n) * FS_BLOCK;
            return 0;
        }
        /* データ: 書いてあるブロックの部分(先頭・末尾)は読んで混ぜる */
        wio->kind = IO_DATA_WRITE;
        wio->op = op;
        wio->dst_len = (uint32_t)s.n;
        p->iop = wio;
        p->a = s.pblk;
        p->b = fb;
        p->c = s.n;
        p->d = (uint64_t)s.kind;
        p->e = p->io_pending;   /* 前の区間の書き込み(待たずに来た)の数 */
        p->f = 0;               /* 1 = 端の読みの枠が取れなかった: 出した読みを待ってからこの区間をやり直す */
        if (s.kind == SEG_WRITTEN) {
            const uint64_t wbeg = p->pos, wend = op->off + op->len;
            for (int edge = 0; edge < 2; edge++) {
                const uint64_t bi = edge == 0 ? 0 : s.n - 1u;
                if (edge == 1 && s.n == 1) break;
                const uint64_t bs = (fb + bi) * FS_BLOCK;
                const int partial = wbeg > bs || wend < bs + FS_BLOCK;
                if (!partial) continue;
                fs_io_t *rio = fs_io_alloc(fs, 0);
                if (rio == NULL) {
                    /* 書いてある区間なのでまだ何も変えていない: 枠を返してやり直す(読みを出した分は待つ)*/
                    if (p->io_pending == p->e) { fs_io_free(fs, wio); p->iop = NULL; WAIT_EVENT(fs, op); }
                    p->f = 1;   /* 前は読まずに混ぜに進んでいた(もう一方の端が古い枠の中身になる)*/
                    break;
                }
                rio->kind = IO_DATA_READ;
                rio->op = op;
                rio->dst = fs_io_buf(fs, wio) + (size_t)bi * SLOT_BYTES;
                rio->dst_len = 1;
                if (fs_io_submit_read(fs, rio, s.pblk + bi, 1) != BLK_OK) { fs_io_free(fs, rio); p->io_err = VFS_EIO; break; }
                p->io_pending++;
            }
        }
        if (p->io_pending == p->e) {
            /* 読んで混ぜない: 前の区間の書き込みを待たずに詰める(段階 10)*/
            p->state = WR_FILL;
            return 0;
        }
        p->state = WR_RMW_WAIT;
        WAIT_IO(op);
    }
    case WR_RMW_WAIT:
        if (p->io_pending) WAIT_IO(op);   /* 端の読み(と前の区間の書き込み)を全部 */
        if (p->io_err) { fs_io_free(fs, (fs_io_t *)p->iop); p->iop = NULL; fs_txn_end(fs, op); FAIL(op, p->io_err); }
        if (p->f) {   /* 書いてある区間なのでまだ何も変えていない: 枠を返してやり直す */
            fs_io_free(fs, (fs_io_t *)p->iop);
            p->iop = NULL;
            p->f = 0;
            p->state = WR_SEG;
            WAIT_EVENT(fs, op);
        }
        p->state = WR_FILL;
        /* fallthrough */
    case WR_FILL: {
        fs_io_t *wio = (fs_io_t *)p->iop;
        uint8_t *s_blk = fs->cr->sc_blk;   /* 段階 12: ノードごと */
        uint8_t *s_wtmp = fs->cr->sc_wtmp;   /* 2 片をまたぐブロックを集める(区切り O。段階 12 でノードごと)*/
        const uint64_t wbeg = p->pos, wend = op->off + op->len;
        s_wr_filled = 1;
        const int par = g_fs_par_min != 0u && p->c >= g_fs_par_min && kpar_workers() != 0u;
        if (p->f == 0) p->par_left = 0;   /* p->f = 続きの位置(区切り Q。WR_FILL の間はほかに使っていない)*/
        const uint64_t tf = timer_now();
        for (uint64_t i = p->f; i < p->c; i++) {
            if (g_fs_wr_slice_us != 0u && i > p->f && get_us_from(tf) >= g_fs_wr_slice_us) {
                p->f = i;
                s_wr_sliced = 1;
                fs->st.wr_slices++;
                return 0;   /* state は WR_FILL のまま。続きは次の呼び出し */
            }
            uint8_t *slot = fs_io_buf(fs, wio) + (size_t)i * SLOT_BYTES;
            const uint64_t bs = (p->b + i) * FS_BLOCK;
            const int partial = wbeg > bs || wend < bs + FS_BLOCK;
            if (partial) {
                uint32_t bad;
                if (p->d == SEG_WRITTEN && (i == 0 || i == p->c - 1u)) {
                    if (kpi_copy_out(s_blk, slot, FS_BLOCK_LBAS, (p->a + i) * FS_BLOCK_LBAS, &bad) != KPI_OK) {
                        fs_io_free(fs, wio); p->iop = NULL; fs_txn_end(fs, op); FAIL(op, VFS_EIO);
                    }
                } else {
                    kmemset(s_blk, 0, FS_BLOCK);
                }
                const uint64_t lo = wbeg > bs ? wbeg : bs;
                const uint64_t hi = wend < bs + FS_BLOCK ? wend : bs + FS_BLOCK;
                kmemcpy(s_blk + (lo - bs), wr_src(op, lo - op->off, (uint32_t)(hi - lo), s_wtmp), (size_t)(hi - lo));
                kpi_copy_in(slot, s_blk, FS_BLOCK_LBAS, (p->a + i) * FS_BLOCK_LBAS);
            } else if (par) {
                /* 続いた丸ごとのブロック(枠も要求のデータも続いている)を FS_PAR_CHUNK 個までまとめて手伝いへ */
                uint64_t n = 1;
                while (n < FS_PAR_CHUNK && i + n < p->c) {
                    const uint64_t bn = (p->b + i + n) * FS_BLOCK;
                    if (wbeg > bn || wend < bn + FS_BLOCK) break;
                    if (wr_cross(op, bs - op->off, (uint32_t)((n + 1u) * FS_BLOCK))) break;   /* 2 片の境で切る */
                    n++;
                }
                if (wr_cross(op, bs - op->off, FS_BLOCK)) {   /* このブロックが 2 片をまたぐ: 集めて写す */
                    kpi_copy_in(slot, wr_src(op, bs - op->off, FS_BLOCK, s_wtmp), FS_BLOCK_LBAS, (p->a + i) * FS_BLOCK_LBAS);
                    continue;
                }
                const uint8_t *src = wr_src(op, bs - op->off, (uint32_t)n * FS_BLOCK, s_wtmp);
                if (kpar_pi_copy_in(&p->par_left, slot, src, (uint32_t)n * FS_BLOCK_LBAS, (p->a + i) * FS_BLOCK_LBAS) != 0)
                    kpi_copy_in(slot, src, (uint32_t)n * FS_BLOCK_LBAS, (p->a + i) * FS_BLOCK_LBAS);
                i += n - 1u;
            } else {
                kpi_copy_in(slot, wr_src(op, bs - op->off, FS_BLOCK, s_wtmp), FS_BLOCK_LBAS, (p->a + i) * FS_BLOCK_LBAS);
            }
        }
        p->f = 0;
        p->state = WR_FILL_WAIT;
    }
        /* fallthrough */
    case WR_FILL_WAIT: {
        if (__atomic_load_n(&p->par_left, __ATOMIC_ACQUIRE) != 0u) { p->wait = W_PAR; return 0; }
        fs_io_t *wio = (fs_io_t *)p->iop;
        p->io_pending++;   /* 前の区間の書き込みがまだ出ていることがある(段階 10)*/
        if (fs_io_submit_write(fs, wio, p->a, (uint32_t)p->c) != BLK_OK) {
            p->io_pending--;
            WAIT_EVENT(fs, op);   /* 押し返し: 次の周回で出し直す(state はそのまま)*/
        }
        /* 陰性対照: データの完了を待たずに handle を返す(メタデータが先に確定しうる = ordered を破る)*/
        if (g_fs_test_unordered) fs_txn_end(fs, op);
        if (p->d == SEG_WRITTEN && !g_fs_test_unordered && g_fs_io_depth > 1u) {
            /* 書いてある所の上書き(txn に入っていない): 完了を待たずに次の区間へ。枠は完了で返る(iop を外す)。
             * 誤りは WR_SEG / WR_META で見る。答える前(WR_META)に全部待つ */
            p->iop = NULL;
            const uint64_t seg_end_b = (p->b + p->c) * FS_BLOCK;
            p->pos = seg_end_b < op->off + op->len ? seg_end_b : op->off + op->len;
            p->state = WR_SEG;
            return 0;
        }
        p->state = WR_DATA_WAIT;
        WAIT_IO(op);
    }
    case WR_DATA_WAIT: {
        if (p->io_pending) WAIT_IO(op);
        fs_io_t *wio = (fs_io_t *)p->iop;
        fs_io_free(fs, wio);
        p->iop = NULL;
        fs_txn_end(fs, op);   /* ordered: データを書いてから handle を返す */
        if (p->io_err) FAIL(op, p->io_err);
        const uint64_t seg_end_b = (p->b + p->c) * FS_BLOCK;
        p->pos = seg_end_b < op->off + op->len ? seg_end_b : op->off + op->len;
        p->state = WR_SEG;
        return 0;
    }
    case WR_RELOCK:   /* 段階 12: 錠を外させられた(fs_file_backoff)。取り直して元の段(p->f)へ */
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        if (alloc_only) { const uint64_t me[1] = { ip->ino }; TRY(fs, op, fs_lock(fs, op, me, 1)); }
        else TRY(fs, op, fs_lock_range(fs, op, ip->ino, op->off / FS_BLOCK, (op->off + op->len + FS_BLOCK - 1u) / FS_BLOCK, 1));
        if (p->f == WR_SEG) { p->state = WR_SEG; return 0; }
        p->state = WR_META;
        /* fallthrough */
    case WR_META: {
        if (p->io_pending) WAIT_IO(op);   /* 待たずに来た上書きの区間の書き込み */
        if (p->io_err) FAIL(op, p->io_err);
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        TRY(fs, op, fs_txn_begin(fs, op, 4));
        (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
        fs_dirty(fs, icb);
        fs_wcc_of(ip, &op->pre);
        if (op->off + op->len > ip->size) { ip->size = op->off + op->len; p->g = 1; }
        const uint32_t mode0 = ip->mode;
        /* root でない人が書いたら suid と(グループ実行つきの)sgid を落とす(file_remove_privs)*/
        if (!fs_cred_root(op->cred)) {   /* fallocate も(file_modified。xfstests generic/683)*/
            ip->mode &= ~04000u;
            if ((ip->mode & 02000u) && ((ip->mode & 010u) || !fs_in_group(op->cred, ip->gid))) ip->mode &= ~02000u;   /* setattr_should_drop_sgid */
        }
        fs_touch(fs, ip, (alloc_only || (op->sattr.mask & VFS_SA_KEEP_MTIME)) ? 0 : 1, 1);
        fs_attr_of(fs, ip, &op->attr);
        op->count = op->len;
        /* 区切り J: 書いてある所の上書きで、変えたのが時刻だけなら、データの書き込みの完了(WR_DATA_WAIT)で答えてよい
         * (FILE_SYNC = fdatasync と同じく、データを引くのに要らない時刻は後の txn で確定する。PLAN.md 3.4 の「必要なら」)*/
        p->lazy = (uint8_t)(g_fs_lazy_mtime && !alloc_only && !p->g && ip->mode == mode0);
        FAIL(op, VFS_OK);
    }
    default:
        FAIL(op, VFS_EIO);
    }
}

/* ---- 切り詰め(SETATTR の大きさ)---- */
static int do_truncate(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t icb;
    vfs_op_priv_t *p = &op->p;
    const uint64_t nsize = op->sattr.size;
    switch (p->state) {
    case TR_START: {
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        if (ip->type == FS_IT_DIR) FAIL(op, VFS_EISDIR);
        if (ip->type != FS_IT_REG) FAIL(op, VFS_EINVAL);
        if (nsize > FS_MAX_FILE_BYTES) FAIL(op, VFS_EFBIG);
        TRY(fs, op, fs_setattr_check(fs, ip, op));
        const uint64_t me[1] = { ip->ino };
        TRY(fs, op, fs_lock(fs, op, me, 1));
        p->state = nsize < ip->size ? TR_ZERO_READ : TR_META;
        return 0;
    }
    case TR_RELOCK: {   /* 錠を外させられた(fs_file_backoff)。外した extent はそのままで、今の大きさから続ける */
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        const uint64_t me[1] = { ip->ino };
        TRY(fs, op, fs_lock(fs, op, me, 1));
        p->state = nsize < ip->size ? TR_ZERO_READ : TR_META;
        return 0;
    }
    case TR_ZERO_READ: {
        /* 新しい末尾のブロックの後ろを 0 にする(後で伸ばしたときに古い中身が見えないように)。データが先 */
        if (nsize % FS_BLOCK == 0) { p->state = TR_FREE; return 0; }
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        fs_bt_t bt;
        fs_extent_bt(fs, &bt, ip, icb);
        seg_t s;
        TRY(fs, op, seg_find(fs, &bt, nsize / FS_BLOCK, 1, &s, op));
        if (s.kind != SEG_WRITTEN) { p->state = TR_FREE; return 0; }
        fs_io_t *io = fs_io_alloc(fs, 1);
        if (io == NULL) WAIT_EVENT(fs, op);
        io->kind = IO_DATA_READ;
        io->op = op;
        io->dst = fs_io_buf(fs, io);
        io->dst_len = 1;
        p->iop = io;
        p->a = s.pblk;
        p->io_pending = 1;
        p->io_err = 0;
        io->file_off = 0;
        p->f = p->g = 0;   /* 利用者の buf へ写す範囲は空(枠に残して照合だけ)*/
        if (fs_io_submit_read(fs, io, s.pblk, 1) != BLK_OK) { fs_io_free(fs, io); p->iop = NULL; p->io_pending = 0; WAIT_EVENT(fs, op); }
        p->state = TR_ZERO_WAIT;
        WAIT_IO(op);
    }
    case TR_ZERO_WAIT: {
        if (p->io_pending) WAIT_IO(op);
        fs_io_t *io = (fs_io_t *)p->iop;
        if (p->io_err) { fs_io_free(fs, io); p->iop = NULL; FAIL(op, p->io_err); }
        uint8_t *s_blk = fs->cr->sc_blk;   /* 段階 12: ノードごと */
        uint32_t bad;
        if (kpi_copy_out(s_blk, fs_io_buf(fs, io), FS_BLOCK_LBAS, p->a * FS_BLOCK_LBAS, &bad) != KPI_OK) {
            fs_io_free(fs, io); p->iop = NULL; FAIL(op, VFS_EIO);
        }
        kmemset(s_blk + nsize % FS_BLOCK, 0, FS_BLOCK - nsize % FS_BLOCK);
        kpi_copy_in(fs_io_buf(fs, io), s_blk, FS_BLOCK_LBAS, p->a * FS_BLOCK_LBAS);
        io->kind = IO_DATA_WRITE;
        p->io_pending = 1;
        if (fs_io_submit_write(fs, io, p->a, 1) != BLK_OK) { p->io_pending = 0; WAIT_EVENT(fs, op); }
        p->state = TR_ZERO_WWAIT;
        WAIT_IO(op);
    }
    case TR_ZERO_WWAIT:
        if (p->io_pending) WAIT_IO(op);
        fs_io_free(fs, (fs_io_t *)p->iop);
        p->iop = NULL;
        if (p->io_err) FAIL(op, p->io_err);
        p->state = TR_FREE;
        /* fallthrough */
    case TR_FREE: {
        /* 新しい大きさより後ろの extent を、後ろから 1 つの葉の中だけ外す(1 回に 16 個まで)*/
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        fs_bt_t bt;
        fs_extent_bt(fs, &bt, ip, icb);
        const uint64_t nb = (nsize + FS_BLOCK - 1u) / FS_BLOCK;
        fs_cur_t c;
        const fs_key_t top = ~0ull;
        int r = fs_bt_floor(&bt, top, &c, op);
        TRY(fs, op, r);
        if (r == 0) { p->state = TR_META; return 0; }
        const fs_key_t ek = fs_bt_key(&bt, &c);
        const fs_ext_t *e = (const fs_ext_t *)fs_bt_val(&bt, &c);
        if (ek + e->len <= nb) { p->state = TR_META; return 0; }
        TRY(fs, op, fs_bt_prepare_del(&bt, ek, op));
        TRY(fs, op, fs_txn_begin(fs, op, 24));
        (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
        const uint32_t leaf = c.cb[0];
        unsigned n = 0;
        for (;;) {
            r = fs_bt_floor(&bt, top, &c, op);
            if (r != 1 || c.cb[0] != leaf || n >= 16u) break;
            const fs_key_t k2 = fs_bt_key(&bt, &c);
            fs_ext_t *e2 = (fs_ext_t *)fs_bt_val(&bt, &c);
            if (k2 + e2->len <= nb) break;
            fs_dirty(fs, icb);
            if (k2 >= nb) {
                const uint64_t pb = e2->pblk;
                const uint32_t len = e2->len;
                if (fs_bt_delete(&bt, k2, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
                fs_txn_free(fs, pb, len, 0);
                ip->blocks -= len;
                if (*bt.rootp == 0) { n++; break; }
            } else {
                const uint32_t keep = (uint32_t)(nb - k2);
                fs_dirty(fs, c.cb[0]);
                fs_txn_free(fs, e2->pblk + keep, e2->len - keep, 0);
                ip->blocks -= e2->len - keep;
                e2->len = keep;
            }
            n++;
        }
        fs_txn_end(fs, op);
        return 0;   /* 次の周回で続き */
    }
    case TR_META: {
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        TRY(fs, op, fs_txn_begin(fs, op, 8));   /* ACL を捨てるかもしれない */
        (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
        fs_dirty(fs, icb);
        fs_wcc_of(ip, &op->pre);
        if (ip->size != nsize) fs_touch(fs, ip, !(op->sattr.mask & VFS_SA_KEEP_MTIME), 1);
        ip->size = nsize;
        if (!fs_cred_root(op->cred)) {   /* 大きさを変えるのも書き込み(file_remove_privs)*/
            ip->mode &= ~04000u;
            if ((ip->mode & 02000u) && ((ip->mode & 010u) || !fs_in_group(op->cred, ip->gid))) ip->mode &= ~02000u;   /* setattr_should_drop_sgid */
        }
        fs_setattr_apply(fs, ip, op);
        fs_attr_of(fs, ip, &op->attr);
        FAIL(op, VFS_OK);
    }
    default:
        FAIL(op, VFS_EIO);
    }
}

/* ---- PUNCH(穴あけ。段階 5)----
 * 端の半端なブロックを 0 で埋め(書いてあるブロックだけ。読んで混ぜて書く)、丸ごと入るブロック [b0, b1) の extent を外す
 * (1 step に 1 つの extent。跨がる extent は左右に割る)。最後に mtime / ctime と suid / sgid(root でなければ落とす)。*/
/* ブロック fb の [zs, ze)(ブロックの中のバイト)を 0 にする RMW を始める。1 = 要らない(書いていない)、0 = 出した */
static int zero_start(fs_t *fs, vfs_op_t *op, fs_inode_t *ip, uint32_t icb, uint64_t fb, uint32_t zs, uint32_t ze, int *rc)
{
    vfs_op_priv_t *p = &op->p;
    fs_bt_t bt;
    fs_extent_bt(fs, &bt, ip, icb);
    seg_t s;
    const int r = seg_find(fs, &bt, fb, 1, &s, op);
    if (r == FS_MISS) { *rc = 0; p->wait = W_EVENT; p->wait_gen = fs->event_gen; return -1; }
    if (r < 0) { op->status = -r; *rc = 1; return -1; }
    if (s.kind != SEG_WRITTEN) return 1;
    fs_io_t *io = fs_io_alloc(fs, 1);
    if (io == NULL) { *rc = 0; p->wait = W_EVENT; p->wait_gen = fs->event_gen; return -1; }
    io->kind = IO_DATA_READ;
    io->op = op;
    io->dst = fs_io_buf(fs, io);
    io->dst_len = 1;
    io->file_off = 0;
    p->iop = io;
    p->a = s.pblk;
    p->b = zs;
    p->c = ze;
    p->f = p->g = 0;
    p->io_pending = 1;
    p->io_err = 0;
    if (fs_io_submit_read(fs, io, s.pblk, 1) != BLK_OK) {
        fs_io_free(fs, io); p->iop = NULL; p->io_pending = 0;
        *rc = 0; p->wait = W_EVENT; p->wait_gen = fs->event_gen; return -1;
    }
    return 0;
}

static int do_punch(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t icb;
    vfs_op_priv_t *p = &op->p;
    const uint64_t off = op->off, end = op->off + op->len;
    switch (p->state) {
    case PH_START: {
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        if (ip->type == FS_IT_DIR) FAIL(op, VFS_EISDIR);
        if (ip->type != FS_IT_REG) FAIL(op, VFS_EINVAL);
        if (op->len == 0 || end < off) FAIL(op, VFS_EINVAL);
        if (!fs_cred_root(op->cred) && op->cred->uid != ip->uid) TRY(fs, op, fs_may(fs, op->cred, ip, 2));
        const uint64_t me[1] = { ip->ino };
        TRY(fs, op, fs_lock(fs, op, me, 1));
        p->d = ip->size;                       /* 0 で埋めるのは大きさの中だけ */
        p->state = PH_HEAD;
        return 0;
    }
    case PH_RELOCK: {   /* 錠を外させられた(fs_file_backoff)*/
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        const uint64_t me[1] = { ip->ino };
        TRY(fs, op, fs_lock(fs, op, me, 1));
        p->d = ip->size;
        p->state = (int)p->e;
        return 0;
    }
    case PH_HEAD: case PH_TAIL: {
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        /* 0 で埋めるのは [off, lim)(lim = 範囲の終わりと大きさの小さいほう)の中だけ。範囲がまるごと大きさの後ろなら
         * 何も埋めない(xfstests generic/263 で、大きさの位置のブロックを 0 にしてデータを壊した)*/
        const uint64_t lim = end < p->d ? end : p->d;
        if (lim <= off) { p->state = PH_FREE; return 0; }
        uint64_t fb;
        uint32_t zs, ze;
        if (p->state == PH_HEAD) {   /* 先頭の半端: [off, 次のブロックの頭 か lim) */
            fb = off / FS_BLOCK;
            zs = (uint32_t)(off % FS_BLOCK);
            const uint64_t bend = (fb + 1u) * FS_BLOCK;
            ze = (uint32_t)((lim < bend ? lim : bend) - fb * FS_BLOCK);
            if (zs == 0 && lim >= bend) { p->state = PH_TAIL; return 0; }   /* 丸ごと入る: 外すほうで */
        } else {                      /* 末尾の半端: [末尾のブロックの頭, lim)(先頭と同じブロックなら済んでいる)*/
            fb = lim / FS_BLOCK;
            zs = 0;
            ze = (uint32_t)(lim % FS_BLOCK);
            if (ze == 0 || fb <= off / FS_BLOCK) { p->state = PH_FREE; return 0; }
        }
        if (ze <= zs) { p->state = p->state == PH_HEAD ? PH_TAIL : PH_FREE; return 0; }
        int rc = 0;
        const int z = zero_start(fs, op, ip, icb, fb, zs, ze, &rc);
        if (z < 0) return rc;
        if (z == 1) { p->state = p->state == PH_HEAD ? PH_TAIL : PH_FREE; return 0; }
        p->e = p->state;              /* 戻る先 */
        p->state = PH_ZWAIT;
        WAIT_IO(op);
    }
    case PH_ZWAIT: {
        if (p->io_pending) WAIT_IO(op);
        fs_io_t *io = (fs_io_t *)p->iop;
        if (p->io_err) { fs_io_free(fs, io); p->iop = NULL; FAIL(op, p->io_err); }
        uint8_t *s_blk = fs->cr->sc_blk;   /* 段階 12: ノードごと */
        uint32_t bad;
        if (kpi_copy_out(s_blk, fs_io_buf(fs, io), FS_BLOCK_LBAS, p->a * FS_BLOCK_LBAS, &bad) != KPI_OK) {
            fs_io_free(fs, io); p->iop = NULL; FAIL(op, VFS_EIO);
        }
        kmemset(s_blk + p->b, 0, (size_t)(p->c - p->b));
        kpi_copy_in(fs_io_buf(fs, io), s_blk, FS_BLOCK_LBAS, p->a * FS_BLOCK_LBAS);
        io->kind = IO_DATA_WRITE;
        p->io_pending = 1;
        if (fs_io_submit_write(fs, io, p->a, 1) != BLK_OK) { p->io_pending = 0; WAIT_EVENT(fs, op); }
        p->state = PH_ZWWAIT;
        WAIT_IO(op);
    }
    case PH_ZWWAIT:
        if (p->io_pending) WAIT_IO(op);
        fs_io_free(fs, (fs_io_t *)p->iop);
        p->iop = NULL;
        if (p->io_err) FAIL(op, p->io_err);
        p->state = p->e == PH_HEAD ? PH_TAIL : PH_FREE;
        return 0;
    case PH_FREE: {
        /* 丸ごと入るブロック [b0, b1) の extent を 1 つずつ外す(後ろから)*/
        const uint64_t b0 = (off + FS_BLOCK - 1u) / FS_BLOCK, b1 = end / FS_BLOCK;
        if (b1 <= b0) { p->state = PH_META; return 0; }
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        fs_bt_t bt;
        fs_extent_bt(fs, &bt, ip, icb);
        fs_cur_t c;
        const fs_key_t top = b1 - 1u;
        int r = fs_bt_floor(&bt, top, &c, op);
        TRY(fs, op, r);
        if (r == 0) { p->state = PH_META; return 0; }
        const fs_key_t ek = fs_bt_key(&bt, &c);
        const fs_ext_t e = *(const fs_ext_t *)fs_bt_val(&bt, &c);
        if (ek + e.len <= b0) { p->state = PH_META; return 0; }   /* もう範囲に重ならない */
        const fs_key_t rk = b1;
        const int right = ek + e.len > b1;
        TRY(fs, op, fs_bt_prepare_del(&bt, ek, op));
        if (right) TRY(fs, op, fs_bt_prepare(&bt, rk, op));
        TRY(fs, op, fs_txn_begin(fs, op, 24));
        (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
        if (iget_fh(fs, &op->fh, &ip, &icb, op) != 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_extent_bt(fs, &bt, ip, icb);
        fs_dirty(fs, icb);
        const uint64_t cs = ek > b0 ? ek : b0;                       /* 外す [cs, ce) */
        const uint64_t ce = ek + e.len < b1 ? ek + e.len : b1;
        fs_txn_free(fs, e.pblk + (cs - ek), (uint32_t)(ce - cs), 0);
        ip->blocks -= ce - cs;
        int rr = 0;
        if (ek < b0) {                                                 /* 左が残る: 縮める */
            if (fs_bt_lookup(&bt, ek, &c, op) != 1) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
            fs_dirty(fs, fs_bt_val_cb(&c));
            ((fs_ext_t *)fs_bt_val(&bt, &c))->len = (uint32_t)(b0 - ek);
        } else {
            rr = fs_bt_delete(&bt, ek, op);
        }
        if (rr == 0 && right) {                                          /* 右が残る: b1 から入れ直す */
            const fs_ext_t ne = { e.pblk + (b1 - ek), (uint32_t)(ek + e.len - b1), e.flags };
            rr = fs_bt_insert(&bt, rk, &ne, op);
        }
        if (rr < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_txn_end(fs, op);
        return 0;   /* 次の周回で次の extent */
    }
    case PH_META: {
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        TRY(fs, op, fs_txn_begin(fs, op, 4));
        (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
        fs_dirty(fs, icb);
        fs_wcc_of(ip, &op->pre);
        if (!fs_cred_root(op->cred)) {
            ip->mode &= ~04000u;
            if ((ip->mode & 02000u) && ((ip->mode & 010u) || !fs_in_group(op->cred, ip->gid))) ip->mode &= ~02000u;   /* setattr_should_drop_sgid */
        }
        fs_touch(fs, ip, !(op->sattr.mask & VFS_SA_KEEP_MTIME), 1);
        fs_attr_of(fs, ip, &op->attr);
        FAIL(op, VFS_OK);
    }
    default:
        FAIL(op, VFS_EIO);
    }
}

/* ---- SEEK(段階 5)----
 * off のブロックから区間を順にたどる(1 回に 64 区間まで。続きは次の周回)。データ = 書いてある extent、穴 = 穴と未書き込み。
 * 大きさの後ろは穴(EOF)。結果は op->off、op->eof = 結果が大きさ以上。*/
static int do_seek(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t icb;
    vfs_op_priv_t *p = &op->p;
    TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
    if (ip->type == FS_IT_DIR) FAIL(op, VFS_EISDIR);
    if (ip->type != FS_IT_REG) FAIL(op, VFS_EINVAL);
    const uint64_t size = ip->size;
    if (p->state == 0) {
        if (op->off >= size) FAIL(op, VFS_ENXIO);
        p->a = op->off / FS_BLOCK;   /* いま見ているブロック */
        p->state = 1;
    }
    const int want_hole = (op->flags & 1u) != 0;
    fs_bt_t bt;
    fs_extent_bt(fs, &bt, ip, icb);
    const uint64_t nb = (size + FS_BLOCK - 1u) / FS_BLOCK;
    for (int k = 0; k < 64; k++) {
        if (p->a >= nb) {   /* 大きさの後ろ: データは無い、穴は EOF */
            if (!want_hole) FAIL(op, VFS_ENXIO);
            op->off = size;
            op->eof = 1;
            FAIL(op, VFS_OK);
        }
        seg_t s;
        TRY(fs, op, seg_find(fs, &bt, p->a, nb - p->a, &s, op));
        const int is_data = s.kind == SEG_WRITTEN;
        if (is_data != want_hole) {
            uint64_t r = s.fb * FS_BLOCK;
            if (r < op->off) r = op->off;
            if (r >= size) {
                if (!want_hole) FAIL(op, VFS_ENXIO);
                r = size;
            }
            op->off = r;
            op->eof = r >= size;
            FAIL(op, VFS_OK);
        }
        p->a = s.fb + s.n;
    }
    return 0;   /* 続きは次の周回 */
}

int fs_file_step(fs_t *fs, vfs_op_t *op)
{
    s_wr_filled = 0;
    s_wr_sliced = 0;
    for (int k = 0; k < 64; k++) {
        int r;
        if (op->type == VFS_OP_READ) r = do_read(fs, op);
        else if (op->type == VFS_OP_SETATTR) r = do_truncate(fs, op);
        else if (op->type == VFS_OP_PUNCH) r = do_punch(fs, op);
        else if (op->type == VFS_OP_SEEK) r = do_seek(fs, op);
        else {
            const unsigned ws = (unsigned)op->p.state & 7u;
            const uint64_t tw = timer_now();
            r = do_write(fs, op);
            const uint64_t uw = get_us_from(tw);
            if (uw > fs->st.wcall_max_us[ws]) fs->st.wcall_max_us[ws] = uw;
            if (uw > 30u) fs->st.wcall_over30[ws]++;
        }
        if (r == 1 || op->p.wait != W_NONE) return r;
        if (s_wr_sliced || (s_wr_filled && g_fs_wr_yield)) { s_wr_filled = s_wr_sliced = 0; return 0; }   /* 区間を 1 つ詰めたら次の周回へ(区切り Q)*/
        /* 待たずに次の状態へ進んだ: 同じ呼び出しで続ける(区切りは呼ぶ側の時間の上限)*/
        if (k >= 3) { op->p.wait = W_NONE; return 0; }
    }
    return 0;
}

/* ---- orphan の解放 ---- */
#define REAP_EXTS 96u
static int free_leaf_extents(fs_bt_t *bt, uint32_t nkeys, uint8_t *ents, void *arg)
{
    fs_inode_t *ip = (fs_inode_t *)arg;
    if (bt->tree != FS_TREE_EXTENT) return 0;
    /* 末尾から REAP_EXTS 個まで(葉は 168 個。1 step の長さと、1 つの txn の UNMAP の枠に収める)*/
    const uint32_t from = nkeys > REAP_EXTS ? nkeys - REAP_EXTS : 0u;
    for (uint32_t i = from; i < nkeys; i++) {
        const fs_ext_t *e = (const fs_ext_t *)(void *)(ents + i * (FS_BT_KEY + (uint32_t)sizeof(fs_ext_t)) + FS_BT_KEY);
        fs_txn_free(bt->fs, e->pblk, e->len, 0);
        if (ip->blocks >= e->len) ip->blocks -= e->len;
    }
    return (int)from;
}

/* 次に消す葉(一番左)の extent のうち、読みの要るビットマップを 16 枚まで読む */
static int reap_prep(fs_t *fs, fs_bt_t *bt, vfs_op_t *op)
{
    fs_cur_t c;
    int r = fs_bt_seek(bt, 0, &c, op);
    unsigned miss = 0;
    uint64_t lo = 0, hi = 0;   /* 見終わったビットマップの範囲(続く extent はたいてい同じ)*/
    for (unsigned n = 0; r == 1 && n < 168u && miss < 16u; n++) {
        const fs_ext_t *e = (const fs_ext_t *)fs_bt_val(bt, &c);
        int p = 0;
        if (e->pblk < lo || e->pblk + e->len > hi) {
            p = fs_free_prep(fs, e->pblk, e->len, op);
            lo = e->pblk - (e->pblk % fs->sbc.ag_blocks) % FS_BMAP_BITS;
            hi = lo + FS_BMAP_BITS;
            const uint64_t ae = (e->pblk / fs->sbc.ag_blocks + 1u) * fs->sbc.ag_blocks;
            if (hi > ae) hi = ae;
        }
        if (p == FS_MISS) miss++;
        else if (p < 0 && p != FS_POLL) return p;
        r = fs_bt_next(bt, &c, op);
    }
    return miss ? FS_MISS : 0;
}

static void orphan_remove(fs_t *fs, uint64_t ino)
{
    for (uint32_t i = 0; i < fs->norphan; i++) {
        if (fs->orphan[i] == ino) {
            fs->orphan[i] = fs->orphan[--fs->norphan];
            fs->orphan_far[i] = fs->orphan_far[fs->norphan];
            return;
        }
    }
}

int fs_reap_step(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t icb;
    const uint64_t ino = op->fh.ino;
    if (ino == 0) return fs_orph_refill(fs, op);   /* 一覧が空いた: 載らなかったものを消しかけの木から拾う */
    const uint64_t me[1] = { ino };
    TRY(fs, op, fs_lock(fs, op, me, 1));
    const int r = fs_iget(fs, ino, &ip, &icb, op);
    if (r == FS_MISS) WAIT_EVENT(fs, op);
    /* FS_IF_PEND: mount が拾った、名前の項目が書かれる前に落ちたもの(区切り 3)*/
    if (r < 0 || ((ip->nlink != 0 || !(ip->flags & FS_IF_ORPHAN)) && !(ip->flags & FS_IF_PEND))) {
        orphan_remove(fs, ino);   /* reap_busy は op が本当に終わったとき(fs_ops.c の reap_done)に下ろす */
        FAIL(op, VFS_OK);
    }
    if (ip->sdir != 0) {
        /* ストリームのディレクトリ(段階 9)を orphan にして切り離す(中のストリームは、そのディレクトリの reap が片付ける)*/
        const uint64_t sino = ip->sdir;
        fs_inode_t *sp;
        uint32_t scb;
        TRY(fs, op, fs_iget(fs, sino, &sp, &scb, op));
        TRY(fs, op, fs_orph_prep(fs, sino, op));
        TRY(fs, op, fs_txn_begin(fs, op, 12));
        if (fs_iget(fs, sino, &sp, &scb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_drop_link(fs, op, sp, scb, 1);
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_dirty(fs, icb);
        ip->sdir = 0;
        fs_txn_end(fs, op);
        WAIT_EVENT(fs, op);
    }
    if ((ip->flags & FS_IF_STREAMDIR) && ip->dir_seq != 0 && ip->root != 0) {
        /* ストリームのディレクトリ: 中の項目を 1 つずつ外し、ストリームを orphan にする(1 周に 1 つ)*/
        fs_bt_t dbt;
        fs_cur_t c;
        fs_extent_bt(fs, &dbt, ip, icb);
        const fs_key_t k3 = 3;
        const int sr = fs_bt_seek(&dbt, k3, &c, op);
        TRY(fs, op, sr);
        if (sr == 1) {
            const fs_key_t dk = fs_bt_key(&dbt, &c);
            const uint64_t tino = ((const fs_dslot_t *)fs_bt_val(&dbt, &c))->ino;
            fs_inode_t *tp;
            uint32_t tcb;
            TRY(fs, op, fs_iget(fs, tino, &tp, &tcb, op));
            TRY(fs, op, fs_iget(fs, ino, &ip, &icb, op));
            fs_extent_bt(fs, &dbt, ip, icb);
            TRY(fs, op, fs_bt_prepare_del(&dbt, dk, op));
            TRY(fs, op, fs_orph_prep(fs, tino, op));
            TRY(fs, op, fs_txn_begin(fs, op, 28));
            if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
            fs_extent_bt(fs, &dbt, ip, icb);
            if (fs_bt_delete(&dbt, dk, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
            fs_dirty(fs, icb);
            ip->dir_seq--;
            if (fs_iget(fs, tino, &tp, &tcb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
            fs_drop_link(fs, op, tp, tcb, 0);
            fs_txn_end(fs, op);
            WAIT_EVENT(fs, op);
        }
    }
    if (ip->acl_blk != 0) {   /* ACL のブロック(段階 5)*/
        TRY(fs, op, fs_txn_begin(fs, op, 8));
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_dirty(fs, icb);
        const uint64_t blk = ip->acl_blk;
        ip->acl_blk = 0;
        fs_txn_free(fs, blk, 1, 1);
        fs_bforget(fs, blk);
        fs_txn_end(fs, op);
        WAIT_EVENT(fs, op);
    }
    if (ip->xattr_blk != 0) {   /* 拡張属性のブロック */
        TRY(fs, op, fs_txn_begin(fs, op, 8));
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_dirty(fs, icb);
        const uint64_t blk = ip->xattr_blk;
        ip->xattr_blk = 0;
        fs_txn_free(fs, blk, 1, 1);
        fs_bforget(fs, blk);
        fs_txn_end(fs, op);
        WAIT_EVENT(fs, op);
    }
    if ((ip->flags & FS_IF_LONGLNK) && ip->root != 0) {   /* 長いシンボリックリンクの行き先のブロック */
        TRY(fs, op, fs_txn_begin(fs, op, 8));
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_dirty(fs, icb);
        const uint64_t blk = ip->root;
        ip->root = 0;
        ip->blocks = 0;
        ip->flags &= ~FS_IF_LONGLNK;
        fs_txn_free(fs, blk, 1, 1);
        fs_bforget(fs, blk);
        fs_txn_end(fs, op);
        WAIT_EVENT(fs, op);
    }
    if (ip->root != 0 || (ip->type == FS_IT_REG && ip->inl.n != 0)) {
        fs_bt_t bt;
        fs_extent_bt(fs, &bt, ip, icb);
        const fs_key_t z = 0;
        TRY(fs, op, fs_bt_prepare(&bt, z, op));
        /* 消す extent のビットマップを先に読む(版 4。読めなかった分は解放の記録に回るので、待つのは読みだけ)*/
        TRY(fs, op, reap_prep(fs, &bt, op));
        TRY(fs, op, fs_txn_begin(fs, op, 24));
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        fs_dirty(fs, icb);
        fs_extent_bt(fs, &bt, ip, icb);
        const int pr = fs_bt_pop_leftmost(&bt, op, free_leaf_extents, ip);
        fs_txn_end(fs, op);
        if (pr < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
        WAIT_EVENT(fs, op);   /* 次の周回で次の葉(一気にやらない)*/
    }
    const fs_key_t ik = ino;
    TRY(fs, op, fs_bt_prepare_del(fs_itree(fs, ik), ik, op));
    TRY(fs, op, fs_orph_prep(fs, ino, op));
    TRY(fs, op, fs_txn_begin(fs, op, 20));
    if (fs_orph_del(fs, ino, op) < 0 || fs_bt_delete(fs_itree(fs, ik), ik, op) < 0) { FS_SET_RO(fs); FAIL(op, VFS_EIO); }
    fs_txn_end(fs, op);
    orphan_remove(fs, ino);
    fs->st.reaped++;
    FAIL(op, VFS_OK);
}
