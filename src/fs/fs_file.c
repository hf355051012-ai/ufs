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

enum { W_NONE = 0, W_EVENT = 1, W_COMMIT = 2, W_IO = 3 };
enum { SEG_WRITTEN = 1, SEG_UNWRITTEN = 2, SEG_HOLE = 3 };

#define WAIT_EVENT(fs, op) do { (op)->p.wait = W_EVENT; (op)->p.wait_gen = (fs)->event_gen; return 0; } while (0)
#define WAIT_IO(op) do { (op)->p.wait = W_IO; return 0; } while (0)
#define TRY(fs, op, x) do { const int _r = (x); if (_r == FS_MISS) WAIT_EVENT(fs, op); \
                            if (_r < 0) { (op)->status = -_r; return 1; } } while (0)
#define FAIL(op, e) do { (op)->status = (e); return 1; } while (0)

static int iget_fh(fs_t *fs, const vfs_fh_t *fh, fs_inode_t **ip, uint32_t *cb, vfs_op_t *op)
{
    if (fh->fsid != fs->sbc.fsid) return -VFS_ESTALE;
    const int r = fs_iget(fs, fh->ino, ip, cb, op);
    if (r < 0) return r;
    if ((*ip)->gen != fh->gen || (*ip)->nlink == 0) return -VFS_ESTALE;
    return 0;
}

/* ---- I/O の完了 ---- */
void fs_file_io_done(fs_t *fs, fs_io_t *io, int status)
{
    vfs_op_t *op = io->op;
    static uint8_t s_tmp[FS_BLOCK];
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
    } else {
        fs->st.data_write_blocks += io->dst_len;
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

/* fb から始まる区間(最大 maxn)を調べる。0 / FS_MISS / 負 */
static int seg_find(fs_t *fs, fs_bt_t *bt, uint64_t fb, uint64_t maxn, seg_t *s, vfs_op_t *op)
{
    fs_cur_t c;
    (void)fs;
    kmemset(s, 0, sizeof(*s));
    s->fb = fb;
    const fs_key_t k = { fb, 0 };
    int r = fs_bt_floor(bt, k, &c, op);
    if (r < 0) return r;
    if (r == 1) {
        const fs_key_t ek = fs_bt_key(bt, &c);
        const fs_ext_t *e = (const fs_ext_t *)fs_bt_val(bt, &c);
        if (fb < ek.a + e->len) {
            s->kind = (e->flags & FS_EXT_UNWRITTEN) ? SEG_UNWRITTEN : SEG_WRITTEN;
            s->ekey = ek;
            s->ext = *e;
            s->pblk = e->pblk + (fb - ek.a);
            const uint64_t left = ek.a + e->len - fb;
            s->n = left < maxn ? left : maxn;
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
        if (nk.a - fb < n) n = nk.a - fb;
    }
    s->n = n;
    return 0;
}

/* 未書き込みの extent の [a, a+n) を書いてあるに変える(左・真ん中・右に分ける)*/
static int ext_convert(fs_t *fs, fs_bt_t *bt, const seg_t *s, vfs_op_t *op)
{
    const uint64_t k = s->ekey.a, L = s->ext.len, a = s->fb, n = s->n;
    fs_cur_t c;
    if (fs_bt_lookup(bt, s->ekey, &c, op) != 1) return -VFS_EIO;
    fs_dirty(fs, fs_bt_val_cb(&c));
    fs_ext_t *e = (fs_ext_t *)fs_bt_val(bt, &c);
    fs_ext_t mid = { s->ext.pblk + (a - k), (uint32_t)n, 0 };
    fs_ext_t right = { s->ext.pblk + (a + n - k), (uint32_t)(k + L - (a + n)), FS_EXT_UNWRITTEN };
    int r = 0;
    if (a > k) {
        e->len = (uint32_t)(a - k);   /* 左はそのまま未書き込み */
        const fs_key_t mk = { a, 0 };
        r = fs_bt_insert(bt, mk, &mid, op);
    } else {
        *e = mid;
    }
    if (r == 0 && a + n < k + L) {
        const fs_key_t rk = { a + n, 0 };
        r = fs_bt_insert(bt, rk, &right, op);
    }
    return r;
}

/* 穴 [fb, fb+n) を割り当てて extent を入れる(直前の extent に続けられれば伸ばす)。*got に取れた数 */
static int ext_fill_hole(fs_t *fs, fs_bt_t *bt, fs_inode_t *ip, uint32_t icb, const seg_t *s, uint32_t flags,
                         uint64_t *pblk, uint32_t *got, vfs_op_t *op)
{
    const uint64_t goal = s->have_prev ? s->pext.pblk + s->pext.len + (s->fb - (s->pkey.a + s->pext.len)) : 0;
    if (fs_alloc(fs, goal, (uint32_t)s->n, pblk, got, 0) != 0) return -VFS_ENOSPC;
    fs_dirty(fs, icb);
    ip->blocks += *got;
    if (s->have_prev && !(s->pext.flags & FS_EXT_UNWRITTEN) == !(flags & FS_EXT_UNWRITTEN) &&
        s->pkey.a + s->pext.len == s->fb && s->pext.pblk + s->pext.len == *pblk &&
        s->pext.len + *got <= FS_EXT_MAXLEN) {
        fs_cur_t c;
        if (fs_bt_lookup(bt, s->pkey, &c, op) != 1) return -VFS_EIO;
        fs_dirty(fs, fs_bt_val_cb(&c));
        ((fs_ext_t *)fs_bt_val(bt, &c))->len += *got;
        return 0;
    }
    const fs_ext_t ne = { *pblk, *got, flags };
    const fs_key_t nk = { s->fb, 0 };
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
        if (!fs_cred_root(op->cred) && op->cred->uid != ip->uid && fs_may(op->cred, ip, 4) != 0 && fs_may(op->cred, ip, 1) != 0)
            FAIL(op, VFS_EACCES);
        const uint64_t me[1] = { ip->ino };
        TRY(fs, op, fs_lock(fs, op, me, 1));
        (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_READ, op);
        const uint64_t end = op->off + op->len < ip->size ? op->off + op->len : ip->size;
        p->f = op->off;
        p->g = end > op->off ? end : op->off;
        p->pos = p->f;
        p->state = RD_LOOP;
    }
        /* fallthrough */
    case RD_LOOP: {
        if (p->pos >= p->g) { p->state = RD_DONE; return 0; }
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        fs_bt_t bt;
        fs_extent_bt(fs, &bt, ip, icb);
        const uint64_t fb = p->pos / FS_BLOCK;
        const uint64_t lb = (p->g - 1u) / FS_BLOCK;
        uint64_t left = lb - fb + 1u;
        if (left > FS_CHUNK_BLOCKS) left = FS_CHUNK_BLOCKS;
        seg_t s;
        TRY(fs, op, seg_find(fs, &bt, fb, left, &s, op));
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
        p->io_pending = 1;
        p->io_err = 0;
        p->iop = NULL;
        if (fs_io_submit_read(fs, io, s.pblk, (uint32_t)s.n) != BLK_OK) {
            fs_io_free(fs, io);
            p->io_pending = 0;
            WAIT_EVENT(fs, op);
        }
        p->a = seg_end;
        p->state = RD_WAIT;
        WAIT_IO(op);
    }
    case RD_WAIT:
        if (p->io_pending) WAIT_IO(op);
        if (p->io_err) FAIL(op, p->io_err);
        p->pos = p->a;
        p->state = RD_LOOP;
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
enum { WR_START = 0, WR_SEG, WR_RMW_WAIT, WR_FILL, WR_DATA_WAIT, WR_META, WR_DONE };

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
        if (!fs_cred_root(op->cred) && op->cred->uid != ip->uid && fs_may(op->cred, ip, 2) != 0) FAIL(op, VFS_EACCES);
        const uint64_t me[1] = { ip->ino };
        TRY(fs, op, fs_lock(fs, op, me, 1));
        p->pos = op->off;
        p->state = op->len ? WR_SEG : WR_META;
        return 0;
    }
    case WR_SEG: {
        /* 区間を 1 つ: 揃える -> (txn に入って)割り当て・変換 -> データ */
        if (p->pos >= op->off + op->len) { p->state = WR_META; return 0; }
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        fs_bt_t bt;
        fs_extent_bt(fs, &bt, ip, icb);
        const uint64_t fb = p->pos / FS_BLOCK;
        const uint64_t lb = (op->off + op->len - 1u) / FS_BLOCK;
        uint64_t left = lb - fb + 1u;
        if (left > FS_CHUNK_BLOCKS) left = FS_CHUNK_BLOCKS;
        seg_t s;
        TRY(fs, op, seg_find(fs, &bt, fb, left, &s, op));
        if (alloc_only && s.kind != SEG_HOLE) {   /* 割り当て済み: 飛ばす */
            p->pos = (fb + s.n) * FS_BLOCK;
            return 0;
        }
        const fs_key_t k = { fb, 0 };
        TRY(fs, op, fs_bt_prepare(&bt, k, op));
        /* データの枠は**変える前に**取る(変えた後に枠を待つと、やり直しで新しいブロックを「書いてある」と見て
         * 古い中身を読んで混ぜてしまう)*/
        fs_io_t *wio = NULL;
        if (!alloc_only) {
            wio = fs_io_alloc(fs, (uint32_t)s.n);
            if (wio == NULL) WAIT_EVENT(fs, op);
        }
        if (s.kind != SEG_WRITTEN) {
            if (fs_free_blocks(fs) < s.n + 16u) { if (wio) fs_io_free(fs, wio); FAIL(op, VFS_ENOSPC); }
            const int tb = fs_txn_begin(fs, op, 24);
            if (tb != 0) {
                if (wio) fs_io_free(fs, wio);
                if (tb == FS_MISS) WAIT_EVENT(fs, op);
                FAIL(op, -tb);
            }
            (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
            if (s.kind == SEG_UNWRITTEN) {
                if (ext_convert(fs, &bt, &s, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
            } else {
                uint64_t pb;
                uint32_t got;
                const int r = ext_fill_hole(fs, &bt, ip, icb, &s, alloc_only ? FS_EXT_UNWRITTEN : 0, &pb, &got, op);
                if (r == -VFS_ENOSPC) { if (wio) fs_io_free(fs, wio); fs_txn_end(fs, op); FAIL(op, VFS_ENOSPC); }
                if (r < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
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
        p->io_pending = 0;
        p->io_err = 0;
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
                    if (p->io_pending == 0) { fs_io_free(fs, wio); p->iop = NULL; WAIT_EVENT(fs, op); }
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
        p->state = WR_RMW_WAIT;
        if (p->io_pending) WAIT_IO(op);
    }
        /* fallthrough */
    case WR_RMW_WAIT:
        if (p->io_pending) WAIT_IO(op);
        if (p->io_err) { fs_io_free(fs, (fs_io_t *)p->iop); p->iop = NULL; fs_txn_end(fs, op); FAIL(op, p->io_err); }
        p->state = WR_FILL;
        /* fallthrough */
    case WR_FILL: {
        fs_io_t *wio = (fs_io_t *)p->iop;
        static uint8_t s_blk[FS_BLOCK];
        const uint64_t wbeg = p->pos, wend = op->off + op->len;
        for (uint64_t i = 0; i < p->c; i++) {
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
                kmemcpy(s_blk + (lo - bs), (const uint8_t *)op->buf + (lo - op->off), (size_t)(hi - lo));
                kpi_copy_in(slot, s_blk, FS_BLOCK_LBAS, (p->a + i) * FS_BLOCK_LBAS);
            } else {
                kpi_copy_in(slot, (const uint8_t *)op->buf + (bs - op->off), FS_BLOCK_LBAS, (p->a + i) * FS_BLOCK_LBAS);
            }
        }
        p->io_pending = 1;
        if (fs_io_submit_write(fs, wio, p->a, (uint32_t)p->c) != BLK_OK) {
            p->io_pending = 0;
            WAIT_EVENT(fs, op);   /* 押し返し: 次の周回で出し直す(state はそのまま)*/
        }
        /* 陰性対照: データの完了を待たずに handle を返す(メタデータが先に確定しうる = ordered を破る)*/
        if (g_fs_test_unordered) fs_txn_end(fs, op);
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
    case WR_META: {
        TRY(fs, op, iget_fh(fs, &op->fh, &ip, &icb, op));
        TRY(fs, op, fs_txn_begin(fs, op, 4));
        (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
        fs_dirty(fs, icb);
        fs_wcc_of(ip, &op->pre);
        if (op->off + op->len > ip->size) ip->size = op->off + op->len;
        /* root でない人が書いたら suid と(グループ実行つきの)sgid を落とす(file_remove_privs)*/
        if (!alloc_only && !fs_cred_root(op->cred)) {
            ip->mode &= ~04000u;
            if ((ip->mode & 02010u) == 02010u) ip->mode &= ~02000u;
        }
        fs_touch(fs, ip, alloc_only ? 0 : 1, 1);
        fs_attr_of(fs, ip, &op->attr);
        op->count = op->len;
        FAIL(op, VFS_OK);
    }
    default:
        FAIL(op, VFS_EIO);
    }
}

/* ---- 切り詰め(SETATTR の大きさ)---- */
enum { TR_START = 0, TR_ZERO_READ, TR_ZERO_WAIT, TR_ZERO_WWAIT, TR_FREE, TR_META };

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
        static uint8_t s_blk[FS_BLOCK];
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
        const fs_key_t top = { ~0ull, 0 };
        int r = fs_bt_floor(&bt, top, &c, op);
        TRY(fs, op, r);
        if (r == 0) { p->state = TR_META; return 0; }
        const fs_key_t ek = fs_bt_key(&bt, &c);
        const fs_ext_t *e = (const fs_ext_t *)fs_bt_val(&bt, &c);
        if (ek.a + e->len <= nb) { p->state = TR_META; return 0; }
        TRY(fs, op, fs_bt_prepare(&bt, ek, op));
        TRY(fs, op, fs_txn_begin(fs, op, 24));
        (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
        const uint32_t leaf = c.cb[0];
        unsigned n = 0;
        for (;;) {
            r = fs_bt_floor(&bt, top, &c, op);
            if (r != 1 || c.cb[0] != leaf || n >= 16u) break;
            const fs_key_t k2 = fs_bt_key(&bt, &c);
            fs_ext_t *e2 = (fs_ext_t *)fs_bt_val(&bt, &c);
            if (k2.a + e2->len <= nb) break;
            fs_dirty(fs, icb);
            if (k2.a >= nb) {
                const uint64_t pb = e2->pblk;
                const uint32_t len = e2->len;
                if (fs_bt_delete(&bt, k2, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
                fs_txn_free(fs, pb, len, 0);
                ip->blocks -= len;
                if (*bt.rootp == 0) { n++; break; }
            } else {
                const uint32_t keep = (uint32_t)(nb - k2.a);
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
        TRY(fs, op, fs_txn_begin(fs, op, 4));
        (void)fs_tok_acquire(fs, TOK_INODE, ip->ino, TOK_WRITE, op);
        fs_dirty(fs, icb);
        fs_wcc_of(ip, &op->pre);
        if (ip->size != nsize) fs_touch(fs, ip, 1, 1);
        ip->size = nsize;
        if (!fs_cred_root(op->cred)) {   /* 大きさを変えるのも書き込み(file_remove_privs)*/
            ip->mode &= ~04000u;
            if ((ip->mode & 02010u) == 02010u) ip->mode &= ~02000u;
        }
        fs_setattr_apply(fs, ip, op);
        fs_attr_of(fs, ip, &op->attr);
        FAIL(op, VFS_OK);
    }
    default:
        FAIL(op, VFS_EIO);
    }
}

int fs_file_step(fs_t *fs, vfs_op_t *op)
{
    for (int k = 0; k < 64; k++) {
        int r;
        if (op->type == VFS_OP_READ) r = do_read(fs, op);
        else if (op->type == VFS_OP_SETATTR) r = do_truncate(fs, op);
        else r = do_write(fs, op);
        if (r == 1 || op->p.wait != W_NONE) return r;
        /* 待たずに次の状態へ進んだ: 同じ呼び出しで続ける(区切りは呼ぶ側の時間の上限)*/
        if (k >= 3) { op->p.wait = W_NONE; return 0; }
    }
    return 0;
}

/* ---- orphan の解放 ---- */
static int free_leaf_extents(fs_bt_t *bt, uint8_t *leaf, void *arg)
{
    fs_inode_t *ip = (fs_inode_t *)arg;
    const fs_btn_t *n = (const fs_btn_t *)(void *)leaf;
    if (bt->tree != FS_TREE_EXTENT) return 0;
    for (uint32_t i = 0; i < n->nkeys; i++) {
        const fs_ext_t *e = (const fs_ext_t *)(void *)(leaf + FS_BT_HDR + i * 32u + 16u);
        fs_txn_free(bt->fs, e->pblk, e->len, 0);
        if (ip->blocks >= e->len) ip->blocks -= e->len;
    }
    return 0;
}

static void orphan_remove(fs_t *fs, uint64_t ino)
{
    for (uint32_t i = 0; i < fs->norphan; i++) {
        if (fs->orphan[i] == ino) {
            fs->orphan[i] = fs->orphan[--fs->norphan];
            return;
        }
    }
}

int fs_reap_step(fs_t *fs, vfs_op_t *op)
{
    fs_inode_t *ip;
    uint32_t icb;
    const uint64_t ino = op->fh.ino;
    const uint64_t me[1] = { ino };
    TRY(fs, op, fs_lock(fs, op, me, 1));
    const int r = fs_iget(fs, ino, &ip, &icb, op);
    if (r == FS_MISS) WAIT_EVENT(fs, op);
    if (r < 0 || ip->nlink != 0 || !(ip->flags & FS_IF_ORPHAN)) {
        orphan_remove(fs, ino);   /* reap_busy は op が本当に終わったとき(fs_ops.c の reap_done)に下ろす */
        FAIL(op, VFS_OK);
    }
    if ((ip->flags & FS_IF_LONGLNK) && ip->root != 0) {   /* 長いシンボリックリンクの行き先のブロック */
        TRY(fs, op, fs_txn_begin(fs, op, 8));
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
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
    if (ip->root != 0) {
        fs_bt_t bt;
        fs_extent_bt(fs, &bt, ip, icb);
        const fs_key_t z = { 0, 0 };
        TRY(fs, op, fs_bt_prepare(&bt, z, op));
        TRY(fs, op, fs_txn_begin(fs, op, 24));
        if (fs_iget(fs, ino, &ip, &icb, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
        fs_dirty(fs, icb);
        fs_extent_bt(fs, &bt, ip, icb);
        const int pr = fs_bt_pop_leftmost(&bt, op, free_leaf_extents, ip);
        fs_txn_end(fs, op);
        if (pr < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
        WAIT_EVENT(fs, op);   /* 次の周回で次の葉(一気にやらない)*/
    }
    const fs_key_t ik = { ino, 0 };
    TRY(fs, op, fs_bt_prepare(&fs->itree, ik, op));
    TRY(fs, op, fs_txn_begin(fs, op, 16));
    if (fs_bt_delete(&fs->itree, ik, op) < 0) { fs->ro = 1; FAIL(op, VFS_EIO); }
    fs_txn_end(fs, op);
    orphan_remove(fs, ino);
    fs->st.reaped++;
    FAIL(op, VFS_OK);
}
