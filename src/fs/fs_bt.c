/*=================================================================
 * FS の B+ 木(inode / extent / ディレクトリで共通。段階 2)。
 *
 * 節(4 KiB): fs_btn_t(48 バイト)の後ろに項目を並べる。
 *   葉:   key(16)+ 値(vsize)。key の昇順。
 *   内側: key(16)+ 子の番地(8)。key[i] は子 i の部分木の key の下限(分けたときの値。消しても直さない)。
 *         探すときは「key[i] <= 探す key の最大の i」(無ければ 0)の子へ降りる。
 * 消すときは釣り合わせない(葉が空になったら親から外して解放し、根の子が 1 つになったら根を縮める)。
 * 変える関数は、道が揃っていること(fs_bt_prepare)を前提にする(途中で読みを待たない)。
 * ===============================================================*/
#include "fs_int.h"

#define NODE_CAP_INNER ((FS_BLOCK - FS_BT_HDR) / 24u)   /* 168 */

uint32_t fs_bt_leaf_cap(uint16_t vsize) { return (FS_BLOCK - FS_BT_HDR) / (16u + vsize); }

static inline fs_btn_t *nhdr(fs_t *fs, uint32_t cb) { return (fs_btn_t *)(void *)fs_bdata(fs, cb); }
static inline uint8_t *nent(fs_t *fs, uint32_t cb) { return fs_bdata(fs, cb) + FS_BT_HDR; }
static inline uint32_t esz(const fs_bt_t *bt, int level) { return level ? 24u : 16u + bt->vsize; }
static inline fs_key_t ekey(const uint8_t *e) { fs_key_t k; kmemcpy(&k, e, 16); return k; }
static inline uint64_t echild(const uint8_t *e) { uint64_t v; kmemcpy(&v, e + 16, 8); return v; }
static inline uint32_t ncap(const fs_bt_t *bt, int level) { return level ? NODE_CAP_INNER : fs_bt_leaf_cap(bt->vsize); }

void fs_bt_init(fs_bt_t *bt, fs_t *fs, uint64_t *rootp, uint32_t root_cb, uint16_t tree, uint16_t vsize, uint64_t owner)
{
    bt->fs = fs;
    bt->rootp = rootp;
    bt->root_cb = root_cb;
    bt->tree = tree;
    bt->vsize = vsize;
    bt->owner = owner;
}

/* 節を引いて形を確かめる。番号 / FS_MISS / -VFS_EIO */
static int get_node(fs_bt_t *bt, uint64_t blk, int want_level, vfs_op_t *op)
{
    const int cb = fs_bget(bt->fs, blk, op);
    if (cb < 0) return cb;
    const fs_btn_t *n = nhdr(bt->fs, (uint32_t)cb);
    const uint32_t magic = n->level ? FS_MAGIC_BT_NODE : FS_MAGIC_BT_LEAF;
    if (n->h.magic != magic || n->tree != bt->tree || (want_level >= 0 && n->level != want_level) ||
        n->nkeys > ncap(bt, n->level) || (n->level == 0 && n->vsize != bt->vsize) || n->h.owner != bt->owner) {
        osal_log(OSAL_LOG_ERR, "fs: B+ 木の節 %llu の形が合わない(木 %u / 段 %u / 数 %u / 持ち主 %llu)\n",
                 (unsigned long long)blk, n->tree, n->level, n->nkeys, (unsigned long long)n->h.owner);
        bt->fs->ro = 1;
        bt->fs->st.self_err++;
        return -VFS_EIO;
    }
    return cb;
}

/* 降りる。葉の slot = key 以上の最初(lower bound)。0 / FS_MISS / 負 */
static int descend(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op)
{
    c->height = 0;
    uint64_t blk = *bt->rootp;
    if (blk == 0) return 0;
    int cb = get_node(bt, blk, -1, op);
    if (cb < 0) return cb;
    const int h = nhdr(bt->fs, (uint32_t)cb)->level + 1;
    if (h > (int)FS_BT_MAXH) { bt->fs->ro = 1; return -VFS_EIO; }
    for (int lv = h - 1; lv >= 0; lv--) {
        if (lv != h - 1) {
            cb = get_node(bt, blk, lv, op);
            if (cb < 0) return cb;
        }
        const fs_btn_t *n = nhdr(bt->fs, (uint32_t)cb);
        const uint8_t *e = nent(bt->fs, (uint32_t)cb);
        const uint32_t sz = esz(bt, lv);
        c->cb[lv] = (uint32_t)cb;
        if (lv > 0) {
            int s = 0;
            for (int i = 1; i < n->nkeys; i++) {
                if (fs_key_cmp(ekey(e + (uint32_t)i * sz), key) <= 0) s = i; else break;
            }
            if (n->nkeys == 0) { bt->fs->ro = 1; return -VFS_EIO; }
            c->slot[lv] = s;
            blk = echild(e + (uint32_t)s * sz);
        } else {
            int lo = 0, hi = n->nkeys;
            while (lo < hi) {
                const int mid = (lo + hi) / 2;
                if (fs_key_cmp(ekey(e + (uint32_t)mid * sz), key) < 0) lo = mid + 1; else hi = mid;
            }
            c->slot[0] = lo;
        }
    }
    c->height = h;
    return 0;
}

fs_key_t fs_bt_key(fs_bt_t *bt, const fs_cur_t *c)
{
    return ekey(nent(bt->fs, c->cb[0]) + (uint32_t)c->slot[0] * esz(bt, 0));
}

void *fs_bt_val(fs_bt_t *bt, const fs_cur_t *c)
{
    return nent(bt->fs, c->cb[0]) + (uint32_t)c->slot[0] * esz(bt, 0) + 16u;
}

uint32_t fs_bt_val_cb(const fs_cur_t *c) { return c->cb[0]; }

/* 段 lv の節の slot 番目の子から、一番左(dir > 0)/ 右(dir < 0)へ葉まで降りる */
static int descend_edge(fs_bt_t *bt, fs_cur_t *c, int lv, int dir, vfs_op_t *op)
{
    while (lv > 0) {
        const uint8_t *e = nent(bt->fs, c->cb[lv]);
        const uint64_t child = echild(e + (uint32_t)c->slot[lv] * 24u);
        const int cb = get_node(bt, child, lv - 1, op);
        if (cb < 0) return cb;
        lv--;
        c->cb[lv] = (uint32_t)cb;
        const int nk = nhdr(bt->fs, (uint32_t)cb)->nkeys;
        c->slot[lv] = dir > 0 ? 0 : (lv > 0 ? nk - 1 : nk - 1);
        if (lv > 0 && nk == 0) { bt->fs->ro = 1; return -VFS_EIO; }
    }
    return 0;
}

/* 次の項目へ(今の位置の次)。1 / 0(終わり)/ FS_MISS */
int fs_bt_next(fs_bt_t *bt, fs_cur_t *c, vfs_op_t *op)
{
    if (c->height == 0) return 0;
    c->slot[0]++;
    for (;;) {
        if (c->slot[0] < nhdr(bt->fs, c->cb[0])->nkeys) return 1;
        int lv = 1;
        while (lv < c->height && c->slot[lv] + 1 >= nhdr(bt->fs, c->cb[lv])->nkeys) lv++;
        if (lv >= c->height) { c->slot[0] = nhdr(bt->fs, c->cb[0])->nkeys; return 0; }
        c->slot[lv]++;
        const int r = descend_edge(bt, c, lv, 1, op);
        if (r < 0) return r;
        /* 空の葉なら続けて次へ */
    }
}

/* 前の項目へ(今の位置の前)。1 / 0(先頭より前)/ FS_MISS */
int fs_bt_prev(fs_bt_t *bt, fs_cur_t *c, vfs_op_t *op)
{
    if (c->height == 0) return 0;
    for (;;) {
        if (c->slot[0] > 0) { c->slot[0]--; return 1; }
        int lv = 1;
        while (lv < c->height && c->slot[lv] == 0) lv++;
        if (lv >= c->height) return 0;
        c->slot[lv]--;
        const int r = descend_edge(bt, c, lv, -1, op);
        if (r < 0) return r;
        c->slot[0] = nhdr(bt->fs, c->cb[0])->nkeys;   /* 末尾の後ろ -> 次の周回で 1 つ戻る */
    }
}

int fs_bt_seek(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op)
{
    const int r = descend(bt, key, c, op);
    if (r < 0) return r;
    if (c->height == 0) return 0;
    if (c->slot[0] < nhdr(bt->fs, c->cb[0])->nkeys) return 1;
    c->slot[0]--;   /* next が +1 する */
    return fs_bt_next(bt, c, op);
}

int fs_bt_lookup(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op)
{
    const int r = descend(bt, key, c, op);
    if (r < 0) return r;
    if (c->height == 0) return 0;
    if (c->slot[0] < nhdr(bt->fs, c->cb[0])->nkeys && fs_key_cmp(fs_bt_key(bt, c), key) == 0) return 1;
    return 0;
}

int fs_bt_floor(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op)
{
    const int r = descend(bt, key, c, op);
    if (r < 0) return r;
    if (c->height == 0) return 0;
    if (c->slot[0] < nhdr(bt->fs, c->cb[0])->nkeys && fs_key_cmp(fs_bt_key(bt, c), key) == 0) return 1;
    return fs_bt_prev(bt, c, op);
}

int fs_bt_prepare(fs_bt_t *bt, fs_key_t key, vfs_op_t *op)
{
    fs_cur_t c;
    const int r = descend(bt, key, &c, op);
    return r < 0 ? r : 0;
}

/* ---- 変える ---- */
static int new_node(fs_bt_t *bt, int level, uint64_t goal, uint32_t *cbo)
{
    uint64_t pblk;
    uint32_t got;
    if (fs_alloc(bt->fs, goal, 1, &pblk, &got, 1) != 0) return -VFS_ENOSPC;
    const int cb = fs_bnew(bt->fs, pblk);
    if (cb < 0) { fs_txn_free(bt->fs, pblk, 1, 1); return -VFS_EIO; }
    fs_dirty(bt->fs, (uint32_t)cb);
    fs_btn_t *n = nhdr(bt->fs, (uint32_t)cb);
    n->h.magic = level ? FS_MAGIC_BT_NODE : FS_MAGIC_BT_LEAF;
    n->h.blkno = pblk;
    n->h.owner = bt->owner;
    n->level = (uint16_t)level;
    n->nkeys = 0;
    n->vsize = level ? 0 : bt->vsize;
    n->tree = bt->tree;
    *cbo = (uint32_t)cb;
    return 0;
}

static void set_root(fs_bt_t *bt, uint64_t blk)
{
    if (bt->root_cb != 0xFFFFFFFFu) fs_dirty(bt->fs, bt->root_cb);
    *bt->rootp = blk;
}

/* 節 cb の slot に項目(key + 本体)を入れる。入り切らなければ分けて、右の節を *rcb、その先頭の key を *sep に */
static int node_insert(fs_bt_t *bt, uint32_t cb, int level, int slot, fs_key_t key, const void *body,
                       int *split, uint32_t *rcb, fs_key_t *sep)
{
    fs_t *fs = bt->fs;
    fs_btn_t *n = nhdr(fs, cb);
    const uint32_t sz = esz(bt, level);
    const uint32_t bsz = sz - 16u;
    *split = 0;
    fs_dirty(fs, cb);
    if (n->nkeys < ncap(bt, level)) {
        uint8_t *e = nent(fs, cb);
        kmemmove(e + (uint32_t)(slot + 1) * sz, e + (uint32_t)slot * sz, (uint32_t)(n->nkeys - slot) * sz);
        kmemcpy(e + (uint32_t)slot * sz, &key, 16);
        kmemcpy(e + (uint32_t)slot * sz + 16u, body, bsz);
        n->nkeys++;
        return 0;
    }
    /* 分ける: 半分を右の新しい節へ */
    uint32_t r;
    const int rc = new_node(bt, level, n->h.blkno, &r);
    if (rc) return rc;
    n = nhdr(fs, cb);
    fs_btn_t *rn = nhdr(fs, r);
    const int total = n->nkeys;
    const int left = total / 2;
    kmemcpy(nent(fs, r), nent(fs, cb) + (uint32_t)left * sz, (uint32_t)(total - left) * sz);
    rn->nkeys = (uint16_t)(total - left);
    n->nkeys = (uint16_t)left;
    uint32_t tgt = cb;
    if (slot > left) { tgt = r; slot -= left; }
    else if (slot == left && level == 0) { tgt = r; slot = 0; }
    fs_btn_t *tn = nhdr(fs, tgt);
    uint8_t *e = nent(fs, tgt);
    kmemmove(e + (uint32_t)(slot + 1) * sz, e + (uint32_t)slot * sz, (uint32_t)(tn->nkeys - slot) * sz);
    kmemcpy(e + (uint32_t)slot * sz, &key, 16);
    kmemcpy(e + (uint32_t)slot * sz + 16u, body, bsz);
    tn->nkeys++;
    *split = 1;
    *rcb = r;
    *sep = ekey(nent(fs, r));
    return 0;
}

int fs_bt_insert(fs_bt_t *bt, fs_key_t key, const void *val, vfs_op_t *op)
{
    fs_t *fs = bt->fs;
    fs_cur_t c;
    const int r = descend(bt, key, &c, op);
    if (r < 0) return r == FS_MISS ? -VFS_EIO : r;   /* 揃えてあるはず */
    if (c.height == 0) {
        uint32_t cb;
        const int rc = new_node(bt, 0, 0, &cb);
        if (rc) return rc;
        fs_btn_t *n = nhdr(fs, cb);
        kmemcpy(nent(fs, cb), &key, 16);
        kmemcpy(nent(fs, cb) + 16u, val, bt->vsize);
        n->nkeys = 1;
        set_root(bt, n->h.blkno);
        return 0;
    }
    if (c.slot[0] < nhdr(fs, c.cb[0])->nkeys && fs_key_cmp(fs_bt_key(bt, &c), key) == 0) return -VFS_EEXIST;
    int split;
    uint32_t rcb;
    fs_key_t sep;
    int rc = node_insert(bt, c.cb[0], 0, c.slot[0], key, val, &split, &rcb, &sep);
    if (rc) return rc;
    int lv = 1;
    while (split) {
        const uint64_t rblk = nhdr(fs, rcb)->h.blkno;
        if (lv >= c.height) {
            /* 根を分けた: 新しい根(子 2 つ)*/
            uint32_t root;
            rc = new_node(bt, lv, nhdr(fs, c.cb[lv - 1])->h.blkno, &root);
            if (rc) return rc;
            fs_btn_t *n = nhdr(fs, root);
            uint8_t *e = nent(fs, root);
            const fs_key_t zero = { 0, 0 };
            const uint64_t lblk = nhdr(fs, c.cb[lv - 1])->h.blkno;
            kmemcpy(e, &zero, 16); kmemcpy(e + 16, &lblk, 8);
            kmemcpy(e + 24, &sep, 16); kmemcpy(e + 40, &rblk, 8);
            n->nkeys = 2;
            set_root(bt, n->h.blkno);
            return 0;
        }
        rc = node_insert(bt, c.cb[lv], lv, c.slot[lv] + 1, sep, &rblk, &split, &rcb, &sep);
        if (rc) return rc;
        lv++;
    }
    return 0;
}

/* 段 lv の節の slot 番目の項目を外す */
static void node_remove(fs_bt_t *bt, uint32_t cb, int lv, int slot)
{
    fs_t *fs = bt->fs;
    fs_btn_t *n = nhdr(fs, cb);
    const uint32_t sz = esz(bt, lv);
    uint8_t *e = nent(fs, cb);
    fs_dirty(fs, cb);
    kmemmove(e + (uint32_t)slot * sz, e + (uint32_t)(slot + 1) * sz, (uint32_t)(n->nkeys - slot - 1) * sz);
    n->nkeys--;
    kmemset(e + (uint32_t)n->nkeys * sz, 0, sz);
}

static void free_node(fs_bt_t *bt, uint32_t cb)
{
    const uint64_t blk = nhdr(bt->fs, cb)->h.blkno;
    fs_txn_free(bt->fs, blk, 1, 1);
    fs_bforget(bt->fs, blk);
}

/* 葉(段 0)が空になった後の始末: 空の節を親から外して解放し、根の子が 1 つなら根を縮める */
static void shrink_after(fs_bt_t *bt, fs_cur_t *c)
{
    fs_t *fs = bt->fs;
    int lv = 0;
    while (lv < c->height && nhdr(fs, c->cb[lv])->nkeys == 0) {
        if (lv == c->height - 1) {   /* 根が空 */
            free_node(bt, c->cb[lv]);
            set_root(bt, 0);
            return;
        }
        free_node(bt, c->cb[lv]);
        node_remove(bt, c->cb[lv + 1], lv + 1, c->slot[lv + 1]);
        lv++;
    }
    /* 根(内側)の子が 1 つになったら縮める */
    int top = c->height - 1;
    while (top > 0 && nhdr(fs, c->cb[top])->nkeys == 1) {
        const uint64_t child = echild(nent(fs, c->cb[top]));
        free_node(bt, c->cb[top]);
        set_root(bt, child);
        top--;
    }
}

int fs_bt_delete(fs_bt_t *bt, fs_key_t key, vfs_op_t *op)
{
    fs_cur_t c;
    const int r = fs_bt_lookup(bt, key, &c, op);
    if (r < 0) return r == FS_MISS ? -VFS_EIO : r;
    if (r == 0) return -VFS_ENOENT;
    node_remove(bt, c.cb[0], 0, c.slot[0]);
    if (nhdr(bt->fs, c.cb[0])->nkeys == 0 || (c.height > 1 && nhdr(bt->fs, c.cb[c.height - 1])->nkeys == 1)) shrink_after(bt, &c);
    return 0;
}

int fs_bt_pop_leftmost(fs_bt_t *bt, vfs_op_t *op, int (*leaf_fn)(fs_bt_t *, uint8_t *, void *), void *arg)
{
    const fs_key_t zero = { 0, 0 };
    fs_cur_t c;
    const int r = descend(bt, zero, &c, op);
    if (r < 0) return r;
    if (c.height == 0) return 0;
    if (leaf_fn) {
        const int lr = leaf_fn(bt, fs_bdata(bt->fs, c.cb[0]), arg);
        if (lr < 0) return lr;
    }
    fs_dirty(bt->fs, c.cb[0]);
    nhdr(bt->fs, c.cb[0])->nkeys = 0;
    shrink_after(bt, &c);
    return *bt->rootp ? 1 : 0;
}
