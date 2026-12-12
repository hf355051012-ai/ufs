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
        FS_SET_RO(bt->fs);
        bt->fs->st.self_err++;
        return -VFS_EIO;
    }
    return cb;
}

/* 降りる。葉の slot = key 以上の最初(lower bound)。0 / FS_MISS / 負。
 * wtop(段階 12、複数コア): 段 wtop 以下の節を書きのトークンで、それより上を読みのトークンで引く(根の近くを全部のノードで
 * 分け合う)。WT_ALL = 全部の段と根の番地(inode の木では SB)を書きで。根の番地を変えるのは WT_ALL のときだけ */
#define WT_ALL 64
static int descend1(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op, int wtop)
{
    fs_t *fs = bt->fs;
    c->height = 0;
    const uint8_t save = fs->tok_intent;
    if (fs->multi && bt->root_cb != 0xFFFFFFFFu && bt->root_cb == fs->sb_cb) {
        /* inode の木: 根の番地は SB の中。SB のトークンを確かめる(返した後なら読み直す)*/
        if (wtop < WT_ALL) fs->tok_intent = TK_R;
        const int r = fs_bget(fs, 0, op);
        fs->tok_intent = save;
        if (r < 0) return r;
    }
    uint64_t blk = *bt->rootp;
    if (blk == 0) return 0;
    if (wtop < WT_ALL) fs->tok_intent = TK_R;
    int cb = get_node(bt, blk, -1, op);
    fs->tok_intent = save;
    if (cb < 0) return cb;
    const int h = nhdr(bt->fs, (uint32_t)cb)->level + 1;
    if (h > (int)FS_BT_MAXH) { FS_SET_RO(bt->fs); return -VFS_EIO; }
    if (wtop < WT_ALL && wtop >= h) return descend1(bt, key, c, op, WT_ALL);   /* 根の番地も変わり得る */
    if (wtop < WT_ALL && h - 1 <= wtop) {
        /* 根を書く: 書きで引き直す */
        cb = get_node(bt, blk, -1, op);
        if (cb < 0) return cb;
    }
    for (int lv = h - 1; lv >= 0; lv--) {
        if (lv != h - 1) {
            if (lv > wtop) fs->tok_intent = TK_R;
            cb = get_node(bt, blk, lv, op);
            fs->tok_intent = save;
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
            if (n->nkeys == 0) { FS_SET_RO(bt->fs); return -VFS_EIO; }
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

/* 降りた道で、変える操作が書くかもしれない一番上の段: 葉から上へ、分かれも空きもしない最初の節(4 つの余裕: 同じ呼び出しで
 * 同じ葉に何度か入れる操作がある)。根が縮むかもしれない(項目 2 以下)・全部の段が分かれ得るなら WT_ALL(根の番地も変わる)*/
/* changing = 変える段(txn の handle を持つ): 揃える段で 4 つの余裕を見て書きのトークンを取ってあるので、1 つ入れる・外すだけの
 * 余裕で見る。前は変える段でも 4 つの余裕で見直し、同じ操作が葉に入れた後に親の inode を引き直すと「上の段も要る」となり、
 * 持っていないトークンを待って EIO になった(4 ノードのメタデータの測定の CREATE)*/
/* 段階 12: 複数コアの inode の木の葉は、受け持つノードが 1 つの inode だけを持つ(違うノードの inode が同じ葉にあると、
 * 両方のノードの WRITE が inode を書くたびに葉の書きのトークンを往復させた。ファイルの少ない fio の 4k 書きで 15k IOPS)。
 * 鍵はハッシュの順で、ノードはハッシュの範囲で決まる(fs_route_ino)ので、ノードの境で葉を分ければ続いた範囲になる */
static inline uint32_t key_node(fs_key_t k) { return (uint32_t)((k.a * (uint64_t)fs_node_count()) >> 32); }
static int split_by_node(const fs_bt_t *bt, int level)
{
    return level == 0 && bt->tree == FS_TREE_INODE && bt->fs->multi && fs_node_count() > 1u;
}
/* 葉 cb に鍵 key を入れるとき、ほかのノードの鍵と分ける位置。-1 = 分けなくてよい。
 * key と同じノードの鍵が [g1, g2) にあるとき、g1 > 0 なら g1 で(key は右へ)、でなければ g2 で(key は左へ)分ける */
static int node_split_pos(const fs_bt_t *bt, uint32_t cb, fs_key_t key, int *key_right)
{
    const fs_btn_t *n = nhdr(bt->fs, cb);
    const uint8_t *e = nent(bt->fs, cb);
    const uint32_t sz = esz(bt, 0), kn = key_node(key);
    int g1 = 0, g2 = n->nkeys;
    while (g1 < n->nkeys && key_node(ekey(e + (uint32_t)g1 * sz)) < kn) g1++;
    g2 = g1;
    while (g2 < n->nkeys && key_node(ekey(e + (uint32_t)g2 * sz)) == kn) g2++;
    if (g1 > 0) { *key_right = 1; return g1; }
    if (g2 < n->nkeys) { *key_right = 0; return g2; }
    return -1;
}

static int write_top(const fs_bt_t *bt, const fs_cur_t *c, int changing, fs_key_t key)
{
    const int h = c->height;
    int kr;
    const uint32_t m = changing ? 1u : 4u, lo = changing ? 1u : 2u;
    if (h == 0) return WT_ALL;
    if (h >= 2 && nhdr(bt->fs, c->cb[h - 1])->nkeys <= 2u) return WT_ALL;
    for (int lv = 0; lv < h; lv++) {
        const fs_btn_t *n = nhdr(bt->fs, c->cb[lv]);
        if (lv == 0 && split_by_node(bt, 0) && node_split_pos(bt, c->cb[0], key, &kr) >= 0) continue;   /* ノードの境で分かれる */
        if (n->nkeys + m <= ncap(bt, lv) - (changing ? 0u : 1u) && n->nkeys > lo) return lv;
    }
    return WT_ALL;
}

/* 複数コアの inode の木: まず内側を読みで降り、葉が分かれる・空になるかもしれなければ、変わり得る段だけを書きで降り直す。
 * 前は SB と全部の段を書きで取り直し、葉が分かれるたびに全部のノードが SB の枠を往復させた(段階 12)*/
static int descend(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op)
{
    fs_t *fs = bt->fs;
    if (!fs->multi || bt->tree != FS_TREE_INODE || fs->tok_intent != TK_W) return descend1(bt, key, c, op, WT_ALL);
    int r = descend1(bt, key, c, op, 0);
    if (r < 0 || fs->tok_leaf_only) return r;
    const int changing = op != NULL && op->p.handle != 0;
    const int wtop = write_top(bt, c, changing, key);
    if (wtop == 0) return 0;
    if (wtop >= WT_ALL) return descend1(bt, key, c, op, WT_ALL);
    r = descend1(bt, key, c, op, wtop);
    if (r < 0) return r;
    if (write_top(bt, c, changing, key) > wtop) return descend1(bt, key, c, op, WT_ALL);   /* 降り直す間に変わった */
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
        if (lv > 0 && nk == 0) { FS_SET_RO(bt->fs); return -VFS_EIO; }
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
    int key_right = 0;
    const int npos = split_by_node(bt, level) ? node_split_pos(bt, cb, key, &key_right) : -1;
    if (npos < 0 && n->nkeys < ncap(bt, level)) {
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
    const int left = npos >= 0 ? npos : total / 2;
    kmemcpy(nent(fs, r), nent(fs, cb) + (uint32_t)left * sz, (uint32_t)(total - left) * sz);
    kmemset(nent(fs, cb) + (uint32_t)left * sz, 0, (uint32_t)(total - left) * sz);
    rn->nkeys = (uint16_t)(total - left);
    n->nkeys = (uint16_t)left;
    uint32_t tgt = cb;
    if (npos >= 0) { if (key_right) { tgt = r; slot -= left; } }   /* ノードの境: key と同じノードの側へ */
    else if (slot > left) { tgt = r; slot -= left; }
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
    if (split && c.height >= 2) {
        /* ノードの境で分けると、左に新しい鍵だけが残り、元の項目が全部右へ行くことがある。親の子 0 の鍵は下限の目安(古くて
         * よい)なので元の最小の鍵のままで、右の先頭と同じになる(内側の節に同じ鍵が 2 つ)。左の本当の最小まで下げる */
        uint8_t *pe = nent(fs, c.cb[1]) + (uint32_t)c.slot[1] * esz(bt, 1);
        const fs_key_t lk = ekey(nent(fs, c.cb[0]));
        if (fs_key_cmp(lk, ekey(pe)) < 0) { fs_dirty(fs, c.cb[1]); kmemcpy(pe, &lk, 16); }
    }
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
