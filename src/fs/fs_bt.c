/*=================================================================
 * FS の B+ 木(inode / extent / ディレクトリで共通。段階 2)。
 *
 * 節(4 KiB): fs_btn_t(48 バイト)の後ろに項目を並べる。
 *   葉:   key(8)+ 値(vsize)。key の昇順。ディレクトリの葉は値に名前の位置を持ち、名前は後ろから置く(版 4)。
 *         ファイルの extent は 10 個まで inode の中に同じ並びで置き(根が 0 の間)、超えたら葉のブロックへ移す(版 4)。
 *   内側: key(8)+ 子の番地(8)。key[i] は子 i の部分木の key の下限(分けたときの値。消しても直さない)。
 *         探すときは「key[i] <= 探す key の最大の i」(無ければ 0)の子へ降りる。
 * 消したとき: 空になった葉は親から外して解放し、根の子が 1 つになったら根を縮める。節が半分以下になり、隣の節と合わせて
 * 1 つに収まるなら、右を左へ合わせて右を解放する(段階 16.5)。隣が揃っていない・トークンが無いときは合わせない
 * (次に消すときにまた見る)。詰まり具合だけの処理なので、合わせなくても木は正しい。
 * 変える関数は、道が揃っていること(fs_bt_prepare)を前提にする(途中で読みを待たない)。
 * ===============================================================*/
#include "fs_int.h"

#define NODE_CAP_INNER ((FS_BLOCK - FS_BT_HDR) / 16u)   /* 253 */

uint32_t fs_bt_leaf_cap(uint16_t vsize) { return (FS_BLOCK - FS_BT_HDR) / (FS_BT_KEY + vsize); }

static inline fs_btn_t *nhdr(fs_t *fs, uint32_t cb) { return (fs_btn_t *)(void *)fs_bdata(fs, cb); }
static inline uint8_t *nent(fs_t *fs, uint32_t cb) { return fs_bdata(fs, cb) + FS_BT_HDR; }
static inline uint32_t esz(const fs_bt_t *bt, int level) { return level ? 16u : FS_BT_KEY + bt->vsize; }
static inline fs_key_t ekey(const uint8_t *e) { fs_key_t k; kmemcpy(&k, e, FS_BT_KEY); return k; }
static inline uint64_t echild(const uint8_t *e) { uint64_t v; kmemcpy(&v, e + FS_BT_KEY, 8); return v; }
static inline uint32_t ncap(const fs_bt_t *bt, int level) { return level ? NODE_CAP_INNER : fs_bt_leaf_cap(bt->vsize); }

void fs_bt_init(fs_bt_t *bt, fs_t *fs, uint64_t *rootp, uint32_t root_cb, uint16_t tree, uint16_t vsize, uint64_t owner)
{
    bt->fs = fs;
    bt->rootp = rootp;
    bt->root_cb = root_cb;
    bt->tree = tree;
    bt->vsize = vsize;
    bt->owner = owner;
    bt->root_blk = 0;
    bt->inl = NULL;
}

/* 葉の項目の数と並び。cursor が inode の中(版 4)を指していればそこ */
static inline uint16_t *lcnt(const fs_bt_t *bt, const fs_cur_t *c) { return c->inl ? &bt->inl->inl.n : &nhdr(bt->fs, c->cb[0])->nkeys; }
static inline uint8_t *lent(const fs_bt_t *bt, const fs_cur_t *c) { return c->inl ? bt->inl->inl.e : nent(bt->fs, c->cb[0]); }

/* ---- ディレクトリの葉(版 4)---- 固定の項目を前から(鍵の順)、名前を後ろから隙間なく。heap = 名前の一番前 */
#define DSZ (FS_BT_KEY + (uint32_t)sizeof(fs_dslot_t))   /* 20 */
static inline fs_dslot_t *dslot(uint8_t *leaf, int i) { return (fs_dslot_t *)(void *)(leaf + FS_BT_HDR + (uint32_t)i * DSZ + FS_BT_KEY); }
static inline int dfits(const fs_btn_t *n, uint32_t namelen) { return FS_BT_HDR + (n->nkeys + 1u) * DSZ + namelen <= n->heap; }
static void dput(uint8_t *leaf, int slot, fs_key_t key, uint64_t ino, uint8_t type, const uint8_t *name, uint32_t len)
{
    fs_btn_t *n = (fs_btn_t *)(void *)leaf;
    uint8_t *e = leaf + FS_BT_HDR + (uint32_t)slot * DSZ;
    kmemmove(e + DSZ, e, (uint32_t)(n->nkeys - slot) * DSZ);
    n->heap = (uint16_t)(n->heap - len);
    kmemcpy(leaf + n->heap, name, len);
    kmemcpy(e, &key, FS_BT_KEY);
    fs_dslot_t *d = dslot(leaf, slot);
    d->ino = ino;
    d->type = type;
    d->namelen = (uint8_t)len;
    d->off = n->heap;
    n->nkeys++;
}
static void ddel(uint8_t *leaf, int slot)
{
    fs_btn_t *n = (fs_btn_t *)(void *)leaf;
    const uint32_t off = dslot(leaf, slot)->off, len = dslot(leaf, slot)->namelen;
    kmemmove(leaf + n->heap + len, leaf + n->heap, off - n->heap);   /* 前にある名前を後ろへ詰める */
    kmemset(leaf + n->heap, 0, len);
    n->heap = (uint16_t)(n->heap + len);
    for (int i = 0; i < n->nkeys; i++) if (dslot(leaf, i)->off < off) dslot(leaf, i)->off = (uint16_t)(dslot(leaf, i)->off + len);
    uint8_t *e = leaf + FS_BT_HDR + (uint32_t)slot * DSZ;
    kmemmove(e, e + DSZ, (uint32_t)(n->nkeys - slot - 1) * DSZ);
    n->nkeys--;
    kmemset(leaf + FS_BT_HDR + n->nkeys * DSZ, 0, DSZ);
}
/* 葉を 2 つに分ける(バイト数で半分)。左に残す数 */
static int dsplit(fs_t *fs, uint8_t *l, uint8_t *r)
{
    uint8_t *s = fs->cr->sc_leaf;
    kmemcpy(s, l, FS_BLOCK);
    fs_btn_t *ln = (fs_btn_t *)(void *)l;
    const int total = ln->nkeys;
    const uint32_t bytes = (uint32_t)total * DSZ + (FS_BLOCK - ln->heap);
    kmemset(l + FS_BT_HDR, 0, FS_BLOCK - FS_BT_HDR);
    ln->nkeys = 0;
    ln->heap = FS_BLOCK;
    int left = 0;
    uint32_t got = 0;
    for (int i = 0; i < total; i++) {
        const fs_dslot_t *d = dslot(s, i);
        const int to_l = left == i && i < total - 1 && (i == 0 || got < bytes / 2u);
        uint8_t *t = to_l ? l : r;
        dput(t, ((fs_btn_t *)(void *)t)->nkeys, ekey(s + FS_BT_HDR + (uint32_t)i * DSZ), d->ino, d->type, s + d->off, d->namelen);
        got += DSZ + d->namelen;
        left += to_l;
    }
    return left;
}
const uint8_t *fs_bt_dname(fs_bt_t *bt, const fs_cur_t *c)
{
    uint8_t *leaf = fs_bdata(bt->fs, c->cb[0]);
    return leaf + dslot(leaf, c->slot[0])->off;
}
void fs_bt_dent(fs_bt_t *bt, const fs_cur_t *c, fs_dent_t *out)
{
    uint8_t *leaf = fs_bdata(bt->fs, c->cb[0]);
    const fs_dslot_t *d = dslot(leaf, c->slot[0]);
    out->ino = d->ino;
    out->type = d->type;
    out->namelen = d->namelen;
    kmemcpy(out->name, leaf + d->off, d->namelen);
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
 * 分け合う)。WT_ALL = 全部の段と根の番地(inode の木ではレーンの根のブロック)を書きで。根の番地を変えるのは WT_ALL のときだけ */
#define WT_ALL 64
static int descend1(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op, int wtop)
{
    c->inl = 0;
    if (bt->inl != NULL && *bt->rootp == 0) {   /* inode の中(版 4)*/
        if (bt->inl->inl.n > FS_INL_EXTS) { FS_SET_RO(bt->fs); bt->fs->st.self_err++; return -VFS_EIO; }
        int s = 0;
        while (s < bt->inl->inl.n && ekey(bt->inl->inl.e + (uint32_t)s * FS_INL_ESZ) < key) s++;
        c->inl = 1;
        c->height = 1;
        c->cb[0] = bt->root_cb;
        c->slot[0] = s;
        return 0;
    }
    fs_t *fs = bt->fs;
    c->height = 0;
    const uint8_t save = fs->tok_intent;
    if (bt->root_blk) {
        /* inode の木: 根の番地はレーンの根のブロックの中(ほかのノードも読む)。毎回引いて、場所とトークンを確かめる */
        if (wtop < WT_ALL) fs->tok_intent = TK_R;
        const int r = fs_bget(fs, bt->root_blk, op);
        fs->tok_intent = save;
        if (r < 0) return r;
        fs_lroot_t *lr = (fs_lroot_t *)(void *)fs_bdata(fs, (uint32_t)r);
        if (lr->h.magic != FS_MAGIC_LROOT || bt->root_blk != fs->sbc.lroot_start + lr->lane) { FS_SET_RO(fs); fs->st.self_err++; return -VFS_EIO; }
        bt->root_cb = (uint32_t)r;
        bt->rootp = bt->tree == FS_TREE_ORPH ? &lr->orph_root : &lr->ino_root;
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
            int s = 0, hi = n->nkeys;   /* key[s] <= key の最大の s(無ければ 0)*/
            while (hi - s > 1) {
                const int mid = (s + hi) / 2;
                if (fs_key_cmp(ekey(e + (uint32_t)mid * sz), key) <= 0) s = mid; else hi = mid;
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
static int write_top(const fs_bt_t *bt, const fs_cur_t *c, int changing)
{
    const int h = c->height;
    const uint32_t m = changing ? 1u : 4u, lo = changing ? 1u : 2u;
    if (h == 0) return WT_ALL;
    if (h >= 2 && nhdr(bt->fs, c->cb[h - 1])->nkeys <= 2u) return WT_ALL;
    /* 消しかけの木の根の葉は空になっても外さない: 分かれないなら葉だけ(根の番地のブロックを取り合わない)*/
    if (h == 1 && bt->tree == FS_TREE_ORPH && nhdr(bt->fs, c->cb[0])->nkeys + 5u <= ncap(bt, 0)) return 0;
    for (int lv = 0; lv < h; lv++) {
        const fs_btn_t *n = nhdr(bt->fs, c->cb[lv]);
        if (n->nkeys + m <= ncap(bt, lv) - (changing ? 0u : 1u) && n->nkeys > lo) return lv;
    }
    return WT_ALL;
}

/* 複数コアの inode の木: まず内側を読みで降り、葉が分かれる・空になるかもしれなければ、変わり得る段だけを書きで降り直す。
 * 前は根の番地と全部の段を書きで取り直し、葉が分かれるたびに全部のノードが枠を往復させた(段階 12)*/
static int descend(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op)
{
    fs_t *fs = bt->fs;
    if (!fs->multi || (bt->tree != FS_TREE_INODE && bt->tree != FS_TREE_ORPH) || fs->tok_intent != TK_W) return descend1(bt, key, c, op, WT_ALL);
    int r = descend1(bt, key, c, op, 0);
    if (r < 0 || fs->tok_leaf_only) return r;
    const int changing = op != NULL && op->p.handle != 0;
    const int wtop = write_top(bt, c, changing);
    if (wtop == 0) return 0;
    if (wtop >= WT_ALL) return descend1(bt, key, c, op, WT_ALL);
    r = descend1(bt, key, c, op, wtop);
    if (r < 0) return r;
    if (write_top(bt, c, changing) > wtop) return descend1(bt, key, c, op, WT_ALL);   /* 降り直す間に変わった */
    return 0;
}

fs_key_t fs_bt_key(fs_bt_t *bt, const fs_cur_t *c)
{
    return ekey(lent(bt, c) + (uint32_t)c->slot[0] * esz(bt, 0));
}

void *fs_bt_val(fs_bt_t *bt, const fs_cur_t *c)
{
    return lent(bt, c) + (uint32_t)c->slot[0] * esz(bt, 0) + FS_BT_KEY;
}

uint32_t fs_bt_val_cb(const fs_cur_t *c) { return c->cb[0]; }

/* 段 lv の節の slot 番目の子から、一番左(dir > 0)/ 右(dir < 0)へ葉まで降りる */
static int descend_edge(fs_bt_t *bt, fs_cur_t *c, int lv, int dir, vfs_op_t *op)
{
    while (lv > 0) {
        const uint8_t *e = nent(bt->fs, c->cb[lv]);
        const uint64_t child = echild(e + (uint32_t)c->slot[lv] * 16u);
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
        if (c->slot[0] < *lcnt(bt, c)) return 1;
        int lv = 1;
        while (lv < c->height && c->slot[lv] + 1 >= nhdr(bt->fs, c->cb[lv])->nkeys) lv++;
        if (lv >= c->height) { c->slot[0] = *lcnt(bt, c); return 0; }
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
        c->slot[0] = *lcnt(bt, c);   /* 末尾の後ろ -> 次の周回で 1 つ戻る */
    }
}

int fs_bt_seek(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op)
{
    const int r = descend(bt, key, c, op);
    if (r < 0) return r;
    if (c->height == 0) return 0;
    if (c->slot[0] < *lcnt(bt, c)) return 1;
    c->slot[0]--;   /* next が +1 する */
    return fs_bt_next(bt, c, op);
}

int fs_bt_lookup(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op)
{
    const int r = descend(bt, key, c, op);
    if (r < 0) return r;
    if (c->height == 0) return 0;
    if (c->slot[0] < *lcnt(bt, c) && fs_key_cmp(fs_bt_key(bt, c), key) == 0) return 1;
    return 0;
}

int fs_bt_floor(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op)
{
    const int r = descend(bt, key, c, op);
    if (r < 0) return r;
    if (c->height == 0) return 0;
    if (c->slot[0] < *lcnt(bt, c) && fs_key_cmp(fs_bt_key(bt, c), key) == 0) return 1;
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
    n->heap = level == 0 && bt->tree == FS_TREE_DIR ? FS_BLOCK : 0;
    *cbo = (uint32_t)cb;
    return 0;
}

static void set_root(fs_bt_t *bt, uint64_t blk)
{
    if (bt->root_cb != 0xFFFFFFFFu) fs_dirty(bt->fs, bt->root_cb);
    *bt->rootp = blk;
}

/* 節 cb の slot に項目(key + 本体)を入れる。入り切らなければ分けて、右の節を *rcb、その先頭の key を *sep に。
 * last = その段の一番右の節: 末尾に足すなら半分に分けず、新しい項目だけを右へ(番号の順に作る inode や、後ろへ伸びる extent の
 * 葉が満杯まで詰まる。PLAN.md 3.6 の (4))*/
static int node_insert(fs_bt_t *bt, uint32_t cb, int level, int slot, int last, fs_key_t key, const void *body,
                       int *split, uint32_t *rcb, fs_key_t *sep)
{
    fs_t *fs = bt->fs;
    fs_btn_t *n = nhdr(fs, cb);
    const uint32_t sz = esz(bt, level);
    const uint32_t bsz = sz - FS_BT_KEY;
    *split = 0;
    fs_dirty(fs, cb);
    const fs_dent_t *nd = level == 0 && bt->tree == FS_TREE_DIR ? (const fs_dent_t *)body : NULL;
    if (nd != NULL && dfits(n, nd->namelen)) {
        dput(fs_bdata(fs, cb), slot, key, nd->ino, nd->type, nd->name, nd->namelen);
        return 0;
    }
    if (nd == NULL && n->nkeys < ncap(bt, level)) {
        uint8_t *e = nent(fs, cb);
        kmemmove(e + (uint32_t)(slot + 1) * sz, e + (uint32_t)slot * sz, (uint32_t)(n->nkeys - slot) * sz);
        kmemcpy(e + (uint32_t)slot * sz, &key, FS_BT_KEY);
        kmemcpy(e + (uint32_t)slot * sz + FS_BT_KEY, body, bsz);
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
    if (nd != NULL) {
        const int l = dsplit(fs, fs_bdata(fs, cb), fs_bdata(fs, r));
        uint8_t *t = fs_bdata(fs, slot >= l ? r : cb);
        dput(t, slot >= l ? slot - l : slot, key, nd->ino, nd->type, nd->name, nd->namelen);   /* 半分ずつなので必ず入る */
        *split = 1;
        *rcb = r;
        *sep = ekey(nent(fs, r));
        return 0;
    }
    const int left = last && slot == total ? total : total / 2;
    kmemcpy(nent(fs, r), nent(fs, cb) + (uint32_t)left * sz, (uint32_t)(total - left) * sz);
    kmemset(nent(fs, cb) + (uint32_t)left * sz, 0, (uint32_t)(total - left) * sz);
    rn->nkeys = (uint16_t)(total - left);
    n->nkeys = (uint16_t)left;
    uint32_t tgt = cb;
    if (slot > left) { tgt = r; slot -= left; }
    else if (slot == left && (level == 0 || left == total)) { tgt = r; slot = 0; }
    fs_btn_t *tn = nhdr(fs, tgt);
    uint8_t *e = nent(fs, tgt);
    kmemmove(e + (uint32_t)(slot + 1) * sz, e + (uint32_t)slot * sz, (uint32_t)(tn->nkeys - slot) * sz);
    kmemcpy(e + (uint32_t)slot * sz, &key, FS_BT_KEY);
    kmemcpy(e + (uint32_t)slot * sz + FS_BT_KEY, body, bsz);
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
    int split;
    uint32_t rcb;
    fs_key_t sep;
    if (c.height == 0) {
        uint32_t cb;
        int rc = new_node(bt, 0, 0, &cb);
        if (rc) return rc;
        set_root(bt, nhdr(fs, cb)->h.blkno);
        return node_insert(bt, cb, 0, 0, 1, key, val, &split, &rcb, &sep);
    }
    if (c.inl) {
        fs_inode_t *ip = bt->inl;
        const uint32_t n = ip->inl.n, sl = (uint32_t)c.slot[0];
        uint8_t *e = ip->inl.e;
        if (sl < n && ekey(e + sl * FS_INL_ESZ) == key) return -VFS_EEXIST;
        if (n < FS_INL_EXTS) {
            fs_dirty(fs, bt->root_cb);
            kmemmove(e + (sl + 1u) * FS_INL_ESZ, e + sl * FS_INL_ESZ, (n - sl) * FS_INL_ESZ);
            kmemcpy(e + sl * FS_INL_ESZ, &key, FS_BT_KEY);
            kmemcpy(e + sl * FS_INL_ESZ + FS_BT_KEY, val, bt->vsize);
            ip->inl.n++;
            return 0;
        }
        /* 溢れた: 葉のブロックへ移してから入れる */
        uint32_t cb;
        const int rc = new_node(bt, 0, 0, &cb);
        if (rc) return rc;
        kmemcpy(nent(fs, cb), e, n * FS_INL_ESZ);
        nhdr(fs, cb)->nkeys = (uint16_t)n;
        set_root(bt, nhdr(fs, cb)->h.blkno);   /* inode も汚す */
        kmemset(&ip->inl, 0, sizeof(ip->inl));
        return node_insert(bt, cb, 0, (int)sl, 1, key, val, &split, &rcb, &sep);
    }
    if (c.slot[0] < nhdr(fs, c.cb[0])->nkeys && fs_key_cmp(fs_bt_key(bt, &c), key) == 0) return -VFS_EEXIST;
    int last = 1;   /* 根までずっと一番右の子をたどった */
    for (int k = 1; k < c.height; k++) last &= c.slot[k] + 1 == nhdr(fs, c.cb[k])->nkeys;
    int rc = node_insert(bt, c.cb[0], 0, c.slot[0], last, key, val, &split, &rcb, &sep);
    if (rc) return rc;
    if (split && c.height >= 2) {
        /* 親の子 0 の鍵は下限の目安(古くてよい)で、左の最小より大きいことがある。左の本当の最小まで下げる */
        uint8_t *pe = nent(fs, c.cb[1]) + (uint32_t)c.slot[1] * esz(bt, 1);
        const fs_key_t lk = ekey(nent(fs, c.cb[0]));
        if (fs_key_cmp(lk, ekey(pe)) < 0) { fs_dirty(fs, c.cb[1]); kmemcpy(pe, &lk, FS_BT_KEY); }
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
            const fs_key_t zero = 0;
            const uint64_t lblk = nhdr(fs, c.cb[lv - 1])->h.blkno;
            kmemcpy(e, &zero, 8); kmemcpy(e + 8, &lblk, 8);
            kmemcpy(e + 16, &sep, 8); kmemcpy(e + 24, &rblk, 8);
            n->nkeys = 2;
            set_root(bt, n->h.blkno);
            return 0;
        }
        last = 1;
        for (int k = lv + 1; k < c.height; k++) last &= c.slot[k] + 1 == nhdr(fs, c.cb[k])->nkeys;
        rc = node_insert(bt, c.cb[lv], lv, c.slot[lv] + 1, last, sep, &rblk, &split, &rcb, &sep);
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
    if (lv == 0 && bt->tree == FS_TREE_DIR) { ddel(fs_bdata(fs, cb), slot); return; }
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

/* 根(内側)の子が 1 つになったら縮める */
static void root_shrink(fs_bt_t *bt, fs_cur_t *c)
{
    fs_t *fs = bt->fs;
    int top = c->height - 1;
    while (top > 0 && nhdr(fs, c->cb[top])->nkeys == 1) {
        const uint64_t child = echild(nent(fs, c->cb[top]));
        free_node(bt, c->cb[top]);
        set_root(bt, child);
        top--;
    }
}

/* 葉(段 0)が空になった後の始末: 空の節を親から外して解放する。戻り値 = 残った一番下の段(-1 = 根まで空になった・根を残した)*/
static int shrink_after(fs_bt_t *bt, fs_cur_t *c)
{
    fs_t *fs = bt->fs;
    int lv = 0;
    while (lv < c->height && nhdr(fs, c->cb[lv])->nkeys == 0) {
        if (lv == c->height - 1) {   /* 根が空 */
            if (lv == 0 && bt->tree == FS_TREE_ORPH) return -1;   /* 根の葉は残す */
            free_node(bt, c->cb[lv]);
            set_root(bt, 0);
            return -1;
        }
        free_node(bt, c->cb[lv]);
        node_remove(bt, c->cb[lv + 1], lv + 1, c->slot[lv + 1]);
        lv++;
    }
    return lv;
}

/* ---- 隣と合わせる(段階 16.5)---- */
uint32_t g_fs_bt_merge = 1;

/* 節の詰まり具合: 使っている量と、合わせた後の上限。ディレクトリの葉はバイト、ほかは項目の数。上限を満杯より下げるのは、
 * 合わせた直後の 1 つの追加でまた分かれないように。inode の番号は使い回さず、間に入ることが無いので満杯まで */
static uint32_t nload(const fs_bt_t *bt, const fs_btn_t *n)
{
    return n->level == 0 && bt->tree == FS_TREE_DIR ? n->nkeys * DSZ + (FS_BLOCK - n->heap) : n->nkeys;
}
static uint32_t nroom(const fs_bt_t *bt, int lv)
{
    if (lv == 0 && bt->tree == FS_TREE_DIR) return FS_BLOCK - FS_BT_HDR;
    return ncap(bt, lv);
}
static int sparse(const fs_bt_t *bt, int lv, uint32_t load) { return load <= (nroom(bt, lv) + 1u) / 2u; }
static int fits(const fs_bt_t *bt, int lv, uint32_t a, uint32_t b)
{
    const uint32_t m = nroom(bt, lv);
    return a + b <= (lv == 0 && bt->tree == FS_TREE_INODE ? m : m - m / 8u);
}
/* 親(段 lv + 1)での隣(dir = -1 左 / +1 右)の番地。0 = 無い */
static uint64_t sib_blk(fs_bt_t *bt, const fs_cur_t *c, int lv, int dir)
{
    const int s = c->slot[lv + 1] + dir;
    if (s < 0 || s >= nhdr(bt->fs, c->cb[lv + 1])->nkeys) return 0;
    return echild(nent(bt->fs, c->cb[lv + 1]) + (uint32_t)s * 16u);
}
/* 待たずに変えてよい隣の節(キャッシュにあり、書きのトークンがある)。-1 = 使えない */
static int sib_ready(fs_bt_t *bt, uint64_t blk, int lv)
{
    fs_t *fs = bt->fs;
    const int i = fs_cb_find(fs, blk);
    if (i < 0 || fs->cbs[i].state != CB_VALID || !fs_tok_steady(fs, blk)) return -1;
    return get_node(bt, blk, lv, NULL);
}

/* 段 lv の節が疎になっていれば隣と合わせ、親も疎になれば上へ続ける */
static void merge_up(fs_bt_t *bt, fs_cur_t *c, int lv)
{
    fs_t *fs = bt->fs;
    for (; lv + 1 < c->height; lv++) {
        const uint32_t cb = c->cb[lv], pcb = c->cb[lv + 1];
        const uint32_t load = nload(bt, nhdr(fs, cb));
        /* 親が変わる。txn に余地が無いときは見送る(見積もりに入れていない)*/
        if (!sparse(bt, lv, load) || nhdr(fs, pcb)->nkeys < 2u || fs->tx[fs->run].nblocks + 48u > FS_TXN_MAX_BLOCKS ||
            fs_busy_room(fs) < 32 || !fs_tok_steady(fs, nhdr(fs, pcb)->h.blkno)) break;
        int sb = -1, dir = -1;
        for (;; dir = 1) {
            const uint64_t b = sib_blk(bt, c, lv, dir);
            sb = b ? sib_ready(bt, b, lv) : -1;
            if (sb >= 0 && fits(bt, lv, load, nload(bt, nhdr(fs, (uint32_t)sb)))) break;
            sb = -1;
            if (dir > 0) break;
        }
        if (sb < 0) break;
        const uint32_t l = dir < 0 ? (uint32_t)sb : cb, r = dir < 0 ? cb : (uint32_t)sb;
        const int rs = dir < 0 ? c->slot[lv + 1] : c->slot[lv + 1] + 1;   /* 親の中の右の位置 */
        fs_btn_t *ln = nhdr(fs, l);
        const fs_btn_t *rn = nhdr(fs, r);
        const uint32_t sz = esz(bt, lv);
        fs_dirty(fs, l);
        if (lv == 0 && bt->tree == FS_TREE_DIR) {
            uint8_t *rb = fs_bdata(fs, r);
            for (int i = 0; i < rn->nkeys; i++) {
                const fs_dslot_t *d = dslot(rb, i);
                dput(fs_bdata(fs, l), ln->nkeys, ekey(rb + FS_BT_HDR + (uint32_t)i * DSZ), d->ino, d->type, rb + d->off, d->namelen);
            }
        } else {
            uint8_t *e = nent(fs, l) + ln->nkeys * sz;
            kmemcpy(e, nent(fs, r), rn->nkeys * sz);
            /* 内側の子 0 の鍵は目安で、本当の下限より大きいことがある。間に入るので、親が持つ区切りにする */
            if (lv > 0) kmemcpy(e, nent(fs, pcb) + (uint32_t)rs * 16u, FS_BT_KEY);
            ln->nkeys = (uint16_t)(ln->nkeys + rn->nkeys);
        }
        free_node(bt, r);
        if (fs->multi) fs_node_stop_point(fs, FS_SP_MERGE);
        node_remove(bt, pcb, lv + 1, rs);
        c->cb[lv] = l;
        if (dir < 0) c->slot[lv + 1]--;
        fs->st.bt_merges++;
        fs->mg_seq = fs->tx[fs->run].seq;
    }
}

/* 消す前に揃える: 道(fs_bt_prepare)に加えて、消した後に疎になる節の隣と、合わせるときに変える親。どれも待ってよい段で読む */
int fs_bt_prepare_del(fs_bt_t *bt, fs_key_t key, vfs_op_t *op)
{
    fs_t *fs = bt->fs;
    fs_cur_t c;
    int r = descend(bt, key, &c, op);
    if (r < 0) return r;
    if (!g_fs_bt_merge || c.inl) return 0;
    const int part = fs->multi && (bt->tree == FS_TREE_INODE || bt->tree == FS_TREE_ORPH) && fs->tok_intent == TK_W;
    for (int lv = 0; lv + 1 < c.height; lv++) {
        const fs_btn_t *n = nhdr(fs, c.cb[lv]);
        uint32_t load = nload(bt, n);
        if (lv == 0 && c.slot[0] < n->nkeys)
            load -= bt->tree == FS_TREE_DIR ? DSZ + dslot(fs_bdata(fs, c.cb[0]), c.slot[0])->namelen : 1u;
        else if (load) load--;   /* 下の段が 1 つ減る */
        if (load == 0) continue;   /* 空になって外れる: 親はもう 1 つ減る */
        if (!sparse(bt, lv, load) || nhdr(fs, c.cb[lv + 1])->nkeys < 2u) return 0;
        int ok = 0;
        for (int dir = -1; dir <= 1 && !ok; dir += 2) {
            const uint64_t b = sib_blk(bt, &c, lv, dir);
            if (b == 0) continue;
            const int s = get_node(bt, b, lv, op);
            if (s < 0) return s;
            ok = fits(bt, lv, load, nload(bt, nhdr(fs, (uint32_t)s)));
        }
        if (!ok) return 0;
        if (part) {   /* 内側は読みのトークンで降りている: 親を書きで取り直す */
            r = descend1(bt, key, &c, op, lv + 1);
            if (r < 0) return r;
            if (c.height <= lv + 1) return 0;
        }
    }
    return 0;
}

int fs_bt_delete(fs_bt_t *bt, fs_key_t key, vfs_op_t *op)
{
    fs_cur_t c;
    const int r = fs_bt_lookup(bt, key, &c, op);
    if (r < 0) return r == FS_MISS ? -VFS_EIO : r;
    if (r == 0) return -VFS_ENOENT;
    if (c.inl) {
        fs_inode_t *ip = bt->inl;
        uint8_t *e = ip->inl.e + (uint32_t)c.slot[0] * FS_INL_ESZ;
        fs_dirty(bt->fs, bt->root_cb);
        ip->inl.n--;
        kmemmove(e, e + FS_INL_ESZ, (uint32_t)(ip->inl.n - c.slot[0]) * FS_INL_ESZ);
        kmemset(ip->inl.e + ip->inl.n * FS_INL_ESZ, 0, FS_INL_ESZ);
        return 0;
    }
    node_remove(bt, c.cb[0], 0, c.slot[0]);
    const int lv = shrink_after(bt, &c);
    if (lv < 0) return 0;
    if (g_fs_bt_merge) merge_up(bt, &c, lv);
    root_shrink(bt, &c);
    return 0;
}

int fs_bt_pop_leftmost(fs_bt_t *bt, vfs_op_t *op, int (*leaf_fn)(fs_bt_t *, uint32_t, uint8_t *, void *), void *arg)
{
    const fs_key_t zero = 0;
    fs_cur_t c;
    const int r = descend(bt, zero, &c, op);
    if (r < 0) return r;
    if (c.height == 0) return 0;
    int left = 0;   /* 葉に残す項目の数(多い葉は何度かに分ける)*/
    if (leaf_fn) {
        left = leaf_fn(bt, *lcnt(bt, &c), lent(bt, &c), arg);
        if (left < 0) return left;
    }
    fs_dirty(bt->fs, c.cb[0]);
    *lcnt(bt, &c) = (uint16_t)left;
    if (c.inl) return left > 0;
    if (left == 0 && shrink_after(bt, &c) >= 0) root_shrink(bt, &c);
    return *bt->rootp ? 1 : 0;
}
