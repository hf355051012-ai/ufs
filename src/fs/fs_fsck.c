/*=================================================================
 * 自前の fsck(段階 2)。mount していないボリュームを読んで、形と数の整合を全部見る。管理の経路の道具(fs_tool.h)。
 *
 * 見るもの:
 *  - SB(主。合わなければ写し)、AG の記述子、ビットマップの頭(magic・自分の番地・CRC32C)と PI
 *  - inode の木・extent の木・ディレクトリの木: 節の頭、種類・段・数、key の並び(親の key の範囲に入るか)、
 *    同じブロックを 2 度使っていないか
 *  - inode: 種類、番号 = key、世代、ディレクトリの親、orphan(nlink 0 + FS_IF_ORPHAN)
 *  - extent: 重ならない、長さ、置き場の範囲、ブロック数の合計 = inode の blocks
 *  - ディレクトリの項目: key = 名前のハッシュ、名前の形、行き先がある、種類が合う、項目の数 = dir_seq
 *  - nlink(ファイル = 項目の数、ディレクトリ = 2 + 子のディレクトリ)、根からたどれる
 *  - ビットマップ = 使っているブロックの集まり、AG の空きの数、next_ino > 使っている番号
 * ===============================================================*/
#include "fs_int.h"
#include "fs_tool.h"

int fs_sync_read(const blk_ops_t *ops, blk_vol_t vol, uint64_t blkno, void *blk);

#define FSCK_MAX_INODES (1u << 20)
/* 使っているブロックの表は、使っている所のあるビットマップの分だけ持つ(10 PiB の全部の表は 320 GiB になる。段階 16.3)。
 * 1 枚 = ビットマップ 1 枚(32,512 ブロック)。AG の先頭は初めから使用中 */
#define FSCK_PAGES  16384u           /* 64 MiB。足りなければ点検できないと返す */
#define FSCK_PGH    65536u
#define PG_WORDS    (FS_BMAP_BITS / 64u)

typedef struct {
    uint64_t ino, parent, root, size, blocks, dir_seq;
    uint32_t type, nlink, flags;
    uint32_t links, subdirs, entries;
    uint64_t ext_blocks;
    uint64_t xattr_blk;
    uint64_t acl_blk;
    uint64_t sdir;
    uint32_t pdrop;          /* まだ当てていない「外した」の記録の数(区切り 3)*/
} fi_t;

static fi_t s_in[FSCK_MAX_INODES];
static uint32_t s_nin;
static uint64_t s_pg[FSCK_PAGES][PG_WORDS];
static uint64_t s_pgkey[FSCK_PAGES];         /* ビットマップの通し番号(AG の番号 * 枚数 + AG の中の番号)*/
static uint16_t s_pgh[FSCK_PGH];             /* 開番地法。値 = 枚の番号 + 1 */
static uint32_t s_npg, s_pglast;
static uint32_t s_agpg[FS_MAX_AGS];          /* AG ごとの枚数(0 なら、AG の先頭のほかは使っていない)*/
static int      s_pgover;
static fs_fsck_t *s_r;
static const blk_ops_t *s_ops;
static blk_vol_t s_vol;
static fs_sb_t s_sb;
static uint64_t s_nblocks;

static void err(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void err(const char *fmt, ...)
{
    s_r->errors++;
    if (s_r->errors > 16u && !s_r->verbose) return;
    va_list ap;
    va_start(ap, fmt);
    osal_vlog(OSAL_LOG_WARN, fmt, ap);
    va_end(ap);
}

/* ビットマップの通し番号 g の枚。make = 無ければ作る。NULL = 無い(作れない)*/
static uint64_t *page(uint64_t g, int make)
{
    if (s_npg && s_pgkey[s_pglast] == g) return s_pg[s_pglast];
    uint32_t h = (uint32_t)((g * 0x9E3779B97F4A7C15ull) >> 48);
    for (; s_pgh[h]; h = (h + 1u) % FSCK_PGH)
        if (s_pgkey[s_pgh[h] - 1u] == g) { s_pglast = s_pgh[h] - 1u; return s_pg[s_pglast]; }
    if (!make) return NULL;
    if (s_npg >= FSCK_PAGES) { s_pgover = 1; return NULL; }
    s_pgkey[s_npg] = g;
    fs_bm_init(&s_sb, (uint32_t)(g / s_sb.ag_nbm), (uint32_t)(g % s_sb.ag_nbm), (uint8_t *)s_pg[s_npg]);
    s_agpg[g / s_sb.ag_nbm]++;
    s_pglast = s_npg++;
    s_pgh[h] = (uint16_t)s_npg;
    return s_pg[s_pglast];
}
/* ブロック b を使用中にする。1 = もう使用中だった、-1 = 表が足りない */
static int use(uint64_t b)
{
    const uint64_t ag = b / s_sb.ag_blocks;
    const uint32_t off = (uint32_t)(b % s_sb.ag_blocks), i = off % FS_BMAP_BITS;
    uint64_t *p = page(ag * s_sb.ag_nbm + off / FS_BMAP_BITS, 1);
    if (p == NULL) return -1;
    if (p[i >> 6] & (1ull << (i & 63u))) return 1;
    p[i >> 6] |= 1ull << (i & 63u);
    return 0;
}
static int mark(uint64_t b, const char *what)
{
    if (b >= s_nblocks || b / s_sb.ag_blocks >= s_sb.ag_count) { err("fsck: %s のブロック %llu が範囲の外\n", what, (unsigned long long)b); return -1; }
    const int r = use(b);
    if (r > 0) err("fsck: ブロック %llu を 2 度使っている(%s)\n", (unsigned long long)b, what);
    if (r) return -1;
    s_r->used_blocks++;
    if (b > s_r->max_blk) s_r->max_blk = b;
    return 0;
}

/* 頭を見る(スーパーブロックの 2 つのほかは crc_seed を混ぜた CRC)*/
static int chk(const void *buf, uint32_t magic, uint64_t b) { return fs_hdr_check(fs_seed_at(&s_sb, s_nblocks, b), buf, magic, b); }

/* 読んで PI と頭を見る。0 = 合う */
static int rd(uint64_t b, uint8_t *buf, uint32_t magic, const char *what)
{
    const int r = fs_sync_read(s_ops, s_vol, b, buf);
    if (r == 1) { s_r->pi_errors++; err("fsck: %s(ブロック %llu)の PI が合わない\n", what, (unsigned long long)b); return -1; }
    if (r != 0) { err("fsck: %s(ブロック %llu)が読めない(%d)\n", what, (unsigned long long)b, r); return -1; }
    const int h = chk(buf, magic, b);
    if (h) {
        s_r->crc_errors++;
        err("fsck: %s(ブロック %llu)の頭が合わない(%s)\n", what, (unsigned long long)b,
            h == 1 ? "magic" : h == 2 ? "自分の番地" : "CRC32C");
        return -1;
    }
    return 0;
}

static fi_t *find_ino(uint64_t ino)
{
    uint32_t lo = 0, hi = s_nin;
    while (lo < hi) {
        const uint32_t m = (lo + hi) / 2u;
        if (s_in[m].ino < ino) lo = m + 1u; else hi = m;
    }
    return lo < s_nin && s_in[lo].ino == ino ? &s_in[lo] : NULL;
}

static uint64_t h48(const uint8_t *name, uint32_t len, int cf)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (uint32_t i = 0; i < len; i++) {
        uint8_t c = name[i];
        if (cf && c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32u);
        h ^= c;
        h *= 0x100000001b3ull;
    }
    const uint64_t v = (h ^ (h >> 47)) & 0x7FFFFFFFFFFFull;   /* 47 ビット(fs_ops.c の name_h48 と同じ)*/
    return v ? v : 1u;
}

/* 木の葉の 1 項目ごとに呼ぶ */
typedef void (*leaf_cb_t)(fs_key_t k, const uint8_t *val, void *arg);

static uint8_t s_nodebuf[FS_BT_MAXH][FS_BLOCK];

static const uint8_t *s_leaf;   /* 見ているディレクトリの葉(名前を引く)*/
/* 節 blk(段 level、key は [lo, hi) に入る。hi_open = 上限なし)を見る */
static void walk(uint64_t blk, int depth, int want_level, uint16_t tree, uint16_t vsize, uint64_t owner,
                 fs_key_t lo, fs_key_t hi, int hi_open, leaf_cb_t cb, void *arg, uint64_t *prev_end_dummy)
{
    (void)prev_end_dummy;
    if (depth >= (int)FS_BT_MAXH) { err("fsck: 木が深すぎる(持ち主 %llu)\n", (unsigned long long)owner); return; }
    if (mark(blk, "B+ 木の節") != 0) return;
    s_r->meta_blocks++;
    uint8_t *b = s_nodebuf[depth];
    const fs_btn_t *n = (const fs_btn_t *)(void *)b;
    if (fs_sync_read(s_ops, s_vol, blk, b) != 0) { s_r->pi_errors++; err("fsck: 節 %llu が読めない / PI が合わない\n", (unsigned long long)blk); return; }
    const int h = chk(b, 0, blk);
    if (h || (n->h.magic != FS_MAGIC_BT_LEAF && n->h.magic != FS_MAGIC_BT_NODE)) {
        s_r->crc_errors++;
        err("fsck: 節 %llu の頭が合わない(%s)\n", (unsigned long long)blk, h == 2 ? "自分の番地" : h == 3 ? "CRC32C" : "magic");
        return;
    }
    const int level = n->level;
    if ((want_level >= 0 && level != want_level) || n->tree != tree || n->h.owner != owner ||
        (level == 0) != (n->h.magic == FS_MAGIC_BT_LEAF)) {
        err("fsck: 節 %llu の種類・段・持ち主が合わない(木 %u 段 %u 持ち主 %llu)\n", (unsigned long long)blk, n->tree, level,
            (unsigned long long)n->h.owner);
        return;
    }
    const uint32_t sz = level ? 16u : FS_BT_KEY + vsize;
    const uint32_t cap = level ? (FS_BLOCK - FS_BT_HDR) / 16u : fs_bt_leaf_cap(vsize);
    if (n->nkeys > cap || (level == 0 && n->vsize != vsize)) { err("fsck: 節 %llu の数が上限を超える\n", (unsigned long long)blk); return; }
    if (n->nkeys == 0) {
        if (level > 0) err("fsck: 内側の節 %llu が空\n", (unsigned long long)blk);
        else if (depth > 0) s_r->warnings++;
    }
    fs_key_t prev = lo;
    const uint8_t *e = b + FS_BT_HDR;
    for (uint32_t i = 0; i < n->nkeys; i++) {
        fs_key_t k;
        kmemcpy(&k, e + i * sz, FS_BT_KEY);
        /* 葉: 下限以上・昇順。内側: 子 0 の key は下限の目安(古くてよい)なので並びだけ */
        if (i > 0 && fs_key_cmp(k, prev) <= 0)
            err("fsck: 節 %llu の key が昇順でない(%u 番目、木 %u 段 %d 数 %u、前 %llx / これ %llx)\n", (unsigned long long)blk, i,
                tree, level, n->nkeys, (unsigned long long)prev, (unsigned long long)k);
        if (level == 0 && fs_key_cmp(k, lo) < 0) err("fsck: 葉 %llu の key が親の範囲より小さい\n", (unsigned long long)blk);
        if (!hi_open && fs_key_cmp(k, hi) >= 0) err("fsck: 節 %llu の key が親の範囲より大きい\n", (unsigned long long)blk);
        prev = k;
    }
    if (level == 0) {
        if (tree == FS_TREE_INODE) s_r->ino_leaves++;
        if (tree == FS_TREE_DIR) {
            /* 名前が、葉の後ろから隙間も重なりも無く置かれていること(版 4)*/
            uint8_t seen[FS_BLOCK / 8u];
            uint32_t sum = 0, bad = 0;
            kmemset(seen, 0, sizeof(seen));
            s_r->dir_leaves++;
            for (uint32_t i = 0; i < n->nkeys && !bad; i++) {
                const fs_dslot_t *d = (const fs_dslot_t *)(const void *)(e + i * sz + FS_BT_KEY);
                if (d->off < n->heap || (uint32_t)d->off + d->namelen > FS_BLOCK) { bad = 1; break; }
                for (uint32_t x = d->off; x < (uint32_t)d->off + d->namelen; x++) {
                    if (seen[x >> 3] & (1u << (x & 7u))) bad = 1;
                    seen[x >> 3] |= (uint8_t)(1u << (x & 7u));
                }
                sum += d->namelen;
            }
            if (bad || n->heap < FS_BT_HDR + n->nkeys * sz || sum != FS_BLOCK - n->heap) {
                err("fsck: ディレクトリの葉 %llu の名前の置き方が合わない(数 %u、名前 %u バイト、heap %u)\n", (unsigned long long)blk, n->nkeys, sum, n->heap);
                return;
            }
            s_leaf = b;
        }
        for (uint32_t i = 0; i < n->nkeys; i++) {
            fs_key_t k;
            kmemcpy(&k, e + i * sz, FS_BT_KEY);
            cb(k, e + i * sz + FS_BT_KEY, arg);
        }
        return;
    }
    /* 子は再帰で読むので、子の番地と範囲を先に写しておく(バッファを使い回すため)*/
    static uint64_t s_child[FS_BT_MAXH][(FS_BLOCK - FS_BT_HDR) / 16u];
    static fs_key_t s_ck[FS_BT_MAXH][(FS_BLOCK - FS_BT_HDR) / 16u];
    const uint32_t nk = n->nkeys;
    for (uint32_t i = 0; i < nk; i++) {
        kmemcpy(&s_ck[depth][i], e + i * 16u, 8);
        kmemcpy(&s_child[depth][i], e + i * 16u + 8u, 8);
    }
    for (uint32_t i = 0; i < nk; i++) {
        const fs_key_t clo = i == 0 ? lo : s_ck[depth][i];
        const int last = i + 1u == nk;
        walk(s_child[depth][i], depth + 1, level - 1, tree, vsize, owner, clo, last ? hi : s_ck[depth][i + 1u],
             last ? hi_open : 0, cb, arg, NULL);
    }
}

typedef struct { fi_t *f; uint64_t prev_end; } ext_arg_t;
static void ext_cb(fs_key_t k, const uint8_t *val, void *arg);
static void inode_cb(fs_key_t k, const uint8_t *val, void *arg)
{
    const fs_inode_t *ip = (const fs_inode_t *)(const void *)val;
    if (ip->ino != k || !fs_ino_ok(&s_sb, k) || fs_ino_lane(k) != *(const uint32_t *)arg) err("fsck: inode の番号 %llu と key %llu が違う\n", (unsigned long long)ip->ino, (unsigned long long)k);
    if (ip->type < FS_IT_REG || ip->type > FS_IT_MAX) err("fsck: inode %llu の種類 %u\n", (unsigned long long)ip->ino, ip->type);
    if (ip->gen == 0) err("fsck: inode %llu の世代が 0\n", (unsigned long long)ip->ino);
    if (s_nin >= FSCK_MAX_INODES) { err("fsck: inode が多すぎる(この fsck の上限)\n"); return; }
    fi_t *f = &s_in[s_nin++];
    kmemset(f, 0, sizeof(*f));
    f->ino = ip->ino; f->parent = ip->parent; f->root = ip->root; f->size = ip->size; f->blocks = ip->blocks;
    f->dir_seq = ip->dir_seq; f->type = ip->type; f->nlink = ip->nlink; f->flags = ip->flags;
    f->xattr_blk = ip->xattr_blk;
    f->acl_blk = ip->acl_blk;
    f->sdir = ip->sdir;
    if (ip->type == FS_IT_REG && ip->inl.n != 0) {   /* inode に置いた extent(版 4)*/
        if (ip->root != 0 || ip->inl.n > FS_INL_EXTS) { err("fsck: inode %llu の中の extent が %u 個(根 %llu)\n", (unsigned long long)ip->ino, ip->inl.n, (unsigned long long)ip->root); return; }
        ext_arg_t a = { f, 0 };
        for (uint32_t i = 0; i < ip->inl.n; i++) {
            fs_key_t ik;
            kmemcpy(&ik, ip->inl.e + i * FS_INL_ESZ, FS_BT_KEY);
            ext_cb(ik, ip->inl.e + i * FS_INL_ESZ + FS_BT_KEY, &a);
        }
    }
}

static uint64_t s_orph[FSCK_MAX_INODES];
static uint32_t s_norph;
static void orph_cb(fs_key_t k, const uint8_t *val, void *arg)
{
    (void)val;
    if (!fs_ino_ok(&s_sb, k) || fs_ino_lane(k) != *(const uint32_t *)arg) err("fsck: 消しかけの木の番号 %llu がレーンと合わない\n", (unsigned long long)k);
    if (s_norph < FSCK_MAX_INODES) s_orph[s_norph++] = k;
}

static void ext_cb(fs_key_t k, const uint8_t *val, void *arg)
{
    ext_arg_t *a = (ext_arg_t *)arg;
    const fs_ext_t *e = (const fs_ext_t *)(const void *)val;
    if (e->len == 0 || e->len > FS_EXT_MAXLEN) err("fsck: inode %llu の extent の長さ %u\n", (unsigned long long)a->f->ino, e->len);
    if (k < a->prev_end) err("fsck: inode %llu の extent が重なる(%llu)\n", (unsigned long long)a->f->ino, (unsigned long long)k);
    a->prev_end = k + e->len;
    if (k * FS_BLOCK >= a->f->size + FS_BLOCK * (uint64_t)FS_EXT_MAXLEN) s_r->warnings++;   /* 大きさの後ろ(書きかけ)*/
    for (uint32_t i = 0; i < e->len; i++) if (mark(e->pblk + i, "データ") != 0) break;
    s_r->data_blocks += e->len;
    a->f->ext_blocks += e->len;
}

static void dir_cb(fs_key_t k, const uint8_t *val, void *arg)
{
    fi_t *d = (fi_t *)arg;
    const fs_dslot_t *de = (const fs_dslot_t *)(const void *)val;
    const uint8_t *nm = s_leaf + de->off;
    d->entries++;
    if (de->namelen == 0) { err("fsck: ディレクトリ %llu に長さ 0 の名前\n", (unsigned long long)d->ino); return; }
    for (uint32_t i = 0; i < de->namelen; i++) if (nm[i] == '/' || nm[i] == 0) { err("fsck: ディレクトリ %llu の名前に '/' か 0\n", (unsigned long long)d->ino); break; }
    if ((k >> 16) != h48(nm, de->namelen, (s_sb.feat_incompat & FS_INCOMPAT_CASEFOLD) || (d->flags & FS_IF_STREAMDIR)))
        err("fsck: ディレクトリ %llu の項目の key が名前のハッシュと合わない\n", (unsigned long long)d->ino);
    fi_t *t = find_ino(de->ino);
    if (t == NULL) { err("fsck: ディレクトリ %llu の項目が無い inode %llu を指す\n", (unsigned long long)d->ino, (unsigned long long)de->ino); return; }
    if (t->type != de->type) err("fsck: ディレクトリ %llu の項目の種類が inode %llu と違う\n", (unsigned long long)d->ino, (unsigned long long)de->ino);
    t->links++;
    if (t->type == FS_IT_DIR) {
        d->subdirs++;
        if (t->parent != d->ino) err("fsck: ディレクトリ %llu の親が %llu だが %llu の中にある\n", (unsigned long long)t->ino,
                                     (unsigned long long)t->parent, (unsigned long long)d->ino);
    }
}

static int fi_cmp(const void *a, const void *b)
{
    const uint64_t x = ((const fi_t *)a)->ino, y = ((const fi_t *)b)->ino;
    return x < y ? -1 : x > y;
}

int fs_fsck(const blk_ops_t *ops, blk_vol_t vol, fs_fsck_t *r)
{
    static uint8_t b[FS_BLOCK];
    fs_fsck_t tmp;
    if (r == NULL) r = &tmp;
    const uint32_t verbose = r->verbose;
    kmemset(r, 0, sizeof(*r));
    r->verbose = verbose;
    s_r = r;
    s_ops = ops;
    s_vol = vol;
    s_nin = 0;
    blk_vol_info_t vi;
    if (ops->vol_info(vol, &vi) != BLK_OK) return -1;
    s_nblocks = vi.nblk / FS_BLOCK_LBAS;
    s_npg = s_pglast = 0;
    s_pgover = 0;
    kmemset(s_pgh, 0, sizeof(s_pgh));
    kmemset(s_agpg, 0, sizeof(s_agpg));
    /* SB */
    if (rd(0, b, FS_MAGIC_SB, "SB(主)") != 0) {
        if (rd(FS_SB2_BLK, b, FS_MAGIC_SB, "SB(控え)") != 0) return -1;
    }
    kmemcpy(&s_sb, b, sizeof(s_sb));
    if (fs_sb_check(&s_sb, 0) != 0) return -1;   /* 知らない形は点検できない(誤りと取り違えない)*/
    if (s_sb.nblocks > s_nblocks || s_sb.cap_blocks > s_sb.nblocks || s_sb.fixed_blocks >= s_sb.cap_blocks || s_sb.ag_count == 0 || s_sb.ag_count > FS_MAX_AGS || s_sb.ag_nbm == 0 || s_sb.ag_blocks < FS_AG_MIN_BLOCKS ||
        (uint64_t)(s_sb.ag_count - 1u) * s_sb.ag_blocks >= s_sb.nblocks ||
        s_sb.ag_count != fs_ag_calc(s_sb.nblocks, s_sb.ag_blocks, 1u + s_sb.ag_nsum + s_sb.ag_nbm)) { err("fsck: SB の大きさが合わない\n"); return 1; }
    s_nblocks = s_sb.nblocks;   /* ボリュームのほうが大きいのはよい(拡張する前。段階 16.4)*/
    /* 固定の領域(SB・AG の先頭・ノードの記録・解放の記録・レーンの記録と根・ジャーナル)。mkfs が置いた木の根の葉は木として数える */
    for (uint32_t ag = 0; ag < s_sb.ag_count; ag++) r->used_blocks += fs_ag_head(&s_sb, ag);
    (void)mark(FS_SB2_BLK, "SB の控え");   /* SB(主)と AG の先頭は、表を作るときに使用中になる */
    for (uint32_t i = 0; i < s_sb.nsets; i++) (void)mark(s_sb.nrec_start + i, "ノードの記録");
    for (uint32_t i = 0; i < s_sb.nsets * FS_FI_BLOCKS; i++) (void)mark(s_sb.fi_start + i, "解放の記録");
    for (uint32_t i = 0; i < s_sb.nlanes; i++) { (void)mark(s_sb.lown_start + i, "レーンの記録"); (void)mark(s_sb.lroot_start + i, "レーンの根"); }
    for (uint32_t j = 0; j < s_sb.nsets; j++) for (uint32_t i = 0; i < s_sb.jnl[j].len; i++) (void)mark(s_sb.jnl[j].start + i, "ジャーナル");
    /* inode の木 */
    const fs_key_t zero = 0;
    static uint64_t s_next[FS_LANES_MAX];
    s_norph = 0;
    for (uint32_t l = 0; l < s_sb.nlanes; l++) {
        s_next[l] = 0;
        if (rd(s_sb.lown_start + l, b, FS_MAGIC_LOWN, "レーンの記録") == 0) {
            const fs_lown_t *lo = (const fs_lown_t *)(const void *)b;
            if (lo->lane != l) err("fsck: レーン %u の記録の番号が %u\n", l, lo->lane);
            s_next[l] = lo->next_seq;
        }
        if (rd(s_sb.lroot_start + l, b, FS_MAGIC_LROOT, "レーンの木の根") != 0) continue;
        const fs_lroot_t *lr = (const fs_lroot_t *)(const void *)b;
        if (lr->lane != l) err("fsck: レーン %u の木の根の番号が %u\n", l, lr->lane);
        const uint64_t root = lr->ino_root, oroot = lr->orph_root;
        if (root) walk(root, 0, -1, FS_TREE_INODE, (uint16_t)sizeof(fs_inode_t), 0, zero, zero, 1, inode_cb, &l, NULL);
        if (oroot) walk(oroot, 0, -1, FS_TREE_ORPH, 0, 0, zero, zero, 1, orph_cb, &l, NULL);
        else err("fsck: レーン %u の消しかけの木が無い\n", l);
    }
    ksort(s_in, s_nin, sizeof(fi_t), fi_cmp);
    /* 消しかけの木 = FS_IF_ORPHAN か FS_IF_PEND の inode の全部(数と、1 つずつの一致)*/
    for (uint32_t i = 0; i < s_norph; i++) {
        fi_t *f = find_ino(s_orph[i]);
        if (f == NULL) err("fsck: 消しかけの木の %llu の inode が無い\n", (unsigned long long)s_orph[i]);
        else if (!(f->flags & (FS_IF_ORPHAN | FS_IF_PEND))) err("fsck: 消しかけの木の inode %llu は消しかけでない\n", (unsigned long long)s_orph[i]);
    }
    {
        uint32_t want = 0;
        for (uint32_t i = 0; i < s_nin; i++) want += (s_in[i].flags & (FS_IF_ORPHAN | FS_IF_PEND)) != 0;
        if (want != s_norph) err("fsck: 消しかけの inode %u 個が、消しかけの木の %u 個と違う\n", want, s_norph);
    }
    /* extent / ディレクトリの木 */
    for (uint32_t i = 0; i < s_nin; i++) {
        fi_t *f = &s_in[i];
        if (f->root == 0) continue;
        if (f->type == FS_IT_REG) {
            ext_arg_t a = { f, 0 };
            walk(f->root, 0, -1, FS_TREE_EXTENT, (uint16_t)sizeof(fs_ext_t), f->ino, zero, zero, 1, ext_cb, &a, NULL);
        } else if (f->type == FS_IT_DIR) {
            walk(f->root, 0, -1, FS_TREE_DIR, (uint16_t)sizeof(fs_dslot_t), f->ino, zero, zero, 1, dir_cb, f, NULL);
        } else if (f->type == FS_IT_LNK && (f->flags & FS_IF_LONGLNK)) {
            static uint8_t lb[FS_BLOCK];
            if (mark(f->root, "シンボリックリンクの行き先") != 0) continue;
            if (rd(f->root, lb, FS_MAGIC_SYMLINK, "シンボリックリンクの行き先") != 0) continue;
            const uint32_t n = (uint32_t)kstrnlen((const char *)lb + sizeof(fs_hdr_t), FS_SYMLINK_LONG_MAX + 1u);
            if (n != f->size || n <= FS_SYMLINK_MAX || f->blocks != 1u)
                err("fsck: シンボリックリンク %llu の行き先の長さ %u が大きさ %llu と合わない\n", (unsigned long long)f->ino, n,
                    (unsigned long long)f->size);
        } else {
            err("fsck: シンボリックリンク %llu が木を持つ\n", (unsigned long long)f->ino);
        }
    }
    /* 拡張属性のブロック: 印・頭・項目の並びが使ったバイト数で閉じること */
    for (uint32_t i = 0; i < s_nin; i++) {
        const fi_t *f = &s_in[i];
        if (f->xattr_blk == 0) continue;
        static uint8_t xb[FS_BLOCK];
        if (f->type != FS_IT_REG && f->type != FS_IT_DIR) err("fsck: inode %llu(種類 %u)が拡張属性を持つ\n", (unsigned long long)f->ino, f->type);
        if (mark(f->xattr_blk, "拡張属性") != 0) continue;
        if (rd(f->xattr_blk, xb, FS_MAGIC_XATTR, "拡張属性") != 0) continue;
        const uint32_t used = kld_be16(xb + sizeof(fs_hdr_t)), cnt = kld_be16(xb + sizeof(fs_hdr_t) + 2u);
        uint32_t o = 0, n = 0;
        while (o + 4u <= used && o < FS_BLOCK) {
            const uint8_t *e = xb + sizeof(fs_hdr_t) + 4u + o;
            if (e[0] == 0) break;
            o += 4u + e[0] + kld_be16(e + 2);
            n++;
        }
        if (o != used || n != cnt || used == 0 || used > FS_BLOCK - sizeof(fs_hdr_t) - 4u)
            err("fsck: inode %llu の拡張属性の並びが壊れている(使った %u / 数 %u、たどれた %u / %u)\n", (unsigned long long)f->ino,
                used, cnt, o, n);
    }
    /* ACL のブロック(段階 5): 印・頭・数、ACE の種類と who */
    for (uint32_t i = 0; i < s_nin; i++) {
        const fi_t *f = &s_in[i];
        if (f->acl_blk == 0) continue;
        static uint8_t ab[FS_BLOCK];
        if (f->type != FS_IT_REG && f->type != FS_IT_DIR) err("fsck: inode %llu(種類 %u)が ACL を持つ\n", (unsigned long long)f->ino, f->type);
        if (mark(f->acl_blk, "ACL") != 0) continue;
        if (rd(f->acl_blk, ab, FS_MAGIC_ACL, "ACL") != 0) continue;
        const uint32_t n = kld_be16(ab + sizeof(fs_hdr_t));
        if (n > VFS_ACL_MAX) { err("fsck: inode %llu の ACL の数 %u が多すぎる\n", (unsigned long long)f->ino, n); continue; }
        for (uint32_t k = 0; k < n; k++) {
            const uint8_t *e = ab + sizeof(fs_hdr_t) + 4u + k * 12u;
            if (e[0] > VFS_ACE_ALARM || e[2] > VFS_ACE_WHO_EVERYONE || e[3] != 0) {
                err("fsck: inode %llu の ACE %u が壊れている(種類 %u / who %u)\n", (unsigned long long)f->ino, k, e[0], e[2]);
                break;
            }
        }
    }
    /* inode ごとの数 */
    fi_t *root = find_ino(s_sb.root_ino);
    /* ストリームのディレクトリ(段階 9): 持ち主の inode の sdir から 1 つ数える */
    for (uint32_t i = 0; i < s_nin; i++) {
        const fi_t *f = &s_in[i];
        if (f->sdir == 0) continue;
        if (f->type != FS_IT_REG && f->type != FS_IT_DIR) err("fsck: inode %llu(種類 %u)がストリームを持つ\n", (unsigned long long)f->ino, f->type);
        fi_t *t = find_ino(f->sdir);
        if (t == NULL) { err("fsck: inode %llu のストリームのディレクトリ %llu が無い\n", (unsigned long long)f->ino, (unsigned long long)f->sdir); continue; }
        t->links++;
        if (t->type != FS_IT_DIR || !(t->flags & FS_IF_STREAMDIR) || t->parent != f->ino)
            err("fsck: inode %llu のストリームのディレクトリ %llu の形が違う\n", (unsigned long long)f->ino, (unsigned long long)f->sdir);
    }
    if (root == NULL || root->type != FS_IT_DIR) err("fsck: ルートのディレクトリ %llu が無い\n", (unsigned long long)s_sb.root_ino);
    else if (root->parent != root->ino) err("fsck: ルートの親が自分でない\n");
    /* AG の記述子とビットマップ */
    static fs_agd_t s_agd[FS_MAX_AGS];
    for (uint32_t ag = 0; ag < s_sb.ag_count; ag++) {
        kmemset(&s_agd[ag], 0, sizeof(s_agd[ag]));
        if (rd(fs_agd_blk(&s_sb, ag), b, FS_MAGIC_AGD, "AG の記述子") == 0) kmemcpy(&s_agd[ag], b + sizeof(fs_hdr_t), sizeof(s_agd[ag]));
        else s_agd[ag].flags = 0xFFFFFFFFu, s_agd[ag].len = 0;
    }
    static uint64_t s_hw[FS_SETS_MAX][FS_SETS_MAX];   /* [持ち主の組][出した組] */
    kmemset(s_hw, 0, sizeof(s_hw));
    for (uint32_t k = 0; k < s_sb.nsets; k++)
        if (rd(s_sb.nrec_start + k, b, FS_MAGIC_NREC, "ノードの記録") == 0) kmemcpy(s_hw[k], ((const fs_nrec_t *)(const void *)b)->fi_hw, sizeof(s_hw[k]));
    /* まだ当てていない inode の記録(区切り 3。スナップショットや落ちた後の像に残りうる。次の mount が当てる): 「外した」は
     * nlink が項目の数より多い分として数える。「つないだ」は FS_IF_PEND が残っているだけなので見なくてよい */
    for (uint32_t k = 0; k < s_sb.nsets * FS_FI_BLOCKS; k++) {
        if (rd(s_sb.fi_start + k, b, FS_MAGIC_FI, "解放の記録") != 0) continue;
        const fs_fiblk_t *fb = (const fs_fiblk_t *)(const void *)b;
        const uint32_t node = k / FS_FI_BLOCKS;
        for (uint32_t i = 0; i < FS_FI_PER_BLOCK; i++) {
            const fs_fient_t *e = &fb->e[i];
            const uint32_t kind = FS_FI_KIND(e->meta), owner = (e->meta >> 8) & 0xFFu;
            if (e->len == 0 || kind == FS_FI_K_BLK || owner >= s_sb.nsets) continue;
            if (e->seq <= s_hw[owner][node]) continue;
            s_r->fi_pending++;
            fi_t *t = find_ino(e->pblk);
            if (t != NULL && (kind == FS_FI_K_DROP || kind == FS_FI_K_DROPDIR)) t->pdrop++;
        }
    }
    for (uint32_t i = 0; i < s_nin; i++) {
        fi_t *f = &s_in[i];
        r->inodes++;
        if (f->type == FS_IT_DIR) r->dirs++; else if (f->type == FS_IT_REG) r->files++; else r->symlinks++;
        if (f->type == FS_IT_REG && f->ext_blocks != f->blocks)
            err("fsck: inode %llu の blocks %llu が extent の合計 %llu と違う\n", (unsigned long long)f->ino,
                (unsigned long long)f->blocks, (unsigned long long)f->ext_blocks);
        if (f->flags & FS_IF_ORPHAN) {
            r->orphans++;
            if (f->nlink != 0 || f->links != 0) err("fsck: orphan %llu の nlink %u / 項目 %u\n", (unsigned long long)f->ino, f->nlink, f->links);
            continue;
        }
        if ((f->flags & FS_IF_PEND) && f->links == 0) continue;   /* 頼まれて作り、名前の項目が書かれる前(次の mount が捨てる)*/
        if (f->type == FS_IT_DIR) {
            if (f->entries != f->dir_seq) err("fsck: ディレクトリ %llu の項目の数 %u が dir_seq %llu と違う\n", (unsigned long long)f->ino,
                                              f->entries, (unsigned long long)f->dir_seq);
            if (f->nlink != 2u + f->subdirs) err("fsck: ディレクトリ %llu の nlink %u が 2 + 子 %u と違う\n", (unsigned long long)f->ino,
                                                 f->nlink, f->subdirs);
            const uint32_t want = f->ino == s_sb.root_ino ? 0u : 1u;
            if (f->pdrop && f->links + f->pdrop == want) continue;   /* 外した記録をまだ当てていない */
            if (f->links != want) err("fsck: ディレクトリ %llu の項目が %u 個(%u のはず)\n", (unsigned long long)f->ino, f->links, want);
            if (f->flags & FS_IF_STREAMDIR) {   /* ストリームのディレクトリ(段階 9): 持ち主から数えた。子のディレクトリは持たない */
                if (f->subdirs) err("fsck: ストリームのディレクトリ %llu がディレクトリを持つ\n", (unsigned long long)f->ino);
                continue;
            }
            /* 根までたどれるか */
            uint64_t x = f->ino;
            unsigned depth = 0;
            while (x != s_sb.root_ino && depth++ < 4096u) {
                const fi_t *p = find_ino(x);
                if (p == NULL) break;
                x = p->parent;
            }
            if (x != s_sb.root_ino) err("fsck: ディレクトリ %llu が根からたどれない\n", (unsigned long long)f->ino);
        } else {
            if (f->nlink == 0) err("fsck: inode %llu の nlink が 0 なのに orphan でない\n", (unsigned long long)f->ino);
            if (f->nlink != f->links + f->pdrop)
                err("fsck: inode %llu の nlink %u が項目の数 %u(+ 当てていない記録 %u)と違う\n", (unsigned long long)f->ino, f->nlink,
                    f->links, f->pdrop);
        }
    }
    /* 解放の記録(コアごと、段階 12): 持ち主の AG にまだ当てていない項目(番号が AG の fi_hw より後)は、ビットマップでは
     * 使用中のまま誰も指していない。落ちた後の像では残りうる(次の mount が当てる)ので、使っている扱いにして数える */
    for (uint32_t k = 0; k < s_sb.nsets * FS_FI_BLOCKS; k++) {
        if (rd(s_sb.fi_start + k, b, FS_MAGIC_FI, "解放の記録") != 0) continue;
        const fs_fiblk_t *fb = (const fs_fiblk_t *)(const void *)b;
        const uint32_t node = k / FS_FI_BLOCKS;
        for (uint32_t i = 0; i < FS_FI_PER_BLOCK; i++) {
            const fs_fient_t *e = &fb->e[i];
            if (e->len == 0 || FS_FI_KIND(e->meta) != FS_FI_K_BLK) continue;   /* inode の記録(区切り 3)はブロックを指さない */
            const uint32_t ag = (uint32_t)(e->pblk / s_sb.ag_blocks);
            const uint32_t owner = (e->meta >> 8) & 0xFFu;
            if (ag >= s_sb.ag_count || owner >= s_sb.nsets || e->pblk + e->len > s_nblocks || (e->pblk + e->len - 1u) / s_sb.ag_blocks != ag) {
                err("fsck: 解放の記録の項目が範囲の外(%llu)\n", (unsigned long long)e->pblk);
                continue;
            }
            if (e->seq <= s_hw[owner][node]) continue;   /* 当て済み(枠を使い回すまで中身が残る)*/
            s_r->fi_pending++;
            for (uint32_t j = 0; j < e->len; j++) {
                const uint64_t blk = e->pblk + j;
                if (use(blk) > 0) err("fsck: 解放の記録のブロック %llu をまだ使っている\n", (unsigned long long)blk);
            }
        }
    }
    if (s_pgover) {
        osal_log(OSAL_LOG_WARN, "fsck: 使っている所が %u 枚のビットマップより広く散っていて点検できない(この fsck の上限)\n", FSCK_PAGES);
        return -1;
    }
    static uint64_t s_m[PG_WORDS], s_u[PG_WORDS];
    static fs_sument_t s_sum[FS_SUM_PER_BLOCK], s_ini[FS_SUM_PER_BLOCK];
    for (uint32_t ag = 0; ag < s_sb.ag_count; ag++) {
        const fs_agd_t *d = &s_agd[ag];
        if (d->len == 0) continue;   /* 記述子が読めない(誤りは数えた)*/
        if (d->len != fs_ag_len(&s_sb, ag)) err("fsck: AG %u の長さ %u が違う(%u のはず)\n", ag, d->len, fs_ag_len(&s_sb, ag));
        const uint32_t allsi = (1u << s_sb.ag_nsum) - 1u;
        if (s_agpg[ag] == 0 && (d->flags & allsi) == allsi) {   /* 一度も使っていない AG(要約もビットマップも書いていない)*/
            const uint32_t want = fs_ag_len(&s_sb, ag) - fs_ag_head(&s_sb, ag);
            if (d->free != want) err("fsck: AG %u の空きの数 %u が違う(使っていないので %u のはず)\n", ag, d->free, want);
            continue;
        }
        uint32_t agfree = 0, leak = 0, lost = 0;
        uint64_t first_leak = 0, first_lost = 0;
        for (uint32_t j = 0; j < s_sb.ag_nbm; j++) {
            const uint32_t si = j / (uint32_t)FS_SUM_PER_BLOCK, k = j % (uint32_t)FS_SUM_PER_BLOCK;
            if (k == 0) {
                fs_sum_init(&s_sb, ag, si, s_ini);
                if ((d->flags >> si) & 1u) kmemcpy(s_sum, s_ini, sizeof(s_sum));
                else if (rd(fs_sum_blk(&s_sb, ag, si), b, FS_MAGIC_SUM, "AG の要約") == 0) kmemcpy(s_sum, b + sizeof(fs_hdr_t), sizeof(s_sum));
                else break;
            }
            const fs_sument_t *e = &s_sum[k];
            const uint64_t *u = s_agpg[ag] ? page((uint64_t)ag * s_sb.ag_nbm + j, 0) : NULL;
            if ((e->free & FS_SUM_UNINIT) && u == NULL) {   /* 書いていないビットマップで、使っている所も無い */
                if (e->free != s_ini[k].free || e->lrun != s_ini[k].lrun)
                    err("fsck: AG %u の要約 %u(書いていないビットマップ)の空きの数 %u・一番長い空き %u が違う\n", ag, j, e->free & FS_SUM_FREE, e->lrun);
                agfree += s_ini[k].free & FS_SUM_FREE;
                continue;
            }
            if (e->free & FS_SUM_UNINIT) fs_bm_init(&s_sb, ag, j, (uint8_t *)s_m);
            else if (rd(fs_bmap_blk(&s_sb, ag, j), b, FS_MAGIC_BMAP, "ビットマップ") == 0) kmemcpy(s_m, b + sizeof(fs_hdr_t), sizeof(s_m));
            else continue;
            if (u == NULL) { fs_bm_init(&s_sb, ag, j, (uint8_t *)s_u); u = s_u; }
            const uint64_t b0 = (uint64_t)ag * s_sb.ag_blocks + (uint64_t)j * FS_BMAP_BITS;
            uint32_t freec = 0;
            for (uint32_t w = 0; w < PG_WORDS; w++) {   /* 範囲の外は、どちらの表でも使用中 */
                freec += fs_popc(~s_m[w]);
                const uint64_t lk = s_m[w] & ~u[w], ls = ~s_m[w] & u[w];
                if (lk) { if (!leak) first_leak = b0 + w * 64u + fs_popc((lk & -lk) - 1u); leak += fs_popc(lk); }
                if (ls) { if (!lost) first_lost = b0 + w * 64u + fs_popc((ls & -ls) - 1u); lost += fs_popc(ls); }
            }
            const uint32_t lr = fs_bm_lrun((const uint8_t *)s_m, FS_BMAP_BITS), ef = e->free & FS_SUM_FREE;
            if (ef != freec) err("fsck: AG %u の要約 %u の空きの数 %u がビットマップの %u と違う\n", ag, j, ef, freec);
            if (e->lrun < lr || e->lrun > ef) err("fsck: AG %u の要約 %u の一番長い空き %u が合わない(実際 %u、空き %u)\n", ag, j, e->lrun, lr, ef);
            agfree += freec;
        }
        if (leak) err("fsck: AG %u: 使っていないのに使用中のブロックが %u 個(最初 %llu)\n", ag, leak, (unsigned long long)first_leak);
        if (lost) err("fsck: AG %u: 使っているのに空きのブロックが %u 個(最初 %llu)\n", ag, lost, (unsigned long long)first_lost);
        if (d->free != agfree) err("fsck: AG %u の空きの数 %u がビットマップの %u と違う\n", ag, d->free, agfree);
    }
    for (uint32_t i = 0; i < s_nin; i++) {
        const uint32_t l = fs_ino_lane(s_in[i].ino);
        if (l >= s_sb.nlanes) continue;   /* 番号の誤りは木を降りるときに数えた */
        if ((s_in[i].ino & ((1ull << FS_LANE_SHIFT) - 1u)) >= s_next[l])
            err("fsck: inode %llu がレーン %u の次の番号 %llu 以上\n", (unsigned long long)s_in[i].ino, l, (unsigned long long)s_next[l]);
    }
    /* ジャーナルのスーパーブロック(どちらかの枠が読めること)*/
    r->sb_clean = s_sb.state == FS_SB_CLEAN;
    for (int j = 0; j < (int)s_sb.nsets; j++) {
        int ok = 0;
        uint64_t best = 0, tail = 0;
        for (int s = 0; s < 2; s++) {
            const int rr = fs_sync_read(ops, vol, s_sb.jnl[j].start + (uint64_t)s, b);
            if (rr == 0 && chk(b, FS_MAGIC_JSB, s_sb.jnl[j].start + (uint64_t)s) == 0 &&
                ((const fs_jsb_t *)(const void *)b)->fsid == s_sb.fsid) {
                const fs_jsb_t *js = (const fs_jsb_t *)(const void *)b;
                if (!ok || js->h.gen > best) { best = js->h.gen; tail = js->tail_txn; }
                ok = 1;
            }
        }
        if (!ok) { err("fsck: ジャーナル %d のスーパーブロックが 2 枠とも読めない\n", j); continue; }
        /* 再生が要るか(段階 7): ログの頭から、tail の番号の記述子と確定が続くだけ数える(再生と同じ見方。写しの CRC は見ない)*/
        const uint64_t log = s_sb.jnl[j].start + 2u, len = s_sb.jnl[j].len - 2u;
        uint64_t pos = 0;
        while (pos + 2u <= len) {
            if (fs_sync_read(ops, vol, log + pos, b) != 0 || chk(b, FS_MAGIC_JDESC, log + pos) != 0) break;
            const fs_jdesc_t *d = (const fs_jdesc_t *)(const void *)b;
            if (d->fsid != s_sb.fsid || d->txn != tail || d->count == 0 || d->count > FS_JDESC_MAX || pos + d->count + 2u > len) break;
            const uint64_t cpos = pos + 1u + d->count;
            const uint32_t cnt = d->count;
            if (fs_sync_read(ops, vol, log + cpos, b) != 0 || chk(b, FS_MAGIC_JCOMMIT, log + cpos) != 0) break;
            const fs_jcommit_t *cm = (const fs_jcommit_t *)(const void *)b;
            if (cm->fsid != s_sb.fsid || cm->txn != tail || cm->count != cnt) break;
            r->jnl_pending++;
            tail++;
            pos = cpos + 1u;
        }
    }
    return r->errors ? 1 : 0;
}
