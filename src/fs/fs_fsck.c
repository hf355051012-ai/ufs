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

#define FSCK_MAX_INODES 65536u
#define FSCK_MAX_BLOCKS (1u << 24)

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
static uint64_t s_used[FSCK_MAX_BLOCKS / 64u];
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

static int mark(uint64_t b, const char *what)
{
    if (b >= s_nblocks) { err("fsck: %s のブロック %llu が範囲の外\n", what, (unsigned long long)b); return -1; }
    if (s_used[b >> 6] & (1ull << (b & 63u))) { err("fsck: ブロック %llu を 2 度使っている(%s)\n", (unsigned long long)b, what); return -1; }
    s_used[b >> 6] |= 1ull << (b & 63u);
    s_r->used_blocks++;
    return 0;
}

/* 読んで PI と頭を見る。0 = 合う */
static int rd(uint64_t b, uint8_t *buf, uint32_t magic, const char *what)
{
    const int r = fs_sync_read(s_ops, s_vol, b, buf);
    if (r == 1) { s_r->pi_errors++; err("fsck: %s(ブロック %llu)の PI が合わない\n", what, (unsigned long long)b); return -1; }
    if (r != 0) { err("fsck: %s(ブロック %llu)が読めない(%d)\n", what, (unsigned long long)b, r); return -1; }
    const int h = fs_hdr_check(buf, magic, b);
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
    const int h = fs_hdr_check(b, 0, blk);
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
    const uint32_t sz = level ? 24u : 16u + vsize;
    const uint32_t cap = level ? (FS_BLOCK - FS_BT_HDR) / 24u : fs_bt_leaf_cap(vsize);
    if (n->nkeys > cap || (level == 0 && n->vsize != vsize)) { err("fsck: 節 %llu の数が上限を超える\n", (unsigned long long)blk); return; }
    if (n->nkeys == 0) {
        if (level > 0) err("fsck: 内側の節 %llu が空\n", (unsigned long long)blk);
        else if (depth > 0) s_r->warnings++;
    }
    fs_key_t prev = lo;
    const uint8_t *e = b + FS_BT_HDR;
    for (uint32_t i = 0; i < n->nkeys; i++) {
        fs_key_t k;
        kmemcpy(&k, e + i * sz, 16);
        /* 葉: 下限以上・昇順。内側: 子 0 の key は下限の目安(古くてよい)なので並びだけ */
        if (i > 0 && fs_key_cmp(k, prev) <= 0)
            err("fsck: 節 %llu の key が昇順でない(%u 番目、木 %u 段 %d 数 %u、前 %llx:%llx / これ %llx:%llx)\n", (unsigned long long)blk, i,
                tree, level, n->nkeys, (unsigned long long)prev.a, (unsigned long long)prev.b, (unsigned long long)k.a,
                (unsigned long long)k.b);
        if (level == 0 && fs_key_cmp(k, lo) < 0) err("fsck: 葉 %llu の key が親の範囲より小さい\n", (unsigned long long)blk);
        if (!hi_open && fs_key_cmp(k, hi) >= 0) err("fsck: 節 %llu の key が親の範囲より大きい\n", (unsigned long long)blk);
        prev = k;
    }
    if (level == 0) {
        for (uint32_t i = 0; i < n->nkeys; i++) {
            fs_key_t k;
            kmemcpy(&k, e + i * sz, 16);
            cb(k, e + i * sz + 16u, arg);
        }
        return;
    }
    /* 子は再帰で読むので、子の番地と範囲を先に写しておく(バッファを使い回すため)*/
    static uint64_t s_child[FS_BT_MAXH][(FS_BLOCK - FS_BT_HDR) / 24u];
    static fs_key_t s_ck[FS_BT_MAXH][(FS_BLOCK - FS_BT_HDR) / 24u];
    const uint32_t nk = n->nkeys;
    for (uint32_t i = 0; i < nk; i++) {
        kmemcpy(&s_ck[depth][i], e + i * 24u, 16);
        kmemcpy(&s_child[depth][i], e + i * 24u + 16u, 8);
    }
    for (uint32_t i = 0; i < nk; i++) {
        const fs_key_t clo = i == 0 ? lo : s_ck[depth][i];
        const int last = i + 1u == nk;
        walk(s_child[depth][i], depth + 1, level - 1, tree, vsize, owner, clo, last ? hi : s_ck[depth][i + 1u],
             last ? hi_open : 0, cb, arg, NULL);
    }
}

static void inode_cb(fs_key_t k, const uint8_t *val, void *arg)
{
    (void)arg;
    const fs_inode_t *ip = (const fs_inode_t *)(const void *)val;
    if (ip->ino != k.b || k.a != fs_ino_hash(k.b)) err("fsck: inode の番号 %llu と key %llu が違う\n", (unsigned long long)ip->ino, (unsigned long long)k.b);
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
}

typedef struct { fi_t *f; uint64_t prev_end; } ext_arg_t;
static void ext_cb(fs_key_t k, const uint8_t *val, void *arg)
{
    ext_arg_t *a = (ext_arg_t *)arg;
    const fs_ext_t *e = (const fs_ext_t *)(const void *)val;
    if (e->len == 0 || e->len > FS_EXT_MAXLEN) err("fsck: inode %llu の extent の長さ %u\n", (unsigned long long)a->f->ino, e->len);
    if (k.a < a->prev_end) err("fsck: inode %llu の extent が重なる(%llu)\n", (unsigned long long)a->f->ino, (unsigned long long)k.a);
    a->prev_end = k.a + e->len;
    if (k.a * FS_BLOCK >= a->f->size + FS_BLOCK * (uint64_t)FS_EXT_MAXLEN) s_r->warnings++;   /* 大きさの後ろ(書きかけ)*/
    for (uint32_t i = 0; i < e->len; i++) if (mark(e->pblk + i, "データ") != 0) break;
    s_r->data_blocks += e->len;
    a->f->ext_blocks += e->len;
}

static void dir_cb(fs_key_t k, const uint8_t *val, void *arg)
{
    fi_t *d = (fi_t *)arg;
    const fs_dent_t *de = (const fs_dent_t *)(const void *)val;
    d->entries++;
    if (de->namelen == 0) { err("fsck: ディレクトリ %llu に長さ 0 の名前\n", (unsigned long long)d->ino); return; }
    for (uint32_t i = 0; i < de->namelen; i++) if (de->name[i] == '/' || de->name[i] == 0) { err("fsck: ディレクトリ %llu の名前に '/' か 0\n", (unsigned long long)d->ino); break; }
    if ((k.a >> 16) != h48(de->name, de->namelen, (s_sb.flags & FS_SBF_CASEFOLD) || (d->flags & FS_IF_STREAMDIR)) || k.b != 0)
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
    if (s_nblocks > FSCK_MAX_BLOCKS) return -1;
    kmemset(s_used, 0, (size_t)((s_nblocks + 63u) / 64u) * 8u);
    /* SB */
    if (rd(0, b, FS_MAGIC_SB, "SB(主)") != 0) {
        if (rd(s_nblocks - 1u, b, FS_MAGIC_SB, "SB(写し)") != 0) return -1;
    }
    kmemcpy(&s_sb, b, sizeof(s_sb));
    if (s_sb.nblocks != s_nblocks || s_sb.ag_count == 0 || s_sb.ag_count > 4096u) { err("fsck: SB の大きさが合わない\n"); return 1; }
    /* 固定の領域(SB・AG の記述子・ビットマップ・ジャーナル)。mkfs の inode の木の根(data_start - 1)は木として数える */
    for (uint64_t i = 0; i + 1u < s_sb.data_start; i++) (void)mark(i, "固定の領域");
    (void)mark(s_nblocks - 1u, "SB の写し");
    /* inode の木 */
    const fs_key_t zero = { 0, 0 };
    if (s_sb.ino_root == 0) err("fsck: inode の木が空\n");
    else {
        walk(s_sb.ino_root, 0, -1, FS_TREE_INODE, (uint16_t)sizeof(fs_inode_t), 0, zero, zero, 1, inode_cb, NULL, NULL);
    }
    ksort(s_in, s_nin, sizeof(fi_t), fi_cmp);
    /* extent / ディレクトリの木 */
    for (uint32_t i = 0; i < s_nin; i++) {
        fi_t *f = &s_in[i];
        if (f->root == 0) continue;
        if (f->type == FS_IT_REG) {
            ext_arg_t a = { f, 0 };
            walk(f->root, 0, -1, FS_TREE_EXTENT, (uint16_t)sizeof(fs_ext_t), f->ino, zero, zero, 1, ext_cb, &a, NULL);
        } else if (f->type == FS_IT_DIR) {
            walk(f->root, 0, -1, FS_TREE_DIR, (uint16_t)sizeof(fs_dent_t), f->ino, zero, zero, 1, dir_cb, f, NULL);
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
    static fs_agd_t s_agd[4096];
    for (uint32_t k = 0; k < s_sb.agd_n; k++) {
        if (rd(s_sb.agd_start + k, b, FS_MAGIC_AGD, "AG の記述子") != 0) continue;
        for (uint32_t i = 0; i < FS_AGD_PER_BLOCK; i++) {
            const uint32_t ag = k * (uint32_t)FS_AGD_PER_BLOCK + i;
            if (ag < s_sb.ag_count) s_agd[ag] = ((const fs_agd_t *)(const void *)(b + sizeof(fs_hdr_t)))[i];
        }
    }
    /* まだ当てていない inode の記録(区切り 3。スナップショットや落ちた後の像に残りうる。次の mount が当てる): 「外した」は
     * nlink が項目の数より多い分として数える。「つないだ」は FS_IF_PEND が残っているだけなので見なくてよい */
    for (uint32_t k = 0; k < FS_NODES_MAX * FS_FI_BLOCKS; k++) {
        if (rd(s_sb.fi_start + k, b, FS_MAGIC_FI, "解放の記録") != 0) continue;
        const fs_fiblk_t *fb = (const fs_fiblk_t *)(const void *)b;
        const uint32_t node = k / FS_FI_BLOCKS;
        for (uint32_t i = 0; i < FS_FI_PER_BLOCK; i++) {
            const fs_fient_t *e = &fb->e[i];
            const uint32_t kind = FS_FI_KIND(e->meta), owner = (e->meta >> 8) & 0xFFu;
            if (e->len == 0 || kind == FS_FI_K_BLK || owner >= s_sb.ag_count || owner >= FS_NODES_MAX) continue;
            if (e->seq <= s_agd[owner].fi_hw[node]) continue;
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
    for (uint32_t k = 0; k < FS_NODES_MAX * FS_FI_BLOCKS; k++) {
        if (rd(s_sb.fi_start + k, b, FS_MAGIC_FI, "解放の記録") != 0) continue;
        const fs_fiblk_t *fb = (const fs_fiblk_t *)(const void *)b;
        const uint32_t node = k / FS_FI_BLOCKS;
        for (uint32_t i = 0; i < FS_FI_PER_BLOCK; i++) {
            const fs_fient_t *e = &fb->e[i];
            if (e->len == 0 || FS_FI_KIND(e->meta) != FS_FI_K_BLK) continue;   /* inode の記録(区切り 3)はブロックを指さない */
            const uint32_t ag = (uint32_t)(e->pblk / s_sb.ag_blocks);
            const uint32_t owner = (e->meta >> 8) & 0xFFu;
            if (ag >= s_sb.ag_count || owner >= s_sb.ag_count || owner >= FS_NODES_MAX || e->pblk + e->len > s_nblocks) {
                err("fsck: 解放の記録の項目が範囲の外(%llu)\n", (unsigned long long)e->pblk);
                continue;
            }
            if (e->seq <= s_agd[owner].fi_hw[node]) continue;   /* 当て済み(枠を使い回すまで中身が残る)*/
            s_r->fi_pending++;
            for (uint32_t j = 0; j < e->len; j++) {
                const uint64_t blk = e->pblk + j;
                if (!(s_used[blk >> 6] & (1ull << (blk & 63u)))) s_used[blk >> 6] |= 1ull << (blk & 63u);
                else err("fsck: 解放の記録のブロック %llu をまだ使っている\n", (unsigned long long)blk);
            }
        }
    }
    for (uint32_t ag = 0; ag < s_sb.ag_count; ag++) {
        if (rd(s_sb.bmap_start + ag, b, FS_MAGIC_BMAP, "ビットマップ") != 0) continue;
        const uint8_t *m = b + sizeof(fs_hdr_t);
        uint32_t freec = 0, leak = 0, lost = 0;
        uint64_t first_leak = 0, first_lost = 0;
        for (uint32_t i = 0; i < s_sb.ag_blocks; i++) {
            const uint64_t blk = (uint64_t)ag * s_sb.ag_blocks + i;
            const int on = (m[i >> 3] >> (i & 7u)) & 1u;
            if (blk >= s_nblocks) { if (!on) err("fsck: AG %u のビットマップが範囲の外を空きとしている\n", ag); continue; }
            const int used = (int)((s_used[blk >> 6] >> (blk & 63u)) & 1u);
            if (!on) freec++;
            if (on && !used) { if (!leak++) first_leak = blk; }
            if (!on && used) { if (!lost++) first_lost = blk; }
        }
        if (leak) err("fsck: AG %u: 使っていないのに使用中のブロックが %u 個(最初 %llu)\n", ag, leak, (unsigned long long)first_leak);
        if (lost) err("fsck: AG %u: 使っているのに空きのブロックが %u 個(最初 %llu)\n", ag, lost, (unsigned long long)first_lost);
        if (s_agd[ag].free != freec) err("fsck: AG %u の空きの数 %u がビットマップの %u と違う\n", ag, s_agd[ag].free, freec);
    }
    for (uint32_t i = 0; i < s_nin; i++) {
        const uint32_t ag = (uint32_t)(s_in[i].ino >> 32);
        if (ag < s_sb.ag_count && (s_in[i].ino & 0xFFFFFFFFull) >= s_agd[ag].next_ino)
            err("fsck: inode %llu が AG %u の next_ino %llu 以上\n", (unsigned long long)s_in[i].ino, ag, (unsigned long long)s_agd[ag].next_ino);
    }
    /* ジャーナルのスーパーブロック(どちらかの枠が読めること)*/
    r->sb_clean = s_sb.state == FS_SB_CLEAN;
    for (int j = 0; j < (int)FS_NODES_MAX; j++) {
        int ok = 0;
        uint64_t best = 0, tail = 0;
        for (int s = 0; s < 2; s++) {
            const int rr = fs_sync_read(ops, vol, s_sb.jnl[j].start + (uint64_t)s, b);
            if (rr == 0 && fs_hdr_check(b, FS_MAGIC_JSB, s_sb.jnl[j].start + (uint64_t)s) == 0 &&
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
            if (fs_sync_read(ops, vol, log + pos, b) != 0 || fs_hdr_check(b, FS_MAGIC_JDESC, log + pos) != 0) break;
            const fs_jdesc_t *d = (const fs_jdesc_t *)(const void *)b;
            if (d->fsid != s_sb.fsid || d->txn != tail || d->count == 0 || d->count > FS_JDESC_MAX || pos + d->count + 2u > len) break;
            const uint64_t cpos = pos + 1u + d->count;
            const uint32_t cnt = d->count;
            if (fs_sync_read(ops, vol, log + cpos, b) != 0 || fs_hdr_check(b, FS_MAGIC_JCOMMIT, log + cpos) != 0) break;
            const fs_jcommit_t *cm = (const fs_jcommit_t *)(const void *)b;
            if (cm->fsid != s_sb.fsid || cm->txn != tail || cm->count != cnt) break;
            r->jnl_pending++;
            tail++;
            pos = cpos + 1u;
        }
    }
    return r->errors ? 1 : 0;
}
