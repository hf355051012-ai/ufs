#ifndef FS_FORMAT_H
#define FS_FORMAT_H
/*=================================================================
 * ufs の FS のオンディスクの形(PLAN.md 3.2 / 3.3 / 3.6)。版 4(段階 16.2 で作っている途中)。
 *
 * - FS のブロック = 4 KiB = 8 LBA(D2)。ブロック番号 b は LBA b * 8。PI(8 バイト / LBA)は blk_api の境界で付け外す。
 * - **全部のメタデータのブロック**は先頭 32 バイトに fs_hdr_t(種類の magic、CRC32C、自分の番地、世代 = 最後に書いた
 *   txn の番号、持ち主の inode)を持つ。CRC は crc 欄を 0 にしたブロック全体の CRC32C で、**mkfs ごとの乱数(crc_seed)を混ぜる**
 *   (スーパーブロックの 2 つだけは混ぜない)。データのブロックは何も持たない。
 * - 置き方(ブロック番号の小さいほうから):
 *     0                          スーパーブロック(主)
 *     各 AG の先頭               記述子 1 + 要約 ag_nsum + ビットマップ ag_nbm ブロック(AG 0 だけはブロック 1 から)。所有者のノードだけが書く
 *     固定の領域                 ノードの記録・解放の記録・レーンの記録と根・ジャーナル。mkfs が AG の先頭を避けて置き、位置を
 *                                スーパーブロックに書く(小さい AG では、間に空きのブロックが挟まる)
 *     FS_SB2_BLK(4,095)         スーパーブロックの控え(末尾には置かない: 拡張で動かさずに済む)
 *     残り                       データとそのほかのメタデータ(B+ 木の節)
 * - inode はレーンごとの B+ 木(key = 番号)の葉に 512 バイトで入る。番号は (レーン << 48) | レーンの中の通し番号で、使い回さない。
 *   世代は作った txn の番号(ファイルハンドル = (fsid, 番号, 世代)は再起動・再生の後も同じ)。
 * - ファイルの中身の位置は inode ごとの extent の B+ 木(key = ファイルの中のブロック番号)。未書き込みの印つき。
 * - ディレクトリは inode ごとの B+ 木(key = 名前のハッシュ 47 ビット << 16 | 衝突の通し番号 = READDIR のクッキー。
 *   最上位ビットはいつも 0。2026-11-29 に 48 ビットから変えた。版は 1 のまま: 前に作ったボリュームは残っていない)。
 *   クッキーは項目が変わっても変わらない(消しても他の項目の key は動かない)。"." と ".." は持たない(クッキー 1 / 2 で返す)。
 * ===============================================================*/
#include <stdint.h>
#include "osal.h"   /* SMP_MAX_CORES */

#define FS_BLOCK        4096u
#define FS_BLOCK_LBAS   8u
#define FS_VERSION      4u
/* 版 4(段階 16.2、2026-12-27 から): 大容量に向けた形(PLAN.md 3.6)。区切りごとに形が変わるので、終わるまでは下書きの番号を
 * 持ち、違うものは mount で断る(終わったら 0 に固定する)。版 3 からの移行は無い(D34: mkfs し直す)。
 *   下書き 1: 頭の CRC に crc_seed を混ぜる。機能の旗 3 種。大小文字の対応表の版
 *   下書き 2: inode を 64 本のレーンの木に分ける(番号 = レーン << 48 | 通し番号)。B+ 木の鍵は 8 バイト
 *   下書き 3: 消しかけの木(レーンごと)
 *   下書き 4: ディレクトリの項目を可変長に。extent 10 個までを inode に置く。inode の欄を 3 つ足す
 *   下書き 5: AG を 32,512 x 2^k ブロックに広げ、記述子・要約・ビットマップを AG の先頭に置く。当てた番号はノードの記録へ。
 *             スーパーブロックの控えをブロック 4,095 へ
 *   下書き 6: 容量の上限(cap_blocks)と、大きさを変えた回数(resize_seq)を足す(拡張と縮小、段階 16.4)
 *   下書き 7: ファイルハンドルの検査値の鍵(fh_key、段階 17.2)
 *   下書き 8: 組の数(nsets)とレーンの数(nlanes)をスーパーブロックに持つ。解放の記録とノードの記録の通し番号を 64 個にする。
 *             拡張の上限の既定を初めの容量の 128 倍にして、AG の数を増やす(段階 29.1)*/
#define FS_DRAFT        8u
#define FS_SB2_BLK      4095u
/* inode のレーンの数(スーパーブロックの nlanes)。受け持つノードは mount のときに l * ノードの数 / nlanes で決め、
 * 動いている間に変わる(メモリだけの表 sh->lane。段階 29.3b)*/
#define FS_LANES_MIN    64u
#define FS_LANES_MAX    256u
#define FS_LANES_DEF    256u
/* 版 3(段階 12、2026-12-12): inode の木の鍵を番号のハッシュの順にした(版 4 でレーンごとの木に替えた)*/
/* 版 2(段階 12、2026-12-11): 同じ FS を複数のコアで変える(PLAN.md 5.3 の 4 本の柱をコアに当てはめた)ため、
 * ジャーナルと解放の記録をコアごとに持ち、AG の記述子を 1 ブロックに 1 つにした(AG の持ち主のコアだけが書く)。
 * メタデータのブロックの頭の gen は**全部のコアで通しの番号(stamp)**にした: 同じブロックの写しが複数のジャーナルに残っても、
 * 番号の大きいほうが新しい(5.3 の「6c の前に解くこと」の (4))。版 1 のボリュームは mount で断る(mkfs し直す)*/
#define FS_NODES_MAX    SMP_MAX_CORES        /* 同時に動くノードの数の上限(メモリの中の表の大きさ。ディスクの形とは関係が無い)*/
/* 組(段階 29.1)= ジャーナル 1 本 + ノードの記録 1 ブロック + 解放の記録 FS_FI_BLOCKS ブロック。数(nsets)は mkfs が決める。
 * 組の番号はノードの番号ではない: mount のたびに割り当てる(fs_int.h の fs_set_of)。mount は、ノードの数に関係なく
 * 全部の組を再生して空にするので、ノードの数を変えて mount してよい */
#define FS_SETS_MIN     8u
#define FS_SETS_MAX     64u
#define FS_SETS_BIG_BLOCKS (1ull << 23)   /* 32 GiB 以上のボリュームは初めから 64 組 */
#define FS_FI_BLOCKS    4u        /* 1 組の解放の記録(ほかのコアの AG のブロックを解放した印)のブロック数 */
_Static_assert(FS_NODES_MAX <= FS_SETS_MAX, "ノードは 1 つずつ組を持つ");   /* 組のほうが少ない FS には、組の数のノードだけが参加する */

/* ---- メタデータのブロックの頭 ---- */
typedef struct {
    uint32_t magic;
    uint32_t crc;        /* この欄を 0 にした 4,096 バイトの CRC32C(反転した値。始めの値に crc_seed を混ぜる) */
    uint64_t blkno;      /* 自分の番地(取り違え・置き違いの検出) */
    uint64_t gen;        /* 最後に確定した txn の stamp(全部のコアで通し。版 2)*/
    uint64_t owner;      /* 持ち主の inode(B+ 木の節)/ 0 */
} fs_hdr_t;
_Static_assert(sizeof(fs_hdr_t) == 32, "fs_hdr_t");

enum {
    FS_MAGIC_SB      = 0x55465331u,   /* "UFS1" */
    FS_MAGIC_AGD     = 0x55414744u,
    FS_MAGIC_BMAP    = 0x55424D50u,
    FS_MAGIC_JSB     = 0x554A5342u,
    FS_MAGIC_JDESC   = 0x554A4453u,
    FS_MAGIC_JCOMMIT = 0x554A434Du,
    FS_MAGIC_BT_LEAF = 0x5542544Cu,
    FS_MAGIC_BT_NODE = 0x5542544Eu,
    FS_MAGIC_SYMLINK = 0x55534C4Bu,   /* 長いシンボリックリンクの行き先(頭の後ろに 0 で終える文字列。段階 3)*/
    FS_MAGIC_XATTR   = 0x55584154u,   /* 拡張属性(1 つのファイルの分を 1 ブロックに。段階 5)*/
    FS_MAGIC_ACL     = 0x5541434Cu,   /* NFSv4 の ACL(1 つのファイルの分を 1 ブロックに。段階 5、D7)*/
    FS_MAGIC_LOWN    = 0x554C4F57u,   /* レーンの記録(受け持つノードだけが書く。版 4)*/
    FS_MAGIC_LROOT   = 0x554C5254u,   /* レーンの inode の木の根(ほかのノードも読む。版 4)*/
    FS_MAGIC_SUM     = 0x5553554Du,   /* AG の要約(版 4)*/
    FS_MAGIC_NREC    = 0x554E5243u,   /* ノードの記録(版 4)*/
    FS_MAGIC_FI      = 0x55464921u,   /* 解放の記録(コアごと。段階 12)*/
};

/* ---- スーパーブロック ---- */
enum { FS_SB_CLEAN = 1, FS_SB_DIRTY = 2 };
/* 機能の旗(版 4)。知らないビットが立っているとき:
 *   incompat  = mount を断る / ro_compat = 読み出し専用の mount だけ許す / compat = そのまま使う(ビットは残す)*/
#define FS_INCOMPAT_CASEFOLD  1ull       /* 名前を大小文字を区別せずに引く(D6。FS ごと。引く鍵が変わるので incompat)*/
#define FS_INCOMPAT_KNOWN     (FS_INCOMPAT_CASEFOLD)
#define FS_RO_COMPAT_KNOWN    0ull
#define FS_CASEFOLD_VER       1u         /* 大小文字の対応表の版: 1 = ASCII だけ */

typedef struct {
    uint64_t start;      /* ブロック番号 */
    uint32_t len;        /* ブロック数(先頭 2 = ジャーナルのスーパーブロック) */
    uint32_t ctrl;       /* 持ち主のコントローラ */
} fs_jloc_t;

typedef struct {
    fs_hdr_t  h;
    uint32_t  version;
    uint32_t  draft;          /* FS_DRAFT(版 4 を作り終えるまで)*/
    uint8_t   uuid[16];
    uint64_t  fsid;           /* ファイルハンドルに入れる。ジャーナルの記録にも入れて、前の FS の記録を拾わない */
    uint64_t  nblocks;
    uint32_t  ag_count;
    uint32_t  ag_blocks;      /* FS_BMAP_BITS x 2^k。4 GiB 未満のボリュームではビットマップ 1 枚より小さい 64 の倍数もある */
    uint32_t  ag_nbm;         /* 1 つの AG のビットマップの枚数 */
    uint32_t  ag_nsum;        /* 1 つの AG の要約の枚数 */
    uint32_t  nsets;          /* 組の数(FS_SETS_MIN〜FS_SETS_MAX)*/
    uint32_t  state;          /* FS_SB_CLEAN / FS_SB_DIRTY */
    uint64_t  max_blocks;     /* 拡張できる上限(ブロック数)= ag_blocks x FS_MAX_AGS */
    uint32_t  nlanes;         /* レーンの数(FS_LANES_MIN〜FS_LANES_MAX)*/
    uint32_t  rsv0;
    uint64_t  nrec_start;     /* ノードの記録: 組 k は nrec_start + k */
    fs_jloc_t jnl[FS_SETS_MAX];    /* 組ごと(nsets 本。残りは 0)*/
    uint64_t  fi_start;       /* 解放の記録: 組 k は fi_start + k * FS_FI_BLOCKS から FS_FI_BLOCKS 個 */
    uint64_t  lown_start;     /* レーンの記録 nlanes 個。木の根のブロックは lroot_start から nlanes 個 */
    uint64_t  root_ino;       /* ルートのディレクトリ */
    uint64_t  created_ns;     /* inode の時刻と同じ形(1901-12-13 からの ns。vfs.h の VFS_TIME_UNIX0)*/
    uint64_t  mount_count;
    uint64_t  fixed_blocks;   /* データに使えないブロックの数(AG の先頭・固定の領域・控え・AG に入らない末尾)*/
    uint64_t  feat_incompat;  /* 機能の旗(上の FS_INCOMPAT_* など)*/
    uint64_t  feat_ro_compat;
    uint64_t  feat_compat;
    uint32_t  crc_seed;       /* 頭の CRC に混ぜる乱数。前の FS が残したブロックと、メタデータに見えるデータを見分ける。
                               * 外へ見せない(log にも出さない)*/
    uint32_t  casefold_ver;   /* FS_CASEFOLD_VER(CASEFOLD のときだけ)*/
    uint64_t  lroot_start;
    uint64_t  cap_blocks;     /* 見せる容量の上限(ブロック数、nblocks 以下)。縮小はこれを下げるだけ(D31、段階 16.4)*/
    uint64_t  resize_seq;     /* 拡張した回数。複数ノードで、どの大きさまで取り込んだかを比べる */
    uint8_t   fh_key[16];     /* NFS のファイルハンドルの検査値の鍵(mkfs の乱数。起動し直しても、引き継いだコントローラでも同じ値になる
                               * ように FS に置く)。外へ見せない(段階 17.2)*/
} fs_sb_t;
_Static_assert(sizeof(fs_sb_t) <= FS_BLOCK, "fs_sb_t");

/* ---- 割り当て群(AG)の先頭: 記述子・要約・ビットマップ(PLAN.md 3.6 の (2)(3))---- */
#define FS_MAX_AGS     65536u
#define FS_AG_MIN_BLOCKS 2048u
typedef struct {
    uint32_t free;           /* 空きブロック数 */
    uint32_t len;            /* AG の長さ(最後の AG は短い)*/
    uint32_t flags;          /* ビット i = 要約の i 枚目をまだ初期化していない(その分は先頭のほか全部が空き。mkfs は書かない)*/
    uint32_t rsv;
} fs_agd_t;
/* 要約: ビットマップ 1 枚に 4 バイト。CRC は要約のブロックのヘッダが持つ */
typedef struct {
    uint16_t free;           /* 空きの数(15 ビット)+ FS_SUM_UNINIT(ビットマップをまだ書いていない)*/
    uint16_t lrun;           /* 一番長い空きの長さの**上限**(実際より短くはならない。割り当てでは直さず、読み込んだときに数え直す)*/
} fs_sument_t;
#define FS_SUM_FREE    0x7FFFu
#define FS_SUM_UNINIT  0x8000u
#define FS_SUM_PER_BLOCK ((FS_BLOCK - sizeof(fs_hdr_t)) / sizeof(fs_sument_t))   /* 1,016 */
/* ビットマップのブロック: 頭の後ろ 4,064 バイト = 32,512 ビット。1 = 使用中 */
#define FS_BMAP_BITS   32512u
_Static_assert(FS_BMAP_BITS == (FS_BLOCK - sizeof(fs_hdr_t)) * 8u, "ビットマップ 1 枚のビット数");

static inline uint64_t fs_agd_blk(const fs_sb_t *sb, uint32_t ag) { return ag ? (uint64_t)ag * sb->ag_blocks : 1u; }
static inline uint64_t fs_sum_blk(const fs_sb_t *sb, uint32_t ag, uint32_t i) { return fs_agd_blk(sb, ag) + 1u + i; }
static inline uint64_t fs_bmap_blk(const fs_sb_t *sb, uint32_t ag, uint32_t j) { return fs_agd_blk(sb, ag) + 1u + sb->ag_nsum + j; }
/* AG の先頭からデータに使えるまでの長さ(AG 0 はスーパーブロックを含む)*/
static inline uint32_t fs_ag_head(const fs_sb_t *sb, uint32_t ag) { return (ag == 0u) + 1u + sb->ag_nsum + sb->ag_nbm; }
static inline uint32_t fs_ag_len(const fs_sb_t *sb, uint32_t ag)
{
    const uint64_t left = sb->nblocks - (uint64_t)ag * sb->ag_blocks;
    return left < sb->ag_blocks ? (uint32_t)left : sb->ag_blocks;
}

/* nblocks のボリュームに置く AG の数(残りが先頭の 2 倍に満たなければ作らない。mkfs と拡張で同じ規則)*/
static inline uint64_t fs_ag_calc(uint64_t nblocks, uint32_t agb, uint32_t head)
{
    return nblocks / agb + (nblocks % agb >= 2u * head ? 1u : 0u);
}

/* ノードの記録(1 組 1 ブロック。その組を割り当てたノードだけが書く。下の番号は全部、組の番号): 解放の記録をどこまで当てたか(段階 12)。
 * ノード k が、このノードへ出した記録のうち番号が fi_hw[k] 以下のものは当てた。ビットを空けるのと同じ txn で進める。
 * 記録を出したノードが落ちて送り直しても 2 度は空けない */
typedef struct {
    fs_hdr_t h;
    uint32_t node, rsv;      /* 組の番号 */
    uint64_t fi_hw[FS_SETS_MAX];
} fs_nrec_t;

/* ---- 解放の記録(コアごと、段階 12)----
 * コアが持ち主でない AG のブロックを解放するとき、その txn でここに (番地, 長さ, 持ち主, 番号) を書く。確定したら持ち主の
 * コアへ知らせ、持ち主が自分の txn でビットを空けて、自分のノードの記録の fi_hw[出したコア] を進める。持ち主の確定を
 * 聞いたら枠を使い回す(枠の中身は残るが、番号が fi_hw 以下なので当て済みと分かる)。
 * 番号は (出したコア, 持ち主) ごとの通し番号。持ち主は番号の順にしか当てない(抜けがあれば送り直しを待つ)。
 * mount はコア 0 が残りを全部当ててから記録と fi_hw を空にする(コアの数が変わると持ち主が変わるため)。
 * コアが落ちた後に引き継いだコアは、残った記録を持ち主へ送り直す。
 * 版 4: 自分の AG でも、ビットマップがメモリに無ければ自分宛てにここへ書き、読んでから当てる */
typedef struct {
    uint64_t pblk;
    uint32_t len;            /* 0 = 空き */
    uint32_t meta;           /* ビット 0 = メタデータ、ビット 1〜2 = 種類(FS_FI_K_*)、ビット 8〜15 = 持ち主の組 */
    uint64_t seq;            /* (このコア, 持ち主) の通し番号(1 から)*/
} fs_fient_t;
/* 記録の種類(段階 12 の区切り 3)。BLK 以外は pblk = inode の番号、len = 1 で、持ち主 = その inode を受け持つノード */
enum { FS_FI_K_BLK = 0,      /* ブロックの解放(上の通り)*/
       FS_FI_K_LINK = 1,     /* 頼んで作った inode に名前の項目をつないだ(FS_IF_PEND を下ろす)*/
       FS_FI_K_DROP = 2,     /* 名前の項目を外した(nlink を 1 減らす。0 なら orphan)*/
       FS_FI_K_DROPDIR = 3 };/* 同じ(ディレクトリ。nlink を 0 に)*/
#define FS_FI_KIND(meta) (((meta) >> 1) & 3u)
#define FS_FI_PER_BLOCK ((FS_BLOCK - sizeof(fs_hdr_t) - 8u - 8u * FS_SETS_MAX) / sizeof(fs_fient_t))   /* 147 */
typedef struct {
    fs_hdr_t   h;
    uint32_t   node;
    uint32_t   count;        /* (使わない)*/
    uint64_t   next_seq[FS_SETS_MAX];    /* 持ち主の組ごとに次に払い出す番号(書いたブロックだけが進む。読むときは最大を取る)*/
    fs_fient_t e[FS_FI_PER_BLOCK];
} fs_fiblk_t;

/* ---- ジャーナル(PLAN.md 3.3: 物理ジャーナル。変えたメタデータのブロックの写し)----
 * 記録 = 記述子(対象の番地の並び)+ 写し n 個 + 確定(記述子と写しの CRC)。ジャーナルの頭から順に置き、
 * checkpoint(全部を本来の場所へ書き終えた)で頭へ戻す。ジャーナルのスーパーブロックは 2 枠を交互に書く。 */
typedef struct {
    fs_hdr_t h;              /* gen = この枠を書いた回の通し番号(大きいほうが新しい) */
    uint64_t fsid;
    uint32_t ctrl;
    uint32_t clean;          /* 1 = 再生するものが無い */
    uint64_t tail_txn;       /* 頭(ログの先頭)から読む最初の txn の番号 */
    uint64_t stamp;          /* 書いたときの stamp(版 2。mount はこれと再生した記録の最大より後から払い出す)*/
    /* 段階 13.4: 最近確定した txn に残っていた、転送された操作の番号(checkpoint で記録がジャーナルから外れても、引き継いだ側が
     * 「確定済み」を見分けられるように)。前の形では 0 = 無し */
    uint32_t ntags, rsv;
    uint64_t tags[256];
} fs_jsb_t;

#define FS_JDESC_MAX ((FS_BLOCK - sizeof(fs_hdr_t) - 32u) / 8u)   /* 1 記録の写しの上限(507) */
/* 段階 13.4: target[] の txn の最大ブロック数より後ろ(使っていない場所)に、転送された操作の番号を置く。最後の 1 つが
 * FS_JDESC_TAGS_MAGIC << 32 | 個数(無ければ 0 = 前の形と同じ)*/
#define FS_JDESC_TAGS_MAGIC 0x46574454u   /* "FWDT" */
typedef struct {
    fs_hdr_t h;              /* gen = txn の番号 */
    uint64_t fsid;
    uint64_t txn;
    uint32_t count;
    uint32_t ctrl;
    uint64_t stamp;          /* 写しの頭の gen と同じ(版 2)*/
    uint64_t target[FS_JDESC_MAX];
} fs_jdesc_t;

typedef struct {
    fs_hdr_t h;              /* gen = txn の番号 */
    uint64_t fsid;
    uint64_t txn;
    uint32_t count;
    uint32_t data_crc;       /* 記述子と写しの 4,096 バイトずつの CRC32C を順に積んだもの */
} fs_jcommit_t;

/* ---- B+ 木の節 ---- */
typedef struct {
    fs_hdr_t h;
    uint16_t level;          /* 0 = 葉 */
    uint16_t nkeys;
    uint16_t vsize;          /* 葉の値の大きさ(木の種類で決まる) */
    uint16_t tree;           /* 木の種類(FS_TREE_*) */
    uint16_t heap;           /* ディレクトリの葉だけ: 名前を置いてある一番前の位置(空の葉は FS_BLOCK)*/
    uint16_t rsv[3];
} fs_btn_t;
#define FS_BT_HDR 48u
#define FS_BT_KEY 8u
typedef uint64_t fs_key_t;
/* inode の番号とレーン(版 4)。レーンの木の鍵は番号そのもの */
#define FS_LANE_SHIFT 48u
static inline uint32_t fs_ino_lane(uint64_t ino) { return (uint32_t)(ino >> FS_LANE_SHIFT); }
static inline int fs_ino_ok(const fs_sb_t *sb, uint64_t ino) { return (ino >> FS_LANE_SHIFT) < sb->nlanes && (ino << 16) != 0; }
/* レーンの記録: 受け持つノードだけが読み書きする(トークンは要らない)。作るたびに変わる番号を、ほかのノードも読む木の根と
 * 同じブロックに置くと、作るたびに根のトークンが往復する */
typedef struct {
    fs_hdr_t h;
    uint32_t lane;
    uint32_t rsv0;
    uint64_t next_seq;       /* 次に作る inode の通し番号 */
    uint64_t rsv[4];
} fs_lown_t;
typedef struct {
    fs_hdr_t h;
    uint32_t lane;
    uint32_t rsv0;
    uint64_t ino_root;       /* inode の木の根(0 = 空)*/
    uint64_t orph_root;      /* 消しかけの木の根(根の葉は空でも残す: 満杯のボリュームでも消せるように)*/
} fs_lroot_t;
enum { FS_TREE_INODE = 1, FS_TREE_EXTENT = 2, FS_TREE_DIR = 3,
       FS_TREE_ORPH = 4 };   /* 消しかけの inode の番号だけの木(値は 0 バイト)。FS_IF_ORPHAN か FS_IF_PEND の inode の全部(版 4)*/

/* ---- inode(inode の木の葉の値、512 バイト)---- */
enum { FS_IT_REG = 1, FS_IT_DIR = 2, FS_IT_LNK = 3, FS_IT_CHR = 4, FS_IT_BLK = 5, FS_IT_FIFO = 6, FS_IT_SOCK = 7 };
#define FS_IT_MAX 7u
enum { FS_IF_ORPHAN = 1u,     /* nlink 0 で、中身の解放がまだ(mount が続きをする) */
       FS_IF_VERF = 2u,       /* 排他の作成の verifier を持つ(SETATTR で消す)*/
       FS_IF_LONGLNK = 4u,    /* シンボリックリンクの行き先を root のブロック(FS_MAGIC_SYMLINK)に持つ */
       FS_IF_STREAMDIR = 8u,  /* ストリームのディレクトリ(段階 9。名前の木からはたどれず、parent は持ち主の inode)*/
       FS_IF_RFAR = 32u,      /* FS_IF_ORPHAN のとき: レーンを受け持つノードではなく、消したノードが片付けている */
       FS_IF_PEND = 16u };    /* 段階 12 の区切り 3: ほかのノードに頼まれて作り、名前の項目がつながったと聞くのを待っている。
                               * 全部の記録を当てた後の mount で残っていれば、名前が書かれる前に落ちたので捨てる */
#define FS_INL_EXTS 10u       /* inode に置く extent の数。超えたら木の葉へ移す */
#define FS_INL_ESZ  24u       /* 鍵 8 + fs_ext_t 16 */
#define FS_SYMLINK_MAX 255u   /* inode に直に持つ長さ。これより長い行き先はメタデータのブロック 1 つに持つ(段階 3)*/
#define FS_SYMLINK_LONG_MAX (FS_BLOCK - 32u - 1u)   /* 4,063 バイト(頭 32 バイトと終わりの 0 の残り)*/
typedef struct {
    uint64_t ino;
    uint64_t gen;
    uint32_t type;
    uint32_t mode;           /* 下位 12 ビット(rwx と suid / sgid / sticky) */
    uint32_t uid, gid;
    uint32_t nlink;
    uint32_t flags;          /* FS_IF_* */
    uint64_t size;
    uint64_t blocks;         /* 割り当てたデータのブロック数 */
    uint64_t atime_ns, mtime_ns, ctime_ns, btime_ns;
    uint64_t change;         /* NFSv4 の change(単調増加。txn に入るので再起動の後も続く) */
    uint64_t parent;         /* ディレクトリの親(".." に使う) */
    uint64_t root;           /* extent の木 / ディレクトリの木の根(0 = 空) */
    uint64_t dir_seq;        /* ディレクトリ: 項目の数(読み出しの検証用) */
    union {
        uint8_t symlink[FS_SYMLINK_MAX + 1u];   /* シンボリックリンクの行き先(0 で終える) */
        struct {                                /* ファイル: root が 0 の間の extent(葉と同じ並び。版 4)*/
            uint16_t n;
            uint16_t rsv[7];
            uint8_t  e[FS_INL_EXTS * FS_INL_ESZ];
        } inl;
    };
    /* 段階 3 で rsv から取った(版 1 のまま。前の像では 0 = 使っていない)*/
    uint32_t rdev_major, rdev_minor;         /* FS_IT_CHR / FS_IT_BLK */
    uint64_t verf;                           /* FS_IF_VERF のとき: 排他の作成の verifier */
    uint64_t xattr_blk;                      /* 段階 5: 拡張属性のブロック(0 = 無い。前の像では 0)*/
    uint64_t acl_blk;                        /* 段階 5: ACL のブロック(0 = 無い = mode が全部)*/
    uint32_t dosattr;                        /* 段階 9: SMB の DOS の属性(VFS_DOS_SET が無ければ決めていない。前の像では 0)*/
    uint32_t rsv0;
    uint64_t sdir;                           /* 段階 9: ストリームのディレクトリの inode(0 = 無い。前の像では 0)*/
    uint64_t alloc_size;                     /* 版 4 で場所だけ取った(0): SMB の AllocationSize(段階 21)*/
    uint64_t xattr_root;                     /*   〃: 大きい拡張属性の木 */
    uint32_t dtree;                          /*   〃: ディレクトリの木の ID(クォータ、段階 22)*/
    uint8_t  rsv[512 - 120 - 256 - 16 - 8 - 8 - 4 - 4 - 8 - 20];
} fs_inode_t;
_Static_assert(sizeof(fs_inode_t) == 512, "fs_inode_t");

/* ---- extent(extent の木の葉の値)。key = (ファイルの中のブロック番号, 0) ---- */
enum { FS_EXT_UNWRITTEN = 1u };
typedef struct {
    uint64_t pblk;           /* 置き場の先頭のブロック番号 */
    uint32_t len;            /* ブロック数 */
    uint32_t flags;          /* FS_EXT_UNWRITTEN = 割り当て済みで未書き込み(0 で読ませる) */
} fs_ext_t;

/* ---- ディレクトリの項目(ディレクトリの木の葉の値)。key = (クッキー, 0) ---- */
#define FS_NAME_MAX 255u
/* メモリの中の形(入れるときに渡す・一覧で写す)*/
typedef struct {
    uint64_t ino;
    uint8_t  type;           /* FS_IT_* */
    uint8_t  namelen;
    uint8_t  name[FS_NAME_MAX];
} fs_dent_t;
/* ディスクの形(版 4): 葉の前から 鍵 8 + この 12 バイトを並べ、名前は葉の後ろから隙間なく置く。1 項目 20 バイト + 名前 */
typedef struct {
    uint64_t ino;
    uint8_t  type;
    uint8_t  namelen;
    uint16_t off;            /* 葉の中の名前の位置 */
} __attribute__((packed)) fs_dslot_t;
_Static_assert(sizeof(fs_dslot_t) == 12, "fs_dslot_t");

#endif /* FS_FORMAT_H */
