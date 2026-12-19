#ifndef FS_FORMAT_H
#define FS_FORMAT_H
/*=================================================================
 * ufs の FS のオンディスクの形(PLAN.md 3.2 / 3.3、段階 2)。版 1。
 *
 * - FS のブロック = 4 KiB = 8 LBA(D2)。ブロック番号 b は LBA b * 8。PI(8 バイト / LBA)は blk_api の境界で付け外す。
 * - **全部のメタデータのブロック**は先頭 32 バイトに fs_hdr_t(種類の magic、CRC32C、自分の番地、世代 = 最後に書いた
 *   txn の番号、持ち主の inode)を持つ。CRC は crc 欄を 0 にしたブロック全体の CRC32C。データのブロックは何も持たない。
 * - 置き方(ブロック番号の小さいほうから):
 *     0                          スーパーブロック(主)
 *     1 .. agd_n                 割り当て群(AG)の記述子
 *     bmap_start .. +ag_count    AG ごとのビットマップ(1 ブロック。AG の大きさは 16,384 以下の 2 の冪)
 *     jnl[0].start .. +len       ジャーナル 0(コントローラ 0)。先頭 2 ブロックがジャーナルのスーパーブロックの 2 枠
 *     jnl[1].start .. +len       ジャーナル 1(コントローラ 1。この試作では空で持つ。PLAN.md 0.1)
 *     ...                        データとそのほかのメタデータ(B+ 木の節)
 *     nblocks - 1                スーパーブロック(写し)
 * - inode は inode の B+ 木(key = 番号)の葉に 512 バイトで入る。番号は (AG << 32) | AG の中の通し番号で、使い回さない。
 *   世代は作った txn の番号(ファイルハンドル = (fsid, 番号, 世代)は再起動・再生の後も同じ)。
 * - ファイルの中身の位置は inode ごとの extent の B+ 木(key = ファイルの中のブロック番号)。未書き込みの印つき。
 * - ディレクトリは inode ごとの B+ 木(key = 名前のハッシュ 47 ビット << 16 | 衝突の通し番号 = READDIR のクッキー。
 *   最上位ビットはいつも 0。2026-11-29 に 48 ビットから変えた。版は 1 のまま: 前に作ったボリュームは残っていない)。
 *   クッキーは項目が変わっても変わらない(消しても他の項目の key は動かない)。"." と ".." は持たない(クッキー 1 / 2 で返す)。
 * ===============================================================*/
#include <stdint.h>

#define FS_BLOCK        4096u
#define FS_BLOCK_LBAS   8u
#define FS_VERSION      3u
/* 版 3(段階 12、2026-12-12): inode の木の鍵を (inode の番号のハッシュ, 番号) にした(fs_ikey)。複数コアではハッシュの範囲で
 * 受け持つノードを決める(fs_route_ino)ので、1 つのノードの inode が木の中で続き、葉のトークンがノードの間を往復しない
 * (前は番号の順で、続けて作ったファイルの inode が同じ葉に入り、書きのたびに往復した)。版 2 のボリュームは mount で断る */
/* 版 2(段階 12、2026-12-11): 同じ FS を複数のコアで変える(PLAN.md 5.3 の 4 本の柱をコアに当てはめた)ため、
 * ジャーナルと解放の記録をコアごとに FS_NODES_MAX 本持ち、AG の記述子を 1 ブロックに 1 つにした(AG の持ち主のコアだけが書く)。
 * メタデータのブロックの頭の gen は**全部のコアで通しの番号(stamp)**にした: 同じブロックの写しが複数のジャーナルに残っても、
 * 番号の大きいほうが新しい(5.3 の「6c の前に解くこと」の (4))。版 1 のボリュームは mount で断る(mkfs し直す)*/
#define FS_NODES_MAX    8u
#define FS_FI_BLOCKS    4u        /* コアごとの解放の記録(ほかのコアの AG のブロックを解放した印)のブロック数 */

/* ---- メタデータのブロックの頭 ---- */
typedef struct {
    uint32_t magic;
    uint32_t crc;        /* この欄を 0 にした 4,096 バイトの CRC32C(反転した値) */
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
    FS_MAGIC_FI      = 0x55464921u,   /* 解放の記録(コアごと。段階 12)*/
};

/* ---- スーパーブロック ---- */
enum { FS_SB_CLEAN = 1, FS_SB_DIRTY = 2 };
enum { FS_SBF_CASEFOLD = 1u,     /* 名前を大小文字を区別せずに引く(D6。FS ごと) */
       FS_SBF_BIGTIME = 2u };    /* inode の時刻は 1901-12-13 からの ns(vfs.h の VFS_TIME_UNIX0。2026-12-03 から。
                                  * 無いボリュームは 1970 年からの ns で、mount は断る: mkfs し直す)*/

typedef struct {
    uint64_t start;      /* ブロック番号 */
    uint32_t len;        /* ブロック数(先頭 2 = ジャーナルのスーパーブロック) */
    uint32_t ctrl;       /* 持ち主のコントローラ */
} fs_jloc_t;

typedef struct {
    fs_hdr_t  h;
    uint32_t  version;
    uint32_t  flags;          /* FS_SBF_* */
    uint8_t   uuid[16];
    uint64_t  fsid;           /* ファイルハンドルに入れる。ジャーナルの記録にも入れて、前の FS の記録を拾わない */
    uint64_t  nblocks;
    uint32_t  ag_count;
    uint32_t  ag_blocks;      /* 2 の冪、<= FS_AG_MAX_BLOCKS(16,384 = 64 MiB) */
    uint64_t  agd_start;
    uint32_t  agd_n;
    uint32_t  state;          /* FS_SB_CLEAN / FS_SB_DIRTY */
    uint64_t  bmap_start;
    fs_jloc_t jnl[FS_NODES_MAX];   /* コアごと(版 2。1 コアでも全部を作る)*/
    uint64_t  fi_start;       /* 解放の記録: コア k は fi_start + k * FS_FI_BLOCKS から FS_FI_BLOCKS 個 */
    uint64_t  ino_root;       /* inode の B+ 木の根 */
    uint64_t  root_ino;       /* ルートのディレクトリ */
    uint64_t  created_ns;     /* inode の時刻と同じ形(FS_SBF_BIGTIME)*/
    uint64_t  mount_count;
    uint64_t  data_start;     /* 置き方の固定の部分の終わり(ここから後ろを割り当てる) */
} fs_sb_t;

/* ---- 割り当て群(AG)の記述子 ---- */
typedef struct {
    uint32_t free;           /* 空きブロック数 */
    uint32_t owner;          /* 使っていない(版 2: 持ち主のコアは動いている間の表で決める。段階 12)*/
    uint64_t bmap_blk;
    uint64_t next_ino;       /* この群の inode 番号の次の通し番号 */
    uint64_t rsv;
    /* 解放の記録をどこまで当てたか(段階 12)。**持ち主のコア o の分は AG o の記述子に置く**(o は持ち主の最初の AG):
     * コア k が o へ出した記録のうち番号が fi_hw[k] 以下のものは当てた。ビットを空けるのと同じ txn で進める。
     * 記録を出したコアが落ちて送り直しても 2 度は空けない */
    uint64_t fi_hw[FS_NODES_MAX];
} fs_agd_t;
/* 版 2: 1 ブロックに 1 つ(AG ごとに持ち主のコアだけが書く。版 1 は 127 個を 1 ブロックに並べていた)*/
#define FS_AGD_PER_BLOCK 1u

/* ---- 解放の記録(コアごと、段階 12)----
 * コアが持ち主でない AG のブロックを解放するとき、その txn でここに (番地, 長さ, 持ち主, 番号) を書く。確定したら持ち主の
 * コアへ知らせ、持ち主が自分の txn でビットを空けて AG 持ち主 の記述子の fi_hw[出したコア] を進める。持ち主の確定を
 * 聞いたら枠を使い回す(枠の中身は残るが、番号が fi_hw 以下なので当て済みと分かる)。
 * 番号は (出したコア, 持ち主) ごとの通し番号。持ち主は番号の順にしか当てない(抜けがあれば送り直しを待つ)。
 * mount はコア 0 が残りを全部当ててから記録と fi_hw を空にする(コアの数が変わると持ち主が変わるため)。
 * コアが落ちた後に引き継いだコアは、残った記録を持ち主へ送り直す */
typedef struct {
    uint64_t pblk;
    uint32_t len;            /* 0 = 空き */
    uint32_t meta;           /* ビット 0 = メタデータ、ビット 1〜2 = 種類(FS_FI_K_*)、ビット 8〜15 = 持ち主のコア */
    uint64_t seq;            /* (このコア, 持ち主) の通し番号(1 から)*/
} fs_fient_t;
/* 記録の種類(段階 12 の区切り 3)。BLK 以外は pblk = inode の番号、len = 1 で、持ち主 = その inode を受け持つノード */
enum { FS_FI_K_BLK = 0,      /* ブロックの解放(上の通り)*/
       FS_FI_K_LINK = 1,     /* 頼んで作った inode に名前の項目をつないだ(FS_IF_PEND を下ろす)*/
       FS_FI_K_DROP = 2,     /* 名前の項目を外した(nlink を 1 減らす。0 なら orphan)*/
       FS_FI_K_DROPDIR = 3 };/* 同じ(ディレクトリ。nlink を 0 に)*/
#define FS_FI_KIND(meta) (((meta) >> 1) & 3u)
#define FS_FI_PER_BLOCK ((FS_BLOCK - sizeof(fs_hdr_t) - 8u - 8u * FS_NODES_MAX) / sizeof(fs_fient_t))   /* 124 */
typedef struct {
    fs_hdr_t   h;
    uint32_t   node;
    uint32_t   count;        /* (使わない)*/
    uint64_t   next_seq[FS_NODES_MAX];   /* 持ち主ごとに次に払い出す番号(書いたブロックだけが進む。読むときは最大を取る)*/
    fs_fient_t e[FS_FI_PER_BLOCK];
} fs_fiblk_t;

/* ビットマップのブロック: 頭の後ろ 4,064 バイト = 32,512 ビット。1 = 使用中 */
#define FS_BMAP_BITS ((FS_BLOCK - sizeof(fs_hdr_t)) * 8u)
#define FS_AG_MAX_BLOCKS 16384u   /* AG の大きさの上限(2 の冪で、ビットマップ 1 ブロックの 32,512 ビットに入る最大)*/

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
    uint64_t rsv;
} fs_btn_t;
#define FS_BT_HDR 48u
typedef struct { uint64_t a, b; } fs_key_t;   /* (a, b) の辞書順 */
/* inode の木の鍵(版 3): (番号の 32 ビットのハッシュ, 番号) */
static inline uint64_t fs_ino_hash(uint64_t ino) { return (ino * 0x9E3779B97F4A7C15ull) >> 32; }
static inline fs_key_t fs_ikey(uint64_t ino) { const fs_key_t k = { fs_ino_hash(ino), ino }; return k; }
enum { FS_TREE_INODE = 1, FS_TREE_EXTENT = 2, FS_TREE_DIR = 3 };

/* ---- inode(inode の木の葉の値、512 バイト)---- */
enum { FS_IT_REG = 1, FS_IT_DIR = 2, FS_IT_LNK = 3, FS_IT_CHR = 4, FS_IT_BLK = 5, FS_IT_FIFO = 6, FS_IT_SOCK = 7 };
#define FS_IT_MAX 7u
enum { FS_IF_ORPHAN = 1u,     /* nlink 0 で、中身の解放がまだ(mount が続きをする) */
       FS_IF_VERF = 2u,       /* 排他の作成の verifier を持つ(SETATTR で消す)*/
       FS_IF_LONGLNK = 4u,    /* シンボリックリンクの行き先を root のブロック(FS_MAGIC_SYMLINK)に持つ */
       FS_IF_STREAMDIR = 8u,  /* ストリームのディレクトリ(段階 9。名前の木からはたどれず、parent は持ち主の inode)*/
       FS_IF_PEND = 16u };    /* 段階 12 の区切り 3: ほかのノードに頼まれて作り、名前の項目がつながったと聞くのを待っている。
                               * 全部の記録を当てた後の mount で残っていれば、名前が書かれる前に落ちたので捨てる */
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
    uint8_t  symlink[FS_SYMLINK_MAX + 1u];   /* シンボリックリンクの行き先(0 で終える) */
    /* 段階 3 で rsv から取った(版 1 のまま。前の像では 0 = 使っていない)*/
    uint32_t rdev_major, rdev_minor;         /* FS_IT_CHR / FS_IT_BLK */
    uint64_t verf;                           /* FS_IF_VERF のとき: 排他の作成の verifier */
    uint64_t xattr_blk;                      /* 段階 5: 拡張属性のブロック(0 = 無い。前の像では 0)*/
    uint64_t acl_blk;                        /* 段階 5: ACL のブロック(0 = 無い = mode が全部)*/
    uint32_t dosattr;                        /* 段階 9: SMB の DOS の属性(VFS_DOS_SET が無ければ決めていない。前の像では 0)*/
    uint32_t rsv0;
    uint64_t sdir;                           /* 段階 9: ストリームのディレクトリの inode(0 = 無い。前の像では 0)*/
    uint8_t  rsv[512 - 120 - 256 - 16 - 8 - 8 - 4 - 4 - 8];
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
typedef struct {
    uint64_t ino;
    uint8_t  type;           /* FS_IT_* */
    uint8_t  namelen;
    uint8_t  name[FS_NAME_MAX];
    uint8_t  pad[5];
} fs_dent_t;
_Static_assert(sizeof(fs_dent_t) == 272, "fs_dent_t");

#endif /* FS_FORMAT_H */
