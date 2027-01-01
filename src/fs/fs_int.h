#ifndef FS_INT_H
#define FS_INT_H
/*=================================================================
 * ufs の FS の内側(段階 2)。src/fs/ の .c だけが include する。
 *
 * 作りの約束(PLAN.md 4.3):
 *  - **操作は「揃える → 変える」の 2 段**: 先に要るメタデータのブロックを全部キャッシュに揃え(足りなければ読みを
 *    出して FS_MISS で戻り、読めたら最初からやり直す)、全部揃ってから同じ呼び出しの中で変える。変える途中で待たない。
 *    だから 1 つの操作の変更は 1 つの txn に丸ごと入る。
 *  - 変えるブロックは fs_dirty() で走っている txn に入れる。txn は handle が 0 になったら閉じて、ジャーナルへ書く
 *    (group commit: 同じ step で変えた操作はまとめて 1 回)。変えた操作は確定を待ってから答える。
 *  - データは ordered: WRITE は handle を持ったままデータを書き、完了してから handle を返す(txn はその後に閉じる)。
 *  - checkpoint は「止めてから書く」: 新しい変更を止め、txn を全部確定させ、キャッシュ(= 確定した中身)を本来の場所へ
 *    書き、ジャーナルを頭へ戻す。
 *  - 1 回の step は FS_STEP_US(時間)で区切る。
 * ===============================================================*/
#include "osal.h"
#include "kcmem.h"
#include "blk_api.h"
#include "klib.h"
#include "vfs.h"
#include "fs_format.h"

/* ---- 大きさ ---- */
#define FS_SHS             256u      /* 同時に mount する本体の FS の数(段階 17.1e。17.1c では 4)*/
#define FS_SNAP_MOUNTS     3u        /* スナップショットを読み出し専用で mount する枠(段階 7)*/
#define FS_MAX_MOUNTS      (FS_SHS + FS_SNAP_MOUNTS)   /* FS の番号: 0.. = 本体、FS_SHS.. = スナップショット(vfs_fwd.h の VFS_FWD_FS0 より小さい)*/
#define FS_IDLE_US         1000u     /* 用事の無い FS の step を呼ぶ間隔(段階 17.1c)。1 度に FS_SWEEP 個までなので、256 個なら 16 ms ごと */
#define FS_SWEEP           16u
#define FS_IDLE_N          8u        /* 続けて何回用事が無ければ、用事が無いとするか */
#define FS_CB_SCAN         1024u     /* キャッシュの全部を順に見る処理が 1 step に見る数(段階 16.3。キャッシュが大きいとメモリから読むので、4,096 個で 100 us を超えた)*/
#define FS_OWN_STEP        128u      /* FS の列を順に外す処理が 1 step に見る数(番号の順でないので、1 個ごとにメモリから読む)*/
#define FS_TXN_MAX_BLOCKS  256u      /* 1 txn の写しの上限(ジャーナルの 1 記録)*/
#define FS_TXN_TAGS        240u      /* 段階 13.4: 1 txn に残す転送された操作の番号の上限(記述子の空いた場所)*/
#define FS_FWD_DONE        1024u     /* 段階 13.4: 再生で集めた番号(輪)*/
#define FS_TXN_OP_BLOCKS   48u       /* 1 回の「変える」で汚す上限の見積もり(足りなければ次の txn を待つ)*/
#define FS_TXN_FREES       512u
#define FS_BUSY_MAX        2048u     /* 解放して確定 / checkpoint を待っている範囲 */
#define FS_LOCKS           256u
#define FS_BT_MAXH         8u
#define FS_EXT_MAXLEN      2048u     /* 1 extent の上限(8 MiB)*/
#define FS_IO_SLOTS_MAX    4096u     /* 4,160 バイトの受け渡しの枠(区切り J: 4 MiB では大きい WRITE が 16 個しか同時に進まない)*/
#define FS_STEP_US         25u
#define FS_CHUNK_BLOCKS    16u       /* READ / WRITE の 1 回で扱うブロック数(PI の付け外し込みで 50 us に収める)*/
#define FS_ORPHANS         256u
#define FS_BLK_BUSY_RETRY_US 200u    /* ブロック側に断られた(BLK_EBUSY)後、どの FS の I/O も終わらなくてもやり直すまでの時間 */

enum { FS_MISS = -1000, FS_POLL = -1001 };   /* FS_POLL: 起こされない待ち(次の step でまた見る)*/
/* 根の .snapshot の inode 番号(本物の inode 番号は (AG << 32) | 通し番号 で、AG は 4,096 未満なのでこの値にならない)*/
#define FS_SNAPDIR_INO 0xFFFFFFFFFFFFFF00ull            /* 揃っていない(読みを出した)。ほかの負の値は VFS_E* の符号反転 */

/* ---- キャッシュ ---- */
/* CB_STALE(段階 12): 持ち続ける(pinned)ブロックのトークンを返した。次に使うときに読み直す */
enum { CB_FREE = 0, CB_READING = 1, CB_VALID = 2, CB_ERROR = 3, CB_STALE = 4 };
struct fs_use;
typedef struct {
    uint64_t blkno;
    uint8_t *data;           /* 4,096 バイト */
    struct fs_use *u;        /* 使っている FS(段階 17.1b。鍵は FS とブロック番号)*/
    uint64_t txn;            /* 最後に汚した txn(0 = 汚れていない)*/
    uint32_t hnext;          /* ハッシュの鎖(番号 + 1、0 = 終わり。下の列も同じ)*/
    uint32_t lru;
    uint32_t anext, aprev;   /* その FS のブロックの列 */
    uint32_t dnext, dprev;   /* その FS の、checkpoint が書くブロックの列(ckpt != 0)*/
    uint8_t  state;
    uint8_t  pinned;         /* 追い出さない(SB / AG の記述子 / ビットマップ)*/
    uint8_t  ckpt;           /* 確定した中身が本来の場所にまだ無い(2 = 今の checkpoint が書きを出した)*/
    uint8_t  in_commit;      /* 閉じた txn に入っている(写しを取る前)*/
    uint8_t  yhome;          /* トークンを返すために本来の場所へ書いている途中(段階 12)*/
    uint8_t  yredo;          /* その書きの最中に txn が変えた(完了で ckpt を下ろさない)*/
} fs_cb_t;

/* ---- txn ---- */
enum { TX_IDLE = 0, TX_RUNNING, TX_COPYING, TX_WRITING };
typedef struct { uint64_t blk; uint32_t len; uint8_t meta; uint8_t unmap; } fs_range_t;   /* unmap = UM_* */
/* 解放したブロックの UNMAP(段階 16.5): 0 = まだ使い回せない、UM_DATA = 確定の後に出したデータ、UM_READY = 出すのを待つ、
 * UM_SLOT + i = um[i] で出した。隣り合う範囲を 1 つの枠にまとめ、完了まで使い回さない */
enum { UM_DATA = 1, UM_READY = 2, UM_SLOT = 16 };
#define FS_UMS     8u        /* 同時に出す UNMAP(まとめたもの)*/
#define FS_UM_LEN  32768u    /* 1 つにまとめる上限(ブロック)*/
enum { UMS_FREE = 0, UMS_BUILT, UMS_SENT, UMS_DONE };
typedef struct {
    int      state;
    uint64_t seq;
    uint32_t nblocks;
    uint32_t blk[FS_TXN_MAX_BLOCKS];   /* キャッシュの番号 */
    uint32_t handles;
    uint32_t nfree;
    fs_range_t frees[FS_TXN_FREES];
    uint32_t copied;
    uint32_t data_crc;
    uint32_t jpos;                     /* ジャーナルの中の位置(ログの頭からのブロック)*/
    uint32_t jsub;                     /* 書きを出し終えたブロック数(UINT32_MAX = 確定のブロックをまだ作っていない)*/
    uint64_t t_close;
    uint64_t stamp;                    /* 閉じたときに全部のコアの通しの番号から取る(写しの頭の gen。段階 12)*/
    uint32_t ntags;                    /* 段階 13.4: この txn で変えた、転送された操作の番号 */
    uint64_t tags[FS_TXN_TAGS];
} fs_txn_t;

/* ---- B+ 木 ---- */
typedef struct {
    struct fs *fs;
    uint64_t  *rootp;        /* 根の番地の置き場(SB / inode の中)*/
    uint32_t   root_cb;      /* rootp を持つキャッシュのブロック(根が変わったら汚す)*/
    uint16_t   tree;
    uint16_t   vsize;
    uint64_t   owner;
    fs_inode_t *inl;         /* NULL でない = 根が 0 の間は、この inode の中の extent を葉として扱う(版 4)*/
    uint64_t   root_blk;     /* 0 でない = 根の番地はこのブロック(fs_lroot_t)の中。降りるたびに引き直す(版 4)*/
} fs_bt_t;
typedef struct {
    int       inl;           /* 葉は inode の中(cb[0] は inode のブロック)*/
    int       height;        /* 0 = 木が空 */
    uint32_t  cb[FS_BT_MAXH];
    int       slot[FS_BT_MAXH];   /* 葉: 項目の位置(nkeys = 終わり)、節: 子の位置 */
} fs_cur_t;

/* ---- inode の錠(ロックの代わりの待ち。PLAN.md 4.3)---- */
/* 錠。rng = 0: inode 全体(何とでもぶつかる)。rng = 1: READ / WRITE のブロックの範囲 [lo, hi)(区切り J。重なって、どちらかが
 * 書くときだけぶつかる。前は READ / WRITE も inode 全体を取り、同じファイルへの要求が 1 つずつしか進まなかった)*/
typedef struct { uint64_t ino; vfs_op_t *owner; uint64_t lo, hi; uint8_t rng, wr; } fs_lock_t;

/* ---- 受け渡しの枠(4,160 バイト)---- */
typedef struct fs_io {
    struct fs *fs;
    int        kind;
    uint32_t   slot;         /* 最初の枠 */
    uint32_t   nslots;
    uint64_t   blkno;        /* FS のブロック番号 */
    uint32_t   cb;           /* メタデータの読み: キャッシュの番号 */
    vfs_op_t  *op;           /* データ: 完了を知らせる操作 */
    uint8_t   *dst;          /* データの読み: 写す先 */
    uint32_t   dst_off, dst_len;   /* 各ブロックの中の写す範囲(先頭・末尾のブロックだけ部分)*/
    uint64_t   file_off;
    blk_sge_t  sge;
    blk_sgl_t  sgl;
    int        in_use;
    uint32_t   next_free;
} fs_io_t;
#define FS_IOS_MAX 1024u

/* ---- 統計(fsstat)---- */
typedef struct {
    uint64_t steps, steps_over50, step_max_us, steps_cut;
    uint64_t step_hist[6];
    char     slow_name[24];  /* 一番遅かった step の中で一番時間を使った部分(操作の名前 / "jnl") */
    uint64_t op_max_us[VFS_OP_MAX_];   /* 操作の 1 回の呼び出しの最大 */
    uint64_t jnl_max_us;               /* fs_jnl_poll() の 1 回の最大 */
    /* 段階 10 の区切り Q: 50 us を超える step の分け方。WRITE の状態(fs_file.c の WR_*)ごとの 1 回の最大と 50 us 超え、
     * 50 us を超えた step のうち 1 回の操作で超えたもの / 積み重ねで超えたもの、超えた step の中の最後の操作の前までの時間の最大 */
    uint64_t wst_max_us[8], wst_over50[8];
    uint64_t over50_single, over50_accum, over50_pre_max_us, over50_jnl;
    uint64_t wr_slices;   /* 区間の詰めを時間で区切った数 */
    uint64_t wcall_max_us[8], wcall_over30[8];   /* do_write の 1 回(入ったときの状態ごと)の最大と 30 us 超え */
    uint64_t op_count[VFS_OP_MAX_], op_err[VFS_OP_MAX_];
    uint64_t misses, restarts, lock_waits, txn_waits;
    uint64_t commits, commit_blocks, commit_max_blocks, commits_grouped_ops;
    uint64_t ckpts, ckpt_blocks;
    uint64_t meta_reads, meta_read_err, crc_err, pi_err, self_err;
    uint64_t data_read_blocks, data_write_blocks, unmaps, bt_merges;
    uint64_t data_read_ios, data_write_ios;
    uint64_t wr_seg[4];
    uint64_t lat_sum_us[2], lat_n[2], lat_max_us[2];   /* READ / WRITE の受けてから答えるまで(区切り J の調べ)*/
    uint64_t nops_sum, nops_samples;                    /* 仕事をした step の始めの操作の数 */                       /* WRITE の区間の種類(1 書いてある / 2 書いてない印 / 3 穴)*/   /* データの I/O の数(1 回あたりのブロック数を見る。区切り J)*/
    uint64_t replay_sets;   /* 再生するものがあった組の数(段階 29.1)*/
    uint64_t replay_txns, replay_blocks, replay_skips, orph_scanned, fi_mount_applied, pend_dropped, enospc_waits;
    uint64_t reaped;
    uint64_t hot_loads, free_deferred;   /* 割り当て中の組に入れたビットマップ・記録に回した自分の AG の解放(版 4)*/
    uint64_t jnl_retries;    /* ジャーナルの書きを出し直した回数(枠 / 待ち行列が一杯)*/
    uint64_t freezes, freeze_waits, freeze_max_us;   /* 段階 7: freeze の回数・止めた txn_begin・freeze に掛かった最長 */
    uint64_t blk_busy, blk_busy_wakes;               /* ブロック側に断られた回数・それで待ちを起こした回数 */
} fs_stat_t;

/* ---- 複数コア(段階 12、fs_node.c)----
 * 同じ FS を複数のコアで変える(PLAN.md 5.3 の 4 本の柱をコアに当てはめた。コア = 「ノード」)。
 *  - コアごとに fs_t(キャッシュ・txn・ジャーナル)を持つ。操作は inode の番号で決めたコアへ送り、完了は出したコアへ返す。
 *  - **トークン**(ブロック / inode ごとの読み / 書き)は全部のコアで共有の表の 64 ビットの語に持ち、CAS だけで変える
 *    (途中でコアが止まっても語は壊れない)。書きのトークンを持つコアだけがそのブロックを変え、ほかのコアに求められたら
 *    確定 → 本来の場所へ書く → キャッシュから捨てる、の後に返す。
 *  - AG は持ち主のコアだけが割り当てる・空ける(持ち主は動いている間の表)。ほかのコアの AG のブロックを解放するときは
 *    自分の「解放の記録」に書き、確定したら持ち主へ知らせる(持ち主が自分の txn で空ける)。
 *  - 写しの頭の gen は全部のコアで通しの stamp。同じブロックの写しが複数のジャーナルにあっても新しい方が勝つ。
 *  - 止まったコアは心拍で見つけ、締め出し(ブロック側に止めさせる)→ そのジャーナルを再生 → トークンを外す → AG と
 *    解放の記録を引き継ぐ。止まったコアへ送った操作は、出したコアが「後でやり直して」(VFS_EDELAY)で返す。 */
/* 枠の番号: ブロック = [0, 2^20)(番号の下 20 ビット)、inode = [2^20, 2^21)(番号の散らし)。前は両方が同じ 2^20 を分け合い、
 * inode の錠の枠とブロックの枠が偶然同じ番号になると、錠を持つ操作が無関係のブロックを返させずに止まった(4 ノードの SMB の
 * メタデータの測定で、ノード 3 の REAP の錠の inode 0x300002d3e の枠 = ブロック 30299 の枠)*/
/* 表の大きさは FS ごとに違う(段階 17.1e): 前半 2^tok_bits 枠がブロック、後半が inode。置き場 128 MiB を 256 KiB ずつ渡す。
 * ブロックの枠は「いちばん大きい表での枠」の上の桁なので、キャッシュの鎖(fs_bc.c の hslot)は表の大きさによらず長くならない */
#define FS_TOK_BITS   20u                       /* 一番大きい表(32 MiB)*/
#define FS_TOK_BITS_MIN 13u                     /* 一番小さい表(256 KiB)*/
#define FS_TOK_CHUNK  (2u << FS_TOK_BITS_MIN)   /* 1 つの区画の枠の数 */
#define FS_TOK_CHUNKS 512u
enum { TK_R = 1, TK_W = 2 };
#define FS_W_MK 7   /* p.wait: ほかのノードに頼んだ inode の作成を待っている(fs_ops.c の W_MK)*/
#define FS_W_MKNM 8 /* p.wait: 同じ名前の作成を頼んでいる操作(FS_W_MK)が終わるのを待っている(U23)*/
typedef struct { volatile uint64_t hold, st; } __attribute__((aligned(16))) fs_tok_t;   /* 1 枠(中身は fs_node.c の「トークン」)*/
#define FS_WANTS      256u
#define FS_YIELDS     256u
#define FS_POOL       64u
#define FS_FI_ROOM    200u      /* ふつうの操作が txn を始めるのに要る、解放の記録の枠の空き */
extern uint32_t g_fs_fi_room;     /* 今の値(試験で増やすと、枠を待つ操作が増える。`fs firoom <数>`)*/
#define FS_FI_ROOM1   (FS_BT_MAXH + 2u)   /* 受けた記録を 1 つ当てるのに要る空き(持ち主が変わったブロックか、合わせて空いた節)*/
#define FS_FIQ        1024u
typedef struct { uint32_t slot; uint8_t mode; uint8_t rsv[3]; uint64_t t_sent; } fs_want_t;
typedef struct { uint32_t slot; uint32_t io; } fs_yield_t;
/* 解放の記録の 1 項目の動いている間の様子(このコアが出したもの / 持ち主として受けたもの)*/
typedef struct {
    uint64_t pblk, seq, txn;
    uint64_t t_sent_t;       /* 送った時刻(出したもの。返事が無ければ送り直す)*/
    uint32_t len, meta;
    uint16_t src;            /* 出したもの: 持ち主のノード / 受けたもの: 出したノード */
    uint8_t  st;             /* 出したもの: 0 確定待ち・1 送れる・2 送った / 受けたもの: 1 当てる・2 当てた(確定待ち)・3 返事を出せる */
    uint8_t  rsv;
    uint32_t pos;            /* 出したもの: 記録の中の位置(ブロック * FS_FI_PER_BLOCK + 枠)*/
} fs_fiq_t;
/* inode の作成を受け持ちのノードへ頼む枠(段階 12 の区切り 3)。ディレクトリのノードが作る inode の中身を詰めて、受け持ちの
 * ノードへ内側の操作(VFS_OP_MKINO_)として送る。受け持ちのノードは自分の範囲の番号で inode を作って確定し(FS_IF_PEND を
 * 付ける)、番号と属性を返す。ディレクトリのノードは名前の項目と「つないだ」の記録を同じ txn で書く。
 * 枠は fs_t の外に置く(引き継ぎは fs_t を消して作り直すが、頼んだ先ではまだ操作が動いていて、終われば枠に書く)*/
#define FS_MKSLOTS    32u
#define FS_MK_ACES    16u   /* 受け継ぐ ACE がこれより多ければ頼まずに自分で作る */
typedef struct {
    vfs_op_t  op;              /* 受け持ちのノードで動く内側の操作(ctx = この枠)*/
    fs_inode_t ni;             /* 作る inode(ino・gen・acl_blk・長いリンクのブロックは受け持ちのノードが入れる)*/
    vfs_ace_t inh[FS_MK_ACES]; /* 受け継ぐ ACL */
    uint32_t  n_inh, lnk_len;
    const char *lnk;           /* 長いシンボリックリンクの行き先(元の操作の name2)*/
    struct vfs_op *parent;
    struct fs_sh *sh;          /* 頼んだ FS(段階 17.1b: 枠はノードの全部の FS が分け合う)*/
    uint64_t  dino, cookie;    /* 作っている名前(同じ名前を同時に作らせない)*/
    volatile uint32_t state;   /* 0 空き・1 頼んだ・2 返った */
    uint32_t  tgt, epoch;      /* 頼んだノードと、そのときの引き継ぎの回(変われば頼んだ操作は消えた)*/
    int       status;
    uint64_t  ino;
    vfs_fh_t  fh;
    vfs_attr_t attr;
} fs_mkslot_t;
/* 試験で止める点(fsnode stop)*/
enum { FS_SP_STEP = 1, FS_SP_DIRTY, FS_SP_COPY, FS_SP_HOME, FS_SP_YIELD, FS_SP_ANY, FS_SP_GIVE, FS_SP_GIFT, FS_SP_SIZE,
       FS_SP_MERGE /* 節の併合の途中 */, FS_SP_UNMAP /* メタデータの UNMAP を出した直後 */,
       FS_SP_JOIN /* 参加の mount の終わり(動いている印の前)*/, FS_SP_AGB /* AG をまとめて書き換えた後、知らせる前 */,
       FS_SP_LEAVE /* 抜ける: 全部を渡し終えて、下りる前 */, FS_SP_LOFF /* 下りた印の後、トークンを返す前 */,
       FS_SP_LGIVE /* レーンを渡す印を立てた後 */, FS_SP_LANE /* 受け持ちの表を書き換える前 */, FS_SP_LANED /* 書き換えた後、知らせる前 */, FS_SP_N };
#define FS_SP_F_MERGED 0x100   /* 併合が入った txn のときだけ止める(COPY・HOME・YIELD は、それが確定する・した後)。段階 16.5 */
   /* GIVE: AG を譲る途中(求めを取った後)。GIFT: 表を書き換えた後、知らせる前 */
#define FS_OP_ST_FINAL 1000   /* fs_ops.c の ST_FINAL(確定を待っている)*/

/* ---- 試験用の陰性対照(PLAN.md 7 章の段階 2 の (d))---- */
extern volatile int g_fs_test_nojournal;       /* 1 = ジャーナルを使わず本来の場所へ直に書く */
extern volatile int g_fs_test_commit_nowait;   /* 1 = ジャーナルの書き込みの完了を待たずに確定とする */
extern volatile int g_fs_test_unordered;       /* 1 = データの書き込みの完了を待たずに handle を返す(ordered を破る)*/
extern volatile int g_fs_test_noseed;          /* 1 = mkfs が crc_seed を 0 にする(版 3 までと同じ。U11 の陰性対照)*/
extern volatile int g_fs_test_nometaunmap;     /* 1 = 解放したメタデータを UNMAP しない(16.5 の前の形)*/
extern volatile int g_fs_test_nounmap;         /* 1 = 解放したデータを UNMAP しない(古い中身が残る。見えたら分かる)*/
extern volatile int g_fs_test_freeze_nostop;   /* 1 = freeze が新しい変更を止めない(段階 7 の陰性対照)*/
extern int g_fs_test_nordrop;                  /* 1 = スナップショットの nlink から、残っている「外した」の記録を引かない(U22 の陰性対照)*/
extern volatile uint32_t g_fs_test_filate_us;  /* 受けた記録を当てるのを、この時間だけ遅らせる(U22 を必ず起こす)*/
extern volatile int g_fs_test_busy_nowake;     /* 1 = ブロック側に断られた待ちを起こさない(段階 7 で踏んだ止まりの陰性対照)*/

/* どの FS の I/O でも完了するたびに増える。ブロック側(待ち行列)は全部の FS で共有なので、ほかの FS の完了が
 * 「断られた FS」の空きの知らせになる(段階 7: 本体の書きで待ち行列が埋まり、I/O を出していないスナップショットの
 * FS の READ が自分の event_gen を永久に待った)*/
extern uint64_t g_fs_io_done_gen;

/* ---- 割り当て(版 4、fs_alloc.c)---- */
#define FS_HOT        64u      /* 割り当て中の組: 固定して持つビットマップの枚数(ノードごと)*/
#define FS_BFR_MAX    2048u    /* 解放待ちのビットの枠(ノードごと。1 枠 = ビットマップ 1 枚の分 4,064 バイト)*/
#define FS_BFR_WORDS  (FS_BMAP_BITS / 64u)
/* AG の表(全部のノードで共有。書くのは所有者だけ)。全部の FS で 262,144 個分の置き場から 256 個ずつ渡す(段階 17.1e)。
 * 渡していない所は区画 0(いつも 0)を指す */
#define FS_AGC_AGS    256u
#define FS_AGC_N      1025u
typedef struct { volatile uint32_t free; volatile uint32_t flags; volatile uint32_t cnt; uint32_t rsv; } fs_agt_t;   /* cnt = この空きを合計に入れているノード + 1 */
typedef struct { uint32_t g, bcb, scb, dcb, fr, lrun, rsv, nowin; } fs_hot_t;   /* g = ビットマップの通し番号、rsv = 予備に取ったブロックの数、nowin = 丸ごと空いた窓が無い */
extern uint32_t g_fs_hot_max, g_fs_bfr_max, g_fs_test_bmdrop, g_fs_test_nosum;

/* ---- コアごとに分け合う資源(段階 17.1b、fs_bc.c)----
 * キャッシュ・受け渡しの枠・I/O の管理表・ジャーナルの組み立ての場所・作業場所・送り手への待ちは、ノードごとに 1 組だけ持ち、
 * そのノードで動く全部の FS が分け合う。前は FS ごとに 1 組で、FS の数だけメモリが要った。組はノードの番号に付き、ノードが別の
 * コアへ移れば(引き継ぎ・コアが戻ったとき)組ごと移る。**触るのはノードの載っているコアだけ**なので、錠は無い。
 * スナップショットの FS は本体のノード 0 の組を使う。
 * FS ごとの使った数と列は fs_use_t に置く(fs_t は mount のたびに消すので、その外)。 */
#define FS_JBUFS_MAX (FS_SHS + 1u < 8u ? FS_SHS + 1u : 8u)   /* ジャーナルの組み立ての場所の数。取れない FS は確定を待つ */
#define FS_USES    FS_MAX_MOUNTS     /* 組の中の番号 = FS の番号 */
#define FS_USEW    ((FS_USES + 63u) / 64u)
#define FS_SUBQ    512u
#define FS_CNT_TR  0xFFFFFFFFu   /* fs_agt_t.cnt: まとめて渡す途中(空きは own_tr に入っている)*/
/* ノードの間の知らせ。fs = FS の番号、gen = mount の世代(前の mount の知らせを捨てる。段階 17.1c)*/
typedef struct { uint8_t type, gen; uint16_t fs; uint32_t a; uint64_t b, c, d; } fs_msg_t;
typedef struct { uint32_t total, used, rsv; } fs_res_t;      /* rsv = 最低限の取り分のうち、まだ使っていない数の合計 */
typedef struct { uint32_t used, min, max; } fs_quota_t;      /* min = ほかの FS が使えない取り分、max = 使ってよい上限 */
typedef struct fs_use {
    struct fs      *fs;
    int             on;              /* 組を使っている(mount の初めから、下りて返し終えるまで)*/
    fs_quota_t      cb, slot, io;    /* キャッシュのブロック・受け渡しの枠・I/O の管理表 */
    uint32_t        hs;              /* ハッシュに混ぜる値(FS ごとに違う鎖の並びに)*/
    uint32_t        ah, at, acur;    /* 持っているブロックの列と、順に見ている途中の位置 */
    uint32_t        dh, dt, dcur;    /* checkpoint が書くブロックの列と、書いている位置 */
    uint32_t        ndirty;
    uint32_t        fly;             /* 出している I/O(fs_t を消しても残る)*/
    uint32_t        est_gen, est;    /* fs_bc_free_estimate の作業場所 */
    uint32_t        rel_pos;
    int             jb_want;         /* 組み立ての場所を待っている */
    int             wait;            /* 分け合う資源が足りずに待っている */
    uint64_t        wait_gen, wait_t;
    uint64_t        st_waits, st_jwaits;
    uint64_t        st_steps;        /* FS の step を呼んだ回数 */
} fs_use_t;
/* ---- FS ごとの共有の状態(段階 17.1a)----
 * 1 つの FS を進める全部のノードが分け合う。前は FS が 1 つの前提で、ファイルの変数だった。コアごとに 1 つのもの(知らせの輪・心拍・
 * ノードの設定・送り手のジョブ)は fs_node.c に残す。スナップショットの FS は親のものを指す(fs->sh)。 */
typedef struct { volatile uint64_t v; uint8_t pad[56]; } __attribute__((aligned(64))) fs_own_t;
typedef struct { volatile uint64_t seq, nblocks, fixed; volatile uint32_t ag_count, err; } fs_sz_t;
/* ノードの mount を始める頼み(fs_ops.c の boot_step。ノードのジョブが fs_t を区切って消してから mount する)*/
typedef struct {
    struct fs_sh *sh;
    struct fs    *fs;
    uint32_t      node;
    unsigned      core;
    int           recover;
    blk_done_fn   cb;
    void         *arg;
    size_t        off;                /* fs_t を消し終えた位置 */
    volatile int  busy;
    volatile int  arm;                /* 参加を始めているところ(part_join が立て、載せるコアが下ろす。段階 29.6d)*/
    blk_vol_t     vol;
    int           rdonly;             /* スナップショット: 下の 3 つも使う */
    uint64_t      fsid_view;
    uint32_t      parent;
    char          name[32];
} fs_boot_t;
typedef struct fs_sh {
    uint32_t          id;                          /* FS の番号 */
    volatile uint8_t  gen;                         /* mount の世代(知らせに入れる)*/
    uint64_t          mid;                         /* mount ごとの通しの番号(inode の世代の覚え ig_t の鍵。全部の FS で重ならない)*/
    struct fs *volatile fsn[FS_NODES_MAX];         /* ノードごとの状態 */
    fs_tok_t         *tok;                         /* トークンの表(2 << tok_bits 枠。NULL = 1 ノードなので持たない)*/
    uint32_t          tok_bits;
    uint32_t          tok_c0, tok_cn;              /* 置き場の中の区画 */
    uint32_t          agc_n;                       /* AG の表の区画の数 */
    uint32_t          agc_ok;                       /* このうち、この mount で空にした数(段階 29.3c)*/
    uint16_t          agc[FS_MAX_AGS / FS_AGC_AGS];/* 区画の番号(0 = 無い)*/
    fs_own_t          own[FS_NODES_MAX];           /* ノードごとの空きの合計 */
    volatile uint32_t nn;                          /* 今この FS に参加しているノードの数(番号 0..nn-1。抜ける途中のものを含む)*/
    /* 参加と離脱(段階 29.3c、fs_node.c の「参加と離脱」)。変えるのはノード 0 だけ */
    volatile uint32_t nt;                          /* 参加の目標。nt 以上の番号のノードは抜ける */
    uint32_t          nmax;                        /* 参加できる数 = min(働いているノード, 組, AG)*/
    uint32_t          base;                        /* ノード 0 を載せるコアの番号(資源の組)。ノード k は (base + k) % 数 */
    volatile uint32_t rb_gen, rb_done[FS_NODES_MAX];   /* AG の分け直し: 求めた番号と、済ませた番号 */
    volatile uint32_t ad_gen;                      /* まとめて渡した AG がある: 受ける側が表を見る */
    volatile uint32_t cf_req, cf_ack[FS_NODES_MAX];    /* 抜けるノードの確認: 求めた番号と、返事 */
    volatile uint64_t cf_pm[FS_NODES_MAX], cf_pi[FS_NODES_MAX];   /* 返事: 記録・頼みが残っている宛て先(全部 / inode の分だけ)*/
    volatile int64_t  own_tr;                      /* まとめて渡す途中の AG の空き(どのノードの合計にも入っていない)*/
    volatile uint64_t ld[FS_NODES_MAX];            /* ノードがこの FS の仕事に使った時間の累計(tick)*/
    volatile uint32_t ad_ack[FS_NODES_MAX];        /* ノードが見終えた ad_gen */
    int               pt_chg;                      /* 参加の数を変えた後、AG の分け直しをまだ求めていない */
    int               pt_dir;
    uint32_t          pt_hot, pt_rng;
    uint64_t          pt_t, pt_ld, pt_cb, pt_idle_t, pt_fail_t, pt_t0;
    uint64_t          pt_up_n, pt_down_n, pt_up_us, pt_down_us;   /* 広げた・縮めた回数と、掛かった最長 */
    uint32_t          set0, nlanes;                /* mount ごと: ノード 0 の組の番号、レーンの数(段階 29.1。ノード 0 の mount が決める)*/
    /* レーンの受け持ちの表(段階 29.3b、fs_node.c の「レーンの受け持ち」)。下 8 ビット = 受け持つノード、上 8 ビット = 渡す先 + 1(0 = 渡して
     * いない)。書くのは受け持つノードだけ。lane_gen は変えるたびに増やす */
    volatile uint16_t lane[FS_LANES_MAX] __attribute__((aligned(64)));
    volatile uint32_t lane_gen;
    volatile uint8_t lane_sc[FS_LANES_MAX];   /* 受けるノードが、消しかけの木を見る必要があるか(渡すノードが lane より先に書く。段階 29.3c)*/
    /* 通しの番号(全部のノードが CAS / 加算で変える)*/
    volatile uint64_t stamp __attribute__((aligned(64)));   /* 写しの頭の gen */
    volatile uint64_t tkt __attribute__((aligned(64)));     /* 操作の古さの番号(1 = mount、2 = 解放の記録)*/
    volatile uint64_t prio[FS_NODES_MAX] __attribute__((aligned(64)));   /* 待っている一番古い操作の番号 */
    /* 周回(解放したメタデータの使い回し)*/
    volatile uint64_t round, round_req;
    volatile uint64_t round_mask;
    /* ノードの状態 */
    volatile uint32_t state[FS_NODES_MAX] __attribute__((aligned(64)));
    volatile uint32_t host[FS_NODES_MAX];          /* 載っているコア */
    volatile uint32_t epoch[FS_NODES_MAX];         /* 引き継ぎのたびに増える */
    volatile uint32_t rescan[FS_NODES_MAX];        /* 知らせが溢れた: 持っているトークンを見直して */
    volatile int      unmounting;
    volatile uint32_t freeze_req, freeze_ack[FS_NODES_MAX];
    volatile uint64_t rec_committed[FS_NODES_MAX]; /* 引き継ぎ: 止まったノードが確定していた txn の番号 */
    blk_vol_t         vol;                         /* mount しているボリューム(ノード 0 の fs_t は引き継ぎで消えるので別に持つ)*/
    /* 障害(段階 17.1d): 1 つのノードで書けなくなったら、この FS の全部のノードを止めて EIO を返す。ほかの FS には広げない */
    volatile int      shut;                        /* 書き込みが止まった・ノードを引き継げなかった */
    volatile int      ro;                          /* 誤りを見つけて読み出し専用に落ちた */
    /* AG の受け渡し */
    volatile uint32_t ag_gen __attribute__((aligned(64)));
    volatile uint32_t ag_want[FS_NODES_MAX];
    volatile uint32_t ag_claim[FS_NODES_MAX];      /* 譲り手 + 1 */
    volatile uint64_t ag_claim_t[FS_NODES_MAX];
    volatile uint32_t ag_gift[FS_NODES_MAX];       /* 受ける AG + 1 */
    volatile uint32_t ag_claim_ag[FS_NODES_MAX];   /* 譲る途中の AG(求めを取った譲り手が置く。FS_MAX_AGS = まだ / 無い)*/
    uint32_t          up_epoch[FS_NODES_MAX] __attribute__((aligned(64)));   /* 最後の引き継ぎの epoch(動いている印より先に書く)。送り手は自分の見終えた epoch が追い付くまで送らない */
    /* unmount: 知らせを読み終えたかを見る(fs_node_quiet)。写しを取った時点の輪の書きの位置 */
    blk_done_fn       um_cb;                       /* ノード 0 が途中で止まったら、引き継いだ後に続ける */
    void             *um_arg;
    uint32_t          um_ep[FS_NODES_MAX];         /* 下りるように頼んだときの epoch + 1(変われば頼み直す)*/
    int               q_on;
    uint32_t          q_n, q_w[FS_NODES_MAX][FS_NODES_MAX];
    /* 拡張と縮小(fs_resize.c)*/
    fs_sz_t           sz __attribute__((aligned(64)));                          /* 公開した(確定した)大きさ */
    fs_sz_t           rq;                          /* 求め。seq が sz.seq より大きい間だけ有効 */
    struct { volatile uint64_t total, hidden, seq; } live;   /* 見せる容量。seq = どの通番まで反映したか */
    volatile uint64_t sz_ack[FS_NODES_MAX];        /* ノードが取り込んだ通番 */
    volatile uint64_t sz_ev;                       /* ブロック側の知らせ: 新しい容量(LBA)+ 1。0 = 無し */
    uint64_t          sz_ev_t, sz_ev_run;
    /* ノードの参加(fs_ops.c)*/
    fs_boot_t         boot[FS_NODES_MAX];
    volatile int      join_left, join_err;
    blk_done_fn       join_cb;
    void             *join_arg;
} fs_sh_t;
extern fs_sh_t g_fs_sh[FS_SHS];
void fs_sh_init(void);
extern fs_agt_t g_fs_agt[FS_AGC_N][FS_AGC_AGS];            /* AG の表の置き場 */
extern volatile uint8_t g_fs_ago[FS_AGC_N][FS_AGC_AGS];    /* AG の所有者のノード */
static inline fs_agt_t *fs_agt(const fs_sh_t *sh, uint32_t ag) { return &g_fs_agt[sh->agc[ag / FS_AGC_AGS]][ag % FS_AGC_AGS]; }
static inline volatile uint8_t *fs_ago(const fs_sh_t *sh, uint32_t ag) { return &g_fs_ago[sh->agc[ag / FS_AGC_AGS]][ag % FS_AGC_AGS]; }
static inline uint32_t fs_tok_fine(uint64_t blk) { return (uint32_t)((blk * 0x9E3779B97F4A7C15ull) >> (64u - FS_TOK_BITS)); }
static inline uint32_t fs_tok_slot_blk(const fs_sh_t *sh, uint64_t blk) { return fs_tok_fine(blk) >> (FS_TOK_BITS - sh->tok_bits); }
static inline uint32_t fs_tok_slot_ino(const fs_sh_t *sh, uint64_t ino) { return (1u << sh->tok_bits) | (uint32_t)((ino * 0xC2B2AE3D27D4EB4Full) >> (64u - sh->tok_bits)); }
static inline int fs_tok_is_ino(const fs_sh_t *sh, uint32_t slot) { return slot >> sh->tok_bits != 0u; }
static inline uint32_t fs_tok_slots(const fs_sh_t *sh) { return sh->tok ? 2u << sh->tok_bits : 0u; }
#define FS_SH0 (&g_fs_sh[0])
#define FS_SH_EACH(p) for (fs_sh_t *p = g_fs_sh; p < g_fs_sh + FS_SHS; p++)

typedef struct fs_core {
    int             ready;           /* 置き場を受け取った */
    int             touched;         /* 置き場の全部に 1 度触った */
    volatile int    wipe;            /* 引き継ぎ: 止まったコアが途中まで変えたので、使う前に全部を消す */
    uint32_t        wipe_pos;
    /* ノードのジョブ(段階 17.1c)。FS ごとではなくノードごとに 1 つで、用事のある FS だけを進める(fs_ops.c の node_job_step)*/
    job_t          *job;
    volatile unsigned core;          /* 載っているコア */
    volatile uint64_t act[FS_USEW];  /* 載っている FS(ビット = use の番号)*/
    volatile uint64_t wake[FS_USEW]; /* ほかのコアが起こした FS(fs_kick)*/
    uint64_t        hot[FS_USEW];    /* 用事のある FS(ノードのコアだけが触る)*/
    volatile uint64_t boot[FS_USEW]; /* mount を始める頼みがある FS(段階 17.1d)*/
    uint64_t        rset[FS_USEW];   /* 引き継いだ FS(解放待ちの枠を作り直すとき、この FS の分を残す)*/
    uint32_t        cur;             /* 次に見る番号 */
    uint64_t        sweep_t;         /* 用事の無い FS も見た時刻 */
    uint32_t        sweep_x;         /* 次に見る番号(1 度に FS_SWEEP 個まで。段階 17.1e)*/
    volatile uint32_t move_core1;    /* 段階 12: 戻すコア + 1(0 = 移さない)。fs_node_core_back が立てる */
    uint64_t        move_t0;
    uint64_t        jstep_max;       /* ノードのジョブの 1 回の最長(ティック)と、50 us を超えた回数 */
    uint64_t        jstep_over50;
    volatile uint64_t busy;          /* 仕事をした step の時間の累計(tick、全部の FS)*/
    uint32_t        non;             /* 使っている FS の数 */
    /* キャッシュ */
    fs_cb_t        *cbs;
    uint32_t        ncb;
    uint32_t       *hash;
    uint32_t        nhash;
    uint32_t        clock_hand;
    uint32_t        lru_tick;
    uint32_t        ndirty;
    uint32_t        est_gen;
    fs_res_t        rcb;
    /* 受け渡し */
    fs_res_t        rslot, rio;
    uint8_t        *io_mem;          /* nslots * 4,160 */
    uint8_t        *io_used;         /* 枠ごと */
    uint32_t        io_free_head;
    uint32_t        io_rotor;        /* 次に枠を探し始める位置(区切り J: 先頭から毎回探さない)*/
    uint32_t        fly;
    fs_use_t       *sw;              /* 枠を取れずに待っている FS(ほかの FS の取り分を絞って空けさせる)*/
    uint64_t        sw_t, sw_last;
    uint64_t        rel_gen;         /* 資源を返すたびに増える */
    /* ジャーナルの組み立て */
    uint8_t        *jmem;            /* njb * (FS_TXN_MAX_BLOCKS + 2) * 4,160 */
    fs_use_t       *jb_own[FS_JBUFS_MAX];
    fs_use_t       *jb_last;         /* 最後に返した FS(待っている FS があれば譲る)*/
    /* 送り手への知らせの輪が一杯のときの待ち。ディレクトリが変わった知らせ(プロトコルのコア宛て)は subq、返す操作は送り手ごとの鎖
     * (1 つの送り手が止まっても、ほかの送り手への返事を塞がない。段階 29.5a)*/
    uint32_t        subq_h, nsubq;
    fs_msg_t        subq[FS_SUBQ];
    volatile uint64_t bq_w;          /* 鎖のある送り手 */
    vfs_op_t       *bq_h[SMP_MAX_CORES], *bq_t[SMP_MAX_CORES];
    /* 送り手ごとに、受けた操作と返した操作の数(書くのはこのノードのコアだけ。止まった送り手の流し切りを待つ)*/
    volatile uint32_t sin[SMP_MAX_CORES], sdone[SMP_MAX_CORES];
    volatile uint32_t rxseq;         /* 奇数 = 知らせを読んで配っている途中(取り出した操作が、まだ sin に数えられていない。段階 29.6c)*/
    fs_use_t        use[FS_USES];    /* 0.. = 本体の FS、FS_SHS.. = スナップショット */
    fs_io_t        *ios;             /* nios 個 */
    uint32_t        nslots, nios, njb;   /* 1 ノードの取り分(g_fs_sz)*/
    /* 1 回の呼び出しの中だけで使う作業場所 */
    uint8_t         sc_leaf[FS_BLOCK];   /* ディレクトリの葉を分けるとき */
    uint8_t         sc_cm[FS_BLOCK], sc_d[FS_BLOCK], sc_j[FS_BLOCK], sc_m[FS_BLOCK], sc_tmp[FS_BLOCK];
    uint8_t         sc_xa[FS_BLOCK], sc_blk[FS_BLOCK], sc_wtmp[FS_BLOCK], sc_iotmp[FS_BLOCK];
    vfs_ace_t       sc_par[VFS_ACL_MAX], sc_inh[VFS_ACL_MAX];   /* 作るときの ACL の継承(fs_ops.c の op_make)*/
} __attribute__((aligned(64))) fs_core_t;
extern fs_core_t *g_fs_core;   /* g_fs_sz.nodes 個 */
/* ---- 起動時に決まる数(段階 29.2、fs_node.c の fs_cmem)----
 * 1 ノードの取り分は、8 ノードまでは今までの値、それより多ければ 8 ノード分の総量をノードの数で割る(下限は今までの 1/4)*/
typedef struct {
    uint32_t cores;      /* 装置のコアの数 */
    uint32_t nodes;      /* ノードの数の上限 = min(cores, FS_NODES_MAX) */
    uint32_t slots, ios, jbufs, bfr;   /* 受け渡しの枠・I/O の管理表・組み立ての場所・解放待ちの枠 */
    uint32_t ig_bits;    /* inode の世代の覚えの表の大きさ(2 の冪)*/
    uint32_t ring;       /* 知らせの輪の深さ(2 の冪)*/
} fs_sizes_t;
extern fs_sizes_t g_fs_sz;
void fs_sizes(fs_sizes_t *z, unsigned cores, unsigned nodes, unsigned share);
size_t fs_core_io_bytes(const fs_sizes_t *z);   /* 1 ノードの受け渡しの枠と組み立ての場所(キャッシュの置き場と一緒に取る)*/
void fs_alloc_cmem(cmem_t *m, const fs_sizes_t *z);
void fs_ops_cmem(cmem_t *m, const fs_sizes_t *z);
extern volatile int g_fs_test_share_nowake;   /* 1 = 分け合う資源の待ちを起こさない(陰性対照)*/
extern int       g_fs_test_replay_short;
extern uint32_t  g_fs_use_max_pct, g_fs_jbufs;   /* FS が 2 つ以上のときの 1 つの上限(%)、組み立ての場所の数(試験で減らす)*/

/* ---- FS の実体 ---- */
#define FS_LGS 16u   /* 1 つのノードが同時に渡すレーンの数 */
typedef struct fs {
    /* ここから in_use の前までは、mount の消去で残す */
    fs_sh_t        *sh;              /* FS ごとの共有の状態 */
    fs_core_t      *cr;              /* 使う資源の組(段階 17.1b)*/
    fs_use_t       *use;             /* その中の、この FS の分 */
    uint32_t        cn;              /* 使う資源の組の番号(= コアの番号。FS の中のノードの番号 node とは違う。段階 29.3c)*/
    int             in_use;
    int             mounted;
    int             ro;              /* 誤りを見つけて読み出し専用に落ちた */
    int             failed;          /* 書き込みが止まった(コントローラが落ちたのと同じ。試験の torn)*/
    int             rdonly;          /* 読み出し専用で mount した(スナップショット。何も書かない。段階 7)*/
    int             need_replay;     /* 読み出し専用の mount が、再生の要る像を見つけた */
    int             frozen;          /* freeze 中: 新しい txn を止める(段階 7)*/
    uint64_t        fsid_disk;       /* 像に書いてある fsid(スナップショットは sbc.fsid を見せる fsid に置き換える)*/
    uint64_t        fsid_view;
    uint64_t        t_freeze;
    /* スナップショット(rdonly)の側: 親の FS、.snapshot の中の名前、根の属性(mount で引いて覚える)*/
    uint32_t        parent;
    char            snap_name[32];
    vfs_attr_t      root_attr;
    /* 本体の側: 根の .snapshot(仮想のディレクトリ。名前で引いたときだけ見える)の変わった回数と時刻 */
    uint64_t        snapdir_change, snapdir_mtime;
    const blk_ops_t *ops;
    blk_vol_t       vol;
    uint64_t        nblocks;         /* 読み書きしてよい範囲(mount したときのボリュームの大きさ。拡張で増える)。FS の大きさは sbc.nblocks */
    int             self;            /* コントローラ */
    fs_sb_t         sbc;             /* SB の写し(読み出し専用の部分を引くため)*/
    uint32_t        sb_cb;           /* SB のキャッシュの番号 */
    /* 割り当て(fs_alloc.c)*/
    fs_hot_t        hot[FS_HOT];     /* 割り当て中の組(番地の順)*/
    uint32_t        nhot;
    uint32_t        hot_use;         /* 組の中で使える空きの合計(解放待ちと予備を引いた数)*/
    uint32_t        rf_ag, rf_j, rf_seen;   /* 補充で次に見る位置、続けて見て入れるものが無かった AG の数 */
    uint8_t         rf_dry;          /* 一回りして足せるものが無かった(空きが戻るまで探さない)*/
    uint8_t         rf_part;         /* 見送ったものがあった(組の方が空きが多かった)。組の空きが rf_floor まで減ったら探し直す */
    uint32_t        rf_floor;
    uint8_t         rf_win, rf_nowin;/* 丸ごと空いた窓のあるビットマップが要る / 探したが無かった */
    uint8_t         ag_ready;        /* AG の表を読み終えた */
    uint32_t        agl_pos, bf_pos, rec_pos;   /* mount で表・枠を読む位置 */
    int             bf_all;          /* 解放待ちの枠の鎖を初めから作り直している */
    uint64_t        ro_free;         /* 読み出し専用: 空きの合計 */
    uint32_t        nrec_cb;         /* 自分のノードの記録 */
    uint32_t        gv_st, gv_pos;   /* AG を譲る段(fs_alloc_release_ag)*/
    uint64_t        gv_ck, ckpt_n;   /* 待つ checkpoint の番号・終えた数 */
    uint32_t        gv_nt, gv_ph;    /* AG をまとめて渡す(段階 29.3c): 渡し方(ag % gv_nt が自分でないものを渡す。0 = 渡していない)と段 */
    uint32_t        gv_rb;           /* 済んだら rb_done に書く番号 */
    uint64_t        gv_free, gv_n;   /* 渡す AG の空きの合計と数 */
    uint32_t        ad_seen, ad_run, ad_pos;   /* まとめて渡された AG を表から拾う */
    int             lv_st;           /* 抜ける段(leave_step)*/
    uint32_t        lv_req;
    uint32_t        gp_pos, gp_free; /* 譲る AG を探す位置と、一番多い空き */
    int32_t         gp_best;
    fs_bt_t         itree, otree;    /* レーンの inode の木・消しかけの木。どのレーンかは fs_itree() / fs_otree() が決める */
    uint32_t        set;             /* このノードの組(ジャーナル・ノードの記録・解放の記録)の番号 */
    uint64_t        fix_end;         /* 固定の領域の終わり */
    /* キャッシュ(下の 4 つは cr の写し)*/
    fs_cb_t        *cbs;
    uint32_t        ncb;
    uint32_t       *hash;
    uint32_t        nhash;
    uint32_t        free_est;        /* 追い出せるブロックの数の見積もり(step で最初の txn_begin が数え、txn_begin が減らす)*/
    uint32_t        free_est_ok;     /* この step で free_est を数えた(0 = まだ、1 = 256 個まで、2 = 全部。step の始めに 0)*/
    uint32_t        free_res;        /* この step で txn_begin が見込んだブロックの数の合計(step の始めに 0)*/
    /* 受け渡し */
    uint32_t        io_inflight;
    /* ブロック側に断られた(BLK_EBUSY): どの FS かの I/O が終わるか、FS_BLK_BUSY_RETRY_US 経ったら fs_wake する */
    int             blk_busy;
    uint64_t        blk_busy_gen, blk_busy_t;
    /* ジャーナル */
    uint8_t        *jbuf;            /* (FS_TXN_MAX_BLOCKS + 2) * 4,160。確定・再生の間だけ cr から借りる(NULL = 持っていない)*/
    uint64_t        jstart, jlog;    /* ジャーナルの先頭、ログの先頭(= jstart + 2)*/
    uint32_t        jlen;            /* ログのブロック数 */
    uint32_t        jhead;           /* 次に書くログの位置 */
    uint64_t        jsb_seq;
    int             jsb_slot;
    uint64_t        txn_seq;         /* 次の txn の番号 */
    uint64_t        committed_seq;   /* 確定した txn の番号の最大 */
    fs_txn_t        tx[2];
    int             run;             /* 走っている txn(tx の番号)*/
    int             committing;      /* 確定の途中の txn(-1 = 無い)*/
    /* checkpoint */
    int             ckpt_req;
    int             ckpt_state;
    uint32_t        ckpt_inflight;
    int             ckpt_err;
    /* 解放して待っている範囲 */
    fs_range_t      busy[FS_BUSY_MAX];
    uint64_t        busy_txn[FS_BUSY_MAX];   /* この txn が確定したら使える。UINT64_MAX = 次の checkpoint まで */
    uint32_t        nbusy;
    struct { uint64_t blk; uint32_t len; uint32_t st; } um[FS_UMS];   /* まとめて出す UNMAP(段階 16.5)*/
    uint32_t        um_rdy;          /* busy のうち UM_READY の数 */
    uint32_t        um_nb;           /* 前に見たときの nbusy */
    uint32_t        old_mrd;         /* 一番古い操作が、トークンか自分のメタデータの読みの完了を待っている(トークンを手放さない)*/
    uint64_t        mg_seq;          /* 最後に節を併合した txn(止める試験が見る)*/
    uint64_t        um_t;            /* それが変わった時刻(暇なときに checkpoint を求める)*/
    /* 錠・操作 */
    fs_lock_t       locks[FS_LOCKS];
    vfs_op_t       *ops_head, *ops_tail;
    uint32_t        nops;
    uint64_t        event_gen;
    volatile int    jon;             /* ノードのジョブに載っている(下りて資源を返し終えたら 0)*/
    uint32_t        idle_n;          /* 続けて用事が無かった回数 */
    /* orphan(nlink 0 で中身の解放がまだ)*/
    uint64_t        orphan[FS_ORPHANS];
    uint8_t         orphan_far[FS_ORPHANS];   /* 1 = 受け持ちのレーンと関係なく、このノードが片付ける(渡すレーンに付けない)*/
    uint64_t        lscan[FS_LANES_MAX / 64u];   /* 消しかけの木から拾うレーン(orphan_ovf が立っている間)*/
    uint64_t        lneed[FS_LANES_MAX / 64u];   /* そのうち、受け持ちの消しかけがまだ一覧に載っていないかもしれないもの(渡すときに受ける側へ伝える。段階 29.3c)*/
    int             lscan_far;           /* 受け持ちでないレーンからも、消したノードが片付ける印(FS_IF_RFAR)のものを拾う */
    uint32_t        lscan_pos;           /* 次に見るレーン */
    uint32_t        norphan;
    int             orphan_ovf;          /* 一覧に載らなかったものがある: 空いたら消しかけの木から拾う */
    vfs_op_t        reap_op;
    int             reap_busy;
    /* 拡張と縮小(段階 16.4、fs_resize.c)*/
    uint64_t        sz_seq;              /* 取り込んだ大きさの通番 */
    uint32_t        sz_pos;              /* 取り込みの途中の AG */
    uint32_t        rsz_pos;             /* 記述子を書く途中の AG */
    uint64_t        rsz_arg, rsz_hid, rsz_t0;
    vfs_op_t        rsz_op;              /* 拡張の txn(最後の AG の所有者)*/
    int             rsz_busy;
    /* レーンの受け持ち(段階 29.3b)*/
    uint32_t        lane_seen;           /* 取り込んだ表の番号 */
    uint32_t        nmyl;                /* 受け持っていて、渡す途中でないレーン */
    uint8_t         mylane[FS_LANES_MAX];
    uint64_t        lknown[FS_LANES_MAX / 64u];
    uint16_t        lane_ops[FS_LANES_MAX];   /* 受けて終えていない操作の数 */
    struct { uint8_t lane, to; uint64_t t0; } lg[FS_LGS];   /* 渡す途中 */
    uint32_t        nlg;
    uint32_t        lane_rb;         /* 最後に見直したときの、参加の分け直しの番号(段階 29.3c)*/
    uint64_t        lane_t;              /* 最後に表の偏りを見た時刻 */
    uint32_t        lane_rng;
    /* mount / unmount / freeze / thaw の操作と完了の知らせ(段階 7 で FS ごとに)*/
    vfs_op_t       *mount_op;
    vfs_op_t        ctl_op;
    blk_done_fn     ctl_cb;
    void           *ctl_arg;
    fs_stat_t       st;
    const char     *cur_op_name;
    /* ---- 複数コア(段階 12)。1 コアの形では multi = 0 ---- */
    int             node;            /* FS の中のノードの番号(0..nn-1)。どのコアの組を使うかは cn */
    int             multi;
    unsigned        core;            /* 載っているコア(smp_core_index の番号)*/
    uint8_t         tok_intent;      /* いま進めている操作の向き(TK_R / TK_W)*/
    uint8_t         tok_leaf_only;   /* inode の木を引くだけ(fs_iget): 形は変えないので、書きのトークンは葉だけ */
    uint8_t         tok_rescan;      /* 求めの知らせが溢れた: 持っているトークン全部を見直す */
    uint64_t        dirty_gen;       /* fs_dirty の回数(操作が何かを変えたかを見る。前は fs_jnl.c の static)*/
    fs_want_t       want[FS_WANTS];  /* 待っているトークン */
    uint32_t        nwant;
    fs_yield_t      yld[FS_YIELDS];  /* ほかのコアに求められて返す途中のトークン */
    uint32_t        nyld;
    uint32_t        yld_pos;         /* 次に見る位置(yield_step)*/
    struct { uint64_t blk; uint8_t ok; } pool[FS_POOL];   /* メタデータに使う空きブロックの予備(書きのトークンを先に取る)*/
    uint32_t        npool;
    int32_t         giving;          /* 譲っている途中の AG(-1 = 無し)*/
    uint32_t        give_to;
    uint64_t        give_t0;
    uint64_t        space_t0;        /* 自分の AG が足りずに待ち始めた時刻(0 = 待っていない)*/
    uint64_t        space_tl;        /* 最後に待つと答えた時刻(間が空いたら待ち始めから数え直す)*/
    uint64_t        space_ng_t;      /* 譲ってくれるノードが無いと分かった時刻と、そのときの全体の空き(U25。0 = 無し)*/
    uint64_t        space_ng_free;
    uint64_t        ag_hold_t;       /* AG を譲り受けた時刻。そこから割り当てるまでは譲らない(U25。0 = 無し)*/
    uint32_t        fi_cb[FS_FI_BLOCKS];
    uint64_t        fi_slot_bits[16];   /* 記録の枠のうち出したもの(fiq_out にある)。前は枠ごとに一覧を全部見ていた */   /* このノードの解放の記録のブロック */
    int             fi_loaded;
    uint32_t        fi_lpos;         /* 読み込みの途中の位置(ブロック、続けて並べ替え)*/
    uint32_t        fi_rotor;
    uint64_t        fi_next[FS_NODES_MAX];      /* 持ち主ごとに次に払い出す番号 */
    uint64_t        fi_applied[FS_NODES_MAX];   /* 持ち主として: 出したノードごとに当てた最後の番号 */
    fs_fiq_t        fiq_out[FS_FIQ]; /* 出した記録(持ち主の返事を待つ)*/
    uint32_t        nfiq_out;
    fs_fiq_t        fiq_in[FS_FIQ];  /* 受けた記録(持ち主として空ける)*/
    uint32_t        nfiq_in;
    vfs_op_t        fi_op;           /* 受けた記録を当てる内側の操作 */
    int             fi_busy;
    uint32_t        rescan_pos;
    uint64_t        t_yield0;
    int             freeze_ckpt;
    int             tok_ready;       /* 再生が済んだ: 求められたトークンを返してよい */
    int             boot_zeroed;     /* 自分のコアで区切って消し終えた(mount_on_node は消し直さない)*/
    uint32_t        tbl_pos;         /* mount の初めに共有の表を消す位置 */
    int             tbl_clr;
    uint32_t        bf_rel;          /* 下りるときに解放待ちの枠を返す位置 */
    int             bc_attach;       /* mount の初めに、前の残りを返してから資源の組を使い始める */
    int             detach;          /* 下りた: 使っていた資源を組へ返す */
    int             tok_rel;         /* 下りた: 持っているトークンを返す(区切って進む)*/
    uint32_t        tok_pos;
    int             dead;            /* 障害で止めた: 操作と資源を片付け終えた(unmount まで EIO だけを返す)*/
    int             recover;         /* 引き継ぎの mount */
    volatile int    abandon;         /* 捨てる(ufs_abandon): 操作を捨て、I/O が終わったらジョブを終える */
    uint64_t        replay_stamp;    /* 再生で見た stamp の最大 */
    uint64_t        replayed_seq;    /* 再生し終えた最後の txn(引き継ぎ: これ以下は確定している。段階 12)*/
    uint32_t        replay_set;      /* 再生するジャーナル(組の番号)*/
    /* 前は関数の中の static だった置き場(コアごとに分けた)*/
    uint32_t        jw_pending;
    int             jw_err;
    int             rp_pending, rp_err;
    uint64_t        rp_targets[FS_TXN_MAX_BLOCKS];
    uint64_t        rp_ftags[FS_TXN_TAGS];      /* 段階 13.4: 再生中の txn の転送された操作の番号(確定を確かめたら下へ)*/
    uint32_t        rp_nftags;
    uint32_t        fwd_tag_drop;                /* 段階 13.4: txn の番号の置き場が溢れた数 */
    uint64_t        rtags[256];                  /* 段階 13.4: 最近閉じた txn の転送された操作の番号(輪。jsb に書く)*/
    uint32_t        rtag_n;
    uint64_t        fwd_done[FS_FWD_DONE];      /* 再生で確定を確かめた txn の番号(輪)*/
    uint32_t        fwd_done_n;
    uint64_t        rp_home_gen[FS_TXN_MAX_BLOCKS];
    uint32_t        rp_sub;          /* 再生の読みを出した所まで(枠が足りないときは次の step で続きから。段階 17.1e)*/
    int             wr_filled, wr_sliced;
    uint64_t        win_rotor, pool_rotor;
    uint32_t        cur_origin;
    struct {
        uint64_t tok_gets, tok_waits, tok_upgrades, tok_violations, tok_wait_handle;
        uint64_t yields, yield_homes, yield_drops, yield_max_us, yield_defer;
        uint64_t fi_backoffs;        /* そのうち、受けた解放の記録を当てるため(段階 29.6b)*/
        uint64_t lock_backoffs;      /* 古い操作のために錠を外してやり直させた */
        uint64_t wr_backoffs;        /* そのうち途中の WRITE・READ・切り詰め・穴あけ */
        uint64_t ag_given, ag_got, ag_wants, ag_enospc;
        uint64_t nstep_max_us, nstep_over50;   /* fs_node_step の時間 */
        uint64_t msgs_in, msgs_out, msg_full;
        uint64_t pool_fills, fi_out, fi_in, fi_acks;
        uint64_t ops_in, ops_routed;
        uint64_t mk_remote, mk_local, mk_collide, rm_remote, fi_ino, only_fast, only_read;
        uint64_t lane_given, lane_got, lane_back, lane_viol, lane_max_us;   /* レーンを渡した・受けた・行き違いを返した・受け持ちでないのに読み書きした・渡すのに掛かった最長 */
   /* 作成・削除をほかのノードへ頼んだ(区切り 3)*/
    } ns;
} fs_t;

extern fs_t g_fs[FS_MAX_MOUNTS];

/* ---- fs_bc.c: キャッシュと I/O ---- */
int      fs_core_init(uint32_t node, uint32_t ncb);     /* 置き場を受け取る(ノードごとに 1 度だけ)*/
void     fs_core_bind(fs_t *fs, uint32_t node);         /* fs->cr と fs->use を決める(使い始めるのは fs_core_attach)*/
void     fs_core_prefault(uint32_t node);
/* 下の 2 つは区切って進む。1 = 続きがある(次の step でまた呼ぶ)、0 = 済んだ */
int      fs_core_attach(fs_t *fs);
int      fs_core_release(fs_t *fs);
void     fs_core_press(fs_t *fs);                       /* キャッシュに空きを作れない: checkpoint を求める */
int      fs_core_dirty_over(const fs_t *fs);
void     fs_core_test_slots(fs_core_t *cr, uint32_t total, int nomin);   /* 試験: 受け渡しの枠を減らす(0 = 戻す)・取り分を付けない */
int      fs_core_audit(const fs_core_t *cr);            /* 試験: 数えと列が合っているか(合わない数)*/
int      fs_jbuf_get(fs_t *fs);                         /* 0 = 借りた(fs->jbuf)、-1 = いまは無い */
void     fs_jbuf_put(fs_t *fs);
void     fs_cb_ckpt_on(fs_t *fs, uint32_t i);           /* 確定した中身が本来の場所に無い印と列 */
void     fs_cb_ckpt_off(fs_t *fs, uint32_t i);
int      fs_bc_drop_all(fs_t *fs);                      /* この FS のブロックを全部捨てる(再生の後)。1 = 続きがある */
void     fs_bc_drop_start(fs_t *fs);
void     fs_nodes_prepare(void);
/* 揃える: キャッシュにあれば番号を返す。無ければ読みを出して FS_MISS(op は待つ)*/
int      fs_bget(fs_t *fs, uint64_t blkno, vfs_op_t *op);
/* 新しいブロックをキャッシュに作る(読まない。0 で埋める)。満杯なら FS_MISS */
int      fs_bnew(fs_t *fs, uint64_t blkno);
static inline uint8_t *fs_bdata(fs_t *fs, uint32_t cb) { return fs->cbs[cb].data; }
void     fs_dirty(fs_t *fs, uint32_t cb);
void     fs_bforget(fs_t *fs, uint64_t blkno);   /* 解放したブロックをキャッシュから外す */
/* 頭の検査(magic・自分の番地・CRC)。0 = 合う */
/* seed = そのブロックの CRC に混ぜる値(スーパーブロックの 2 つは 0: 読むまで crc_seed が分からない)*/
int      fs_hdr_check(uint32_t seed, const void *blk, uint32_t magic, uint64_t blkno);
void     fs_hdr_seal(uint32_t seed, void *blk, uint32_t magic, uint64_t blkno, uint64_t gen, uint64_t owner);
uint32_t fs_crc_block(uint32_t seed, const void *blk);
/* seed を番地で決める。magic で決めると、前の FS の(小さいボリュームの末尾の)スーパーブロックの写しが通ってしまう */
static inline uint32_t fs_seed_at(const fs_sb_t *sb, uint64_t nblocks, uint64_t blkno)
{
    (void)nblocks;
    return blkno == 0 || blkno == FS_SB2_BLK ? 0u : sb->crc_seed;
}
static inline int fs_bcheck(const fs_t *fs, const void *blk, uint32_t magic, uint64_t blkno)
{
    return fs_hdr_check(fs_seed_at(&fs->sbc, fs->nblocks, blkno), blk, magic, blkno);
}
static inline void fs_bseal(const fs_t *fs, void *blk, uint32_t magic, uint64_t blkno, uint64_t gen, uint64_t owner)
{
    fs_hdr_seal(fs_seed_at(&fs->sbc, fs->nblocks, blkno), blk, magic, blkno, gen, owner);
}
/* スーパーブロックの版と機能の旗(fs_bc.c)。0 = 使える、-VFS_EROFS = 読み出し専用なら使える、-VFS_EINVAL = 使えない */
int      fs_sb_check(const fs_sb_t *sb, int rdonly);
/* キャッシュの空きを作れるか(汚れていないブロックが十分あるか)*/
uint32_t fs_bc_free_estimate(fs_t *fs, uint32_t cap);   /* 追い出せるブロックの数(cap 個で数えるのを止める)*/
/* 受け渡し */
fs_io_t *fs_io_alloc(fs_t *fs, uint32_t nblocks);
void     fs_io_free(fs_t *fs, fs_io_t *io);
uint8_t *fs_io_buf(fs_t *fs, fs_io_t *io);
enum { IO_META_READ = 1, IO_HOME_WRITE, IO_JNL_WRITE, IO_JSB_WRITE, IO_DATA_READ, IO_DATA_WRITE, IO_UNMAP, IO_REPLAY_READ, IO_REPLAY_WRITE,
       IO_REPLAY_HOME, IO_YIELD_HOME, IO_RESIZE };   /* 段階 12: 再生で本来の場所の頭を読む / トークンを返す前に本来の場所へ書く */
int      fs_io_submit_read(fs_t *fs, fs_io_t *io, uint64_t blkno, uint32_t nblocks);
int      fs_io_submit_write(fs_t *fs, fs_io_t *io, uint64_t blkno, uint32_t nblocks);
#define FS_UM_NONE 0xFFFFFFFFu
int      fs_io_unmap(fs_t *fs, uint64_t blkno, uint32_t nblocks, uint32_t slot);   /* 完了で fs_busy_unmap_done()。slot = um の枠。戻り値 BLK_* */
void     fs_wake(fs_t *fs);

/* ---- fs_bt.c: B+ 木 ---- */
void     fs_bt_init(fs_bt_t *bt, fs_t *fs, uint64_t *rootp, uint32_t root_cb, uint16_t tree, uint16_t vsize, uint64_t owner);
/* key 以上の最初の項目へ。1 = 位置についた(項目がある)、0 = 終わり、FS_MISS */
int      fs_bt_seek(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op);
int      fs_bt_next(fs_bt_t *bt, fs_cur_t *c, vfs_op_t *op);
int      fs_bt_prev(fs_bt_t *bt, fs_cur_t *c, vfs_op_t *op);
/* key 以下の最後の項目(extent を引く)。1 / 0 / FS_MISS */
int      fs_bt_floor(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op);
/* 一致する項目。1 / 0 / FS_MISS */
int      fs_bt_lookup(fs_bt_t *bt, fs_key_t key, fs_cur_t *c, vfs_op_t *op);
fs_key_t fs_bt_key(fs_bt_t *bt, const fs_cur_t *c);
void    *fs_bt_val(fs_bt_t *bt, const fs_cur_t *c);
uint32_t fs_bt_val_cb(const fs_cur_t *c);
/* 揃える: key を入れる / 消すのに要る道を揃える。0 / FS_MISS */
int      fs_bt_prepare(fs_bt_t *bt, fs_key_t key, vfs_op_t *op);
/* 消す前に: 道に加えて、合わせられそうな隣の節も揃える(段階 16.5)*/
int      fs_bt_prepare_del(fs_bt_t *bt, fs_key_t key, vfs_op_t *op);
extern uint32_t g_fs_bt_merge;       /* 0 = 隣と合わせない(16.5 の前の形)*/
/* 変える(道は揃っていること)。0 / -VFS_ENOSPC / -VFS_EEXIST */
int      fs_bt_insert(fs_bt_t *bt, fs_key_t key, const void *val, vfs_op_t *op);
int      fs_bt_delete(fs_bt_t *bt, fs_key_t key, vfs_op_t *op);
/* 一番左の葉を 1 つ外して解放する(木ごと捨てる)。葉の中身は呼び出し側が先に始末する。
 * 1 = 1 つ外した、0 = 木が空になった、FS_MISS。cb_leaf に外す前の葉(中身を見る用)*/
int      fs_bt_pop_leftmost(fs_bt_t *bt, vfs_op_t *op, int (*leaf_fn)(fs_bt_t *, uint32_t nkeys, uint8_t *ents, void *), void *arg);
const uint8_t *fs_bt_dname(fs_bt_t *bt, const fs_cur_t *c);          /* ディレクトリの葉の項目の名前 */
void     fs_bt_dent(fs_bt_t *bt, const fs_cur_t *c, fs_dent_t *out); /* 項目を写す */
static inline int fs_key_cmp(fs_key_t x, fs_key_t y) { return x < y ? -1 : x > y; }
/* レーンの木。違うのは根のブロックの番地だけで、根は降りるたびに引き直すので、1 つを使い回す(前はレーンの数だけ持っていた)。
 * 返したものは、同じ種類の木の別のレーンを引くまで使える */
static inline fs_bt_t *fs_lane_itree(fs_t *fs, uint32_t lane) { fs->itree.root_blk = fs->sbc.lroot_start + lane % fs->sbc.nlanes; return &fs->itree; }
static inline fs_bt_t *fs_lane_otree(fs_t *fs, uint32_t lane) { fs->otree.root_blk = fs->sbc.lroot_start + lane % fs->sbc.nlanes; return &fs->otree; }
static inline fs_bt_t *fs_itree(fs_t *fs, uint64_t ino) { return fs_lane_itree(fs, fs_ino_lane(ino)); }
static inline fs_bt_t *fs_otree(fs_t *fs, uint64_t ino) { return fs_lane_otree(fs, fs_ino_lane(ino)); }
/* ノードの組の番号と、その逆(段階 29.1)。ディスクの上の番号は全部これで直す */
static inline uint32_t fs_set_of(const fs_t *fs, uint32_t node) { return (fs->sh->set0 + node) % fs->sbc.nsets; }
static inline uint32_t fs_node_of_set(const fs_t *fs, uint32_t set) { return (set + fs->sbc.nsets - fs->sh->set0) % fs->sbc.nsets; }
uint32_t fs_bt_leaf_cap(uint16_t vsize);

/* ---- fs_alloc.c: 割り当て ---- */
int      fs_alloc_prepare(fs_t *fs);    /* ビットマップは mount で揃えてある。空きの見積もり */
/* 1 個以上 want 個までの続いたブロックを取る(goal の近くから)。0 = 取れた(*got)、-VFS_ENOSPC */
int      fs_alloc(fs_t *fs, uint64_t goal, uint32_t want, uint64_t *pblk, uint32_t *got, int meta);
/* データ: goal が取られていたら丸ごと空いている揃った窓の頭から(区切り J)*/
int      fs_lock_range(fs_t *fs, vfs_op_t *op, uint64_t ino, uint64_t lo, uint64_t hi, int wr);
extern uint32_t g_fs_range_lock;
extern uint32_t g_fs_op_lifo;
int      fs_alloc_data(fs_t *fs, uint64_t goal, uint32_t want, uint64_t *pblk, uint32_t *got);
extern uint32_t g_fs_data_win;
/* 解放する(txn の中。確定 / checkpoint まで再利用しない。確定の後に UNMAP)*/
void     fs_free(fs_t *fs, uint64_t pblk, uint32_t len, int meta);
/* 新しい inode の番号(版 4): 自分の受け持つレーンの次の番号。lane は fs_lane_pick() で選ぶ */
#define FS_INO_ANY 0xFFFFFFFFu   /* make_target: ノードを選ばない(1 ノード)*/
uint32_t fs_lane_pick(fs_t *fs, uint64_t parent, uint64_t cookie);
/* どちらも 0 / FS_MISS(レーンの記録を読んでいる)/ -VFS_ENOSPC / -VFS_EIO。fs_peek_ino が 0 の後、同じ step の fs_alloc_ino は待たない */
int      fs_alloc_ino(fs_t *fs, uint64_t *ino, uint32_t lane, vfs_op_t *op);
int      fs_peek_ino(fs_t *fs, uint64_t *ino, uint32_t lane, vfs_op_t *op);
uint64_t fs_free_blocks(fs_t *fs);
/* root のために残すブロックの数(ext4 の reserved blocks と同じく全体の 5%。段階 5)*/
uint64_t fs_reserved_blocks(fs_t *fs);
int      fs_busy_room(fs_t *fs);
void     fs_busy_release(fs_t *fs, uint64_t committed_seq, int ckpt_done);
void     fs_busy_mark_unmap(fs_t *fs, uint64_t seq, uint64_t blk, uint32_t len, int sent);
void     fs_busy_unmap_step(fs_t *fs);
void     fs_busy_unmap_done(fs_t *fs, uint64_t blk, uint32_t len);
void     fs_alloc_reset(fs_t *fs);
int      fs_agt_load(fs_t *fs, vfs_op_t *op);
int      fs_alloc_recover(fs_t *fs, vfs_op_t *op);   /* 引き継ぎ: 解放待ちの枠を見直し、周回の待ちに戻す */
void     fs_alloc_step(fs_t *fs);                    /* 割り当て中の組の補充(step ごと)*/
int      fs_alloc_ready(fs_t *fs, uint32_t est);
int      fs_free_prep(fs_t *fs, uint64_t pblk, uint32_t len, vfs_op_t *op);   /* 解放の前にビットマップを揃える(txn の外)*/
int      fs_free_ok(fs_t *fs, uint64_t pblk, uint32_t len);
#define fs_popc kpopc64
uint32_t fs_bm_lrun(const uint8_t *m, uint32_t nbits);
void     fs_bm_init(const fs_sb_t *sb, uint32_t ag, uint32_t j, uint8_t *m);
void     fs_sum_init(const fs_sb_t *sb, uint32_t ag, uint32_t si, fs_sument_t *e);

/* ---- fs_jnl.c: txn・確定・checkpoint・再生 ---- */
int      fs_txn_begin(fs_t *fs, vfs_op_t *op, uint32_t est_blocks);   /* 0 / FS_MISS(待つ)*/
void     fs_txn_end(fs_t *fs, vfs_op_t *op);
void     fs_txn_free(fs_t *fs, uint64_t pblk, uint32_t len, int meta);
void     fs_jnl_poll(fs_t *fs);      /* 閉じる・写す・書く・checkpoint を進める(step の中)*/
int      fs_jnl_idle(fs_t *fs);      /* 何も残っていない */
int      fs_replay_step(fs_t *fs, vfs_op_t *op);   /* mount の再生。1 = 終わり、0 = 続く、負 = 誤り */

/* ---- fs_ops.c ---- */
/* 読み出し専用に落とす(誤りを見つけた)。最初の 1 回だけ、どこで落ちたか(ファイル・行・操作)をログに出す(段階 12: 4 ノードの
 * 測定で黙って落ち、どの検査か分からなかった)*/
void     fs_set_ro(fs_t *fs, const char *file, int line);
#define FS_SET_RO(f) fs_set_ro((f), __FILE__, __LINE__)
void     fs_op_done(fs_t *fs, vfs_op_t *op, int status);
int      fs_lock(fs_t *fs, vfs_op_t *op, const uint64_t *inos, unsigned n);
void     fs_unlock(fs_t *fs, vfs_op_t *op);
int      fs_iget(fs_t *fs, uint64_t ino, fs_inode_t **ip, uint32_t *cb, vfs_op_t *op);
void     fs_attr_of(fs_t *fs, const fs_inode_t *ip, vfs_attr_t *a);
void     fs_touch(fs_t *fs, fs_inode_t *ip, int m, int c);   /* mtime / ctime と change を進める */
void     fs_extent_bt(fs_t *fs, fs_bt_t *bt, fs_inode_t *ip, uint32_t icb);
/* トークン(5.3 の柱 1)。この試作は 1 コントローラなので常に自分に許す。呼び出しの位置だけを決める */
enum { TOK_INODE = 1, TOK_DIR = 2, TOK_AG = 3 };
enum { TOK_READ = 1, TOK_WRITE = 2 };
int      fs_tok_acquire(fs_t *fs, int kind, uint64_t id, int mode, vfs_op_t *op);
void     fs_tok_release(fs_t *fs, int kind, uint64_t id);
void     fs_orphan_add(fs_t *fs, uint64_t ino, int far);
void     fs_drop_link(fs_t *fs, vfs_op_t *op, fs_inode_t *ip, uint32_t icb, int is_dir);
/* 消しかけの木(版 4): prep は txn の前(0 / FS_MISS / 負)、put / del は txn の中(すでに在る・無いはそのまま。0 / 負)*/
int      fs_orph_prep(fs_t *fs, uint64_t ino, vfs_op_t *op);
int      fs_orph_put(fs_t *fs, uint64_t ino, vfs_op_t *op);
int      fs_orph_del(fs_t *fs, uint64_t ino, vfs_op_t *op);
int      fs_orph_refill(fs_t *fs, vfs_op_t *op);
/* 権限(Linux の generic_permission / knfsd の nfsd_permission に合わせる。cred = NULL は root)*/
int      fs_cred_root(const vfs_cred_t *c);
int      fs_in_group(const vfs_cred_t *c, uint32_t gid);
/* 権限(want: 4 = r、2 = w、1 = x)。0 / -VFS_EACCES。ACL を持てばそのブロックを引く: 無ければ FS_MISS(読みを出した。
 * ip はもう使えないので、呼び出し側はそのまま戻ってやり直す)。段階 5 */
int      fs_may(fs_t *fs, const vfs_cred_t *c, const fs_inode_t *ip, uint32_t want);   /* want = 4 r / 2 w / 1 x。0 / -VFS_EACCES */
int      fs_setattr_check(fs_t *fs, const fs_inode_t *ip, const vfs_op_t *op);
void     fs_setattr_apply(fs_t *fs, fs_inode_t *ip, const vfs_op_t *op);
void     fs_wcc_of(const fs_inode_t *ip, vfs_wcc_t *w);

/* ---- fs_file.c ---- */
int      fs_file_step(fs_t *fs, vfs_op_t *op);       /* READ / WRITE / ALLOCATE / 切り詰め */
int      fs_reap_step(fs_t *fs, vfs_op_t *op);       /* orphan の中身を解放する */

/* ---- fs_ops.c(複数コア、段階 12)---- */
void     fs_op_enqueue(fs_t *fs, vfs_op_t *op);      /* 操作の一覧へ入れる(ノードのコアで)*/
int      fs_ops_gate_take(vfs_op_t *op);             /* 送り手: 門を通す(0 = 通った、印を付けた。op->p.snd の送り手のコアで)*/
void     fs_ops_gate_serve(int all);                 /* プロトコルのコアで: ほかの送り手の聞いている門に答える(all = 頼みの印を見ずに全部)*/
void     fs_ops_gate_release(vfs_op_t *op);
void     fs_ops_dir_hook(uint64_t fsid, uint64_t ino, uint32_t origin);
void     fs_ops_proto_hook(uint64_t fsid, uint64_t ino, uint32_t origin);   /* プロトコルの口へだけ(相方からの知らせ。段階 13.3)*/
void     fs_ops_priv_reset(vfs_op_t *op);            /* 出し直す前に内側の状態を消す */
void     fs_ops_gate_reset(uint32_t snd);            /* 送り手のコアの停止: 門の印を全部外す */
int      fs_mount_node(fs_sh_t *sh, uint32_t node, unsigned core, int recover, blk_done_fn cb, void *arg);
int      fs_join_again(fs_sh_t *sh, uint32_t node, unsigned core);   /* 参加の途中で止まったノード: 別のコアで初めから */
void     fs_unmount_again(fs_sh_t *sh);              /* unmount の途中でノード 0 が止まった: 引き継いだ後に続ける */
void     fs_snaps_remount(fs_sh_t *sh, int ok);      /* 引き継ぎで外したスナップショットを載せ直す(ok = 0: 諦める)*/
int      fs_snaps_pending(void);
const blk_ops_t *ufs_blk_ops(void);
uint64_t fs_free_blocks_total(fs_t *fs);

/* ---- fs_resize.c(段階 16.4)---- */
extern int g_fs_test_rsz_nodesc;
uint64_t fs_size_total(const fs_t *fs);              /* 見せる容量(ブロック数。固定の分を除く)*/
uint64_t fs_size_hidden(const fs_t *fs);             /* 上限を下げて隠した空き */
int      fs_size_current(const fs_t *fs);            /* 公開された大きさを取り込んである */
int      fs_size_covers(const fs_t *fs, uint64_t blk);
int      fs_size_pending(fs_sh_t *sh);
void     fs_size_mounted(fs_t *fs);
void     fs_size_step(fs_t *fs);
void     fs_size_event(fs_sh_t *sh, uint64_t nblk);
void     fs_size_event_poll(fs_t *fs);
int      fs_resize_step(fs_t *fs, vfs_op_t *op);
int      fs_rsztx_step(fs_t *fs, vfs_op_t *op);
void     fs_resize_io_done(fs_t *fs, fs_io_t *io, int status);
int      fs_node_all_up(fs_sh_t *sh);
/* 参加と離脱(段階 29.3c)*/
int      fs_sh_taken(uint32_t i);                  /* 本体の FS i が使われている(mount と unmount の途中を含む)*/
uint32_t fs_node_cn(const fs_sh_t *sh, uint32_t k);  /* ノード k の資源の組(コア)の番号 */
uint32_t fs_cn_node(const fs_sh_t *sh, uint32_t cn); /* その逆。nn 以上なら、このコアは参加していない */
int      fs_part_ready(fs_sh_t *sh);               /* 参加・離脱・分け直しの途中でない */
void     fs_part_limit(fs_sh_t *sh, uint32_t max); /* ノード 0 の mount: 参加できる数を決める */
uint32_t fs_part_min(uint32_t max);
extern uint32_t g_fs_part_min, g_fs_part_shake, g_fs_part_idle_ms, g_fs_part_up, g_fs_part_nocf;
void     fs_leave_submit(fs_t *fs);                /* fs_ops.c: 自分を下ろす */
uint64_t fs_mk_targets(fs_t *fs);                  /* fs_ops.c: 作成を頼んで返事を待っている先 */
void     fs_ext_fail(uint32_t id, int also_mount); /* fs_ops.c: ノード 0 と一緒に消えた運用の操作に、失敗を返す */
void     fs_ext_mount_again(uint32_t i);
void     fs_pub_clear(uint32_t id);
int      fs_snap_held(uint32_t i);                 /* fs_ops.c: 載せ直しているスナップショット */
void     fs_ext_poll(void);                        /* fs_ops.c: 送り手のコアで、終わった運用の操作の cb を呼ぶ */
int      fs_part_settled(fs_sh_t *sh);             /* fs_part_ready で、レーンも分け終えた */
int      fs_node_sub_ready(unsigned sub_core);
int      fs_node_idle_ready(void);
unsigned fs_node_sub_core(void);                   /* プロトコルのコア(送り手 0 の載っているコア)*/
int      fs_ctl_resize(fs_t *fs, uint64_t nblk, blk_done_fn cb, void *arg);
int      fs_alloc_release_bulk(fs_t *fs);          /* gv_nt で渡す AG の全部。0 = 渡してよい */
int      fs_alloc_bulk_count(fs_t *fs, uint32_t nt);  /* 1 = 続き、0 = 数え終えた(gv_free・gv_n)*/
int      fs_alloc_bulk_flip(fs_t *fs);             /* 1 = 続き */
int      fs_alloc_adopt_scan(fs_t *fs);            /* 1 = 続き */
/* fs_alloc.c の側 */
int      fs_alloc_can_grow(const fs_t *fs, uint32_t ag);
int      fs_alloc_grow_prep(fs_t *fs, uint32_t ag, uint64_t nblocks, vfs_op_t *op);
void     fs_alloc_grow(fs_t *fs, uint32_t ag, uint64_t nblocks);
void     fs_alloc_clear_ag(fs_sh_t *sh, uint32_t ag);
void     fs_alloc_new_ag(fs_t *fs, uint32_t ag, uint64_t nblocks);
void     fs_alloc_grown(fs_t *fs);

/* ---- fs_jnl.c(段階 12)---- */
int      fs_home_write(fs_t *fs, uint32_t cbi, int kind);
int      fs_jsb_write_other(fs_t *fs, uint32_t set, int slot, uint64_t gen, uint64_t tail);

/* ---- fs_bc.c(段階 12)---- */
void     fs_cb_drop(fs_t *fs, uint32_t i);
void     fs_cb_forget_clean(fs_t *fs, uint64_t blkno);
int      fs_cb_find(fs_t *fs, uint64_t blkno);
int      fs_cb_slot_next(fs_t *fs, uint32_t slot, uint32_t it[2]);   /* 同じトークンの枠のブロックを順に */
int      fs_bc_drop_unpinned(fs_t *fs);              /* fs_bc_drop_start の後に。1 = 続きがある */

/* ---- fs_alloc.c(段階 12)---- */
int      fs_alloc_reserve(fs_t *fs, uint64_t *blk);      /* 自分の AG の空きを 1 つ予約する(予備へ)*/
void     fs_fi_hw_set(fs_t *fs, uint32_t src, uint64_t seq);
uint32_t fs_ag_owner(const fs_t *fs, uint32_t ag);
void     fs_alloc_own_only(fs_t *fs);                    /* 持ち主でない AG のビットマップと記述子をキャッシュから外す */
uint32_t fs_node_ag_own(fs_sh_t *sh, uint32_t ag);                    /* 所有者のノード(共有の表)*/
void     fs_fi_self_step(fs_t *fs);                      /* 1 ノード: 自分宛ての解放の記録を当てる */

/* ---- fs_node.c(段階 12)---- */
void     fs_stamp_test_reset(fs_sh_t *sh);   /* 試験だけ */
extern uint32_t g_fs_dead_ms;
uint32_t fs_node_count(void);
uint32_t fs_node_cfg_count(void);
unsigned fs_node_cfg_core(uint32_t k);
/* プロトコルのコアの停止(段階 12、fs_node.c の説明)*/
uint64_t fs_node_heartbeat(uint32_t k);
int      fs_node_role_lost(unsigned from, unsigned core, int discard);
void     fs_ops_gate_ask_again(void);
int      fs_node_core0_drained(void);
void fs_node_core0_why(void);
int      fs_node_home_ok(uint32_t k, unsigned *core);
void     fs_nodes_ready(void);
void     fs_node_core0_resume(void);
int      fs_node_core_back(unsigned core);         /* 止まったコアが戻った: そのコアのノードを戻させる(数を返す)*/
void     fs_snaps_lost(uint32_t node);              /* fs_ops.c: 引き継ぎの前に、組を分け合っていたスナップショットを外す */
int      fs_node_move_step(uint32_t node);         /* ノードのジョブの頭: 1 = この step は何もしない */
void     fs_node_beat(uint32_t node);              /* 心拍 */
void     fs_node_rx(uint32_t node);                /* 知らせを読んで FS へ配る */
void     fs_node_watch(uint32_t node);             /* ほかのノードの心拍を見て、止まったノードを全部の FS ごと引き継ぐ */
unsigned fs_node_place(uint32_t k, unsigned dflt); /* ノードを載せるコア */
int      fs_node_gone(fs_sh_t *sh, uint32_t k);    /* 下りきった(引き継ぎの途中でもない)*/
int      fs_node_settled(fs_sh_t *sh);             /* 参加・引き継ぎの途中のノードが無い */
int      fs_node_release_step(fs_t *fs);           /* 下りたノードのトークンを区切って返す。1 = 続きがある */
void     fs_alloc_node_lost(uint32_t node);        /* 引き継ぎ: 解放待ちの枠の鎖を作り直させる */
int      fs_node_busy(const fs_t *fs);             /* ノードの間の用事が残っている */
int      fs_node_others(const fs_sh_t *sh);        /* ほかに mount している(途中の)本体の FS がある */
int      fs_node_tables_clear(fs_t *fs);           /* mount の初め: トークンの表を区切って消す。1 = 続きがある */
int      fs_node_ag_map(fs_sh_t *sh, uint32_t nag); /* AG の表の置き場を nag 個分にする。1 = 続きがある、負 = 置き場が無い */
void     fs_node_trim(fs_sh_t *sh, uint32_t n);      /* 参加するノードを n 個まで減らす */
void     fs_node_tables_free(fs_sh_t *sh);         /* 下りた FS の表を置き場へ返す */
uint32_t fs_pin_est(void);                         /* 1 つの FS が 1 ノードのキャッシュに持ち続けるブロックの数の見込み */
/* 眠っている FS を起こす。fs_hot はノードのコアから、fs_kick はどのコアからでも(段階 17.1c)*/
void     fs_hot(fs_t *fs);
void     fs_kick(fs_t *fs);
void     fs_kick_all(fs_sh_t *sh);
int      fs_core_active(const fs_core_t *cr);      /* 載っている(載せる途中の)FS がある */
int      fs_alloc_detach(fs_t *fs);                /* 下りる: 解放待ちの枠を返す。1 = 続きがある */
extern volatile int g_fs_test_noidle;              /* 1 = 用事の無い FS も毎回進める(段階 17.1c の前と同じ)*/
int      fs_node_config(uint32_t n, const unsigned *cores);
fs_t    *fs_node_fs(fs_sh_t *sh, uint32_t k);
int      fs_node_up(fs_sh_t *sh, uint32_t k);
uint32_t fs_route_ino(const fs_sh_t *sh, uint64_t ino);
uint32_t fs_route_lane(const fs_sh_t *sh, uint32_t lane);
void     fs_lanes_init(fs_sh_t *sh);                    /* ノード 0 の mount が、参加するノードの数を決めた後 */
void     fs_lanes_sync(fs_t *fs);                       /* 表が変わっていれば取り込む */
/* 受け持っていて、渡す途中でもない */
static inline int fs_lane_mine(const fs_t *fs, uint32_t lane) { return !fs->multi || (lane < fs->sh->nlanes && __atomic_load_n(&fs->sh->lane[lane], __ATOMIC_ACQUIRE) == (uint16_t)fs->node); }
static inline int fs_lane_known(const fs_t *fs, uint32_t lane) { return (int)(fs->lknown[lane / 64u] >> (lane & 63u) & 1u); }
extern uint32_t g_fs_lane_shake, g_fs_lane_nodrain, g_fs_lane_nobal, g_fs_lane_stale, g_fs_lane_scan;   /* 試験 */
uint64_t fs_stamp_next(fs_sh_t *sh);
uint64_t fs_stamp_now(fs_sh_t *sh);
void     fs_stamp_raise(fs_sh_t *sh, uint64_t v);
uint64_t fs_node_round(fs_sh_t *sh);
void     fs_node_round_want(fs_sh_t *sh, uint64_t r);
void     fs_node_ckpt_done(fs_t *fs);
int      fs_tok_blk_needed(fs_t *fs, uint64_t blk);
int      fs_tok_get(fs_t *fs, uint32_t slot, int mode, vfs_op_t *op);   /* 0 / FS_MISS(求めて待つ)*/
int      fs_tok_ahead(fs_t *fs, uint32_t slot);                         /* 先読み用に読みで取る。1 = 取れた */
int      fs_tok_try(fs_t *fs, uint32_t slot, int mode);                 /* 1 = 持っている・取れた */
int      fs_tok_held(fs_t *fs, uint32_t slot, int mode);
int      fs_tok_steady(fs_t *fs, uint64_t blk);
void     fs_tok_check_dirty(fs_t *fs, uint32_t cb);
int      fs_pool_ready(fs_t *fs, uint32_t est);
int      fs_pool_take(fs_t *fs, uint64_t *blk);
uint32_t fs_nlink_of(const fs_t *fs, const fs_inode_t *ip);   /* fs_ops.c: 見せる nlink(U22)*/
int      fs_fi_room(fs_t *fs, uint32_t n);
int      fs_fi_add(fs_t *fs, uint64_t pblk, uint32_t len, int meta, uint32_t owner);
void     fs_fi_commit_done(fs_t *fs, uint64_t committed);
int      fs_fi_apply_step(fs_t *fs, vfs_op_t *op);
int      fs_fi_load(fs_t *fs, vfs_op_t *op);
void     fs_node_stop_point(fs_t *fs, int point);
int      fs_node_stop_pending(uint32_t node);   /* まだ止まっていない */
int      fs_node_stop(fs_sh_t *sh, uint32_t node, int point);
void     fs_node_op_done(fs_t *fs, vfs_op_t *op);
void     fs_node_hook(fs_t *fs, uint64_t fsid, uint64_t ino, uint32_t origin);
void     fs_node_step(fs_t *fs);
void     fs_node_freeze_req(fs_sh_t *sh, uint32_t gen);
int      fs_node_freeze_acked(fs_sh_t *sh, uint32_t gen);
int      fs_node_submit(fs_sh_t *sh, vfs_op_t *op, uint32_t snap);   /* snap = スナップショットの番号 + 1(0 = 本体)*/
int      fs_node_reset_shared(fs_sh_t *sh, uint64_t nblocks);
void     fs_node_start(fs_t *fs0);
int      fs_join_start(fs_sh_t *sh, uint32_t node, unsigned core);
void     fs_node_set_state(fs_sh_t *sh, uint32_t k, int up, unsigned core);
void     fs_node_unmount_begin(fs_sh_t *sh);
int      fs_node_idle(fs_sh_t *sh);
int      fs_node_post_op(fs_sh_t *sh, uint32_t src, uint32_t dst, vfs_op_t *op);
uint32_t fs_node_epoch(fs_sh_t *sh, uint32_t k);
int      fs_fi_add_ino(fs_t *fs, uint64_t ino, uint32_t kind, uint32_t owner);   /* 区切り 3 */
#define FS_FI_LOCKED 7   /* fs_fi_ino_prep: 同じノードの操作が inode の錠を持っている */
int      fs_fi_ino_prep(fs_t *fs, vfs_op_t *op, uint64_t ino);                    /* fs_ops.c: 当てる前に読む */
void     fs_fi_lock_backoff(fs_t *fs, uint64_t ino);                              /* fs_node.c: 錠を持つ操作に、外してやり直させる */
extern uint32_t g_fs_fi_oldlock;
int      fs_fi_ino_apply(fs_t *fs, vfs_op_t *op, uint64_t ino, uint32_t kind);    /* fs_ops.c: txn の中で当てる */
int      fs_node_quiet(fs_sh_t *sh);
void     fs_node_set_off(fs_sh_t *sh, uint32_t k);
void     fs_node_ag_want(fs_t *fs, int v);
void     fs_node_ag_dump(fs_t *fs, const char *why, uint64_t need);   /* 空き無しを返すときの記録(段階 12)*/
int      fs_space(fs_t *fs, uint64_t need, uint64_t rsv);
int      fs_file_backoff(fs_t *fs, vfs_op_t *op);   /* 途中の WRITE・READ・切り詰め・穴あけの錠を外して、取り直す段へ戻す(fs_file.c)*/
int      fs_space_short(fs_t *fs, uint64_t need);   /* 割り当てが空き無しだったとき(複数コア)。1 = 待つ */
int      fs_node_ag_claimed(fs_t *fs);              /* 生きている譲り手が自分へ譲る途中 */
void     fs_node_ag_drop_claims(fs_sh_t *sh, uint32_t dead);      /* 止まったノードが取っていた求めを下ろす */
int      fs_alloc_release_ag(fs_t *fs, uint32_t ag);
void     fs_alloc_given(fs_t *fs, uint32_t ag);
void     fs_alloc_adopt_ag(fs_t *fs, uint32_t ag);
int      fs_alloc_pick_gift(fs_t *fs, int strong);
int      fs_alloc_hold(fs_t *fs);
void     fs_node_dump(fs_sh_t *sh, void (*pr)(const char *fmt, ...));
void     fs_node_dump_wait(fs_sh_t *sh, void (*pr)(const char *fmt, ...));
uint64_t fs_node_violations(fs_sh_t *sh);

void fs_boot_post(fs_boot_t *b);          /* 出来上がった頼みを、載せるコアに見せる(2 度行ってもよい。fs_ops.c)*/
int  fs_boot_posted(const fs_boot_t *b);
void fs_boot_cancel(fs_boot_t *b);        /* 自己検査 */

#endif /* FS_INT_H */
