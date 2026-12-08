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
#include "blk_api.h"
#include "klib.h"
#include "vfs.h"
#include "fs_format.h"

/* ---- 大きさ ---- */
#define FS_SNAP_MOUNTS     3u        /* スナップショットを読み出し専用で mount する枠(段階 7)*/
#define FS_MAX_MOUNTS      (1u + FS_SNAP_MOUNTS)   /* 0 = 本体 */
#define FS_SNAP_NCB        1024u     /* スナップショットの FS のキャッシュ(4 MiB)*/
#define FS_TXN_MAX_BLOCKS  256u      /* 1 txn の写しの上限(ジャーナルの 1 記録)*/
#define FS_TXN_OP_BLOCKS   48u       /* 1 回の「変える」で汚す上限の見積もり(足りなければ次の txn を待つ)*/
#define FS_TXN_FREES       512u
#define FS_BUSY_MAX        2048u     /* 解放して確定 / checkpoint を待っている範囲 */
#define FS_LOCKS           256u
#define FS_BT_MAXH         8u
#define FS_EXT_MAXLEN      2048u     /* 1 extent の上限(8 MiB)*/
#define FS_IO_SLOTS        4096u     /* 4,160 バイトの受け渡しの枠(区切り J: 4 MiB では大きい WRITE が 16 個しか同時に進まない)*/
#define FS_STEP_US         25u
#define FS_CHUNK_BLOCKS    16u       /* READ / WRITE の 1 回で扱うブロック数(PI の付け外し込みで 50 us に収める)*/
#define FS_ORPHANS         256u
#define FS_BLK_BUSY_RETRY_US 200u    /* ブロック側に断られた(BLK_EBUSY)後、どの FS の I/O も終わらなくてもやり直すまでの時間 */

enum { FS_MISS = -1000 };
/* 根の .snapshot の inode 番号(本物の inode 番号は (AG << 32) | 通し番号 で、AG は 4,096 未満なのでこの値にならない)*/
#define FS_SNAPDIR_INO 0xFFFFFFFFFFFFFF00ull            /* 揃っていない(読みを出した)。ほかの負の値は VFS_E* の符号反転 */

/* ---- キャッシュ ---- */
enum { CB_FREE = 0, CB_READING = 1, CB_VALID = 2, CB_ERROR = 3 };
typedef struct {
    uint64_t blkno;
    uint8_t *data;           /* 4,096 バイト */
    uint8_t  state;
    uint8_t  pinned;         /* 追い出さない(SB / AG の記述子 / ビットマップ)*/
    uint8_t  ckpt;           /* 確定した中身が本来の場所にまだ無い */
    uint8_t  in_commit;      /* 閉じた txn に入っている(写しを取る前)*/
    uint64_t txn;            /* 最後に汚した txn(0 = 汚れていない)*/
    uint32_t hnext;          /* ハッシュの鎖(番号 + 1、0 = 終わり)*/
    uint32_t lru;
} fs_cb_t;

/* ---- txn ---- */
enum { TX_IDLE = 0, TX_RUNNING, TX_COPYING, TX_WRITING };
typedef struct { uint64_t blk; uint32_t len; uint8_t meta; uint8_t unmap; } fs_range_t;   /* unmap = UNMAP の完了待ち */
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
} fs_txn_t;

/* ---- B+ 木 ---- */
typedef struct {
    struct fs *fs;
    uint64_t  *rootp;        /* 根の番地の置き場(SB / inode の中)*/
    uint32_t   root_cb;      /* rootp を持つキャッシュのブロック(根が変わったら汚す)*/
    uint16_t   tree;
    uint16_t   vsize;
    uint64_t   owner;
} fs_bt_t;
typedef struct {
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
#define FS_IOS 1024u

/* ---- 統計(fsstat)---- */
typedef struct {
    uint64_t steps, steps_over50, step_max_us;
    uint64_t step_hist[6];
    char     slow_name[24];  /* 一番遅かった step の中で一番時間を使った部分(操作の名前 / "jnl") */
    uint64_t op_max_us[VFS_OP_MAX_];   /* 操作の 1 回の呼び出しの最大 */
    uint64_t jnl_max_us;               /* fs_jnl_poll() の 1 回の最大 */
    uint64_t op_count[VFS_OP_MAX_], op_err[VFS_OP_MAX_];
    uint64_t misses, restarts, lock_waits, txn_waits;
    uint64_t commits, commit_blocks, commit_max_blocks, commits_grouped_ops;
    uint64_t ckpts, ckpt_blocks;
    uint64_t meta_reads, meta_read_err, crc_err, pi_err, self_err;
    uint64_t data_read_blocks, data_write_blocks, unmaps;
    uint64_t data_read_ios, data_write_ios;
    uint64_t wr_seg[4];
    uint64_t lat_sum_us[2], lat_n[2], lat_max_us[2];   /* READ / WRITE の受けてから答えるまで(区切り J の調べ)*/
    uint64_t nops_sum, nops_samples;                    /* 仕事をした step の始めの操作の数 */                       /* WRITE の区間の種類(1 書いてある / 2 書いてない印 / 3 穴)*/   /* データの I/O の数(1 回あたりのブロック数を見る。区切り J)*/
    uint64_t replay_txns, replay_blocks;
    uint64_t reaped;
    uint64_t jnl_retries;    /* ジャーナルの書きを出し直した回数(枠 / 待ち行列が一杯)*/
    uint64_t freezes, freeze_waits, freeze_max_us;   /* 段階 7: freeze の回数・止めた txn_begin・freeze に掛かった最長 */
    uint64_t blk_busy, blk_busy_wakes;               /* ブロック側に断られた回数・それで待ちを起こした回数 */
} fs_stat_t;

/* ---- 試験用の陰性対照(PLAN.md 7 章の段階 2 の (d))---- */
extern volatile int g_fs_test_nojournal;       /* 1 = ジャーナルを使わず本来の場所へ直に書く */
extern volatile int g_fs_test_commit_nowait;   /* 1 = ジャーナルの書き込みの完了を待たずに確定とする */
extern volatile int g_fs_test_unordered;       /* 1 = データの書き込みの完了を待たずに handle を返す(ordered を破る)*/
extern volatile int g_fs_test_nounmap;         /* 1 = 解放したデータを UNMAP しない(古い中身が残る。見えたら分かる)*/
extern volatile int g_fs_test_freeze_nostop;   /* 1 = freeze が新しい変更を止めない(段階 7 の陰性対照)*/
extern volatile int g_fs_test_busy_nowake;     /* 1 = ブロック側に断られた待ちを起こさない(段階 7 で踏んだ止まりの陰性対照)*/

/* どの FS の I/O でも完了するたびに増える。ブロック側(待ち行列)は全部の FS で共有なので、ほかの FS の完了が
 * 「断られた FS」の空きの知らせになる(段階 7: 本体の書きで待ち行列が埋まり、I/O を出していないスナップショットの
 * FS の READ が自分の event_gen を永久に待った)*/
extern uint64_t g_fs_io_done_gen;

/* ---- FS の実体 ---- */
typedef struct fs {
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
    uint64_t        nblocks;
    int             self;            /* コントローラ */
    fs_sb_t         sbc;             /* SB の写し(読み出し専用の部分を引くため)*/
    uint32_t        sb_cb;           /* SB のキャッシュの番号 */
    uint32_t        agd_cb[64];      /* AG の記述子のブロック */
    uint32_t       *bmap_cb;         /* AG ごとのビットマップのブロック */
    fs_bt_t         itree;
    /* キャッシュ */
    fs_cb_t        *cbs;
    uint32_t        ncb;
    uint32_t       *hash;
    uint32_t        nhash;
    uint32_t        clock_hand;
    uint32_t        lru_tick;
    uint32_t        ndirty_ckpt;
    uint32_t        free_est;        /* 追い出せるブロックの数の見積もり(step で最初の txn_begin が数え、txn_begin が減らす)*/
    uint32_t        free_est_ok;     /* この step で free_est を数えた(0 = まだ、1 = 256 個まで、2 = 全部。step の始めに 0)*/
    uint32_t        free_res;        /* この step で txn_begin が見込んだブロックの数の合計(step の始めに 0)*/
    /* 受け渡し */
    uint8_t        *io_mem;          /* FS_IO_SLOTS * 4,160 */
    uint8_t        *io_used;         /* 枠ごと */
    fs_io_t         ios[FS_IOS];
    uint32_t        io_free_head;
    uint32_t        io_rotor;         /* 次に枠を探し始める位置(区切り J: 先頭から毎回探さない)*/
    uint32_t        io_inflight;
    /* ブロック側に断られた(BLK_EBUSY): どの FS かの I/O が終わるか、FS_BLK_BUSY_RETRY_US 経ったら fs_wake する */
    int             blk_busy;
    uint64_t        blk_busy_gen, blk_busy_t;
    /* ジャーナル */
    uint8_t        *jbuf;            /* (FS_TXN_MAX_BLOCKS + 2) * 4,160 */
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
    uint32_t        ckpt_pos;
    uint32_t        ckpt_inflight;
    int             ckpt_err;
    /* 解放して待っている範囲 */
    fs_range_t      busy[FS_BUSY_MAX];
    uint64_t        busy_txn[FS_BUSY_MAX];   /* この txn が確定したら使える。UINT64_MAX = 次の checkpoint まで */
    uint32_t        nbusy;
    /* 錠・操作 */
    fs_lock_t       locks[FS_LOCKS];
    vfs_op_t       *ops_head;
    uint32_t        nops;
    uint64_t        event_gen;
    job_t          *job;
    /* orphan(nlink 0 で中身の解放がまだ)*/
    uint64_t        orphan[FS_ORPHANS];
    uint32_t        norphan;
    vfs_op_t        reap_op;
    int             reap_busy;
    /* mount / unmount / freeze / thaw の操作と完了の知らせ(段階 7 で FS ごとに)*/
    vfs_op_t       *mount_op;
    vfs_op_t        ctl_op;
    blk_done_fn     ctl_cb;
    void           *ctl_arg;
    uint32_t        bmap_store[4096];   /* AG ごとのビットマップのキャッシュの番号(fs_alloc.c)*/
    fs_stat_t       st;
    const char     *cur_op_name;
} fs_t;

extern fs_t g_fs[FS_MAX_MOUNTS];

/* ---- fs_bc.c: キャッシュと I/O ---- */
int      fs_bc_init(fs_t *fs, uint32_t nblocks_cache);
void     fs_bc_reset(fs_t *fs);
/* 揃える: キャッシュにあれば番号を返す。無ければ読みを出して FS_MISS(op は待つ)*/
int      fs_bget(fs_t *fs, uint64_t blkno, vfs_op_t *op);
/* 新しいブロックをキャッシュに作る(読まない。0 で埋める)。満杯なら FS_MISS */
int      fs_bnew(fs_t *fs, uint64_t blkno);
static inline uint8_t *fs_bdata(fs_t *fs, uint32_t cb) { return fs->cbs[cb].data; }
void     fs_dirty(fs_t *fs, uint32_t cb);
void     fs_bforget(fs_t *fs, uint64_t blkno);   /* 解放したブロックをキャッシュから外す */
/* 頭の検査(magic・自分の番地・CRC)。0 = 合う */
int      fs_hdr_check(const void *blk, uint32_t magic, uint64_t blkno);
void     fs_hdr_seal(void *blk, uint32_t magic, uint64_t blkno, uint64_t gen, uint64_t owner);
uint32_t fs_crc_block(const void *blk);
/* キャッシュの空きを作れるか(汚れていないブロックが十分あるか)*/
uint32_t fs_bc_free_estimate(fs_t *fs, uint32_t cap);   /* 追い出せるブロックの数(cap 個で数えるのを止める)*/
/* 受け渡し */
fs_io_t *fs_io_alloc(fs_t *fs, uint32_t nblocks);
void     fs_io_free(fs_t *fs, fs_io_t *io);
uint8_t *fs_io_buf(fs_t *fs, fs_io_t *io);
enum { IO_META_READ = 1, IO_HOME_WRITE, IO_JNL_WRITE, IO_JSB_WRITE, IO_DATA_READ, IO_DATA_WRITE, IO_UNMAP, IO_REPLAY_READ, IO_REPLAY_WRITE };
int      fs_io_submit_read(fs_t *fs, fs_io_t *io, uint64_t blkno, uint32_t nblocks);
int      fs_io_submit_write(fs_t *fs, fs_io_t *io, uint64_t blkno, uint32_t nblocks);
int      fs_io_unmap(fs_t *fs, uint64_t blkno, uint32_t nblocks);   /* 完了で fs_busy_unmap_done() */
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
/* 変える(道は揃っていること)。0 / -VFS_ENOSPC / -VFS_EEXIST */
int      fs_bt_insert(fs_bt_t *bt, fs_key_t key, const void *val, vfs_op_t *op);
int      fs_bt_delete(fs_bt_t *bt, fs_key_t key, vfs_op_t *op);
/* 一番左の葉を 1 つ外して解放する(木ごと捨てる)。葉の中身は呼び出し側が先に始末する。
 * 1 = 1 つ外した、0 = 木が空になった、FS_MISS。cb_leaf に外す前の葉(中身を見る用)*/
int      fs_bt_pop_leftmost(fs_bt_t *bt, vfs_op_t *op, int (*leaf_fn)(fs_bt_t *, uint8_t *, void *), void *arg);
static inline int fs_key_cmp(fs_key_t x, fs_key_t y)
{
    if (x.a != y.a) return x.a < y.a ? -1 : 1;
    if (x.b != y.b) return x.b < y.b ? -1 : 1;
    return 0;
}
uint32_t fs_bt_leaf_cap(uint16_t vsize);

/* ---- fs_alloc.c: 割り当て ---- */
int      fs_alloc_prepare(fs_t *fs);    /* ビットマップは mount で揃えてある。空きの見積もり */
/* 1 個以上 want 個までの続いたブロックを取る(goal の近くから)。0 = 取れた(*got)、-VFS_ENOSPC */
int      fs_alloc(fs_t *fs, uint64_t goal, uint32_t want, uint64_t *pblk, uint32_t *got, int meta);
/* データ: goal が取られていたら丸ごと空いている揃った窓の頭から(区切り J)*/
int      fs_lock_range(fs_t *fs, vfs_op_t *op, uint64_t ino, uint64_t lo, uint64_t hi, int wr);
extern uint32_t g_fs_range_lock;
int      fs_alloc_data(fs_t *fs, uint64_t goal, uint32_t want, uint64_t *pblk, uint32_t *got);
extern uint32_t g_fs_data_win;
/* 解放する(txn の中。確定 / checkpoint まで再利用しない。確定の後に UNMAP)*/
void     fs_free(fs_t *fs, uint64_t pblk, uint32_t len, int meta);
int      fs_alloc_ino(fs_t *fs, uint64_t *ino);
uint64_t fs_free_blocks(fs_t *fs);
/* root のために残すブロックの数(ext4 の reserved blocks と同じく全体の 5%。段階 5)*/
uint64_t fs_reserved_blocks(fs_t *fs);
int      fs_busy_room(fs_t *fs);
void     fs_busy_release(fs_t *fs, uint64_t committed_seq, int ckpt_done);
void     fs_busy_mark_unmap(fs_t *fs, uint64_t seq, uint64_t blk, uint32_t len);
void     fs_busy_unmap_done(fs_t *fs, uint64_t blk, uint32_t len);
int      fs_bit_test(fs_t *fs, uint64_t blk);

/* ---- fs_jnl.c: txn・確定・checkpoint・再生 ---- */
int      fs_txn_begin(fs_t *fs, vfs_op_t *op, uint32_t est_blocks);   /* 0 / FS_MISS(待つ)*/
void     fs_txn_end(fs_t *fs, vfs_op_t *op);
void     fs_txn_free(fs_t *fs, uint64_t pblk, uint32_t len, int meta);
void     fs_jnl_poll(fs_t *fs);      /* 閉じる・写す・書く・checkpoint を進める(step の中)*/
int      fs_jnl_idle(fs_t *fs);      /* 何も残っていない */
int      fs_replay_step(fs_t *fs, vfs_op_t *op);   /* mount の再生。1 = 終わり、0 = 続く、負 = 誤り */

/* ---- fs_ops.c ---- */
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
void     fs_orphan_add(fs_t *fs, uint64_t ino);
void     fs_drop_link(fs_t *fs, fs_inode_t *ip, uint32_t icb, int is_dir);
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

#endif /* FS_INT_H */
