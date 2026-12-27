#ifndef BLK_API_H
#define BLK_API_H
/*=================================================================
 * **ブロック側との境界**(PLAN.md 5 章)。素案(段階 0、2026-11-29)。
 *
 * ファイル側はブロック側のソフトウェアに組み込まれる部品で、両者の間は 2 方向の関数の表で区切る
 * (nic_ops_t と同じ作り。D4)。
 *   - blk_ops_t: ブロック側が実装し、ufs_init() でファイル側へ渡す表
 *   - ufs_*():   ファイル側がブロック側へ公開する関数(実装は段階 2 以降。ここは宣言だけ)
 *
 * 試作ではブロック側を src/platform/x86-linux/blk_emul.c が模擬する。
 *
 * **ブロックの形(D2 / D22)**: 1 LBA = データ 512 + PI 8 = 520 バイト。read / write / cache_get で
 * 受け渡すのは **520 バイトの並び**で、PI(guard = CRC16 / app tag = 0 / ref tag = LBA の下位 32 ビット、
 * ビッグエンディアン)は**ファイル側が付け、読むときにファイル側が照合して外す**(klib の kpi_*)。
 * FS のブロック 4 KiB = 8 LBA = 記憶域では 4,160 バイト。
 *
 * **非同期**: read / write / flush / unmap / cache_get は要求を受けたら 0 を返し、完了は後で cb で知らせる
 * (**要求を出した関数の中から cb を呼ばない**)。cb を呼ぶのは協調ジョブの step の中で、
 * どのコアで呼ぶかは ufs_config_t.done_core で決める(ブロック側はジョブの待ち行列へ積むだけにする)。
 * 受けられないときは負の値を返し、cb は呼ばない(BLK_EBUSY なら待ってから出し直す。D2 の押し返し)。
 *
 * **確定点(3.4)**: write の完了 = 両コントローラのキャッシュへの二重化が済んだ = 確定。完了していない
 * 書き込みどうしの順序は保証しない。アトミックな単位は 1 LBA(D17): 複数 LBA の書き込みが途中で
 * 止まると、一部の LBA だけ新しい状態で残りうる。
 *
 * このヘッダは freestanding(stdint / stddef だけ)。
 * ===============================================================*/
#include <stdint.h>
#include <stddef.h>

/* ---- 大きさ ---- */
#define BLK_LBA_DATA     512u                          /* 1 LBA のデータ */
#define BLK_LBA_PI       8u                            /* 1 LBA の PI */
#define BLK_LBA_STRIDE   (BLK_LBA_DATA + BLK_LBA_PI)   /* 受け渡しの 1 LBA = 520 */
#define BLK_FSB_LBAS     8u                            /* FS のブロック 4 KiB = 8 LBA */

/* ---- 状態(cb の status と関数の戻り値。0 = 成功、負 = 失敗)---- */
enum {
    BLK_OK       = 0,
    BLK_EBUSY    = -1,   /* 今は受けられない(キャッシュが溢れた / 待ち行列が満杯)。待って出し直す */
    BLK_EIO      = -2,   /* 媒体のエラー(NFS3ERR_IO / STATUS_DATA_ERROR へ写す) */
    BLK_ENOSPC   = -3,   /* 容量切れ(thin provisioning の枯渇) */
    BLK_EROFS    = -4,   /* 読み出し専用(スナップショット、縮退) */
    BLK_EINVAL   = -5,   /* 引数の誤り(範囲外、長さ 0、SGL が足りない) */
    BLK_EPI      = -6,   /* ブロック側が書き込みの PI の誤りを見つけて断った(ブロック側も照合する場合) */
    BLK_EABORT   = -7,   /* 途中で止まった(コントローラが落ちた)。範囲の一部の LBA だけ新しいかもしれない */
    BLK_ENOPEER  = -8,   /* 相方が居ない(ic_send) */
    BLK_ENOTSUP  = -9,   /* この実装には無い操作 */
};

/* ---- ボリュームとその性質 ---- */
typedef uint32_t blk_vol_t;            /* ボリュームの番号(ブロック側が決める) */
typedef uint32_t blk_snap_id_t;

typedef struct {
    uint64_t nblk;            /* LBA の数 */
    uint32_t lba_data;        /* 512 */
    uint32_t lba_pi;          /* 8 */
    uint32_t atomic_lbas;     /* アトミックに書ける LBA の数(D17: 1) */
    uint32_t max_xfer_lbas;   /* 1 回の read / write の上限 */
    uint32_t can_unmap;       /* 1 = unmap できる */
    uint32_t read_only;       /* 1 = 読み出し専用(スナップショット、複製先) */
    uint32_t pi_checked;      /* 1 = ブロック側も書き込みの PI を照合する(断るかは実装による) */
} blk_vol_info_t;

/* ---- 受け渡しのバッファ(520 バイトの並び)---- */
typedef struct {
    void    *addr;
    uint32_t len;             /* 520 の倍数 */
} blk_sge_t;
typedef struct {
    blk_sge_t *sge;
    uint32_t   n;
} blk_sgl_t;

/* 完了の知らせ。status は BLK_OK か負の値。 */
typedef void (*blk_done_fn)(void *arg, int status);

/* write の flags */
enum {
    BLK_WF_NONE = 0u,
};

/* キャッシュの貸し借り(5.2 / 5.6)。借りた間はブロック側のキャッシュの 520 バイトの並びを直接触れる。 */
enum {
    BLK_CACHE_READ  = 1u,     /* 中身を読んでから貸す */
    BLK_CACHE_WRITE = 2u,     /* 全部を書き換える(読まない) */
};
typedef struct {
    void     *addr;           /* 520 バイトの並びの先頭(nblk 個) */
    uint64_t  lba;
    uint32_t  nblk;
    uint32_t  mode;
    blk_vol_t vol;
    uint32_t  priv;           /* ブロック側の印 */
} blk_cref_t;

/* スナップショット */
#define BLK_SNAP_NAME_MAX 32u
typedef struct {
    blk_snap_id_t id;
    char          name[BLK_SNAP_NAME_MAX];
    uint64_t      created_ns;     /* 実時刻 */
} blk_snap_t;

/*=================================================================
 * ブロック側が実装する表。
 * ===============================================================*/
typedef struct blk_ops {
    /* 問い合わせ(同期) */
    int  (*vol_info)(blk_vol_t v, blk_vol_info_t *out);

    /* データ(非同期)。dst / src は nblk * 520 バイトを持つこと。 */
    int  (*read)(blk_vol_t v, uint64_t lba, uint32_t nblk, const blk_sgl_t *dst,
                 blk_done_fn cb, void *arg);
    int  (*write)(blk_vol_t v, uint64_t lba, uint32_t nblk, const blk_sgl_t *src, uint32_t flags,
                  blk_done_fn cb, void *arg);
    /* それまでに完了した書き込みを確定する。キャッシュが不揮発(D2)なので即完了する。 */
    int  (*flush)(blk_vol_t v, blk_done_fn cb, void *arg);
    /* 範囲を返す。以後の読み出しはデータ 0 / guard 0 / ref = LBA。 */
    int  (*unmap)(blk_vol_t v, uint64_t lba, uint64_t nblk, blk_done_fn cb, void *arg);

    /* キャッシュの貸し借り。cache_get の完了で out が埋まる。cache_put(dirty = 1)は書き込みとして扱い、
     * 完了を cb で知らせる(dirty = 0 なら cb は NULL でよく、すぐ返す)。 */
    int  (*cache_get)(blk_vol_t v, uint64_t lba, uint32_t nblk, uint32_t mode, blk_cref_t *out,
                      blk_done_fn cb, void *arg);
    int  (*cache_put)(blk_cref_t *ref, int dirty, blk_done_fn cb, void *arg);

    /* スナップショット・ボリューム */
    int  (*snap_create)(blk_vol_t v, const char *name, blk_done_fn cb, void *arg);
    int  (*snap_list)(blk_vol_t v, blk_snap_t *out, unsigned max);       /* 戻り値 = 数 */
    int  (*snap_open)(blk_vol_t v, blk_snap_id_t s, blk_vol_t *ro_out);   /* 読み出し専用のボリューム */

    /* ---- 二重化(5.5)。この試作では 1 コントローラの実装(D29、0.1)---- */
    int  (*self_id)(void);                 /* 0 / 1 */
    int  (*peer_alive)(void);              /* 1 = 相方のファイル側が生きている */
    /* (1) メッセージ: 相方のファイル側の受信リングへ書く。届いた相方は ufs_ic_recv() で受ける。
     * 失われない・順に届くことを通信路に求める。相方が居なければ BLK_ENOPEER(cb は呼ばない)。 */
    int  (*ic_send)(const void *msg, uint32_t len, blk_done_fn cb, void *arg);
    /* (2) 二重化すべき制御データ: 自分の写しの領域(NTB の窓の中のファイル側専用の領域)。
     * ic_mirror_base() で自分の側の領域を得て、更新したら ic_mirror_write() で相方の領域にも同じものを書く。
     * ic_mirror_write() は posted write(完了を待たない)。**客へ応答を返す直前に ic_fence()**(ダミーリード、
     * 約 1 us、D27)を 1 回呼んで、それより前の ic_mirror_write() が相方に届いたことを確定する。 */
    void *(*ic_mirror_base)(uint32_t *size);
    int  (*ic_mirror_write)(uint32_t off, const void *src, uint32_t len);
    void (*ic_fence)(void);

    /* ---- 複数コア(段階 12)----
     * コア core(smp_core_index の番号)を締め出す: それより後にそのコアから出た要求は BLK_EIO で断り、受けてまだ始めて
     * いない要求は捨てる(cb は呼ばない)。始めている要求が終わるまで BLK_EBUSY を返す(呼ぶ側が繰り返す)。BLK_OK = 締め出した。
     * 完了の cb は、要求を出したコアで呼ぶ(FS のノードはコアごとに状態を持つので、ほかのコアで呼ぶと壊れる)。
     * NULL なら締め出せない(複数コアの FS は引き継がずに止まる)。core_unfence は試験の後に戻す */
    int  (*core_fence)(unsigned core);
    void (*core_unfence)(unsigned core);
} blk_ops_t;

/*=================================================================
 * ファイル側がブロック側へ公開する関数(宣言だけ。実装は段階 2 以降)。
 * ===============================================================*/
typedef struct {
    unsigned done_core;        /* blk の完了の cb を回すコア */
    unsigned max_ops;          /* 同時の操作の上限(op_ctx の数) */
    size_t   cache_bytes;      /* メタデータのキャッシュの大きさ */
} ufs_config_t;

typedef uint32_t ufs_fs_t;     /* マウントした FS の番号 */

enum {
    UFS_EV_PEER_DOWN     = 1,  /* 相方の死(ブロック側が判定する。D24) */
    UFS_EV_PEER_UP       = 2,  /* 相方の復帰 */
    UFS_EV_CACHE_DEGRADE = 3,  /* キャッシュの二重化が切れた */
    UFS_EV_VOL_RESIZE    = 4,  /* ボリュームの容量が変わった。arg = 新しい容量(512 バイトの LBA の数、0 = vol_info の大きさ)。
                                * 大きくするときはボリュームを大きくした後に、小さくするときはそのまま知らせる(段階 16.4)*/
};
typedef struct {
    uint32_t  type;
    blk_vol_t vol;
    uint64_t  arg;
} ufs_event_t;

int  ufs_init(const blk_ops_t *ops, const ufs_config_t *cfg);
void ufs_poll(void);                                         /* ブロック側のタスクから回す(job_scheduler_tick を含む) */
int  ufs_mount(blk_vol_t v, ufs_fs_t *out, blk_done_fn cb, void *arg);   /* ジャーナルの再生を含む(非同期) */
int  ufs_unmount(ufs_fs_t fs);
int  ufs_freeze(ufs_fs_t fs, blk_done_fn cb, void *arg);   /* スナップショット / リモートコピーの整合点 */
int  ufs_thaw(ufs_fs_t fs);
int  ufs_resize(ufs_fs_t fs, uint64_t nblk, blk_done_fn cb, void *arg);   /* 容量を変える(UFS_EV_VOL_RESIZE と同じ。結果を cb で受ける)*/
void ufs_event(const ufs_event_t *ev);
void ufs_ic_recv(const void *msg, uint32_t len);            /* 相方のファイル側からのメッセージ */

#endif /* BLK_API_H */
