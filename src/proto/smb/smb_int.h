#ifndef SMB_INT_H
#define SMB_INT_H
/*=================================================================
 * SMB のサーバの内側の約束(smb_svc.c / smb2.c / smb2_ntlm.c の間だけ)。
 * ===============================================================*/
#include <stdint.h>
#include <stddef.h>
#include "vfs.h"
#include "crypto.h"

/* ---- 大きさ ---- */
#define SMB_CONNS            1088u /* 1,024 本 + 余り(段階 10、PLAN.md 7.1。セッション・ツリーの表はまだ小さい)*/
#define SMB_SLOTS            128u   /* 区切り J: 32 では 64 KiB x 32 = 2 MiB しか同時に進まない */
#define SMB_SLOTS_PER_CORE   32u    /* 段階 29.5d: 枠の数 = max(SMB_SLOTS, コアの数 x これ)*/
#define SMB_SLOTS_PER_CONN   32u
/* MaxReadSize / MaxWriteSize / MaxTransactSize。区切り J で 256 KiB(LARGE_MTU)も試したが、1 MiB の write は変わらず
 * (上限は網のコアの 1 本あたりの受信)、1 MiB の read は 3.4 → 3.1 GB/s に下がったので 64 KiB のまま */
#define SMB_IO_MAX           (64u * 1024u)
#define SMB_MSG_MAX          (SMB_IO_MAX + 4096u)     /* 1 つの要求(複合を含む、暗号を解いた後)の上限 */
#define SMB_TF_LEN           52u                      /* 暗号の頭(SMB2 TRANSFORM_HEADER)*/
#define SMB_REQ_MAX          (SMB_MSG_MAX + SMB_TF_LEN)
#define SMB_REP_MAX          (SMB_IO_MAX + 8192u)     /* 応答(複合を含む)の上限 */
#define SMB_RX               (16u * 1024u)
#define SMB_STEP_US          30u
#define SMB_REAP_US          20u          /* 片付け(smb2_file_reap)の 1 step の時間 */
#define SMB_HDR              64u
/* 大きい READ / WRITE(段階 10、READ / WRITE の上限を上げる。利用者の判断 2026-12-09「8 MiB・借りる形」): 枠の置き場は 64 KiB の
 * まま、それを超える要求(WRITE)と応答(READ)だけ共有の置き場(SMB_BIG_POOL、kbig)から借りる。MaxRead / MaxWriteSize は
 * smb_svc_iomax()(既定 SMB_BIG_IO、`smb iomax <バイト>` で下げられる)*/
#define SMB_BIG_IO           (8u * 1024u * 1024u)
#define SMB_BIG_REQ          (SMB_BIG_IO + 4096u + SMB_TF_LEN)   /* 大きい要求の上限(Direct TCP の頭の長さ)*/
#define SMB_BIG_POOL         (64u * 1024u * 1024u)
#define SMB_BIG_UNIT_SHIFT   16u                                 /* 64 KiB 単位 */

/* ---- 枠: 要求 1 つ(複合なら全部)と応答 ----
 * rep の並び: [0..4) Direct TCP の頭、[4..56) 暗号の頭(暗号化するときだけ)、[56..) SMB2 の応答。
 * 暗号化しないときは rep + 52 から送る(頭を rep[52..56) に書く)*/
#define SMB_REP_BODY (4u + SMB_TF_LEN)

typedef struct smb_slot smb_slot_t;

/* 進行中の要求の状態(smb2.c が使う)*/
typedef struct {
    uint32_t in_off;           /* いまの要求のヘッダの位置(msg の中)*/
    uint32_t in_len;           /* いまの要求の長さ(NextCommand まで、または終わりまで)*/
    uint32_t out_off;          /* いまの応答のヘッダの位置(body の中)*/
    uint32_t out_len;          /* 書いた応答の全長 */
    uint32_t prev_out;         /* 前の応答のヘッダの位置(NextCommand を後で入れる)。~0 = 無い */
    uint32_t status;           /* いまの応答の状態 */
    uint8_t  encrypted;        /* 要求が暗号で来た(応答も暗号にする)*/
    uint8_t  sign_req;         /* いまの要求に署名があった */
    uint8_t  related_fail;     /* 複合の前の要求が失敗した */
    uint8_t  pad_;
    uint64_t enc_sess;         /* 暗号に使ったセッション */
    uint64_t last_sess;        /* 関連する複合のための前の値 */
    uint32_t last_tree;
    uint32_t last_status;
    uint64_t last_fid_p, last_fid_v;
    uint32_t create_err;       /* 複合の中の CREATE が失敗した状態(後の関連する要求も同じ状態で失敗させる)*/
    uint32_t raw_idx;          /* 生の複合の何番目(CANCEL も数える。準備の署名の結果を引く)*/
    uint8_t  related;          /* いまの要求に RELATED_OPERATIONS がある */
    uint32_t sess_idx;         /* いまの要求のセッション(~0 = 無い)*/
    uint32_t tree_idx;
    uint32_t tree_id;          /* その TreeId(枠が使い回されていないかを、FS の完了の後に見る)*/
    /* 待つ要求(STATUS_PENDING)。can_park = 待ちに回せる(複合の残りの写しが入る)。ai = 待ちの表から
     * やり直している要求の番号 + 1(0 = 普通の要求)。park_* = 待ちに回すときに file 側が置く。
     * 複合の途中の要求も待ちに回せる(残りの要求を全部写し、やり直しの後で続ける)*/
    uint32_t out_before;       /* いまの応答の頭を置く前の out_len(待ちに回すとき戻す)*/
    uint8_t  can_park;
    uint8_t  park_kind;        /* AW_* */
    uint8_t  park_quiet;       /* 中間応答を送らずに待つ(前の答えも抱えて、済んでからまとめて送る。名前の変更)*/
    uint32_t ai;
    uint32_t final;            /* やり直し: 0 でなければ、やり直さずにこの状態で答える */
    uint32_t park_oi, park_ogen;
    uint64_t park_key;
    uint64_t park_deadline;    /* 0 = 期限なし(osal_wallclock_ns の値)*/
    /* CREATE の oplock / リースの求め(smb2_file.c)*/
    uint8_t  ro_open;          /* 読み出し専用の共有で OPEN_IF を OPEN にした(無ければ ACCESS_DENIED)*/
    uint8_t  oplock_req;       /* RequestedOplockLevel */
    uint8_t  lease_ver;        /* 0 = リースの文脈なし、1 / 2 */
    uint16_t lease_epoch;
    uint32_t lease_state, lease_flags;
    uint8_t  lease_key[16], lease_parent[16];
    /* durable(DHnQ / DH2Q = 求め 1 / 2、DHnC / DH2C = 繋ぎ直し 1 / 2)*/
    uint8_t  dh_req, dh_rc;
    uint32_t dh_timeout, dh_flags;
    uint8_t  dh_fid[16], dh_cguid[16];
    uint64_t cc_size;          /* FSCTL_SRV_COPYCHUNK: 元のファイルの大きさ */
    uint8_t  chseq_stale;      /* 古い ChannelSequence の WRITE / SET_INFO / IOCTL(FILE_NOT_AVAILABLE で断る)*/
    /* CREATE の権限の検査(あるファイルを開くとき。smb2_file.c の acc_*)*/
    uint8_t  acc_done;
    uint32_t acc_desired;      /* 求めた DesiredAccess(展開する前)*/
    uint32_t acc_allowed;      /* そのファイルで許すもの(MxAc で返す)*/
    vfs_fh_t acc_fh, acc_parent;
    vfs_attr_t acc_attr, acc_dattr;
    /* 段階 13.3: 所有者でない FS の共有モードとリースを所有者に照らしてもらった(sh_state 1 = 所有者の表に置いた)。
     * sh_id = この開きの番号(VFS_SOWN_SMB の下)、sh_cap = 所有者が与えてよいとしたリース / oplock の状態 */
    uint8_t  sh_state, sh_cap, sh_kind;   /* sh_kind: 1 = あるファイルを開く(create_found)、2 = 作った(create_reply)*/
    uint32_t sh_id;
    /* 後で答える(FS の完了を待つ)*/
    vfs_op_t op;
    vfs_op_t shop;             /* 段階 13.3: 所有者への VFS_OP_SHARE(op の中身を壊さないよう別に持つ)*/
    vfs_cred_t cred;
    int (*cont)(smb_slot_t *sl);
    uint64_t a, b, c, d;       /* 続きのための作業の値 */
    /* CREATE のたどりで、8.3 の短い名前の部分をディレクトリを読んで探す(smb2_file.c の sn_*)*/
    uint8_t  sn_scan;          /* いまの部分はもう探した */
    uint8_t  mk_retry;         /* 作ろうとして EEXIST(他の接続が先に作った)で、最後の部分を引き直した */
    vfs_fh_t sn_dir;
    /* 作成の文脈 SecD(作るときのセキュリティ記述子): 要求の中の位置と長さ。作った後に置き、置く間は作ったものを覚える */
    uint32_t secd_off, secd_len, secd_n;
    vfs_fh_t mk_fh, mk_parent;
    /* SD を置く(smb2_file.c の sd_*。SET_INFO と SecD で共通): 求めた部分、置いてあった SD の長さ(0 = 使えない)、
     * そのときの ACL の数、置く SD の長さ(0 = 置けない)、種類(0 = SET_INFO、1 = 作る)*/
    uint32_t sd_si, sd_old, sd_oldn, sd_newlen;
    uint8_t  sd_kind;
    /* 名前つきのストリーム(smb2_file.c の st_*): ストリーム名(空 = 無い)、"::$DATA" と書いた、元のファイルをこの要求で作った、
     * 元のファイル・その親・ストリームのディレクトリ・元のファイルの属性 */
    char     sname[256];
    uint8_t  st_data, st_bmade;
    vfs_fh_t st_base, st_bparent, st_sdir;
    vfs_attr_t st_battr;
    char name[1024];           /* パスの名前(UTF-8)*/
} smb_req_t;

/* 区切って進める暗号の仕事(1 step 50 us のため。64 KiB の CMAC は約 38 us、GCM も同じくらい掛かる)。
 *   準備(PREP): 受けた要求の暗号を解く(phase 0)→ 複合の各要求の署名を確かめる(phase 1)
 *   仕上げ(FIN): 複合の各応答に署名する(phase 0)→ 全体を暗号にする(phase 1)
 * 1 回の呼び出しで SMB_WORK_CHUNK バイトずつ、運び手のジョブの中で進める(FS の完了の中ではしない)*/
#define SMB_WORK_CHUNK (8u * 1024u)
typedef struct {
    int      kind;             /* 0 = 無い、1 = PREP、2 = FIN、3 = 準備は要らないが、前の仕事の後に処理する */
    int      phase;
    uint32_t idx, off;         /* 複合の何番目、その中のどこまで */
    uint32_t started;          /* いまの部分の計算を始めた */
    uint32_t si;               /* 使うセッション */
    uint64_t sid;              /* その ID(途中で消えたら諦める)*/
    uint32_t sigbad, sigdone;  /* PREP: 要求ごとの署名の結果(ビット = 生の複合の何番目)*/
    uint8_t  enc;              /* PREP で暗号を解いた(要求は暗号で来た)*/
    int      krb;              /* PREP(phase 2): Kerberos の検証の文脈(krb5_ap_begin の番号 + 1。0 = 無い)*/
    uint8_t  sig[16];          /* PREP: 確かめている要求の署名(計算の間は 0 にしておく)*/
    /* ここから後は smb2_prep_begin で消さない(大きいので)*/
    crypto_aesgcm_st_t gst;
    crypto_aesccm_st_t cst;   /* AES-CCM の暗号 */
    union { crypto_aescmac_t cm; crypto_hmac_ctx_t hm; } u;
} smb_work_t;

struct smb_slot {
    int       st;
    /* 段階 29.5d: どのコアで動かすか(説明は smb_svc.c の頭)*/
    volatile uint32_t at;      /* どちらの側にあるか(smb_svc.c の AT_*)*/
    uint8_t   pid;             /* 持っている分け前(0xFF = 空き)*/
    uint8_t   hm;              /* 0 = 接続のコアで動かす、VSEC_HOME = プロトコルのコアで、VSEC_EXCL = そこの独占で(答えができるまで)*/
    uint8_t   want;            /* SMB2_MOVE のとき: 求める hm */
    uint8_t   mv;              /* SMB2_MOVE のとき: どこからやり直すか(smb2.c の MV_*)*/
    uint8_t   mark, fenced;
    uint64_t  t_home;          /* プロトコルのコアの停止(段階 29.6c、rpc_svc.c の同じ名前の欄): 渡した時刻 */
    uint8_t   hs, keep;        /* 動かし始めた / FS に出した操作が生きている */
    uint8_t   bigw;            /* 応答の置き場を待っている(動かしている分け前 + 1)*/
    uint32_t  ret;             /* プロトコルのコアから返す結果(smb2_process の戻り値)*/
    smb_slot_t *hnext;         /* s_home / ret の並び */
    smb_slot_t *cn, *cp;       /* 接続の持つ枠の並び */
    uint32_t  idx;             /* 枠の表の中の番号(smb_svc_start で決める)*/
    smb_work_t w;
    smb_slot_t *wnext;         /* 仕事の並び */
    uint32_t  ci;              /* 接続の番号(SMB_CONNS 未満)*/
    uint32_t  gen;             /* 接続の世代(閉じて使い回したかを見分ける)*/
    uint8_t   orphan;          /* 接続が閉じた(応答を捨てる)*/
    uint8_t   old_logged;      /* 長く返らない枠として記録した(区切り F の見張り)*/
    uint16_t  cmd;             /* 処理している最初のコマンド(0xFFFF = まだ受けている、0xFFFE = 待ちのやり直し)*/
    uint64_t  mid;             /* その MessageId */
    uint64_t  t_get;           /* 枠を取った時刻 */
    uint32_t  msg_len;         /* req に入っている要求の長さ(Direct TCP の頭を除く)*/
    uint32_t  plain_len;       /* 暗号を解いた後の長さ(msg がそれを指す)*/
    uint8_t  *msg;             /* 処理する要求(req か plain)*/
    uint32_t  rep_off, rep_len;   /* 送るもの: rep[rep_off .. rep_off + rep_len) */
    uint32_t  tail_len;        /* その後ろに続ける、頭(Direct TCP)まで付いた別の応答(中間応答)の長さ */
    smb_req_t r;
    smb_slot_t *qnext;
    /* 受けた要求の場所(段階 10 の区切り I、写しを 1 回に): ふつうは req。大きい WRITE を受信のリングに留めたときはリングの中を
     * 指し、hq = その接続(要求を使い終えたら留めを外す)、hidx = 接続の留めの並びの番号 */
    uint8_t  *rqp;
    struct tcpq_conn *hq;
    uint32_t  hidx;
    /* 区切り O: WRITE がリングの端で折り返した(データの途中で)。[0, rsplit) が rqp、残りが rq2(リングの先頭)*/
    const uint8_t *rq2;
    uint32_t  rsplit;
    /* 応答の場所(段階 10、大きい READ): ふつうは rep。大きい応答は共有の置き場から借りた big_rep(並びは rep と同じ)。
     * rep_cap = 体(SMB_REP_BODY から後ろ)に書ける長さ。big_req = 大きい要求を受けた借りた置き場(rqp がそこを指す)*/
    uint8_t  *rp;
    uint32_t  rep_cap;
    uint8_t  *big_req, *big_rep;
    uint32_t  big_req_len, big_rep_len;
    uint32_t  big_need;         /* 借りるのを待っている長さ(smb_svc_big_wait)*/
    smb_slot_t *big_next;
    /* 写さずに送った応答(段階 10、SL_ACK): aq = その tcpq の接続、aticket = tcpq_send_ref の番号 */
    struct tcpq_conn *aq;
    uint32_t    aticket;
    uint8_t   req[SMB_REQ_MAX];
    uint8_t   plain[SMB_MSG_MAX];
    uint8_t   rep[SMB_REP_BODY + SMB_REP_MAX];
    uint8_t   scratch[SMB_IO_MAX] __attribute__((aligned(8)));
} __attribute__((aligned(64)));

/* smb2.c → smb_svc.c */
#define SMB_PENDING 0xFFFFFFFFu    /* smb2_process の戻り値: 後で(smb_svc_done)*/
#define SMB_CLOSE   0xFFFFFFFEu    /* 接続を閉じる */
#define SMB_FIN     0xFFFFFFFDu    /* 応答はできた。署名 / 暗号の仕上げ(smb2_fin_step)が要る */
#define SMB_MOVE    0xFFFFFFFCu    /* プロトコルのコアで続ける(段階 29.5d。枠の hm と mv に、どう続けるかが入っている)*/
/* 受けた要求の準備: 0 = 要らない(すぐ smb2_process)、1 = 要る(smb2_prep_step を 0 が返るまで)、-1 = 閉じる */
int smb2_prep_begin(smb_slot_t *sl);
/* 準備 / 仕上げを進める(t0 から budget_us を過ぎたら戻る)。0 = 済み、1 = まだ、-1 = 閉じる(PREP)/ 捨てる(FIN)*/
int smb2_prep_step(smb_slot_t *sl, uint64_t t0, uint32_t budget_us);
int smb2_fin_step(smb_slot_t *sl, uint64_t t0, uint32_t budget_us);
void smb_svc_done(smb_slot_t *sl, uint32_t ret);    /* 後で答える要求が済んだ(ret は smb2_process と同じ意味)*/
int  smb_svc_conn_alive(uint32_t ci, uint32_t gen);
void smb_svc_remote(uint32_t ci, uint32_t *ip);      /* 接続の相手の IPv4(表示用)*/
void smb_svc_local(uint32_t ci, uint32_t *ip);       /* 接続のこちらの IPv4(FSCTL_QUERY_NETWORK_INTERFACE_INFO)*/
void smb_svc_kick(uint32_t ci);                      /* この接続に仕事ができた(知らせ・待つ要求のやり直し。次の step で見る)*/
/* 大きい応答(段階 10): 体の長さ body_need を書ける置き場にする(いまの応答を写す)。0 = できた、-1 = 共有の置き場に空きが無い
 * (smb_svc_big_wait で待つ)。smb_svc_big_wait: sl->r.cont を置いてから呼ぶ。空いたら smb2_resume(sl) する */
int  smb_svc_big_rep(smb_slot_t *sl, uint32_t body_need);
void smb_svc_big_wait(smb_slot_t *sl, uint32_t body_need);
uint32_t smb_svc_iomax(void);                        /* MaxReadSize / MaxWriteSize */
void smb_svc_later(smb_slot_t *sl);                  /* 独占の間で続きを始められなかった: 次の step で smb2_resume(sl) する */
/* 枠の要求を、プロトコルのコアでない所で動かしているか */
static inline int smb_away(const smb_slot_t *sl) { return sl->hm == 0u; }
void smb_svc_running(smb_slot_t *sl);        /* プロトコルのコアで続きを動かしている間の印(段階 29.6c)*/
void smb_svc_running_end(smb_slot_t *sl);

/* smb_svc.c → smb2.c */
/* 要求を処理する。戻り値 = SMB_PENDING / SMB_CLOSE / 0(答えない)/ 1(rep_off / rep_len に応答を作った)*/
uint32_t smb2_process(smb_slot_t *sl);
uint32_t smb2_home(smb_slot_t *sl);          /* 渡された要求(SMB_MOVE)を、プロトコルのコアで続ける。戻り値は smb2_process と同じ */
void smb2_slot_end(smb_slot_t *sl);          /* 枠を空ける前に */
void smb2_slot_lost(smb_slot_t *sl);         /* 止まったコアの枠: やり直しの途中だった待つ要求を捨てる */
void smb2_cmem(void *cmem, uint32_t nslots); /* 枠ごとの表(kcmem.h の cmem_t *)*/
void smb2_conn_open(uint32_t ci, uint32_t gen);
void smb2_conn_gone(uint32_t ci, uint32_t gen);

/* smb2.c ↔ smb2_file.c(ファイルの操作)。戻り値 SMB2_DONE / SMB2_ASYNC。ASYNC なら sl->r.cont を置いて
 * FS へ出し、完了で smb2_resume(sl) を呼ぶ */
#define SMB2_DONE  0
#define SMB2_ASYNC 1
#define SMB2_MOVE  3   /* ここでは進められない: プロトコルのコアで、いまの要求(か続き)を始めからやり直す。外から見える変更をする前に返すこと */
static inline int smb_want(smb_slot_t *sl, uint32_t w) { sl->want = (uint8_t)w; return SMB2_MOVE; }
void smb_st_sum(void *out, const void *in, size_t one);   /* コアごとの統計(uint64_t の並び)の合計 */
void smb2_file_notify_parked(uint32_t oi, uint32_t ogen);
void smb2_file_leave(void);   /* このコアが持っているファイルの区画のロックを放す(要求 1 つを進め終えたとき)*/
#define SMB2_PARK  2   /* 待ちに回す(sl->r.park_* を置いてから返す。中間応答 STATUS_PENDING を送り、枠を放す)*/
int  smb2_file_dispatch(smb_slot_t *sl, uint16_t cmd);
/* 待ちの表からのやり直し(sl->r.ai != 0)。戻り値は smb2_file_dispatch と同じ(SMB2_PARK = まだ待つ)*/
int  smb2_file_rerun(smb_slot_t *sl, uint16_t cmd);

/* ---- 待つ要求(smb2.c)----
 * 待ちに回した要求は写しを待ちの表に置き、起こされたら(smb2_async_wake)空いた枠でやり直す。
 * 取り消し(CANCEL)・閉じる・ツリー / セッションの終わりは final を置いて起こす(やり直さずにその状態で答える)*/
enum { AW_NONE = 0, AW_LOCK = 1, AW_NOTIFY = 2, AW_OPEN = 3 };
/* 待つ要求の数: 1,024 台の客がそれぞれ CHANGE_NOTIFY やロック・リースの待ちを持てる数(1 個約 2.3 KiB。
 * 段階 10、PLAN.md 7.1 の区切り D。AsyncId の下 12 ビットに番号 + 1 を入れるので 4,095 未満)*/
#define SMB_ASYNCS     2048u
#define SMB_ASYNC_REQ  2048u
/* kind の待ちのうち、oi / ogen が合う(oi = ~0 なら全部)ものを起こす。final = 0 ならやり直す、そうでなければその状態で答える */
void smb2_async_wake(int kind, uint32_t oi, uint32_t ogen, uint32_t final);
/* park_key が合うものを起こす(リースの破りの待ち)*/
void smb2_async_wake_key(int kind, uint64_t key, uint32_t final);
/* セッション / ツリーで(ti = ~0 ならセッションの全部)*/
void smb2_async_cancel_tree(uint32_t si, uint32_t ti, uint32_t final);
/* 期限を過ぎた待ちを起こす(運び手が時々呼ぶ)*/
void smb2_async_tick(void);
/* 送るものがあるか(やり直す要求 / ブレークの知らせ)、あれば作る。戻り値は smb2_process と同じ(0 = 何も無い)*/
int  smb2_async_ready(uint32_t ci, uint32_t gen);
void smb2_conn_debug(uint32_t ci, uint32_t gen);
uint32_t smb2_async_run(smb_slot_t *sl);
/* ブレークの知らせを並べる(ci / gen = 送る接続、si = 暗号に使うセッション、body = 体)。-1 = 表が一杯 */
int  smb2_notice_push(uint32_t ci, uint32_t gen, uint32_t si, const uint8_t *body, uint32_t len);
/* 開いたもののセッションの接続(ブレークの知らせを送る先)。-1 = 無い */
int  smb2_sess_conn(uint32_t si, uint32_t *ci, uint32_t *gen, uint8_t guid[16]);
/* ClientGuid の最も古い接続の有効なセッション(リースのブレークを送る先)。-1 = 無い */
int  smb2_guid_sess(const uint8_t guid[16], uint32_t *si);
/* セッション si で、CreateGuid が g の CREATE が待っているか(self_ai = 自分の待ちの番号 + 1 は除く)*/
int  smb2_async_cguid_pending(uint32_t si, const uint8_t g[16], uint32_t self_ai);
void smb2_resume(smb_slot_t *sl);
/* いまの要求のツリーの共有(0 = ある。ipc = IPC$)と、セッションの利用者 */
uint32_t smb2_req_share_gen(smb_slot_t *sl);        /* いまの要求の共有の「足した回」*/
int  smb2_req_ro(smb_slot_t *sl);                   /* 1 = 読み出し専用の共有(段階 17.2)*/
int  smb2_req_share(smb_slot_t *sl, vfs_fs_t *fs, vfs_fh_t *root, int *ipc, uint64_t *volid);
void smb2_req_cred(smb_slot_t *sl, vfs_cred_t *c);

/* ---- セキュリティ記述子(smb2_sec.c。段階 9、D7)---- */
#define SMB_SEC_ALL 0x001F01FFu   /* FILE_ALL_ACCESS */
typedef struct { uint8_t has_owner, has_group, has_dacl; uint32_t uid, gid, n; } smb_sd_in_t;
/* ACL を持たないファイルの mode から DACL を(最大 5 個)*/
uint32_t smb_sec_from_mode(const vfs_attr_t *a, vfs_ace_t *out);
/* 呼んだ人に許すもの(ACL + 持ち主の暗黙の権利 + READ_ATTRIBUTES / SYNCHRONIZE)*/
uint32_t smb_sec_access(const vfs_ace_t *a, uint32_t n, const vfs_cred_t *c, const vfs_attr_t *at);
/* 自己相対のセキュリティ記述子を作る。返り値 = 要る長さ(cap より大きければ書かない)*/
uint32_t smb_sd_build(uint8_t *out, uint32_t cap, uint32_t secinfo, const vfs_attr_t *at, const vfs_ace_t *a, uint32_t n);
/* 置くセキュリティ記述子を読む(DACL は out へ最大 cap 個)。返り値 ST_* */
uint32_t smb_sd_parse(const uint8_t *sd, uint32_t len, uint32_t secinfo, const vfs_attr_t *at, vfs_ace_t *out, uint32_t cap,
                      smb_sd_in_t *r);
/* smb_sd_parse の secinfo に足す: 変換できない持ち主 / グループを断らずに飛ばす(作るときの SecD。SD そのものは別に持つ)*/
#define SMB_SD_LENIENT 0x100u
/* SD そのものを持つ(拡張属性に置く分。smb2_sec.c の終わりの説明)*/
uint32_t smb_sd_parts(const uint8_t *sd, uint32_t len);
/* src[i](0 = 持ち主、1 = グループ、2 = DACL)の SD からその部分を取って 1 つの SD に組む(NULL の部分は入れない。
 * DACL の SD の DACL の位置が 0 なら NULL DACL)。返り値 = 要る長さ(cap より大きければ書かない)、読めなければ 0 */
uint32_t smb_sd_compose(uint8_t *out, uint32_t cap, const uint8_t *const src[3], const uint32_t slen[3]);
/* 受けた SD の parts の部分を持つ形にそろえる(DACL は許す / 拒むの ACE だけ、GENERIC_* は展開、旗は継承と INHERITED だけ)。
 * 返り値 = 長さ、入らない / 読めなければ 0 */
uint32_t smb_sd_norm(const uint8_t *sd, uint32_t len, uint32_t parts, uint8_t *out, uint32_t cap);
/* FS の権限(uid・gid・mode・ACL)のハッシュ。置いた SD がいまの FS の権限と合うかを見る */
uint64_t smb_sd_hash(const vfs_attr_t *a, const vfs_ace_t *acl, uint32_t n);
/* セッション / ツリーが消える: その上の開いたものを閉じる(ti = ~0 ならセッションの全部)。det = 1 なら durable な開いたものは切れた
 * 形で残す(接続の切れ・LOGOFF・繋ぎ直し)*/
void smb2_file_drop(uint32_t si, uint32_t ti, int det);
/* 多くの開いたものの片付けを step に分けて進める(段階 15.3)。reaping が 0 でない間は、ほかの要求を進めないこと */
void smb2_file_reap(uint64_t t0);
uint32_t smb2_file_reaping(void);
void smb2_file_reap_all(void);   /* 印の付いたものをその場で全部閉じる(IP を返すとき)*/
/* 切れた durable の期限を見る(運び手が step ごとに)*/
void smb2_file_tick(void);
void smb2_file_show(void);
void smb2_file_init(void);

/* ---- 応答を書く小物 ---- */
static inline uint8_t *smb_rh(smb_slot_t *sl) { return sl->rep + SMB_REP_BODY + sl->r.out_off; }
static inline uint8_t *smb_rb(smb_slot_t *sl) { return sl->rp + SMB_REP_BODY + sl->r.out_off + SMB_HDR; }
static inline uint32_t smb_rcap(smb_slot_t *sl) { return sl->rep_cap - sl->r.out_off - SMB_HDR; }
static inline void smb_set_blen(smb_slot_t *sl, uint32_t n) { sl->r.out_len = sl->r.out_off + SMB_HDR + n; }
static inline const uint8_t *smb_qh(smb_slot_t *sl) { return sl->msg + sl->r.in_off; }
static inline const uint8_t *smb_qb(smb_slot_t *sl) { return sl->msg + sl->r.in_off + SMB_HDR; }
static inline uint32_t smb_qblen(smb_slot_t *sl) { return sl->r.in_len - SMB_HDR; }
static inline int smb_in_range(smb_slot_t *sl, uint32_t off, uint32_t len)
{
    return off >= SMB_HDR && off <= sl->r.in_len && len <= sl->r.in_len - off;
}
/* 誤りの応答(ERROR の体 9 バイト)*/
static inline int smb_err(smb_slot_t *sl, uint32_t st)
{
    uint8_t *b = smb_rb(sl);
    for (unsigned i = 0; i < 9u; i++) b[i] = 0;
    b[0] = 9;
    smb_set_blen(sl, 9);
    sl->r.status = st;
    return SMB2_DONE;
}

/* ---- 状態(NTSTATUS、MS-ERREF 2.3)---- */
#define ST_SUCCESS                     0x00000000u
#define ST_PENDING                     0x00000103u
#define ST_NOTIFY_CLEANUP              0x0000010Bu
#define ST_NOTIFY_ENUM_DIR             0x0000010Cu
#define ST_CANCELLED                   0xC0000120u
#define ST_FILE_LOCK_CONFLICT          0xC0000054u
#define ST_LOCK_NOT_GRANTED            0xC0000055u
#define ST_RANGE_NOT_LOCKED            0xC000007Eu
#define ST_INVALID_LOCK_RANGE          0xC00001A1u
#define ST_INVALID_OPLOCK_PROTOCOL     0xC00000E3u
#define ST_INVALID_DEVICE_STATE        0xC0000184u
#define ST_UNSUCCESSFUL                0xC0000001u
#define ST_DUPLICATE_OBJECTID          0xC000022Au
#define ST_FILE_NOT_AVAILABLE          0xC0000467u
#define ST_REQUEST_OUT_OF_SEQUENCE     0xC000042Au
#define ST_INTERNAL_ERROR              0xC00000E5u
#define ST_BAD_IMPERSONATION_LEVEL     0xC00000A5u
#define ST_BUFFER_OVERFLOW             0x80000005u
#define ST_NO_MORE_FILES               0x80000006u
#define ST_INVALID_INFO_CLASS          0xC0000003u
#define ST_INFO_LENGTH_MISMATCH        0xC0000004u
#define ST_INVALID_HANDLE              0xC0000008u
#define ST_INVALID_PARAMETER           0xC000000Du
#define ST_NO_SUCH_FILE                0xC000000Fu
#define ST_INVALID_DEVICE_REQUEST      0xC0000010u
#define ST_END_OF_FILE                 0xC0000011u
#define ST_MORE_PROCESSING_REQUIRED    0xC0000016u
#define ST_ACCESS_DENIED               0xC0000022u
#define ST_INVALID_OWNER               0xC000005Au
#define ST_INVALID_PRIMARY_GROUP       0xC000005Bu
#define ST_BUFFER_TOO_SMALL            0xC0000023u
#define ST_OBJECT_NAME_INVALID         0xC0000033u
#define ST_OBJECT_NAME_NOT_FOUND       0xC0000034u
#define ST_OBJECT_NAME_COLLISION       0xC0000035u
#define ST_OBJECT_PATH_NOT_FOUND       0xC000003Au
#define ST_OBJECT_PATH_SYNTAX_BAD      0xC000003Bu
#define ST_SHARING_VIOLATION           0xC0000043u
#define ST_DELETE_PENDING              0xC0000056u
#define ST_LOGON_FAILURE               0xC000006Du
#define ST_DISK_FULL                   0xC000007Fu
#define ST_INSUFFICIENT_RESOURCES      0xC000009Au
#define ST_MEDIA_WRITE_PROTECTED       0xC00000A2u
#define ST_FILE_IS_A_DIRECTORY         0xC00000BAu
#define ST_NOT_SUPPORTED               0xC00000BBu
#define ST_NETWORK_NAME_DELETED        0xC00000C9u
#define ST_BAD_NETWORK_NAME            0xC00000CCu
#define ST_REQUEST_NOT_ACCEPTED        0xC00000D0u
#define ST_NOT_SAME_DEVICE             0xC00000D4u
#define ST_DIRECTORY_NOT_EMPTY         0xC0000101u
#define ST_NOT_A_DIRECTORY             0xC0000103u
#define ST_NAME_TOO_LONG               0xC0000106u
#define ST_CANNOT_DELETE               0xC0000121u
#define ST_FILE_CLOSED                 0xC0000128u
#define ST_FS_DRIVER_REQUIRED          0xC000019Cu
#define ST_IO_DEVICE_ERROR             0xC0000185u
#define ST_USER_SESSION_DELETED        0xC0000203u
#define ST_NETWORK_SESSION_EXPIRED     0xC000035Cu
#define ST_TOO_MANY_LINKS              0xC0000265u
#define ST_NOT_A_REPARSE_POINT         0xC0000275u
#define ST_DEVICE_BUSY                 0x80000011u
#define ST_NO_PREAUTH_OVERLAP          0xC05D0000u

/* ---- 認証: SPNEGO の中の NTLMSSP と Kerberos(smb2_ntlm.c)---- */
enum { SMB_MECH_NONE = 0, SMB_MECH_NTLM = 1, SMB_MECH_KRB5 = 2, SMB_MECH_MSKRB5 = 3 };
typedef struct {
    int      state;            /* 0 = NEGOTIATE を待つ、1 = AUTHENTICATE を待つ、2 = 済み */
    uint8_t  mech;             /* 通った方式(SMB_MECH_*)*/
    uint8_t  first_mech;       /* 客の mechTypes の先頭(SMB_MECH_*。知らないものは NONE)*/
    uint8_t  spnego;           /* SPNEGO で包まれて来た(同じ形で答える)*/
    uint8_t  mic_sent;         /* 客が mechListMIC を送った */
    uint8_t  anonymous;        /* 名前の無い客(null セッション)*/
    uint8_t  first_mech_ntlm;  /* 客の mechTypes の先頭が NTLMSSP */
    uint32_t flags;            /* 決めた NegotiateFlags */
    uint8_t  chal[8];
    uint8_t  key[32];          /* セッション鍵: NTLM は ExportedSessionKey(16)、Kerberos はサブキーかチケットの鍵(16 / 32)*/
    uint32_t keylen;
    uint32_t uid, gid;
    char     user[64];
    uint8_t  neg[256];         /* NEGOTIATE_MESSAGE(MIC の計算に使う)*/
    uint32_t neg_len;
    uint8_t  chm[512];         /* CHALLENGE_MESSAGE */
    uint32_t chm_len;
    uint8_t  mechs[128];       /* 客の mechTypes(DER。mechListMIC の計算に使う)*/
    uint32_t mechs_len;
    int64_t  endtime;          /* Kerberos: チケットの終わり(1970 年からの秒)。セッションの期限にする。NTLM は 0(期限なし)*/
    int      pre_krb;          /* 呼ぶ間だけ: 準備で検証を済ませた Kerberos の文脈(番号 + 1。0 = 無い)*/
} smb_ntlm_t;

/* 戻り値: 0 = 済み(成功)、1 = 続きがある(MORE_PROCESSING_REQUIRED)、負 = 失敗(-1 = LOGON_FAILURE、
 * -2 = INVALID_PARAMETER)。out に答えのセキュリティの塊 */
int  smb_ntlm_step(smb_ntlm_t *n, const uint8_t *in, uint32_t inlen, uint8_t *out, uint32_t cap, uint32_t *outlen);
/* NEGOTIATE の応答に入れる SPNEGO の NegTokenInit(mechTypes = keytab があれば MS の krb5・krb5・NTLMSSP、無ければ NTLMSSP)*/
uint32_t smb_ntlm_neg_token(uint8_t *out, uint32_t cap);
/* SESSION_SETUP のセキュリティの塊が、先頭の mech が krb5 の NegTokenInit で GSS の初めの塊を持つなら、その中の AP-REQ を返す(0)。
 * keytab が無ければ -1(準備で検証を進めるため。smb2_prep_begin)*/
int smb_krb5_apreq(const uint8_t *sec, uint32_t len, const uint8_t **req, uint32_t *rl);
void smb_ntlm_show(void);

/* ---- 小物 ---- */
uint64_t smb_filetime(uint64_t unix_ns);
uint64_t smb_now_filetime(void);
/* UTF-16LE → UTF-8(0 で終える)。戻り値 = バイト数、-1 = 入らない / 壊れている */
int smb_utf16_to_utf8(const uint8_t *in, uint32_t inlen, char *out, uint32_t cap);
/* UTF-8 → UTF-16LE。戻り値 = バイト数、-1 = 入らない / 壊れている */
int smb_utf8_to_utf16(const char *in, uint8_t *out, uint32_t cap);

#endif /* SMB_INT_H */
