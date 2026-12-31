#ifndef RPC_H
#define RPC_H
/*=================================================================
 * ONC RPC v2(RFC 5531)のサーバ側の芯。トランスポート(TCP / UDP)を知らない。
 *
 *   rpc_process(): 1 つの RPC のメッセージ(記録)を受け、呼び出しを読んで、登録したプログラムへ渡し、
 *                  応答を書く。拒否の形はここで全部決める:
 *     - msg_type が CALL でない                 -> 応答しない(捨てる)
 *     - 頭が途中で切れている(xid すら無い)     -> 応答しない
 *     - rpcvers != 2                            -> MSG_DENIED / RPC_MISMATCH(low = high = 2)
 *     - 資格(cred)/ 検証子(verf)が壊れている -> MSG_DENIED / AUTH_ERROR / AUTH_BADCRED / AUTH_BADVERF
 *     - 知らない資格の種類                     -> MSG_DENIED / AUTH_ERROR / AUTH_BADCRED
 *     - プログラムが無い                        -> PROG_UNAVAIL
 *     - 版が範囲の外                            -> PROG_MISMATCH(low / high)
 *     - 手続きが無い                            -> PROC_UNAVAIL
 *     - 引数が読めない                          -> GARBAGE_ARGS
 *     - 手続きの中の失敗                        -> SYSTEM_ERR
 *   資格は AUTH_NONE と AUTH_SYS(RFC 5531 付録 A)。AUTH_SYS は gids 16 個まで、machinename 255 文字まで、
 *   本体の長さと中身が合うことまで見る。検証子は AUTH_NONE だけ受ける(長さ 0〜400)。
 *
 * freestanding(klib / osal だけ)。1 回の rpc_process() は短い(手続きの中で待たない。段階 3 から
 * FS の非同期の待ちが入るので、そのとき「後で応答する」形を足す)。
 * ===============================================================*/
#include <stdint.h>
#include "xdr.h"
#include "netaddr.h"
#include "rpc_gss.h"
#include "osal.h"

#define RPC_VERS 2u

enum { RPC_CALL = 0, RPC_REPLY = 1 };
enum { RPC_MSG_ACCEPTED = 0, RPC_MSG_DENIED = 1 };
enum {
    RPC_SUCCESS = 0, RPC_PROG_UNAVAIL = 1, RPC_PROG_MISMATCH = 2, RPC_PROC_UNAVAIL = 3,
    RPC_GARBAGE_ARGS = 4, RPC_SYSTEM_ERR = 5,
};
enum { RPC_RPC_MISMATCH = 0, RPC_AUTH_ERROR = 1 };
enum {
    RPC_AUTH_OK = 0, RPC_AUTH_BADCRED = 1, RPC_AUTH_REJECTEDCRED = 2, RPC_AUTH_BADVERF = 3,
    RPC_AUTH_REJECTEDVERF = 4, RPC_AUTH_TOOWEAK = 5,
};
enum { RPC_AUTH_NONE = 0, RPC_AUTH_SYS = 1, RPC_AUTH_TLS = 7 };   /* AUTH_TLS: RFC 9289 の STARTTLS の問い合わせ(段階 8)*/

#define RPC_AUTH_BODY_MAX   400u
#define RPC_AUTH_SYS_NAME_MAX 255u
#define RPC_AUTH_SYS_GIDS   16u

typedef struct {
    uint32_t flavor;          /* RPC_AUTH_NONE / RPC_AUTH_SYS */
    uint32_t stamp;
    char     machine[RPC_AUTH_SYS_NAME_MAX + 1u];
    uint32_t uid, gid;
    uint32_t ngids;
    uint32_t gids[RPC_AUTH_SYS_GIDS];
    uint8_t  gss_svc;         /* RPCSEC_GSS(段階 14.3): 1 = krb5、2 = krb5i、3 = krb5p。uid / gid は身元の表から。machine に客の名前 */
} rpc_cred_t;
/* 資格の守りの強さを擬似の flavor で(SECINFO・エクスポートの sec=): AUTH_SYS = 1、krb5 = 390003、krb5i = 390004、krb5p = 390005 */
#define RPC_PSEUDO_KRB5 390003u
static inline uint32_t rpc_cred_pseudo(const rpc_cred_t *c)
{
    return c->flavor == RPC_AUTH_GSS ? RPC_PSEUDO_KRB5 + c->gss_svc - 1u : c->flavor;
}
/* uid / gid を持つ資格か(AUTH_SYS と RPCSEC_GSS)*/
static inline int rpc_cred_ids(const rpc_cred_t *c) { return c->flavor == RPC_AUTH_SYS || c->flavor == RPC_AUTH_GSS; }

enum { RPC_XPRT_TCP = 6, RPC_XPRT_UDP = 17 };

struct rpc_call;

/* 1 つの呼び出しの文脈(手続きへ渡す) */
typedef struct {
    uint32_t   xid;
    uint32_t   prog, vers, proc;
    rpc_cred_t cred;
    uint8_t    xprt;          /* RPC_XPRT_TCP / RPC_XPRT_UDP */
    netaddr_t  local;         /* 受けた自分のアドレス(rpcbind の uaddr に使う) */
    uint16_t   local_port;
    netaddr_t  remote;
    uint16_t   remote_port;
    struct rpc_call *call;    /* 後で答えられる呼び出し(TCP)。NULL = その場で答える(UDP)*/
    uint64_t   conn_id;       /* 受けた接続(TCP。0 = 無い)。back channel で呼び返すのに使う(段階 5、rpc_svc_conn_call)*/
    /* RPC-with-TLS(段階 8、RFC 9289)*/
    uint8_t    tls_capable;   /* トランスポートが TLS へ切り替えられる(TCP、証明書がある、まだ TLS でない)*/
    uint8_t    tls;           /* この呼び出しは TLS の上で来た */
    uint8_t    starttls;      /* rpc_process が STARTTLS を答えた(トランスポートはこの応答の後で TLS へ切り替える)*/
    uint8_t    close_conn;    /* 答えずに捨てた: トランスポートは接続を閉じる(RPCSEC_GSS の窓。段階 14.3)*/
} rpc_ctx_t;

/* 手続きの戻り値: RPC_SUCCESS(res に結果を書いた)/ RPC_PROC_UNAVAIL / RPC_GARBAGE_ARGS / RPC_SYSTEM_ERR /
 * RPC_ASYNC(後で答える。ctx->call があるときだけ。結果は ctx->call->enc に書いて rpc_call_finish() を呼ぶ)*/
#define RPC_ASYNC 100
/* 段階 29.5b: 「この呼び出しはプロトコルのコアで動かしてほしい」。any_core のプログラムが、call->away のときだけ返せる(操作を出す前に)。
 * 呼び出しは引数の頭から、プロトコルのコアでもう一度手続きに渡される */
#define RPC_HOME 101
/* 段階 29.5c: 途中まで進めたものを、プロトコルのコアで続ける(call->home_fn を入れておく)。call->away のときだけ */
#define RPC_MOVE 102
enum { RPC_AWAY = 1, RPC_AT_HOME = 2 };   /* rpc_call_t の away */
#define RPC_REPLY_PENDING 0xFFFFFFFFu   /* rpc_process() の戻り値: 後で答える */
#define RPC_CALL_PROC_BYTES 4096u

/* 後で答えられる呼び出し(トランスポートが用意する。答え終わるまで中身を持つ)*/
typedef struct rpc_call {
    rpc_ctx_t  ctx;
    xdr_enc_t  enc;          /* 応答(SUCCESS の頭の後ろへ結果を書く)*/
    uint32_t   head;
    uint8_t   *out;
    uint32_t   cap;
    uint8_t   *scratch;      /* 手続きが使ってよい作業の場所(READDIR など)*/
    uint32_t   scratch_cap;
    void     (*on_done)(struct rpc_call *c, uint32_t reply_len);   /* 0 = 答えない */
    /* 応答の置き場を need バイト(enc の頭から)に広げる(段階 10、大きい READ)。トランスポートが用意する(NULL = 広げられない)。
     * 書いた分(enc.len)を写し、enc / out / cap を向け直す。0 = できた、-1 = できない */
    int      (*grow)(struct rpc_call *c, uint32_t need);
    void      *owner;
    /* RPCSEC_GSS(段階 14.3): 区切る仕事(本体の確かめ・解き・包み、INIT の検証)。queue_work はトランスポートが用意する
     * (仕事を並べ、step で rpc_call_work を呼ぶ。NULL = その場で全部)。prog = 手続きへ回すプログラム */
    rpc_gss_req_t gss;
    const void *prog;
    void     (*queue_work)(struct rpc_call *c);
    /* 段階 29.5b: 接続のコアとプロトコルのコアの間の受け渡し。away: 0 = 手続きはこのコアで動かす、RPC_AWAY = プロトコルのコアでない
     * コアで受けた(any_core でない手続きは渡す)、RPC_AT_HOME = 渡されてプロトコルのコアにある。hand = 渡す、back = 返す */
    uint8_t    away;
    int        fin_st;
    xdr_dec_t  args;
    const void *hprog;
    void     (*home_fn)(struct rpc_call *c);   /* RPC_MOVE: プロトコルのコアで呼ぶ(NULL = 手続きを始めから)*/
    void     (*lost)(struct rpc_call *c);      /* 接続のコアが止まり、終わらないまま捨てる(引き継いだコアで。段階 29.5c)*/
    void     (*hand)(struct rpc_call *c);
    void     (*back)(struct rpc_call *c);
    uint64_t   proc_align;
    uint8_t    proc[RPC_CALL_PROC_BYTES];   /* 手続き(NFS など)の状態 */
} rpc_call_t;

/* RPC_ASYNC で受けた呼び出しを答える。st = RPC_SUCCESS(c->enc に結果)/ RPC_SYSTEM_ERR など */
void rpc_call_finish(rpc_call_t *c, int st);
/* 並べた仕事を進める(トランスポートの step から。t0 からの時間が budget_us を超えたら戻る。budget_us 0 = 全部)。
 * 1 = 続きがある(並べたまま)、0 = 抜けた(答えた / 手続きが後で答える)。 */
int  rpc_call_work(rpc_call_t *c, uint64_t t0, uint32_t budget_us);
/* 手続きへ渡す(段階 29.5b)。プロトコルのコアで動かすものは並びへ渡し、RPC_ASYNC を返す */
struct rpc_program;
int  rpc_run(const struct rpc_program *p, rpc_ctx_t *ctx, xdr_dec_t *args, xdr_enc_t *res);
/* 後で答える手続きの途中から、プロトコルのコアで fn を続ける(この後 c に触らない。段階 29.5c)*/
void rpc_call_move(rpc_call_t *c, void (*fn)(rpc_call_t *c));
void rpc_call_run_home(rpc_call_t *c);   /* プロトコルのコアで: 渡された手続きを動かす */
void rpc_call_returned(rpc_call_t *c);   /* 接続のコアで: 返ってきた呼び出しを答える */
/* 枠を返す前に(GSS の文脈の参照と検証の文脈を返す)*/
void rpc_call_release(rpc_call_t *c);
/* 応答の置き場を need バイトまで広げる(既に足りれば 0)。-1 = 広げられない(呼び出し側は短く答える)*/
int  rpc_call_grow(rpc_call_t *c, uint32_t need);
typedef int (*rpc_dispatch_fn)(rpc_ctx_t *ctx, xdr_dec_t *args, xdr_enc_t *res);

typedef struct rpc_program {
    uint32_t        prog;
    uint32_t        vers_lo, vers_hi;
    const char     *name;
    rpc_dispatch_fn dispatch;
    uint32_t        vers_skip;   /* 範囲の中で受けない版のビット(1u << 版)。PROG_MISMATCH(lo, hi)で答える(NLM の版 2)*/
    uint8_t         any_core;    /* 1 = 手続きをどのコアでも動かせる(段階 29.5b。NFSv3)*/
} rpc_program_t;

#define RPC_MAX_PROGRAMS 16u

/* プログラムを登録する(起動時)。0 = 成功。同じ prog を 2 度は登録できない。 */
int  rpc_register(const rpc_program_t *p);
const rpc_program_t *rpc_find_program(uint32_t prog);
void rpc_unregister_all(void);   /* 試験用 */

/* msg[0..len) を処理し、応答を out[0..cap) に書く。戻り値 = 応答の長さ、0 = 応答しない、RPC_REPLY_PENDING = 後で
 * (ctx->call の on_done で長さを知らせる)。 */
uint32_t rpc_process(const uint8_t *msg, uint32_t len, rpc_ctx_t *ctx, uint8_t *out, uint32_t cap);
/* 2 片の記録(区切り O): [0, split) が msg、[split, len) が msg2(受信のリングの先頭)。scr = またぐ値を集める置き場 */
uint32_t rpc_process_split(const uint8_t *msg, uint32_t split, uint32_t len, const uint8_t *msg2, uint8_t *scr, uint32_t scr_cap,
                           rpc_ctx_t *ctx, uint8_t *out, uint32_t cap);

/* RPCSEC_GSS(rpc_gss.c)と rpc.c の間の口 */
#define RPC_GSS_GO_ON 0xFFFFFFFEu   /* rpc_gss_start: none の service。ふつうに手続きへ回す */
void rpc_put_accepted(xdr_enc_t *e, uint32_t xid, uint32_t stat, const rpc_gss_req_t *g);
int  rpc_gss_cred(rpc_ctx_t *ctx, const uint8_t *msg, uint32_t hdr_end, const uint8_t *cb, uint32_t cl,
                  uint32_t vfl, const uint8_t *vb, uint32_t vl, uint32_t *why);
void rpc_gss_put_verf(xdr_enc_t *e, const rpc_gss_req_t *g);
uint32_t rpc_gss_start(rpc_ctx_t *ctx, const void *prog, xdr_dec_t *args, uint8_t *out, uint32_t cap);
int  rpc_gss_finish(rpc_call_t *c, int st);

/* 統計(`rpc stat`)。どれも「その形で答えた / 捨てた」回数。 */
typedef struct {
    uint32_t calls, dropped_not_call, dropped_short;
    uint32_t rpc_mismatch, auth_badcred, auth_badverf;
    uint32_t prog_unavail, prog_mismatch, proc_unavail, garbage_args, system_err, success;
    uint32_t reply_too_big;
    uint32_t starttls;        /* AUTH_TLS の問い合わせに STARTTLS で答えた(段階 8)*/
    uint32_t gss_denied, gss_drop;   /* RPCSEC_GSS で断った / 窓で捨てた(段階 14.3)*/
} __attribute__((aligned(64))) rpc_stat_t;
extern rpc_stat_t g_rpc_stats[SMP_MAX_CORES];   /* コアごと(段階 29.5b)*/
#define g_rpc_stat (g_rpc_stats[smp_core_index()])
void rpc_stat_sum(rpc_stat_t *t);

#endif /* RPC_H */
