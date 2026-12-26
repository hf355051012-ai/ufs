#ifndef RPC_GSS_H
#define RPC_GSS_H
/*=================================================================
 * RPCSEC_GSS(RFC 2203)の サーバ側。GSS の方式は krb5 だけ(RFC 4121、krb5_gss.c)。段階 14.3。
 *
 * 資格(flavor 6)の本体: version(1)| gss_proc | seq_num | service | handle<>
 *   INIT(1)/ CONTINUE_INIT(2): NULL の手続きで、引数は GSS の初めの塊(AP-REQ)。検証は区切って進める(rpc_call_work)。
 *        答えは rpc_gss_init_res { handle, major, minor, seq_window, token(AP-REP)}、検証子は seq_window の MIC。
 *   DATA(0): 検証子はヘッダ(xid から資格の終わりまで)の MIC。通番は窓(65536)で見て、窓より古いもの・見たものは答えずに捨て、
 *        接続を閉じる(NFSv4 の客は接続が切れるまで送り直さない)。窓は INIT の答えで客に知らせ、客はそれより古い通番を送らない。
 *        nconnect で 1 つの文脈を何本もの接続で使うと、接続ごとの遅れ(大きい記録の置き場の待ちなど)で着く順が
 *        128 より大きくずれる(4 本のうち 1 本のコアが重い・客の再送の時間切れで 1 本が止まる間にほかが進む。測ると 4 万を超えた)
 *        ので、knfsd の 128 より広くした。閉じるとつなぎ直す間にほかの接続がさらに進み、閉じることが続く。
 *        service: none(1)= 引数そのまま、integrity(2)= { seq | 引数, MIC }、privacy(3)= Wrap(seq | 引数)。
 *        応答の検証子は seq_num の MIC、結果も同じ形で包む。本体の確かめ・解き・包みは区切って進める(1 step 50 us)。
 *   DESTROY(3): 文脈を消す。
 * 断り方: 文脈が無い・ヘッダの MIC が合わない → AUTH_ERROR / RPCSEC_GSS_CREDPROBLEM、期限切れ → RPCSEC_GSS_CTXPROBLEM
 * (Linux の svcauth_gss と同じ)。
 * 身元: 客の名前 "利用者@REALM"(REALM がサービスと同じ)の利用者の部分で、rpc_gss_user_add の表を引く。表に無い名前
 * (計算機の資格 nfs/... host/... を含む)は nobody(65534)。
 * ===============================================================*/
#include <stdint.h>
#include "krb5.h"

#define RPC_AUTH_GSS            6u
#define RPCSEC_GSS_CREDPROBLEM  13u
#define RPCSEC_GSS_CTXPROBLEM   14u
enum { RPC_GSS_DATA = 0, RPC_GSS_INIT = 1, RPC_GSS_CONTINUE_INIT = 2, RPC_GSS_DESTROY = 3 };
enum { RPC_GSS_SVC_NONE = 1, RPC_GSS_SVC_INTEG = 2, RPC_GSS_SVC_PRIV = 3 };
#define RPC_GSS_WINDOW          65536u  /* 2 の冪(通番の印は輪にして持つ)*/
#define RPC_GSS_MAXSEQ          0x80000000u
#define RPC_GSS_CTXS            256u
#define RPC_GSS_USERS           32u
#define RPC_GSS_TAIL            64u      /* 結果の後ろに空ける場所(MIC / Wrap の尻尾)*/

/* 1 つの呼び出しの GSS の状態(rpc_call_t の中)*/
typedef struct {
    uint8_t  svc;            /* 0 = GSS でない。1 / 2 / 3 */
    uint8_t  phase;          /* rpc_gss.c の G_* */
    uint8_t  gproc;          /* gss_proc */
    uint8_t  verf_len;
    uint8_t  begun;          /* G_IN の確かめ / 解きを始めた */
    uint32_t cx;             /* 文脈の番号 */
    uint32_t seq;
    int      ap;             /* INIT: krb5_ap の番号 + 1 */
    uint32_t ap_wait;        /* step の頭に来なかった回数 */
    int      fin_st;         /* 処理の中で答えが出た(rpc_call_finish が処理の中で呼ばれた)*/
    uint8_t  verf[64];       /* 応答の検証子(seq の MIC)*/
    uint8_t *body;           /* integ: databody_integ / priv: Wrap のトークン(要求の置き場の中)*/
    uint32_t blen;
    const uint8_t *ck;
    uint32_t cklen;
    uint32_t off;            /* 区切った仕事の進み */
    uint32_t res_off;        /* 応答の中で包む中身(seq | 結果)の始まり */
    uint32_t tok_off;        /* 応答の中の Wrap のトークンの始まり */
    uint32_t wlen;           /* 応答の全体の長さ(Wrap の後)*/
    krb5_stream_t st;
    crypto_hmac_ctx_t h;
} rpc_gss_req_t;

/* 身元の表(NFS の GSS の客): 名前(@ の前)→ uid / gid / 補助のグループ。グループの名前 → gid(NFSv4 の owner_group)。 */
int  rpc_gss_user_add(const char *name, uint32_t uid, uint32_t gid, uint32_t ngids, const uint32_t *gids);
int  rpc_gss_group_add(const char *name, uint32_t gid);
void rpc_gss_users_clear(void);
/* NFSv4 の owner / owner_group の文字列("名前@ドメイン" か "名前")から。0 = 見つかった */
int  rpc_gss_name_to_uid(const char *s, uint32_t len, uint32_t *uid);
int  rpc_gss_name_to_gid(const char *s, uint32_t len, uint32_t *gid);
void rpc_gss_show(void);
void rpc_gss_stat_clear(void);
/* 文脈を全部捨てる(試験用・ufs の再起動の模擬)。戻り値 = 捨てた数 */
uint32_t rpc_gss_drop_all(void);
/* 試験用(段階 15.1): 通番の窓を n に狭める(0 = 既定に戻す)。後から作る文脈の客に知らせる値も変わる。戻り値 = 今の窓 */
uint32_t rpc_gss_set_window(uint32_t n);

#endif /* RPC_GSS_H */
