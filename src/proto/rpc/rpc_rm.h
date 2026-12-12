#ifndef RPC_RM_H
#define RPC_RM_H
/*=================================================================
 * ONC RPC の TCP のレコードマーク(RFC 5531 11 章)。
 *
 * 1 つの記録(= RPC のメッセージ 1 つ)は 1 個以上の断片で運ばれる。断片の先頭 4 バイト(ビッグ
 * エンディアン)の最上位ビットが「最後の断片」、下位 31 ビットが断片の長さ。
 *
 * rpc_rm_feed() に TCP から届いたバイトを順に渡すと、断片を繋いで msg に記録を組み立て、1 つ
 * 揃ったところで RPC_RM_READY を返す(*used = そこまでに使ったバイト数。残りは次の記録の分なので、
 * 記録を処理して rpc_rm_next() してから、残りを渡し直す)。
 *
 * **最大長の検査**: 断片の長さを足した記録の長さが max_record(と msg の大きさ)を超えたら、
 * 中身を読まずに RPC_RM_TOO_BIG を返す(相手の書いた長さを信じて受けない。呼び出し側は接続を閉じる。
 * Linux の sunrpc も同じく閉じる)。断片の数の上限(RPC_RM_MAX_FRAGS)も持つ(長さ 0 の断片を
 * 延々と送って居座るのを防ぐ)。
 * ===============================================================*/
#include <stdint.h>

#define RPC_RM_LAST      0x80000000u
#define RPC_RM_LEN_MASK  0x7FFFFFFFu
#define RPC_RM_MAX_FRAGS 1024u

enum {
    RPC_RM_MORE    = 0,   /* まだ揃っていない(渡したバイトは全部使った) */
    RPC_RM_READY   = 1,   /* 記録が 1 つ揃った(msg[0..msg_len)) */
    RPC_RM_TOO_BIG = -1,  /* 記録が上限を超える */
    RPC_RM_TOO_MANY_FRAGS = -2,
    RPC_RM_NEED_BIG = 2,  /* 記録は上限の中だが msg(cap)に入らない(段階 10)。need に要る長さ。msg / cap を大きい置き場に
                           * 向け直して(組み立て中の msg_len バイトを写して)からもう一度食わせる */
};

typedef struct {
    uint8_t  *msg;
    uint32_t  cap;          /* msg の大きさ */
    uint32_t  max_record;   /* 記録の長さの上限(cap を超えてよい。超えた記録は RPC_RM_NEED_BIG で置き場を替えさせる) */
    uint32_t  need;         /* RPC_RM_NEED_BIG のときの要る長さ */
    uint32_t  msg_len;      /* 組み立て中の長さ */
    uint32_t  frag_left;    /* いまの断片の残り */
    uint32_t  nfrags;
    uint8_t   hdr[4];
    uint8_t   hdr_got;
    uint8_t   in_frag;      /* 1 = 断片の中身を読んでいる */
    uint8_t   last;         /* いまの断片が最後 */
    uint8_t   ready;
    /* 統計 */
    uint32_t  records, frags_total, max_frags_seen;
} rpc_rm_t;

void rpc_rm_init(rpc_rm_t *rm, uint8_t *msg, uint32_t cap, uint32_t max_record);
/* data[0..n) を食わせる。*used = 使ったバイト数。 */
int  rpc_rm_feed(rpc_rm_t *rm, const uint8_t *data, uint32_t n, uint32_t *used);
/* READY の記録を処理し終えたら呼ぶ(次の記録を受ける)。 */
void rpc_rm_next(rpc_rm_t *rm);

#endif /* RPC_RM_H */
