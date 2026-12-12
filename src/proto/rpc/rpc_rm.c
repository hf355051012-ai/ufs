/*=================================================================
 * ONC RPC の TCP のレコードマーク(RFC 5531 11 章)。説明は rpc_rm.h。
 * ===============================================================*/
#include "rpc_rm.h"
#include "klib.h"

void rpc_rm_init(rpc_rm_t *rm, uint8_t *msg, uint32_t cap, uint32_t max_record)
{
    kmemset(rm, 0, sizeof(*rm));
    rm->msg = msg;
    rm->cap = cap;
    rm->max_record = max_record;
}

void rpc_rm_next(rpc_rm_t *rm)
{
    rm->msg_len = 0;
    rm->frag_left = 0;
    rm->nfrags = 0;
    rm->hdr_got = 0;
    rm->in_frag = 0;
    rm->last = 0;
    rm->ready = 0;
}

int rpc_rm_feed(rpc_rm_t *rm, const uint8_t *data, uint32_t n, uint32_t *used)
{
    uint32_t i = 0;
    *used = 0;
    if (rm->ready) return RPC_RM_READY;   /* 呼び出し側が rpc_rm_next() を忘れた */
    for (;;) {
        if (!rm->in_frag) {
            /* 断片の頭(4 バイト。TCP の区切りで割れて届いてよい) */
            while (rm->hdr_got < 4u && i < n) rm->hdr[rm->hdr_got++] = data[i++];
            if (rm->hdr_got < 4u) break;
            const uint32_t h = kld_be32(rm->hdr);
            const uint32_t flen = h & RPC_RM_LEN_MASK;
            rm->hdr_got = 0;
            rm->last = (h & RPC_RM_LAST) != 0;
            if (++rm->nfrags > RPC_RM_MAX_FRAGS) { *used = i; return RPC_RM_TOO_MANY_FRAGS; }
            /* 最大長の検査は中身を読む前に行う */
            if (flen > rm->max_record - rm->msg_len) { *used = i; return RPC_RM_TOO_BIG; }
            rm->frag_left = flen;
            rm->in_frag = 1;
            rm->frags_total++;
            if (rm->nfrags > rm->max_frags_seen) rm->max_frags_seen = rm->nfrags;
        }
        if (rm->frag_left) {
            if (rm->frag_left > rm->cap - rm->msg_len) {   /* 置き場に入らない: 呼び出し側が大きい置き場へ替える */
                rm->need = rm->msg_len + rm->frag_left;
                *used = i;
                return RPC_RM_NEED_BIG;
            }
            uint32_t c = n - i;
            if (c > rm->frag_left) c = rm->frag_left;
            kmemcpy(rm->msg + rm->msg_len, data + i, c);
            rm->msg_len += c;
            rm->frag_left -= c;
            i += c;
            if (rm->frag_left) break;   /* 続きを待つ */
        }
        rm->in_frag = 0;
        if (rm->last) {
            rm->ready = 1;
            rm->records++;
            *used = i;
            return RPC_RM_READY;
        }
        if (i >= n) break;
    }
    *used = i;
    return RPC_RM_MORE;
}
