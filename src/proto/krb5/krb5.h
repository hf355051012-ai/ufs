/* Kerberos 5(段階 14、PLAN.md 7.3)。サービスの側だけ: keytab の鍵でチケットを検証し、相互認証の答えを作る。
 * KDC の役とチケットを取る側は持たない。freestanding(osal / klib / crypto_* だけを使う)。
 *
 * 暗号の型(RFC 3961 の「簡略化した形」):
 *   17 aes128-cts-hmac-sha1-96 / 18 aes256-cts-hmac-sha1-96(RFC 3962): 鍵の導出は DK(n-fold と AES の繰り返し)、
 *      完全性は HMAC-SHA1 を 12 バイトに切る(平文に掛ける)
 *   19 aes128-cts-hmac-sha256-128 / 20 aes256-cts-hmac-sha384-192(RFC 8009): 鍵の導出は KDF-HMAC-SHA2、
 *      完全性は HMAC-SHA256 / 384 を 16 / 24 バイトに切る(IV と暗号文に掛ける)
 *   暗号化はどれも confounder(16 バイト)を前に付けた平文を AES-CTS(IV は 0、最後の 2 ブロックを入れ替える CBC)で。
 * DES・3DES・RC4-HMAC は持たない(PLAN.md 7.3 の範囲)。 */
#ifndef KRB5_H
#define KRB5_H

#include <stdint.h>
#include <stddef.h>
#include "crypto.h"

enum {
    KRB5_ET_AES128_SHA1 = 17,
    KRB5_ET_AES256_SHA1 = 18,
    KRB5_ET_AES128_SHA256 = 19,
    KRB5_ET_AES256_SHA384 = 20,
};

#define KRB5_CONF_LEN   16u     /* confounder = AES のブロック */
#define KRB5_HMAC_MAX   24u     /* 切った HMAC の最長(aes256-cts-hmac-sha384-192)*/
#define KRB5_KEY_MAX    32u

/* 鍵(keytab の 1 項目、チケットのセッション鍵、authenticator のサブキー)。 */
typedef struct {
    int32_t et;
    uint32_t len;                 /* 16 / 32 */
    uint8_t key[KRB5_KEY_MAX];
} krb5_key_t;

/* 1 つの使い道(key usage)のために導出した暗号化と完全性の鍵。 */
typedef struct {
    int32_t et;
    crypto_aes_t ke;              /* Ke(AES の展開した鍵)*/
    crypto_hash_id_t h;           /* HMAC のハッシュ */
    uint32_t kilen;               /* Ki の長さ */
    uint32_t hlen;                /* 切った HMAC の長さ(12 / 16 / 24)*/
    uint8_t ki[KRB5_KEY_MAX];     /* Ki */
} krb5_ekey_t;

/* 暗号の型の鍵の長さと HMAC の長さ。知らない型なら -1。 */
int krb5_et_info(int32_t et, uint32_t *klen, uint32_t *hlen);

/* 使い道 usage のための Ke / Ki を導出する。0 = 成功。 */
int krb5_derive_ekey(const krb5_key_t *base, uint32_t usage, krb5_ekey_t *out);

/* 暗号化: out = AES-CTS(Ke, conf | pt) | HMAC。out の長さは 16 + len + hlen。conf が NULL なら乱数。 */
int krb5_encrypt(const krb5_ekey_t *k, const uint8_t *conf, const void *pt, uint32_t len, uint8_t *out, uint32_t *outlen);

/* 復号して完全性を確かめる。pt には confounder を除いた平文(長さ len - 16 - hlen)を書く。
 * 0 = 成功、-1 = 長さが足りない・完全性が合わない(pt の中身は使わないこと)。pt == ct でもよい。 */
int krb5_decrypt(const krb5_ekey_t *k, const uint8_t *ct, uint32_t len, uint8_t *pt, uint32_t *ptlen);

/* 鍵つきチェックサム(hmac-sha1-96-aes128/256、hmac-sha256-128-aes128、hmac-sha384-192-aes256)。
 * Kc を usage から導出して data に掛ける。out は hlen バイト。 */
int krb5_checksum(const krb5_key_t *base, uint32_t usage, const void *data, uint32_t len, uint8_t *out, uint32_t *outlen);
/* 鍵つきチェックサムを確かめる(定数時間で比べる)。0 = 合う。 */
int krb5_checksum_verify(const krb5_key_t *base, uint32_t usage, const void *data, uint32_t len,
                         const uint8_t *ck, uint32_t cklen);

/* 使い道 usage の Kc(鍵つきチェックサムの鍵)を導出する。0 = 成功。 */
int krb5_derive_kc(const krb5_key_t *base, uint32_t usage, uint8_t *out, uint32_t *outlen);

/* 区切って進める暗号化と復号(段階 14.3)。buf[0..n) をその場で:
 *   暗号化: buf = confounder(16)| 平文。krb5_enc_step を 0 が返るまで呼ぶ(1 回に max バイトまで)。HMAC は buf + n に hlen バイト。
 *           結果は krb5_encrypt と同じ。
 *   復号:   buf = 暗号文(HMAC の前まで、n バイト)、HMAC は buf + n。krb5_dec_step が 0 = 合う、-1 = 合わない。
 *           平文は buf + 16 から n - 16 バイト(confounder は buf の頭に残る)。 */
typedef struct {
    const krb5_ekey_t *k;
    crypto_hmac_ctx_t h;
    uint8_t iv[16];
    uint8_t *buf;
    uint32_t n, off, body;
} krb5_stream_t;
int krb5_enc_begin(krb5_stream_t *s, const krb5_ekey_t *k, uint8_t *buf, uint32_t n);
int krb5_enc_step(krb5_stream_t *s, uint32_t max);
int krb5_dec_begin(krb5_stream_t *s, const krb5_ekey_t *k, uint8_t *buf, uint32_t n);
int krb5_dec_step(krb5_stream_t *s, uint32_t max);

/* ---- GSS-API の krb5 の方式(RFC 4121 の CFX の形。krb5_gss.c)----
 * 向き d: 0 = 客(initiator)が出したトークン、1 = サーバ(acceptor)が出したトークン。
 *   MIC:  04 04 | flags | FF x5 | SND_SEQ(8)| HMAC(Kc, 中身 | 頭 16 バイト)。Kc の使い道は 25(客)/ 23(サーバ)
 *   Wrap: 05 04 | flags | FF | EC(2)| RRC(2)| SND_SEQ(8)| 暗号化(confounder | 平文 | EC の詰め | 頭 16 バイト)。
 *         使い道は 24(客)/ 22(サーバ)。暗号はいつも付ける(Sealed)。こちらが作るのは EC 0・RRC 0
 *   flags: 0x01 = サーバが出した、0x02 = Sealed、0x04 = サーバのサブキー(こちらは出さないので 0)。 */
#define KRB5_GSS_HDR        16u
typedef struct {
    int32_t et;
    uint32_t hlen;
    crypto_hash_id_t h;
    uint32_t kclen;
    uint8_t kc[2][KRB5_KEY_MAX];
    krb5_ekey_t seal[2];
    uint64_t snd_seq;
} krb5_gss_t;
/* 文脈の鍵(サブキーかチケットのセッション鍵)から MIC と Wrap の鍵を導出する。0 = 成功。 */
int krb5_gss_init(krb5_gss_t *g, const krb5_key_t *key);
void krb5_gss_wipe(krb5_gss_t *g);
/* MIC を区切って計算する: start の後、h に中身を crypto_hmac_update で足し、check(確かめる。0 = 合う)か make(作る)で終える。
 * make はトークン(16 + hlen バイト)を tok に書いて長さを返す。 */
void krb5_gss_mic_start(const krb5_gss_t *g, int d, crypto_hmac_ctx_t *h);
int krb5_gss_mic_check(const krb5_gss_t *g, int d, crypto_hmac_ctx_t *h, const uint8_t *tok, uint32_t toklen);
uint32_t krb5_gss_mic_make(krb5_gss_t *g, int d, crypto_hmac_ctx_t *h, uint8_t *tok);
/* 1 回で(短い中身)。 */
int krb5_gss_verify_mic(const krb5_gss_t *g, int d, const void *msg, uint32_t len, const uint8_t *tok, uint32_t toklen);
uint32_t krb5_gss_get_mic(krb5_gss_t *g, int d, const void *msg, uint32_t len, uint8_t *tok);
/* Wrap を作る: tok + 32 に平文 ptlen を置いておく。頭・confounder・頭の写しを書いて s を始める(krb5_enc_step を 0 まで)。
 * 全体の長さ(32 + ptlen + 16 + hlen)を返す。 */
uint32_t krb5_gss_wrap_begin(krb5_gss_t *g, int d, krb5_stream_t *s, uint8_t *tok, uint32_t ptlen);
/* Wrap を解く: 頭を確かめて s を始める(RRC があればここで回して戻す)。krb5_dec_step が 0 になったら unwrap_end で
 * 頭の写しを比べ、平文の位置(tok の中)と長さを得る。0 = 成功、-1 = 壊れている / 合わない。 */
int krb5_gss_unwrap_begin(const krb5_gss_t *g, int d, krb5_stream_t *s, uint8_t *tok, uint32_t toklen);
int krb5_gss_unwrap_end(const krb5_gss_t *g, const uint8_t *tok, uint32_t toklen, uint8_t **pt, uint32_t *ptlen);
/* 初めの塊 60 { 06 krb5(か MS の krb5), 01 00, AP-REQ } から AP-REQ を取り出す。0 = 成功。 */
int krb5_gss_apreq(const uint8_t *tok, uint32_t len, const uint8_t **req, uint32_t *rl);
/* AP-REP を 60 { 06 krb5, 02 00, AP-REP } で包む。長さを返す(0 = 入らない)。 */
uint32_t krb5_gss_aprep(const uint8_t *rep, uint32_t replen, uint8_t *out, uint32_t cap);
int krb5_gss_selftest(char *err, size_t errlen);

/* 起動時の自己検査(RFC 3961 / 3962 / 8009 の値と陰性対照)。0 = 合格。 */
int krb5_crypto_selftest(char *err, size_t errlen);

/* ---- DER の最小限(krb5_asn1.c)----
 * Kerberos と SPNEGO の形だけを読む: タグは 1 バイト(番号 30 まで)、長さは 4 バイトまで。 */
typedef struct {
    const uint8_t *p;
    uint32_t n;
} kder_t;
#define KDER_SEQ        0x30u
#define KDER_CTX(n)     (0xa0u | (n))         /* [n] 構造 */
#define KDER_APP(n)     (0x60u | (n))         /* [APPLICATION n] 構造 */
/* 次の要素を読む。0 = 成功(*tag と *body)、-1 = 壊れている / 残りが無い。 */
int kder_get(kder_t *d, uint8_t *tag, kder_t *body);
/* 次の要素が tag なら読む(0)。違えば読まずに 1、壊れていれば -1。 */
int kder_opt(kder_t *d, uint8_t tag, kder_t *body);
/* 次の要素が tag でなければ -1。 */
int kder_want(kder_t *d, uint8_t tag, kder_t *body);
int kder_int(kder_t *d, int64_t *v);                    /* INTEGER */
int kder_octets(kder_t *d, kder_t *v);                  /* OCTET STRING / GeneralString / BIT STRING の中身(タグを問わない)*/
/* KerberosTime(GeneralizedTime "YYYYMMDDHHMMSSZ")を 1970 年からの秒へ。 */
int kder_time(kder_t *d, int64_t *sec);
/* 書く側: buf[0..len) の中身を tag で包み、ヘッダの分だけ後ろへずらす。新しい長さを返す(cap を超えたら 0)。 */
uint32_t kder_wrap(uint8_t *buf, uint32_t len, uint32_t cap, uint8_t tag);
/* buf に INTEGER / OCTET STRING / KerberosTime を書いて長さを返す(cap を超えたら 0)。 */
uint32_t kder_put_int(uint8_t *buf, uint32_t cap, int64_t v);
uint32_t kder_put_octets(uint8_t *buf, uint32_t cap, uint8_t tag, const void *v, uint32_t len);
uint32_t kder_put_time(uint8_t *buf, uint32_t cap, int64_t sec);

/* ---- keytab・AP-REQ・AP-REP・PAC(krb5_ap.c)---- */
/* KRB-ERROR の番号(RFC 4120 7.5.9)。krb5_ap_req_verify は負の値で返す。 */
enum {
    KRB5_AP_ERR_BAD_INTEGRITY = 31, KRB5_AP_ERR_TKT_EXPIRED = 32, KRB5_AP_ERR_TKT_NYV = 33, KRB5_AP_ERR_REPEAT = 34,
    KRB5_AP_ERR_NOT_US = 35, KRB5_AP_ERR_BADMATCH = 36, KRB5_AP_ERR_SKEW = 37, KRB5_AP_ERR_BADVERSION = 39,
    KRB5_AP_ERR_MSG_TYPE = 40, KRB5_AP_ERR_MODIFIED = 41, KRB5_AP_ERR_BADKEYVER = 44, KRB5_AP_ERR_NOKEY = 45,
    KRB5_ERR_GENERIC = 60,
};
#define KRB5_SKEW_SEC       300         /* 時刻のずれの許し(5 分)*/
#define KRB5_NAME_MAX       128u
#define KRB5_PAC_GROUPS     64u

/* PAC(MS-PAC)から取り出した身元。SID はバイナリの形(Revision・数・権限 6 バイト・下位の権限 4 バイト LE ずつ)。 */
typedef struct {
    uint32_t ok;                         /* 1 = KERB_VALIDATION_INFO を読めた */
    uint32_t server_sig_ok;              /* 1 = サーバの署名(サービスの鍵、使い道 17)が合った */
    uint32_t user_rid, group_rid;
    uint32_t ngroups;
    uint32_t groups[KRB5_PAC_GROUPS];    /* ドメインのグループの RID */
    uint32_t nextra;                     /* ExtraSids の数(中身は持たない)*/
    uint32_t dom_sid_len;
    uint8_t dom_sid[68];
    char user[64];                       /* EffectiveName(ASCII の範囲だけ。ほかは '?')*/
    char domain[64];                     /* LogonDomainName */
} krb5_pac_t;

/* 検証できた AP-REQ の中身。 */
typedef struct {
    char cname[KRB5_NAME_MAX];           /* 客 "user@REALM" */
    char sname[KRB5_NAME_MAX];           /* サービス "nfs/ufs1.ufs.test@UFS.TEST" */
    krb5_key_t skey;                     /* チケットのセッション鍵 */
    krb5_key_t subkey;                   /* authenticator のサブキー(len 0 = 無い)*/
    uint32_t ap_options;                 /* 0x20000000 = mutual-required(BIT STRING の bit 2)*/
    uint32_t has_seq, seq;               /* authenticator の seq-number */
    int64_t ctime;                       /* authenticator の時刻(秒)*/
    uint32_t cusec;
    int64_t endtime;                     /* チケットの終わり(秒)*/
    int32_t cksumtype;                   /* authenticator のチェックサムの型(GSS は 0x8003、無ければ 0)*/
    uint32_t cksumlen;
    uint8_t cksum[64];
    krb5_pac_t pac;
} krb5_ap_t;
#define KRB5_AP_MUTUAL      0x20000000u

/* keytab(MIT の形 0x0502)を読み込む。append = 0 なら前のものを捨てる。読めた項目の数を返す(負 = 壊れている)。
 * AES の 4 つの型だけを持つ(ほかは飛ばす)。 */
int krb5_keytab_load(const uint8_t *buf, uint32_t len, int append);
/* 設定の置き場の key(例 "krb5.keytab")から読む。 */
int krb5_keytab_load_conf(const char *key, int append);
uint32_t krb5_keytab_count(void);
/* 段階 14.4(2 台): first 番目から後の項目を相手側のコントローラの IP の名前とする(数を返す)。その項目は
 * krb5_keytab_peer_enable(1) の間(相手側の IP を引き取っている間)だけチケットの検証に使う。それ以外では名前が無い(NOT_US)。
 * 引き取る前から受けると、相手側へ送られた authenticator をこちらへ送り直されても、リプレイの表が別なので見分けられない。 */
uint32_t krb5_keytab_mark_peer(uint32_t first);
void krb5_keytab_peer_enable(int on);
int krb5_keytab_peer_enabled(void);
/* i 番目の項目の名前・kvno・型(表示用)。 */
int krb5_keytab_entry(uint32_t i, char *name, uint32_t cap, uint32_t *kvno, int32_t *et);

/* AP-REQ(GSS の包みを外した DER)を検証する。now は 1970 年からの秒。0 = 成功、負 = -KRB5_AP_ERR_*。
 * 時刻のずれ・チケットの期限・リプレイ(authenticator の暗号文の要約を 10 分覚える)を見る。 */
int krb5_ap_req_verify(const uint8_t *req, uint32_t len, int64_t now, krb5_ap_t *out);
/* 段に分けた検証(1 step 50 us のため)。krb5_ap_begin で文脈を借り(-1 = 空きが無い)、krb5_ap_step を 0 が返るまで 1 回ずつ
 * 呼ぶ(1 回 = チケットを解く / authenticator / PAC とリプレイ / AP-REP の 1 段)。req は済むまで動かさないこと。
 * krb5_ap_result は済んだ結果(0 / -KRB5_AP_ERR_*)と中身・AP-REP(相互認証を求められたときだけ。replen 0 = 無い)を返す。
 * 使い終えたら krb5_ap_end(中身を消して返す)。 */
int krb5_ap_begin(const uint8_t *req, uint32_t len, int64_t now);
int krb5_ap_step(int h);
int krb5_ap_result(int h, const uint8_t **req, uint32_t *len, const krb5_ap_t **ap, const uint8_t **rep, uint32_t *replen);
void krb5_ap_end(int h);
/* AP-REP(DER)を作る。enc-part はチケットのセッション鍵(使い道 12)で。subkey / seq は付けなければ NULL / 0。 */
int krb5_ap_rep_build(const krb5_ap_t *ap, const krb5_key_t *subkey, const uint32_t *seq,
                      uint8_t *out, uint32_t cap, uint32_t *outlen);
/* リプレイの表を空にする(試験用)と、数。 */
void krb5_replay_clear(void);
void krb5_ap_stats(uint32_t *ok, uint32_t *fail, uint32_t *replay, uint32_t *evict);
/* 最後に読みで断った krb5_ap.c の行(調べ用)。 */
uint32_t krb5_ap_last_error(void);

#endif
