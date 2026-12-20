#ifndef CRYPTO_H
#define CRYPTO_H

/* 認証(DH-HMAC-CHAP)と TLS 1.3 のための暗号部品(PLAN_auth_tls.md 段階 0)。
 *
 * **外部ライブラリを使わない自前の実装。** 正しさは 2 つで担保する:
 *   - crypto_selftest(): 起動時に既知の値(FIPS 180-4 / RFC 4231 / RFC 5869 /
 *     RFC 8448 の値を OpenSSL で作り直して照合したもの)と比べる。
 *   - tools/crypto_check.c: この .c を OpenSSL の libcrypto と一緒にビルドし、
 *     乱数の入力で全長・全アライメントを突き合わせる(自作どうしだと両側が
 *     同じ間違い方をする、の対策。CRC32C で踏んだ穴)。
 *
 * このファイルはプラットフォームに依存しない(uart も使わない)。tools/ から
 * そのまま単体でビルドできるようにしておくこと。
 *
 * **実験用の実装**: 定数時間なのは crypto_equal()(MAC / タグの比較)だけ。
 */

#include <stdint.h>
#include <stddef.h>

/* ハッシュの番号は NVMe の DH-HMAC-CHAP の HashID と同じ値にしてある
 * (include/linux/nvme.h の NVME_AUTH_HASH_SHA256 = 0x01 ...)。 */
typedef enum {
    CRYPTO_SHA256 = 1,
    CRYPTO_SHA384 = 2,
    CRYPTO_SHA512 = 3,
    /* iSCSI の CHAP(RFC 7143 12.1.3、CHAP_A = 5 / 6 / 7 / 8)。MD5 と SHA-1 は
     * 古いが、open-iscsi と LIO が今も既定の候補に入れている。 */
    CRYPTO_MD5 = 4,
    CRYPTO_SHA1 = 5,
    CRYPTO_SHA3_256 = 6,
    CRYPTO_SHA3_512 = 7,         /* ML-KEM の G(PLAN_cnsa2.md)*/
} crypto_hash_id_t;

#define CRYPTO_HASH_MAX   64u    /* 最長の出力(SHA-512)*/
#define CRYPTO_BLOCK_MAX  144u   /* 最長のブロック(SHA3-256 の rate 136。SHA-384 / 512 は 128)*/

typedef struct {
    crypto_hash_id_t id;
    uint64_t total;              /* これまでに入れたバイト数 */
    uint32_t fill;               /* buf に溜まっているバイト数 */
    union {
        uint32_t s32[8];
        uint64_t s64[25];        /* SHA3 は 25 レーン(200 バイト)*/
    } st;
    uint8_t buf[CRYPTO_BLOCK_MAX];
} crypto_hash_ctx_t;

/* 0 なら未知の id。 */
size_t crypto_hash_len(crypto_hash_id_t id);
size_t crypto_hash_block(crypto_hash_id_t id);

int  crypto_hash_init(crypto_hash_ctx_t *c, crypto_hash_id_t id);
void crypto_hash_update(crypto_hash_ctx_t *c, const void *data, size_t len);
void crypto_hash_final(crypto_hash_ctx_t *c, uint8_t *out);
int  crypto_hash(crypto_hash_id_t id, const void *data, size_t len, uint8_t *out);

/* SHAKE128 / SHAKE256(FIPS 202 の XOF)。absorb を何回か呼んでから squeeze を何回でも。
 * 最初の squeeze で詰め物をして吸い込みを終える(以後 absorb は呼ばないこと)。 */
typedef struct {
    uint64_t s[25];
    uint32_t rate;               /* 168(SHAKE128)/ 136(SHAKE256)*/
    uint32_t pos;                /* 今のブロックの中の位置 */
    int squeezing;
} crypto_shake_t;
void crypto_shake_init(crypto_shake_t *x, unsigned bits);   /* bits は 128 / 256 */
void crypto_shake_absorb(crypto_shake_t *x, const void *data, size_t n);
void crypto_shake_squeeze(crypto_shake_t *x, void *out, size_t n);
int  crypto_shake(unsigned bits, const void *in, size_t n, void *out, size_t olen);

typedef struct {
    crypto_hash_ctx_t inner;
    crypto_hash_ctx_t outer;
} crypto_hmac_ctx_t;

int  crypto_hmac_init(crypto_hmac_ctx_t *c, crypto_hash_id_t id, const void *key, size_t klen);
void crypto_hmac_update(crypto_hmac_ctx_t *c, const void *data, size_t len);
void crypto_hmac_final(crypto_hmac_ctx_t *c, uint8_t *out);
int  crypto_hmac(crypto_hash_id_t id, const void *key, size_t klen,
                 const void *msg, size_t mlen, uint8_t *out);

/* HKDF(RFC 5869)。salt が NULL / 長さ 0 ならハッシュ長の 0 を使う。
 * expand の出力は 255 * ハッシュ長まで(超えたら -1)。 */
int crypto_hkdf_extract(crypto_hash_id_t id, const void *salt, size_t slen,
                        const void *ikm, size_t ilen, uint8_t *prk);
int crypto_hkdf_expand(crypto_hash_id_t id, const uint8_t *prk, size_t prklen,
                       const void *info, size_t ilen, uint8_t *okm, size_t olen);
/* HKDF-Expand-Label(RFC 8446 7.1)。label には "tls13 " を付けずに渡す
 * (Linux の drivers/nvme/common/auth.c の hkdf_expand_label() と同じ約束)。 */
int crypto_hkdf_expand_label(crypto_hash_id_t id, const uint8_t *secret, size_t slen,
                             const char *label, const void *ctx, size_t clen,
                             uint8_t *out, size_t olen);

/* base64(RFC 4648、標準の英字表、'=' 詰め)。
 * encode: 出力は 4*ceil(n/3) 文字 + NUL。戻り値は文字数。
 * decode: '=' は有っても無くてもよい。戻り値は出力バイト数、不正なら -1。 */
size_t crypto_base64_encode(const void *in, size_t n, char *out);
int    crypto_base64_decode(const char *in, size_t n, uint8_t *out, size_t cap);

/* CRC-32(IEEE 802.3、多項式 0xEDB88320、初期値・最終反転あり)。
 * DH-HMAC-CHAP / TLS の鍵の文字列の末尾 4 バイト(リトルエンディアン)。
 * **CRC32C(crc32c.c)ではない。** */
uint32_t crypto_crc32(const void *data, size_t len);

/* 乱数(getrandom)。0=成功、-1=失敗。 */
int  crypto_random(void *buf, size_t len);
/* 定数時間の比較。等しければ 1。 */
int  crypto_equal(const void *a, const void *b, size_t n);
/* 最適化で消されない消去(鍵の後始末)。 */
void crypto_wipe(void *p, size_t n);

/* ---- 有限体 Diffie-Hellman(crypto_dh.c、RFC 7919 の ffdhe 群、生成元 2)----
 * 群の番号は NVMe の DH-HMAC-CHAP の DH group ID と同じ(1=2048 ... 5=8192)。
 * 公開値・共有秘密は**素数の長さ(256〜1024 バイト)に 0 詰めしたビッグエンディアン**
 * (Linux の dh_compute_value() と同じ。共有秘密はこの長さのままハッシュされる)。 */
enum {
    CRYPTO_FFDHE2048 = 1,
    CRYPTO_FFDHE3072 = 2,
    CRYPTO_FFDHE4096 = 3,
    CRYPTO_FFDHE6144 = 4,
    CRYPTO_FFDHE8192 = 5,
};
#define CRYPTO_FFDHE_PRIV_LEN  64u     /* 秘密の指数は 512 ビット */
#define CRYPTO_FFDHE_MAX_LEN   1024u   /* ffdhe8192 の長さ */

size_t crypto_ffdhe_len(unsigned gid);   /* 0 なら未知の群 */
/* 秘密の指数を乱数で作り、公開値 2^x mod p を pub(crypto_ffdhe_len バイト)へ。 */
int crypto_ffdhe_keygen(unsigned gid, uint8_t priv[CRYPTO_FFDHE_PRIV_LEN], uint8_t *pub);
/* 与えた指数での公開値(自己検査用)。 */
int crypto_ffdhe_public(unsigned gid, const uint8_t priv[CRYPTO_FFDHE_PRIV_LEN], uint8_t *pub);
/* 共有秘密 peer^x mod p。peer は 1 < y < p-1 かつ素数位数の部分群に居ること
 * (y^((p-1)/2) = 1)を確かめ、だめなら負を返す。 */
int crypto_ffdhe_shared(unsigned gid, const uint8_t priv[CRYPTO_FFDHE_PRIV_LEN],
                        const uint8_t *peer, size_t peerlen, uint8_t *out);
/* 汎用の冪剰余 base^exp mod mod(mod は奇数、1024 バイトまで、base < mod)。
 * out は mlen バイト。検算用(tools/crypto_check.c が OpenSSL の BN_mod_exp と比べる)。 */
int crypto_modexp(const uint8_t *base, size_t blen, const uint8_t *exp, size_t elen,
                  const uint8_t *mod, size_t mlen, uint8_t *out);

/* ---- AES-128 / AES-256 と GCM(crypto_aes.c、AES-NI + PCLMULQDQ)----
 * 鍵の長さ(16 / 32)は init で決まり、以後の seal / open は同じ関数で両方を扱う。
 * AES-256 は CNSA 2.0 用(PLAN_cnsa2.md)。IV は 12 バイト、タグは 16 バイト固定。
 * **並びは crypto_aes_x86.S(tools/gen_aes_asm.py)が位置で読む**ので、変えたら生成元の
 * RK / HPOW / HKAR も合わせる。 */
typedef struct {
    uint8_t rk[15 * 16];         /* 展開した鍵(AES-128 は先頭 11 個、AES-256 は 15 個)*/
    uint8_t hpow[8][16];         /* GHASH の鍵 H = E(K, 0) の 1〜8 乗(バイト順を反転した表現)。
                                  * 8 ブロックをまとめて畳むために先に計算しておく */
    uint8_t hkar[8][16];         /* hpow[i] の上位 64 ビットと下位 64 ビットの XOR(下位 64 ビットに置く)。
                                  * Karatsuba 法で 1 ブロックの掛け算を 3 回にするため */
    uint32_t nr;                 /* ラウンド数(10 / 14)*/
} crypto_aesgcm_t;

/* 8 ブロックのループ本体を手書きのアセンブリ(crypto_aes_x86.S、AVX)で回すか。
 * -1 = CPU が AVX を持てば使う(既定)、0 = 使わない(C の組込み関数の版。陰性対照と比較用)。 */
extern int crypto_aes_asm;

/* klen は 16 / 32(それ以外は out を 0 にする)。 */
void crypto_aes_encrypt_block(const uint8_t *key, size_t klen, const uint8_t in[16], uint8_t out[16]);
/* klen は 16(AES-128)/ 32(AES-256)。それ以外は -1。 */
int  crypto_aesgcm_init(crypto_aesgcm_t *c, const uint8_t *key, size_t klen);
/* in と out は同じでもよい。 */
void crypto_aesgcm_seal(const crypto_aesgcm_t *c, const uint8_t iv[12],
                           const void *aad, size_t alen, const void *in, size_t n,
                           void *out, uint8_t tag[16]);
/* 断片(最大 4 個)を続けた平文を暗号化する(段階 G)。平文をいったん連続した
 * バッファへ写さずに済む。out と断片は重ならないこと。 */
typedef struct { const void *p; size_t n; } crypto_iov_t;
void crypto_aesgcm_seal_iov(const crypto_aesgcm_t *c, const uint8_t iv[12],
                               const void *aad, size_t alen, const crypto_iov_t *v, int nv,
                               void *out, uint8_t tag[16]);
/* タグが合わなければ -1(書いた平文は消してから返す)。 */
int  crypto_aesgcm_open(const crypto_aesgcm_t *c, const uint8_t iv[12],
                           const void *aad, size_t alen, const void *in, size_t n,
                           void *out, const uint8_t tag[16]);

/* 区切って進める GCM(ufs の段階 9。SMB の 64 KiB の応答を 1 step 50 us に収めるため。vfio_nvme には無い)。
 * begin → update(n は 128 の倍数に切り下げて使う。何回でも)→ final(残り全部。半端でよい)。
 * open_final はタグが違えば -1(書いた平文は呼び出し側が消す)。 */
typedef struct {
    uint8_t  cb[16], x[16];
    uint8_t  iv[12];
    uint64_t alen, n;
} crypto_aesgcm_st_t;
void crypto_aesgcm_seal_begin(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const uint8_t iv[12], const void *aad, size_t alen);
void crypto_aesgcm_seal_update(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n);
void crypto_aesgcm_seal_final(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n, uint8_t tag[16]);
void crypto_aesgcm_open_begin(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const uint8_t iv[12], const void *aad, size_t alen);
void crypto_aesgcm_open_update(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n);
int  crypto_aesgcm_open_final(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n, const uint8_t tag[16]);
/* 区切って進める GMAC(平文の無い GCM。データは全部 AAD。SMB 3.1.1 の AES-GMAC 署名)。
 * begin → update(n は 16 の倍数に切り下げて使う)→ final(残り全部)でタグ 16 バイト */
void crypto_aesgmac_begin(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const uint8_t iv[12]);
void crypto_aesgmac_update(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *aad, size_t n);
void crypto_aesgmac_final(crypto_aesgcm_st_t *s, const crypto_aesgcm_t *c, const void *aad, size_t n, uint8_t tag[16]);
/* 区切って進める AES-CCM(ufs の段階 9。SMB 3.1.1 の AES-128/256-CCM。鍵は crypto_aesgcm_init で展開したもの)。
 * タグ 16 バイト、nonce 7〜13 バイト、追加の認証データは 0xFF00 バイト未満。begin に平文の全長を渡す。
 * update の n は 16 の倍数に切り下げて使う。final は残り全部。open_final はタグが違えば -1(平文は呼び出し側が消す)*/
typedef struct {
    uint8_t  x[16];              /* ここまでの CBC-MAC */
    uint8_t  a0[16];             /* カウンタのブロックの雛形(番号 0)*/
    uint64_t i;                  /* 次のカウンタ */
    uint32_t l;                  /* 長さの欄のバイト数(15 - nonce の長さ)*/
} crypto_aesccm_st_t;
void crypto_aesccm_begin(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const uint8_t *nonce, size_t nlen,
                         const void *aad, size_t alen, uint64_t mlen);
void crypto_aesccm_seal_update(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n);
void crypto_aesccm_seal_final(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n, uint8_t tag[16]);
void crypto_aesccm_open_update(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n);
int  crypto_aesccm_open_final(crypto_aesccm_st_t *s, const crypto_aesgcm_t *c, const void *in, void *out, size_t n, const uint8_t tag[16]);

/* ---- AES-CMAC(crypto_aes.c、RFC 4493。ufs の段階 9、SMB 3.x の署名。vfio_nvme には無い)----
 * init で鍵を展開して K1 / K2 を作る。1 つの鍵で何通も計算するときは reset → update(何回でも)→ final。
 * final の後は reset した状態に戻る。 */
typedef struct {
    uint8_t rk[15 * 16];
    uint32_t nr;
    uint32_t fill;               /* buf に溜まっているバイト数(0〜16)*/
    uint8_t k1[16], k2[16];
    uint8_t x[16];               /* ここまでの CBC-MAC */
    uint8_t buf[16];             /* まだ混ぜていない最後のブロック */
} crypto_aescmac_t;
int  crypto_aescmac_init(crypto_aescmac_t *c, const uint8_t *key, size_t klen);   /* klen は 16 / 32 */
void crypto_aescmac_reset(crypto_aescmac_t *c);
void crypto_aescmac_update(crypto_aescmac_t *c, const void *data, size_t n);
void crypto_aescmac_final(crypto_aescmac_t *c, uint8_t out[16]);

/* ---- AES のブロックと CBC(crypto_aes.c、AES-NI。Kerberos の AES-CTS 用、段階 14)----
 * 復号の鍵は等価な逆暗号の形(aesimc)で init が作る。cbc_enc / cbc_dec は iv を最後の暗号文のブロックに進める。
 * cbc_dec は in == out でもよい。 */
typedef struct {
    uint8_t erk[15 * 16];        /* 暗号化の鍵(AES-128 は先頭 11 個)*/
    uint8_t drk[15 * 16];        /* 復号の鍵(等価な逆暗号の順)*/
    uint32_t nr;                 /* 10 / 14 */
} crypto_aes_t;
int  crypto_aes_init(crypto_aes_t *c, const uint8_t *key, size_t klen);   /* klen は 16 / 32。それ以外は -1 */
void crypto_aes_enc_block(const crypto_aes_t *c, const uint8_t in[16], uint8_t out[16]);
void crypto_aes_dec_block(const crypto_aes_t *c, const uint8_t in[16], uint8_t out[16]);
void crypto_aes_cbc_enc(const crypto_aes_t *c, uint8_t iv[16], const void *in, void *out, size_t nblk);
void crypto_aes_cbc_dec(const crypto_aes_t *c, uint8_t iv[16], const void *in, void *out, size_t nblk);

/* ---- SMB 3.1.1 のための部品(crypto_smb.c。ufs の段階 9)----
 * MD4 と RC4 は NTLMv2(MS-NLMP)が求めるのでだけ使う。 */
void crypto_md4(const void *data, size_t len, uint8_t out[16]);
void crypto_rc4(const uint8_t *key, size_t klen, const void *in, void *out, size_t n);
/* SP800-108 のカウンタ方式、PRF は HMAC-SHA256、カウンタと L は 32 ビットの big endian、
 * Label と Context の間に 0x00(MS-SMB2 3.1.4.2)。olen は 1〜256 バイト。 */
int  crypto_kdf_ctr_hmac256(const uint8_t *key, size_t klen, const void *label, size_t llen,
                            const void *ctx, size_t clen, uint8_t *out, size_t olen);
int  crypto_smb_selftest(char *err, size_t errlen);

/* ---- X25519(crypto_x25519.c、RFC 7748)----
 * 結果が全 0(相手が小位数の点を送ってきた)なら -1。 */
int crypto_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
int crypto_x25519_keygen(uint8_t priv[32], uint8_t pub[32]);
/* 区切って進める版(ufs の段階 8。1 step 50 us のため。vfio_nvme には無い)。begin の後に step を 0 以外を返すまで呼ぶ。
 * 1 回の step は梯子を budget * 32 ビット(約 7 us)、最後の逆元を budget * 64 ビット進める。
 * 戻り値: 0 = まだ、1 = 済み(out に結果)、-1 = 済んだが全 0(小位数の点。拒否する)*/
typedef struct { uint64_t st[48]; } crypto_x25519_ctx_t;
void crypto_x25519_begin(crypto_x25519_ctx_t *c, const uint8_t scalar[32], const uint8_t point[32]);
int  crypto_x25519_step(crypto_x25519_ctx_t *c, unsigned budget, uint8_t out[32]);

/* ---- ML-KEM-1024(crypto_mlkem.c、FIPS 203)。CNSA 2.0 の鍵共有(PLAN_cnsa2.md)----
 * ek = カプセル化鍵(公開)、dk = 復号鍵(秘密)、ct = 暗号文、共有秘密は 32 バイト。 */
#define CRYPTO_MLKEM1024_EK_LEN  1568u
#define CRYPTO_MLKEM1024_DK_LEN  3168u
#define CRYPTO_MLKEM1024_CT_LEN  1568u
#define CRYPTO_MLKEM_SS_LEN      32u
/* 種 d / z から鍵を作る(FIPS 203 ML-KEM.KeyGen_internal。検算用)。 */
int crypto_mlkem1024_keygen_seed(const uint8_t d[32], const uint8_t z[32], uint8_t *ek, uint8_t *dk);
int crypto_mlkem1024_keygen(uint8_t *ek, uint8_t *dk);
/* 相手の ek が不正(係数が q 以上)なら -1。m を与える版は検算用(OpenSSL の ikme と同じ)。 */
int crypto_mlkem1024_encaps_seed(const uint8_t *ek, const uint8_t m[32], uint8_t *ct, uint8_t ss[32]);
int crypto_mlkem1024_encaps(const uint8_t *ek, uint8_t *ct, uint8_t ss[32]);
/* dk の中のハッシュが合わなければ -1。暗号文が壊れていても 0 を返し、ss は暗黙の拒否の値になる
 * (呼び出し側は失敗を知らない。その後の鍵の確認で相手と食い違う)。 */
int crypto_mlkem1024_decaps(const uint8_t *dk, const uint8_t *ct, uint8_t ss[32]);

/* ---- ECDSA P-256(crypto_p256.c、FIPS 186-5 / SEC 1、k は RFC 6979 の決定的な作り方)----
 * ufs で足した(段階 8、RPC-with-TLS のサーバの証明書の署名。vfio_nvme から写したものではない)。
 * 秘密鍵 d・ハッシュ・r / s・座標は 32 バイトのビッグエンディアン。公開鍵は 65 バイトの非圧縮形(04 || X || Y)。
 * **署名は区切って進める**(1 step 50 us、PLAN.md 4.3): sign_begin の後に sign_step を 1 を返すまで呼ぶ。
 * 1 回の sign_step はスカラー倍の窓(4 ビット)を budget 個だけ進める(窓 1 個は約 2〜3 us)。 */
typedef struct { uint64_t x[4], y[4], z[4]; } crypto_p256_pt_t;   /* 射影座標、モンゴメリ形 */
typedef struct {
    crypto_p256_pt_t tab[16];    /* 0..15 倍 */
    crypto_p256_pt_t acc;
    uint8_t  k[32];
    int      win;                /* 次に処理する窓(0..64、64 = 終わり)*/
    int      ntab;               /* 表を作り終えた数(区切って作る)*/
} crypto_p256_mul_t;
typedef struct {
    crypto_p256_mul_t m;
    int      phase;              /* 0 = スカラー倍、1 = Z の逆元(法 p)、2 = k の逆元(法 n)、3 = 済み */
    int      err;
    uint8_t  d[32];
    uint64_t z[4], k[4];         /* ハッシュ(mod n)と k(素の形)*/
    uint64_t rr[4];              /* r(素の形)*/
    uint64_t pw_acc[4], pw_base[4];   /* 区切って進める逆元(フェルマーの冪)*/
    int      pw_i;
    uint8_t  r[32], s[32];
} crypto_p256_sign_t;

/* d が 1..n-1 でなければ -1 */
int  crypto_p256_sign_begin(crypto_p256_sign_t *c, const uint8_t d[32], const uint8_t hash[32]);
/* 1 = 済み(c->r / c->s)、0 = まだ、-1 = 失敗(確率 2^-256 の r = 0 / s = 0)*/
int  crypto_p256_sign_step(crypto_p256_sign_t *c, unsigned budget);
/* 一度に全部(検算・自己検査用)*/
int  crypto_p256_sign(const uint8_t d[32], const uint8_t hash[32], uint8_t r[32], uint8_t s[32]);
/* 1 = 正しい署名、0 = 違う(公開鍵が曲線に乗らない・範囲外を含む)*/
int  crypto_p256_verify(const uint8_t pub[65], const uint8_t hash[32], const uint8_t r[32], const uint8_t s[32]);
/* d が範囲外なら -1 */
int  crypto_p256_pubkey(const uint8_t d[32], uint8_t pub[65]);
/* 署名を DER(SEQUENCE { INTEGER r, INTEGER s })へ。長さを返す(最大 72)*/
size_t crypto_p256_sig_der(const uint8_t r[32], const uint8_t s[32], uint8_t out[72]);
/* DER から r / s へ。形が違えば -1 */
int  crypto_p256_sig_from_der(const uint8_t *in, size_t n, uint8_t r[32], uint8_t s[32]);
/* 既知の値(RFC 6979 の k、参照実装と OpenSSL で確かめた)との照合 */
int  crypto_p256_selftest(char *err, size_t errlen);

/* 既知の値との照合。0=全部一致。err に最初に食い違った項目名を入れる。 */
int crypto_selftest(char *err, size_t errlen);

#endif /* CRYPTO_H */
