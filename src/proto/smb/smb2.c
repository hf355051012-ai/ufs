/*=================================================================
 * SMB2 / 3.1.1 のプロトコル(段階 9)。説明は smb2.h。
 *
 * 要求 1 つ(複合なら全部)を 1 つの枠で処理する。run() が複合の要求を先頭から順に dispatch() へ渡し、
 * FS を待つものは cont に続きを置いて SMB_PENDING を返す(FS の完了で op_done() が続きを呼び、run() に戻る)。
 * 応答は 8 バイト揃えで並べ、最後に finish() が各応答の頭(クレジット・NextCommand)を仕上げてから、
 * 前認証のハッシュ・署名・暗号を掛ける(署名は複合の各応答ごと、暗号は全体を 1 つに)。
 *
 * 前認証の完全性(MS-SMB2 3.3.5.4 / 3.3.5.5): 接続の値 = SHA-512(0^64 || NEGOTIATE の要求 || その応答)。
 * セッションの値 = 接続の値から、SESSION_SETUP の要求と MORE_PROCESSING_REQUIRED の応答を順に足す。
 * 最後の要求を足した値を Context にして SP800-108 で鍵を作る(最後の応答は足さず、作った鍵で署名する)。
 *
 * どのコアで動くか(段階 29.5d、PLAN.md 3.8 の (8c)): 要求は接続のコアが、区間(vsec_enter)の中で最後まで進める。
 *   - セッション・チャネル・ツリーの表と、接続の終わりの片付けは、プロトコルのコアの独占の中でだけ変える。だから区間の中では錠なしで読める。
 *   - 接続の状態(conn_t)は接続のコアだけが触る。通番の窓だけは、渡した要求の答えも広げるので、接続ごとの錠(ml)で守る。
 *   - 待つ要求とブレークの知らせは 1 つの錠(s_al)で守る。順は、ファイルの区画のロック → s_al。
 *   - ここでは進められない要求は SMB2_MOVE を返す(SESSION_SETUP など。ファイルの側も)。枠ごとプロトコルのコアへ渡し(SMB_MOVE)、
 *     独占の中で、いまの要求(MV_RUN)・続き(MV_CONT)・待ちのやり直し(MV_RERUN)を始めからやり直す。
 * ===============================================================*/
#include "vfs_undo.h"   /* 一番初めに(書き込みの記録。段階 29.6a)*/
#include "smb2.h"
#include "vfs_part.h"
#include "kpool.h"
#include "klock.h"
#include "kcmem.h"
#include "smb_share.h"
#include "smb_int.h"
#include "osal.h"
#include "klib.h"
#include "krb5.h"
/* 記録を取らない関数のうち、プロトコルの領域へ書くもの(引数を 2 回評価する: 副作用のある式を渡さない)*/
#define crypto_wipe(p, n)            (vundo_note((p), (n)), (crypto_wipe)((p), (n)))
#define crypto_aesgcm_init(k, a, n)  (vundo_note((k), sizeof(*(k))), (crypto_aesgcm_init)((k), (a), (n)))
#define crypto_aescmac_init(k, a, n) (vundo_note((k), sizeof(*(k))), (crypto_aescmac_init)((k), (a), (n)))
#define smb_svc_remote(c, ip)        (vundo_note((ip), sizeof(*(ip))), (smb_svc_remote)((c), (ip)))

/* ---- 定数(MS-SMB2 2.2)---- */
enum {
    CMD_NEGOTIATE = 0, CMD_SESSION_SETUP = 1, CMD_LOGOFF = 2, CMD_TREE_CONNECT = 3, CMD_TREE_DISCONNECT = 4,
    CMD_CREATE = 5, CMD_CLOSE = 6, CMD_FLUSH = 7, CMD_READ = 8, CMD_WRITE = 9, CMD_LOCK = 10, CMD_IOCTL = 11,
    CMD_CANCEL = 12, CMD_ECHO = 13, CMD_QUERY_DIRECTORY = 14, CMD_CHANGE_NOTIFY = 15, CMD_QUERY_INFO = 16,
    CMD_SET_INFO = 17, CMD_OPLOCK_BREAK = 18, CMD_MAX_ = 19,
};
enum {
    FL_SERVER_TO_REDIR = 0x1u, FL_ASYNC = 0x2u, FL_RELATED = 0x4u, FL_SIGNED = 0x8u, FL_PRIORITY = 0x70u,
    FL_DFS = 0x10000000u, FL_REPLAY = 0x20000000u,
};
/* 状態の値は smb_int.h */

enum { NC_PREAUTH = 1, NC_ENCRYPTION = 2, NC_COMPRESSION = 3, NC_NETNAME = 5, NC_TRANSPORT = 6, NC_RDMA = 7, NC_SIGNING = 8 };
enum { CIPHER_AES128_CCM = 1, CIPHER_AES128_GCM = 2, CIPHER_AES256_CCM = 3, CIPHER_AES256_GCM = 4 };
enum { SIGN_HMAC_SHA256 = 0, SIGN_AES_CMAC = 1, SIGN_AES_GMAC = 2 };
enum { SECMODE_SIGNING_ENABLED = 1u, SECMODE_SIGNING_REQUIRED = 2u };
enum { SESSF_IS_GUEST = 1u, SESSF_IS_NULL = 2u, SESSF_ENCRYPT_DATA = 4u };
enum { SHAREF_ENCRYPT_DATA = 0x8000u };

#define DIALECT_311 0x0311u
#define SMB_SESSIONS 1088u   /* 1,024 台の客 + 余り(段階 10、PLAN.md 7.1 の区切り C)。SessionId の下 16 ビット = 0x1000 + 番号 */
#define SMB_TREES    4000u   /* TreeId の下 12 ビット = 番号 + 1(客 1 台で共有と IPC$ の 2 つを張ることがある)*/
_Static_assert(0x1000u + SMB_SESSIONS <= 0x10000u, "SessionId の下 16 ビットに入る数");
_Static_assert(SMB_TREES < 0xFFFu, "TreeId の下 12 ビットに入る数");
#define SMB_CREDITS_MAX 8192u   /* Samba の既定(smb2 max credits)と同じ。通番の窓(s_midw)の幅でもある。64 の倍数 */
#define SMB_COMPOUND_MAX 32u
#define SMB_HOLD_MAX 8u       /* 中間応答なしで待つときに抱える前の答えの数 */
#define DONE  0
#define ASYNC 1

typedef struct {
    int      in_use;
    uint32_t gen;
    int      negotiated;
    uint16_t dialect;
    uint16_t cipher;           /* 0 = 暗号なし */
    uint16_t sign_alg;
    uint16_t cli_secmode;
    uint32_t cli_caps;
    uint8_t  client_guid[16];
    uint8_t  preauth[64];
    /* 通番の窓(MS-SMB2 3.3.1.1 の CommandSequenceWindow): 使ってよい MessageId は [mid_low, mid_low + mid_n)のうち
     * s_midw に印の無いもの。クレジットを渡すと上へ広がり、下から続けて使われた分だけ下が進む */
    uint64_t mid_low;
    uint32_t mid_n;
    uint8_t  authed;           /* 名前のある認証が通った(MS-SMB2 の ConstrainedConnection が FALSE)*/
    uint32_t ip;
    /* この接続へ送るもの(ブレークの知らせと、起きた待つ要求)の数。smb2_async_ready が接続ごと・step ごとに何度も
     * 呼ばれるので、待ちの表を舐めずに答えるため(段階 10、PLAN.md 7.1 の区切り D)。いまの世代(gen)のものだけ数え、
     * 世代の変わる smb2_conn_open で 0 に戻る(rdy_cnt)*/
    uint32_t rdy;
    volatile uint32_t ml;      /* mid_low・mid_n と s_midw の錠 */
} conn_t;

/* 署名の鍵(セッションの最初のチャネルと、結び付けた各チャネルが持つ。方式は接続ごとに交渉する)*/
typedef struct {
    uint16_t alg;              /* SIGN_* */
    uint8_t  key[16];
    crypto_aescmac_t cmac;
    crypto_aesgcm_t gmac;
} signk_t;

enum { SS_FREE = 0, SS_IN_PROGRESS = 1, SS_VALID = 2, SS_DYING = 3 };   /* DYING = 消したが、待つ要求の答えに鍵が要る */
typedef struct {
    int      st;
    uint64_t id;
    uint32_t ci, cgen;
    uint8_t  reauth;
    uint8_t  anonymous;
    uint8_t  signing_required;
    uint8_t  encrypt_data;
    uint8_t  has_keys;
    uint32_t uid, gid;
    char     user[64];
    int64_t  expire_sec;       /* 段階 14.2: Kerberos のチケットの終わり(1970 年からの秒、0 = 期限なし。MS-SMB2 3.3.5.2.9)*/
    smb_ntlm_t ntlm;
    uint8_t  preauth[64];
    uint8_t  reauth_key[32];   /* 認証のやり直しの間、元のセッション鍵を持っておく */
    uint32_t reauth_keylen;
    signk_t  sk;               /* 最初のチャネル(セッションを作った接続)の署名の鍵 */
    crypto_aesgcm_t enc, dec;  /* enc = サーバ → 客、dec = 客 → サーバ(GCM と CCM の両方の鍵の展開)*/
    uint16_t cipher;           /* CIPHER_*(0 = 暗号なし)*/
    uint8_t  nonce_pfx[4];
    uint64_t nonce_ctr;
    uint64_t t_created;
} sess_t;

typedef struct {
    int      in_use;
    uint32_t id;
    uint32_t si;               /* セッションの番号 */
    uint64_t sess_id;
    int      share;            /* 共有の番号と足した回(smb_share.h)*/
    uint32_t share_gen;
} tree_t;


#define A_INC(v) (void)__atomic_fetch_add(&(v), 1u, __ATOMIC_RELAXED)
#define A_DEC(v) (void)__atomic_fetch_sub(&(v), 1u, __ATOMIC_RELAXED)
/* 段階 29.4(vfs_part.h): 接続・セッション・チャネル・ツリー・待つ要求・知らせは「客の状態」で、組はセッション(か接続)の番号。鎖の頭は
 * どれも接続かセッションの番号で引くので、1 つの頭を触るのは 1 つの区画だけ。空きは原子的に取り、区画をまたぐ数は原子的に足す */
static conn_t  s_conn[SMB_CONNS];
_Static_assert(SMB_CREDITS_MAX % 64u == 0u, "通番の印は 64 個ずつ");
static uint64_t s_midw[SMB_CONNS][SMB_CREDITS_MAX / 64u];   /* 使った通番の印(番号 % SMB_CREDITS_MAX。窓の外は必ず 0)*/
/* 接続の ClientGuid の要約(16 バイトを 4 バイトに畳んだもの)。smb2_guid_sess が全部のセッションを見るとき、
 * 合わない接続の conn_t を触らずに飛ばすため(段階 10、PLAN.md 7.1 の区切り D)。client_guid を書くところで一緒に書く */
static uint32_t s_cguid_h[SMB_CONNS];
static inline uint32_t guid_h(const uint8_t g[16]) { return kld_le32(g) ^ kld_le32(g + 4) ^ kld_le32(g + 8) ^ kld_le32(g + 12); }
static sess_t  s_sess[SMB_SESSIONS];
/* セッションの持ち主の接続の影(段階 10): 接続が切れたときに全部のセッションの大きな構造体(1 つ約 3 KiB)を舐めないため。
 * cgen = 0 は FREE。s_sess[].ci / cgen / st を書くところで一緒に書く(sess_own()) */
static struct { uint32_t ci, cgen; } s_sown[SMB_SESSIONS];
static inline void sess_own(uint32_t si) { s_sown[si].ci = s_sess[si].ci; s_sown[si].cgen = s_sess[si].cgen; }
static inline void sess_unown(uint32_t si) { s_sown[si].ci = 0; __atomic_store_n(&s_sown[si].cgen, 0u, __ATOMIC_RELEASE); }   /* 本体を FREE にした後に呼ぶ(空きになる)*/
/* SessionId から番号(~0 = 範囲の外)。見つけた後で id と状態を確かめること */
static inline uint32_t sess_idx_of(uint64_t id)
{
    const uint32_t lo = (uint32_t)(id & 0xFFFFu);
    return (lo >= 0x1000u && lo - 0x1000u < SMB_SESSIONS) ? lo - 0x1000u : ~0u;
}
/* id の有効なセッション(~0 = 無い)*/
static inline uint32_t sess_valid_by_id(uint64_t id)
{
    const uint32_t i = sess_idx_of(id);
    return (i != ~0u && s_sess[i].st == SS_VALID && s_sess[i].id == id) ? i : ~0u;
}
static tree_t  s_tree[SMB_TREES];

/* マルチチャネル(MS-SMB2 3.3.5.5.2): 既にあるセッションに別の接続を結び付けたもの。セッションの最初の接続は sess_t が持ち、
 * 2 本目からをここに持つ。署名の鍵はチャネルごと(結び付けの交換の前認証のハッシュから導く)、暗号の鍵はセッションで共通 */
#define SMB_CHANS 2048u          /* 1,024 台の客が 2 本ずつ張れる数(1 個約 1.9 KiB。段階 10、PLAN.md 7.1 の区切り D)*/
#define SMB_CHANS_PER_SESS 32u   /* 1 セッションのチャネル(最初の接続を含む)。Windows Server 2012 R2 / 2016 と同じ上限 */
_Static_assert(SMB_CHANS % 64u == 0u && SMB_CHANS < 0xFFFFu, "使っている印は 64 個ずつ、鎖の番号は 16 ビット");
enum { CH_FREE = 0, CH_BINDING = 1, CH_VALID = 2 };
typedef struct {
    int      st;
    uint32_t si;
    uint64_t sid;
    uint8_t  preauth[64];
    smb_ntlm_t ntlm;
    signk_t  sk;
} chan_t;
static chan_t s_chan[SMB_CHANS];
/* 表を頭から舐めないための手当て(段階 10、PLAN.md 7.1 の区切り D):
 *   - 接続(ci / cgen)は本体から影の s_cown(1 個 8 バイト。cgen = 0 は空き)へ移した。読み書きは影だけ
 *     (本体に無いので書き漏らしはコンパイラが見つける)。接続が切れたときはこの影だけを見る
 *   - セッションごとの鎖(s_chead / s_cnext。番号 + 1、0 = 終わり。番号の小さい順に並べ、前と同じ順に見つかる)。
 *     セッションのチャネルを探すのは鎖の上だけ(1 本に高々 SMB_CHANS_PER_SESS - 1 個)
 *   - 空きは使っている印(s_cused)で番号の小さいものから取る(前と同じ番号を選ぶ)
 *   - 接続ごとのチャネルの数(s_cnch。世代は問わない)。0 なら接続が切れたときに影も見ない */
static struct { uint32_t ci, cgen; } s_cown[SMB_CHANS];
static uint16_t s_chead[SMB_SESSIONS];
static uint16_t s_cnext[SMB_CHANS];
static uint64_t s_cused[SMB_CHANS / 64u];
static uint16_t s_cnch[SMB_CONNS];
static inline int chan_on(uint32_t k, uint32_t ci, uint32_t gen) { return s_cown[k].cgen == gen && s_cown[k].ci == ci; }
/* 統計はコアごとに数え、表示で合計する(段階 29.5d)*/
#define PER_CORE(T, name) static T name[SMP_MAX_CORES] __attribute__((aligned(64)))
typedef struct { uint64_t binds, bind_fail, moved; } __attribute__((aligned(64))) mc_t;
PER_CORE(mc_t, s_mcs);
#define s_mc s_mcs[smp_core_index()]
static uint32_t s_ncores;      /* 使うコアの数(smb2_cmem)*/
void smb_st_sum(void *out, const void *in, size_t one)
{
    uint64_t *const d = (uint64_t *)out;
    kmemset(out, 0, one);
    for (uint32_t c = 0; c < s_ncores; c++)
        for (size_t i = 0; i < one / 8u; i++) d[i] += ((const uint64_t *)in)[c * (one / 8u) + i];
}
static void chan_free(chan_t *c);
static uint8_t s_server_guid[16];
static uint64_t s_sess_ctr;
#define s_sess_ctr VU_ST(s_sess_ctr)
static uint32_t s_tree_ctr;
#define s_tree_ctr VU_ST(s_tree_ctr)
static uint32_t s_tree_free_hint;   /* 空いたツリーを探し始める番号 */
#define s_tree_free_hint VU_ST(s_tree_free_hint)
/* ツリーの持ち主のセッションの影(区切り E): 番号 + 1(0 = 空き)。セッションを消すときに 4,000 個のツリーの構造体
 * (125 KiB)を舐めず、2 バイトの配列だけを見る。s_tcnt = セッションごとのツリーの数(0 なら見ない)*/
static uint16_t s_tsi[SMB_TREES];
static uint16_t s_tcnt[SMB_SESSIONS];
_Static_assert(SMB_SESSIONS < 0xFFFFu, "s_tsi はセッションの番号 + 1 を 16 ビットに");
static void tree_release(uint32_t ti)
{
    s_tree[ti].in_use = 0;
    if (s_tsi[ti] != 0u) { s_tcnt[s_tsi[ti] - 1u]--; __atomic_store_n(&s_tsi[ti], 0, __ATOMIC_RELEASE); }   /* 空きになる */
}
static int     s_encrypt_all, s_sign_required;
static uint64_t s_boot_ft;

typedef struct {
    uint64_t msgs, cmds[CMD_MAX_ + 1], errs[CMD_MAX_ + 1];
    uint64_t encrypted_in, decrypt_fail, sign_ok, sign_bad, unsigned_denied, enc_denied;
    uint64_t krb_prep;          /* 準備で Kerberos の検証を始めた(段階 14.2)*/
    uint64_t expired;           /* 期限の切れたセッションで断った */
    uint64_t sessions, logons_ok, logons_fail, trees;
    uint64_t not_smb2, bad_hdr, neg_again, before_neg, bad_mid;
    uint64_t stale;             /* FS の完了を待つ間に、セッションかツリーが消えていた */
    uint64_t to_home, to_excl;  /* プロトコルのコアへ / 独占へ回した要求 */
} __attribute__((aligned(64))) st_t;
PER_CORE(st_t, s_sts);
#define s_st s_sts[smp_core_index()]

/* 応答 1 つの後始末の情報(finish で使う)*/
enum { PA_NONE = 0, PA_CONN = 1, PA_SESS = 2, PA_CHAN = 3 };
typedef struct {
    uint32_t off;
    uint32_t si;               /* 署名に使うセッション(~0 = 署名しない)*/
    uint8_t  sign;
    uint8_t  preauth;          /* PA_* */
    uint16_t credit_req, charge;
    uint8_t  nocredit;         /* クレジットを渡さない(待った要求の最後の答え・ブレークの知らせ)*/
    uint8_t  tomb;             /* 0 でなければ、消したセッションの控え(s_tomb の番号 + 1)の鍵で署名する */
    uint16_t chan;             /* PA_CHAN の前認証を足すチャネル(表の番号。SMB_CHANS が 256 を超えたので 16 ビット。区切り D)*/
} chunk_t;

/* 枠ごとの複合の情報。枠と同じ番号で持つ(smb_req_t を大きくしないため)*/
typedef struct {
    chunk_t  ch[SMB_COMPOUND_MAX];
    uint32_t n;
    uint32_t destroy_si;       /* LOGOFF: 応答に署名した後で消すセッション(~0 = 無い)*/
    uint32_t hold;             /* 仕上げるまで消してほしくない、消しかけ(DYING)のセッションの番号 + 1(0 = 無い)*/
} fin_t;
static fin_t *s_fin;           /* 枠の数だけ(smb2_cmem)*/
void smb2_cmem(void *m, uint32_t n) { s_ncores = ((cmem_t *)m)->ncores; CMEM((cmem_t *)m, s_fin, n, "SMB の応答の後始末"); }
/* セッションごとの、上の hold の数と、「消しかけのセッションに答え終えたかもしれない」の印(smb2_async_tick が見て消す)*/
static uint32_t s_shold[SMB_SESSIONS];
static volatile uint32_t s_dying;
static void hold_put(uint32_t k)
{
    const uint32_t h = s_fin[k].hold;
    if (h == 0u) return;
    s_fin[k].hold = 0;
    A_DEC(s_shold[h - 1u]);
    __atomic_store_n(&s_dying, 1u, __ATOMIC_RELEASE);
}
void smb2_slot_end(smb_slot_t *sl) { hold_put(sl->idx); }

static uint32_t slot_no(smb_slot_t *sl);

/* ---- 小物 ---- */
uint64_t smb_filetime(uint64_t unix_ns) { return unix_ns / 100u + 116444736000000000ull; }
uint64_t smb_now_filetime(void) { return smb_filetime(osal_wallclock_ns()); }

int smb_utf16_to_utf8(const uint8_t *in, uint32_t inlen, char *out, uint32_t cap)
{
    uint32_t o = 0;
    if (inlen & 1u) return -1;
    for (uint32_t i = 0; i < inlen; i += 2u) {
        uint32_t c = kld_le16(in + i);
        if (c >= 0xD800u && c <= 0xDBFFu) {
            if (i + 3u >= inlen) return -1;
            const uint32_t d = kld_le16(in + i + 2);
            if (d < 0xDC00u || d > 0xDFFFu) return -1;
            c = 0x10000u + ((c - 0xD800u) << 10) + (d - 0xDC00u);
            i += 2u;
        } else if (c >= 0xDC00u && c <= 0xDFFFu) {
            return -1;
        }
        if (c == 0) return -1;
        uint32_t need = c < 0x80u ? 1u : c < 0x800u ? 2u : c < 0x10000u ? 3u : 4u;
        if (o + need + 1u > cap) return -1;
        if (need == 1u) out[o++] = (char)c;
        else if (need == 2u) { out[o++] = (char)(0xC0u | (c >> 6)); out[o++] = (char)(0x80u | (c & 0x3Fu)); }
        else if (need == 3u) {
            out[o++] = (char)(0xE0u | (c >> 12)); out[o++] = (char)(0x80u | ((c >> 6) & 0x3Fu));
            out[o++] = (char)(0x80u | (c & 0x3Fu));
        } else {
            out[o++] = (char)(0xF0u | (c >> 18)); out[o++] = (char)(0x80u | ((c >> 12) & 0x3Fu));
            out[o++] = (char)(0x80u | ((c >> 6) & 0x3Fu)); out[o++] = (char)(0x80u | (c & 0x3Fu));
        }
    }
    out[o] = 0;
    return (int)o;
}

int smb_utf8_to_utf16(const char *in, uint8_t *out, uint32_t cap)
{
    const uint8_t *p = (const uint8_t *)in;
    uint32_t o = 0;
    while (*p) {
        uint32_t c, n;
        if (p[0] < 0x80u) { c = p[0]; n = 1; }
        else if ((p[0] & 0xE0u) == 0xC0u) { c = p[0] & 0x1Fu; n = 2; }
        else if ((p[0] & 0xF0u) == 0xE0u) { c = p[0] & 0x0Fu; n = 3; }
        else if ((p[0] & 0xF8u) == 0xF0u) { c = p[0] & 0x07u; n = 4; }
        else return -1;
        for (uint32_t k = 1; k < n; k++) {
            if ((p[k] & 0xC0u) != 0x80u) return -1;
            c = (c << 6) | (p[k] & 0x3Fu);
        }
        p += n;
        if (c >= 0x10000u) {
            if (o + 4u > cap) return -1;
            c -= 0x10000u;
            kst_le16(out + o, (uint16_t)(0xD800u + (c >> 10)));
            kst_le16(out + o + 2, (uint16_t)(0xDC00u + (c & 0x3FFu)));
            o += 4u;
        } else {
            if (o + 2u > cap) return -1;
            kst_le16(out + o, (uint16_t)c);
            o += 2u;
        }
    }
    return (int)o;
}

static void sha512_2(uint8_t h[64], const uint8_t *m, uint32_t n)
{
    crypto_hash_ctx_t c;
    crypto_hash_init(&c, CRYPTO_SHA512);
    crypto_hash_update(&c, h, 64);
    crypto_hash_update(&c, m, n);
    vundo_note(h, 64);
    crypto_hash_final(&c, h);
}

static uint32_t align8(uint32_t v) { return (v + 7u) & ~7u; }

/* 使っている印(1 ビット = 表の 1 個)で、空いている最も小さい番号(~0 = 無い)。表の本体を舐めずに空きを探す
 * (段階 10、PLAN.md 7.1 の区切り D。番号の小さいものから取るのは前の「頭から探す」と同じ)*/

/* ---- 要求と応答の場所 ---- */
static const uint8_t *qh(smb_slot_t *sl) { return sl->msg + sl->r.in_off; }
static const uint8_t *qb(smb_slot_t *sl) { return sl->msg + sl->r.in_off + SMB_HDR; }
static uint32_t qblen(smb_slot_t *sl) { return sl->r.in_len - SMB_HDR; }
static uint8_t *body(smb_slot_t *sl) { return sl->rp + SMB_REP_BODY; }
static uint8_t *rh(smb_slot_t *sl) { return body(sl) + sl->r.out_off; }
static uint8_t *rb(smb_slot_t *sl) { return body(sl) + sl->r.out_off + SMB_HDR; }
static uint32_t rcap(smb_slot_t *sl) { return sl->rep_cap - sl->r.out_off - SMB_HDR; }
static void set_blen(smb_slot_t *sl, uint32_t n) { sl->r.out_len = sl->r.out_off + SMB_HDR + n; }

/* 要求の中の (off, len) が要求の体に入っているか。off はヘッダの先頭から */
static int in_range(smb_slot_t *sl, uint32_t off, uint32_t len)
{
    return off >= SMB_HDR && off <= sl->r.in_len && len <= sl->r.in_len - off;
}

static int err(smb_slot_t *sl, uint32_t st)
{
    uint8_t *b = rb(sl);
    kmemset(b, 0, 9);
    kst_le16(b, 9);
    set_blen(sl, 9);
    sl->r.status = st;
    return DONE;
}

/* ---- 共有・セッション・ツリー ---- */
/* ツリーの共有(NULL = もう無い)*/
static smb_share_t *share_of(uint32_t ti)
{
    smb_share_t *sh = smb_share_get(s_tree[ti].share);
    return sh && sh->gen == s_tree[ti].share_gen ? sh : NULL;
}

/* 共有を外した後: その共有のツリーを TREE_DISCONNECT と同じに閉じる。後の要求は NETWORK_NAME_DELETED */
uint32_t smb2_share_gone(void)
{
    uint32_t n = 0;
    vsec_excl_begin();
    for (uint32_t t = 0; t < SMB_TREES; t++) {
        if (!s_tree[t].in_use || share_of(t) != NULL) continue;
        const uint32_t si = s_tree[t].si;
        smb2_file_drop(si, t, 0);
        smb2_async_cancel_tree(si, t, ST_CANCELLED);
        tree_release(t);
        n++;
    }
    vsec_excl_end();
    return n;
}

void smb2_set_encrypt_all(int on) { s_encrypt_all = on ? 1 : 0; }
void smb2_set_signing_required(int on) { s_sign_required = on ? 1 : 0; }

static int ascii_ieq(const char *a, const char *b)
{
    for (;; a++, b++) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
        if (x == 0) return 1;
    }
}

static int async_refs(uint32_t si);
/* 独占の中で呼ぶ */
static void sess_free(uint32_t si)
{
    sess_t *s = &s_sess[si];
    if (s->st == SS_DYING) {
        if (!async_refs(si) && __atomic_load_n(&s_shold[si], __ATOMIC_ACQUIRE) == 0u) { crypto_wipe(s, sizeof(*s)); s->st = SS_FREE; sess_unown(si); }
        return;
    }
    smb2_file_drop(si, ~0u, 1);   /* LOGOFF でも durable は切れた形で残す(durable-open.reopen4)*/
    smb2_async_cancel_tree(si, ~0u, ST_CANCELLED);
    for (unsigned t = 0; s_tcnt[si] != 0u && t < SMB_TREES; t++) if (s_tsi[t] == si + 1u) tree_release(t);   /* 影だけを見る(区切り E)*/
    while (s_chead[si] != 0u) chan_free(&s_chan[s_chead[si] - 1u]);   /* このセッションの鎖の全部(区切り D)*/
    if (async_refs(si)) { s->st = SS_DYING; return; }   /* 待つ要求に答え終えてから消す */
    crypto_wipe(s, sizeof(*s));
    s->st = SS_FREE;
    sess_unown(si);
}

/* この接続の、id のセッション(~0 = 無い)。結び付けたチャネルの接続からも引ける */
static uint32_t sess_find(smb_slot_t *sl, uint64_t id)
{
    if (id == 0) return ~0u;
    {
        const uint32_t i = sess_idx_of(id);   /* 番号は id に入っている(段階 10)*/
        const sess_t *s = i != ~0u ? &s_sess[i] : NULL;
        if (s && (s->st == SS_IN_PROGRESS || s->st == SS_VALID) && s->id == id && s->ci == sl->ci && s->cgen == sl->gen) return i;
        /* 結び付けたチャネル: セッション i の鎖だけを見る(s_sess[c->si].id == id なら c->si は id の番号 i。区切り D)*/
        if (s == NULL || s->st != SS_VALID || s->id != id) return ~0u;
        for (uint32_t n = s_chead[i]; n != 0u; n = s_cnext[n - 1u]) {
            const chan_t *c = &s_chan[n - 1u];
            if (c->st == CH_VALID && c->sid == id && chan_on(n - 1u, sl->ci, sl->gen)) return i;
        }
    }
    return ~0u;
}

/* セッション si の、接続 (ci, gen) で使う署名の鍵 */
static const signk_t *sk_for(uint32_t si, uint32_t ci, uint32_t gen)
{
    const sess_t *s = &s_sess[si];
    if (s->ci == ci && s->cgen == gen) return &s->sk;
    for (uint32_t n = s_chead[si]; n != 0u; n = s_cnext[n - 1u]) {   /* セッションの鎖(区切り D)*/
        const chan_t *c = &s_chan[n - 1u];
        if (c->st == CH_VALID && c->sid == s->id && chan_on(n - 1u, ci, gen)) return &c->sk;
    }
    return &s->sk;
}

/* 認証のやり直しに失敗して消したセッションの署名の鍵の控え(接続ごと)。そのセッションへの後の要求の
 * USER_SESSION_DELETED に署名するため(客は署名を求めたセッションの答えに署名の印が無いと接続を切る。
 * session.bind_invalid_auth)。古いものから上書きする */
#define SMB_TOMBS 8u
typedef struct {
    uint64_t id;
    uint32_t ci, cgen;
    uint8_t  in_use;
    signk_t  sk;
} tomb_t;
static tomb_t s_tomb[SMB_TOMBS];
static uint32_t s_tomb_next;

static void tomb_put(uint64_t id, uint32_t ci, uint32_t cgen, const signk_t *sk)
{
    tomb_t *t = &s_tomb[vundo_seq32(&s_tomb_next) % SMB_TOMBS];
    crypto_wipe(t, sizeof(*t));
    t->id = id;
    t->ci = ci;
    t->cgen = cgen;
    t->sk = *sk;
    t->in_use = 1;
}

/* セッション si の鍵を、最初の接続と結び付けた各チャネルの接続の分だけ控える(sess_free の前に呼ぶ)*/
static void tomb_sess(uint32_t si)
{
    const sess_t *s = &s_sess[si];
    if (!s->has_keys) return;
    tomb_put(s->id, s->ci, s->cgen, &s->sk);
    for (uint32_t n = s_chead[si]; n != 0u; n = s_cnext[n - 1u]) {   /* 番号の順(控えの上書きの順が前と同じ。区切り D)*/
        const chan_t *c = &s_chan[n - 1u];
        if (c->st == CH_VALID && c->sid == s->id) tomb_put(s->id, s_cown[n - 1u].ci, s_cown[n - 1u].cgen, &c->sk);
    }
}

static uint32_t tomb_find(smb_slot_t *sl, uint64_t id)
{
    for (unsigned i = 0; i < SMB_TOMBS; i++)
        if (s_tomb[i].in_use && s_tomb[i].id == id && s_tomb[i].ci == sl->ci && s_tomb[i].cgen == sl->gen) return i;
    return ~0u;
}

/* チャネルを取る(段階 10、PLAN.md 7.1 の区切り D): 空いている最も小さい番号を、セッション si の鎖へ番号の順に入れる。
 * NULL = 表が一杯 */
static chan_t *chan_alloc(uint32_t si, uint64_t sid, uint32_t ci, uint32_t gen)
{
    const uint32_t k = kpool_take(s_cused, SMB_CHANS, vpart_from(vpart_client(si), SMB_CHANS / 64u));
    if (k == SMB_CHANS) return NULL;
    chan_t *ch = &s_chan[k];
    kmemset(ch, 0, sizeof(*ch));
    ch->st = CH_BINDING;
    ch->si = si;
    ch->sid = sid;
    s_cown[k].ci = ci;
    s_cown[k].cgen = gen;
    s_cnch[ci]++;
    uint16_t *p = &s_chead[si];
    while (*p != 0u && (uint32_t)*p - 1u < k) p = &s_cnext[*p - 1u];
    s_cnext[k] = *p;
    *p = (uint16_t)(k + 1u);
    return ch;
}

static void chan_free(chan_t *c)
{
    const uint32_t k = (uint32_t)(c - s_chan);
    if (c->st != CH_FREE) {
        /* セッションの鎖から外す(高々 31 個をたどる)*/
        uint16_t *p = &s_chead[c->si];
        while (*p != 0u && (uint32_t)*p - 1u != k) p = &s_cnext[*p - 1u];
        if (*p != 0u) *p = s_cnext[k];
        s_cnext[k] = 0;
        s_cnch[s_cown[k].ci]--;
    }
    const int was = c->st != CH_FREE;
    crypto_wipe(c, sizeof(*c));
    c->st = CH_FREE;
    s_cown[k].ci = 0;
    s_cown[k].cgen = 0;
    if (was) kpool_put(s_cused, k);   /* 最後に空ける(ほかのコアがすぐに取る)*/
}

static uint32_t tree_find(uint32_t si, uint32_t id)
{
    /* 番号は TreeId の下 12 ビットに入っている(段階 10)*/
    const uint32_t i = (id & 0xFFFu) - 1u;
    if (i < SMB_TREES && s_tree[i].in_use && s_tree[i].si == si && s_tree[i].id == id) return i;
    return ~0u;
}

static volatile uint32_t s_al __attribute__((aligned(64)));   /* 待つ要求と知らせの錠(s_async・s_ash・s_notice と、その鎖・数え・conn_t.rdy)*/
static inline void al_take(void) { (void)klock_take(&s_al); }   /* 持ったまま止まったコアから取り上げたときは、全部を立て直す(vsec_core_lost)*/
static inline void al_give(void) { klock_give(&s_al); }
/* プロトコルのコア で、接続を渡す前に */
void smb2_conn_open(uint32_t ci, uint32_t gen)
{
    conn_t *c = &s_conn[ci];
    al_take();
    kmemset(c, 0, sizeof(*c));
    c->in_use = 1;
    c->gen = gen;
    c->mid_low = 0;
    c->mid_n = 1;   /* 最初は 0 番だけ */
    kmemset(s_midw[ci], 0, sizeof(s_midw[ci]));
    s_cguid_h[ci] = guid_h(c->client_guid);
    smb_svc_remote(ci, &c->ip);
    al_give();
}

static void async_conn_gone(uint32_t ci, uint32_t gen);
/* 段階 13.4 の調べ: よくある誤り(名前が無い・閉じた・続きが無い・終わりなど)のほかの誤りの応答をログに出す(60 回まで)*/
static void err_note(uint16_t cmd, uint32_t st)
{
    static unsigned n;
    if (st == 0xC0000034u || st == 0xC0000035u || st == 0xC0000128u || st == 0x80000006u || st == 0xC0000011u ||
        st == 0x80000005u || st == 0x00000103u || st == 0xC000003Au || st == 0xC0000016u || n >= 60u) return;
    n++;
    osal_log(OSAL_LOG_INFO, "smb2: コマンド %u が %08x で答えた\n", cmd, st);
}

int g_smb2_nodurable;   /* 段階 13.4: 1 の間に消える接続のセッションは、durable な開いたものも閉じる(smb_svc_drop_ip)*/
void smb2_conn_gone(uint32_t ci, uint32_t gen)   /* 独占の中で呼ぶ。同じ接続に 2 度呼んでもよい */
{
    if (!s_conn[ci].in_use || s_conn[ci].gen != gen) return;
    /* この接続のチャネル: 接続の影(1 個 8 バイト)だけを見る。この接続のチャネルが 1 つも無ければ見ない(区切り D)*/
    if (s_cnch[ci] != 0u)
        for (unsigned k = 0; k < SMB_CHANS; k++) if (chan_on(k, ci, gen)) chan_free(&s_chan[k]);
    /* セッションの最初の接続が切れても、結び付けたチャネルが残っていればそちらへ移して続ける。
     * 持ち主の影(s_sown、1 つ 8 バイト)で探す(1,088 個の大きな構造体を舐めない)*/
    for (unsigned i = 0; i < SMB_SESSIONS; i++) {
        if (s_sown[i].cgen != gen || s_sown[i].ci != ci) continue;
        sess_t *s = &s_sess[i];
        if (s->st != SS_VALID || s->ci != ci || s->cgen != gen) continue;
        for (uint32_t n = s_chead[i]; n != 0u; n = s_cnext[n - 1u]) {   /* セッションの鎖を番号の順に(区切り D)*/
            chan_t *c = &s_chan[n - 1u];
            if (c->st != CH_VALID || c->sid != s->id) continue;
            s->ci = s_cown[n - 1u].ci;
            s->cgen = s_cown[n - 1u].cgen;
            sess_own(i);
            s->sk = c->sk;
            chan_free(c);
            s_mc.moved++;
            break;
        }
    }
    async_conn_gone(ci, gen);   /* セッションを移した後で(続くセッションの待つ要求は残す)*/
    for (unsigned i = 0; i < SMB_SESSIONS; i++) {
        if (s_sown[i].cgen != gen || s_sown[i].ci != ci) continue;
        if (s_sess[i].st == SS_FREE || s_sess[i].ci != ci || s_sess[i].cgen != gen) continue;
        if (s_sess[i].st != SS_DYING) {
            if (g_smb2_nodurable) smb2_file_drop(i, ~0u, 0);   /* IP を返す: 客は相手側で開き直す */
            sess_free(i);   /* durable は切れた形で残す */
        }
        if (s_sess[i].st == SS_DYING) { crypto_wipe(&s_sess[i], sizeof(s_sess[i])); s_sess[i].st = SS_FREE; sess_unown(i); }
    }
    if (s_conn[ci].gen == gen) s_conn[ci].in_use = 0;
}

/* ---- 署名 ---- */
/* AES-GMAC の nonce(MS-SMB2 3.1.4.1): MessageId(8)と、応答なら bit 0、CANCEL なら bit 1 の 4 バイト */
static void gmac_iv(const uint8_t *m, uint8_t iv[12])
{
    kmemcpy(iv, m + 24, 8);
    uint32_t f = (kld_le32(m + 16) & 1u) ? 1u : 0u;
    if (kld_le16(m + 12) == 12u) f |= 2u;
    kst_le32(iv + 8, f);
}

static void sign_calc(const signk_t *k, const uint8_t *m, uint32_t n, uint8_t out[16])
{
    if (k->alg == SIGN_AES_GMAC) {
        uint8_t iv[12];
        crypto_aesgcm_st_t st;
        gmac_iv(m, iv);
        crypto_aesgmac_begin(&st, &k->gmac, iv);
        crypto_aesgmac_final(&st, &k->gmac, m, n, out);
        return;
    }
    if (k->alg == SIGN_HMAC_SHA256) {
        uint8_t h[32];
        crypto_hmac(CRYPTO_SHA256, k->key, 16, m, n, h);
        kmemcpy(out, h, 16);
        return;
    }
    crypto_aescmac_t c = k->cmac;
    crypto_aescmac_reset(&c);
    crypto_aescmac_update(&c, m, n);
    crypto_aescmac_final(&c, out);
}

/* 署名を確かめる(m の署名の欄は 0 にしてから戻す)*/
static int sign_check(const signk_t *k, uint8_t *m, uint32_t n)
{
    uint8_t got[16], want[16];
    kmemcpy(got, m + 48, 16);
    kmemset(m + 48, 0, 16);
    sign_calc(k, m, n, want);
    kmemcpy(m + 48, got, 16);
    return crypto_equal(got, want, 16);
}

static void signk_init(signk_t *k, uint16_t alg, const uint8_t key[16])
{
    k->alg = alg;
    kmemcpy(k->key, key, 16);
    crypto_aescmac_init(&k->cmac, key, 16);
    crypto_aesgcm_init(&k->gmac, key, 16);
}

static void derive_keys(sess_t *s, uint16_t cipher)
{
    static const char L_SIGN[] = "SMBSigningKey", L_C2S[] = "SMBC2SCipherKey", L_S2C[] = "SMBS2CCipherKey";
    uint8_t k[32];
    crypto_kdf_ctr_hmac256(s->ntlm.key, 16, L_SIGN, sizeof(L_SIGN), s->preauth, 64, k, 16);
    signk_init(&s->sk, s->sk.alg, k);
    s->cipher = cipher;
    if (cipher) {
        /* AES-256 の暗号は L = 256 で 32 バイトの鍵、鍵の元はセッション鍵の全部(FullSessionKey。Kerberos の aes256 なら
         * 32 バイト)。署名と AES-128 は頭の 16 バイト(MS-SMB2 3.3.5.5.3)*/
        const int a256 = cipher == CIPHER_AES256_GCM || cipher == CIPHER_AES256_CCM;
        const uint32_t kl = a256 ? 32u : 16u;
        const uint32_t base = a256 && s->ntlm.keylen > 16u ? s->ntlm.keylen : 16u;
        crypto_kdf_ctr_hmac256(s->ntlm.key, base, L_S2C, sizeof(L_S2C), s->preauth, 64, k, kl);
        crypto_aesgcm_init(&s->enc, k, kl);
        crypto_kdf_ctr_hmac256(s->ntlm.key, base, L_C2S, sizeof(L_C2S), s->preauth, 64, k, kl);
        crypto_aesgcm_init(&s->dec, k, kl);
        (void)osal_random(s->nonce_pfx, sizeof(s->nonce_pfx));
        s->nonce_ctr = 0;
    }
    crypto_wipe(k, sizeof(k));
    s->has_keys = 1;
}

/* ================================================================
 * コマンド
 * ================================================================ */
static int do_negotiate(smb_slot_t *sl)
{
    conn_t *c = &s_conn[sl->ci];
    const uint8_t *b = qb(sl);
    const uint32_t bl = qblen(sl);
    if (bl < 36u || kld_le16(b) != 36u) return err(sl, ST_INVALID_PARAMETER);
    const uint32_t nd = kld_le16(b + 2);
    if (nd == 0 || 36u + nd * 2u > bl) return err(sl, ST_INVALID_PARAMETER);
    int has311 = 0;
    for (uint32_t i = 0; i < nd; i++) if (kld_le16(b + 36 + 2 * i) == DIALECT_311) has311 = 1;
    if (!has311) return err(sl, ST_NOT_SUPPORTED);
    c->cli_secmode = kld_le16(b + 4);
    c->cli_caps = kld_le32(b + 8);
    kmemcpy(c->client_guid, b + 12, 16);
    s_cguid_h[sl->ci] = guid_h(c->client_guid);   /* smb2_guid_sess の要約(区切り D)*/
    /* 交渉の文脈(ヘッダの先頭からの位置、8 バイト揃えで並ぶ)*/
    uint32_t off = kld_le32(b + 28);
    const uint32_t cnt = kld_le16(b + 32);
    int got_pa = 0, got_enc = 0, got_sign = 0;
    uint16_t cipher = 0, salg = SIGN_AES_CMAC;
    for (uint32_t i = 0; i < cnt; i++) {
        if (i) off = align8(off);
        if (!in_range(sl, off, 8u)) return err(sl, ST_INVALID_PARAMETER);
        const uint8_t *x = qh(sl) + off;
        const uint32_t type = kld_le16(x), dl = kld_le16(x + 2);
        if (!in_range(sl, off + 8u, dl)) return err(sl, ST_INVALID_PARAMETER);
        const uint8_t *d = x + 8;
        if (type == NC_PREAUTH) {
            if (got_pa || dl < 4u) return err(sl, ST_INVALID_PARAMETER);
            got_pa = 1;
            const uint32_t na = kld_le16(d), sl_ = kld_le16(d + 2);
            if (na == 0 || 4u + na * 2u + sl_ > dl) return err(sl, ST_INVALID_PARAMETER);
            int sha = 0;
            for (uint32_t k = 0; k < na; k++) if (kld_le16(d + 4 + 2 * k) == 1u) sha = 1;
            if (!sha) return err(sl, ST_NO_PREAUTH_OVERLAP);
        } else if (type == NC_ENCRYPTION) {
            if (got_enc || dl < 2u) return err(sl, ST_INVALID_PARAMETER);
            got_enc = 1;
            const uint32_t nc = kld_le16(d);
            if (nc == 0 || 2u + nc * 2u > dl) return err(sl, ST_INVALID_PARAMETER);
            /* AES-128-GCM > AES-128-CCM > AES-256-GCM > AES-256-CCM の順に選ぶ(Samba の既定と同じ順)*/
            uint32_t have = 0;
            for (uint32_t k = 0; k < nc; k++) {
                const uint32_t ci = kld_le16(d + 2 + 2 * k);
                if (ci >= 1u && ci <= 4u) have |= 1u << ci;
            }
            static const uint16_t pref[4] = { CIPHER_AES128_GCM, CIPHER_AES128_CCM, CIPHER_AES256_GCM, CIPHER_AES256_CCM };
            for (unsigned k = 0; k < 4u && !cipher; k++) if (have & (1u << pref[k])) cipher = pref[k];
        } else if (type == NC_SIGNING) {
            if (got_sign || dl < 2u) return err(sl, ST_INVALID_PARAMETER);
            got_sign = 1;
            const uint32_t ns = kld_le16(d);
            if (ns == 0 || 2u + ns * 2u > dl) return err(sl, ST_INVALID_PARAMETER);
            int cm = 0, hm = 0;
            for (uint32_t k = 0; k < ns; k++) {
                const uint32_t a = kld_le16(d + 2 + 2 * k);
                cm |= a == SIGN_AES_CMAC;
                hm |= a == SIGN_HMAC_SHA256;
            }
            /* AES-CMAC > HMAC-SHA256 の順に選ぶ。AES-GMAC は客が出しても選ばない(nonce が MessageId だけで決まり、
             * 使い回しを防げない。CVE-2026-126983 で Samba も外した)。合うものが無ければ AES-CMAC */
            salg = !cm && hm ? SIGN_HMAC_SHA256 : SIGN_AES_CMAC;
        }
        off += 8u + dl;
    }
    if (!got_pa) return err(sl, ST_INVALID_PARAMETER);
    c->dialect = DIALECT_311;
    c->cipher = cipher;
    c->sign_alg = salg;
    c->negotiated = 1;
    /* 応答 */
    uint8_t *r = rb(sl);
    kmemset(r, 0, 64);
    kst_le16(r, 65);
    kst_le16(r + 2, (uint16_t)(SECMODE_SIGNING_ENABLED | (s_sign_required ? SECMODE_SIGNING_REQUIRED : 0u)));
    kst_le16(r + 4, DIALECT_311);
    kmemcpy(r + 8, s_server_guid, 16);
    kst_le32(r + 24, 0x2u | 0x4u | 0x8u | 0x20u);   /* Capabilities: LEASING | LARGE_MTU | MULTI_CHANNEL | DIRECTORY_LEASING(持続ハンドルはまだ言わない)*/
    kst_le32(r + 28, SMB_IO_MAX);               /* MaxTransactSize */
    kst_le32(r + 32, smb_svc_iomax());          /* MaxReadSize(段階 10: 大きい READ は共有の置き場から借りる)*/
    kst_le32(r + 36, smb_svc_iomax());          /* MaxWriteSize */
    kst_le64(r + 40, smb_now_filetime());
    kst_le64(r + 48, 0);                        /* ServerStartTime(3.1.1 は 0)*/
    const uint32_t secoff = SMB_HDR + 64u;
    const uint32_t seclen = smb_ntlm_neg_token(r + 64, 256);
    kst_le16(r + 56, (uint16_t)secoff);
    kst_le16(r + 58, (uint16_t)seclen);
    uint32_t o = align8(secoff + seclen);       /* ヘッダの先頭から */
    kst_le32(r + 60, o);
    uint8_t *h = rh(sl);
    kmemset(h + secoff + seclen, 0, o - secoff - seclen);
    uint16_t nctx = 0;
    /* PREAUTH: SHA-512、salt 32 バイト */
    kst_le16(h + o, NC_PREAUTH); kst_le16(h + o + 2, 38); kst_le32(h + o + 4, 0);
    kst_le16(h + o + 8, 1); kst_le16(h + o + 10, 32); kst_le16(h + o + 12, 1);
    (void)osal_random(h + o + 14, 32);
    o += 8u + 38u;
    nctx++;
    if (got_enc) {
        const uint32_t p = align8(o);
        kmemset(h + o, 0, p - o);
        o = p;
        kst_le16(h + o, NC_ENCRYPTION); kst_le16(h + o + 2, 4); kst_le32(h + o + 4, 0);
        kst_le16(h + o + 8, 1); kst_le16(h + o + 10, cipher);
        o += 12u;
        nctx++;
    }
    if (got_sign) {
        const uint32_t p = align8(o);
        kmemset(h + o, 0, p - o);
        o = p;
        kst_le16(h + o, NC_SIGNING); kst_le16(h + o + 2, 4); kst_le32(h + o + 4, 0);
        kst_le16(h + o + 8, 1); kst_le16(h + o + 10, salg);
        o += 12u;
        nctx++;
    }
    kst_le16(r + 6, nctx);
    set_blen(sl, o - SMB_HDR);
    /* 前認証: 要求を足す(応答は finish で仕上げた後に足す)*/
    kmemset(c->preauth, 0, 64);
    sha512_2(c->preauth, qh(sl), sl->r.in_len);
    s_fin[slot_no(sl)].ch[s_fin[slot_no(sl)].n].preauth = PA_CONN;
    return DONE;
}

/* 認証を 1 回進める。準備で Kerberos の検証を済ませていれば(w.krb)その結果を渡し、使い終えた文脈を返す */
static int auth_step(smb_slot_t *sl, smb_ntlm_t *n, const uint8_t *in, uint32_t inlen, uint8_t *out, uint32_t cap, uint32_t *outlen)
{
    n->pre_krb = sl->w.krb;
    sl->w.krb = 0;
    vundo_note(n, sizeof(*n));
    const int rc = smb_ntlm_step(n, in, inlen, out, cap, outlen);
    if (n->pre_krb) { vundo_split(); krb5_ap_end(n->pre_krb - 1); n->pre_krb = 0; }
    return rc;
}

/* BINDING の SESSION_SETUP(MS-SMB2 3.3.5.5.2): 元のセッションの鍵で署名された要求を確かめ、この接続のチャネルで
 * NTLM をやり直す。同じ利用者で通れば、チャネルの署名の鍵 = KDF(この認証の鍵, "SMBSigningKey", この交換の前認証のハッシュ)。
 * 暗号の鍵はセッションのものを使う。最後の応答はチャネルの鍵で署名する */
static int do_bind(smb_slot_t *sl, uint32_t bi)
{
    conn_t *c = &s_conn[sl->ci];
    sess_t *bs = &s_sess[bi];
    const uint8_t *b = qb(sl);
    const uint32_t sec_off = kld_le16(b + 12), sec_len = kld_le16(b + 14);
    if (sec_len > 0 && !in_range(sl, sec_off, sec_len)) return err(sl, ST_INVALID_PARAMETER);
    if (!(kld_le32(qh(sl) + 16) & FL_SIGNED) || !sign_check(&bs->sk, (uint8_t *)qh(sl), sl->r.in_len)) {
        s_mc.bind_fail++;
        return err(sl, ST_ACCESS_DENIED);
    }
    /* セッションの鎖だけを見る(区切り D)。鎖 = このセッションの使っているチャネル全部(番号の順)*/
    chan_t *ch = NULL;
    unsigned n = 1;   /* 最初の接続 */
    for (uint32_t m = s_chead[bi]; m != 0u; m = s_cnext[m - 1u]) {
        chan_t *x = &s_chan[m - 1u];
        if (x->sid != bs->id) continue;
        n++;
        if (ch == NULL && chan_on(m - 1u, sl->ci, sl->gen)) ch = x;
    }
    if (ch && ch->st == CH_VALID) return err(sl, ST_REQUEST_NOT_ACCEPTED);   /* もう結び付いている */
    if (ch == NULL) {
        if (n >= SMB_CHANS_PER_SESS) return err(sl, ST_INSUFFICIENT_RESOURCES);   /* multichannel.generic.num_channels */
        ch = chan_alloc(bi, bs->id, sl->ci, sl->gen);
        if (ch == NULL) return err(sl, ST_INSUFFICIENT_RESOURCES);
        kmemcpy(ch->preauth, c->preauth, 64);
    }
    const uint32_t chi = (uint32_t)(ch - s_chan);
    sl->r.sess_idx = bi;
    kst_le64(rh(sl) + 40, bs->id);
    sha512_2(ch->preauth, qh(sl), sl->r.in_len);
    uint8_t *r = rb(sl);
    uint32_t outlen = 0;
    const int rc = auth_step(sl, &ch->ntlm, qh(sl) + sec_off, sec_len, r + 8, rcap(sl) - 8u, &outlen);
    kst_le16(r, 9);
    kst_le16(r + 2, 0);
    kst_le16(r + 4, (uint16_t)(SMB_HDR + 8u));
    kst_le16(r + 6, (uint16_t)outlen);
    set_blen(sl, 8u + (outlen ? outlen : 1u));
    if (outlen == 0) r[8] = 0;
    chunk_t *chk = &s_fin[slot_no(sl)].ch[s_fin[slot_no(sl)].n];
    if (rc == 1) {
        sl->r.status = ST_MORE_PROCESSING_REQUIRED;
        chk->preauth = PA_CHAN;
        chk->chan = (uint16_t)chi;
        /* 途中の答えにも元のセッションの鍵で署名する(Samba と同じ。客は署名の無い答えを ACCESS_DENIED と読む)。
         * チャネルの前認証のハッシュは、署名を書き込んだ後の送るままのバイトで取る(smb2_fin_step)*/
        chk->si = bi;
        chk->sign = 1;
        return DONE;
    }
    if (rc < 0 || ch->ntlm.anonymous || !ascii_ieq(ch->ntlm.user, bs->user)) {
        /* 認証の失敗、または別の利用者(結び付けは同じ利用者だけ)*/
        const int other = rc >= 0;
        chan_free(ch);
        s_mc.bind_fail++;
        sl->r.sess_idx = ~0u;
        return err(sl, other ? ST_ACCESS_DENIED : rc == -1 ? ST_LOGON_FAILURE : ST_INVALID_PARAMETER);
    }
    static const char L_SIGN[] = "SMBSigningKey";
    uint8_t k[16];
    /* 鍵の元はこの結び付けの認証の ExportedSessionKey(MS-SMB2 3.2.5.3.1 / 3.3.5.5.3。元のセッションの鍵ではない)*/
    crypto_kdf_ctr_hmac256(ch->ntlm.key, 16, L_SIGN, sizeof(L_SIGN), ch->preauth, 64, k, 16);
    signk_init(&ch->sk, c->sign_alg, k);
    crypto_wipe(k, sizeof(k));
    crypto_wipe(&ch->ntlm, sizeof(ch->ntlm));
    ch->st = CH_VALID;
    c->authed = 1;
    s_mc.binds++;
    chk->si = bi;
    chk->sign = 1;   /* チャネルの鍵で(sk_for がこの接続のチャネルを選ぶ)*/
    return DONE;
}

/* 結び付けたチャネルの接続での BINDING の無い SESSION_SETUP(認証のやり直し)。認証は流し、通っても ACCESS_DENIED
 * (チャネルでのやり直しは受けない。session.bind_negative_*)、通らなければ LOGON_FAILURE でセッションを消す
 * (最初の接続でのやり直しの失敗と同じ。session.bind_invalid_auth)。答えにはセッションの鍵で署名する
 * (客は署名の無い答えを ACCESS_DENIED と読む)*/
static int chan_reauth(smb_slot_t *sl, uint32_t si)
{
    sess_t *s = &s_sess[si];
    chunk_t *bch = &s_fin[slot_no(sl)].ch[s_fin[slot_no(sl)].n];
    bch->si = si;
    bch->sign = s->has_keys;
    chan_t *ch = NULL;
    for (uint32_t n = s_chead[si]; n != 0u; n = s_cnext[n - 1u]) {   /* セッションの鎖(区切り D)*/
        chan_t *x = &s_chan[n - 1u];
        if (x->st == CH_VALID && x->sid == s->id && chan_on(n - 1u, sl->ci, sl->gen)) { ch = x; break; }
    }
    if (ch == NULL) return err(sl, ST_ACCESS_DENIED);
    {
        /* 署名が付いていればこのチャネルの鍵で確かめ、合わなければすぐ断る(MS-SMB2 3.3.5.2.4。チャネルの鍵を
         * 持たない客がほかの鍵で署名した要求。session.bind_negative_*)。署名が無ければ認証を流す(bind_invalid_auth)*/
        uint8_t *h = (uint8_t *)qh(sl);
        const uint32_t bit = sl->r.raw_idx < 32u ? (1u << sl->r.raw_idx) : 0u;
        const int bad = (bit && (sl->w.sigdone & bit)) ? (sl->w.sigbad & bit) != 0 : !sign_check(&ch->sk, h, sl->r.in_len);
        if ((kld_le32(h + 16) & FL_SIGNED) && bad) { s_st.sign_bad++; return err(sl, ST_ACCESS_DENIED); }
    }
    const uint8_t *b = qb(sl);
    const uint32_t sec_off = kld_le16(b + 12), sec_len = kld_le16(b + 14);
    if (sec_len > 0 && !in_range(sl, sec_off, sec_len)) return err(sl, ST_INVALID_PARAMETER);
    kst_le64(rh(sl) + 40, s->id);
    uint8_t *r = rb(sl);
    uint32_t outlen = 0;
    const int rc = auth_step(sl, &ch->ntlm, qh(sl) + sec_off, sec_len, r + 8, rcap(sl) - 8u, &outlen);
    if (rc == 1) {
        kst_le16(r, 9);
        kst_le16(r + 2, 0);
        kst_le16(r + 4, (uint16_t)(SMB_HDR + 8u));
        kst_le16(r + 6, (uint16_t)outlen);
        set_blen(sl, 8u + (outlen ? outlen : 1u));
        if (outlen == 0) r[8] = 0;
        sl->r.status = ST_MORE_PROCESSING_REQUIRED;
        return DONE;
    }
    crypto_wipe(&ch->ntlm, sizeof(ch->ntlm));
    if (rc < 0) {
        s_st.logons_fail++;
        bch->sign = 0;
        tomb_sess(si);
        sess_free(si);
        sl->r.sess_idx = ~0u;
        return err(sl, rc == -1 ? ST_LOGON_FAILURE : ST_INVALID_PARAMETER);
    }
    return err(sl, ST_ACCESS_DENIED);
}

static int do_session_setup(smb_slot_t *sl)
{
    conn_t *c = &s_conn[sl->ci];
    const uint8_t *b = qb(sl);
    if (qblen(sl) < 24u || kld_le16(b) != 25u) return err(sl, ST_INVALID_PARAMETER);
    if (b[2] & 0x01u) {
        /* BINDING(別の接続を既にあるセッションに結び付ける。マルチチャネル)。結び付け自体はまだ無いが、断る理由は
         * Samba / Windows と同じ順に見る: セッションが無い → USER_SESSION_DELETED、署名の方式が違う(元が GMAC →
         * REQUEST_OUT_OF_SEQUENCE、こちらだけ GMAC → NOT_SUPPORTED)、暗号の種類が違う → INVALID_PARAMETER
         * (smbtorture session.bind_negative_*)*/
        const uint64_t bid = kld_le64(qh(sl) + 40);
        const uint32_t bi = sess_valid_by_id(bid);
        if (bi == ~0u) return err(sl, ST_USER_SESSION_DELETED);
        const sess_t *bs = &s_sess[bi];
        const conn_t *oc = &s_conn[bs->ci];
        {
            /* 断る答えにもセッションの鍵で署名する(客は署名の無い答えを ACCESS_DENIED と読む)*/
            chunk_t *bch = &s_fin[slot_no(sl)].ch[s_fin[slot_no(sl)].n];
            bch->si = bi;
            bch->sign = bs->has_keys;
        }
        if (oc->dialect != c->dialect) return err(sl, ST_INVALID_PARAMETER);
        if (bs->sk.alg != c->sign_alg) {
            if (bs->sk.alg == SIGN_AES_GMAC) return err(sl, ST_REQUEST_OUT_OF_SEQUENCE);
            if (c->sign_alg == SIGN_AES_GMAC) return err(sl, ST_NOT_SUPPORTED);
        }
        if (oc->cipher != c->cipher) return err(sl, ST_INVALID_PARAMETER);
        if (bs->anonymous || !bs->has_keys) return err(sl, ST_REQUEST_NOT_ACCEPTED);
        if (bs->ci == sl->ci && bs->cgen == sl->gen) return err(sl, ST_REQUEST_NOT_ACCEPTED);   /* 同じ接続 */
        return do_bind(sl, bi);
    }
    const uint32_t sec_off = kld_le16(b + 12), sec_len = kld_le16(b + 14);
    const uint64_t prev = kld_le64(b + 16);
    if (sec_len > 0 && !in_range(sl, sec_off, sec_len)) return err(sl, ST_INVALID_PARAMETER);
    const uint64_t id = kld_le64(qh(sl) + 40);
    uint32_t si;
    if (id == 0) {
        si = ~0u;
        for (unsigned i = 0; i < SMB_SESSIONS; i++) {   /* 影で探し、世代を入れて取る(段階 29.4: 原子的に)*/
            uint32_t z = 0;
            if (s_sown[i].cgen == 0u && s_sess[i].st == SS_FREE &&
                __atomic_compare_exchange_n(&s_sown[i].cgen, &z, sl->gen, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) { si = i; break; }
        }
        if (si == ~0u) return err(sl, ST_INSUFFICIENT_RESOURCES);
        sess_t *s = &s_sess[si];
        kmemset(s, 0, sizeof(*s));
        s->st = SS_IN_PROGRESS;
        s->id = (vundo_seq(&s_sess_ctr) << 16) | (0x1000u + si);
        s->ci = sl->ci;
        s->cgen = sl->gen;
        sess_own(si);
        s->sk.alg = c->sign_alg;
        s->t_created = timer_now();
        kmemcpy(s->preauth, c->preauth, 64);
        s_st.sessions++;
    } else {
        si = sess_find(sl, id);
        if (si == ~0u) {
            /* 別の接続のセッション(BINDING なし): 断る答えにそのセッションの鍵で署名する(session.bind_negative_*)*/
            {
                const uint32_t i = sess_valid_by_id(id);
                if (i != ~0u) {
                    chunk_t *bch = &s_fin[slot_no(sl)].ch[s_fin[slot_no(sl)].n];
                    bch->si = i;
                    bch->sign = s_sess[i].has_keys;
                }
            }
            return err(sl, ST_USER_SESSION_DELETED);
        }
        sess_t *s = &s_sess[si];
        if (!(s->ci == sl->ci && s->cgen == sl->gen)) return chan_reauth(sl, si);
        if (s->st == SS_VALID && s->ntlm.state == 2) {
            /* 認証のやり直し: 鍵は変えない(MS-SMB2 3.3.5.5.3)。NTLM の状態は初めから */
            s->reauth = 1;
            kmemcpy(s->reauth_key, s->ntlm.key, sizeof(s->reauth_key));
            s->reauth_keylen = s->ntlm.keylen;
            kmemset(&s->ntlm, 0, sizeof(s->ntlm));
        }
    }
    sess_t *s = &s_sess[si];
    sl->r.sess_idx = si;
    kst_le64(rh(sl) + 40, s->id);
    if (!s->reauth) sha512_2(s->preauth, qh(sl), sl->r.in_len);
    uint8_t *r = rb(sl);
    uint32_t outlen = 0;
    const int rc = auth_step(sl, &s->ntlm, qh(sl) + sec_off, sec_len, r + 8, rcap(sl) - 8u, &outlen);
    kst_le16(r, 9);
    kst_le16(r + 2, 0);
    kst_le16(r + 4, (uint16_t)(SMB_HDR + 8u));
    kst_le16(r + 6, (uint16_t)outlen);
    set_blen(sl, 8u + (outlen ? outlen : 1u));
    if (outlen == 0) r[8] = 0;
    chunk_t *ch = &s_fin[slot_no(sl)].ch[s_fin[slot_no(sl)].n];
    if (rc == 1) {
        sl->r.status = ST_MORE_PROCESSING_REQUIRED;
        if (!s->reauth) { ch->preauth = PA_SESS; ch->si = si; }   /* 署名はしない(sign = 0)が、前認証に足す */
        else if (kld_le32(qh(sl) + 16) & FL_SIGNED) { ch->si = si; ch->sign = s->has_keys; }   /* やり直しは元の鍵で(session.reauth7)*/
        return DONE;
    }
    if (rc < 0) {
        s_st.logons_fail++;
        if (s->reauth) tomb_sess(si);
        sess_free(si);   /* やり直しに失敗したときも消す */
        sl->r.sess_idx = ~0u;
        return err(sl, rc == -1 ? ST_LOGON_FAILURE : ST_INVALID_PARAMETER);
    }
    if (s->reauth && (s->ntlm.anonymous != s->anonymous || s->ntlm.uid != s->uid || !ascii_ieq(s->ntlm.user, s->user))) {
        /* やり直しで身元は変えられない(利用者 → 名前なし、その逆、別の利用者。CVE-2026-120972 の Samba と同じ)。
         * 認証の失敗と同じくセッションを消し、控えた元の鍵で署名して断る */
        const uint64_t sid = s->id;
        s_st.logons_fail++;
        tomb_sess(si);
        sess_free(si);
        sl->r.sess_idx = ~0u;
        const uint32_t ti = tomb_find(sl, sid);
        if (ti != ~0u) { ch->tomb = (uint8_t)(ti + 1u); ch->sign = 1; }
        return err(sl, ST_ACCESS_DENIED);
    }
    s_st.logons_ok++;
    s->expire_sec = s->ntlm.endtime;   /* やり直しでも新しいチケットの終わりにする */
    if (s->reauth) {
        kmemcpy(s->ntlm.key, s->reauth_key, sizeof(s->reauth_key));
        s->ntlm.keylen = s->reauth_keylen;
        crypto_wipe(s->reauth_key, sizeof(s->reauth_key));
        s->reauth = 0;
        ch->si = si;
        ch->sign = s->has_keys;
        return DONE;
    }
    uint16_t flags = 0;
    s->anonymous = s->ntlm.anonymous;
    s->uid = s->ntlm.uid;
    s->gid = s->ntlm.gid;
    kstrlcpy(s->user, s->ntlm.user, sizeof(s->user));
    derive_keys(s, c->cipher);   /* 名前の無い客も、0 の 16 バイトの鍵から作る(MS-NLMP 3.2.5.1.2。session.anon-*)*/
    if (s->anonymous) {
        /* 最後の応答には署名しない。名前の無い客の署名・暗号は求めないが、客が付けてきたら確かめて同じ鍵で答える */
        flags |= SESSF_IS_NULL;
    } else {
        c->authed = 1;
        s->signing_required = s_sign_required || (c->cli_secmode & SECMODE_SIGNING_REQUIRED) != 0;
        if (s_encrypt_all && c->cipher) { s->encrypt_data = 1; flags |= SESSF_ENCRYPT_DATA; }
        ch->si = si;
        ch->sign = 1;   /* 3.1.1 は最後の SESSION_SETUP の応答に必ず署名する */
    }
    kst_le16(r + 2, flags);
    s->st = SS_VALID;
    /* PreviousSessionId: 前の接続の同じ利用者のセッションを消す(繋ぎ直し)*/
    if (prev != 0 && prev != s->id) {
        const uint32_t i = sess_valid_by_id(prev);
        if (i != ~0u && i != si && ascii_ieq(s_sess[i].user, s->user)) {
            sess_free(i);   /* 前のセッションの durable は切れた形で残す(durable-open.reopen1a)*/
        }
    }
    return DONE;
}

static int do_logoff(smb_slot_t *sl)
{
    if (qblen(sl) < 4u || kld_le16(qb(sl)) != 4u) return err(sl, ST_INVALID_PARAMETER);
    s_fin[slot_no(sl)].destroy_si = sl->r.sess_idx;
    uint8_t *r = rb(sl);
    kst_le16(r, 4);
    kst_le16(r + 2, 0);
    set_blen(sl, 4);
    return DONE;
}

static int do_tree_connect(smb_slot_t *sl)
{
    const uint8_t *b = qb(sl);
    if (qblen(sl) < 8u || kld_le16(b) != 9u) return err(sl, ST_INVALID_PARAMETER);
    const uint32_t po = kld_le16(b + 4), pl = kld_le16(b + 6);
    if (pl == 0 || !in_range(sl, po, pl)) return err(sl, ST_INVALID_PARAMETER);
    char path[512];
    if (smb_utf16_to_utf8(qh(sl) + po, pl, path, sizeof(path)) < 0) return err(sl, ST_INVALID_PARAMETER);
    const char *name = path;
    for (const char *p = path; *p; p++) if (*p == '\\') name = p + 1;
    const int shi = smb_share_find(name);
    if (shi < 0) return err(sl, ST_BAD_NETWORK_NAME);
    const smb_share_t *sh = smb_share_get(shi);
    uint32_t ip = 0;
    smb_svc_remote(sl->ci, &ip);
    if (!smb_share_client_ok(sh, ip)) return err(sl, ST_ACCESS_DENIED);
    if (sh->encrypt && !s_conn[sl->ci].cipher) { s_st.enc_denied++; return err(sl, ST_ACCESS_DENIED); }   /* 暗号のできない客(MS-SMB2 3.3.5.7)*/
    sess_t *s = &s_sess[sl->r.sess_idx];
    if (s->anonymous && !sh->ipc) return err(sl, ST_ACCESS_DENIED);
    uint32_t ti = ~0u;
    for (unsigned k = 0; k < SMB_TREES; k++) {
        const uint32_t i = (s_tree_free_hint + k) % SMB_TREES;
        uint16_t z = 0;
        if (s_tsi[i] == 0u && __atomic_compare_exchange_n(&s_tsi[i], &z, (uint16_t)(sl->r.sess_idx + 1u), 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) { ti = i; break; }
    }
    if (ti == ~0u) return err(sl, ST_INSUFFICIENT_RESOURCES);
    s_tree_free_hint = (ti + 1u) % SMB_TREES;
    tree_t *t = &s_tree[ti];
    t->in_use = 1;
    /* TreeId = 数え(上 20 ビット)+ 番号 + 1(下 12 ビット)。tree_find() が直に引く(段階 10)*/
    t->id = ((vundo_seq32(&s_tree_ctr) % 0xFFFFEu + 1u) << 12) | (ti + 1u);
    t->si = sl->r.sess_idx;
    s_tcnt[sl->r.sess_idx]++;
    t->sess_id = s->id;
    t->share = shi;
    t->share_gen = sh->gen;
    s_st.trees++;
    kst_le32(rh(sl) + 36, t->id);
    sl->r.tree_idx = ti;
    uint8_t *r = rb(sl);
    kmemset(r, 0, 16);
    kst_le16(r, 16);
    r[2] = sh->ipc ? 2 : 1;                                 /* ShareType: DISK / PIPE */
    uint32_t sf = 0;
    if (sh->encrypt) sf |= SHAREF_ENCRYPT_DATA;
    kst_le32(r + 4, sf);
    kst_le32(r + 8, 0);                                             /* Capabilities */
    kst_le32(r + 12, sh->ro ? SMB_ACCESS_RO : 0x001F01FFu);       /* MaximalAccess(FILE_ALL_ACCESS か、読むだけ)*/
    set_blen(sl, 16);
    return DONE;
}

static int do_tree_disconnect(smb_slot_t *sl)
{
    if (qblen(sl) < 4u || kld_le16(qb(sl)) != 4u) return err(sl, ST_INVALID_PARAMETER);
    smb2_file_drop(sl->r.sess_idx, sl->r.tree_idx, 0);
    smb2_async_cancel_tree(sl->r.sess_idx, sl->r.tree_idx, ST_CANCELLED);
    tree_release(sl->r.tree_idx);
    uint8_t *r = rb(sl);
    kst_le16(r, 4);
    kst_le16(r + 2, 0);
    set_blen(sl, 4);
    return DONE;
}

static int do_echo(smb_slot_t *sl)
{
    if (qblen(sl) < 4u || kld_le16(qb(sl)) != 4u) return err(sl, ST_INVALID_PARAMETER);
    uint8_t *r = rb(sl);
    kst_le16(r, 4);
    kst_le16(r + 2, 0);
    set_blen(sl, 4);
    return DONE;
}

/* 要求 1 つを捌く(ヘッダの検査・セッション / ツリー / 署名 / 暗号の検査の後に各コマンドへ)*/
/* LOCK の要求の要素が全部 UNLOCK(0x4)か(期限の切れたセッションで外すことだけを許すため)*/
static int lock_only_unlock(const uint8_t *h, uint32_t len)
{
    if (len < 64u + 24u) return 0;
    const uint16_t n = kld_le16(h + 64 + 2);
    if (n == 0u || 64u + 24u + (uint32_t)n * 24u > len) return 0;
    for (uint32_t i = 0; i < n; i++)
        if ((kld_le32(h + 64 + 24 + i * 24u + 16u) & 0x4u) == 0u) return 0;
    return 1;
}

/* 1 = 全部の要求をプロトコルのコアの独占の中で動かす(調べと比べのため。`smb home on`)*/
static int s_all_home;
void smb2_set_all_home(int on) { s_all_home = on ? 1 : 0; }
int smb2_all_home(void) { return s_all_home; }

static int dispatch(smb_slot_t *sl)
{
    smb_req_t *r = &sl->r;
    uint8_t *h = sl->msg + r->in_off;
    const uint16_t cmd = kld_le16(h + 12);
    /* セッションとツリーを変える要求は、独占の中で(段階 29.5d)*/
    if ((cmd == CMD_SESSION_SETUP || cmd == CMD_LOGOFF || cmd == CMD_TREE_CONNECT || cmd == CMD_TREE_DISCONNECT || s_all_home) && !vsec_excl())
        return smb_want(sl, VSEC_EXCL);
    const uint32_t fl = kld_le32(h + 16);
    chunk_t *ch = &s_fin[slot_no(sl)].ch[s_fin[slot_no(sl)].n];
    s_st.cmds[cmd < CMD_MAX_ ? cmd : CMD_MAX_]++;
    if (cmd == CMD_NEGOTIATE) return do_negotiate(sl);
    /* 関連する複合: ヘッダの値は見ず、前の要求で確かめられた SessionId / TreeId / FileId を使う(Samba と同じ)。
     * 確かめられた値は確かめる前に消し、通ったときだけ残す(前の要求のセッションが無ければ後の関連する要求も通らない)。
     * 関連しない要求は前の FileId を捨てる(後の関連する要求の FileId 全部 0xFF は FILE_CLOSED。compound.invalid3)*/
    uint64_t sid = kld_le64(h + 40);
    uint32_t tid = kld_le32(h + 36);
    r->related = (fl & FL_RELATED) != 0;
    if (r->related) {
        if (r->prev_out == ~0u) return err(sl, ST_INVALID_PARAMETER);   /* 最初の要求が「関連する」*/
        sid = r->last_sess;
        tid = r->last_tree;
    } else {
        r->last_fid_p = r->last_fid_v = ~0ull;
    }
    r->last_sess = 0;
    kst_le64(rh(sl) + 40, sid);
    kst_le32(rh(sl) + 36, tid);
    if (cmd == CMD_SESSION_SETUP) { r->last_sess = sid; return do_session_setup(sl); }
    r->sess_idx = sess_find(sl, sid);
    if (r->sess_idx == ~0u || s_sess[r->sess_idx].st != SS_VALID) {
        r->sess_idx = ~0u;
        if (cmd == CMD_ECHO) return do_echo(sl);   /* ECHO はセッションが無くてもよい */
        if (r->related) return err(sl, ST_INVALID_PARAMETER);   /* compound.invalid1 / related9 */
        /* 結び付けていない接続からのほかの接続のセッション: その鍵で署名して答える(客は署名の無い答えを ACCESS_DENIED と読む。
         * session.bind2 / bind_invalid_auth)*/
        {
            const uint32_t i = sess_valid_by_id(sid);
            if (i != ~0u && s_sess[i].has_keys) { ch->si = i; ch->sign = 1; }
        }
        if (!ch->sign) {
            const uint32_t ti = tomb_find(sl, sid);
            if (ti != ~0u) { ch->tomb = (uint8_t)(ti + 1u); ch->sign = 1; }
        }
        {   /* 段階 13.4 の調べ */
            static unsigned nlog;
            if (nlog < 20u) {
                uint32_t lip = 0, rip = 0;
                smb_svc_local(sl->ci, &lip);
                smb_svc_remote(sl->ci, &rip);
                nlog++;
                osal_log(OSAL_LOG_INFO, "smb2: セッション %llx が無い(コマンド %u、接続 %u、自分 %08x、客 %08x、消えたものの記録 %s)\n",
                         (unsigned long long)sid, cmd, sl->ci, lip, rip, ch->tomb ? "あり" : "なし");
            }
        }
        return err(sl, ST_USER_SESSION_DELETED);
    }
    sess_t *s = &s_sess[r->sess_idx];
    /* 署名: 暗号で来たものは見ない(暗号のタグで守られている)*/
    if (!r->encrypted) {
        if (fl & FL_SIGNED) {
            const uint32_t bit = r->raw_idx < 32u ? (1u << r->raw_idx) : 0u;
            int bad;
            if (bit && (sl->w.sigdone & bit)) bad = (sl->w.sigbad & bit) != 0;   /* 準備で確かめた(区切って)*/
            else bad = s->has_keys && !sign_check(sk_for(r->sess_idx, sl->ci, sl->gen), h, r->in_len);
            if (bad) {
                /* 署名の違いの ACCESS_DENIED にもこちらの鍵で署名する(客は署名の印の無い答えで接続を切る。
                 * session.anon-signing2)*/
                s_st.sign_bad++;
                ch->si = r->sess_idx;
                ch->sign = s->has_keys;
                return err(sl, ST_ACCESS_DENIED);
            }
            s_st.sign_ok++;
            ch->sign = s->has_keys;
        } else if (s->signing_required && cmd != CMD_ECHO) {
            s_st.unsigned_denied++;
            return err(sl, ST_ACCESS_DENIED);
        }
        if (s->encrypt_data) { s_st.enc_denied++; return err(sl, ST_ACCESS_DENIED); }
    }
    ch->si = r->sess_idx;
    r->last_sess = sid;
    /* 段階 14.2: 期限の切れたセッション(Kerberos のチケットの終わり)は、LOGOFF・CLOSE・LOCK・ECHO と認証のやり直し
     * (SESSION_SETUP。上で分けた)のほかは NETWORK_SESSION_EXPIRED(MS-SMB2 3.3.5.2.9。smbtorture session.expire*)。
     * 関連する複合の中の CLOSE / LOCK は前の要求の FileId を使うので、前と同じく断る(session.expire2s の Open+Find+Close)。
     * LOCK は外すだけのもの(要素が全部 UNLOCK)だけを通す(取る LOCK は断る。Samba と同じ)*/
    if (s->expire_sec != 0 && cmd != CMD_LOGOFF && cmd != CMD_ECHO && ((cmd != CMD_CLOSE && !(cmd == CMD_LOCK && lock_only_unlock(h, r->in_len))) ||
                                                    r->related) &&
        (int64_t)(osal_wallclock_ns() / 1000000000ull) >= s->expire_sec) {
        s_st.expired++;
        return err(sl, ST_NETWORK_SESSION_EXPIRED);
    }
    if (cmd == CMD_LOGOFF) return do_logoff(sl);
    if (cmd == CMD_TREE_CONNECT) return do_tree_connect(sl);
    if (cmd == CMD_ECHO) return do_echo(sl);
    /* ここから先はツリーが要る */
    r->last_tree = ~0u;
    r->tree_idx = tree_find(r->sess_idx, tid);
    if (r->tree_idx == ~0u) return err(sl, ST_NETWORK_NAME_DELETED);
    r->last_tree = r->tree_id = tid;
    if (cmd == CMD_TREE_DISCONNECT) return do_tree_disconnect(sl);
    const smb_share_t *sh = share_of(r->tree_idx);
    if (sh == NULL) return err(sl, ST_NETWORK_NAME_DELETED);
    if (sh->nclients) {   /* 接続元の制限は後から足せるので、要求ごとに見る */
        uint32_t ip = 0;
        smb_svc_remote(sl->ci, &ip);
        if (!smb_share_client_ok(sh, ip)) return err(sl, ST_ACCESS_DENIED);
    }
    if (!r->encrypted && sh->encrypt) {
        s_st.enc_denied++;
        return err(sl, ST_ACCESS_DENIED);
    }
    if (smb_away(sl) && !sh->ipc && !vfs_any_core(sh->fs)) return smb_want(sl, VSEC_HOME);
    return smb2_file_dispatch(sl, cmd);
}

int smb2_req_share(smb_slot_t *sl, vfs_fs_t *fs, vfs_fh_t *root, int *ipc, uint64_t *volid)
{
    const smb_share_t *sh = sl->r.tree_idx != ~0u ? share_of(sl->r.tree_idx) : NULL;
    if (sh == NULL) {   /* 途中で共有が消えた: 無い FS を返す(vfs_submit が断る)*/
        *fs = ~(vfs_fs_t)0;
        kmemset(root, 0, sizeof(*root));
        *ipc = 0;
        *volid = 0;
        return -1;
    }
    *fs = sh->fs;
    *root = sh->root;
    *ipc = sh->ipc;
    *volid = sh->root.fsid;
    return 0;
}

uint32_t smb2_req_share_gen(smb_slot_t *sl) { return sl->r.tree_idx != ~0u ? s_tree[sl->r.tree_idx].share_gen : 0u; }
int smb2_req_ro(smb_slot_t *sl)
{
    const smb_share_t *sh = sl->r.tree_idx != ~0u ? share_of(sl->r.tree_idx) : NULL;
    return sh == NULL || sh->ro;
}

void smb2_req_cred(smb_slot_t *sl, vfs_cred_t *c)
{
    kmemset(c, 0, sizeof(*c));
    const sess_t *s = sl->r.sess_idx != ~0u ? &s_sess[sl->r.sess_idx] : NULL;
    c->uid = s ? s->uid : 65534u;
    c->gid = s ? s->gid : 65534u;
}

/* ================================================================
 * 枠の進行
 * ================================================================ */
static uint32_t slot_no(smb_slot_t *sl) { return sl->idx; }

static void fin_destroy(smb_slot_t *sl)
{
    const uint32_t k = slot_no(sl);
    if (s_fin[k].destroy_si != ~0u) { sess_free(s_fin[k].destroy_si); s_fin[k].destroy_si = ~0u; }   /* LOGOFF は独占の中(finish)*/
    hold_put(k);
}

static int chunk_needs_sign(smb_slot_t *sl, const chunk_t *ch)
{
    if (sl->r.encrypted || !ch->sign) return 0;
    if (ch->tomb) return 1;
    return ch->si != ~0u && s_sess[ch->si].has_keys;
}

/* 番号 mid の入る語で、mid から続けて使える数 k(n まで)と、その印 */
static inline uint32_t mid_span(uint64_t mid, uint32_t n, uint32_t *word, uint64_t *mask)
{
    const uint32_t b = (uint32_t)(mid % SMB_CREDITS_MAX), o = b & 63u;
    const uint32_t k = n < 64u - o ? n : 64u - o;
    *word = b / 64u;
    *mask = (k == 64u ? ~0ull : (1ull << k) - 1u) << o;
    return k;
}

/* 通番 mid から n 個を使う。-1 = 窓の外か、使った番号を含む(何も変えない)*/
static int mid_use1(uint32_t ci, uint64_t mid, uint32_t n)
{
    conn_t *c = &s_conn[ci];
    uint64_t *w = s_midw[ci], mask;
    uint32_t i, k;
    if (mid < c->mid_low || mid - c->mid_low >= c->mid_n || n > c->mid_n - (uint32_t)(mid - c->mid_low)) return -1;
    for (uint32_t d = 0; d < n; d += k) { k = mid_span(mid + d, n - d, &i, &mask); if (w[i] & mask) return -1; }
    for (uint32_t d = 0; d < n; d += k) { k = mid_span(mid + d, n - d, &i, &mask); w[i] |= mask; }
    /* 下を進める(語ごと。過ぎた番号の印は消す)*/
    while (c->mid_n) {
        k = mid_span(c->mid_low, c->mid_n, &i, &mask);
        const uint64_t un = ~w[i] & mask;
        if (un) {
            k = (uint32_t)__builtin_ctzll(un) - (uint32_t)(c->mid_low % 64u);
            mask &= (un & -un) - 1u;
        }
        w[i] &= ~mask;
        c->mid_low += k;
        c->mid_n -= k;
        if (un) break;
    }
    return 0;
}

static int mid_use(uint32_t ci, uint64_t mid, uint32_t n)
{
    (void)klock_take(&s_conn[ci].ml);
    const int rc = mid_use1(ci, mid, n);
    klock_give(&s_conn[ci].ml);
    return rc;
}

/* 受けたメッセージの全部の要求の通番を使う(MS-SMB2 3.3.5.2.3)。処理の前に一度だけ。CANCEL は番号を使わない。
 * 頭の崩れた所で止める(run が断る)。-1 = 接続を切る */
static int mid_check(smb_slot_t *sl)
{
    uint32_t off = 0;
    for (uint32_t i = 0; i < SMB_COMPOUND_MAX && sl->plain_len - off >= SMB_HDR; i++) {
        const uint8_t *h = sl->msg + off;
        if (kmemcmp(h, "\xFESMB", 4) != 0) break;
        const uint32_t next = kld_le32(h + 20), charge = kld_le16(h + 6);
        if (kld_le16(h + 12) != CMD_CANCEL && mid_use(sl->ci, kld_le64(h + 24), charge ? charge : 1u) != 0) {
            const conn_t *c = &s_conn[sl->ci];
            if (s_st.bad_mid++ < 8u)
                osal_log(OSAL_LOG_INFO, "smb2: 通番が使えないので接続を切る(MessageId %llu + %u、窓 %llu + %u、コマンド %u、接続 %u)\n",
                         (unsigned long long)kld_le64(h + 24), charge, (unsigned long long)c->mid_low, c->mid_n, kld_le16(h + 12), sl->ci);
            return -1;
        }
        if (next == 0 || (next & 7u) || next < SMB_HDR || next >= sl->plain_len - off) break;
        off += next;
    }
    return 0;
}

/* クレジット: 求められた分(少なくとも 1)を渡し、通番の窓を上へ広げる。窓の幅(使われずに残る古い番号を含む)の上限
 * SMB_CREDITS_MAX。窓が空なら必ず 1 は渡せる */
static void tf_nonce(sess_t *s, uint8_t *tf);
static uint32_t credit_grant(const smb_slot_t *sl, uint32_t req)
{
    conn_t *c = &s_conn[sl->ci];
    if (c->gen != sl->gen) return 0;   /* 閉じた接続の遅れた答え。同じ席の新しい接続の窓を広げない */
    uint32_t g = req ? req : 1u;
    (void)klock_take(&c->ml);
    if (g > SMB_CREDITS_MAX - c->mid_n) g = SMB_CREDITS_MAX - c->mid_n;
    c->mid_n += g;
    klock_give(&c->ml);
    return g;
}

/* 応答の頭(クレジット)と前認証を仕上げる。署名か暗号が要れば仕上げの仕事を用意して SMB_FIN を返す
 * (計算は運び手のジョブの smb2_fin_step で区切って。FS の完了の中ではしない)*/
static uint32_t finish(smb_slot_t *sl)
{
    smb_req_t *r = &sl->r;
    const uint32_t k = slot_no(sl);
    conn_t *c = &s_conn[sl->ci];
    uint8_t *bd = body(sl);
    int need_sign = 0;
    for (uint32_t i = 0; i < s_fin[k].n; i++) {
        chunk_t *ch = &s_fin[k].ch[i];
        const uint32_t end = (i + 1u < s_fin[k].n) ? s_fin[k].ch[i + 1].off : r->out_len;
        uint8_t *h = bd + ch->off;
        /* クレジット: 求められた分(少なくとも 1)を渡す(使った分は mid_check で引いた)*/
        kst_le16(h + 14, ch->nocredit ? 0 : (uint16_t)credit_grant(sl, ch->credit_req));
        if (ch->preauth == PA_CONN) sha512_2(c->preauth, h, end - ch->off);
        if (ch->preauth == PA_SESS && ch->si != ~0u) sha512_2(s_sess[ch->si].preauth, h, end - ch->off);
        if (ch->preauth == PA_CHAN && !chunk_needs_sign(sl, ch)) sha512_2(s_chan[ch->chan].preauth, h, end - ch->off);
        if (chunk_needs_sign(sl, ch)) {
            kst_le32(h + 16, kld_le32(h + 16) | FL_SIGNED);
            kmemset(h + 48, 0, 16);
            need_sign = 1;
        }
    }
    if (r->out_len == 0) {
        fin_destroy(sl);
        if (sl->tail_len == 0) return 0;
        /* 中間応答だけ: その頭(Direct TCP)の位置から送る */
        sl->rep_off = SMB_REP_BODY + 4u;
        sl->rep_len = sl->tail_len - 4u;
        sl->tail_len = 0;
        return 1;
    }
    if (!need_sign && !r->encrypted) {
        sl->rep_off = SMB_REP_BODY;
        sl->rep_len = r->out_len;
        fin_destroy(sl);
        return 1;
    }
    smb_work_t *w = &sl->w;
    w->kind = 2;
    w->phase = need_sign ? 0 : 1;
    w->idx = 0;
    w->off = 0;
    w->started = 0;
    if (r->encrypted) {
        const uint32_t si = (uint32_t)r->enc_sess;
        sess_t *s = &s_sess[si];
        uint8_t *tf = sl->rp + 4;
        kmemset(tf, 0, SMB_TF_LEN);
        tf[0] = 0xFD; tf[1] = 'S'; tf[2] = 'M'; tf[3] = 'B';
        tf_nonce(s, tf);
        kst_le32(tf + 36, r->out_len);
        kst_le16(tf + 42, 1);
        kst_le64(tf + 44, s->id);
        w->si = si;
        w->sid = s->id;
    }
    if (s_fin[k].destroy_si != ~0u) {   /* LOGOFF: 仕上げの後でセッションを消すので、独占の中のここで仕上げる */
        int f;
        while ((f = smb2_fin_step(sl, timer_now(), 1000000u)) == 1) { }
        return f == 0 ? 1u : 0u;
    }
    return SMB_FIN;
}

/* 署名の計算を SMB_WORK_CHUNK ずつ(準備の確認と仕上げの署名で共通)。0 = 済み(out に 16 バイト)、1 = まだ */
static int mac_run(smb_work_t *w, const signk_t *s, const uint8_t *m, uint32_t len, uint64_t t0, uint32_t budget_us,
                   uint8_t out[16])
{
    const int hm = s->alg == SIGN_HMAC_SHA256, gm = s->alg == SIGN_AES_GMAC;
    if (!w->started) {
        if (gm) { uint8_t iv[12]; gmac_iv(m, iv); crypto_aesgmac_begin(&w->gst, &s->gmac, iv); }
        else if (hm) crypto_hmac_init(&w->u.hm, CRYPTO_SHA256, s->key, 16);
        else { w->u.cm = s->cmac; crypto_aescmac_reset(&w->u.cm); }
        w->started = 1;
        w->off = 0;
    }
    uint8_t t[32];
    if (gm) {
        /* GMAC: 最後の半端は final で(update は 16 の倍数。SMB_WORK_CHUNK は 16 の倍数)*/
        while (len - w->off > SMB_WORK_CHUNK) {
            if (get_us_from(t0) >= budget_us) return 1;
            crypto_aesgmac_update(&w->gst, &s->gmac, m + w->off, SMB_WORK_CHUNK);
            w->off += SMB_WORK_CHUNK;
        }
        if (get_us_from(t0) >= budget_us) return 1;
        crypto_aesgmac_final(&w->gst, &s->gmac, m + w->off, len - w->off, t);
        w->off = len;
        kmemcpy(out, t, 16);
        w->started = 0;
        return 0;
    }
    while (w->off < len) {
        if (get_us_from(t0) >= budget_us) return 1;
        const uint32_t n = len - w->off < SMB_WORK_CHUNK ? len - w->off : SMB_WORK_CHUNK;
        if (hm) crypto_hmac_update(&w->u.hm, m + w->off, n);
        else crypto_aescmac_update(&w->u.cm, m + w->off, n);
        w->off += n;
    }
    if (hm) crypto_hmac_final(&w->u.hm, t);
    else crypto_aescmac_final(&w->u.cm, t);
    kmemcpy(out, t, 16);
    w->started = 0;
    return 0;
}

/* 暗号の種類ごとの区切った計算(GCM の nonce は 12 バイト、CCM は 11 バイト。どちらも AAD は変換の頭の 20 バイト目から 32 バイト)*/
static int ccm_of(uint16_t c) { return c == CIPHER_AES128_CCM || c == CIPHER_AES256_CCM; }
static void x_begin(smb_work_t *w, const sess_t *s, const crypto_aesgcm_t *k, const uint8_t *tf, uint32_t len)
{
    if (ccm_of(s->cipher)) crypto_aesccm_begin(&w->cst, k, tf + 20, 11, tf + 20, 32, len);
    else crypto_aesgcm_seal_begin(&w->gst, k, tf + 20, tf + 20, 32);
}
static void x_seal(smb_work_t *w, const sess_t *s, const void *in, void *out, uint32_t n)
{
    if (ccm_of(s->cipher)) crypto_aesccm_seal_update(&w->cst, &s->enc, in, out, n);
    else crypto_aesgcm_seal_update(&w->gst, &s->enc, in, out, n);
}
static void x_seal_final(smb_work_t *w, const sess_t *s, const void *in, void *out, uint32_t n, uint8_t tag[16])
{
    if (ccm_of(s->cipher)) crypto_aesccm_seal_final(&w->cst, &s->enc, in, out, n, tag);
    else crypto_aesgcm_seal_final(&w->gst, &s->enc, in, out, n, tag);
}
static void x_open(smb_work_t *w, const sess_t *s, const void *in, void *out, uint32_t n)
{
    if (ccm_of(s->cipher)) crypto_aesccm_open_update(&w->cst, &s->dec, in, out, n);
    else crypto_aesgcm_open_update(&w->gst, &s->dec, in, out, n);
}
static int x_open_final(smb_work_t *w, const sess_t *s, const void *in, void *out, uint32_t n, const uint8_t tag[16])
{
    if (ccm_of(s->cipher)) return crypto_aesccm_open_final(&w->cst, &s->dec, in, out, n, tag);
    return crypto_aesgcm_open_final(&w->gst, &s->dec, in, out, n, tag);
}
/* 変換の頭の nonce: 4 バイトの乱数 + 通し番号。CCM は 11 バイトなので通し番号は 7 バイトまで(残りは 0)*/
static void tf_nonce(sess_t *s, uint8_t *tf)
{
    kmemcpy(tf + 20, s->nonce_pfx, 4);
    uint64_t n = vundo_seq(&s->nonce_ctr);
    if (ccm_of(s->cipher)) n &= 0x00FFFFFFFFFFFFFFull;
    kst_le64(tf + 24, n);
}

/* 仕上げ: 署名(応答ごと)→ 暗号(全体)を SMB_WORK_CHUNK ずつ */
int smb2_fin_step(smb_slot_t *sl, uint64_t t0, uint32_t budget_us)
{
    smb_req_t *r = &sl->r;
    smb_work_t *w = &sl->w;
    const uint32_t k = slot_no(sl);
    uint8_t *bd = body(sl);
    while (w->phase == 0) {
        if (w->idx >= s_fin[k].n) { w->phase = 1; w->started = 0; break; }
        chunk_t *ch = &s_fin[k].ch[w->idx];
        if (!chunk_needs_sign(sl, ch)) { w->idx++; continue; }
        const signk_t *sk;
        if (ch->tomb) {
            sk = &s_tomb[ch->tomb - 1u].sk;
        } else {
            const sess_t *s = &s_sess[ch->si];
            if (s->st == SS_FREE) { fin_destroy(sl); return -1; }
            sk = sk_for(ch->si, sl->ci, sl->gen);
        }
        const uint32_t end = (w->idx + 1u < s_fin[k].n) ? s_fin[k].ch[w->idx + 1].off : r->out_len;
        uint8_t *h = bd + ch->off;
        uint8_t sig[16];
        if (mac_run(w, sk, h, end - ch->off, t0, budget_us, sig) != 0) return 1;
        kmemcpy(h + 48, sig, 16);
        if (ch->preauth == PA_CHAN) sha512_2(s_chan[ch->chan].preauth, h, end - ch->off);   /* 署名した後のバイトで */
        w->idx++;
    }
    if (r->encrypted) {
        sess_t *s = &s_sess[w->si];
        if (s->st == SS_FREE || s->id != w->sid) { fin_destroy(sl); return -1; }
        uint8_t *tf = sl->rp + 4;
        if (!w->started) {
            x_begin(w, s, &s->enc, tf, r->out_len);
            w->started = 1;
            w->off = 0;
        }
        while (r->out_len - w->off > SMB_WORK_CHUNK) {
            if (get_us_from(t0) >= budget_us) return 1;
            x_seal(w, s, bd + w->off, bd + w->off, SMB_WORK_CHUNK);
            w->off += SMB_WORK_CHUNK;
        }
        if (get_us_from(t0) >= budget_us) return 1;
        x_seal_final(w, s, bd + w->off, bd + w->off, r->out_len - w->off, tf + 4);
        sl->rep_off = 4;
        sl->rep_len = SMB_TF_LEN + r->out_len;
    } else {
        sl->rep_off = SMB_REP_BODY;
        sl->rep_len = r->out_len;
    }
    w->kind = 0;
    fin_destroy(sl);   /* LOGOFF: 応答に署名 / 暗号を掛けた後で消す */
    return 0;
}

/* ================================================================
 * 待つ要求(MS-SMB2 3.3.4.2 / 3.3.5.16)とブレークの知らせ(3.3.4.6 / 3.3.4.7)
 *
 * 待ちに回す要求(SMB2_PARK)は、要求の写しを待ちの表に置き、中間応答(STATUS_PENDING、ASYNC の頭に AsyncId)を
 * 返して枠を放す。起こされたら(smb2_async_wake / 取り消し / 期限)、運び手が空いた枠で smb2_async_run を呼び、
 * 写しをもう一度処理する(file 側の smb2_file_rerun。final があればやり直さずにその状態で答える)。
 * 最後の答えは ASYNC の頭で、クレジットは渡さない(中間応答で渡した)。中間応答には署名しない(3.3.4.1.1)。
 * ブレークの知らせは MessageId = ~0、SessionId = 0 で送り、署名しない(暗号が要るセッションなら暗号にする)。
 * ================================================================ */
enum { AS_FREE = 0, AS_WAIT = 1, AS_READY = 2, AS_RUN = 3 };
#define AS_KINDS 4u   /* AW_NONE .. AW_OPEN */
/* 待つ要求の本体(1 個約 2.3 KiB)。探すのに使う値(状態・接続・セッション・待つもの・期限など)は影 as_sh_t に置く */
typedef struct {
    uint8_t  encrypted, rewake;
    uint64_t sid, async_id;
    uint32_t final;            /* 0 = やり直す */
    uint64_t fid_p, fid_v;
    uint8_t  cguid[16];        /* 待っている CREATE の CreateGuid(DH2Q。再送を断るため。影の has_cg が 1 のとき)*/
    uint32_t len;              /* req の要求の長さ(待った要求から複合の終わりまで)*/
    uint32_t first_len;        /* 待った要求の長さ(len より短ければ後に要求が続く)*/
    /* 中間応答を送らずに待つ(park_quiet): 前の答え(hold_len バイト。req の len から後ろ)と後始末の情報を抱える */
    uint8_t  quiet, hold_n;
    uint32_t hold_len, hold_prev;
    chunk_t  hold_ch[SMB_HOLD_MAX];
    uint8_t  req[SMB_ASYNC_REQ];
} async_t;
/* 待つ要求の影(段階 10、PLAN.md 7.1 の区切り D)。1,024 台の客の待つ要求(SMB_ASYNCS 個)を、起こす・取り消す・期限を見る
 * たびに本体(合わせて約 4.7 MiB)を舐めないよう、探すのに使う値を本体から移した(1 個 64 バイト)。読み書きは影だけ
 * (本体に無いので書き漏らしはコンパイラが見つける)。st / ci / cgen は as_set_st・as_link・as_unlink・as_move だけで変える
 * (接続ごとの鎖と送るものの数 conn_t.rdy を合わせるため)*/
typedef struct {
    uint64_t key, deadline;    /* deadline: 0 = 期限なし(osal_wallclock_ns の値)*/
    uint64_t msg_id, seq;      /* seq: 起きた順(同じ接続の中では古いものからやり直す)*/
    uint32_t ci, cgen, si, ti;
    uint32_t oi, ogen;
    uint16_t next, prev;       /* 接続ごとの鎖(番号 + 1。0 = 無い。順は問わない)*/
    uint8_t  st, kind, has_cg, pad_;
} as_sh_t;
_Static_assert(sizeof(as_sh_t) == 64u, "影は 1 個 64 バイト");
_Static_assert(SMB_ASYNCS % 64u == 0u && SMB_ASYNCS < 0xFFFu, "使っている印は 64 個ずつ、AsyncId の下 12 ビットに番号 + 1");
/* ブレークの知らせ: 1,024 台の客がリースを持つファイルを 1 つ開けば客ごとに 1 つ並ぶので、客の数に比例させる(区切り D)*/
#define SMB_NOTICES 2048u
_Static_assert(SMB_NOTICES % 64u == 0u && SMB_NOTICES < 0xFFFFu, "使っている印は 64 個ずつ、鎖の番号は 16 ビット");
typedef struct {
    uint8_t  in_use;
    uint16_t next;             /* 接続ごとの鎖(番号 + 1。0 = 終わり。並べた順 = seq の順)*/
    uint32_t ci, cgen, si;
    uint64_t sid, seq;
    uint32_t len;
    uint8_t  body[48];
} notice_t;
static async_t  s_async[SMB_ASYNCS];
static as_sh_t  s_ash[SMB_ASYNCS];
static notice_t s_notice[SMB_NOTICES];
static uint64_t s_async_ctr, s_seq;
static uint32_t s_async_n, s_notice_n, s_async_dl;   /* 使っている数(探すのを省く)、期限のある数 */
/* 探すのを省くための手当て(段階 10、PLAN.md 7.1 の区切り D):
 *   s_aused / s_nused = 使っている印(空きは番号の小さいものから取る。前と同じ番号)
 *   as_hi() = 使っている最も大きい番号 + 1(表全体を見るところはここまで。印から求める)
 *   s_ahead = 接続ごとの待つ要求の鎖の頭、s_nhead / s_ntail = 接続ごとの知らせの鎖(古い順)
 *   s_asess_n = セッションごとの待つ要求の数、s_akind_n = 待つものの種類ごとの数(0 なら見ない)
 *   s_async_dlmin = 期限つきで待っているものの期限の最も早いもの以下(それより前は期限を見ない)*/
static uint64_t s_aused[SMB_ASYNCS / 64u], s_nused[SMB_NOTICES / 64u];
static uint32_t as_hi(void)
{
    for (uint32_t w = SMB_ASYNCS / 64u; w-- > 0;) { const uint64_t m = __atomic_load_n(&s_aused[w], __ATOMIC_RELAXED); if (m) return w * 64u + 64u - (uint32_t)__builtin_clzll(m); }
    return 0;
}
static uint16_t s_ahead[SMB_CONNS], s_nhead[SMB_CONNS], s_ntail[SMB_CONNS];
static uint16_t s_asess_n[SMB_SESSIONS];
/* 起こす・取り消すときに見る値だけを詰めた配列(区切り E): 種類(0xFF = 空き)とセッションの番号(0xFFFF = 無い)。
 * 表の番号の順に見るのは前と同じ(同じ接続で一緒に起きたものの seq の順を変えない)。64 バイトの影の代わりに
 * 1〜2 バイトを舐める。as_set_kind・park・async_free が影と一緒に書く */
static uint8_t  s_akind[SMB_ASYNCS];
static uint16_t s_asi[SMB_ASYNCS];
static uint32_t s_akind_n[AS_KINDS];
static uint64_t s_async_dlmin = ~0ull;
#define s_async_dlmin VU_ST(s_async_dlmin)
typedef struct { uint64_t parked, interim, quiet, reruns, reparked, cancels, cancel_miss, woken, finals, notices, notice_full, timeouts; } __attribute__((aligned(64))) as_st_t;
PER_CORE(as_st_t, s_ass);
#define s_as s_ass[smp_core_index()]

/* 接続 ci の送るものの数(conn_t.rdy)に数えるか: その接続のいまの世代のものだけ数える。世代が変わると(smb2_conn_open)
 * rdy は 0 に戻り、古い世代のものはこの式で数えないものになる(足すときと引くときで同じ答えになる)*/
static inline int rdy_cnt(uint32_t ci, uint32_t cgen) { return ci < SMB_CONNS && s_conn[ci].gen == cgen; }

/* 接続の鎖へ入れる / 外す(起きている(READY)ものは送るものの数にも足す / 引く)*/
static void as_link(uint32_t i)
{
    as_sh_t *x = &s_ash[i];
    const uint16_t h = s_ahead[x->ci];
    x->prev = 0;
    x->next = h;
    if (h != 0u) s_ash[h - 1u].prev = (uint16_t)(i + 1u);
    s_ahead[x->ci] = (uint16_t)(i + 1u);
    if (x->st == AS_READY && rdy_cnt(x->ci, x->cgen)) A_INC(s_conn[x->ci].rdy);
}

static void as_unlink(uint32_t i)
{
    as_sh_t *x = &s_ash[i];
    if (x->st == AS_READY && rdy_cnt(x->ci, x->cgen)) A_DEC(s_conn[x->ci].rdy);
    if (x->prev != 0u) s_ash[x->prev - 1u].next = x->next;
    else s_ahead[x->ci] = x->next;
    if (x->next != 0u) s_ash[x->next - 1u].prev = x->prev;
    x->next = x->prev = 0;
}

/* 使っている待つ要求の状態を変える(FREE へは async_free)*/
static void as_set_st(uint32_t i, uint8_t st)
{
    as_sh_t *x = &s_ash[i];
    if (rdy_cnt(x->ci, x->cgen)) {
        if (x->st == AS_READY) A_DEC(s_conn[x->ci].rdy);
        if (st == AS_READY) A_INC(s_conn[x->ci].rdy);
    }
    x->st = st;
}

/* 別の接続へ移す(マルチチャネル)*/
static void as_move(uint32_t i, uint32_t ci, uint32_t cgen)
{
    as_unlink(i);
    s_ash[i].ci = ci;
    s_ash[i].cgen = cgen;
    as_link(i);
}

static void as_set_kind(uint32_t i, uint8_t kind)
{
    as_sh_t *x = &s_ash[i];
    if (x->kind < AS_KINDS) A_DEC(s_akind_n[x->kind]);
    x->kind = kind;
    s_akind[i] = kind;
    if (kind < AS_KINDS) A_INC(s_akind_n[kind]);
}

static void as_dl_note(uint64_t d) { if (d != 0u && d < s_async_dlmin) s_async_dlmin = d; }

/* 待つ要求の空きがあるか */
static int async_room(void) { return __atomic_load_n(&s_async_n, __ATOMIC_RELAXED) < SMB_ASYNCS; }

/* ここから先の as_* / async_* / notice_del は、特に書いたもののほかは s_al を持って呼ぶ */
static int async_refs(uint32_t si)   /* s_al は要らない(独占の中か、多めに見えてもよい所)*/
{
    if (s_async_n == 0) return 0;
    if (si < SMB_SESSIONS) return s_asess_n[si] != 0u;   /* セッションごとの数(区切り D)*/
    for (unsigned i = 0, hi = as_hi(); i < hi; i++) if (s_ash[i].st != AS_FREE && s_ash[i].si == si) return 1;
    return 0;
}

static void async_free(uint32_t i)
{
    as_sh_t *x = &s_ash[i];
    if (x->deadline) A_DEC(s_async_dl);
    as_unlink(i);
    x->st = AS_FREE;
    s_akind[i] = 0xFFu;
    s_asi[i] = 0xFFFFu;
    if (x->si < SMB_SESSIONS) A_DEC(s_asess_n[x->si]);
    if (x->kind < AS_KINDS) A_DEC(s_akind_n[x->kind]);
    A_DEC(s_async_n);
    kpool_put(s_aused, i);   /* 最後に空ける */
}

/* 知らせを接続の鎖から外す(prev = 前の番号 + 1、0 = 頭)*/
static void notice_del(uint32_t prev, uint32_t i)
{
    notice_t *n = &s_notice[i];
    const uint32_t ci = n->ci;
    if (prev != 0u) s_notice[prev - 1u].next = n->next;
    else s_nhead[ci] = n->next;
    if (s_ntail[ci] == i + 1u) s_ntail[ci] = (uint16_t)prev;
    n->next = 0;
    n->in_use = 0;
    if (rdy_cnt(ci, n->cgen)) A_DEC(s_conn[ci].rdy);
    A_DEC(s_notice_n);
    kpool_put(s_nused, i);
}

static void async_conn_gone(uint32_t ci, uint32_t gen)   /* s_al を中で取る */
{
    al_take();
    /* この接続の鎖だけを見る(区切り D。前は表の全部を番号の順に見たが、1 個ずつの扱いは互いに関わらない)*/
    for (uint32_t n = s_async_n ? s_ahead[ci] : 0u, nx; n != 0u; n = nx) {
        const uint32_t i = n - 1u;
        as_sh_t *x = &s_ash[i];
        nx = x->next;   /* 移す / 外す前に次を取る(移した先が同じ番号の接続でも頭に入るので、もう見ない)*/
        if (x->st == AS_RUN || x->cgen != gen) continue;
        /* マルチチャネル: セッションがほかのチャネルで続くなら、待つ要求も残してそちらで答える(replay.dhv2-pending2*)*/
        const sess_t *s = x->si < SMB_SESSIONS ? &s_sess[x->si] : NULL;
        if (s && s->st == SS_VALID && s->id == s_async[i].sid && !(s->ci == ci && s->cgen == gen)) {
            as_move(i, s->ci, s->cgen);
            continue;
        }
        async_free(i);
    }
    for (uint32_t n = s_notice_n ? s_nhead[ci] : 0u, prev = 0, nx; n != 0u; n = nx) {
        nx = s_notice[n - 1u].next;
        if (s_notice[n - 1u].cgen == gen) notice_del(prev, n - 1u);
        else prev = n;
    }
    al_give();
}

static void async_ready_one(uint32_t i, uint32_t final)
{
    async_t *a = &s_async[i];
    as_sh_t *x = &s_ash[i];
    if (final && a->final == 0) a->final = final;
    if (x->st == AS_RUN) { a->rewake = 1; return; }
    if (x->st == AS_WAIT) { as_set_st(i, AS_READY); x->seq = vundo_seq(&s_seq); s_as.woken++; smb_svc_kick(x->ci); }
}

/* 起こすものは表の番号の順に見る(同じ接続で一緒に起きたものの順 = seq の順が前と同じになるように)。
 * 本体ではなく影(1 個 64 バイト)を、使っている最も大きい番号まで見る(区切り D)*/
void smb2_async_wake(int kind, uint32_t oi, uint32_t ogen, uint32_t final)
{
    if (s_async_n == 0) return;
    if ((unsigned)kind < AS_KINDS && s_akind_n[kind] == 0u) return;   /* この種類の待ちが無い(待ちに回す側は、同じファイルの区画のロックを持って登録する)*/
    al_take();
    for (unsigned i = 0, hi = as_hi(); i < hi; i++) {
        if (s_akind[i] != (uint8_t)kind) continue;   /* 詰めた配列で先に弾く(区切り E)*/
        const as_sh_t *x = &s_ash[i];
        if (x->st == AS_FREE || x->kind != kind) continue;
        if (oi != ~0u && (x->oi != oi || x->ogen != ogen)) continue;
        async_ready_one(i, final);
    }
    al_give();
}

void smb2_async_wake_key(int kind, uint64_t key, uint32_t final)
{
    if (s_async_n == 0) return;
    if ((unsigned)kind < AS_KINDS && s_akind_n[kind] == 0u) return;
    al_take();
    for (unsigned i = 0, hi = as_hi(); i < hi; i++) {
        if (s_akind[i] != (uint8_t)kind) continue;   /* 区切り E */
        const as_sh_t *x = &s_ash[i];
        if (x->st != AS_FREE && x->kind == kind && x->key == key) async_ready_one(i, final);
    }
    al_give();
}

void smb2_async_cancel_tree(uint32_t si, uint32_t ti, uint32_t final)
{
    if (s_async_n == 0) return;
    if (si < SMB_SESSIONS && s_asess_n[si] == 0u) return;   /* このセッションの待ちが無い */
    al_take();
    for (unsigned i = 0, hi = as_hi(); i < hi; i++) {
        if (si < SMB_SESSIONS && s_asi[i] != si) continue;   /* 区切り E */
        const as_sh_t *x = &s_ash[i];
        if (x->st != AS_FREE && x->si == si && (ti == ~0u || x->ti == ti)) async_ready_one(i, final);
    }
    al_give();
}

/* プロトコルのコア で */
void smb2_async_tick(void)
{
    if (__atomic_load_n(&s_dying, __ATOMIC_RELAXED) != 0u) {   /* 答え終えた、消しかけのセッションを消す */
        __atomic_store_n(&s_dying, 0u, __ATOMIC_RELEASE);
        vsec_excl_begin();
        for (uint32_t i = 0; i < SMB_SESSIONS; i++) if (s_sown[i].cgen != 0u && s_sess[i].st == SS_DYING) sess_free(i);
        vsec_excl_end();
    }
    smb2_file_tick();
    if (s_async_dl == 0) return;
    const uint64_t now = osal_wallclock_ns();
    /* 最も早い期限の前なら、期限を過ぎたものは無い(step ごとに表を見ない。区切り D)。見たら最も早い期限を求め直す */
    if (now < s_async_dlmin) return;
    uint64_t mn = ~0ull;
    al_take();
    for (unsigned i = 0, hi = as_hi(); i < hi; i++) {
        as_sh_t *x = &s_ash[i];
        if (x->st != AS_WAIT || !x->deadline) continue;
        if (now >= x->deadline) {
            x->deadline = 0;
            A_DEC(s_async_dl);
            s_as.timeouts++;
            async_ready_one(i, 0);   /* 期限: file 側がやり直しで期限切れを見る */
        } else if (x->deadline < mn) {
            mn = x->deadline;
        }
    }
    s_async_dlmin = mn;   /* 待つ(WAIT)ものの期限の最も早いもの。これから WAIT になるものは park で as_dl_note */
    al_give();
}

/* CANCEL: 同じ接続の待っている要求を探して取り消す */
static void async_cancel1(smb_slot_t *sl, const uint8_t *h)
{
    const int by_async = (kld_le32(h + 16) & FL_ASYNC) != 0;
    const uint64_t id = by_async ? kld_le64(h + 32) : kld_le64(h + 24);
    uint32_t hit = ~0u;
    if (s_async_n == 0) {
        /* 何も待っていない */
    } else if (by_async) {
        /* AsyncId の下 12 ビットが番号 + 1(park)。上の数えで古い ID を弾く(区切り D)*/
        const uint32_t i = (uint32_t)(id & 0xFFFu) - 1u;
        if (i < SMB_ASYNCS && s_ash[i].st != AS_FREE && s_ash[i].ci == sl->ci && s_ash[i].cgen == sl->gen &&
            s_async[i].async_id == id) hit = i;
    } else {
        /* MessageId: この接続の鎖を見て、合うもののうち番号の最も小さいもの(前の「頭から最初」と同じ)*/
        for (uint32_t n = s_ahead[sl->ci]; n != 0u; n = s_ash[n - 1u].next) {
            const as_sh_t *x = &s_ash[n - 1u];
            if (x->cgen == sl->gen && x->msg_id == id && n - 1u < hit) hit = n - 1u;
        }
    }
    if (hit != ~0u) {
        s_as.cancels++;
        async_ready_one(hit, ST_CANCELLED);
        return;
    }
    s_as.cancel_miss++;
    if (s_as.cancel_miss <= 4u) {
        osal_log(OSAL_LOG_INFO, "smb2: CANCEL が見つからない(%s %llx、接続 %u、待ち %u 個、flags %x mid %llx aid %llx 長さ %u)\n",
                 by_async ? "AsyncId" : "MessageId", (unsigned long long)id, sl->ci, s_async_n, kld_le32(h + 16),
                 (unsigned long long)kld_le64(h + 24), (unsigned long long)kld_le64(h + 32), sl->plain_len);
        for (unsigned i = 0, hi = as_hi(); i < hi; i++) {   /* 調べるための表示(最初の 4 回だけ)*/
            const as_sh_t *x = &s_ash[i];
            if (x->st != AS_FREE) osal_log(OSAL_LOG_INFO, "smb2:   待ち %u: 状態 %u 接続 %u AsyncId %llx MessageId %llx\n", i, x->st, x->ci,
                                           (unsigned long long)s_async[i].async_id, (unsigned long long)x->msg_id);
        }
    }
}

static void async_cancel(smb_slot_t *sl, const uint8_t *h) { al_take(); async_cancel1(sl, h); al_give(); }

int smb2_notice_push(uint32_t ci, uint32_t gen, uint32_t si, const uint8_t *body, uint32_t len)
{
    if (len > sizeof(s_notice[0].body)) return -1;
    const uint32_t i = ci < SMB_CONNS ? kpool_take(s_nused, SMB_NOTICES, 0) : SMB_NOTICES;
    if (i == SMB_NOTICES) {
        s_as.notice_full++;
        return -1;
    }
    notice_t *n = &s_notice[i];
    n->in_use = 1;
    n->ci = ci;
    n->cgen = gen;
    n->si = si;
    n->sid = si < SMB_SESSIONS ? s_sess[si].id : 0;
    n->len = len;
    kmemcpy(n->body, body, len);
    /* 接続の鎖の後ろへ(seq は増える一方なので、鎖は古い順に並ぶ)*/
    al_take();
    n->seq = vundo_seq(&s_seq);
    n->next = 0;
    if (s_ntail[ci] != 0u) s_notice[s_ntail[ci] - 1u].next = (uint16_t)(i + 1u);
    else s_nhead[ci] = (uint16_t)(i + 1u);
    s_ntail[ci] = (uint16_t)(i + 1u);
    if (rdy_cnt(ci, gen)) A_INC(s_conn[ci].rdy);
    A_INC(s_notice_n);
    al_give();
    smb_svc_kick(ci);
    s_as.notices++;
    return 0;
}

int smb2_sess_conn(uint32_t si, uint32_t *ci, uint32_t *gen, uint8_t guid[16])
{
    if (si >= SMB_SESSIONS || s_sess[si].st == SS_FREE) return -1;
    *ci = s_sess[si].ci;
    *gen = s_sess[si].cgen;
    if (guid) kmemcpy(guid, s_conn[s_sess[si].ci].client_guid, 16);
    return 0;
}

int smb2_async_cguid_pending(uint32_t si, const uint8_t g[16], uint32_t self_ai)
{
    if (s_async_n == 0) return 0;
    if (si < SMB_SESSIONS && s_asess_n[si] == 0u) return 0;   /* このセッションの待ちが無い(区切り D)*/
    int hit = 0;
    al_take();
    for (unsigned i = 0, hi = as_hi(); i < hi && !hit; i++) {
        const as_sh_t *x = &s_ash[i];
        if (x->st == AS_FREE || !x->has_cg || x->si != si || i + 1u == self_ai) continue;
        hit = kmemcmp(s_async[i].cguid, g, 16) == 0;
    }
    al_give();
    return hit;
}

int smb2_guid_sess(const uint8_t guid[16], uint32_t *si)
{
    /* 持ち主の影(s_sown)と接続の ClientGuid の要約だけを見て、要約が合うものだけ本体を見る(1,088 個の大きな
     * セッションと接続を触らない。区切り D)。cgen = 0 の影は空いたセッション */
    const uint32_t gh = guid_h(guid);
    uint32_t best = ~0u, bgen = 0;
    for (unsigned i = 0; i < SMB_SESSIONS; i++) {
        if (s_sown[i].cgen == 0u || s_cguid_h[s_sown[i].ci] != gh) continue;
        const sess_t *s = &s_sess[i];
        if (s->st != SS_VALID || !s_conn[s->ci].in_use || s_conn[s->ci].gen != s->cgen) continue;
        if (kmemcmp(s_conn[s->ci].client_guid, guid, 16) != 0) continue;
        if (best == ~0u || s->cgen < bgen) { best = i; bgen = s->cgen; }
    }
    if (best == ~0u) return -1;
    *si = best;
    return 0;
}

/* 調べるための表示(smb_svc_show から): 接続の送るものの数と、鎖の待つ要求 / 知らせ */
void smb2_conn_debug(uint32_t ci, uint32_t gen)
{
    if (ci >= SMB_CONNS) return;
    osal_log(OSAL_LOG_INFO, "smb2:     送るもの %u(世代 %u、使う %u)\n", s_conn[ci].rdy, s_conn[ci].gen, s_conn[ci].in_use);
    unsigned k = 0;
    for (uint32_t n = s_ahead[ci]; n != 0u && k < 8u; n = s_ash[n - 1u].next, k++) {
        const as_sh_t *x = &s_ash[n - 1u];
        osal_log(OSAL_LOG_INFO, "smb2:     待ち %u: 状態 %u 種類 %u 世代 %u%s セッション %u MessageId %llu\n", n - 1u, x->st, x->kind,
                 x->cgen, x->cgen == gen ? "(いま)" : "", x->si, (unsigned long long)x->msg_id);
    }
    k = 0;
    for (uint32_t n = s_nhead[ci]; n != 0u && k < 8u; n = s_notice[n - 1u].next, k++)
        osal_log(OSAL_LOG_INFO, "smb2:     知らせ %u: 世代 %u\n", n - 1u, s_notice[n - 1u].cgen);
}

/* 接続ごと・step ごとに何度も呼ばれる。いまの世代なら数(conn_t.rdy)だけで答える(区切り D)*/
int smb2_async_ready(uint32_t ci, uint32_t gen)
{
    if (ci >= SMB_CONNS) return 0;
    return s_conn[ci].gen == gen && __atomic_load_n(&s_conn[ci].rdy, __ATOMIC_ACQUIRE) != 0u;
}

/* 中間応答を作り、応答の後ろ(tail)に置く。暗号で来た要求なら暗号にする(73 バイトなのでここで計算する)*/
static void interim_put(smb_slot_t *sl, const uint8_t *h, uint64_t async_id, uint64_t sid, uint32_t credits)
{
    smb_req_t *r = &sl->r;
    uint8_t *f = body(sl) + r->out_len;          /* [4 Direct TCP][52 暗号の頭(暗号のとき)][64 + 9] */
    const uint32_t tf = r->encrypted ? SMB_TF_LEN : 0u;
    uint8_t *m = f + 4u + tf;
    kmemset(m, 0, SMB_HDR + 9u);
    kmemcpy(m, "\xFESMB", 4);
    kst_le16(m + 4, SMB_HDR);
    kst_le16(m + 6, kld_le16(h + 6));
    kst_le32(m + 8, ST_PENDING);
    kst_le16(m + 12, kld_le16(h + 12));
    kst_le16(m + 14, (uint16_t)credits);
    kst_le32(m + 16, FL_SERVER_TO_REDIR | FL_ASYNC | (kld_le32(h + 16) & FL_PRIORITY));
    kmemcpy(m + 24, h + 24, 8);
    kst_le64(m + 32, async_id);
    kst_le64(m + 40, sid);
    kst_le16(m + SMB_HDR, 9);
    const uint32_t n = SMB_HDR + 9u;
    if (tf) {
        sess_t *s = &s_sess[(uint32_t)r->enc_sess];
        uint8_t *t = f + 4;
        kmemset(t, 0, SMB_TF_LEN);
        t[0] = 0xFD; t[1] = 'S'; t[2] = 'M'; t[3] = 'B';
        tf_nonce(s, t);
        kst_le32(t + 36, n);
        kst_le16(t + 42, 1);
        kst_le64(t + 44, s->id);
        smb_work_t *w = &sl->w;
        x_begin(w, s, &s->enc, t, n);
        x_seal_final(w, s, m, m, n, t + 4);
    }
    const uint32_t tot = tf + n;
    f[0] = 0;
    f[1] = (uint8_t)(tot >> 16);
    f[2] = (uint8_t)(tot >> 8);
    f[3] = (uint8_t)tot;
    sl->tail_len = 4u + tot;
    s_as.interim++;
}

/* いまの要求を待ちに回す(run / smb2_resume から)。待ちの表には、この要求から複合の終わりまでを写す(後の要求は
 * やり直しの後で続ける)。普通は前の要求の答え(複合)を送り、後ろに中間応答を付ける。park_quiet(名前の変更。
 * Windows は中間応答を送らない。compound_async.rename_*)なら何も送らず、前の答えも待ちの表に抱える */
static uint32_t park(smb_slot_t *sl)
{
    smb_req_t *r = &sl->r;
    const uint8_t *h = sl->msg + r->in_off;
    const uint32_t k = slot_no(sl);
    /* この要求の答えの頭を取り消す */
    r->out_len = r->out_before;
    if (r->prev_out != ~0u) kst_le32(body(sl) + r->prev_out + 20, 0);
    if (r->ai) {
        /* やり直しでまだ待つ: 中間応答は送ってある(中間応答なしなら、抱えた答えは待ちの表に残っている)*/
        const uint32_t i = r->ai - 1u;
        async_t *a = &s_async[i];
        as_sh_t *x = &s_ash[i];
        if (a->quiet) { r->out_len = 0; s_fin[k].n = 0; }
        al_take();
        as_set_kind(i, r->park_kind);
        x->oi = r->park_oi;
        x->ogen = r->park_ogen;
        x->key = r->park_key;
        if (r->park_deadline && !x->deadline) A_INC(s_async_dl);
        if (!r->park_deadline && x->deadline) A_DEC(s_async_dl);
        x->deadline = r->park_deadline;
        as_dl_note(x->deadline);
        if (a->rewake || a->final) { as_set_st(i, AS_READY); x->seq = vundo_seq(&s_seq); } else as_set_st(i, AS_WAIT);
        a->rewake = 0;
        const int rdy = x->st == AS_READY;
        al_give();
        if (rdy) smb_svc_kick(sl->ci);
        if (r->park_kind == AW_NOTIFY) smb2_file_notify_parked(r->park_oi, r->park_ogen);
        s_as.reparked++;
        return finish(sl);
    }
    const uint32_t rem = sl->plain_len - r->in_off;
    const uint32_t ai = rem <= SMB_ASYNC_REQ ? kpool_take(s_aused, SMB_ASYNCS, vpart_from(vpart_client(sl->ci), SMB_ASYNCS / 64u)) : SMB_ASYNCS;
    if (ai == SMB_ASYNCS) {
        /* file 側は can_park を見てから返すので来ないはず */
        return SMB_CLOSE;
    }
    /* 登録するまでは、使っている印だけが立っていて状態は FREE(ほかのコアは飛ばす)*/
    const int quiet = r->park_quiet && s_fin[k].n <= SMB_HOLD_MAX && rem + r->out_before <= SMB_ASYNC_REQ;
    async_t *a = &s_async[ai];
    as_sh_t *x = &s_ash[ai];
    kmemset(a, 0, offsetof(async_t, req));
    kmemset(x, 0, sizeof(*x));
    kmemcpy(a->req, h, rem);
    kst_le32(a->req + 36, r->last_tree);
    kst_le64(a->req + 40, r->last_sess);
    a->len = rem;
    a->first_len = r->in_len;
    a->encrypted = r->encrypted;
    x->ci = sl->ci;
    x->cgen = sl->gen;
    x->si = r->sess_idx;
    a->sid = r->sess_idx != ~0u ? s_sess[r->sess_idx].id : 0;
    x->ti = r->tree_idx;
    x->msg_id = kld_le64(h + 24);
    /* AsyncId = 数え(上)+ 番号 + 1(下 12 ビット)。CANCEL が直に引く(段階 10、PLAN.md 7.1 の区切り D。客には今まで通り
     * 意味を持たない一意の値。上の数えで古い ID を弾く)*/
    a->async_id = (vundo_seq(&s_async_ctr) << 12) | (ai + 1u);
    x->oi = r->park_oi;
    x->ogen = r->park_ogen;
    x->key = r->park_key;
    x->deadline = r->park_deadline;
    a->fid_p = r->last_fid_p;
    a->fid_v = r->last_fid_v;
    if (r->park_kind == AW_OPEN && r->dh_req == 2) { x->has_cg = 1; kmemcpy(a->cguid, r->dh_cguid, 16); }
    if (quiet) {   /* 前の答えを抱える(クレジットはやり直しの答えで渡す。使った分は mid_check で引いた)*/
        a->quiet = 1;
        a->hold_len = r->out_before;
        a->hold_prev = r->prev_out;
        a->hold_n = (uint8_t)s_fin[k].n;
        kmemcpy(a->hold_ch, s_fin[k].ch, s_fin[k].n * sizeof(chunk_t));
        if (a->hold_len) kmemcpy(a->req + rem, body(sl), a->hold_len);
    }
    const uint64_t async_id = a->async_id, async_sid = a->sid;   /* 登録した後は、ほかのコアが起こして使い始めうる */
    /* 使っている印・接続の鎖・セッションと種類ごとの数・最も大きい番号(区切り D)*/
    al_take();
    if (x->deadline) A_INC(s_async_dl);
    as_dl_note(x->deadline);
    x->kind = r->park_kind;
    if (x->kind < AS_KINDS) A_INC(s_akind_n[x->kind]);
    s_akind[ai] = x->kind;
    s_asi[ai] = x->si < SMB_SESSIONS ? (uint16_t)x->si : 0xFFFFu;
    x->st = AS_WAIT;
    as_link(ai);
    if (x->si < SMB_SESSIONS) A_INC(s_asess_n[x->si]);
    A_INC(s_async_n);
    al_give();
    if (r->park_kind == AW_NOTIFY) smb2_file_notify_parked(r->park_oi, r->park_ogen);   /* 登録の前に起きた変化を取りこぼさない */
    s_as.parked++;
    r->in_off = sl->plain_len;
    if (quiet) {
        s_fin[k].n = 0;
        r->out_len = 0;
        s_as.quiet++;
        return finish(sl);
    }
    /* 中間応答のクレジット(使った分は mid_check で引いた)*/
    interim_put(sl, h, async_id, async_sid, credit_grant(sl, kld_le16(h + 14)));
    return finish(sl);
}

/* やり直しの答えが済んだ(DONE)。待ちの表から外して仕上げる */
static uint32_t run(smb_slot_t *sl);
static uint32_t advance(smb_slot_t *sl, uint32_t mv);
enum { MV_RUN = 1, MV_CONT, MV_RERUN };
static uint32_t rerun_end(smb_slot_t *sl)
{
    smb_req_t *r = &sl->r;
    const uint32_t k = slot_no(sl);
    uint8_t *rp = body(sl) + r->out_off;
    const uint16_t cmd = kld_le16(rp + 12);
    kst_le32(rp + 8, r->status);
    if (r->status != ST_SUCCESS) { s_st.errs[cmd < CMD_MAX_ ? cmd : CMD_MAX_]++; err_note(cmd, r->status); }
    s_fin[k].n++;
    const uint32_t ai = r->ai - 1u;
    const uint32_t asi = s_ash[ai].si;
    vundo_keep(&r->ai, sizeof(r->ai));   /* smb2_slot_lost が見る */
    r->ai = 0;
    /* 消しかけのセッションの待ち: 答えに署名 / 暗号を掛けるまで鍵を残す(その後、smb2_async_tick が消す)*/
    if (asi < SMB_SESSIONS && s_sess[asi].st == SS_DYING && s_fin[k].hold == 0u) { A_INC(s_shold[asi]); s_fin[k].hold = asi + 1u; }
    al_take();
    async_free(ai);
    al_give();
    s_as.finals++;
    /* 複合の途中で待った: 残りの要求を続ける(関連する要求はこの要求の SessionId / TreeId / FileId を使う)*/
    if (r->in_off + r->in_len < sl->plain_len) {
        r->last_status = r->status;
        r->prev_out = r->out_off;
        r->in_off += r->in_len;
        r->raw_idx++;
        return run(sl);
    }
    return finish(sl);
}

/* 運び手から: この接続の送るもの(ブレークの知らせ → やり直す要求の順)を 1 つ作る */
uint32_t smb2_async_run(smb_slot_t *sl)
{
    smb_req_t *r = &sl->r;
    const uint32_t k = slot_no(sl);
    kmemset(r, 0, offsetof(smb_req_t, op));
    r->prev_out = ~0u;
    r->sess_idx = r->tree_idx = ~0u;
    s_fin[k].n = 0;
    hold_put(k);
    s_fin[k].destroy_si = ~0u;
    sl->tail_len = 0;
    kmemset(&sl->w, 0, offsetof(smb_work_t, gst));
    sl->msg = sl->plain;
    /* ブレークの知らせ(古い順)*/
    /* この接続の知らせの鎖は古い順に並ぶので、世代の合う最初のものが最も古い(表を舐めない。区切り D)*/
    notice_t nc, *nb = NULL;
    uint32_t nprev = 0;
    al_take();
    for (uint32_t n = s_notice_n ? s_nhead[sl->ci] : 0u; n != 0u; nprev = n, n = s_notice[n - 1u].next) {
        if (s_notice[n - 1u].cgen == sl->gen) { nc = s_notice[n - 1u]; nb = &nc; notice_del(nprev, n - 1u); break; }
    }
    if (nb) {
        al_give();
        uint8_t *m = body(sl);
        kmemset(m, 0, SMB_HDR);
        kmemcpy(m, "\xFESMB", 4);
        kst_le16(m + 4, SMB_HDR);
        kst_le16(m + 12, CMD_OPLOCK_BREAK);
        kst_le32(m + 16, FL_SERVER_TO_REDIR);
        kst_le64(m + 24, ~0ull);
        kmemcpy(m + SMB_HDR, nb->body, nb->len);
        r->out_off = 0;
        r->out_len = SMB_HDR + nb->len;
        chunk_t *ch = &s_fin[k].ch[0];
        kmemset(ch, 0, sizeof(*ch));
        ch->si = ~0u;
        ch->nocredit = 1;
        s_fin[k].n = 1;
        if (nb->si < SMB_SESSIONS && s_sess[nb->si].id == nb->sid && s_sess[nb->si].st != SS_FREE &&
            s_sess[nb->si].encrypt_data && s_sess[nb->si].has_keys) {
            r->encrypted = 1;
            r->enc_sess = nb->si;
        }
        return finish(sl);
    }
    /* 起きた要求のうち最も古いもの(seq の最も小さいもの)。この接続の鎖だけを見る(区切り D)*/
    uint32_t ai = ~0u;
    for (uint32_t n = s_async_n ? s_ahead[sl->ci] : 0u; n != 0u; n = s_ash[n - 1u].next) {
        const as_sh_t *x = &s_ash[n - 1u];
        if (x->st == AS_READY && x->cgen == sl->gen && (ai == ~0u || x->seq < s_ash[ai].seq)) ai = n - 1u;
    }
    if (ai == ~0u) { al_give(); return 0; }
    async_t *a = &s_async[ai];
    const uint32_t asi = s_ash[ai].si;
    sess_t *s = asi < SMB_SESSIONS ? &s_sess[asi] : NULL;
    if (s == NULL || s->st == SS_FREE || s->id != a->sid) { async_free(ai); al_give(); return 0; }
    as_set_st(ai, AS_RUN);
    a->rewake = 0;
    r->final = a->final;
    al_give();
    s_as.reruns++;
    kmemcpy(sl->plain, a->req, a->len);
    sl->plain_len = a->len;
    const uint8_t *h = sl->plain;
    vundo_keep(&r->ai, sizeof(r->ai));
    r->ai = ai + 1u;
    r->can_park = 1;
    r->in_off = 0;
    r->in_len = a->first_len;
    r->encrypted = a->encrypted;
    r->enc_sess = asi;
    r->sess_idx = asi;
    r->tree_idx = s_ash[ai].ti;
    r->tree_id = r->tree_idx < SMB_TREES ? s_tree[r->tree_idx].id : 0u;
    r->last_sess = a->sid;
    r->last_tree = kld_le32(h + 36);
    r->last_fid_p = a->fid_p;
    r->last_fid_v = a->fid_v;
    /* 最後の答えの頭。中間応答を送ったなら ASYNC(AsyncId、クレジットは中間応答で渡した)。送っていなければ
     * 抱えた前の答えの後ろに普通の頭で(クレジットもここで渡す)*/
    uint32_t o = 0;
    if (a->quiet) {
        kmemcpy(body(sl), a->req + a->len, a->hold_len);
        kmemcpy(s_fin[k].ch, a->hold_ch, a->hold_n * sizeof(chunk_t));
        s_fin[k].n = a->hold_n;
        r->prev_out = a->hold_n ? a->hold_prev : ~0u;
        r->out_len = a->hold_len;
        o = align8(a->hold_len);
        kmemset(body(sl) + a->hold_len, 0, o - a->hold_len);
        if (r->prev_out != ~0u) kst_le32(body(sl) + r->prev_out + 20, o - r->prev_out);
    }
    uint8_t *rp = body(sl) + o;
    kmemset(rp, 0, SMB_HDR);
    kmemcpy(rp, "\xFESMB", 4);
    kst_le16(rp + 4, SMB_HDR);
    kst_le16(rp + 6, kld_le16(h + 6));
    kst_le16(rp + 12, kld_le16(h + 12));
    kmemcpy(rp + 24, h + 24, 8);
    kst_le64(rp + 40, a->sid);
    if (a->quiet) {
        kst_le32(rp + 16, FL_SERVER_TO_REDIR | (kld_le32(h + 16) & (FL_RELATED | FL_PRIORITY)));
        kmemcpy(rp + 32, h + 32, 4);
        kst_le32(rp + 36, kld_le32(h + 36));
    } else {
        kst_le32(rp + 16, FL_SERVER_TO_REDIR | FL_ASYNC | (kld_le32(h + 16) & FL_PRIORITY));
        kst_le64(rp + 32, a->async_id);
    }
    r->out_off = o;
    r->out_before = r->out_len;
    chunk_t *ch = &s_fin[k].ch[s_fin[k].n];
    kmemset(ch, 0, sizeof(*ch));
    ch->off = o;
    ch->si = asi;
    ch->nocredit = !a->quiet;
    ch->credit_req = kld_le16(h + 14);
    ch->charge = kld_le16(h + 6);
    ch->sign = (kld_le32(h + 16) & FL_SIGNED) && s->has_keys;
    r->status = ST_SUCCESS;
    set_blen(sl, 0);
    return advance(sl, MV_RERUN);
}
/* 待ちのやり直し(応答の頭は置いてある)*/
static uint32_t rerun(smb_slot_t *sl)
{
    smb_req_t *r = &sl->r;
    const uint16_t cmd = kld_le16(sl->plain + 12);
    int d;
    r->status = ST_SUCCESS;
    set_blen(sl, 0);
    if (r->final) d = err(sl, r->final);
    else if (s_all_home && !vsec_excl()) d = smb_want(sl, VSEC_EXCL);
    else {
        const smb_share_t *const sh = share_of(r->tree_idx);
        d = smb_away(sl) && sh && !sh->ipc && !vfs_any_core(sh->fs) ? smb_want(sl, VSEC_HOME) : smb2_file_rerun(sl, cmd);
    }
    if (d == ASYNC) return SMB_PENDING;
    if (d == SMB2_PARK) return park(sl);
    if (d == SMB2_MOVE) { sl->mv = MV_RERUN; return SMB_MOVE; }
    return rerun_end(sl);
}

/* 複合の要求を順に進める。戻り値 = smb2_process と同じ */
static uint32_t run(smb_slot_t *sl)
{
    smb_req_t *r = &sl->r;
    const uint32_t k = slot_no(sl);
    const uint32_t len = sl->plain_len;
    while (r->in_off < len) {
        uint8_t *h = sl->msg + r->in_off;
        if (len - r->in_off < SMB_HDR || kmemcmp(h, "\xFESMB", 4) != 0 || kld_le16(h + 4) != SMB_HDR) {
            s_st.bad_hdr++;
            return r->prev_out == ~0u ? SMB_CLOSE : finish(sl);
        }
        const uint32_t next = kld_le32(h + 20);
        if (next != 0 && ((next & 7u) || next < SMB_HDR || next >= len - r->in_off)) { s_st.bad_hdr++; return SMB_CLOSE; }
        r->in_len = next ? next : len - r->in_off;
        const uint16_t cmd = kld_le16(h + 12);
        conn_t *c = &s_conn[sl->ci];
        if (!c->in_use || c->gen != sl->gen) return SMB_CLOSE;   /* 接続の片付けが済んだ後の、渡した要求の残り(段階 29.5d)*/
        if (!c->negotiated && cmd != CMD_NEGOTIATE) { s_st.before_neg++; return SMB_CLOSE; }
        if (c->negotiated && cmd == CMD_NEGOTIATE) { s_st.neg_again++; return SMB_CLOSE; }
        if (s_fin[k].n >= SMB_COMPOUND_MAX) return SMB_CLOSE;
        if (cmd == CMD_CANCEL) {
            /* CANCEL には答えない(MS-SMB2 3.3.5.16)。待っている要求を AsyncId(ASYNC のとき)か MessageId で探す */
            s_st.cmds[CMD_CANCEL]++;
            async_cancel(sl, h);
            r->in_off += r->in_len;
            r->raw_idx++;
            if (next == 0) break;
            continue;
        }
        /* 応答の頭 */
        r->out_before = r->out_len;
        r->can_park = len - r->in_off <= SMB_ASYNC_REQ && async_room();   /* この要求から終わりまでが写せる */
        r->park_quiet = 0;
        const uint32_t o = align8(r->out_len);
        if (o + SMB_HDR + 512u > sl->rep_cap) return SMB_CLOSE;
        kmemset(body(sl) + r->out_len, 0, o - r->out_len);
        if (r->prev_out != ~0u) kst_le32(body(sl) + r->prev_out + 20, o - r->prev_out);
        r->out_off = o;
        uint8_t *rp = body(sl) + o;
        kmemset(rp, 0, SMB_HDR);
        kmemcpy(rp, "\xFESMB", 4);
        kst_le16(rp + 4, SMB_HDR);
        kst_le16(rp + 6, kld_le16(h + 6));                            /* CreditCharge */
        kst_le16(rp + 12, cmd);
        kst_le32(rp + 16, FL_SERVER_TO_REDIR | (kld_le32(h + 16) & (FL_RELATED | FL_PRIORITY)));
        kmemcpy(rp + 24, h + 24, 8);                                   /* MessageId */
        kmemcpy(rp + 32, h + 32, 4);                                   /* Reserved(ProcessId)*/
        kmemcpy(rp + 36, h + 36, 4);                                   /* TreeId */
        kmemcpy(rp + 40, h + 40, 8);                                   /* SessionId */
        chunk_t *ch = &s_fin[k].ch[s_fin[k].n];
        kmemset(ch, 0, sizeof(*ch));
        ch->off = o;
        ch->si = ~0u;
        ch->credit_req = kld_le16(h + 14);
        ch->charge = kld_le16(h + 6);
        r->status = ST_SUCCESS;
        r->sess_idx = r->tree_idx = ~0u;
        set_blen(sl, 0);
        const uint64_t ls = r->last_sess, fp = r->last_fid_p, fv = r->last_fid_v;
        const uint32_t lt = r->last_tree;
        const int d = dispatch(sl);
        if (d == ASYNC) { s_st.msgs++; return SMB_PENDING; }
        if (d == SMB2_PARK) { s_st.msgs++; return park(sl); }
        if (d == SMB2_MOVE) {   /* 応答の頭と、複合の前の要求の値を戻して、プロトコルのコアでこの要求の始めから */
            r->last_sess = ls;
            r->last_tree = lt;
            r->last_fid_p = fp;
            r->last_fid_v = fv;
            r->out_len = r->out_before;
            if (r->prev_out != ~0u) kst_le32(body(sl) + r->prev_out + 20, 0);
            sl->mv = MV_RUN;
            return SMB_MOVE;
        }
        s_st.msgs++;
        smb2_file_leave();   /* 次の要求は別のファイルを見る */
        /* 応答 1 つが済んだ */
        kst_le32(rp + 8, r->status);
        if (r->status != ST_SUCCESS && r->status != ST_MORE_PROCESSING_REQUIRED) { s_st.errs[cmd < CMD_MAX_ ? cmd : CMD_MAX_]++; err_note(cmd, r->status); }
        r->last_status = r->status;
        s_fin[k].n++;
        r->prev_out = o;
        r->in_off += r->in_len;
        r->raw_idx++;
        if (next == 0) break;
    }
    return finish(sl);
}

/* 続きを呼び、済んだら複合の残りへ */
static uint32_t cont(smb_slot_t *sl)
{
    const int d = sl->r.cont(sl);
    if (d == ASYNC) return SMB_PENDING;
    if (d == SMB2_PARK) return park(sl);
    if (d == SMB2_MOVE) { sl->mv = MV_CONT; return SMB_MOVE; }   /* r.cont がやり直す関数を指していること */
    smb2_file_leave();
    smb_req_t *r = &sl->r;
    if (r->ai) return rerun_end(sl);
    const uint32_t k = slot_no(sl);
    uint8_t *rp = body(sl) + r->out_off;
    const uint16_t cmd = kld_le16(rp + 12);
    kst_le32(rp + 8, r->status);
    if (r->status != ST_SUCCESS) { s_st.errs[cmd < CMD_MAX_ ? cmd : CMD_MAX_]++; err_note(cmd, r->status); }
    r->last_status = r->status;
    s_fin[k].n++;
    r->prev_out = r->out_off;
    const uint32_t next = kld_le32(sl->msg + r->in_off + 20);
    r->in_off += r->in_len;
    r->raw_idx++;
    return next == 0 ? finish(sl) : run(sl);
}

/* mv から進める。接続のコアでは区間の中で呼び、進められなければ SMB_MOVE を返す(運び手が枠を渡す)。プロトコルのコアでは、独占が
 * 要ると分かればその場で入ってやり直す。独占で始めた要求は、答えができるまで、続きも独占の中で動かす */
/* FS の完了を待つ間に、セッションかツリーが消えていないか(U33)。接続が切れて客が繋ぎ直すと、同じ番号の枠が新しいセッション・ツリーに使われる。
 * 前は番号だけを見たので、残っていた CREATE の開いたもの(と lease)が、新しいセッションのものとして残った。客はそれを知らないので、
 * 同じファイルを開く要求が、ブレークの応答の期限(35 秒)まで待った。消えていれば無いものとして続ける(CREATE は開かずに終わる)*/
int g_smb2_old_u33;   /* 陰性対照: 前の形 */
static void stale_check(smb_req_t *r)
{
    if (r->tree_idx >= SMB_TREES || g_smb2_old_u33) return;
    if (s_tree[r->tree_idx].in_use && s_tree[r->tree_idx].id == r->tree_id) return;
    r->sess_idx = r->tree_idx = ~0u;
    r->can_park = 0;
    s_st.stale++;
}
static uint32_t advance(smb_slot_t *sl, uint32_t mv)
{
    if (mv == MV_CONT) stale_check(&sl->r);
    for (;;) {
        const int aw = smb_away(sl), x = sl->hm == VSEC_EXCL;
        if (x) vsec_excl_begin();
        const uint32_t ret = mv == MV_RUN ? run(sl) : mv == MV_CONT ? cont(sl) : rerun(sl);
        smb2_file_leave();
        if (x) vsec_excl_end();
        if (ret != SMB_MOVE) return ret;   /* SMB_PENDING なら、もう sl に触らない */
        if (sl->want == VSEC_EXCL) s_st.to_excl++; else s_st.to_home++;
        sl->hm = sl->want;
        if (aw) return SMB_MOVE;
        mv = sl->mv;
    }
}
uint32_t smb2_home(smb_slot_t *sl)
{
    if (vsec_enter_wait() != 0) return SMB_PENDING;   /* 全部が立て直される */
    const uint32_t ret = advance(sl, sl->mv);
    vsec_leave();
    return ret;
}

/* 止まったコアの枠(引き継いだコアの区間の中で)*/
void smb2_slot_lost(smb_slot_t *sl)
{
    if (sl->r.ai == 0u) return;
    const uint32_t i = sl->r.ai - 1u;
    vundo_keep(&sl->r.ai, sizeof(sl->r.ai));   /* 片付けているコアも止まりうる */
    sl->r.ai = 0;
    al_take();
    if (i < SMB_ASYNCS && s_ash[i].st == AS_RUN) async_free(i);
    al_give();
    __atomic_store_n(&s_dying, 1u, __ATOMIC_RELEASE);
}

/* FS の完了の後(完了を受けたコアで) */
void smb2_resume(smb_slot_t *sl)
{
    const int aw = smb_away(sl);
    if (aw) { if (vsec_enter() != 0) { smb_svc_later(sl); return; } }
    else {
        smb_svc_running(sl);
        if (vsec_enter_wait() != 0) return;   /* 全部が立て直される */
    }
    const uint32_t ret = advance(sl, MV_CONT);
    vsec_leave();
    if (!aw) smb_svc_running_end(sl);   /* 番地だけを見る(SMB_PENDING なら、もう中身に触らない)*/
    if (ret != SMB_PENDING) smb_svc_done(sl, ret);
}

uint32_t smb2_process(smb_slot_t *sl)
{
    smb_req_t *r = &sl->r;
    const uint32_t k = slot_no(sl);
    kmemset(r, 0, offsetof(smb_req_t, op));
    r->prev_out = ~0u;
    r->sess_idx = r->tree_idx = ~0u;
    s_fin[k].n = 0;
    hold_put(k);
    s_fin[k].destroy_si = ~0u;
    sl->tail_len = 0;
    if (sl->w.enc) {   /* 準備で暗号を解いた */
        r->encrypted = 1;
        r->enc_sess = sl->w.si;
    }
    if (mid_check(sl) != 0) return SMB_CLOSE;
    return advance(sl, MV_RUN);
}

/* 準備を始める: 暗号の頭なら解く仕事、鍵のあるセッションの署名つきの要求があれば確かめる仕事を用意する */
int smb2_prep_begin(smb_slot_t *sl)
{
    smb_work_t *w = &sl->w;
    if (w->krb) krb5_ap_end(w->krb - 1);   /* 前の要求で使わなかった文脈 */
    kmemset(w, 0, offsetof(smb_work_t, gst));
    sl->msg = sl->rqp;
    sl->plain_len = sl->msg_len;
    const uint8_t *m = sl->rqp;
    if (sl->msg_len >= 4u && kmemcmp(m, "\xFDSMB", 4) == 0) {
        /* 暗号の頭(MS-SMB2 2.2.41): 開けなければ接続を閉じる(3.3.5.2.1)*/
        s_st.encrypted_in++;
        if (sl->msg_len < SMB_TF_LEN + SMB_HDR) { s_st.decrypt_fail++; return -1; }
        const uint32_t olen = kld_le32(m + 36);
        const uint64_t sid = kld_le64(m + 44);
        const uint32_t si = sess_find(sl, sid);
        /* 名前の無いセッションの暗号は、この接続で名前のある認証が通った後だけ(ConstrainedConnection。session.anon-encryption1 / 2)*/
        if (olen != sl->msg_len - SMB_TF_LEN || kld_le16(m + 42) != 1u || si == ~0u || s_sess[si].st != SS_VALID ||
            !s_sess[si].has_keys || s_conn[sl->ci].cipher == 0 || (s_sess[si].anonymous && !s_conn[sl->ci].authed)) {
            s_st.decrypt_fail++;
            return -1;
        }
        w->kind = 1;
        w->phase = 0;
        w->si = si;
        w->sid = sid;
        x_begin(w, &s_sess[si], &s_sess[si].dec, m, sl->msg_len - SMB_TF_LEN);   /* GCM の begin は seal / open で同じ */
        return 1;
    }
    if (sl->msg_len >= 4u && kmemcmp(m, "\xFFSMB", 4) == 0) {
        s_st.not_smb2++;   /* SMB1 は受けない(SMB1 の NEGOTIATE からの格上げもしない)*/
        return -1;
    }
    if (sl->plain_len >= SMB_HDR + 24u && kld_le16(m + 12) == CMD_SESSION_SETUP) {
        /* 段階 14.2: Kerberos の AP-REQ の検証(チケットを解く・authenticator・PAC・AP-REP)を段に分けて準備で進める(phase 2)。
         * 結果は dispatch の認証(auth_step)が使う */
        const uint32_t next = kld_le32(m + 20);
        const uint32_t lim = next && next <= sl->plain_len ? next : sl->plain_len;
        const uint8_t *b = m + SMB_HDR;
        const uint32_t so = kld_le16(b + 12), sn = kld_le16(b + 14);
        const uint8_t *req;
        uint32_t rl;
        if (so >= SMB_HDR + 24u && sn > 0u && so <= lim && sn <= lim - so && smb_krb5_apreq(m + so, sn, &req, &rl) == 0) {
            const int kh = krb5_ap_begin(req, rl, (int64_t)(osal_wallclock_ns() / 1000000000ull));
            if (kh >= 0) {
                w->krb = kh + 1;
                w->kind = 1;
                w->phase = 2;
                s_st.krb_prep++;
                return 1;
            }
        }
    }
    uint32_t off = 0;
    uint64_t last = 0;
    for (uint32_t idx = 0; idx < 32u && off + SMB_HDR <= sl->plain_len; idx++) {
        const uint8_t *h = sl->msg + off;
        const uint32_t next = kld_le32(h + 20);
        uint64_t sid = kld_le64(h + 40);
        if ((kld_le32(h + 16) & FL_RELATED) && sid == ~0ull) sid = last;
        last = sid;
        if (kld_le32(h + 16) & FL_SIGNED) {
            const uint32_t si = sess_find(sl, sid);
            if (si != ~0u && s_sess[si].has_keys) { w->kind = 1; w->phase = 1; return 1; }
        }
        if (next == 0 || next > sl->plain_len - off) break;
        off += next;
    }
    return 0;
}

/* 準備を進める: 暗号を解く(phase 0)→ 署名を確かめる(phase 1。暗号で来たものは見ない)*/
int smb2_prep_step(smb_slot_t *sl, uint64_t t0, uint32_t budget_us)
{
    smb_work_t *w = &sl->w;
    const uint8_t *m = sl->rqp;
    if (w->phase == 2) {
        /* Kerberos の検証: 1 段は冷えていると 30 us 近く掛かるので、step の頭(始まって 10 us 以内)でだけ 1 段ずつ進める。
         * 200 回続けて頭に来なければそのまま進める(止まらないように。w->off を数えに使う)*/
        (void)budget_us;
        for (;;) {
            if (get_us_from(t0) > 10u && ++w->off < 200u) return 1;
            w->off = 0;
            const int more = krb5_ap_step(w->krb - 1);
            if (!more) break;
            if (get_us_from(t0) > 10u) return 1;
        }
        w->phase = 1;   /* 署名つき(結び付け)なら続けて確かめる */
    }
    if (w->phase == 0) {
        sess_t *s = &s_sess[w->si];
        if (s->st == SS_FREE || s->id != w->sid) { s_st.decrypt_fail++; return -1; }
        const uint32_t olen = sl->msg_len - SMB_TF_LEN;
        /* 大きい要求(共有の置き場から借りた。段階 10)はその場で解く(plain は枠の大きさしか無い)*/
        uint8_t *pl = sl->big_req ? sl->big_req + SMB_TF_LEN : sl->plain;
        while (olen - w->off > SMB_WORK_CHUNK) {
            if (get_us_from(t0) >= budget_us) return 1;
            x_open(w, s, m + SMB_TF_LEN + w->off, pl + w->off, SMB_WORK_CHUNK);
            w->off += SMB_WORK_CHUNK;
        }
        if (get_us_from(t0) >= budget_us) return 1;
        if (x_open_final(w, s, m + SMB_TF_LEN + w->off, pl + w->off, olen - w->off, m + 4) != 0) {
            crypto_wipe(pl, olen);
            s_st.decrypt_fail++;
            return -1;
        }
        sl->msg = pl;
        sl->plain_len = olen;
        w->enc = 1;
        w->kind = 0;
        return 0;
    }
    uint32_t off = 0;
    uint64_t last = 0;
    for (uint32_t idx = 0; idx < 32u && off + SMB_HDR <= sl->plain_len; idx++) {
        uint8_t *h = sl->rqp + off;
        const uint32_t next = kld_le32(h + 20);
        const uint32_t len = (next && next <= sl->plain_len - off) ? next : sl->plain_len - off;
        uint64_t sid = kld_le64(h + 40);
        if ((kld_le32(h + 16) & FL_RELATED) && sid == ~0ull) sid = last;
        last = sid;
        const uint32_t bit = 1u << idx;
        if (!(w->sigdone & bit) && (kld_le32(h + 16) & FL_SIGNED)) {
            const uint32_t si = sess_find(sl, sid);
            if (si != ~0u && s_sess[si].has_keys) {
                if (!w->started) {
                    kmemcpy(w->sig, h + 48, 16);
                    kmemset(h + 48, 0, 16);
                }
                uint8_t want[16];
                if (mac_run(w, sk_for(si, sl->ci, sl->gen), h, len, t0, budget_us, want) != 0) return 1;
                kmemcpy(h + 48, w->sig, 16);
                if (!crypto_equal(want, w->sig, 16)) w->sigbad |= bit;
                w->sigdone |= bit;
            }
        }
        if (next == 0 || next > sl->plain_len - off) break;
        off += next;
    }
    w->kind = 0;
    return 0;
}

int smb2_init(void)
{
    (void)osal_random(s_server_guid, sizeof(s_server_guid));
    {   /* 段階 13.4: セッションの番号を起動ごとに違う所から振る。2 台が同じ番号を振ると、引き取った IP へ繋ぎ直した客の
         * PreviousSessionId(止まった側で振られた番号)が、生き残った側の別の客のセッションに当たって消してしまう */
        uint64_t r = 0;
        (void)osal_random(&r, sizeof(r));
        s_sess_ctr = (((osal_wallclock_ns() / 1000000000ull) & 0xFFFFFull) << 20) ^ (r & 0xFFFFFull);
    }
    s_boot_ft = smb_now_filetime();
    kmemset(s_akind, 0xFF, sizeof(s_akind));   /* 空き(区切り E)*/
    kmemset(s_asi, 0xFF, sizeof(s_asi));
    smb2_file_init();
    {
        int i = smb_share_find("IPC$");
        if (i < 0) i = smb_share_add("IPC$", 0, NULL);
        if (i >= 0) smb_share_get(i)->ipc = 1;
    }
    return 0;
}

/* 段階 12: プロトコルのコアが止まり、プロトコルの層を設定を終えた時点へ戻した後(platform の core0.c)。セッションの番号を前と重ならない
 * 所から振り直す(戻した数えのままだと、止まる前に客が持っていた番号を別の客の新しいセッションに振りうる)*/
void smb2_reboot(void)
{
    uint64_t r = 0;
    (void)osal_random(&r, sizeof(r));
    s_sess_ctr = (((osal_wallclock_ns() / 1000000000ull) & 0xFFFFFull) << 20) ^ (r & 0xFFFFFull);   /* 番号は (数え << 16) なので 40 ビットに収める */
    s_tree_ctr += (uint32_t)(r >> 32) & 0xFFFFu;
}

void smb2_show(void)
{
    unsigned ns = 0, nt = 0, nc = 0;
    st_t st;
    as_st_t as;
    mc_t mc;
    smb_st_sum(&st, s_sts, sizeof(st));
    smb_st_sum(&as, s_ass, sizeof(as));
    smb_st_sum(&mc, s_mcs, sizeof(mc));
    for (unsigned i = 0; i < SMB_SESSIONS; i++) ns += s_sess[i].st == SS_VALID;
    for (unsigned i = 0; i < SMB_TREES; i++) nt += s_tree[i].in_use != 0;
    for (unsigned i = 0; i < SMB_CONNS; i++) nc += s_conn[i].in_use && s_conn[i].negotiated;
    osal_log(OSAL_LOG_INFO, "smb2: 交渉済みの接続 %u、セッション %u(作った %llu、ログオン 成功 %llu / 失敗 %llu)、ツリー %u(繋いだ %llu)、"
             "暗号 %s、署名の必須 %s\n", nc, ns, (unsigned long long)st.sessions, (unsigned long long)st.logons_ok,
             (unsigned long long)st.logons_fail, nt, (unsigned long long)st.trees, s_encrypt_all ? "全部" : "求められたら",
             s_sign_required ? "あり" : "なし");
    osal_log(OSAL_LOG_INFO, "smb2: 要求 %llu、暗号で来た %llu(開けない %llu)、署名 合った %llu / 違う %llu、署名なしで断った %llu、"
             "暗号なしで断った %llu、SMB1 %llu、頭が違う %llu、NEGOTIATE の前 %llu / 二度目 %llu、通番が使えない %llu\n",
             (unsigned long long)st.msgs, (unsigned long long)st.encrypted_in, (unsigned long long)st.decrypt_fail,
             (unsigned long long)st.sign_ok, (unsigned long long)st.sign_bad, (unsigned long long)st.unsigned_denied,
             (unsigned long long)st.enc_denied, (unsigned long long)st.not_smb2, (unsigned long long)st.bad_hdr,
             (unsigned long long)st.before_neg, (unsigned long long)st.neg_again,
             (unsigned long long)st.bad_mid);
    osal_log(OSAL_LOG_INFO, "smb2: Kerberos の検証を準備で始めた %llu、期限の切れたセッションで断った %llu\n",
             (unsigned long long)st.krb_prep, (unsigned long long)st.expired);
    osal_log(OSAL_LOG_INFO, "smb2: プロトコルのコアの独占へ回した要求 %llu、独占なしで回した %llu(段階 29.5d)、FS の完了を待つ間にセッションが消えた %llu%s\n", (unsigned long long)st.to_excl,
             (unsigned long long)st.to_home, (unsigned long long)st.stale, s_all_home ? "、全部を独占で動かしている" : "");
    static const char *const names[CMD_MAX_ + 1] = {
        "NEGOTIATE", "SESSION_SETUP", "LOGOFF", "TREE_CONNECT", "TREE_DISCONNECT", "CREATE", "CLOSE", "FLUSH", "READ",
        "WRITE", "LOCK", "IOCTL", "CANCEL", "ECHO", "QUERY_DIRECTORY", "CHANGE_NOTIFY", "QUERY_INFO", "SET_INFO",
        "OPLOCK_BREAK", "?" };
    for (unsigned i = 0; i <= CMD_MAX_; i++) {
        if (st.cmds[i] == 0) continue;
        osal_log(OSAL_LOG_INFO, "smb2:   %-16s %llu(誤り %llu)\n", names[i], (unsigned long long)st.cmds[i],
                 (unsigned long long)st.errs[i]);
    }
    for (unsigned i = 0, shown = 0; i < SMB_SESSIONS; i++) {
        const sess_t *s = &s_sess[i];
        if (s->st == SS_FREE) continue;
        if (++shown > 16u) continue;   /* 1,024 台のときに 1,000 行を出さない(数は上の行にある)*/
        uint32_t ip = s_conn[s->ci].ip;
        osal_log(OSAL_LOG_INFO, "smb2:   セッション %llx %s 利用者 %s(uid %u)%s%s 客 %u.%u.%u.%u\n", (unsigned long long)s->id,
                 s->st == SS_VALID ? "有効" : "認証中", s->anonymous ? "(名前なし)" : s->user, s->uid,
                 s->signing_required ? " 署名必須" : "", s->encrypt_data ? " 暗号" : "",
                 ip >> 24, (ip >> 16) & 255u, (ip >> 8) & 255u, ip & 255u);
    }
    osal_log(OSAL_LOG_INFO, "smb2: 待つ要求: いま %u(期限つき %u)、待ちに回した %llu(中間応答 %llu、中間応答なし %llu)、やり直し %llu(また待つ %llu)、"
             "起こした %llu、期限 %llu、取り消し %llu(見つからない %llu)、答えた %llu、ブレークの知らせ %llu(いま %u、表が一杯 %llu)\n",
             s_async_n, s_async_dl, (unsigned long long)as.parked, (unsigned long long)as.interim, (unsigned long long)as.quiet,
             (unsigned long long)as.reruns, (unsigned long long)as.reparked, (unsigned long long)as.woken,
             (unsigned long long)as.timeouts, (unsigned long long)as.cancels, (unsigned long long)as.cancel_miss,
             (unsigned long long)as.finals, (unsigned long long)as.notices, s_notice_n, (unsigned long long)as.notice_full);
    {
        unsigned nch = 0;
        for (unsigned i = 0; i < SMB_CHANS; i++) nch += s_cown[i].cgen != 0u && s_chan[i].st == CH_VALID;   /* 影で空きを飛ばす */
        osal_log(OSAL_LOG_INFO, "smb2: マルチチャネル: 結び付けたチャネル いま %u(結び付けた %llu、断った %llu、最初の接続が切れて移した %llu)\n",
                 nch, (unsigned long long)mc.binds, (unsigned long long)mc.bind_fail, (unsigned long long)mc.moved);
    }
    smb2_file_show();
    smb_ntlm_show();
}
