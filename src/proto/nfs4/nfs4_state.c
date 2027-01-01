/*=================================================================
 * NFSv4.1 の状態の表(段階 5)。
 *
 *   client   : EXCHANGE_ID で作り(未確認)、最初の CREATE_SESSION で確認する。clientid の上 32 ビットは起動の値
 *              (g_n4_boot)なので、再起動の模擬の後の古い clientid は STALE_CLIENTID になる。
 *   session  : CREATE_SESSION で作る。sessionid = 起動の値 4 + 番号 4 + 乱数 8。スロットごとに seqid と応答のキャッシュ。
 *   持ち主   : open-owner / lock-owner = (client, 不透明な値)。
 *   stateid  : open と lock(other = 起動の値 4 + 番号 4 + 世代 4)。seqid は変えるたびに 1 進める(0 は飛ばす)。
 *              lock の stateid は (lock-owner, ファイル) ごと。範囲ロックの持ち主は lock-owner(VFS_LOWN_NFS4 | 番号)。
 *   lease    : SEQUENCE で延ばす。lease の 2 倍の間延ばさない client は消す(knfsd の courteous server と同じく、
 *              lease の切れた直後には消さない。衝突の判定で先に消すことはしない)。
 *   grace    : 起動したとき(n4s_boot)、安定記憶(vfs_stable)にある client の co_ownerid を「取り戻せる」記録にして
 *              grace に入る。記録は RECLAIM_COMPLETE で書き(応答の前に RPC が確定する)、client を捨てたら消す。
 *              記録にある client が全部 RECLAIM_COMPLETE を済ませ、NLM も待っていなければ grace を早く終える。
 *              grace が終わったら、戻ってこなかった client の記録を消す。再起動の模擬(n4s_restart)はメモリの中で同じことをする。
 *
 * 表の引き方(段階 10、PLAN.md 7.1 の区切り D): 1,024 台の客で state が 16,384 個、持ち主が 4,096 個になると、
 * 表を頭から舐めるだけで 1 回の要求の 50 us を超える。そこで:
 *   - stateid は other の中の番号で直に引き、世代(idx_gen。作るたびに進む数)で使い回された番号の古い stateid を弾く。
 *   - state はファイル((fsid, ino) のハッシュ)・client・親の open(lock の state だけ)の 3 つの鎖に掛ける。
 *     鎖の鍵の欄(client / owner / open / key)は n4s_state_new でだけ決まり、後から書けない(nfs4_int.h の n4_stkey_t)。
 *   - 持ち主は (client, 種類, 不透明な値) のハッシュの鎖と、client ごとの鎖に掛け、持ち主ごとの state の数を持つ。
 *   - client は co_ownerid のハッシュの鎖に掛ける(EXCHANGE_ID / CREATE_SESSION が持ち主で探す)。
 *   - 空きは kpool のビット表。表示の数は数えて持つ。
 *   鎖は「番号 + 1」を 16 ビットで持ち、0 を終わりにする(0 で埋めた表がそのまま空の鎖になる)。
 *   ファイルの鎖を順にたどる箇所で、前の頭からの順(番号の小さい順)で最初に当たるものに意味があるもの(共有の予約の
 *   衝突の相手・delegation を渡すかの判断・CB_GETATTR の相手)は、鎖を全部見て番号の一番小さいものを選ぶ(振る舞いを
 *   前と同じにするため)。
 * 取り戻しの記録(段階 10): co_ownerid(最大 1 KiB)をそのまま持つと 1,088 件が区画(128 KiB)に入らないので、
 *   SHA-256 の要約と長さで照らす(1 件 64 バイト)。要約が偶然一致する確率は無視できるので、判定は前と同じ。
 * 受け持ち(段階 29.4、vfs_part.h):
 *   - state は「ファイルの状態」。ファイルの鎖と client ごとの鎖の頭は、ファイルの区画ごとに持つ。open ごとの鎖は、open と lock が同じ
 *     ファイルなので同じ区画に収まる。
 *   - client・session・持ち主は「客の状態」。client の組は co_ownerid の鎖の桶。持ち主の名前の鎖の頭は client の区画ごと。
 *   - 両方から数える数(client ごと・持ち主ごとの state の数、取り消した delegation の数)と通し番号は原子的に足す。
 *   - 安定記憶の記録と grace は 1 つだけの仕事(受け持つコアは 1 つ)。
 *   client を捨てる(n4s_client_free)ときだけ、全部の区画を回る。
 * 並べて進める決まり(段階 29.5c、vfs_part.h): state の鎖はファイルの区画のロック、持ち主の鎖は客の区画のロックで守る。client と
 *   セッションを作る・捨てるのは、プロトコルのコアの独占の中だけ。だから区間の中では、引いた client とセッションは消えない。
 *   持ち主は、state の数と使っている途中の参照を合わせて数え、0 になったら空ける。
 * ===============================================================*/
#include "vfs_undo.h"   /* 一番初めに(書き込みの記録。段階 29.6a)*/
#include "nfs4_int.h"
#include "nlm.h"
#include "vfs_stable.h"
#include "vfs_share.h"
#include "vfs_part.h"
#include "kpool.h"
#include "crypto.h"
#include "klib.h"
#include "osal.h"

n4_client_t  g_n4_client[N4_CLIENTS];
n4_session_t g_n4_session[N4_SESSIONS];
uint32_t     g_n4_sess_cl[N4_SESSIONS];
uint32_t     g_n4_ses_gen[N4_SESSIONS];
n4_owner_t   g_n4_owner[N4_OWNERS];
n4_state_t   g_n4_state[N4_STATES];
uint32_t     g_n4_boot;
uint32_t     g_n4_ndirdeleg;
uint8_t      g_n4_write_verf[NFS4_VERIFIER];

static uint32_t s_clid_ctr;
static uint32_t s_gen;
static uint32_t s_grace_s = NFS4_LEASE_S;

/* ---- 鎖とビット表(段階 10、PLAN.md 7.1 の区切り D)---- */
#define N4_FHASH 4096u   /* ファイルの鎖の頭(2 の冪)*/
#define N4_OHASH 4096u   /* 持ち主の名前の鎖の頭(2 の冪)*/
#define N4_CHASH 1024u   /* client の co_ownerid の鎖の頭(2 の冪)*/
#define N4_RHASH 1024u   /* 取り戻しの記録の要約の鎖の頭(2 の冪)*/
typedef struct { uint16_t next, prev; } n4_link_t;   /* 番号 + 1(0 = 無い)*/

/* state(頭は [ファイルの区画])*/
static uint16_t  s_fhead[VPART_MAX][N4_FHASH];     /* ファイルごと */
static n4_link_t s_flink[N4_STATES];
static uint16_t  s_chead[VPART_MAX][N4_CLIENTS];   /* client ごと */
static n4_link_t s_clink[N4_STATES];
static uint16_t  s_ohead[N4_STATES];     /* open ごとの lock の state(頭は open の state の番号で引く。同じファイル = 同じ区画)*/
static n4_link_t s_olink[N4_STATES];
static uint8_t   s_olinked[N4_STATES];   /* lock の state が親の open の鎖に掛かっているか */
static uint64_t  s_st_used[N4_STATES / 64u];
static uint32_t  s_cl_nst[N4_CLIENTS];   /* client ごとの state の数(n4s_client_has_state)*/
static uint32_t  s_own_nst[N4_OWNERS];   /* 持ち主ごとの state と参照の数(0 になったら空ける)*/
static kcnt_t    s_nst_open, s_nst_lock, s_nst;
/* 持ち主(名前の頭は [client の区画])*/
static uint16_t  s_nhead[VPART_MAX][N4_OHASH];     /* (client, 種類, 不透明な値) ごと */
static n4_link_t s_nlink[N4_OWNERS];
static uint16_t  s_ochead[N4_CLIENTS];   /* client ごと */
static n4_link_t s_oclink[N4_OWNERS];
static uint64_t  s_own_used[N4_OWNERS / 64u];
static uint64_t  s_rc_used[NFS4_RCACHE / 64u];   /* 応答のキャッシュの塊の使っている印(区切り E)*/
static uint32_t  s_rc_n;                         /* 使っている塊の数 */
#define s_rc_n VU_ST(s_rc_n)
static uint32_t  s_nown;
#define s_nown VU_ST(s_nown)
/* client の co_ownerid(桶 = 客の組)*/
static uint16_t  s_cohead[N4_CHASH];
static n4_link_t s_colink[N4_CLIENTS];
static uint16_t  s_cobucket[N4_CLIENTS]; /* 掛けた鎖の頭の番号 + 1(0 = 掛けていない)*/
static uint64_t  s_cl_used[N4_CLIENTS / 64u], s_ses_used[N4_SESSIONS / 64u];

_Static_assert(N4_CHASH == VPART_GROUPS, "client の桶 = 客の組");
_Static_assert(N4_STATES < 0xFFFFu && N4_OWNERS < 0xFFFFu && N4_CLIENTS < 0xFFFFu && N4_RECLAIM < 0xFFFFu, "鎖の番号 + 1 が 16 ビットに入ること");
_Static_assert(N4_STATES % 64u == 0 && N4_OWNERS % 64u == 0 && N4_CLIENTS % 64u == 0 && N4_SESSIONS % 64u == 0, "ビット表は 64 の倍数");
#define A_INC(v) (void)__atomic_fetch_add(&(v), 1u, __ATOMIC_RELAXED)
#define A_DEC(v) (void)__atomic_fetch_sub(&(v), 1u, __ATOMIC_RELAXED)
#define A_GET(v) __atomic_load_n(&(v), __ATOMIC_RELAXED)

/* client の組と区画(co_ownerid をまだ書いていない client は、番号を組とみなす)*/
static uint32_t cl_grp(uint32_t ci) { return s_cobucket[ci] ? s_cobucket[ci] - 1u : ci % VPART_GROUPS; }
static uint32_t cl_part(uint32_t ci) { return vpart_client(cl_grp(ci)); }

static void l_push(uint16_t *head, n4_link_t *L, uint32_t i)
{
    const uint16_t h = *head;
    L[i].prev = 0;
    L[i].next = h;
    if (h) L[h - 1u].prev = (uint16_t)(i + 1u);
    *head = (uint16_t)(i + 1u);
}

static void l_del(uint16_t *head, n4_link_t *L, uint32_t i)
{
    const uint16_t n = L[i].next, p = L[i].prev;
    if (p) L[p - 1u].next = n; else *head = n;
    if (n) L[n - 1u].prev = p;
    L[i].next = L[i].prev = 0;
}

/* ビット表の一番小さい空き(無ければ n)。安定記憶の記録だけが使う(1 つだけの仕事)*/
static uint32_t bm_first_free(const uint64_t *bm, uint32_t n)
{
    for (uint32_t w = 0; w < n / 64u; w++)
        if (bm[w] != ~0ull) return w * 64u + (uint32_t)__builtin_ctzll(~bm[w]);
    return n;
}
static void bm_on(uint64_t *bm, uint32_t i) { bm[i / 64u] |= 1ull << (i % 64u); }
static void bm_off(uint64_t *bm, uint32_t i) { bm[i / 64u] &= ~(1ull << (i % 64u)); }

static uint32_t fhash(const vfs_lkey_t *k)
{
    const uint64_t h = k->ino * 0x9E3779B97F4A7C15ull ^ k->fsid * 0xC2B2AE3D27D4EB4Full;
    return (uint32_t)(h >> 40) & (N4_FHASH - 1u);
}

static uint32_t fnv(uint32_t h, const uint8_t *d, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) { h ^= d[i]; h *= 16777619u; }
    return h;
}

static uint32_t ohash(uint32_t client, uint8_t kind, const uint8_t *d, uint32_t len)
{
    uint32_t h = fnv(2166136261u ^ (client * 0x9E3779B1u) ^ kind, d, len);
    return (h ^ (h >> 16)) & (N4_OHASH - 1u);
}

static uint32_t cohash(const uint8_t *d, uint32_t len)
{
    const uint32_t h = fnv(2166136261u, d, len);
    return (h ^ (h >> 16)) & (N4_CHASH - 1u);
}

static void sha256(const uint8_t *d, uint32_t len, uint8_t out[32]) { vundo_note(out, 32); (void)crypto_hash(CRYPTO_SHA256, d, len, out); }

/* 再起動の前に状態を持っていた client(co_ownerid の要約。段階 10 で要約にした)*/
typedef struct { uint8_t dig[32]; uint32_t len; uint8_t in_use, seen; uint16_t next; } n4_rec_t;
static n4_rec_t s_rec[N4_RECLAIM];
static uint16_t s_rhead[N4_RHASH];
static uint32_t s_nrec;          /* 起動で読んだ記録の数 */
#define s_nrec VU_ST(s_nrec)
static uint32_t s_node, s_node_set;   /* 段階 13.4: 自分のコントローラの番号(nfs4_set_node)*/
static uint32_t s_nseen;         /* s_rec のうち RECLAIM_COMPLETE を済ませた数(grace を早く終えるか。段階 10 で数えて持つ)*/
#define s_nseen VU_ST(s_nseen)
static int      s_grace_was;
#define s_grace_was VU_ST(s_grace_was)
static uint64_t s_boot_t;        /* 起動の処理をした時刻(取り戻しにかかった時間を出す)*/
#define s_boot_t VU_ST(s_boot_t)

static uint32_t rhash(const uint8_t dig[32]) { return kld_be32(dig) & (N4_RHASH - 1u); }

static void rec_clear(void)
{
    kmemset(s_rec, 0, sizeof(s_rec));
    kmemset(s_rhead, 0, sizeof(s_rhead));
    s_nseen = 0;
}

static void rec_add(uint32_t i, const uint8_t dig[32], uint32_t len)
{
    n4_rec_t *r = &s_rec[i];
    r->in_use = 1;
    r->seen = 0;
    r->len = len;
    kmemcpy(r->dig, dig, 32);
    const uint32_t b = rhash(dig);
    r->next = s_rhead[b];
    s_rhead[b] = (uint16_t)(i + 1u);
}

/* 安定記憶の NFSv4 の区画: 取り戻せる client(中身を書いてから印)。段階 10、PLAN.md 7.1 の区切り D で co_ownerid を
 * SHA-256 の要約に縮めた(1 件 64 バイト、1,088 件で 68 KiB)。印は 1 ではなく形の印 N4_REC_MARK にする(前の形の区画を
 * 読み違えないため。区画の並び自体も変わったので vfs_stable の見出しの版も進めてあり、前の形の区画は作り直しになる)*/
#define N4_REC_MARK 0x4E345232u   /* "N4R2" */
typedef struct { uint32_t mark; uint32_t len; uint8_t dig[32]; uint32_t vsrv1; uint8_t rsv[20]; } n4_disk_rec_t;   /* vsrv1 = 仮想サーバ + 1(段階 13.4。0 = 前の形 = 0)*/
_Static_assert(sizeof(n4_disk_rec_t) == 64u, "1 件 64 バイト");
static n4_disk_rec_t *disk_recs(void)
{
    _Static_assert(N4_RECLAIM * sizeof(n4_disk_rec_t) <= 128u * 1024u, "NFSv4 の区画に入ること");
    return (n4_disk_rec_t *)vfs_stable_area(VFS_ST_NFS4, NULL);
}
static void disk_put(uint32_t i, uint32_t len) { vfs_stable_write(VFS_ST_NFS4, i * (uint32_t)sizeof(n4_disk_rec_t), len); }

/* 区画の引き(段階 10): 要約の鎖・空きのビット表・記録ごとに記録済みの生きている client の数(s_dref。0 になったら消す。
 * 前は client を捨てるたびに、同じ持ち主の記録済みの client が居るかを全部の client で照らしていた)。
 * 最初に区画を触るときに 1 回だけ区画を読んで作る(1,088 件を読むだけ。起動の処理か最初の RECLAIM_COMPLETE)*/
static uint16_t s_dhead[N4_RHASH];
static uint16_t s_dnext[N4_RECLAIM];
static uint16_t s_dref[N4_RECLAIM];
static uint64_t s_dused[(N4_RECLAIM + 63u) / 64u];
static int      s_dbuilt;
static uint32_t s_purge_cur = N4_RECLAIM, s_purged;   /* grace の後の片付け(N4_RECLAIM = していない)*/
#define s_purge_cur VU_ST(s_purge_cur)
#define s_purged VU_ST(s_purged)

static int disk_used(const n4_disk_rec_t *d, uint32_t i) { return d[i].mark == N4_REC_MARK; }

static void didx_add(const n4_disk_rec_t *d, uint32_t i)
{
    const uint32_t b = rhash(d[i].dig);
    s_dnext[i] = s_dhead[b];
    s_dhead[b] = (uint16_t)(i + 1u);
    bm_on(s_dused, i);
}

static void didx_del(const n4_disk_rec_t *d, uint32_t i)
{
    uint16_t *pp = &s_dhead[rhash(d[i].dig)];
    while (*pp && *pp != i + 1u) pp = &s_dnext[*pp - 1u];
    if (*pp) *pp = s_dnext[i];
    s_dnext[i] = 0;
    s_dref[i] = 0;
    bm_off(s_dused, i);
}

static n4_disk_rec_t *disk_index(void)
{
    n4_disk_rec_t *d = disk_recs();
    if (d == NULL || s_dbuilt) return d;
    s_dbuilt = 1;
    kmemset(s_dhead, 0, sizeof(s_dhead));
    kmemset(s_dnext, 0, sizeof(s_dnext));
    kmemset(s_dref, 0, sizeof(s_dref));
    kmemset(s_dused, 0, sizeof(s_dused));
    for (uint32_t i = 0; i < N4_RECLAIM; i++) if (disk_used(d, i)) didx_add(d, i);
    return d;
}

/* (要約, 長さ) の記録の番号(無ければ N4_RECLAIM)*/
static uint32_t disk_find(const n4_disk_rec_t *d, const uint8_t dig[32], uint32_t len)
{
    for (uint16_t j = s_dhead[rhash(dig)]; j; j = s_dnext[j - 1u]) {
        const uint32_t i = j - 1u;
        if (disk_used(d, i) && d[i].len == len && kmemcmp(d[i].dig, dig, 32) == 0) return i;
    }
    return N4_RECLAIM;
}

/* 記録を消す(印を先に消す)*/
static void disk_drop(n4_disk_rec_t *d, uint32_t i)
{
    didx_del(d, i);
    d[i].mark = 0;
    disk_put(i, 4u);
}

static int s_n4_booted;   /* n4s_boot を済ませた(段階 12: n4s_reboot が下ろす)*/
#define s_n4_booted VU_ST(s_n4_booted)

static void new_boot(void)
{
    uint32_t r = 0;
    (void)osal_random(&r, sizeof(r));
    g_n4_boot = (uint32_t)(osal_wallclock_ns() / 1000000000ull) ^ (r & 0xFFu);
    if (s_node_set) g_n4_boot = (g_n4_boot & ~1u) | (s_node & 1u);   /* 段階 13.4: 2 台で重ならない */
    if (g_n4_boot == 0) g_n4_boot = 2;
    kst_be32(g_n4_write_verf, g_n4_boot);
    (void)osal_random(g_n4_write_verf + 4, 4);
}

/* 段階 12: プロトコルのコアが止まり、プロトコルの層の状態を設定を終えた時点へ戻した後(platform の core0.c)。サーバが起動し直したのと
 * 同じに見せる: 起動の印(clientid・stateid・書きの検証子)を新しくし、安定記憶の記録を読み直して grace へ入る */
void n4s_reboot(void)
{
    new_boot();
    s_n4_booted = 0;
    n4s_boot(0);
}

static int share_check(const vfs_lkey_t *k, uint32_t access, uint32_t deny) { return n4s_share_conflict_local(k, access, deny, NULL); }

/* ---- 段階 13.4: 仮想サーバ ---- */
static uint32_t s_vs_ip[4], s_vs_tag[4], s_vs_n;

void nfs4_set_node(uint32_t id)
{
    s_node = id;
    s_node_set = 1;
    if (g_n4_boot) {   /* もう作ってあれば直す(まだなら new_boot が番号を入れる)*/
        g_n4_boot = (g_n4_boot & ~1u) | (id & 1u);
        if (g_n4_boot == 0) g_n4_boot = 2;
        kst_be32(g_n4_write_verf, g_n4_boot);
    }
}

void nfs4_set_vsrv(uint32_t tag, uint32_t ip)
{
    for (uint32_t i = 0; i < s_vs_n; i++) if (s_vs_ip[i] == ip) { s_vs_tag[i] = tag; return; }
    if (s_vs_n < 4u) { s_vs_ip[s_vs_n] = ip; s_vs_tag[s_vs_n] = tag; s_vs_n++; }
}

uint32_t n4s_vsrv_of(const netaddr_t *local)
{
    if (local == NULL || local->family != NETADDR_V4) return s_node;
    const uint32_t ip = netaddr_v4_host(local);
    for (uint32_t i = 0; i < s_vs_n; i++) if (s_vs_ip[i] == ip) return s_vs_tag[i];
    return s_node;
}

/* 相方の記録(引き継ぎ)。nfs4_takeover が写し、n4s_tick(プロトコルのコア)が取り込む */
static struct { uint32_t len; uint8_t dig[32]; } s_tk_rec[N4_RECLAIM];
static uint32_t s_tk_n;
#define s_tk_n VU_ST(s_tk_n)
static volatile uint32_t s_tk_req;
#define s_tk_req VU_ST(s_tk_req)

void nfs4_takeover(const void *area, uint32_t size, uint32_t tag)
{
    const n4_disk_rec_t *d = (const n4_disk_rec_t *)area;
    uint32_t n = 0;
    for (uint32_t i = 0; d && i < N4_RECLAIM && (i + 1u) * sizeof(*d) <= size; i++) {
        if (d[i].mark != N4_REC_MARK || d[i].len == 0 || d[i].len > NFS4_OPAQUE_LIMIT) continue;
        if ((d[i].vsrv1 ? d[i].vsrv1 - 1u : 0u) != tag) continue;
        s_tk_rec[n].len = d[i].len;
        kmemcpy(s_tk_rec[n].dig, d[i].dig, 32);
        n++;
    }
    s_tk_n = n;
    __atomic_store_n(&s_tk_req, 1u, __ATOMIC_RELEASE);
}

static volatile uint32_t s_rel_req, s_rel_done;   /* 仮想サーバの client を捨てる頼み(tag + 1)*/
#define s_rel_req VU_ST(s_rel_req)
#define s_rel_done VU_ST(s_rel_done)
void nfs4_release_vsrv(uint32_t tag) { __atomic_store_n(&s_rel_done, 0u, __ATOMIC_RELEASE); __atomic_store_n(&s_rel_req, tag + 1u, __ATOMIC_RELEASE); }
int nfs4_release_done(void) { return (int)__atomic_load_n(&s_rel_done, __ATOMIC_ACQUIRE); }

static void release_tick(void)
{
    const uint32_t r = __atomic_load_n(&s_rel_req, __ATOMIC_ACQUIRE);
    if (r == 0) return;
    s_rel_req = 0;
    uint32_t n = 0;
    for (uint32_t i = 0; i < N4_CLIENTS; i++) {
        n4_client_t *c = &g_n4_client[i];
        if (!c->in_use || c->vsrv != r - 1u) continue;
        n4s_client_free(c);   /* state・ロック・session も。安定記憶の記録も消す(相方が先に読んでいる)*/
        n++;
    }
    osal_log(OSAL_LOG_WARN, "nfs4: 仮想サーバ %u の client %u を捨てた(IP を返す)\n", r - 1u, n);
    __atomic_store_n(&s_rel_done, 1u, __ATOMIC_RELEASE);
}

static void takeover_tick(void)
{
    release_tick();
    if (!__atomic_load_n(&s_tk_req, __ATOMIC_ACQUIRE)) return;
    s_tk_req = 0;
    uint32_t added = 0;
    for (uint32_t k = 0; k < s_tk_n && s_nrec < N4_RECLAIM; k++) {
        int have = 0;
        for (uint16_t j = s_rhead[rhash(s_tk_rec[k].dig)]; j; j = s_rec[j - 1u].next)
            if (s_rec[j - 1u].in_use && s_rec[j - 1u].len == s_tk_rec[k].len && kmemcmp(s_rec[j - 1u].dig, s_tk_rec[k].dig, 32) == 0) have = 1;
        if (have) continue;
        rec_add(s_nrec, s_tk_rec[k].dig, s_tk_rec[k].len);
        s_nrec++;
        added++;
    }
    s_boot_t = timer_now();
    if (added) vfs_lock_grace_begin(ticks_to_us(timer_now()), s_grace_s);   /* 取り戻す客が居なければ入らない(n4s_boot と同じ)*/
    osal_log(OSAL_LOG_WARN, "nfs4: 相方の IP を引き取った: 相方の記録の client %u を取り戻せる記録に足した(全部で %u)%s\n",
             added, s_nrec, added ? "、grace に入る" : "");
}

static void state_move(uint32_t kind, uint32_t g, uint32_t from, uint32_t to);
void n4s_init(void)
{
    if (g_n4_boot == 0) new_boot();
    (void)vpart_on_move(state_move);
    vfs_share_set_check(VFS_SOWN_NFS4, share_check);   /* 段階 13.3: 相方の客の OPEN を所有者の自分が照らす */
}

/* grace はサーバに 1 つ(NLM と共有。vfs_lock の grace)*/
int n4s_in_grace(void) { return vfs_lock_in_grace(ticks_to_us(timer_now())); }

void n4s_set_grace(uint32_t sec) { s_grace_s = sec; }
uint32_t n4s_grace_sec(void) { return s_grace_s; }

/* ---- client ---- */
uint32_t n4s_client_index(const n4_client_t *c) { return (uint32_t)(c - g_n4_client); }

n4_client_t *n4s_client_by_id(uint64_t clientid)
{
    const uint32_t i = (uint32_t)(clientid & 0xFFFu);   /* 番号は clientid の下 12 ビット(段階 10)*/
    if (i < N4_CLIENTS && g_n4_client[i].in_use && g_n4_client[i].clientid == clientid) return &g_n4_client[i];
    return NULL;
}

/* 持ち主で探す。同じ持ち主が何人か居れば番号の一番小さいもの(前は頭から舐めて最初のもの。段階 10 で鎖にした)*/
n4_client_t *n4s_client_by_owner(const uint8_t *owner, uint32_t len, int confirmed, uint32_t vsrv)
{
    n4_client_t *best = NULL;
    for (uint16_t j = s_cohead[cohash(owner, len)]; j; j = s_colink[j - 1u].next) {
        n4_client_t *c = &g_n4_client[j - 1u];
        if (c->in_use && c->confirmed == confirmed && c->vsrv == vsrv && c->ownerlen == len && kmemcmp(c->owner, owner, len) == 0 &&
            (best == NULL || c < best))
            best = c;
    }
    return best;
}

void n4s_client_set_owner(n4_client_t *c, const uint8_t *owner, uint32_t len, uint32_t vsrv)
{
    const uint32_t ci = n4s_client_index(c);
    if (len > NFS4_OPAQUE_LIMIT) len = NFS4_OPAQUE_LIMIT;
    if (s_cobucket[ci]) { l_del(&s_cohead[s_cobucket[ci] - 1u], s_colink, ci); s_cobucket[ci] = 0; }
    c->ownerlen = len;
    kmemcpy(c->owner, owner, len);
    c->vsrv = vsrv;
    if (vsrv == 0) sha256(owner, len, c->odig);   /* 1 KiB でも数 us(EXCHANGE_ID で 1 回)*/
    else {   /* 段階 13.4: 仮想サーバ 0 でなければ番号を前に付けて要約する(記録を仮想サーバごとに分ける。0 は前と同じ)*/
        crypto_hash_ctx_t h;
        const uint8_t t[4] = { (uint8_t)vsrv, (uint8_t)(vsrv >> 8), 'v', 's' };
        (void)crypto_hash_init(&h, CRYPTO_SHA256);
        crypto_hash_update(&h, t, 4);
        crypto_hash_update(&h, owner, len);
        vundo_note(c->odig, 32);
        crypto_hash_final(&h, c->odig);
    }
    const uint32_t b = cohash(owner, len);
    l_push(&s_cohead[b], s_colink, ci);
    s_cobucket[ci] = (uint16_t)(b + 1u);
}

n4_client_t *n4s_client_new(void)
{
    /* 直前に空いた番号をすぐに使い回さないように、探し始める所を進める */
    static uint32_t hint;
    const uint32_t i = kpool_take(s_cl_used, N4_CLIENTS, vundo_seq32(&hint) % (N4_CLIENTS / 64u));
    if (i < N4_CLIENTS) {
        n4_client_t *c = &g_n4_client[i];
        kmemset(c, 0, sizeof(*c));   /* 前に使った欄(reclaim_done / cs_reply など)を残さない */
        /* clientid = 起動(上 32 ビット)+ 数え(20 ビット)+ 番号(下 12 ビット。n4s_client_by_id が直に引く)*/
        c->clientid = ((uint64_t)g_n4_boot << 32) | ((uint64_t)(vundo_seq32(&s_clid_ctr) % 0xFFFFEu + 1u) << 12) | i;
        c->seq = 1;
        c->renewed = timer_now();
        c->in_use = 1;
        return c;
    }
    /* 一杯: 状態も session も無い未確認の client、無ければ lease の切れた client(courteous で残していたもの)を捨てて使う */
    for (uint32_t i = 0; i < N4_CLIENTS; i++) {
        n4_client_t *c = &g_n4_client[i];
        if (!c->confirmed && !n4s_client_sessions(c)) { n4s_client_free(c); return n4s_client_new(); }
    }
    for (uint32_t i = 0; i < N4_CLIENTS; i++)
        if (n4s_courtesy_expire(i)) return n4s_client_new();
    return NULL;
}

static int pred_client_owner(uint64_t o, void *arg)
{
    const uint32_t ci = *(const uint32_t *)arg;
    if ((o >> 56) != (VFS_LOWN_NFS4 >> 56)) return 0;
    const uint32_t oi = (uint32_t)o;
    return oi < N4_OWNERS && g_n4_owner[oi].in_use && g_n4_owner[oi].client == ci;
}

/* client を捨てるとき、安定記憶の記録を消す。同じ持ち主の別の記録済みの client が居れば残す(記録ごとの数 s_dref で見る)*/
static void unrecord(const n4_client_t *c)
{
    n4_disk_rec_t *d = disk_index();
    if (d == NULL || !c->recorded) return;
    const uint32_t i = disk_find(d, c->odig, c->ownerlen);
    if (i == N4_RECLAIM) return;
    if (s_dref[i] > 1u) { s_dref[i]--; return; }
    disk_drop(d, i);
    /* 同じ (要約, 長さ) の記録が重ねてあれば(前の形では起こらないが)、前と同じく全部消す */
    for (uint32_t k = disk_find(d, c->odig, c->ownerlen); k != N4_RECLAIM; k = disk_find(d, c->odig, c->ownerlen)) disk_drop(d, k);
}

void n4s_record(n4_client_t *c)
{
    for (uint16_t j = s_rhead[rhash(c->odig)]; j; j = s_rec[j - 1u].next) {
        n4_rec_t *r = &s_rec[j - 1u];
        if (r->in_use && !r->seen && r->len == c->ownerlen && kmemcmp(r->dig, c->odig, 32) == 0) {
            r->seen = 1;
            s_nseen++;
            osal_log(OSAL_LOG_INFO, "nfs4: client %llx が取り戻し終えた(起動の処理から %llu ms)\n", (unsigned long long)c->clientid,
                     (unsigned long long)(get_us_from(s_boot_t) / 1000u));
        }
    }
    n4_disk_rec_t *d = disk_index();
    if (d == NULL || c->recorded) return;
    const uint32_t have = disk_find(d, c->odig, c->ownerlen);
    if (have != N4_RECLAIM) { s_dref[have]++; c->recorded = 1; return; }
    const uint32_t fr = bm_first_free(s_dused, (N4_RECLAIM + 63u) / 64u * 64u);
    if (fr >= N4_RECLAIM) { osal_log(OSAL_LOG_WARN, "nfs4: 安定記憶の client の記録が満杯(%u)\n", N4_RECLAIM); return; }
    kmemset(&d[fr], 0, sizeof(d[fr]));
    d[fr].len = c->ownerlen;
    kmemcpy(d[fr].dig, c->odig, 32);
    d[fr].vsrv1 = c->vsrv + 1u;
    disk_put(fr, (uint32_t)sizeof(n4_disk_rec_t));
    d[fr].mark = N4_REC_MARK;
    disk_put(fr, 4u);
    didx_add(d, fr);
    s_dref[fr] = 1;
    c->recorded = 1;
}


void n4s_boot(int fresh)
{
    n4_disk_rec_t *d = disk_index();
    if (d == NULL || s_n4_booted) return;
    s_n4_booted = 1;
    rec_clear();
    s_nrec = 0;
    /* 起動のときに 1 回だけ(1,088 件を読む。要求の途中では呼ばれない)*/
    for (uint32_t i = 0; i < N4_RECLAIM; i++) {
        if (!disk_used(d, i)) continue;
        if (fresh || d[i].len == 0 || d[i].len > NFS4_OPAQUE_LIMIT) { disk_drop(d, i); continue; }
        rec_add(s_nrec, d[i].dig, d[i].len);
        s_nrec++;
    }
    vfs_stable_fence();
    s_boot_t = timer_now();
    if (s_nrec) vfs_lock_grace_begin(ticks_to_us(timer_now()), s_grace_s);
    osal_log(OSAL_LOG_INFO, "nfs4: 起動: 取り戻せる client %u%s\n", s_nrec, s_nrec ? "、grace に入る" : "");
}

/* grace の終わり(段階 6): 早く終えてよいか、終わったら戻ってこなかった client の記録を消す。
 * 消すのは 1 回に 128 件ずつ(段階 10: 1,088 件の記録を 1 step で見て書くと 50 us を超えうる)*/
#define N4_PURGE_N 128u
static void grace_tick(void)
{
    const int g = n4s_in_grace();
    if (g && s_nrec && s_nseen == s_nrec && nlm_boot_hosts() == 0) {
        vfs_lock_grace_end();
        osal_log(OSAL_LOG_INFO, "nfs4: 記録にある client %u が全部 RECLAIM_COMPLETE を済ませた。grace を終える\n", s_nrec);
    }
    if (s_grace_was && !n4s_in_grace()) {
        rec_clear();
        s_nrec = 0;
        s_purge_cur = 0;
        s_purged = 0;
    }
    s_grace_was = n4s_in_grace();
    if (s_grace_was) s_purge_cur = N4_RECLAIM;   /* 片付けの途中で grace に入り直した(再起動の模擬): その grace の後にまた片付ける */
    if (s_purge_cur < N4_RECLAIM) {
        /* 記録済みの生きている client が居ない記録(s_dref = 0)を消す。前の「記録と同じ持ち主の記録済みの client が
         * 居なければ消す」と同じ */
        n4_disk_rec_t *d = disk_index();
        const uint32_t end = s_purge_cur + N4_PURGE_N < N4_RECLAIM ? s_purge_cur + N4_PURGE_N : N4_RECLAIM;
        for (uint32_t i = s_purge_cur; d && i < end; i++)
            if (disk_used(d, i) && s_dref[i] == 0) { disk_drop(d, i); s_purged++; }
        s_purge_cur = d ? end : N4_RECLAIM;
        if (s_purge_cur == N4_RECLAIM && s_purged)
            osal_log(OSAL_LOG_INFO, "nfs4: grace の間に戻ってこなかった client の記録 %u を消した\n", s_purged);
    }
}

/* ---- state の鎖(段階 10)---- */
/* 鎖から外して空ける(持ち主の数は呼び出し側が引く)*/
static void state_drop(n4_state_t *s)
{
    const uint32_t i = n4s_state_index(s);
    if (!s->in_use) return;
    const uint32_t p = vpart_file(&s->key);
    l_del(&s_fhead[p][fhash(&s->key)], s_flink, i);
    if (s->client < N4_CLIENTS) { l_del(&s_chead[p][s->client], s_clink, i); A_DEC(s_cl_nst[s->client]); }
    if (s_olinked[i]) { l_del(&s_ohead[s->open], s_olink, i); s_olinked[i] = 0; }
    if (s->kind == N4S_OPEN) {
        /* 残っている lock の state は鎖から外すだけ(open の欄は前と同じく古い番号のまま。CLOSE は lock の state を先に
         * 捨て、client を捨てるときは同じ client の lock の state もすぐ後に捨てるので、普通は残っていない)*/
        while (s_ohead[i]) {
            const uint32_t k = s_ohead[i] - 1u;
            l_del(&s_ohead[i], s_olink, k);
            s_olinked[k] = 0;
        }
    }
    /* 段階 13.3: 所有者でない FS の open なら、所有者の表から共有の予約を外させる(持ち主 = open-owner の番号。答えは待たない)*/
    if (s->kind == N4S_OPEN && vfs_share_remote(&s->key)) vfs_share_send(&s->key, n4s_share_owner(s->owner), 0, 0);
    /* ファイルの delegation も(持ち主 = client の番号。取り消して外しを送った後でも、もう一度送って害は無い)*/
    if (s->kind == N4S_DELEG && vfs_share_remote(&s->key))
        vfs_share_send(&s->key, (s->dtype == N4_DT_DIR ? VFS_SOWN_NFS4DD : VFS_SOWN_NFS4D) | s->client, 0, 0);
    if (s->kind == N4S_OPEN) kcnt_add(s_nst_open, p, -1);
    if (s->kind == N4S_LOCK) kcnt_add(s_nst_lock, p, -1);
    kcnt_add(s_nst, p, -1);
    if (s->kind == N4S_DELEG && s->dtype == N4_DT_DIR && A_GET(g_n4_ndirdeleg)) { vundo_split(); A_DEC(g_n4_ndirdeleg); vfs_dir_deleg(VFS_DD_NFS4, s->key.fsid, s->key.ino, -1); }   /* 段階 10 */
    s->in_use = 0;
    kpool_put(s_st_used, i);   /* 最後に空ける(ほかのコアがすぐに取る)*/
}

/* 持ち主を空ける */
static void owner_free(uint32_t oi)
{
    n4_owner_t *o = &g_n4_owner[oi];
    if (!o->in_use) return;
    if (o->client < N4_CLIENTS) l_del(&s_nhead[cl_part(o->client)][ohash(o->client, o->kind, o->data, o->len)], s_nlink, oi);
    if (o->client < N4_CLIENTS) l_del(&s_ochead[o->client], s_oclink, oi);
    s_own_nst[oi] = 0;
    A_DEC(s_nown);
    o->in_use = 0;
    kpool_put(s_own_used, oi);
}

/* 参照か state の分を 1 つ返す */
void n4s_owner_put(uint32_t client, uint32_t oi)
{
    if (oi >= N4_OWNERS || client >= N4_CLIENTS) return;
    const uint32_t p = cl_part(client);
    vpart_lock(VPART_CLIENT, p);
    if (__atomic_sub_fetch(&s_own_nst[oi], 1u, __ATOMIC_ACQ_REL) == 0u) owner_free(oi);
    vpart_unlock(VPART_CLIENT, p);
}

/* 組を渡す(vfs_part.h)。ファイルの組は state、客の組は持ち主の名前の鎖だけをつなぎ直す(ほかは番号か桶 = 組で引く)*/
static void state_move(uint32_t kind, uint32_t g, uint32_t from, uint32_t to)
{
    if (kind == VPART_CLIENT) {
        if (A_GET(s_nown) == 0) return;
        for (uint32_t w = 0; w < N4_OWNERS / 64u; w++)
            for (uint64_t m = s_own_used[w]; m; m &= m - 1u) {
                const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(m);
                const n4_owner_t *o = &g_n4_owner[i];
                if (!o->in_use || o->client >= N4_CLIENTS || cl_grp(o->client) != g) continue;
                const uint32_t h = ohash(o->client, o->kind, o->data, o->len);
                l_del(&s_nhead[from][h], s_nlink, i);
                l_push(&s_nhead[to][h], s_nlink, i);
            }
        return;
    }
    if (kcnt_sum(s_nst) == 0) return;
    for (uint32_t w = 0; w < N4_STATES / 64u; w++)
        for (uint64_t m = s_st_used[w]; m; m &= m - 1u) {
            const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(m);
            const n4_state_t *s = &g_n4_state[i];
            if (!s->in_use || vpart_kgrp(&s->key) != g) continue;
            const uint32_t h = fhash(&s->key);
            l_del(&s_fhead[from][h], s_flink, i);
            l_push(&s_fhead[to][h], s_flink, i);
            if (s->client < N4_CLIENTS) { l_del(&s_chead[from][s->client], s_clink, i); l_push(&s_chead[to][s->client], s_clink, i); }
        }
}

void n4s_client_free(n4_client_t *c)
{
    vsec_excl_begin();
    unrecord(c);
    uint32_t ci = n4s_client_index(c);
    /* その client の state と持ち主だけを、client ごとの鎖でたどる(段階 10。前は表を全部舐めていた)。範囲ロックの表をなめるのは
     * 全部の区画で 1 回 */
    (void)vfs_lock_release_if(pred_client_owner, &ci);
    for (uint32_t p = 0; p < vpart_n() && A_GET(s_cl_nst[ci]); p++)
        while (s_chead[p][ci]) {
            n4_state_t *const s = &g_n4_state[s_chead[p][ci] - 1u];
            if (s->owner < N4_OWNERS) A_DEC(s_own_nst[s->owner]);   /* 持ち主は下でまとめて空ける */
            state_drop(s);
        }
    while (s_ochead[ci]) owner_free(s_ochead[ci] - 1u);
    for (uint32_t i = 0; i < N4_SESSIONS; i++)
        if (g_n4_sess_cl[i] == ci + 1u) n4s_session_free(&g_n4_session[i]);   /* 応答のキャッシュの塊も返す */
    if (s_cobucket[ci]) { l_del(&s_cohead[s_cobucket[ci] - 1u], s_colink, ci); s_cobucket[ci] = 0; }
    c->in_use = 0;
    kpool_put(s_cl_used, ci);
    vsec_excl_end();
}

/* CLOSE / FREE_STATEID の後の state(closed)は数えない。closed は今は立てる箇所が無いので、数 = client の state の数 */
int n4s_client_has_state(const n4_client_t *c) { return A_GET(s_cl_nst[n4s_client_index(c)]) != 0; }

uint32_t n4s_client_sessions(const n4_client_t *c)
{
    const uint32_t ci = n4s_client_index(c);
    uint32_t n = 0;
    for (uint32_t i = 0; i < N4_SESSIONS; i++) n += g_n4_sess_cl[i] == ci + 1u;
    return n;
}

/* 毎回書くと、同じ client の接続を受けたコアの間で行を取り合う(段階 29.5c)*/
void n4s_renew(n4_client_t *c) { if (get_us_from(c->renewed) >= 100000u) c->renewed = timer_now(); }

uint32_t n4s_lease_left(const n4_client_t *c)
{
    const uint64_t us = get_us_from(c->renewed);
    const uint64_t lease = (uint64_t)NFS4_LEASE_S * 1000000ull;
    return us >= lease ? 0u : (uint32_t)((lease - us) / 1000000ull);
}

int n4s_reclaimable(const n4_client_t *c)
{
    for (uint16_t j = s_rhead[rhash(c->odig)]; j; j = s_rec[j - 1u].next) {
        const n4_rec_t *r = &s_rec[j - 1u];
        if (r->in_use && r->len == c->ownerlen && kmemcmp(r->dig, c->odig, 32) == 0) return 1;
    }
    return 0;
}

#define N4_TICK_N 128u
void n4s_tick(void)
{
    takeover_tick();
    /* 未確認の client は lease の間に確認されなければ消す(RFC 8881 18.35.4)。確認済みは lease の 2 倍延ばさなければ
     * 消す(それまでは courteous: 衝突したときだけ消す。n4s_courtesy_expire)。grace の間は消さない */
    grace_tick();
    vfs_stable_tick();
    if (n4s_in_grace()) return;
    const uint64_t lease = (uint64_t)NFS4_LEASE_S * 1000000ull;
    /* 1 回に N4_TICK_N 個ずつ見る(1,088 個の client を 1 step で舐めると 50 us を超える。段階 10)。消すのは 1 回に
     * 1 つまで(消すたびに範囲ロックの表を 1 回なめる。段階 10、PLAN.md 7.1 の区切り D)*/
    static uint32_t cur;
    for (uint32_t k = 0; k < N4_TICK_N; k++) {
        const uint32_t i = cur;
        cur = (cur + 1u) % N4_CLIENTS;
        n4_client_t *c = &g_n4_client[i];
        if (c->in_use && get_us_from(c->renewed) >= (c->confirmed ? 2ull * lease : lease)) {
            vsec_excl_begin();
            if (get_us_from(c->renewed) >= (c->confirmed ? 2ull * lease : lease)) {   /* 間に延びたかもしれない */
                osal_log(OSAL_LOG_INFO, "nfs4: client %llx の lease が切れた。状態を捨てる\n", (unsigned long long)c->clientid);
                n4s_client_free(c);
            }
            vsec_excl_end();
            break;
        }
    }
}

static int pred_nfs4(uint64_t o, void *arg) { (void)arg; return (o >> 56) == (VFS_LOWN_NFS4 >> 56); }

void n4s_restart(void)
{
    vsec_excl_begin();
    /* 状態を持っていた確認済みの client を記録に残す(要約は client が持っている)*/
    rec_clear();
    uint32_t n = 0;
    for (uint32_t i = 0; i < N4_CLIENTS && n < N4_RECLAIM; i++) {
        const n4_client_t *c = &g_n4_client[i];
        if (!c->in_use || !c->confirmed || !c->had_state) continue;
        rec_add(n, c->odig, c->ownerlen);
        n++;
    }
    (void)vfs_lock_release_if(pred_nfs4, NULL);   /* NFSv4 のロックだけ(NLM は `nlm restart` が別に模擬する)*/
    vfs_share_clear_send(VFS_SOWN_NFS4);           /* 段階 13.3: 所有者でない FS の共有の予約を所有者の表から外させる */
    kmemset(g_n4_client, 0, sizeof(g_n4_client));
    kmemset(g_n4_session, 0, sizeof(g_n4_session));
    kmemset(g_n4_sess_cl, 0, sizeof(g_n4_sess_cl));
    for (uint32_t i = 0; i < N4_SESSIONS; i++) g_n4_ses_gen[i]++;
    kmemset(s_rc_used, 0, sizeof(s_rc_used));   /* セッションを全部捨てたので、応答のキャッシュの塊も全部空く */
    s_rc_n = 0;
    kmemset(g_n4_owner, 0, sizeof(g_n4_owner));
    kmemset(g_n4_state, 0, sizeof(g_n4_state));
    /* 鎖・ビット表・数も空に(段階 10)。安定記憶の記録は残し、記録済みの client の数だけ 0 に(grace の後に消す)*/
    for (uint32_t p = 0; p < vpart_n(); p++) {   /* 使っている区画だけ(試験の命令)*/
        kmemset(s_fhead[p], 0, sizeof(s_fhead[p])); kmemset(s_chead[p], 0, sizeof(s_chead[p])); kmemset(s_nhead[p], 0, sizeof(s_nhead[p]));
    }
    kmemset(s_flink, 0, sizeof(s_flink));
    kmemset(s_clink, 0, sizeof(s_clink));
    kmemset(s_ohead, 0, sizeof(s_ohead)); kmemset(s_olink, 0, sizeof(s_olink)); kmemset(s_olinked, 0, sizeof(s_olinked));
    kmemset(s_st_used, 0, sizeof(s_st_used));
    kmemset(s_cl_nst, 0, sizeof(s_cl_nst)); kmemset(s_own_nst, 0, sizeof(s_own_nst));
    kmemset(s_nst_open, 0, sizeof(s_nst_open)); kmemset(s_nst_lock, 0, sizeof(s_nst_lock)); kmemset(s_nst, 0, sizeof(s_nst));
    kmemset(s_cl_used, 0, sizeof(s_cl_used)); kmemset(s_ses_used, 0, sizeof(s_ses_used));
    g_n4_ndirdeleg = 0;
    vfs_dir_deleg_clear(VFS_DD_NFS4);
    kmemset(s_nlink, 0, sizeof(s_nlink));
    kmemset(s_ochead, 0, sizeof(s_ochead)); kmemset(s_oclink, 0, sizeof(s_oclink));
    kmemset(s_own_used, 0, sizeof(s_own_used));
    s_nown = 0;
    kmemset(s_cohead, 0, sizeof(s_cohead)); kmemset(s_colink, 0, sizeof(s_colink)); kmemset(s_cobucket, 0, sizeof(s_cobucket));
    kmemset(s_dref, 0, sizeof(s_dref));
    new_boot();
    vfs_lock_grace_begin(ticks_to_us(timer_now()), s_grace_s);
    vsec_excl_end();
    osal_log(OSAL_LOG_INFO, "nfs4: 再起動の模擬: 取り戻せる client %u、grace %u 秒\n", n, s_grace_s);
}

/* ---- session ---- */
n4_session_t *n4s_session_by_id(const uint8_t id[NFS4_SESSIONID])
{
    const uint32_t i = kld_be32(id + 4);   /* 番号は 4〜7 バイト目(n4s_session_new。段階 10)*/
    if (i < N4_SESSIONS && g_n4_session[i].in_use && kmemcmp(g_n4_session[i].id, id, NFS4_SESSIONID) == 0) return &g_n4_session[i];
    return NULL;
}

n4_session_t *n4s_session_new(uint32_t client)
{
    const uint32_t i = kpool_take(s_ses_used, N4_SESSIONS, vpart_from(cl_part(client), N4_SESSIONS / 64u));
    if (i < N4_SESSIONS) {
        n4_session_t *s = &g_n4_session[i];
        g_n4_sess_cl[i] = client + 1u;
        kmemset(s, 0, sizeof(*s));   /* 1 KiB 足らず(区切り E)。塊は n4s_session_free で返してある */
        s->in_use = 1;
        s->client = client;
        kst_be32(s->id, g_n4_boot);
        kst_be32(s->id + 4, i);
        (void)osal_random(s->id + 8, 8);
        return s;
    }
    /* 一杯: lease の切れた client(courteous で残していたもの)を捨てて空ける */
    for (uint32_t i = 0; i < N4_CLIENTS; i++)
        if (i != client && n4s_courtesy_expire(i)) return n4s_session_new(client);
    return NULL;
}

void n4s_session_free(n4_session_t *s)
{
    for (uint32_t k = 0; k < NFS4_SLOTS; k++) n4s_rc_put(&s->slot[k]);
    s->in_use = 0;
    g_n4_ses_gen[s - g_n4_session]++;
    g_n4_sess_cl[s - g_n4_session] = 0;
    kpool_put(s_ses_used, (uint32_t)(s - g_n4_session));
}

/* ---- 応答のキャッシュの置き場(段階 10、PLAN.md 7.1 の区切り E)----
 * 空きは印の表の一番小さい番号(64 語を見る。1 us に届かない)。s_rc_lim は陰性対照で使ってよい数を絞る */
static uint8_t  s_rc[NFS4_RCACHE][NFS4_CACHE_MAX] __attribute__((aligned(64)));
static uint32_t s_rc_lim = NFS4_RCACHE, s_rc_max;
#define s_rc_max VU_ST(s_rc_max)
static uint64_t s_rc_miss, s_rc_takes;
_Static_assert(NFS4_RCACHE % 64u == 0u && NFS4_RCACHE < 0xFFFFu, "印は 64 個ずつ、番号 + 1 を 16 ビットに");

uint8_t *n4s_rc_data(const n4_slot_t *sl) { return sl->rc ? s_rc[sl->rc - 1u] : NULL; }

uint8_t *n4s_rc_get(n4_slot_t *sl)
{
    if (sl->rc) return s_rc[sl->rc - 1u];
    const uint32_t i = A_GET(s_rc_n) < s_rc_lim ? kpool_take(s_rc_used, NFS4_RCACHE, 0) : ~0u;
    if (i >= NFS4_RCACHE) { A_INC(s_rc_miss); return NULL; }
    sl->rc = (uint16_t)(i + 1u);
    const uint32_t n = __atomic_add_fetch(&s_rc_n, 1u, __ATOMIC_RELAXED);
    if (n > A_GET(s_rc_max)) s_rc_max = n;   /* 表示だけ */
    A_INC(s_rc_takes);
    return s_rc[i];
}

void n4s_rc_put(n4_slot_t *sl)
{
    if (sl->rc == 0u) return;
    const uint32_t i = sl->rc - 1u;
    sl->rc = 0;
    if (sl->cached == 2u) sl->cached = 1;
    A_DEC(s_rc_n);
    kpool_put(s_rc_used, i);
}

void n4s_rc_set_limit(uint32_t n) { s_rc_lim = n < NFS4_RCACHE ? n : NFS4_RCACHE; }

/* ---- 持ち主 ---- */
/* (client, 種類, 不透明な値) のハッシュの鎖で探す。呼ぶのは client の区画のロックを持って(段階 29.5c)*/
static uint32_t owner_get(uint32_t client, uint8_t kind, const uint8_t *d, uint32_t len, int create)
{
    const uint32_t b = ohash(client, kind, d, len);
    const uint32_t p = client < N4_CLIENTS ? cl_part(client) : 0u;
    for (uint16_t j = s_nhead[p][b]; j; j = s_nlink[j - 1u].next) {
        const n4_owner_t *o = &g_n4_owner[j - 1u];
        if (o->in_use && o->client == client && o->kind == kind && o->len == len && kmemcmp(o->data, d, len) == 0) { A_INC(s_own_nst[j - 1u]); return j - 1u; }
    }
    if (!create || len > NFS4_OPAQUE_LIMIT || client >= N4_CLIENTS) return N4_OWNERS;
    const uint32_t fr = kpool_take(s_own_used, N4_OWNERS, vpart_from(p, N4_OWNERS / 64u));
    if (fr == N4_OWNERS) return N4_OWNERS;
    n4_owner_t *o = &g_n4_owner[fr];
    o->kind = kind;
    o->client = client;
    o->len = len;
    kmemcpy(o->data, d, len);
    s_own_nst[fr] = 1;   /* 呼び出し側の参照 */
    o->in_use = 1;
    l_push(&s_nhead[p][b], s_nlink, fr);
    l_push(&s_ochead[client], s_oclink, fr);
    A_INC(s_nown);
    return fr;
}
uint32_t n4s_owner_get(uint32_t client, uint8_t kind, const uint8_t *d, uint32_t len, int create)
{
    if (client >= N4_CLIENTS) return N4_OWNERS;
    const uint32_t p = cl_part(client);
    vpart_lock(VPART_CLIENT, p);
    const uint32_t r = owner_get(client, kind, d, len, create);
    vpart_unlock(VPART_CLIENT, p);
    return r;
}

uint64_t n4s_lock_owner_id(uint32_t owner) { return VFS_LOWN_NFS4 | owner; }

/* ---- stateid ---- */
uint32_t n4s_state_index(const n4_state_t *s) { return (uint32_t)(s - g_n4_state); }

void n4s_stateid_of(const n4_state_t *s, nfs4_stateid_t *sid)
{
    sid->seqid = s->seqid;
    kst_be32(sid->other, g_n4_boot);
    kst_be32(sid->other + 4, n4s_state_index(s));
    kst_be32(sid->other + 8, s->idx_gen);
}

n4_state_t *n4s_state_new(uint8_t kind, uint32_t client, uint32_t owner, const vfs_lkey_t *key, uint32_t open)
{
    const uint32_t p = vpart_file(key);
    const uint32_t i = kpool_take(s_st_used, N4_STATES, vpart_from(p, N4_STATES / 64u));
    if (i == N4_STATES) return NULL;
    n4_state_t *s = &g_n4_state[i];
    kmemset(s, 0, sizeof(*s));
    s->kind = kind;
    s->seqid = 1;
    s->idx_gen = vundo_seq32(&s_gen);
    s->set_.client = client;
    s->set_.owner = owner;
    s->set_.open = kind == N4S_LOCK ? open : N4_STATES;
    s->set_.key = *key;
    s->in_use = 1;
    l_push(&s_fhead[p][fhash(key)], s_flink, i);
    if (client < N4_CLIENTS) { l_push(&s_chead[p][client], s_clink, i); A_INC(s_cl_nst[client]); }
    if (kind == N4S_LOCK && s->open < N4_STATES) { l_push(&s_ohead[s->open], s_olink, i); s_olinked[i] = 1; }
    if (owner < N4_OWNERS) A_INC(s_own_nst[owner]);
    if (kind == N4S_OPEN) kcnt_add(s_nst_open, p, 1);
    if (kind == N4S_LOCK) kcnt_add(s_nst_lock, p, 1);
    kcnt_add(s_nst, p, 1);
    return s;
}

n4_state_t *n4s_file_next(const vfs_lkey_t *k, const n4_state_t *prev)
{
    uint16_t j = prev ? s_flink[n4s_state_index(prev)].next : s_fhead[vpart_file(k)][fhash(k)];
    for (; j; j = s_flink[j - 1u].next) {
        n4_state_t *t = &g_n4_state[j - 1u];
        if (t->key.fsid == k->fsid && t->key.ino == k->ino) return t;
    }
    return NULL;
}

n4_state_t *n4s_open_lock_next(const n4_state_t *open, const n4_state_t *prev)
{
    const uint16_t j = prev ? s_olink[n4s_state_index(prev)].next : s_ohead[n4s_state_index(open)];
    return j ? &g_n4_state[j - 1u] : NULL;
}

void n4s_state_free(n4_state_t *s)
{
    /* 閉じたら BAD_STATEID(古い stateid を見分けるのはしない)*/
    if (!s->in_use) return;
    const uint32_t oi = s->owner, ci = s->client;
    state_drop(s);   /* この後 s に触らない(ほかのコアが使い始める)*/
    /* その持ち主の state も使っている途中のものも無ければ、持ち主も空ける(4.1 では持ち主の seqid を覚えておく要は無い)。範囲ロックは
     * lock の state より長く残らない(FREE_STATEID と CLOSE は、ロックがあれば LOCKS_HELD)*/
    n4s_owner_put(ci, oi);
}

int n4s_is_special(const nfs4_stateid_t *sid, int *bypass)
{
    int z = 1, o = 1;
    for (uint32_t i = 0; i < NFS4_OTHER; i++) { if (sid->other[i] != 0) z = 0; if (sid->other[i] != 0xFF) o = 0; }
    if (z && sid->seqid == 0) { *bypass = 0; return 1; }
    if (o && sid->seqid == 0xFFFFFFFFu) { *bypass = 1; return 1; }
    return 0;
}

/* other の番号で直に引き、世代(idx_gen)で使い回された番号の古い stateid を弾く(表は舐めない)*/
uint32_t n4s_state_find(const nfs4_stateid_t *sid, uint64_t want_client, n4_state_t **out)
{
    const uint32_t boot = kld_be32(sid->other);
    const uint32_t idx = kld_be32(sid->other + 4);
    const uint32_t gen = kld_be32(sid->other + 8);
    if (boot != g_n4_boot) {
        /* 前の起動の stateid(4.1 には STALE_STATEID は無い扱いで BAD_STATEID。knfsd も BAD_STATEID)*/
        return NFS4ERR_BAD_STATEID;
    }
    if (idx >= N4_STATES) return NFS4ERR_BAD_STATEID;
    n4_state_t *s = &g_n4_state[idx];
    if (!s->in_use || s->idx_gen != gen) return NFS4ERR_BAD_STATEID;
    if (want_client && g_n4_client[s->client].clientid != want_client) return NFS4ERR_BAD_STATEID;
    /* seqid: 0 は「いまのもの」(4.1)。古ければ OLD_STATEID、先なら BAD_STATEID */
    if (sid->seqid != 0 && sid->seqid != s->seqid) {
        if ((int32_t)(sid->seqid - s->seqid) < 0) return NFS4ERR_OLD_STATEID;
        return NFS4ERR_BAD_STATEID;
    }
    *out = s;
    return 0;
}

/* courteous server: 衝突の相手の client の lease が切れていれば、その client の状態を全部捨てる(knfsd と同じ)。1 = 捨てた */
int n4s_courtesy_expire(uint32_t client)
{
    if (client >= N4_CLIENTS || !g_n4_client[client].in_use) return 0;
    n4_client_t *c = &g_n4_client[client];
    if (n4s_lease_left(c) > 0 || n4s_in_grace()) return 0;
    if (!vsec_excl()) { vsec_want(VSEC_EXCL); return 0; }   /* 操作の外側が、独占の中で始めからやり直す(段階 29.5c)*/
    osal_log(OSAL_LOG_INFO, "nfs4: lease の切れた client %llx の状態を、衝突したので捨てる\n", (unsigned long long)c->clientid);
    n4s_client_free(c);
    return 1;
}

/* 段階 13.3: 所有者の表に置く持ち主の値(open-owner の番号。(持ち主, ファイル) に open は 1 つ)*/
uint64_t n4s_share_owner(uint32_t oi) { return VFS_SOWN_NFS4 | oi; }

/* 自分の客の open と、所有者の表にある相方の客の open(自分が所有者の FS のとき)の両方を照らす */
int n4s_share_conflict(const vfs_lkey_t *k, uint32_t access, uint32_t deny, const n4_state_t *except)
{
    if (n4s_share_conflict_local(k, access, deny, except)) return 1;
    return vfs_share_peer_conflict(k, VFS_SOWN_NFS4, access, deny);
}

int n4s_share_conflict_local(const vfs_lkey_t *k, uint32_t access, uint32_t deny, const n4_state_t *except)
{
    /* 衝突の相手が lease の切れた client なら捨てて見直す(相手が何人いても。client の数で終わる)。
     * 相手はそのファイルの鎖で探し、前と同じく番号の一番小さい相手を選ぶ(段階 10)*/
    for (uint32_t pass = 0; pass <= N4_CLIENTS; pass++) {
        const n4_state_t *first = NULL;
        for (const n4_state_t *s = n4s_file_next(k, NULL); s; s = n4s_file_next(k, s)) {
            if (!s->in_use || s->kind != N4S_OPEN || s->closed || s == except) continue;
            if (((s->deny & access) || (s->access & deny)) && (first == NULL || s < first)) first = s;
        }
        if (first == NULL) return 0;
        if (!n4s_courtesy_expire(first->client)) return 1;
    }
    return 1;
}

int n4s_open_has_locks(const n4_state_t *open)
{
    /* その open の lock の state だけを open ごとの鎖でたどる(段階 10)*/
    for (const n4_state_t *s = n4s_open_lock_next(open, NULL); s; s = n4s_open_lock_next(open, s)) {
        if (!s->in_use || s->kind != N4S_LOCK) continue;
        if (vfs_lock_owner_has(&s->key, n4s_lock_owner_id(s->owner))) return 1;   /* その lock-owner がこのファイルに持つ */
    }
    return 0;
}

void n4s_show(void)
{
    uint32_t nc = 0, ncf = 0, ns = 0;
    for (uint32_t i = 0; i < N4_CLIENTS; i++) { nc += g_n4_client[i].in_use; ncf += g_n4_client[i].in_use && g_n4_client[i].confirmed; }
    for (uint32_t i = 0; i < N4_SESSIONS; i++) ns += g_n4_sess_cl[i] != 0u;   /* 影で数える */
    /* 持ち主・open・lock の stateid の数は数えて持っている(段階 10)。closed は立てる箇所が無いので数に入れたまま */
    osal_log(OSAL_LOG_INFO, "nfs4: 起動の値 %08x、grace %s(%u 秒)、client %u(確認済み %u)、session %u、持ち主 %u、open %u、"
             "lock の stateid %u、範囲ロック %u\n", g_n4_boot, n4s_in_grace() ? "中" : "外", s_grace_s, nc, ncf, ns, s_nown,
             kcnt_sum(s_nst_open), kcnt_sum(s_nst_lock), vfs_lock_count());
    osal_log(OSAL_LOG_INFO, "nfs4: 応答のキャッシュの置き場: 塊 %u 個(使ってよい %u)、いま %u、最大 %u、借りた %llu、足りなかった %llu\n",
             NFS4_RCACHE, s_rc_lim, s_rc_n, s_rc_max, (unsigned long long)s_rc_takes, (unsigned long long)s_rc_miss);
    for (uint32_t i = 0, shown = 0; i < N4_CLIENTS; i++) {
        const n4_client_t *c = &g_n4_client[i];
        if (!c->in_use) continue;
        if (++shown > 16u) continue;   /* 1,024 台のときに 1,000 行を出さない(数は上の行にある)*/
        osal_log(OSAL_LOG_INFO, "  client %llx %s 持ち主の長さ %u、lease の残り %u 秒%s%s\n", (unsigned long long)c->clientid,
                 c->confirmed ? "確認済み" : "未確認", c->ownerlen, n4s_lease_left(c), c->reclaim_ok ? " 取り戻せる" : "",
                 c->reclaim_done ? " RECLAIM_COMPLETE 済み" : "");
    }
}
