/*=================================================================
 * 複数コアで 1 つの FS を進める(段階 12、PLAN.md 5.3 の 4 本の柱をコアに当てはめたもの。コア = 「ノード」)。
 *
 * - **ノード**: ノード k は自分の fs_t(キャッシュ・txn・ジャーナル k・解放の記録 k)を持ち、自分のコアのジョブで進む。
 *   ノード 0 は g_fs[番号](ファイル側のコア。プロトコルもここ)、1.. は s_fs_nx[番号][k - 1]。操作は inode の番号で決めたノードへ
 *   送り(「送り手」= プロトコルのコア)、完了は送り手へ返す。送り手が門(ディレクトリの delegation)を見る。
 * - **トークン**: FS ごとの表 sh->tok の 16 バイトの枠(持つノードの 64 ビットと、書きの印・求め 1 つ・世代。段階 29.3)を CAS で
 *   だけ変える。取り決めは tools/tok_model.cpp で全部の状態を調べてある。ブロックの枠 = ブロック番号の下 20 ビット(同じ枠のブロックは 2^20 ごと)、inode の枠 = 番号の散らし。
 *   書きを持つノードだけがそのブロックを変える。求められたら、確定 → 本来の場所へ書く → キャッシュから捨てる(読みに
 *   下げるときは残す)の後に返す。返すまでその枠を自分の操作にも使わせない(txn の handle を持つ操作は除く)。
 * - **AG の持ち主**: AG ag の持ち主はノード ag % n。持ち主だけがビットマップと記述子を書く(トークンは要らない)。
 *   ほかのノードの AG のブロックを解放するときは、自分の解放の記録に書き(同じ txn)、確定したら持ち主へ知らせる。
 *   持ち主は自分の txn で空けて、確定したら返事をする。
 * - **解放したメタデータの使い回し**: 全部のノードがその後に checkpoint を 1 回した後(「周回」が 2 つ進んだ後)。
 *   ほかのノードのジャーナルに古い写しが残っている間に使い回すと、再生が上書きする。
 * - **止まったノード**: 心拍(step ごとに増える)が g_fs_dead_ms 止まったら、先頭のノード(リーダ)が、載っていた全部の FS ごと
 *   引き継ぐ(段階 17.1d。fs_node_watch):
 *   コアを止める → ブロック側に締め出させる(そのコアの I/O が終わるのを待ち、後のものは断る)→ 送り手からの操作の
 *   知らせを捨てる → リーダのコアで、FS ごとにノードを mount し直す(自分のジャーナルの再生、AG の読み込み、解放の記録の送り直し)
 *   → 動いている印。送り手は、そのノードに出していた操作のうち確定したものはそのまま答え、ほかは出し直す
 *   (確定していない変更は消えているので、出し直してよい)。
 * ===============================================================*/
#include "fs_int.h"
#define VUNDO_SELF
#include "vfs_fwd.h"
#include "vfs_undo.h"

/* ノード 1.. の状態の置き場(段階 29.3)。全部の(FS, ノード)の分は持たず、mount のときに参加するノードの分だけ借りる。ほかの FS の
 * 番号の全部に FS_NX_RSV 個ずつ残した余りまで(9 ノードまではいつも足りる)。参加しないノードは s_fs_none を指す */
#define FS_NX_POOL 2048u
#define FS_NX_RSV  7u
typedef char fs_nx_fit[FS_SHS * FS_NX_RSV <= FS_NX_POOL ? 1 : -1];
static fs_t *s_fs_nx, s_fs_none;
static uint32_t s_nx_n;                 /* 置き場の個数 */
static uint8_t s_nx_use[FS_NX_POOL];
static smp_spinlock_t s_nx_lock;

/* FS ごとの共有の状態(段階 17.1a。fs_int.h の fs_sh_t)。大きい表は別に置く(FS の大きさに合わせて置き場から渡すのは 17.1e)。
 * stamp・round・tkt・join_left は 0 で始めない */
static uint32_t s_cfg_n = 1;                         /* 設定(fsnodes、mount の前)*/
static uint32_t s_nn = 1;                            /* 動いているコア(資源の組)の数。FS ごとの参加の数は sh->nn */
fs_sh_t g_fs_sh[FS_SHS];
void fs_sh_init(void)   /* ufs_init から 1 度だけ */
{
    FS_SH_EACH(sh) {
        if (sh->fsn[0]) return;
        const uint32_t i = sh->id = (uint32_t)(sh - g_fs_sh);
        sh->tok_bits = FS_TOK_BITS;
        sh->stamp = 2;
        sh->round = 1;
        sh->tkt = 3;   /* 1 = mount など、2 = 解放の記録を当てる操作 */
        sh->join_left = -1;
        sh->fsn[0] = &g_fs[i];
        sh->nn = sh->nt = sh->nmax = 1;
        for (uint32_t k = 1; k < FS_NODES_MAX; k++) sh->fsn[k] = &s_fs_none;
    }
    s_fs_none.sh = g_fs_sh;
    s_fs_none.cr = g_fs_core;
}
/* ---- 番号の対応(段階 29.3c)----
 * FS の中のノードの番号 k(0..nn-1。トークンの印・AG の所有者・レーンの受け持ち・解放の記録に使う)と、コアの番号 cn(資源の組・知らせの輪・
 * 心拍に使う)は別のもの。FS ごとに起点 base をずらし、参加しているノードの少ない FS が番号の若いコアに集まらないようにする */
uint32_t fs_node_cn(const fs_sh_t *sh, uint32_t k) { return (sh->base + k) % s_nn; }
uint32_t fs_cn_node(const fs_sh_t *sh, uint32_t cn) { return (cn + s_nn - sh->base % s_nn) % s_nn; }

/* 止まったコアから s_nx_lock を取り上げたとき(段階 29.6d): 借りている組は、FS ごとの表の「nn より前」だけが正。nn を先に(減らすとき)か
 * 最後に(増やすとき)書くので、残りは途中で止まった分で、外して空きに戻せる */
static void nx_fix(void)
{
    for (uint32_t i = 0; i < s_nx_n; i++) s_nx_use[i] = 0;
    FS_SH_EACH(sh) {
        const uint32_t nn = sh->nn;
        for (uint32_t k = 1; k < nn; k++) if (sh->fsn[k] != &s_fs_none) s_nx_use[sh->fsn[k] - s_fs_nx] = 1;
        for (uint32_t k = nn > 1u ? nn : 1u; k < s_nn; k++) {
            fs_use_t *const u = &g_fs_core[fs_node_cn(sh, k)].use[sh->id];
            if (sh->fsn[k] != &s_fs_none) __atomic_store_n(&sh->fsn[k], &s_fs_none, __ATOMIC_RELEASE);
            if (u->fs >= s_fs_nx && u->fs < s_fs_nx + s_nx_n) u->fs = &s_fs_none;
        }
    }
}
/* 参加するノードを n 個まで減らし、余った置き場を返す(そのノードが下りているときだけ呼ぶ)*/
void fs_node_trim(fs_sh_t *sh, uint32_t n)
{
    smp_spin_lock(&s_nx_lock);
    const uint32_t nn = sh->nn;
    if (n < nn) __atomic_store_n(&sh->nn, n, __ATOMIC_RELEASE);
    for (uint32_t k = n; k < nn; k++) {
        fs_t *const f = sh->fsn[k];
        __atomic_store_n(&sh->fsn[k], &s_fs_none, __ATOMIC_RELEASE);
        g_fs_core[fs_node_cn(sh, k)].use[sh->id].fs = &s_fs_none;
        s_nx_use[f - s_fs_nx] = 0;
    }
    smp_spin_unlock(&s_nx_lock);
}
/* 参加するノードを want 個まで増やすための置き場を借りる。足りなければ、その分だけ少なくなる(sh->nn が結果)*/
static void nx_add(fs_sh_t *sh, uint32_t want)
{
    const uint32_t rsv1 = g_fs_sz.nodes - 1u < FS_NX_RSV ? g_fs_sz.nodes - 1u : FS_NX_RSV;
    smp_spin_lock(&s_nx_lock);
    uint32_t nfree = 0, rsv = 0, k = sh->nn;
    for (uint32_t i = 0; i < s_nx_n; i++) nfree += s_nx_use[i] == 0;
    FS_SH_EACH(x) if (x != sh && x->nn <= 1u) rsv += rsv1;
    const uint32_t lim = nfree > rsv ? nfree - rsv : 0u;
    if (want > k + lim) want = k + lim;
    for (uint32_t i = 0; k < want && i < s_nx_n; i++) {
        if (s_nx_use[i]) continue;
        s_nx_use[i] = 1;
        fs_t *const fs = &s_fs_nx[i];
        fs->sh = sh;
        fs_core_bind(fs, fs_node_cn(sh, k));
        __atomic_store_n(&sh->own[k].v, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&sh->fsn[k], fs, __ATOMIC_RELEASE);
        __atomic_store_n(&sh->nn, ++k, __ATOMIC_RELEASE);
    }
    smp_spin_unlock(&s_nx_lock);
}
/* ---- 表の置き場(段階 17.1e)----
 * トークンの表は 128 KiB の区画 512 個(64 MiB)から、FS の大きさに合わせて 2^k 個続きで渡す。小さい表は別の枠のブロックが同じ
 * トークンに当たりやすくなるだけで、正しさは変わらない。渡すのは「空いている FS の番号の全部に 1 区画ずつ残した」余りの半分まで。
 * 呼ぶのは mount を受けるコアだけ(ufs_mount_ex)なので錠は要らない。AG の表の区画は mount と拡張の操作が取るので錠で守る */
static fs_tok_t s_tok[(size_t)FS_TOK_CHUNKS * FS_TOK_CHUNK] __attribute__((aligned(4096)));
static uint8_t  s_tok_use[FS_TOK_CHUNKS];
typedef char fs_tok_fit[FS_TOK_CHUNKS >= FS_SHS ? 1 : -1];
fs_agt_t g_fs_agt[FS_AGC_N][FS_AGC_AGS];
volatile uint8_t g_fs_ago[FS_AGC_N][FS_AGC_AGS];
static uint8_t  s_agc_use[FS_AGC_N];   /* 0 番は使わない */
static uint32_t s_agc_rotor = 1;
static smp_spinlock_t s_agc_lock;

static void tok_free(fs_sh_t *sh)
{
    if (sh->tok_cn) kmemset(&s_tok_use[sh->tok_c0], 0, sh->tok_cn);
    sh->tok_cn = 0;
    sh->tok = NULL;
    sh->tok_bits = FS_TOK_BITS;
}
static int tok_alloc(fs_sh_t *sh, uint64_t nblocks)
{
    uint32_t nfree = 0, have = 0;
    for (uint32_t i = 0; i < FS_TOK_CHUNKS; i++) nfree += s_tok_use[i] == 0;
    FS_SH_EACH(x) have += x->tok_cn != 0;
    const uint32_t rsv = FS_SHS - 1u - have, extra = nfree > rsv + 1u ? nfree - rsv - 1u : 0u;
    /* 64 GiB まで 2 MiB、1 TiB まで 4、16 TiB まで 8、それより上は 16 */
    uint32_t c = nblocks < (1ull << 24) ? 16u : nblocks < (1ull << 28) ? 32u : nblocks < (1ull << 32) ? 64u : 128u;
    while (c > 1u && c - 1u > extra / 2u) c /= 2u;
    for (; c; c /= 2u) for (uint32_t i = 0; i < FS_TOK_CHUNKS; i += c) {
        uint32_t k = 0;
        while (k < c && !s_tok_use[i + k]) k++;
        if (k < c) continue;
        kmemset(&s_tok_use[i], 1, c);
        sh->tok_c0 = i;
        sh->tok_cn = c;
        sh->tok_bits = FS_TOK_BITS_MIN + (uint32_t)__builtin_ctz(c);
        sh->tok = &s_tok[(size_t)i * FS_TOK_CHUNK];
        return 0;
    }
    return -VFS_ENOSPC;
}
/* 止まったコアから s_agc_lock を取り上げたとき(段階 29.6d): 使用中の印を、FS ごとの一覧(agc_n 個まで)から作り直す */
static void agc_fix(void)
{
    for (uint32_t i = 1; i < FS_AGC_N; i++) s_agc_use[i] = 0;
    FS_SH_EACH(sh) for (uint32_t i = 0; i < sh->agc_n; i++) s_agc_use[sh->agc[i]] = 1;
}
static void agc_free(fs_sh_t *sh)
{
    smp_spin_lock(&s_agc_lock);
    const uint32_t n = sh->agc_n;
    __atomic_store_n(&sh->agc_n, 0u, __ATOMIC_RELEASE);
    for (uint32_t i = 0; i < n; i++) s_agc_use[sh->agc[i]] = 0;
    smp_spin_unlock(&s_agc_lock);
}
void fs_node_tables_free(fs_sh_t *sh) { tok_free(sh); agc_free(sh); fs_node_trim(sh, 1); }
int fs_node_ag_map(fs_sh_t *sh, uint32_t nag)
{
    const uint32_t want = (nag + FS_AGC_AGS - 1u) / FS_AGC_AGS;
    /* 前の mount の置き場をそのまま使う分も空にする(所有者は、そのときの参加の数で決まっていた。段階 29.3c)。初めは全部ノード 0 が持つ */
    for (unsigned n = 0; sh->agc_ok < sh->agc_n; sh->agc_ok++, n++) {
        if (n >= 4u) return 1;
        const uint32_t c = sh->agc[sh->agc_ok];
        kmemset(g_fs_agt[c], 0, sizeof(g_fs_agt[c]));
        for (uint32_t i = 0; i < FS_AGC_AGS; i++) g_fs_ago[c][i] = 0;
    }
    for (unsigned n = 0; sh->agc_n < want; n++) {
        if (n >= 4u) return 1;
        uint32_t c = 0;
        smp_spin_lock(&s_agc_lock);
        for (uint32_t i = 1; i < FS_AGC_N; i++) {
            const uint32_t x = s_agc_rotor;
            s_agc_rotor = s_agc_rotor + 1u >= FS_AGC_N ? 1u : s_agc_rotor + 1u;
            if (s_agc_use[x]) continue;
            /* 印と一覧を同じロックの中で書く。表を空にするのは下(空にした数は agc_ok。途中で止まれば、上のループが空にする)*/
            s_agc_use[x] = 1;
            sh->agc[sh->agc_n] = (uint16_t)x;
            __atomic_store_n(&sh->agc_n, sh->agc_n + 1u, __ATOMIC_RELEASE);
            c = x;
            break;
        }
        smp_spin_unlock(&s_agc_lock);
        if (c == 0) {
            osal_log(OSAL_LOG_ERR, "fs: AG の表の置き場が足りない(FS %u の AG %u 個。全部の FS で %u 個まで)\n", sh->id, nag, (FS_AGC_N - 1u) * FS_AGC_AGS);
            return -VFS_ENOSPC;
        }
        kmemset(g_fs_agt[c], 0, sizeof(g_fs_agt[c]));
        for (uint32_t i = 0; i < FS_AGC_AGS; i++) g_fs_ago[c][i] = 0;
        __atomic_store_n(&sh->agc_ok, sh->agc_n, __ATOMIC_RELEASE);
    }
    return 0;
}
/* スーパーブロック・解放の記録・ノードの記録と、割り当て中の組(最低 4 枚と要約・記述子)*/
uint32_t fs_pin_est(void) { return 1u + FS_FI_BLOCKS + 1u + 12u; }

enum { NS_OFF = 0, NS_JOIN, NS_UP, NS_RECOVER, NS_LOST /* 引き継げなかった */ };
static const char *const s_nsname[] = { "off", "join", "up", "recover", "lost" };

static unsigned s_cfg_core[FS_NODES_MAX];
typedef struct { volatile uint64_t v; uint64_t pad[7]; } fs_hb_t;
static fs_hb_t s_hb[FS_NODES_MAX] __attribute__((aligned(64)));
static volatile uint32_t s_stop[FS_NODES_MAX];      /* 止める点 + 1(試験)*/
/* 古い操作を優先する(livelock を防ぐ): 各ノードがトークンを待っている一番古い操作の番号を出す。一番古いノードは、
 * 若いノードに求められても返さない(同じ組のトークンを取り合って両方が返し続けるのを断つ)。sh->prio・sh->tkt */
uint32_t g_fs_dead_ms = 500;
static uint64_t s_recoveries, s_rec_us_max;

/* ---- 送り手(段階 12。段階 29.5a でコアごとに)----
 * vfs_submit を呼んだコアの送り手が、操作をノードへ送り、完了を受けて、呼んだコアで done を呼ぶ。番号 = コアの番号で、書くのはそのコアだけ。
 * プロトコルのコア(1 つだけの仕事を受け持つコア。s_role)では、ほかにジョブ fs-role が、ディレクトリの門と口・運用の操作の完了・止まった
 * コアの操作の引き取りを行う。プロトコルのコアが止まったら、このジョブだけを別のコアへ移す(段階 29.6c)。
 *
 * 止まったコアの操作(段階 29.6c): 出した操作は、答えるまで表 tab に載せておく。コアが止まったら、列(pend・infl)は途中で切れているかもしれない
 * ので見ずに、ノードが受けた分を全部終えるのを待ってから、プロトコルのコアが表を順に見て引き取る(adopt_step): ノードが終えたもの(p.fin)は
 * done を呼び、ほかは自分の操作として出し直す。元へ戻された単位の中で出したものは、出さなかったことにする */
typedef struct {
    vfs_op_t *pend_h, *pend_t;   /* まだ送っていない */
    vfs_op_t *infl;              /* ノードへ送った(送った先は p.fnode)*/
    volatile uint32_t n;         /* 上の 2 つの数。unmount の側が読む */
} fs_sndq_t;
typedef struct {
    volatile int      drain;     /* SD_*: コアが止まった。古い操作の完了の知らせを捨てる */
    vfs_op_t *volatile *tab;     /* 出していて答えていない操作(FS_REG 個)*/
    uint16_t         *fr;        /* 表の空いている番号 */
    uint32_t          nfree;
    vfs_op_t *volatile cur;      /* done を呼んでいる操作と、呼ぶ前の単位の番号(途中で止まれば、もう一度呼ぶかを決める)*/
    uint32_t          cur_seq;
    uint32_t          nkick;     /* 区間を出たら送る FS */
    fs_sh_t          *kick[4];
    uint32_t          apos, aleft;   /* 引き取り: 次に見る番号と、載せ直しを待つ操作があったか */
    uint64_t          reg_full, taken, taken_again;
    job_t            *job;
    uint32_t          seen_eg;
    uint64_t          live;      /* 答えていない操作の数(0 なら輪を見ない)*/
    uint64_t          pendw[(FS_SHS + 63u) / 64u];             /* 待っている操作のある FS(段階 17.1c)*/
    uint64_t          gate_waits, full, lane_held, lane_back, resubmits, answered, routed[FS_NODES_MAX];
    volatile uint64_t ep_ch[(FS_SHS + 63u) / 64u] __attribute__((aligned(64)));   /* epoch の変わった FS(段階 17.1e)。立てるのはどのコアからでも */
    fs_sndq_t         q[FS_SHS] __attribute__((aligned(64)));
} __attribute__((aligned(64))) fs_snd_t;
static fs_snd_t *s_snd;          /* g_fs_sz.cores 個 */
static volatile unsigned s_role;  /* プロトコルのコア */
static job_t *s_role_job;
static uint32_t *s_snd_seen;     /* [送り手][FS][ノード]: 見終えた epoch */
enum { SD_RUN = 0, SD_DRAIN /* 流し切りと引き取りを待つ */, SD_TAKEN /* 引き取り終えた(コアが戻れば動き出す)*/ };
#define FS_REG 4096u
#define REG_NONE 0xFFFFu
static volatile int s_discard;   /* プロトコルを像へ戻す: 操作を引き取らずに捨てる(core0.c)*/
#define NSND g_fs_sz.cores
#define SND_EACH(d) for (fs_snd_t *d = s_snd, *d##_e = s_snd + NSND; d < d##_e; d++)
static inline uint32_t snd_id(const fs_snd_t *d) { return (uint32_t)(d - s_snd); }
static inline uint32_t *snd_seen(const fs_snd_t *d, const fs_sh_t *sh) { return &s_snd_seen[((size_t)snd_id(d) * FS_SHS + sh->id) * g_fs_sz.nodes]; }
static inline fs_sndq_t *snd_q(fs_snd_t *d, const fs_sh_t *sh) { return &d->q[sh->id]; }

/* ---- 知らせの輪(書く側 1・読む側 1)。端点 0.. = ノード、EP_SND(s) = 送り手 s。送り手どうしの輪は無い ---- */
enum { M_TOKREQ = 1, M_FREE, M_ACK, M_OP, M_DONE, M_HOOK, M_BACK /* 受け持ちでないので返す(段階 29.3b)*/ };
#define MSG(sh, t, a, b, c, d) { (uint8_t)(t), (sh)->gen, (uint16_t)(sh)->id, (a), (b), (c), (d) }
#define RING_N g_fs_sz.ring
#define EP_SND(s) (g_fs_sz.nodes + (s))
typedef struct {
    volatile uint32_t w __attribute__((aligned(64)));
    volatile uint32_t r __attribute__((aligned(64)));
    fs_msg_t m[] __attribute__((aligned(64)));   /* RING_N 個 */
} fs_ring_t;
static uint8_t *s_ring;   /* ノード×ノード、送り手×ノード、ノード×送り手 の順 */
static inline size_t ring_bytes(uint32_t depth) { return sizeof(fs_ring_t) + (size_t)depth * sizeof(fs_msg_t); }
static inline fs_ring_t *ring_at(uint32_t src, uint32_t dst)
{
    const size_t n = g_fs_sz.nodes;
    const size_t i = dst < n ? (size_t)src * n + dst : (n + NSND) * n + (size_t)src * NSND + (dst - n);
    return (fs_ring_t *)(void *)(s_ring + i * ring_bytes(RING_N));
}

/* ---- 起動時の切り分け(段階 29.2)---- */
fs_sizes_t g_fs_sz;
static uint32_t pow2_down(uint32_t v) { uint32_t p = 1; while (p * 2u <= v) p *= 2u; return p; }
void fs_sizes(fs_sizes_t *z, unsigned cores, unsigned nodes, unsigned share)
{
    kmemset(z, 0, sizeof(*z));
    z->cores = cores;
    z->nodes = nodes;
    z->slots = cmem_share(8u * FS_IO_SLOTS_MAX, share, FS_IO_SLOTS_MAX / 4u, FS_IO_SLOTS_MAX);
    z->ios = cmem_share(8u * FS_IOS_MAX, share, FS_IOS_MAX / 4u, FS_IOS_MAX);
    z->jbufs = cmem_share(8u * FS_JBUFS_MAX, share, FS_JBUFS_MAX / 4u, FS_JBUFS_MAX);
    z->bfr = cmem_share(8u * FS_BFR_MAX, share, FS_BFR_MAX / 4u, FS_BFR_MAX);
    z->ring = pow2_down(cmem_share(8u * 1024u, share, 128u, 1024u));
    const uint32_t ig = cmem_share(8u << 15, share, 1u << 13, 1u << 15);
    while ((2u << z->ig_bits) <= ig) z->ig_bits++;
}
static void reg_reset(fs_snd_t *d)
{
    for (uint32_t i = 0; i < FS_REG; i++) { d->tab[i] = NULL; d->fr[i] = (uint16_t)(FS_REG - 1u - i); }
    d->nfree = FS_REG;
}
void fs_cmem(cmem_t *m)
{
    const unsigned k = m->nnodes;
    fs_sizes_t z;
    fs_sizes(&z, m->ncores, k, m->nshare ? m->nshare : k);
    if (m->base) g_fs_sz = z;
    const size_t nx = (size_t)FS_SHS * (k - 1u) < FS_NX_POOL ? (size_t)FS_SHS * (k - 1u) : FS_NX_POOL;
    if (m->base) s_nx_n = (uint32_t)nx;
    CMEM(m, s_fs_nx, nx, "FS: ノードごとの状態");
    CMEM(m, g_fs_core, k, "FS: ノードごとの組");
    fs_io_t *io = NULL;
    CMEM(m, io, (size_t)k * z.ios, "FS: I/O の管理表");
    if (io != NULL) for (unsigned i = 0; i < k; i++) g_fs_core[i].ios = io + (size_t)i * z.ios;
    CMEM(m, s_ring, (size_t)(k + 2u * m->ncores) * k * ring_bytes(z.ring), "FS: ノードと送り手の間の輪");
    CMEM(m, s_snd, m->ncores, "FS: コアごとの送り手");
    CMEM(m, s_snd_seen, (size_t)m->ncores * FS_SHS * k, "FS: 送り手が見終えた引き継ぎ");
    vfs_op_t *volatile *tab = NULL;
    uint16_t *fr = NULL;
    CMEM(m, tab, (size_t)m->ncores * FS_REG, "FS: 出している操作の表");
    CMEM(m, fr, (size_t)m->ncores * FS_REG, "FS: 出している操作の表の空き");
    if (m->base) for (unsigned c = 0; c < m->ncores; c++) {
        s_snd[c].tab = tab + (size_t)c * FS_REG;
        s_snd[c].fr = fr + (size_t)c * FS_REG;
        reg_reset(&s_snd[c]);
    }
    fs_alloc_cmem(m, &z);
    fs_ops_cmem(m, &z);
}

static int ring_push(unsigned src, unsigned dst, const fs_msg_t *m)
{
    fs_ring_t *r = ring_at(src, dst);
    const uint32_t w = r->w;
    if (w - __atomic_load_n(&r->r, __ATOMIC_ACQUIRE) >= RING_N) return -1;
    r->m[w % RING_N] = *m;
    __atomic_store_n(&r->w, w + 1u, __ATOMIC_RELEASE);
    return 0;
}

static int ring_pop(unsigned src, unsigned dst, fs_msg_t *m)
{
    fs_ring_t *r = ring_at(src, dst);
    const uint32_t rd = r->r;
    if (__atomic_load_n(&r->w, __ATOMIC_ACQUIRE) == rd) return 0;
    *m = r->m[rd % RING_N];
    __atomic_store_n(&r->r, rd + 1u, __ATOMIC_RELEASE);
    return 1;
}

/* FS の中のノード dst へ(輪はコアごと)*/
static inline int nd_push(const fs_t *fs, uint32_t dst, const fs_msg_t *m) { return ring_push(fs->cn, fs_node_cn(fs->sh, dst), m); }

static void ring_discard(unsigned src, unsigned dst)
{
    fs_ring_t *r = ring_at(src, dst);
    __atomic_store_n(&r->r, __atomic_load_n(&r->w, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
}

/* ---- 眠っている FS を起こす(段階 17.1c)----
 * ノードのジョブは用事のある FS だけを進める。ほかのノードが見に来る共有の状態を変えたら、その FS を起こす。知らせは輪を読んだ所で
 * 起こす。起こし忘れても、FS_IDLE_US ごとに全部の FS を 1 回進めるので止まらない(遅れるだけ)*/
void fs_kick(fs_t *fs)
{
    if (fs->use == NULL) return;
    const uint32_t x = (uint32_t)(fs->use - fs->cr->use);
    __atomic_fetch_or(&fs->cr->wake[x / 64u], 1ull << (x & 63u), __ATOMIC_ACQ_REL);
}
void fs_kick_all(fs_sh_t *sh) { for (uint32_t k = 0, n = sh->nn; k < n; k++) fs_kick(sh->fsn[k]); }

/* ---- 設定と問い合わせ ---- */
/* sh のほかに、mount している・途中の本体の FS がある(NULL = どれか 1 つでも)*/
int fs_node_others(const fs_sh_t *me)
{
    fs_sh_init();   /* ノードの数の設定は ufs_init より先に来る */
    FS_SH_EACH(sh) {
        if (sh == me) continue;
        if (sh->fsn[0]->mounted || (sh->fsn[0]->in_use && sh->fsn[0]->nops) || sh->boot[0].busy) return 1;
        for (uint32_t k = 1; k < g_fs_sz.nodes; k++) if (__atomic_load_n(&sh->fsn[k]->jon, __ATOMIC_ACQUIRE) || sh->boot[k].busy) return 1;
    }
    return 0;
}
uint32_t fs_node_count(void) { return s_nn; }
uint32_t fs_node_cfg_count(void) { return s_cfg_n; }
fs_t *fs_node_fs(fs_sh_t *sh, uint32_t k) { return sh->fsn[k]; }
int fs_node_up(fs_sh_t *sh, uint32_t k) { return k < sh->nn && sh->state[k] == NS_UP; }
uint32_t fs_node_epoch(fs_sh_t *sh, uint32_t k) { return k < FS_NODES_MAX ? __atomic_load_n(&sh->epoch[k], __ATOMIC_ACQUIRE) : 0u; }
/* ---- ノード(コア)の見張り(段階 17.1d)----
 * 前は FS ごとに心拍を見て、FS ごとに引き継いでいた。資源の組・知らせの輪はノードに 1 組なので、止まったら載っていた全部の FS を
 * 1 度に引き継ぐ。見張るのは、動いている一番若いノード(リーダ)*/
enum { ND_OK = 0, ND_DOWN, ND_RECOVER };
static struct { volatile uint32_t st; volatile uint32_t by; uint64_t seen, t0, detect_t; uint32_t left, n; } __attribute__((aligned(64))) s_nd[FS_NODES_MAX];
#define REC_NONE 0xFFFFFFFFu
static inline unsigned node_home(uint32_t k) { return k == 0u ? 0u : s_cfg_core[k]; }   /* 組の元のコア */
static smp_spinlock_t s_part_lock;   /* 参加を始めるのと、コアの引き継ぎを始めるのを分ける(段階 29.3c)*/
static struct { uint32_t node, by; int st; uint32_t pos; uint64_t t_watch; uint32_t watch_by; } s_rec = { .node = REC_NONE, .watch_by = REC_NONE };
static volatile uint64_t s_dead_cores;   /* 止まって引き継いだコア(戻ったら外す)*/

/* 資源の組 k(コアの番号)を動かすコア: 載っている FS があれば同じコア。無ければ設定のコア(止まっていれば、ノード 0 か送り手のコア)*/
unsigned fs_node_place(uint32_t k, unsigned dflt)
{
    if (fs_core_active(&g_fs_core[k])) return g_fs_core[k].core;
    const unsigned c = k ? s_cfg_core[k] : dflt;
    if (!(s_dead_cores >> (c & 63u) & 1u)) return c;
    return k && fs_core_active(&g_fs_core[0]) ? g_fs_core[0].core : s_role;
}
int fs_node_gone(fs_sh_t *sh, uint32_t k)
{
    const uint32_t st = __atomic_load_n(&sh->state[k], __ATOMIC_ACQUIRE);
    return s_nd[fs_node_cn(sh, k)].st == ND_OK && (st == NS_OFF || st == NS_LOST) && !__atomic_load_n(&sh->fsn[k]->jon, __ATOMIC_ACQUIRE) && !sh->boot[k].busy;
}
int fs_node_settled(fs_sh_t *sh)
{
    for (uint32_t k = 0; k < sh->nn; k++) {
        const uint32_t st = __atomic_load_n(&sh->state[k], __ATOMIC_ACQUIRE);
        if (s_nd[fs_node_cn(sh, k)].st != ND_OK || st == NS_JOIN || st == NS_RECOVER) return 0;
    }
    return 1;
}

/* トークンをやり取りするノード(動いている・参加の途中・引き継ぎの途中)*/
static inline int tok_live(fs_sh_t *sh, uint32_t k) { const uint32_t st = sh->state[k]; return st == NS_UP || st == NS_JOIN || st == NS_RECOVER; }
unsigned fs_node_sub_core(void) { return s_role; }

int fs_node_config(uint32_t n, const unsigned *cores)
{
    if (fs_node_others(NULL)) return -VFS_EBUSY;
    if (n == 0 || n > g_fs_sz.nodes) return -VFS_EINVAL;
    for (uint32_t k = 1; k < n; k++) if (cores[k] == 0 || cores[k] >= g_fs_sz.cores) return -VFS_EINVAL;
    s_cfg_n = n;
    for (uint32_t k = 0; k < n; k++) s_cfg_core[k] = k ? cores[k] : 0u;
    return 0;
}

unsigned fs_node_cfg_core(uint32_t k) { return k < FS_NODES_MAX ? s_cfg_core[k] : 0u; }

/* 送り先: inode の番号のレーンを受け持つノード(表 sh->lane。段階 29.3b)。レーンごとに木が分かれているので、葉をほかのノードと
 * 分け合わない。レーンの外の番号(客のハンドル)はどこへ送ってもよい: 受けたノードが断る */
static inline uint32_t lane_w(const fs_sh_t *sh, uint32_t lane) { return lane >= sh->nlanes ? 0u : __atomic_load_n(&sh->lane[lane], __ATOMIC_ACQUIRE); }
uint32_t fs_route_lane(const fs_sh_t *sh, uint32_t lane) { return lane_w(sh, lane) & 0xFFu; }
uint32_t fs_route_ino(const fs_sh_t *sh, uint64_t ino)
{
    return fs_route_lane(sh, fs_ino_lane(ino));
}

/* ---- stamp(写しの頭の gen。全部のノードで通し)---- */
uint64_t fs_stamp_next(fs_sh_t *sh) { return __atomic_add_fetch(&sh->stamp, 1u, __ATOMIC_ACQ_REL); }
/* 試験: 起動し直した直後の値に戻す(mount していないときだけ。fscrash の使い回しの試験、U11)*/
void fs_stamp_test_reset(fs_sh_t *sh) { __atomic_store_n(&sh->stamp, 2u, __ATOMIC_RELEASE); }
uint64_t fs_stamp_now(fs_sh_t *sh) { return __atomic_load_n(&sh->stamp, __ATOMIC_ACQUIRE); }
void fs_stamp_raise(fs_sh_t *sh, uint64_t v)
{
    uint64_t c = __atomic_load_n(&sh->stamp, __ATOMIC_ACQUIRE);
    while (c < v && !__atomic_compare_exchange_n(&sh->stamp, &c, v, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
}

/* ---- 周回(解放したメタデータの使い回し)----
 * 全部のノード(止まったものも)が、周回が始まった後に checkpoint をする(止まったノードは引き継ぎの再生の後)と 1 つ進む。
 * 周回 r の間に解放したものは r + 2 から使える */
uint64_t fs_node_round(fs_sh_t *sh) { return __atomic_load_n(&sh->round, __ATOMIC_ACQUIRE); }

static void round_try(fs_sh_t *sh)
{
    /* 下りたノード(checkpoint を終え、ジャーナルは空)は待たない: 抜けるノードが 2 つ以上あると、先に下りたものの印を、周回を待って
     * 抜けられないノードが待ち続ける(段階 29.3c)*/
    uint64_t all = 0;
    for (uint32_t k = 0; k < sh->nn; k++) if (__atomic_load_n(&sh->state[k], __ATOMIC_ACQUIRE) != NS_OFF) all |= 1ull << k;
    uint64_t e = __atomic_load_n(&sh->round_mask, __ATOMIC_ACQUIRE);
    if ((e & all) == all && __atomic_compare_exchange_n(&sh->round_mask, &e, 0u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        __atomic_add_fetch(&sh->round, 1u, __ATOMIC_ACQ_REL);
}
static void round_mark(fs_sh_t *sh, uint32_t node)
{
    __atomic_or_fetch(&sh->round_mask, 1ull << node, __ATOMIC_ACQ_REL);
    round_try(sh);
}

void fs_node_ckpt_done(fs_t *fs) { round_mark(fs->sh, (uint32_t)fs->node); }
void fs_node_round_want(fs_sh_t *sh, uint64_t r)
{
    uint64_t c = __atomic_load_n(&sh->round_req, __ATOMIC_ACQUIRE);
    while (c < r && !__atomic_compare_exchange_n(&sh->round_req, &c, r, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
    if (c < r) fs_kick_all(sh);
}

/* ---- トークン(段階 29.3 から 1 枠 16 バイト)----
 * hold = 持つノードのビット。st = 書きの印(持つノードは 1 つだけ)・求め(ノードと種類。**一番古い 1 つだけ**)・世代。
 * - 求めの欄は、空・求めているノードが動いていない・自分のほうが古い ときだけ書き換える。書き換えられたノードは、自分の待ちの一覧
 *   (fs->want)から毎 step 見て登録し直すので、ほかにも待っているノードがいることを枠に残さなくてよい。
 * - 2 つの語は別々に読む。自分のビットを変えるのは自分だけで、自分が持つ間は書きの印もほかのノードには変えられないので、
 *   「自分が持っているか」は正しく分かる。ほかの判断は、読みがちぎれていれば CAS が失敗してやり直す */
#define TS_WR       1ull
#define TS_REQ(k, m) (((uint64_t)(m) << 1) | ((uint64_t)(k) << 8))
#define TS_REQ_MASK (0x6ull | (0xFFull << 8))
static inline int ts_mode(const fs_tok_t *w) { return (int)(w->st >> 1) & 3; }          /* 求めの種類(0 = 無い)*/
static inline uint32_t ts_node(const fs_tok_t *w) { return (uint32_t)(w->st >> 8) & 0xFFu; }
static inline fs_tok_t tload(const fs_sh_t *sh, uint32_t s)
{
    fs_tok_t w;
    w.hold = __atomic_load_n(&sh->tok[s].hold, __ATOMIC_ACQUIRE);
    w.st = __atomic_load_n(&sh->tok[s].st, __ATOMIC_ACQUIRE);
    return w;
}
__extension__ typedef unsigned __int128 __attribute__((may_alias)) fs_u128_t;
/* 16 バイトを 1 度に変える(x86 = CMPXCHG16B、ARM = CASP。__atomic の 16 バイトは libatomic を呼ぶので使わない)*/
static inline int tcas(fs_sh_t *sh, uint32_t s, fs_tok_t *exp, fs_tok_t nw)
{
    nw.st = (nw.st & 0xFFFFFFFFull) | ((exp->st & ~0xFFFFFFFFull) + (1ull << 32));
    const fs_u128_t e = ((fs_u128_t)exp->st << 64) | exp->hold, n = ((fs_u128_t)nw.st << 64) | nw.hold;
    const fs_u128_t o = __sync_val_compare_and_swap((fs_u128_t *)(void *)&sh->tok[s], e, n);
    if (o == e) return 1;
    exp->hold = (uint64_t)o;
    exp->st = (uint64_t)(o >> 64);
    return 0;
}
static inline int tok_have(const fs_tok_t *w, uint64_t me, int mode) { return (w->hold & me) != 0 && (mode != TK_W || (w->st & TS_WR)); }
/* 取るのにぶつかる持ち主 */
static inline uint64_t tok_conf(const fs_tok_t *w, uint64_t me, int mode) { return mode == TK_W || (w->st & TS_WR) ? w->hold & ~me : 0u; }

/* 番号の散らしで選ぶ(前は下 20 ビット。版 4 は AG の先頭が揃うので、大きいボリュームでは 2 つの枠に集まる)*/

/* トークンの要らないブロック: AG の記述子・ビットマップ・レーンの記録(持ち主だけが書く)、ジャーナル、解放の記録(ノードごと)*/
int fs_tok_blk_needed(fs_t *fs, uint64_t blk)
{
    const fs_sb_t *sb = &fs->sbc;
    if (!fs->multi) return 0;
    if (blk == 0) return 1;
    if (sb->ag_blocks == 0) return 0;   /* スーパーブロックを読む前(主が読めず、控えを読む)*/
    const uint32_t ag = (uint32_t)(blk / sb->ag_blocks);
    if (blk - (uint64_t)ag * sb->ag_blocks < fs_ag_head(sb, ag)) return 0;
    if (blk >= fs->fix_end) return 1;   /* ほとんどはここ(組が 64 あるので、毎回ジャーナルの場所と比べない)*/
    if (blk - sb->nrec_start < sb->nsets || blk - sb->fi_start < sb->nsets * FS_FI_BLOCKS || blk - sb->lown_start < sb->nlanes) return 0;
    for (uint32_t k = 0; k < sb->nsets; k++) if (blk - sb->jnl[k].start < sb->jnl[k].len) return 0;
    return 1;
}

/* 古さの順(番号の小さい方が古い。待っていないノードは一番若い。同じならノードの番号の小さい方)*/
static inline uint64_t prio_of(fs_sh_t *sh, uint32_t k)
{
    const uint64_t p = __atomic_load_n(&sh->prio[k], __ATOMIC_ACQUIRE);
    return p ? p : ~0ull;
}
static int older(fs_sh_t *sh, uint32_t a, uint32_t b)
{
    const uint64_t x = prio_of(sh, a), y = prio_of(sh, b);
    return x < y || (x == y && a < b);
}
/* 自分のほかに求めているノード(動いていないものは数えない)。-1 = 無い */
static inline int tok_req(fs_sh_t *sh, const fs_tok_t *w, uint32_t me)
{
    const uint32_t q = ts_node(w);
    return ts_mode(w) && q != me && tok_live(sh, q) ? (int)q : -1;
}

/* 自分が、この枠を求めているほかのノード(登録は一番古い 1 つ)より古い操作を待たせている(返さずに持ち続ける)*/
static int senior(const fs_t *fs, uint32_t slot)
{
    fs_sh_t *const sh = fs->sh;
    const uint64_t mine = __atomic_load_n(&sh->prio[fs->node], __ATOMIC_ACQUIRE);
    if (mine == 0 || fs->frozen) return 0;   /* 凍結中は操作が進まないので持ち続けない(thaw が SB を取れなくなった)*/
    /* トークンを待っていない(古い操作が別のこと = txn の空き・解放の記録の返事などを待っている)なら持ち続けない。前は持ち続け、
     * その待ちがほかのノードの進みに掛かっていると止まった(4 ノードのメタデータの測定の unlink で、ノード 0 の REAP が SB の枠を
     * 持ったまま待ち、ほかの全部のノードがその枠を待った)。求め直したときは一番古いので、ほかのノードが返す */
    /* 自分のメタデータの読みの完了を待っている間は持ち続ける(読みはほかのノードの進みに掛からず、必ず終わる)。前は手放していて、
     * 2 つのブロックを揃える操作(RENAME)どうしが、片方を読む間にもう片方を取られて取り直し続け、終わらなかった(2026-12-27)*/
    /* トークンを待つ間も同じ印を立てる(fs_tok_get)。待っていたトークンを同じノードの若い操作が受け取って読みを出すと、待ちの数は
     * 0 になり、古い操作は自分で読みを出していないので、読みの途中で手放していた(2026-12-28)*/
    if (fs->nwant == 0 && !fs->old_mrd) return 0;
    const fs_tok_t w = tload(sh, slot);
    const int q = tok_req(sh, &w, (uint32_t)fs->node);
    if (q < 0) return 1;
    const uint64_t p = __atomic_load_n(&sh->prio[q], __ATOMIC_ACQUIRE);
    /* 同じ番号(制御の操作は番号 1 を共有する)はノードの番号の小さい方を古いとする(older と同じ)。前は同じなら両方が持ち続けた */
    return !(p != 0 && (p < mine || (p == mine && q < fs->node)));
}

static int yielding(const fs_t *fs, uint32_t slot)
{
    for (uint32_t i = 0; i < fs->nyld; i++) if (fs->yld[i].slot == slot) return !senior(fs, slot);
    return 0;
}

/* 待っている一番古い操作の番号を出し直す(終わった操作の番号を外す)。ほかのノードに頼んだ作成を待っている操作は数えない: このノードが
 * トークンを持ち続けても進まず、頼まれた側がこのノードのトークンを待っていると、どちらも進まない。前は、同じノードにトークンを待つ操作が
 * 1 つも無くなったときに返して抜けていたが、若い操作が待ち続けると抜けられなかった(レーンを 30 us ごとに渡し続けて止まった。段階 29.3b)。
 * その操作と同じ名前を作ろうとして待っている操作も同じ(8 ノードから同じ名前を作り合って止まった。U23、段階 29.5a)*/
static void prio_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    uint64_t m = 0;
    unsigned n = 0;
    fs->old_mrd = 0;
    for (const vfs_op_t *op = fs->ops_head; op != NULL && n < 4096u; op = op->p.next, n++)
        if (op->p.tkt && op->p.wait != FS_W_MK && op->p.wait != FS_W_MKNM && (m == 0 || op->p.tkt < m)) { m = op->p.tkt; fs->old_mrd = op->p.mrd; }
    __atomic_store_n(&sh->prio[fs->node], m, __ATOMIC_RELEASE);
}

int fs_tok_held(fs_t *fs, uint32_t slot, int mode)
{
    const fs_tok_t w = tload(fs->sh, slot);
    return tok_have(&w, 1ull << fs->node, mode);
}

/* いま変えてよいか: 書きのトークンを持っていて、返している途中でもない(待たない・求めない。段階 16.5)*/
int fs_tok_steady(fs_t *fs, uint64_t blk)
{
    if (!fs->multi || !fs_tok_blk_needed(fs, blk)) return 1;
    const uint32_t slot = fs_tok_slot_blk(fs->sh, blk);
    return fs_tok_held(fs, slot, TK_W) && !(fs->nyld && yielding(fs, slot));
}

static void send_tokreq(fs_t *fs, uint64_t holders, uint32_t slot)
{
    fs_sh_t *const sh = fs->sh;
    for (uint64_t b = holders & ~(1ull << fs->node); b; b &= b - 1u) {
        const uint32_t k = (uint32_t)__builtin_ctzll(b);
        if (!tok_live(sh, k)) continue;
        const fs_msg_t m = MSG(sh, M_TOKREQ, slot, 0, 0, 0);
        if (nd_push(fs, k, &m) != 0) { __atomic_store_n(&sh->rescan[k], 1u, __ATOMIC_RELEASE); fs->ns.msg_full++; }
        else fs->ns.msgs_out++;
    }
}

uint32_t g_fs_tok_noreg;   /* 1 = 求めの欄を書き換えない(`fs toknoreg 1`。陰性対照)*/
/* 求めの欄に自分を登録し、持ち主へ知らせる。もう登録してあれば何もしない(知らせ直しは want_step)。ほかのノードの古い求めが
 * あれば登録しない: それが取れて欄が空いた後に、want_step が登録する */
static void want_reg(fs_t *fs, fs_want_t *e, uint64_t now)
{
    fs_sh_t *const sh = fs->sh;
    const uint32_t me = (uint32_t)fs->node;
    fs_tok_t w = tload(sh, e->slot);
    for (;;) {
        if (ts_mode(&w) && ts_node(&w) == me) { if (ts_mode(&w) >= (int)e->mode) return; }
        else {
            const int q = tok_req(sh, &w, me);
            if (q >= 0 && (g_fs_tok_noreg || !older(sh, me, (uint32_t)q))) return;
        }
        const fs_tok_t nw = { w.hold, (w.st & ~TS_REQ_MASK) | TS_REQ(me, e->mode) };
        if (tcas(sh, e->slot, &w, nw)) break;
    }
    e->t_sent = now;
    send_tokreq(fs, tok_conf(&w, 1ull << me, e->mode), e->slot);
}
/* 自分の求めを下ろす */
static void want_unreg(fs_t *fs, uint32_t slot)
{
    fs_tok_t w = tload(fs->sh, slot);
    while (ts_mode(&w) && ts_node(&w) == (uint32_t)fs->node) {
        const fs_tok_t nw = { w.hold, w.st & ~TS_REQ_MASK };
        if (tcas(fs->sh, slot, &w, nw)) return;
    }
}

/* 待ちの一覧に入れて登録する。一覧に無いものは登録しない(下ろす者のいない求めを枠に残さない)。一杯なら、ノードの中で一番古い操作
 * だけは、ほかの待ちを 1 つ追い出して入る(追い出された操作は、どれかの待ちが済んで起きたときに入り直す)*/
static void want_add(fs_t *fs, uint32_t slot, int mode, const vfs_op_t *op)
{
    const uint64_t now = timer_now();
    fs_want_t *w = NULL;
    for (uint32_t i = 0; i < fs->nwant; i++) if (fs->want[i].slot == slot) { w = &fs->want[i]; break; }
    if (w != NULL) {
        if (mode > w->mode) w->mode = (uint8_t)mode;
    } else {
        if (fs->nwant < FS_WANTS) w = &fs->want[fs->nwant++];
        else if (op != NULL && op->p.tkt && op->p.tkt == __atomic_load_n(&fs->sh->prio[fs->node], __ATOMIC_ACQUIRE)) {
            w = &fs->want[slot % FS_WANTS];
            want_unreg(fs, w->slot);
        } else return;
        w->slot = slot;
        w->mode = (uint8_t)mode;
        w->t_sent = now;
    }
    w->rsv[0] = 0;   /* まだ待っている */
    want_reg(fs, w, now);
}

/* op がこの inode の枠に当たる錠を持つ: その枠は錠が外れるまで返せない(yield_one)ので、返す途中でも op には使わせる。
 * 待たせると、錠を持つ op が自分の錠で返せない枠を待って止まる */
static int op_locks_slot(const fs_sh_t *sh, const vfs_op_t *op, uint32_t slot)
{
    if (op == NULL || !fs_tok_is_ino(sh, slot)) return 0;
    for (unsigned i = 0; i < op->p.nlocks; i++) if (fs_tok_slot_ino(sh, op->p.locks[i]) == slot) return 1;
    return 0;
}

/* 取った後の枠: 自分の求めが満たされていれば下ろす */
static inline fs_tok_t tok_taken(const fs_tok_t *w, uint32_t node, int mode)
{
    fs_tok_t n = { w->hold | 1ull << node, w->st };
    if (mode == TK_W) n.st |= TS_WR;
    if (ts_mode(w) && ts_node(w) == node && mode >= ts_mode(w)) n.st &= ~TS_REQ_MASK;
    return n;
}

int fs_tok_get(fs_t *fs, uint32_t slot, int mode, vfs_op_t *op)
{
    fs_sh_t *const sh = fs->sh;
    const uint64_t me = 1ull << fs->node;
    const int handle = op != NULL && op->p.handle;
    fs_tok_t w = tload(sh, slot);
    for (;;) {
        if (tok_have(&w, me, mode)) {
            /* 返している途中の枠は自分の操作にも使わせない(確定を待っている txn に入っている操作は通す)*/
            if (!handle && fs->nyld && yielding(fs, slot) && !op_locks_slot(fs->sh, op, slot)) { fs->ns.tok_waits++; return FS_MISS; }
            return 0;
        }
        /* ぶつかる求めがあれば、自分のほうが古いときだけ取る(若いノードが返してすぐ取り直し、古いノードの書きへの昇格を止め続けた
         * のを直した)*/
        const int q = tok_req(sh, &w, (uint32_t)fs->node);
        if (tok_conf(&w, me, mode) || (q >= 0 && (mode == TK_W || ts_mode(&w) == TK_W) && !older(sh, (uint32_t)fs->node, (uint32_t)q))) break;
        const int up = (w.hold & me) != 0;
        if (tcas(sh, slot, &w, tok_taken(&w, (uint32_t)fs->node, mode))) {
            fs->ns.tok_gets++;
            if (up) fs->ns.tok_upgrades++;
            return 0;
        }
    }
    /* 待つ: 求めを登録し、持っているノードへ知らせる */
    if (handle && ++fs->ns.tok_wait_handle <= 4u)
        osal_log(OSAL_LOG_ERR, "fs%d: 変える段でトークンが無い(枠 %u%s、%s、持つノード %llx%s)\n", fs->node, slot,
                 fs_tok_is_ino(fs->sh, slot) ? " inode" : "", mode == TK_W ? "書き" : "読み", (unsigned long long)w.hold, w.st & TS_WR ? " 書き" : "");
    if (op != NULL && op->p.tkt == 0) {
        /* 参加・引き継ぎの mount は一番古い扱い(ほかの全部の操作がそれを待つことになるため)*/
        const int ctl = op->type == VFS_OP_MOUNT_ || op->type == VFS_OP_UNMOUNT_ || op->type == VFS_OP_FREEZE_ ||
                        op->type == VFS_OP_THAW_;
        op->p.tkt = ctl ? 1u : __atomic_fetch_add(&sh->tkt, 1u, __ATOMIC_ACQ_REL);
        const uint64_t p = __atomic_load_n(&sh->prio[fs->node], __ATOMIC_ACQUIRE);
        if (p == 0 || op->p.tkt < p) __atomic_store_n(&sh->prio[fs->node], op->p.tkt, __ATOMIC_RELEASE);
    }
    want_add(fs, slot, mode, op);
    if (op != NULL) op->p.mrd = 1;
    fs->ns.tok_waits++;
    return FS_MISS;
}

/* 待たずに取る(取れなければ 0 を返す)。変える段で新しいブロックを使うときの最後の手 */
int fs_tok_try(fs_t *fs, uint32_t slot, int mode)
{
    const uint64_t me = 1ull << fs->node;
    fs_tok_t w = tload(fs->sh, slot);
    for (;;) {
        if (tok_have(&w, me, mode)) return 1;
        if (tok_conf(&w, me, mode)) return 0;
        if (tcas(fs->sh, slot, &w, tok_taken(&w, (uint32_t)fs->node, mode))) { fs->ns.tok_gets++; return 1; }
    }
}

/* 先読みのために読みで取る。誰かが求めている枠・返す途中の枠には手を出さない(返したそばから取り直すと、求めたノードが取れない。
 * fs_tok_try で先読みしたら、書きを待つ片付けが終わらなくなった)*/
int fs_tok_ahead(fs_t *fs, uint32_t slot)
{
    fs_sh_t *const sh = fs->sh;
    const uint64_t me = 1ull << fs->node;
    fs_tok_t w = tload(sh, slot);
    for (;;) {
        if (tok_req(sh, &w, (uint32_t)fs->node) >= 0 || (fs->nyld && yielding(fs, slot))) return 0;
        if (tok_have(&w, me, TK_R)) return 1;
        if (tok_conf(&w, me, TK_R)) return 0;
        if (tcas(sh, slot, &w, tok_taken(&w, (uint32_t)fs->node, TK_R))) { fs->ns.tok_gets++; return 1; }
    }
}

void fs_tok_check_dirty(fs_t *fs, uint32_t cb)
{
    const fs_cb_t *c = &fs->cbs[cb];
    if (!fs_tok_blk_needed(fs, c->blkno)) return;
    if (!fs_tok_held(fs, fs_tok_slot_blk(fs->sh, c->blkno), TK_W)) {
        fs->ns.tok_violations++;
        if (fs->ns.tok_violations <= 4u)
            osal_log(OSAL_LOG_ERR, "fs%d: 書きのトークンを持たずにブロック %llu を変えた(%s)\n", fs->node,
                     (unsigned long long)c->blkno, fs->cur_op_name ? fs->cur_op_name : "?");
    }
}

/* 求められた枠を返す候補に積む(target = TK_R なら読みに下げる、0 なら手放す)*/
static void yield_consider(fs_t *fs, uint32_t slot)
{
    fs_sh_t *const sh = fs->sh;
    const fs_tok_t w = tload(sh, slot);
    if (!(w.hold >> fs->node & 1u) || !ts_mode(&w) || ts_node(&w) == (uint32_t)fs->node) return;
    if (ts_mode(&w) != TK_W && !(w.st & TS_WR)) return;   /* 読みどうしは分け合う */
    const int target = ts_mode(&w) == TK_W ? 0 : TK_R;
    for (uint32_t i = 0; i < fs->nyld; i++) {
        if (fs->yld[i].slot != slot) continue;
        if (target < (int)fs->yld[i].io) fs->yld[i].io = (uint32_t)target;
        return;
    }
    if (fs->nyld < FS_YIELDS) {
        fs->yld[fs->nyld].slot = slot;
        fs->yld[fs->nyld].io = (uint32_t)target;
        fs->nyld++;
        if (fs->nyld == 1u) fs->t_yield0 = timer_now();
    } else {
        __atomic_store_n(&sh->rescan[fs->node], 1u, __ATOMIC_RELEASE);   /* 後で見直す */
        /* 一杯: 返すべき枠は、自分のほうが古くて返さない枠と入れ替えて載せる(外した枠は見直しで拾う)*/
        if (!senior(fs, slot)) for (uint32_t i = 0; i < fs->nyld; i++) {
            if (!senior(fs, fs->yld[i].slot)) continue;
            fs->yld[i].slot = slot;
            fs->yld[i].io = (uint32_t)target;
            break;
        }
    }
}

static int ino_locked(const fs_t *fs, uint32_t slot)
{
    if (!fs_tok_is_ino(fs->sh, slot)) return 0;
    for (unsigned i = 0; i < FS_LOCKS; i++)
        if (fs->locks[i].owner && fs_tok_slot_ino(fs->sh, fs->locks[i].ino) == slot) return 1;
    return 0;
}

/* 錠のある枠を、錠を持つ操作より古い操作のノードが求めている: 錠を持つ操作が txn を開いておらず始めの段に居れば、錠を外して
 * 始めからやり直させる(次の実行で錠を取り直すときは古い側が先にトークンを取る)。前は錠のある枠を返さず、錠を持つ若い操作が
 * 古い操作の持つ枠を待つと止まった(4 ノードのメタデータの測定の unlink で REAP と REMOVE)。txn をまたいで錠を持つ途中の操作は外さない */
static void lock_backoff(fs_t *fs, uint32_t slot)
{
    fs_sh_t *const sh = fs->sh;
    const fs_tok_t w = tload(sh, slot);
    const int q = tok_req(sh, &w, (uint32_t)fs->node);
    const uint64_t oldest = q < 0 ? 0u : __atomic_load_n(&sh->prio[q], __ATOMIC_ACQUIRE);
    if (oldest == 0 || !fs_tok_is_ino(fs->sh, slot)) return;
    for (unsigned i = 0; i < FS_LOCKS; i++) {
        vfs_op_t *o = fs->locks[i].owner;
        if (o == NULL || fs_tok_slot_ino(fs->sh, fs->locks[i].ino) != slot) continue;
        if (o->p.tkt != 0 && o->p.tkt <= oldest) continue;   /* 錠を持つ操作の方が古い */
        if (fs_file_backoff(fs, o)) { fs->ns.lock_backoffs++; fs->ns.wr_backoffs++; continue; }   /* 途中の WRITE・READ・切り詰め・穴あけ */
        if (o->p.handle != 0 || o->off != 0 || o->p.state != 0) continue;   /* 途中の操作は外さない */
        fs_unlock(fs, o);
        fs->ns.lock_backoffs++;
    }
}

/* 受けた解放の記録を当てるのに要る inode の錠を、このノードの操作が持っている。記録の枠の空きが足りないときは、その操作も空きを
 * 待っているかもしれず、空くのはほかのノードがこちらの記録を当てた後なので、外せる所に居れば外してやり直させる(段階 29.6b)*/
uint32_t g_fs_fi_oldlock;   /* 1 = 前の形(先にトークンを取り、錠を外させない。陰性対照 `fs fioldlock 1`)*/
void fs_fi_lock_backoff(fs_t *fs, uint64_t ino)
{
    if (fs_fi_room(fs, g_fs_fi_room) == 0) return;
    for (unsigned i = 0; i < FS_LOCKS; i++) {
        vfs_op_t *o = fs->locks[i].owner;
        if (o == NULL || fs->locks[i].ino != ino) continue;
        if (fs_file_backoff(fs, o)) { fs->ns.lock_backoffs++; fs->ns.fi_backoffs++; continue; }
        if (o->p.handle != 0 || o->off != 0 || o->p.state != 0) continue;   /* 途中の操作は外さない */
        fs_unlock(fs, o);
        fs->ns.lock_backoffs++;
        fs->ns.fi_backoffs++;
    }
}

/* 返せるまで進める。1 = 返した */
static int yield_one(fs_t *fs, uint32_t slot, int target)
{
    fs_sh_t *const sh = fs->sh;
    if (ino_locked(fs, slot)) {
        lock_backoff(fs, slot);
        if (ino_locked(fs, slot)) return 0;
    }
    if (senior(fs, slot)) { fs->ns.yield_defer++; return 0; }   /* 古い操作が終わるまで持ち続ける */
    int busy = 0;
    uint32_t it[2] = { 0, 0 };
    for (int i; !fs_tok_is_ino(fs->sh, slot) && (i = fs_cb_slot_next(fs, slot, it)) >= 0;) {
        fs_cb_t *c = &fs->cbs[i];
        if (c->state == CB_READING) { busy = 1; continue; }
        if (c->txn || c->in_commit) { busy = 1; continue; }   /* 確定を待つ(handle が 0 になれば閉じる)*/
        if (c->yhome) { busy = 1; continue; }
        if (c->ckpt && c->state == CB_VALID) {
            fs_node_stop_point(fs, FS_SP_YIELD);
            if (fs_home_write(fs, (uint32_t)i, IO_YIELD_HOME) == 0) fs->ns.yield_homes++;
            busy = 1;
            continue;
        }
    }
    if (busy) return 0;
    if (target == 0) {
        it[0] = it[1] = 0;
        for (int i; !fs_tok_is_ino(fs->sh, slot) && (i = fs_cb_slot_next(fs, slot, it)) >= 0;) { fs_cb_drop(fs, (uint32_t)i); fs->ns.yield_drops++; }
    }
    const uint64_t me = 1ull << fs->node;
    fs_tok_t w = tload(sh, slot);
    while (w.hold & me) {   /* 自分が持つ間、書きの印は自分のもの */
        const fs_tok_t nw = { target == 0 ? w.hold & ~me : w.hold, w.st & ~TS_WR };
        if ((nw.hold == w.hold && nw.st == w.st) || tcas(sh, slot, &w, nw)) break;
    }
    fs->ns.yields++;
    return 1;
}

/* 1 回に 64 件まで、続きから順に回して見る。前は毎回先頭の 64 件だけを見ていて、そこが「自分のほうが古いので返さない」枠で埋まると、
 * 後ろの返すべき枠を 1 度も見ず、求めたノードと互いに待って止まった(段階 29.3b)*/
static void yield_step(fs_t *fs)
{
    uint32_t i = fs->yld_pos;
    for (uint32_t k = fs->nyld < 64u ? fs->nyld : 64u; k > 0u && fs->nyld > 0u; k--) {
        if (i >= fs->nyld) i = 0;
        if (yield_one(fs, fs->yld[i].slot, (int)fs->yld[i].io)) {
            fs->yld[i] = fs->yld[--fs->nyld];
            fs_wake(fs);
            continue;
        }
        i++;
    }
    fs->yld_pos = i;
    if (fs->nyld == 0 && fs->t_yield0) {
        const uint64_t u = get_us_from(fs->t_yield0);
        if (u > fs->ns.yield_max_us) fs->ns.yield_max_us = u;
        fs->t_yield0 = 0;
    }
}

/* 待っているトークン: 取れそうになったら起こす。求めの欄が空いた・若い求めに替わっていれば登録し直す。返事が無ければ知らせ直す */
static void want_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    const uint64_t me = 1ull << fs->node;
    const uint64_t now = timer_now();
    for (uint32_t i = 0; i < fs->nwant;) {
        fs_want_t *e = &fs->want[i];
        const fs_tok_t w = tload(sh, e->slot);
        const uint64_t conflict = tok_conf(&w, me, e->mode);
        if (tok_have(&w, me, e->mode)) {
            if (fs->old_mrd) fs_wake(fs);   /* 若い操作が受け取った: 待っていた一番古い操作を起こす(持ったまま眠らせない)*/
            want_unreg(fs, e->slot);
            fs->want[i] = fs->want[--fs->nwant];
            continue;
        }
        if (!conflict) {
            if (!e->rsv[0]) { e->rsv[0] = 1; e->t_sent = now; fs_wake(fs); }
            else if (ticks_to_us(now - e->t_sent) > 20000u) {
                /* 起こしたのに 20 ms 取りに来ない(操作が別の理由で終わった): 求めを下ろす */
                want_unreg(fs, e->slot);
                fs->want[i] = fs->want[--fs->nwant];
                continue;
            }
        }
        if (!ts_mode(&w) || ts_node(&w) != (uint32_t)fs->node || ts_mode(&w) < (int)e->mode) {
            const uint64_t t = e->t_sent;
            want_reg(fs, e, now);
            if (!conflict) e->t_sent = t;   /* 20 ms を数え続ける */
        } else if (conflict && ticks_to_us(now - e->t_sent) > 2000u) {
            e->t_sent = now;
            send_tokreq(fs, conflict, e->slot);
        }
        i++;
    }
}

/* 知らせが溢れた・引き継いだ: 表を少しずつ見て、持っていて求められている枠を返す。自分の古い求めの印も下ろす */
static void rescan_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    if (!fs->tok_rescan) {
        if (!__atomic_load_n(&sh->rescan[fs->node], __ATOMIC_ACQUIRE)) return;
        __atomic_store_n(&sh->rescan[fs->node], 0u, __ATOMIC_RELEASE);
        fs->tok_rescan = 1;
        fs->rescan_pos = 0;
    }
    const uint32_t ns = fs_tok_slots(sh), end = fs->rescan_pos + 8192u > ns ? ns : fs->rescan_pos + 8192u;
    for (uint32_t s = fs->rescan_pos; s < end; s++) {
        const fs_tok_t w = tload(sh, s);
        if (!ts_mode(&w)) continue;
        if (ts_node(&w) == (uint32_t)fs->node) {
            int mine = 0;
            for (uint32_t i = 0; i < fs->nwant; i++) if (fs->want[i].slot == s) { mine = 1; break; }
            if (!mine) want_unreg(fs, s);
        } else if (w.hold >> fs->node & 1u) yield_consider(fs, s);
    }
    fs->rescan_pos = end;
    if (end >= ns) fs->tok_rescan = 0;
}

/* ---- メタデータの予備(書きのトークンを先に取った自分の AG の空きブロック)---- */
int fs_pool_ready(fs_t *fs, uint32_t est)
{
    uint32_t need = est + 4u;
    if (need > FS_POOL) need = FS_POOL;
    uint32_t ok = 0;
    for (uint32_t i = 0; i < fs->npool; i++) {
        if (!fs->pool[i].ok) {
            const int r = fs_tok_get(fs, fs_tok_slot_blk(fs->sh, fs->pool[i].blk), TK_W, NULL);
            if (r == 0) fs->pool[i].ok = 1;
        }
        ok += fs->pool[i].ok;
    }
    while (fs->npool < need) {
        uint64_t b;
        if (fs_alloc_reserve(fs, &b) != 0) break;   /* 空きが無い: 使うときに ENOSPC */
        fs->pool[fs->npool].blk = b;
        fs->pool[fs->npool].ok = fs_tok_get(fs, fs_tok_slot_blk(fs->sh, b), TK_W, NULL) == 0;
        ok += fs->pool[fs->npool].ok;
        fs->npool++;
        fs->ns.pool_fills++;
    }
    return ok >= need || ok == fs->npool ? 0 : FS_MISS;
}

/* 予備から 1 つ取る(書きのトークンをまだ持っているもの)。-1 = 無い */
int fs_pool_take(fs_t *fs, uint64_t *blk)
{
    for (uint32_t i = 0; i < fs->npool; i++) {
        if (!fs->pool[i].ok) continue;
        if (!fs_tok_held(fs, fs_tok_slot_blk(fs->sh, fs->pool[i].blk), TK_W)) { fs->pool[i].ok = 0; continue; }
        *blk = fs->pool[i].blk;
        fs->pool[i] = fs->pool[--fs->npool];
        return 0;
    }
    return -1;
}

/* ---- 解放の記録 ---- */
static inline fs_fiblk_t *fi_blk(fs_t *fs, uint32_t b) { return (fs_fiblk_t *)(void *)fs_bdata(fs, fs->fi_cb[b]); }
#define FI_SLOTS (FS_FI_BLOCKS * (uint32_t)FS_FI_PER_BLOCK)

static uint32_t fi_used(const fs_t *fs) { return fs->nfiq_out; }

uint32_t g_fs_fi_room = FS_FI_ROOM;
int fs_fi_room(fs_t *fs, uint32_t n)
{
    if (!fs->fi_loaded) return 0;
    return FI_SLOTS - fi_used(fs) >= n ? 0 : FS_MISS;
}

typedef char fi_bits_fit[(FI_SLOTS <= 16u * 64u) ? 1 : -1];
static inline int fi_slot_busy(const fs_t *fs, uint32_t pos) { return (int)((fs->fi_slot_bits[pos >> 6] >> (pos & 63u)) & 1u); }
static inline void fi_slot_set(fs_t *fs, uint32_t pos, int v)
{
    if (v) fs->fi_slot_bits[pos >> 6] |= 1ull << (pos & 63u);
    else fs->fi_slot_bits[pos >> 6] &= ~(1ull << (pos & 63u));
}

/* 変える段: ほかのノードの AG のブロックの解放を自分の記録に書く(同じ txn)*/
int fs_fi_add(fs_t *fs, uint64_t pblk, uint32_t len, int meta, uint32_t owner)
{
    if (!fs->fi_loaded || fs->nfiq_out >= FS_FIQ) return -1;
    for (uint32_t pos = fs->fi_rotor, k = 0; k < FI_SLOTS; k++, pos = (pos + 1u) % FI_SLOTS) {
        if (fi_slot_busy(fs, pos)) continue;
        const uint32_t b = pos / (uint32_t)FS_FI_PER_BLOCK, s = pos % (uint32_t)FS_FI_PER_BLOCK;
        fs_dirty(fs, fs->fi_cb[b]);
        fs_fiblk_t *fb = fi_blk(fs, b);
        const uint64_t seq = fs->fi_next[owner]++;
        fb->e[s].pblk = pblk;
        fb->e[s].len = len;
        fb->e[s].meta = ((uint32_t)meta & 7u) | (fs_set_of(fs, owner) << 8);   /* ビット 0 = メタデータ、1〜2 = 種類 */
        fb->e[s].seq = seq;
        fb->next_seq[fs_set_of(fs, owner)] = fs->fi_next[owner];
        fs_fiq_t *q = &fs->fiq_out[fs->nfiq_out++];
        kmemset(q, 0, sizeof(*q));
        q->pblk = pblk;
        q->len = len;
        q->meta = (uint32_t)meta & 7u;
        q->seq = seq;
        q->src = (uint16_t)owner;   /* 出したもの: 持ち主 */
        q->txn = fs->tx[fs->run].seq;
        q->st = 0;                  /* 確定を待つ */
        q->pos = pos;
        fi_slot_set(fs, pos, 1);
        fs->fi_rotor = (pos + 1u) % FI_SLOTS;
        fs->ns.fi_out++;
        return 0;
    }
    return -1;
}

/* inode の記録(区切り 3): 名前の項目をつないだ / 外した印を、その inode を受け持つノードへ */
int fs_fi_add_ino(fs_t *fs, uint64_t ino, uint32_t kind, uint32_t owner)
{
    return fs_fi_add(fs, ino, 1u, (int)(kind << 1), owner);
}

void fs_fi_commit_done(fs_t *fs, uint64_t committed)
{
    for (uint32_t i = 0; i < fs->nfiq_out; i++)
        if (fs->fiq_out[i].st == 0 && fs->fiq_out[i].txn <= committed) fs->fiq_out[i].st = 1;   /* 送れる */
    for (uint32_t i = 0; i < fs->nfiq_in; i++)
        if (fs->fiq_in[i].st == 2 && fs->fiq_in[i].txn <= committed) fs->fiq_in[i].st = 3;      /* 返事を出せる */
}

static void fi_free_in(fs_t *fs, uint32_t src, uint64_t pblk, uint64_t seq, uint64_t d);
static void fi_ack_in(fs_t *fs, uint32_t owner, uint64_t seq);
/* 出したもの: 持ち主へ送る(番号の順。確定したものだけ)。送って 300 ms 返事が無ければ送り直す */
static void fi_send_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    const uint64_t now = timer_now();
    uint64_t blocked = 0, gone = 0;
    int self_done = 0;
    for (uint32_t i = 0; i < fs->nfiq_out; i++) {
        fs_fiq_t *q = &fs->fiq_out[i];
        const uint32_t o = q->src;
        if (blocked & (1ull << o)) continue;
        if (q->st == 0) { blocked |= 1ull << o; continue; }   /* 確定していないものより後ろは送らない */
        if (o == (uint32_t)fs->node) {   /* 自分宛て(版 4): 知らせを通さずに受ける */
            if (q->st == 1 && q->seq > fs->fi_applied[o]) { fi_free_in(fs, o, q->pblk, q->seq, (uint64_t)q->len | ((uint64_t)q->meta << 32)); q->st = 2; q->t_sent_t = now; }
            else if (q->st == 2 && ticks_to_us(now - q->t_sent_t) >= 300000u) q->st = 1;   /* 受けの一覧が一杯だった */
            else if (q->st == 1) self_done = 1;
            continue;
        }
        if (q->st == 2 && ticks_to_us(now - q->t_sent_t) < 300000u) continue;
        const uint32_t ost = __atomic_load_n(&sh->state[o], __ATOMIC_ACQUIRE);
        if (o >= sh->nn || ost != NS_UP) {
            /* 抜けたノード宛て(段階 29.3c): 抜ける前に全部を当てて返事をしてある。残っているのは、引き継ぎで読み直した当て済みのもの */
            if (ost == NS_OFF && (o >= sh->nn || !sh->unmounting) && !sh->shut) gone |= 1ull << o;
            blocked |= 1ull << o;
            continue;
        }
        const fs_msg_t m = MSG(sh, M_FREE, (uint32_t)fs->node, q->pblk, q->seq, (uint64_t)q->len | ((uint64_t)q->meta << 32));
        if (nd_push(fs, o, &m) != 0) { blocked |= 1ull << o; fs->ns.msg_full++; continue; }
        q->st = 2;
        q->t_sent_t = now;
        fs->ns.msgs_out++;
    }
    if (self_done) fi_ack_in(fs, (uint32_t)fs->node, fs->fi_applied[fs->node]);
    for (; gone; gone &= gone - 1u) fi_ack_in(fs, (uint32_t)__builtin_ctzll(gone), ~0ull);
}

static void fi_ack_in(fs_t *fs, uint32_t owner, uint64_t seq)
{
    for (uint32_t i = 0; i < fs->nfiq_out;) {
        fs_fiq_t *q = &fs->fiq_out[i];
        if (q->src == owner && q->seq <= seq && q->st != 0) {
            fi_slot_set(fs, q->pos, 0);
            fs->fiq_out[i] = fs->fiq_out[--fs->nfiq_out];   /* 枠を使い回せる(中身は残るが当て済み)*/
            fs->ns.fi_acks++;
            continue;
        }
        i++;
    }
    fs_wake(fs);
}

uint32_t g_fs_test_fiqdrop;   /* 試験: 1 = 受けの一覧が一杯なら、番号によらず捨てる(U24 の前の形、`fs fiqdrop 1`。陰性対照)*/
/* 受けの一覧が一杯: 当てる順番が一番遠いものと入れ替える(外したものは出した側が送り直す)。前は来たものを捨てていて、一覧が先の番号
 * ばかりで埋まると、次に当てる番号のものが入れず、当てるものが無いまま止まった(8 ノードの削除の後の unmount。U24)*/
static fs_fiq_t *fi_in_evict(fs_t *fs, uint32_t src, uint64_t seq)
{
    fs_fiq_t *far = NULL;
    uint64_t gap = seq - fs->fi_applied[src];
    if (g_fs_test_fiqdrop) return NULL;
    for (uint32_t i = 0; i < fs->nfiq_in; i++) {
        fs_fiq_t *q = &fs->fiq_in[i];
        if (q->st != 1 || q->seq <= fs->fi_applied[q->src]) continue;
        const uint64_t g = q->seq - fs->fi_applied[q->src];
        if (g > gap) { gap = g; far = q; }
    }
    return far;
}

/* 受けたもの: 当て済み(番号 <= 当てた最後)なら返事だけ。次の番号なら当てる候補 */
static void fi_free_in(fs_t *fs, uint32_t src, uint64_t pblk, uint64_t seq, uint64_t d)
{
    if (src >= g_fs_sz.nodes) return;
    if (seq <= fs->fi_applied[src]) {
        const fs_msg_t m = MSG(fs->sh, M_ACK, (uint32_t)fs->node, 0, fs->fi_applied[src], 0);
        if (nd_push(fs, src, &m) == 0) fs->ns.msgs_out++;
        return;
    }
    for (uint32_t i = 0; i < fs->nfiq_in; i++) if (fs->fiq_in[i].src == src && fs->fiq_in[i].seq == seq) return;
    fs_fiq_t *q = fs->nfiq_in < FS_FIQ ? &fs->fiq_in[fs->nfiq_in++] : fi_in_evict(fs, src, seq);
    if (q == NULL) return;   /* 送り直しを待つ */
    kmemset(q, 0, sizeof(*q));
    q->pblk = pblk;
    q->seq = seq;
    q->len = (uint32_t)d;
    q->meta = (uint32_t)(d >> 32) & 7u;
    q->src = (uint16_t)src;
    q->st = 1;   /* 当てるのを待つ */
    q->t_sent_t = timer_now();   /* 受けた時刻(試験の遅らせだけが見る)*/
    fs->ns.fi_in++;
}

static void fi_ack_step(fs_t *fs)
{
    for (uint32_t i = 0; i < fs->nfiq_in;) {
        fs_fiq_t *q = &fs->fiq_in[i];
        /* 当て済みの番号なのに当てるのを待っている: 引き継ぎの mount の途中に受け、その後で当てた番号を記述子から読んだ。
         * 当てた番号は確定しているので返事だけ出す(前は列に残って unmount が終わらなかった。区切り 3 の止める試験)*/
        if (q->st == 1 && q->seq <= fs->fi_applied[q->src]) q->st = 3;
        if (q->st == 3 && q->src == (uint32_t)fs->node) {
            fi_ack_in(fs, q->src, q->seq);
            fs->fiq_in[i] = fs->fiq_in[--fs->nfiq_in];
            continue;
        }
        if (q->st == 3) {
            const fs_msg_t m = MSG(fs->sh, M_ACK, (uint32_t)fs->node, 0, q->seq, 0);
            if (nd_push(fs, q->src, &m) != 0) { i++; continue; }
            fs->ns.msgs_out++;
            fs->fiq_in[i] = fs->fiq_in[--fs->nfiq_in];
            continue;
        }
        i++;
    }
}

uint32_t g_fs_old_u30, g_fs_old_u31;   /* 1 = 前の形(陰性対照 `fs oldu30 1`・`fs oldu31 1`)*/
#define FI_TKT (g_fs_old_u31 ? 1u : 2u)
/* 当てる操作(持ち主の内側の操作)。番号の順に、出したノードごとに次の番号のものだけ */
int fs_fi_apply_step(fs_t *fs, vfs_op_t *op)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < fs->nfiq_in; i++) if (fs->fiq_in[i].st == 1) n++;
    if (n == 0) { op->status = VFS_OK; return 1; }
    /* inode の記録(区切り 3): 番号の順で次に当てるものの inode を、txn の前に読んで錠とトークンを見る。当てるのはここで
     * 揃ったものだけ(変える段で読みやトークンを待たない)。揃わないものは飛ばし、当てられるものが 1 つも無ければ待つ */
    uint64_t prepped[32];
    uint32_t nprep = 0, nblk = 0;
    int any_ok = 0, any_wait = 0, any_poll = 0, any_lock = 0;
    op->p.tkt = FI_TKT;   /* mount の次に古い扱い(fi_apply_kick)*/
    for (uint32_t i = 0; i < fs->nfiq_in; i++) {
        const fs_fiq_t *q = &fs->fiq_in[i];
        if (q->st != 1) continue;
        if (FS_FI_KIND(q->meta) == FS_FI_K_BLK) {
            /* ブロックの解放: 空けるビットマップを先に読む(版 4)。次に当てるものより少し先の分も読みを出しておく */
            if (q->seq > fs->fi_applied[q->src] + 24u || nblk >= 48u) continue;
            nblk++;
            const int r = fs_free_prep(fs, q->pblk, q->len, op);
            if (q->seq != fs->fi_applied[q->src] + 1u) continue;
            if (r == 0) any_ok = 1; else if (r == FS_POLL) any_poll = 1; else any_wait = 1;
            continue;
        }
        if (q->seq != fs->fi_applied[q->src] + 1u) continue;
        if (nprep >= 32u) continue;
        const int pr = fs_fi_ino_prep(fs, op, q->pblk);
        if (pr == FS_FI_LOCKED) { any_lock = 1; continue; }
        if (pr != 0) { any_wait = 1; continue; }
        prepped[nprep++] = q->pblk;
        any_ok = 1;
    }
    if (!any_ok && any_poll) { op->p.wait = 0; return 0; }   /* 起こされない待ち: 次の step でまた */
    if (!any_ok && (any_wait || any_lock)) {
        /* 錠だけを待つ間は古い扱いにしない: このノードがトークンを持ち続けても進まない */
        if (!any_wait) op->p.tkt = 0;
        op->p.wait = 1;
        op->p.wait_gen = fs->event_gen;
        return 0;
    }
    /* 持ち主でなくなった AG のものは新しい持ち主へ回す(fs_free が自分の記録に書く)ので、記録の空きを先に見る */
    if (fs_fi_room(fs, FS_FI_ROOM1) != 0) { op->p.wait = 1; op->p.wait_gen = fs->event_gen; return 0; }
    const int r = fs_txn_begin(fs, op, 3u * (n < 32u ? n : 32u) + 8u);
    if (r == FS_MISS) { op->p.wait = 1; op->p.wait_gen = fs->event_gen; return 0; }
    if (r < 0) { op->status = -r; return 1; }
    uint32_t done = 0;
    const uint64_t t0 = timer_now();
    for (int progress = 1; progress && done < 32u;) {
        progress = 0;
        for (uint32_t i = 0; i < fs->nfiq_in && done < 32u; i++) {
            if (done && ticks_to_us(timer_now() - t0) >= 15u) { progress = 0; break; }   /* 1 step を 50 us に収める(残りは次の txn)*/
            if (fs_fi_room(fs, FS_FI_ROOM1) != 0) { progress = 0; break; }   /* 当てる間に自分の枠が減った: ここまでを確定する */
            fs_fiq_t *q = &fs->fiq_in[i];
            if (q->st != 1 || q->seq != fs->fi_applied[q->src] + 1u) continue;
            if (FS_FI_KIND(q->meta) != FS_FI_K_BLK) {
                uint32_t pi = 0;
                while (pi < nprep && prepped[pi] != q->pblk) pi++;
                if (pi == nprep) continue;   /* 揃えていない: 次の txn */
                if (fs_fi_ino_apply(fs, op, q->pblk, FS_FI_KIND(q->meta)) == FS_MISS) continue;
                fs->ns.fi_ino++;
            } else {
                if (!fs_free_ok(fs, q->pblk, q->len)) continue;   /* 揃えていない: 次の txn */
                fs_txn_free(fs, q->pblk, q->len, (int)(q->meta & 1u));
            }
            fs_fi_hw_set(fs, q->src, q->seq);
            fs->fi_applied[q->src] = q->seq;
            q->st = 2;
            q->txn = fs->tx[fs->run].seq;
            done++;
            progress = 1;
        }
    }
    fs_txn_end(fs, op);
    op->status = VFS_OK;
    return 1;
}

static void fi_apply_done(vfs_op_t *op)
{
    fs_t *fs = (fs_t *)op->ctx;
    fs->fi_busy = 0;
    fs_wake(fs);
}

volatile uint32_t g_fs_test_filate_us;
static void fi_apply_kick(fs_t *fs)
{
    if (fs->fi_busy || !fs->mounted) return;
    int any = 0;
    for (uint32_t i = 0; i < fs->nfiq_in; i++)
        if (fs->fiq_in[i].st == 1 && fs->fiq_in[i].seq == fs->fi_applied[fs->fiq_in[i].src] + 1u) {
            if (g_fs_test_filate_us && get_us_from(fs->fiq_in[i].t_sent_t) < g_fs_test_filate_us) continue;
            any = 1;
            break;
        }
    if (!any) return;
    kmemset(&fs->fi_op, 0, sizeof(fs->fi_op));
    fs->fi_op.type = VFS_OP_FI_;
    fs->fi_op.done = fi_apply_done;
    fs->fi_op.ctx = fs;
    /* 解放の記録を当てるのは、ほかのノードの操作(記録の空きを待つ REAP など)を進める仕事なので一番古い扱い。前は番号 0
     * (待っていない = 一番若い)のままで、記録を出したノードが当てるのに要る枠を「自分が古い」と持ち続けて止まった。
     * ただし引き継ぎの mount(番号 1)よりは若い(U31、段階 29.6c): 前は同じ番号 1 で、番号の小さいノードが、止まったノードの持つ枠を
     * 待ちながら、その引き継ぎの mount に要る SB の枠を持ち続け、どちらも進まなかった */
    fs->fi_op.p.tkt = FI_TKT;
    fs->fi_busy = 1;
    fs_op_enqueue(fs, &fs->fi_op);
}

/* 1 ノード(版 4): 自分宛ての記録だけを進める */
void fs_fi_self_step(fs_t *fs)
{
    if (fs->nfiq_out == 0 && fs->nfiq_in == 0) return;
    fi_send_step(fs);
    fi_ack_step(fs);
    fi_apply_kick(fs);
}

/* mount(参加・引き継ぎ)の後: 自分の記録を読み込み、残っている項目を送り直す(持ち主が当て済みなら返事だけ来る)*/
/* 区切って進む(FS_POLL = 続きがある)。負荷の途中で止まったノードの記録は数百件あり、1 度に読んで並べると 50〜110 us かかった(段階 17.1d)*/
int fs_fi_load(fs_t *fs, vfs_op_t *op)
{
    int miss = 0;
    if (fs->fi_lpos >= FS_FI_BLOCKS) {
        /* 番号の順に並べる(送るのは番号の順)*/
        unsigned moves = 0;
        for (uint32_t i = fs->fi_lpos - FS_FI_BLOCKS + 1u; i < fs->nfiq_out; i++) {
            if (moves > 1000u) { fs->fi_lpos = i - 1u + FS_FI_BLOCKS; return FS_POLL; }
            const fs_fiq_t t = fs->fiq_out[i];
            uint32_t j = i;
            while (j > 0 && fs->fiq_out[j - 1u].seq > t.seq) { fs->fiq_out[j] = fs->fiq_out[j - 1u]; j--; }
            fs->fiq_out[j] = t;
            moves += i - j + 1u;
        }
        fs->fi_lpos = 0;
        fs->fi_loaded = 1;
        return 0;
    }
    for (uint32_t b = 0; b < FS_FI_BLOCKS; b++) {
        const uint64_t blk = fs->sbc.fi_start + (uint64_t)fs->set * FS_FI_BLOCKS + b;
        const int r = fs_bget(fs, blk, op);
        if (r == FS_MISS) { miss = 1; continue; }
        if (r < 0) return r;
        if (fs_bcheck(fs, fs_bdata(fs, (uint32_t)r), FS_MAGIC_FI, blk) != 0 && !fs->cbs[r].txn) return -VFS_EIO;
    }
    const uint64_t nb = fs->sbc.nrec_start + (uint64_t)fs->set;
    const int nr = fs_bget(fs, nb, op);
    if (nr == FS_MISS) miss = 1;
    else if (nr < 0 || (fs_bcheck(fs, fs_bdata(fs, (uint32_t)nr), FS_MAGIC_NREC, nb) != 0 && !fs->cbs[nr].txn)) return -VFS_EIO;
    if (miss) return FS_MISS;
    if (fs->fi_lpos == 0) {
        fs->cbs[nr].pinned = 1;
        fs->nrec_cb = (uint32_t)nr;
        for (uint32_t k = 0; k < FS_NODES_MAX; k++) fs->fi_applied[k] = ((const fs_nrec_t *)(const void *)fs_bdata(fs, (uint32_t)nr))->fi_hw[fs_set_of(fs, k)];
        fs->nfiq_out = 0;
        kmemset(fs->fi_slot_bits, 0, sizeof(fs->fi_slot_bits));
        for (uint32_t o = 0; o < FS_NODES_MAX; o++) fs->fi_next[o] = 1;
    }
    {
        const uint32_t b = fs->fi_lpos;
        const uint64_t blk = fs->sbc.fi_start + (uint64_t)fs->set * FS_FI_BLOCKS + b;
        const int r = fs_bget(fs, blk, op);
        fs->cbs[r].pinned = 1;
        fs->fi_cb[b] = (uint32_t)r;
        const fs_fiblk_t *fb = fi_blk(fs, b);
        for (uint32_t o = 0; o < FS_NODES_MAX; o++) { const uint64_t q = fb->next_seq[fs_set_of(fs, o)]; if (q > fs->fi_next[o]) fs->fi_next[o] = q; }
        for (uint32_t s = 0; s < FS_FI_PER_BLOCK; s++) {
            const fs_fient_t *e = &fb->e[s];
            if (e->len == 0 || fs->nfiq_out >= FS_FIQ) continue;
            const uint32_t owner = fs_node_of_set(fs, (e->meta >> 8) & 0xFFu);
            if (owner >= fs->sh->nn) continue;
            fs_fiq_t *q = &fs->fiq_out[fs->nfiq_out++];
            kmemset(q, 0, sizeof(*q));
            q->pblk = e->pblk;
            q->len = e->len;
            q->meta = e->meta & 7u;
            q->seq = e->seq;
            q->src = (uint16_t)owner;
            q->st = 1;
            q->pos = b * (uint32_t)FS_FI_PER_BLOCK + s;
            fi_slot_set(fs, q->pos, 1);
        }
    }
    fs->fi_lpos++;
    return FS_POLL;
}

/* ---- 止める点(試験)---- */
static struct { int on; uint64_t base; } s_stop_mg[FS_NODES_MAX];   /* FS_SP_F_MERGED: 仕掛けた後に併合した txn を待つ */
static int stop_merged(const fs_t *fs, int point)
{
    if (!s_stop_mg[fs->cn].on) return 1;
    if (fs->st.bt_merges <= s_stop_mg[fs->cn].base) return 0;
    if (point == FS_SP_STEP || point == FS_SP_DIRTY) return fs->mg_seq == fs->tx[fs->run].seq;   /* 確定の前 */
    if (point == FS_SP_COPY) return fs->committing >= 0 && fs->mg_seq == fs->tx[fs->committing].seq;
    return fs->mg_seq <= fs->committed_seq;
}
int fs_node_stop_pending(uint32_t node) { return node < FS_NODES_MAX && __atomic_load_n(&s_stop[node], __ATOMIC_ACQUIRE) != 0u; }
void fs_node_stop_point(fs_t *fs, int point)
{
    if (!fs->multi) return;
    const uint32_t s = __atomic_load_n(&s_stop[fs->cn], __ATOMIC_ACQUIRE);
    if (s == 0 || (s != (uint32_t)point + 1u && s != (uint32_t)FS_SP_ANY + 1u)) return;
    if (!stop_merged(fs, point)) return;
    __atomic_store_n(&s_stop[fs->cn], 0u, __ATOMIC_RELEASE);
    osal_log(OSAL_LOG_WARN, "fs%d: 試験: コア %u をここ(点 %d)で止める(併合 %llu 回、最後は txn %llu。走っている %llu、確定 %llu)\n", fs->node, fs->core, point,
             (unsigned long long)fs->st.bt_merges, (unsigned long long)fs->mg_seq, (unsigned long long)fs->tx[fs->run].seq, (unsigned long long)fs->committed_seq);
    for (;;) { __asm__ volatile("pause" ::: "memory"); }
}

/* まだ参加していないノードにも仕掛けられる(参加の途中で止める。段階 29.3c)*/
int fs_node_stop(fs_sh_t *sh, uint32_t node, int point)
{
    if (node >= s_nn || sh->state[node] == NS_LOST || sh->state[node] == NS_RECOVER) return -VFS_EINVAL;
    const uint32_t cn = fs_node_cn(sh, node);
    const int mg = (point & FS_SP_F_MERGED) != 0;
    point &= ~FS_SP_F_MERGED;
    if (cn == 0u || point < 0 || point >= FS_SP_N || (point && g_fs_core[cn].job && g_fs_core[cn].core == s_role)) return -VFS_EINVAL;   /* プロトコルのコアは止めない */
    s_stop_mg[cn].base = fs_node_fs(sh, node)->st.bt_merges;
    s_stop_mg[cn].on = mg;
    __atomic_store_n(&s_stop[cn], point == 0 ? 0u : (uint32_t)point + 1u, __ATOMIC_RELEASE);   /* 0 = 仕掛けを外す */
    return 0;
}

/* ---- 送り手へ返す(完了・受け持ちでない操作・ディレクトリが変わった知らせ)----
 * 輪が一杯なら自分の待ちに積み、待ちが空になるまで後のものも待ちへ。返す操作は op を送り手ごとの鎖につなぐので、溢れて失うことは無い。
 * 知らせ(送り手 0 だけに送る)は、後の完了より先に届くようにする。コアの止まった送り手には返さない(引き取るコアが p.fin を見る)が、
 * ディレクトリの変わった知らせは、プロトコルのコアが移っても届ける(段階 29.6c)*/
static void sub_complete(vfs_op_t *op);
static inline int snd_drain(uint32_t s) { return __atomic_load_n(&s_snd[s].drain, __ATOMIC_ACQUIRE) != SD_RUN; }
static inline int hook_drop(void) { return __atomic_load_n(&s_discard, __ATOMIC_ACQUIRE); }

static void op_return(uint32_t cn, fs_sh_t *sh, vfs_op_t *op, uint8_t type)
{
    const uint32_t s = op->p.snd;
    fs_core_t *const cr = &g_fs_core[cn];
    if (snd_drain(s)) return;
    if (type == M_DONE && cr->core == s) { sub_complete(op); return; }
    const fs_msg_t m = MSG(sh, type, 0, (uint64_t)(uintptr_t)op, 0, 0);
    if (!(cr->bq_w >> s & 1u) && (s != s_role || cr->nsubq == 0u) && ring_push(cn, EP_SND(s), &m) == 0) return;
    op->p.rtype = type;
    op->p.bnext = NULL;
    if (cr->bq_w >> s & 1u) cr->bq_t[s]->p.bnext = op; else cr->bq_h[s] = op;
    cr->bq_t[s] = op;
    cr->bq_w |= 1ull << s;
}

static void subq_flush(uint32_t cn)
{
    fs_core_t *cr = &g_fs_core[cn];
    if (cr->nsubq && hook_drop()) cr->nsubq = 0;
    while (cr->nsubq) {
        if (ring_push(cn, EP_SND(s_role), &cr->subq[cr->subq_h]) != 0) break;
        cr->subq_h = (cr->subq_h + 1u) % FS_SUBQ;
        cr->nsubq--;
    }
    for (uint64_t b = cr->bq_w; b; b &= b - 1u) {
        const uint32_t s = (uint32_t)__builtin_ctzll(b);
        if (s == s_role && cr->nsubq) continue;
        vfs_op_t *op = cr->bq_h[s];
        while (op != NULL && !snd_drain(s)) {
            vfs_op_t *const next = op->p.bnext;   /* 送った後は送り手のもの */
            fs_sh_t *const sh = (fs_sh_t *)op->p.sh;
            const fs_msg_t m = MSG(sh, op->p.rtype, 0, (uint64_t)(uintptr_t)op, 0, 0);
            if (ring_push(cn, EP_SND(s), &m) != 0) break;
            op = next;
        }
        cr->bq_h[s] = op;
        if (op == NULL || snd_drain(s)) cr->bq_w &= ~(1ull << s);
    }
}

void fs_node_op_done(fs_t *fs, vfs_op_t *op)
{
    fs_core_t *const cr = fs->cr;
    const uint32_t s = op->p.snd;
    if (op->p.lane1) { fs->lane_ops[op->p.lane1 - 1u]--; op->p.lane1 = 0; }   /* 渡すレーンの操作が終わるのを待つため(段階 29.3b)*/
    __atomic_store_n(&op->p.fin, 1, __ATOMIC_RELEASE);
    fs->ns.msgs_out++;
    op_return(fs->cn, fs->sh, op, M_DONE);
    __atomic_store_n(&cr->sdone[s], cr->sdone[s] + 1u, __ATOMIC_RELEASE);   /* この後 op に触らない(流し切りの判定)*/
}

void fs_node_hook(fs_t *fs, uint64_t fsid, uint64_t ino, uint32_t origin)
{
    fs_core_t *const cr = fs->cr;
    if (hook_drop()) return;
    const uint32_t s = s_role;
    if (fs->core == s) { fs_ops_dir_hook(fsid, ino, origin); return; }
    const fs_msg_t m = MSG(fs->sh, M_HOOK, origin, fsid, ino, 0);
    if (cr->nsubq == 0u && !(cr->bq_w >> s & 1u) && ring_push(fs->cn, EP_SND(s), &m) == 0) { fs->ns.msgs_out++; return; }
    if (cr->nsubq >= FS_SUBQ) { fs->ns.msg_full++; return; }
    cr->subq[(cr->subq_h + cr->nsubq) % FS_SUBQ] = m;
    cr->nsubq++;
}

/* ---- 知らせを読んで FS へ配る(ノードのジョブの頭で 1 回。段階 17.1c)----
 * 輪はノードごとに 1 組で、全部の FS の知らせが混ざる。前の mount の知らせ(世代が違う)は捨てる。再生が済んでいない FS の知らせも
 * 捨てる: トークンの求めは 2 ms、解放の記録は 300 ms で送り直され、頼まれた作成は引き継ぎが終わると頼み直される */
/* 操作を進める FS(スナップショットに宛てたものは、ノード 0 の組に載っているスナップショット)*/
static inline fs_t *op_fs(fs_sh_t *sh, uint32_t n, const vfs_op_t *op) { return op->p.snap ? &g_fs[FS_SHS + op->p.snap - 1u] : sh->fsn[n]; }

/* 送り手から受けた操作のレーンを数える。0 = 受けた、1 = 受け持ちでない・渡す途中なので送り手へ返す */
static int lane_take(fs_t *fs, vfs_op_t *op)
{
    const uint32_t l = fs_ino_lane(op->fh.ino);
    if (op->p.snap || op->fh.ino == FS_SNAPDIR_INO || l >= fs->sh->nlanes) return 0;
    if (lane_w(fs->sh, l) != (uint32_t)fs->node && !fs->failed && !fs->sh->shut) return 1;
    fs->lane_ops[l]++;
    op->p.lane1 = (uint16_t)(l + 1u);
    return 0;
}

static inline uint32_t up_ep(const fs_sh_t *sh, uint32_t n) { return __atomic_load_n(&sh->up_epoch[n], __ATOMIC_ACQUIRE); }

/* 下の 3 つの node は資源の組(コア)の番号 */
void fs_node_beat(uint32_t node) { __atomic_store_n(&s_hb[node].v, s_hb[node].v + 1u, __ATOMIC_RELEASE); }

void fs_node_rx(uint32_t node)
{
    fs_msg_t m;
    unsigned budget = 512;
    fs_core_t *const rc = &g_fs_core[node];
    __atomic_store_n(&rc->rxseq, rc->rxseq + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for (unsigned i = 0; i < s_nn + NSND && budget; i++) {
        const unsigned src = i < s_nn ? i : EP_SND(i - s_nn);
        if (src == node) continue;
        while (budget && ring_pop(src, node, &m)) {
            budget--;
            if (m.fs >= FS_SHS) continue;
            fs_sh_t *const sh = &g_fs_sh[m.fs];
            const uint32_t nk = fs_cn_node(sh, node);   /* この FS の中での番号。参加していなければ s_fs_none */
            fs_t *const fs = m.type == M_OP ? op_fs(sh, nk, (const vfs_op_t *)(uintptr_t)m.b) : fs_node_fs(sh, nk);
            if (fs != &s_fs_none) fs->ns.msgs_in++;
            if (m.gen != sh->gen || !(fs->mounted || fs->tok_ready)) {   /* 再生が済むまでは求められても返さない(本来の場所が古い)*/
                vfs_op_t *const op = (vfs_op_t *)(uintptr_t)m.b;
                if (m.type == M_OP && m.gen == sh->gen && op->p.routed && m.a == up_ep(sh, nk)) {   /* 下りた: 答えないと送った側が待ち続ける */
                    if (op->p.snap && !fs_snap_held(op->p.snap - 1u)) {   /* 外したスナップショット */
                        op->status = VFS_ESTALE;
                        op->p.fin = 1;
                        op_return(node, sh, op, M_DONE);
                    } else op_return(node, sh, op, M_BACK);   /* 抜けたノード(段階 29.3c)・載せ直しているスナップショット: 送り直させる */
                }
                continue;
            }
            fs_hot(fs);
            if ((m.type == M_FREE || m.type == M_ACK) && !fs->fi_loaded) continue;   /* 記録を読み終えていない(送り直される)*/
            if (fs->failed && m.type != M_OP) continue;   /* 障害で止めた: 操作に EIO を答えるだけ */
            switch (m.type) {
            case M_TOKREQ: yield_consider(fs, m.a); break;
            case M_FREE:   fi_free_in(fs, m.a, m.b, m.c, m.d); break;
            case M_ACK:    fi_ack_in(fs, m.a, m.c); break;
            case M_OP: {
                vfs_op_t *op = (vfs_op_t *)(uintptr_t)m.b;
                if (op->p.routed) {
                    if (m.a != up_ep(sh, nk)) break;   /* 引き継ぎの前に送られたもの: 送り手が引き継ぎを見て出し直す(段階 29.5a)*/
                    fs->ns.ops_in++;
                    if (lane_take(fs, op)) {
                        fs->ns.lane_back++;
                        op_return(node, sh, op, M_BACK);
                        break;
                    }
                    /* 送り手からの操作だけ数える(送り手のコアが止まったときに、終わるのを待つ)*/
                    __atomic_store_n(&fs->cr->sin[op->p.snd], fs->cr->sin[op->p.snd] + 1u, __ATOMIC_RELEASE);
                }
                fs_op_enqueue(fs, op);
                break;
            }
            default: break;
            }
        }
    }
    subq_flush(node);
    __atomic_store_n(&rc->rxseq, rc->rxseq + 1u, __ATOMIC_RELEASE);
}

/* ノードの間の用事が残っている(眠らせない)*/
int fs_node_busy(const fs_t *fs)
{
    const fs_sh_t *const sh = fs->sh;
    const uint32_t me = (uint32_t)fs->node;
    if (fs->nwant || fs->nyld || fs->tok_rescan || sh->rescan[me] || fs->nfiq_out || fs->nfiq_in || fs->fi_busy) return 1;
    if (fs->nlg || g_fs_lane_shake || fs->lane_seen != sh->lane_gen) return 1;
    /* 参加と離脱(段階 29.3c)*/
    if (me >= sh->nt || fs->gv_ph || sh->rb_done[me] != sh->rb_gen || sh->ad_ack[me] != sh->ad_gen || sh->cf_ack[me] != sh->cf_req) return 1;
    if (me == 0u && (sh->nn != sh->nt || sh->pt_chg || sh->pt_t0 || g_fs_part_shake || sh->join_left == 1)) return 1;
    if (fs->giving >= 0 || sh->ag_gift[me] || sh->unmounting || fs->rsz_busy || fs_size_pending((fs_sh_t *)(uintptr_t)sh)) return 1;
    if (!fs_size_current(fs) || (me != 0u && sh->freeze_req != sh->freeze_ack[me])) return 1;
    return sh->round_req > sh->round && !(sh->round_mask & (1ull << me));
}

static void freeze_step(fs_t *fs);
static void ag_step(fs_t *fs);
static void lane_step(fs_t *fs);
static void cf_step(fs_t *fs);
static void part_node_step(fs_t *fs);
static void part_step(fs_t *fs);

void fs_node_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    fs_node_stop_point(fs, FS_SP_STEP);
    prio_step(fs);
    if (fs->mounted || fs->tok_ready) {   /* 再生が済むまでは求められても返さない(本来の場所が古い)*/
        rescan_step(fs);
        if (fs->nyld) yield_step(fs);
    }
    want_step(fs);
    if (fs->mounted) {
        cf_step(fs);
        fi_send_step(fs);
        fi_ack_step(fs);
        fi_apply_kick(fs);
        fs_size_step(fs);
        ag_step(fs);
        lane_step(fs);
        part_node_step(fs);
        if (fs->node == 0) part_step(fs);
        freeze_step(fs);
        /* 周回を進める: 求められていて、自分がまだ印を付けていない */
        const uint64_t req = __atomic_load_n(&sh->round_req, __ATOMIC_ACQUIRE);
        if (req > fs_node_round(sh) && !(__atomic_load_n(&sh->round_mask, __ATOMIC_ACQUIRE) & (1ull << fs->node))) {
            if (fs->jhead == 0 && fs->committing < 0 && !fs->tx[fs->run].nblocks && !fs->ckpt_state) round_mark(sh, (uint32_t)fs->node);
            else fs->ckpt_req = 1;
        }
    }
}

/* ---- freeze(全部のノード)---- */
void fs_node_freeze_req(fs_sh_t *sh, uint32_t gen) { __atomic_store_n(&sh->freeze_req, gen, __ATOMIC_RELEASE); fs_kick_all(sh); }
int fs_node_freeze_acked(fs_sh_t *sh, uint32_t gen)
{
    for (uint32_t k = 1; k < sh->nn; k++)
        if (sh->state[k] == NS_UP && __atomic_load_n(&sh->freeze_ack[k], __ATOMIC_ACQUIRE) != gen) return 0;
    return 1;
}

static void freeze_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    if (fs->node == 0) return;
    const uint32_t g = __atomic_load_n(&sh->freeze_req, __ATOMIC_ACQUIRE);
    if (g == 0) {
        if (fs->frozen) { fs->frozen = 0; fs_wake(fs); }
        __atomic_store_n(&sh->freeze_ack[fs->node], 0u, __ATOMIC_RELEASE);
        return;
    }
    if (__atomic_load_n(&sh->freeze_ack[fs->node], __ATOMIC_ACQUIRE) == g) return;
    if (!fs->frozen) { fs->frozen = 1; fs->freeze_ckpt = 0; }
    const fs_txn_t *t = &fs->tx[fs->run];
    if (fs->committing >= 0 || t->nblocks || t->handles || t->nfree) return;
    if (!fs->freeze_ckpt) { fs->ckpt_req = 1; fs->freeze_ckpt = 1; return; }
    if (fs->ckpt_req || fs->ckpt_state || fs->ckpt_inflight) return;
    __atomic_store_n(&sh->freeze_ack[fs->node], g, __ATOMIC_RELEASE);
}

/* ---- 送り手(どのコアでも。操作はそのコアの送り手だけが触る)---- */
static volatile uint32_t s_epoch_gen;            /* どれかの FS のノードを引き継いだ数。変わったときだけ、epoch の変わった FS を見る */
/* 全部の送り手に、この FS の epoch を見直させる */
static void epoch_tell(fs_sh_t *sh)
{
    SND_EACH(d) __atomic_fetch_or(&d->ep_ch[sh->id / 64u], 1ull << (sh->id & 63u), __ATOMIC_ACQ_REL);
    __atomic_add_fetch(&s_epoch_gen, 1u, __ATOMIC_ACQ_REL);
}
static void epoch_bump(fs_sh_t *sh, uint32_t n)
{
    __atomic_add_fetch(&sh->epoch[n], 1u, __ATOMIC_ACQ_REL);
    epoch_tell(sh);
}

static void pend_push(fs_snd_t *d, fs_sh_t *sh, vfs_op_t *op, int front)
{
    fs_sndq_t *const q = snd_q(d, sh);
    op->p.fnext = NULL;
    d->pendw[sh->id / 64u] |= 1ull << (sh->id & 63u);
    if (q->pend_h == NULL) { q->pend_h = q->pend_t = op; return; }
    if (front) { op->p.fnext = q->pend_h; q->pend_h = op; return; }
    q->pend_t->p.fnext = op;
    q->pend_t = op;
}

static void infl_add(fs_sndq_t *q, vfs_op_t *op)
{
    op->p.fprev = NULL;
    op->p.fnext = q->infl;
    if (q->infl) q->infl->p.fprev = op;
    q->infl = op;
}

static void infl_remove(fs_sndq_t *q, vfs_op_t *op)
{
    if (op->p.fprev) op->p.fprev->p.fnext = op->p.fnext; else q->infl = op->p.fnext;
    if (op->p.fnext) op->p.fnext->p.fprev = op->p.fprev;
    op->p.fnext = op->p.fprev = NULL;
}
static void snd_count(fs_snd_t *d, fs_sndq_t *q, int add)
{
    d->live += add ? 1u : ~0ull;
    __atomic_store_n(&q->n, add ? q->n + 1u : q->n - 1u, __ATOMIC_RELEASE);
}

/* 出している操作の表。載せる・外すは番地 1 つの書き込みで、空きの番号は表から作り直せる(途中で止まってもよい)*/
static void snd_reg(fs_snd_t *d, vfs_op_t *op)
{
    if (d->nfree == 0u) { op->p.reg = REG_NONE; d->reg_full++; return; }   /* この操作は、このコアが止まると失われる */
    const uint16_t i = d->fr[d->nfree - 1u];
    op->p.reg = i;
    __atomic_store_n(&d->tab[i], op, __ATOMIC_RELEASE);
    d->nfree--;
}
static void snd_unreg(fs_snd_t *d, vfs_op_t *op)
{
    const uint16_t i = op->p.reg;
    if (i == REG_NONE) return;
    __atomic_store_n(&d->tab[i], NULL, __ATOMIC_RELEASE);
    d->fr[d->nfree++] = i;
}

/* 答える。done の途中でコアが止まっても、したことが確定していなければ、引き取ったコアがもう一度呼ぶ */
static void call_done(fs_snd_t *d, vfs_op_t *op)
{
    uint32_t rb;
    if (op->done == NULL) { snd_unreg(d, op); return; }
    (void)vundo_units(smp_core_index(), &d->cur_seq, &rb);
    __atomic_store_n(&d->cur, op, __ATOMIC_RELEASE);
    snd_unreg(d, op);
    op->done(op);
    __atomic_store_n(&d->cur, NULL, __ATOMIC_RELEASE);
}

/* 転送した操作の答え(vfs_fwd.c。段階 29.6c)。区間の中で begin、確定して区間を出た後に run。確定の前に止まれば、操作は転送の表に戻っている */
void vfs_done_begin(vfs_op_t *op)
{
    fs_snd_t *const d = &s_snd[smp_core_index()];
    uint32_t rb;
    (void)vundo_units(smp_core_index(), &d->cur_seq, &rb);
    __atomic_store_n(&d->cur, op, __ATOMIC_RELEASE);
}
void vfs_done_run(vfs_op_t *op)
{
    if (op->done) op->done(op);
    __atomic_store_n(&s_snd[smp_core_index()].cur, NULL, __ATOMIC_RELEASE);
}

/* ノードへ送っていない操作に答える(待ちの列から外した後に)*/
static void sub_fail(fs_snd_t *d, fs_sndq_t *q, vfs_op_t *op, int status)
{
    fs_ops_gate_release(op);
    op->p.in_list = 0;
    op->status = status;
    op->p.fin = 1;
    snd_count(d, q, 0);
    call_done(d, op);
}

static void sub_complete(vfs_op_t *op)
{
    fs_snd_t *const d = &s_snd[op->p.snd];
    fs_sndq_t *const q = snd_q(d, (const fs_sh_t *)op->p.sh);
    infl_remove(q, op);
    fs_ops_gate_release(op);
    op->p.in_list = 0;
    snd_count(d, q, 0);
    call_done(d, op);
}

/* 出せるものを出す(門・ノードが動いているか・輪の空き)*/
static void sub_dispatch(fs_snd_t *d, fs_sh_t *sh)
{
    fs_sndq_t *const q = snd_q(d, sh);
    const uint32_t *const seen = snd_seen(d, sh);
    vfs_op_t *prev = NULL, *op = q->pend_h, *dead = NULL;
    while (op != NULL) {
        vfs_op_t *next = op->p.fnext;
        int sent = 0, held = 0, gone = 0;
        /* 受け持ちは待っている間にも変わるので、出すときに引く。渡す途中のレーンのものは出さずに待つ(段階 29.3b)*/
        if (!op->p.snap && op->fh.ino != FS_SNAPDIR_INO) {
            const uint32_t w = lane_w(sh, fs_ino_lane(op->fh.ino));
            op->p.fnode = (uint8_t)w;
            held = (w >> 8) != 0u && !sh->shut && !g_fs_lane_stale;
        }
        const uint32_t dst = __atomic_load_n(&sh->state[op->p.fnode], __ATOMIC_ACQUIRE);
        if (op->p.snap && fs_snap_held(op->p.snap - 1u)) held = 1;   /* スナップショットを載せ直している間は待たせる */
        if (op->p.gate == 2u && fs_ops_gate_take(op) != 0) {   /* 門に聞いている間は、答えが来るまで動かさない */
            d->gate_waits++;
        } else if (dst == NS_LOST || (dst == NS_OFF && sh->shut)) {
            gone = 1;   /* 進めるノードがもう無い */
        } else if (held) {
            d->lane_held++;
        } else if (!op->p.gate && fs_ops_gate_take(op) != 0) {
            d->gate_waits++;
        } else {
            const uint32_t n = op->p.fnode;
            /* 引き継ぎを見終える(出していた操作を sub_recovered が片付ける)前に送ると、今送った操作まで「止まったノードに出していた」と
             * して出し直し、同じ操作を 2 度実行する(FS 256 個の引き継ぎで RENAME が ESTALE になって見つけた。段階 17.1e)*/
            const uint32_t ue = up_ep(sh, n);
            if (__atomic_load_n(&sh->state[n], __ATOMIC_ACQUIRE) == NS_UP && seen[n] == ue) {
                if (sh->host[n] == snd_id(d)) {
                    fs_t *const f = op_fs(sh, n, op);
                    if (!op->p.snap || f->mounted) {
                        if (lane_take(f, op)) { f->ns.lane_back++; prev = op; op = next; continue; }   /* 渡す途中(試験で印を見なかったとき)*/
                        f->ns.ops_in++;
                        __atomic_store_n(&f->cr->sin[snd_id(d)], f->cr->sin[snd_id(d)] + 1u, __ATOMIC_RELEASE);
                        fs_op_enqueue(f, op);
                        sent = 1;
                    } else gone = 1;   /* 外したスナップショット */
                } else {
                    const fs_msg_t m = MSG(sh, M_OP, ue, (uint64_t)(uintptr_t)op, 0, 0);
                    /* 送った操作は、返事を読むまで送り手の列に居る(返事を読むのも自分なので、足すのは後でよい)*/
                    if (ring_push(EP_SND(snd_id(d)), fs_node_cn(sh, n), &m) == 0) sent = 1; else d->full++;
                }
            }
        }
        if (sent || gone) {
            if (prev) prev->p.fnext = next; else q->pend_h = next;
            if (q->pend_t == op) q->pend_t = prev;
            if (sent) {
                op->p.in_list = 1;
                infl_add(q, op);
                d->routed[op->p.fnode]++;
            } else {   /* 答えるのは列を見終えてから(答えると次の操作が入る)*/
                op->p.fnext = dead;
                dead = op;
            }
        } else prev = op;
        op = next;
    }
    if (q->pend_h == NULL) d->pendw[sh->id / 64u] &= ~(1ull << (sh->id & 63u));
    while (dead != NULL) {
        vfs_op_t *const o = dead;
        dead = o->p.fnext;
        o->p.fnext = NULL;
        sub_fail(d, q, o, o->p.snap ? VFS_ESTALE : VFS_EIO);
    }
}

int fs_node_submit(fs_sh_t *sh, vfs_op_t *op, uint32_t snap)
{
    fs_snd_t *const d = &s_snd[smp_core_index()];
    fs_sndq_t *const q = snd_q(d, sh);
    if (d->drain != SD_RUN || d->job == NULL) return -VFS_EINVAL;
    /* 数えてから unmount の印を見る(unmount の側は、印を立ててから全部の送り手の数を見る)*/
    snd_count(d, q, 1);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (sh->unmounting) { snd_count(d, q, 0); return -VFS_EINVAL; }
    op->p.reg = REG_NONE;
    op->p.in_list = 1;
    if (vundo_late_submit(sh, op, snap)) return 0;   /* 単位が確定するときに載せる */
    vfs_submit_late(smp_core_index(), sh, op, snap, 1);
    sub_dispatch(d, sh);
    return 0;
}
/* 操作を送り手 core に載せる。mine = 0: 確定の途中で止まったコアの分(引き取りが見る表だけでよい。列は使わない)*/
void vfs_submit_late(unsigned core, void *shp, vfs_op_t *op, uint32_t snap, int mine)
{
    fs_sh_t *const sh = (fs_sh_t *)shp;
    fs_snd_t *const d = &s_snd[core];
    if (!mine) {
        uint32_t e = FS_REG;
        for (uint32_t i = 0; i < FS_REG; i++) { if (d->tab[i] == op) return; if (d->tab[i] == NULL) e = i; }
        if (e == FS_REG) { d->reg_full++; return; }
        op->p.reg = (uint16_t)e;
    }
    op->p.routed = 1;
    op->p.snd = (uint8_t)core;
    op->p.sh = sh;
    /* .snapshot(仮想のディレクトリ)はノード 0: スナップショットの FS を知っているのはノード 0 だけ */
    op->p.snap = (uint8_t)snap;
    op->p.fnode = 0;   /* ほかは sub_dispatch が出すときに決める */
    op->p.in_list = 1;
    if (!mine) { __atomic_store_n(&d->tab[op->p.reg], op, __ATOMIC_RELEASE); return; }
    snd_reg(d, op);
    pend_push(d, sh, op, 0);
    for (uint32_t i = 0; i < d->nkick; i++) if (d->kick[i] == sh) return;
    if (d->nkick < 4u) d->kick[d->nkick++] = sh;   /* 溢れた分は次の step が送る */
}
void vfs_snd_kick(void)
{
    fs_snd_t *const d = &s_snd[smp_core_index()];
    while (d->nkick) sub_dispatch(d, d->kick[--d->nkick]);
}

/* 引き継いだノードに出していた操作: 確定したもの(答えを作って確定を待っていた)はそのまま答え、ほかは出し直す */
static void sub_recovered(fs_snd_t *d, fs_sh_t *sh, uint32_t n)
{
    fs_sndq_t *const q = snd_q(d, sh);
    vfs_op_t *op = q->infl;
    const uint32_t st = sh->state[n];
    while (op != NULL) {
        vfs_op_t *next = op->p.fnext;
        if (op->p.fnode != n) {
        } else if (st != NS_UP && (st != NS_OFF || sh->shut)) {   /* 引き継げなかった */
            op->status = VFS_EIO;
            sub_complete(op);
        } else if (op->p.state == FS_OP_ST_FINAL && op->p.txn && op->p.txn <= sh->rec_committed[n]) {
            d->answered++;
            sub_complete(op);
        } else {
            infl_remove(q, op);
            fs_ops_priv_reset(op);
            pend_push(d, sh, op, 1);
            d->resubmits++;
        }
        op = next;
    }
}

static void sub_msg(fs_snd_t *d, const fs_msg_t *m)
{
    if (m->gen != g_fs_sh[m->fs].gen) return;   /* 前の mount のもの */
    if (m->type == M_DONE) sub_complete((vfs_op_t *)(uintptr_t)m->b);
    else if (m->type == M_HOOK) fs_ops_dir_hook(m->b, m->c, m->a);
    else if (m->type == M_BACK) {   /* 送っている間に受け持ちが変わった: 今の受け持ちへ出し直す */
        vfs_op_t *const op = (vfs_op_t *)(uintptr_t)m->b;
        fs_sh_t *const sh = (fs_sh_t *)op->p.sh;
        infl_remove(snd_q(d, sh), op);
        fs_ops_priv_reset(op);
        pend_push(d, sh, op, 1);
        d->lane_back++;
    }
}

/* 送り手 d が出した古い操作を、ノードが全部終えたか(終えるまで、操作の置き場を使い直せない)*/
static int snd_drained(const fs_snd_t *d)
{
    const uint32_t s = snd_id(d);
    for (uint32_t k = 0; k < s_nn; k++) {
        const fs_core_t *cr = &g_fs_core[k];
        if (cr->job == NULL) continue;
        const uint32_t rx = __atomic_load_n(&cr->rxseq, __ATOMIC_ACQUIRE);
        if (rx & 1u) return 0;
        const fs_ring_t *r = ring_at(EP_SND(s), k);
        if (__atomic_load_n(&r->w, __ATOMIC_ACQUIRE) != __atomic_load_n(&r->r, __ATOMIC_ACQUIRE) || (__atomic_load_n(&cr->bq_w, __ATOMIC_ACQUIRE) >> s & 1u)) return 0;
        if (__atomic_load_n(&cr->sdone[s], __ATOMIC_ACQUIRE) != __atomic_load_n(&cr->sin[s], __ATOMIC_ACQUIRE)) return 0;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&cr->rxseq, __ATOMIC_RELAXED) != rx) return 0;   /* 見ている間に知らせを読んだ */
    }
    return 1;
}
/* 送り手の載っていたコアが止まった。出していた操作は、プロトコルのコアが引き取るまで表に残す(段階 29.6c)*/
static void snd_lost(fs_snd_t *d)
{
    int z = SD_RUN;
    if (!__atomic_compare_exchange_n(&d->drain, &z, SD_DRAIN, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED) && z == SD_DRAIN) return;
    d->apos = d->aleft = 0;
    __atomic_store_n(&d->drain, SD_DRAIN, __ATOMIC_RELEASE);
}
/* 引き取り終えた(か、捨てた): 列と表を空にする */
static void snd_clear(fs_snd_t *d)
{
    for (uint32_t i = 0; i < FS_SHS; i++) {
        d->q[i].pend_h = d->q[i].pend_t = d->q[i].infl = NULL;
        __atomic_store_n(&d->q[i].n, 0u, __ATOMIC_RELEASE);
    }
    d->live = 0;
    d->nkick = 0;
    d->cur = NULL;
    kmemset(d->pendw, 0, sizeof(d->pendw));
    reg_reset(d);
    __atomic_store_n(&d->drain, SD_TAKEN, __ATOMIC_RELEASE);
}
/* 流し切りを終える。送った操作は捨ててあるので、引き継ぎを見る要は無い(新しい操作を出し直させない)*/
static void snd_resume(fs_snd_t *d)
{
    FS_SH_EACH(sh) for (uint32_t k = 0; k < g_fs_sz.nodes; k++) snd_seen(d, sh)[k] = __atomic_load_n(&sh->epoch[k], __ATOMIC_ACQUIRE);
    epoch_tell(FS_SH0);   /* 合わせている間に変わった分は、次の step で見る(印はどれも残っている)*/
    __atomic_store_n(&d->drain, SD_RUN, __ATOMIC_RELEASE);
}

/* ---- 引き取り(段階 29.6c。プロトコルのコアで)---- */
#define LOST_HOOKS 4u
static struct { int (*ready)(unsigned c); void (*taken)(vfs_op_t *op); int (*owns)(const vfs_op_t *op); } s_lh[LOST_HOOKS];
vfs_op_t *vfs_done_op(unsigned c) { return c < NSND ? s_snd[c].cur : NULL; }
void vfs_lost_hooks(int (*ready)(unsigned c), void (*taken)(vfs_op_t *op), int (*owns)(const vfs_op_t *op))
{
    for (uint32_t i = 0; i < LOST_HOOKS; i++) {
        if (s_lh[i].ready == ready) return;
        if (s_lh[i].ready == NULL) { s_lh[i].taken = taken; s_lh[i].owns = owns; s_lh[i].ready = ready; return; }
    }
}
/* 表の i 番が d のものか。引き取る途中では、2 つの表に載っている間がある(p.snd が今の持ち主)*/
static vfs_op_t *lost_op(const fs_snd_t *d, uint32_t i)
{
    vfs_op_t *const op = __atomic_load_n(&d->tab[i], __ATOMIC_ACQUIRE);
    return op != NULL && op->p.snd == snd_id(d) ? op : NULL;
}
/* done の途中で止まった操作のうち、もう一度呼ぶもの: done が始めた最初の単位が、始まっていないか、元へ戻されている */
static vfs_op_t *lost_cur(const fs_snd_t *d)
{
    uint32_t seq, rb;
    vfs_op_t *const op = d->cur;
    if (op == NULL || vfs_fwd_has(op)) return NULL;   /* 転送の表にあるものは、相方の答えをもう一度受ける */
    for (uint32_t k = 0; k < LOST_HOOKS && s_lh[k].ready; k++) if (s_lh[k].owns(op)) return NULL;
    (void)vundo_units(snd_id(d), &seq, &rb);
    if (seq != d->cur_seq && (seq != d->cur_seq + 1u || rb != seq)) return NULL;
    SND_EACH(o) if (o == d || o->drain == SD_DRAIN) for (uint32_t i = 0; i < FS_REG; i++) if (o->tab[i] == op) return NULL;   /* 表から外す前に止まった: 表の側が見る */
    return op;
}
void vfs_lost_ops_each(void (*fn)(vfs_op_t *op, void *arg), void *arg)
{
    SND_EACH(d) if (d->drain == SD_DRAIN) for (uint32_t i = 0; i < FS_REG; i++) { vfs_op_t *const op = lost_op(d, i); if (op) fn(op, arg); else if (i == 0u && lost_cur(d)) fn(d->cur, arg); }
}
/* 1 = 済んだ、0 = 載せ直している途中のノードに出してあった(後で)*/
static int adopt_op(fs_snd_t *me, fs_snd_t *d, uint32_t i, vfs_op_t *op)
{
    fs_sh_t *const sh = (fs_sh_t *)op->p.sh;
    const uint32_t n = op->p.fnode;
    int fin = op->p.fin;
    if (!fin) {
        const uint32_t st = __atomic_load_n(&sh->state[n], __ATOMIC_ACQUIRE);
        if (st == NS_RECOVER || st == NS_JOIN) return 0;
        fin = op->p.state == FS_OP_ST_FINAL && op->p.txn && op->p.txn <= sh->rec_committed[n];   /* 確定していた(sub_recovered と同じ)*/
    }
    if (fin) {
        op->p.in_list = 0;
        op->p.gate = 0;
        op->p.reg = REG_NONE;
        d->taken++;
        for (uint32_t k = 0; k < LOST_HOOKS && s_lh[k].ready; k++) if (s_lh[k].taken) s_lh[k].taken(op);
        uint32_t rb;
        (void)vundo_units(smp_core_index(), &me->cur_seq, &rb);
        __atomic_store_n(&me->cur, op, __ATOMIC_RELEASE);
        if (i < FS_REG) __atomic_store_n(&d->tab[i], NULL, __ATOMIC_RELEASE); else __atomic_store_n(&d->cur, NULL, __ATOMIC_RELEASE);
        if (op->done) op->done(op);
        __atomic_store_n(&me->cur, NULL, __ATOMIC_RELEASE);
        return 1;
    }
    if (me->nfree == 0u) return 0;
    for (uint32_t k = 0; k < LOST_HOOKS && s_lh[k].ready; k++) if (s_lh[k].taken) s_lh[k].taken(op);
    /* 自分の表に載せてから持ち主を変える(途中で止まっても、どちらか 1 つだけのものになる)*/
    fs_sndq_t *const q = snd_q(me, sh);
    const uint16_t j = me->fr[me->nfree - 1u];
    __atomic_store_n(&me->tab[j], op, __ATOMIC_RELEASE);
    me->nfree--;
    op->p.gate = 0;
    fs_ops_priv_reset(op);
    snd_count(me, q, 1);
    __atomic_store_n(&op->p.snd, (uint8_t)snd_id(me), __ATOMIC_RELEASE);
    op->p.reg = j;
    __atomic_store_n(&d->tab[i], NULL, __ATOMIC_RELEASE);
    pend_push(me, sh, op, 0);
    sub_dispatch(me, sh);
    d->taken_again++;
    return 1;
}
static void adopt_step(void)
{
    fs_snd_t *const me = &s_snd[smp_core_index()];
    if (me->drain != SD_RUN) return;
    const uint64_t t0 = timer_now();
    SND_EACH(d) {
        uint32_t a, b;
        fs_msg_t m;
        if (d->drain != SD_DRAIN) continue;
        /* 止まった送り手への輪は、ここが読む: 完了の知らせは捨て(結果は操作に残っている)、ディレクトリの変わった知らせは行う */
        for (uint32_t n = 0; n < s_nn; n++) while (get_us_from(t0) < 20u && ring_pop(n, EP_SND(snd_id(d)), &m)) if (m.type == M_HOOK) sub_msg(d, &m);
        if (!snd_drained(d) || vundo_units(snd_id(d), &a, &b) != 0) continue;
        int ok = 1;
        uint32_t n = d->cur != NULL;
        for (uint32_t i = 0; i < FS_REG && n == 0u; i++) n = d->tab[i] != NULL;
        for (uint32_t k = 0; n && k < LOST_HOOKS && s_lh[k].ready; k++) ok &= s_lh[k].ready(snd_id(d)) != 0;
        if (!ok) continue;
        if (d->apos == 0u) {   /* done の途中だった 1 つ */
            vfs_op_t *const op = lost_cur(d);
            if (op) { op->p.fin = 1; (void)adopt_op(me, d, FS_REG, op); }
            d->cur = NULL;
        }
        if (d->apos == 0u) fs_ops_gate_reset(snd_id(d));   /* 古い操作の付けた門の印を外す(出し直すものは付け直す)*/
        for (; d->apos < FS_REG && get_us_from(t0) < 20u; d->apos++) {
            vfs_op_t *const op = lost_op(d, d->apos);
            if (op != NULL && !adopt_op(me, d, d->apos, op)) d->aleft = 1;
        }
        if (d->apos < FS_REG) return;
        if (d->aleft) { d->apos = d->aleft = 0; continue; }   /* 載せ直しを待つものがある: 初めからもう一度見る */
        snd_clear(d);
        osal_log(OSAL_LOG_INFO, "fs: コア %u が出していた操作を引き取った(答えた %llu、出し直した %llu)\n", snd_id(d),
                 (unsigned long long)d->taken, (unsigned long long)d->taken_again);
        d->taken = d->taken_again = 0;
    }
}

/* 段階 29.5b: 送り手のコアが止まった・戻った。FS のノードの載っているコアなら、ノードの引き継ぎも同じことをする
 * (どちらが先でもよい。止まっている間は新しい操作は入らない)*/
void vfs_core_lost(unsigned c)
{
    if (c >= NSND || s_snd[c].job == NULL) return;
    snd_lost(&s_snd[c]);
}
int vfs_core_taken(unsigned c) { return c >= NSND || s_snd[c].job == NULL || s_snd[c].drain != SD_DRAIN; }
void vfs_done_passed(void) { fs_snd_t *const d = &s_snd[smp_core_index()]; if (d->cur != NULL) __atomic_store_n(&d->cur, NULL, __ATOMIC_RELEASE); }
int vfs_core_ready(unsigned c) { return c < NSND && (s_snd[c].job == NULL || s_snd[c].drain == SD_RUN); }
int vfs_core_drained(unsigned c) { return c >= NSND || s_snd[c].job == NULL || snd_drained(&s_snd[c]); }

static job_result_t sub_step(job_t *self)
{
    fs_snd_t *const d = (fs_snd_t *)self->ctx;
    const uint32_t s = snd_id(d);
    fs_msg_t m;
    if (d->drain != SD_RUN) {
        if (d->drain == SD_TAKEN) snd_resume(d);   /* 止まっていたコアが戻った。引き取りが済んでいれば動き出す */
        return JOB_WAITING;
    }
    const uint32_t eg = __atomic_load_n(&s_epoch_gen, __ATOMIC_ACQUIRE);
    if (s != s_role && d->live == 0u && eg == d->seen_eg) return JOB_WAITING;   /* 知らせ(M_HOOK)はプロトコルのコアにだけ来る */
    for (uint32_t n = 0; n < s_nn; n++) {
        unsigned budget = 256;
        while (budget-- && ring_pop(n, EP_SND(s), &m)) sub_msg(d, &m);
    }
    if (eg != d->seen_eg) {
        int left = 0;
        unsigned nfs = 0;
        for (uint32_t w = 0; w < (FS_SHS + 63u) / 64u; w++) for (uint64_t b = __atomic_load_n(&d->ep_ch[w], __ATOMIC_ACQUIRE); b; b &= b - 1u) {
            fs_sh_t *const sh = &g_fs_sh[w * 64u + (uint32_t)__builtin_ctzll(b)];
            uint32_t *const seen = snd_seen(d, sh);
            int again = 0;
            __atomic_fetch_and(&d->ep_ch[w], ~(b & -b), __ATOMIC_ACQ_REL);   /* 見る前に下ろす(見ている間に変われば、また立つ)*/
            for (uint32_t n = 0; n < s_nn; n++) {
                const uint32_t e = __atomic_load_n(&sh->epoch[n], __ATOMIC_ACQUIRE);
                if (e == seen[n]) continue;
                const uint32_t st = __atomic_load_n(&sh->state[n], __ATOMIC_ACQUIRE);
                if (st == NS_RECOVER || st == NS_JOIN) { again = 1; continue; }
                /* 古い持ち主の完了を全部読んでから(止まったコアはもう書かない)*/
                while (ring_pop(fs_node_cn(sh, n), EP_SND(s), &m)) sub_msg(d, &m);
                seen[n] = e;
                sub_recovered(d, sh, n);
                nfs++;
            }
            if (again) { __atomic_fetch_or(&d->ep_ch[w], b & -b, __ATOMIC_ACQ_REL); left = 1; }
            if (nfs >= 16u) { left = 1; break; }   /* 残りは次の step(まだ引き継いでいる FS は数えない)*/
        }
        if (!left) d->seen_eg = eg;
    }
    for (uint32_t w = 0; w < (FS_SHS + 63u) / 64u; w++)
        for (uint64_t b = d->pendw[w]; b; b &= b - 1u) sub_dispatch(d, &g_fs_sh[w * 64u + (uint32_t)__builtin_ctzll(b)]);
    return JOB_WAITING;
}

/* プロトコルのコアの仕事 */
static job_result_t role_step(job_t *self)
{
    (void)self;
    fs_ext_poll();
    if (!hook_drop()) { fs_ops_gate_serve(0); adopt_step(); }
    return JOB_WAITING;
}

/* ---- プロトコルのコアの停止(段階 12、2026-12-12。段階 29.6c でどのコアでも)----
 * 止まったら、ほかのコアの見張り(platform の core0.c)が:
 *   fs_node_role_lost(from, to, 0) で fs-role の仕事をコア to へ移し、コア from に載っていたノードを DOWN にする(リーダ = 一番若い動いている
 *   ノードが、ほかのノードと同じ手順で自分のコアに mount し直す)。コア from が出していた操作は adopt_step が引き取る(段階 29.6c)。
 * プロトコルの状態を元へ戻せなかったときだけ、像へ戻して立て直す(discard = 1):
 *   fs_node_core0_drained() で、ノード 0 が戻り、ほかのノードが受けた古い操作を全部終えたのを待つ(操作の置き場はプロトコルの領域にあり、
 *   その後で巻き戻すため。終わる前に巻き戻すと、ノードが結果を新しい中身へ書く)。
 *   fs_node_core0_resume() で、残っている操作を捨てて流し切りを終える(プロトコルを立て直した後)。*/
uint64_t fs_node_heartbeat(uint32_t k) { return k < FS_NODES_MAX ? __atomic_load_n(&s_hb[k].v, __ATOMIC_ACQUIRE) : 0u; }

extern uint32_t g_fs_lead_any;
static uint32_t s_c0_pos;   /* 流し切ったのを確かめた FS の数 */
int fs_node_role_lost(unsigned from, unsigned core, int discard)
{
    if (s_nn <= 1u || s_role_job == NULL) return -VFS_EINVAL;
    __atomic_store_n(&s_discard, discard, __ATOMIC_RELEASE);
    vfs_core_lost(from);
    __atomic_store_n(&s_role, core, __ATOMIC_RELEASE);   /* ジョブは呼んだ側が移す(step の途中で止まった印を外す job_repin_halted で)*/
    fs_ops_gate_ask_again();   /* 聞かれていた門に、印を取った後で止まったかもしれない */
    /* そのコアに載っていたノードだけを止まったことにする(戻せずにほかのコアに残っているノードを引き継ぐと、生きているコアを止めて
     * 締め出した。2026-12-13)*/
    const uint64_t now = timer_now();
    for (uint32_t k = 0; k < s_nn; k++) {
        if ((!fs_core_active(&g_fs_core[k]) && (!g_fs_lead_any || g_fs_core[k].job == NULL)) || g_fs_core[k].core != from || s_nd[k].st != ND_OK) continue;
        s_nd[k].detect_t = now;
        __atomic_store_n(&s_nd[k].st, ND_DOWN, __ATOMIC_RELEASE);
    }
    __atomic_fetch_or(&s_dead_cores, 1ull << (from & 63u), __ATOMIC_ACQ_REL);
    s_c0_pos = 0;
    osal_log(OSAL_LOG_WARN, "fs: プロトコルのコア %u が止まった。その仕事をコア %u へ移し、載っていたノードを引き継ぐ\n", from, core);
    return 0;
}

/* 1 = 流し切った。一度流し切った FS に新しい操作は入らないので、FS を順に見て、前に見終えた所から続ける */
int fs_node_core0_drained(void)
{
    if (fs_snaps_pending()) return 0;
    for (uint32_t k = 0; k < s_nn; k++) {
        if (s_nd[k].st != ND_OK) return 0;
        const fs_core_t *cr = &g_fs_core[k];
        if (!fs_core_active(cr)) continue;
        if (cr->nsubq != 0u) return 0;
    }
    SND_EACH(d) if (d->drain == SD_DRAIN && !snd_drained(d)) return 0;
    for (unsigned n = 0; s_c0_pos < FS_SHS && n < 32u; n++, s_c0_pos++) {
        fs_sh_t *const sh = &g_fs_sh[s_c0_pos];
        for (uint32_t k = 0; k < sh->nn; k++) if (__atomic_load_n(&sh->state[k], __ATOMIC_ACQUIRE) == NS_RECOVER) return 0;
    }
    return s_c0_pos >= FS_SHS;
}

/* 流し切りが進まないときに、何を待っているかを出す(core0.c が 1 秒ごとに呼ぶ)*/
static uint32_t leader(void);
void fs_node_core0_why(void)
{
    const uint32_t l = leader();
    osal_log(OSAL_LOG_WARN, "fs: 流し切りの待ち: 見張る役 %d(前 %d、引き継ぎ中 %d 段 %d 位置 %u)、スナップショット %d、FS の位置 %u\n",
             (int)l, (int)s_rec.watch_by, (int)s_rec.node, s_rec.st, s_rec.pos, fs_snaps_pending(), s_c0_pos);
    for (uint32_t k = 0; k < s_nn; k++) {
        const fs_core_t *const cr = &g_fs_core[k];
        osal_log(OSAL_LOG_WARN, "fs:  ノード %u コア %u 状態 %d(引き継ぐ者 %u、残り %u)載っている %d 心拍 %llu 待ちの知らせ %u bq %llx 途中の I/O %u 移す先 %u\n", k, cr->core, s_nd[k].st,
                 s_nd[k].by, s_nd[k].left, fs_core_active(cr), (unsigned long long)s_hb[k].v, cr->nsubq, (unsigned long long)cr->bq_w, cr->fly, cr->move_core1);
    }
    SND_EACH(d) osal_log(OSAL_LOG_WARN, "fs:  送り手 %u コア %u 流し切り %d(中 %d)出している %llx\n", snd_id(d), snd_id(d), snd_drained(d), d->drain, (unsigned long long)d->live);
    FS_SH_EACH(sh) for (uint32_t k = 0; k < sh->nn; k++)
        if (sh->state[k] != NS_UP && sh->state[k] != NS_OFF) osal_log(OSAL_LOG_WARN, "fs:  FS %u のノード %u の状態 %d\n", sh->id, k, (int)sh->state[k]);
}

void fs_node_core0_resume(void)
{
    SND_EACH(d) if (d->drain == SD_DRAIN) { fs_ops_gate_reset(snd_id(d)); snd_clear(d); }
    __atomic_store_n(&s_discard, 0, __ATOMIC_RELEASE);
    fs_ops_gate_serve(1);   /* ほかの送り手が聞いていた門(印を取った後で止まったかもしれない)*/
}

/* ---- 止まったコアを戻す(段階 12、2026-12-13)----
 * 戻ったコアが元々載せていたノードを、預かっているコアから戻す。預かっているコアのノードの step で、出した I/O が全部終わった所
 * (完了は出したコアの完了のジョブが呼ぶので、終わる前に移すと 2 つのコアが同じノードを触る)で、ジョブの pin を変えるだけにする
 * (止めて mount し直すのではないので、操作は出し直さない)。移す先が送り手のコアなら、送り手への知らせ(輪と待ち)が空になってから
 * (送り手のコアの上では知らせを輪に通さず直に呼ぶので、残った知らせより先に届く)。待っている間はノードは操作を進めない。 */

int fs_node_home_ok(uint32_t k, unsigned *core)
{
    *core = node_home(k);
    return __atomic_load_n(&s_nd[k].st, __ATOMIC_ACQUIRE) == ND_OK && !(__atomic_load_n(&s_dead_cores, __ATOMIC_ACQUIRE) >> (*core & 63u) & 1u);
}

int fs_node_core_back(unsigned core)
{
    int n = 0;
    __atomic_fetch_and(&s_dead_cores, ~(1ull << (core & 63u)), __ATOMIC_ACQ_REL);
    fs_nodes_ready();
    for (uint32_t k = 0; k < s_nn; k++) {
        fs_core_t *cr = &g_fs_core[k];
        if (node_home(k) != core || cr->core == core) continue;
        int up = 0;
        FS_SH_EACH(sh) up |= sh->state[fs_cn_node(sh, k)] == NS_UP;
        if (!up) continue;
        cr->move_t0 = timer_now();
        __atomic_store_n(&cr->move_core1, core + 1u, __ATOMIC_RELEASE);
        n++;
    }
    return n;
}

/* ノードを、載っている全部の FS(スナップショットも)ごと移す(段階 17.1c で FS ごとからノードごとに)。待つ間はどの FS も進めない */
int fs_node_move_step(uint32_t node)
{
    fs_core_t *cr = &g_fs_core[node];
    const unsigned c = cr->move_core1 - 1u, from = cr->core;
    int quiet = cr->fly == 0u;
    SND_EACH(d) {
        const uint32_t s = snd_id(d);
        if (s != c) continue;
        const fs_ring_t *r = ring_at(node, EP_SND(s));   /* 送り手へ返す向き(逆向きは書きが続く限り空かない)*/
        if ((s == s_role && cr->nsubq) || (cr->bq_w >> s & 1u) || __atomic_load_n(&r->w, __ATOMIC_ACQUIRE) != __atomic_load_n(&r->r, __ATOMIC_ACQUIRE)) quiet = 0;
    }
    if (!quiet) {
        if (get_us_from(cr->move_t0) / 1000u < 2000u) return 1;
        osal_log(OSAL_LOG_WARN, "fs: ノード %u を core%u へ戻せない(2 秒で I/O が空かない)。このまま core%u で続ける\n", node, c, from);
        cr->move_core1 = 0;
        return 0;
    }
    for (uint32_t k = 0; k < FS_USES; k++) {
        if (!(cr->act[k / 64u] >> (k & 63u) & 1u)) continue;
        fs_t *f = cr->use[k].fs;
        f->core = c;
        if (!f->rdonly) f->sh->host[f->node] = c;
    }
    cr->move_core1 = 0;
    osal_log(OSAL_LOG_INFO, "fs: ノード %u を core%u から core%u へ戻した(%llu us 待った)\n", node, from, c,
             (unsigned long long)get_us_from(cr->move_t0));
    __atomic_store_n(&cr->core, c, __ATOMIC_RELEASE);
    job_pin_to_core(cr->job, c);
    return 1;
}

/* ---- 引き継ぎ(リーダのノードのジョブで進める。段階 17.1d で FS ごとからノードごとに)---- */

/* FS の 1 つを引き継げない: その FS だけを障害にする(ほかの FS は続ける)*/
static void rec_lost(fs_sh_t *sh, uint32_t n, int status)
{
    osal_log(OSAL_LOG_ERR, "fs: FS %u のノード %u を引き継げない(%d)。この FS を止める\n", sh->id, n, status);
    const uint32_t cn = fs_node_cn(sh, n);
    if (s_nd[cn].n) s_nd[cn].n--;   /* 引き継いだ数に入れない */
    sh->shut = 1;
    __atomic_store_n(&sh->state[n], NS_LOST, __ATOMIC_RELEASE);
    epoch_bump(sh, n);
    if (n == 0) {   /* 運用の操作はノード 0 が受けるので、ほかのノードも下ろす(番号が空く)*/
        fs_snaps_remount(sh, 0);
        fs_pub_clear(sh->id);
        fs_ext_fail(sh->id, 1);
        sh->unmounting = 1;
        for (uint32_t k = 1; k < sh->nn; k++) {
            if (sh->state[k] == NS_UP) fs_node_set_off(sh, k);
            if (__atomic_load_n(&sh->fsn[k]->jon, __ATOMIC_ACQUIRE)) sh->fsn[k]->abandon = 1;
        }
    }
    fs_kick_all(sh);
}

static void rec_mount_cb(void *arg, int status)
{
    const fs_boot_t *b = (const fs_boot_t *)arg;
    fs_sh_t *const sh = b->sh;
    const uint32_t n = b->node;
    const fs_t *nf = sh->fsn[n];
    if (status) rec_lost(sh, n, status);
    else {
        /* 確定していた境は再生し終えた時点(引き継ぎの mount の途中で新しいノードが確定した txn は、止まったノードの
         * 同じ番号の txn ではない)*/
        sh->rec_committed[n] = nf->replayed_seq;
        round_mark(sh, n);   /* ジャーナルを再生して空にした = checkpoint と同じ */
        sh->up_epoch[n] = sh->epoch[n] + 1u;   /* 送り手は、この引き継ぎを見終えるまで送らない(sub_dispatch)*/
        __atomic_store_n(&sh->state[n], NS_UP, __ATOMIC_RELEASE);
        epoch_bump(sh, n);
        if (n == 0) {
            fs_node_freeze_req(sh, 0);   /* 凍結はノード 0 と一緒に消えた: ほかのノードも解く */
            fs_snaps_remount(sh, 1);
            fs_ext_fail(sh->id, 0);
            if (sh->unmounting || sh->um_cb) fs_unmount_again(sh);
        }
        fs_kick_all(sh);
        s_recoveries++;
    }
    const uint32_t cn = fs_node_cn(sh, n);
    const uint64_t u = get_us_from(s_nd[cn].detect_t);
    if (u > s_rec_us_max) s_rec_us_max = u;
    if (status == 0 && s_nd[cn].n <= 4u)
        osal_log(OSAL_LOG_INFO, "fs: ノード %u をコア %u で引き継いだ(FS %u、心拍が止まってから %llu ms、再生 %llu txn / 飛ばし %llu)\n",
                 n, nf->core, sh->id, (unsigned long long)(u / 1000u), (unsigned long long)nf->st.replay_txns, (unsigned long long)nf->st.replay_skips);
    if (s_nd[cn].left && --s_nd[cn].left == 0 && s_nd[cn].n > 1u)
        osal_log(OSAL_LOG_INFO, "fs: コア %u の FS %u 個を引き継いだ(最後の FS は心拍が止まってから %llu ms)\n", cn, s_nd[cn].n, (unsigned long long)(u / 1000u));
}

/* 見張って引き継ぎを進めるノード: FS の載っている、動いている一番若いもの。引き継ぎの途中では入れ替えない。載っているノードが 1 つも
 * 無ければ、動いている一番若いノード(U27: 仕事が少なくて FS が 1 つのノードだけに載っているとき、それが止まると進める者がいなかった)*/
uint32_t g_fs_lead_any = 1u;   /* 0 = 前の形(`fs leadany 0`。陰性対照)*/
static uint32_t leader(void)
{
    const uint32_t w = __atomic_load_n(&s_rec.watch_by, __ATOMIC_ACQUIRE);
    if (g_fs_lead_any && w != REC_NONE && __atomic_load_n(&s_rec.node, __ATOMIC_ACQUIRE) != REC_NONE && s_nd[w].st == ND_OK) return w;
    for (uint32_t k = 0; k < s_nn; k++) if (s_nd[k].st == ND_OK && fs_core_active(&g_fs_core[k])) return k;
    for (uint32_t k = 0; g_fs_lead_any && k < s_nn; k++) if (s_nd[k].st == ND_OK && g_fs_core[k].job != NULL) return k;
    return REC_NONE;
}

/* 見張る役のノード l の心拍を、ほかのノード me が見る(役が止まると、誰も見つけられなかった。U27)。プロトコルのコアは core0.c が見張る */
static struct { uint64_t seen, t0, last; uint32_t l, div; } __attribute__((aligned(64))) s_lw[FS_NODES_MAX];
static void leader_check(uint32_t me, uint32_t l)
{
    if ((++s_lw[me].div & 63u) != 0u) return;
    const uint64_t now = timer_now(), hb = __atomic_load_n(&s_hb[l].v, __ATOMIC_ACQUIRE);
    const int fresh = s_lw[me].l != l || s_lw[me].seen != hb || ticks_to_us(now - s_lw[me].last) / 100u >= g_fs_dead_ms;   /* 自分が止まっていた間は数えない */
    s_lw[me].last = now;
    s_lw[me].l = l;
    s_lw[me].seen = hb;
    if (fresh || g_fs_core[l].core == s_role) { s_lw[me].t0 = now; return; }
    if (ticks_to_us(now - s_lw[me].t0) / 1000u < g_fs_dead_ms) return;
    uint32_t ok = ND_OK;
    if (!__atomic_compare_exchange_n(&s_nd[l].st, &ok, ND_DOWN, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return;
    s_nd[l].detect_t = s_lw[me].t0;
    osal_log(OSAL_LOG_WARN, "fs: 見張る役のノード %u(コア %u)の心拍が %u ms 止まった(ノード %u が見つけた)。引き継ぐ\n", l, g_fs_core[l].core, g_fs_dead_ms, me);
}

#define SET_HAS(set, i) ((set)[(i) / 64u] >> ((i) & 63u) & 1u)
/* 止まったノードを 1 回分進める */
static void rec_step(uint32_t me)
{
    const uint32_t n = s_rec.node;
    fs_core_t *const cr = &g_fs_core[n];
    switch (s_rec.st) {
    case 0:
        /* コアを止め、ブロック側に締め出させる(そのコアの途中の I/O が終わるまで)。送り手には先に知らせる(捨てる輪へ送らせない)*/
        s_nd[n].by = me;
        smp_spin_lock(&s_part_lock);   /* これより前に始まった参加は、下の段で見える。後のものは ND_OK に戻るまで始まらない(part_join)*/
        s_nd[n].st = ND_RECOVER;
        smp_spin_unlock(&s_part_lock);
        FS_SH_EACH(sh) {
            const uint32_t k = fs_cn_node(sh, n);
            if (sh->state[k] == NS_UP) __atomic_store_n(&sh->state[k], NS_RECOVER, __ATOMIC_RELEASE);
        }
        osal_core_halt(cr->core);
        s_rec.st = 1;
        /* fallthrough */
    case 1: {
        const blk_ops_t *ops = ufs_blk_ops();
        const int r = ops->core_fence ? ops->core_fence(cr->core) : BLK_OK;
        if (r == BLK_EBUSY) return;
        if (r != BLK_OK) osal_log(OSAL_LOG_WARN, "fs: コア %u の締め出しが %d を返した(続ける)\n", cr->core, r);
        /* 送り手からの操作の知らせを捨てる(送り手が出し直す)。ほかのノードからの知らせも捨てる: 作成の頼み(区切り 3)は
         * 頼んだノードが引き継ぎを見て同じ枠で頼み直すので、残すと同じ操作を 2 度受けて操作の列が輪になる(止める試験の
         * copy で、コア 0 の step が戻らなくなった)。解放の記録とその返事、トークンの求めは、届かなければ送り直される */
        SND_EACH(d) {
            ring_discard(EP_SND(snd_id(d)), n);
            if (snd_id(d) == cr->core) snd_lost(d);   /* そのコアの送り手が出していた操作(段階 29.5a)*/
        }
        for (uint32_t k = 0; k < g_fs_sz.nodes; k++) if (k != n) ring_discard(k, n);
        /* 前のジョブは止まったコアに残る。そのコアが戻っても走らないように捨てる(段階 12。枠も返す)*/
        job_discard_halted(cr->job);
        cr->job = NULL;
        cr->move_core1 = 0;
        for (uint32_t w = 0; w < FS_USEW; w++) { cr->act[w] = 0; cr->wake[w] = 0; cr->hot[w] = 0; cr->boot[w] = 0; cr->rset[w] = 0; }
        /* 止まったコアが途中まで変えた組: 使う前に消す(初めに載せた FS が)。送り手への待ちは、送り手が出し直すので捨てる */
        cr->wipe_pos = 0;
        cr->wipe = 1;
        cr->subq_h = cr->nsubq = 0;
        cr->bq_w = 0;
        cr->rxseq = 0;
        for (uint32_t s = 0; s < NSND; s++) cr->sin[s] = cr->sdone[s] = 0;   /* 受けていた操作も、送り手が出し直す */
        fs_alloc_node_lost(n);
        __atomic_fetch_or(&s_dead_cores, 1ull << (cr->core & 63u), __ATOMIC_ACQ_REL);
        fs_snaps_lost(n);
        s_nd[n].left = s_nd[n].n = 0;
        s_rec.pos = 0;
        s_rec.st = 2;
        return;
    }
    case 2:
        /* 載っていた FS を分ける。引き継ぐ FS の一覧は、どれかが mount を始める前に揃える(解放待ちの枠の作り直しが見る)*/
        for (unsigned c = 0; s_rec.pos < FS_SHS && c < 32u; c++, s_rec.pos++) {
            fs_sh_t *const sh = &g_fs_sh[s_rec.pos];
            const uint32_t k = fs_cn_node(sh, n);
            fs_t *const f = sh->fsn[k];
            const uint32_t st = sh->state[k];
            const int on = f->jon || sh->boot[k].busy;
            if (!on && st != NS_RECOVER && st != NS_JOIN) {
                if (st == NS_OFF && sh->state[0] != NS_OFF) {   /* 抜けた後に届いた操作を、返す前に止まった: 送り手に出し直させる */
                    /* 送り手の合わせる先も進める(U30、段階 29.6c)。前は epoch だけを進めたので、このノードがまた参加すると、送り手の
                     * 見終えた epoch と合わないままになり、次に引き継ぐか抜けるまで、このノードへの操作を 1 つも送らなかった */
                    if (!g_fs_old_u30) __atomic_store_n(&sh->up_epoch[k], sh->epoch[k] + 1u, __ATOMIC_RELEASE);
                    epoch_bump(sh, k);
                }
                continue;
            }
            sh->boot[k].busy = 0;
            if (st == NS_RECOVER || st == NS_JOIN) { }
            else if (k != 0 && f->jon && !f->abandon && !sh->shut && st == NS_OFF)
                sh->state[k] = NS_RECOVER;   /* 下りる途中(トークンを返し終えていない): 載せ直して、もう 1 度下ろさせる */
            else {
                const int cut = k == 0 && !f->mounted && !f->detach;
                f->in_use = f->mounted = f->multi = 0;
                f->ops_head = f->ops_tail = NULL;
                f->nops = 0;
                f->ctl_op.p.in_list = 0;
                __atomic_store_n(&f->jon, 0, __ATOMIC_RELEASE);
                if (cut) fs_ext_mount_again(sh->id);   /* 状態を片付けた後で(頼みを受けたコアがすぐに始める)*/
                continue;
            }
            f->jon = 0;
            cr->rset[sh->id / 64u] |= 1ull << (sh->id & 63u);
        }
        if (s_rec.pos < FS_SHS) return;
        s_rec.pos = 0;
        s_rec.st = 3;
        return;
    default: {
        /* このコアで mount し直す(自分のジャーナルの再生 → AG の読み込み → 解放の記録)*/
        const unsigned core = g_fs_core[me].core;
        for (unsigned c = 0; s_rec.pos < FS_SHS && c < 16u; s_rec.pos++) {
            fs_sh_t *const sh = &g_fs_sh[s_rec.pos];
            if (!SET_HAS(cr->rset, sh->id)) continue;
            c++;
            const uint32_t k = fs_cn_node(sh, n);
            fs_node_ag_drop_claims(sh, k);   /* 止まったノードが譲る途中だった求めを下ろす(求めた側が 3 秒待って空き無しにしない)*/
            sh->host[k] = core;
            if (sh->state[k] == NS_JOIN) { fs_join_again(sh, k, core); continue; }
            s_nd[n].left++;
            s_nd[n].n++;
            const int r = fs_mount_node(sh, k, core, 1, rec_mount_cb, &sh->boot[k]);
            if (r != 0) { s_nd[n].left--; rec_lost(sh, k, r); }
        }
        if (s_rec.pos < FS_SHS) return;
        s_nd[n].t0 = 0;
        __atomic_store_n(&s_nd[n].st, ND_OK, __ATOMIC_RELEASE);
        s_rec.node = REC_NONE;   /* 載せ直すのを待たずに、次に止まったノードを引き継げる(載せ直しが、次に止まったノードのトークンを待つことがある)*/
        return;
    }
    }
}

/* ノードのジョブの頭で(ノードが 2 つ以上のとき)。リーダだけが進める */
#define WATCH_US 100u
/* FS の載っていないコアでも、読んでいない操作か返していない知らせがある間は見張る(抜けた直後に止まると、操作に答える者がいない。段階 29.3c)*/
static int cn_pending(uint32_t cn)
{
    if (g_fs_core[cn].job == NULL) return 0;
    if (g_fs_core[cn].nsubq || __atomic_load_n(&g_fs_core[cn].bq_w, __ATOMIC_ACQUIRE)) return 1;
    SND_EACH(d) {
        const fs_ring_t *r = ring_at(EP_SND(snd_id(d)), cn);
        if (__atomic_load_n(&r->w, __ATOMIC_ACQUIRE) != __atomic_load_n(&r->r, __ATOMIC_ACQUIRE)) return 1;
    }
    return 0;
}
void fs_node_watch(uint32_t me)
{
    const uint32_t l = leader();
    if (l != me) {
        if (l != REC_NONE && g_fs_lead_any) leader_check(me, l);
        return;
    }
    const uint64_t now = timer_now();
    if (s_rec.watch_by == me && s_rec.node == REC_NONE && ticks_to_us(now - s_rec.t_watch) < WATCH_US) return;
    if (s_rec.watch_by != me || ticks_to_us(now - s_rec.t_watch) / 500u >= g_fs_dead_ms) {
        /* 自分が見ていなかった間に進んだ心拍は分からない: 数え直す */
        for (uint32_t k = 0; k < s_nn; k++) s_nd[k].t0 = 0;
        if (s_rec.watch_by != me) s_rec.node = REC_NONE;
        s_rec.watch_by = me;
    }
    s_rec.t_watch = now;
    for (uint32_t k = 0; k < s_nn; k++) {
        if (k == me) continue;
        if (s_nd[k].st == ND_RECOVER && s_nd[k].by != me && s_nd[s_nd[k].by].st != ND_OK) s_nd[k].st = ND_DOWN;   /* 引き継いでいたノードが止まった: 自分が初めから */
        if (s_nd[k].st != ND_OK) continue;
        if (!fs_core_active(&g_fs_core[k]) && !cn_pending(k)) { s_nd[k].t0 = 0; continue; }
        const uint64_t hb = __atomic_load_n(&s_hb[k].v, __ATOMIC_ACQUIRE);
        if (hb != s_nd[k].seen || s_nd[k].t0 == 0) { s_nd[k].seen = hb; s_nd[k].t0 = now; continue; }
        if (ticks_to_us(now - s_nd[k].t0) / 1000u >= g_fs_dead_ms) {
            osal_log(OSAL_LOG_WARN, "fs: ノード %u(コア %u)の心拍が %u ms 止まった。引き継ぐ\n", k, g_fs_core[k].core, g_fs_dead_ms);
            s_nd[k].detect_t = s_nd[k].t0;
            s_nd[k].st = ND_DOWN;
        }
    }
    if (s_rec.node == REC_NONE) {   /* 1 つずつ */
        for (uint32_t k = 0; k < s_nn; k++) if (s_nd[k].st == ND_DOWN) { s_rec.node = k; s_rec.st = 0; break; }
        if (s_rec.node == REC_NONE) return;
    }
    rec_step(me);
}

/* ---- mount / unmount(fs_ops.c から)---- */
/* ---- AG の持ち主(段階 12)----
 * 共有の表 sh->ag_own が正(版 4 から手元の写しは持たない)。譲るのは求められたときだけ: 求める側が sh->ag_want を立て、譲る側の
 * 1 つが sh->ag_claim を CAS で取り、その AG の変わったブロックを全部本来の場所へ書いてから(fs_alloc_release_ag)表を書き換えて
 * sh->ag_gift で知らせる。**中身は渡さない**(受け取る側は要る分だけ読む)。受ける側が空きを数えたら claim を下ろす。*/
#define AG_TBL FS_MAX_AGS
uint32_t fs_node_ag_own(fs_sh_t *sh, uint32_t ag) { return __atomic_load_n(fs_ago(sh, ag), __ATOMIC_ACQUIRE); }

void fs_node_ag_dump(fs_t *fs, const char *why, uint64_t need)
{
    fs_sh_t *const sh = fs->sh;
    static uint64_t t_last;
    const uint64_t now = timer_now();
    if (t_last != 0u && ticks_to_us(now - t_last) < 1000000u) return;   /* 1 秒に 1 回 */
    t_last = now;
    osal_log(OSAL_LOG_WARN, "fs%d: %s(要る %llu、自分の空き %llu、全体の空き %llu、譲っている AG %d)\n", fs->node, why,
             (unsigned long long)need, (unsigned long long)fs_free_blocks(fs), (unsigned long long)fs_free_blocks_total(fs), fs->giving);
    for (uint32_t k = 0; k < sh->nn; k++)
        osal_log(OSAL_LOG_WARN, "  ノード %u: 状態 %u 求め %u 求めを取った %u(%llu ms 前)受ける AG %u\n", k, (unsigned)sh->state[k],
                 (unsigned)sh->ag_want[k], (unsigned)sh->ag_claim[k],
                 (unsigned long long)(sh->ag_claim[k] ? ticks_to_us(now - sh->ag_claim_t[k]) / 1000u : 0u), (unsigned)sh->ag_gift[k]);
}

int fs_node_ag_claimed(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    const uint32_t c = __atomic_load_n(&sh->ag_claim[fs->node], __ATOMIC_ACQUIRE);
    return c != 0u && tok_live(sh, c - 1u);
}

/* 止まったノード dead が譲る途中だった求めを片付ける(引き継ぐノードが、止まったノードのコアを締め出した後に呼ぶ)。
 * 譲り手は 本来の場所へ書き終える → 表を受け手に書き換える → 知らせる の順なので、表が受け手になっていれば渡してよい:
 * 代わりに知らせる(前はここで止まると、表では受け手の持ち物なのに受け手は入れず、引き継ぐノードも読み込まず、その AG は
 * 次の mount まで誰も使えなかった)。表が変わっていなければ求めを下ろす(ほかのノードが譲れるように)*/
uint32_t g_fs_ag_settle = 1u;   /* 0 = 代わりに知らせない(前の形、`fs agsettle 0`。陰性対照)*/
void fs_node_ag_drop_claims(fs_sh_t *sh, uint32_t dead)
{
    for (uint32_t k = 0; k < g_fs_sz.nodes; k++) {
        if (__atomic_load_n(&sh->ag_claim[k], __ATOMIC_ACQUIRE) != dead + 1u) continue;
        if (__atomic_load_n(&sh->ag_gift[k], __ATOMIC_ACQUIRE) != 0u) continue;   /* もう渡した: 受ける側が入れて下ろす */
        const uint32_t ag = __atomic_load_n(&sh->ag_claim_ag[k], __ATOMIC_ACQUIRE);
        if (g_fs_ag_settle && ag < AG_TBL && __atomic_load_n(fs_ago(sh, ag), __ATOMIC_ACQUIRE) == (uint8_t)k) {
            __atomic_store_n(&sh->ag_gift[k], ag + 1u, __ATOMIC_RELEASE);
            fs_kick(sh->fsn[k]);
            osal_log(OSAL_LOG_INFO, "fs: ノード %u が表を書き換えて知らせる前に止まった。AG %u をノード %u へ代わりに知らせた\n", dead, ag, k);
            continue;
        }
        uint32_t exp = dead + 1u;
        if (__atomic_compare_exchange_n(&sh->ag_claim[k], &exp, 0u, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            __atomic_store_n(&sh->ag_claim_ag[k], AG_TBL, __ATOMIC_RELEASE);
            osal_log(OSAL_LOG_INFO, "fs: ノード %u が取っていた、ノード %u へ AG を譲る求めを下ろした\n", dead, k);
        }
    }
}

void fs_node_ag_want(fs_t *fs, int v) {
    if ((uint32_t)fs->node >= fs->sh->nt) v = 0;   /* 抜けるノードは求めない(段階 29.3c)*/
    __atomic_store_n(&fs->sh->ag_want[fs->node], (uint32_t)v, __ATOMIC_RELEASE);   /* 2 = 待っても誰も譲らなかった(U25)*/
    if (v) fs_kick_all(fs->sh);
}

static void ag_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    const uint32_t me = (uint32_t)fs->node;
    const uint64_t now = timer_now();
    /* 受ける */
    const uint32_t gift = __atomic_load_n(&sh->ag_gift[me], __ATOMIC_ACQUIRE);
    if (gift && !fs_size_current(fs)) {
        /* 拡張で足した AG かもしれない: 新しい大きさを取り込んでから受ける(段階 16.4)*/
    } else if (gift) {
        const uint32_t ag = gift - 1u;
        fs_alloc_adopt_ag(fs, ag);   /* 引き継ぎの mount が既に数えたものは数え直さない */
        {
            fs->ns.ag_got++;
            fs->ag_hold_t = now;
            __atomic_store_n(&sh->ag_claim_ag[me], AG_TBL, __ATOMIC_RELEASE);
            __atomic_store_n(&sh->ag_gift[me], 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&sh->ag_want[me], 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&sh->ag_claim[me], 0u, __ATOMIC_RELEASE);
            fs->space_t0 = 0;
            fs_wake(fs);
            osal_log(OSAL_LOG_INFO, "fs%u: AG %u を譲り受けた\n", me, ag);
        }
    } else {
        /* 譲り手が止まった・譲れなくなった: 3 秒で下ろす(ほかのノードが譲れるように)*/
        const uint32_t c = __atomic_load_n(&sh->ag_claim[me], __ATOMIC_ACQUIRE);
        if (c && ticks_to_us(now - sh->ag_claim_t[me]) > 3000000u) {
            __atomic_store_n(&sh->ag_claim_ag[me], AG_TBL, __ATOMIC_RELEASE);
            __atomic_store_n(&sh->ag_claim[me], 0u, __ATOMIC_RELEASE);
        }
    }
    /* 譲る */
    if (fs->giving >= 0) {
        const uint32_t to = fs->give_to, ag = (uint32_t)fs->giving;
        if (!tok_live(sh, to) || __atomic_load_n(&sh->ag_claim[to], __ATOMIC_ACQUIRE) != me + 1u) { fs->giving = -1; fs->rf_dry = 0; return; }
        fs_node_stop_point(fs, FS_SP_GIVE);   /* 試験: 求めを取ったまま止める */
        if (fs_alloc_release_ag(fs, ag) != 0) return;
        __atomic_store_n(fs_ago(sh, ag), (uint8_t)to, __ATOMIC_RELEASE);
        __atomic_fetch_add(&sh->ag_gen, 1u, __ATOMIC_ACQ_REL);
        fs_node_stop_point(fs, FS_SP_GIFT);   /* 試験: 表を書き換えた後、知らせる前に止める */
        fs->giving = -1;
        fs_alloc_given(fs, ag);   /* 知らせる前に引く(後だと、受け手が使い始めた分だけ引く数がずれる)*/
        __atomic_store_n(&sh->ag_gift[to], ag + 1u, __ATOMIC_RELEASE);
        fs_kick(sh->fsn[to]);
        fs->ns.ag_given++;
        osal_log(OSAL_LOG_INFO, "fs%u: AG %u をノード %u へ譲った(%llu ms)\n", me, ag, to,
                 (unsigned long long)(ticks_to_us(now - fs->give_t0) / 1000u));
        return;
    }
    if (__atomic_load_n(&sh->ag_want[me], __ATOMIC_ACQUIRE)) return;   /* 自分が足りない */
    if (fs_alloc_hold(fs)) return;
    if (fs->gv_ph || me >= sh->nt) return;   /* まとめて渡している・抜ける(段階 29.3c)*/
    for (uint32_t k = 0; k < sh->nt && k < sh->nn; k++) {
        if (k == me || !__atomic_load_n(&sh->ag_want[k], __ATOMIC_ACQUIRE) || !tok_live(sh, k)) continue;
        if (__atomic_load_n(&sh->ag_claim[k], __ATOMIC_ACQUIRE) || __atomic_load_n(&sh->ag_gift[k], __ATOMIC_ACQUIRE)) continue;
        const int ag = fs_alloc_pick_gift(fs, __atomic_load_n(&sh->ag_want[k], __ATOMIC_ACQUIRE) >= 2u);
        if (ag < 0) return;
        uint32_t z = 0;
        if (!__atomic_compare_exchange_n(&sh->ag_claim[k], &z, me + 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) continue;
        sh->ag_claim_t[k] = now;
        __atomic_store_n(&sh->ag_claim_ag[k], (uint32_t)ag, __ATOMIC_RELEASE);
        fs->giving = ag;
        fs->gv_st = 0;
        fs->give_to = k;
        fs->give_t0 = now;
        return;
    }
}

/* ---- レーンの受け持ち(段階 29.3b)----
 * 前は計算式(レーン * ノードの数 / レーンの数)で決め、mount の間は変えられなかった。表 sh->lane にして、動いたまま渡す。
 * 手順は tools/lane_model.cpp で、止まった場合も含めて全部の状態を調べてある。
 *  (1) 渡す側: 片付けの途中の inode がそのレーンに無いときに、一覧からそのレーンの分を外し、表に渡す先を書く。
 *  (2) 送り手は、渡す先のあるレーンの操作を出さずに待つ。行き違いで届いたものは、渡す側が返す(M_BACK)。
 *  (3) 渡す側: 受けた操作が全部終わるのを待つ。READ / WRITE は、同じファイルのものが同じノードにあることを当てにして、ノードの間は
 *      読みのトークンしか取らない(fs_lock_range)。レーンの記録(次の番号)もトークンが無いので、本来の場所へ書いてキャッシュから捨てる。
 *  (4) 渡す側: 表の受け持ちを書き換える。受ける側は表の番号が変わったのを見て、消しかけの木からそのレーンの分を拾う。
 * ほかのブロックはトークンで守られているので、何もしなくてよい。渡す途中で止まったら、引き継いだノードが (3) から続ける(渡す途中のレーンの
 * 消しかけは拾わない)。最後の 1 本は、抜けるとき(段階 29.3c)だけ渡す(作成を頼まれたときに使う)。
 * いつ渡すか: 元のコアで動いているノードだけに分ける。止まったノードは、引き継いだ後は別のノードと同じコアに載るので、その分を残りの
 * ノードへ分けて渡す。コアが戻れば、mount したときの受け持ちに戻る */
uint32_t g_fs_lane_shake;     /* 試験: この間隔(us)で、どのノードも自分のレーンの 1 本をほかのノードへ渡し続ける(`fs laneshake`)*/
uint32_t g_fs_lane_nodrain;   /* 陰性対照: 受けた操作の終わりを待たない(`fs lanenodrain 1`)*/
uint32_t g_fs_lane_stale;     /* 試験: 送り手が渡す途中の印を見ない = 行き違いを起こし続ける(`fs lanestale 1`)*/
uint32_t g_fs_lane_nobal;     /* 1 = 偏りを直さない(`fs lanebal 0`)*/
uint32_t g_fs_lane_scan;      /* `fs lanescan`: 0 = 渡すノードの印に従う、1 = 受けたレーンを必ず見る、2 = 見ない(陰性対照)*/
#define LANE_BAL_US 5000u
/* 続いたレーンは別々のノードへ。前は続いた範囲で分けたので(l * nt / nlanes)、1 つのノードで動いている間に作ったファイル(親ごとに続いた
 * 8 本のレーンに入る。fs_lane_pick)が、ノードを増やした後も 1 つのノードに残った(8 コアの 1 MiB の WRITE が 3 割遅い。段階 29.5e)*/
static inline uint32_t lane_dflt(const fs_sh_t *sh, uint32_t l) { return l % sh->nt; }

/* 元のコアで動いているノードの一覧。戻り値 = 数。start = mount の初め(まだ載っていないノードは、これから載るコアで見る) */
static uint32_t lane_homes(const fs_sh_t *sh, uint8_t *w, uint64_t *in, int start)
{
    uint32_t nw = 0;
    *in = 0;
    for (uint32_t k = 0; k < sh->nt; k++) {
        const uint32_t cn = fs_node_cn(sh, k);
        if (!start && sh->state[k] != NS_UP) continue;
        if ((start ? fs_node_place(cn, 0) : g_fs_core[cn].core) == node_home(cn)) { w[nw++] = (uint8_t)k; *in |= 1ull << k; }
    }
    return nw;
}
/* レーン l を受け持つべきノード */
static inline uint32_t lane_want(const fs_sh_t *sh, uint32_t l, const uint8_t *w, uint32_t nw, uint64_t in)
{
    const uint32_t d = lane_dflt(sh, l);
    return nw == 0u || (in >> d & 1u) ? d : w[(l / sh->nt + d) % nw];   /* l % nw だと、nt と nw の公約数の分だけ偏る */
}

/* 止まったままのコアのノードには、初めから 1 本だけ割り当てる(mount の直後に渡し直すと、すぐの unmount がそれを待つ)*/
void fs_lanes_init(fs_sh_t *sh)
{
    uint8_t w[FS_NODES_MAX];
    uint64_t in, has = 0;
    const uint32_t nw = lane_homes(sh, w, &in, 1);
    for (uint32_t l = 0; l < FS_LANES_MAX; l++) {
        if (l >= sh->nlanes) { sh->lane[l] = 0; continue; }
        const uint32_t d = lane_dflt(sh, l);
        sh->lane[l] = (uint16_t)(has >> d & 1u ? lane_want(sh, l, w, nw, in) : d);
        has |= 1ull << d;
    }
    if (__atomic_add_fetch(&sh->lane_gen, 1u, __ATOMIC_ACQ_REL) == 0u) sh->lane_gen = 1u;
}

void fs_lanes_sync(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    const uint32_t g = __atomic_load_n(&sh->lane_gen, __ATOMIC_ACQUIRE);
    if (g == fs->lane_seen) return;
    fs->nmyl = 0;
    for (uint32_t l = 0; l < sh->nlanes; l++) {
        const uint64_t bit = 1ull << (l & 63u);
        const uint32_t w = lane_w(sh, l);
        if ((w & 0xFFu) == (uint32_t)fs->node && (w >> 8) != 0u) {
            uint32_t i = 0;
            while (i < fs->nlg && fs->lg[i].lane != l) i++;
            if (i == fs->nlg && fs->nlg < FS_LGS) {   /* 引き継いだノードが渡す途中だった: 続ける */
                fs->lg[i].lane = (uint8_t)l;
                fs->lg[i].to = (uint8_t)((w >> 8) - 1u);
                fs->lg[i].t0 = timer_now();
                fs->nlg++;
                sh->lane_sc[l] = 1;   /* 止まったノードの一覧は分からない: 見てもらう */
            }
        }
        if (w != (uint32_t)fs->node) { fs->lknown[l / 64u] &= ~bit; continue; }
        fs->mylane[fs->nmyl++] = (uint8_t)l;
        if (fs->lknown[l / 64u] & bit) continue;
        fs->lknown[l / 64u] |= bit;
        if (!fs->mounted) continue;   /* mount の途中: 消しかけはこれから全部を見る(MS_ORPHAN)*/
        fs->ns.lane_got++;
        /* 消しかけの無いレーンは見ない。見るにはトークンを 1 本ずつ譲ってもらうので、参加のたびに 255 本を見ると、残ったコアが 1 つの
         * ときに 1.8 秒かかり、unmount がそれを待った(段階 29.3c)*/
        if (g_fs_lane_scan == 2u || (g_fs_lane_scan == 0u && !sh->lane_sc[l])) continue;
        fs->lscan[l / 64u] |= bit;
        fs->lneed[l / 64u] |= bit;
        fs->orphan_ovf = 1;
    }
    fs->lane_seen = g;
}

static void lane_changed(fs_sh_t *sh)
{
    if (__atomic_add_fetch(&sh->lane_gen, 1u, __ATOMIC_ACQ_REL) == 0u) __atomic_add_fetch(&sh->lane_gen, 1u, __ATOMIC_ACQ_REL);
    fs_kick_all(sh);
}

/* (1) 渡し始める。0 = 始めた */
static int lane_give(fs_t *fs, uint32_t l, uint32_t to)
{
    fs_sh_t *const sh = fs->sh;
    if (fs->nlg >= FS_LGS || (fs->nmyl < 2u && (uint32_t)fs->node < sh->nt) || lane_w(sh, l) != (uint32_t)fs->node) return -1;
    if (fs->reap_busy && fs->reap_op.fh.ino != 0u && fs_ino_lane(fs->reap_op.fh.ino) == l) {
        uint32_t i = 0;
        while (i < fs->norphan && fs->orphan[i] != fs->reap_op.fh.ino) i++;
        if (i == fs->norphan || !fs->orphan_far[i]) return -1;   /* 大きいファイルの片付けは長いので、操作を待たせる前に見る */
    }
    /* 受けるノードが消しかけの木を見る必要があるか: 一覧にある、まだ見ていない、見ている途中(引き継ぎの後に全部のレーンを
     * 見るのは、ほかのノードのレーンの分を拾うためで、受け持ちの分は mount で見てある: lscan でなく lneed を見る)。この後にこのレーンのものを消した分は、
     * 受け持ちでないので、消したこのノードが片付ける(fs_drop_link の far)*/
    int sc = (fs->lneed[l / 64u] >> (l & 63u) & 1u) || (fs->reap_busy && fs->reap_op.fh.ino == 0u && fs->reap_op.p.d == l + 1u);
    fs->lneed[l / 64u] &= ~(1ull << (l & 63u));
    for (uint32_t i = 0; i < fs->norphan;) {
        if (fs_ino_lane(fs->orphan[i]) != l || fs->orphan_far[i]) { i++; continue; }
        sc = 1;
        fs->orphan[i] = fs->orphan[--fs->norphan];
        fs->orphan_far[i] = fs->orphan_far[fs->norphan];
    }
    sh->lane_sc[l] = (uint8_t)sc;
    fs->lg[fs->nlg].lane = (uint8_t)l;
    fs->lg[fs->nlg].to = (uint8_t)to;
    fs->lg[fs->nlg++].t0 = timer_now();
    __atomic_store_n(&sh->lane[l], (uint16_t)((uint32_t)fs->node | (to + 1u) << 8), __ATOMIC_RELEASE);
    fs_node_stop_point(fs, FS_SP_LGIVE);
    lane_changed(sh);
    fs_lanes_sync(fs);
    return 0;
}

static void lane_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    fs_lanes_sync(fs);
    if (sh->nn < 2u && fs->nlg == 0u) return;
    for (uint32_t i = 0; i < fs->nlg;) {
        const uint32_t l = fs->lg[i].lane;
        if (fs->lane_ops[l] != 0u && !g_fs_lane_nodrain) { i++; continue; }
        const int b = fs_cb_find(fs, fs->sbc.lown_start + l);
        if (b >= 0) {
            const fs_cb_t *c = &fs->cbs[b];
            if (c->state == CB_READING || c->txn || c->in_commit || c->yhome || c->pinned) { i++; continue; }
            if (c->ckpt) { (void)fs_home_write(fs, (uint32_t)b, IO_YIELD_HOME); i++; continue; }
            fs_cb_drop(fs, (uint32_t)b);
        }
        fs_node_stop_point(fs, FS_SP_LANE);
        __atomic_store_n(&sh->lane[l], (uint16_t)fs->lg[i].to, __ATOMIC_RELEASE);
        fs_node_stop_point(fs, FS_SP_LANED);
        const uint64_t u = get_us_from(fs->lg[i].t0);
        if (u > fs->ns.lane_max_us) fs->ns.lane_max_us = u;
        fs->ns.lane_given++;
        fs->lg[i] = fs->lg[--fs->nlg];
        lane_changed(sh);
    }
    /* 偏りを直す */
    const uint64_t now = timer_now();
    const uint32_t me = (uint32_t)fs->node;
    const int leave = me >= sh->nt;   /* 抜ける: 全部を渡す(段階 29.3c)*/
    const uint32_t rb = __atomic_load_n(&sh->rb_gen, __ATOMIC_ACQUIRE);
    if (!leave && fs->lane_rb == rb && ticks_to_us(now - fs->lane_t) < (g_fs_lane_shake ? g_fs_lane_shake : LANE_BAL_US)) return;   /* 参加の数が変わったら、待たずに見る */
    if (sh->unmounting || fs->frozen || fs->failed || fs->ro || (!leave && !fs_part_ready(sh))) return;
    fs->lane_t = now;
    fs->lane_rb = rb;
    if (g_fs_lane_shake && !leave) {
        fs->lane_rng = fs->lane_rng * 1664525u + 1013904223u + me;
        const uint32_t r = fs->lane_rng >> 8, to = (me + 1u + (r >> 10) % (sh->nn - 1u)) % sh->nn;
        if (fs->nmyl) (void)lane_give(fs, fs->mylane[r % fs->nmyl], to);
        return;
    }
    if ((g_fs_lane_nobal && !leave) || fs->nlg) return;
    uint8_t w[FS_NODES_MAX];
    uint64_t in;
    const uint32_t nw = lane_homes(sh, w, &in, 0);
    if (nw == 0 && !leave) return;
    uint8_t cand[FS_LGS], cto[FS_LGS];
    uint32_t nc = 0;
    for (uint32_t i = 0; i < fs->nmyl && nc < FS_LGS; i++) {
        const uint32_t l = fs->mylane[i], t = lane_want(sh, l, w, nw, in);
        if (t != me && sh->state[t] == NS_UP) { cand[nc] = (uint8_t)l; cto[nc++] = (uint8_t)t; }
    }
    for (uint32_t i = 0; i < nc; i++) (void)lane_give(fs, cand[i], cto[i]);
    if (nc) fs->lane_t = 0;   /* 残りは、渡し終えたらすぐ続ける */
}

/* ---- 参加と離脱(段階 29.3c)----
 * FS を進めるノードは、仕事があるコアだけにする。暇な FS はノード 0 だけが持ち、負荷が増えたら増やし、暇になったら減らす。参加しているのは
 * いつも番号 0..nn-1 で、目標の数 nt はノード 0 が決める。手順は tools/part_model.cpp で、止まった場合も含めて全部の状態を調べてある。
 *
 * 増やす: (1) 置き場を借りて nn を増やす。(2) 新しいノードが空の状態で mount する。(3) 全員が動いたら、AG を番号 % nt に分け直す
 *   (fs_alloc_bulk_*)。(4) その後でレーンを渡す(先に渡すと、AG の無いノードが作成と書きを受ける)。
 * 減らす: nt 以上の番号のノードが、自分で次を進める(leave_step)。
 *   (1) レーンを全部渡す。(2) 全員に「自分宛ての inode の記録と作成の頼みが残っていないか」を尋ね、受けた分を全部片付ける。
 *   (3) AG を全部渡す。(4) 全員に「自分宛ての解放の記録が残っていないか」を尋ね、受けた分を片付ける。(5) unmount と同じ手順で下りる。
 *   尋ねるのは (1) と (3) の後でないといけない: 前に尋ねると、答えた後に古い受け持ちを見て出されるものがある。
 *   全部が下りたら、ノード 0 が nn を減らして置き場を返す。
 * 途中で止まったら: 引き継いだノードが、自分の番号と nt を見て初めからやり直す(どの段も、済んでいれば何もしない)。
 * freeze・unmount・拡張は、増減が落ち着くのを待ってから始め、終わるまで新しい増減を始めさせない(どちらもノード 0 の上で決める)*/
uint32_t g_fs_part_min = 1u;        /* 最少の参加の数(`fs part min`。大きい値 = いつも全部。1 つの FS だけの試験に使う)*/
uint32_t g_fs_part_shake;           /* 試験: この間隔(us)で、参加の数を変え続ける(`fs part shake`)*/
uint32_t g_fs_part_idle_ms = 3000u; /* 仕事がこれだけ無ければ、最少まで減らす */
uint32_t g_fs_part_up = 25u;        /* 参加しているノードの 1 つ当たりの仕事が、コアの何 % で増やすか */
uint32_t g_fs_part_nocf;            /* 陰性対照: 尋ねずに抜ける(`fs part nocf 1`)*/
extern uint32_t g_fs_test_noreap;
#define PART_WIN_US 10000u          /* 仕事を測る間隔 */

uint32_t fs_part_min(uint32_t max) { return g_fs_part_min < 1u ? 1u : g_fs_part_min < max ? g_fs_part_min : max; }
void fs_part_limit(fs_sh_t *sh, uint32_t max) { sh->nmax = max < s_nn ? max : s_nn; }

int fs_part_ready(fs_sh_t *sh)
{
    const uint32_t nn = sh->nn;
    if (nn != sh->nt || sh->pt_chg) return 0;
    for (uint32_t k = 0; k < nn; k++)
        if (__atomic_load_n(&sh->state[k], __ATOMIC_ACQUIRE) != NS_UP || __atomic_load_n(&sh->rb_done[k], __ATOMIC_ACQUIRE) != sh->rb_gen ||
            __atomic_load_n(&sh->ad_ack[k], __ATOMIC_ACQUIRE) != sh->ad_gen) return 0;
    return 1;
}
int fs_part_settled(fs_sh_t *sh)
{
    if (!fs_part_ready(sh)) return 0;
    if (g_fs_lane_nobal || g_fs_lane_shake) return 1;
    uint8_t w[FS_NODES_MAX];
    uint64_t in;
    const uint32_t nw = lane_homes(sh, w, &in, 0);
    if (nw == 0) return 1;
    uint16_t have[FS_NODES_MAX] = { 0 };
    for (uint32_t l = 0; l < sh->nlanes; l++) have[lane_w(sh, l) & 0xFFu]++;
    /* 最後の 1 本は渡さない決まりなので(lane_give)、それが残っているのは分け終えた形(参加の途中でノード 0 のコアが止まった) */
    for (uint32_t l = 0; l < sh->nlanes; l++) { const uint32_t x = lane_w(sh, l); if (x != lane_want(sh, l, w, nw, in) && (x > 0xFFu || have[x] != 1u)) return 0; }
    return 1;
}

/* 抜けるノードの問い合わせに答える: 自分の記録と作成の頼みが、どのノード宛てに残っているか */
static void cf_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    const uint32_t me = (uint32_t)fs->node, r = __atomic_load_n(&sh->cf_req, __ATOMIC_ACQUIRE);
    if (sh->cf_ack[me] == r) return;
    uint64_t pi = fs_mk_targets(fs), pm = 0;
    for (uint32_t i = 0; i < fs->nfiq_out; i++) {
        pm |= 1ull << fs->fiq_out[i].src;
        if (FS_FI_KIND(fs->fiq_out[i].meta) != FS_FI_K_BLK) pi |= 1ull << fs->fiq_out[i].src;
    }
    __atomic_store_n(&sh->cf_pm[me], pm | pi, __ATOMIC_RELEASE);
    __atomic_store_n(&sh->cf_pi[me], pi, __ATOMIC_RELEASE);
    __atomic_store_n(&sh->cf_ack[me], r, __ATOMIC_RELEASE);
}
static void cf_ask(fs_t *fs) { fs->lv_req = __atomic_add_fetch(&fs->sh->cf_req, 1u, __ATOMIC_ACQ_REL); fs_kick_all(fs->sh); }
/* 1 = 全員が「残っていない」と答えた、0 = 待つ、-1 = 残っている(尋ね直す)*/
static int cf_check(const fs_t *fs, int ino)
{
    const fs_sh_t *const sh = fs->sh;
    if (g_fs_part_nocf) return 1;
    int left = 0;
    for (uint32_t j = 0; j < sh->nn; j++) {
        const uint32_t st = __atomic_load_n(&sh->state[j], __ATOMIC_ACQUIRE);
        if (j == (uint32_t)fs->node || (st == NS_OFF && j >= sh->nt)) continue;   /* 先に抜けたもの */
        if (st != NS_UP || (int32_t)(__atomic_load_n(&sh->cf_ack[j], __ATOMIC_ACQUIRE) - fs->lv_req) < 0) return 0;
        if ((__atomic_load_n(ino ? &sh->cf_pi[j] : &sh->cf_pm[j], __ATOMIC_ACQUIRE) >> fs->node) & 1u) left = 1;
    }
    return left ? -1 : 1;
}

/* 番号 % nt が自分でない AG をまとめて渡す。1 = 途中、0 = 渡すものが無くなった */
static int bulk_step(fs_t *fs, uint32_t nt)
{
    switch (fs->gv_ph) {
    case 0:
        if (fs->giving >= 0) return 1;
        fs->gv_pos = 0;
        fs->gv_ph = 1;
        /* fallthrough */
    case 1:
        if (fs_alloc_bulk_count(fs, nt)) return 1;
        if (fs->gv_n == 0) { fs->gv_ph = 0; return 0; }
        fs->gv_nt = nt;
        fs->gv_st = 0;
        fs->gv_ph = 2;
        /* fallthrough */
    case 2:
        if (fs_alloc_release_bulk(fs) != 0) return 1;
        fs->gv_pos = 0;
        fs->gv_ph = 3;
        /* fallthrough */
    default:
        if (fs_alloc_bulk_flip(fs)) return 1;
        fs_node_stop_point(fs, FS_SP_AGB);
        fs->gv_nt = 0;
        fs->gv_free = 0;
        fs->gv_ph = 0;
        fs->rf_dry = 0;
        fs_wake(fs);
        return 0;
    }
}
static void ad_tell(fs_sh_t *sh) { __atomic_add_fetch(&sh->ad_gen, 1u, __ATOMIC_ACQ_REL); fs_kick_all(sh); }

static int lane_any(const fs_sh_t *sh, uint32_t me)   /* 自分の・自分に渡される途中のレーンがある */
{
    for (uint32_t l = 0; l < sh->nlanes; l++) { const uint32_t w = lane_w(sh, l); if ((w & 0xFFu) == me || (w >> 8) == me + 1u) return 1; }
    return 0;
}

static void leave_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    const uint32_t me = (uint32_t)fs->node;
    int r;
    switch (fs->lv_st) {
    case 0:   /* レーンは lane_step が渡す */
        if (fs->nlg || lane_any(sh, me)) return;
        cf_ask(fs);
        fs->lv_st = 1;
        return;
    case 1:
        if ((r = cf_check(fs, 1)) == 0) return;
        if (r < 0 || lane_any(sh, me)) { fs->lv_st = 0; return; }
        if (fs->nops || fs->reap_busy || fs->norphan || fs->orphan_ovf || fs->fi_busy) return;
        for (uint32_t i = 0; i < fs->nfiq_in; i++) if (FS_FI_KIND(fs->fiq_in[i].meta) != FS_FI_K_BLK) return;
        fs->lv_st = 2;
        /* fallthrough */
    case 2:
        __atomic_store_n(&sh->ag_want[me], 0u, __ATOMIC_RELEASE);
        if (fs->gv_ph == 0 && (sh->ag_claim[me] || sh->ag_gift[me])) return;   /* 譲ってもらう途中: 受けてから渡す */
        if (bulk_step(fs, sh->nt)) return;
        ad_tell(sh);
        cf_ask(fs);
        fs->lv_st = 3;
        return;
    case 3:
        if ((r = cf_check(fs, 0)) == 0) return;
        if (r < 0) { cf_ask(fs); return; }
        if (sh->ag_claim[me] || sh->ag_gift[me]) { fs->lv_st = 2; return; }
        if (fs->nfiq_out || fs->nfiq_in || fs->fi_busy || fs->nops) return;
        fs_node_stop_point(fs, FS_SP_LEAVE);
        fs_leave_submit(fs);
        fs->lv_st = 4;
        return;
    default: return;
    }
}

static void part_node_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    const uint32_t me = (uint32_t)fs->node;
    if (sh->unmounting || fs->failed || fs->ro) return;
    /* まとめて渡された AG を、自分の空きに数える */
    const uint32_t g = __atomic_load_n(&sh->ad_gen, __ATOMIC_ACQUIRE);
    if (g != fs->ad_run) { fs->ad_run = g; fs->ad_pos = 0; }
    if (sh->ad_ack[me] != g || fs->ad_seen != g) {
        if (fs_size_current(fs) && !fs_alloc_adopt_scan(fs)) {
            fs->ad_seen = g;
            fs->space_t0 = 0;
            __atomic_store_n(&sh->ad_ack[me], g, __ATOMIC_RELEASE);
            fs_wake(fs);
            fs_kick(sh->fsn[0]);
        }
    }
    if (me >= sh->nt) { leave_step(fs); return; }
    const uint32_t b = __atomic_load_n(&sh->rb_gen, __ATOMIC_ACQUIRE);
    if (sh->rb_done[me] != b && !bulk_step(fs, sh->nt)) {
        ad_tell(sh);
        __atomic_store_n(&sh->rb_done[me], b, __ATOMIC_RELEASE);
        fs_kick(sh->fsn[0]);
    }
}

static void part_set(fs_sh_t *sh, uint32_t nt)
{
    sh->pt_t0 = timer_now();
    if (!g_fs_part_shake) sh->pt_t = 0;
    sh->pt_chg = 1;
    if (nt > sh->nt) sh->pt_up_n++; else sh->pt_down_n++;
    sh->pt_dir = nt > sh->nt;
    __atomic_store_n(&sh->nt, nt, __ATOMIC_RELEASE);
    fs_kick_all(sh);
}
/* 仕事の量から、参加の数を決める(落ち着いているときだけ呼ぶ)*/
static uint32_t part_decide(fs_sh_t *sh)
{
    const uint64_t now = timer_now();
    const uint32_t nn = sh->nn, lo = fs_part_min(sh->nmax);
    if (g_fs_part_shake) {
        if (g_fs_test_noreap) return nn;   /* 消しかけを片付けない試験の間は、抜けられない */
        if (ticks_to_us(now - sh->pt_t) < g_fs_part_shake) return nn;
        sh->pt_t = now;
        sh->pt_rng = sh->pt_rng * 1664525u + 1013904223u + sh->id;
        return sh->nmax < 2u ? nn : 1u + (nn + (sh->pt_rng >> 8) % (sh->nmax - 1u)) % sh->nmax;   /* 今と違う数 */
    }
    if (nn < lo) return sh->pt_fail_t && ticks_to_us(now - sh->pt_fail_t) < 1000000u ? nn : lo;
    const uint64_t el = now - sh->pt_t;
    if (sh->pt_t && ticks_to_us(el) < PART_WIN_US) return nn;
    uint64_t ld = 0, cb = 0;
    for (uint32_t k = 0; k < nn; k++) { ld += __atomic_load_n(&sh->ld[k], __ATOMIC_RELAXED); cb += __atomic_load_n(&g_fs_core[fs_node_cn(sh, k)].busy, __ATOMIC_RELAXED); }
    const uint64_t dl = ld - sh->pt_ld, dc = cb - sh->pt_cb;
    const int base = sh->pt_t == 0;
    sh->pt_t = now;
    sh->pt_ld = ld;
    sh->pt_cb = cb;
    if (base) { sh->pt_idle_t = now; sh->pt_hot = 0; return nn; }
    /* 増やす: この FS の仕事が 1 ノード当たり g_fs_part_up %、またはコアが(ほかの FS と合わせて)半分以上塞がっていて、この FS が 5 % 以上。
     * 続けて 2 回(20 ms)で、4 倍まで */
    if (nn < sh->nmax && (dl * 100u >= el * g_fs_part_up * nn || (dc * 2u >= el * nn && dl * 20u >= el * nn)) &&
        !(sh->pt_fail_t && ticks_to_us(now - sh->pt_fail_t) < 1000000u)) {
        if (++sh->pt_hot >= 2u) { sh->pt_hot = 0; return nn * 4u < sh->nmax ? nn * 4u : sh->nmax; }
    } else sh->pt_hot = 0;
    /* 減らす: 全部を合わせてもコア 1 つの 5 % 未満が続いた */
    if (dl * 20u >= el) sh->pt_idle_t = now;
    else if (nn > lo && ticks_to_us(now - sh->pt_idle_t) / 1000u >= g_fs_part_idle_ms) return lo;
    return nn;
}
/* 止まったコアから s_part_lock を取り上げたとき(段階 29.6d): 参加を始めているところだったら、頼みが出来上がっていれば出し、
 * いなければ取り消す(ノード 0 の step がやり直す)。載せるコアが受け取った後(arm が下りた)は触らない */
static struct { fs_sh_t *volatile sh; volatile uint32_t k; } s_pj;
static void part_fix(void)
{
    fs_sh_t *const sh = s_pj.sh;
    if (sh == NULL) return;
    fs_boot_t *const b = &sh->boot[s_pj.k];
    if (sh->state[s_pj.k] == NS_JOIN && b->arm) {
        if (b->busy) fs_boot_post(b);
        else fs_node_set_off(sh, s_pj.k);
    }
    s_pj.sh = NULL;
}
/* ノード k の参加を始める */
static void part_join(fs_sh_t *sh, uint32_t k)
{
    const uint32_t cn = fs_node_cn(sh, k);
    smp_spin_lock(&s_part_lock);
    if (s_nd[cn].st == ND_OK) {
        sh->boot[k].arm = 1;
        s_pj.k = k;
        __atomic_store_n(&s_pj.sh, sh, __ATOMIC_RELEASE);
        const unsigned core = fs_node_place(cn, 0);
        fs_node_set_state(sh, k, 0, core);
        const int r = fs_join_start(sh, k, core);
        if (r != 0) {
            osal_log(OSAL_LOG_ERR, "fs: FS %u のノード %u の mount を始められない(%d)\n", sh->id, k, r);
            fs_node_set_off(sh, k);
            sh->join_err = (int)k;
        }
        __atomic_store_n(&s_pj.sh, NULL, __ATOMIC_RELEASE);
    }
    smp_spin_unlock(&s_part_lock);
}
/* ノード 0 の step から。どこで止まって引き継がれてもよいように、毎回、今の状態から次にすることを決める */
static void part_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    if (sh->unmounting || fs->failed || fs->ro || sh->shut) return;
    const uint32_t nn = sh->nn, nt = sh->nt;
    const uint32_t bad = (uint32_t)__atomic_exchange_n(&sh->join_err, 0, __ATOMIC_ACQ_REL);
    if (bad) {   /* 参加できない: そのノードの手前まで減らし、しばらく増やさない */
        sh->pt_fail_t = timer_now();
        if (bad < nt) { sh->pt_chg = 1; __atomic_store_n(&sh->nt, bad, __ATOMIC_RELEASE); fs_kick_all(sh); }
        return;
    }
    if (nn < nt) {
        nx_add(sh, nt);
        if (sh->nn < nt) { sh->pt_fail_t = timer_now(); __atomic_store_n(&sh->nt, sh->nn, __ATOMIC_RELEASE); }   /* 置き場が尽きた: 借りられた分だけ */
        return;
    }
    int up = 1;
    for (uint32_t k = 1; k < nt; k++) {
        const uint32_t st = __atomic_load_n(&sh->state[k], __ATOMIC_ACQUIRE);
        if (st != NS_UP) up = 0;
        if (st == NS_OFF && fs_node_gone(sh, k)) part_join(sh, k);
    }
    if (nn > nt) {
        round_try(sh);
        for (uint32_t k = nt; k < nn; k++) if (!fs_node_gone(sh, k)) return;
        smp_spin_lock(&s_part_lock);
        int ok = 1;
        for (uint32_t k = nt; k < nn; k++) {
            ok &= fs_node_gone(sh, k);
            if (__atomic_load_n(&sh->own[k].v, __ATOMIC_RELAXED)) osal_log(OSAL_LOG_WARN, "fs: FS %u の抜けたノード %u に空き %lld が残っている\n", sh->id, k, (long long)sh->own[k].v);
        }
        if (ok) fs_node_trim(sh, nt);
        smp_spin_unlock(&s_part_lock);
        round_try(sh);   /* 抜けたノードの印だけを待っていたかもしれない */
        return;
    }
    if (!up) return;
    if (sh->pt_chg) {
        sh->pt_chg = 0;
        __atomic_add_fetch(&sh->rb_gen, 1u, __ATOMIC_ACQ_REL);
        fs_kick_all(sh);
        return;
    }
    if (!fs_part_ready(sh)) return;
    if (sh->pt_t0) {
        const uint64_t u = get_us_from(sh->pt_t0);
        uint64_t *const mx = sh->pt_dir ? &sh->pt_up_us : &sh->pt_down_us;
        if (u > *mx) *mx = u;
        sh->pt_t0 = 0;
        if (g_fs_part_shake) sh->pt_t = timer_now();   /* 試験の間隔は、落ち着いてから数える */
        fs_kick_all(sh);   /* レーンを分け直させる */
    }
    if (fs->ctl_op.p.in_list || fs->frozen || fs->rsz_busy || fs_size_pending(sh)) return;
    const uint32_t want = part_decide(sh);
    if (want != nt) part_set(sh, want);
}

/* mount の前(ノード 0 のコアで): FS ごとの共有の状態を初めに戻す。大きい表は mount の操作が区切って消す(fs_node_tables_clear)。
 * 輪とノードの数はノードごとに 1 組なので、ほかの FS が動いていないときだけ触る(段階 17.1c)*/
int fs_node_reset_shared(fs_sh_t *sh, uint64_t nblocks)
{
    fs_node_trim(sh, 1);
    if (!fs_node_others(sh)) {
        /* 輪の残りを捨てる。FS の無いコアも輪を読んでいるので、読む側の位置を進めるだけにする(重なって読まれたものは世代で捨てられる)*/
        for (uint32_t n = 0; n < g_fs_sz.nodes; n++) {
            for (uint32_t i = 0; i < EP_SND(NSND); i++) ring_discard(i, n);
            SND_EACH(d) ring_discard(n, EP_SND(snd_id(d)));
        }
        for (uint32_t k = 0; k < FS_NODES_MAX; k++) s_stop[k] = 0;
        s_nn = s_cfg_n;
    }
    /* 起点: ノード 0 の一番少ないコア(同じなら番号の若いもの)。止まっているコアは避ける(段階 29.3c)*/
    if (!__atomic_load_n(&sh->fsn[0]->jon, __ATOMIC_ACQUIRE)) {
        uint32_t cnt[FS_NODES_MAX] = { 0 }, best = FS_NODES_MAX;
        FS_SH_EACH(x) if (x != sh && fs_sh_taken(x->id)) cnt[x->base % s_nn]++;
        for (uint32_t c = 0; c < s_nn; c++)
            if (!(s_dead_cores >> (node_home(c) & 63u) & 1u) && (best == FS_NODES_MAX || cnt[c] < cnt[best])) best = c;
        sh->base = best == FS_NODES_MAX ? 0u : best;
        if (sh->fsn[0]->cn != sh->base) {
            g_fs_core[sh->fsn[0]->cn].use[sh->id].fs = &s_fs_none;
            fs_core_bind(sh->fsn[0], sh->base);
        }
    }
    sh->nt = sh->nmax = 1;
    sh->pt_chg = 0;
    sh->pt_t = sh->pt_t0 = sh->pt_fail_t = sh->pt_idle_t = 0;
    sh->pt_hot = 0;
    sh->pt_rng = sh->id * 7919u + (uint32_t)timer_now();
    sh->rb_gen = sh->ad_gen = sh->cf_req = 0;
    sh->agc_ok = 0;
    sh->own_tr = 0;
    sh->join_err = 0;
    for (uint32_t k = 0; k < FS_NODES_MAX; k++) { sh->rb_done[k] = sh->ad_ack[k] = sh->cf_ack[k] = 0; sh->ld[k] = 0; sh->own[k].v = 0; }
    static uint64_t s_mid;
    sh->mid = ++s_mid;
    sh->gen++;
    sh->ag_gen = 1;
    sh->q_on = 0;
    sh->q_n = 0;
    for (uint32_t k = 0; k < FS_NODES_MAX; k++) { sh->ag_want[k] = 0; sh->ag_claim[k] = 0; sh->ag_gift[k] = 0; sh->ag_claim_ag[k] = AG_TBL; }
    for (uint32_t k = 0; k < FS_NODES_MAX; k++) {
        sh->state[k] = NS_OFF;
        sh->epoch[k] = 0;
        sh->up_epoch[k] = 0;
        sh->um_ep[k] = 0;
        sh->rescan[k] = 0;
        sh->freeze_ack[k] = 0;
    }
    /* 捨てた FS(ufs_abandon)に出していた操作が残っていれば外す(試験だけ)*/
    SND_EACH(d) {
        fs_sndq_t *const q = snd_q(d, sh);
        if (q->n == 0u) continue;
        q->pend_h = q->pend_t = q->infl = NULL;
        q->n = 0;
    }
    epoch_tell(sh);   /* epoch を 0 に戻したので、送り手に合わせさせる */
    sh->round = 1;
    sh->round_mask = 0;
    sh->round_req = 0;
    sh->freeze_req = 0;
    sh->unmounting = 0;
    sh->um_cb = NULL;
    sh->shut = sh->ro = 0;
    sh->join_left = -1;
    for (uint32_t k = 0; k < FS_NODES_MAX; k++) sh->prio[k] = 0;
    /* 前の mount のノード 0 がまだ資源を返している間は、トークンの表もそのまま使う(返し終えてから消す)*/
    if (sh->tok_cn && __atomic_load_n(&sh->fsn[0]->jon, __ATOMIC_ACQUIRE)) return 0;
    tok_free(sh);
    return s_nn > 1u ? tok_alloc(sh, nblocks) : 0;
}

/* トークンの表(16 MiB まで)を区切って消す。前は mount の呼び出しの中で一度に消していて、ほかの FS が動いているコア 0 を
 * 数 ms 止める(段階 17.1c)。1 ノードのときはトークンの表を使わないので消さない */
int fs_node_tables_clear(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    const uint32_t p = fs->tbl_pos++, t_n = fs_tok_slots(sh) / 8192u;
    if (p < t_n) kmemset(sh->tok + (size_t)p * 8192u, 0, 8192u * sizeof(fs_tok_t));
    return p + 1u < t_n;
}

/* 送り手のジョブを用意する(mount の前。ノード 0 が送り手と別のコアに載ることがある。段階 29.3c)*/
int fs_node_sub_ready(unsigned sub_core)
{
    (void)sub_core;   /* プロトコルのコアは送り手 0 の載っているコア(初めはコア 0。プロトコルのコアの停止で移る)*/
    if (s_nn <= 1u) return 0;
    SND_EACH(d) {
        if (d->job != NULL) continue;
        job_t *const j = job_spawn(sub_step, d, "fs-sub");
        if (j == NULL) return -VFS_ENOSPC;
        job_pin_to_core(j, snd_id(d));
        __atomic_store_n(&d->job, j, __ATOMIC_RELEASE);
    }
    if (s_role_job == NULL) {
        s_role_job = job_spawn(role_step, NULL, "fs-role");
        if (s_role_job == NULL) return -VFS_ENOSPC;
        job_pin_to_core(s_role_job, s_role);
    }
    return 0;
}
/* FS を 1 つも載せていないコントローラ(2 台構成の、所有者でない側)でも、送り手を立ててプロトコルのコアの停止に備える(段階 29.6b)。0 = できた */
int fs_node_idle_ready(void)
{
    if (s_nn <= 1u && s_cfg_n > 1u && !fs_node_others(NULL)) s_nn = s_cfg_n;
    return s_nn > 1u ? fs_node_sub_ready(0u) : -VFS_EINVAL;
}
/* ノード 0 の mount が終わった */
void fs_node_start(fs_t *fs0)
{
    fs0->sh->host[0] = fs0->core;
    __atomic_store_n(&fs0->sh->state[0], NS_UP, __ATOMIC_RELEASE);
}

void fs_node_set_state(fs_sh_t *sh, uint32_t k, int up, unsigned core)
{
    sh->host[k] = core;
    __atomic_store_n(&sh->state[k], up ? NS_UP : NS_JOIN, __ATOMIC_RELEASE);
}

/* unmount を始める: 送り手は新しい操作を受けない。ノードはまだ動いている(互いの解放の記録やトークンのやり取りを
 * 続ける。前はここで全部を OFF にしていて、ほかのノードへ記録を送れずに止まった)*/
void fs_node_unmount_begin(fs_sh_t *sh)
{
    sh->unmounting = 1;
    fs_kick_all(sh);
}

/* ノードが下りた(心拍が止まっても引き継がない)*/
void fs_node_set_off(fs_sh_t *sh, uint32_t k)
{
    if (k < FS_NODES_MAX) __atomic_store_n(&sh->state[k], NS_OFF, __ATOMIC_RELEASE);
}

/* ノード src のコアからノード dst へ操作を送る(ノードの管理の操作。unmount など)*/
int fs_node_post_op(fs_sh_t *sh, uint32_t src, uint32_t dst, vfs_op_t *op)
{
    const fs_msg_t m = MSG(sh, M_OP, 0, (uint64_t)(uintptr_t)op, 0, 0);
    return ring_push(fs_node_cn(sh, src), fs_node_cn(sh, dst), &m);
}

/* unmount の前: 全部のノードで、この FS の操作・orphan の解放・解放の記録のやり取り・知らせが無い(ほかのノードの仕事を
 * 生まない)。輪にはほかの FS の知らせも混ざって空にならないので、輪の書きの位置を覚え、そこまで読まれるのを待つ(段階 17.1c)。
 * ほかのコアの値を読むので目安だが、2 回続けて見る。ノード 0 の unmount だけが呼ぶ。1 = 無い */
int fs_node_quiet(fs_sh_t *sh)
{
    for (uint32_t k = 0; k < sh->nn; k++) {
        const fs_t *f = fs_node_fs(sh, k);
        if (f->nops > (k == 0 ? 1u : 0u) || f->reap_busy || f->norphan || f->orphan_ovf || f->nfiq_out || f->nfiq_in || f->fi_busy ||
            f->nlg || (sh->nn > 1u && f->lane_seen != sh->lane_gen)) {
            sh->q_on = 0;
            sh->q_n = 0;
            return 0;
        }
    }
    if (sh->q_on) {
        for (uint32_t s = 0; s < s_nn; s++) for (uint32_t k = 0; k < sh->nn; k++)
            if ((int32_t)(__atomic_load_n(&ring_at(s, fs_node_cn(sh, k))->r, __ATOMIC_ACQUIRE) - sh->q_w[s][k]) < 0) return 0;
        sh->q_on = 0;
        if (++sh->q_n >= 2u) { sh->q_n = 0; return 1; }
    }
    for (uint32_t s = 0; s < s_nn; s++) for (uint32_t k = 0; k < sh->nn; k++) sh->q_w[s][k] = __atomic_load_n(&ring_at(s, fs_node_cn(sh, k))->w, __ATOMIC_ACQUIRE);
    sh->q_on = 1;
    return 0;
}

/* 下りたノード: 持っているトークンと求めの印を全部返す(checkpoint の後なので中身は本来の場所にある)。表の全部を見るので区切る
 * (段階 17.1d。前は 1 回で 1.4 ms かかり、同じコアのほかの FS を止めた)。1 = 続きがある */
int fs_node_release_step(fs_t *fs)
{
    fs_sh_t *const sh = fs->sh;
    const uint64_t me = 1ull << fs->node;
    const uint32_t ns = fs_tok_slots(sh);
    /* 1 枠を 16 バイトの不可分の読みで見るので、16,384 枠では 115 us かかった(抜けるのは動いている間なので、50 us に収める。段階 29.3c)*/
    for (uint32_t n = 0; fs->tok_pos < ns && n < 4096u; n++, fs->tok_pos++) {
        fs_tok_t w = tload(sh, fs->tok_pos);
        for (;;) {
            fs_tok_t nw = w;
            if (w.hold & me) { nw.hold &= ~me; nw.st &= ~TS_WR; }
            if (ts_mode(&w) && ts_node(&w) == (uint32_t)fs->node) nw.st &= ~TS_REQ_MASK;
            if ((nw.hold == w.hold && nw.st == w.st) || tcas(sh, fs->tok_pos, &w, nw)) break;
        }
    }
    if (fs->tok_pos < ns) return 1;
    fs->nwant = 0;
    fs->nyld = 0;
    sh->prio[fs->node] = 0;
    return 0;
}

int fs_node_all_up(fs_sh_t *sh)
{
    for (uint32_t k = 0; k < sh->nn; k++) if (sh->state[k] != NS_UP) return 0;
    return !sh->unmounting;
}

int fs_node_idle(fs_sh_t *sh)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* sh->unmounting を立ててから数を見る(fs_node_submit と対)*/
    SND_EACH(d) if (__atomic_load_n(&snd_q(d, sh)->n, __ATOMIC_ACQUIRE)) return 0;
    return 1;
}

/* ---- 表示 ---- */
void fs_node_dump(fs_sh_t *sh, void (*pr)(const char *fmt, ...))
{
    uint64_t lane_held = 0, lane_back = 0, resub = 0, answered = 0, gate = 0, full = 0, routed[FS_NODES_MAX] = { 0 };
    uint32_t npend = 0;
    SND_EACH(d) {   /* 動いているコアの値を読むので目安 */
        lane_held += d->lane_held; lane_back += d->lane_back; resub += d->resubmits; answered += d->answered; gate += d->gate_waits; full += d->full;
        for (uint32_t k = 0; k < FS_NODES_MAX; k++) routed[k] += d->routed[k];
        npend += snd_q(d, sh)->n;
    }
    pr("fsnodes: ノード 0 の multi %d mounted %d 操作 %u 送り手の操作 %u、設定 %u(", fs_node_fs(sh, 0)->multi, fs_node_fs(sh, 0)->mounted, fs_node_fs(sh, 0)->nops, npend, s_cfg_n);
    for (uint32_t k = 0; k < s_cfg_n; k++) pr("%s%u", k ? "," : "", s_cfg_core[k]);
    pr(")、参加 %u(目標 %u、上限 %u、起点のコア %u。増やした %llu 回 最長 %llu us、減らした %llu 回 最長 %llu us)、心拍の期限 %u ms、stamp %llu、周回 %llu(求め %llu、印 0x%llx)\n", sh->nn, sh->nt, sh->nmax, sh->base,
       (unsigned long long)sh->pt_up_n, (unsigned long long)sh->pt_up_us, (unsigned long long)sh->pt_down_n, (unsigned long long)sh->pt_down_us, g_fs_dead_ms,
       (unsigned long long)fs_stamp_now(sh), (unsigned long long)fs_node_round(sh), (unsigned long long)sh->round_req, (unsigned long long)sh->round_mask);
    pr("  送り手: 渡す途中のレーンで待たせた %llu 回、返ってきた %llu\n", (unsigned long long)lane_held, (unsigned long long)lane_back);
    pr("  送り手ごとの操作:");
    SND_EACH(d) {
        uint64_t t = 0;
        for (uint32_t k = 0; k < FS_NODES_MAX; k++) t += d->routed[k];
        if (t) pr(" [%u]コア %u %llu%s", snd_id(d), snd_id(d), (unsigned long long)t, d->drain ? "(捨てている)" : "");
    }
    pr("\n");
    pr("  引き継ぎ %llu 回(最長 %llu ms)、出し直し %llu、確定済みで答えた %llu、送り手: 門で待った %llu、輪が一杯 %llu\n",
       (unsigned long long)s_recoveries, (unsigned long long)(s_rec_us_max / 1000u), (unsigned long long)resub,
       (unsigned long long)answered, (unsigned long long)gate, (unsigned long long)full);
    unsigned shown = 0;
    if (npend) SND_EACH(d) {   /* 残っている操作(動いているコアの表を読むので目安)*/
        if (snd_q(d, sh)->n == 0u) continue;
        pr("  送り手 %u の残り %u(待つ印 %d、epoch を見終えた:", snd_id(d), snd_q(d, sh)->n, (int)((d->pendw[sh->id / 64u] >> (sh->id & 63u)) & 1u));
        for (uint32_t k = 0; k < sh->nn; k++) pr(" %u/%u", snd_seen(d, sh)[k], sh->epoch[k]);
        pr("):");
        for (uint32_t i = 0; i < FS_REG && shown < 24u; i++) {
            const vfs_op_t *const op = d->tab[i];
            if (op == NULL || op->p.sh != sh) continue;
            shown++;
            pr(" [%s ino %llu 出した %d ノード %u 門 %u 終わり %u 送り手 %u]", vfs_op_name(op->type), (unsigned long long)op->fh.ino, op->p.in_list, op->p.fnode, op->p.gate, op->p.fin, op->p.snd);
        }
        pr("\n");
    }
    for (uint32_t k = 0; k < sh->nn; k++) {
        const fs_t *f = fs_node_fs(sh, k);
        pr("  node %u: %s コア %u epoch %u 送った操作 %llu、操作 %u、トークン 取得 %llu 待ち %llu 昇格 %llu 違反 %llu "
           "handle で待った %llu、返した %llu(書き %llu 捨て %llu、最長 %llu us、古い操作のため待った %llu、錠を外した %llu(記録のため %llu))、知らせ 受 %llu 送 %llu 溢れ %llu、"
           "予備 %u(補充 %llu)、解放の記録 出 %llu(残り %u)受 %llu 返事 %llu、AG 譲った %llu 受けた %llu 求めた %llu 断った %llu、"
           "step 最大 %llu us(%s)50 us 超 %llu(1 つの操作 %llu / 積み %llu / jnl %llu)<50 %llu <100 %llu >=100 %llu、ノードの処理 最大 %llu us 50 us 超 %llu\n",
           k, s_nsname[sh->state[k] < 5u ? sh->state[k] : 0], sh->host[k], sh->epoch[k], (unsigned long long)routed[k], f->nops,
           (unsigned long long)f->ns.tok_gets, (unsigned long long)f->ns.tok_waits, (unsigned long long)f->ns.tok_upgrades,
           (unsigned long long)f->ns.tok_violations, (unsigned long long)f->ns.tok_wait_handle, (unsigned long long)f->ns.yields,
           (unsigned long long)f->ns.yield_homes, (unsigned long long)f->ns.yield_drops, (unsigned long long)f->ns.yield_max_us, (unsigned long long)f->ns.yield_defer,
           (unsigned long long)f->ns.lock_backoffs, (unsigned long long)f->ns.fi_backoffs, (unsigned long long)f->ns.msgs_in, (unsigned long long)f->ns.msgs_out, (unsigned long long)f->ns.msg_full,
           f->npool, (unsigned long long)f->ns.pool_fills, (unsigned long long)f->ns.fi_out, f->nfiq_out,
           (unsigned long long)f->ns.fi_in, (unsigned long long)f->ns.fi_acks,
           (unsigned long long)f->ns.ag_given, (unsigned long long)f->ns.ag_got, (unsigned long long)f->ns.ag_wants, (unsigned long long)f->ns.ag_enospc,
           (unsigned long long)f->st.step_max_us, f->st.slow_name, (unsigned long long)f->st.steps_over50,
           (unsigned long long)f->st.over50_single, (unsigned long long)f->st.over50_accum, (unsigned long long)f->st.over50_jnl,
           (unsigned long long)f->st.step_hist[3], (unsigned long long)f->st.step_hist[4], (unsigned long long)f->st.step_hist[5],
           (unsigned long long)f->ns.nstep_max_us, (unsigned long long)f->ns.nstep_over50);
        pr("    作成を頼んだ %llu(自分で作った %llu、名前がぶつかった %llu)、削除を頼んだ %llu、同じファイルか: 覚えで分かった %llu / inode を読んだ %llu、inode の記録を当てた %llu、"
           "mount で捨てた作りかけ %llu\n", (unsigned long long)f->ns.mk_remote, (unsigned long long)f->ns.mk_local,
           (unsigned long long)f->ns.mk_collide, (unsigned long long)f->ns.rm_remote, (unsigned long long)f->ns.only_fast,
           (unsigned long long)f->ns.only_read, (unsigned long long)f->ns.fi_ino,
           (unsigned long long)f->st.pend_dropped);
        pr("    レーン: 受け持ち %u 本(渡す途中 %u)、渡した %llu(最長 %llu us)、受けた %llu、行き違いで返した %llu、受け持ち違反 %llu\n", f->nmyl, f->nlg,
           (unsigned long long)f->ns.lane_given, (unsigned long long)f->ns.lane_max_us, (unsigned long long)f->ns.lane_got,
           (unsigned long long)f->ns.lane_back, (unsigned long long)f->ns.lane_viol);
        int any = 0;
        for (int t = 1; t < VFS_OP_MAX_; t++)
            if (f->st.op_max_us[t] > 50u) { pr("%s%s %llu us", any ? "、" : "    50 us を超えた操作: ", vfs_op_name(t), (unsigned long long)f->st.op_max_us[t]); any = 1; }
        if (any) pr("\n");
    }
    /* 表の持ち主が読み込んでいない AG(受ける途中のものを除く。段階 12: 譲る途中で止まったときの調べ)*/
    if (sh->nn > 1u) {
        const fs_t *f0 = fs_node_fs(sh, 0);
        uint32_t lost = 0;
        for (uint32_t ag = 0; ag < f0->sbc.ag_count && ag < AG_TBL; ag++)
            if ((*fs_ago(sh, ag)) < sh->nn && sh->ag_gift[(*fs_ago(sh, ag))] != ag + 1u && fs_agt(sh, ag)->cnt != (*fs_ago(sh, ag)) + 1u) lost++;
        pr("  AG: 所有者が数えていない %u 個、組(枚数/使える空き/入れた回数/記録に回した解放):", lost);
        for (uint32_t k = 0; k < sh->nn; k++) {
            const fs_t *f = fs_node_fs(sh, k);
            pr(" %u/%u/%llu/%llu", f->nhot, f->hot_use, (unsigned long long)f->st.hot_loads, (unsigned long long)f->st.free_deferred);
        }
        pr("、求め / 取った / 受ける:");
        for (uint32_t k = 0; k < sh->nn; k++) pr(" %u/%u/%u", (unsigned)sh->ag_want[k], (unsigned)sh->ag_claim[k], (unsigned)sh->ag_gift[k]);
        pr("\n");
    }
}

uint64_t fs_node_violations(fs_sh_t *sh)
{
    uint64_t v = 0;
    for (uint32_t k = 0; k < sh->nn; k++) v += fs_node_fs(sh, k)->ns.tok_violations + fs_node_fs(sh, k)->ns.lane_viol;
    return v;
}

/* 止まったときの待ちの関係(試験)。ほかのコアが動いている間に読むので、値は目安 */
void fs_node_dump_wait(fs_sh_t *sh, void (*pr)(const char *fmt, ...))
{
    for (uint32_t k = 0; k < sh->nn; k++) {
        const fs_t *f = fs_node_fs(sh, k);
        pr("  node %u: prio %llu、待ち %u、返す途中 %u、操作 %u\n", k, (unsigned long long)sh->prio[k], f->nwant, f->nyld, f->nops);
        pr("    参加: 状態 %u、分け直し %u/%u、引き取り %u/%u、問い合わせ %u/%u(記録 %llx 頼み %llx)、抜ける段 %u(番号 %u)、まとめて渡す %u/%u(%u 個、解放待ち %u)、レーン %u + 途中 %u、"
           "消しかけ %u(片付け中 %d、溢れ %d)、記録 出 %u 受 %u\n", sh->state[k], sh->rb_done[k], sh->rb_gen, sh->ad_ack[k], sh->ad_gen, sh->cf_ack[k], sh->cf_req,
           (unsigned long long)sh->cf_pm[k], (unsigned long long)sh->cf_pi[k], f->lv_st, f->lv_req, f->gv_ph, f->gv_st, f->gv_n, f->nbusy, f->nmyl, f->nlg,
           f->norphan, f->reap_busy, f->orphan_ovf, f->nfiq_out, f->nfiq_in);
        for (uint32_t i = 0; i < f->nwant && i < 32u; i++) {
            const fs_tok_t w = tload(sh, f->want[i].slot);
            pr("    待つ 枠 %u(%s)持つ %llx%s 求め %u/%d\n", f->want[i].slot, f->want[i].mode == TK_W ? "書き" : "読み",
               (unsigned long long)w.hold, w.st & TS_WR ? " 書き" : "", ts_node(&w), ts_mode(&w));
        }
        for (uint32_t i = 0; i < f->nyld && i < 32u; i++) {
            const fs_tok_t w = tload(sh, f->yld[i].slot);
            pr("    返す 枠 %u(先 %u)持つ %llx%s 求め %u/%d 錠 %d 古い %d\n", f->yld[i].slot, f->yld[i].io, (unsigned long long)w.hold,
               w.st & TS_WR ? " 書き" : "", ts_node(&w), ts_mode(&w), ino_locked(f, f->yld[i].slot), senior(f, f->yld[i].slot));
            uint32_t it[2] = { 0, 0 };
            for (int b; !fs_tok_is_ino(sh, f->yld[i].slot) && (b = fs_cb_slot_next((fs_t *)f, f->yld[i].slot, it)) >= 0;) {
                const fs_cb_t *c = &f->cbs[b];
                if (c->state != CB_VALID || c->txn || c->in_commit || c->yhome || c->ckpt)
                    pr("      ブロック %llu 状態 %d txn %llu 確定中 %d 戻し %d ckpt %d\n", (unsigned long long)c->blkno, c->state, (unsigned long long)c->txn, c->in_commit, c->yhome, c->ckpt != 0);
            }
        }
        for (uint32_t i = 0; i < f->nfiq_in && i < 6u; i++)
            pr("    受けた記録 出し手 %u 番号 %llu 状態 %u(当てた %llu)\n", f->fiq_in[i].src, (unsigned long long)f->fiq_in[i].seq,
               f->fiq_in[i].st, (unsigned long long)f->fi_applied[f->fiq_in[i].src]);
        for (uint32_t i = 0; i < f->nfiq_out && i < 6u; i++)
            pr("    出した記録 持ち主 %u 番号 %llu 状態 %u\n", f->fiq_out[i].src, (unsigned long long)f->fiq_out[i].seq, f->fiq_out[i].st);
        pr("    fi_busy %d mounted %d、txn を始める条件: ckpt 求め %d 状態 %d 確定中 %d 予備 %u 待ちの数 %u(空き %d)解放の記録の空き %d"
           " 凍結 %d 空きを待つ %d 譲る AG %d\n", f->fi_busy, f->mounted, f->ckpt_req, f->ckpt_state, f->committing, f->npool, f->nbusy,
           fs_busy_room((fs_t *)f), fs_fi_room((fs_t *)f, 160u) == 0, f->frozen, f->space_t0 != 0, f->giving);
        unsigned n = 0;
        for (const vfs_op_t *op = f->ops_head; op != NULL && n < 4096u; op = op->p.next, n++)
            if (n < 64u)
            pr("    操作 %s tkt %llu 状態 %d/%d 待ち %d(%s %u 行)錠 %u(%llu)handle %u 出し直し %u 起 %u/%u mrd %u\n", vfs_op_name(op->type),
               (unsigned long long)op->p.tkt, (int)op->off, op->p.state, op->p.wait, op->p.why >= 100000u ? "fs_file.c" : "fs_ops.c",
               op->p.why % 100000u, op->p.nlocks, (unsigned long long)op->p.locks[0], op->p.handle, op->p.restarts, (unsigned)op->p.wait_gen, (unsigned)f->event_gen, op->p.mrd);
        {
            uint32_t used = 0, run = 0, best = 0;
            for (uint32_t i = 0; i < f->cr->nslots; i++) {
                if (f->cr->io_used[i]) { used++; run = 0; } else if (++run > best) best = run;
            }
            pr("    データの枠: 使用 %u / %u(続いた空きの最大 %u)、I/O の枠 %s、出している I/O %u、ブロック側に断られた %d\n", used,
               f->cr->nslots, best, f->cr->io_free_head < f->cr->nios ? "あり" : "無し", f->io_inflight, f->blk_busy);
            pr("    解放待ち %u(確定 %llu、周回 %llu、空きを待った %llu)", f->nbusy, (unsigned long long)f->committed_seq,
               (unsigned long long)fs_node_round(sh), (unsigned long long)f->st.enospc_waits);
            for (uint32_t i = 0; i < f->nbusy && i < 4u; i++)
                pr("、[%llu +%u %s%s txn %llu]", (unsigned long long)f->busy[i].blk, f->busy[i].len, f->busy[i].meta ? "メタ" : "データ",
                   f->busy[i].unmap ? " UNMAP 中" : "", (unsigned long long)f->busy_txn[i]);
            pr("\n");
        }
    }
}

void fs_locks(void)
{
    extern void fs_ops_locks(void);
    smp_lock_reg(&s_nx_lock, "fs-nodes", nx_fix);
    smp_lock_reg(&s_agc_lock, "fs-agtab", agc_fix);
    smp_lock_reg(&s_part_lock, "fs-part", part_fix);
    fs_ops_locks();
}

/* 自己検査: 参加の置き場と AG の表の、印と一覧の食い違いの数 */
uint32_t fs_node_check(void)
{
    uint32_t bad = 0, use = 0, got = 0;
    for (uint32_t i = 0; i < s_nx_n; i++) use += s_nx_use[i];
    FS_SH_EACH(sh) for (uint32_t k = 1; k < FS_NODES_MAX; k++) {
        const int on = sh->fsn[k] != &s_fs_none;
        bad += on != (k < sh->nn);
        if (on) { got++; bad += !s_nx_use[sh->fsn[k] - s_fs_nx]; }
    }
    bad += use != got;
    use = got = 0;
    for (uint32_t i = 1; i < FS_AGC_N; i++) use += s_agc_use[i];
    FS_SH_EACH(sh) { got += sh->agc_n; for (uint32_t i = 0; i < sh->agc_n; i++) bad += !s_agc_use[sh->agc[i]]; }
    return bad + (use != got);
}
/* 自己検査の操作(使っていない FS で。段階 29.6d)*/
void fs_node_lktest(int op, uint32_t id, uint32_t n)
{
    fs_sh_t *const sh = &g_fs_sh[id];
    if (op == 0) nx_add(sh, n);
    else if (op == 1) fs_node_trim(sh, n);
    else if (op == 2) (void)fs_node_ag_map(sh, n * FS_AGC_AGS);
    else if (op == 3) agc_free(sh);
    else if (op == 6) s_nn = g_fs_sz.nodes;
    else if (op == 4) part_join(sh, n);
    else if (op == 5) { if (sh->state[n] == NS_JOIN) { fs_boot_cancel(&sh->boot[n]); fs_node_set_off(sh, n); } }
}
/* 参加を始めた形か: 0 = 始めていない、1 = 頼みが出ている、-1 = どちらでもない(誰も進めない)*/
int fs_node_join_look(uint32_t id, uint32_t k)
{
    const fs_sh_t *const sh = &g_fs_sh[id];
    if (sh->state[k] == NS_OFF) return 0;
    return sh->state[k] == NS_JOIN && sh->boot[k].busy && fs_boot_posted(&sh->boot[k]) ? 1 : -1;
}
