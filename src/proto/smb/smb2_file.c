/*=================================================================
 * SMB2 のファイルの操作(段階 9)。CREATE / CLOSE / READ / WRITE / FLUSH / QUERY_INFO / SET_INFO /
 * QUERY_DIRECTORY / IOCTL / CHANGE_NOTIFY / LOCK。形は MS-SMB2 2.2.13〜2.2.40、情報の形は MS-FSCC 2.4 / 2.5。
 *
 * FS の操作は非同期: submit() が sl->r.op を FS へ出して cont を置き、完了で smb2_resume() → cont が続きをする。
 * パスは共有の根から 1 つずつ LOOKUP する(CREATE と RENAME の行き先)。
 * 開いたもの(open_t)は FileId(Persistent = 表の番号 | 世代 << 32、Volatile = 乱数)で引く。
 * 名前は UTF-8 で持ち、区切りは '/' に直す。
 * ===============================================================*/
#include "vfs_undo.h"   /* 一番初めに(書き込みの記録。段階 29.6a)*/
#include "smb_int.h"
#include "smb2.h"
#include "smb_share.h"
#include "osal.h"
#include "klib.h"
#include "vfs_share.h"
#include "vfs_fwd.h"
#include "vfs_part.h"
#include "kpool.h"
#include "klock.h"

#ifndef SMB_OPENS
#define SMB_OPENS 16384u  /* 1,024 台の客 × 16(U17)。客は close を遅らせるので(cifs は約 1 秒)、いま使っている数より多く要る */
#endif
_Static_assert(SMB_OPENS % 64u == 0u && SMB_OPENS < 0xFFFFu, "使っている印は 64 個ずつ、鎖の番号は 16 ビット");
#define NAME_MAX_ 255u
#define PATH_MAX_ 1024u

/* CreateDisposition / CreateAction / CreateOptions / FileAttributes(MS-SMB2 2.2.13、MS-FSCC 2.6)*/
enum { DISP_SUPERSEDE = 0, DISP_OPEN = 1, DISP_CREATE = 2, DISP_OPEN_IF = 3, DISP_OVERWRITE = 4, DISP_OVERWRITE_IF = 5 };
enum { ACT_SUPERSEDED = 0, ACT_OPENED = 1, ACT_CREATED = 2, ACT_OVERWRITTEN = 3 };
enum { CO_DIRECTORY_FILE = 0x1u, CO_NON_DIRECTORY_FILE = 0x40u, CO_DELETE_ON_CLOSE = 0x1000u };
enum { FA_READONLY = 0x1u, FA_HIDDEN = 0x2u, FA_SYSTEM = 0x4u, FA_DIRECTORY = 0x10u, FA_ARCHIVE = 0x20u, FA_NORMAL = 0x80u, FA_TEMPORARY = 0x100u };
enum { IT_FILE = 1, IT_FS = 2, IT_SECURITY = 3, IT_QUOTA = 4 };
enum { QD_RESTART = 0x1u, QD_SINGLE = 0x2u, QD_INDEX = 0x4u, QD_REOPEN = 0x10u };

typedef struct {
    int      in_use;
    uint32_t gen;
    uint64_t vol;              /* FileId の Volatile */
    /* セッション / ツリーの番号・持ち主(hi)・切れた durable(disc と期限)・CreateGuid がある(has_cg)は、表を順に見ずに
     * 引けるよう open_t の外の配列へ移した(段階 10、PLAN.md 7.1 の区切り D。下の「開いたものを引く仕組み」)*/
    vfs_fs_t fs;
    vfs_fh_t fh;
    vfs_fh_t parent;           /* 名前で消す / 名前を変えるための親 */
    uint8_t  is_dir;
    uint8_t  doc;              /* 閉じるときに消す(delete-on-close)*/
    uint8_t  dpend;            /* 消す途中(MS-FSA の File.DeletePending): SET_INFO で付けた、または delete-on-close の開いたものを
                                * 閉じて受け渡された。作るときの FILE_DELETE_ON_CLOSE だけではまだ立たない(ほかの開きは断らない。
                                * dirlease.unlink_*_initial_and_close)*/
    uint8_t  root;             /* 共有の根 */
    uint32_t access;
    uint32_t share;
    uint8_t  oplock;           /* 与えた OplockLevel(0xFF = リース)*/
    uint8_t  stat;             /* 属性だけの開き(ブレークを起こさない)*/
    uint8_t  written;          /* 書いた(閉じるときに MODIFIED を知らせる)*/
    uint8_t  docpk_set;        /* docpk がある */
    uint8_t  docpk[16];        /* delete-on-close を付けた開いたもののリースの ParentLeaseKey(消すときに親のディレクトリの
                                * リースのどれをブレークしないかを決める。下の「ディレクトリのリース」)*/
    uint8_t  mtime_fixed;      /* 書き込みの時刻を固定した(SET_INFO で時刻を入れた / -1 で止めた。-2 で戻す)。この開いたものからの
                                * 書き込み・大きさの変更では mtime を進めない(MS-FSA の UserSetModificationTime)*/
    /* durable(下の「durable handle」)*/
    uint8_t  dur;              /* 0 = 無し、1 = v1、2 = v2 */
    uint8_t  act;              /* 開いたときの CreateAction(再送の応答に使う)*/
    uint32_t dur_ms;           /* 切れてから残す長さ */
    uint32_t uid;              /* 開いた利用者(繋ぎ直しで照らす)*/
    uint32_t share_gen;        /* 開いた共有(別の共有からは繋ぎ直せない。段階 17.2)*/
    uint8_t  cguid[16];        /* 開いた接続の ClientGuid */
    uint8_t  create_guid[16];  /* v2 の CreateGuid(あるかどうかは s_o_cg)*/
    uint64_t pos;              /* FilePositionInformation */
    uint8_t  replay_ok;        /* CREATE の再送に同じ開いたものを返せる(ほかの要求で使うまで。replay.replay6)*/
    uint8_t  lseq[64];         /* LOCK の LockSequence(durable のとき。0 = 無効、それ以外 = 番号 + 1)*/
    uint16_t chseq;            /* ChannelSequence(MS-SMB2 3.3.5.2.10)*/
    uint32_t sh_id;            /* 段階 13.3: 所有者の表の共有モードの番号(0 = 置いていない)*/
    /* 名前つきのストリーム(下の「名前つきのストリーム」): fh = ストリーム、base = 元のファイル、sdir = ストリームのディレクトリ。
     * parent / leaf / path は元のファイルのもの */
    uint8_t  is_stream;
    uint8_t  bdoc;             /* ストリームの開いたものが、元のファイルを消す役を受け渡された */
    uint8_t  bdir;             /* 元のファイルはディレクトリ */
    vfs_fh_t base, sdir;
    char     sname[NAME_MAX_ + 1u];
    char     leaf[NAME_MAX_ + 1u];
    char     path[PATH_MAX_];  /* 共有の根からの名前('/' 区切り。根は "")*/
    /* QUERY_DIRECTORY の続き */
    uint64_t dir_cookie;
    uint8_t  dir_eof;
    uint8_t  dir_any;          /* これまでに 1 つでも返した */
    uint8_t  dir_started;
    char     pattern[NAME_MAX_ + 1u];
} open_t;

static open_t s_open[SMB_OPENS];
static uint32_t s_open_gen;

static int fh_eq(const vfs_fh_t *a, const vfs_fh_t *b) { return a->ino == b->ino && a->fsid == b->fsid; }
/* 開いたもののファイル(ストリームなら元のファイル)*/
static const vfs_fh_t *file_of(const open_t *o) { return o->is_stream ? &o->base : &o->fh; }

/* ---- どのコアからも触るための錠(段階 29.5d、PLAN.md 3.8 の (8c))----
 * 要求は接続のコアが区間(vsec_enter)の中で進める。このファイルの状態の守り方:
 *   - 開いたもの・持ち主・範囲ロックと、その鎖と数: そのファイル(ストリームの開いたものはストリーム)の区画のロック。open_get / open_of が、
 *     返す開いたもののファイルのロックを取る。別のファイルを見るときは fl_to() で持ち替える(同時に持つのは 1 つだけ)。**持ち替えると
 *     前のファイルの開いたものは消えうる**ので、戻ったら open_of() で引き直す。FS へ出すとき(submit)と、要求 1 つを進め終えたとき
 *     (smb2_file_leave)に放す
 *   - 見張り(CHANGE_NOTIFY)の表: s_ntl。CreateGuid とリースキーの鎖: 桶ごとの錠(s_cgl・s_hkl)。短い名前の控え: s_snl
 *     錠の順は、ファイルの区画 → これらのどれか 1 つ → 待つ要求の錠(smb2.c の s_al)
 *   - 表の全体を見るもの(セッションの片付け・durable の期限と繋ぎ直し・ディレクトリの名前の変更)と、2 つのファイルの状態を一緒に変える
 *     もの(名前つきのストリームの開く・閉じる・名前の変更)は、プロトコルのコアの独占の中で(vsec_excl。ロックは要らない)
 *   - 親のディレクトリのリースのブレーク(dl_break)は、自分のファイルのロックを放してから行う(smb2_file_leave)*/
#define DLQ 4u
typedef struct {
    uint32_t held;             /* 持っているファイルの区画 + 1 */
    uint32_t nd;
    struct { vfs_fh_t dir; int has; uint8_t keep[16]; } dl[DLQ];   /* ブレークする親 */
} __attribute__((aligned(64))) fcore_t;
static fcore_t s_fc[SMP_MAX_CORES];
static void fl_drop(void)
{
    fcore_t *const f = &s_fc[smp_core_index()];
    if (f->held == 0u) return;
    const uint32_t p = f->held - 1u;
    f->held = 0;
    vpart_funlock(p);
}
/* ファイル fh の区画のロックに持ち替える(もう持っていれば何もしない)*/
static void fl_to(const vfs_fh_t *fh)
{
    if (vsec_excl()) return;
    fcore_t *const f = &s_fc[smp_core_index()];
    const vfs_lkey_t k = { fh->fsid, fh->ino };
    if (f->held == vpart_file(&k) + 1u) return;
    fl_drop();
    f->held = vpart_flock(&k) + 1u;
}

/* 統計はコアごとに数え、表示で合計する */
typedef struct {
    struct { uint64_t opened, created, closed, reads, writes, rbytes, wbytes, dir_entries, renames, deletes, submit_fail, ren_others, only_miss; } st;
    struct { uint64_t quick, walk, bad; } sumst;
    struct { uint64_t events, overflows, replies; } nt;
    struct { uint64_t leases, oplocks, breaks, acks, timeouts, waits, write_breaks; } ol;
    struct { uint64_t asks, granted, denied, busy, recalls, recalls_rx, polls, wrote; } sh;
    struct { uint64_t breaks; } dl;
    struct { uint64_t granted, disconnected, reconnected, expired, purged, replays; } dh;
    struct { uint64_t stored, store_fail, used, stale; } sdst;   /* 置いた / 置けなかった / 問い合わせで使った / 合わなかった */
    struct { uint64_t scans, found, recalled; } snst;
    struct { uint64_t keys, copies, bytes; } cc;
    uint64_t lock_set, lock_conflict, lock_unlock, lock_wait, dop_full;
    uint64_t die_many;         /* 分けて閉じた数 */
} __attribute__((aligned(64))) fst_t;
static fst_t s_fst[SMP_MAX_CORES];
#define FST (s_fst[smp_core_index()])
#define s_st FST.st
#define s_sumst FST.sumst
#define s_nt FST.nt
#define s_ol FST.ol
#define s_sh FST.sh
#define s_dl FST.dl
#define s_dh FST.dh
#define s_sdst FST.sdst
#define s_snst FST.snst
#define s_cc FST.cc
#define s_lock_set FST.lock_set
#define s_lock_conflict FST.lock_conflict
#define s_lock_unlock FST.lock_unlock
#define s_lock_wait FST.lock_wait
#define s_dop_full FST.dop_full
#define s_die_many FST.die_many

/* ---- 開いたものを引く仕組み(段階 10、PLAN.md 7.1 の区切り D)----
 * 1,024 台の客を繋ぐため、開いたもの・持ち主・ロックの表は 16,384 個ある(段階 10 で 4,096、U17 で 16,384)。open_t は 1 個約 2.1 KiB(path などを含む)
 * あるので、頭から順に全部を触ると 1 回の要求で数十 us かかり 50 us の規則を破る。そこで探し方の種類ごとに引き方を持つ:
 *   - ファイルの ID(fsid・ino)で探すもの: ハッシュの桶から辿る鎖(表の番号 + 1 でつなぐ)。fh(開いたもの自身)の鎖と、
 *     ストリームの base(元のファイル)の鎖の 2 本。fh / base を書き換えたら o_link_file() で掛け直す
 *   - CreateGuid: ハッシュの桶から辿る鎖(o_cg_put)
 *   - セッション・ツリー・切れた durable の期限: open_t から外へ移した小さい配列(影)を順に見る。セッションの片付けと
 *     ディレクトリの名前の変更は 64 個ずつまとめて比べ(eq64)、期限は何 step かに分けて見る(U17)。
 *     open_t の側に欄を残さないので、影を通さない読み書きはコンパイルで分かる
 *   - 持ち主(hi): 持ち主ごとの開いたものの鎖(下の「oplock とリース」の o_set_hi)
 *   - パスの頭の一致(ディレクトリの名前の変更): 祖先の各段のパスのハッシュ(o_set_path)
 *   - 空きの探しと数: 使っている番号のビット表と数
 * 段階 29.4(vfs_part.h): 開いたもの・持ち主・ロックは「ファイルの状態」で、ファイルの ID で引く鎖と数は、鍵のファイルの区画ごとに持つ
 * (ストリームの開いたものは、ストリームの区画の fh の鎖と、元のファイルの区画の base の鎖に入る)。CreateGuid とリースキーの鎖は、桶が
 * そのまま組(桶の番号 % VPART_GROUPS)になるので 1 つのまま。空きは kpool、区画をまたぐ数と印は原子的に変える。
 * 引いたものには前と同じ条件をもう一度そのまま照らす(ハッシュの衝突で余計に当たっても結果は変わらない)。
 * 「最初に当たったもの」を返すところは、当たったうちの番号のいちばん小さいものを選ぶ(順に見ていたときと同じもの)*/
#define FB_BITS 14u
#define FB_N    (1u << FB_BITS)   /* CreateGuid・リースキーの桶の数 */
#define FP_BITS 12u
#define FP_N    (1u << FP_BITS)   /* ファイルの ID の桶の数(区画ごと)*/
typedef struct { uint16_t prev, next; } lnk_t;   /* 鎖の前と次(表の番号 + 1。0 = 無し)*/

static uint32_t fbkt(uint64_t fsid, uint64_t ino)
{
    return (uint32_t)(((ino ^ (fsid * 0xC2B2AE3D27D4EB4Full)) * 0x9E3779B97F4A7C15ull) >> (64u - FP_BITS));
}
/* ファイルの区画 */
static uint32_t fpart(uint64_t fsid, uint64_t ino) { return vpart_own(VPART_FILE, vpart_fgrp(fsid, ino)); }
#define A_INC(v) (void)__atomic_fetch_add(&(v), 1u, __ATOMIC_RELAXED)
#define A_DEC(v) (void)__atomic_fetch_sub(&(v), 1u, __ATOMIC_RELAXED)
#define A_GET(v) __atomic_load_n(&(v), __ATOMIC_RELAXED)

/* 鎖へ足す: 番号の小さい順の位置へ(頭から順に見ていたときと同じ順に辿れる。ブレークを送る順などを変えないため)*/
static void lnk_add(lnk_t *l, uint16_t *head, uint32_t i)
{
    uint32_t p = 0, c = *head;
    while (c != 0 && c - 1u < i) { p = c; c = l[c - 1u].next; }
    l[i].prev = (uint16_t)p;
    l[i].next = (uint16_t)c;
    if (p == 0) *head = (uint16_t)(i + 1u); else l[p - 1u].next = (uint16_t)(i + 1u);
    if (c != 0) l[c - 1u].prev = (uint16_t)(i + 1u);
}
/* 鎖の頭へ足す(順に意味の無い鎖。足すのが速い)*/
static void lnk_push(lnk_t *l, uint16_t *head, uint32_t i)
{
    const uint32_t c = *head;
    l[i].prev = 0;
    l[i].next = (uint16_t)c;
    if (c != 0) l[c - 1u].prev = (uint16_t)(i + 1u);
    *head = (uint16_t)(i + 1u);
}
static void lnk_del(lnk_t *l, uint16_t *head, uint32_t i)
{
    const uint32_t p = l[i].prev, n = l[i].next;
    if (p == 0) *head = (uint16_t)n; else l[p - 1u].next = (uint16_t)n;
    if (n != 0) l[n - 1u].prev = (uint16_t)p;
    l[i].prev = l[i].next = 0;
}

static uint64_t s_oused[SMB_OPENS / 64u];   /* 使っている開いたもの(in_use と同じ)*/
static uint32_t s_open_n;                   /* 使っている数(表示)*/
static uint32_t s_o_si[SMB_OPENS], s_o_ti[SMB_OPENS];   /* セッション / ツリーの番号(open_t の si / ti を移した)*/
static uint32_t s_o_cg[SMB_OPENS];          /* CreateGuid のハッシュ | 1(0 = CreateGuid が無い。open_t の has_cg を移した)*/
static uint64_t s_o_dl[SMB_OPENS];          /* 切れた durable を閉じる期限(0 = 切れていない。open_t の disc と期限を移した)*/
static uint32_t s_o_hi[SMB_OPENS];          /* oplock / リースの持ち主(表の番号 + 1、0 = 無し。open_t の hi を移した)*/
static lnk_t    s_o_fl[SMB_OPENS], s_o_bl[SMB_OPENS], s_o_hl[SMB_OPENS];   /* fh・base・持ち主の鎖 */
static uint16_t s_o_fb[SMB_OPENS], s_o_bb[SMB_OPENS];   /* 入っている fh / base の桶 + 1(0 = 入っていない)*/
static uint16_t s_o_fg[SMB_OPENS], s_o_bg[SMB_OPENS];   /* そのファイルの組(いまの区画は表で引く)*/
#define s_o_bg VU_ST(s_o_bg)
static uint16_t s_ofh_head[VPART_MAX][FP_N], s_obs_head[VPART_MAX][FP_N];
#define OPH_LV 8u
static uint32_t s_oph[OPH_LV][SMB_OPENS];   /* パスの 1〜8 段目までの頭のハッシュ(段ごとに並べる。1 段を見るのは 64 KiB)*/
static uint16_t s_odep[SMB_OPENS];          /* パスの段の数(0 = 共有の根か、使っていない)*/

/* 片付け(段階 15.3): 多くの開いたものを一度に閉じるとき、印だけ付けて step ごとに少しずつ閉じる(smb2_file_reap)。
 * die = これから閉じる(セッションはもう無い)、det = その中で durable なら切れた形で残すかを見る、
 * del = ロックや oplock は外し終え、消す枠(s_dop)が空くのを待つ(その間に開く客には DELETE_PENDING)*/
static uint64_t s_odie[SMB_OPENS / 64u], s_odet[SMB_OPENS / 64u], s_odel[SMB_OPENS / 64u];
static uint32_t s_odie_n, s_odel_n;
static int bit_has(const uint64_t *b, uint32_t i) { return kpool_has(b, i); }
static void bit_off(uint64_t *b, uint32_t i, uint32_t *n)
{
    const uint64_t m = 1ull << (i & 63u);
    if (__atomic_fetch_and(&b[i >> 6], ~m, __ATOMIC_RELAXED) & m) __atomic_fetch_sub(n, 1u, __ATOMIC_RELAXED);
}
static void bit_on(uint64_t *b, uint32_t i, uint32_t *n) { if (kpool_claim(b, i)) __atomic_fetch_add(n, 1u, __ATOMIC_RELAXED); }
static uint32_t bit_first(const uint64_t *b)
{
    for (unsigned w = 0; w < SMB_OPENS / 64u; w++) if (b[w]) return w * 64u + (unsigned)__builtin_ctzll(b[w]);
    return SMB_OPENS;
}

static inline uint32_t oix(const open_t *o) { return (uint32_t)(o - s_open); }
#define O_SI(o) s_o_si[oix(o)]
#define O_TI(o) s_o_ti[oix(o)]
static int o_disc(const open_t *o) { return s_o_dl[oix(o)] != 0; }
static int o_has_cg(const open_t *o) { return s_o_cg[oix(o)] != 0; }
static uint32_t cg_hash(const uint8_t *g)
{
    const uint64_t x = (kld_le64(g) ^ (kld_le64(g + 8) * 0xC2B2AE3D27D4EB4Full)) * 0x9E3779B97F4A7C15ull;
    return (uint32_t)(x >> 32) | 1u;
}
/* CreateGuid のハッシュの鎖(U17。durable を求める CREATE のたびに引くので、表を順に見ない)*/
static lnk_t    s_o_cl[SMB_OPENS];
static uint16_t s_ocg_head[FB_N];
#define KL_N 64u   /* 桶ごとの錠(桶の番号 % KL_N)*/
typedef struct { volatile uint32_t l; } __attribute__((aligned(64))) kl_t;
static kl_t s_cgl[KL_N];
static void kl_take(kl_t *a, uint32_t b) { (void)klock_take(&a[b % KL_N].l); }
static void kl_give(kl_t *a, uint32_t b) { klock_give(&a[b % KL_N].l); }
static uint32_t cg_bkt(uint32_t h) { return h >> (32u - FB_BITS); }
static void o_cg_put(uint32_t i, uint32_t h)   /* h = 0 なら外す */
{
    if (s_o_cg[i] == h) return;
    if (s_o_cg[i]) {
        const uint32_t b = cg_bkt(s_o_cg[i]);
        kl_take(s_cgl, b);
        lnk_del(s_o_cl, &s_ocg_head[b], i);
        s_o_cg[i] = 0;
        kl_give(s_cgl, b);
    }
    if (h) {
        const uint32_t b = cg_bkt(h);
        kl_take(s_cgl, b);
        s_o_cg[i] = h;
        lnk_push(s_o_cl, &s_ocg_head[b], i);
        kl_give(s_cgl, b);
    }
}
static void o_set_cg(open_t *o) { o_cg_put(oix(o), cg_hash(o->create_guid)); }   /* create_guid を入れた後に呼ぶ */

/* a[0..63] のうち v と同じものの印(64 個をまとめて比べる)*/
static uint64_t eq64(const uint32_t *a, uint32_t v)
{
    typedef uint32_t v4_t __attribute__((vector_size(16), aligned(4), may_alias));
    const v4_t k = { v, v, v, v }, bit = { 1u, 2u, 4u, 8u };
    uint64_t m = 0;
    for (unsigned j = 0; j < 64u; j += 4u) {
        const v4_t r = (v4_t)(*(const v4_t *)(a + j) == k) & bit;
        m |= (uint64_t)(r[0] | r[1] | r[2] | r[3]) << j;
    }
    return m;
}

/* 候補を辿る: fh(base)の ID がこれの開いたもの(桶が同じだけのものも混じる。条件は呼ぶ側が照らす)。c = 番号 + 1 */
#define O_FH_EACH(c, k) for (uint32_t c = s_ofh_head[fpart((k)->fsid, (k)->ino)][fbkt((k)->fsid, (k)->ino)]; c; c = s_o_fl[c - 1u].next)
#define O_BS_EACH(c, k) for (uint32_t c = s_obs_head[fpart((k)->fsid, (k)->ino)][fbkt((k)->fsid, (k)->ino)]; c; c = s_o_bl[c - 1u].next)

/* ファイルの桶ごとの開きの数(U17): 0〜2 = 読む / 書く / 消す開き、3〜5 = そのうちほかの読み / 書き / 消しを許さないもの、
 * 6 = 消す途中、7 = 属性だけでない開き。同じファイルを何千も開いているときも、衝突しないことを鎖を辿らずに決める。
 * 桶にはほかのファイルの分も混じるので、数が 0 でなければ鎖を辿って決める。開いたものの分は s_o_sum に覚え、
 * access / share / doc / dpend / stat / fh を変えたら o_sum() で直す */
static uint16_t s_fsum[VPART_MAX][FP_N][8];
static uint8_t  s_o_sum[SMB_OPENS];
static uint32_t s_fsum_n;                   /* 数の合計(表示。開いたものが無ければ 0)*/
static uint32_t acc3_of(uint32_t a);
/* 開いたもの i の桶の数(いまの区画のもの)*/
static uint16_t *o_fsum(uint32_t i) { return s_fsum[vpart_own(VPART_FILE, s_o_fg[i])][s_o_fb[i] - 1u]; }
static void o_sum_put(uint32_t i, uint32_t v)
{
    uint16_t *c = o_fsum(i);
    uint32_t m = 0, p = 0;
    for (uint32_t d = s_o_sum[i] & ~v; d; d &= d - 1u) { c[__builtin_ctz(d)]--; m++; }
    for (uint32_t d = v & ~(uint32_t)s_o_sum[i]; d; d &= d - 1u) { c[__builtin_ctz(d)]++; p++; }
    if (p != m) (void)__atomic_fetch_add(&s_fsum_n, p - m, __ATOMIC_RELAXED);
    s_o_sum[i] = (uint8_t)v;
}
static void o_sum(const open_t *o)
{
    const uint32_t i = oix(o);
    if (!s_o_fb[i]) return;
    const uint32_t a3 = acc3_of(o->access);
    o_sum_put(i, a3 | (a3 ? (~o->share & 7u) << 3 : 0u) | ((o->doc && o->dpend) ? 0x40u : 0u) | (o->stat ? 0u : 0x80u));
}

/* fh / base の鎖に掛け直す(作った後と、o->fh / o->base / is_stream を書き換えた後に呼ぶ)*/
static void o_link_file(open_t *o)
{
    const uint32_t i = oix(o);
    if (s_o_fb[i]) { o_sum_put(i, 0); lnk_del(s_o_fl, &s_ofh_head[vpart_own(VPART_FILE, s_o_fg[i])][s_o_fb[i] - 1u], i); s_o_fb[i] = 0; }
    if (s_o_bb[i]) { lnk_del(s_o_bl, &s_obs_head[vpart_own(VPART_FILE, s_o_bg[i])][s_o_bb[i] - 1u], i); s_o_bb[i] = 0; }
    if (!o->in_use) return;
    const uint32_t fb = fbkt(o->fh.fsid, o->fh.ino);
    s_o_fg[i] = (uint16_t)vpart_fgrp(o->fh.fsid, o->fh.ino);
    lnk_push(s_o_fl, &s_ofh_head[vpart_own(VPART_FILE, s_o_fg[i])][fb], i);
    s_o_fb[i] = (uint16_t)(fb + 1u);
    o_sum(o);
    if (o->is_stream) {
        const uint32_t bb = fbkt(o->base.fsid, o->base.ino);
        s_o_bg[i] = (uint16_t)vpart_fgrp(o->base.fsid, o->base.ino);
        lnk_push(s_o_bl, &s_obs_head[vpart_own(VPART_FILE, s_o_bg[i])][bb], i);
        s_o_bb[i] = (uint16_t)(bb + 1u);
    }
}

/* パスのハッシュ(FNV-1a)*/
#define PH_INIT 2166136261u
static uint32_t ph_step(uint32_t h, char c) { return (h ^ (uint8_t)c) * 16777619u; }

/* o->path の祖先の各段のハッシュを入れ直す(作った後と、o->path を書き換えた後に呼ぶ)。段 k のハッシュは k 個目の区切りの
 * 手前まで(最後の段はパス全体)。パスが P + '/' で始まる開いたものは、P の段の数より段が多く、P の段のハッシュが P と同じ */
static void o_set_path(const open_t *o)
{
    const uint32_t i = oix(o);
    uint32_t h = PH_INIT, d = 0;
    for (const char *q = o->path;; q++) {
        if ((*q == '/' || *q == 0) && q != o->path) {
            if (d < OPH_LV) s_oph[d][i] = h;
            d++;
        }
        if (*q == 0) break;
        h = ph_step(h, *q);
    }
    s_odep[i] = (uint16_t)(d < 0xFFFFu ? d : 0xFFFFu);
}

/* ディレクトリ o の下(パスが o->path + '/' で始まる)を開いているものか。前と同じ文字列の照らしで決め、影はその前のふるい */
typedef struct { uint32_t d, col, h; } under_t;
static void under_init(under_t *u, const open_t *o)
{
    const uint32_t i = oix(o);
    u->d = s_odep[i];
    u->col = u->d == 0 ? 0 : (u->d < OPH_LV ? u->d : OPH_LV) - 1u;
    u->h = s_oph[u->col][i];
}
static int under_hit(const under_t *u, const open_t *o, uint32_t i)
{
    if (u->d != 0 && (s_odep[i] <= u->d || s_oph[u->col][i] != u->h)) return 0;   /* 深すぎる(8 段より下)ときは 8 段目で絞り、文字列で決める */
    const open_t *x = &s_open[i];
    const uint32_t pl = (uint32_t)kstrlen(o->path);
    return x->in_use && x != o && kstrlen(x->path) > pl && kmemcmp(x->path, o->path, pl) == 0 && x->path[pl] == '/';
}

/* 番号 w * 64 からの 64 個のうち、under_hit で照らすもの(段のハッシュで先にふるう)*/
static uint64_t under_mask(const under_t *u, unsigned w)
{
    const uint64_t m = s_oused[w];
    return m == 0 || u->d == 0 ? m : m & eq64(&s_oph[u->col][w * 64u], u->h);
}

/* ファイル fh の名前つきのストリームが開かれているか */
static int st_open_on(const vfs_fh_t *fh)
{
    O_BS_EACH(c, fh) { const open_t *x = &s_open[c - 1u]; if (x->in_use && x->is_stream && fh_eq(&x->base, fh)) return 1; }
    return 0;
}

/* ---- 小物 ---- */
static uint32_t st_of(int v)
{
    switch (v) {
    case VFS_OK: return ST_SUCCESS;
    case VFS_EPERM: case VFS_EACCES: return ST_ACCESS_DENIED;
    case VFS_ENOENT: return ST_OBJECT_NAME_NOT_FOUND;
    case VFS_EIO: return ST_IO_DEVICE_ERROR;
    case VFS_EEXIST: return ST_OBJECT_NAME_COLLISION;
    case VFS_EXDEV: return ST_NOT_SAME_DEVICE;
    case VFS_ENOTDIR: return ST_NOT_A_DIRECTORY;
    case VFS_EISDIR: return ST_FILE_IS_A_DIRECTORY;
    case VFS_EINVAL: return ST_INVALID_PARAMETER;
    case VFS_EFBIG: case VFS_ENOSPC: return ST_DISK_FULL;
    case VFS_EROFS: return ST_MEDIA_WRITE_PROTECTED;
    case VFS_EMLINK: return ST_TOO_MANY_LINKS;
    case VFS_ENAMETOOLONG: return ST_OBJECT_NAME_INVALID;
    case VFS_ENOTEMPTY: return ST_DIRECTORY_NOT_EMPTY;
    case VFS_ESTALE: return ST_FILE_CLOSED;
    case VFS_ENOTSUP: return ST_NOT_SUPPORTED;
    case VFS_EBUSY: return ST_DEVICE_BUSY;
    default: return ST_IO_DEVICE_ERROR;
    }
}

/* FS の時刻(1901-12-13 からの ns。vfs.h)→ FILETIME(1601-01-01 からの 100 ns)。FS の 0 = FILETIME の 94969899520000000 */
#define FT_VFS0 94969899520000000ull
static uint64_t ft(uint64_t t) { return t / 100u + FT_VFS0; }

static int is_hidden_name(const char *leaf) { return leaf[0] == '.' && kstrcmp(leaf, ".") != 0 && kstrcmp(leaf, "..") != 0; }

static int sparse_has(uint64_t ino);
/* DOS の属性(段階 9): FS の inode の dosattr に持つ(SMB で作った / 属性を変えたもの。VFS_DOS_SET の印)。
 * 持つのは READONLY / HIDDEN / SYSTEM / ARCHIVE / TEMPORARY / OFFLINE / NOT_CONTENT_INDEXED。READONLY も mode では表さない
 * (Samba の map readonly = no と同じ。mode から組み立てる DACL が属性で変わらない)。持っていないもの(NFS で作ったなど)は
 * 前のとおり mode と種類から組み立てる(ファイルは ARCHIVE、書き込みのビットが無ければ READONLY)。
 * 名前が . で始まれば HIDDEN を足す(hide dot files)。DIRECTORY・SPARSE は種類と FS から。何も無ければ NORMAL */
#define FA_DOS_MASK (FA_READONLY | FA_HIDDEN | FA_SYSTEM | FA_ARCHIVE | FA_TEMPORARY | 0x1000u | 0x2000u)
static uint32_t attrs_of(const vfs_attr_t *a, const char *leaf)
{
    const int dir = a->type == VFS_DIR;
    uint32_t f;
    if (a->dosattr & VFS_DOS_SET) {
        f = a->dosattr & FA_DOS_MASK;
        if (dir) f = (f & ~FA_TEMPORARY) | FA_DIRECTORY;
    } else {
        f = dir ? FA_DIRECTORY : FA_ARCHIVE;
        if (!dir && (a->mode & 0222u) == 0) f |= FA_READONLY;
    }
    if (!dir && sparse_has(a->ino)) f |= 0x200u;   /* FILE_ATTRIBUTE_SPARSE_FILE */
    if (leaf && is_hidden_name(leaf)) f |= FA_HIDDEN;
    return f ? f : FA_NORMAL;
}

/* 読み取り専用のファイル(書けない・消せない。ディレクトリの READONLY は効かない)*/
static int ro_of(const vfs_attr_t *a) { return a->type != VFS_DIR && (attrs_of(a, NULL) & FA_READONLY); }

/* 置く DOS の属性: 求めたもの(NORMAL・DIRECTORY などは落とす)。ファイルは ARCHIVE を足す(作る・上書き。MS-FSA 2.1.5.1.2.1)*/
static uint32_t dos_new(uint32_t req, int dir, int add_archive)
{
    uint32_t f = req & FA_DOS_MASK;
    if (dir) f &= ~FA_TEMPORARY;
    else if (add_archive) f |= FA_ARCHIVE;
    return VFS_DOS_SET | f;
}

static void op_done(vfs_op_t *op) { smb2_resume((smb_slot_t *)op->ctx); }

#define OB(t) (1ull << VFS_OP_##t)
#define OPS_CHANGE (OB(SETATTR) | OB(CREATE) | OB(MKDIR) | OB(SYMLINK) | OB(LINK) | OB(REMOVE) | OB(RMDIR) | OB(RENAME) | OB(WRITE) | \
                    OB(ALLOCATE) | OB(MKNOD) | OB(SETXATTR) | OB(REMOVEXATTR) | OB(PUNCH) | OB(SETACL))
_Static_assert(VFS_OP_MAX_ < 64, "OPS_CHANGE は 64 ビット");
static int submit(smb_slot_t *sl, vfs_fs_t fs, int type, int (*cont)(smb_slot_t *sl))
{
    vfs_op_t *op = &sl->r.op;
    op->type = type;
    op->cred = &sl->r.cred;
    op->done = op_done;
    op->ctx = sl;
    sl->r.cont = cont;
    smb2_file_leave();   /* ここから先、呼び手は開いたものに触らない */
    /* 読み出し専用の共有: 変える操作はここで全部止める(CREATE の検査の後ろの 2 つ目の守り。段階 17.2)*/
    if (((OPS_CHANGE >> type) & 1u || (type == VFS_OP_STREAMDIR && (op->flags & VFS_SD_CREATE))) && smb2_req_ro(sl)) {
        op->status = VFS_EROFS;
        return cont(sl);
    }
    if (vfs_submit(fs, op) != 0) { s_st.submit_fail++; return smb_err(sl, ST_INSUFFICIENT_RESOURCES); }
    return SMB2_ASYNC;
}

uint32_t smb2_map_access(uint32_t a);
static void op_reset(smb_slot_t *sl) { kmemset(&sl->r.op, 0, sizeof(sl->r.op)); }
/* U16: 名前で消す・名前を変える操作に「名前の指すものが、開いている fh のときだけ」の条件を付ける。開いた後に名前が変わり(NFS や
 * もう 1 台のコントローラから、など)、同じ名前に別のファイルがあっても、それには触らない */
static void op_only(vfs_op_t *op, const vfs_fh_t *fh) { op->only_ino = fh->ino; op->only_gen = fh->gen; }

/* ---- 開いたもの ---- */
static void lk_drop_open(uint32_t oi, uint32_t ogen);
static int lk_io_conflict(const open_t *o, uint64_t off, uint64_t len, int write);
static int lk_any(const vfs_fh_t *fh);
static int lk_of_open(uint32_t oi, uint32_t ogen);
static void ol_release(open_t *o);
static void nt_release(open_t *o);
static uint32_t s_disc_n;
static void open_free(open_t *o)
{
    const uint32_t i = oix(o);
    if (s_o_dl[i]) { s_o_dl[i] = 0; A_DEC(s_disc_n); }
    bit_off(s_odie, i, &s_odie_n);
    bit_off(s_odel, i, &s_odel_n);
    kpool_off(s_odet, i);
    lk_drop_open(i, o->gen);
    ol_release(o);
    nt_release(o);
    if (o->sh_id) {   /* 段階 13.3: 所有者の表の共有モードを外させる */
        const vfs_lkey_t k = { o->fh.fsid, o->fh.ino };
        vfs_share_send(&k, VFS_SOWN_SMB | o->sh_id, 0, 0);
        o->sh_id = 0;
    }
    const int was = o->in_use;
    o->in_use = 0;
    o_link_file(o);   /* in_use = 0 なので外すだけ */
    o_cg_put(i, 0);
    s_odep[i] = 0;
    s_o_si[i] = s_o_ti[i] = ~0u;
    if (was) { A_DEC(s_open_n); kpool_put(s_oused, i); }   /* 最後に空ける(ほかのコアがすぐに取る)*/
}
static open_t *open_new(smb_slot_t *sl, uint64_t *p, uint64_t *v)
{
    const uint32_t i = kpool_take(s_oused, SMB_OPENS, vpart_from(vpart_client(sl->r.sess_idx), SMB_OPENS / 64u));
    if (i >= SMB_OPENS) return NULL;
    open_t *o = &s_open[i];
    /* 前の一生の番号で見に来るコアが、作りかけのものを使わないように、世代を先に変えて、使っている印を最後に立てる */
    __atomic_store_n(&o->gen, vundo_seq32(&s_open_gen), __ATOMIC_RELEASE);
    kmemset((uint8_t *)o + offsetof(open_t, vol), 0, sizeof(*o) - offsetof(open_t, vol));
    A_INC(s_open_n);
    (void)osal_random(&o->vol, sizeof(o->vol));
    s_o_si[i] = sl->r.sess_idx;
    s_o_ti[i] = sl->r.tree_idx;
    o->share_gen = smb2_req_share_gen(sl);
    o_cg_put(i, 0);
    s_o_dl[i] = 0;
    s_odep[i] = 0;
    *p = (uint64_t)i | ((uint64_t)o->gen << 32);
    *v = o->vol;
    __atomic_store_n(&o->in_use, 1, __ATOMIC_RELEASE);
    return o;
}

/* 開いたもの p(番号 | 世代 << 32)のファイルの区画のロックを取って返す。NULL = もう無い。ロックの無いところで読んだ fh は、使い回される
 * 途中かもしれない: 取った後に、世代と区画を確かめ直す */
static open_t *open_lock(uint64_t p)
{
    if ((uint32_t)p >= SMB_OPENS) return NULL;
    open_t *const o = &s_open[(uint32_t)p];
    if (!vsec_excl()) {
        for (;;) {
            if (!__atomic_load_n(&o->in_use, __ATOMIC_ACQUIRE) || o->gen != (uint32_t)(p >> 32)) return NULL;
            const vfs_fh_t fh = o->fh;
            fl_to(&fh);
            if (fh_eq(&o->fh, &fh)) break;
        }
    }
    return o->in_use && o->gen == (uint32_t)(p >> 32) ? o : NULL;
}

/* FileId(16 バイト)から。返す開いたもののファイルのロックを持っている。関連する複合なら前の要求のハンドル */
static open_t *open_get(smb_slot_t *sl, const uint8_t *fid)
{
    uint64_t p = kld_le64(fid), v = kld_le64(fid + 8);
    if (sl->r.related && sl->r.last_fid_p != ~0ull) {
        /* 関連する要求は、前の要求のハンドルがあればヘッダの FileId に関係なくそれを使う(MS-SMB2 3.3.5.2.7.2、Samba と同じ。
         * compound_async.getinfo_middle は FileId の後半を 0 のまま送ってくる)*/
        p = sl->r.last_fid_p;
        v = sl->r.last_fid_v;
    } else if (p == ~0ull && v == ~0ull) {
        return NULL;
    }
    const uint32_t i = (uint32_t)p;
    if (i >= SMB_OPENS) return NULL;
    open_t *o = open_lock(p);
    if (o == NULL || o->vol != v || O_SI(o) != sl->r.sess_idx || O_TI(o) != sl->r.tree_idx) return NULL;
    sl->r.last_fid_p = p;
    sl->r.last_fid_v = v;
    o->replay_ok = 0;
    {
        /* ChannelSequence(MS-SMB2 3.3.5.2.10、要求の頭の 8 バイト目): 新しければ覚え、古い番号の WRITE / SET_INFO / IOCTL は
         * FILE_NOT_AVAILABLE(チャネルが切れた後に古い経路から遅れて来た書き込みを捨てる。replay.replay4 / channel-sequence)*/
        const uint16_t cs = kld_le16(smb_qh(sl) + 8), cmd = kld_le16(smb_qh(sl) + 12);
        const int16_t d = (int16_t)(uint16_t)(cs - o->chseq);
        if (d > 0) o->chseq = cs;
        else if (d < 0 && (cmd == 9u || cmd == 17u || cmd == 11u)) sl->r.chseq_stale = 1;
    }
    return o;
}

/* この要求の開いたもの(FS の完了の続きで。ロックを取る)。NULL = 待つ間に閉じられた */
static open_t *open_of(smb_slot_t *sl) { return open_lock(sl->r.last_fid_p); }
static uint32_t disp_of(smb_slot_t *sl);

/* ================================================================
 * CHANGE_NOTIFY(MS-SMB2 2.2.35 / 3.3.5.19、MS-FSCC 2.4.42 FILE_NOTIFY_INFORMATION)
 *
 * ディレクトリの開いたものに見張り(watch)を付ける。最初の CHANGE_NOTIFY で付け、その後の変化は次の要求まで溜める
 * (溜めた分は次の要求ですぐ返す)。変化が無ければ要求を待ちに回し、変化で起こす。
 *   - 入る量は最初の要求の OutputBufferLength と、いまの要求のものの小さい方。入らなければ NOTIFY_ENUM_DIR(中身なし)。
 *   - 閉じる / ツリー / セッションの終わり: 待っている要求は NOTIFY_CLEANUP。
 *   - 複合の最後でない CHANGE_NOTIFY は INTERNAL_ERROR(Windows と同じ。MS-SMB2 <162>、smbtorture compound.interim2)。
 * 変化を知らせるのはこのサーバを通った操作(作る・消す・名前を変える・書く・属性)。NFS から来た変化は知らせない。
 * ================================================================ */
#define SMB_WATCHES   1088u   /* 1,024 台の客 + 余り(段階 10、PLAN.md 7.1 の区切り D。64 の倍数)*/
#define SMB_WATCH_BUF 4096u
enum { NA_ADDED = 1, NA_REMOVED = 2, NA_MODIFIED = 3, NA_OLD = 4, NA_NEW = 5 };
enum { NF_FILE_NAME = 0x1u, NF_DIR_NAME = 0x2u, NF_ATTRIBUTES = 0x4u, NF_SIZE = 0x8u, NF_LAST_WRITE = 0x10u,
       NF_LAST_ACCESS = 0x20u, NF_CREATION = 0x40u, NF_EA = 0x80u, NF_SECURITY = 0x100u };
typedef struct {
    uint8_t  in_use, tree, overflow;
    uint32_t oi, ogen, filter, maxlen;
    uint32_t len, last;
    uint8_t  buf[SMB_WATCH_BUF];
} watch_t;
static watch_t s_watch[SMB_WATCHES];
#define s_watch VU_ST(s_watch)
static uint32_t s_watch_n;

/* 見張りを引く仕組み(段階 10、PLAN.md 7.1 の区切り D): 見張りの表を順に見ると、1 つの変化で 1,088 個の見張りと
 * その開いたもの(path)を触る。そこで、見張るディレクトリの (fsid, パスのハッシュ, パスの長さ) で桶に入れ、変化したパスの
 * 頭(根と、各 '/' の手前まで)ごとに桶を引く。当たった見張りはビット表に集め、番号の小さい順に前と同じ条件で照らす
 * (起こす順・知らせを溜める順が前と同じ)。開いたものからはその見張りの番号で直に引く。
 * 見張りの桶は (fsid, パス) で決まり、ファイルの区画とは別なので、桶の番号を組とみなす(段階 29.4。変化を知らせる側は、祖先の段ごとの
 * 桶を受け持つコアへ知らせる = 段階 29.5)*/
#define WB_N 2048u
#define SMB_WATCH_W (SMB_WATCHES / 64u)
static lnk_t    s_w_l[SMB_WATCHES];
static uint16_t s_wb_head[WB_N];
static uint16_t s_w_bkt[SMB_WATCHES];     /* 入っている桶 + 1 */
static struct { uint64_t fsid; uint32_t ph, pl; } s_wkey[SMB_WATCHES];
static uint64_t s_wused[SMB_WATCH_W];
static uint16_t s_o_w[SMB_OPENS];         /* 開いたものの見張り(番号 + 1、0 = 無し)*/

static uint32_t wbkt(uint64_t fsid, uint32_t ph)
{
    return (uint32_t)(((uint64_t)ph ^ (fsid * 0xC2B2AE3D27D4EB4Full)) * 0x9E3779B97F4A7C15ull >> 53) & (WB_N - 1u);
}

/* 見張り wi を、その開いたもののいまの (fsid, path) の桶に掛け直す(作った後と、名前を変えて path が変わった後)*/
static void nt_rekey1(uint32_t wi)   /* s_ntl を持って呼ぶ */
{
    if (s_w_bkt[wi]) { lnk_del(s_w_l, &s_wb_head[s_w_bkt[wi] - 1u], wi); s_w_bkt[wi] = 0; }
    const watch_t *w = &s_watch[wi];
    if (!w->in_use) return;
    const open_t *o = &s_open[w->oi];
    uint32_t h = PH_INIT, l = 0;
    for (; o->path[l]; l++) h = ph_step(h, o->path[l]);
    s_wkey[wi].fsid = o->fh.fsid;
    s_wkey[wi].ph = h;
    s_wkey[wi].pl = l;
    const uint32_t b = wbkt(o->fh.fsid, h);
    lnk_push(s_w_l, &s_wb_head[b], wi);
    s_w_bkt[wi] = (uint16_t)(b + 1u);
}

static volatile uint32_t s_ntl __attribute__((aligned(64)));   /* 見張りの表の錠。見張りがある間、見張っている開いたものは消えない(nt_release が錠を取る)*/
static void nt_take(void) { (void)klock_take(&s_ntl); }
static void nt_give(void) { klock_give(&s_ntl); }
static void nt_rekey(uint32_t wi) { nt_take(); nt_rekey1(wi); nt_give(); }

static watch_t *watch_of(const open_t *o)
{
    const uint32_t oi = oix(o), wi = s_o_w[oi];
    if (wi == 0 || s_watch_n == 0) return NULL;
    watch_t *w = &s_watch[wi - 1u];
    return (w->in_use && w->oi == oi && w->ogen == o->gen) ? w : NULL;
}

/* 開いたものが閉じる: 見張りを外し、待っている要求を NOTIFY_CLEANUP で答える */
static void nt_release(open_t *o)
{
    if (!o->is_dir) return;
    if (s_o_w[oix(o)] == 0u) return;   /* 付けるのは、このファイルの区画のロックを持つ者だけ */
    nt_take();
    watch_t *w = watch_of(o);
    if (w == NULL) { nt_give(); return; }
    const uint32_t wi = (uint32_t)(w - s_watch);
    w->in_use = 0;
    nt_rekey1(wi);   /* 外すだけ */
    s_o_w[w->oi] = 0;
    A_DEC(s_watch_n);
    smb2_async_wake(AW_NOTIFY, w->oi, w->ogen, ST_NOTIFY_CLEANUP);
    kpool_put(s_wused, wi);
    nt_give();
}

/* 見張るディレクトリのパスが path の頭 len バイト(ハッシュ h)である見張りを hit に集める */
static void nt_collect(uint64_t fsid, uint32_t h, uint32_t len, uint64_t *hit)
{
    for (uint32_t c = s_wb_head[wbkt(fsid, h)]; c; c = s_w_l[c - 1u].next) {
        const uint32_t wi = c - 1u;
        if (s_wkey[wi].ph == h && s_wkey[wi].pl == len && s_wkey[wi].fsid == fsid) hit[wi >> 6] |= 1ull << (wi & 63u);
    }
}

/* 変化を知らせる。path = 共有の根からの名前('/' 区切り)、fsid = その FS */
static void nt_event(uint64_t fsid, const char *path, uint32_t action, uint32_t fbits)
{
    if (s_watch_n == 0) return;
    s_nt.events++;
    {   /* どの桶にも何も無ければ(ふつう)、錠を取らない */
        uint32_t h = PH_INIT, any = 0;
        for (uint32_t j = 0; any == 0u; j++) {
            if (j == 0 || path[j] == '/') any |= A_GET(s_wb_head[wbkt(fsid, h)]);
            if (path[j] == 0) break;
            h = ph_step(h, path[j]);
        }
        if (any == 0u) return;
    }
    nt_take();
    /* 候補: 根を見張るもの(パスの長さ 0)と、path の各 '/' の手前までを見張るもの(段階 10、PLAN.md 7.1 の区切り D)*/
    uint64_t hit[SMB_WATCH_W];
    kmemset(hit, 0, sizeof(hit));
    {
        uint32_t h = PH_INIT;
        for (uint32_t j = 0;; j++) {
            if (j == 0 || path[j] == '/') nt_collect(fsid, h, j, hit);
            if (path[j] == 0) break;
            h = ph_step(h, path[j]);
        }
    }
    for (unsigned wd = 0; wd < SMB_WATCH_W; wd++) for (uint64_t m = hit[wd]; m; m &= m - 1u) {
        watch_t *w = &s_watch[wd * 64u + (unsigned)__builtin_ctzll(m)];
        if (!w->in_use || !(w->filter & fbits)) continue;
        const open_t *o = &s_open[w->oi];
        if (!o->in_use || o->gen != w->ogen || o->fh.fsid != fsid) continue;
        const uint32_t pl = (uint32_t)kstrlen(o->path);
        const char *rel = path;
        if (pl) {
            if (kstrlen(path) <= pl || kmemcmp(path, o->path, pl) != 0 || path[pl] != '/') continue;
            rel = path + pl + 1u;
        }
        if (rel[0] == 0) continue;
        int deep = 0;
        for (const char *q = rel; *q; q++) if (*q == '/') deep = 1;
        if (deep && !w->tree) continue;
        if (!w->overflow) {
            uint8_t name[2 * 1024];
            int nl = smb_utf8_to_utf16(rel, name, sizeof(name));
            if (nl < 0) nl = 0;
            for (int k = 0; k + 1 < nl; k += 2) if (name[k] == '/' && name[k + 1] == 0) name[k] = '\\';
            const uint32_t at = (w->len + 3u) & ~3u;
            if (at + 12u + (uint32_t)nl > SMB_WATCH_BUF) {
                w->overflow = 1;
                s_nt.overflows++;
            } else {
                if (w->len) kst_le32(w->buf + w->last, at - w->last);
                kmemset(w->buf + w->len, 0, at - w->len);
                uint8_t *e = w->buf + at;
                kst_le32(e, 0);
                kst_le32(e + 4, action);
                kst_le32(e + 8, (uint32_t)nl);
                kmemcpy(e + 12, name, (uint32_t)nl);
                w->last = at;
                w->len = at + 12u + (uint32_t)nl;
            }
        }
        smb2_async_wake(AW_NOTIFY, w->oi, w->ogen, 0);
    }
    nt_give();
}

/* 待つ CHANGE_NOTIFY を表に入れた後に(smb2.c の park から): 入れるまでの間に起きた変化を起こし損ねていれば、いま起こす */
void smb2_file_notify_parked(uint32_t oi, uint32_t ogen)
{
    if (oi >= SMB_OPENS) return;
    nt_take();
    const uint32_t wi = s_o_w[oi];
    const watch_t *const w = wi ? &s_watch[wi - 1u] : NULL;
    if (w && w->in_use && w->oi == oi && w->ogen == ogen && (w->len != 0u || w->overflow)) smb2_async_wake(AW_NOTIFY, oi, ogen, 0);
    nt_give();
}

/* ディレクトリが消える途中になった(delete-on-close の役が残りの開いたものへ渡った): そのディレクトリを見張っている
 * 待ちの要求を DELETE_PENDING で答える(smbtorture notify.rmdir1〜4)*/
static void nt_delete_pending(const vfs_fh_t *fh)
{
    if (s_watch_n == 0) return;
    /* 候補: そのディレクトリを開いているもの(fh の鎖)の見張り。番号の小さい順に照らす(段階 10、PLAN.md 7.1 の区切り D)*/
    uint64_t hit[SMB_WATCH_W];
    kmemset(hit, 0, sizeof(hit));
    O_FH_EACH(c, fh) {
        const uint32_t wi = s_o_w[c - 1u];
        if (wi) hit[(wi - 1u) >> 6] |= 1ull << ((wi - 1u) & 63u);
    }
    nt_take();
    for (unsigned wd = 0; wd < SMB_WATCH_W; wd++) for (uint64_t m = hit[wd]; m; m &= m - 1u) {
        const watch_t *w = &s_watch[wd * 64u + (unsigned)__builtin_ctzll(m)];
        if (!w->in_use) continue;
        const open_t *o = &s_open[w->oi];
        if (o->in_use && o->gen == w->ogen && o->fh.ino == fh->ino && o->fh.fsid == fh->fsid)
            smb2_async_wake(AW_NOTIFY, w->oi, w->ogen, ST_DELETE_PENDING);
    }
    nt_give();
}

/* 開いたもの o の名前の変化 */
static void nt_name(const open_t *o, const char *path, uint32_t action)
{
    nt_event(o->fh.fsid, path, action, o->is_dir ? NF_DIR_NAME : NF_FILE_NAME);
}

static int do_notify1(smb_slot_t *sl, open_t *o, uint32_t flags, uint32_t outlen, uint32_t filter);
static int do_notify(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    if (smb_qblen(sl) < 32u || kld_le16(b) != 32u) return smb_err(sl, ST_INVALID_PARAMETER);
    const uint32_t flags = kld_le16(b + 2), outlen = kld_le32(b + 4), filter = kld_le32(b + 24);
    open_t *o = open_get(sl, b + 8);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
    if (!o->is_dir || outlen > SMB_IO_MAX) return smb_err(sl, ST_INVALID_PARAMETER);
    if (!(o->access & 0x1u)) return smb_err(sl, ST_ACCESS_DENIED);   /* FILE_LIST_DIRECTORY が要る(notify.handle-permissions)*/
    /* 複合の途中の NOTIFY は待たずに INTERNAL_ERROR(Windows と同じ。compound.interim2。待てるのは複合の最後だけ)*/
    if ((!sl->r.can_park && !sl->r.ai) || kld_le32(smb_qh(sl) + 20) != 0) return smb_err(sl, ST_INTERNAL_ERROR);
    nt_take();
    const int rc = do_notify1(sl, o, flags, outlen, filter);
    nt_give();
    return rc;
}
static int do_notify1(smb_slot_t *sl, open_t *o, uint32_t flags, uint32_t outlen, uint32_t filter)
{
    watch_t *w = watch_of(o);
    if (w == NULL) {
        const uint32_t wi = kpool_take(s_wused, SMB_WATCHES, vpart_from(fpart(o->fh.fsid, o->fh.ino), SMB_WATCH_W));
        if (wi >= SMB_WATCHES) return smb_err(sl, ST_INSUFFICIENT_RESOURCES);
        w = &s_watch[wi];
        kmemset(w, 0, offsetof(watch_t, buf));
        w->in_use = 1;
        w->oi = oix(o);
        w->ogen = o->gen;
        w->filter = filter;
        w->tree = (flags & 1u) != 0;
        w->maxlen = outlen;
        A_INC(s_watch_n);
        s_o_w[w->oi] = (uint16_t)(wi + 1u);
        nt_rekey1(wi);
    }
    if (w->len == 0 && !w->overflow) {
        sl->r.park_kind = AW_NOTIFY;
        sl->r.park_oi = w->oi;
        sl->r.park_ogen = w->ogen;
        sl->r.park_key = 0;
        sl->r.park_deadline = 0;
        return SMB2_PARK;
    }
    const uint32_t lim = outlen < w->maxlen ? outlen : w->maxlen;
    uint8_t *r = smb_rb(sl);
    kst_le16(r, 9);
    s_nt.replies++;
    if (w->overflow || w->len > lim || w->len + 8u > smb_rcap(sl)) {
        w->len = w->last = 0;
        w->overflow = 0;
        kst_le16(r + 2, 0);
        kst_le32(r + 4, 0);
        r[8] = 0;
        smb_set_blen(sl, 9);
        sl->r.status = ST_NOTIFY_ENUM_DIR;
        return SMB2_DONE;
    }
    kst_le16(r + 2, SMB_HDR + 8u);
    kst_le32(r + 4, w->len);
    kmemcpy(r + 8, w->buf, w->len);
    smb_set_blen(sl, 8u + w->len);
    w->len = w->last = 0;
    return SMB2_DONE;
}

/* ================================================================
 * oplock とリース(MS-SMB2 3.3.5.9 / 3.3.4.6 / 3.3.4.7 / 3.3.5.22、MS-FSA 2.1.4.12)
 *
 * 客がファイルの中身や開いたハンドルを手元に持っておける(キャッシュ)許しを「持ち主」(holder)の表で持つ。
 *   リース: (ClientGuid, LeaseKey) ごとに 1 つ。同じキーの開いたもの全部で共有する。状態は R(読む)/ H(ハンドル)/ W(書く)。
 *   oplock: 開いたもの 1 つに 1 つ。BATCH = RWH、EXCLUSIVE = RW、LEVEL_II = R と読み替えて同じ規則で扱う。
 * 開くとき(属性だけの開き = stat open は除く):
 *   - ほかの持ち主の W を落とす(上書き / 置き換えなら全部落とす。共有の違反になる相手は H も落とす)。
 *   - W か H を持っていた持ち主へのブレークは応答(ack)を待つ。その間、開く要求は待ちに回す(35 秒で打ち切り、状態は無しにする)。
 *   - 与える状態: 求めたもの(R / RH / RW / RHW 以外は無し)から、ほかに開いたものがあれば W を除き、LEVEL_II の oplock が
 *     あれば H を除く。oplock は、H を持つリースがあれば与えない。同じキーの既にあるリースは、求めが今の真の上位で、
 *     ほかと両立するときだけ上げる(smbtorture lease.upgrade / upgrade3 の表)。
 * 書くとき(WRITE / 大きさを変える): ほかの持ち主の R を落とす(応答は待たない)。
 *
 * ディレクトリのリース(MS-SMB2 3.3.5.9.11、v2 の文脈だけ。v1 と oplock はディレクトリには与えない):
 *   - 与えるのは R か RH(W は与えない。RWH を求めれば RH)。開くときの規則(共有の違反で H を落として待つ、など)はファイルと同じ。
 *   - 中のもの(子)が変わったら、親のディレクトリのリースを無しへブレークする(応答は待たない)。変えた開いたもののリースの
 *     ParentLeaseKey と同じキーのリースはブレークしない(その客は自分の変更を知っている)。変わったとするのは: 新しく作る、
 *     上書き(ParentLeaseKey が同じでもブレークする)、属性・時刻・大きさの SET_INFO、書いた開いたものを閉じる、名前を変える
 *     (元と行き先の両方)、ハードリンク(行き先)、delete-on-close で消す(付けた開いたものと最後に閉じた開いたものの
 *     ParentLeaseKey が同じならそのキーを除く)。smbtorture smb2.dirlease の表に合わせた。
 * ================================================================ */
#define SMB_HOLDERS   SMB_OPENS   /* 開いたものと同じ数(段階 10、PLAN.md 7.1 の区切り D)*/
#define OL_BREAK_NS   (35ull * 1000000000ull)        /* ブレークの応答を待つ長さ(Windows の既定と同じ 35 秒)*/
enum { LS_R = 1u, LS_H = 2u, LS_W = 4u };
enum { OPL_NONE = 0, OPL_II = 1, OPL_EXCL = 8, OPL_BATCH = 9, OPL_LEASE = 0xFF };
enum { LFL_BREAKING = 0x2u, LFL_PARENT = 0x4u };

typedef struct {
    uint8_t  in_use, is_lease, ver, breaking;
    uint8_t  state, to;
    uint16_t epoch;
    uint8_t  key[16], parent[16], guid[16];
    uint32_t lflags;
    uint8_t  pend;             /* ブレークの途中に求められた、応答の後にさらに落とす先(0xFF = 無し)*/
    uint64_t fsid, ino;
    uint32_t nopen;            /* リース: これを使う開いたものの数 */
    uint32_t nns;              /* そのうち属性だけでないもの */
    uint32_t oi, ogen;         /* oplock: 開いたもの */
    uint64_t deadline;         /* 応答の期限 */
    uint64_t lid;              /* 段階 13.3: 所有者でない FS のとき、所有者の表の番号(VFS_SOWN_SMBL の下。0 = 知らせない)*/
} holder_t;
static holder_t s_hold[SMB_HOLDERS];

static uint64_t file_key(uint64_t fsid, uint64_t ino) { return ino * 0x9E3779B97F4A7C15ull ^ fsid; }
/* 段階 13.3: 所有者でない FS の持ち主の状態を所有者へ知らせる(0 = 外す。答えは待たない)*/
static void ol_sync(const holder_t *h, uint32_t st)
{
    if (h->lid == 0) return;
    const vfs_lkey_t k = { h->fsid, h->ino };
    vfs_share_send(&k, VFS_SOWN_SMBL | h->lid, st, 0);
}
static uint64_t lease_lid(const uint8_t *key, const uint8_t *guid)
{
    uint64_t x = kld_le64(key) ^ (kld_le64(key + 8) * 0xC2B2AE3D27D4EB4Full) ^ (kld_le64(guid) * 0x165667B19E3779F9ull) ^
                 (kld_le64(guid + 8) * 0x27D4EB2F165667C5ull);
    x *= 0x9E3779B97F4A7C15ull;
    return (x & (VFS_SOWN_SMBL_OPLOCK - 1u)) | 1u;
}
static void ol_wake_file(uint64_t fsid, uint64_t ino) { smb2_async_wake_key(AW_OPEN, file_key(fsid, ino), 0); }

static uint8_t st_of_level(uint8_t l) { return l == OPL_BATCH ? (LS_R | LS_H | LS_W) : l == OPL_EXCL ? (LS_R | LS_W) : l == OPL_II ? LS_R : 0; }
static uint8_t level_of_st(uint8_t s)
{
    if (s & LS_W) return (s & LS_H) ? OPL_BATCH : OPL_EXCL;
    return (s & LS_R) ? OPL_II : OPL_NONE;
}
static int lease_valid(uint32_t s) { return s == LS_R || s == (LS_R | LS_H) || s == (LS_R | LS_W) || s == (LS_R | LS_H | LS_W); }

/* 属性だけの開き(stat open)。リースには READ_CONTROL も含む(smbtorture lease.statopen4)が、oplock には含まない
 * (oplock.statopen1)*/
static int is_stat_open(uint32_t acc)
{
    return (acc & ~(0x80u | 0x100u | 0x00020000u | 0x00100000u)) == 0;   /* READ_ATTRIBUTES / WRITE_ATTRIBUTES / READ_CONTROL / SYNCHRONIZE */
}
static int is_stat_open_oplock(uint32_t acc) { return (acc & ~(0x80u | 0x100u | 0x00100000u)) == 0; }

/* 持ち主を引く仕組み(段階 10、PLAN.md 7.1 の区切り D): ファイルの鎖(番号の小さい順。ブレークを送る順を前と同じにする)、
 * リースキーと ClientGuid の鎖、持ち主ごとの開いたものの鎖(開いたものの番号の小さい順)、空きのビット表と数。
 * ファイル・キーは持ち主を作ったときに決まって変わらないので、作ったときに掛け、hold_free で外す */
static lnk_t    s_h_fl[SMB_HOLDERS], s_h_kl[SMB_HOLDERS];
static uint16_t s_hf_head[VPART_MAX][FP_N], s_hk_head[FB_N];
static uint16_t s_ho_head[SMB_HOLDERS];
static kl_t     s_hkl[KL_N];              /* リースキーの鎖の錠 */
static uint64_t s_hused[SMB_HOLDERS / 64u];
static uint32_t s_hold_n, s_hold_nl, s_hold_nb;   /* 使っている数・そのうちリース・応答待ち(表示)*/

static uint32_t kbkt(const uint8_t *key, const uint8_t *guid)
{
    const uint64_t x = (kld_le64(key) ^ (kld_le64(key + 8) * 0xC2B2AE3D27D4EB4Full) ^ (kld_le64(guid) * 0x165667B19E3779F9ull) ^
                        (kld_le64(guid + 8) * 0x27D4EB2F165667C5ull)) * 0x9E3779B97F4A7C15ull;
    return (uint32_t)(x >> (64u - FB_BITS));
}
#define H_FILE_EACH(c, nx, k) for (uint32_t c = s_hf_head[fpart((k)->fsid, (k)->ino)][fbkt((k)->fsid, (k)->ino)], nx; c && ((nx = s_h_fl[c - 1u].next), 1); c = nx)

/* ファイル fh のための空きを取る。戻り値 = 番号(無ければ SMB_HOLDERS)。欄を入れたら hold_link() */
static unsigned hold_alloc(const vfs_fh_t *fh)
{
    const uint32_t k = kpool_take(s_hused, SMB_HOLDERS, vpart_from(fpart(fh->fsid, fh->ino), SMB_HOLDERS / 64u));
    if (k >= SMB_HOLDERS) return SMB_HOLDERS;
    holder_t *h = &s_hold[k];
    kmemset(h, 0, sizeof(*h));
    h->in_use = 1;
    A_INC(s_hold_n);
    return k;
}
static holder_t *lease_find1(uint32_t b, const uint8_t *key, const uint8_t *guid);
/* -1 = 同じリースキーの持ち主が(別のコアで、別のファイルに)先にできた。h は空きに戻した */
static int hold_link(holder_t *h)
{
    const uint32_t k = (uint32_t)(h - s_hold);
    if (h->is_lease) {
        const uint32_t b = kbkt(h->key, h->guid);
        kl_take(s_hkl, b);
        const int dup = lease_find1(b, h->key, h->guid) != NULL;
        if (!dup) lnk_push(s_h_kl, &s_hk_head[b], k);
        kl_give(s_hkl, b);
        if (dup) { h->in_use = 0; A_DEC(s_hold_n); kpool_put(s_hused, k); return -1; }
        A_INC(s_hold_nl);
    }
    lnk_add(s_h_fl, &s_hf_head[fpart(h->fsid, h->ino)][fbkt(h->fsid, h->ino)], k);
    return 0;
}
/* 応答待ち(breaking)を変える。数を合わせる */
static void hold_brk(holder_t *h, uint8_t v)
{
    if (h->in_use && h->breaking != v) { if (v) A_INC(s_hold_nb); else A_DEC(s_hold_nb); }
    h->breaking = v;
}
/* リースキーと ClientGuid が同じ持ち主(当たったうちの番号のいちばん小さいもの。順に見ていたときの最初と同じ)。鎖の錠を持って */
static holder_t *lease_find1(uint32_t b, const uint8_t *key, const uint8_t *guid)
{
    holder_t *best = NULL;
    for (uint32_t c = s_hk_head[b]; c; c = s_h_kl[c - 1u].next) {
        holder_t *h = &s_hold[c - 1u];
        if (h->in_use && h->is_lease && kmemcmp(h->key, key, 16) == 0 && kmemcmp(h->guid, guid, 16) == 0 && (best == NULL || h < best)) best = h;
    }
    return best;
}
/* 引いて、そのファイル(*fh)を写す。**返したものを使ってよいのは、そのファイルのロックを持っているときだけ**(でなければ fh だけを使う)*/
static holder_t *lease_find(const uint8_t *key, const uint8_t *guid, vfs_fh_t *fh)
{
    const uint32_t b = kbkt(key, guid);
    kl_take(s_hkl, b);
    holder_t *const h = lease_find1(b, key, guid);
    kmemset(fh, 0, sizeof(*fh));
    if (h) { fh->fsid = h->fsid; fh->ino = h->ino; }
    kl_give(s_hkl, b);
    return h;
}
/* 引いて、そのファイルのロックを取って返す */
static holder_t *lease_lock(const uint8_t *key, const uint8_t *guid)
{
    vfs_fh_t fh, f2;
    holder_t *h = lease_find(key, guid, &fh);
    while (h) {
        fl_to(&fh);
        h = lease_find(key, guid, &f2);
        if (h == NULL || fh_eq(&fh, &f2)) break;
        fh = f2;
    }
    return h;
}

static holder_t *hold_of(const open_t *o) { const uint32_t hi = s_o_hi[oix(o)]; return hi ? &s_hold[hi - 1u] : NULL; }
static uint32_t ohi(const open_t *o) { return s_o_hi[oix(o)]; }
/* 開いたものの持ち主を変える(持ち主ごとの鎖を掛け直す。段階 10、PLAN.md 7.1 の区切り D)*/
static void o_set_hi(open_t *o, uint32_t hi)
{
    const uint32_t i = oix(o), old = s_o_hi[i];
    if (old == hi) return;
    if (old) lnk_del(s_o_hl, &s_ho_head[old - 1u], i);
    s_o_hi[i] = hi;
    if (hi == 0) return;
    /* 同じ持ち主の開いたものは番号が続くことが多い: すぐ下の番号に仲間がいれば、その次へ入れる(U17。鎖を頭から辿らない)*/
    for (uint32_t j = i; j > 0 && i - j < 16u; j--) {
        if (s_o_hi[j - 1u] != hi) continue;
        const uint32_t n = s_o_hl[j - 1u].next;
        s_o_hl[i].prev = (uint16_t)j;
        s_o_hl[i].next = (uint16_t)n;
        s_o_hl[j - 1u].next = (uint16_t)(i + 1u);
        if (n) s_o_hl[n - 1u].prev = (uint16_t)(i + 1u);
        return;
    }
    lnk_add(s_o_hl, &s_ho_head[hi - 1u], i);
}
static int same_file(const holder_t *h, const vfs_fh_t *fh) { return h->in_use && h->fsid == fh->fsid && h->ino == fh->ino; }

/* 送る先: リースならそれを使う開いたもののどれか、oplock なら開いたもののセッションの接続 */
static int hold_dest(const holder_t *h, uint32_t *si)
{
    if (!h->is_lease) {
        const open_t *o = &s_open[h->oi];
        if (!o->in_use || o->gen != h->ogen) return -1;
        *si = O_SI(o);
        return 0;
    }
    /* リース: 同じ ClientGuid の接続のうち最も古いもの(同じ客の別の接続で開いていても。lease.v2_complex1)*/
    if (smb2_guid_sess(h->guid, si) == 0) return 0;
    const uint32_t hi = (uint32_t)(h - s_hold) + 1u;
    for (uint32_t c = s_ho_head[hi - 1u]; c; c = s_o_hl[c - 1u].next)   /* 番号の小さい順 */
        if (s_open[c - 1u].in_use && s_o_hi[c - 1u] == hi) { *si = s_o_si[c - 1u]; return 0; }
    return -1;
}

static void hold_free(holder_t *h)
{
    const uint64_t fsid = h->fsid, ino = h->ino;
    if (h->in_use) ol_sync(h, 0);
    if (h->in_use) {   /* 引く仕組みから外す(段階 10、PLAN.md 7.1 の区切り D)*/
        const uint32_t k = (uint32_t)(h - s_hold);
        lnk_del(s_h_fl, &s_hf_head[fpart(h->fsid, h->ino)][fbkt(h->fsid, h->ino)], k);
        if (h->is_lease) {
            const uint32_t b = kbkt(h->key, h->guid);
            kl_take(s_hkl, b);
            lnk_del(s_h_kl, &s_hk_head[b], k);
            kl_give(s_hkl, b);
            A_DEC(s_hold_nl);
        }
        if (h->breaking) A_DEC(s_hold_nb);
        A_DEC(s_hold_n);
        h->in_use = 0;
        kpool_put(s_hused, k);
    }
    ol_wake_file(fsid, ino);
}

static int hold_all_disc(const holder_t *h);
static void hold_purge(holder_t *h);
/* 状態を to にするブレークを送る。戻り値 1 = 応答を待つ(breaking にした)。chained = 途中で求められた分の続き
 * (v2 の epoch を進めない。lease.v2_breaking3)*/
static int hold_break2(holder_t *h, uint8_t to, int chained);
static int hold_break(holder_t *h, uint8_t to) { return hold_break2(h, to, 0); }
static int hold_break2(holder_t *h, uint8_t to, int chained)
{
    /* 開いたものが全部切れた durable: ブレークを送る相手がいないので閉じる(purge。durable-v2-open.purge-*)*/
    if (hold_all_disc(h)) { hold_purge(h); return 0; }
    uint32_t si;
    const int need_ack = (h->state & (LS_W | LS_H)) != 0 && (h->is_lease || h->state != LS_R);
    uint8_t m[48];
    kmemset(m, 0, sizeof(m));
    s_ol.breaks++;
    if (h->is_lease) {
        if (h->ver == 2 && !chained) h->epoch++;
        kst_le16(m, 44);
        kst_le16(m + 2, h->ver == 2 ? h->epoch : 0);
        kst_le32(m + 4, need_ack ? 1u : 0u);                  /* SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED */
        kmemcpy(m + 8, h->key, 16);
        kst_le32(m + 24, h->state);
        kst_le32(m + 28, to);
        if (hold_dest(h, &si) == 0) {
            uint32_t ci, gen;
            if (smb2_sess_conn(si, &ci, &gen, NULL) == 0) (void)smb2_notice_push(ci, gen, si, m, 44);
        }
    } else {
        const open_t *o = &s_open[h->oi];
        kst_le16(m, 24);
        m[2] = level_of_st(to) ? OPL_II : OPL_NONE;
        kst_le64(m + 8, (uint64_t)h->oi | ((uint64_t)o->gen << 32));
        kst_le64(m + 16, o->vol);
        if (hold_dest(h, &si) == 0) {
            uint32_t ci, gen;
            if (smb2_sess_conn(si, &ci, &gen, NULL) == 0) (void)smb2_notice_push(ci, gen, si, m, 24);
        }
    }
    if (need_ack) {
        hold_brk(h, 1);
        h->to = to;
        if (!chained) h->pend = 0xFF;
        h->deadline = osal_wallclock_ns() + OL_BREAK_NS;
        return 1;
    }
    h->state = to;
    ol_sync(h, to);
    if (!h->is_lease && to == 0) { o_set_hi(&s_open[h->oi], 0); s_open[h->oi].oplock = 0; hold_free(h); }
    return 0;
}

/* 応答の期限を過ぎたブレーク: 状態を無しにする(smbtorture lease.timeout)*/
static void hold_expire(holder_t *h)
{
    if (!h->breaking || osal_wallclock_ns() < h->deadline) return;
    s_ol.timeouts++;
    hold_brk(h, 0);
    h->state = 0;
    ol_sync(h, 0);
    if (!h->is_lease) { o_set_hi(&s_open[h->oi], 0); s_open[h->oi].oplock = 0; hold_free(h); return; }
    ol_wake_file(h->fsid, h->ino);
}

/* 開く前の検査: 要るブレークを送る。戻り値 0 = 進める、1 = 待つ(*deadline に待つ期限)*/
static int ol_check_k(const vfs_fh_t *fh, uint32_t acc, int lease, const uint8_t *lkey, const uint8_t *guid, int overwrite,
                      int violation, int doc, uint64_t *deadline);
static int ol_check(smb_slot_t *sl, const vfs_fh_t *fh, int overwrite, int violation, int doc, uint64_t *deadline)
{
    uint8_t guid[16];
    uint32_t ci, gen;
    const int lease = sl->r.lease_ver != 0 && smb2_sess_conn(sl->r.sess_idx, &ci, &gen, guid) == 0;
    return ol_check_k(fh, (uint32_t)sl->r.b, lease, sl->r.lease_key, guid, overwrite, violation, doc, deadline);
}
/* 開く前の検査の本体(段階 13.3 で相方の客の開きにも使うよう分けた。lease = 開く人のリースキー lkey / guid の持ち主は除く)*/
static int ol_check_k(const vfs_fh_t *fh, uint32_t acc, int lease, const uint8_t *lkey, const uint8_t *guid, int overwrite,
                      int violation, int doc, uint64_t *deadline)
{
    const int st_l = is_stat_open(acc) && !overwrite, st_o = is_stat_open_oplock(acc) && !overwrite;
    *deadline = 0;
    if (st_l && st_o) return 0;
    int wait = 0;
    *deadline = 0;
    H_FILE_EACH(c, nx, fh) {   /* ファイルの鎖を番号の小さい順に(段階 10、PLAN.md 7.1 の区切り D)*/
        holder_t *h = &s_hold[c - 1u];
        if (!same_file(h, fh)) continue;
        if (lease && h->is_lease && kmemcmp(h->key, lkey, 16) == 0 && kmemcmp(h->guid, guid, 16) == 0) continue;
        hold_expire(h);
        if (!h->in_use) continue;
        if (h->is_lease ? st_l : st_o) continue;
        /* 共有の違反になる開き: H(ハンドル)を持つ相手だけブレークする(閉じてもらえれば開ける)。持たない相手はそのまま */
        if (violation && !(h->state & LS_H)) continue;
        if (h->breaking) {
            /* ブレークの途中: さらに落とす分を覚え、応答の後に続けて送る(上書きは R を残して H と W を落とす。
             * R は大きさを 0 にするときの書き込みのブレークで落ちる。lease.breaking3)。
             * 待つのは、W を持っていたか、無し以外へのブレークのとき(無しへのブレークなら待たない。lease.breaking4)*/
            uint8_t want = h->to & (uint8_t)~LS_W;
            if (overwrite) want = 0;
            if ((violation || doc) && (h->to & LS_H)) want &= (uint8_t)~LS_H;
            h->pend &= want;
            if ((h->state & LS_W) || h->to != 0 || (violation && (h->state & LS_H))) {
                wait = 1;
                if (*deadline == 0 || h->deadline < *deadline) *deadline = h->deadline;
            }
            continue;
        }
        uint8_t to = violation ? h->state : (uint8_t)(h->state & (uint8_t)~LS_W);   /* 共有の違反は H だけ落とす(lease.break_twice)*/
        if (overwrite) {
            /* 上書き: R も落とす。H だけ残るなら無しへ(どのみちブレークするなら一度で。lease.breaking2 / breaking4)*/
            to &= (uint8_t)~LS_R;
            if (to == LS_H) to = 0;
        }
        if ((violation || doc) && (h->state & LS_H)) to &= (uint8_t)~LS_H;
        if (!h->is_lease && to == (LS_R | LS_H)) to = LS_R;
        if (!h->is_lease && to == LS_H) to = 0;
        if (to == h->state) continue;
        const uint8_t had_w = h->state & LS_W;
        if (hold_break(h, to) && (had_w || to != 0 || violation)) {
            wait = 1;
            if (*deadline == 0 || h->deadline < *deadline) *deadline = h->deadline;
        }
    }
    if (wait) s_ol.waits++;
    return wait;
}

/* ---- 所有者でない FS の共有モードとリース(段階 13.3、PLAN.md 7.2)----
 * 判定は所有者のコントローラの表(vfs_share)で行う。所有者でない側は自分の客の分を照らした後に VFS_OP_SHARE で所有者に照らしてもらい
 * (sh_ask)、置けた番号を開いたものに持つ。持ち主(リース / oplock)の状態は変わるたびに所有者へ知らせる(ol_sync)。
 * 所有者の側は、自分の客の開く・書くで相方の客の持ち主を落とす要があれば RECALL を送り、開く要求は SH_POLL_NS ごとにやり直して待つ */
#define SH_POLL_NS (20ull * 1000000ull)
static uint32_t s_sh_seq;

/* この要求で所有者の表に置いたものを外させる(リースの持ち主がもうあれば、その状態に戻す)*/
static void sh_undo(smb_slot_t *sl)
{
    if (!sl->r.sh_state) return;
    const vfs_lkey_t k = { sl->r.shop.fh.fsid, sl->r.shop.fh.ino };
    vfs_share_send(&k, VFS_SOWN_SMB | sl->r.sh_id, 0, 0);
    const uint64_t lid = sl->r.shop.off;
    if (lid) {
        uint32_t st = 0;
        if (!(lid & VFS_SOWN_SMBL_OPLOCK)) {
            uint8_t guid[16];
            uint32_t ci, gen;
            vfs_fh_t hf;
            const holder_t *h = smb2_sess_conn(sl->r.sess_idx, &ci, &gen, guid) == 0 ? lease_find(sl->r.lease_key, guid, &hf) : NULL;
            if (h && fh_eq(&hf, &sl->r.shop.fh)) st = h->state;
        }
        vfs_share_send(&k, VFS_SOWN_SMBL | lid, st, 0);
    }
    sl->r.sh_state = 0;
}

/* 所有者の客が書いた: 相方の客の持ち主の R を落とさせる */
static void ol_peer_write(const vfs_fh_t *fh)
{
    const vfs_lkey_t k = { fh->fsid, fh->ino };
    uint32_t pa[16];
    const uint32_t n = vfs_share_peer_list(&k, VFS_SOWN_SMBL, NULL, pa, 16u);
    for (uint32_t i = 0; i < n; i++)
        if (pa[i] & LS_R) {
            s_sh.recalls++;
            vfs_fwd_recall_send(k.fsid, k.ino, VFS_SHARE_RECALL_SMB | VFS_SHARE_RC_WRITE);
            return;
        }
}

/* 所有者の客の開き: 相方の客の持ち主に要るブレークを頼む。戻り値 1 = 待つ(ol_check_k と同じ決め方)*/
static int ol_peer_check(uint32_t acc, const vfs_fh_t *fh, int overwrite, int violation, int doc)
{
    const int st_l = is_stat_open(acc) && !overwrite, st_o = is_stat_open_oplock(acc) && !overwrite;
    if (st_l && st_o) return 0;
    const vfs_lkey_t k = { fh->fsid, fh->ino };
    uint64_t pw[16];
    uint32_t pa[16];
    const uint32_t n = vfs_share_peer_list(&k, VFS_SOWN_SMBL, pw, pa, 16u);
    int need = 0, wait = 0;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t s = (uint8_t)pa[i];
        const int opl = (pw[i] & VFS_SOWN_SMBL_OPLOCK) != 0;
        if (s == 0 || (opl ? st_o : st_l)) continue;
        if (violation && !(s & LS_H)) continue;
        uint8_t to = violation ? s : (uint8_t)(s & (uint8_t)~LS_W);
        if (overwrite) { to &= (uint8_t)~LS_R; if (to == LS_H) to = 0; }
        if ((violation || doc) && (s & LS_H)) to &= (uint8_t)~LS_H;
        if (opl && to == (LS_R | LS_H)) to = LS_R;
        if (opl && to == LS_H) to = 0;
        if (to == s) continue;
        need = 1;
        if ((s & LS_W) || to != 0 || violation) wait = 1;
    }
    if (need) {
        s_sh.recalls++;
        vfs_fwd_recall_send(k.fsid, k.ino, VFS_SHARE_RECALL_SMB | (overwrite ? VFS_SHARE_RC_OVERWRITE : 0u) |
                                               (violation ? VFS_SHARE_RC_VIOLATION : 0u) | (doc ? VFS_SHARE_RC_DOC : 0u));
    }
    return wait;
}

/* 開いたもののリースの応答の文脈 RqLs(v1 32 バイト / v2 52 バイト)。戻り値 = 長さ(0 = リースが無い)*/
static uint32_t ol_lease_ctx(const open_t *o, uint8_t *ctx)
{
    const holder_t *mine = hold_of(o);
    if (mine == NULL || !mine->is_lease) return 0;
    const uint32_t dl = mine->ver == 2 ? 52u : 32u;
    kmemset(ctx, 0, (24u + dl + 7u) & ~7u);
    kst_le16(ctx + 4, 16); kst_le16(ctx + 6, 4);
    kmemcpy(ctx + 16, "RqLs", 4);
    kst_le16(ctx + 10, 24); kst_le32(ctx + 12, dl);
    uint8_t *d = ctx + 24;
    kmemcpy(d, mine->key, 16);
    kst_le32(d + 16, mine->state);
    kst_le32(d + 20, (mine->breaking ? LFL_BREAKING : 0u) | mine->lflags);
    if (mine->ver == 2) {
        if (mine->lflags & LFL_PARENT) kmemcpy(d + 32, mine->parent, 16);
        kst_le16(d + 48, mine->epoch);
    }
    return (24u + dl + 7u) & ~7u;   /* 次の文脈は 8 バイト揃え(v2 の 76 バイトは 80 に)*/
}

/* 与える。o は作ったばかりの開いたもの。b はその応答の体(OplockLevel を書く)、戻り値 = 足すリースの応答の文脈の長さ(0 = 無し)*/
static uint32_t ol_grant(smb_slot_t *sl, open_t *o, uint8_t *ctx)
{
    const uint32_t oi = (uint32_t)(o - s_open);
    /* 数に入れない開きは READ_CONTROL を含まない形(durable-v2-open.nonstat-and-lease)。ブレークを起こさないのは含む形 */
    const int stat = is_stat_open_oplock(o->access);
    o->stat = (uint8_t)stat;
    o_sum(o);
    /* ほかに(属性だけでない)開いたものがあるか、ほかの持ち主の状態 */
    int others = 0, other_ii = 0, other_h = 0, other_any = 0;
    uint8_t guid[16];
    uint32_t ci, gen;
    if (smb2_sess_conn(sl->r.sess_idx, &ci, &gen, guid) != 0) kmemset(guid, 0, 16);
    holder_t *mine = NULL;
    /* 段階 13.3: 所有者でない FS は所有者が与えてよいとした状態まで(cap)。所有者の FS は相方の客の開きと持ち主も数える */
    const vfs_lkey_t fk = { o->fh.fsid, o->fh.ino };
    const int remote = vfs_share_remote(&fk);
    const uint8_t cap = remote ? (sl->r.sh_state ? sl->r.sh_cap : 0u) : 7u;
    int p_others = 0, p_any = 0, p_ii = 0, p_h = 0;
    if (!remote) {
        uint64_t pw[16]; uint32_t pa[16];
        if (vfs_share_peer_list(&fk, VFS_SOWN_SMB, NULL, NULL, 1u)) p_others = 1;
        const uint32_t pn = vfs_share_peer_list(&fk, VFS_SOWN_SMBL, pw, pa, 16u);
        for (uint32_t i = 0; i < pn; i++) {
            if (pa[i] == 0) continue;
            p_any = 1;
            if (pw[i] & VFS_SOWN_SMBL_OPLOCK) p_ii = 1;
            if (pa[i] & LS_H) p_h = 1;
        }
    }
    if (sl->r.lease_ver && (!o->is_dir || sl->r.lease_ver == 2)) {
        /* リースキーの鎖(段階 10、PLAN.md 7.1 の区切り D)*/
        vfs_fh_t hf;
        for (int n = 0; (mine = lease_find(sl->r.lease_key, guid, &hf)) != NULL && !fh_eq(&hf, &o->fh); n++) {
            /* 同じキーで別のファイル。切れた durable だけが持っているなら閉じて使えるようにする(そのファイルのロックに持ち替えて。
             * 開いたもの o は、まだ客に番号を知らせていないので消えない)*/
            holder_t *const x = n < 3 ? lease_lock(sl->r.lease_key, guid) : NULL;
            const int gone = x && !same_file(x, &o->fh) && hold_all_disc(x);
            if (gone) hold_purge(x);
            const int moved = n < 3 && (x == NULL || same_file(x, &o->fh));
            fl_to(&o->fh);
            if (!gone && !moved) return ~0u;
        }
    }
    /* 数で済むとき(自分と同じリースの分を引いて 0)は辿らない。1 つ見つけたら終わる(U17)*/
    const uint32_t nns = o_fsum(oi)[7] - (o->stat ? 0u : 1u) - (mine ? mine->nns : 0u);
#ifdef SMB_SUM_CHECK
    const int all = 1;
#else
    const int all = nns != 0u;
#endif
    if (all) O_FH_EACH(c, &o->fh) {   /* fh の鎖(段階 10、PLAN.md 7.1 の区切り D)*/
        const uint32_t i = c - 1u;
        const open_t *e = &s_open[i];
        if (!e->in_use || i == oi || e->fh.ino != o->fh.ino || e->fh.fsid != o->fh.fsid || e->stat) continue;
        if (mine && s_o_hi[i] == (uint32_t)(mine - s_hold) + 1u) continue;
        others = 1;
        break;
    }
    if (others && nns == 0u) { s_sumst.bad++; osal_log(OSAL_LOG_ERR, "smb2: !! 開きの数が合わない(与える)\n"); }
    H_FILE_EACH(c, nx, &o->fh) {
        const holder_t *h = &s_hold[c - 1u];
        if (!same_file(h, &o->fh) || h == mine || h->state == 0) continue;
        other_any = 1;
        if (!h->is_lease) other_ii = 1;
        if (h->state & LS_H) other_h = 1;
    }
    others |= p_others; other_any |= p_any; other_ii |= p_ii; other_h |= p_h;
    uint8_t *b = smb_rb(sl);
    if (sl->r.lease_ver == 0) {
        /* oplock */
        b[2] = OPL_NONE;
        const uint8_t req = sl->r.oplock_req;
        if (o->is_dir || (req != OPL_II && req != OPL_EXCL && req != OPL_BATCH)) return 0;
        uint8_t st = st_of_level(req);
        if (others || other_any) st &= (uint8_t)~LS_W;
        if (other_h) st = 0;
        /* 属性だけの開きは、ほかに持ち主も開いたものも無いときだけ(oplock.batch9 / exclusive4)*/
        if (is_stat_open_oplock(o->access) && !(disp_of(sl) == DISP_OVERWRITE || disp_of(sl) == DISP_OVERWRITE_IF ||
                                                 disp_of(sl) == DISP_SUPERSEDE) && (others || other_any)) st = 0;
        st &= cap;
        const uint8_t lv = level_of_st(st);
        const uint64_t olid = remote && sl->r.sh_state ? VFS_SOWN_SMBL_OPLOCK | sl->r.sh_id : 0u;
        if (lv == OPL_NONE) { if (olid) vfs_share_send(&fk, VFS_SOWN_SMBL | olid, 0, 0); return 0; }
        const unsigned k = hold_alloc(&o->fh);
        if (k == SMB_HOLDERS) { if (olid) vfs_share_send(&fk, VFS_SOWN_SMBL | olid, 0, 0); return 0; }
        holder_t *h = &s_hold[k];
        h->state = st_of_level(lv);
        h->fsid = o->fh.fsid;
        h->ino = o->fh.ino;
        h->lid = olid;
        ol_sync(h, h->state);
        (void)hold_link(h);
        h->oi = oi;
        h->ogen = o->gen;
        o_set_hi(o, k + 1u);
        o->oplock = lv;
        b[2] = lv;
        s_ol.oplocks++;
        return 0;
    }
    if (o->is_dir && sl->r.lease_ver != 2) { b[2] = OPL_NONE; return 0; }   /* ディレクトリのリースは v2 だけ */
    uint32_t req = sl->r.lease_state & (LS_R | LS_H | LS_W);
    if (o->is_dir) req &= LS_R | LS_H;   /* ディレクトリに W は与えない(RWH → RH、RW → R。dirlease.leases)*/
    if (!lease_valid(req)) req = 0;
    uint32_t flags = 0;
    if (mine) {
        if (mine->breaking) {
            flags |= LFL_BREAKING;
        } else if ((req & mine->state) == mine->state && req != mine->state) {
            /* 上げる: 今の真の上位で、ほかと両立するときだけ */
            int ok = 1;
            if ((req & LS_W) && (others || other_any)) ok = 0;
            if ((req & LS_H) && other_ii) ok = 0;
            if (req & ~(uint32_t)(mine->state | cap)) ok = 0;
            if (ok) { mine->state = (uint8_t)req; if (mine->ver == 2) mine->epoch++; }
        }
    } else {
        const unsigned k = hold_alloc(&o->fh);
        if (k == SMB_HOLDERS) { b[2] = OPL_NONE; return 0; }
        mine = &s_hold[k];
        mine->is_lease = 1;
        mine->ver = sl->r.lease_ver;
        kmemcpy(mine->key, sl->r.lease_key, 16);
        kmemcpy(mine->guid, guid, 16);
        if (mine->ver == 2 && (sl->r.lease_flags & LFL_PARENT)) { mine->lflags = LFL_PARENT; kmemcpy(mine->parent, sl->r.lease_parent, 16); }
        mine->fsid = o->fh.fsid;
        mine->ino = o->fh.ino;
        if (hold_link(mine) != 0) return ~0u;
        uint8_t st = (uint8_t)req;
        if (others || other_any) st &= (uint8_t)~LS_W;
        if (other_ii) st &= (uint8_t)~LS_H;
        if (lk_any(&o->fh)) st = 0;   /* 範囲ロックのあるファイルには与えない(lease.lease-epoch)*/
        st &= cap;
        if (remote && sl->r.sh_state) mine->lid = lease_lid(mine->key, mine->guid);
        mine->state = st;
        mine->epoch = (uint16_t)(sl->r.lease_epoch + (st ? 1u : 0u));
        s_ol.leases++;
    }
    if (remote && sl->r.sh_state && mine->lid == 0) mine->lid = lease_lid(mine->key, mine->guid);
    if (remote && sl->r.sh_state) ol_sync(mine, mine->state);   /* 所有者が置いた cap を本当の状態に直す */
    mine->nopen++;
    if (!o->stat) mine->nns++;
    o_set_hi(o, (uint32_t)(mine - s_hold) + 1u);
    o->oplock = OPL_LEASE;
    b[2] = OPL_LEASE;
    /* 応答の文脈 RqLs(v1 は 32 バイト、v2 は 52 バイト)*/
    const uint32_t dl = mine->ver == 2 ? 52u : 32u;
    kmemset(ctx, 0, (24u + dl + 7u) & ~7u);
    kst_le16(ctx + 4, 16); kst_le16(ctx + 6, 4);
    kmemcpy(ctx + 16, "RqLs", 4);
    kst_le16(ctx + 10, 24); kst_le32(ctx + 12, dl);
    uint8_t *d = ctx + 24;
    kmemcpy(d, mine->key, 16);
    kst_le32(d + 16, mine->state);
    kst_le32(d + 20, flags | mine->lflags);
    if (mine->ver == 2) {
        if (mine->lflags & LFL_PARENT) kmemcpy(d + 32, mine->parent, 16);
        kst_le16(d + 48, mine->epoch);
    }
    return (24u + dl + 7u) & ~7u;   /* 次の文脈は 8 バイト揃え(v2 の 76 バイトは 80 に)*/
}

/* 開いたものを閉じる: リースの数を減らし(0 なら外す)、oplock を外す */
static void ol_release(open_t *o)
{
    holder_t *h = hold_of(o);
    o_set_hi(o, 0);
    o->oplock = 0;
    if (h == NULL || !h->in_use) return;
    if (h->is_lease) {
        if (h->nopen) h->nopen--;
        if (!o->stat && h->nns) h->nns--;
        if (h->nopen == 0) hold_free(h);
        else ol_wake_file(h->fsid, h->ino);
        return;
    }
    hold_free(h);
}

/* o が書く: ほかの持ち主の R を落とす(応答は待たない)*/
static void ol_write_break(const open_t *o)
{
    const holder_t *my = hold_of(o);
    H_FILE_EACH(c, nx, &o->fh) {   /* ファイルの鎖を番号の小さい順に(段階 10、PLAN.md 7.1 の区切り D)*/
        holder_t *h = &s_hold[c - 1u];
        if (!same_file(h, &o->fh) || h->breaking || !(h->state & LS_R)) continue;
        if (h == my && h->is_lease) continue;   /* 自分のリースは落とさない。自分の LEVEL_II の oplock は落とす(oplock.batch1)*/
        if (!h->is_lease && h->state != LS_R) continue;   /* EXCLUSIVE / BATCH は開くときに落としてある */
        s_ol.write_breaks++;
        (void)hold_break(h, 0);
    }
    ol_peer_write(&o->fh);
}

/* o のファイルのほかの持ち主の H を落とす(名前を変える / 消す)。戻り値 1 = 応答を待つ(*deadline)*/
static int ol_h_break_fh(const vfs_fh_t *fh, const holder_t *my, uint64_t *deadline)
{
    int wait = 0;
    *deadline = 0;
    H_FILE_EACH(c, nx, fh) {   /* ファイルの鎖を番号の小さい順に(段階 10、PLAN.md 7.1 の区切り D)*/
        holder_t *h = &s_hold[c - 1u];
        if (!same_file(h, fh) || h == my) continue;
        hold_expire(h);
        if (!h->in_use || !(h->state & LS_H)) continue;
        if (h->breaking) {
            wait = 1;
        } else {
            uint8_t to = h->state & (uint8_t)~LS_H;
            if (!h->is_lease) to = 0;
            if (!hold_break(h, to)) continue;
            wait = 1;
        }
        if (*deadline == 0 || h->deadline < *deadline) *deadline = h->deadline;
    }
    return wait;
}
static int ol_h_break(const open_t *o, uint64_t *deadline) { return ol_h_break_fh(&o->fh, hold_of(o), deadline); }

/* 開いたもののリースの ParentLeaseKey(無ければ NULL)*/
static const uint8_t *pkey_of(const open_t *o)
{
    const holder_t *h = hold_of(o);
    return (h && h->is_lease && (h->lflags & LFL_PARENT)) ? h->parent : NULL;
}

/* 子が変わった: ディレクトリ dir のリースを無しへブレークする(応答は待たない)。キーが keep のものは除く(NULL = 除かない)*/
static void dl_break_now(const vfs_fh_t *dir, const uint8_t *keep)
{
    H_FILE_EACH(c, nx, dir) {   /* ファイルの鎖を番号の小さい順に(段階 10、PLAN.md 7.1 の区切り D)*/
        holder_t *h = &s_hold[c - 1u];
        if (!same_file(h, dir) || !h->is_lease) continue;
        hold_expire(h);
        if (!h->in_use || h->state == 0) continue;
        if (keep && kmemcmp(h->key, keep, 16) == 0) continue;
        if (h->breaking) { h->pend = 0; continue; }   /* 応答の後に無しへ続ける */
        s_dl.breaks++;
        (void)hold_break(h, 0);
    }
}
/* 自分のファイルのロックを放した後で行うように覚える(smb2_file_leave)*/
static void dl_break(const vfs_fh_t *dir, const uint8_t *keep)
{
    if (vsec_excl()) { dl_break_now(dir, keep); return; }
    if (A_GET(s_hf_head[fpart(dir->fsid, dir->ino)][fbkt(dir->fsid, dir->ino)]) == 0u) return;   /* 持ち主が 1 つも無い(ふつう)*/
    fcore_t *const f = &s_fc[smp_core_index()];
    if (f->nd == DLQ) { osal_log(OSAL_LOG_ERR, "smb2: !! ブレークする親の控えが一杯\n"); return; }   /* 1 回に高々 2 つ */
    f->dl[f->nd].dir = *dir;
    f->dl[f->nd].has = keep != NULL;
    if (keep) kmemcpy(f->dl[f->nd].keep, keep, 16);
    f->nd++;
}
void smb2_file_leave(void)
{
    fcore_t *const f = &s_fc[smp_core_index()];
    for (uint32_t i = 0; i < f->nd; i++) {
        fl_to(&f->dl[i].dir);
        dl_break_now(&f->dl[i].dir, f->dl[i].has ? f->dl[i].keep : NULL);
    }
    f->nd = 0;
    fl_drop();
}
static void dl_break_parent(const open_t *o, const uint8_t *keep) { if (!o->root) dl_break(&o->parent, keep); }

/* OPLOCK_BREAK(客の応答): 24 バイト = oplock、36 バイト = リース */
static int do_oplock_break(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    const uint32_t ss = smb_qblen(sl) >= 2u ? kld_le16(b) : 0u;
    uint8_t *r = smb_rb(sl);
    if (ss == 36u && smb_qblen(sl) >= 36u) {
        uint8_t guid[16];
        uint32_t ci, gen;
        if (smb2_sess_conn(sl->r.sess_idx, &ci, &gen, guid) != 0) return smb_err(sl, ST_INVALID_PARAMETER);
        holder_t *h = lease_lock(b + 8, guid);   /* リースキーの鎖(段階 10、PLAN.md 7.1 の区切り D)*/
        if (h == NULL) return smb_err(sl, ST_OBJECT_NAME_NOT_FOUND);
        hold_expire(h);
        if (!h->breaking) return smb_err(sl, ST_UNSUCCESSFUL);
        const uint32_t st = kld_le32(b + 24);
        if (st & ~(uint32_t)h->to) return smb_err(sl, ST_REQUEST_NOT_ACCEPTED);
        h->state = (uint8_t)st;
        hold_brk(h, 0);
        s_ol.acks++;
        ol_sync(h, h->state);
        if (h->pend != 0xFF && (h->state & ~h->pend)) {
            /* 途中で求められた分を続けて。H を持っていれば先に H だけ落とす(RH → R → 無し。lease.breaking3)*/
            uint8_t nt = h->state & h->pend;
            if (nt == LS_H) nt = 0;
            if ((h->state & LS_H) && !(nt & LS_H) && (h->state & LS_R)) nt = h->state & (uint8_t)~(LS_H | LS_W);
            (void)hold_break2(h, nt, 1);
            if (!h->breaking) h->pend = 0xFF;
        } else {
            h->pend = 0xFF;
        }
        ol_wake_file(h->fsid, h->ino);
        kmemset(r, 0, 36);
        kst_le16(r, 36);
        kmemcpy(r + 8, h->key, 16);
        kst_le32(r + 24, st);
        smb_set_blen(sl, 36);
        return SMB2_DONE;
    }
    if (ss != 24u || smb_qblen(sl) < 24u) return smb_err(sl, ST_INVALID_PARAMETER);
    open_t *o = open_get(sl, b + 8);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
    holder_t *h = hold_of(o);
    if (h == NULL || h->is_lease || !h->breaking) return smb_err(sl, ST_INVALID_OPLOCK_PROTOCOL);
    const uint8_t want = b[2];
    const uint8_t to = level_of_st(h->to) ? OPL_II : OPL_NONE;
    if (want != OPL_NONE && want != OPL_II) return smb_err(sl, ST_INVALID_PARAMETER);
    const uint8_t lv = want < to ? want : to;
    s_ol.acks++;
    hold_brk(h, 0);
    if (lv == OPL_NONE) { o_set_hi(o, 0); o->oplock = 0; hold_free(h); }
    else { h->state = LS_R; o->oplock = OPL_II; ol_sync(h, LS_R); ol_wake_file(h->fsid, h->ino); }
    kmemset(r, 0, 24);
    kst_le16(r, 24);
    r[2] = lv;
    kmemcpy(r + 8, b + 8, 16);
    if (kld_le64(b + 8) == ~0ull) { kst_le64(r + 8, sl->r.last_fid_p); kst_le64(r + 16, sl->r.last_fid_v); }
    smb_set_blen(sl, 24);
    return SMB2_DONE;
}



/* ツリー / セッション / 接続の終わりで閉じるもの: delete-on-close なら消す(枠が無いので、ここの op で出して結果は見ない)*/
#define SMB_DROPOPS 16u
static struct { int busy; vfs_op_t op; vfs_cred_t cred; char name[NAME_MAX_ + 1u]; } s_dop[SMB_DROPOPS];
/* 区間の外で書く(`undo leak` に 1 か所出る)。使っている枠には誰も触らず、空ける 1 回の書き込みだけなので、途中で止まっても半端にならない */
static void dop_done(vfs_op_t *op)
{
    if (op->status == VFS_ENOENT) s_st.only_miss++;
    __atomic_store_n((int *)op->ctx, 0, __ATOMIC_RELEASE);
}

/* 閉じる開いたもの o が消す役(doc / bdoc)を持つとき、渡す先: 消すもの(元のファイルか、o のストリームか)を開いている
 * ほかの開いたもの。元のファイルなら、そのストリームの開いたものにも渡す(smb2.streams.delete)*/
static int doc_base(const open_t *o) { return !o->is_stream || o->bdoc; }
static int doc_heir_ok(const open_t *o, const open_t *x)
{
    if (x == o || !x->in_use) return 0;
    return doc_base(o) ? fh_eq(file_of(x), file_of(o)) : fh_eq(&x->fh, &o->fh);
}
static open_t *doc_heir(const open_t *o)
{
    /* 候補は fh の鎖と base の鎖(ファイル file_of(o) か o->fh)。当たったうちの番号のいちばん小さいもの(順に見ていたときの
     * 最初と同じ。段階 10、PLAN.md 7.1 の区切り D)*/
    uint32_t best = SMB_OPENS;
    const vfs_fh_t *k = doc_base(o) ? file_of(o) : &o->fh;
    O_FH_EACH(c, k) if (c - 1u < best && doc_heir_ok(o, &s_open[c - 1u])) best = c - 1u;
    if (doc_base(o)) O_BS_EACH(c, k) if (c - 1u < best && doc_heir_ok(o, &s_open[c - 1u])) best = c - 1u;
    return best < SMB_OPENS ? &s_open[best] : NULL;
}
static void doc_pass(open_t *o, open_t *x)
{
    if (doc_base(o) && x->is_stream) x->bdoc = 1;
    else {
        if (!x->doc) { x->docpk_set = o->docpk_set; kmemcpy(x->docpk, o->docpk, 16); }
        x->doc = 1;
        x->dpend = 1;
        o_sum(x);
    }
    o->doc = 0;
    o->bdoc = 0;
    o_sum(o);
    if (o->is_dir) nt_delete_pending(&o->fh);
}
/* 消すもの: 元のファイルなら親と名前、ストリームならストリームのディレクトリとストリーム名 */
static void doc_target(const open_t *o, vfs_fh_t *dir, const char **name, int *rmdir)
{
    if (o->bdoc) { *dir = o->parent; *name = o->leaf; *rmdir = o->bdir; }
    else if (o->is_stream) { *dir = o->sdir; *name = o->sname; *rmdir = 0; }
    else { *dir = o->parent; *name = o->leaf; *rmdir = o->is_dir; }
}

/* 消すものの fh(doc_target の名前が指しているはずのもの)*/
static const vfs_fh_t *doc_fh(const open_t *o) { return doc_base(o) ? file_of(o) : &o->fh; }

/* 戻り値 0 = 済んだ、-1 = 消す枠が無い(後でもう一度呼ぶ)*/
static int drop_doc(open_t *o)
{
    if (!(o->doc || o->bdoc) || o->root) return 0;
    open_t *x = doc_heir(o);
    if (x) { doc_pass(o, x); return 0; }   /* 消す役を渡す */
    vfs_fh_t dir;
    const char *nm;
    int rmdir;
    doc_target(o, &dir, &nm, &rmdir);
    for (unsigned k = 0; k < SMB_DROPOPS; k++) {
        int z = 0;
        if (s_dop[k].busy || !__atomic_compare_exchange_n(&s_dop[k].busy, &z, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) continue;
        kmemset(&s_dop[k].op, 0, sizeof(s_dop[k].op));
        kmemset(&s_dop[k].cred, 0, sizeof(s_dop[k].cred));
        kstrlcpy(s_dop[k].name, nm, sizeof(s_dop[k].name));
        vfs_op_t *op = &s_dop[k].op;
        op->type = rmdir ? VFS_OP_RMDIR : VFS_OP_REMOVE;
        op->fh = dir;
        op->name = s_dop[k].name;
        op_only(op, doc_fh(o));
        op->cred = &s_dop[k].cred;   /* uid 0: 消すことは開いたときに認められている */
        op->done = dop_done;
        op->ctx = &s_dop[k].busy;
        if (vfs_submit(o->fs, op) != 0) __atomic_store_n(&s_dop[k].busy, 0, __ATOMIC_RELEASE);
        else { s_st.deletes++; if (doc_base(o)) nt_name(o, o->path, NA_REMOVED); }
        return 0;
    }
    s_dop_full++;
    return -1;
}

/* セッションの無くなった開いたものを閉じる。消す枠が無ければ、ロック・oplock・見張りだけ外して枠を待たせる
 * (前は消すのを諦めていて、一度に SMB_DROPOPS 個を超えて切れると delete-on-close のファイルが残った。段階 15.3)*/
static void open_drop(open_t *o)
{
    const uint32_t i = oix(o);
    s_st.closed++;
    if (drop_doc(o) == 0) { open_free(o); return; }
    if (s_o_dl[i]) { s_o_dl[i] = 0; A_DEC(s_disc_n); }
    bit_off(s_odie, i, &s_odie_n);
    s_o_si[i] = s_o_ti[i] = ~0u;
    lk_drop_open(i, o->gen);
    ol_release(o);
    nt_release(o);
    if (o->doc) o->dpend = 1;   /* 開く客には DELETE_PENDING */
    o_sum(o);
    bit_on(s_odel, i, &s_odel_n);
}

static void die_mark(uint32_t i, int det)
{
    if (bit_has(s_odie, i)) return;
    if (det) (void)kpool_claim(s_odet, i);
    bit_on(s_odie, i, &s_odie_n);
    s_o_si[i] = s_o_ti[i] = ~0u;   /* もうどのセッションのものでもない(要求からは引けない)*/
}

/* 語 w の m の分をまとめて(独占の中で)。1 個ずつだと、4,000 個でアトミックな書き換えが 12,000 回になり 60 us かかった */
static void die_mark64(unsigned w, uint64_t m, int det)
{
    m &= ~__atomic_load_n(&s_odie[w], __ATOMIC_RELAXED);
    if (m == 0u) return;
    if (det) (void)__atomic_fetch_or(&s_odet[w], m, __ATOMIC_ACQ_REL);
    (void)__atomic_fetch_or(&s_odie[w], m, __ATOMIC_ACQ_REL);
    uint32_t n = 0;
    for (; m; m &= m - 1u, n++) { const uint32_t i = w * 64u + (unsigned)__builtin_ctzll(m); s_o_si[i] = s_o_ti[i] = ~0u; }
    (void)__atomic_add_fetch(&s_odie_n, n, __ATOMIC_ACQ_REL);
}

static int dur_keep(uint32_t i, uint64_t now);
#define REN_BRK 32u          /* ディレクトリの名前の変更で、1 回にブレーク(か閉じる)中のもの */
#define SMB_DIE_INLINE 64u   /* これ以下ならその場で全部閉じる(約 5 us)*/

/* 印の付いたものを閉じる。all = 時間を見ずに全部。先に durable を残すかを全部決める(消す役を渡す先が変わらないように)*/
static void die_run(uint64_t t0, int all)
{
    const uint64_t now = osal_wallclock_ns();
    for (unsigned w = 0; w < SMB_OPENS / 64u; w++) while (s_odet[w]) {
        const uint32_t i = w * 64u + (unsigned)__builtin_ctzll(s_odet[w]);
        kpool_off(s_odet, i);
        if (dur_keep(i, now)) bit_off(s_odie, i, &s_odie_n);
        if (!all && get_us_from(t0) >= SMB_REAP_US) return;
    }
    for (unsigned w = 0; w < SMB_OPENS / 64u && s_odie_n; w++) while (s_odie[w]) {
        open_drop(&s_open[w * 64u + (unsigned)__builtin_ctzll(s_odie[w])]);
        if (!all) { s_die_many++; vsec_point(); }   /* 1 つずつ確定する(控えを小さく保つ。段階 29.6c)*/
        if (!all && get_us_from(t0) >= SMB_REAP_US) return;
    }
}

uint32_t smb2_file_reaping(void) { return s_odie_n; }
void smb2_file_reap_all(void) { if (s_odie_n) die_run(0, 1); }

/* 片付けの続き(運び手が step の頭で呼ぶ)。閉じ残しがある間、運び手はほかの要求を進めない(閉じ終える前の形を客に見せない)。
 * 消す枠を待つものは、ほかの要求を止めずに進める */
void smb2_file_reap(uint64_t t0)
{
    if (s_odie_n == 0u && s_odel_n == 0u) return;
    if (s_odie_n == 0u) {
        unsigned k = 0;
        while (k < SMB_DROPOPS && s_dop[k].busy) k++;
        if (k == SMB_DROPOPS) return;
    }
    vsec_excl_begin();
    if (s_odie_n) die_run(t0, 0);
    while (s_odel_n && get_us_from(t0) < SMB_REAP_US) {
        open_t *o = &s_open[bit_first(s_odel)];
        unsigned k = 0;
        while (k < SMB_DROPOPS && s_dop[k].busy) k++;
        if (k == SMB_DROPOPS) break;
        if (drop_doc(o) != 0) break;
        open_free(o);
    }
    vsec_excl_end();
}

/* 独占の中で呼ぶ(smb2_file_reap_all も)*/
void smb2_file_drop(uint32_t si, uint32_t ti, int det)
{
    /* 使っている番号を小さい順に、影(s_o_si / s_o_ti)で見る(段階 10、PLAN.md 7.1 の区切り D)。64 個ずつまとめて比べる(U17)*/
    for (unsigned w = 0; w < SMB_OPENS / 64u; w++) {
        if (s_oused[w] == 0) continue;
        uint64_t m = s_oused[w] & eq64(&s_o_si[w * 64u], si);
        if (m && ti != ~0u) m &= eq64(&s_o_ti[w * 64u], ti);
        if (m) die_mark64(w, m, det);
    }
    if (s_odie_n <= SMB_DIE_INLINE) die_run(0, 1);
}

/* ---- パス ----
 * name(UTF-16LE)を UTF-8 の r.name へ。'\' を '/' に、先頭と末尾の '\' は落とす。".." / "." / 空の部分は断る。
 * 最後の部分の ':' から後はストリーム("名前:ストリーム名[:$DATA]")で、r.sname / r.st_data へ分ける */

/* ストリームの部分(':' の後ろ)を読む: "名前"、"名前:$DATA"(型は大小文字を区別しない)、":$DATA"(元のファイル)。
 * 名前の中の ':' と区切り('\' / '/')、型が $DATA でないもの、空の型、空の名前で型も無いものは OBJECT_NAME_INVALID。
 * 名前にはワイルドカードや制御文字も使える(smb2.streams.names / names2)*/
static uint32_t st_parse(smb_slot_t *sl, const char *s, uint32_t n)
{
    uint32_t c = n;
    for (uint32_t i = 0; i < n; i++) {
        if (s[i] == '/') return ST_OBJECT_NAME_INVALID;
        if (s[i] == ':') { if (c != n) return ST_OBJECT_NAME_INVALID; c = i; }
    }
    if (c < n) {
        static const char dt[] = "$data";
        if (n - c - 1u != 5u) return ST_OBJECT_NAME_INVALID;
        for (uint32_t i = 0; i < 5u; i++) {
            char ch = s[c + 1u + i];
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
            if (ch != dt[i]) return ST_OBJECT_NAME_INVALID;
        }
    }
    if (c == 0) {
        if (n == 0) return ST_OBJECT_NAME_INVALID;   /* "名前:" */
        sl->r.st_data = 1;                           /* "名前::$DATA" */
        return ST_SUCCESS;
    }
    if (c > NAME_MAX_) return ST_OBJECT_NAME_INVALID;
    if (s[0] == '.' && (c == 1u || (c == 2u && s[1] == '.'))) return ST_OBJECT_NAME_INVALID;   /* FS のディレクトリの "." / ".." */
    kmemcpy(sl->r.sname, s, c);
    sl->r.sname[c] = 0;
    return ST_SUCCESS;
}

static uint32_t path_in(smb_slot_t *sl, const uint8_t *p, uint32_t n)
{
    char *out = sl->r.name;
    sl->r.sname[0] = 0;
    sl->r.st_data = 0;
    if (n == 0) { out[0] = 0; return ST_SUCCESS; }
    if (smb_utf16_to_utf8(p, n, out, sizeof(sl->r.name)) < 0) return ST_OBJECT_NAME_INVALID;
    uint32_t len = (uint32_t)kstrlen(out);
    for (uint32_t i = 0; i < len; i++) if (out[i] == '\\') out[i] = '/';
    while (len && out[len - 1] == '/') out[--len] = 0;
    uint32_t s = 0;
    while (out[s] == '/') s++;
    if (s) { kmemmove(out, out + s, len - s + 1u); len -= s; }
    for (uint32_t i = 0; i < len; i++) {
        if (out[i] != ':') continue;
        /* ストリーム: ':' は最後の部分にしか置けない(後ろに区切りがあれば st_parse が断る)*/
        const uint32_t sst = st_parse(sl, out + i + 1u, len - i - 1u);
        if (sst != ST_SUCCESS) return sst;
        if (i == 0 || out[i - 1u] == '/') return ST_OBJECT_NAME_INVALID;   /* 共有の根のストリームは持たない */
        out[i] = 0;
        len = i;
        break;
    }
    if (len >= PATH_MAX_) return ST_OBJECT_NAME_INVALID;
    /* 部分ごとの検査。"." は取り除き、".." は 1 つ上へ(Samba / Windows と同じく名前の上で畳む。smbtorture notify.tree)。
     * 根より上へ出るものは OBJECT_PATH_SYNTAX_BAD */
    uint32_t st = 0, w = 0;
    for (uint32_t i = 0; i <= len; i++) {
        if (out[i] == '/' || out[i] == 0) {
            const uint32_t cl = i - st;
            if (cl == 0) return ST_OBJECT_NAME_INVALID;
            if (cl > NAME_MAX_) return ST_OBJECT_NAME_INVALID;
            if (cl == 1 && out[st] == '.') { st = i + 1u; continue; }
            if (cl == 2 && out[st] == '.' && out[st + 1] == '.') {
                if (w == 0) return ST_OBJECT_PATH_SYNTAX_BAD;
                while (w > 0 && out[w - 1] != '/') w--;
                if (w > 0) w--;   /* 区切りの '/' も */
                st = i + 1u;
                continue;
            }
            if (w) out[w++] = '/';
            kmemmove(out + w, out + st, cl);
            w += cl;
            st = i + 1u;
        } else if (out[i] == ':' ) {
            return ST_OBJECT_NAME_INVALID;   /* (ストリームの ':' は上で分けた)*/
        } else if (out[i] == '*' || out[i] == '?' || out[i] == '<' || out[i] == '>' || out[i] == '"' || out[i] == '|') {
            return ST_OBJECT_NAME_INVALID;
        }
    }
    out[w] = 0;
    return ST_SUCCESS;
}

/* r.name の c 文字目からの部分を取り出す(長さを返す。次の位置は *next)*/
static uint32_t comp_at(const char *name, uint32_t c, uint32_t *next)
{
    uint32_t e = c;
    while (name[e] && name[e] != '/') e++;
    *next = name[e] ? e + 1u : e;
    return e - c;
}

/* ================================================================
 * CREATE
 *   r.a = 処分 | 選択肢 << 32、r.b = DesiredAccess | ShareAccess << 32、r.c = 名前の中のいまの位置、r.d = 作業
 *   op.fh = いまのディレクトリ
 * ================================================================ */
static int create_walk(smb_slot_t *sl);
static int name83(const char *n, char *out);
static int sn_start(smb_slot_t *sl);
static int sn_candidate(const char *c);
static int create_found(smb_slot_t *sl);
static int create_after_lookup(smb_slot_t *sl);
static int create_after_make(smb_slot_t *sl);
static uint32_t sd_parse(smb_slot_t *sl, const vfs_attr_t *at, smb_sd_in_t *in);
static int sd_begin(smb_slot_t *sl, const vfs_attr_t *at);
static int create_after_trunc(smb_slot_t *sl);
static int create_root(smb_slot_t *sl);
static int st_begin(smb_slot_t *sl, const vfs_fh_t *base, const vfs_fh_t *parent, const vfs_attr_t *ba);

static uint32_t disp_of(smb_slot_t *sl) { return (uint32_t)sl->r.a; }
static uint32_t copts_of(smb_slot_t *sl) { return (uint32_t)(sl->r.a >> 32); }

static void leaf_of(smb_slot_t *sl, char *out)
{
    uint32_t nx;
    const uint32_t l = comp_at(sl->r.name, (uint32_t)sl->r.c, &nx);
    kmemcpy(out, sl->r.name + sl->r.c, l);
    out[l] = 0;
}

static int is_last(smb_slot_t *sl)
{
    uint32_t nx;
    (void)comp_at(sl->r.name, (uint32_t)sl->r.c, &nx);
    return sl->r.name[nx] == 0 && (nx == kstrlen(sl->r.name));
}

/* 作ったもの / 開いたものを表に入れて答える(attr = 属性、fh = ハンドル、act = CreateAction)*/
/* ================================================================
 * durable handle(MS-SMB2 3.3.5.9.6〜3.3.5.9.12)と CREATE の再送(replay、3.3.5.9.10)
 *
 * DHnQ(v1)/ DH2Q(v2)で求められ、BATCH の oplock か H を含むリースを与えたときだけ durable にする。
 * 接続が切れたとき(と PreviousSessionId で前のセッションを消したとき)、durable な開いたものは閉じずに「切れた」形で残す
 * (セッション・ツリーから外し、ロック・共有モード・oplock / リースは持ったまま)。期限(v1 は 60 秒、v2 は求めた値。0 なら 60 秒、
 * 上限 300 秒)を過ぎたら閉じる。切れた開いたものへのブレークが要るときは、ブレークを送る代わりに閉じる(purge)。
 * DHnC / DH2C(繋ぎ直し)は FileId(と v2 は CreateGuid)で切れた開いたものを探し、いまのセッション・ツリーに付け直す。
 * リースの開いたものは、同じ ClientGuid・同じリースキーでなければ繋ぎ直せない。
 * DH2Q の CreateGuid が、同じ客の開いているものと同じなら:
 *   REPLAY_OPERATION つきで同じセッション → その開いたものの応答をもう一度返す(新しく開かない)
 *   それ以外 → DUPLICATE_OBJECTID
 * ================================================================ */
static int create_fail_at(smb_slot_t *sl, uint32_t st, int line);
#define DH_V1_MS      60000u
#define DH_V2_MAX_MS  300000u

/* 期限を過ぎた切れた開いたものを閉じる(運び手が step ごとに呼ぶ)。
 * いちばん早い期限 s_disc_min より前は表を見ない。見るときは期限の配列だけを SMB_TICK_N 個ずつ何 step かに分けて見て(U17)、
 * 過ぎたものだけ open_t を触り、残りのいちばん早い期限を求め直す(段階 10、PLAN.md 7.1 の区切り D)。s_disc_min は、見始めに
 * 無限にして、見た分で縮める。見ている途中に切れたものは dur_keep が縮める。見終えた後は本当のいちばん早い期限
 * 以下に保つ(繋ぎ直しなどで外れたものは残してよい。早めに見て何も無いだけ)ので、閉じる時刻は前と同じ */
static uint64_t s_disc_min;
#define s_disc_min VU_ST(s_disc_min)
static uint32_t s_tick_at;                  /* 見ている途中の番号(0 = 見ていない)*/
#define s_tick_at VU_ST(s_tick_at)
#define SMB_TICK_N 2048u
void smb2_file_tick(void)
{
    if (s_disc_n == 0) { s_tick_at = 0; s_disc_min = 0; return; }
    const uint64_t now = osal_wallclock_ns();
    if (s_tick_at == 0) {
        if (now < s_disc_min) return;
    }
    vsec_excl_begin();
    if (s_tick_at == 0) s_disc_min = ~0ull;
    const uint32_t end = s_tick_at + SMB_TICK_N < SMB_OPENS ? s_tick_at + SMB_TICK_N : SMB_OPENS;
    for (unsigned i = s_tick_at; i < end; i++) {
        const uint64_t dl = s_o_dl[i];
        if (dl == 0) continue;
        if (now < dl) { if (dl < s_disc_min) s_disc_min = dl; continue; }
        if (bit_has(s_odie, i)) continue;
        s_dh.expired++;
        s_o_dl[i] = 0;   /* もう繋ぎ直せない */
        A_DEC(s_disc_n);
        die_mark(i, 0);
    }
    s_tick_at = end < SMB_OPENS ? end : 0u;
    if (s_odie_n <= SMB_DIE_INLINE) die_run(0, 1);
    vsec_excl_end();
}

/* セッションが接続の切れ・LOGOFF・繋ぎ直しで消える: durable な開いたものなら切れた形で残して 1(残りは open_drop が閉じる)*/
static int dur_keep(uint32_t i, uint64_t now)
{
    open_t *o = &s_open[i];
    if (!o->in_use || !o->dur || s_o_dl[i] || o->doc) return 0;   /* delete-on-close は残さない(durable-open.delete_on_close1)*/
    /* 範囲ロックを持つものは、W(書く)を手元に持つときだけ残す(durable-open.lock-noW-lease)*/
    const holder_t *h = hold_of(o);
    if (lk_of_open(i, o->gen) && !(h && (h->state & LS_W))) return 0;
    /* 待っている要求はその接続ごと消える。開いたものは残す */
    s_o_dl[i] = now + (uint64_t)o->dur_ms * 1000000ull;   /* 切れた印を兼ねる(0 にはならない)*/
    if (s_o_dl[i] < s_disc_min) s_disc_min = s_o_dl[i];
    A_INC(s_disc_n);
    s_dh.disconnected++;
    return 1;
}

/* 切れているか、片付けを待っている(客はもう居ない)*/
static int open_gone(const open_t *o) { return o->in_use && (o_disc(o) || bit_has(s_odie, oix(o))); }

/* 持ち主の開いたものが全部切れている(ブレークを送る相手がいない)*/
static int hold_all_disc(const holder_t *h)
{
    if (!h->is_lease) return open_gone(&s_open[h->oi]) && s_open[h->oi].gen == h->ogen;
    const uint32_t hi = (uint32_t)(h - s_hold) + 1u;
    int any = 0;
    for (uint32_t c = s_ho_head[hi - 1u]; c; c = s_o_hl[c - 1u].next) {   /* 持ち主の鎖(段階 10、PLAN.md 7.1 の区切り D)*/
        const open_t *o = &s_open[c - 1u];
        if (!o->in_use || ohi(o) != hi) continue;
        if (!open_gone(o)) return 0;
        any = 1;
    }
    return any;
}

/* 切れた持ち主を閉じる(ブレークの代わり)*/
static void hold_purge(holder_t *h)
{
    const uint32_t hi = (uint32_t)(h - s_hold) + 1u;
    /* 持ち主の鎖を番号の小さい順に。閉じると鎖から外れるので次を先に取る(段階 10、PLAN.md 7.1 の区切り D)*/
    for (uint32_t c = s_ho_head[hi - 1u], nx; c && ((nx = s_o_hl[c - 1u].next), 1); c = nx) {
        open_t *o = &s_open[c - 1u];
        if (!open_gone(o) || ohi(o) != hi) continue;
        s_dh.purged++;
        /* ストリーム・消す役を持つもの(まれ)は、ほかのファイルの状態にも触る: 印だけ付け、プロトコルのコアが独占の中で閉じる */
        if ((o->is_stream || o->doc || o->bdoc) && !vsec_excl()) { die_mark(oix(o), 0); continue; }
        open_drop(o);
    }
}

/* 既にある開いたもの o の CREATE の応答(繋ぎ直し・再送)。a = 属性、act = CreateAction、
 * rc = 繋ぎ直し(durable の応答の文脈を付けない)*/
static uint32_t ol_lease_ctx(const open_t *o, uint8_t *ctx);
static int create_existing_reply(smb_slot_t *sl, open_t *o, const vfs_attr_t *a, uint32_t act, int rc)
{
    vfs_fs_t fs; vfs_fh_t rt; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &rt, &ipc, &vid);
    const uint32_t oi = (uint32_t)(o - s_open);
    const uint64_t p = (uint64_t)oi | ((uint64_t)o->gen << 32);
    sl->r.last_fid_p = p;
    sl->r.last_fid_v = o->vol;
    uint8_t *b = smb_rb(sl);
    kmemset(b, 0, 88);
    kst_le16(b, 89);
    kst_le32(b + 4, act);
    kst_le64(b + 8, ft(a->btime_ns));
    kst_le64(b + 16, ft(a->atime_ns));
    kst_le64(b + 24, ft(a->mtime_ns));
    kst_le64(b + 32, ft(a->ctime_ns));
    kst_le64(b + 40, o->is_dir ? 0 : a->used);
    kst_le64(b + 48, o->is_dir ? 0 : a->size);
    kst_le32(b + 56, attrs_of(a, o->root ? NULL : o->leaf));
    kst_le64(b + 64, p);
    kst_le64(b + 72, o->vol);
    uint32_t o8 = 88, prev = 0, n = 0;
    int cache_h = 0;
    if (o->oplock == OPL_LEASE) {
        const uint32_t ll = ol_lease_ctx(o, b + o8);
        b[2] = OPL_LEASE;
        if (ll) { prev = o8; o8 += ll; n++; }
        const holder_t *h = hold_of(o);
        cache_h = h && (h->state & LS_H);
    } else {
        /* 再送で求めた oplock が今より低ければ、求めたものを答える(開いたものは変えない。replay.dhv2-oplock2)*/
        uint8_t lv = o->oplock;
        if (!rc && sl->r.oplock_req < lv) lv = sl->r.oplock_req;
        b[2] = lv;
        cache_h = lv == OPL_BATCH;
    }
    if (!rc && sl->r.dh_req == 2 && o->dur == 2 && cache_h) {
        uint8_t *c = b + o8;
        if (n) kst_le32(b + prev, o8 - prev);
        kmemset(c, 0, 32);
        kst_le16(c + 4, 16); kst_le16(c + 6, 4);
        kmemcpy(c + 16, "DH2Q", 4);
        kst_le16(c + 10, 24); kst_le32(c + 12, 8);
        kst_le32(c + 24, o->dur_ms);
        prev = o8; o8 += 32u; n++;
    }
    if (n) {
        kst_le32(b + 80, SMB_HDR + 88u);
        kst_le32(b + 84, o8 - 88u);
    }
    smb_set_blen(sl, o8);
    return SMB2_DONE;
}

static int dh_after_attr(smb_slot_t *sl)
{
    open_t *o = open_of(sl);
    if (o == NULL) return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);
    if (sl->r.op.status != VFS_OK) return create_fail_at(sl, st_of(sl->r.op.status), __LINE__);
    const vfs_attr_t a = sl->r.op.attr;
    return create_existing_reply(sl, o, &a, (uint32_t)sl->r.c, sl->r.dh_rc != 0);
}

static int ascii_ieq_(const char *a, const char *b)
{
    for (;; a++, b++) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
        if (x == 0) return 1;
    }
}

/* 繋ぎ直し(DHnC / DH2C)*/
static int dh_reconnect(smb_slot_t *sl)
{
    if (!vsec_excl()) return smb_want(sl, VSEC_EXCL);   /* セッションを付け替える */
    const uint64_t p = kld_le64(sl->r.dh_fid);
    const uint32_t oi = (uint32_t)p;
    if (oi >= SMB_OPENS) return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);
    open_t *o = &s_open[oi];
    if (!o->in_use || o->gen != (uint32_t)(p >> 32) || !o->dur || !o_disc(o) || o->share_gen != smb2_req_share_gen(sl))
        return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);
    if (sl->r.dh_rc == 2 && o->dur == 1 && o->oplock != OPL_LEASE)
        return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);   /* oplock の v1 は DH2C では繋ぎ直せない(durable-v2-open.reopen2c)*/
    if (sl->r.dh_rc == 2 && o->dur == 2 && (!o_has_cg(o) || kmemcmp(o->create_guid, sl->r.dh_cguid, 16) != 0))
        return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);   /* v1 の durable は DH2C でも繋ぎ直せる(CreateGuid は無い)*/
    uint8_t guid[16];
    uint32_t ci, gen;
    if (smb2_sess_conn(sl->r.sess_idx, &ci, &gen, guid) != 0) return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);
    const holder_t *h = hold_of(o);
    if (o->oplock == OPL_LEASE) {
        if (h == NULL || sl->r.lease_ver == 0 || kmemcmp(h->key, sl->r.lease_key, 16) != 0 || kmemcmp(h->guid, guid, 16) != 0)
            return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);
        /* リースの繋ぎ直しは名前も照らす(違えば INVALID_PARAMETER。oplock は見ない。durable-open.reopen2-lease)*/
        if (!ascii_ieq_(sl->r.name, o->path)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
    } else if (sl->r.lease_ver) {
        return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);
    }
    if (o->uid != sl->r.cred.uid) return create_fail_at(sl, ST_ACCESS_DENIED, __LINE__);
    s_o_dl[oi] = 0;
    A_DEC(s_disc_n);
    O_SI(o) = sl->r.sess_idx;
    O_TI(o) = sl->r.tree_idx;
    s_dh.reconnected++;
    sl->r.last_fid_p = p;
    sl->r.last_fid_v = o->vol;
    sl->r.c = ACT_OPENED;
    op_reset(sl);
    sl->r.op.fh = o->fh;
    return submit(sl, o->fs, VFS_OP_GETATTR, dh_after_attr);
}

/* DH2Q の CreateGuid が既にある開いたものと同じか。戻り値 0 = 無い(新しく開く)、1 = 答えた / 断った */
static int dh_replay(smb_slot_t *sl, int *ret)
{
    uint8_t guid[16];
    uint32_t ci, gen;
    if (smb2_sess_conn(sl->r.sess_idx, &ci, &gen, guid) != 0) return 0;
    /* 元の CREATE がまだ待っている(ブレークの応答待ち)ところへの再送は FILE_NOT_AVAILABLE(replay.dhv2-pending*-sane)*/
    if ((kld_le32(smb_qh(sl) + 16) & 0x20000000u) && smb2_async_cguid_pending(sl->r.sess_idx, sl->r.dh_cguid, sl->r.ai)) {
        *ret = create_fail_at(sl, ST_FILE_NOT_AVAILABLE, __LINE__);
        return 1;
    }
    /* CreateGuid のハッシュの鎖を辿り、当たったものだけ open_t を照らす(U17)。同じ客の同じ CreateGuid は 1 つしか無い */
    const uint32_t cgh = cg_hash(sl->r.dh_cguid);
    if (!vsec_excl()) {   /* 当たるものがあれば(まれ)、独占の中で */
        int hit = 0;
        kl_take(s_cgl, cg_bkt(cgh));
        for (uint32_t c = s_ocg_head[cg_bkt(cgh)]; c && !hit; c = s_o_cl[c - 1u].next) hit = s_o_cg[c - 1u] == cgh;
        kl_give(s_cgl, cg_bkt(cgh));
        if (!hit) return 0;
        *ret = smb_want(sl, VSEC_EXCL);
        return 1;
    }
    for (uint32_t c = s_ocg_head[cg_bkt(cgh)]; c; c = s_o_cl[c - 1u].next) {
        const uint32_t i = c - 1u;
        if (s_o_cg[i] != cgh) continue;
        open_t *o = &s_open[i];
        if (!o->in_use || !o_has_cg(o) || kmemcmp(o->create_guid, sl->r.dh_cguid, 16) != 0 || kmemcmp(o->cguid, guid, 16) != 0) continue;
        const int replay = (kld_le32(smb_qh(sl) + 16) & 0x20000000u) != 0;
        if (replay && !o_disc(o) && O_SI(o) == sl->r.sess_idx && !o->replay_ok) {
            /* 開いたものは既にほかの要求で使われた: 再送とみなさず新しく開く(replay.replay6)*/
            o_cg_put(i, 0);
            return 0;
        }
        if (replay && o_disc(o) && o->dur && o->uid == sl->r.cred.uid && o->share_gen == smb2_req_share_gen(sl)) {
            /* 切れた durable への再送(同じ客が繋ぎ直して送り直した): 付け直してその開いたものを返す(replay.durable-reconnect-replay1)*/
            const holder_t *hh = hold_of(o);
            if ((o->oplock == OPL_LEASE) != (sl->r.lease_ver != 0) ||
                (o->oplock == OPL_LEASE && (hh == NULL || kmemcmp(hh->key, sl->r.lease_key, 16) != 0))) {
                *ret = create_fail_at(sl, ST_ACCESS_DENIED, __LINE__);
                return 1;
            }
            s_o_dl[i] = 0;
            A_DEC(s_disc_n);
            O_SI(o) = sl->r.sess_idx;
            O_TI(o) = sl->r.tree_idx;
            o->replay_ok = 1;
            s_dh.reconnected++;
        } else if (!replay || o_disc(o) || O_SI(o) != sl->r.sess_idx) {
            *ret = create_fail_at(sl, ST_DUPLICATE_OBJECTID, __LINE__);
            return 1;
        }
        /* 再送: 求めの形(oplock かリースか、リースキー)が違えば断る(replay.dhv2-oplock-lease)*/
        const holder_t *h = hold_of(o);
        if ((o->oplock == OPL_LEASE) != (sl->r.lease_ver != 0) ||
            (o->oplock == OPL_LEASE && (h == NULL || kmemcmp(h->key, sl->r.lease_key, 16) != 0))) {
            *ret = create_fail_at(sl, ST_ACCESS_DENIED, __LINE__);
            return 1;
        }
        s_dh.replays++;
        sl->r.last_fid_p = (uint64_t)i | ((uint64_t)o->gen << 32);
        sl->r.last_fid_v = o->vol;
        sl->r.c = o->act;
        op_reset(sl);
        sl->r.op.fh = o->fh;
        *ret = submit(sl, o->fs, VFS_OP_GETATTR, dh_after_attr);
        return 1;
    }
    return 0;
}

/* 新しく開いたものに durable を与えるか(create_reply から)。戻り値 = 足した応答の文脈の長さ */
static uint32_t dh_grant(smb_slot_t *sl, open_t *o, uint8_t *ctx)
{
    if (sl->r.dh_req == 0 || o->is_dir) return 0;
    if (sl->r.dh_req == 2) {
        /* CreateGuid は durable を与えなくても覚える(同じ CreateGuid の CREATE を見分ける。replay.replay6)*/
        uint8_t g[16];
        uint32_t c1, g1;
        if (smb2_sess_conn(sl->r.sess_idx, &c1, &g1, g) == 0) kmemcpy(o->cguid, g, 16);
        kmemcpy(o->create_guid, sl->r.dh_cguid, 16);
        o_set_cg(o);   /* has_cg = 1 */
        o->replay_ok = 1;
    }
    const holder_t *h = hold_of(o);
    const int ok = (o->oplock == OPL_BATCH) || (o->oplock == OPL_LEASE && h && (h->state & LS_H));
    if (!ok) return 0;
    uint8_t guid[16];
    uint32_t ci, gen;
    if (smb2_sess_conn(sl->r.sess_idx, &ci, &gen, guid) == 0) kmemcpy(o->cguid, guid, 16);
    o->dur = sl->r.dh_req;
    o->uid = sl->r.cred.uid;
    s_dh.granted++;
    kmemset(ctx, 0, 32);
    kst_le16(ctx + 4, 16); kst_le16(ctx + 6, 4);
    kst_le16(ctx + 10, 24);
    if (o->dur == 1) {
        o->dur_ms = DH_V1_MS;
        kmemcpy(ctx + 16, "DHnQ", 4);
        kst_le32(ctx + 12, 8);
        return 32u;
    }
    uint32_t ms = sl->r.dh_timeout ? sl->r.dh_timeout : DH_V1_MS;
    if (ms > DH_V2_MAX_MS) ms = DH_V2_MAX_MS;
    o->dur_ms = ms;
    o->replay_ok = 1;
    kmemcpy(o->create_guid, sl->r.dh_cguid, 16);
    o_set_cg(o);   /* has_cg = 1 */
    kmemcpy(ctx + 16, "DH2Q", 4);
    kst_le32(ctx + 12, 8);
    kst_le32(ctx + 24, ms);
    kst_le32(ctx + 28, 0);                       /* Flags: PERSISTENT は与えない */
    return 32u;
}

static int create_fail_at(smb_slot_t *sl, uint32_t st, int line);
static uint32_t acc3_of(uint32_t a);
static uint32_t sh_want(smb_slot_t *sl, int isdir, uint64_t *lid);
static int sh_ask(smb_slot_t *sl, uint32_t a3, uint32_t dfl, uint32_t want, uint64_t lid);
static int create_reply(smb_slot_t *sl, const vfs_attr_t *a, const vfs_fh_t *fh, const vfs_fh_t *parent, uint32_t act, int root)
{
    vfs_fs_t fs; vfs_fh_t rt; int ipc; uint64_t vid;
    if (smb2_req_share(sl, &fs, &rt, &ipc, &vid) != 0) return create_fail_at(sl, ST_NETWORK_NAME_DELETED, __LINE__);
    /* 段階 13.3: 所有者でない FS に作ったファイルも、所有者の表に置いてもらう(所有者の客が先に開いていることもある)*/
    if (!root && act == ACT_CREATED && !sl->r.sh_state && !sl->r.sname[0] && parent) {
        const vfs_lkey_t k = { fh->fsid, fh->ino };
        if (vfs_share_remote(&k)) {
            const uint32_t sacc = (uint32_t)sl->r.b, share = (uint32_t)(sl->r.b >> 32);
            const uint32_t a3 = acc3_of(sacc);
            uint64_t lid;
            const uint32_t want = sh_want(sl, a->type == VFS_DIR, &lid);
            const int stat = is_stat_open(sacc) && is_stat_open_oplock(sacc);
            if (a3 || want) {
                const vfs_attr_t at = *a;
                const vfs_fh_t f = *fh, pa = *parent;
                sl->r.op.attr = at;
                sl->r.op.out_fh = f;
                sl->r.op.fh = pa;
                sl->r.sh_kind = 2;
                return sh_ask(sl, a3, ((~share) & 7u) | ((copts_of(sl) & CO_DELETE_ON_CLOSE) ? 0x20u : 0u) | (stat ? 0x40u : 0u),
                              want, lid);
            }
        }
    }
    /* ディレクトリを TEMPORARY の属性で開くのは誤り(Samba の open_directory と同じ。create.dosattr_tmp_dir)*/
    if (a->type == VFS_DIR && ((uint32_t)(sl->r.d >> 32) & FA_TEMPORARY)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
    fl_to(fh);   /* ここから、答えができるまで(ol_grant が別のファイルを見る間のほかは)持つ */
    uint64_t p, v;
    open_t *o = open_new(sl, &p, &v);
    if (o == NULL) { sh_undo(sl); sl->r.create_err = ST_INSUFFICIENT_RESOURCES; return smb_err(sl, ST_INSUFFICIENT_RESOURCES); }
    o->fs = fs;
    o->fh = *fh;
    /* 段階 13.3: 共有モードの持ち主を開いたものへ移す。sh_state は ol_grant が cap を読むまで残す */
    if (sl->r.sh_state && fh_eq(fh, &sl->r.shop.fh)) {
        o->sh_id = sl->r.sh_id;
        /* 上書きは書く開きとして照らした。開いた後は本来のアクセスに弱める(自分の表と同じ値。後の開きを所有者で誤って断らない)*/
        const uint32_t sent = sl->r.shop.lk_type & 0xFFu, plain = acc3_of((uint32_t)sl->r.b) | 8u;
        if (sent != plain) {
            const vfs_lkey_t k = { fh->fsid, fh->ino };
            vfs_share_send(&k, VFS_SOWN_SMB | o->sh_id, plain, (sl->r.shop.lk_type >> 8) & 0xFFu);
        }
    }
    else sl->r.sh_state = 0;
    if (parent) o->parent = *parent;
    o->root = (uint8_t)root;
    o->is_dir = a->type == VFS_DIR;
    o->access = (uint32_t)sl->r.b;
    o->share = (uint32_t)(sl->r.b >> 32);
    o->doc = (copts_of(sl) & CO_DELETE_ON_CLOSE) != 0;
    kstrlcpy(o->path, sl->r.name, sizeof(o->path));
    if (!root) leaf_of(sl, o->leaf);
    o->act = (uint8_t)act;
    o->chseq = kld_le16(smb_qh(sl) + 8);
    if (sl->r.sname[0] && !root) {
        o->is_stream = 1;
        o->base = sl->r.st_base;
        o->sdir = sl->r.st_sdir;
        o->bdir = sl->r.st_battr.type == VFS_DIR;
        kstrlcpy(o->sname, sl->r.sname, sizeof(o->sname));
    }
    o_link_file(o);   /* fh / base の鎖とパスのハッシュ(段階 10、PLAN.md 7.1 の区切り D)*/
    o_set_path(o);
    sl->r.last_fid_p = p;
    sl->r.last_fid_v = v;
    s_st.opened++;
    if (act == ACT_CREATED) {
        s_st.created++;
        if (!o->is_stream || sl->r.st_bmade) nt_name(o, o->path, NA_ADDED);   /* ストリームを作っただけなら知らせない */
    } else if ((act == ACT_OVERWRITTEN || act == ACT_SUPERSEDED) && !o->is_stream) nt_event(o->fh.fsid, o->path, NA_MODIFIED, NF_SIZE | NF_LAST_WRITE);
    uint8_t *b = smb_rb(sl);
    kmemset(b, 0, 88);
    kst_le16(b, 89);
    b[2] = 0;                                   /* OplockLevel: なし */
    kst_le32(b + 4, act);
    kst_le64(b + 8, ft(a->btime_ns));
    kst_le64(b + 16, ft(a->atime_ns));
    kst_le64(b + 24, ft(a->mtime_ns));
    kst_le64(b + 32, ft(a->ctime_ns));
    kst_le64(b + 40, o->is_dir ? 0 : a->used);
    kst_le64(b + 48, o->is_dir ? 0 : a->size);
    kst_le32(b + 56, attrs_of(a, root ? NULL : o->leaf));
    kst_le64(b + 64, p);
    kst_le64(b + 72, v);
    /* 作成の文脈の応答: MxAc(最大のアクセス)と QFid(ディスクの上の ID)を求められたら返す */
    uint32_t o8 = 88, prev = 0, n = 0;
    const uint32_t want = (uint32_t)sl->r.d & 3u;
    if (want & 1u) {
        uint8_t *c = b + o8;
        kmemset(c, 0, 32);
        kst_le16(c + 4, 16); kst_le16(c + 6, 4);
        kmemcpy(c + 16, "MxAc", 4);
        kst_le16(c + 10, 24); kst_le32(c + 12, 8);
        kst_le32(c + 24, 0);                     /* QueryStatus */
        kst_le32(c + 28, (sl->r.acc_done ? sl->r.acc_allowed : SMB_SEC_ALL) & (smb2_req_ro(sl) ? SMB_ACCESS_RO : ~0u));   /* MaximalAccess */
        prev = o8; o8 += 32u; n++;
    }
    if (want & 2u) {
        uint8_t *c = b + o8;
        if (n) kst_le32(b + prev, o8 - prev);
        kmemset(c, 0, 56);
        kst_le16(c + 4, 16); kst_le16(c + 6, 4);
        kmemcpy(c + 16, "QFid", 4);
        kst_le16(c + 10, 24); kst_le32(c + 12, 32);
        kst_le64(c + 24, a->ino);                /* DiskFileId */
        kst_le64(c + 40, vid);                   /* VolumeId */
        prev = o8; o8 += 56u; n++;
    }
    {
        const uint32_t ll = ol_grant(sl, o, b + o8);
        sl->r.sh_state = 0;   /* ここから先の誤りは open_free が持ち主を外させる */
        if (ll == ~0u) {
            open_free(o);
            sl->r.last_fid_p = sl->r.last_fid_v = ~0ull;
            return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);   /* 同じリースキーを別のファイルに */
        }
        if (ll) {
            if (n) kst_le32(b + prev, o8 - prev);
            prev = o8; o8 += ll; n++;
        }
        const uint32_t dl = dh_grant(sl, o, b + o8);
        if (dl) {
            if (n) kst_le32(b + prev, o8 - prev);
            prev = o8; o8 += dl; n++;
        }
        /* 親のディレクトリのリース: 作ったなら ParentLeaseKey の同じものを除いてブレーク、上書きなら全部(dirlease.overwrite)。
         * 求めたリースを与えなくても、求めた ParentLeaseKey で決める */
        if (!root && (act == ACT_CREATED || act == ACT_OVERWRITTEN || act == ACT_SUPERSEDED)) {
            const uint8_t *pk = (sl->r.lease_ver == 2 && (sl->r.lease_flags & LFL_PARENT)) ? sl->r.lease_parent : NULL;
            dl_break(&o->parent, act == ACT_CREATED ? pk : NULL);
        }
        if (o->doc) {
            const uint8_t *pk = pkey_of(o);
            o->docpk_set = pk != NULL;
            if (pk) kmemcpy(o->docpk, pk, 16);
        }
    }
    if (n) {
        kst_le32(b + 80, SMB_HDR + 88u);
        kst_le32(b + 84, o8 - 88u);
    }
    smb_set_blen(sl, o8);
    return SMB2_DONE;
}

static int create_fail_at(smb_slot_t *sl, uint32_t st, int line)
{
    static unsigned n;
    sh_undo(sl);
    if (st == ST_INVALID_PARAMETER && n < 20u) { n++; osal_log(OSAL_LOG_INFO, "smb2: CREATE INVALID_PARAMETER(行 %d)\n", line); }
    else if (st != ST_OBJECT_NAME_NOT_FOUND && st != ST_OBJECT_NAME_COLLISION && n < 40u) {   /* 段階 13.4: 引き継ぎの調べ */
        n++;
        osal_log(OSAL_LOG_INFO, "smb2: CREATE が %08x で失敗(行 %d)\n", st, line);
    }
    if (sl->r.ro_open && st == ST_OBJECT_NAME_NOT_FOUND) st = ST_ACCESS_DENIED;
    sl->r.create_err = st;
    return smb_err(sl, st);
}

static int do_create(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    sl->r.ro_open = 0;
    if (smb_qblen(sl) < 56u || kld_le16(b) != 57u) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
    vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
    if (smb2_req_share(sl, &fs, &root, &ipc, &vid) != 0) return create_fail_at(sl, ST_NETWORK_NAME_DELETED, __LINE__);
    if (ipc) return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);   /* 名前つきパイプ(srvsvc など)はまだ無い */
    const uint32_t access = kld_le32(b + 24), share = kld_le32(b + 32), opts = kld_le32(b + 40);
    uint32_t disp = kld_le32(b + 36);
    const uint32_t no = kld_le16(b + 44), nl = kld_le16(b + 46);
    const uint32_t cco = kld_le32(b + 48), ccl = kld_le32(b + 52);
    /* 作成の文脈: 知っているもの(MxAc / QFid)だけ見て、ほか(リース・durable など)はいまは受け流す */
    uint32_t want = 0;
    int dhq1 = 0, dhq2 = 0, dhc1 = 0, dhc2 = 0;
    sl->r.secd_len = 0;
    if (ccl) {
        if (!smb_in_range(sl, cco, ccl)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
        uint32_t off = cco;
        for (;;) {
            if (!smb_in_range(sl, off, 16u)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
            const uint8_t *c = smb_qh(sl) + off;
            const uint32_t nx = kld_le32(c), nmo = kld_le16(c + 4), nml = kld_le16(c + 6);
            if (!smb_in_range(sl, off + nmo, nml)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
            if (nml == 4 && kmemcmp(c + nmo, "MxAc", 4) == 0) want |= 1u;
            if (nml == 4 && kmemcmp(c + nmo, "QFid", 4) == 0) want |= 2u;
            if (nml == 4 && kmemcmp(c + nmo, "SecD", 4) == 0) {
                const uint32_t dof = kld_le16(c + 10), dln = kld_le32(c + 12);
                if (dln < 20u || !smb_in_range(sl, off + dof, dln)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
                sl->r.secd_off = off + dof;
                sl->r.secd_len = dln;
            }
            if (nml == 4 && kmemcmp(c + nmo, "RqLs", 4) == 0) {
                const uint32_t dof = kld_le16(c + 10), dln = kld_le32(c + 12);
                if (dln != 32u && dln != 52u) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
                if (!smb_in_range(sl, off + dof, dln)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
                const uint8_t *d = c + dof;
                kmemcpy(sl->r.lease_key, d, 16);
                sl->r.lease_state = kld_le32(d + 16);
                sl->r.lease_flags = kld_le32(d + 20);
                sl->r.lease_ver = dln == 52u ? 2u : 1u;
                if (dln == 52u) { kmemcpy(sl->r.lease_parent, d + 32, 16); sl->r.lease_epoch = kld_le16(d + 48); }
            }
            if (nml == 4 && (kmemcmp(c + nmo, "DHnQ", 4) == 0 || kmemcmp(c + nmo, "DHnC", 4) == 0 ||
                             kmemcmp(c + nmo, "DH2Q", 4) == 0 || kmemcmp(c + nmo, "DH2C", 4) == 0)) {
                const uint32_t dof = kld_le16(c + 10), dln = kld_le32(c + 12);
                if (!smb_in_range(sl, off + dof, dln)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
                const uint8_t *d = c + dof;
                const char k = (char)c[nmo + 2], t = (char)c[nmo + 3];
                if (k == 'n' && t == 'Q') { if (dln < 16u) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__); dhq1 = 1; }
                else if (k == 'n' && t == 'C') {
                    if (dln < 16u) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
                    dhc1 = 1;
                    kmemcpy(sl->r.dh_fid, d, 16);
                } else if (t == 'Q') {
                    if (dln < 32u) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
                    dhq2 = 1;
                    sl->r.dh_timeout = kld_le32(d);
                    sl->r.dh_flags = kld_le32(d + 4);
                    kmemcpy(sl->r.dh_cguid, d + 16, 16);
                } else {
                    if (dln < 36u) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
                    dhc2 = 1;
                    kmemcpy(sl->r.dh_fid, d, 16);
                    kmemcpy(sl->r.dh_cguid, d + 16, 16);
                    sl->r.dh_flags = kld_le32(d + 32);
                }
            }
            if (nx == 0) break;
            if ((nx & 7u) || nx < 16u) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
            off += nx;
        }
    }
    /* durable の文脈の組み合わせ(MS-SMB2 3.3.5.9.12): v2 の繋ぎ直しと v1 の求め、v1 の繋ぎ直しと v2 の求め、両方の繋ぎ直し、
     * v2 の繋ぎ直しと v2 の求めは INVALID_PARAMETER。v1 の繋ぎ直しに付いた v1 の求めは無視する */
    if ((dhc2 && (dhq1 || dhq2 || dhc1)) || (dhc1 && dhq2)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
    sl->r.dh_rc = dhc2 ? 2u : dhc1 ? 1u : 0u;
    sl->r.dh_req = sl->r.dh_rc ? 0u : dhq2 ? 2u : dhq1 ? 1u : 0u;
    const uint8_t lease_ctx = sl->r.lease_ver;
    if (!sl->r.dh_rc) {
        /* 繋ぎ直しは名前やほかの欄を見ない(durable-open.reopen2)*/
        if (disp > DISP_OVERWRITE_IF) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
        if ((opts & CO_DIRECTORY_FILE) && (opts & CO_NON_DIRECTORY_FILE)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
        /* ImpersonationLevel は Delegation(3)まで(create.impersonation)*/
        if (kld_le32(b + 4) > 3u) return create_fail_at(sl, ST_BAD_IMPERSONATION_LEVEL, __LINE__);
        /* ディレクトリに TEMPORARY の属性は付けられない(create.dosattr_tmp_dir)*/
        if ((opts & CO_DIRECTORY_FILE) && (kld_le32(b + 28) & FA_TEMPORARY)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
        if (nl && !smb_in_range(sl, no, nl)) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
        /* 名前が \ で始まるのは誤り(Windows と同じ。create.leading-slash)*/
        if (nl >= 2u && kld_le16(smb_qh(sl) + no) == 0x5Cu) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
        const uint32_t pst = path_in(sl, smb_qh(sl) + no, nl);
        if (pst != ST_SUCCESS) return create_fail_at(sl, pst, __LINE__);
        /* ストリーム("名前:ストリーム" / "名前::$DATA")はディレクトリとしては開けない(smb2.streams.dir)*/
        if ((sl->r.sname[0] || sl->r.st_data) && (opts & CO_DIRECTORY_FILE)) return create_fail_at(sl, ST_NOT_A_DIRECTORY, __LINE__);
        if (sl->r.sname[0] && !vsec_excl()) return smb_want(sl, VSEC_EXCL);   /* ストリームと元のファイルの両方の状態を見る */
    } else if (!(nl && smb_in_range(sl, no, nl) && path_in(sl, smb_qh(sl) + no, nl) == ST_SUCCESS)) {
        sl->r.name[0] = 0;   /* 繋ぎ直しの名前はリースのときだけ照らす */
    }
    sl->r.oplock_req = b[3];
    if (sl->r.oplock_req != OPL_LEASE) sl->r.lease_ver = 0;   /* リースは OplockLevel = LEASE のときだけ */
    else if (sl->r.lease_ver == 0) sl->r.oplock_req = OPL_NONE;
    sl->r.st_bmade = 0;
    if (sl->r.sname[0] && !sl->r.dh_rc) {
        /* 名前つきのストリームには oplock / リースを与えず、SecD も置かない(セキュリティは元のファイルのもの)*/
        sl->r.oplock_req = OPL_NONE;
        sl->r.lease_ver = 0;
        sl->r.secd_len = 0;
    }
    smb2_req_cred(sl, &sl->r.cred);
    const int ro = smb2_req_ro(sl);
    if (ro && !sl->r.dh_rc) {
        /* 読み出し専用の共有(段階 17.2): 変える権利・上書き・消す指定は断る。OPEN_IF は OPEN にし、無ければ ACCESS_DENIED。CREATE は
         * 在るものなら COLLISION(ふつうの道)、無ければ作る所で断る */
        if ((smb2_map_access(access & ~0x02000000u) & ~SMB_ACCESS_RO) || (opts & CO_DELETE_ON_CLOSE) || disp == DISP_SUPERSEDE ||
            disp == DISP_OVERWRITE || disp == DISP_OVERWRITE_IF || (disp == DISP_CREATE && sl->r.sname[0]))
            return create_fail_at(sl, ST_ACCESS_DENIED, __LINE__);
        if (disp == DISP_OPEN_IF) { disp = DISP_OPEN; sl->r.ro_open = 1; }
    }
    /* "名前::$DATA" はファイルとしてだけ開ける(ディレクトリなら FILE_IS_A_DIRECTORY。smb2.streams.dir)*/
    sl->r.a = disp | ((uint64_t)(opts | (sl->r.st_data && !sl->r.dh_rc ? CO_NON_DIRECTORY_FILE : 0u)) << 32);
    sl->r.b = (smb2_map_access(access) & (ro ? SMB_ACCESS_RO : ~0u)) | ((uint64_t)share << 32);
    sl->r.acc_desired = access;
    sl->r.c = 0;
    sl->r.d = want | ((uint64_t)kld_le32(b + 28) << 32);   /* 下 = 求めた応答の文脈、上 = FileAttributes */
    if (sl->r.dh_rc) {
        /* 繋ぎ直し: 名前やほかの欄は見ない。リースの文脈は OplockLevel に関わらず照らす */
        sl->r.lease_ver = lease_ctx;
        return dh_reconnect(sl);
    }
    if (sl->r.secd_len) {
        /* SecD は作る前に読めるかを確かめる(作ってから INVALID_PARAMETER にしない)。持ち主は作る人として読む */
        vfs_attr_t at;
        kmemset(&at, 0, sizeof(at));
        at.uid = sl->r.cred.uid;
        at.gid = sl->r.cred.gid;
        smb_sd_in_t in;
        sl->r.sd_kind = 1;
        sl->r.sd_si = smb_sd_parts(smb_qh(sl) + sl->r.secd_off, sl->r.secd_len);
        const uint32_t sst = sd_parse(sl, &at, &in);
        if (sst != ST_SUCCESS) return create_fail_at(sl, sst, __LINE__);
    }
    if (sl->r.dh_req == 2) {
        int ret;
        if (dh_replay(sl, &ret)) return ret;
    }
    op_reset(sl);
    sl->r.op.fh = root;
    if (sl->r.name[0] == 0) {
        /* 共有の根 */
        if (disp == DISP_CREATE) return create_fail_at(sl, ST_OBJECT_NAME_COLLISION, __LINE__);
        if (opts & CO_NON_DIRECTORY_FILE) return create_fail_at(sl, ST_FILE_IS_A_DIRECTORY, __LINE__);
        return submit(sl, fs, VFS_OP_GETATTR, create_root);
    }
    sl->r.sn_scan = 0;
    sl->r.mk_retry = 0;
    return create_walk(sl);
}

static int create_root(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return create_fail_at(sl, st_of(sl->r.op.status), __LINE__);
    const vfs_fh_t fh = sl->r.op.fh;
    const vfs_attr_t a = sl->r.op.attr;
    return create_reply(sl, &a, &fh, NULL, ACT_OPENED, 1);
}

/* いまの部分を LOOKUP する */
static int create_walk(smb_slot_t *sl)
{
    vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
    const vfs_fh_t dir = sl->r.op.fh;
    op_reset(sl);
    sl->r.op.fh = dir;
    /* 名前は r.name の中を指す(部分を 0 で区切って渡し、完了の後で戻す)*/
    uint32_t nx;
    const uint32_t l = comp_at(sl->r.name, (uint32_t)sl->r.c, &nx);
    kmemcpy(sl->scratch, sl->r.name + sl->r.c, l);
    sl->scratch[l] = 0;
    sl->r.op.name = (const char *)sl->scratch;
    return submit(sl, fs, VFS_OP_LOOKUP, create_after_lookup);
}

static int create_after_lookup(smb_slot_t *sl)
{
    const int st = sl->r.op.status;
    const int last = is_last(sl);
    if (st == VFS_OK) {
        if (last) return create_found(sl);
        if (sl->r.op.attr.type != VFS_DIR) return create_fail_at(sl, ST_OBJECT_PATH_NOT_FOUND, __LINE__);
        const vfs_fh_t next = sl->r.op.out_fh;
        uint32_t nx;
        (void)comp_at(sl->r.name, (uint32_t)sl->r.c, &nx);
        sl->r.c = nx;
        sl->r.op.fh = next;
        sl->r.sn_scan = 0;
        return create_walk(sl);
    }
    if (st != VFS_ENOENT) return create_fail_at(sl, st == VFS_ENOTDIR ? ST_OBJECT_PATH_NOT_FOUND : st_of(st), __LINE__);
    /* 無い名前が作った短い名前の形(~ を含む 8.3)なら、ディレクトリを読んで短い名前の一致する項目を探す */
    if (!sl->r.sn_scan && sn_candidate(sl->r.op.name)) return sn_start(sl);
    if (!last) return create_fail_at(sl, ST_OBJECT_PATH_NOT_FOUND, __LINE__);
    /* 無い: 作る */
    const uint32_t disp = disp_of(sl);
    if (disp == DISP_OPEN || disp == DISP_OVERWRITE) return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);
    if (smb2_req_ro(sl)) return create_fail_at(sl, ST_ACCESS_DENIED, __LINE__);
    vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
    const vfs_fh_t dir = sl->r.op.fh;
    const char *nm = sl->r.op.name;
    op_reset(sl);
    sl->r.op.fh = dir;
    sl->r.op.name = nm;
    sl->r.op.flags = VFS_CF_EXCL;
    const int mkdir = (copts_of(sl) & CO_DIRECTORY_FILE) != 0;
    /* 読み取り専用のファイルは消せない: delete-on-close と一緒なら作らない(delete-on-close-perms.READONLY)*/
    if (!mkdir && ((sl->r.d >> 32) & FA_READONLY) && (copts_of(sl) & CO_DELETE_ON_CLOSE))
        return create_fail_at(sl, ST_CANNOT_DELETE, __LINE__);
    sl->r.op.sattr.mask = VFS_SA_MODE | VFS_SA_DOSATTR;
    sl->r.op.sattr.mode = mkdir ? 0755u : 0744u;   /* 所有者の x は Samba の既定(create mask 0744 と map archive)に合わせる */
    sl->r.op.sattr.dosattr = dos_new((uint32_t)(sl->r.d >> 32), mkdir, 1);   /* READONLY も属性で持つ(mode は変えない)*/
    return submit(sl, fs, mkdir ? VFS_OP_MKDIR : VFS_OP_CREATE, create_after_make);
}

static int create_after_make(smb_slot_t *sl)
{
    /* 引いたときは無かったのに作ろうとしたら在った = 別の要求(別の接続)が間に作った。CREATE 以外の処置なら
     * 在るものとして最後の部分を 1 回だけ引き直す(smb2.create.mkdir-dup。網を複数のコアにすると 2 本の接続の
     * 同じ名前の作成がファイル側に続けて届き、引くと作るの間に割り込む)*/
    if (sl->r.op.status == VFS_EEXIST && disp_of(sl) != DISP_CREATE && !sl->r.mk_retry) {
        sl->r.mk_retry = 1;
        sl->r.sn_scan = 1;   /* 8.3 の探しはしない(在る名前をそのまま引く)*/
        return create_walk(sl);   /* r.op.fh は親のディレクトリのまま、r.c は最後の部分のまま */
    }
    if (sl->r.op.status != VFS_OK) return create_fail_at(sl, st_of(sl->r.op.status), __LINE__);
    const vfs_fh_t fh = sl->r.op.out_fh, parent = sl->r.op.fh;
    const vfs_attr_t a = sl->r.op.attr;
    if (sl->r.sname[0]) {   /* 無かった元のファイルを作った: ストリームを作りに行く */
        sl->r.st_bmade = 1;
        return st_begin(sl, &fh, &parent, &a);
    }
    if (sl->r.secd_len) {
        sl->r.mk_fh = fh;
        sl->r.mk_parent = parent;
        return sd_begin(sl, &a);
    }
    return create_reply(sl, &a, &fh, &parent, ACT_CREATED, 0);
}

/* ---- 共有モード(MS-FSA 2.1.5.1.2 の share access の検査)----
 * DesiredAccess を中身の読み書き・消すのビットに直し(GENERIC_* と MAXIMUM_ALLOWED を展開)、同じファイルを開いている
 * 他の開いたものと、お互いの ShareAccess を照らす。属性だけの開き(読み書き・消すが無い)は数に入らない */
enum { A_READ = 0x1u, A_WRITE = 0x2u, A_APPEND = 0x4u, A_EXECUTE = 0x20u, A_DELETE = 0x10000u,
       A_MAX_ALLOWED = 0x02000000u, A_GEN_ALL = 0x10000000u, A_GEN_EXEC = 0x20000000u, A_GEN_WRITE = 0x40000000u,
       A_GEN_READ = 0x80000000u };
enum { SH_READ = 1u, SH_WRITE = 2u, SH_DELETE = 4u };

uint32_t smb2_map_access(uint32_t a)
{
    uint32_t m = a & 0x001F01FFu;
    if (a & (A_GEN_ALL | A_MAX_ALLOWED)) m |= 0x001F01FFu;
    if (a & A_GEN_READ) m |= 0x00120089u;
    if (a & A_GEN_WRITE) m |= 0x00120116u;
    if (a & A_GEN_EXEC) m |= 0x001200A0u;
    return m;
}

/* 名前つきのストリーム(下の「名前つきのストリーム」)も見る。base = 開くのがストリームならその元のファイル(NULL = ファイルそのもの):
 *   ストリームを開く: 元のファイルが消える途中なら DELETE_PENDING。同じストリームの開いたものとは普通に照らす
 *   ファイルを開く: そのストリームの開いたものが元のファイルを消す役を持てば DELETE_PENDING、DELETE を求めて
 *                   ストリームが SHARE_DELETE で開かれていなければ共有の違反(smb2.streams.delete / sharemodes)*/
/* 開いたもの e 1 つとの照らし(前の 1 回りの中身そのまま。ST_SUCCESS = 当たらない)*/
static uint32_t share_one(const open_t *e, const vfs_fh_t *fh, uint32_t acc, uint32_t share, const vfs_fh_t *base)
{
    const uint32_t data = A_READ | A_WRITE | A_APPEND | A_EXECUTE | A_DELETE;
    if (!e->in_use) return ST_SUCCESS;
    if (base) {
        if (fh_eq(file_of(e), base) && (e->is_stream ? e->bdoc : (e->doc && e->dpend))) return ST_DELETE_PENDING;
    } else if (e->is_stream && fh_eq(&e->base, fh)) {
        if (e->bdoc) return ST_DELETE_PENDING;
        if ((acc & A_DELETE) && !(e->share & SH_DELETE)) return ST_SHARING_VIOLATION;
        return ST_SUCCESS;
    }
    if (e->fh.ino != fh->ino || e->fh.fsid != fh->fsid) return ST_SUCCESS;
    if (e->doc && e->dpend) return ST_DELETE_PENDING;
    if (!(acc & data) || !(e->access & data)) return ST_SUCCESS;
    if ((acc & (A_READ | A_EXECUTE)) && !(e->share & SH_READ)) return ST_SHARING_VIOLATION;
    if ((acc & (A_WRITE | A_APPEND)) && !(e->share & SH_WRITE)) return ST_SHARING_VIOLATION;
    if ((acc & A_DELETE) && !(e->share & SH_DELETE)) return ST_SHARING_VIOLATION;
    if ((e->access & (A_READ | A_EXECUTE)) && !(share & SH_READ)) return ST_SHARING_VIOLATION;
    if ((e->access & (A_WRITE | A_APPEND)) && !(share & SH_WRITE)) return ST_SHARING_VIOLATION;
    if ((e->access & A_DELETE) && !(share & SH_DELETE)) return ST_SHARING_VIOLATION;
    return ST_SUCCESS;
}

/* 桶の数だけで、どの開いたものとも当たらないと決まるか(U17。share_one の規則。ストリームが関わるときは決めない)*/
static int share_quick(const vfs_fh_t *fh, uint32_t acc, uint32_t share)
{
    const uint32_t b = fbkt(fh->fsid, fh->ino), a3 = acc3_of(acc), d3 = ~share & 7u;
    const uint32_t p = fpart(fh->fsid, fh->ino);
    const uint16_t *c = s_fsum[p][b];
    if (s_obs_head[p][b] || c[6]) return 0;
    for (unsigned k = 0; a3 && k < 3u; k++)
        if (((a3 >> k) & 1u && c[3u + k]) || ((d3 >> k) & 1u && c[k])) return 0;
    return 1;
}

static uint32_t share_check(const vfs_fh_t *fh, uint32_t acc, uint32_t share, const vfs_fh_t *base)
{
    const int quick = base == NULL && share_quick(fh, acc, share);
    if (quick) s_sumst.quick++; else s_sumst.walk++;
#ifndef SMB_SUM_CHECK
    if (quick) return ST_SUCCESS;
#endif
    /* 当たりうるのは、fh を開いているもの(fh の鎖)と、base(無ければ fh)のファイルそのものかそのストリームを開いているもの
     * (fh の鎖と base の鎖)。前は頭から順に見て最初に当たったものの答えを返していたので、当たったうちの番号のいちばん小さい
     * ものの答えを返す(1 つずつの照らしはほかに左右されないので、同じ答えになる。段階 10、PLAN.md 7.1 の区切り D)*/
    uint32_t best = SMB_OPENS, st = ST_SUCCESS;
#define SHARE_TRY(c) do { const uint32_t i_ = (c) - 1u; if (i_ < best) { const uint32_t r_ = share_one(&s_open[i_], fh, acc, share, base); \
                          if (r_ != ST_SUCCESS) { best = i_; st = r_; } } } while (0)
    O_FH_EACH(c, fh) SHARE_TRY(c);
    if (base) {
        O_FH_EACH(c, base) SHARE_TRY(c);
        O_BS_EACH(c, base) SHARE_TRY(c);
    } else {
        O_BS_EACH(c, fh) SHARE_TRY(c);
    }
#undef SHARE_TRY
    if (quick && st != ST_SUCCESS) { s_sumst.bad++; osal_log(OSAL_LOG_ERR, "smb2: !! 開きの数が合わない(共有)\n"); }
    return st;
}

/* ---- CREATE の権限の検査(段階 9、D7)----
 * あるファイルを開くとき、そのファイルの ACL(無ければ mode から組み立てたもの)で許すものを求め(smb_sec_access)、求めた
 * アクセスが入らなければ ACCESS_DENIED。DELETE はファイルが許さなくても、親のディレクトリが DELETE_CHILD を許せばよい
 * (MS-FSA 2.1.5.1.2.1 / Samba の can_delete_file_in_directory)。上書き(SUPERSEDE / OVERWRITE(_IF))は WRITE_DATA、
 * delete-on-close は DELETE も要る。MAXIMUM_ALLOWED なら許すもの全部を与え、MxAc でも返す。
 * 新しく作ったファイルは求めたものをそのまま与える(作った人なので。Samba と同じ)*/
#define ACC_FILE_ACL(sl) ((vfs_ace_t *)(void *)((sl)->scratch + 32768u))
#define ACC_DIR_ACL(sl)  ((vfs_ace_t *)(void *)((sl)->scratch + 49152u))
static int acc_decide(smb_slot_t *sl);

/* ---- セキュリティ記述子を置く(段階 9、D7。SET_INFO のセキュリティと作成の文脈 SecD で共通)----
 * 持ち主 / グループは SETATTR(chown)、DACL は FS の ACL に変換して SETACL(変換できない SID は落とす)。
 * 加えて、受けた部分をそろえた SD を拡張属性 SD_XA_NAME に置き、置いた後の FS の権限のハッシュを添える(smb2_sec.c の
 * 終わりの説明)。受けていない部分は、前に置いた SD がいまの FS の権限と合えばそこから引き継ぐ。
 * 置けなければ(大きすぎる・ブロックが埋まっている)前のものを消し、問い合わせは FS の ACL から組み立てる。
 *   sd_begin → (SET_INFO で部分が足りなければ)前の ACL と SD を読む → sd_main(読んで組む)→ chown → SETACL
 *   → GETATTR / GETACL(ハッシュ)→ SETXATTR(か REMOVEXATTR)→ sd_finish(SET_INFO は答え、作るときは create_reply)
 * scratch: 0〜32 KiB は SET_INFO の受けた SD、ACC_FILE_ACL は置く ACL、ACC_DIR_ACL は FS の ACL、ほかは下の 3 つ */
#define SD_XA_NAME "\x01" "NTSD"
#define SD_HDR     16u                                   /* "NTSD"、版 1、0 が 3 つ、ハッシュ(LE 8)*/
#define SD_XA_BUF(sl) ((sl)->scratch + 36864u)           /* 置いてある SD を読む(4 KiB)*/
#define SD_NEW(sl)    ((sl)->scratch + 40960u)           /* 置く SD(頭 + SD、8 KiB)*/
#define SD_NRM(sl)    ((sl)->scratch + 57344u)           /* 受けた SD をそろえたもの(8 KiB)*/
#define SD_XA_CAP  4096u
#define SD_BUF_CAP 8192u
static int si_ok(smb_slot_t *sl);

static const uint8_t *sd_src(smb_slot_t *sl) { return sl->r.sd_kind ? smb_qh(sl) + sl->r.secd_off : sl->scratch; }

static vfs_fs_t sd_fs(smb_slot_t *sl)   /* SET_INFO の開いたものも、同じ共有の FS */
{
    vfs_fs_t fs; vfs_fh_t rt; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &rt, &ipc, &vid);
    return fs;
}

static int sd_fail(smb_slot_t *sl, uint32_t st, int line)
{
    return sl->r.sd_kind ? create_fail_at(sl, st, line) : smb_err(sl, st);
}

/* 受けた部分: SET_INFO は求めた SecurityInformation のうち SD にあるもの(DACL は無くても NULL DACL として受ける)、
 * 作るときは SD にあるもの */
static uint32_t sd_given(smb_slot_t *sl)
{
    const uint32_t parts = smb_sd_parts(sd_src(sl), sl->r.secd_len);
    return sl->r.sd_kind ? parts : ((sl->r.sd_si & 4u) | (sl->r.sd_si & 3u & parts));
}

/* 受けた SD を読む(DACL は ACC_FILE_ACL へ)。作るときは変換できない持ち主 / グループを断らない(SD そのものは置く)*/
static uint32_t sd_parse(smb_slot_t *sl, const vfs_attr_t *at, smb_sd_in_t *in)
{
    const uint32_t si = sl->r.sd_si | (sl->r.sd_kind ? SMB_SD_LENIENT : 0u);
    return smb_sd_parse(sd_src(sl), sl->r.secd_len, si, at, ACC_FILE_ACL(sl), VFS_ACL_MAX, in);
}

static int sd_xa_submit(smb_slot_t *sl, int type, int (*cb)(smb_slot_t *))
{
    op_reset(sl);
    sl->r.op.fh = sl->r.mk_fh;
    sl->r.op.name = SD_XA_NAME;
    if (type == VFS_OP_GETXATTR) { sl->r.op.buf = SD_XA_BUF(sl); sl->r.op.len = SD_XA_CAP; }
    if (type == VFS_OP_SETXATTR) { sl->r.op.buf = SD_NEW(sl); sl->r.op.len = sl->r.sd_newlen; }
    return submit(sl, sd_fs(sl), type, cb);
}

static int sd_main(smb_slot_t *sl);

/* 置いてあった SD が使えるか(頭とハッシュ)。使えればその長さ、だめなら 0 */
static uint32_t sd_old_check(smb_slot_t *sl, uint32_t len, const vfs_attr_t *a, const vfs_ace_t *acl, uint32_t n)
{
    const uint8_t *x = SD_XA_BUF(sl);
    if (len < SD_HDR + 20u || kmemcmp(x, "NTSD", 4) != 0 || x[4] != 1u) return 0;
    if (kld_le64(x + 8) != smb_sd_hash(a, acl, n)) return 0;
    return len;
}

static int sd_after_old_xa(smb_slot_t *sl)
{
    if (sl->r.op.status == VFS_OK)
        sl->r.sd_old = sd_old_check(sl, (uint32_t)sl->r.op.count, &sl->r.acc_attr, ACC_DIR_ACL(sl), sl->r.sd_oldn);
    return sd_main(sl);
}

static int sd_after_old_acl(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return sd_main(sl);   /* 読めなければ前の SD は使わない */
    sl->r.sd_oldn = (uint32_t)sl->r.op.count;
    return sd_xa_submit(sl, VFS_OP_GETXATTR, sd_after_old_xa);
}

/* 置き始める。at = いまの属性、r.mk_fh = 置くファイル、sd_kind / sd_si / secd_len は呼ぶ側が入れる */
static int sd_begin(smb_slot_t *sl, const vfs_attr_t *at)
{
    sl->r.acc_attr = *at;
    sl->r.sd_old = 0;
    sl->r.sd_oldn = 0;
    if (sl->r.sd_kind || sd_given(sl) == 7u) return sd_main(sl);   /* 作ったばかり / 全部の部分を受けた: 前のものは要らない */
    if (!at->has_acl) return sd_xa_submit(sl, VFS_OP_GETXATTR, sd_after_old_xa);
    op_reset(sl);
    sl->r.op.fh = sl->r.mk_fh;
    sl->r.op.buf = ACC_DIR_ACL(sl);
    sl->r.op.len = VFS_ACL_MAX;
    return submit(sl, sd_fs(sl), VFS_OP_GETACL, sd_after_old_acl);
}

static int sd_finish_attr(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return create_fail_at(sl, st_of(sl->r.op.status), __LINE__);
    const vfs_fh_t fh = sl->r.mk_fh, parent = sl->r.mk_parent;
    const vfs_attr_t a = sl->r.op.attr;
    return create_reply(sl, &a, &fh, &parent, ACT_CREATED, 0);
}

static int sd_finish(smb_slot_t *sl)
{
    if (sl->r.sd_kind) {
        op_reset(sl);
        sl->r.op.fh = sl->r.mk_fh;
        return submit(sl, sd_fs(sl), VFS_OP_GETATTR, sd_finish_attr);
    }
    const open_t *o = open_of(sl);
    if (o == NULL) return si_ok(sl);   /* 待つ間に閉じられた。変更は済んでいる */
    nt_event(o->fh.fsid, o->path, NA_MODIFIED, NF_SECURITY);
    return si_ok(sl);
}

static int sd_after_rm(smb_slot_t *sl) { return sd_finish(sl); }   /* 無かった(ENODATA)などは構わない */

static int sd_after_set_xa(smb_slot_t *sl)
{
    if (sl->r.op.status == VFS_OK) { s_sdst.stored++; return sd_finish(sl); }
    /* 置けない(ブロックが埋まっている・持ち主でない): 前のものを残すと古い SD が見えうるので消す */
    s_sdst.store_fail++;
    return sd_xa_submit(sl, VFS_OP_REMOVEXATTR, sd_after_rm);
}

static int sd_store(smb_slot_t *sl, uint32_t n)
{
    if (sl->r.sd_newlen == 0 || sl->r.sd_newlen > SD_XA_CAP) {
        s_sdst.store_fail++;
        return sd_xa_submit(sl, VFS_OP_REMOVEXATTR, sd_after_rm);
    }
    uint8_t *x = SD_NEW(sl);
    kmemcpy(x, "NTSD", 4);
    x[4] = 1;
    x[5] = x[6] = x[7] = 0;
    kst_le64(x + 8, smb_sd_hash(&sl->r.acc_attr, ACC_DIR_ACL(sl), n));
    return sd_xa_submit(sl, VFS_OP_SETXATTR, sd_after_set_xa);
}

static int sd_after_new_acl(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return sd_store(sl, 0);   /* ACL を持たない(ENODATA)*/
    return sd_store(sl, (uint32_t)sl->r.op.count);
}

/* 置いた後の FS の権限を読む(ハッシュのため)*/
static int sd_after_stat(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return sd_fail(sl, st_of(sl->r.op.status), __LINE__);
    sl->r.acc_attr = sl->r.op.attr;
    if (!sl->r.acc_attr.has_acl) return sd_store(sl, 0);
    op_reset(sl);
    sl->r.op.fh = sl->r.mk_fh;
    sl->r.op.buf = ACC_DIR_ACL(sl);
    sl->r.op.len = VFS_ACL_MAX;
    return submit(sl, sd_fs(sl), VFS_OP_GETACL, sd_after_new_acl);
}

static int sd_stat(smb_slot_t *sl)
{
    op_reset(sl);
    sl->r.op.fh = sl->r.mk_fh;
    return submit(sl, sd_fs(sl), VFS_OP_GETATTR, sd_after_stat);
}

static int sd_after_acl(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return sd_fail(sl, st_of(sl->r.op.status), __LINE__);
    return sd_stat(sl);
}

static int sd_acl(smb_slot_t *sl)
{
    if (!(sl->r.secd_n >> 31)) return sd_stat(sl);
    op_reset(sl);
    sl->r.op.fh = sl->r.mk_fh;
    sl->r.op.buf = ACC_FILE_ACL(sl);
    sl->r.op.len = sl->r.secd_n & 0x7FFFFFFFu;
    return submit(sl, sd_fs(sl), VFS_OP_SETACL, sd_after_acl);
}

static int sd_after_owner(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return sd_fail(sl, st_of(sl->r.op.status), __LINE__);
    return sd_acl(sl);
}

static int sd_main(smb_slot_t *sl)
{
    const vfs_attr_t at = sl->r.acc_attr;
    smb_sd_in_t in;
    const uint32_t st = sd_parse(sl, &at, &in);
    if (st != ST_SUCCESS) return sd_fail(sl, st, __LINE__);
    sl->r.secd_n = in.n | (in.has_dacl ? 0x80000000u : 0u);
    /* 置く SD: 受けた部分はそろえたもの、ほかは前に置いた SD(使えるなら)から */
    sl->r.sd_newlen = 0;
    const uint32_t given = sd_given(sl);
    const uint32_t nl = smb_sd_norm(sd_src(sl), sl->r.secd_len, given, SD_NRM(sl), SD_BUF_CAP);
    if (nl) {
        const uint8_t *old = SD_XA_BUF(sl) + SD_HDR;
        const uint32_t ol = sl->r.sd_old ? sl->r.sd_old - SD_HDR : 0u, op = ol ? smb_sd_parts(old, ol) : 0u;
        const uint8_t *src[3];
        uint32_t len[3];
        for (uint32_t i = 0; i < 3u; i++) {
            const uint32_t bit = 1u << i;
            src[i] = (given & bit) ? SD_NRM(sl) : (op & bit) ? old : NULL;
            len[i] = (given & bit) ? nl : ol;
        }
        const uint32_t m = smb_sd_compose(SD_NEW(sl) + SD_HDR, SD_BUF_CAP - SD_HDR, src, len);
        if (m && m <= SD_BUF_CAP - SD_HDR) sl->r.sd_newlen = SD_HDR + m;
    }
    const int ch_uid = in.has_owner && in.uid != at.uid, ch_gid = in.has_group && in.gid != at.gid;
    if (!ch_uid && !ch_gid) return sd_acl(sl);
    op_reset(sl);
    sl->r.op.fh = sl->r.mk_fh;
    if (ch_uid) { sl->r.op.sattr.mask |= VFS_SA_UID; sl->r.op.sattr.uid = in.uid; }
    if (ch_gid) { sl->r.op.sattr.mask |= VFS_SA_GID; sl->r.op.sattr.gid = in.gid; }
    return submit(sl, sd_fs(sl), VFS_OP_SETATTR, sd_after_owner);
}

static int acc_dir(smb_slot_t *sl, uint32_t n)
{
    if (smb_sec_access(ACC_DIR_ACL(sl), n, &sl->r.cred, &sl->r.acc_dattr) & 0x40u) sl->r.acc_allowed |= A_DELETE;
    return acc_decide(sl);
}

static int acc_after_dir(smb_slot_t *sl)
{
    const int st = sl->r.op.status;
    if (st == VFS_ENODATA) return acc_dir(sl, smb_sec_from_mode(&sl->r.acc_dattr, ACC_DIR_ACL(sl)));
    if (st != VFS_OK) return create_fail_at(sl, st_of(st), __LINE__);
    return acc_dir(sl, sl->r.op.count);
}

static int acc_file(smb_slot_t *sl, uint32_t n)
{
    sl->r.acc_allowed = smb_sec_access(ACC_FILE_ACL(sl), n, &sl->r.cred, &sl->r.acc_attr);
    const uint32_t d = sl->r.acc_desired;
    const int want_del = (d & (A_DELETE | A_GEN_ALL | A_MAX_ALLOWED)) || (copts_of(sl) & CO_DELETE_ON_CLOSE);
    if ((sl->r.acc_allowed & A_DELETE) || !want_del) return acc_decide(sl);
    if (!sl->r.acc_dattr.has_acl) return acc_dir(sl, smb_sec_from_mode(&sl->r.acc_dattr, ACC_DIR_ACL(sl)));
    vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
    op_reset(sl);
    sl->r.op.fh = sl->r.acc_parent;
    sl->r.op.buf = ACC_DIR_ACL(sl);
    sl->r.op.len = VFS_ACL_MAX;
    return submit(sl, fs, VFS_OP_GETACL, acc_after_dir);
}

static int acc_after_file(smb_slot_t *sl)
{
    const int st = sl->r.op.status;
    if (st == VFS_ENODATA) return acc_file(sl, smb_sec_from_mode(&sl->r.acc_attr, ACC_FILE_ACL(sl)));
    if (st != VFS_OK) return create_fail_at(sl, st_of(st), __LINE__);
    return acc_file(sl, sl->r.op.count);
}

static int acc_begin(smb_slot_t *sl)
{
    sl->r.acc_fh = sl->r.op.out_fh;
    sl->r.acc_parent = sl->r.op.fh;
    sl->r.acc_attr = sl->r.op.attr;
    sl->r.acc_dattr = sl->r.op.dir_attr;
    if (!sl->r.acc_attr.has_acl) return acc_file(sl, smb_sec_from_mode(&sl->r.acc_attr, ACC_FILE_ACL(sl)));
    vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
    op_reset(sl);
    sl->r.op.fh = sl->r.acc_fh;
    sl->r.op.buf = ACC_FILE_ACL(sl);
    sl->r.op.len = VFS_ACL_MAX;
    return submit(sl, fs, VFS_OP_GETACL, acc_after_file);
}

static int acc_decide(smb_slot_t *sl)
{
    const uint32_t d = sl->r.acc_desired, disp = disp_of(sl);
    const uint32_t asked = smb2_map_access(d & ~A_MAX_ALLOWED);
    uint32_t req = asked;
    if (disp == DISP_OVERWRITE || disp == DISP_OVERWRITE_IF || disp == DISP_SUPERSEDE) req |= A_WRITE;
    if (copts_of(sl) & CO_DELETE_ON_CLOSE) req |= A_DELETE;
    /* LOOKUP の結果に戻して、create_found の続きへ */
    op_reset(sl);
    sl->r.op.out_fh = sl->r.acc_fh;
    sl->r.op.fh = sl->r.acc_parent;
    sl->r.op.attr = sl->r.acc_attr;
    sl->r.op.dir_attr = sl->r.acc_dattr;
    /* 読み取り専用のファイルは中身を書けない(MS-FSA 2.1.5.1.2.1。MAXIMUM_ALLOWED からも落とす)*/
    if (ro_of(&sl->r.acc_attr)) sl->r.acc_allowed &= ~(A_WRITE | A_APPEND);
    if (smb2_req_ro(sl)) sl->r.acc_allowed &= SMB_ACCESS_RO;
    if (req & ~sl->r.acc_allowed) return create_fail_at(sl, ST_ACCESS_DENIED, __LINE__);
    if ((copts_of(sl) & CO_DELETE_ON_CLOSE) && ro_of(&sl->r.acc_attr))
        return create_fail_at(sl, ST_CANNOT_DELETE, __LINE__);   /* 読み取り専用は消せない */
    /* 上書きの WRITE_DATA は、権限の検査と共有モードの照合(create_found)では求めたものとして数えるが、開いたものには与えない
     * (後から来る読むだけの開きを妨げない。acls.OVERWRITE_READ_ONLY_FILE)*/
    const uint32_t implicit_w = (req & A_WRITE) && !(asked & A_WRITE) ? A_WRITE : 0u;
    const uint32_t granted = (d & A_MAX_ALLOWED) ? sl->r.acc_allowed : (req & ~implicit_w);
    sl->r.b = (sl->r.b & 0xFFFFFFFF00000000ull) | granted;
    sl->r.acc_done = 1;
    return create_found(sl);
}

/* ---- 段階 13.3 の続き: 所有者の側の照らしと、所有者でない側の問い合わせ ---- */
static uint32_t acc3_of(uint32_t a)
{
    return ((a & (A_READ | A_EXECUTE)) ? 1u : 0u) | ((a & (A_WRITE | A_APPEND)) ? 2u : 0u) | ((a & A_DELETE) ? 4u : 0u);
}
static uint32_t acc_of3(uint32_t a3) { return ((a3 & 1u) ? A_READ : 0u) | ((a3 & 2u) ? A_WRITE : 0u) | ((a3 & 4u) ? A_DELETE : 0u); }

/* 所有者: 相方の客の開きを自分の客の開いたもの・持ち主と照らす(vfs_share_set_check。1 = 共有の違反、2 = ブレークの応答を待つ)。
 * deny の 0x10 = 上書き、0x20 = 閉じて消す、0x40 = 属性だけの開き(ブレークを起こさない)*/
static int smb_peer_check1(const vfs_lkey_t *k, uint32_t access, uint32_t deny);
static uint32_t smb_peer_allow1(const vfs_lkey_t *k, uint32_t want);
static void smb_peer_recall1(const vfs_lkey_t *k, uint32_t f);
/* 相方と FS から呼ばれるもの(プロトコルのコアで)。呼ぶ側が同じファイルのロックを持っていてもよい */
static int smb_peer_check(const vfs_lkey_t *k, uint32_t access, uint32_t deny)
{
    const uint32_t lp = vpart_flock(k);
    const int rc = smb_peer_check1(k, access, deny);
    vpart_funlock(lp);
    return rc;
}
static uint32_t smb_peer_allow(const vfs_lkey_t *k, uint32_t want)
{
    const uint32_t lp = vpart_flock(k), rc = smb_peer_allow1(k, want);
    vpart_funlock(lp);
    return rc;
}
static void smb_peer_recall(const vfs_lkey_t *k, uint32_t f)
{
    const uint32_t lp = vpart_flock(k);
    smb_peer_recall1(k, f);
    vpart_funlock(lp);
}
static int smb_peer_check1(const vfs_lkey_t *k, uint32_t access, uint32_t deny)
{
    const vfs_fh_t fh = { k->fsid, k->ino, 0 };
    const uint32_t a = acc_of3(access & 7u);
    const uint32_t sh = (access & 7u) ? share_check(&fh, a, (~deny) & 7u, NULL) : ST_SUCCESS;
    if (sh == ST_DELETE_PENDING) return 1;
    uint64_t dl;
    if (!(deny & 0x40u) &&
        ol_check_k(&fh, a | A_READ, 0, NULL, NULL, (deny & 0x10u) != 0, sh == ST_SHARING_VIOLATION, (deny & 0x20u) != 0, &dl))
        return 2;
    return sh != ST_SUCCESS;
}

/* 所有者: 相方の客に与えてよいリース / oplock の状態(want: R 1 / H 2 / W 4、oplock なら 8)。ol_grant の決め方と同じ */
static uint32_t smb_peer_allow1(const vfs_lkey_t *k, uint32_t want)
{
    const vfs_fh_t fh = { k->fsid, k->ino, 0 };
    int others = 0, any = 0, ii = 0, hh = 0;
    O_FH_EACH(c, &fh) {
        const open_t *e = &s_open[c - 1u];
        if (e->in_use && fh_eq(&e->fh, &fh) && !e->stat) others = 1;
    }
    H_FILE_EACH(c, nx, &fh) {
        const holder_t *h = &s_hold[c - 1u];
        if (!same_file(h, &fh) || h->state == 0) continue;
        any = 1;
        if (!h->is_lease) ii = 1;
        if (h->state & LS_H) hh = 1;
    }
    uint32_t st = want & 7u;
    if (others || any) st &= ~(uint32_t)LS_W;
    if (want & 8u) {
        if (hh) st = 0;
    } else {
        if (ii) st &= ~(uint32_t)LS_H;
        if (lk_any(&fh)) st = 0;
    }
    return st;
}

/* 自分の客の持ち主の R を全部落とす(相方の客が書いた。応答は待たない)*/
static void ol_break_writes(const vfs_fh_t *fh)
{
    H_FILE_EACH(c, nx, fh) {
        holder_t *h = &s_hold[c - 1u];
        if (!same_file(h, fh) || h->breaking || !(h->state & LS_R)) continue;
        if (!h->is_lease && h->state != LS_R) continue;
        s_ol.write_breaks++;
        (void)hold_break(h, 0);
    }
}
/* 相方の所有者から: 自分の客の持ち主を落とす */
static void smb_peer_recall1(const vfs_lkey_t *k, uint32_t f)
{
    const vfs_fh_t fh = { k->fsid, k->ino, 0 };
    s_sh.recalls_rx++;
    if (f & VFS_SHARE_RC_WRITE) { ol_break_writes(&fh); return; }
    uint64_t dl;
    (void)ol_check_k(&fh, A_READ, 0, NULL, NULL, (f & VFS_SHARE_RC_OVERWRITE) != 0, (f & VFS_SHARE_RC_VIOLATION) != 0,
                     (f & VFS_SHARE_RC_DOC) != 0, &dl);
}
/* 所有者: 相方の客がこのファイルを書いた */
static void smb_peer_wrote(const vfs_lkey_t *k)
{
    const vfs_fh_t fh = { k->fsid, k->ino, 0 };
    if (s_hf_head[fpart(fh.fsid, fh.ino)][fbkt(fh.fsid, fh.ino)] == 0) return;
    s_sh.wrote++;
    const uint32_t lp = vpart_flock(k);
    ol_break_writes(&fh);
    vpart_funlock(lp);
}

static int create_found(smb_slot_t *sl);
static void sh_park(smb_slot_t *sl, uint64_t deadline)
{
    sl->r.park_kind = AW_OPEN;
    sl->r.park_oi = ~0u;
    sl->r.park_ogen = 0;
    sl->r.park_key = file_key(sl->r.op.out_fh.fsid, sl->r.op.out_fh.ino);
    sl->r.park_deadline = deadline;
}
static int sh_after(smb_slot_t *sl)
{
    const uint32_t st = sl->r.shop.status;
    if (st == VFS_OK) {
        s_sh.granted++;
        sl->r.sh_state = 1;
        sl->r.sh_cap = (uint8_t)sl->r.shop.count;
        if (sl->r.sh_kind == 2) {   /* 作ったファイル: 開いたものを作って答える */
            const vfs_attr_t at = sl->r.op.attr;
            const vfs_fh_t fh = sl->r.op.out_fh, parent = sl->r.op.fh;
            return create_reply(sl, &at, &fh, &parent, ACT_CREATED, 0);
        }
        return create_found(sl);   /* 待つ間に変わったかもしれないので、自分の側から照らし直す */
    }
    if (st == VFS_EBUSY && sl->r.can_park) {   /* 所有者が自分の客の持ち主をブレークしている: 間を置いてやり直す */
        s_sh.busy++;
        sh_park(sl, osal_wallclock_ns() + SH_POLL_NS);
        return SMB2_PARK;
    }
    if (st == VFS_EAGAIN || st == VFS_EBUSY) { s_sh.denied++; return create_fail_at(sl, ST_SHARING_VIOLATION, __LINE__); }
    return create_fail_at(sl, ST_INSUFFICIENT_RESOURCES, __LINE__);
}
/* 求めるリース / oplock(ol_grant が与えうるもの。R 1 / H 2 / W 4、oplock なら 8)*/
static uint32_t sh_want(smb_slot_t *sl, int isdir, uint64_t *lid)
{
    uint32_t want = 0;
    *lid = 0;
    if (sl->r.lease_ver && (!isdir || sl->r.lease_ver == 2)) {
        want = sl->r.lease_state & (LS_R | LS_H | LS_W);
        if (isdir) want &= LS_R | LS_H;
        if (!lease_valid(want)) want = 0;
        uint8_t g[16];
        uint32_t ci, gen;
        if (want && smb2_sess_conn(sl->r.sess_idx, &ci, &gen, g) == 0) *lid = lease_lid(sl->r.lease_key, g);
        else want = 0;
    } else if (!sl->r.lease_ver && !isdir) {
        const uint8_t q = sl->r.oplock_req;
        if (q == OPL_II || q == OPL_EXCL || q == OPL_BATCH) want = st_of_level(q) | 8u;
    }
    return want;
}
static int sh_ask(smb_slot_t *sl, uint32_t a3, uint32_t dfl, uint32_t want, uint64_t lid)
{
    vfs_op_t *op = &sl->r.shop;
    kmemset(op, 0, sizeof(*op));
    do sl->r.sh_id = vundo_seq32(&s_sh_seq); while (sl->r.sh_id == 0);
    op->fh = sl->r.op.out_fh;
    op->lk_owner = VFS_SOWN_SMB | sl->r.sh_id;
    /* データを触らない開きは、ほかの開きと共有モードで当たらない(share_one と同じ)。所有者の表の照らし(deny & access / access & deny)
     * で当たらないよう、許さないもの(下 3 ビット)を 0 にして送る */
    if (a3 == 0) dfl &= ~7u;
    op->lk_type = (a3 | 8u) | (dfl << 8) | (want << VFS_SHARE_DLG_SH);
    op->off = want ? (lid ? lid : (VFS_SOWN_SMBL_OPLOCK | sl->r.sh_id)) : 0u;
    op->done = op_done;
    op->ctx = sl;
    sl->r.cont = sh_after;
    s_sh.asks++;
    smb2_file_leave();
    if (vfs_share_submit(op) != 0) { s_st.submit_fail++; return create_fail_at(sl, ST_INSUFFICIENT_RESOURCES, __LINE__); }
    return SMB2_ASYNC;
}

static int create_found(smb_slot_t *sl)
{
    const uint32_t disp = disp_of(sl), opts = copts_of(sl);
    const vfs_attr_t *a = &sl->r.op.attr;
    if (sl->r.sname[0]) {
        /* 名前つきのストリーム: 権限は元のファイルで調べ、その後はストリームのディレクトリの中で開く / 作る */
        if (!sl->r.acc_done) return acc_begin(sl);
        const vfs_fh_t fh = sl->r.op.out_fh, parent = sl->r.op.fh;
        const vfs_attr_t at = *a;
        return st_begin(sl, &fh, &parent, &at);
    }
    if (disp == DISP_CREATE) return create_fail_at(sl, ST_OBJECT_NAME_COLLISION, __LINE__);
    if ((opts & CO_DIRECTORY_FILE) && a->type != VFS_DIR) return create_fail_at(sl, ST_NOT_A_DIRECTORY, __LINE__);
    if ((opts & CO_NON_DIRECTORY_FILE) && a->type == VFS_DIR) return create_fail_at(sl, ST_FILE_IS_A_DIRECTORY, __LINE__);
    if (!sl->r.acc_done) return acc_begin(sl);
    {
        const int ow = disp == DISP_OVERWRITE || disp == DISP_OVERWRITE_IF || disp == DISP_SUPERSEDE;
        const uint32_t sacc = (uint32_t)sl->r.b | (ow ? A_WRITE : 0u);   /* 上書きは書く開きとして照らす */
        const uint32_t share = (uint32_t)(sl->r.b >> 32);
        const int doc = (opts & CO_DELETE_ON_CLOSE) != 0;
        /* 段階 13.3: 所有者の FS は相方の客の開いたものとも照らす。所有者でない FS は最後に所有者に照らしてもらう */
        const vfs_lkey_t fk = { sl->r.op.out_fh.fsid, sl->r.op.out_fh.ino };
        const int remote = vfs_share_remote(&fk);
        const uint32_t a3 = acc3_of(sacc), d3 = (~share) & 7u;
        fl_to(&sl->r.op.out_fh);   /* 照らしてから、開いたものを表に入れる(か待ちに回す)まで持つ */
        uint32_t sh = share_check(&sl->r.op.out_fh, sacc, share, NULL);
        if (!remote && sh == ST_SUCCESS && a3 && vfs_share_peer_conflict(&fk, VFS_SOWN_SMB, a3, d3)) sh = ST_SHARING_VIOLATION;
        uint64_t dl;
        if (sh == ST_DELETE_PENDING) return create_fail_at(sl, sh, __LINE__);   /* 消える途中: ブレークしない(oplock.doc)*/
        const int w = ol_check(sl, &sl->r.op.out_fh, ow, sh == ST_SHARING_VIOLATION, doc, &dl);
        const int pw = !remote && ol_peer_check(sacc, &sl->r.op.out_fh, ow, sh == ST_SHARING_VIOLATION, doc);
        if ((w || pw) && sl->r.can_park) {
            /* ブレークの応答を待つ(応答・閉じる・期限で起こされ、CREATE をやり直す)。相方の客の持ち主は間を置いてやり直して見る */
            sh_undo(sl);
            uint64_t d = w ? dl : 0u;
            if (pw) {
                s_sh.polls++;
                const uint64_t pd = osal_wallclock_ns() + SH_POLL_NS;
                if (d == 0 || pd < d) d = pd;
            }
            sh_park(sl, d);
            return SMB2_PARK;
        }
        if (sh != ST_SUCCESS) {
            /* 切れた durable を閉じた(purge)なら、もう一度照らす */
            uint32_t sh2 = share_check(&sl->r.op.out_fh, sacc, share, NULL);
            if (!remote && sh2 == ST_SUCCESS && a3 && vfs_share_peer_conflict(&fk, VFS_SOWN_SMB, a3, d3)) sh2 = ST_SHARING_VIOLATION;
            if (sh2 != ST_SUCCESS) return create_fail_at(sl, sh2, __LINE__);
        }
        if (remote && !sl->r.sh_state) {
            uint64_t lid;
            const uint32_t want = sh_want(sl, a->type == VFS_DIR, &lid);
            sl->r.sh_kind = 1;
            const int stat = is_stat_open(sacc) && is_stat_open_oplock(sacc) && !ow;
            if (a3 || want)
                return sh_ask(sl, a3, d3 | (ow ? 0x10u : 0u) | (doc ? 0x20u : 0u) | (stat ? 0x40u : 0u), want, lid);
        }
    }
    if (disp == DISP_OVERWRITE || disp == DISP_OVERWRITE_IF || disp == DISP_SUPERSEDE) {
        if (a->type == VFS_DIR) return create_fail_at(sl, ST_INVALID_PARAMETER, __LINE__);
        /* 持っている HIDDEN / SYSTEM を求めた属性が落とすなら断る(MS-FSA 2.1.5.1.2.1。名前から足す HIDDEN は見ない)*/
        const uint32_t req = (uint32_t)(sl->r.d >> 32);
        if ((a->dosattr & VFS_DOS_SET) && (a->dosattr & (FA_HIDDEN | FA_SYSTEM) & ~req))
            return create_fail_at(sl, ST_ACCESS_DENIED, __LINE__);
        /* 上書きは名前つきのストリームを全部捨てる: どれかが開かれていれば断る */
        if (st_open_on(&sl->r.op.out_fh)) return create_fail_at(sl, ST_SHARING_VIOLATION, __LINE__);
        /* 大きさを 0 にし、属性を求めたもの + ARCHIVE にする */
        vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
        (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
        const vfs_fh_t fh = sl->r.op.out_fh, parent = sl->r.op.fh;
        op_reset(sl);
        sl->r.op.fh = fh;
        sl->r.op.fh2 = parent;   /* 親を覚えておく(SETATTR は fh2 を見ない)*/
        sl->r.op.sattr.mask = VFS_SA_SIZE | VFS_SA_DOSATTR;
        sl->r.op.sattr.size = 0;
        sl->r.op.sattr.dosattr = dos_new(req, 0, 1);
        return submit(sl, fs, VFS_OP_SETATTR, create_after_trunc);
    }
    const vfs_fh_t fh = sl->r.op.out_fh, parent = sl->r.op.fh;
    const vfs_attr_t at = *a;
    return create_reply(sl, &at, &fh, &parent, ACT_OPENED, 0);
}

static int create_after_drop(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return create_fail_at(sl, st_of(sl->r.op.status), __LINE__);
    const vfs_fh_t fh = sl->r.op.fh, parent = sl->r.mk_parent;
    const vfs_attr_t a = sl->r.op.attr;
    return create_reply(sl, &a, &fh, &parent, disp_of(sl) == DISP_SUPERSEDE ? ACT_SUPERSEDED : ACT_OVERWRITTEN, 0);
}

static int create_after_trunc(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return create_fail_at(sl, st_of(sl->r.op.status), __LINE__);
    /* 名前つきのストリームを捨てる(無ければ FS はすぐ答える。smb2.streams.create-disposition)*/
    const vfs_fh_t fh = sl->r.op.fh;
    sl->r.mk_parent = sl->r.op.fh2;
    vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
    op_reset(sl);
    sl->r.op.fh = fh;
    sl->r.op.flags = VFS_SD_DROP;
    return submit(sl, fs, VFS_OP_STREAMDIR, create_after_drop);
}

/* ================================================================
 * 名前つきのストリーム(MS-FSCC 2.1.4 / MS-FSA の Stream。段階 9)
 *
 * "名前:ストリーム名[:$DATA]" で開く。FS では、ファイルごとの隠れたディレクトリ(VFS_OP_STREAMDIR。ZFS / Solaris の
 * 拡張属性のディレクトリと同じ形)の中の普通のファイルが 1 つのストリーム。名前の大小文字は区別しない(FS が照らす)。
 * "名前::$DATA" はファイルそのもの。
 *   - 権限は元のファイルで調べる(acc_*)。無い元のファイルは、作る処分ならファイルとして作ってからストリームを作る
 *   - 開いたもの: fh = ストリーム、base = 元のファイル。時刻・属性・FileBasicInformation の変更は元のファイルのもの、
 *     大きさ・中身はストリームのもの。oplock / リースは与えない
 *   - 共有モード: ストリームごとに照らす。加えて元のファイルを DELETE で開くには、ストリームの開いたもの全部が
 *     SHARE_DELETE を許していなければならない。元のファイルを消す役は、閉じるときストリームの開いたものにも渡せ、
 *     その間は元のファイルもストリームも名前では開けない(DELETE_PENDING)
 *   - 元のファイルの上書きはストリームを全部捨てる(開かれていれば共有の違反)
 *   - FileStreamInformation は "::$DATA"(ファイルのとき)と各ストリーム ":名前:$DATA"
 *   - FileRenameInformation の ":新しい名前" でストリームの名前を変える
 * ================================================================ */
static int st_after_sdir(smb_slot_t *sl);
static int st_after_lookup(smb_slot_t *sl);
static int st_after_make(smb_slot_t *sl);
static int st_after_trunc(smb_slot_t *sl);

/* 元のファイルが分かった(権限は調べ済み): ストリームのディレクトリを引く(作る処分なら無ければ作る)*/
static int st_begin(smb_slot_t *sl, const vfs_fh_t *base, const vfs_fh_t *parent, const vfs_attr_t *ba)
{
    const uint32_t disp = disp_of(sl);
    sl->r.st_base = *base;
    sl->r.st_bparent = *parent;
    sl->r.st_battr = *ba;
    vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
    op_reset(sl);
    sl->r.op.fh = *base;
    sl->r.op.flags = (disp == DISP_OPEN || disp == DISP_OVERWRITE) ? 0u : VFS_SD_CREATE;
    return submit(sl, fs, VFS_OP_STREAMDIR, st_after_sdir);
}

static int st_after_sdir(smb_slot_t *sl)
{
    const int st = sl->r.op.status;
    if (st != VFS_OK) return create_fail_at(sl, st == VFS_ENOENT ? ST_OBJECT_NAME_NOT_FOUND : st_of(st), __LINE__);
    sl->r.st_sdir = sl->r.op.out_fh;
    vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
    op_reset(sl);
    sl->r.op.fh = sl->r.st_sdir;
    sl->r.op.name = sl->r.sname;
    return submit(sl, fs, VFS_OP_LOOKUP, st_after_lookup);
}

/* 開いたストリームを答える: 時刻・属性は元のファイルのもの、大きさはストリームのもの */
static int st_reply(smb_slot_t *sl, const vfs_attr_t *sa, const vfs_fh_t *sfh, uint32_t act)
{
    vfs_attr_t m = sl->r.st_battr;
    m.type = VFS_REG;
    m.size = sa->size;
    m.used = sa->used;
    const vfs_fh_t fh = *sfh, parent = sl->r.st_bparent;
    return create_reply(sl, &m, &fh, &parent, act, 0);
}

static int st_after_lookup(smb_slot_t *sl)
{
    const int st = sl->r.op.status;
    const uint32_t disp = disp_of(sl);
    vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
    if (st == VFS_OK) {
        if (disp == DISP_CREATE) return create_fail_at(sl, ST_OBJECT_NAME_COLLISION, __LINE__);
        const int ow = disp == DISP_OVERWRITE || disp == DISP_OVERWRITE_IF || disp == DISP_SUPERSEDE;
        const uint32_t sacc = (uint32_t)sl->r.b | (ow ? A_WRITE : 0u);
        const uint32_t sh = share_check(&sl->r.op.out_fh, sacc, (uint32_t)(sl->r.b >> 32), &sl->r.st_base);
        if (sh != ST_SUCCESS) return create_fail_at(sl, sh, __LINE__);
        const vfs_fh_t sfh = sl->r.op.out_fh;
        if (!ow) {
            const vfs_attr_t sa = sl->r.op.attr;
            return st_reply(sl, &sa, &sfh, ACT_OPENED);
        }
        op_reset(sl);
        sl->r.op.fh = sfh;
        sl->r.op.sattr.mask = VFS_SA_SIZE;
        sl->r.op.sattr.size = 0;
        return submit(sl, fs, VFS_OP_SETATTR, st_after_trunc);
    }
    if (st != VFS_ENOENT) return create_fail_at(sl, st_of(st), __LINE__);
    if (disp == DISP_OPEN || disp == DISP_OVERWRITE) return create_fail_at(sl, ST_OBJECT_NAME_NOT_FOUND, __LINE__);
    {
        const vfs_fh_t none = { 0 };
        const uint32_t sh = share_check(&none, 0, 0, &sl->r.st_base);   /* 元のファイルが消える途中か */
        if (sh != ST_SUCCESS) return create_fail_at(sl, sh, __LINE__);
    }
    const vfs_fh_t dir = sl->r.st_sdir;
    op_reset(sl);
    sl->r.op.fh = dir;
    sl->r.op.name = sl->r.sname;
    sl->r.op.flags = VFS_CF_EXCL;
    sl->r.op.sattr.mask = VFS_SA_MODE;
    sl->r.op.sattr.mode = 0666u;   /* 権限は元のファイルで決める */
    return submit(sl, fs, VFS_OP_CREATE, st_after_make);
}

static int st_after_make(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return create_fail_at(sl, st_of(sl->r.op.status), __LINE__);
    const vfs_fh_t sfh = sl->r.op.out_fh;
    const vfs_attr_t sa = sl->r.op.attr;
    return st_reply(sl, &sa, &sfh, ACT_CREATED);
}

static int st_after_trunc(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return create_fail_at(sl, st_of(sl->r.op.status), __LINE__);
    const vfs_fh_t sfh = sl->r.op.fh;
    const vfs_attr_t sa = sl->r.op.attr;
    return st_reply(sl, &sa, &sfh, disp_of(sl) == DISP_SUPERSEDE ? ACT_SUPERSEDED : ACT_OVERWRITTEN);
}

/* ================================================================
 * CLOSE(POSTQUERY_ATTRIB なら属性を返す。delete-on-close なら消す)
 * ================================================================ */
static int close_after_attr(smb_slot_t *sl);
static int close_after_remove(smb_slot_t *sl);

static int close_reply(smb_slot_t *sl, const vfs_attr_t *a)
{
    uint8_t *b = smb_rb(sl);
    kmemset(b, 0, 60);
    kst_le16(b, 60);
    if (a) {
        kst_le16(b + 2, 1);
        kst_le64(b + 8, ft(a->btime_ns));
        kst_le64(b + 16, ft(a->atime_ns));
        kst_le64(b + 24, ft(a->mtime_ns));
        kst_le64(b + 32, ft(a->ctime_ns));
        kst_le64(b + 40, a->type == VFS_DIR ? 0 : a->used);
        kst_le64(b + 48, a->type == VFS_DIR ? 0 : a->size);
        kst_le32(b + 56, attrs_of(a, NULL));
    }
    smb_set_blen(sl, 60);
    return SMB2_DONE;
}

static int close_finish(smb_slot_t *sl)
{
    open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    const int want_attr = (int)(sl->r.c & 1u);
    if ((o->doc || o->bdoc) && !o->root) {
        /* 同じものを開いている人が他にいれば、その人に消す役を渡す(元のファイルなら、そのストリームを開いている人にも)*/
        open_t *x = doc_heir(o);
        if (x) doc_pass(o, x);
    }
    if ((o->doc || o->bdoc) && !o->root) {
        vfs_fh_t dir;
        const char *nm;
        int rmdir;
        doc_target(o, &dir, &nm, &rmdir);
        op_reset(sl);
        sl->r.op.fh = dir;
        kstrlcpy((char *)sl->scratch, nm, NAME_MAX_ + 1u);
        sl->r.op.name = (const char *)sl->scratch;
        op_only(&sl->r.op, doc_fh(o));
        smb2_req_cred(sl, &sl->r.cred);
        if (o->is_stream) sl->r.cred.uid = sl->r.cred.gid = 0;   /* 消すことは開いたときに元のファイルで認められている */
        return submit(sl, o->fs, rmdir ? VFS_OP_RMDIR : VFS_OP_REMOVE, close_after_remove);
    }
    if (o->written && !o->is_stream) {
        nt_event(o->fh.fsid, o->path, NA_MODIFIED, NF_SIZE | NF_LAST_WRITE);
        dl_break_parent(o, pkey_of(o));   /* 書いた開いたものを閉じる(書いたときではなく。dirlease.v2_request)*/
    }
    open_free(o);
    s_st.closed++;
    if (want_attr) { sl->r.status = ST_SUCCESS; }
    return want_attr ? close_reply(sl, &sl->r.op.attr) : close_reply(sl, NULL);
}

static int do_close(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    if (smb_qblen(sl) < 24u || kld_le16(b) != 24u) return smb_err(sl, ST_INVALID_PARAMETER);
    open_t *o = open_get(sl, b + 8);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
    if (o->is_stream && !vsec_excl()) return smb_want(sl, VSEC_EXCL);   /* 消す役を元のファイルの開いたものと受け渡す */
    sl->r.c = kld_le16(b + 2) & 1u;
    if (sl->r.c) {
        op_reset(sl);
        sl->r.op.fh = o->fh;
        smb2_req_cred(sl, &sl->r.cred);
        return submit(sl, o->fs, VFS_OP_GETATTR, close_after_attr);
    }
    return close_finish(sl);
}

static int close_after_attr(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) sl->r.c = 0;   /* 属性が引けなくても閉じる */
    return close_finish(sl);
}

static int close_after_remove(smb_slot_t *sl)
{
    open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    if (sl->r.op.status == VFS_ENOENT) s_st.only_miss++;   /* 名前がもう無いか、別のファイルを指している: 何も消していない(Samba と同じく成功で答える)*/
    if (sl->r.op.status == VFS_OK && doc_base(o)) {   /* ストリームを消しただけなら知らせない */
        s_st.deletes++;
        nt_name(o, o->path, NA_REMOVED);
        /* 親のディレクトリのリース: delete-on-close を付けた開いたものと、最後に閉じたこれの ParentLeaseKey が同じなら
         * そのキーを除く(dirlease.unlink_*)*/
        const uint8_t *pk = pkey_of(o);
        dl_break_parent(o, (pk && o->docpk_set && kmemcmp(pk, o->docpk, 16) == 0) ? pk : NULL);
    }
    open_free(o);
    s_st.closed++;
    /* 消した後の属性は返さない(Windows も消えたものの属性は 0)*/
    return close_reply(sl, NULL);
}

/* ================================================================
 * READ / WRITE / FLUSH
 * ================================================================ */
static int read_done(smb_slot_t *sl);
static int write_done(smb_slot_t *sl);

static int do_read(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    if (smb_qblen(sl) < 48u || kld_le16(b) != 49u) return smb_err(sl, ST_INVALID_PARAMETER);
    open_t *o = open_get(sl, b + 16);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
    if (o->is_dir) return smb_err(sl, ST_INVALID_DEVICE_REQUEST);
    if (!(o->access & (A_READ | A_EXECUTE))) return smb_err(sl, ST_ACCESS_DENIED);   /* READ か EXECUTE で開いていない(compound.related6)*/
    const uint32_t len = kld_le32(b + 4);
    const uint64_t off = kld_le64(b + 8);
    if (len > SMB_BIG_IO) return smb_err(sl, ST_INVALID_PARAMETER);
    if (lk_io_conflict(o, off, len, 0)) return smb_err(sl, ST_FILE_LOCK_CONFLICT);
    /* 枠の応答に入らない READ(段階 10): 共有の置き場から借りる。後ろに複合の応答が続いてよいよう 8 KiB 余す。
     * 空きが無ければ並んで待ち、空いたらこの関数からやり直す */
    if (16u + len > smb_rcap(sl)) {
        const uint32_t need = sl->r.out_off + SMB_HDR + 16u + len + 8192u;
        if (smb_svc_big_rep(sl, need) != 0) {
            sl->r.cont = do_read;
            smb_svc_big_wait(sl, need);
            return SMB2_ASYNC;
        }
    }
    sl->r.c = kld_le32(b + 32);   /* MinimumCount */
    op_reset(sl);
    sl->r.op.fh = o->fh;
    sl->r.op.off = off;
    sl->r.op.len = len;
    sl->r.op.buf = smb_rb(sl) + 16;
    smb2_req_cred(sl, &sl->r.cred);
    if (len == 0) { sl->r.op.count = 0; sl->r.op.status = VFS_OK; return read_done(sl); }
    return submit(sl, o->fs, VFS_OP_READ, read_done);
}

static int read_done(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const uint32_t n = (uint32_t)sl->r.op.count;
    if ((n == 0 && sl->r.op.len > 0) || n < (uint32_t)sl->r.c) return smb_err(sl, ST_END_OF_FILE);
    s_st.reads++;
    s_st.rbytes += n;
    /* ロックは取らない(速さのため): 閉じる要求と行き違っても、使い回した開いたものの位置か「書いた」の印が余計に変わるだけ */
    open_t *const o = &s_open[(uint32_t)sl->r.last_fid_p];
    if (o->gen == (uint32_t)(sl->r.last_fid_p >> 32)) o->pos = sl->r.op.off + n;   /* FilePositionInformation は最後の READ の終わり(Samba と同じ。read.position)*/
    uint8_t *b = smb_rb(sl);
    kst_le16(b, 17);
    b[2] = (uint8_t)(SMB_HDR + 16u);   /* DataOffset */
    b[3] = 0;
    kst_le32(b + 4, n);
    kst_le32(b + 8, 0);
    kst_le32(b + 12, 0);
    smb_set_blen(sl, 16u + (n ? n : 1u));
    if (n == 0) b[16] = 0;
    return SMB2_DONE;
}

static int do_write(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    if (smb_qblen(sl) < 48u || kld_le16(b) != 49u) return smb_err(sl, ST_INVALID_PARAMETER);
    open_t *o = open_get(sl, b + 16);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
    if (sl->r.chseq_stale) return smb_err(sl, ST_FILE_NOT_AVAILABLE);
    if (o->is_dir) return smb_err(sl, ST_INVALID_DEVICE_REQUEST);
    if (!(o->access & (A_WRITE | A_APPEND))) return smb_err(sl, ST_ACCESS_DENIED);   /* 書くために開いていない */
    const uint32_t doff = kld_le16(b + 2), len = kld_le32(b + 4);
    const uint64_t off = kld_le64(b + 8);
    if (len > SMB_BIG_IO || (len && !smb_in_range(sl, doff, len))) return smb_err(sl, ST_INVALID_PARAMETER);
    if (lk_io_conflict(o, off, len, 1)) return smb_err(sl, ST_FILE_LOCK_CONFLICT);
    ol_write_break(o);
    op_reset(sl);
    sl->r.op.fh = o->fh;
    sl->r.op.off = off;
    sl->r.op.len = len;
    sl->r.op.buf = (void *)(uintptr_t)(smb_qh(sl) + doff);
    if (sl->rq2 != NULL && sl->msg == sl->rqp) {
        /* 区切り O: 要求が受信のリングの端で折り返している。データの [0, split) は端の前、残りはリングの先頭 */
        const uint32_t a = (uint32_t)(smb_qh(sl) - sl->rqp) + doff;
        if (a >= sl->rsplit) sl->r.op.buf = (void *)(uintptr_t)(sl->rq2 + (a - sl->rsplit));
        else if (a + len > sl->rsplit) { sl->r.op.buf2 = sl->rq2; sl->r.op.split = sl->rsplit - a; }
    }
    if (o->mtime_fixed) sl->r.op.sattr.mask = VFS_SA_KEEP_MTIME;
    smb2_req_cred(sl, &sl->r.cred);
    if (len == 0) { sl->r.op.count = 0; sl->r.op.status = VFS_OK; return write_done(sl); }
    return submit(sl, o->fs, VFS_OP_WRITE, write_done);
}

static int write_done(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    s_st.writes++;
    open_t *const o = &s_open[(uint32_t)sl->r.last_fid_p];   /* ロックは取らない(read_done と同じ)*/
    if (!o->written && o->gen == (uint32_t)(sl->r.last_fid_p >> 32)) o->written = 1;
    s_st.wbytes += sl->r.op.count;
    uint8_t *b = smb_rb(sl);
    kmemset(b, 0, 17);
    kst_le16(b, 17);
    kst_le32(b + 4, (uint32_t)sl->r.op.count);
    smb_set_blen(sl, 16);
    return SMB2_DONE;
}

static int do_flush(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    if (smb_qblen(sl) < 24u || kld_le16(b) != 24u) return smb_err(sl, ST_INVALID_PARAMETER);
    if (open_get(sl, b + 8) == NULL) return smb_err(sl, ST_FILE_CLOSED);
    /* 書き込みは応答の前に確定している(D3)ので、することは無い */
    uint8_t *r = smb_rb(sl);
    kst_le16(r, 4);
    kst_le16(r + 2, 0);
    smb_set_blen(sl, 4);
    return SMB2_DONE;
}

/* ================================================================
 * QUERY_INFO
 *   r.a = InfoType | FileInfoClass << 8、r.b = OutputBufferLength
 * ================================================================ */
static int qi_after_attr(smb_slot_t *sl);
static int qi_after_fsstat(smb_slot_t *sl);
static int qsec_after_attr(smb_slot_t *sl);
static int qi_st_after_base(smb_slot_t *sl);
static int qs_after_attr(smb_slot_t *sl);

/* 情報を書き終えた: 入らなければ固定の大きさのものは INFO_LENGTH_MISMATCH、可変のものは BUFFER_OVERFLOW で切る */
static int qi_reply(smb_slot_t *sl, uint32_t n, int variable, uint32_t min_fixed)
{
    uint8_t *b = smb_rb(sl);
    const uint32_t cap = (uint32_t)sl->r.b;
    uint32_t st = ST_SUCCESS;
    if (n > cap) {
        if (!variable || cap < min_fixed) return smb_err(sl, ST_INFO_LENGTH_MISMATCH);
        n = cap;
        st = ST_BUFFER_OVERFLOW;
    }
    kst_le16(b, 9);
    kst_le16(b + 2, (uint16_t)(SMB_HDR + 8u));
    kst_le32(b + 4, n);
    smb_set_blen(sl, 8u + (n ? n : 1u));
    if (n == 0) b[8] = 0;
    sl->r.status = st;
    return SMB2_DONE;
}

static uint32_t put_name16(uint8_t *out, const char *utf8, uint32_t cap)
{
    const int l = smb_utf8_to_utf16(utf8, out, cap);
    return l < 0 ? 0u : (uint32_t)l;
}

/* 共有の根からの名前を '\' 区切りの UTF-16 で(FileNameInformation)。根は "\" */
static uint32_t put_path16(uint8_t *out, const open_t *o, uint32_t cap)
{
    if (cap < 2u) return 0;
    kst_le16(out, '\\');
    if (o->path[0] == 0) return 2u;
    uint32_t n = 2u + put_name16(out + 2, o->path, cap - 2u);
    for (uint32_t i = 2; i + 1u < n; i += 2u) if (kld_le16(out + i) == '/') kst_le16(out + i, '\\');
    if (o->is_stream && n < cap) {   /* ストリームは "名前:ストリーム名"(:$DATA は付けない。smb2.streams.names)*/
        char t[NAME_MAX_ + 2u];
        t[0] = ':';
        kstrlcpy(t + 1, o->sname, sizeof(t) - 1u);
        n += put_name16(out + n, t, cap - n);
    }
    return n;
}

/* セキュリティ記述子を返す。置いた SD(blob。FS の権限と合うもの)にある部分はそこから、ほかは FS の ACL から組み立てる。
 * 入らなければ BUFFER_TOO_SMALL と要る長さ(4 バイト。MS-SMB2 2.2.2.1)*/
static int qsec_put(smb_slot_t *sl, const vfs_attr_t *a, uint32_t n, const uint8_t *blob, uint32_t bl)
{
    const uint32_t cap = (uint32_t)sl->r.b, req = (uint32_t)sl->r.c & 7u;
    uint8_t *r = smb_rb(sl);
    const uint32_t stored = blob ? smb_sd_parts(blob, bl) & req : 0u;
    uint32_t need = 0;
    if (stored) {
        const uint32_t fl = smb_sd_build(sl->scratch, 32768u, req & ~stored, a, ACC_FILE_ACL(sl), n);
        const uint8_t *src[3];
        uint32_t len[3];
        for (uint32_t i = 0; i < 3u; i++) {
            const uint32_t bit = 1u << i;
            src[i] = (stored & bit) ? blob : (req & bit) ? sl->scratch : NULL;
            len[i] = (stored & bit) ? bl : fl;
        }
        need = fl <= 32768u ? smb_sd_compose(r + 8, cap, src, len) : 0u;
    }
    if (need == 0) need = smb_sd_build(r + 8, cap, req, a, ACC_FILE_ACL(sl), n);
    if (need > cap) {
        (void)smb_err(sl, ST_BUFFER_TOO_SMALL);
        kst_le32(r + 4, 4u);
        kst_le32(r + 8, need);
        smb_set_blen(sl, 12u);
        return SMB2_DONE;
    }
    return qi_reply(sl, need, 0, 0);
}

static int qsec_after_xa(smb_slot_t *sl)
{
    const uint32_t n = (uint32_t)sl->r.d;
    if (sl->r.op.status == VFS_OK) {
        const uint32_t l = sd_old_check(sl, (uint32_t)sl->r.op.count, &sl->r.acc_attr, ACC_FILE_ACL(sl), n);
        if (l) {
            s_sdst.used++;
            return qsec_put(sl, &sl->r.acc_attr, n, SD_XA_BUF(sl) + SD_HDR, l - SD_HDR);
        }
        s_sdst.stale++;
    }
    return qsec_put(sl, &sl->r.acc_attr, n, NULL, 0);
}

/* ACL(か mode から組み立てたもの)を ACC_FILE_ACL に揃えた後: 置いた SD を読む */
static int qsec_xa(smb_slot_t *sl, uint32_t n)
{
    sl->r.d = n;
    sl->r.sd_kind = 0;
    return sd_xa_submit(sl, VFS_OP_GETXATTR, qsec_after_xa);
}

static int qsec_after_acl(smb_slot_t *sl)
{
    const int st = sl->r.op.status;
    if (st == VFS_ENODATA) return qsec_xa(sl, smb_sec_from_mode(&sl->r.acc_attr, ACC_FILE_ACL(sl)));
    if (st != VFS_OK) return smb_err(sl, st_of(st));
    return qsec_xa(sl, (uint32_t)sl->r.op.count);
}

static int qsec_after_attr(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    sl->r.acc_attr = sl->r.op.attr;
    if (!(sl->r.c & 7u)) return qsec_put(sl, &sl->r.acc_attr, 0, NULL, 0);
    if (!sl->r.acc_attr.has_acl) return qsec_xa(sl, smb_sec_from_mode(&sl->r.acc_attr, ACC_FILE_ACL(sl)));
    const vfs_fh_t fh = sl->r.op.fh;
    const vfs_fs_t fs = sd_fs(sl);
    op_reset(sl);
    sl->r.op.fh = fh;
    sl->r.op.buf = ACC_FILE_ACL(sl);
    sl->r.op.len = VFS_ACL_MAX;
    return submit(sl, fs, VFS_OP_GETACL, qsec_after_acl);
}

/* 答えに要る欄を、枠の scratch へ写す: FS の答えを待つ間に(同じ客の後の要求で)閉じられても、受けた順に処理したのと同じに答える */
static const open_t *qi_open(smb_slot_t *sl) { return (const open_t *)(const void *)sl->scratch; }
static void qi_keep(smb_slot_t *sl, const open_t *o)
{
    open_t *const q = (open_t *)(void *)sl->scratch;
    kmemcpy(q, o, offsetof(open_t, sname));
    kstrlcpy(q->leaf, o->leaf, sizeof(q->leaf));
    kstrlcpy(q->path, o->path, sizeof(q->path));
    q->sname[0] = 0;
    if (o->is_stream) kstrlcpy(q->sname, o->sname, sizeof(q->sname));
}

static int do_query_info(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    if (smb_qblen(sl) < 40u || kld_le16(b) != 41u) return smb_err(sl, ST_INVALID_PARAMETER);
    open_t *o = open_get(sl, b + 24);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
    const uint32_t it = b[2], cls = b[3];
    uint32_t cap = kld_le32(b + 4);
    if (cap > SMB_IO_MAX) cap = SMB_IO_MAX;
    sl->r.a = it | (cls << 8);
    sl->r.b = cap;
    op_reset(sl);
    sl->r.op.fh = o->fh;
    smb2_req_cred(sl, &sl->r.cred);
    if (it == IT_FILE) {
        /* 属性を読む情報は READ_ATTRIBUTES、EA は READ_EA が要る(getinfo.getinfo_access)*/
        if ((cls == 4u || cls == 18u || cls == 34u || cls == 35u) && !(o->access & 0x80u)) return smb_err(sl, ST_ACCESS_DENIED);
        if (cls == 15u && !(o->access & 0x8u)) return smb_err(sl, ST_ACCESS_DENIED);
        /* ストリームの一覧と、ストリームの開いたもの(元のファイルの属性を先に読む)は別の道 */
        sl->r.op.fh = *file_of(o);
        if (cls != 22u) qi_keep(sl, o);
        if (cls == 22u) return submit(sl, o->fs, VFS_OP_GETATTR, qs_after_attr);
        return submit(sl, o->fs, VFS_OP_GETATTR, o->is_stream ? qi_st_after_base : qi_after_attr);
    }
    if (it == IT_FS) return submit(sl, o->fs, VFS_OP_FSSTAT, qi_after_fsstat);
    if (it == IT_SECURITY) {
        /* 持ち主 / グループ / DACL を読むには READ_CONTROL が要る。何も求めなければ中身の無い記述子を返す(sdread)。
         * SACL は持たない(求められても入れない)。ストリームは元のファイルのもの */
        const uint32_t si = kld_le32(b + 16);
        if ((si & 7u) && !(o->access & 0x20000u)) return smb_err(sl, ST_ACCESS_DENIED);
        sl->r.c = si & 7u;
        sl->r.op.fh = sl->r.mk_fh = *file_of(o);
        return submit(sl, o->fs, VFS_OP_GETATTR, qsec_after_attr);
    }
    return smb_err(sl, ST_INVALID_INFO_CLASS);
}

static uint32_t put_basic(uint8_t *p, const vfs_attr_t *a, const char *leaf)
{
    kst_le64(p, ft(a->btime_ns));
    kst_le64(p + 8, ft(a->atime_ns));
    kst_le64(p + 16, ft(a->mtime_ns));
    kst_le64(p + 24, ft(a->ctime_ns));
    kst_le32(p + 32, attrs_of(a, leaf));
    kst_le32(p + 36, 0);
    return 40u;
}

static uint32_t put_standard(uint8_t *p, const vfs_attr_t *a, int doc)
{
    const int dir = a->type == VFS_DIR;
    kst_le64(p, dir ? 0 : a->used);
    kst_le64(p + 8, dir ? 0 : a->size);
    kst_le32(p + 12 + 4, a->nlink);
    p[20] = (uint8_t)doc;
    p[21] = (uint8_t)dir;
    p[22] = p[23] = 0;
    return 24u;
}

/* 8.3 の短い名前(FileAlternateNameInformation、一覧の ShortName)。FS には持たず、名前から計算する。8.3 に収まる名前(基 8 文字・
 * 拡張子 3 文字まで、使える ASCII だけ)は名前そのもの(別の短い名前を作らない。NTFS と同じ。返した名前でそのまま開ける)で 0 を返す。
 * ほかは「基の頭 5 文字 ~ 名前のハッシュ 2 文字 . 拡張子の頭 3 文字」(Samba の hash2 と同じ形。値は同じではない)を作って 1 を返す。
 * 作った短い名前で開くときは、ディレクトリを読んで一致する項目を探す(sn_*)。out は 13 バイト以上 */
static int is83c(char c)
{
    if (c >= 'a' && c <= 'z') return 1;
    if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return 1;
    return c == '_' || c == '-' || c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '(' || c == ')' ||
           c == '@' || c == '^' || c == '`' || c == '{' || c == '}' || c == '~';
}
static char up83(char c) { return (c >= 'a' && c <= 'z') ? (char)(c - 32) : c; }
static int name83(const char *n, char *out)
{
    const uint32_t len = (uint32_t)kstrlen(n);
    uint32_t dot = len;
    for (uint32_t i = 0; i < len; i++) if (n[i] == '.') dot = i;   /* 最後の '.' */
    int ok = len > 0 && dot > 0 && dot <= 8u && (dot == len || (len - dot - 1u >= 1u && len - dot - 1u <= 3u));
    for (uint32_t i = 0; ok && i < len; i++) if (i != dot && !is83c(n[i])) ok = 0;
    uint32_t k = 0;
    if (ok) {
        kmemcpy(out, n, len);
        out[len] = 0;
        return 0;
    }
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < len; i++) h = (h ^ (uint8_t)n[i]) * 16777619u;
    for (uint32_t i = 0; i < dot && k < 5u; i++) if (is83c(n[i]) && n[i] != '~') out[k++] = up83(n[i]);
    if (k == 0) out[k++] = '_';
    static const char b36[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    out[k++] = '~';
    out[k++] = b36[(h / 36u) % 36u];
    out[k++] = b36[h % 36u];
    if (dot < len) {
        uint32_t e = 0;
        for (uint32_t i = dot + 1u; i < len && e < 3u; i++) {
            if (!is83c(n[i])) continue;
            if (e == 0) out[k++] = '.';
            out[k++] = up83(n[i]);
            e++;
        }
    }
    out[k] = 0;
    return 1;
}

/* ---- 作った短い名前で開く ----
 * (1) 返した短い名前を「ディレクトリ・短い名前 → 長い名前」で覚える(64 件、古いものから上書き)。
 * (2) CREATE のたどりで、~ を含む 8.3 の形の部分が LOOKUP で無ければ、ディレクトリを読んで短い名前の一致する項目を探し、
 *     あればその名前で LOOKUP し直す。無ければ (1) を引き、覚えていればその長い名前で作る(短い名前で消したファイルを短い名前で
 *     作り直すと長い名前になる。Samba の振る舞い。smb2.name-mangling.mangle)。どちらも無ければ、その名前のまま作る。
 * ハッシュは 2 文字なので、同じディレクトリで短い名前がぶつかると最初に読んだ項目になる */
#define SN_CACHE 64u
#define SN_BUF_OFF 1024u
#define SN_BUF_LEN 16384u
static struct { uint64_t fsid, dir; char sn[16]; char ln[NAME_MAX_ + 1u]; } s_snc[VPART_MAX][SN_CACHE];   /* ディレクトリの区画ごと(段階 29.4。組を渡したら読み直す)*/
static uint32_t s_sn_next[VPART_MAX];
static kl_t     s_snl[KL_N];                /* 区画ごとの錠 */

static void sn_remember(const vfs_fh_t *dir, const char *sn, const char *ln)
{
    const uint32_t p = fpart(dir->fsid, dir->ino);
    uint32_t k = SN_CACHE;
    kl_take(s_snl, p);
    for (uint32_t i = 0; i < SN_CACHE; i++)
        if (s_snc[p][i].sn[0] && s_snc[p][i].fsid == dir->fsid && s_snc[p][i].dir == dir->ino && ascii_ieq_(s_snc[p][i].sn, sn)) { k = i; break; }
    if (k == SN_CACHE) k = s_sn_next[p]++ % SN_CACHE;
    s_snc[p][k].fsid = dir->fsid;
    s_snc[p][k].dir = dir->ino;
    kstrlcpy(s_snc[p][k].sn, sn, sizeof(s_snc[p][k].sn));
    kstrlcpy(s_snc[p][k].ln, ln, sizeof(s_snc[p][k].ln));
    kl_give(s_snl, p);
}

/* 戻り値 1 = 覚えていた(ln に写した)*/
static int sn_recall(const vfs_fh_t *dir, const char *sn, char *ln, uint32_t cap)
{
    const uint32_t p = fpart(dir->fsid, dir->ino);
    int hit = 0;
    kl_take(s_snl, p);
    for (uint32_t i = 0; i < SN_CACHE && !hit; i++) {
        if (!s_snc[p][i].sn[0] || s_snc[p][i].fsid != dir->fsid || s_snc[p][i].dir != dir->ino || !ascii_ieq_(s_snc[p][i].sn, sn)) continue;
        kstrlcpy(ln, s_snc[p][i].ln, cap);
        hit = 1;
    }
    kl_give(s_snl, p);
    return hit;
}

static int sn_candidate(const char *c)
{
    char t[16];
    int tilde = 0;
    for (const char *p = c; *p; p++) tilde |= *p == '~';
    return tilde && kstrlen(c) <= 12u && name83(c, t) == 0;
}

/* r.name のいまの部分を nw に置き換える(-1 = 入らない)*/
static int sn_replace(smb_slot_t *sl, const char *nw)
{
    uint32_t nx;
    const uint32_t c = (uint32_t)sl->r.c, l = comp_at(sl->r.name, c, &nx);
    const uint32_t nl = (uint32_t)kstrlen(nw), total = (uint32_t)kstrlen(sl->r.name);
    if (total - l + nl + 1u > sizeof(sl->r.name)) return -1;
    kmemmove(sl->r.name + c + nl, sl->r.name + c + l, total - (c + l) + 1u);
    kmemcpy(sl->r.name + c, nw, nl);
    return 0;
}

static int sn_after_readdir(smb_slot_t *sl);
static int sn_read(smb_slot_t *sl, uint64_t cookie)
{
    vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
    op_reset(sl);
    sl->r.op.fh = sl->r.sn_dir;
    sl->r.op.off = cookie;
    sl->r.op.len = SN_BUF_LEN;
    sl->r.op.buf = sl->scratch + SN_BUF_OFF;
    return submit(sl, fs, VFS_OP_READDIR, sn_after_readdir);
}

static int sn_start(smb_slot_t *sl)
{
    sl->r.sn_scan = 1;
    sl->r.sn_dir = sl->r.op.fh;
    s_snst.scans++;
    return sn_read(sl, 0);
}

/* 探し終えた: 覚えた長い名前か、元の名前のまま「無い」の続きへ */
static int sn_done(smb_slot_t *sl, const char *nw)
{
    if (nw && sn_replace(sl, nw) != 0) nw = NULL;
    op_reset(sl);
    sl->r.op.fh = sl->r.sn_dir;
    if (nw) return create_walk(sl);   /* 見つけた / 覚えていた名前で LOOKUP し直す */
    leaf_of(sl, (char *)sl->scratch);
    sl->r.op.name = (const char *)sl->scratch;
    sl->r.op.status = VFS_ENOENT;
    return create_after_lookup(sl);
}

static int sn_after_readdir(smb_slot_t *sl)
{
    const vfs_op_t *op = &sl->r.op;
    const char *comp = (const char *)sl->scratch;   /* create_walk が置いた部分の名前 */
    if (op->status != VFS_OK) return sn_done(sl, NULL);
    const uint8_t *p = sl->scratch + SN_BUF_OFF;
    uint64_t cookie = op->off;
    for (uint64_t i = 0; i < op->count; i++) {
        const vfs_dirent_t *e = (const vfs_dirent_t *)(const void *)p;
        p += VFS_DIRENT_SIZE(e->namelen);
        cookie = e->cookie;
        if ((e->namelen == 1 && e->name[0] == '.') || (e->namelen == 2 && e->name[0] == '.' && e->name[1] == '.')) continue;
        char s[16];
        if (name83(e->name, s) && ascii_ieq_(s, comp)) {
            char nm[NAME_MAX_ + 1u];
            kstrlcpy(nm, e->name, sizeof(nm));
            s_snst.found++;
            return sn_done(sl, nm);
        }
    }
    if (!op->eof && op->count > 0) return sn_read(sl, cookie);
    char sn[16];
    kstrlcpy(sn, comp, sizeof(sn));
    char nm[NAME_MAX_ + 1u];
    if (sn_recall(&sl->r.sn_dir, sn, nm, sizeof(nm))) {
        s_snst.recalled++;
        return sn_done(sl, nm);
    }
    return sn_done(sl, NULL);
}

static int qi_after_attr(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const open_t *const o = qi_open(sl);
    const vfs_attr_t *a = &sl->r.op.attr;
    const uint32_t cls = (uint32_t)(sl->r.a >> 8) & 0xFFu;
    uint8_t *p = smb_rb(sl) + 8;
    const uint32_t room = smb_rcap(sl) - 8u;
    const char *leaf = o->root ? NULL : o->leaf;
    uint32_t n;
    switch (cls) {
    case 4: n = put_basic(p, a, leaf); return qi_reply(sl, n, 0, 0);                             /* FileBasicInformation */
    case 5: n = put_standard(p, a, o->doc); return qi_reply(sl, n, 0, 0);                         /* FileStandardInformation */
    case 6: kst_le64(p, a->ino); return qi_reply(sl, 8, 0, 0);                                    /* FileInternalInformation */
    case 7: kst_le32(p, 0); return qi_reply(sl, 4, 0, 0);                                         /* FileEaInformation */
    case 8: kst_le32(p, o->access); return qi_reply(sl, 4, 0, 0);                                 /* FileAccessInformation */
    case 14: kst_le64(p, o->pos); return qi_reply(sl, 8, 0, 0);                         /* FilePositionInformation */
    case 16: kst_le32(p, 0); return qi_reply(sl, 4, 0, 0);                                        /* FileModeInformation */
    case 17: kst_le32(p, 0); return qi_reply(sl, 4, 0, 0);                                        /* FileAlignmentInformation */
    case 9: case 48: {                                                                            /* FileName / FileNormalizedName */
        const uint32_t l = put_path16(p + 4, o, room - 4u);
        kst_le32(p, l);
        return qi_reply(sl, 4u + l, 1, 4u);
    }
    case 18: {                                                                                    /* FileAllInformation */
        uint32_t k = put_basic(p, a, leaf);
        k += put_standard(p + k, a, o->doc);
        kst_le64(p + k, a->ino); k += 8u;                                                         /* Internal */
        kst_le32(p + k, 0); k += 4u;                                                              /* Ea */
        kst_le32(p + k, o->access); k += 4u;                                                      /* Access */
        kst_le64(p + k, o->pos); k += 8u;                                                         /* Position */
        kst_le32(p + k, 0); k += 4u;                                                              /* Mode */
        kst_le32(p + k, 0); k += 4u;                                                              /* Alignment */
        const uint32_t l = put_path16(p + k + 4u, o, room - k - 4u);
        kst_le32(p + k, l);
        return qi_reply(sl, k + 4u + l, 1, 104u);   /* 固定部は名前の 2 バイト目までの 104(Samba と同じ。getinfo.qfile_buffercheck)*/
    }
    case 22: {                                                                                    /* FileStreamInformation */
        if (a->type == VFS_DIR) return qi_reply(sl, 0, 1, 0);
        kst_le32(p, 0);
        const uint32_t l = put_name16(p + 24, "::$DATA", room - 24u);
        kst_le32(p + 4, l);
        kst_le64(p + 8, a->size);
        kst_le64(p + 16, a->used);
        return qi_reply(sl, 24u + l, 1, 32u);
    }
    case 28:                                                                                      /* FileCompressionInformation */
        kmemset(p, 0, 16);
        kst_le64(p, a->size);
        return qi_reply(sl, 16, 0, 0);
    case 34:                                                                                      /* FileNetworkOpenInformation */
        kst_le64(p, ft(a->btime_ns)); kst_le64(p + 8, ft(a->atime_ns));
        kst_le64(p + 16, ft(a->mtime_ns)); kst_le64(p + 24, ft(a->ctime_ns));
        kst_le64(p + 32, a->type == VFS_DIR ? 0 : a->used);
        kst_le64(p + 40, a->type == VFS_DIR ? 0 : a->size);
        kst_le32(p + 48, attrs_of(a, leaf));
        kst_le32(p + 52, 0);
        return qi_reply(sl, 56, 0, 0);
    case 35:                                                                                      /* FileAttributeTagInformation */
        kst_le32(p, attrs_of(a, leaf));
        kst_le32(p + 4, 0);
        return qi_reply(sl, 8, 0, 0);
    case 21: {                                                                                    /* FileAlternateNameInformation */
        if (leaf == NULL) return smb_err(sl, ST_OBJECT_NAME_NOT_FOUND);   /* 共有の根には無い */
        char s83[16];
        if (name83(leaf, s83)) sn_remember(&o->parent, s83, leaf);
        const uint32_t l = put_name16(p + 4, s83, room - 4u);
        kst_le32(p, l);
        return qi_reply(sl, 4u + l, 1, 8u);
    }
    case 59:                                                                                      /* FileIdInformation */
        kst_le64(p, a->fsid);
        kst_le64(p + 8, a->ino);
        kst_le64(p + 16, 0);
        return qi_reply(sl, 24, 0, 0);
    default:
        return smb_err(sl, ST_INVALID_INFO_CLASS);
    }
}

/* ---- ストリームの開いたものの情報: 元のファイルの属性に、ストリームの大きさを入れる ---- */
static int qi_st_after_stream(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    vfs_attr_t m = sl->r.acc_attr;
    m.type = VFS_REG;
    m.size = sl->r.op.attr.size;
    m.used = sl->r.op.attr.used;
    sl->r.op.attr = m;
    return qi_after_attr(sl);
}

static int qi_st_after_base(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const open_t *const o = qi_open(sl);
    sl->r.acc_attr = sl->r.op.attr;
    op_reset(sl);
    sl->r.op.fh = o->fh;
    smb2_req_cred(sl, &sl->r.cred);
    return submit(sl, o->fs, VFS_OP_GETATTR, qi_st_after_stream);
}

/* ---- FileStreamInformation(MS-FSCC 2.4.44): "::$DATA"(ファイルのとき)と、ストリームのディレクトリの項目 ":名前:$DATA" ----
 *   r.c = 書いた量、r.d = 前の項目の位置(NextEntryOffset を入れる。~0 = 無い)、r.mk_fh = ストリームのディレクトリ */
static int qs_after_readdir(smb_slot_t *sl);

static void qs_put(smb_slot_t *sl, const char *nm, uint64_t size, uint64_t used)
{
    uint8_t *p = smb_rb(sl) + 8;
    const uint32_t room = smb_rcap(sl) - 8u;
    const uint32_t off = ((uint32_t)sl->r.c + 7u) & ~7u;
    if (off + 24u >= room) return;   /* 入らない(項目は数えるほどしか無いので起きない)*/
    char t[NAME_MAX_ + 8u];
    t[0] = ':';
    kstrlcpy(t + 1, nm, NAME_MAX_ + 1u);
    kstrlcpy(t + kstrlen(t), ":$DATA", 7u);
    const uint32_t l = put_name16(p + off + 24u, t, room - off - 24u);
    if (l == 0) return;
    kst_le32(p + off, 0);
    kst_le32(p + off + 4u, l);
    kst_le64(p + off + 8u, size);
    kst_le64(p + off + 16u, used);
    if (sl->r.d != ~0ull) kst_le32(p + sl->r.d, off - (uint32_t)sl->r.d);
    sl->r.d = off;
    sl->r.c = off + 24u + l;
}

static int qs_finish(smb_slot_t *sl) { return qi_reply(sl, (uint32_t)sl->r.c, 1, 32u); }

static int qs_read(smb_slot_t *sl, uint64_t cookie)
{
    op_reset(sl);
    sl->r.op.fh = sl->r.mk_fh;
    sl->r.op.off = cookie;
    sl->r.op.len = sizeof(sl->scratch);
    sl->r.op.buf = sl->scratch;
    sl->r.op.flags = VFS_RDF_PLUS;
    smb2_req_cred(sl, &sl->r.cred);
    return submit(sl, sd_fs(sl), VFS_OP_READDIR, qs_after_readdir);
}

static int qs_after_readdir(smb_slot_t *sl)
{
    const vfs_op_t *op = &sl->r.op;
    if (op->status != VFS_OK) return qs_finish(sl);
    const uint8_t *q = sl->scratch;
    uint64_t last = op->off;
    for (uint64_t i = 0; i < op->count; i++) {
        const vfs_direntp_t *e = (const vfs_direntp_t *)(const void *)q;
        q += VFS_DIRENTP_SIZE(e->namelen);
        last = e->cookie;
        if (!e->has_attr || kstrcmp(e->name, ".") == 0 || kstrcmp(e->name, "..") == 0) continue;
        qs_put(sl, e->name, e->attr.size, e->attr.used);
    }
    if (op->eof || op->count == 0) return qs_finish(sl);
    return qs_read(sl, last);
}

static int qs_after_sdir(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return qs_finish(sl);   /* ストリームが無い(ENOENT)*/
    sl->r.mk_fh = sl->r.op.out_fh;
    return qs_read(sl, 0);
}

static int qs_after_attr(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const vfs_fh_t f = sl->r.op.fh;
    sl->r.c = 0;
    sl->r.d = ~0ull;
    if (sl->r.op.attr.type != VFS_DIR) {
        /* 元の中身("::$DATA")。ストリームの開いたものからでも元のファイルのもの */
        const vfs_attr_t a = sl->r.op.attr;
        uint8_t *p = smb_rb(sl) + 8;
        kst_le32(p, 0);
        const uint32_t l = put_name16(p + 24, "::$DATA", smb_rcap(sl) - 8u - 24u);
        kst_le32(p + 4, l);
        kst_le64(p + 8, a.size);
        kst_le64(p + 16, a.used);
        sl->r.d = 0;
        sl->r.c = 24u + l;
    }
    op_reset(sl);
    sl->r.op.fh = f;
    smb2_req_cred(sl, &sl->r.cred);
    return submit(sl, sd_fs(sl), VFS_OP_STREAMDIR, qs_after_sdir);
}

static int qi_after_fsstat(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const vfs_fsstat_t *f = &sl->r.op.st;
    const uint32_t cls = (uint32_t)(sl->r.a >> 8) & 0xFFu;
    uint8_t *p = smb_rb(sl) + 8;
    const uint32_t bs = f->block_size ? f->block_size : 4096u;
    switch (cls) {
    case 1: {                                                                                     /* FileFsVolumeInformation */
        kst_le64(p, 0);
        kst_le32(p + 8, (uint32_t)sl->r.op.fh.fsid);
        p[16] = 0; p[17] = 0;
        const uint32_t l = put_name16(p + 18, "ufs", 64);
        kst_le32(p + 12, l);
        return qi_reply(sl, 18u + l, 1, 18u);
    }
    case 3:                                                                                       /* FileFsSizeInformation */
        kst_le64(p, f->total_bytes / bs);
        kst_le64(p + 8, f->avail_bytes / bs);
        kst_le32(p + 16, bs / 512u);
        kst_le32(p + 20, 512u);
        return qi_reply(sl, 24, 0, 0);
    case 4:                                                                                       /* FileFsDeviceInformation */
        kst_le32(p, 7u);                                                                          /* FILE_DEVICE_DISK */
        kst_le32(p + 4, 0x20u);                                                                   /* FILE_DEVICE_IS_MOUNTED */
        return qi_reply(sl, 8, 0, 0);
    case 5: {                                                                                     /* FileFsAttributeInformation */
        /* FILE_CASE_SENSITIVE_SEARCH(大小文字を区別しない FS では立てない)| CASE_PRESERVED_NAMES | UNICODE_ON_DISK |
         * PERSISTENT_ACLS | SUPPORTS_SPARSE_FILES | NAMED_STREAMS */
        kst_le32(p, ((f->flags & VFS_FS_CASEFOLD) ? 0u : 0x1u) | 0x2u | 0x4u | 0x8u | 0x40u | 0x40000u);
        kst_le32(p + 4, f->name_max ? f->name_max : 255u);
        const uint32_t l = put_name16(p + 12, "NTFS", 16);
        kst_le32(p + 8, l);
        return qi_reply(sl, 12u + l, 1, 12u);
    }
    case 7:                                                                                       /* FileFsFullSizeInformation */
        kst_le64(p, f->total_bytes / bs);
        kst_le64(p + 8, f->avail_bytes / bs);
        kst_le64(p + 16, f->free_bytes / bs);
        kst_le32(p + 24, bs / 512u);
        kst_le32(p + 28, 512u);
        return qi_reply(sl, 32, 0, 0);
    case 8:                                                                                       /* FileFsObjectIdInformation */
        kmemset(p, 0, 64);
        kst_le64(p, sl->r.op.fh.fsid);
        return qi_reply(sl, 64, 0, 0);
    case 11:                                                                                      /* FileFsSectorSizeInformation */
        kst_le32(p, 512u); kst_le32(p + 4, bs); kst_le32(p + 8, bs); kst_le32(p + 12, bs);
        kst_le32(p + 16, 0x3u);                                                                   /* ALIGNED_DEVICE | PARTITION_ALIGNED */
        kst_le32(p + 20, 0); kst_le32(p + 24, 0);
        return qi_reply(sl, 28, 0, 0);
    default:
        return smb_err(sl, ST_INVALID_INFO_CLASS);
    }
}

/* ================================================================
 * SET_INFO
 * ================================================================ */
static int si_done(smb_slot_t *sl);
static int si_ok(smb_slot_t *sl);
static int ssec_after_attr(smb_slot_t *sl);
static int rename_walk(smb_slot_t *sl);
static int rename_after_lookup(smb_slot_t *sl);
static int rename_after_check(smb_slot_t *sl);
static int rename_done(smb_slot_t *sl);
static int link_submit(smb_slot_t *sl, const vfs_fh_t *dir);
static int link_after_remove(smb_slot_t *sl);
static int link_done(smb_slot_t *sl);
static int disp_after_readdir(smb_slot_t *sl);

/* FileDisposition でファイルに消す印を付ける(GETATTR の後)*/
static int disp_after_attr(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    if (ro_of(&sl->r.op.attr)) return smb_err(sl, ST_CANNOT_DELETE);
    open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    uint64_t dl;
    /* ほかの H を落とし、応答を待ってから答える(起こされたら SET_INFO をやり直し、そのときは H が無いので進む)。
     * 待たないと、ブレークが別の接続の客に届く前に答えが着き、lease.unlink が時間しだいで落ちた */
    if (ol_h_break(o, &dl) && sl->r.can_park) {
        sl->r.park_kind = AW_OPEN;
        sl->r.park_oi = ~0u;
        sl->r.park_ogen = 0;
        sl->r.park_key = file_key(o->fh.fsid, o->fh.ino);
        sl->r.park_deadline = dl;
        return SMB2_PARK;
    }
    o->doc = 1;
    o->dpend = 1;
    o_sum(o);
    o->docpk_set = pkey_of(o) != NULL;
    if (o->docpk_set) kmemcpy(o->docpk, pkey_of(o), 16);
    return si_ok(sl);
}

/* ---- セキュリティ記述子を置く(段階 9、D7。中身は sd_*)---- */
static int ssec_after_attr(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const vfs_attr_t at = sl->r.op.attr;
    sl->r.sd_kind = 0;
    sl->r.sd_si = (uint32_t)sl->r.d;
    sl->r.secd_len = (uint32_t)sl->r.c;
    const open_t *const o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    sl->r.mk_fh = *file_of(o);
    return sd_begin(sl, &at);
}

static int si_ok(smb_slot_t *sl)
{
    uint8_t *r = smb_rb(sl);
    kst_le16(r, 2);
    smb_set_blen(sl, 2);
    return SMB2_DONE;
}

static int si_done(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    return si_ok(sl);
}

/* FILETIME → FS の時刻(範囲の外は端に寄せる)*/
static uint64_t ns_of(uint64_t f)
{
    if (f > (uint64_t)INT64_MAX) f = (uint64_t)INT64_MAX;
    const int64_t d = (int64_t)f - 116444736000000000ll;
    int64_t sec = d / 10000000ll, r = d % 10000000ll;
    if (r < 0) { sec--; r += 10000000ll; }
    return vfs_time_from_unix(sec, (uint32_t)r * 100u);
}

/* FileAllocationInformation の続き(GETATTR の後): 大きさより小さければそこで切る(mtime も進む)、
 * そうでなければ場所は取らずに ctime だけ進める(smb2.timestamps.modern_write_time_update-2)*/
static int alloc_after_attr(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    const uint64_t size = sl->r.op.attr.size, al = sl->r.a;
    op_reset(sl);
    sl->r.op.fh = o->fh;
    smb2_req_cred(sl, &sl->r.cred);
    if (al < size) {
        sl->r.op.sattr.mask = VFS_SA_SIZE | (o->mtime_fixed ? VFS_SA_KEEP_MTIME : 0u);
        sl->r.op.sattr.size = al;
    }
    return submit(sl, o->fs, VFS_OP_SETATTR, si_done);
}

/* ---- ストリームの名前を変える(FileRenameInformation の ":新しい名前[:$DATA]")----
 * 同じファイルのストリームのディレクトリの中で RENAME する。行き先が在れば、ReplaceIfExists が無ければ OBJECT_NAME_COLLISION、
 * 開かれていれば INVALID_PARAMETER(Samba と同じ。smb2.streams.names)。"::$DATA" へは、元の中身もストリームも空のときだけ
 * (ストリームを消し、開いたものは元のファイルを指すようにする)。"名前:ストリーム" の形は共有の違反(Samba と同じ。rename2)*/
static int st_ren_after_lookup(smb_slot_t *sl);
static int st_ren_done(smb_slot_t *sl);
static int st_def_after_stream(smb_slot_t *sl);
static int st_def_after_base(smb_slot_t *sl);
static int st_def_done(smb_slot_t *sl);

static int st_rename(smb_slot_t *sl, open_t *o, const uint8_t *p16, uint32_t nl, uint32_t replace)
{
    if (smb_utf16_to_utf8(p16, nl, sl->r.name, sizeof(sl->r.name)) < 0) return smb_err(sl, ST_OBJECT_NAME_INVALID);
    if (sl->r.name[0] != ':') {
        const uint32_t pst = path_in(sl, p16, nl);
        if (pst != ST_SUCCESS) return smb_err(sl, pst);
        return smb_err(sl, (sl->r.sname[0] || sl->r.st_data) ? ST_SHARING_VIOLATION : ST_INVALID_PARAMETER);
    }
    sl->r.sname[0] = 0;
    sl->r.st_data = 0;
    const uint32_t pst = st_parse(sl, sl->r.name + 1, (uint32_t)kstrlen(sl->r.name) - 1u);
    if (pst != ST_SUCCESS) return smb_err(sl, pst);
    sl->r.a = replace;
    op_reset(sl);
    smb2_req_cred(sl, &sl->r.cred);
    if (sl->r.st_data) {
        O_FH_EACH(c, &o->fh)   /* fh の鎖(段階 10、PLAN.md 7.1 の区切り D)*/
            if (s_open[c - 1u].in_use && &s_open[c - 1u] != o && fh_eq(&s_open[c - 1u].fh, &o->fh)) return smb_err(sl, ST_SHARING_VIOLATION);
        sl->r.op.fh = o->fh;
        return submit(sl, o->fs, VFS_OP_GETATTR, st_def_after_stream);
    }
    sl->r.op.fh = o->sdir;
    sl->r.op.name = sl->r.sname;
    return submit(sl, o->fs, VFS_OP_LOOKUP, st_ren_after_lookup);
}

static int st_ren_after_lookup(smb_slot_t *sl)
{
    open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    const int st = sl->r.op.status;
    if (st == VFS_OK) {
        if (fh_eq(&sl->r.op.out_fh, &o->fh)) return si_ok(sl);   /* 同じストリーム */
        if (!(sl->r.a & 0xFFu)) return smb_err(sl, ST_OBJECT_NAME_COLLISION);
        O_FH_EACH(c, &sl->r.op.out_fh)   /* fh の鎖(段階 10、PLAN.md 7.1 の区切り D)*/
            if (s_open[c - 1u].in_use && fh_eq(&s_open[c - 1u].fh, &sl->r.op.out_fh)) return smb_err(sl, ST_INVALID_PARAMETER);
    } else if (st != VFS_ENOENT) return smb_err(sl, st_of(st));
    op_reset(sl);
    sl->r.op.fh = o->sdir;
    sl->r.op.name = o->sname;
    op_only(&sl->r.op, &o->fh);
    sl->r.op.fh2 = o->sdir;
    sl->r.op.name2 = sl->r.sname;
    smb2_req_cred(sl, &sl->r.cred);
    sl->r.cred.uid = sl->r.cred.gid = 0;   /* 名前を変えることは元のファイルの権限で認められている */
    return submit(sl, o->fs, VFS_OP_RENAME, st_ren_done);
}

static int st_ren_done(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const open_t *const o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    const vfs_fh_t fh = o->fh;
    /* 同じストリームを開いているもの全部(ストリームは名前を 1 つしか持たない。U16)*/
    O_FH_EACH(c, &fh) {
        open_t *x = &s_open[c - 1u];
        if (x->in_use && x->is_stream && fh_eq(&x->fh, &fh)) kstrlcpy(x->sname, sl->r.sname, sizeof(x->sname));
    }
    return si_ok(sl);
}

static int st_def_after_stream(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    if (sl->r.op.attr.size != 0) return smb_err(sl, ST_NOT_SUPPORTED);   /* 中身を元のファイルへ移すことはしない */
    const open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    op_reset(sl);
    sl->r.op.fh = o->base;
    smb2_req_cred(sl, &sl->r.cred);
    return submit(sl, o->fs, VFS_OP_GETATTR, st_def_after_base);
}

static int st_def_after_base(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    if (sl->r.op.attr.type == VFS_DIR) return smb_err(sl, ST_INVALID_PARAMETER);
    if (sl->r.op.attr.size != 0) return smb_err(sl, (sl->r.a & 0xFFu) ? ST_INVALID_PARAMETER : ST_OBJECT_NAME_COLLISION);
    const open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    op_reset(sl);
    sl->r.op.fh = o->sdir;
    kstrlcpy((char *)sl->scratch, o->sname, NAME_MAX_ + 1u);
    sl->r.op.name = (const char *)sl->scratch;
    op_only(&sl->r.op, &o->fh);
    smb2_req_cred(sl, &sl->r.cred);
    sl->r.cred.uid = sl->r.cred.gid = 0;
    return submit(sl, o->fs, VFS_OP_REMOVE, st_def_done);
}

static int st_def_done(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    /* 空のストリームを消し、開いたものは元のファイル(既定のストリーム)を指す */
    o->fh = o->base;
    o->is_stream = 0;
    o_link_file(o);      /* fh が変わり base の鎖から抜ける: 掛け直す(段階 10、PLAN.md 7.1 の区切り D)*/
    o->doc = o->bdoc;    /* 元のファイルを消す役を受けていれば、そのまま元のファイルの delete-on-close になる */
    o->dpend = o->bdoc;
    o->bdoc = 0;
    o_sum(o);
    o->sname[0] = 0;
    return si_ok(sl);
}

/* ディレクトリ dir が DELETE で(o のほかに)開かれているか。dir のロックに持ち替える(戻さない)*/
static int dir_del_open(const vfs_fh_t *dir, const open_t *o)
{
    fl_to(dir);
    O_FH_EACH(c, dir) {   /* fh の鎖(段階 10、PLAN.md 7.1 の区切り D)*/
        const open_t *x = &s_open[c - 1u];
        if (x->in_use && x != o && fh_eq(&x->fh, dir) && (x->access & A_DELETE)) return 1;
    }
    return 0;
}

static int do_set_info(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    if (smb_qblen(sl) < 32u || kld_le16(b) != 33u) return smb_err(sl, ST_INVALID_PARAMETER);
    open_t *o = open_get(sl, b + 16);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
    if (sl->r.chseq_stale) return smb_err(sl, ST_FILE_NOT_AVAILABLE);
    const uint32_t it = b[2], cls = b[3], bl = kld_le32(b + 4), bo = kld_le16(b + 8);
    if (bl && !smb_in_range(sl, bo, bl)) return smb_err(sl, ST_INVALID_PARAMETER);
    const uint8_t *p = smb_qh(sl) + bo;
    if (it == IT_SECURITY) {
        /* 持ち主 / グループは WRITE_OWNER、DACL は WRITE_DAC が要る。SACL は持たない(受け流す)*/
        const uint32_t si = kld_le32(b + 12) & 7u;
        if ((si & 3u) && !(o->access & 0x80000u)) return smb_err(sl, ST_ACCESS_DENIED);
        if ((si & 4u) && !(o->access & 0x40000u)) return smb_err(sl, ST_ACCESS_DENIED);
        if (si == 0) return si_ok(sl);
        if (bl > 32768u) return smb_err(sl, ST_INVALID_PARAMETER);
        kmemcpy(sl->scratch, p, bl);
        sl->r.c = bl;
        sl->r.d = si;
        op_reset(sl);
        sl->r.op.fh = *file_of(o);   /* ストリームは元のファイルのもの */
        smb2_req_cred(sl, &sl->r.cred);
        return submit(sl, o->fs, VFS_OP_GETATTR, ssec_after_attr);
    }
    if (it != IT_FILE) return smb_err(sl, ST_INVALID_INFO_CLASS);
    op_reset(sl);
    sl->r.op.fh = o->fh;
    smb2_req_cred(sl, &sl->r.cred);
    switch (cls) {
    case 4: {                                                                                     /* FileBasicInformation */
        if (bl < 36u) return smb_err(sl, ST_INFO_LENGTH_MISMATCH);
        sl->r.op.fh = *file_of(o);   /* ストリームからは元のファイルの時刻・属性を変える(smb2.streams.attributes1 / 2)*/
        if (o->is_dir && (kld_le32(p + 32) & FA_TEMPORARY)) return smb_err(sl, ST_INVALID_PARAMETER);   /* create.dosattr_tmp_dir */
        /* 時刻: 0 = 変えない、-1 = 自動の更新を止める、-2 = 再開する(MS-FSA 2.1.5.14.2)。書き込みの時刻を入れたときと -1 は、
         * この開いたものからの後の書き込みで mtime を進めない。変える時刻は 1970 年より前も受ける(FS は 1901〜2486 年)*/
        const uint64_t ct = kld_le64(p), at = kld_le64(p + 8), wt = kld_le64(p + 16);
        vfs_sattr_t *s = &sl->r.op.sattr;
        if (ct != 0 && ct < ~0ull - 1u) { s->mask |= VFS_SA_BTIME; s->btime_ns = ns_of(ct); }
        if (at != 0 && at < ~0ull - 1u) { s->mask |= VFS_SA_ATIME; s->atime_ns = ns_of(at); }
        if (wt != 0 && wt < ~0ull - 1u) { s->mask |= VFS_SA_MTIME; s->mtime_ns = ns_of(wt); o->mtime_fixed = 1; }
        else if (wt == ~0ull) o->mtime_fixed = 1;
        else if (wt == ~0ull - 1u) o->mtime_fixed = 0;
        {
            uint32_t nf = 0;
            if (kld_le64(p) && kld_le64(p) != ~0ull) nf |= NF_CREATION;
            if (at && at != ~0ull) nf |= NF_LAST_ACCESS;
            if (wt && wt != ~0ull) nf |= NF_LAST_WRITE;
            if (bl >= 36u && kld_le32(p + 32)) nf |= NF_ATTRIBUTES;
            if (nf) nt_event(o->fh.fsid, o->path, NA_MODIFIED, nf);
            if (ct | at | wt | kld_le64(p + 24) | kld_le32(p + 32)) dl_break_parent(o, pkey_of(o));   /* dirlease.set*time / setdos */
        }
        /* 属性(0 は「変えない」)は全部を置き換える。ARCHIVE は足さない(NORMAL だけなら何も無い)*/
        const uint32_t fa = kld_le32(p + 32);
        if (fa != 0) {
            s->mask |= VFS_SA_DOSATTR;
            s->dosattr = dos_new(fa, o->is_dir || o->bdir, 0);
        }
        if (s->mask == 0) return si_ok(sl);
        return submit(sl, o->fs, VFS_OP_SETATTR, si_done);
    }
    case 20:                                                                                      /* FileEndOfFileInformation */
        if (bl < 8u) return smb_err(sl, ST_INFO_LENGTH_MISMATCH);
        if (o->is_dir) return smb_err(sl, ST_INVALID_PARAMETER);
        ol_write_break(o);
        nt_event(o->fh.fsid, o->path, NA_MODIFIED, NF_SIZE);
        dl_break_parent(o, pkey_of(o));   /* dirlease.seteof */
        /* 大きさが同じでも書き込みの時刻を進める(smb2.timestamps.delayed-write-vs-seteof)*/
        sl->r.op.sattr.mask = VFS_SA_SIZE | (o->mtime_fixed ? VFS_SA_KEEP_MTIME : VFS_SA_MTIME_NOW);
        sl->r.op.sattr.size = kld_le64(p);
        return submit(sl, o->fs, VFS_OP_SETATTR, si_done);
    case 19:                                                                                      /* FileAllocationInformation */
        if (bl < 8u) return smb_err(sl, ST_INFO_LENGTH_MISMATCH);
        if (o->is_dir) return si_ok(sl);
        ol_write_break(o);   /* 大きさを変えうる: ほかの R を落とす(oplock.batch12)*/
        dl_break_parent(o, pkey_of(o));
        /* 先に場所を取ることはしない。大きさより小さければ切る(大きさを見てから)*/
        sl->r.a = kld_le64(p);
        return submit(sl, o->fs, VFS_OP_GETATTR, alloc_after_attr);
    case 13: case 64: {                                                                           /* FileDisposition(Ex)Information */
        if (bl < (cls == 13 ? 1u : 4u)) return smb_err(sl, ST_INFO_LENGTH_MISMATCH);
        const int del = cls == 13 ? (p[0] != 0) : (kld_le32(p) & 1u) != 0;
        if (o->root) return smb_err(sl, ST_CANNOT_DELETE);
        if (del && !(o->access & A_DELETE)) return smb_err(sl, ST_ACCESS_DENIED);   /* DELETE で開いていない */
        if (del && !o->is_dir) {   /* 読み取り専用は消せない: mode を見てから印を付ける */
            op_reset(sl);
            sl->r.op.fh = o->fh;
            return submit(sl, o->fs, VFS_OP_GETATTR, disp_after_attr);
        }
        if (!del) { o->doc = 0; o->dpend = 0; o_sum(o); o->docpk_set = 0; return si_ok(sl); }
        /* ディレクトリは空でなければ断る(DIRECTORY_NOT_EMPTY)。"." と ".." の後ろを 1 つ読む */
        sl->r.op.off = 2;
        sl->r.op.len = 512;
        sl->r.op.buf = sl->scratch;
        return submit(sl, o->fs, VFS_OP_READDIR, disp_after_readdir);
    }
    case 11: {                                                                                    /* FileLinkInformation */
        if (bl < 20u) return smb_err(sl, ST_INFO_LENGTH_MISMATCH);
        const uint32_t nl = kld_le32(p + 16);
        if (nl == 0 || 20u + nl > bl) return smb_err(sl, ST_INVALID_PARAMETER);
        if (o->is_dir) return smb_err(sl, ST_FILE_IS_A_DIRECTORY);
        if (o->is_stream) return smb_err(sl, ST_INVALID_PARAMETER);   /* ストリームにはハードリンクを作れない */
        const uint32_t pst = path_in(sl, p + 20, nl);
        if (pst != ST_SUCCESS) return smb_err(sl, pst);
        if (sl->r.name[0] == 0) return smb_err(sl, ST_OBJECT_NAME_INVALID);
        if (sl->r.sname[0] || sl->r.st_data) return smb_err(sl, ST_INVALID_PARAMETER);
        sl->r.a = p[0] | 0x100u;   /* ReplaceIfExists | リンク */
        sl->r.c = 0;
        vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
        (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
        op_reset(sl);
        sl->r.op.fh = root;
        return rename_walk(sl);
    }
    case 10: {                                                                                    /* FileRenameInformation */
        if (bl < 20u) return smb_err(sl, ST_INFO_LENGTH_MISMATCH);
        const uint32_t nl = kld_le32(p + 16);
        if (nl == 0 || 20u + nl > bl) return smb_err(sl, ST_INVALID_PARAMETER);
        if (o->root) return smb_err(sl, ST_ACCESS_DENIED);
        /* ストリーム(元のファイルの開いたものも直す)とディレクトリ(下を開いているもの全部を見る)は、独占の中で */
        if ((o->is_stream || o->is_dir) && !vsec_excl()) return smb_want(sl, VSEC_EXCL);
        if (o->is_stream) return st_rename(sl, o, p + 20, nl, p[0]);
        /* ストリームが開かれているファイルの名前は変えられない(smb2.streams.basefile-rename-with-open-stream)*/
        if (st_open_on(&o->fh)) return smb_err(sl, ST_ACCESS_DENIED);
        /* 親のディレクトリが DELETE で開かれていれば共有の違反(ブレークもしない。oplock.batch19 / exclusive6)*/
        if (dir_del_open(&(vfs_fh_t){ o->parent.fsid, o->parent.ino, o->parent.gen }, o)) return smb_err(sl, ST_SHARING_VIOLATION);
        o = open_of(sl);   /* 親のロックに持ち替えたので、戻す */
        if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
        if (o->is_dir) {
            /* ディレクトリの名前を変える: 中で開かれているものがあれば、H のリースなら H を落として(閉じてもらえるように)
             * 応答を待ち、H の無い開きがあれば断る(lease.rename_dir_openfile)*/
            /* 下を開いているものは、使っている番号を小さい順に、祖先の段のハッシュの影でふるってから文字列で照らす
             * (under_hit。前と同じ順・同じ条件。段階 10、PLAN.md 7.1 の区切り D)*/
            under_t u;
            under_init(&u, o);
            /* ブレークを待つものは 1 回に REN_BRK 個まで(U17)。その応答で起こされて、続きを照らす。全部に一度に送ると、
             * 数千個で 1 step が ms になり、知らせの表(SMB_NOTICES)もあふれる */
            unsigned wait = 0, gone = 0;
            int busy = 0;
            uint64_t dl = 0, key = 0;
            for (unsigned w = 0; w < SMB_OPENS / 64u && !busy; w++) for (uint64_t m = under_mask(&u, w); m && wait < REN_BRK && (gone < REN_BRK || !sl->r.can_park); m &= m - 1u) {
                const unsigned i = w * 64u + (unsigned)__builtin_ctzll(m);
                if (!under_hit(&u, o, i)) continue;
                const open_t *x = &s_open[i];
                holder_t *h = hold_of(x);
                if (h == NULL || !(h->state & LS_H)) { busy = 1; break; }
                uint64_t d1;
                if (ol_h_break_fh(&x->fh, NULL, &d1)) {
                    wait++;
                    if (dl == 0 || d1 < dl) { dl = d1; key = file_key(x->fh.fsid, x->fh.ino); }
                } else {
                    gone++;   /* 切れた durable を閉じた */
                }
            }
            if (busy) return smb_err(sl, ST_ACCESS_DENIED);
            if (wait == 0 && gone >= REN_BRK && sl->r.can_park) { dl = osal_wallclock_ns(); key = 0; wait = 1; }   /* 次の step で続ける */
            if (wait && sl->r.can_park) {
                sl->r.park_kind = AW_OPEN;
                sl->r.park_quiet = 1;   /* 名前の変更は中間応答を送らない(Windows と同じ。compound_async.rename_*)*/
                sl->r.park_oi = ~0u;
                sl->r.park_ogen = 0;
                sl->r.park_key = key;
                sl->r.park_deadline = dl;
                return SMB2_PARK;
            }
            for (unsigned w = 0; w < SMB_OPENS / 64u; w++) for (uint64_t m = under_mask(&u, w); m; m &= m - 1u)
                if (under_hit(&u, o, w * 64u + (unsigned)__builtin_ctzll(m))) return smb_err(sl, ST_ACCESS_DENIED);
        }
        {
            /* ほかの持ち主の H を落とし、応答を待つ(lease.rename_wait)*/
            uint64_t dl;
            if (!o->is_dir && ol_h_break(o, &dl) && sl->r.can_park) {
                sl->r.park_kind = AW_OPEN;
                sl->r.park_quiet = 1;   /* 名前の変更は中間応答を送らない(Windows と同じ。compound_async.rename_*)*/
                sl->r.park_oi = ~0u;
                sl->r.park_ogen = 0;
                sl->r.park_key = file_key(o->fh.fsid, o->fh.ino);
                sl->r.park_deadline = dl;
                return SMB2_PARK;
            }
        }
        const uint32_t pst = path_in(sl, p + 20, nl);
        if (pst != ST_SUCCESS) return smb_err(sl, pst);
        if (sl->r.name[0] == 0) return smb_err(sl, ST_OBJECT_NAME_INVALID);
        if (sl->r.sname[0] || sl->r.st_data) return smb_err(sl, ST_INVALID_PARAMETER);   /* ファイルをストリームにはしない */
        sl->r.a = p[0];          /* ReplaceIfExists */
        sl->r.c = 0;
        vfs_fs_t fs; vfs_fh_t root; int ipc; uint64_t vid;
        (void)smb2_req_share(sl, &fs, &root, &ipc, &vid);
        op_reset(sl);
        sl->r.op.fh = root;
        s_st.renames++;
        return rename_walk(sl);
    }
    case 14:                                                                                      /* FilePositionInformation */
        if (bl < 8u) return smb_err(sl, ST_INFO_LENGTH_MISMATCH);
        o->pos = kld_le64(p);
        return si_ok(sl);
    case 16:                                                                                      /* FileModeInformation */
        return si_ok(sl);
    default:
        return smb_err(sl, ST_INVALID_INFO_CLASS);
    }
}

static int disp_after_readdir(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    if (sl->r.op.count > 0) return smb_err(sl, ST_DIRECTORY_NOT_EMPTY);
    open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    o->doc = 1;
    o->dpend = 1;
    o_sum(o);
    o->docpk_set = pkey_of(o) != NULL;
    if (o->docpk_set) kmemcpy(o->docpk, pkey_of(o), 16);
    return si_ok(sl);
}

/* 行き先のディレクトリまでたどる(最後の部分の手前まで)*/
static int rename_walk(smb_slot_t *sl)
{
    open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    const vfs_fs_t fs = o->fs;
    if (is_last(sl)) {
        /* 行き先のディレクトリが決まった: 置き換えを許さないなら、在るかを先に見る */
        char leaf[NAME_MAX_ + 1u];
        leaf_of(sl, leaf);
        const vfs_fh_t dir = sl->r.op.fh;
        if (!(sl->r.a & 0x100u) && (dir.ino != o->parent.ino || dir.fsid != o->parent.fsid)) {
            /* 名前を変える行き先のディレクトリがほかで DELETE で開かれていれば共有の違反。そのディレクトリのリースが H を
             * 持っていれば H を落として(閉じてもらえるように)応答を待ってから照らす(dirlease.rename_dst_parent)*/
            if (dir_del_open(&dir, o)) {   /* ここから dir のロックを持つ(o には触らない)*/
                uint64_t dl;
                if (ol_h_break_fh(&dir, NULL, &dl) && sl->r.can_park) {
                    sl->r.park_kind = AW_OPEN;
                    sl->r.park_quiet = 1;   /* 名前の変更は中間応答を送らない(Windows と同じ。compound_async.rename_*)*/
                    sl->r.park_oi = ~0u;
                    sl->r.park_ogen = 0;
                    sl->r.park_key = file_key(dir.fsid, dir.ino);
                    sl->r.park_deadline = dl;
                    return SMB2_PARK;
                }
                return smb_err(sl, ST_SHARING_VIOLATION);
            }
        }
        sl->r.d = 0;
        kstrlcpy((char *)sl->scratch + 512, leaf, NAME_MAX_ + 1u);
        op_reset(sl);
        sl->r.op.fh = dir;
        sl->r.op.name = (const char *)sl->scratch + 512;
        return submit(sl, fs, VFS_OP_LOOKUP, rename_after_check);
    }
    const vfs_fh_t dir = sl->r.op.fh;
    uint32_t nx;
    const uint32_t l = comp_at(sl->r.name, (uint32_t)sl->r.c, &nx);
    kmemcpy(sl->scratch, sl->r.name + sl->r.c, l);
    sl->scratch[l] = 0;
    op_reset(sl);
    sl->r.op.fh = dir;
    sl->r.op.name = (const char *)sl->scratch;
    return submit(sl, fs, VFS_OP_LOOKUP, rename_after_lookup);
}

static int rename_after_lookup(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK || sl->r.op.attr.type != VFS_DIR) return smb_err(sl, ST_OBJECT_PATH_NOT_FOUND);
    const vfs_fh_t next = sl->r.op.out_fh;
    uint32_t nx;
    (void)comp_at(sl->r.name, (uint32_t)sl->r.c, &nx);
    sl->r.c = nx;
    sl->r.op.fh = next;
    return rename_walk(sl);
}

static int rename_after_check(smb_slot_t *sl)
{
    open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    const int exists = sl->r.op.status == VFS_OK;
    if (sl->r.op.status != VFS_OK && sl->r.op.status != VFS_ENOENT) return smb_err(sl, st_of(sl->r.op.status));
    if (exists) {
        /* 同じものへの名前の変え(大小文字だけ違う、など)は許す */
        const int same = sl->r.op.out_fh.ino == o->fh.ino;
        const int link = (sl->r.a & 0x100u) != 0;
        if ((!same || link) && !(sl->r.a & 0xFFu)) return smb_err(sl, ST_OBJECT_NAME_COLLISION);
        if (same && link) return si_ok(sl);   /* 同じものへのリンクを置き換える: 何もしない */
        if (!same && sl->r.op.attr.type == VFS_DIR) return smb_err(sl, ST_ACCESS_DENIED);
        if (!same) {
            /* 置き換える先が開かれていれば、その H を落として(閉じてもらえるように)応答を待ち、まだ開かれていれば断る
             * (Windows と同じ。lease.v2_rename_target_overwrite)*/
            uint64_t dl;
            fl_to(&sl->r.op.out_fh);
            if (ol_h_break_fh(&sl->r.op.out_fh, NULL, &dl) && sl->r.can_park) {
                sl->r.park_kind = AW_OPEN;
                sl->r.park_quiet = 1;   /* 名前の変更は中間応答を送らない(Windows と同じ。compound_async.rename_*)*/
                sl->r.park_oi = ~0u;
                sl->r.park_ogen = 0;
                sl->r.park_key = file_key(sl->r.op.out_fh.fsid, sl->r.op.out_fh.ino);
                sl->r.park_deadline = dl;
                return SMB2_PARK;
            }
            O_FH_EACH(c, &sl->r.op.out_fh) {   /* fh の鎖(段階 10、PLAN.md 7.1 の区切り D)*/
                const open_t *x = &s_open[c - 1u];
                if (x->in_use && x->fh.ino == sl->r.op.out_fh.ino && x->fh.fsid == sl->r.op.out_fh.fsid) return smb_err(sl, ST_ACCESS_DENIED);
            }
            o = open_of(sl);   /* 置き換える先のロックに持ち替えたので、戻す */
            if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
        }
    }
    const vfs_fh_t dir = sl->r.op.fh;
    if (sl->r.a & 0x100u) {
        /* ハードリンク: 置き換えるなら先に消す */
        if (!exists) return link_submit(sl, &dir);
        op_reset(sl);
        sl->r.op.fh = dir;
        sl->r.op.name = (const char *)sl->scratch + 512;
        smb2_req_cred(sl, &sl->r.cred);
        return submit(sl, o->fs, VFS_OP_REMOVE, link_after_remove);
    }
    op_reset(sl);
    sl->r.op.fh = o->parent;
    kstrlcpy((char *)sl->scratch, o->leaf, NAME_MAX_ + 1u);
    sl->r.op.name = (const char *)sl->scratch;
    op_only(&sl->r.op, &o->fh);
    sl->r.op.fh2 = dir;
    sl->r.op.name2 = (const char *)sl->scratch + 512;
    smb2_req_cred(sl, &sl->r.cred);
    return submit(sl, o->fs, VFS_OP_RENAME, rename_done);
}

/* 名前を変えた後: 同じファイルを同じ名前(親 op.fh と、scratch の元の名前)で開いているもの全部の名前を直す。消す役は最後に閉じる
 * ものへ渡るので、直さないと古い名前で消しにいく(U16)。別の名前(ハードリンク)で開いたものはそのまま */
static void rename_opens(smb_slot_t *sl, const open_t *o, int same_dir)
{
    const vfs_fh_t fh = o->fh, od = sl->r.op.fh, nd = sl->r.op.fh2;
    const char *const on = (const char *)sl->scratch, *const nn = (const char *)sl->scratch + 512;
    const uint32_t gen = o->share_gen;
    const int cf = vfs_casefold(o->fs);
    O_FH_EACH(c, &fh) {
        open_t *x = &s_open[c - 1u];
        if (!x->in_use || x->is_stream || !fh_eq(&x->fh, &fh)) continue;
        if (x != o && (!fh_eq(&x->parent, &od) || !(kstrcmp(x->leaf, on) == 0 || (cf && ascii_ieq_(x->leaf, on))))) continue;
        /* path は共有の根からの名前。根の違う共有(段階 17.2)で開いたものは、同じディレクトリの中なら最後の部分だけ替える */
        if (x->share_gen == gen) kstrlcpy(x->path, sl->r.name, sizeof(x->path));
        else if (same_dir) {
            const uint32_t pl = (uint32_t)(kstrlen(x->path) - kstrlen(x->leaf));
            kstrlcpy(x->path + pl, nn, sizeof(x->path) - pl);
        }
        x->parent = nd;
        kstrlcpy(x->leaf, nn, sizeof(x->leaf));
        o_set_path(x);   /* path が変わった: パスのハッシュと見張りの桶を掛け直す(段階 10、PLAN.md 7.1 の区切り D)*/
        if (s_o_w[oix(x)]) nt_rekey(s_o_w[oix(x)] - 1u);
        if (x != o) s_st.ren_others++;
    }
}

static int rename_done(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    open_t *o = open_of(sl);
    if (o == NULL) return si_ok(sl);   /* 待つ間に閉じられた。変更は済んでいる */
    int same_dir;
    {
        /* 同じディレクトリの中なら RENAMED_OLD / NEW、違えば REMOVED と ADDED を知らせる */
        const uint32_t ol = (uint32_t)kstrlen(o->path) - (uint32_t)kstrlen(o->leaf);
        const uint32_t nl = (uint32_t)kstrlen(sl->r.name) - (uint32_t)kstrlen((const char *)sl->scratch + 512);
        same_dir = ol == nl && kmemcmp(o->path, sl->r.name, ol) == 0;
        nt_name(o, o->path, same_dir ? NA_OLD : NA_REMOVED);
        nt_name(o, sl->r.name, same_dir ? NA_NEW : NA_ADDED);
    }
    /* 親のディレクトリのリース: 元と行き先(違えば)を、ParentLeaseKey の同じものを除いてブレーク(dirlease.rename)*/
    dl_break(&o->parent, pkey_of(o));
    if (o->parent.ino != sl->r.op.fh2.ino || o->parent.fsid != sl->r.op.fh2.fsid) dl_break(&sl->r.op.fh2, pkey_of(o));
    rename_opens(sl, o, same_dir);
    return si_ok(sl);
}

/* ---- ハードリンク(FileLinkInformation)。行き先は名前の変更と同じ道でたどる(r.a の 0x100 = リンク)---- */
static int link_submit(smb_slot_t *sl, const vfs_fh_t *dir)
{
    const open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    const vfs_fh_t d = *dir;
    op_reset(sl);
    sl->r.op.fh = o->fh;
    sl->r.op.fh2 = d;
    sl->r.op.name = (const char *)sl->scratch + 512;
    smb2_req_cred(sl, &sl->r.cred);
    return submit(sl, o->fs, VFS_OP_LINK, link_done);
}

static int link_after_remove(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const vfs_fh_t dir = sl->r.op.fh;
    return link_submit(sl, &dir);
}

static int link_done(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    open_t *o = open_of(sl);
    if (o == NULL) return si_ok(sl);   /* 待つ間に閉じられた。変更は済んでいる */
    nt_name(o, sl->r.name, NA_ADDED);
    /* 行き先のディレクトリのリースを、ParentLeaseKey の同じものを除いてブレーク(元のディレクトリは変わらない。dirlease.hardlink)*/
    dl_break(&sl->r.op.fh2, pkey_of(o));
    return si_ok(sl);
}

/* ================================================================
 * QUERY_DIRECTORY
 *   r.a = 情報の種類 | Flags << 8、r.b = 出せる量、r.c = 書いた量、r.d = 前の項目の位置(NextEntryOffset を入れる)
 * ================================================================ */
static int qd_after_readdir(smb_slot_t *sl);

static char lower_(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

/* '*' と '?'(と DOS の '<' '>' '"' はそれぞれ '*' '?' '.' として)。大小文字は区別しない(ASCII)*/
static int wild(const char *p, const char *s)
{
    if (*p == 0) return *s == 0;
    if (*p == '*' || *p == '<') {
        for (const char *t = s;; t++) {
            if (wild(p + 1, t)) return 1;
            if (*t == 0) return 0;
        }
    }
    if (*s == 0) return (*p == '>' || *p == '"') && wild(p + 1, s);
    if (*p == '?' || *p == '>') return wild(p + 1, s + 1);
    if (*p == '"') return *s == '.' && wild(p + 1, s + 1);
    return lower_(*p) == lower_(*s) && wild(p + 1, s + 1);
}

/* 項目の固定部分の大きさ(名前の位置)。0 = 知らない種類 */
static uint32_t qd_fixed(uint32_t cls)
{
    switch (cls) {
    case 1: return 64u;    /* FileDirectoryInformation */
    case 2: return 68u;    /* FileFullDirectoryInformation */
    case 3: return 94u;    /* FileBothDirectoryInformation */
    case 12: return 12u;   /* FileNamesInformation */
    case 37: return 104u;  /* FileIdBothDirectoryInformation */
    case 38: return 80u;   /* FileIdFullDirectoryInformation */
    default: return 0;
    }
}

#define QD_BUF (sizeof(((smb_slot_t *)0)->scratch) - 512u)   /* READDIR の置き場。後ろの 512 バイトは型 */
_Static_assert(NAME_MAX_ + 1u <= 512u, "型は 512 バイトに入る");
static char *qd_pat(smb_slot_t *sl) { return (char *)sl->scratch + QD_BUF; }

static int do_query_directory(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    if (smb_qblen(sl) < 32u || kld_le16(b) != 33u) return smb_err(sl, ST_INVALID_PARAMETER);
    open_t *o = open_get(sl, b + 8);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
    if (!o->is_dir) return smb_err(sl, ST_INVALID_PARAMETER);
    const uint32_t cls = b[2], fl = b[3], no = kld_le16(b + 24), nl = kld_le16(b + 26);
    uint32_t cap = kld_le32(b + 28);
    if (qd_fixed(cls) == 0) return smb_err(sl, ST_INVALID_INFO_CLASS);
    if (cap > SMB_IO_MAX) cap = SMB_IO_MAX;
    if (nl && !smb_in_range(sl, no, nl)) return smb_err(sl, ST_INVALID_PARAMETER);
    char pat[NAME_MAX_ + 1u];
    if (nl == 0) kstrlcpy(pat, "*", sizeof(pat));
    else if (smb_utf16_to_utf8(smb_qh(sl) + no, nl, pat, sizeof(pat)) < 0) return smb_err(sl, ST_OBJECT_NAME_INVALID);
    if ((fl & (QD_RESTART | QD_REOPEN)) || !o->dir_started || kstrcmp(pat, o->pattern) != 0) {
        o->dir_cookie = 0;
        o->dir_eof = 0;
        o->dir_any = 0;
        o->dir_started = 1;
        kstrlcpy(o->pattern, pat, sizeof(o->pattern));
    }
    if (o->dir_eof) return smb_err(sl, o->dir_any ? ST_NO_MORE_FILES : ST_NO_SUCH_FILE);
    /* 型と、これまでに返したかは枠へ写す: FS の答えを待つ間に閉じられても、受けた順に処理したのと同じに答える */
    kstrlcpy(qd_pat(sl), pat, NAME_MAX_ + 1u);
    sl->r.cc_size = o->dir_any;
    sl->r.a = cls | (fl << 8);
    sl->r.b = cap;
    sl->r.c = 0;
    sl->r.d = ~0ull;
    op_reset(sl);
    sl->r.op.fh = o->fh;
    sl->r.op.off = o->dir_cookie;
    sl->r.op.len = QD_BUF;
    sl->r.op.buf = sl->scratch;
    sl->r.op.flags = VFS_RDF_PLUS;
    smb2_req_cred(sl, &sl->r.cred);
    return submit(sl, o->fs, VFS_OP_READDIR, qd_after_readdir);
}

static int qd_finish(smb_slot_t *sl)
{
    const uint32_t n = (uint32_t)sl->r.c;
    if (n == 0) return smb_err(sl, sl->r.cc_size ? ST_NO_MORE_FILES : ST_NO_SUCH_FILE);
    uint8_t *b = smb_rb(sl);
    kst_le16(b, 9);
    kst_le16(b + 2, (uint16_t)(SMB_HDR + 8u));
    kst_le32(b + 4, n);
    smb_set_blen(sl, 8u + n);
    return SMB2_DONE;
}

/* 読んだ位置を開いたものへ書き戻す。待つ間に閉じられていれば、書き戻すものが無いだけ */
static void qd_back(smb_slot_t *sl, uint64_t cookie, int eof)
{
    open_t *const o = open_of(sl);
    if (o == NULL) return;
    o->dir_cookie = cookie;
    if (eof) o->dir_eof = 1;
    if (sl->r.c) o->dir_any = 1;
}

static int qd_after_readdir(smb_slot_t *sl)
{
    /* 項目を並べる間(数十 us になる)はロックを持たない。読んだ位置は終わってから書き戻す */
    const vfs_fh_t fh = sl->r.op.fh;
    uint64_t cookie = sl->r.op.off;
    const char *const pattern = qd_pat(sl);
    vfs_op_t *op = &sl->r.op;
    if (op->status != VFS_OK) {
        if (sl->r.c == 0) return smb_err(sl, st_of(op->status));
        qd_back(sl, cookie, 0);
        return qd_finish(sl);
    }
    const uint32_t cls = (uint32_t)sl->r.a & 0xFFu, fl = (uint32_t)(sl->r.a >> 8);
    const uint32_t fixed = qd_fixed(cls), cap = (uint32_t)sl->r.b;
    uint8_t *out = smb_rb(sl) + 8;
    const uint8_t *p = sl->scratch;
    int full = 0;
    vfs_fs_t sfs; vfs_fh_t root; int ipc; uint64_t vid;
    (void)smb2_req_share(sl, &sfs, &root, &ipc, &vid);
    const int at_root = fh_eq(&fh, &root);
    for (uint64_t i = 0; i < op->count; i++) {
        const vfs_direntp_t *e = (const vfs_direntp_t *)(const void *)p;
        p += VFS_DIRENTP_SIZE(e->namelen);
        const int up = at_root && e->namelen == 2 && e->name[0] == '.' && e->name[1] == '.';   /* 共有の根の "..": 根自身を見せる */
        char s83[16];
        const int mangled = name83(e->name, s83);
        if (!e->has_attr || !(wild(pattern, e->name) || (mangled && wild(pattern, s83)))) { cookie = e->cookie; continue; }
        uint8_t nm[NAME_MAX_ * 4u];
        const int l16 = smb_utf8_to_utf16(e->name, nm, sizeof(nm));
        if (l16 < 0) { cookie = e->cookie; continue; }
        const uint32_t at = (uint32_t)sl->r.c;
        const uint32_t start = (sl->r.d == ~0ull) ? 0u : (at + 7u) & ~7u;
        const uint32_t need = fixed + (uint32_t)l16;
        if (start + need > cap) { full = 1; break; }
        if (start > at) kmemset(out + at, 0, start - at);
        uint8_t *q = out + start;
        kmemset(q, 0, fixed);
        const vfs_attr_t *a = up ? &op->dir_attr : &e->attr;
        const uint64_t ino = up ? root.ino : e->ino;
        const int dir = a->type == VFS_DIR;
        kst_le32(q + 4, 0);                                       /* FileIndex */
        if (cls == 12) {
            kst_le32(q + 8, (uint32_t)l16);
        } else {
            kst_le64(q + 8, ft(a->btime_ns));
            kst_le64(q + 16, ft(a->atime_ns));
            kst_le64(q + 24, ft(a->mtime_ns));
            kst_le64(q + 32, ft(a->ctime_ns));
            kst_le64(q + 40, dir ? 0 : a->size);
            kst_le64(q + 48, dir ? 0 : a->used);
            kst_le32(q + 56, attrs_of(a, e->name));
            kst_le32(q + 60, (uint32_t)l16);
            if (cls == 37) kst_le64(q + 96, ino);
            if (cls == 38) kst_le64(q + 72, ino);
            if ((cls == 3 || cls == 37) && mangled) {
                /* ShortNameLength(68)・ShortName(70 から 24 バイト)。8.3 に収まる名前は空 */
                const uint32_t sl16 = put_name16(q + 70, s83, 24u);
                q[68] = (uint8_t)sl16;
                sn_remember(&fh, s83, e->name);
            }
        }
        kmemcpy(q + fixed, nm, (uint32_t)l16);
        if (sl->r.d != ~0ull) kst_le32(out + sl->r.d, start - (uint32_t)sl->r.d);
        sl->r.d = start;
        sl->r.c = start + need;
        cookie = e->cookie;
        s_st.dir_entries++;
        if (fl & QD_SINGLE) { full = 1; break; }
    }
    const int done = full || op->eof;
    if (done) { qd_back(sl, cookie, !full); return qd_finish(sl); }
    /* まだ入る: 続きを読む */
    op_reset(sl);
    sl->r.op.fh = fh;
    sl->r.op.off = cookie;
    sl->r.op.len = QD_BUF;
    sl->r.op.buf = sl->scratch;
    sl->r.op.flags = VFS_RDF_PLUS;
    return submit(sl, sd_fs(sl), VFS_OP_READDIR, qd_after_readdir);
}

/* ================================================================
 * IOCTL(FSCTL の最小限)
 * ================================================================ */
#define FSCTL_DFS_GET_REFERRALS             0x00060194u
#define FSCTL_DFS_GET_REFERRALS_EX          0x000601B0u
#define FSCTL_QUERY_NETWORK_INTERFACE_INFO  0x001401FCu
#define FSCTL_VALIDATE_NEGOTIATE_INFO       0x00140204u
#define FSCTL_GET_REPARSE_POINT             0x000900A8u
#define FSCTL_SET_SPARSE                    0x000900C4u
#define FSCTL_CREATE_OR_GET_OBJECT_ID       0x000900C0u

/* ================================================================
 * サーバの中でのコピー(MS-SMB2 2.2.31.1 / 3.3.5.15.6、FSCTL_SRV_REQUEST_RESUME_KEY と FSCTL_SRV_COPYCHUNK(_WRITE))
 *   ResumeKey(24 バイト)= 元の開いたものの FileId(Persistent 8 + Volatile 8)+ 0 が 8。
 *   上限はチャンク 256 個・1 個 1 MiB・合わせて 16 MiB。超えたら INVALID_PARAMETER で上限を答える。
 *   チャンクごとに、元の終わりを超えていれば INVALID_VIEW_SIZE、ロックとぶつかれば FILE_LOCK_CONFLICT で止め、それまでに
 *   書いた量を答える。中身は 64 KiB ずつ READ → WRITE(枠の scratch を通す。FS の操作は非同期)。
 *   状態: r.a = 元の開いたもの(番号 | 世代 << 32)、r.b = いまのチャンク、r.c = チャンクの中の位置、r.d = 書いた合計
 * ================================================================ */
#define CC_MAX_CHUNKS  256u
#define CC_MAX_CHUNK   (1024u * 1024u)
#define CC_MAX_TOTAL   (16u * 1024u * 1024u)
#define FSCTL_SRV_REQUEST_RESUME_KEY  0x00140078u
#define FSCTL_SRV_COPYCHUNK           0x001440F2u
#define FSCTL_SRV_COPYCHUNK_WRITE     0x001480F2u
#define FSCTL_GET_COMPRESSION         0x0009003Cu
#define FSCTL_SET_COMPRESSION         0x0009C040u
#define ST_INVALID_VIEW_SIZE          0xC000001Fu

/* IOCTL の応答(出力 n バイトを体の 48 の後ろへ置いてから呼ぶ)*/
static int ioctl_reply(smb_slot_t *sl, uint32_t code, const uint8_t *fid, uint32_t n, uint32_t st)
{
    uint8_t *r = smb_rb(sl);
    kmemset(r, 0, 48);
    kst_le16(r, 49);
    kst_le32(r + 4, code);
    kmemcpy(r + 8, fid, 16);
    kst_le32(r + 24, SMB_HDR + 48u);
    kst_le32(r + 32, SMB_HDR + 48u);
    kst_le32(r + 36, n);
    if (n == 0) r[48] = 0;
    smb_set_blen(sl, 48u + (n ? n : 1u));
    sl->r.status = st;
    return SMB2_DONE;
}

static int cc_reply(smb_slot_t *sl, uint32_t st, uint32_t chunks, uint32_t chunk_bytes, uint32_t total)
{
    const uint8_t *b = smb_qb(sl);
    uint8_t *o = smb_rb(sl) + 48;
    kst_le32(o, chunks);
    kst_le32(o + 4, chunk_bytes);
    kst_le32(o + 8, total);
    return ioctl_reply(sl, kld_le32(b + 4), b + 8, 12, st);
}

static const uint8_t *cc_chunk(smb_slot_t *sl, uint32_t i)
{
    const uint8_t *b = smb_qb(sl);
    return smb_qh(sl) + kld_le32(b + 24) + 32u + 24u * i;
}

static int cc_step(smb_slot_t *sl);
static int cc_after_write(smb_slot_t *sl);

static int cc_after_size(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    sl->r.cc_size = sl->r.op.attr.size;
    return cc_step(sl);
}

static int cc_after_read(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return cc_reply(sl, st_of(sl->r.op.status), (uint32_t)sl->r.b, 0, (uint32_t)sl->r.d);
    const open_t *const dst = open_of(sl);
    if (dst == NULL) return smb_err(sl, ST_FILE_CLOSED);
    const uint8_t *c = cc_chunk(sl, (uint32_t)sl->r.b);
    const uint64_t n = sl->r.op.count;
    if (n == 0) return cc_reply(sl, ST_INVALID_VIEW_SIZE, (uint32_t)sl->r.b, 0, (uint32_t)sl->r.d);
    const uint64_t toff = kld_le64(c + 8) + sl->r.c;
    op_reset(sl);
    sl->r.op.fh = dst->fh;
    sl->r.op.off = toff;
    sl->r.op.len = n;
    sl->r.op.buf = sl->scratch;
    if (dst->mtime_fixed) sl->r.op.sattr.mask = VFS_SA_KEEP_MTIME;
    return submit(sl, dst->fs, VFS_OP_WRITE, cc_after_write);
}

static int cc_after_write(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return cc_reply(sl, st_of(sl->r.op.status), (uint32_t)sl->r.b, 0, (uint32_t)sl->r.d);
    sl->r.c += sl->r.op.count;
    sl->r.d += sl->r.op.count;
    s_cc.bytes += sl->r.op.count;
    const uint8_t *c = cc_chunk(sl, (uint32_t)sl->r.b);
    if (sl->r.c >= kld_le32(c + 16)) { sl->r.b++; sl->r.c = 0; }
    return cc_step(sl);
}

/* 次の 64 KiB を読む(チャンクの頭では大きさとロックを見る)*/
static int cc_step(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    const uint32_t count = kld_le32(smb_qh(sl) + kld_le32(b + 24) + 24u);
    open_t *const dst = open_of(sl);
    if (dst == NULL) return smb_err(sl, ST_FILE_CLOSED);
    if (sl->r.d) dst->written = 1;
    if ((uint32_t)sl->r.b >= count) { s_cc.copies++; return cc_reply(sl, ST_SUCCESS, count, 0, (uint32_t)sl->r.d); }
    const uint8_t *c = cc_chunk(sl, (uint32_t)sl->r.b);
    const uint64_t soff = kld_le64(c), toff = kld_le64(c + 8);
    const uint32_t len = kld_le32(c + 16);
    if (sl->r.c == 0) {
        if (soff + len > sl->r.cc_size || soff + len < soff) return cc_reply(sl, ST_INVALID_VIEW_SIZE, (uint32_t)sl->r.b, 0, (uint32_t)sl->r.d);
        if (lk_io_conflict(dst, toff, len, 1)) return cc_reply(sl, ST_FILE_LOCK_CONFLICT, (uint32_t)sl->r.b, 0, (uint32_t)sl->r.d);
        ol_write_break(dst);
    }
    const open_t *const src = open_lock(sl->r.a);   /* 元のファイルのロックに持ち替える(dst にはもう触らない)*/
    if (src == NULL) return smb_err(sl, ST_FILE_CLOSED);
    if (sl->r.c == 0 && lk_io_conflict(src, soff, len, 0)) return cc_reply(sl, ST_FILE_LOCK_CONFLICT, (uint32_t)sl->r.b, 0, (uint32_t)sl->r.d);
    uint64_t n = len - sl->r.c;
    if (n > SMB_IO_MAX) n = SMB_IO_MAX;
    op_reset(sl);
    sl->r.op.fh = src->fh;
    sl->r.op.off = soff + sl->r.c;
    sl->r.op.len = n;
    sl->r.op.buf = sl->scratch;
    smb2_req_cred(sl, &sl->r.cred);
    return submit(sl, src->fs, VFS_OP_READ, cc_after_read);
}

static int do_copychunk(smb_slot_t *sl, uint32_t code)
{
    const uint8_t *b = smb_qb(sl);
    open_t *dst = open_get(sl, b + 8);
    if (dst == NULL) return smb_err(sl, ST_FILE_CLOSED);
    const uint32_t ioff = kld_le32(b + 24), ilen = kld_le32(b + 28), maxout = kld_le32(b + 44);
    if (ilen < 32u || !smb_in_range(sl, ioff, ilen)) return smb_err(sl, ST_INVALID_PARAMETER);
    if (maxout < 12u) return smb_err(sl, ST_INVALID_PARAMETER);
    const uint8_t *in = smb_qh(sl) + ioff;
    const uint32_t count = kld_le32(in + 24);
    if (32u + 24u * (uint64_t)count > ilen) return smb_err(sl, ST_INVALID_PARAMETER);
    /* 上限(長さ 0 のチャンクも断る)*/
    uint64_t total = 0;
    int bad = count == 0 || count > CC_MAX_CHUNKS;
    for (uint32_t i = 0; i < count && !bad; i++) {
        const uint32_t l = kld_le32(in + 32u + 24u * i + 16u);
        if (l == 0 || l > CC_MAX_CHUNK) bad = 1;
        total += l;
    }
    if (bad || total > CC_MAX_TOTAL) return cc_reply(sl, ST_INVALID_PARAMETER, CC_MAX_CHUNKS, CC_MAX_CHUNK, CC_MAX_TOTAL);
    /* 元: ResumeKey の FileId */
    const uint64_t p = kld_le64(in), v = kld_le64(in + 8);
    const uint32_t si = (uint32_t)p;
    if (si >= SMB_OPENS) return smb_err(sl, ST_OBJECT_NAME_NOT_FOUND);
    const uint32_t dacc = dst->access;
    const int ddir = dst->is_dir;
    open_t *src = open_lock(p);   /* 元のファイルのロックに持ち替える(dst にはもう触らない)*/
    if (src == NULL || src->vol != v || o_disc(src) || kld_le64(in + 16) != 0)
        return smb_err(sl, ST_OBJECT_NAME_NOT_FOUND);
    if (src->is_dir || ddir) return smb_err(sl, ST_INVALID_PARAMETER);
    /* 権限: 元は読む(か実行)、先は書く。COPYCHUNK(_WRITE でない方)は先も読めること */
    if (!(src->access & (A_READ | A_EXECUTE))) return smb_err(sl, ST_ACCESS_DENIED);
    if (!(dacc & (A_WRITE | A_APPEND))) return smb_err(sl, ST_ACCESS_DENIED);
    if (code == FSCTL_SRV_COPYCHUNK && !(dacc & A_READ)) return smb_err(sl, ST_ACCESS_DENIED);
    sl->r.a = p;
    sl->r.b = 0;
    sl->r.c = 0;
    sl->r.d = 0;
    smb2_req_cred(sl, &sl->r.cred);
    op_reset(sl);
    sl->r.op.fh = src->fh;
    return submit(sl, src->fs, VFS_OP_GETATTR, cc_after_size);
}

/* ================================================================
 * sparse(FSCTL_SET_SPARSE / FSCTL_SET_ZERO_DATA / FSCTL_QUERY_ALLOCATED_RANGES、MS-FSCC 2.3)
 *   sparse の印(FILE_ATTRIBUTE_SPARSE_FILE)は FS に持たず、ここの表(inode の番号)に持つ(作り直すと消える。試作の制限)。
 *   SET_ZERO_DATA は穴にする(VFS_OP_PUNCH)。sparse でないファイルの QUERY_ALLOCATED_RANGES は、大きさまでを 1 つの範囲で
 *   答える(穴を見せない。NTFS の sparse でないファイルと同じ)。sparse なら SEEK(データ / 穴)で実際の範囲を答える。
 * ================================================================ */
#define SMB_SPARSE 256u
#define FA_SPARSE  0x200u
#define FSCTL_SET_ZERO_DATA            0x000980C8u
#define FSCTL_QUERY_ALLOCATED_RANGES   0x000940CFu
static uint64_t s_sparse[SMB_SPARSE];   /* inode の番号(0 = 空き)*/

static int sparse_has(uint64_t ino)
{
    if (ino == 0) return 0;
    for (unsigned i = 0; i < SMB_SPARSE; i++) if (s_sparse[i] == ino) return 1;
    return 0;
}

static void sparse_set(uint64_t ino, int on)
{
    for (unsigned i = 0; i < SMB_SPARSE; i++) if (s_sparse[i] == ino) { if (!on) __atomic_store_n(&s_sparse[i], 0, __ATOMIC_RELAXED); return; }
    if (!on) return;
    for (unsigned i = 0; i < SMB_SPARSE; i++) {
        uint64_t z = 0;
        if (s_sparse[i] == 0 && __atomic_compare_exchange_n(&s_sparse[i], &z, ino, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;
    }
}

static int qar_seek(smb_slot_t *sl);
static int qar_after_data(smb_slot_t *sl);

/* QUERY_ALLOCATED_RANGES の答えに 1 つ足す。戻り値 0 = 入った、1 = 入らない(答えた)*/
static int qar_put(smb_slot_t *sl, uint64_t off, uint64_t len)
{
    const uint8_t *b = smb_qb(sl);
    uint32_t cap = kld_le32(b + 44);
    if (cap > smb_rcap(sl) - 48u) cap = smb_rcap(sl) - 48u;
    const uint32_t n = (uint32_t)sl->r.d;
    if ((n + 1u) * 16u > cap) {
        if (n == 0) return smb_err(sl, ST_BUFFER_TOO_SMALL), 1;
        (void)ioctl_reply(sl, kld_le32(b + 4), b + 8, n * 16u, ST_BUFFER_OVERFLOW);
        return 1;
    }
    uint8_t *o = smb_rb(sl) + 48u + n * 16u;
    kst_le64(o, off);
    kst_le64(o + 8, len);
    sl->r.d = n + 1u;
    return 0;
}

static int qar_done(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    return ioctl_reply(sl, kld_le32(b + 4), b + 8, (uint32_t)sl->r.d * 16u, ST_SUCCESS);
}

static int qar_after_attr(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const uint64_t size = sl->r.op.attr.size;
    if (sl->r.c > size) sl->r.c = size;
    if (sl->r.b >= sl->r.c) return qar_done(sl);
    if (!sparse_has(sl->r.op.fh.ino)) {
        if (qar_put(sl, sl->r.b, sl->r.c - sl->r.b)) return SMB2_DONE;
        return qar_done(sl);
    }
    return qar_seek(sl);
}

/* sparse: いまの位置(r.b)から次のデータを探す */
static int qar_seek(smb_slot_t *sl)
{
    open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    if (sl->r.b >= sl->r.c) return qar_done(sl);
    const uint64_t at = sl->r.b;
    op_reset(sl);
    sl->r.op.fh = o->fh;
    sl->r.op.off = at;
    sl->r.op.flags = 0;
    return submit(sl, o->fs, VFS_OP_SEEK, qar_after_data);
}

static int qar_after_hole(smb_slot_t *sl)
{
    uint64_t h = sl->r.op.status == VFS_OK ? sl->r.op.off : sl->r.c;
    if (h > sl->r.c) h = sl->r.c;
    const uint64_t d = sl->r.cc_size;
    if (h > d && qar_put(sl, d, h - d)) return SMB2_DONE;
    sl->r.b = h > d ? h : d + 1u;
    return qar_seek(sl);
}

static int qar_after_data(smb_slot_t *sl)
{
    if (sl->r.op.status == VFS_ENXIO) return qar_done(sl);
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const uint64_t d = sl->r.op.off;
    if (d >= sl->r.c) return qar_done(sl);
    sl->r.cc_size = d;   /* データの始まりを覚える */
    open_t *o = open_of(sl);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);   /* 待つ間に閉じられた */
    op_reset(sl);
    sl->r.op.fh = o->fh;
    sl->r.op.off = d;
    sl->r.op.flags = 1;
    return submit(sl, o->fs, VFS_OP_SEEK, qar_after_hole);
}

static int zd_done(smb_slot_t *sl)
{
    if (sl->r.op.status != VFS_OK) return smb_err(sl, st_of(sl->r.op.status));
    const uint8_t *b = smb_qb(sl);
    return ioctl_reply(sl, kld_le32(b + 4), b + 8, 0, ST_SUCCESS);
}

static int do_sparse_ioctl(smb_slot_t *sl, uint32_t code)
{
    const uint8_t *b = smb_qb(sl);
    open_t *o = open_get(sl, b + 8);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
    const uint32_t ioff = kld_le32(b + 24), ilen = kld_le32(b + 28);
    if (ilen && !smb_in_range(sl, ioff, ilen)) return smb_err(sl, ST_INVALID_PARAMETER);
    const uint8_t *in = smb_qh(sl) + ioff;
    if (code == FSCTL_SET_SPARSE) {
        /* バッファが無ければ立てる、あれば最初のバイトで(大きすぎるバッファも受ける。ioctl.sparse_set_nobuf / oversize)*/
        if (o->is_dir) return smb_err(sl, ST_INVALID_PARAMETER);
        if (!(o->access & (A_WRITE | A_APPEND | 0x100u))) return smb_err(sl, ST_ACCESS_DENIED);   /* 書くか属性を書く */
        sparse_set(o->fh.ino, ilen == 0 || in[0] != 0);
        return ioctl_reply(sl, code, b + 8, 0, ST_SUCCESS);
    }
    if (ilen < 16u) return smb_err(sl, ST_INVALID_PARAMETER);
    const uint64_t off = kld_le64(in), x = kld_le64(in + 8);
    if (o->is_dir) return smb_err(sl, ST_INVALID_PARAMETER);
    if (code == FSCTL_SET_ZERO_DATA) {
        /* x = BeyondFinalZero。off > x は INVALID_PARAMETER */
        if ((int64_t)off < 0 || (int64_t)x < 0 || off > x) return smb_err(sl, ST_INVALID_PARAMETER);
        if (!(o->access & A_WRITE)) return smb_err(sl, ST_ACCESS_DENIED);
        if (off == x) return ioctl_reply(sl, code, b + 8, 0, ST_SUCCESS);
        if (lk_io_conflict(o, off, x - off, 1)) return smb_err(sl, ST_FILE_LOCK_CONFLICT);
        ol_write_break(o);
        o->written = 1;
        op_reset(sl);
        sl->r.op.fh = o->fh;
        sl->r.op.off = off;
        sl->r.op.len = x - off;
        if (o->mtime_fixed) sl->r.op.sattr.mask = VFS_SA_KEEP_MTIME;
        smb2_req_cred(sl, &sl->r.cred);
        return submit(sl, o->fs, VFS_OP_PUNCH, zd_done);
    }
    /* QUERY_ALLOCATED_RANGES: x = 長さ */
    if ((int64_t)off < 0 || (int64_t)x < 0 || off + x < off) return smb_err(sl, ST_INVALID_PARAMETER);
    if (!(o->access & (A_READ | A_WRITE))) return smb_err(sl, ST_ACCESS_DENIED);
    sl->r.b = off;
    sl->r.c = off + x;
    sl->r.d = 0;
    smb2_req_cred(sl, &sl->r.cred);
    op_reset(sl);
    sl->r.op.fh = o->fh;
    return submit(sl, o->fs, VFS_OP_GETATTR, qar_after_attr);
}

static int do_ioctl(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    if (smb_qblen(sl) < 56u || kld_le16(b) != 57u) return smb_err(sl, ST_INVALID_PARAMETER);
    const uint32_t code = kld_le32(b + 4), flags = kld_le32(b + 48);
    if (!(flags & 1u)) return smb_err(sl, ST_NOT_SUPPORTED);   /* FSCTL でない IOCTL */
    switch (code) {
    case FSCTL_DFS_GET_REFERRALS: case FSCTL_DFS_GET_REFERRALS_EX:
        return smb_err(sl, ST_FS_DRIVER_REQUIRED);              /* DFS は無い */
    case FSCTL_QUERY_NETWORK_INTERFACE_INFO: {
        /* マルチチャネル: この接続が着いた IPv4 を 1 つ答える(MS-SMB2 2.2.32.5 NETWORK_INTERFACE_INFO、152 バイト)。
         * RSS_CAPABLE を立てる(1 枚の NIC でも客が複数の接続を張る)。速さは ConnectX-4 の 100 Gb/s */
        if (kld_le64(b + 8) != ~0ull || kld_le64(b + 16) != ~0ull) return smb_err(sl, ST_INVALID_PARAMETER);
        if (kld_le32(b + 44) < 152u) return smb_err(sl, ST_BUFFER_TOO_SMALL);
        uint32_t ip;
        smb_svc_local(sl->ci, &ip);
        uint8_t *o = smb_rb(sl) + 48;
        kmemset(o, 0, 152);
        kst_le32(o + 4, 1);                      /* IfIndex */
        kst_le32(o + 8, 1);                      /* Capability: RSS_CAPABLE */
        kst_le64(o + 16, 100000000000ull);       /* LinkSpeed(ビット / 秒)*/
        kst_le16(o + 24, 2);                     /* AF_INET */
        o[28] = (uint8_t)(ip >> 24); o[29] = (uint8_t)(ip >> 16); o[30] = (uint8_t)(ip >> 8); o[31] = (uint8_t)ip;
        return ioctl_reply(sl, code, b + 8, 152, ST_SUCCESS);
    }
    case FSCTL_GET_REPARSE_POINT:
        if (open_get(sl, b + 8) == NULL) return smb_err(sl, ST_FILE_CLOSED);
        return smb_err(sl, ST_NOT_A_REPARSE_POINT);
    case FSCTL_SRV_REQUEST_RESUME_KEY: {
        if (open_get(sl, b + 8) == NULL) return smb_err(sl, ST_FILE_CLOSED);
        if (kld_le32(b + 44) < 32u) return smb_err(sl, ST_INVALID_PARAMETER);
        uint8_t *o = smb_rb(sl) + 48;
        kmemset(o, 0, 32);   /* ResumeKey 24 + ContextLength 4 + Context 4(libsmb の NDR は 4 バイトを読む)*/
        kst_le64(o, sl->r.last_fid_p);
        kst_le64(o + 8, sl->r.last_fid_v);
        s_cc.keys++;
        return ioctl_reply(sl, code, b + 8, 32, ST_SUCCESS);
    }
    case FSCTL_SRV_COPYCHUNK: case FSCTL_SRV_COPYCHUNK_WRITE:
        return do_copychunk(sl, code);
    case FSCTL_GET_COMPRESSION: {
        /* 圧縮は持たない: いつも COMPRESSION_FORMAT_NONE(Windows Server 2016 と同じ。ioctl.compress_notsup_get)*/
        if (open_get(sl, b + 8) == NULL) return smb_err(sl, ST_FILE_CLOSED);
        if (kld_le32(b + 44) < 2u) return smb_err(sl, ST_INVALID_PARAMETER);
        kst_le16(smb_rb(sl) + 48, 0);
        return ioctl_reply(sl, code, b + 8, 2, ST_SUCCESS);
    }
    case FSCTL_SET_COMPRESSION: {
        if (open_get(sl, b + 8) == NULL) return smb_err(sl, ST_FILE_CLOSED);
        const uint32_t ioff = kld_le32(b + 24), ilen = kld_le32(b + 28);
        if (ilen < 2u || !smb_in_range(sl, ioff, ilen)) return smb_err(sl, ST_INVALID_PARAMETER);
        if (kld_le16(smb_qh(sl) + ioff) != 0) return smb_err(sl, ST_NOT_SUPPORTED);
        return ioctl_reply(sl, code, b + 8, 0, ST_SUCCESS);
    }
    case FSCTL_CREATE_OR_GET_OBJECT_ID: {
        /* FILE_OBJECTID_BUFFER(MS-FSCC 2.3.7)。ObjectId は FS の中の番号から作る(作り直しても同じ)*/
        const open_t *o = open_get(sl, b + 8);
        if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
        if (sl->r.chseq_stale) return smb_err(sl, ST_FILE_NOT_AVAILABLE);
        if (kld_le32(b + 44) < 64u) return smb_err(sl, ST_BUFFER_TOO_SMALL);
        uint8_t *r = smb_rb(sl);
        kmemset(r, 0, 48 + 64);
        kst_le16(r, 49);
        kst_le32(r + 4, code);
        kmemcpy(r + 8, b + 8, 16);
        kst_le32(r + 24, SMB_HDR + 48u);
        kst_le32(r + 32, SMB_HDR + 48u);
        kst_le32(r + 36, 64);
        kst_le64(r + 48, o->fh.ino);
        kst_le64(r + 56, o->fh.fsid);
        kst_le64(r + 64, o->fh.fsid);            /* BirthVolumeId */
        kst_le64(r + 80, o->fh.ino);             /* BirthObjectId */
        kst_le64(r + 88, o->fh.fsid);
        smb_set_blen(sl, 48 + 64);
        return SMB2_DONE;
    }
    case FSCTL_SET_SPARSE: case FSCTL_SET_ZERO_DATA: case FSCTL_QUERY_ALLOCATED_RANGES:
        return do_sparse_ioctl(sl, code);
    default:
        return smb_err(sl, ST_INVALID_DEVICE_REQUEST);
    }
}

/* ================================================================
 * LOCK(バイト範囲のロック、Windows の意味: MS-FSA 2.1.5.7)
 *   ロックは開いたもの(FileId)ごとに持ち、範囲をまとめない(同じ範囲を何度も置ける)。外すのは置いたのと同じ
 *   (位置, 長さ)だけ(違えば RANGE_NOT_LOCKED)。排他のロックはどの開いたものの重なるロックとも衝突し、共有のロックは
 *   **他の**開いたものの重なる排他のロックと衝突する。長さ 0 のロックは何とも衝突しない。
 *   1 つの要求の中の複数のロックは全部置けるか全部置かないか。
 *   待つロック(FAIL_IMMEDIATELY が無い)は STATUS_PENDING で待ちに回し、ロックが外れるたびにやり直す。
 * ================================================================ */
#define SMB_LOCKS SMB_OPENS   /* 開いたものと同じ数(段階 10、PLAN.md 7.1 の区切り D)*/
enum { LF_SHARED = 1u, LF_EXCLUSIVE = 2u, LF_UNLOCK = 4u, LF_FAIL_IMMEDIATELY = 0x10u };

typedef struct {
    uint8_t  in_use, excl;
    uint32_t oi, ogen;        /* 開いたもの(表の番号と世代)*/
    uint64_t fsid, ino;
    uint64_t off, len;
} slock_t;
static slock_t s_lock[SMB_LOCKS];

/* ロックを引く仕組み(段階 10、PLAN.md 7.1 の区切り D): ファイル(ロックを置いたときの fsid・ino。後で変わらない)ごとの鎖と、
 * 開いたもの(oi)ごとの鎖、空きのビット表。衝突の検査はそのファイルのロックだけ、外すのはその開いたもののロックだけを見る */
static lnk_t    s_lk_fl[SMB_LOCKS], s_lk_ol[SMB_LOCKS];
static uint16_t s_lkf_head[VPART_MAX][FP_N], s_lko_head[SMB_OPENS];
static uint64_t s_lkused[SMB_LOCKS / 64u];
#define LK_FILE_EACH(c, k) for (uint32_t c = s_lkf_head[fpart((k)->fsid, (k)->ino)][fbkt((k)->fsid, (k)->ino)]; c; c = s_lk_fl[c - 1u].next)
#define LK_OPEN_EACH(c, nx, oi) for (uint32_t c = s_lko_head[oi], nx; c && ((nx = s_lk_ol[c - 1u].next), 1); c = nx)

/* 欄を入れたロック k(kpool で取ったもの)を使い始める / 外す */
static void lk_put(uint32_t k)
{
    slock_t *l = &s_lock[k];
    l->in_use = 1;
    lnk_push(s_lk_fl, &s_lkf_head[fpart(l->fsid, l->ino)][fbkt(l->fsid, l->ino)], k);
    lnk_push(s_lk_ol, &s_lko_head[l->oi], k);
}
static void lk_free(uint32_t k)
{
    slock_t *l = &s_lock[k];
    if (!l->in_use) return;
    lnk_del(s_lk_fl, &s_lkf_head[fpart(l->fsid, l->ino)][fbkt(l->fsid, l->ino)], k);
    lnk_del(s_lk_ol, &s_lko_head[l->oi], k);
    l->in_use = 0;
    kpool_put(s_lkused, k);
}

/* 重なり。長さ 0 のロック(位置 X)は、長さのある範囲 [s, s+len) の**内側**(s < X < s+len)にあるときだけ重なる
 * (先頭の X = s は重ならない。smbtorture lock.zerobytelength / errorcode と Windows の振る舞い)*/
static int lk_overlap(uint64_t a, uint64_t al, uint64_t b, uint64_t bl)
{
    if (al == 0 && bl == 0) return 0;
    if (al == 0) return a > b && a <= b + (bl - 1u);
    if (bl == 0) return b > a && b <= a + (al - 1u);
    const uint64_t ae = a + (al - 1u), be = b + (bl - 1u);   /* 端を含む(あふれは呼ぶ前に断る)*/
    return a <= be && b <= ae;
}

static int lk_conflict(const open_t *o, uint32_t oi, uint64_t off, uint64_t len, int excl)
{
    LK_FILE_EACH(c, &o->fh) {
        const slock_t *l = &s_lock[c - 1u];
        if (!l->in_use || l->ino != o->fh.ino || l->fsid != o->fh.fsid || !lk_overlap(off, len, l->off, l->len)) continue;
        if (excl) return 1;
        if (l->excl && !(l->oi == oi && l->ogen == o->gen)) return 1;
    }
    return 0;
}

/* READ / WRITE とロック(MS-FSA 2.1.4.10): 読むのは**他の**開いたものの排他のロックと、書くのは共有のロック(自分のも)と
 * 他の開いたものの排他のロックと衝突する(FILE_LOCK_CONFLICT)。長さ 0 は衝突しない */
static int lk_io_conflict(const open_t *o, uint64_t off, uint64_t len, int write)
{
    if (len == 0) return 0;
    const uint32_t oi = (uint32_t)(o - s_open);
    LK_FILE_EACH(c, &o->fh) {
        const slock_t *l = &s_lock[c - 1u];
        if (!l->in_use || l->len == 0 || l->ino != o->fh.ino || l->fsid != o->fh.fsid || !lk_overlap(off, len, l->off, l->len)) continue;
        const int mine = l->oi == oi && l->ogen == o->gen;
        if (l->excl && !mine) return 1;
        if (!l->excl && write) return 1;
    }
    return 0;
}

static int lk_of_open(uint32_t oi, uint32_t ogen)
{
    LK_OPEN_EACH(c, nx, oi) if (s_lock[c - 1u].in_use && s_lock[c - 1u].oi == oi && s_lock[c - 1u].ogen == ogen) return 1;
    return 0;
}

static int lk_any(const vfs_fh_t *fh)
{
    LK_FILE_EACH(c, fh) if (s_lock[c - 1u].in_use && s_lock[c - 1u].ino == fh->ino && s_lock[c - 1u].fsid == fh->fsid) return 1;
    return 0;
}

static void lk_drop_open(uint32_t oi, uint32_t ogen)
{
    int any = 0;
    LK_OPEN_EACH(c, nx, oi) {
        if (s_lock[c - 1u].in_use && s_lock[c - 1u].oi == oi && s_lock[c - 1u].ogen == ogen) { lk_free(c - 1u); any = 1; }
    }
    /* この開いたもので待っているロックは RANGE_NOT_LOCKED で答え、外れたロックを待つものはやり直す */
    smb2_async_wake(AW_LOCK, oi, ogen, ST_RANGE_NOT_LOCKED);
    if (any) smb2_async_wake_key(AW_LOCK, file_key(s_open[oi].fh.fsid, s_open[oi].fh.ino), 0);
}

/* 要素を順に処理する(MS-SMB2 3.3.5.14)。外すのは最初の要素が UNLOCK のとき。置くのに失敗したらこの要求で置いた分を
 * 戻す(外した分は戻さない)。待つロック(要素 1 つで FAIL_IMMEDIATELY が無い)は衝突したら待ちに回す */
static int do_lock(smb_slot_t *sl)
{
    const uint8_t *b = smb_qb(sl);
    if (smb_qblen(sl) < 48u || kld_le16(b) != 48u) return smb_err(sl, ST_INVALID_PARAMETER);
    const uint32_t n = kld_le16(b + 2);
    if (n == 0 || 24u + 24u * n > smb_qblen(sl)) return smb_err(sl, ST_INVALID_PARAMETER);
    open_t *o = open_get(sl, b + 8);
    if (o == NULL) return smb_err(sl, ST_FILE_CLOSED);
    const uint32_t oi = (uint32_t)sl->r.last_fid_p;
    const uint8_t *e = b + 24;
    const int unlock = (kld_le32(e + 16) & LF_UNLOCK) != 0;
    /* LockSequence(MS-SMB2 3.3.5.14): durable の開いたもので、桶の番号 1〜64 の番号が前に成功したものと同じなら再送とみなし
     * 何もせずに成功を返す。処理の前に桶を無効にし、成功したら番号を入れる(lock.replay_smb3_specification_durable)*/
    const uint32_t lsq = kld_le32(b + 4), bucket = lsq >> 4;
    const int use_seq = o->dur && bucket >= 1u && bucket <= 64u;
    if (use_seq) {
        if (o->lseq[bucket - 1u] == (uint8_t)((lsq & 0xFu) + 1u)) {
            uint8_t *r = smb_rb(sl);
            kst_le16(r, 4);
            kst_le16(r + 2, 0);
            smb_set_blen(sl, 4);
            return SMB2_DONE;
        }
        o->lseq[bucket - 1u] = 0;
    }
    uint32_t placed[64];
    uint32_t np = 0, st = ST_SUCCESS;
    int unlocked = 0;
    for (uint32_t i = 0; i < n && st == ST_SUCCESS; i++) {
        const uint32_t f = kld_le32(e + 24u * i + 16);
        const uint64_t off = kld_le64(e + 24u * i), len = kld_le64(e + 24u * i + 8);
        if (unlock) {
            if (f != LF_UNLOCK) { st = ST_INVALID_PARAMETER; break; }
            /* 同じ (位置, 長さ) のロックのうち番号のいちばん小さいもの(順に見ていたときの最初と同じ)を外す */
            unsigned k = SMB_LOCKS;
            LK_OPEN_EACH(c, nx, oi) {
                const slock_t *l = &s_lock[c - 1u];
                if (c - 1u < k && l->in_use && l->oi == oi && l->ogen == o->gen && l->off == off && l->len == len) k = c - 1u;
            }
            if (k == SMB_LOCKS) { st = ST_RANGE_NOT_LOCKED; break; }
            lk_free(k);
            unlocked = 1;
            s_lock_unlock++;
            continue;
        }
        const uint32_t t = f & ~LF_FAIL_IMMEDIATELY;
        if (t != LF_SHARED && t != LF_EXCLUSIVE) { st = ST_INVALID_PARAMETER; break; }
        if (n > 1u && !(f & LF_FAIL_IMMEDIATELY)) { st = ST_INVALID_PARAMETER; break; }   /* 複数なら待てない */
        if (len && off + (len - 1u) < off) { st = ST_INVALID_LOCK_RANGE; break; }
        const int excl = t == LF_EXCLUSIVE;
        if (lk_conflict(o, oi, off, len, excl)) {
            s_lock_conflict++;
            if (!(f & LF_FAIL_IMMEDIATELY) && sl->r.can_park) {
                sl->r.park_kind = AW_LOCK;
                sl->r.park_oi = oi;
                sl->r.park_ogen = o->gen;
                sl->r.park_key = file_key(o->fh.fsid, o->fh.ino);
                sl->r.park_deadline = 0;
                s_lock_wait++;
                return SMB2_PARK;
            }
            st = ST_LOCK_NOT_GRANTED;
            break;
        }
        unsigned k = SMB_LOCKS;
        if (np < 64u) k = kpool_take(s_lkused, SMB_LOCKS, vpart_from(fpart(o->fh.fsid, o->fh.ino), SMB_LOCKS / 64u));
        if (k >= SMB_LOCKS) { st = ST_INSUFFICIENT_RESOURCES; break; }
        slock_t *l = &s_lock[k];
        l->excl = (uint8_t)excl;
        l->oi = oi;
        l->ogen = o->gen;
        l->fsid = o->fh.fsid;
        l->ino = o->fh.ino;
        l->off = off;
        l->len = len;
        lk_put(k);
        placed[np++] = k;
        s_lock_set++;
    }
    if (unlocked) smb2_async_wake_key(AW_LOCK, file_key(o->fh.fsid, o->fh.ino), 0);   /* 外れた: 待っているロックをやり直す */
    if (np && st == ST_SUCCESS) ol_write_break(o);   /* 範囲ロックを置いた: ほかの R(と自分の LEVEL_II)を落とす(oplock.brl1 / lease.lock1)*/
    if (st != ST_SUCCESS) {
        for (uint32_t j = 0; j < np; j++) lk_free(placed[j]);   /* 全部か無しか */
        return smb_err(sl, st);
    }
    if (use_seq) o->lseq[bucket - 1u] = (uint8_t)((lsq & 0xFu) + 1u);
    uint8_t *r = smb_rb(sl);
    kst_le16(r, 4);
    kst_le16(r + 2, 0);
    smb_set_blen(sl, 4);
    return SMB2_DONE;
}

/* ================================================================ */
int smb2_file_dispatch(smb_slot_t *sl, uint16_t cmd)
{
    /* 複合の前の CREATE が失敗していれば、関連する要求は同じ状態で失敗させる */
    sl->r.chseq_stale = 0;
    if (sl->r.related && sl->r.create_err && cmd != 5u) return smb_err(sl, sl->r.create_err);
    if (cmd == 5u) sl->r.create_err = 0;
    switch (cmd) {
    case 5: return do_create(sl);
    case 6: return do_close(sl);
    case 7: return do_flush(sl);
    case 8: return do_read(sl);
    case 9: return do_write(sl);
    case 11: return do_ioctl(sl);
    case 10: return do_lock(sl);
    case 18: return do_oplock_break(sl);
    case 15: return do_notify(sl);
    case 14: return do_query_directory(sl);
    case 16: return do_query_info(sl);
    case 17: return do_set_info(sl);
    default: return smb_err(sl, ST_INVALID_PARAMETER);   /* 知らないコマンド(Samba と同じ。compound.invalid4)*/
    }
}

/* 待ちの表からのやり直し */
int smb2_file_rerun(smb_slot_t *sl, uint16_t cmd)
{
    sl->r.related = 1;   /* FileId が全部 0xFF(関連する複合)なら待ちに回したときの開いたもの */
    switch (cmd) {
    case 10: return do_lock(sl);
    case 5: return do_create(sl);
    case 17: return do_set_info(sl);
    case 15: return do_notify(sl);
    default: return smb_err(sl, ST_INVALID_PARAMETER);
    }
}

#undef FST
#define FST z
void smb2_file_show(void)
{
    fst_t z;
    smb_st_sum(&z, s_fst, sizeof(z));
    const unsigned n = s_open_n;   /* 数は持っている(段階 10、PLAN.md 7.1 の区切り D)*/
    osal_log(OSAL_LOG_INFO, "smb2: 開いたもの %u(開いた %llu / 作った %llu / 閉じた %llu)、READ %llu 回 %llu バイト、"
             "WRITE %llu 回 %llu バイト、ディレクトリの項目 %llu、名前の変え %llu、消した %llu、FS に出せない %llu、名前の変えでほかの開いたものも直した %llu、消す名前が別のものか無かった %llu\n",
             n, (unsigned long long)s_st.opened, (unsigned long long)s_st.created, (unsigned long long)s_st.closed,
             (unsigned long long)s_st.reads, (unsigned long long)s_st.rbytes, (unsigned long long)s_st.writes,
             (unsigned long long)s_st.wbytes, (unsigned long long)s_st.dir_entries, (unsigned long long)s_st.renames,
             (unsigned long long)s_st.deletes, (unsigned long long)s_st.submit_fail,
             (unsigned long long)s_st.ren_others, (unsigned long long)s_st.only_miss);
    osal_log(OSAL_LOG_INFO, "smb2: 開いたものの上限 %u、共有の検査: 数で済んだ %llu / 鎖を辿った %llu、数の合計 %u(合わない %llu)\n", SMB_OPENS,
             (unsigned long long)s_sumst.quick, (unsigned long long)s_sumst.walk, s_fsum_n, (unsigned long long)s_sumst.bad);
    const unsigned nh = s_hold_n, nl = s_hold_nl, nb = s_hold_nb;
    osal_log(OSAL_LOG_INFO, "smb2: oplock / リース: いま %u(リース %u、応答待ち %u)、与えた リース %llu / oplock %llu、ブレーク %llu"
             "(書き込みで %llu)、応答 %llu、期限切れ %llu、開く要求を待たせた %llu。ロック: 置いた %llu、衝突 %llu、待たせた %llu\n",
             nh, nl, nb, (unsigned long long)s_ol.leases, (unsigned long long)s_ol.oplocks, (unsigned long long)s_ol.breaks,
             (unsigned long long)s_ol.write_breaks, (unsigned long long)s_ol.acks, (unsigned long long)s_ol.timeouts,
             (unsigned long long)s_ol.waits, (unsigned long long)s_lock_set, (unsigned long long)s_lock_conflict,
             (unsigned long long)s_lock_wait);
    osal_log(OSAL_LOG_INFO, "smb2: サーバの中のコピー: ResumeKey %llu、COPYCHUNK %llu 回 %llu バイト\n",
             (unsigned long long)s_cc.keys, (unsigned long long)s_cc.copies, (unsigned long long)s_cc.bytes);
    osal_log(OSAL_LOG_INFO, "smb2: 短い名前で開く: ディレクトリを読んだ %llu 回、見つけた %llu、覚えた長い名前を使った %llu\n",
             (unsigned long long)s_snst.scans, (unsigned long long)s_snst.found, (unsigned long long)s_snst.recalled);
    osal_log(OSAL_LOG_INFO, "smb2: セキュリティ記述子を持つ: 置いた %llu、置けなかった %llu、問い合わせで使った %llu、FS の権限と合わず使わなかった %llu\n",
             (unsigned long long)s_sdst.stored, (unsigned long long)s_sdst.store_fail, (unsigned long long)s_sdst.used,
             (unsigned long long)s_sdst.stale);
    osal_log(OSAL_LOG_INFO, "smb2: durable: 与えた %llu、切れて残した %llu(いま %u)、繋ぎ直した %llu、期限で閉じた %llu、"
             "ブレークの代わりに閉じた %llu、CREATE の再送に答えた %llu\n",
             (unsigned long long)s_dh.granted, (unsigned long long)s_dh.disconnected, s_disc_n,
             (unsigned long long)s_dh.reconnected, (unsigned long long)s_dh.expired, (unsigned long long)s_dh.purged,
             (unsigned long long)s_dh.replays);
    osal_log(OSAL_LOG_INFO, "smb2: 片付け(段階 15.3): step に分けて閉じた %llu、いま待つもの %u、消す枠を待つもの %u(枠が無かった %llu 回)\n",
             (unsigned long long)s_die_many, s_odie_n, s_odel_n, (unsigned long long)s_dop_full);
    osal_log(OSAL_LOG_INFO, "smb2: 所有者でない FS(段階 13.3): 所有者に照らした %llu(置けた %llu / 違反 %llu / 待たせた %llu)。"
             "所有者として: 相方の持ち主を落とすよう頼んだ %llu、開く要求をやり直して待った %llu、頼まれた %llu、相方の書き込みを見た %llu\n",
             (unsigned long long)s_sh.asks, (unsigned long long)s_sh.granted, (unsigned long long)s_sh.denied,
             (unsigned long long)s_sh.busy, (unsigned long long)s_sh.recalls, (unsigned long long)s_sh.polls,
             (unsigned long long)s_sh.recalls_rx, (unsigned long long)s_sh.wrote);
}
#undef FST
#define FST (s_fst[smp_core_index()])

/* 組 g のファイルの状態(開いたもの・持ち主・ロック)を区画 from から to へ渡す(vfs_part.h)*/
static void file_move(uint32_t kind, uint32_t g, uint32_t from, uint32_t to)
{
    if (kind != VPART_FILE || A_GET(s_open_n) == 0) return;   /* 持ち主とロックは、開いたものが無ければ無い */
    for (uint32_t w = 0; w < SMB_OPENS / 64u; w++) {
        for (uint64_t m = s_oused[w]; m; m &= m - 1u) {
            const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(m);
            if (s_o_fb[i] && s_o_fg[i] == g) {
                const uint32_t b = s_o_fb[i] - 1u;
                lnk_del(s_o_fl, &s_ofh_head[from][b], i);
                lnk_push(s_o_fl, &s_ofh_head[to][b], i);
                for (uint32_t d = s_o_sum[i]; d; d &= d - 1u) { s_fsum[from][b][__builtin_ctz(d)]--; s_fsum[to][b][__builtin_ctz(d)]++; }
            }
            if (s_o_bb[i] && s_o_bg[i] == g) {
                lnk_del(s_o_bl, &s_obs_head[from][s_o_bb[i] - 1u], i);
                lnk_push(s_o_bl, &s_obs_head[to][s_o_bb[i] - 1u], i);
            }
        }
        for (uint64_t m = s_hused[w]; m; m &= m - 1u) {
            const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(m), b = fbkt(s_hold[i].fsid, s_hold[i].ino);
            if (vpart_fgrp(s_hold[i].fsid, s_hold[i].ino) != g) continue;
            lnk_del(s_h_fl, &s_hf_head[from][b], i);
            lnk_add(s_h_fl, &s_hf_head[to][b], i);
        }
        for (uint64_t m = s_lkused[w]; m; m &= m - 1u) {
            const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(m), b = fbkt(s_lock[i].fsid, s_lock[i].ino);
            if (vpart_fgrp(s_lock[i].fsid, s_lock[i].ino) != g) continue;
            lnk_del(s_lk_fl, &s_lkf_head[from][b], i);
            lnk_push(s_lk_fl, &s_lkf_head[to][b], i);
        }
    }
}
_Static_assert(SMB_HOLDERS == SMB_OPENS && SMB_LOCKS == SMB_OPENS, "file_move は 3 つの表を一緒に見る");

void smb2_file_init(void)
{
    (void)vpart_on_move(file_move);
    vfs_share_set_check(VFS_SOWN_SMB, smb_peer_check);
    vfs_share_set_smb(smb_peer_allow, smb_peer_recall, smb_peer_wrote);
}
