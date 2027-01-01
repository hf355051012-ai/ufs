#ifndef VFS_PART_H
#define VFS_PART_H
/*=================================================================
 * プロトコルの状態の受け持ち(段階 29.4、PLAN.md 3.8 の (3))。
 *
 * 状態を 2 種類に分け、それぞれを VPART_GROUPS 組に分ける。組を受け持つ番号(区画。0〜 vpart_n() - 1)は計算式ではなく表で引く。
 *   ファイルの状態(VPART_FILE): 範囲ロック・共有モード・リース・oplock・delegation・開いたもの。組は (FS, レーン) から決まる。
 *     同じ FS の 256 本のレーンは必ず別の組になる。FS の操作と同じコアで判定できるように、レーンを単位にする。
 *   客の状態(VPART_CLIENT): NFSv4 の client・session、NLM の客、SMB のセッション、GSS の文脈。
 *
 * 決まり:
 *   - 項目の置き場は全体で 1 つ(番号は stateid や FileId に入るので、受け持ちが変わっても動かさない)。空きは kpool.h で取る。
 *     上限は分けた数に関係なく同じになる。
 *   - 項目をつなぐ鎖の頭は区画ごとに持つ。鎖に触るのは、その区画のロック(vpart_lock)を持つ間だけ(段階 29.5c)。
 *   - 区画をまたぐ数・通し番号は原子的に足す。
 *   - 組の受け持ちを変えるときは、各モジュールが vpart_on_move で渡した関数が、その組の項目を前の区画の鎖から外し、次の区画の鎖へ
 *     つなぐ。独占(下)の中で行う。
 *
 * 並べて進める決まり(段階 29.5c、PLAN.md 3.8 の (8c)): 区画をコアに結び付けて要求を渡すのではなく、接続を受けたコアが、区画の短い
 * ロックを取って最後まで処理する(渡して待つ手間が無く、コアが止まっても受け持ちを移さなくてよい)。区画の数はロックの細かさなので、
 * コアの数によらず VPART_MAX にする。
 *   - 区画のロックは 2 種類(ファイル・客)。同じコアは重ねて取れる。順はファイル → 客。ファイルのロックは同時に 1 つの区画だけ。
 *   - 処理の区間: プロトコルのコア(下)でないコアは、状態に触る間を vsec_enter / vsec_leave で囲む。
 *   - 独占: client・セッション・NLM の客の表を変える、エクスポートを変える、組を渡す、再起動の模擬などのまれな仕事は、プロトコルのコア
 *     (初めはコア 0。止まったら、見張っていたコアへ移る)だけが行い、vsec_excl_begin / end で囲む。begin は、ほかのコアが区間を出るのを待ち、end までは
 *     ほかのコアは区間に入れない(入れなければ、その要求をプロトコルのコアへ渡す)。独占を始めるときは区画のロックを持たない。
 *   - 処理の途中で独占かプロトコルのコアが要ると分かったら、vsec_want に書いて失敗の形で戻る。操作の外側が見て、始めからやり直す。
 * ===============================================================*/
#include <stdint.h>
#include "klib.h"
#include "vfs_lock.h"

#define VPART_MAX    64u     /* 区画の数の上限で、既定 */
#define VPART_GROUPS 1024u   /* 組の数(2 の冪)*/
#define VPART_NOGRP  0xFFFFu /* 組の影: 使っていない項目 */
enum { VPART_FILE = 0, VPART_CLIENT = 1, VPART_KINDS };

typedef struct {
    uint32_t n;                                    /* 区画の数(0 = まだ決めていない = 1 と同じ)*/
    uint8_t  own[VPART_KINDS][VPART_GROUPS];       /* 組 → 区画 */
} vpart_t;
extern vpart_t g_vpart;

static inline uint32_t vpart_n(void) { return g_vpart.n ? g_vpart.n : 1u; }
/* ファイルの組。レーンは inode の番号の上 16 ビット(fs_format.h の FS_LANE_SHIFT)*/
#define VPART_INO_SHIFT 48u
static inline uint32_t vpart_fgrp(uint64_t fsid, uint64_t ino)
{
    return ((uint32_t)((fsid * 0x9E3779B97F4A7C15ull) >> 40) + (uint32_t)(ino >> VPART_INO_SHIFT)) & (VPART_GROUPS - 1u);
}
static inline uint32_t vpart_kgrp(const vfs_lkey_t *k) { return vpart_fgrp(k->fsid, k->ino); }
static inline uint32_t vpart_own(uint32_t kind, uint32_t grp) { return g_vpart.own[kind][grp & (VPART_GROUPS - 1u)]; }
static inline uint32_t vpart_file(const vfs_lkey_t *k) { return vpart_own(VPART_FILE, vpart_kgrp(k)); }
/* 客の組: 番号(client・セッション・客の表の番号)から */
static inline uint32_t vpart_client(uint32_t idx) { return vpart_own(VPART_CLIENT, idx); }
/* n 語の空きの表を、区画 p がどこから探し始めるか */
static inline uint32_t vpart_from(uint32_t p, uint32_t nw) { return p * nw / vpart_n(); }

/* 区画の数を n(1〜VPART_MAX)にする。組を 1 つずつ渡すので、動いている間でも呼べる(全部のコアが同じ区画の仕事をしていないこと)。
 * 戻り値 = 渡した組の数、-1 = n が範囲の外 */
int vpart_set(uint32_t n);
/* 組 g を区画 to へ渡す。0 = 渡した / 前からそこ、-1 = 範囲の外 */
int vpart_move(uint32_t kind, uint32_t g, uint32_t to);
/* 組を渡すときに呼ぶ関数を加える(同じ関数は 1 度だけ)。0 = 加えた、-1 = 一杯 */
int vpart_on_move(void (*fn)(uint32_t kind, uint32_t g, uint32_t from, uint32_t to));
void vpart_show(void);

/* ---- 区画のロックと独占(段階 29.5c。説明は上)---- */
void vpart_lock(uint32_t kind, uint32_t p);
void vpart_unlock(uint32_t kind, uint32_t p);
/* ファイル k の区画のロック。戻り値 = 区画(vpart_unlock に渡す)*/
static inline uint32_t vpart_flock(const vfs_lkey_t *k) { const uint32_t p = vpart_file(k); vpart_lock(VPART_FILE, p); return p; }
static inline void vpart_funlock(uint32_t p) { vpart_unlock(VPART_FILE, p); }

int  vsec_enter(void);        /* 0 = 入った、-1 = 独占の間(入っていない)*/
/* 渡す先が無いとき(プロトコルのコア・FS の口の中など): 独占が終わるのを待って入る。独占しているコアが止まっていれば、その変更を元へ戻してから
 * 入る。-1 = 戻せない(全部が立て直される)*/
int  vsec_enter_wait(void);
void vsec_leave(void);
/* 区間の中で、ここまでの変更を確定する(要求 1 つを終えて、別のコアや次の要求へ渡す前に。重ねた区間の中なら何もしない。vfs_undo.h)*/
void vsec_point(void);
void vsec_excl_begin(void);   /* 重ねてよい。区間の外なら、終わるまでが 1 つの区間になる(段階 29.6c)*/
void vsec_excl_end(void);
int  vsec_excl(void);         /* このコアが独占しているか */
enum { VSEC_NONE = 0, VSEC_HOME, VSEC_EXCL };   /* VSEC_HOME = プロトコルのコアで、VSEC_EXCL = そこの独占で */
void vsec_want(uint32_t w);
uint32_t vsec_wanted(void);   /* 読んで、無しに戻す */
uint32_t vsec_pending(void);  /* 読むだけ */
/* コア d が止まった(引き継いだコアで)。区間の中で止まっていれば、途中の変更を元へ戻す(段階 29.6a)。戻せなければ vsec_broken が 1 になる */
int  vsec_inside(unsigned c);   /* コア c は区間の中か(止まったコアなら、まだ誰も引き継いでいない)*/
void vsec_core_lost(unsigned d);
int  vsec_broken(void);
/* 網のコア d の停止を引き継いだコアで、運び手の片付けより先に 1 度だけ(tcpq_on_core_lost): vfs_core_lost と vsec_core_lost */
void vpart_net_core_lost(unsigned d);
/* 立て直す役がいるか(core0.c)。いないときに区間の中で止まったら、続けられないのでコントローラの障害にする */
void vsec_set_watched(int on);
/* プロトコルの領域を像へ戻した後に: ロック・区間・独占を初めの状態にする */
void vsec_reboot(void);
extern volatile uint32_t g_vsec_stop;   /* 試験(`netstop <コア> sec`): このコアが、次に区間の中で区画のロックを取った所で自分を止める */
int vpart_is_own(const void *p);   /* 試験用(vfs_part.c)*/
uint32_t vpart_held(void);
uint32_t vpart_nexcl(void);   /* 独占の回数。独占の最中なら ~0 */
extern int g_vpart_nolock;    /* 陰性対照: 区画のロックを取らない */
#endif
