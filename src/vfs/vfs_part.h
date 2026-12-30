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
 *   - 項目をつなぐ鎖の頭は区画ごとに持つ。鎖を書き換えるのは、その区画を受け持つコアだけ。
 *   - 区画をまたぐ数・通し番号は原子的に足す。
 *   - 組の受け持ちを変えるときは、各モジュールが vpart_on_move で渡した関数が、その組の項目を前の区画の鎖から外し、次の区画の鎖へ
 *     つなぐ。渡している間は、前と次のどちらの区画も仕事をしていないこと(呼ぶ側が決める)。
 *
 * 段階 29.4 では、プロトコルの処理はまだコア 0 が全部の区画を受け持つ。段階 29.5 で、区画 = コアにする。
 * ===============================================================*/
#include <stdint.h>
#include "klib.h"
#include "vfs_lock.h"

#define VPART_MAX    64u     /* 区画の数の上限(= SMP_MAX_CORES)*/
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
#endif
