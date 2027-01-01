#ifndef VFS_UNDO_H
#define VFS_UNDO_H
/*=================================================================
 * 取り消しの記録(段階 29.6a、PLAN.md 3.8 の (4) と (8e))。
 *
 * コアが、プロトコルの状態を変えている途中(vfs_part.h の区間の中)で止まったとき、引き継ぐコアが、書き換えた場所を元の値へ戻す。
 * 戻れば、その要求は始まっていなかったことになり、プロトコル全体を立て直さなくてよい。
 *
 * 記録の取り方: **書く場所を人が列挙しない。** 状態を書くファイルを `-fsanitize=kernel-address`(関数を呼ぶ形、書きだけ)で
 * コンパイルすると、コンパイラが書き込み 1 つずつの直前に __asan_store*(番地)を入れる。この関数を vfs_undo.c が用意し、プロトコルの
 * 領域への書きなら元の値を控える。検査の道具(ASan の実行時の部品)は使わない。GCC と clang の両方が同じ形を出せる。
 *   - この頭のファイルを、対象の .c の**一番初めに** include すること。原子的な加減算・印・交換と、kmemcpy などを、記録を取る版に替える。
 *   - 対象の外の関数にプロトコルの領域を書かせるとき(osal_random など)は、呼ぶ前に vundo_note(番地, 長さ)。
 *   - 外への取り消せない変更(相方への送り・FS の側の数え・客への呼び戻し・待っている処理を起こす)の前には vundo_split。
 *
 * 戻せるための決まり:
 *   - 単位 = 区間に入ってから出るまで。途中で vsec_point を呼べば、そこで確定して次の単位になる(要求 1 つを終えるごと)。
 *   - **単位の途中で放したロックは、確定するまで実際には放さない**(放すと、ほかのコアが同じ場所を書き換え、元の値へ戻せなくなる)。
 *     同じロックは、待たずに取り直せる。別のロックを待つことになったら、放し残しているロックを放してから待つ(互いに待ち合わない
 *     ように)。このときだけは元へ戻せない(split)。その単位の間に止まれば、今までどおり全体を立て直す。
 *   - 表の空き(kpool_put)と、ほかのコアに場所を渡す印(vundo_late8)も、確定するときに行う。
 *   - 原子的な加減算は、値ではなく差を控える(ほかのコアの分を消さない)。操作と記録の間で止まると 1 つだけ合わなくなるので、
 *     数えは多いほうへ、表の空きは「使っている」ほうへずれる順にする(足りなくなるだけで、二重には使わない)。
 *   - 番号を配る数え(世代・識別子・暗号の nonce)は戻さない: vundo_seq を使う。
 * ===============================================================*/
#include <stdint.h>
#include <stddef.h>
#include "osal.h"
#include "klib.h"
#include "kpool.h"
#include "klock.h"
#include "kcmem.h"

/* ---- 区間の側(vfs_part.c が呼ぶ)---- */
void vundo_begin(void);
void vundo_commit(void);      /* 確定して、次の単位を始める。ロックを持ったままでもよい(持ったものは残る)*/
void vundo_end(void);
void vundo_split(void);       /* この単位は元へ戻せない(取り消せない変更をする前に呼ぶ)*/
/* 止まったコア d の単位を元へ戻す。0 = 戻した / 戻すものが無い、-1 = 戻せない(全体を立て直す)。どのコアから何度呼んでもよい */
int  vundo_recover(unsigned d);
void vundo_reset(void);       /* 立て直した後に */
void vundo_region(void *base, size_t len);   /* 記録を取る領域(platform が初めに渡す)*/
int  vundo_pending(volatile uint32_t *l);    /* このコアが放し残しているロックか */
/* コア d の、最後の単位の番号と、最後に元へ戻した単位の番号(0 = 無い)。0 = 分かった、-1 = まだ単位の途中(戻していない)*/
int  vundo_units(unsigned d, uint32_t *seq, uint32_t *rb);
int  vundo_late_submit(void *sh, void *op, uint32_t snap);   /* FS への操作を、確定するときに出す。0 = 単位の外など(すぐに出す)*/
int  vundo_kicked(void);      /* 確定で操作を出した(1 度だけ 1 を返す)*/
int  vundo_ready(void);       /* 記録を取る形で作られ、領域を渡されている */
void vundo_show(void);

/* ---- 状態を書く側 ---- */
int  vundo_lock(volatile uint32_t *l);       /* klock_take と同じ */
void vundo_unlock(volatile uint32_t *l);
void vundo_note(void *p, size_t n);          /* 記録を取る領域の中なら控える */
void vundo_keep(void *p, size_t n);          /* どこでも控える(要求の枠など。片付けが見る欄)*/
void vundo_late8(uint8_t *p, uint8_t v);     /* 確定するときに *p = v(場所をほかのコアへ渡す印)*/
uint32_t vundo_pool_take(uint64_t *bm, uint32_t n, uint32_t from);
void     vundo_pool_put(uint64_t *bm, uint32_t i);
uint64_t vundo_add(volatile void *p, uint32_t sz, uint64_t d);     /* 戻り値 = 前の値 */
uint64_t vundo_sub(volatile void *p, uint32_t sz, uint64_t d);
uint64_t vundo_or(volatile void *p, uint32_t sz, uint64_t m);
uint64_t vundo_and(volatile void *p, uint32_t sz, uint64_t m);
uint64_t vundo_seq(uint64_t *p);      /* 通し番号・nonce: 1 進めて新しい値を返す。**元へ戻しても番号は戻さない** */
uint32_t vundo_seq32(uint32_t *p);
int      vundo_cas(volatile void *p, uint32_t sz, void *exp, uint64_t want);
void *vundo_memcpy(void *d, const void *s, size_t n);
void *vundo_memmove(void *d, const void *s, size_t n);
void *vundo_memset(void *d, int c, size_t n);

/* ---- 試験 ---- */
extern int g_vundo_off;       /* 1 = 記録を取らない(どの単位も戻せない。前の形)*/
extern int g_vundo_leak;      /* 1 = 単位の外でプロトコルの領域に書いた所を数える(包み忘れの検査。段階 29.6c)*/
void vundo_leak_show(void);
extern int g_vundo_neg;       /* 陰性対照: 控えを 16 個に 1 個落とす */
/* コア c を、区間の中の n 個目の点(書き込み・ロック・確定の 1 段ずつ)で止める。fn があれば、止める代わりに呼ぶ(戻れば、そのまま続ける)*/
void vundo_stop_at(unsigned c, uint32_t n, void (*fn)(void));
extern void (*g_vundo_probe)(int when);   /* 0 = 単位の初め、1 = 確定の直前(控えの漏れの検査)*/
int vundo_covers(const void *p);          /* いまの単位で *p(1 バイト)の元の値を控えたか */
int vundo_is_seq(const void *p);          /* *p を含む 8 バイトに、vundo_seq で進めた番号があるか(最近の 16 か所)*/
int vundo_on(void);                       /* このコアは、元へ戻せる単位の中か */
uint64_t vundo_others(void);              /* ほかのコアが確定した単位の数の合計。いま書いているコアがあれば ~0 */
uint64_t vundo_undone(unsigned c);        /* コア c の単位を元へ戻した回数 */

/* **静的な変数へ直接書くと、コンパイラは直前の呼び出しを入れない**(番地が決まっていて、検査の要が無いと見る。GCC の決まり。段階 29.6c、U35)。
 * 要求を処理する間に変える静的な変数は、宣言のすぐ次の行に `#define s_x VU_ST(s_x)` と書く(番地を分からなくするので、呼び出しが入る。同じ名前の
 * マクロは中で二度展開されない)。書き忘れは tools/undo_static_check.py が見つける */
#define VU_ST(v) (*__extension__({ __typeof__(&(v)) p_ = &(v); __asm__("" : "+r"(p_)); p_; }))

#ifndef VUNDO_SELF
#define kpool_take(b, n, f)  vundo_pool_take((b), (n), (f))
#define kpool_put(b, i)      vundo_pool_put((b), (i))
#define kpool_claim(b, i)    ((vundo_or(&(b)[(i) >> 6], 8u, 1ull << ((i) & 63u)) >> ((i) & 63u) & 1u) == 0u)
#define kpool_off(b, i)      ((void)vundo_and(&(b)[(i) >> 6], 8u, ~(1ull << ((i) & 63u))))
#define kcnt_add(c, at, d)   ((void)vundo_add(&(c)[(at) % KCNT_N].v, 8u, (uint64_t)(int64_t)(d)))
#define klock_take(l)        vundo_lock(l)
#define klock_give(l)        vundo_unlock(l)
#define kmemcpy(d, s, n)     vundo_memcpy((d), (s), (n))
#define kmemmove(d, s, n)    vundo_memmove((d), (s), (n))
#define kmemset(d, c, n)     vundo_memset((d), (c), (n))
/* 引数を 2 回評価する: 副作用のある式を渡さない */
#define osal_random(p, n)    (vundo_note((p), (n)), (osal_random)((p), (n)))
#define VU_T(p) __typeof__(+*(p))
#define VU_M(p, x) __extension__({ const VU_T(p) r_ = (VU_T(p))((x) & (~0ull >> (64u - 8u * sizeof(*(p))))); r_; })
#define __atomic_fetch_add(p, v, o)  VU_M(p, vundo_add((p), sizeof(*(p)), (uint64_t)(v)))
#define __atomic_add_fetch(p, v, o)  VU_M(p, vundo_add((p), sizeof(*(p)), (uint64_t)(v)) + (uint64_t)(v))
#define __atomic_fetch_sub(p, v, o)  VU_M(p, vundo_sub((p), sizeof(*(p)), (uint64_t)(v)))
#define __atomic_sub_fetch(p, v, o)  VU_M(p, vundo_sub((p), sizeof(*(p)), (uint64_t)(v)) - (uint64_t)(v))
#define __atomic_fetch_or(p, v, o)   VU_M(p, vundo_or((p), sizeof(*(p)), (uint64_t)(v)))
#define __atomic_fetch_and(p, v, o)  VU_M(p, vundo_and((p), sizeof(*(p)), (uint64_t)(v)))
#define __atomic_compare_exchange_n(p, e, d, w, s, f) vundo_cas((p), sizeof(*(p)), (e), (uint64_t)(d))
#endif
#endif
