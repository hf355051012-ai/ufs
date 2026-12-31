/* コアの数で大きさが決まるメモリの切り分け(段階 29.2)。
 *
 * 起動時に 1 つの領域を受け取り、決まった順に切り分ける。各モジュールは「何をいくつ要るか」を 1 つの関数(xxx_cmem)に書き、
 * 同じ関数を 2 回通す: 1 回目は領域なし(base = NULL)で大きさだけを足し、2 回目に領域から取る。大きさの計算が 2 か所に
 * 分かれないので、別のコアの数(64 個など)の必要量も、同じ関数で確かめられる(`memplan 64`)。
 *
 * 領域は 0 で埋まっていて、キャッシュ行に揃っていること。返すことはない(大きさは起動時に決まり、動いている間は変わらない)。 */
#ifndef KCMEM_H
#define KCMEM_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *base;      /* NULL = 大きさだけを計算する */
    size_t   size, used;
    unsigned ncores;    /* コアの数 */
    unsigned nnodes;    /* FS のノードの数の上限 */
    unsigned nshare;    /* 総量を分ける数(ふつうは nnodes。試験で大きくすると、コアの多い装置の取り分で動く)*/
    int      show;      /* 1 = 内訳を書き出す */
} cmem_t;

/* bytes を 64 バイトに揃えて取る。領域なしのとき・足りないときは NULL(足りなければ used が size を超えるので、呼び出し側が分かる)*/
void *cmem_take(cmem_t *m, size_t bytes, const char *name);

/* 変数 var(要素へのポインタ)に n 個分を入れる。領域なしのときは var を変えない */
#define CMEM(m, var, n, name) do { void *p_ = cmem_take((m), (size_t)(n) * sizeof(*(var)), (name)); if (p_) (var) = (__typeof__(var))p_; } while (0)

/* 総量 total をコアの数で分ける。1 コアの取り分は、上限 cap(今までの 1 コアの値)と下限 floor の間 */
static inline uint32_t cmem_share(uint32_t total, unsigned n, uint32_t floor, uint32_t cap)
{
    uint32_t v = total / (n ? n : 1u);
    if (v < floor) v = floor;
    return v > cap ? cap : v;
}

/* 切り分ける関数の一覧(main.c が同じ順で 2 回通す)*/
void kpar_cmem(cmem_t *m);
void krb5_ap_cmem(cmem_t *m);
void job_cmem(cmem_t *m);
void fs_cmem(cmem_t *m);
void rpc_svc_cmem(cmem_t *m);
void smb_svc_cmem(cmem_t *m);
void vundo_cmem(cmem_t *m);
#endif
