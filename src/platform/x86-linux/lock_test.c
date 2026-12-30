/*=================================================================
 * VFS の範囲ロックの模型との突き合わせ(段階 4、`locktest <seed> <回数>`)。
 *
 * 模型: ファイル 2 つ × 持ち主 4 つ × 64 バイトの「その持ち主がそのバイトに持つロックの種類」(0 / 読み / 書き)。
 * 乱数で 置く(読み / 書き)・外す・調べる を出し、両方にかけて比べる:
 *   - 置く / 調べるの衝突の有無が模型と同じ(衝突の相手が本当に衝突していること)
 *   - 毎回、全部の (ファイル, 持ち主, バイト) の種類が模型と同じ(vfs_lock_held)
 *   - 表が正規形(同じ持ち主の項目が重ならない・同じ種類で接していない)
 *   - 外したら notify が呼ばれる / 何も変わらない外しでは呼ばれない
 * 範囲の終わりは 1/8 の割合で VFS_LEND(模型では 63 まで)にする。
 * ===============================================================*/
#include "lock_test.h"
#include "vfs_lock.h"
#include "vfs_part.h"
#include "uart.h"
#include <string.h>

#define LT_FILES  2u
#define LT_OWNERS 4u
#define LT_BYTES  64u

static uint8_t  s_m[LT_FILES][LT_OWNERS][LT_BYTES + 1u];   /* [LT_BYTES] = 64 から後ろ全部(終わりまでの範囲だけが触る)*/
static uint32_t s_rng;
static uint32_t s_notified;

static uint32_t rnd(void) { s_rng ^= s_rng << 13; s_rng ^= s_rng >> 17; s_rng ^= s_rng << 5; return s_rng; }
static void on_notify(const vfs_lkey_t *k) { (void)k; s_notified++; }

static vfs_lkey_t key(uint32_t f) { const vfs_lkey_t k = { 7u, 100u + f * 977u }; return k; }
static uint64_t own(uint32_t o) { return VFS_LOWN_NLM | ((uint64_t)o << 32) | (o * 3u + 1u); }

static int model_conflict(uint32_t f, uint32_t o, uint32_t type, uint32_t s, uint32_t e)
{
    for (uint32_t x = 0; x < LT_OWNERS; x++) {
        if (x == o) continue;
        for (uint32_t b = s; b <= e; b++) {
            const uint8_t t = s_m[f][x][b];
            if (t && (type == VFS_LK_WRITE || t == VFS_LK_WRITE)) return 1;
        }
    }
    return 0;
}

typedef struct { int bad; uint32_t n; } nf_t;
typedef struct { vfs_lkey_t k; vfs_lconf_t l; } ent_t;
static ent_t s_ent[VFS_LOCKS];
static int collect(const vfs_lkey_t *k, const vfs_lconf_t *l, void *arg)
{
    nf_t *a = (nf_t *)arg;
    if (a->n < VFS_LOCKS) { s_ent[a->n].k = *k; s_ent[a->n].l = *l; a->n++; }
    return 0;
}

static int normal_form(void)
{
    nf_t a = { 0, 0 };
    vfs_lock_foreach(collect, &a);
    if (a.n != vfs_lock_count()) return -1;
    for (uint32_t i = 0; i < a.n; i++) {
        for (uint32_t j = i + 1u; j < a.n; j++) {
            const ent_t *x = &s_ent[i], *y = &s_ent[j];
            if (x->k.ino != y->k.ino || x->k.fsid != y->k.fsid || x->l.owner != y->l.owner) continue;
            if (x->l.start <= y->l.end && y->l.start <= x->l.end) return -2;   /* 重なる */
            if (x->l.type == y->l.type &&
                ((x->l.end != VFS_LEND && x->l.end + 1u == y->l.start) || (y->l.end != VFS_LEND && y->l.end + 1u == x->l.start)))
                return -3;   /* まとめていない */
        }
    }
    return 0;
}

int lock_model_test(uint32_t seed, int nops)
{
    s_rng = seed ? seed : 1u;
    memset(s_m, 0, sizeof(s_m));
    vfs_lock_clear();
    vfs_lock_set_notify(on_notify);
    uint32_t sets = 0, conflicts = 0, unlocks = 0, tests = 0, lend = 0;
    int fail = 0;
    for (int i = 0; i < nops && !fail; i++) {
        /* 段階 29.4: 途中でファイルの組をほかの区画へ渡す(区画が 1 つなら何も起きない)*/
        if (i % 7 == 0) { const vfs_lkey_t mk = key(rnd() % LT_FILES); (void)vpart_move(VPART_FILE, vpart_kgrp(&mk), rnd() % vpart_n()); }
        const uint32_t f = rnd() % LT_FILES, o = rnd() % LT_OWNERS;
        uint32_t s = rnd() % LT_BYTES, e = rnd() % LT_BYTES;
        if (s > e) { const uint32_t t = s; s = e; e = t; }
        if (rnd() % 4u == 0) { const uint32_t w = rnd() % 4u; e = s + w < LT_BYTES ? s + w : LT_BYTES - 1u; }   /* 短い範囲を多めに */
        const int to_end = rnd() % 8u == 0;
        const uint64_t ve = to_end ? VFS_LEND : e;
        if (to_end) { e = LT_BYTES; lend++; }
        const vfs_lkey_t k = key(f);
        const uint32_t op = rnd() % 10u;
        vfs_lconf_t c;
        if (op < 5u) {   /* 置く */
            const uint32_t type = rnd() % 2u ? VFS_LK_WRITE : VFS_LK_READ;
            const int mc = model_conflict(f, o, type, s, e);
            uint8_t before[LT_BYTES + 1u];
            memcpy(before, s_m[f][o], LT_BYTES + 1u);
            const uint32_t n0 = s_notified;
            const int r = vfs_lock_set(&k, own(o), type, s, ve, &c);
            sets++;
            if (r < 0) { uart_printf("[locktest] %d 回目: 空きが無い\n", i); fail = 1; break; }
            if ((r == 1) != mc) {
                uart_printf("[locktest] %d 回目: 置くの衝突 %d、模型 %d(ファイル %u 持ち主 %u %s [%u, %u]%s)\n", i, r, mc, f, o,
                            type == VFS_LK_WRITE ? "書き" : "読み", s, e, to_end ? " 終わりまで" : "");
                for (uint32_t x = 0; x < LT_OWNERS; x++) {
                    char line[LT_BYTES + 2u];
                    for (uint32_t b = 0; b <= LT_BYTES; b++) line[b] = "-rw"[s_m[f][x][b]];
                    line[LT_BYTES + 1u] = 0;
                    uart_printf("  模型 持ち主 %u: %s\n", x, line);
                }
                nf_t a = { 0, 0 };
                vfs_lock_foreach(collect, &a);
                for (uint32_t j = 0; j < a.n; j++)
                    if (s_ent[j].k.ino == k.ino)
                        uart_printf("  表 持ち主 %u %s [%llu, %llu]\n", (unsigned)((s_ent[j].l.owner >> 32) & 0xFFu),
                                    s_ent[j].l.type == VFS_LK_WRITE ? "書き" : "読み", (unsigned long long)s_ent[j].l.start,
                                    (unsigned long long)(s_ent[j].l.end == VFS_LEND ? 999u : s_ent[j].l.end));
                fail = 1;
                break;
            }
            if (r == 1) {
                conflicts++;
                if (c.owner == own(o) || !(c.start <= ve && s <= c.end) || (type != VFS_LK_WRITE && c.type != VFS_LK_WRITE)) {
                    uart_printf("[locktest] %d 回目: 衝突の相手がおかしい\n", i); fail = 1; break;
                }
                if (s_notified != n0) { uart_printf("[locktest] %d 回目: 衝突で notify\n", i); fail = 1; break; }
            } else {
                int weakened = 0;
                for (uint32_t b = s; b <= e; b++) { if (before[b] == VFS_LK_WRITE && type == VFS_LK_READ) weakened = 1; s_m[f][o][b] = (uint8_t)type; }
                if (weakened != (s_notified != n0)) { uart_printf("[locktest] %d 回目: 弱めたのに notify が %u\n", i, s_notified - n0); fail = 1; break; }
            }
        } else if (op < 8u) {   /* 外す */
            int had = 0;
            for (uint32_t b = s; b <= e; b++) { if (s_m[f][o][b]) had = 1; s_m[f][o][b] = 0; }
            const uint32_t n0 = s_notified;
            if (vfs_lock_unlock(&k, own(o), s, ve) != 0) { uart_printf("[locktest] %d 回目: 外すが失敗\n", i); fail = 1; break; }
            unlocks++;
            if (had != (s_notified != n0)) { uart_printf("[locktest] %d 回目: 外したのに notify %u(持っていた %d)\n", i, s_notified - n0, had); fail = 1; break; }
        } else {   /* 調べる */
            const uint32_t type = rnd() % 2u ? VFS_LK_WRITE : VFS_LK_READ;
            const int r = vfs_lock_test(&k, own(o), type, s, ve, &c);
            tests++;
            if (r != model_conflict(f, o, type, s, e)) { uart_printf("[locktest] %d 回目: 調べるが %d\n", i, r); fail = 1; break; }
        }
        /* 全部の種類を比べる */
        for (uint32_t ff = 0; ff < LT_FILES && !fail; ff++) {
            const vfs_lkey_t kk = key(ff);
            for (uint32_t oo = 0; oo < LT_OWNERS && !fail; oo++) {
                for (uint32_t b = 0; b <= LT_BYTES; b++) {
                    const uint8_t m = s_m[ff][oo][b];
                    const uint64_t be = b == LT_BYTES ? VFS_LEND : b;   /* 最後の枠 = 64 から終わりまで(いつも一様)*/
                    const int hw = vfs_lock_held(&kk, own(oo), b, be, VFS_LK_WRITE);
                    const int hr = vfs_lock_held(&kk, own(oo), b, be, VFS_LK_READ);
                    if ((m == VFS_LK_WRITE) != hw || (m == VFS_LK_READ) != hr) {
                        uart_printf("[locktest] %d 回目: ファイル %u 持ち主 %u バイト %u: 模型 %u、表 書き %d 読み %d\n", i, ff, oo, b, m, hw, hr);
                        fail = 1;
                        break;
                    }
                }
            }
        }
        const int nf = normal_form();
        if (!fail && nf) { uart_printf("[locktest] %d 回目: 表が正規形でない(%d)\n", i, nf); fail = 1; }
    }
    const uint32_t left = vfs_lock_count();
    vfs_lock_clear();
    vfs_lock_set_notify(NULL);
    uart_printf("[locktest] %s(seed %u、置く %u 回、衝突 %u、外す %u、調べる %u、終わりまで %u、最後の項目 %u)\n",
                fail ? "不合格" : "合格", seed, sets, conflicts, unlocks, tests, lend, left);
    return fail ? -1 : 0;
}
