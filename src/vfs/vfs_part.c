/* プロトコルの状態の受け持ちの表。説明は vfs_part.h */
#include "vfs_part.h"
#include "osal.h"

vpart_t g_vpart;
#define VPART_MOVES 8u
static void (*s_move[VPART_MOVES])(uint32_t kind, uint32_t g, uint32_t from, uint32_t to);
static uint64_t s_moved;

int vpart_on_move(void (*fn)(uint32_t kind, uint32_t g, uint32_t from, uint32_t to))
{
    for (uint32_t i = 0; i < VPART_MOVES; i++) {
        if (s_move[i] == fn) return 0;
        if (s_move[i] == NULL) { s_move[i] = fn; return 0; }
    }
    return -1;
}

int vpart_move(uint32_t kind, uint32_t g, uint32_t to)
{
    if (kind >= VPART_KINDS || g >= VPART_GROUPS || to >= VPART_MAX) return -1;
    const uint32_t from = g_vpart.own[kind][g];
    if (from == to) return 0;
    for (uint32_t i = 0; i < VPART_MOVES && s_move[i]; i++) s_move[i](kind, g, from, to);
    g_vpart.own[kind][g] = (uint8_t)to;
    s_moved++;
    return 0;
}

int vpart_set(uint32_t n)
{
    if (n == 0 || n > VPART_MAX) return -1;
    const uint64_t m0 = s_moved;
    if (n > g_vpart.n) g_vpart.n = n;   /* 増やすときは先に広げる(鎖の頭を見る範囲に、受け取る区画が入っているように)*/
    for (uint32_t k = 0; k < VPART_KINDS; k++)
        for (uint32_t g = 0; g < VPART_GROUPS; g++) (void)vpart_move(k, g, g % n);
    g_vpart.n = n;
    return (int)(s_moved - m0);
}

void vpart_show(void)
{
    for (uint32_t k = 0; k < VPART_KINDS; k++) {
        uint32_t c[VPART_MAX], mn = VPART_GROUPS, mx = 0;
        kmemset(c, 0, sizeof(c));
        for (uint32_t g = 0; g < VPART_GROUPS; g++) c[g_vpart.own[k][g]]++;
        for (uint32_t p = 0; p < vpart_n(); p++) { if (c[p] < mn) mn = c[p]; if (c[p] > mx) mx = c[p]; }
        osal_log(OSAL_LOG_INFO, "vpart: %s: %u 区画、組 %u(1 区画 %u〜%u)、渡した組の合計 %llu\n", k == VPART_FILE ? "ファイルの状態" : "客の状態",
                 vpart_n(), VPART_GROUPS, mn, mx, (unsigned long long)s_moved);
    }
}
