/*=================================================================
 * klib: メモリと文字列(libc を使わない)。
 *
 * 速さより「どこでも同じに動く」を優先する素の版。写しだけは READ / WRITE の道に乗るので 32 バイトずつ写す(段階 10)。
 * **ループを memcpy / memset の呼び出しに置き換えさせない**(no-tree-loop-distribute-patterns)。
 * 置き換えられると、RTOS で memcpy を kmemcpy にしたときに自分を呼び続ける。
 * ===============================================================*/
#include "klib.h"

#define KNOLIB __attribute__((optimize("no-tree-loop-distribute-patterns")))

/* 32 バイトずつ → 8 バイトずつ → 1 バイトずつ。__builtin_memcpy は境界を問わず正しく畳まれる(x86 / ARM64 は境界の
 * そろわない読み書き 1 回、境界にうるさい CPU では 1 バイトずつの命令になる)ので、境界の確かめは要らない。
 * 2026-12-08: 前は送り元と送り先が両方 8 バイト境界のときだけ 8 バイトずつ写していた。READ の応答の写し先は RPC / SMB の
 * 頭の後ろで境界がそろわず、1 バイトずつの経路に落ちて、1 MiB の read でファイル側のコアの 48 % を使っていた。 */
typedef struct { uint64_t q[4]; } kmem32_t;

KNOLIB void *kmemcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 32u) {
        kmem32_t v;
        __builtin_memcpy(&v, s, 32);   /* 16 / 32 バイトの読み書きに畳まれる(関数は呼ばない) */
        __builtin_memcpy(d, &v, 32);
        d += 32; s += 32; n -= 32u;
    }
    while (n >= 8u) {
        uint64_t v;
        __builtin_memcpy(&v, s, 8);
        __builtin_memcpy(d, &v, 8);
        d += 8; s += 8; n -= 8u;
    }
    while (n--) *d++ = *s++;
    return dst;
}

KNOLIB void *kmemmove(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0) return dst;
    if (d < s || d >= s + n) return kmemcpy(dst, src, n);
    /* 重なっていて後ろへずらす: 後ろから写す */
    d += n; s += n;
    while (n--) *--d = *--s;
    return dst;
}

KNOLIB void *kmemset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t b = (uint8_t)c;
    if (((uintptr_t)d & 7u) == 0) {
        const uint64_t v = 0x0101010101010101ull * b;
        while (n >= 8u) {
            __builtin_memcpy(d, &v, 8);
            d += 8; n -= 8u;
        }
    }
    while (n--) *d++ = b;
    return dst;
}

KNOLIB int kmemcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    for (; n; n--, x++, y++) {
        if (*x != *y) return (int)*x - (int)*y;
    }
    return 0;
}

size_t kstrlen(const char *s)
{
    const char *p = s;
    while (*p) p++;
    return (size_t)(p - s);
}

size_t kstrnlen(const char *s, size_t max)
{
    size_t n = 0;
    while (n < max && s[n]) n++;
    return n;
}

int kstrcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int kstrncmp(const char *a, const char *b, size_t n)
{
    for (; n; n--, a++, b++) {
        if (*a != *b) return (int)(uint8_t)*a - (int)(uint8_t)*b;
        if (!*a) return 0;
    }
    return 0;
}

size_t kstrlcpy(char *dst, const char *src, size_t size)
{
    const size_t len = kstrlen(src);
    if (size) {
        const size_t c = len < size - 1u ? len : size - 1u;
        kmemcpy(dst, src, c);
        dst[c] = 0;
    }
    return len;
}

/* RTOS など libc の無い環境では、コンパイラが暗黙に呼ぶ 4 つをここから出す。 */
#ifdef KLIB_PROVIDE_MEM
void *memcpy(void *dst, const void *src, size_t n)  { return kmemcpy(dst, src, n); }
void *memmove(void *dst, const void *src, size_t n) { return kmemmove(dst, src, n); }
void *memset(void *dst, int c, size_t n)            { return kmemset(dst, c, n); }
int   memcmp(const void *a, const void *b, size_t n) { return kmemcmp(a, b, n); }
#endif
