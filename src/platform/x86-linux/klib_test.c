/*=================================================================
 * klib と osal の自己検査(`klib test`)。**自作どうしで比べない**: 書式は glibc の snprintf、
 * メモリの関数は glibc の memcpy などと突き合わせる(このファイルは platform 側なので libc を使ってよい)。
 * ===============================================================*/
#include "klib_test.h"
#include "klib.h"
#include "osal.h"
#include "uart.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int s_fail;
static void kt_report(const char *name, int ok, const char *detail)
{
    uart_printf("  %s %s%s%s\n", ok ? "OK" : "NG", name, detail && *detail ? " -- " : "", detail ? detail : "");
    if (!ok) s_fail++;
}

static uint32_t s_rng = 0x2545F491u;
static uint32_t kt_rand(void) { s_rng ^= s_rng << 13; s_rng ^= s_rng >> 17; s_rng ^= s_rng << 5; return s_rng; }

/* 書式: 同じ書式と引数で kvsnprintf と snprintf を呼んで、文字列と戻り値を比べる */
static int s_fmt_n, s_fmt_bad;
static char s_fmt_first[200];
#define KT_FMT(sz, ...) do { \
    char a[160], b[160]; \
    const int ra = ksnprintf(a, (sz), __VA_ARGS__); \
    const int rb = snprintf(b, (sz), __VA_ARGS__); \
    s_fmt_n++; \
    if (ra != rb || ((sz) > 0 && strcmp(a, b) != 0)) { \
        if (!s_fmt_bad++) snprintf(s_fmt_first, sizeof(s_fmt_first), "%s: k=\"%s\"(%d) libc=\"%s\"(%d)", #__VA_ARGS__, (sz) ? a : "", ra, (sz) ? b : "", rb); \
    } \
} while (0)

static void kt_fmt(void)
{
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
#pragma GCC diagnostic ignored "-Wformat"
#pragma GCC diagnostic ignored "-Wformat-extra-args"
#pragma GCC diagnostic ignored "-Wformat-zero-length"
    s_fmt_n = s_fmt_bad = 0;
    const int iv[] = { 0, 1, -1, 7, 42, -42, 1000, 2147483647, (-2147483647 - 1), 65535, -65536 };
    const char *const ifmt[] = { "%d", "%i", "%5d", "%-5d|", "%05d", "%+d", "% d", "%.3d", "%8.3d", "%-8.3d|", "%.0d",
                                 "%u", "%x", "%X", "%#x", "%#X", "%o", "%#o", "%08x", "%#010x", "%.0x", "%#.0o", "%*d", "%-*d|" };
    for (unsigned f = 0; f < sizeof(ifmt) / sizeof(ifmt[0]); f++) {
        for (unsigned i = 0; i < sizeof(iv) / sizeof(iv[0]); i++) {
            if (strchr(ifmt[f], '*')) KT_FMT(160, ifmt[f], 7, iv[i]);
            else KT_FMT(160, ifmt[f], iv[i]);
        }
    }
    const long long lv[] = { 0, 1, -1, 1234567890123LL, -1234567890123LL, INT64_MAX, INT64_MIN };
    for (unsigned i = 0; i < sizeof(lv) / sizeof(lv[0]); i++) {
        KT_FMT(160, "%lld %llu %llx %llX %20lld %-20lld| %020llu", lv[i], (unsigned long long)lv[i],
               (unsigned long long)lv[i], (unsigned long long)lv[i], lv[i], lv[i], (unsigned long long)lv[i]);
        KT_FMT(160, "%ld %lu %lx", (long)lv[i], (unsigned long)lv[i], (unsigned long)lv[i]);
        KT_FMT(160, "%jd %ju", (intmax_t)lv[i], (uintmax_t)lv[i]);
        KT_FMT(160, "%zu %zx %td", (size_t)lv[i], (size_t)lv[i], (ptrdiff_t)lv[i]);
        KT_FMT(160, "%hd %hu %hhd %hhu %hx", (short)lv[i], (unsigned short)lv[i], (signed char)lv[i], (unsigned char)lv[i], (unsigned short)lv[i]);
    }
    const char *const sv[] = { "", "a", "hello", "日本語の文字列" };
    for (unsigned i = 0; i < sizeof(sv) / sizeof(sv[0]); i++) {
        KT_FMT(160, "[%s] [%10s] [%-10s] [%.2s] [%10.3s] [%-*s] [%.*s]", sv[i], sv[i], sv[i], sv[i], sv[i], 6, sv[i], 1, sv[i]);
    }
    KT_FMT(160, "%c%c%c [%3c] [%-3c] %%", 'a', 'b', 'c', 'x', 'y');
    KT_FMT(160, "%p", (void *)0x1234abcdULL);
    KT_FMT(160, "%20p|%-20p|", (void *)0x7fff0000beefULL, (void *)0x10ULL);
    KT_FMT(160, "no args");
    KT_FMT(160, "");
    /* 切り詰め(size が小さい)と size 0 */
    for (unsigned sz = 0; sz < 12; sz++) KT_FMT(sz, "abc%ddef%s", 12345, "xyz");
#pragma GCC diagnostic pop
    char d[64];
    snprintf(d, sizeof(d), "%d 件", s_fmt_n);
    kt_report("kvsnprintf を glibc の snprintf と突き合わせ(文字列と戻り値)", s_fmt_bad == 0, s_fmt_bad ? s_fmt_first : d);
}

static void kt_mem(void)
{
    static uint8_t a[4096 + 64], b[4096 + 64], c[4096 + 64];
    int ok = 1;
    for (unsigned t = 0; t < 4000 && ok; t++) {
        for (unsigned i = 0; i < sizeof(a); i++) a[i] = (uint8_t)kt_rand();
        memcpy(b, a, sizeof(a));
        memcpy(c, a, sizeof(a));
        const unsigned n = kt_rand() % 4096u, so = kt_rand() % 32u, doff = kt_rand() % 32u;
        switch (t % 5) {
        case 0: kmemcpy(b + doff, a + so, n); memcpy(c + doff, a + so, n); break;
        case 1: kmemmove(b + doff, b + so, n); memmove(c + doff, c + so, n); break;
        case 2: kmemset(b + doff, (int)(t & 0xff), n); memset(c + doff, (int)(t & 0xff), n); break;
        case 3: {
            const int x = kmemcmp(a + so, b + doff, n), y = memcmp(a + so, b + doff, n);
            ok = (x < 0) == (y < 0) && (x > 0) == (y > 0);
            break;
        }
        default: {
            if (n) b[doff + n / 2] ^= 1u;   /* 真ん中の 1 バイトだけ違う */
            const int x = kmemcmp(a + doff, b + doff, n), y = memcmp(a + doff, b + doff, n);
            ok = (x < 0) == (y < 0) && (x > 0) == (y > 0);
            memcpy(c, b, sizeof(b));
            break;
        }
        }
        if (ok) ok = memcmp(b, c, sizeof(b)) == 0;
    }
    const char *s1 = "abcdef", *s2 = "abcdeg", *s3 = "abc";
    char buf[8];
    ok = ok && kstrlen(s1) == 6 && kstrlen("") == 0 && kstrnlen(s1, 3) == 3 && kstrnlen(s1, 30) == 6 &&
         (kstrcmp(s1, s2) < 0) == (strcmp(s1, s2) < 0) && kstrcmp(s1, s1) == 0 &&
         (kstrcmp(s3, s1) < 0) && kstrncmp(s1, s2, 5) == 0 && kstrncmp(s1, s2, 6) < 0 &&
         kstrlcpy(buf, "0123456789", sizeof(buf)) == 10 && strcmp(buf, "0123456") == 0 &&
         kstrlcpy(buf, "xy", sizeof(buf)) == 2 && strcmp(buf, "xy") == 0;
    kt_report("kmemcpy / kmemmove / kmemset / kmemcmp / kstr* を glibc と突き合わせ(4,000 回、ずれ 0〜31)", ok, NULL);
}

static int kt_cmp_u32(const void *a, const void *b)
{
    const uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

static void kt_sort(void)
{
    static uint32_t a[5000], b[5000];
    int ok = 1;
    for (unsigned t = 0; t < 30 && ok; t++) {
        const unsigned n = t < 5 ? t : kt_rand() % 5000u;
        for (unsigned i = 0; i < n; i++) a[i] = b[i] = (t & 1) ? kt_rand() % 50u : kt_rand();
        ksort(a, n, sizeof(a[0]), kt_cmp_u32);
        qsort(b, n, sizeof(b[0]), kt_cmp_u32);
        ok = memcmp(a, b, n * sizeof(a[0])) == 0;
    }
    kt_report("ksort を glibc の qsort と突き合わせ(30 回、重複の多い列を含む)", ok, NULL);
}

static void kt_pi(void)
{
    static uint8_t data[8 * 512], blk[8 * 520], out[8 * 512];
    for (unsigned i = 0; i < sizeof(data); i++) data[i] = (uint8_t)kt_rand();
    kpi_copy_in(blk, data, 8, 1000);
    uint32_t bad = 99;
    int ok = kpi_copy_out(out, blk, 8, 1000, &bad) == KPI_OK && memcmp(out, data, sizeof(data)) == 0;
    /* PI の形: guard はビッグエンディアン、app 0、ref = LBA */
    ok = ok && blk[512 + 2] == 0 && blk[512 + 3] == 0 && kld_be32(&blk[3 * 520 + 516]) == 1003u &&
         kld_be16(&blk[512]) == osal_crc16_t10dif(data, 512);
    const int neg_ok = ok;
    blk[5 * 520 + 100] ^= 0x10u;
    const int g = kpi_copy_out(out, blk, 8, 1000, &bad);
    const uint32_t bad_g = bad;
    blk[5 * 520 + 100] ^= 0x10u;
    const int r = kpi_check(blk, 8, 999, &bad);
    const uint32_t bad_r = bad;
    kpi_gen(blk, 8, 999);
    const int r2 = kpi_check(blk, 8, 999, &bad);
    char d[128];
    snprintf(d, sizeof(d), "壊したデータ -> %d(番号 %u)、LBA ずれ -> %d(番号 %u)、付け直し -> %d", g, bad_g, r, bad_r, r2);
    kt_report("kpi(陰性: 往復で一致 / 陽性: データ 1 ビットで guard、LBA ずれで ref)",
              neg_ok && g == KPI_ERR_GUARD && bad_g == 5 && r == KPI_ERR_REF && bad_r == 0 && r2 == KPI_OK, d);
}

static void kt_osal(void)
{
    {   /* SipHash-2-4: 論文の付録 A と参照の実装の値 */
        uint8_t key[16], in[15];
        for (unsigned i = 0; i < 16; i++) key[i] = (uint8_t)i;
        for (unsigned i = 0; i < 15; i++) in[i] = (uint8_t)i;
        const uint64_t a = ksiphash24(key, in, 15), b = ksiphash24(key, in, 0), c = ksiphash24(key, in, 8);
        key[0] ^= 1u;
        kt_report("ksiphash24(陰性: 参照の値 / 陽性: 鍵の 1 ビットで変わる)",
                  a == 0xa129ca6149be45e5ull && b == 0x726fdb47dd0e0e31ull && c == 0x93f5f5799a932462ull && ksiphash24(key, in, 15) != a, NULL);
    }
    const uint64_t w = osal_wallclock_ns();
    kt_report("osal_wallclock_ns(2024 年より後)", w > 1704067200ull * 1000000000ull, NULL);

    uint8_t r1[32] = { 0 }, r2[32] = { 0 };
    const int a = osal_random(r1, sizeof(r1)), b = osal_random(r2, sizeof(r2));
    kt_report("osal_random(2 回の結果が違う)", a == 0 && b == 0 && memcmp(r1, r2, sizeof(r1)) != 0, NULL);

    void *p = osal_region(OSAL_REGION_TEST, 10000);
    void *q = osal_region(OSAL_REGION_TEST, 10);
    int zero = p != NULL;
    for (unsigned i = 0; zero && i < 10000; i++) zero = ((uint8_t *)p)[i] == 0;
    kt_report("osal_region(4 KiB 揃え・0 埋め・同じ id の 2 回目は NULL・範囲外の id は NULL)",
              p != NULL && ((uintptr_t)p & 4095u) == 0 && zero && q == NULL && osal_region(OSAL_REGION_MAX, 1) == NULL, NULL);

    const char val[] = "export /ufs0 rw";
    char got[64];
    size_t len = sizeof(got);
    const int pr = osal_conf_put("klibtest.conf", val, sizeof(val));
    const int gr = osal_conf_get("klibtest.conf", got, &len);
    size_t small = 4;
    const int big = osal_conf_get("klibtest.conf", got, &small);
    size_t len2 = sizeof(got);
    const int badkey = osal_conf_get("../etc/passwd", got, &len2);
    const int nokey = osal_conf_get("no.such.key", got, &len2);
    kt_report("osal_conf(書いて読める・小さい buf は断る・'/' を含む key と無い key は失敗)",
              pr == 0 && gr == 0 && len == sizeof(val) && memcmp(got, val, len) == 0 && big < 0 && badkey < 0 && nokey < 0, NULL);
}

int klib_selftest(void)
{
    s_fail = 0;
    uart_printf("[klib selftest]\n");
    kt_fmt();
    kt_mem();
    kt_sort();
    kt_pi();
    kt_osal();
    uart_printf("[klib selftest] %s(不合格 %d)\n", s_fail ? "不合格" : "合格", s_fail);
    return s_fail ? -1 : 0;
}
