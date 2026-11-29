/*=================================================================
 * klib: 書式出力(snprintf の部分集合。libc を使わない)。
 *
 * 対応: 変換 d i u x X o c s p %、旗 - 0 + 空白 #、幅(数 / *)、精度(数 / *)、
 *       長さ hh h l ll z t j。浮動小数点(e f g a)と n は持たない(出会ったらそのまま出す)。
 * 振る舞いは C99 に合わせる(試験は `klib test` で glibc の snprintf と突き合わせる)。
 * %p は "0x" + 16 進(NULL も "0x0"。glibc は "(nil)" と出すのでそこだけ違う)。
 * ===============================================================*/
#include "klib.h"

typedef struct {
    char  *buf;
    size_t size;
    size_t pos;      /* 書いたはずの長さ(size を超えても数える) */
} kout_t;

static void kout_c(kout_t *o, char c)
{
    if (o->pos + 1u < o->size) o->buf[o->pos] = c;
    o->pos++;
}

static void kout_n(kout_t *o, char c, int n)
{
    while (n-- > 0) kout_c(o, c);
}

enum { F_MINUS = 1, F_ZERO = 2, F_PLUS = 4, F_SPACE = 8, F_HASH = 16 };

/* 符号なしの値を出す。neg = 負の数の絶対値として渡したか。 */
static void kout_int(kout_t *o, uint64_t v, int neg, unsigned base, int upper,
                     int flags, int width, int prec, char conv)
{
    char tmp[24];
    int n = 0;
    const char *dig = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    if (!(prec == 0 && v == 0)) {
        do { tmp[n++] = dig[v % base]; v /= base; } while (v);
    }
    /* 精度(最小の桁数) */
    int zeros = (prec > n) ? prec - n : 0;
    /* 前置き */
    char pre[3];
    int npre = 0;
    if (conv == 'd' || conv == 'i') {
        if (neg) pre[npre++] = '-';
        else if (flags & F_PLUS) pre[npre++] = '+';
        else if (flags & F_SPACE) pre[npre++] = ' ';
    } else if (flags & F_HASH) {
        if (base == 16 && n > 0 && !(n == 1 && tmp[0] == '0')) { pre[npre++] = '0'; pre[npre++] = upper ? 'X' : 'x'; }
        else if (base == 8 && zeros == 0 && !(n > 0 && tmp[n - 1] == '0')) zeros = 1;
    }
    if (conv == 'p') { pre[npre++] = '0'; pre[npre++] = 'x'; }
    const int body = npre + zeros + n;
    int pad = (width > body) ? width - body : 0;
    /* 0 埋めは精度があるとき・左寄せのときは効かない */
    const int zpad = (flags & F_ZERO) && !(flags & F_MINUS) && prec < 0;
    if (!(flags & F_MINUS) && !zpad) kout_n(o, ' ', pad);
    for (int i = 0; i < npre; i++) kout_c(o, pre[i]);
    if (zpad) kout_n(o, '0', pad);
    kout_n(o, '0', zeros);
    while (n > 0) kout_c(o, tmp[--n]);
    if (flags & F_MINUS) kout_n(o, ' ', pad);
}

int kvsnprintf(char *buf, size_t size, const char *fmt, va_list ap)
{
    kout_t o = { buf, size, 0 };
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') { kout_c(&o, *p); continue; }
        const char *start = p;
        p++;
        int flags = 0;
        for (;; p++) {
            if (*p == '-') flags |= F_MINUS;
            else if (*p == '0') flags |= F_ZERO;
            else if (*p == '+') flags |= F_PLUS;
            else if (*p == ' ') flags |= F_SPACE;
            else if (*p == '#') flags |= F_HASH;
            else break;
        }
        int width = 0;
        if (*p == '*') {
            width = va_arg(ap, int);
            if (width < 0) { flags |= F_MINUS; width = -width; }
            p++;
        } else {
            while (*p >= '0' && *p <= '9') width = width * 10 + (*p++ - '0');
        }
        int prec = -1;
        if (*p == '.') {
            p++;
            if (*p == '*') { prec = va_arg(ap, int); if (prec < 0) prec = -1; p++; }
            else { prec = 0; while (*p >= '0' && *p <= '9') prec = prec * 10 + (*p++ - '0'); }
        }
        /* 長さ: 0=int 1=char 2=short 3=long 4=long long 5=size_t 6=ptrdiff_t 7=intmax_t */
        int len = 0;
        if (*p == 'h') { p++; len = 2; if (*p == 'h') { p++; len = 1; } }
        else if (*p == 'l') { p++; len = 3; if (*p == 'l') { p++; len = 4; } }
        else if (*p == 'z') { p++; len = 5; }
        else if (*p == 't') { p++; len = 6; }
        else if (*p == 'j') { p++; len = 7; }
        const char c = *p;
        switch (c) {
        case 'd': case 'i': {
            int64_t v;
            switch (len) {
            case 1: v = (signed char)va_arg(ap, int); break;
            case 2: v = (short)va_arg(ap, int); break;
            case 3: v = va_arg(ap, long); break;
            case 4: v = va_arg(ap, long long); break;
            case 5: v = (int64_t)va_arg(ap, size_t); break;
            case 6: v = va_arg(ap, ptrdiff_t); break;
            case 7: v = va_arg(ap, long long); break;
            default: v = va_arg(ap, int); break;
            }
            const int neg = v < 0;
            const uint64_t a = neg ? (uint64_t)0 - (uint64_t)v : (uint64_t)v;
            kout_int(&o, a, neg, 10, 0, flags, width, prec, c);
            break;
        }
        case 'u': case 'x': case 'X': case 'o': {
            uint64_t v;
            switch (len) {
            case 1: v = (unsigned char)va_arg(ap, unsigned); break;
            case 2: v = (unsigned short)va_arg(ap, unsigned); break;
            case 3: v = va_arg(ap, unsigned long); break;
            case 4: v = va_arg(ap, unsigned long long); break;
            case 5: v = va_arg(ap, size_t); break;
            case 6: v = (uint64_t)va_arg(ap, ptrdiff_t); break;
            case 7: v = va_arg(ap, unsigned long long); break;
            default: v = va_arg(ap, unsigned); break;
            }
            const unsigned base = (c == 'o') ? 8u : (c == 'u') ? 10u : 16u;
            kout_int(&o, v, 0, base, c == 'X', flags, width, prec, c);
            break;
        }
        case 'p': {
            const uintptr_t v = (uintptr_t)va_arg(ap, void *);
            kout_int(&o, (uint64_t)v, 0, 16, 0, flags & ~(F_HASH | F_PLUS | F_SPACE), width, -1, 'p');
            break;
        }
        case 'c': {
            const char ch = (char)va_arg(ap, int);
            if (!(flags & F_MINUS)) kout_n(&o, ' ', width - 1);
            kout_c(&o, ch);
            if (flags & F_MINUS) kout_n(&o, ' ', width - 1);
            break;
        }
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (s == NULL) s = "(null)";
            int n = 0;
            while (s[n] && (prec < 0 || n < prec)) n++;
            if (!(flags & F_MINUS)) kout_n(&o, ' ', width - n);
            for (int i = 0; i < n; i++) kout_c(&o, s[i]);
            if (flags & F_MINUS) kout_n(&o, ' ', width - n);
            break;
        }
        case '%':
            kout_c(&o, '%');
            break;
        default:
            /* 知らない変換はそのまま出す(引数は読まない) */
            for (const char *q = start; q <= p && *q; q++) kout_c(&o, *q);
            if (!*p) p--;
            break;
        }
    }
    if (size) buf[o.pos < size ? o.pos : size - 1u] = 0;
    return (int)o.pos;
}

int ksnprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = kvsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n;
}
