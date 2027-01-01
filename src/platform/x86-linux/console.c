#include "uart.h"
#include "job.h"
#include "smp.h"

#include <stdint.h>
#include <stdarg.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>

/* ------------------------------------------------------------------ */
/* 基本 I/O: 溜めて、後でジョブが少しずつ書き出す                          */
/* ------------------------------------------------------------------ */
/* **ログを書く側は write を呼ばない。** 以前は 1 文字ごと(標準出力はバッファなし)に write していたので、
 * 接続を受け付けた TCP のログ(1 本 7 行ほど)だけで SMB の step が 50 us を超えた(2026-12-02)。
 * いまは決まった大きさの領域に溜めるだけにし、プロトコルのコアのジョブ(uart_drain_step)が 1 step で
 * UART_DRAIN_CHUNK バイトまで書き出す。RTOS の UART も遅いので、移植先でも同じ形にする。
 * - 溜める前(uart_buffer_start より前: 起動時の自己検査など)はその場で書き出す。
 * - 溢れそうなら、書いた側がその場で全部書き出す(ログは落とさない。回数を数える)。
 * - 終わるとき(exit・_exit の前・osal_panic・致命的なシグナル)は残りを書き出す(uart_flush)。 */
#define UART_RING_BYTES  (1u << 20)        /* 2 の冪(先頭・末尾は 32 ビットで回す)*/
#define UART_DRAIN_CHUNK 4096u
#define UART_LINE_BYTES  256u

static char              s_ring[UART_RING_BYTES];
static volatile uint32_t s_head, s_tail;   /* 書いた位置 / 書き出した位置(UART_RING_BYTES で割った余りが添字)*/
static smp_spinlock_t    s_put_lock;       /* 溜める側どうし */
static smp_spinlock_t    s_out_lock;       /* 書き出す側どうし(ジョブとその場の書き出し)*/
static job_t            *s_drain_job;
static struct { uint64_t bytes, writes, sync_full, max_fill, eagain; } s_ust;

/* 書き出せるだけ書き出す。max = 0 なら全部(EAGAIN なら回して待つ)。s_out_lock を持って呼ぶ。 */
static void ring_out(uint32_t max, int all)
{
    uint32_t done = 0;
    for (;;) {
        const uint32_t h = __atomic_load_n(&s_head, __ATOMIC_ACQUIRE), t = s_tail;
        if (h == t || (!all && done >= max)) return;
        uint32_t n = h - t;
        const uint32_t off = t & (UART_RING_BYTES - 1u);
        if (n > UART_RING_BYTES - off) n = UART_RING_BYTES - off;
        if (!all && n > max - done) n = max - done;
        const ssize_t w = write(1, s_ring + off, n);
        if (w <= 0) {
            if (w < 0 && errno == EAGAIN) { s_ust.eagain++; if (!all) return; continue; }
            if (w < 0 && errno == EINTR) continue;
            __atomic_store_n(&s_tail, h, __ATOMIC_RELEASE);   /* 書けない(閉じた): 捨てる */
            return;
        }
        s_ust.writes++;
        s_ust.bytes += (uint64_t)w;
        done += (uint32_t)w;
        __atomic_store_n(&s_tail, t + (uint32_t)w, __ATOMIC_RELEASE);
    }
}

void uart_flush(void)
{
    smp_spin_lock(&s_out_lock);
    ring_out(0, 1);
    smp_spin_unlock(&s_out_lock);
}

/* 致命的なシグナルの中から: ロックは取らない(落ちたスレッドが持っているかもしれない)。write だけを使う。 */
void uart_flush_unlocked(void)
{
    ring_out(0, 1);
}

static void ring_put(const char *p, uint32_t n)
{
    while (n) {
        smp_spin_lock(&s_put_lock);
        const uint32_t h = s_head, used = h - __atomic_load_n(&s_tail, __ATOMIC_ACQUIRE);
        uint32_t k = UART_RING_BYTES - used;
        if (k > n) k = n;
        for (uint32_t i = 0; i < k; i++) s_ring[(h + i) & (UART_RING_BYTES - 1u)] = p[i];
        __atomic_store_n(&s_head, h + k, __ATOMIC_RELEASE);
        if (used + k > s_ust.max_fill) s_ust.max_fill = used + k;
        smp_spin_unlock(&s_put_lock);
        p += k;
        n -= k;
        if (n) { s_ust.sync_full++; uart_flush(); }   /* 溢れる: その場で書き出して続ける */
    }
    if (s_drain_job == NULL) uart_flush();   /* 溜める前はその場で */
}

static job_result_t uart_drain_step(job_t *self)
{
    uint32_t e = 0u;
    if (__atomic_compare_exchange_n(&s_out_lock, &e, smp_core_index() + 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {   /* その場の書き出しの最中なら次に */
        ring_out(UART_DRAIN_CHUNK, 0);
        smp_spin_unlock(&s_out_lock);
    }
    if (s_head == s_tail) job_park(self, &s_head, &s_tail);   /* 溜まれば次の tick で起きる */
    return JOB_WAITING;
}

/* 段階 12: コア core が止まった(core0.c)。出力のロックを持ったまま止まっていれば外す。ほかのロックと違ってコントローラの障害に
 * しない: 守っているのは試験の出力の溜め場だけ(途中まで溜めた行が欠けても、ファイルの中身や客への応答は食い違わない)*/
void uart_core_lost(unsigned core)
{
    const uint32_t me = core + 1u;
    uint32_t e = me;
    if (__atomic_compare_exchange_n(&s_put_lock, &e, 0u, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        uart_printf("[!] 出力: core%u が溜め場のロックを持ったまま止まっていた。外した\n", core);
    e = me;
    if (__atomic_compare_exchange_n(&s_out_lock, &e, 0u, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        uart_printf("[!] 出力: core%u が書き出しのロックを持ったまま止まっていた。外した\n", core);
}

void uart_buffer_start(void)
{
    if (s_drain_job != NULL) return;
    job_t *j = job_spawn(uart_drain_step, NULL, "uart-drain");
    if (j == NULL) return;   /* ジョブが取れない: その場で書き出すまま */
    job_pin_to_core(j, 0);
    (void)atexit(uart_flush);
    __atomic_store_n(&s_drain_job, j, __ATOMIC_RELEASE);
}

void uart_buffer_show(void)
{
    uart_printf("uart: 溜める領域 %u KiB(%s)、書き出し %llu バイト / write %llu 回、いま %u バイト、最大 %u バイト、"
                "溢れてその場で書き出した %llu 回、EAGAIN %llu 回\n",
                UART_RING_BYTES / 1024u, s_drain_job ? "ジョブで書き出す" : "その場で書き出す",
                (unsigned long long)s_ust.bytes, (unsigned long long)s_ust.writes, (unsigned)(s_head - s_tail),
                (unsigned)s_ust.max_fill, (unsigned long long)s_ust.sync_full, (unsigned long long)s_ust.eagain);
}

/* 1 回の uart_printf / uart_puts の分は、スレッドごとの行の領域にまとめてから溜める(1 文字ごとにロックを取らない)。 */
static __thread char     t_line[UART_LINE_BYTES];
static __thread uint32_t t_n;
static __thread int      t_depth;

static void line_flush(void)
{
    if (t_n) { ring_put(t_line, t_n); t_n = 0; }
}

static void line_begin(void) { t_depth++; }
static void line_end(void) { if (--t_depth == 0) line_flush(); }

void uart_putc(char c)
{
    if (t_n >= UART_LINE_BYTES) line_flush();
    t_line[t_n++] = c;
    if (t_depth == 0) line_flush();
}

/*=================================================================
 * NUL 終端文字列をコンソールへ出力する。
 *
 * 引数:
 *   s - 出力する文字列
 * コール元:
 *   main(), uart_printf(), shell_editor_byte()
 * ===============================================================*/
void uart_puts(const char *s)
{
    if (!s) return;
    line_begin();
    for (const char *p = s; *p; p++) {
        if (*p == '\n') uart_putc('\r');
        uart_putc(*p);
    }
    line_end();
}

/*=================================================================
 * 標準入力を非ブロッキングで覗き、Ctrl+C(0x03)が来ていれば消費して 1 を
 * 返す。長時間ブロックする待ちループからの中断検出に使う。
 *
 * 戻り値:
 *   1=Ctrl+C を検出した、0=何も無い
 * コール元:
 *   tcp_poll_once_ex()
 * ===============================================================*/
volatile int g_uart_abort = 0;

int uart_check_ctrl_c(void)
{
    if (g_uart_abort) {
        g_uart_abort = 0;
        return 1;
    }
    static int inited = 0;
    if (!inited) {
        int fl = fcntl(0, F_GETFL, 0);
        if (fl != -1) {
            (void)fcntl(0, F_SETFL, fl | O_NONBLOCK);
        }
        inited = 1;
    }
    unsigned char ch;
    ssize_t n = read(0, &ch, 1);
    if (n == 1) {
        return (ch == 0x03) ? 1 : 0;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* uart_printf 実装 (uart_shim.c から移植、pl011/telnet 依存を除去)      */
/* ------------------------------------------------------------------ */

/* 符号なし10進をバッファに逆順で書き、桁数を返す(最大10桁) */
static int pf_fmt_uint(uint32_t val, char buf[10])
{
    int n = 0;
    if (val == 0) { buf[n++] = '0'; return n; }
    uint32_t v = val;
    while (v > 0) { buf[n++] = (char)('0' + v % 10); v /= 10; }
    return n;
}

/* 符号なし10進の 64bit 版(最大20桁)。**ポーリング回数のような、32bit だと
 * 数分で一周してしまうカウンタ**のために要る(`jobpark` の step 回数など)。 */
static int pf_fmt_uint64(uint64_t val, char buf[20])
{
    int n = 0;
    if (val == 0) { buf[n++] = '0'; return n; }
    uint64_t v = val;
    while (v > 0) { buf[n++] = (char)('0' + (unsigned)(v % 10u)); v /= 10u; }
    return n;
}

/* 符号なし16進をバッファに逆順で書き、桁数を返す(最大8桁) */
static int pf_fmt_hex(uint32_t val, int upper, char buf[8])
{
    const char *hex = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    int n = 0;
    if (val == 0) { buf[n++] = '0'; return n; }
    uint32_t v = val;
    while (v > 0) { buf[n++] = hex[v & 0xF]; v >>= 4; }
    return n;
}

/* 符号なし16進の 64bit 版(最大16桁) */
static int pf_fmt_hex64(uint64_t val, int upper, char buf[16])
{
    const char *hex = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    int n = 0;
    if (val == 0) { buf[n++] = '0'; return n; }
    uint64_t v = val;
    while (v > 0) { buf[n++] = hex[v & 0xFu]; v >>= 4; }
    return n;
}

/* 逆順バッファをパディング付きで出力(left=1 で左詰め) */
static void pf_emit(char *buf, int n, char pad, int width, int left)
{
    if (!left)
        for (int i = n; i < width; i++) uart_putc(pad);
    for (int i = n - 1; i >= 0; i--) uart_putc(buf[i]);
    if (left)
        for (int i = n; i < width; i++) uart_putc(' ');
}

void uart_printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    line_begin();

    while (*fmt) {
        if (*fmt != '%') {
            if (*fmt == '\n') uart_putc('\r');
            uart_putc(*fmt++);
            continue;
        }
        fmt++;  /* '%' を読み飛ばす */

        int  left  = 0;
        char pad   = ' ';
        int  width = 0;

        if (*fmt == '-') { left = 1; fmt++; }
        if (*fmt == '0' && !left) { pad = '0'; fmt++; }
        while (*fmt >= '0' && *fmt <= '9') { width = width * 10 + (*fmt - '0'); fmt++; }

        int precision = -1;
        if (*fmt == '.') {
            fmt++;
            if (*fmt == '*') {
                precision = va_arg(ap, int);
                fmt++;
            } else {
                precision = 0;
                while (*fmt >= '0' && *fmt <= '9') { precision = precision * 10 + (*fmt - '0'); fmt++; }
            }
        }

        /* **`ll` は 64bit として扱い、単独の `l` は従来どおり読み飛ばす。**
         * 既存の呼び出しは `%lu` に 32bit 値を渡しているので、単独 `l` の
         * 意味を変えると全部壊れる。 */
        int lng = 0;
        if (fmt[0] == 'l' && fmt[1] == 'l') { lng = 1; fmt += 2; }
        else if (*fmt == 'l')               { fmt++; }

        char buf[20];
        int  n;

        switch (*fmt) {
        case 'd': case 'i': {
            int64_t v = lng ? (int64_t)va_arg(ap, long long) : (int64_t)va_arg(ap, int);
            if (v < 0) {
                uart_putc('-');
                if (width > 1) width--;
                n = pf_fmt_uint64((uint64_t)(-v), buf);
            } else {
                n = pf_fmt_uint64((uint64_t)v, buf);
            }
            pf_emit(buf, n, pad, width, left);
            break;
        }
        case 'u':
            n = lng ? pf_fmt_uint64((uint64_t)va_arg(ap, unsigned long long), buf)
                    : pf_fmt_uint((uint32_t)va_arg(ap, unsigned int), buf);
            pf_emit(buf, n, pad, width, left);
            break;
        case 'x':
            n = lng ? pf_fmt_hex64((uint64_t)va_arg(ap, unsigned long long), 0, buf)
                    : pf_fmt_hex((uint32_t)va_arg(ap, unsigned int), 0, buf);
            pf_emit(buf, n, pad, width, left);
            break;
        case 'X':
            n = lng ? pf_fmt_hex64((uint64_t)va_arg(ap, unsigned long long), 1, buf)
                    : pf_fmt_hex((uint32_t)va_arg(ap, unsigned int), 1, buf);
            pf_emit(buf, n, pad, width, left);
            break;
        case 'p': {
            uart_puts("0x");
            uintptr_t v = (uintptr_t)va_arg(ap, void *);
            n = pf_fmt_hex((uint32_t)v, 1, buf);
            pf_emit(buf, n, '0', 8, 0);
            break;
        }
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            int len = 0;
            const char *t = s;
            while (*t && (precision < 0 || len < precision)) { t++; len++; }
            if (!left)
                for (int i = len; i < width; i++) uart_putc(' ');
            for (int i = 0; i < len; i++) uart_putc(s[i]);
            if (left)
                for (int i = len; i < width; i++) uart_putc(' ');
            break;
        }
        case 'c':
            uart_putc((char)va_arg(ap, int));
            break;
        case '%':
            uart_putc('%');
            break;
        default:
            uart_putc('%');
            uart_putc(*fmt);
            break;
        }
        fmt++;
    }

    va_end(ap);
    line_end();
}
