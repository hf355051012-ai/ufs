/*=================================================================
 * osal.h の x86-64 Linux 実装(PLAN.md 4.2)。
 *
 * Linux / libc に依存してよいのは src/platform/x86-linux/ だけ。ここはファイル側(src/fs など)が
 * OS に求めるものを Linux で用意する:
 *   実時刻 = clock_gettime(CLOCK_REALTIME)、乱数 = getrandom()、ログ = klib の書式 + uart_puts、
 *   領域 = 起動時に mmap で 1 回だけ取った領域から切り出す、設定 = ディレクトリの中のファイル、
 *   CRC = vfio_nvme から写した crc32c.c(SSE4.2)/ crc16t10.c(PCLMULQDQ)。
 * ===============================================================*/
#include "osal.h"
#include "klib.h"
#include "uart.h"
#include "crc32c.h"
#include "crc16t10.h"
#include "vfio.h"

#include <time.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/mman.h>

/* ---- 実時刻 ---- */
uint64_t osal_wallclock_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* ---- 乱数 ---- */
int osal_random(void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    while (len) {
        const ssize_t n = getrandom(p, len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

/* ---- ログ ---- */
static volatile int s_log_level = OSAL_LOG_INFO;

void osal_log_set_level(int level) { s_log_level = level; }

void osal_vlog(int level, const char *fmt, va_list ap)
{
    if (level > s_log_level) return;
    static const char *const pre[] = { "[E] ", "[W] ", "[I] ", "[D] " };
    char line[OSAL_LOG_LINE_MAX];
    const size_t np = kstrlcpy(line, pre[level < 0 ? 0 : level > 3 ? 3 : level], sizeof(line));
    kvsnprintf(line + np, sizeof(line) - np, fmt, ap);
    uart_puts(line);   /* 1 行ずつ 1 度に溜めるので、ここのロックは要らない(段階 29.6d で外した)*/
}

void osal_log(int level, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    osal_vlog(level, fmt, ap);
    va_end(ap);
}

/* ---- 止まる ---- */
void osal_panic(const char *msg)
{
    uart_puts("\n[osal_panic] ");
    uart_puts(msg ? msg : "?");
    uart_puts("\n");
    vfio_emergency_stop_dma();   /* NIC が死んだプロセスのメモリへ書き続けないように */
    uart_flush();
    abort();
}

void osal_abort(const char *msg)
{
    (void)!write(2, msg, strlen(msg));
    abort();
}

/* ---- メモリ ----
 * RTOS で起動時に受け取る静的な領域の代わり。最初に使うとき(main が起動時に osal_region_avail() で求める)に
 * 匿名の mmap で 1 回だけ取り、以後は切り出すだけ。触るまで実メモリを食わない。
 * .bss の配列にしないのは、2 GiB を超えると既定のコードモデル(small)でリンクできず、-mcmodel=medium にすると
 * ほかの全部のファイルの大きい配列の扱いまで変わるため(2026-12-03、4 GiB で確かめた)。
 * 大きさはビルドで変えられる(EXTRA_CFLAGS=-DOSAL_ARENA_MIB=4096)。 */
#ifndef OSAL_ARENA_MIB
#define OSAL_ARENA_MIB 1024u   /* 触るまで実メモリは使わない。FS 256 個ではキャッシュを 1 ノード 64 MiB にする(段階 17.1e。前は 256)*/
#endif
#define OSAL_ARENA_BYTES ((size_t)OSAL_ARENA_MIB << 20)
static uint8_t *s_arena;          /* NULL = まだ取っていない */
static int s_arena_failed;        /* 1 = mmap に失敗した(取り直さない)*/
static size_t s_arena_used;
static uint32_t s_region_taken;   /* id ごとのビット */
static smp_spinlock_t s_region_lock;
static struct { uint8_t *p; size_t sz; } s_region[OSAL_REGION_MAX];

/* s_region_lock を持って呼ぶ。取れていれば 0 */
static int arena_map_locked(void)
{
    if (s_arena != NULL) return 0;
    if (s_arena_failed) return -1;
    void *m = mmap(NULL, OSAL_ARENA_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) { s_arena_failed = 1; return -1; }
    s_arena = (uint8_t *)m;   /* mmap は 4 KiB に揃い、0 で埋まっている */
    return 0;
}

void *osal_region(uint32_t id, size_t size)
{
    if (id >= OSAL_REGION_MAX || size == 0) return NULL;
    const size_t sz = (size + 4095u) & ~(size_t)4095u;
    void *p = NULL;
    smp_spin_lock(&s_region_lock);
    if (arena_map_locked() == 0 && !(s_region_taken & (1u << id)) && sz <= OSAL_ARENA_BYTES - s_arena_used) {
        p = &s_arena[s_arena_used];
        s_region[id].p = p;
        s_region[id].sz = sz;
        __atomic_store_n(&s_arena_used, s_arena_used + sz, __ATOMIC_RELEASE);   /* この後で止まっても、使った量だけが進む */
        __atomic_store_n(&s_region_taken, s_region_taken | 1u << id, __ATOMIC_RELEASE);
    } else if ((s_region_taken & (1u << id)) && s_region[id].sz == sz) {
        p = s_region[id].p;   /* 受け取る途中で止まったコアの続きを、ほかのコアがやり直している(段階 29.6d)*/
    }
    smp_spin_unlock(&s_region_lock);
    return p;   /* 匿名の mmap なので 0 で埋まっている(同じ id に違う大きさでは渡さない)*/
}

void osal_locks(void) { smp_lock_reg(&s_region_lock, "region", NULL); }

size_t osal_region_avail(void)
{
    smp_spin_lock(&s_region_lock);
    const size_t a = arena_map_locked() == 0 ? OSAL_ARENA_BYTES - s_arena_used : 0;
    smp_spin_unlock(&s_region_lock);
    return a;
}

/* ---- 設定の永続化 ----
 * UFS_CONF_DIR(既定 ./ufs_conf)の中に key の名前のファイルを置く。書くときは一時ファイルに書いて rename する。 */
static int conf_path(const char *key, char *out, size_t outsz)
{
    const size_t n = kstrnlen(key, OSAL_CONF_KEY_MAX + 1u);
    if (n == 0 || n > OSAL_CONF_KEY_MAX) return -1;
    for (size_t i = 0; i < n; i++) {
        const char c = key[i];
        const int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                       c == '.' || c == '_' || c == '-';
        if (!ok) return -1;
    }
    if (key[0] == '.') return -1;
    const char *dir = getenv("UFS_CONF_DIR");
    if (dir == NULL || !*dir) dir = "./ufs_conf";
    (void)mkdir(dir, 0700);
    const int w = snprintf(out, outsz, "%s/%s", dir, key);
    return (w > 0 && (size_t)w < outsz) ? 0 : -1;
}

int osal_conf_get(const char *key, void *buf, size_t *len)
{
    char path[512];
    if (conf_path(key, path, sizeof(path)) != 0 || len == NULL) return -1;
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || (size_t)st.st_size > *len) { close(fd); return -2; }
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        const ssize_t r = read(fd, (uint8_t *)buf + got, (size_t)st.st_size - got);
        if (r <= 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    *len = got;
    return 0;
}

int osal_conf_put(const char *key, const void *val, size_t len)
{
    char path[512], tmp[520];
    if (conf_path(key, path, sizeof(path)) != 0) return -1;
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    size_t put = 0;
    while (put < len) {
        const ssize_t w = write(fd, (const uint8_t *)val + put, len - put);
        if (w <= 0) { close(fd); unlink(tmp); return -1; }
        put += (size_t)w;
    }
    if (fsync(fd) != 0) { close(fd); unlink(tmp); return -1; }
    close(fd);
    return rename(tmp, path) == 0 ? 0 : -1;
}

/* ---- 速い計算の部品 ---- */
uint32_t osal_crc32c(uint32_t crc, const void *data, size_t len)
{
    return crc32c(crc, data, len);
}

uint16_t osal_crc16_t10dif(const void *data, size_t len)
{
    return crc16_t10dif(data, len);
}

/* 段階 12: コアを止める(引き継ぎの前と試験)。止めたコアは二度と動かない */
#include "smp.h"
void osal_core_halt(unsigned core) { smp_core_halt(core); }
