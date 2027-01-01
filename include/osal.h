#ifndef OSAL_H
#define OSAL_H
/*=================================================================
 * **ファイル側が OS に求めるものの全部**(PLAN.md 4.2)。
 *
 * src/fs/ src/vfs/ src/proto/ src/klib/ が使ってよいのは、このヘッダと blk_api.h、
 * TCP(tcp.h)と協調ジョブ(job.h)の API だけ。libc も Linux のシステムコールも使わない
 * (tools/fs_freestanding_check.sh が -ffreestanding -nostdinc でコンパイルし、nm -u で機械的に検査する)。
 *
 * 実装: x86-64 Linux は src/platform/x86-linux/osal_linux.c。RTOS へ移すときは
 * src/platform/<rtos>/ に同じ関数を書く。
 *
 * ここで include するのはコンパイラが持つ freestanding のヘッダ(stdint / stddef / stdarg)と、
 * vfio_nvme から写した timer.h / smp.h / job.h(どれも stdint.h だけに依存する)だけ。
 * ===============================================================*/
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>

/* ---- 単調時計(既存。hal_timer.c)----------------------------------
 * timer_now() はティック、timeout_ms() / get_us_from() などで比べる。
 * **時刻の読み出しは高い環境がある**ので、待ちのループでは数百〜1,024 回に 1 回だけ読む(PLAN.md 4.3)。 */
#include "timer.h"

/* ---- コア / スピンロック(既存。hal_smp.c)-------------------------
 * smp_core_index()、smp_spinlock_t / smp_spin_lock() / smp_spin_unlock()。 */
#include "smp.h"

/* ---- 実行の単位(既存。job.c)--------------------------------------
 * 全部の処理は協調ジョブの上で動く。**1 回の step は 50 us 以内**(D18)。 */
#include "job.h"

/* ---- 実時刻(D10)--------------------------------------------------
 * 1970-01-01 00:00:00 UTC からのナノ秒。FS のタイムスタンプ、NFSv4 / SMB の時刻に使う。
 * 製品ではブロック側の時計を受け取る。単調とは限らない(時刻合わせで戻りうる)ので、
 * 前後の比較には使わない(比較は timer_now())。 */
uint64_t osal_wallclock_ns(void);

/* ---- 乱数 ------------------------------------------------------------
 * 暗号に使える質の乱数で buf を埋める。0 = 成功、負 = 失敗(呼び出し側は失敗を致命的と扱う)。
 * NFSv4 の verifier、SMB のチャレンジ、ファイルハンドルの秘密に使う。 */
int osal_random(void *buf, size_t len);

/* ---- ログ ------------------------------------------------------------
 * 書式は klib の kvsnprintf()(%d %i %u %x %X %p %s %c %% と l / ll / z、幅、0 埋め、'-')。
 * 1 回の呼び出しは OSAL_LOG_LINE_MAX バイトで切る。どのコアから呼んでもよい。 */
enum {
    OSAL_LOG_ERR   = 0,
    OSAL_LOG_WARN  = 1,
    OSAL_LOG_INFO  = 2,
    OSAL_LOG_DEBUG = 3,
};
#define OSAL_LOG_LINE_MAX 512u
void osal_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void osal_vlog(int level, const char *fmt, va_list ap);
/* これより大きい level は出さない(既定 OSAL_LOG_INFO)。 */
void osal_log_set_level(int level);

/* ---- 止まる ------------------------------------------------------------
 * 続けられない不整合。戻らない。x86-linux では NIC の DMA を止めてから abort する。 */
void osal_panic(const char *msg) __attribute__((noreturn));
/* 記録の出力も使えないとき: msg だけを直に書いて止まる */
void osal_abort(const char *msg) __attribute__((noreturn));

/* 応答しないコアを止める(段階 12): 以後そのコアは何も実行しない(x86-linux はスレッドに信号を送り、信号の中で回り続ける)。
 * 呼んだ後にブロック側の core_fence で I/O を締め出す */
void osal_core_halt(unsigned core);

/* ---- メモリ ------------------------------------------------------------
 * **起動時に 1 回だけ**、用途ごとの静的な領域を受け取る(ヒープは使わない)。以後はファイル側が
 * 自分のプールで切り出す。id はファイル側が決める番号(OSAL_REGION_*)で、同じ id を 2 度求めると NULL。
 * 返す領域は 4 KiB に揃え、0 で埋めてある。足りなければ NULL。
 * DMA できる必要はない(NIC へ渡すものは TCP が再送スロットへ写す)。 */
enum {
    OSAL_REGION_FS_CACHE = 0,   /* FS のメタデータのキャッシュ */
    OSAL_REGION_FS_OPCTX = 1,   /* op_ctx のプール */
    OSAL_REGION_PROTO    = 2,   /* プロトコル層(接続ごとのバッファ、DRC など) */
    OSAL_REGION_VFS      = 3,   /* VFS の状態(open / lock / lease) */
    OSAL_REGION_FS_SNAP  = 4,   /* 使わない(段階 17.1b から、スナップショットの FS は本体のキャッシュを分け合う) */
    OSAL_REGION_FS_NODE  = 5,   /* 複数コアの node 1.. の FS のキャッシュ(段階 12) */
    OSAL_REGION_TEST     = 15,  /* 試験用 */
    OSAL_REGION_MAX      = 16,
};
void *osal_region(uint32_t id, size_t size);
/* 使える残り(バイト)。診断用。 */
size_t osal_region_avail(void);

/* ---- 設定の永続化 ------------------------------------------------------
 * エクスポートの一覧、利用者の対応付け、鍵。key は英数字と '.' '_' '-' だけ、63 文字まで。
 * get: *len に buf の大きさを入れて呼ぶと、読んだ長さが返る。0 = 成功、負 = 無い / 大きすぎる。
 * 製品ではブロック側の構成情報の領域。**I/O の経路からは呼ばない**(同期で遅いかもしれない。
 * 起動時と管理の操作のときだけ)。 */
#define OSAL_CONF_KEY_MAX 63u
int osal_conf_get(const char *key, void *buf, size_t *len);
int osal_conf_put(const char *key, const void *val, size_t len);

/* ---- 速い計算の部品 ----------------------------------------------------
 * 機種ごとに速い実装がある計算(x86 は SSE4.2 の crc32 命令 / PCLMULQDQ)。RTOS の CPU が違っても
 * 関数の形は同じにする。klib は C の素の版を持たない(必要になったら klib に足し、ここから選ぶ)。
 *
 * osal_crc32c(): Castagnoli。**生の実行中の値**を返す(初期値 0xFFFFFFFF を渡し、最後に ~ を取る)。
 * osal_crc16_t10dif(): T10-DIF の guard(多項式 0x8BB7、初期値 0、反射なし)。512 バイトで約 50 ns。 */
uint32_t osal_crc32c(uint32_t crc, const void *data, size_t len);
uint16_t osal_crc16_t10dif(const void *data, size_t len);

#endif /* OSAL_H */
