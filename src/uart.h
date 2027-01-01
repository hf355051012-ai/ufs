#ifndef UART_H
#define UART_H

#include <stdarg.h>
#include <stdint.h>

/* 書式出力 (%d %u %x %X %p %s %c %%, 幅/ゼロパディング/-フラグ対応) */
void uart_printf(const char *fmt, ...);

/* 文字列出力 (\n は \r\n に変換) */
void uart_puts(const char *s);

/* 1文字出力 */
void uart_putc(char c);

/* 出力は溜めて、プロトコルのコアのジョブが少しずつ書き出す(uart_buffer_start より前はその場で書き出す)。
 * 終わる前(_exit・abort の前)は uart_flush で残りを書き出す。致命的なシグナルの中からは uart_flush_unlocked。 */
void uart_buffer_start(void);
void uart_core_lost(unsigned core);   /* 段階 12: 止まったコアが持っていた出力のロックを外す */
void uart_buffer_show(void);
void uart_flush(void);
void uart_flush_unlocked(void);

int uart_check_ctrl_c(void);
/* 0 以外なら uart_check_ctrl_c() が Ctrl-C と同じく 1 を返す(SIGINT / 終了の要求で実行中のコマンドを止める)。 */
extern volatile int g_uart_abort;

#endif /* UART_H */
