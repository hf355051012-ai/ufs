/* 陰性対照: 許していない src/ の部品を直接呼ぶ(uart.h はヘッダとしては通るが nm -u で uart_printf が見つかるはず) */
#include "uart.h"
void bad_platform(void) { uart_printf("x\n"); }
