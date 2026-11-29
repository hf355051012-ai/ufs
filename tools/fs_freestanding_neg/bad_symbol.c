/* 陰性対照: libc の関数を自分で宣言して呼ぶ(コンパイルは通るが nm -u で malloc が見つかるはず) */
#include <stddef.h>
void *malloc(size_t n);
void *bad_symbol(void) { return malloc(16); }
