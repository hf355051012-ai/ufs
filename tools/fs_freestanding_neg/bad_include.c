/* 陰性対照: libc のヘッダを include する(-nostdinc で見つからずに落ちるはず) */
#include <string.h>
int bad_include(const char *s) { return (int)strlen(s); }
