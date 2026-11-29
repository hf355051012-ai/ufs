#ifndef LOCK_TEST_H
#define LOCK_TEST_H
#include <stdint.h>
/* VFS の範囲ロック(vfs_lock.c)をバイトごとの単純な模型と突き合わせる(段階 4)。0 = 合格 */
int lock_model_test(uint32_t seed, int nops);
#endif
