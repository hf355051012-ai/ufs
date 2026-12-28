#ifndef SHARE_TEST_H
#define SHARE_TEST_H
#include "vfs.h"
/* 段階 17.2: エクスポートと共有の表・ファイルハンドルの検査値の自己検査(先に nfs start noboot。4,096 個を足して消す)。戻り値 = NG の数 */
int share_test_run(vfs_fs_t fs);
/* main.c: FS の根から path を辿る(mk = 無ければ作る)*/
int share_walk(vfs_fs_t fs, const char *path, int mk, vfs_fh_t *fh);
#endif
