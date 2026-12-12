#ifndef FS_TEST_H
#define FS_TEST_H
#include <stdint.h>

/* FS の試験(PLAN.md 7 章の段階 2)。0 = 合格 */
int  fs_model_test(uint32_t seed, int nops, int check_every);
int  fs_crash_test(uint32_t seed, int nops, int stride);
int  fs_torn_test(uint32_t seed, int nops);
int  fs_conc_test(uint32_t seed, int nfiles, int rounds);
int  fs_dir_test(uint32_t seed, int n);
int  fs_sb_test(uint32_t seed, int nops);
int  fs_acl_test(void);
int  fs_snap_test(uint32_t seed, int nops, int every, int mode);   /* 段階 7。mode 0 = 陽性、1 = freeze しない、2 = 止めない */
int  fs_busy_test(int nowake);   /* 段階 7。ブロック側に断られた読みが止まらない(nowake = 陰性対照)*/
int  fs_gate_test(int nogate);   /* 段階 10。ディレクトリの門と口(nogate = 陰性対照)*/
int  fs_order_test(uint32_t seed0, int count, int nops, uint32_t reorder_us);
void fs_cmd(const char *args);
/* NFS の試験用(main の nfs コマンド): ボリューム v を mkfs / mount / unmount する。0 = 成功 */
int  fs_test_mkfs(uint32_t vol, int casefold);   /* casefold: 名前を大小文字を区別せずに引く(D6)*/
int  fs_test_mount(uint32_t vol);
int  fs_test_umount(void);

#endif /* FS_TEST_H */
