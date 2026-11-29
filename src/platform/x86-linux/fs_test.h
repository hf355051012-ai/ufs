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
int  fs_order_test(uint32_t seed0, int count, int nops, uint32_t reorder_us);
void fs_cmd(const char *args);
/* NFS の試験用(main の nfs コマンド): ボリューム v を mkfs / mount / unmount する。0 = 成功 */
int  fs_test_mkfs(uint32_t vol);
int  fs_test_mount(uint32_t vol);
int  fs_test_umount(void);

#endif /* FS_TEST_H */
