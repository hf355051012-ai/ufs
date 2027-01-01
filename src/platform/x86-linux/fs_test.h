#ifndef FS_TEST_H
#define FS_TEST_H
#include <stdint.h>

/* FS の試験(PLAN.md 7 章の段階 2)。0 = 合格 */
int  fs_model_test(uint32_t seed, int nops, int check_every);
int  fs_crash_test(uint32_t seed, int nops, int stride);
int  fs_nodechg_test(uint32_t seed, int nops, int stride, int few, int big);   /* 段階 29.1。落とした後にノードの数を変えて mount する */
int  fs_lane_test(int nfiles, int phase);   /* レーン(段階 16.2)*/
int  fs_orph_test(int nfiles);
int  fs_snap_link_test(void);   /* U22 */
int  fs_name_test(uint32_t seed, int rounds);
int  fs_ext_test(uint32_t seed, int rounds);
int  fs_big_test(uint32_t gib, uint32_t ag);     /* 大きいボリューム(版 4)*/
int  fs_give_test(int node, int point);           /* AG の譲り渡し(版 4)*/
int  fs_full_test(uint32_t mib, int neg);         /* 一杯に近い FS(U25)*/
int  fs_frag_test(void);                         /* 断片化した空きを使い切れるか(版 4)*/
int  fs_feat_test(void);   /* 版と機能の旗(段階 16.2)*/
int  fs_crash_reuse_test(uint32_t seed, int nops, int stride);   /* 前の FS が残ったボリュームで(U11)*/
int  fs_torn_test(uint32_t seed, int nops);
int  fs_conc_test(uint32_t seed, int nfiles, int rounds);
int  fs_dir_test(uint32_t seed, int n);
int  fs_sb_test(uint32_t seed, int nops);
int  fs_acl_test(void);
int  fs_snap_test(uint32_t seed, int nops, int every, int mode);   /* 段階 7。mode 0 = 陽性、1 = freeze しない、2 = 止めない */
int  fs_busy_test(int nowake);   /* 段階 7。ブロック側に断られた読みが止まらない(nowake = 陰性対照)*/
int  fs_share_test(int nowake);  /* 段階 17.1b。1 つのノードの資源を FS の間で分け合う(nowake = 陰性対照)*/
int  fs_hot_test(uint32_t seed, uint32_t nops, int neg);   /* 同じ少数のファイルに全部の種類の操作を同時に出す */
int  fs_part_test(uint32_t nfs, uint32_t nld);   /* 段階 29.3c: 参加するノードの数 */
int  fs_part_stop_test(void);
int  fs_part_lead_test(int sole);
int  fs_part_off_test(void);
int  fs_max_test(uint32_t nfs, uint32_t ms, int stop);   /* 段階 17.1e: FS を上限の数まで */
int  fs_mff_test(const char *arg);   /* 段階 17.1d: 複数の FS での引き継ぎ・障害 */
int  fs_mfs_test(int noidle);    /* 段階 17.1c。複数の本体の FS を同時に(noidle = 陰性対照)*/
int  fs_only_test(int nocond);   /* U16。同じファイルのときだけ消す(nocond = 陰性対照)*/
int  fs_fwd_gate_test(int hol);  /* U18。転送の門で待つ操作が後ろを止めない(hol = 陰性対照)。1 つのプロセスで 1 回 */
int  fs_gate_test(int nogate);   /* 段階 10。ディレクトリの門と口(nogate = 陰性対照)*/
int  fs_order_test(uint32_t seed0, int count, int nops, uint32_t reorder_us);
int  fs_fsckbad_test(void);              /* 段階 16.3。壊した像を fsck が見つけるか */
int  fs_mkfs_test(int noclear);          /* 段階 16.3。mkfs の途中で落ちた像・書きの失敗(noclear = 陰性対照)*/
int  fs_bal_stop_test(uint32_t seed, int node, const char *point, int unmap_ms);   /* 段階 16.5。併合を起こしながらノードを止める */
int  fs_crash_bal_test(uint32_t seed, int nops, int stride);   /* 段階 16.5。多く作ってから、消す操作を多くした fscrash */
int  fs_bal_test(uint32_t nfiles, int mode);   /* 段階 16.5。消した後の葉の詰まりとブロック側の使用量。mode 1 = 合わせない、2 = メタデータを UNMAP しない */
int  fs_many_test(uint32_t nfiles);      /* 段階 16.3。多数のファイル(葉の詰まり・読みの回数)*/
int  fs_resize_test(uint32_t agb, int point);   /* 段階 16.4。拡張と縮小(I/O を流したまま。point = 最後の AG の所有者を止める点)*/
int  fs_resize_crash(uint32_t seed, int nops, int stride, int nodesc);   /* 拡張と縮小の途中で落ちた像(nodesc = 陰性対照)*/
void fs_cmd(const char *args);
/* NFS の試験用(main の nfs コマンド): ボリューム v を mkfs / mount / unmount する。0 = 成功 */
int  fs_test_mkfs(uint32_t vol, int casefold);   /* casefold: 名前を大小文字を区別せずに引く(D6)*/
int  fs_test_mount(uint32_t vol);
int  fs_test_umount(void);

#endif /* FS_TEST_H */
