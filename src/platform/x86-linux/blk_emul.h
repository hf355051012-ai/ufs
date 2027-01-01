#ifndef BLK_EMUL_H
#define BLK_EMUL_H
/*=================================================================
 * ブロック側の模擬(PLAN.md 6.1)。blk_api.h の blk_ops_t を x86-linux の上で実装する。
 * ファイル側の外(Linux のシステムコールを使ってよい)。
 *
 * - ボリューム: RAM の上の 1 LBA 520 バイトの並び(mmap)。作ったときは全 LBA が「書いていない」
 *   (データ 0 / guard 0 / app 0 / ref = LBA)。
 * - 完了は**わざと非同期**: 要求を待ち行列に積み、協調ジョブ("blk-emul")が遅延の後に実行して cb を呼ぶ。
 * - 書き込みの PI を**別の実装(1 バイトずつの表引きの CRC16)**で照合し、合わなければ記録する(pistrict で断る)。
 * - 注入: delay(完了の遅延)/ fail(LBA を含む I/O を n 回 EIO)/ pibad(記憶の PI を壊す)/
 *   torn(LBA を含む次の書き込みを、その LBA から k 個だけ書いて BLK_EABORT)/ busy(待ち行列の上限を下げる)。
 * - write log: 完了した書き込みを順に記録し、「k 番目までの書き込みだけが残った像」を別のボリュームに作り直せる。
 * - スナップショット: その時点の全ブロックの写し(読み出し専用のボリューム)。
 * - 二重化: 1 コントローラの実装(相方は居ない)。写しの領域の相方の側の代わりを /dev/shm/ufs_mirror に置き、
 *   ic_mirror_write は溜めるだけ、ic_fence で初めてそこへ写す(段階 6)。起動時は自分の側をそこから作る。
 * - 落ちる注入(段階 6): `blkemul crash`(すぐ)/ `blkemul crash after <n>`(n 個の書き込みの後、次を始める前)。
 * ===============================================================*/
#include <stdint.h>
#include "blk_api.h"

#define BLKEMUL_MAX_VOLS 272u   /* FS 256 個とスナップショット(段階 17.1e。前は 8)*/

/* vol0_mib MiB(データの量)のボリューム 0 を作り、完了のジョブを done_core に立てる。0 = 成功。 */
int  blk_emul_init(uint64_t vol0_mib, unsigned done_core);
const blk_ops_t *blk_emul_ops(void);

/* 実行(PI の照合・写し)を回すコアを変える(SMP、段階 10)。完了の cb は blk_emul_init の done_core のまま
 * (実行のコアと違えば、完了の待ち行列を done_core のジョブが回す)。待ち行列が空のときだけ変えられる。0 = 成功。
 * コアを起こすのは呼び手(smp_boot_cores_upto)。 */
int  blk_emul_set_exec_core(unsigned core);
int  blk_emul_set_self(int on);              /* 段階 29.5e: READ / WRITE を、出したコアがその場で実行する(1)*/
int  blk_emul_self(void);
void blk_emul_exec_lost(unsigned from, unsigned to);
void blk_emul_set_done_core(unsigned core);   /* 段階 12: 完了のジョブの無いコアの完了を返す先(プロトコルのコアの停止)*/
unsigned blk_emul_exec_core(void);

/* シェルの `blkemul ...`(引数の文字列) */
void blk_emul_cmd(const char *args);

/* 注入が効くことを陽性 / 陰性の対で確かめる。0 = 全部合格。 */
int  blk_emul_selftest(void);



/* ---- 試験から使う口(fs_test.c)---- */
int      blk_emul_vol_create(blk_vol_t v, uint64_t mib);
int      blk_emul_vol_create_sparse(blk_vol_t v, uint64_t mib);   /* 触った所だけメモリを使う(大きいボリュームの試験)*/
/* ボリュームを大きくする(nblk = 新しい LBA の数。まばらでなければ、作ったときの大きさ + 4 GiB まで。段階 16.4)*/
int      blk_emul_vol_grow(blk_vol_t v, uint64_t nblk);
uint64_t blk_emul_used(blk_vol_t v, uint64_t from, uint64_t to);   /* [from, to) のうち中身のある(UNMAP されていない)4 KiB の数。止めているときに呼ぶ */
uint64_t blk_emul_touched(blk_vol_t v);   /* まばらなボリュームで、書いたことのある 4 KiB の数 */
uint64_t blk_emul_touched_at(blk_vol_t v, uint64_t i);   /* その i 番目のブロック番号(触った順)*/
/* /dev/shm/ufs_vol<v> に置く(プロセスが落ちても残る。段階 6)。同じ大きさのものが残っていればそのまま使って 1、
 * 新しく作れば 0、失敗は負。blk_emul_vol_delete でファイルも消す */
int      blk_emul_vol_create_shm(blk_vol_t v, uint64_t mib);
void     blk_emul_vol_delete(blk_vol_t v);
int      blk_emul_free_vol(void);                 /* 空いているボリュームの番号(-1 = 無い)*/
int      blk_emul_wl_start(blk_vol_t v);
void     blk_emul_wl_stop(void);
uint64_t blk_emul_wl_count(void);                 /* 完了した書き込みの記録の数 */
int      blk_emul_wl_replay(uint64_t k, blk_vol_t dst);
int      blk_emul_wl_rec(uint64_t i, uint64_t *lba, uint64_t *nblk, int *status);
int      blk_emul_inject_torn(blk_vol_t v, uint64_t lba, uint32_t k);
int      blk_emul_inject_fail(blk_vol_t v, uint64_t lba, uint32_t n);
void     blk_emul_inject_clear(void);
int      blk_emul_copy_vol(blk_vol_t src, blk_vol_t dst);
void     blk_emul_set_reorder(uint32_t max_us, uint32_t seed);   /* 0 = 入れ替えない */
uint64_t blk_emul_reorder_overtakes(void);
/* 段階 12: コア core に完了のジョブを置く(FS のノードのコア。完了は要求を出したコアで呼ぶ)*/
int blk_emul_done_on(unsigned core);

#endif /* BLK_EMUL_H */
