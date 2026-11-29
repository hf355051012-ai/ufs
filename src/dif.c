/*=================================================================
 * RAM ディスクの保護情報(T10-DIF)の付与・照合と、その統計。仕組みは dif.h。
 * RAM ディスクは 1 ブロック 520 バイト(データ 512 + PI 8)。
 * ===============================================================*/
#include "dif.h"
#include "crc32c.h"
#include "uart.h"
#include "timer.h"

volatile uint32_t g_dif_mode = DIF_MODE_ON;
volatile uint32_t g_dif_fail_next;
dif_stat_t g_dif_stat[SMP_MAX_CORES];
dif_region_t g_dif_regions[DIF_MAX_REGIONS];
volatile uint32_t g_dif_nregions;

/*=================================================================
 * nblk 個のブロックに PI(8 バイト = guard / app tag 0 / ref tag)を付ける。
 * ref tag は Type 1 と同じく LBA の下位 32 ビット(ref から 1 ずつ増やす)。すべてビッグエンディアン。
 * 引数:
 *   blk  - 先頭ブロックの実際の場所(データ 512 + PI 8 が nblk 個並ぶ)
 *   nblk - ブロック数
 *   ref  - 先頭ブロックの ref tag
 * 戻り値: なし
 * コール元: dif_store()
 * ===============================================================*/
void dif_gen(volatile uint8_t *blk, uint32_t nblk, uint32_t ref)
{
    for (uint32_t b = 0; b < nblk; b++, ref++) {
        volatile uint8_t *p = blk + (size_t)b * DIF_STRIDE;
        uint16_t g = crc16_t10dif(p, DIF_BLOCK);
        uint64_t v = ((uint64_t)g << 48) | (uint64_t)ref;          /* app tag 0 */
        *(volatile uint64_t *)(p + DIF_BLOCK) = __builtin_bswap64(v);
    }
}

/*=================================================================
 * nblk 個のブロックの PI を照合する。app tag が 0xFFFF のブロックは照合しない(T10 の逃げ)。
 * 引数:
 *   blk, nblk, ref - dif_gen() と同じ
 *   bad  - 最初に合わなかったブロックの番号(NULL 可)
 * 戻り値: DIF_OK / DIF_ERR_GUARD / DIF_ERR_REF
 * コール元: dif_load()
 * ===============================================================*/
int dif_check(const volatile uint8_t *blk, uint32_t nblk, uint32_t ref, uint32_t *bad)
{
    for (uint32_t b = 0; b < nblk; b++, ref++) {
        const volatile uint8_t *p = blk + (size_t)b * DIF_STRIDE;
        uint64_t v = __builtin_bswap64(*(const volatile uint64_t *)(p + DIF_BLOCK));
        if (((v >> 32) & 0xFFFFu) == 0xFFFFu)
            continue;
        uint16_t g = crc16_t10dif(p, DIF_BLOCK);
        if ((uint16_t)(v >> 48) != g) {
            if (bad) *bad = b;
            return DIF_ERR_GUARD;
        }
        if ((uint32_t)v != ref) {
            if (bad) *bad = b;
            return DIF_ERR_REF;
        }
    }
    return DIF_OK;
}

/* 論理位置でもよい p の CRC32C(dif.h) */
uint32_t dif_lcrc32c(uint32_t crc, const volatile void *p, uint32_t n)
{
    const uint8_t *s = (const uint8_t *)(uintptr_t)p;
    while (n) {
        uint32_t c;
        const uint8_t *q = (const uint8_t *)(uintptr_t)dif_lmap(s, &c);
        if (c > n) c = n;
        crc = crc32c(crc, q, c);
        s += c; n -= c;
    }
    return crc;
}

/*=================================================================
 * 0 で埋めたブロックの PI を置く(0 の 512 バイトの CRC16 は 0)。
 * 引数: disk - 記憶域の先頭、slba / nlb - 範囲
 * 戻り値: なし
 * コール元: Write Zeroes / Deallocate、名前空間の作り直し
 * ===============================================================*/
void dif_set_zero(volatile uint8_t *disk, uint64_t slba, uint64_t nlb)
{
    if (!disk)
        return;
    for (uint64_t b = 0; b < nlb; b++)
        *(volatile uint64_t *)dif_pi(disk, slba + b) = __builtin_bswap64((uint64_t)(uint32_t)(slba + b));
}

/*=================================================================
 * Copy: [src_lba, +nlb) のブロックを PI ごと [dst_lba, +nlb) へ写し(重なってよい)、写し先の ref を
 * 写し先の LBA にする。guard はデータと一緒に動くので元のまま。
 * 引数: disk - 記憶域の先頭、dst_lba / src_lba / nlb - 範囲
 * 戻り値: なし
 * コール元: nvmet_copy_apply()、nvmetr の Copy
 * ===============================================================*/
void dif_copy_blocks(volatile uint8_t *disk, uint64_t dst_lba, uint64_t src_lba, uint64_t nlb)
{
    if (!disk || dst_lba == src_lba || nlb == 0)
        return;
    memmove((void *)(uintptr_t)dif_blk(disk, dst_lba), (const void *)(uintptr_t)dif_blk(disk, src_lba),
            (size_t)DIF_DISK_BYTES(nlb));
    for (uint64_t b = 0; b < nlb; b++) {
        volatile uint64_t *pp = (volatile uint64_t *)dif_pi(disk, dst_lba + b);
        uint64_t v = __builtin_bswap64(*pp);
        if (((v >> 32) & 0xFFFFu) == 0xFFFFu)
            continue;   /* 照合しない印は残す */
        v = (v & 0xFFFFFFFF00000000ull) | (uint32_t)(dst_lba + b);
        *pp = __builtin_bswap64(v);
    }
}

void dif_stat_show(void)
{
    uint64_t t[8] = {0};
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
        const dif_stat_t *s = &g_dif_stat[c];
        t[0] += s->gen_blocks; t[1] += s->chk_blocks; t[2] += s->hw_gen_blocks; t[3] += s->hw_chk_blocks;
        t[4] += s->err_guard; t[5] += s->err_ref; t[6] += s->hw_err; t[7] += s->sig_wait;
    }
    uart_printf("ramdif: 付与 CPU %llu / HCA %llu ブロック、照合 CPU %llu / HCA %llu ブロック\n",
                (unsigned long long)t[0], (unsigned long long)t[2],
                (unsigned long long)t[1], (unsigned long long)t[3]);
    uart_printf("ramdif: 照合の失敗 guard %llu / ref %llu / HCA %llu、署名 mkey の空き待ち %llu\n",
                (unsigned long long)t[4], (unsigned long long)t[5], (unsigned long long)t[6],
                (unsigned long long)t[7]);
}

void dif_stat_clear(void)
{
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
        dif_stat_t *s = &g_dif_stat[c];
        s->gen_blocks = s->chk_blocks = s->hw_gen_blocks = s->hw_chk_blocks = 0;
        s->err_guard = s->err_ref = s->hw_err = s->sig_wait = 0;
    }
}

/* 記憶域の全部の PI を今のデータから作る */
static void region_gen(const dif_region_t *r)
{
    for (uint64_t b = 0; b < r->nblk; b += 65536u) {
        uint64_t n = (r->nblk - b < 65536u) ? (r->nblk - b) : 65536u;
        dif_gen(dif_blk(r->disk, b), (uint32_t)n, (uint32_t)b);
    }
}

/*=================================================================
 * 520 バイトのブロックの記憶域を登録し、今のデータから PI を作る。登録済みの disk なら何もしない
 * (別のターゲットが同じ RAM ディスクを使い始めても、動いている書き込みの PI を作り直さない)。
 * 引数: disk - 記憶域の先頭(DIF_DISK_BYTES(nblk) バイト)、nblk - ブロック数
 * 戻り値: なし
 * コール元: nvmet_job_start()、scsi_set_lun()、nvmet_rdma の RAM ディスクの用意
 * ===============================================================*/
void dif_region_add(volatile uint8_t *disk, uint64_t nblk)
{
    if (!crc16_t10dif_ready())
        crc16_t10dif_init();
    for (unsigned i = 0; i < g_dif_nregions; i++)
        if (g_dif_regions[i].disk == disk)
            return;
    if (g_dif_nregions >= DIF_MAX_REGIONS) {
        uart_printf("[!] ramdif: 記憶域を登録できない(上限 %u)\n", DIF_MAX_REGIONS);
        return;
    }
    dif_region_t *r = &g_dif_regions[g_dif_nregions];
    r->disk = disk;
    r->nblk = nblk;
    region_gen(r);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    g_dif_nregions = g_dif_nregions + 1u;
}

/*=================================================================
 * 登録した記憶域の PI を、今のデータから全部作り直す(ramdif を off から戻したとき)。
 * 引数: なし
 * 戻り値: 作り直したブロック数
 * コール元: シェルの ramdif
 * ===============================================================*/
uint64_t dif_resync_all(void)
{
    uint64_t total = 0;
    for (unsigned i = 0; i < g_dif_nregions; i++) {
        region_gen(&g_dif_regions[i]);
        total += g_dif_regions[i].nblk;
    }
    return total;
}

/*=================================================================
 * 付与と照合の速さを測る(最初に登録した記憶域の先頭 64MiB を、今のデータのまま 3 回ずつ)。
 * PI は同じ値で書き直すだけなので中身は変わらない。
 * 引数: なし
 * 戻り値: なし
 * コール元: シェルの ramdif bench
 * ===============================================================*/
void dif_bench(void)
{
    if (g_dif_nregions == 0) {
        uart_printf("ramdif bench: PI を持つ記憶域が無い(nvmet / nvmetrdma の後に打つ)\n");
        return;
    }
    const dif_region_t *r = &g_dif_regions[0];
    uint64_t nblk = r->nblk < 131072u ? r->nblk : 131072u;
    for (int k = 0; k < 3; k++) {
        uint64_t t0 = timer_now();
        dif_gen(r->disk, (uint32_t)nblk, 0);
        uint64_t t1 = timer_now();
        uint32_t bad;
        int rc = dif_check(r->disk, (uint32_t)nblk, 0, &bad);
        uint64_t t2 = timer_now();
        uint64_t bytes = nblk * DIF_BLOCK;
        uart_printf("ramdif bench: %llu ブロック 付与 %llu MB/s / 照合 %llu MB/s(結果 %d)\n",
                    (unsigned long long)nblk, (unsigned long long)(bytes * 1000u / (t1 - t0 + 1u)),
                    (unsigned long long)(bytes * 1000u / (t2 - t1 + 1u)), rc);
    }
}

/*=================================================================
 * 陰性対照: 登録したすべての記憶域の lba のデータを 1 ビット壊す(PI は変えない)。
 * 次にその LBA を読むと guard の照合で落ちる。書き直せば PI ごと戻る。
 * 引数: lba - 壊すブロック
 * 戻り値: 0 = 壊した / -1 = 範囲外
 * コール元: シェルの ramdif corrupt
 * ===============================================================*/
int dif_corrupt(uint64_t lba)
{
    int n = 0;
    for (unsigned i = 0; i < g_dif_nregions; i++) {
        if (lba >= g_dif_regions[i].nblk) continue;
        volatile uint8_t *d = dif_blk(g_dif_regions[i].disk, lba) + 100u;
        *d ^= 0x01u;
        n++;
    }
    return n ? 0 : -1;
}

/*=================================================================
 * 起動時の自己検査。4 ブロックの記憶域を一時的に登録し、論理位置の写し(入れる・出す)・比較・0 埋め・
 * CRC32C が PI を飛ばして読み書きすること、PI の位置には触らないことを確かめる。終わったら登録を外す
 * (ほかの記憶域を登録する前に呼ぶこと)。
 * 戻り値: 0 = よい / -1 = 合わない
 * コール元: main.c の crc16t10_selftest()
 * ===============================================================*/
int dif_selftest_lmap(void)
{
    static uint8_t disk[4 * DIF_STRIDE];
    static uint8_t a[4 * DIF_BLOCK], b[4 * DIF_BLOCK];
    if (g_dif_nregions != 0) return 0;   /* 既に記憶域がある(呼ぶ順を間違えた)ときは何もしない */
    memset(disk, 0xEE, sizeof(disk));
    for (unsigned i = 0; i < sizeof(a); i++) a[i] = (uint8_t)(i * 7u + 3u);
    g_dif_regions[0].disk = disk;
    g_dif_regions[0].nblk = 4;
    g_dif_nregions = 1;
    int ok = 1;
    /* 途中から始まり、ブロックを 2 つまたぐ長さで入れる */
    dif_lcopy_in(disk + 300, a + 300, 1000);
    for (unsigned i = 300; i < 1300; i++)
        if (disk[(i / DIF_BLOCK) * DIF_STRIDE + i % DIF_BLOCK] != a[i]) ok = 0;
    for (unsigned k = 0; k < 4; k++)   /* PI の場所は 0xEE のまま */
        for (unsigned j = 0; j < DIF_PI_SIZE; j++)
            if (disk[k * DIF_STRIDE + DIF_BLOCK + j] != 0xEE) ok = 0;
    memset(b, 0, sizeof(b));
    dif_lcopy_out(b + 300, disk + 300, 1000);
    if (memcmp(b + 300, a + 300, 1000) != 0) ok = 0;
    if (dif_lmemcmp(disk + 300, a + 300, 1000) != 0) ok = 0;
    if (dif_lcrc32c(0xFFFFFFFFu, disk + 300, 1000) != crc32c(0xFFFFFFFFu, a + 300, 1000)) ok = 0;
    dif_lzero(disk + 600, 500);
    for (unsigned i = 600; i < 1100; i++)
        if (disk[(i / DIF_BLOCK) * DIF_STRIDE + i % DIF_BLOCK] != 0) ok = 0;
    if (disk[1 * DIF_STRIDE + DIF_BLOCK] != 0xEE) ok = 0;
    /* 記憶域の外はそのまま写す */
    uint8_t c[16];
    dif_lcopy_out(c, a, sizeof(c));
    if (memcmp(c, a, sizeof(c)) != 0) ok = 0;
    g_dif_nregions = 0;
    g_dif_regions[0].disk = NULL;
    g_dif_regions[0].nblk = 0;
    return ok ? 0 : -1;
}

/*=================================================================
 * 登録した記憶域を全部照合し、記憶域ごとに合わないブロックの数と最初の 1 つを出す(調べる用)。
 * 引数: なし
 * 戻り値: なし
 * コール元: シェルの ramdif verify
 * ===============================================================*/
void dif_verify_all(void)
{
    for (unsigned i = 0; i < g_dif_nregions; i++) {
        const dif_region_t *r = &g_dif_regions[i];
        uint64_t bad_n = 0, first = 0;
        for (uint64_t b = 0; b < r->nblk; b++) {
            uint32_t bad;
            if (dif_check(dif_blk(r->disk, b), 1, (uint32_t)b, &bad) != DIF_OK) {
                if (bad_n == 0) first = b;
                bad_n++;
            }
        }
        uint64_t v = __builtin_bswap64(*(volatile uint64_t *)dif_pi(r->disk, first));
        uart_printf("ramdif verify: 記憶域 %u (%p、%llu ブロック) 合わない %llu、最初 %llu(PI %016llx)\n", i,
                    (const void *)r->disk, (unsigned long long)r->nblk,
                    (unsigned long long)bad_n, (unsigned long long)first, (unsigned long long)v);
    }
}
