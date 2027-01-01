/*=================================================================
 * 段階 12(2026-12-12)・段階 29.6c(2027-01-01): プロトコルのコアの停止の引き継ぎ。
 *
 * プロトコルのコア(初めはコア 0)は、1 つだけの仕事を受け持つ: 独占の要る要求(RPC・NFSv4・NLM・SMB)・受け付け・期限の見回り・UDP・
 * FS の側の門(fs-role)・相方との転送・殻。接続の処理と FS の送り手は、どのコアも同じ。
 * 見張り(このファイルのジョブ)は、ほかの 1 つのコアに置き、プロトコルのコアの心拍(スケジューラの周回の数)を 10 ms ごとに見る。
 * g_core0_dead_ms 止まったらそのコアを止め(SIGUSR2。RTOS ではプロセッサ間割り込み)、自分のコアで続ける:
 *   1. 受信キューを引き継ぐ(ほかのコアの停止と同じ。止まったコアの接続だけが切れる)。状態を書いている途中だったら元へ戻す(vfs_undo.h)
 *   2. 1 つだけの仕事のジョブを、このコアへ移す。渡されていた要求は続ける(rpc_svc_role_lost・smb_svc_role_lost)。止まったコアが FS へ
 *      出していた操作は、このコアが引き取る(fs_node.c の adopt_step)
 *   3. 見張る役を、また別のコアへ移す。止まったコアが戻っても、仕事は戻さない(ふつうのコアになる)
 * **開いているファイル・ロック・lease・セッションは残る。** 止まったコアの接続の客は繋ぎ直すだけで、grace には入らない。
 *
 * 途中の変更を元へ戻せないとき(vfs_undo.h の split の単位で止まった)だけは、サーバが起動し直したのと同じに見せる(段階 12 の形):
 *   - 設定を終えた後(`core0 arm`)に、プロトコルの層の領域(Makefile で ufs_pbss / ufs_pdata …にまとめた .bss / .data)の
 *     像を取っておく(0 でないページだけ)
 *   - 全部のコアの接続の処理を止め、FS に出した操作が終わるのを待ってから、全部の接続を RST で打ち切り、領域を像へ戻す(1 step 50 us に
 *     区切って)。起動の印を新しくし、安定記憶の記録を読み直して grace へ入る。開いていたファイルとロックは失う(NFSv4 と NLM は取り戻す)
 * ほかのコアと分け合うロック(TCP の表・ジョブの表など)を持ったまま止まっていれば、待った側か引き継ぐ側が取り上げて直す
 * (smplock.c。段階 29.6d)。
 * ===============================================================*/
#include "smp.h"
#include "job.h"
#include "timer.h"
#include "uart.h"
#include "tcp.h"
#include "tcpq.h"
#include "udp.h"
#include "netif.h"
#include "blk_emul.h"
#include "osal.h"
#include "fs_int.h"
#include "nfs3.h"
#include "nfs4.h"
#include "nlm.h"
#include "smb2.h"
#include "rpc_svc.h"
#include "vfs_part.h"
#include "vfs_fwd.h"
#include "vfs_lock.h"
#include "vfs_share.h"
#include "dc_ntb.h"
#define VUNDO_SELF
#include "vfs_undo.h"

#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define C0_PG 4096u
#define C0_SCAN 1024u   /* 1 step で見るページ(mincore の 1 回)*/
#define C0_WRITE 32u    /* 1 step で書くページ */

extern uint8_t __start_ufs_pbss[], __stop_ufs_pbss[];
extern uint8_t __start_ufs_pdata[] __attribute__((weak)), __stop_ufs_pdata[] __attribute__((weak));
extern uint8_t __start_ufs_pdrl[] __attribute__((weak)), __stop_ufs_pdrl[] __attribute__((weak));
extern uint8_t __start_ufs_pdr[] __attribute__((weak)), __stop_ufs_pdr[] __attribute__((weak));

void shell_start_on(unsigned from, unsigned core);   /* main.c */

volatile uint32_t g_core0_dead_ms = 500u;

enum { C0_OFF, C0_WATCH, C0_HALT, C0_DRAIN, C0_SAVE, C0_RESTORE, C0_BACK, C0_ALONE };

/* 1 つだけの仕事(装置に 1 つ、または 1 つのコアだけが持つ状態を触るジョブ)の表(段階 29.6b)。プロトコルのコアが止まれば、全部を引き継ぐ
 * コアへ移す。**そのコアに固定するジョブを足したら、ここにも足す**(足し忘れると、止まった後に動かないままになる。起動の時に数えて
 * 照らす = core0_arm)。when = 像へ戻すとき、いつ移すか */
enum { ON_HALT, ON_FS_MOVED, ON_RESTART };
static const struct { const char *name; uint8_t when; } s_single[] = {
    { "uart-drain", ON_HALT },        /* 出力 */
    { "dc-ntb",     ON_HALT },        /* 相方との繋がり(NTB の模擬)。受けたものは立て直すまで渡さない(dc_ntb_hold)*/
    { "dc-mirtest", ON_HALT },        /* 試験 */
    { "fs-role",    ON_FS_MOVED },    /* FS の側の、プロトコルのコアの仕事(fs_node_role_lost の後)*/
    { "rpc-role",   ON_RESTART }, { "rpc-clnt", ON_RESTART }, { "nlm",     ON_RESTART },
    { "nfs4",       ON_RESTART }, { "smb-role", ON_RESTART }, { "vfs-fwd", ON_RESTART },
    { "shell",      ON_RESTART },     /* 初めの殻は main のループ(shell_start_on が作る)*/
};
#define N_SINGLE (sizeof(s_single) / sizeof(s_single[0]))
/* when < 0 = 全部 */
static unsigned single_move(unsigned from, unsigned to, int when)
{
    unsigned n = 0;
    for (unsigned i = 0; i < N_SINGLE; i++)
        if (when < 0 || s_single[i].when == when) n += job_repin_halted(from, to, &s_single[i].name, 1u);
    return n;
}

static struct {
    int st;
    unsigned core;              /* 見張るコア(引き継ぐときは、引き継いだコア)*/
    unsigned role;              /* プロトコルのコア */
    job_t *job;
    /* 像 */
    uint8_t *pa;                /* ページの並びの頭(ufs_pbss の頭を切り上げ)*/
    uint32_t npg;               /* 並びのページ数 */
    uint32_t nsnap;             /* 0 でなかったページの数 */
    uint32_t *sidx;             /* そのページの番号(昇順)*/
    uint8_t *smem;              /* その中身 */
    uint8_t *head, *tail;       /* ページに満たない頭と尻(ufs_pbss の)*/
    size_t head_n, tail_n;
    struct { uint8_t *a; size_t n; uint8_t *copy; } sec[3];
    /* 見張り */
    uint32_t hb_seen;
    uint64_t t_hb, t_check, t_detect, t_halt, t_drain, t_log;
    /* 戻す */
    uint32_t pos, k;
    uint32_t kpos;              /* 相方の客のロック・予約をよける / 戻す位置(段階 29.6b)*/
    int kst;
    int aborted;                /* 全部の接続に打ち切りを頼んだ */
    uint32_t wrote, zeroed;
    uint64_t steps, max_us, over50;
    uint32_t max_st;             /* 一番長かった step の段階(C0_*)*/
    volatile uint32_t back;     /* 見張るコアが無いときに、コア back - 1 が戻った */
    uint32_t kept, rebooted;    /* 状態を残して引き継いだ回数 / 像へ戻した回数 */
    uint64_t kept_us;           /* 残して引き継いだ step の最大 */
} s_c0;

/* 取り消しの記録(vfs_undo.h)を取る領域 = プロトコルの層の変数 */
void proto_undo_setup(void)
{
    vundo_region(__start_ufs_pbss, (size_t)(__stop_ufs_pbss - __start_ufs_pbss));
    if (__start_ufs_pdata) vundo_region(__start_ufs_pdata, (size_t)(__stop_ufs_pdata - __start_ufs_pdata));
}

static void *c0_mem(size_t n)
{
    void *p = mmap(NULL, n ? n : 1u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

static int page_zero(const uint8_t *p)
{
    const uint64_t *w = (const uint64_t *)(const void *)p;
    for (unsigned i = 0; i < C0_PG / 8u; i++) if (w[i]) return 0;
    return 1;
}

/* 像を取る(殻のコマンド。step の外)*/
static int c0_snapshot(void)
{
    uint8_t *a = __start_ufs_pbss, *b = __stop_ufs_pbss;
    uint8_t *pa = (uint8_t *)(((uintptr_t)a + C0_PG - 1u) & ~(uintptr_t)(C0_PG - 1u));
    uint8_t *pb = (uint8_t *)((uintptr_t)b & ~(uintptr_t)(C0_PG - 1u));
    if (pb < pa) pb = pa;
    const uint32_t npg = (uint32_t)((size_t)(pb - pa) / C0_PG);
    unsigned char *vec = (unsigned char *)c0_mem(npg);
    if (vec == NULL || mincore(pa, (size_t)npg * C0_PG, vec) != 0) { uart_printf("core0: mincore に失敗\n"); return -1; }
    uint32_t n = 0;
    for (uint32_t i = 0; i < npg; i++) if ((vec[i] & 1u) && !page_zero(pa + (size_t)i * C0_PG)) n++;
    uint32_t *sidx = (uint32_t *)c0_mem((size_t)n * 4u);
    uint8_t *smem = (uint8_t *)c0_mem((size_t)n * C0_PG);
    if (sidx == NULL || smem == NULL) { uart_printf("core0: 像の置き場(%u ページ)を取れない\n", n); return -1; }
    uint32_t j = 0;
    for (uint32_t i = 0; i < npg && j < n; i++) {
        if (!(vec[i] & 1u) || page_zero(pa + (size_t)i * C0_PG)) continue;
        sidx[j] = i;
        memcpy(smem + (size_t)j * C0_PG, pa + (size_t)i * C0_PG, C0_PG);
        j++;
    }
    munmap(vec, npg ? npg : 1u);
    s_c0.pa = pa;
    s_c0.npg = npg;
    s_c0.nsnap = j;
    s_c0.sidx = sidx;
    s_c0.smem = smem;
    s_c0.head_n = (size_t)(pa - a);
    s_c0.tail_n = (size_t)(b - pb);
    s_c0.head = (uint8_t *)c0_mem(s_c0.head_n);
    s_c0.tail = (uint8_t *)c0_mem(s_c0.tail_n);
    if (s_c0.head_n) memcpy(s_c0.head, a, s_c0.head_n);
    if (s_c0.tail_n) memcpy(s_c0.tail, pb, s_c0.tail_n);
    uint8_t *const sa[3] = { __start_ufs_pdata, __start_ufs_pdrl, __start_ufs_pdr };
    uint8_t *const sb[3] = { __stop_ufs_pdata, __stop_ufs_pdrl, __stop_ufs_pdr };
    size_t dn = 0;
    for (unsigned i = 0; i < 3u; i++) {
        s_c0.sec[i].a = sa[i];
        s_c0.sec[i].n = (sa[i] && sb[i] > sa[i]) ? (size_t)(sb[i] - sa[i]) : 0u;
        s_c0.sec[i].copy = s_c0.sec[i].n ? (uint8_t *)c0_mem(s_c0.sec[i].n) : NULL;
        if (s_c0.sec[i].n) memcpy(s_c0.sec[i].copy, sa[i], s_c0.sec[i].n);
        dn += s_c0.sec[i].n;
    }
    uart_printf("core0: プロトコルの層の像を取った(.bss %llu MiB のうち 0 でないページ %u = %llu MiB、.data %llu バイト)\n",
                (unsigned long long)((size_t)(b - a) >> 20), j, (unsigned long long)(((size_t)j * C0_PG) >> 20), (unsigned long long)dn);
    return 0;
}

/* 戻す: 1 step に C0_SCAN ページを見て、像のページは写し、像に無い使われたページは 0 にする。戻り値 1 = 終わった */
static int c0_restore_step(void)
{
    if (s_c0.pos >= s_c0.npg) return 1;
    uint32_t n = s_c0.npg - s_c0.pos;
    if (n > C0_SCAN) n = C0_SCAN;
    unsigned char vec[C0_SCAN];
    uint8_t *base = s_c0.pa + (size_t)s_c0.pos * C0_PG;
    if (mincore(base, (size_t)n * C0_PG, vec) != 0) memset(vec, 1, n);   /* 分からなければ全部を触る */
    uint32_t done = 0, w = 0;
    /* 触る(写す・読んで確かめる)ページは 1 step に C0_WRITE まで(4 KiB を読むだけでも 1,024 ページでは 50 us を超える)。
     * 使われていないページ(mincore で居ない)は 0 のままなので触らない */
    for (; done < n && w < C0_WRITE; done++) {
        const uint32_t i = s_c0.pos + done;
        uint8_t *p = base + (size_t)done * C0_PG;
        if (s_c0.k < s_c0.nsnap && s_c0.sidx[s_c0.k] == i) {
            memcpy(p, s_c0.smem + (size_t)s_c0.k * C0_PG, C0_PG);
            s_c0.k++;
            s_c0.wrote++;
            w++;
        } else if (vec[done] & 1u) {
            w++;
            if (!page_zero(p)) { memset(p, 0, C0_PG); s_c0.zeroed++; }
        }
    }
    s_c0.pos += done;
    return s_c0.pos >= s_c0.npg;
}

/* 戻し終えた: 残りの端を戻し、区画を初めの形に。まだ誰もプロトコルの領域を触らない(サービスは止めてある)*/
static void c0_restored(void)
{
    if (s_c0.head_n) memcpy(__start_ufs_pbss, s_c0.head, s_c0.head_n);
    if (s_c0.tail_n) memcpy(s_c0.pa + (size_t)s_c0.npg * C0_PG, s_c0.tail, s_c0.tail_n);
    for (unsigned i = 0; i < 3u; i++) if (s_c0.sec[i].n) memcpy(s_c0.sec[i].a, s_c0.sec[i].copy, s_c0.sec[i].n);
    vsec_reboot();
}

/* 相方の客のロック・予約をよける(save)/ 戻す。1 step に少しずつ。1 = 終わった */
static int c0_keep_step(int save)
{
    const int done = s_c0.kst == 0 ? (save ? vfs_lock_keep_save(&s_c0.kpos) : vfs_lock_keep_back(&s_c0.kpos))
                                   : (save ? vfs_share_keep_save(&s_c0.kpos) : vfs_share_keep_back(&s_c0.kpos));
    if (!done) return 0;
    s_c0.kpos = 0;
    return ++s_c0.kst == 2;
}

/* 見張りを別のコアへ移す(me = いまのプロトコルのコア、skip = 止まったコア)。移せるコアが無ければ、戻るまで見張らない */
static void c0_watch_from(unsigned me, unsigned skip)
{
    s_c0.role = me;
    g_net_role_core = me;
    s_c0.t_hb = s_c0.t_check = 0;
    for (unsigned k = 1; k < smp_ncores(); k++) {
        const unsigned c = (me + k) % smp_ncores();
        if (c == skip || smp_core_halted(c) || !smp_core_progress(c, NULL) || (net_core_in(me) && !net_core_in(c))) continue;
        s_c0.core = c;
        s_c0.st = C0_WATCH;
        vsec_set_watched(1);
        if (s_c0.job->pinned_core >= 0 && smp_core_halted((unsigned)s_c0.job->pinned_core)) {
            static const char *const n[] = { "core0-watch" };
            (void)job_repin_halted((unsigned)s_c0.job->pinned_core, c, n, 1u);
        } else job_pin_to_core(s_c0.job, c);
        uart_printf("[プロトコルのコアの引き継ぎ] プロトコルのコアは core%u、見張るのは core%u\n", me, c);
        return;
    }
    s_c0.core = me;
    s_c0.st = C0_ALONE;
    vsec_set_watched(0);
    uart_printf("[プロトコルのコアの引き継ぎ] プロトコルのコアは core%u。見張りを移せるコアがない(次に止まれば相手のコントローラへ切り替える)\n", me);
}

static void c0_restart(void)
{
    const unsigned me = s_c0.core, from = s_c0.role;
    /* 起動し直したのと同じに見せる */
    rpc_svc_reboot();
    smb_svc_reboot();
    nfs3_reboot();
    nfs4_reboot();
    nlm_reboot();
    smb2_reboot();
    const unsigned nu = udp_rebind_core(from, me);
    fs_node_core0_resume();
    vfs_fwd_reboot(vfs_lock_keep_own());   /* 相方と合わせ直してから転送を始める(段階 29.6b)*/
    const unsigned nj = single_move(from, me, ON_RESTART);
    dc_ntb_hold(0);
    shell_start_on(from, me);
    const uint64_t ms = get_us_from(s_c0.t_detect) / 1000u;
    s_c0.rebooted++;
    uart_printf("[プロトコルのコアの引き継ぎ] core%u でプロトコルを立て直した(心拍が止まってから %llu ms。戻したページ %u・0 にしたページ %u、"
                "UDP の受け口 %u、ジョブ %u を移した)。客は繋ぎ直す(NFSv4 / NLM は grace の間に取り戻す)\n",
                me, (unsigned long long)ms, s_c0.wrote, s_c0.zeroed, nu, nj);
    c0_watch_from(me, from);
}

/* 状態を残したまま、1 つだけの仕事をこのコアで続ける(段階 29.6c)。この step は 50 us を超えてよい(止まったときだけ)*/
static void c0_take(void)
{
    const unsigned me = s_c0.core, from = s_c0.role;
    const uint64_t t0 = timer_now();
    if (fs_node_role_lost(from, me, 0) != 0) uart_printf("[!] core0: FS のノードが 1 つだけ(引き継げない)\n");
    rpc_svc_role_lost(from);
    smb_svc_role_lost(from);
    vfs_fwd_moved();
    const unsigned nu = udp_rebind_core(from, me), nj = single_move(from, me, -1);
    dc_ntb_hold(0);
    shell_start_on(from, me);
    const uint64_t us = get_us_from(t0);
    if (us > s_c0.kept_us) s_c0.kept_us = us;
    s_c0.kept++;
    uart_printf("[プロトコルのコアの引き継ぎ] core%u の仕事を core%u で続ける(状態は残した。心拍が止まってから %llu ms、%llu us。UDP の受け口 %u、"
                "ジョブ %u を移した)\n", from, me, (unsigned long long)(get_us_from(s_c0.t_detect) / 1000u), (unsigned long long)us, nu, nj);
    c0_watch_from(me, from);
}
static int s_c0_discard;   /* 試験(`core0 discard 1`): いつも像へ戻す(前の形。陰性対照)*/
void core0_set_discard(int on) { s_c0_discard = on; }

static job_result_t c0_step(job_t *self)
{
    (void)self;
    const unsigned me = s_c0.core;
    if (smp_core_index() != me) return JOB_WAITING;
    const uint64_t t0 = timer_now();
    const uint32_t st0 = (uint32_t)s_c0.st;
    switch (s_c0.st) {
    case C0_WATCH: {
        if (s_c0.t_check != 0u && get_us_from(s_c0.t_check) < 10000u) break;
        s_c0.t_check = t0;
        const uint32_t hb = job_tick_count(s_c0.role);
        if (vsec_broken()) {
            /* 段階 29.5c: ほかのコアが、プロトコルの状態を書いている途中で止まった。続けて使えないので、コア 0 を止めて同じ道で立て直す */
            uart_printf("[プロトコルのコアの引き継ぎ] プロトコルの状態が書きかけ。core%u が core%u を止めて立て直す\n", me, s_c0.role);
            s_c0.t_detect = s_c0.t_halt = t0;
            smp_core_halt(s_c0.role);
            s_c0.st = C0_HALT;
            break;
        }
        if (hb != s_c0.hb_seen || s_c0.t_hb == 0u) { s_c0.hb_seen = hb; s_c0.t_hb = t0; break; }
        if (get_us_from(s_c0.t_hb) / 1000u < g_core0_dead_ms) break;
        s_c0.t_detect = s_c0.t_hb;
        uart_printf("[プロトコルのコアの引き継ぎ] core%u の心拍が %u ms 止まった。core%u が止めて引き継ぐ\n", s_c0.role, (unsigned)g_core0_dead_ms, me);
        smp_core_halt(s_c0.role);
        s_c0.t_halt = t0;
        s_c0.st = C0_HALT;
        break;
    }
    case C0_HALT:
        if (!smp_core_halted(s_c0.role)) {
            if (get_us_from(s_c0.t_halt) / 1000u >= 1000u) {
                uart_printf("[コントローラの障害] core%u を止められない(1 秒)\n", s_c0.role);
                osal_panic("プロトコルのコアを止められない");
            }
            break;
        }
        /* 1. 切り離す(出力・ブロック側の完了の返し先・止まったコアの TCP)*/
        (void)smp_locks_recover(s_c0.role);   /* 持ったまま止まっていたロックを直して空ける(段階 29.6d)*/
        dc_ntb_hold(1);
        (void)single_move(s_c0.role, me, ON_HALT);
        blk_emul_exec_lost(s_c0.role, me);
        blk_emul_set_done_core(me);
        if (net_role_take(s_c0.role, me) != 0) {   /* 受信を見ていれば(段階 29.5e)、受信キューごと引き継ぐ */
            (void)tcp_core_abandon(s_c0.role);
            if (g_net_core_lost_hook) g_net_core_lost_hook(s_c0.role, me, 0);
        }
        if (!vsec_broken() && !s_c0_discard) { c0_take(); break; }
        uart_printf("[プロトコルのコアの引き継ぎ] 状態を残せない。設定を終えた時点へ戻して立て直す\n");
        /* 2. ほかのコアの接続の処理を止める(段階 29.5b)。止まってから、全部の接続を打ち切らせる(C0_DRAIN)3. FS の送り手を移し、ノード 0 を引き継がせる */
        rpc_svc_quiesce();
        smb_svc_quiesce();
        s_c0.aborted = 0;
        if (fs_node_role_lost(s_c0.role, me, 1) != 0) uart_printf("[!] core0: FS のノードが 1 つだけ(送り手を移せない)\n");
        (void)single_move(s_c0.role, me, ON_FS_MOVED);
        s_c0.t_drain = s_c0.t_log = t0;
        s_c0.st = C0_DRAIN;
        break;
    case C0_DRAIN: {
        /* 4. 打ち切りと、古い操作が全部終わるのを待つ(どちらもプロトコルの領域を書く)*/
        vfs_gate_pass();   /* delegation の門の答えを待つ操作を通す(答えるのは止まったコア。delegation は立て直しで全部なくなる)*/
        if (!s_c0.aborted && rpc_svc_quiesced() && smb_svc_quiesced()) { (void)tcpq_abort_all(); s_c0.aborted = 1; }
        const int a = s_c0.aborted && tcpq_abort_settled(), f = fs_node_core0_drained();
        if (a && f) {
            uart_printf("[プロトコルのコアの引き継ぎ] 接続の打ち切りとノード 0 の引き継ぎが済んだ(%llu ms)。プロトコルの領域を戻す\n",
                        (unsigned long long)(get_us_from(s_c0.t_drain) / 1000u));
            s_c0.pos = s_c0.k = s_c0.wrote = s_c0.zeroed = s_c0.kpos = 0;
            s_c0.kst = 0;
            vfs_fwd_lost();   /* 相方から頼まれて終わっていた操作の結果を残す(段階 29.6b)*/
            s_c0.st = C0_SAVE;
            break;
        }
        if (get_us_from(s_c0.t_log) >= 1000000u) {
            s_c0.t_log = t0;
            uart_printf("[プロトコルのコアの引き継ぎ] 待っている: 接続の打ち切り %s、FS %s\n", a ? "済み" : "まだ", f ? "済み" : "まだ");
            uart_printf("  RPC %d SMB %d 打ち切り %d\n", rpc_svc_quiesced(), smb_svc_quiesced(), s_c0.aborted);
            if (!f) fs_node_core0_why();
        }
        if (get_us_from(s_c0.t_drain) / 1000u >= 60000u) {
            uart_printf("[コントローラの障害] core0 の引き継ぎが 60 秒で終わらない(接続 %d、FS %d)\n", a, f);
            osal_panic("core0 の引き継ぎが終わらない");
        }
        break;
    }
    case C0_SAVE:
        if (c0_keep_step(1)) s_c0.st = C0_RESTORE;
        break;
    case C0_RESTORE:
        if (!c0_restore_step()) break;
        c0_restored();
        s_c0.kst = 0;
        s_c0.st = C0_BACK;
        break;
    case C0_BACK:
        if (c0_keep_step(0)) {   /* この step だけは 50 us を超える(75 us 前後。止まったときだけなので例外とする)*/
            c0_restart();
        }
        break;
    case C0_ALONE: {
        const uint32_t b = __atomic_exchange_n(&s_c0.back, 0u, __ATOMIC_ACQ_REL);
        if (b != 0u) c0_watch_from(me, ~0u);
        break;
    }
    default:
        return JOB_WAITING;
    }
    const uint64_t us = get_us_from(t0);
    s_c0.steps++;
    if (us > s_c0.max_us) { s_c0.max_us = us; s_c0.max_st = st0 * 10u + (uint32_t)s_c0.st; }
    if (us > 50u) s_c0.over50++;
    return JOB_WAITING;
}

/* `coreback <コア>`: 動き出した後に呼ぶ。プロトコルの仕事は戻さない(段階 29.6c)。見張るコアが無かったら、置けるか見直す */
void core0_back(unsigned core) { if (s_c0.st == C0_ALONE) __atomic_store_n(&s_c0.back, core + 1u, __ATOMIC_RELEASE); }

/* 見張るコア d も止まりうる。止まったら見張りをほかのコアへ移す(引き継いだコアで、vsec_core_lost() の後に呼ばれる。d がプロトコルの状態を
 * 書きかけて止まり、戻せなければ、新しく見張るコアがすぐに立て直す)*/
static void c0_role_lost(unsigned d)
{
    blk_emul_exec_lost(d, smp_core_index());   /* FS のノードを載せていないコアは、FS の側から締め出されない */
    if (s_c0.st == C0_OFF || s_c0.st == C0_ALONE || d != s_c0.core || d == s_c0.role) return;
    if (s_c0.st != C0_WATCH) osal_panic("プロトコルのコアを引き継いでいるコアも止まった(相手のコントローラへ切り替える)");
    c0_watch_from(s_c0.role, d);
    if (s_c0.st == C0_ALONE) {
        if (vsec_broken()) osal_panic("プロトコルの状態が書きかけで、立て直すコアがない");
        static const char *const n[] = { "core0-watch" };
        (void)job_repin_halted(d, s_c0.role, n, 1u);
    }
}

/* コア 0 に固定したジョブで、表にも、コアごとにあって別に引き継ぐものにも無い名前を知らせる(表への足し忘れ。dc-ntb と vfs-fwd がそうだった)*/
static void c0_name_check(const char *name, void *arg)
{
    static const char *const percore[] = { "fs-node", "kpar", "blk-emul", "blk-emul-self", "blk-emul-done", "tcpq", "core0-watch", "fs-sub", "rpc-tcp", "smb-tcp" };
    (void)arg;
    for (unsigned i = 0; i < N_SINGLE; i++) if (!strcmp(name, s_single[i].name)) return;
    for (unsigned i = 0; i < sizeof(percore) / sizeof(percore[0]); i++) if (!strcmp(name, percore[i])) return;
    uart_printf("[!] core0: コア 0 のジョブ %s は、コア 0 が止まると動かない(1 つだけの仕事の表に無い)\n", name);
}

/* `core0 arm [コア]`: 像を取り、見張りを置く */
int core0_arm(unsigned core)
{
    if (s_c0.st != C0_OFF) { uart_printf("core0: もう見張っている(core%u)\n", s_c0.core); return -1; }
    if (fs_node_count() < 2u) (void)fs_node_idle_ready();   /* FS を載せていない(2 台構成の、所有者でない側)*/
    if (fs_node_count() < 2u) { uart_printf("core0: FS のノードが 2 つ以上のときだけ(fs nodes)\n"); return -1; }
    if (core == 0u) core = fs_node_cfg_core(1);
    s_c0.role = 0;
    if (core == 0u || core >= smp_ncores()) { uart_printf("core0: 立て直す役のコア %u が使えない\n", core); return -1; }
    if (net_core_in(0u) && !net_core_in(core)) { uart_printf("core0: 役のコア %u が受信を見ていない(コア 0 の受信キューを引き継げない)\n", core); return -1; }
    if (tcpq_live() != 0u) { uart_printf("core0: 接続が %u 本ある。客が繋ぐ前(設定を終えた直後)に取ること\n", tcpq_live()); return -1; }
    if (c0_snapshot() != 0) return -1;
    job_pinned_each(0u, c0_name_check, NULL);
    s_c0.core = core;
    s_c0.t_hb = s_c0.t_check = 0;
    s_c0.st = C0_WATCH;
    if (s_c0.job == NULL) {
        s_c0.job = job_spawn(c0_step, NULL, "core0-watch");
        if (s_c0.job == NULL) { s_c0.st = C0_OFF; uart_printf("core0: ジョブを作れない\n"); return -1; }
    }
    job_pin_to_core(s_c0.job, core);
    vsec_set_watched(1);
    tcpq_on_core_lost(c0_role_lost);
    uart_printf("core0: core%u が、プロトコルのコア(core0)の心拍を見張る(%u ms 止まれば引き継ぐ)\n", core, (unsigned)g_core0_dead_ms);
    return 0;
}

void core0_show(void)
{
    static const char *const st[] = { "見張っていない", "見張っている", "止めている", "流し切りを待つ", "相方の客の状態をよけている", "戻している", "相方の客の状態を戻している", "見張るコアがない" };
    uart_printf("core0: プロトコルのコア core%u、状態を残して引き継いだ %u 回(その step の最大 %llu us)・像へ戻した %u 回%s\n", s_c0.role, s_c0.kept,
                (unsigned long long)s_c0.kept_us, s_c0.rebooted, s_c0_discard ? "(試験: いつも像へ戻す)" : "");
    uart_printf("core0: %s(見張るコア core%u、止まりの判定 %u ms)、像 %u ページ、step %llu 回(最大 %llu us(段階 %u → %u)、50 us 超え %llu)\n",
                st[s_c0.st], s_c0.core, (unsigned)g_core0_dead_ms, s_c0.nsnap, (unsigned long long)s_c0.steps,
                (unsigned long long)s_c0.max_us, s_c0.max_st / 10u, s_c0.max_st % 10u, (unsigned long long)s_c0.over50);
}
