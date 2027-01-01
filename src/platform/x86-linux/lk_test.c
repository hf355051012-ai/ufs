/*=================================================================
 * 段階 29.6d の自己検査(`lktest [neg | nofix]`)。コアの間のロックを持ったまま止まったコアからの取り上げ(smplock.c)。
 *
 * ロックを持つ操作を 1 つずつ、**ロックの中の全部の命令の間**(長いものは初めと終わりの全部と、間を等分した所)で止め、さらに空けた直後でも
 * 止める。止まったコアはその先を行わない(跳んで戻る。smp_lk_stop_at)。ほかのコアの番号になって、
 *   - 奇数回目: 引き継ぎと同じ入口(smp_locks_recover)で、偶数回目: 同じロックを使う操作をいきなり行って、取り上げる
 *   - 守っているものの数えと一覧が合っているか(部品ごとの check)と、続きの操作ができるかを見る
 * 1 つのスレッドがコアの番号を変えて行うので、ほかのコアを起こす前に流す。
 * 陰性対照: nofix = 取り上げるが直さない(食い違いが見つからなければ、試験が見ていない)、neg = 取り上げない(前の形。障害になるはず)
 * ===============================================================*/
#include "smp.h"
#include "job.h"
#include "tcp.h"
#include "netif.h"
#include "net_buf.h"
#include "pmtu.h"
#include "ipfrag.h"
#include "mlx5.h"
#include "mlx5_qp.h"
#include "blk_emul.h"
#include "uart.h"
#include "timer.h"
#include "osal.h"
#include "blk_api.h"
#include <execinfo.h>
#include <pthread.h>
#include <signal.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

int tcp_lktest(int op, int li, tcp_conn_t *c, unsigned n);
unsigned tcp_check(unsigned core);
int udp_lktest(int op, unsigned core, unsigned n);
int ipv6_lktest(int op, netif_t *ni);
unsigned ipfrag_check(void);
int mlx5_lktest(int op, mlx5_dev_t *dev, uint8_t tag);
int mlx5_lktest_fw(mlx5_dev_t *dev, volatile uint32_t *bell, int fin);
uint64_t mlx5_lktest_bell_off(void);
void hal_dma_lktest(uintptr_t va, size_t n);
unsigned netif_lktest_count(const netif_t *ctx);
unsigned blk_emul_lktest(int op, unsigned n, blk_done_fn cb, void *arg);
void fs_node_lktest(int op, uint32_t id, uint32_t n);
uint32_t fs_node_check(void);
int fs_node_join_look(uint32_t id, uint32_t k);

#define V 1u    /* 止まるコア */
#define R 2u    /* 取り上げるコア */
#define FSID 200u
static sigjmp_buf s_jb;
static void jump(void) { siglongjmp(s_jb, 1); }
static uint32_t s_seq;
static const char *s_why;
static tcp_conn_t s_c1;
static int s_li = -1;
static netif_t s_ni[6];

static job_result_t nop_step(job_t *j) { (void)j; return JOB_WAITING; }
static job_t *s_j;
static unsigned jobs_mine(void) { return job_count_by_ctx(&s_jb); }
static int bad(const char *w) { s_why = w; return 1; }

/* ---- 操作と確かめ。op は止まるコアで、pre / chk はほかのコアで ---- */
static void job_clear(void) { job_t *j; while ((j = job_find(nop_step, &s_jb)) != NULL) job_discard_halted(j); s_j = NULL; }
static void jb_spawn(void) { (void)job_spawn(nop_step, &s_jb, "lktest"); }
static void jb_pre(void) { job_clear(); s_j = job_spawn(nop_step, &s_jb, "lktest"); }
static void jb_pin(void) { job_pin_to_core(s_j, 3); }
static void jb_disc(void) { job_discard_halted(s_j); }
static void jb_repin(void) { static const char *const nm[] = { "lktest" }; (void)job_repin_halted(R, 3, nm, 1); }
static int jb_chk(int inlock)
{
    (void)inlock;
    const unsigned n = jobs_mine();   /* ロックを取る */
    if (job_check() != 0) return bad("枠と印が食い違う");
    if (n > 1u) return bad("ジョブが増えた");
    jb_pre();
    if (jobs_mine() != 1u || job_check() != 0) return bad("作り直せない");
    job_clear();
    return jobs_mine() != 0 ? bad("消せない") : 0;
}
static int jb_chk_pin(int inlock) { if (jobs_mine() != 1u) return bad("付け替えでジョブが消えた"); return jb_chk(inlock); }

static void tw_reg(void) { (void)tcp_lktest(0, -1, NULL, 250); }
static void tw_find(void) { (void)tcp_lktest(1, -1, NULL, 5); }
static void tw_rest(void) { (void)tcp_lktest(2, -1, NULL, 5); }
static void tw_reap(void) { (void)tcp_lktest(3, -1, NULL, 0); }
static void tw_pre(void) { for (unsigned i = 0; i < 8u; i++) (void)tcp_lktest(0, -1, NULL, i); }
static int tw_chk(int inlock)
{
    (void)inlock;
    (void)tcp_lktest(0, -1, NULL, 400);
    if (!tcp_lktest(1, -1, NULL, 400)) return bad("登録したものが見つからない");
    if (tcp_check(~0u)) return bad("数が合わない");
    return tcp_lktest(3, -1, NULL, 0) != 0 ? bad("掃除しても残る") : 0;
}

static void li_pre(void)
{
    if (s_li >= 0) tcp_lktest(5, s_li, NULL, 0);
    memset(&s_c1, 0, sizeof(s_c1));
    s_li = tcp_lktest(4, -1, NULL, 7001);
    smp_test_core_index(3); tcp_lktest(16, s_li, NULL, 3);   /* 動いているコアの接続 */
    smp_test_core_index(R);
}
static void li_pre_arm(void) { li_pre(); tcp_lktest(6, s_li, &s_c1, 0); }
static void li_pre_est(void) { li_pre_arm(); smp_test_core_index(V); tcp_lktest(16, s_li, NULL, 0); tcp_lktest(16, s_li, NULL, 1); smp_test_core_index(R); }
static void li_pre_hand(void) { li_pre_est(); smp_test_core_index(V); tcp_lktest(8, s_li, NULL, 0); smp_test_core_index(R); }
static void li_listen(void) { const int x = tcp_lktest(4, -1, NULL, 7002); if (x >= 0) tcp_lktest(5, x, NULL, 0); }
static void li_unlisten(void) { tcp_lktest(5, s_li, NULL, 0); }
static void li_begin(void) { tcp_lktest(6, s_li, &s_c1, 0); }
static void li_cancel(void) { tcp_lktest(7, s_li, &s_c1, 0); }
static void li_hand(void) { tcp_lktest(8, s_li, NULL, 0); }
static void li_ready(void) { tcp_lktest(9, s_li, &s_c1, 0); }
static void li_reap(void) { tcp_lktest(10, s_li, NULL, 0); }
static void li_syn(void) { tcp_lktest(11, s_li, NULL, 7); }
/* 止まったコアの片付け(tcp_core_abandon)の前に、ほかのコアが待ち行列を使う: 後の片付けで、生きている接続が消えてはいけない */
static int li_chk(int inlock)
{
    (void)inlock;
    int n = 0;
    smp_test_core_index(3);
    for (unsigned k = 0; k < 2u; k++) n += tcp_lktest(11, s_li, NULL, 20u + k);   /* ロックを取る(直しが走る)。SYN|ACK は偽の NIC が捨てる */
    smp_test_core_index(R);
    (void)tcp_core_abandon(V);
    if (tcp_check(V)) return bad("止まったコアの接続か置き場が残った、または生きている接続が消えた");
    int got = 0;   /* 動いているコアの接続(相手のポート 1003)を受け取ったか。送るときの巡回が先に渡していることもある */
    if (tcp_lktest(9, s_li, &s_c1, 0)) { got = s_c1.remote_port == 1003u; tcp_lktest(6, s_li, &s_c1, 0); }   /* 受け取り済みか、置き直し */
    smp_test_core_index(3);
    if (n == 2 && !got && !tcp_lktest(8, s_li, NULL, 0) && !tcp_lktest(9, s_li, &s_c1, 0)) { smp_test_core_index(R); return bad("待っている接続を渡せない"); }
    (void)tcp_core_abandon(3);
    smp_test_core_index(R);
    tcp_lktest(5, s_li, NULL, 0);
    s_li = -1;
    tcp_lktest(17, -1, NULL, 0);
    for (unsigned c = 0; c < 4u; c++) if (tcp_check(c)) return bad("片付けても残る");
    return 0;
}

static void sd_push(void) { tcp_lktest(12, -1, NULL, 1); }
static void sd_serv(void) { tcp_lktest(13, -1, NULL, 0); }
static void sd_pre(void) { tcp_lktest(17, -1, NULL, 0); tcp_lktest(12, -1, NULL, 2); tcp_lktest(12, -1, NULL, 3); }
static int sd_chk(int inlock) { (void)inlock; tcp_lktest(12, -1, NULL, 4); const int r = tcp_check(~0u) ? bad("預かった数が合わない") : 0; tcp_lktest(17, -1, NULL, 0); return r; }
static void tk_serv(void) { tcp_lktest(14, -1, NULL, 0); }
static void secret(void) { (void)tcp_lktest(15, -1, NULL, 0); }
static int secret_chk(int inlock) { (void)inlock; return tcp_lktest(15, -1, NULL, 0) ? 0 : bad("鍵が作れない"); }
static int ok_chk(int inlock) { (void)inlock; return 0; }

static uint8_t s_pkt[300];
static int frag(unsigned id, int part)   /* 2 つに分けた 300 バイトの片方。1 = 揃って、中身も合う */
{
    const netaddr_t a = netaddr_v4(0x0A090001u), b = netaddr_v4(0x0A090002u);
    const uint8_t *o = NULL;
    uint32_t n = 0;
    uint8_t pr = 0;
    const uint32_t off = part ? 200u : 0u, len = part ? 100u : 200u;
    if (!ipfrag_input(&a, &b, id, 17, off, !part, s_pkt + off, len, NULL, 0, NULL, &o, &n, &pr)) return 0;
    return n == 300u && memcmp(o, s_pkt, n) == 0 ? 1 : -1;
}
static void fr_first(void) { (void)frag(s_seq, 0); }
static void fr_last(void) { (void)frag(1, 1); }
static void fr_pre(void) { ipfrag_reset(); (void)frag(1, 0); (void)frag(2, 1); }
static int fr_chk(int inlock)
{
    (void)inlock;
    if (frag(77, 0) != 0 || frag(77, 1) != 1) return bad("組み立てられない");
    return ipfrag_check() ? bad("数えが合わない") : 0;
}

static void pm_learn(void) { const netaddr_t a = netaddr_v4(0x0A090000u + s_seq % 100u); (void)pmtu_learn(&a, 1300); }
static void pm_look(void) { const netaddr_t a = netaddr_v4(0x0A090003u); (void)pmtu_lookup(&a); }
static int pm_chk(int inlock)
{
    (void)inlock;
    const netaddr_t a = netaddr_v4(0x0A090000u + s_seq % 100u), b = netaddr_v4(0x0A0900F0u);
    const uint16_t m = pmtu_lookup(&a);
    if (m != 0u && m != 1300u) return bad("書きかけの MTU が見えた");
    (void)pmtu_learn(&b, 1400);
    const int ok = pmtu_lookup(&b) == 1400u;
    pmtu_clear();
    return ok ? 0 : bad("学習できない");
}

static void ud_push(void) { (void)udp_lktest(0, 3, 0x41); }
static int ud_chk(int inlock)
{
    (void)inlock;
    (void)udp_lktest(0, 3, 0x42);
    int x = udp_lktest(1, 3, 0);
    if (x == 0x41) x = udp_lktest(1, 3, 0);
    return x == 0x42 && udp_lktest(1, 3, 0) == -1 ? 0 : bad("渡したものが届かない");
}

static void v6_err(void) { (void)ipv6_lktest(0, NULL); }
static void v6_arm(void) { (void)ipv6_lktest(1, &s_ni[0]); }
static void v6_tick(void) { (void)ipv6_lktest(2, NULL); }
static int v6_chk(int inlock)
{
    (void)inlock;
    (void)ipv6_lktest(1, &s_ni[1]);
    for (unsigned i = 0; i < 4u; i++) if (ipv6_lktest(2, NULL) == 0) return 0;
    return bad("時間の仕事が終わらない");
}

static void ni_pre(void) { for (unsigned i = 1; i < 6u; i++) netif_unregister(&s_ni[i]); for (unsigned i = 1; i < 4u; i++) netif_register(&s_ni[i]); }
static void ni_reg(void) { netif_register(&s_ni[4]); }
static void ni_alias(void) { netif_register_alias(&s_ni[4]); }
static void ni_unreg(void) { netif_unregister(&s_ni[1]); }
static int ni_chk(int inlock)
{
    (void)inlock;
    netif_register(&s_ni[5]);
    unsigned n[6];
    for (unsigned k = 0; k < 6u; k++) n[k] = netif_lktest_count(&s_ni[k]);
    const int ok = n[1] <= 1u && n[2] == 1u && n[3] == 1u && n[4] <= 1u && n[5] == 1u;
    for (unsigned i = 1; i < 6u; i++) netif_unregister(&s_ni[i]);
    return ok ? 0 : bad("登録が重なったか消えた");
}

/* 装置の代わり(別のスレッド): 知らせが来たら 30 us 後に命令を終える */
static mlx5_dev_t s_dev;
static uint8_t *s_bar;
static volatile uint32_t *s_bell;
static volatile int s_fw_on, s_fw_bad;
static void *fw_main(void *a)
{
    (void)a;
    while (s_fw_on) {
        if (mlx5_lktest_fw(&s_dev, s_bell, 0)) { usleep(30); if (mlx5_lktest_fw(&s_dev, s_bell, 1)) s_fw_bad = 1; }   /* 読んで、後で結果を書く */
        else __builtin_ia32_pause();
    }
    return NULL;
}
static void mx_sync(void) { (void)mlx5_lktest(0, &s_dev, 0x11); }
static void mx_async(void) { (void)mlx5_lktest(1, &s_dev, 0x22); while (mlx5_lktest(2, &s_dev, 0) > 0) __builtin_ia32_pause(); }
static int mx_chk(int inlock)
{
    (void)inlock;
    (void)mlx5_cmd_async_adopt(V, R);
    while (mlx5_lktest(2, &s_dev, 0) > 0) __builtin_ia32_pause();
    if (mlx5_lktest(0, &s_dev, 0x33) != 0x33) return bad("次の命令の結果が違う");
    while (mlx5_lktest(1, &s_dev, 0x44) > 0) __builtin_ia32_pause();
    int r;
    while ((r = mlx5_lktest(2, &s_dev, 0)) > 0) __builtin_ia32_pause();
    if (r != 0) return bad("返事を待たない命令を出せない");
    return s_fw_bad ? bad("書きかけの命令を装置に渡した") : 0;
}
static mlx5_qp_t s_qp;
static const uint8_t s_zero[16];
static uint8_t s_gsi[8192] __attribute__((aligned(4096)));
static uint8_t s_dbr[64];
static void gs_send(void) { (void)mlx5_qp_post_send_ud(&s_dev, &s_qp, s_pkt, 64, 1, 2, s_zero, s_zero); }
static int gs_chk(int inlock)
{
    (void)inlock;
    const uint32_t pc = s_qp.sq_pc;
    gs_send();
    return s_qp.sq_pc == pc + 2u && (pc & 1u) == 0u ? 0 : bad("送信の位置が合わない");
}

static volatile unsigned s_bd[512];
static uint32_t s_bn;
static void bl_done(void *a, int st) { (void)st; s_bd[(uintptr_t)a % 512u]++; }
static void bl_sub(unsigned c, unsigned n) { smp_test_core_index(c); for (unsigned i = 0; i < n; i++) (void)blk_emul_lktest(0, 0, bl_done, (void *)(uintptr_t)s_bn++); }
static void bl_pre(void) { blk_emul_lktest(2, V, NULL, NULL); memset((void *)s_bd, 0, sizeof(s_bd)); s_bn = 0; bl_sub(3, 3); smp_test_core_index(R); }
static void bl_pre_mid(void) { bl_pre(); blk_emul_lktest(4, 40, NULL, NULL); bl_sub(3, 5); usleep(60); smp_test_core_index(R); }
static void bl_step(void) { (void)blk_emul_lktest(1, 0, NULL, NULL); }
static void bl_req(void) { (void)blk_emul_lktest(0, 0, bl_done, (void *)(uintptr_t)500u); }
static int bl_chk(int inlock)
{
    (void)inlock;
    blk_emul_lktest(2, R, NULL, NULL);   /* 実行を引き継ぐ */
    blk_emul_lktest(4, 0, NULL, NULL);
    bl_sub(3, 2);
    smp_test_core_index(R);
    for (unsigned i = 0; i < 40u && blk_emul_lktest(1, 0, NULL, NULL); i++) { usleep(5); blk_emul_lktest(3, 0, NULL, NULL); }
    if (blk_emul_lktest(3, 0, NULL, NULL) != 0) return bad("要求が残った");
    for (uint32_t i = 0; i < s_bn; i++) if (s_bd[i] != 1u) return bad(s_bd[i] ? "完了が 2 回" : "完了が来ない");
    return s_bd[500] > 1u ? bad("完了が 2 回") : 0;
}

static void ut_line(void) { uart_printf("%s", ""); uart_puts("\r"); }
static void ut_flush(void) { uart_flush(); }
static void rg_avail(void) { (void)osal_region_avail(); }

static void nx_pre(void) { fs_node_lktest(1, FSID, 1); fs_node_lktest(1, FSID + 1u, 1); fs_node_lktest(0, FSID + 1u, 3); }
static void nx_pre4(void) { nx_pre(); fs_node_lktest(0, FSID, 4); }
static void nx_add4(void) { fs_node_lktest(0, FSID, 4); }
static void nx_trim(void) { fs_node_lktest(1, FSID, 1); }
static int nx_chk(int inlock)
{
    (void)inlock;
    fs_node_lktest(0, FSID + 1u, 4);
    if (fs_node_check()) return bad("参加の置き場が合わない");
    nx_pre4();
    if (fs_node_check()) return bad("借り直せない");
    fs_node_lktest(1, FSID, 1);
    fs_node_lktest(1, FSID + 1u, 1);
    return fs_node_check() ? bad("返せない") : 0;
}
static void ag_pre(void) { fs_node_lktest(3, FSID, 0); fs_node_lktest(3, FSID + 1u, 0); fs_node_lktest(2, FSID + 1u, 2); }
static void ag_pre3(void) { ag_pre(); fs_node_lktest(2, FSID, 3); }
static void ag_map(void) { fs_node_lktest(2, FSID, 1); }
static void ag_free(void) { fs_node_lktest(3, FSID, 0); }
static int ag_chk(int inlock)
{
    (void)inlock;
    fs_node_lktest(2, FSID + 1u, 3);
    if (fs_node_check()) return bad("AG の表の置き場が合わない");
    ag_pre3();
    if (fs_node_check()) return bad("借り直せない");
    fs_node_lktest(3, FSID, 0);
    fs_node_lktest(3, FSID + 1u, 0);
    return fs_node_check() ? bad("返せない") : 0;
}
static void pj_pre(void) { nx_pre4(); }
static void pj_join(void) { fs_node_lktest(4, FSID, 2); }
static int pj_chk(int inlock)
{
    (void)inlock;
    fs_node_lktest(4, FSID, 3);   /* 同じロックを取る */
    const int a = fs_node_join_look(FSID, 2), b = fs_node_join_look(FSID, 3);
    int r = a < 0 ? bad("参加が始まらないまま待ち続ける") : b != 1 ? bad("ほかのノードの参加を始められない") : 0;
    if (r == 0 && a == 0) { fs_node_lktest(4, FSID, 2); if (fs_node_join_look(FSID, 2) != 1) r = bad("やり直せない"); }
    fs_node_lktest(5, FSID, 2);
    fs_node_lktest(5, FSID, 3);
    fs_node_lktest(1, FSID, 1);
    fs_node_lktest(1, FSID + 1u, 1);
    return r;
}

typedef struct { const char *lock, *what; uint32_t i; void (*pre)(void), (*op)(void); int (*chk)(int); int nofix; } case_t;   /* nofix = 直さなければ見つかるはず */
static const case_t s_case[] = {
    { "job", "作る", 0, job_clear, jb_spawn, jb_chk, 1 },
    { "job", "付け替え", 0, jb_pre, jb_pin, jb_chk_pin, 1 },
    { "job", "捨てる", 0, jb_pre, jb_disc, jb_chk, 1 },
    { "job", "引き継ぎ", 0, jb_pre, jb_repin, jb_chk_pin, 1 },
    { "timewait", "登録", 0, tw_pre, tw_reg, tw_chk, 1 },
    { "timewait", "探す", 0, tw_pre, tw_find, tw_chk, 0 },
    { "timewait", "測り直す", 0, tw_pre, tw_rest, tw_chk, 0 },
    { "timewait", "掃除", 0, tw_pre, tw_reap, tw_chk, 1 },
    { "listener", "待ち受けを作る", 0, li_pre, li_listen, li_chk, 0 },
    { "listener", "待ち受けをやめる", 0, li_pre, li_unlisten, NULL, 0 },
    { "listener", "受け皿を置く", 0, li_pre, li_begin, li_chk, 0 },
    { "listener", "受け皿を下げる", 0, li_pre_arm, li_cancel, li_chk, 0 },
    { "listener", "引き渡し", 0, li_pre_est, li_hand, li_chk, 0 },
    { "listener", "受け取り", 0, li_pre_hand, li_ready, li_chk, 0 },
    { "listener", "回収", 0, li_pre_est, li_reap, li_chk, 0 },
    { "listener", "SYN", 0, li_pre, li_syn, li_chk, 1 },
    { "listener", "SYN2", 0, li_pre_arm, li_syn, li_chk, 1 },
    { "syndefer", "預ける", 0, sd_pre, sd_push, sd_chk, 1 },
    { "syndefer", "受ける", 0, sd_pre, sd_serv, sd_chk, 0 },
    { "tickle", "送る", 0, NULL, tk_serv, ok_chk, 0 },
    { "tcpsecret", "作る", 0, NULL, secret, secret_chk, 0 },
    { "ipfrag", "初めの断片", 0, fr_pre, fr_first, fr_chk, 1 },
    { "ipfrag", "終わりの断片", 0, fr_pre, fr_last, fr_chk, 1 },
    { "pmtu", "学ぶ", 0, NULL, pm_learn, pm_chk, 0 },
    { "pmtu", "引く", 0, pm_learn, pm_look, pm_chk, 0 },
    { "udpq", "渡す", 3, NULL, ud_push, ud_chk, 0 },
    { "icmp6err", "数える", 0, NULL, v6_err, ok_chk, 0 },
    { "ipv6timer", "登録", 0, NULL, v6_arm, v6_chk, 0 },
    { "ipv6timer", "進める", 0, v6_arm, v6_tick, v6_chk, 0 },
    { "netif", "登録", 0, ni_pre, ni_reg, ni_chk, 0 },
    { "netif", "別名の登録", 0, ni_pre, ni_alias, ni_chk, 0 },
    { "netif", "外す", 0, ni_pre, ni_unreg, ni_chk, 1 },
    { "mlx5cmd", "命令", 0, NULL, mx_sync, mx_chk, 1 },
    { "mlx5cmd", "返事を待たない命令", 0, NULL, mx_async, mx_chk, 1 },
    { "ud-send", "送信", 0, NULL, gs_send, gs_chk, 0 },
    { "blkemul", "受ける", 0, bl_pre, bl_req, bl_chk, 0 },
    { "blkemul", "実行(先頭)", 0, bl_pre, bl_step, bl_chk, 0 },
    { "blkemul", "実行(途中から外す)", 0, bl_pre_mid, bl_step, bl_chk, 0 },
    { "uart-put", "1 行", 0, NULL, ut_line, ok_chk, 0 },
    { "uart-out", "書き出す", 0, NULL, ut_flush, ok_chk, 0 },
    { "region", "残りを見る", 0, NULL, rg_avail, ok_chk, 0 },
    { "fs-nodes", "増やす", 0, nx_pre, nx_add4, nx_chk, 1 },
    { "fs-nodes", "減らす", 0, nx_pre4, nx_trim, nx_chk, 1 },
    { "fs-agtab", "借りる", 0, ag_pre, ag_map, ag_chk, 1 },
    { "fs-agtab", "返す", 0, ag_pre3, ag_free, ag_chk, 1 },
    { "fs-part", "参加", 0, pj_pre, pj_join, pj_chk, 1 },
    { "fs-job", "参加の用意", 0, pj_pre, pj_join, pj_chk, 0 },
};

/* 同じ操作の nth 回目のロックの中で、k 命令進んだ所で止める。戻り値 1 = 中で止めた、0 = 空けた直後で止めた、-1 = ロックを取らなかった */
static int stop_in(const case_t *c, uint32_t n)
{
    smp_spinlock_t *const l = smp_lock_named(c->lock, c->i);
    smp_test_core_index(V);
    int st = -1;
    if (sigsetjmp(s_jb, 1) == 0) {
        (void)smp_lk_stop_at(l, V, n, 2, jump);
        c->op();
        st = -1;
        (void)smp_lk_stop_at(NULL, 0, 0, 0, NULL);
    } else st = smp_lk_stop_at(NULL, 0, 0, 0, NULL) == 4 ? 1 : 0;
    smp_test_core_index(R);
    return st;
}

static int one(const case_t *c, int nofix, uint32_t *pts, uint32_t *len)
{
    /* 長さを測る(空けた所で止まる)*/
    uint32_t k = 0, n = 1u << 30, head = 400u, mid = 200u, tail = 200u;
    *pts = 0;
    for (uint32_t t = 0; ; t++) {
        s_seq = t;
        smp_test_core_index(R);
        if (c->pre) c->pre();
        smp_test_core_index(R);
        const int st = stop_in(c, n);
        if (st < 0) { s_why = "操作がロックを取らなかった"; return -1; }
        if (k == 0) {
            *len = k = smp_lk_stop_count() + 1u;
            if (k > 2000u) { head = 150u; mid = 60u; tail = 150u; }
            if (k > 10000u) { mid = 20u; tail = 30u; }   /* 長いものは 1 回が遅い(1 命令ごとに割り込む)*/
        }
        if (st == 1 && n >= k && n < 1u << 30 && k < 4u * *len) k = n + 1u;   /* 測ったときより長い道を通った */
        smp_test_halted(V, 1);
        (*pts)++;
        const unsigned held = smp_locks_held(V);
        int b = 0;
        if (st == 1 && held == 0u) b = bad("止まったのにロックが空いている");
        if (!b && (t & 1u)) (void)smp_locks_recover(V);
        if (!b && c->chk != NULL) b = c->chk(st);
        else if (!b) { (void)smp_locks_recover(V); (void)tcp_core_abandon(V); (void)tcp_core_abandon(3); tcp_lktest(17, -1, NULL, 0); if (s_li >= 0) { tcp_lktest(5, s_li, NULL, 0); s_li = -1; } if (tcp_check(V)) b = bad("片付けても残る"); }
        if (!b) (void)smp_locks_recover(V);
        if (!b && smp_locks_held(V) != 0u) b = bad("止まったコアのロックが残った");
        smp_test_halted(V, 0);
        if (b) { if (!nofix) uart_printf("  NG %s(%s): %u 命令目(全部で %u)で止めた: %s\n", c->lock, c->what, n, k, s_why); return 1; }
        /* 次に止める所 */
        if (n == 1u << 30) n = 1;
        else if (n < head || n + tail >= k) n++;
        else { n += (k - head - tail) / mid + 1u; if (n + tail > k) n = k - tail; }
        if (n > k + 2u) return 0;
    }
}

static const char *s_at = "";
/* 送ったものを捨てる NIC */
static int fk_send(void *p, const eth_frag_t *f, unsigned n) { (void)p; (void)f; (void)n; return 0; }
static unsigned fk_slot(void *p) { static unsigned k; (void)p; return k++ % 16u; }
static net_buf_t *fk_recv(void *p) { (void)p; return NULL; }
static const nic_ops_t s_nic = { .send_frags = fk_send, .send_frags_async = fk_send, .tx_wait_free_slot = fk_slot, .poll_recv = fk_recv };
static int prep(void)
{
    static pthread_t th;
    static int done;
    if (done) return 0;
    for (unsigned i = 0; i < sizeof(s_pkt); i++) s_pkt[i] = (uint8_t)(i * 7u);
    for (unsigned i = 0; i < 6u; i++) { s_ni[i].name = "lktest"; s_ni[i].nic_priv = &s_ni[i]; s_ni[i].nic = &s_nic; s_ni[i].ip = 0x0A090001u; s_ni[i].mtu = 1500; s_ni[i].mss_cap = 1460; }
    s_ni[0].netmask = 0xFFFFFF00u;   /* 相手はゲートウェイの先(解決済み)*/
    s_ni[0].gateway = 0x0A090002u;
    s_ni[0].arp_cache[0].ip = s_ni[0].gateway;
    s_ni[0].arp_cache[0].valid = 1;
    s_ni[0].arp_cache[0].expires_at = 1ull << 62;
    for (unsigned c = 0; c < 4u; c++) { smp_test_core_index(c); netif_activate(&s_ni[0]); }
    s_bar = aligned_alloc(4096, 1u << 20);
    uint8_t *const m = aligned_alloc(4096, 256u * 1024u);
    if (s_bar == NULL || m == NULL) return -1;
    memset(s_bar, 0, 1u << 20);
    memset(m, 0, 256u * 1024u);
    s_dev.bar0_base = (uint64_t)(uintptr_t)s_bar;
    s_dev.cmdq_cpu = (uintptr_t)m;
    s_dev.in_mbox_cpu = (uintptr_t)m + 65536u;
    s_dev.out_mbox_cpu = (uintptr_t)m + 131072u;
    s_dev.gsi_wqe_cpu = (uintptr_t)s_gsi;
    s_dev.gsi_dbr_cpu = (uintptr_t)s_dbr;
    hal_dma_lktest((uintptr_t)s_pkt, sizeof(s_pkt));
    s_bell = (volatile uint32_t *)(void *)(s_bar + mlx5_lktest_bell_off());
    s_fw_on = 1;
    if (pthread_create(&th, NULL, fw_main, NULL) != 0) return -1;
    done = 1;
    ufs_config_t cfg = { .done_core = 0, .max_ops = 64, .cache_bytes = 4u << 20 };
    ufs_init(blk_emul_ops(), &cfg);
    fs_node_lktest(6, 0, 0);
    nx_pre4();   /* 組の置き場は先に作っておく(1 命令ずつでは、消すだけで長い)*/
    fs_node_lktest(4, FSID, 2);
    fs_node_lktest(4, FSID, 3);
    fs_node_lktest(5, FSID, 2);
    fs_node_lktest(5, FSID, 3);
    return 0;
}

static void on_alarm(int s)   /* 進まなくなったら、どこに居るかを書いて終わる */
{
    (void)s;
    void *b[24];
    const int n = backtrace(b, 24);
    { char t[64]; const int m = snprintf(t, sizeof(t), "k=%u ", (unsigned)smp_lk_stop_count()); (void)!write(1, t, (size_t)m); }
    (void)!write(1, s_at, strlen(s_at));
    (void)!write(1, " で進まなくなった\n", strlen(" で進まなくなった\n"));
    backtrace_symbols_fd(b, n, 1);
    _exit(0);   /* nofix では「見つからなかった」と同じ */
}

static int run(int nofix, const char *only)
{
    if (smp_ncores() < 4u) { uart_printf("[lktest] コアが 4 つ要る\n"); return -1; }
    for (unsigned c = 1; c < smp_ncores(); c++) if (smp_core_progress(c, NULL)) { uart_printf("[lktest] ほかのコアを起こす前に流す\n"); return -1; }
    (void)signal(SIGALRM, on_alarm);
    if (prep() != 0) { uart_printf("[lktest] 用意できない\n"); return -1; }
    uint32_t ng = 0, pts = 0, want = 0, found = 0, nsel = 0;
    unsigned part[2] = { 0, 0 };   /* "0/4" = 4 つに分けた 1 つ目(並べて流す)*/
    if (sscanf(only, "%u/%u", &part[0], &part[1]) == 2) only = "";
    else part[1] = 0;
    g_smp_lock_quiet = 1;
    g_smp_lock_neg = nofix ? 2 : 0;
    for (uint32_t i = 0; i < sizeof(s_case) / sizeof(s_case[0]); i++) {
        const case_t *const c = &s_case[i];
        uint32_t p = 0, len = 0;
        if (nofix && !c->nofix) continue;
        if (only[0] && strcmp(only, c->lock) != 0 && strcmp(only, c->what) != 0) continue;
        s_at = c->what;
        alarm(25);
        if (nofix && part[1] && (nsel++ % part[1]) != part[0]) continue;
        if (nofix) {   /* 1 件ずつ別のプロセスで(壊れたままになる)*/
            uart_flush();
            const pid_t pid = fork();
            if (pid == 0) { s_fw_on = 0; if (!strcmp(c->lock, "mlx5cmd")) { pthread_t t; s_fw_on = 1; (void)pthread_create(&t, NULL, fw_main, NULL); } alarm(20); _exit(one(c, 1, &p, &len) != 0 ? 1 : 0); }
            int st = 0;
            want++;
            if (pid > 0 && waitpid(pid, &st, 0) == pid && !(WIFEXITED(st) && WEXITSTATUS(st) == 0)) found++;
            else uart_printf("[lktest] 直さなくても見つからない: %s(%s)\n", c->lock, c->what);
            continue;
        }
        if (part[1] && (nsel++ % part[1]) != part[0]) continue;
        const uint64_t t0 = timer_now();
        const int r = one(c, 0, &p, &len);
        pts += p;
        if (r != 0) { ng++; if (r < 0) uart_printf("  NG %s(%s): %s\n", c->lock, c->what, s_why); break; }
        uart_printf("[lktest]   %-10s %-28s %u 命令、止めた所 %u(%u ms)\n", c->lock, c->what, len, p, (unsigned)((timer_now() - t0) / 1000000u));
        uart_flush();
    }
    alarm(0);
    g_smp_lock_neg = g_smp_lock_quiet = 0;
    smp_test_core_index(0);
    if (nofix) uart_printf("[lktest] %s(陰性対照: 直さずに続けると、%u 件のうち %u 件で食い違いが見つかる)\n", found == want ? "合格" : "不合格", want, found);
    else {
        /* 登録してあるロックを全部試したか */
        for (uint32_t k = 0; !only[0] && smp_lock_name(k) != NULL; k++) {
            int hit = !strcmp(smp_lock_name(k), "rss") || !strcmp(smp_lock_name(k), "blkemul-map");   /* 専用の引き継ぎ(実機で)/ 余るだけ */
            for (uint32_t i = 0; i < sizeof(s_case) / sizeof(s_case[0]); i++) hit |= !strcmp(s_case[i].lock, smp_lock_name(k));
            if (!hit) { ng++; uart_printf("  NG 試していないロック: %s\n", smp_lock_name(k)); }
        }
        uart_printf("[lktest] %s(止めた所 %u)\n", ng ? "不合格" : "合格", pts);
    }
    return ng;
}

int lk_test(const char *mode)
{
    if (!strncmp(mode, "nofix", 5)) return run(1, mode[5] ? mode + 6 : "");
    if (strcmp(mode, "neg") != 0) return run(0, mode);   /* mode = ロックか操作の名前なら、それだけ */
    uart_flush();
    const pid_t pid = fork();   /* 前の形: 待った側がコントローラの障害にする */
    if (pid == 0) {
        (void)prctl(PR_SET_DUMPABLE, 0);   /* 大きな中身を書き出さない */
        if (prep() != 0) _exit(0);
        g_smp_lock_neg = 1;
        alarm(20);
        static const case_t c = { "listener", "", 0, li_pre, li_begin, NULL, 0 };
        li_pre();
        (void)stop_in(&c, 3);
        smp_test_halted(V, 1);
        (void)tcp_lktest(7, s_li, &s_c1, 0);
        _exit(0);
    }
    int st = 0;
    const int ok = pid > 0 && waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT;
    uart_printf("[lktest] %s(陰性対照: 取り上げないと%s)\n", ok ? "合格" : "不合格", ok ? "コントローラの障害になる" : "も障害にならない");
    return ok ? 0 : 1;
}
