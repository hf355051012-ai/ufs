/*=================================================================
 * ufs の入口と常駐シェル(x86-64 Linux)。
 *
 *   ./ufs                      NIC を使わずに常駐シェルへ(blk_emul・klib・osal の試験)
 *   sudo ./ufs <BDF0> <BDF1>   ConnectX の 2 つの PF を vfio-pci で掴み、自製 TCP/IP を立ててから常駐シェルへ
 *   sudo UFS_IP=a.b.c.d ./ufs <BDF>   装置 1 つ(SR-IOV の VF。段階 13)で立てる。IP の既定は 192.168.101.11
 *                              (例: 0000:b3:00.0 0000:b3:00.1。PF0 = 192.168.101.10、PF1 = .11)
 *
 * vfio_nvme の main.c(9,700 行)は写さず、ufs 用に小さく書き直した。bring-up の手順・終了の手順・
 * 致命的なシグナルで DMA を止めるところは vfio_nvme と同じ考え方(vfio_nvme の PLAN_recovery.md R1)。
 *
 * 常駐シェルは標準入力を 1 行ずつ読み、空いている間は協調ジョブと受信のポーリングを回す。
 * 標準入力が閉じたら終える(パイプで流すときは sleep で間を空けて閉じないようにする)。
 * UFS_INIT="cmd1;cmd2" で起動時のコマンドを流せる。
 * ===============================================================*/
#include "uart.h"
#include "timer.h"
#include "smp.h"
#include "job.h"
#include "crc32c.h"
#include "crc16t10.h"
#include "crypto.h"
#include "tls13.h"
#include "vfio.h"
#include "mlx5.h"
#include "net.h"
#include "netif.h"
#include "arp.h"
#include "ip.h"
#include "ipv6.h"
#include "udp.h"
#include "osal.h"
#include "klib.h"
#include "blk_emul.h"
#include "klib_test.h"
#include "rpc_test.h"
#include "fs_test.h"
#include "dc_ntb.h"
#include "tls_test.h"
#include "fs_tool.h"
#include "rpc.h"
#include "rpc_svc.h"
#include "rpcbind.h"
#include "nfs3.h"
#include "nlm.h"
#include "nfs4.h"
#include "rpc_clnt.h"
#include "lock_test.h"
#include "vfs_stable.h"
#include "vfs_fwd.h"
#include "tcp.h"
#include "smb2.h"
#include "smb_share.h"
#include "share_test.h"
#include "krb5.h"
#include "tcpq.h"
#include "kcmem.h"
#include "vfs_part.h"
#include "part_test.h"
#include "undo_test.h"
#include "timestamp.h"
#include "icmp.h"
#include "ipfrag.h"
#include "net_buf.h"
#include "fs_format.h"   /* FS_NODES_MAX */
#include <sys/mman.h>

#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <setjmp.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <ucontext.h>
#include <ctype.h>

#define SHELL_LINE_MAX 512u
#define BLKEMUL_VOL0_MIB 64u

static mlx5_dev_t s_dev0, s_dev1;   /* 大きい構造体なので static */
static int s_slot[2] = { -1, -1 };
static int s_nic;                   /* 1 = NIC を立てた */
static volatile sig_atomic_t s_stop_sig;

/* ---- nicstat [clear](段階 10 の区切り R。vfio_nvme の nicstat を縮めたもの)----
 * clear で今の値を基準にし、引数なしで基準からの差を出す。PAUSE(線を止められた / 止めた)、ポートのバッファの捨て、
 * 受信キューの WQE 切れ(out_of_buffer。キュー N = core N+1。受信を処理するコアが追いつかないと増え、相手には再送に見える)。 */
static mlx5_port_stats_t s_nic_base[2];
static uint64_t s_nic_base_t;
static void nicstat_cmd(const char *arg)
{
    mlx5_dev_t *devs[2] = { &s_dev0, &s_dev1 };
    if (!s_nic) { uart_printf("nicstat: NIC を立てていない\n"); return; }
    if (!strncmp(arg, "clear", 5) || !s_nic_base_t) {
        for (int pf = 0; pf < 2; pf++) if (devs[pf]->bar0_base) (void)mlx5_port_stats_read(devs[pf], &s_nic_base[pf]);
        s_nic_base_t = timer_now();
        uart_printf("nicstat: 基準を取った\n");
        return;
    }
    const uint64_t dt_us = get_us_from(s_nic_base_t) ? get_us_from(s_nic_base_t) : 1u;
    for (int pf = 0; pf < 2; pf++) {
        mlx5_port_stats_t now;
        if (!devs[pf]->bar0_base) continue;   /* 立てていない装置(段階 13 の装置 1 つの形)*/
        if (mlx5_port_stats_read(devs[pf], &now) != 0 && !now.ok) { uart_printf("nicstat: pf%d 読めない\n", pf); continue; }
        const mlx5_port_stats_t *b = &s_nic_base[pf];
        uart_printf("nicstat: pf%d(%llu ms): 受信 %llu フレーム %llu MB/s、送信 %llu フレーム %llu MB/s、PAUSE 受信 %llu 回 %llu us / 送信 %llu 回 %llu us、"
                    "捨て 物理層 受信 %llu / 送信 %llu、受信バッファ ほぼ満杯 %llu / 満杯 %llu、WQE 切れ",
                    pf, (unsigned long long)(dt_us / 1000u),
                    (unsigned long long)(now.rx_frames - b->rx_frames), (unsigned long long)((now.rx_octets - b->rx_octets) / dt_us),
                    (unsigned long long)(now.tx_frames - b->tx_frames), (unsigned long long)((now.tx_octets - b->tx_octets) / dt_us),
                    (unsigned long long)(now.rx_pause - b->rx_pause), (unsigned long long)(now.rx_pause_us - b->rx_pause_us),
                    (unsigned long long)(now.tx_pause - b->tx_pause), (unsigned long long)(now.tx_pause_us - b->tx_pause_us),
                    (unsigned long long)(now.rx_discards_phy - b->rx_discards_phy), (unsigned long long)(now.tx_discards_phy - b->tx_discards_phy),
                    (unsigned long long)(now.rx_buf_almost_full - b->rx_buf_almost_full), (unsigned long long)(now.rx_buf_full - b->rx_buf_full));
        uint32_t sum = 0;
        for (unsigned q = 0; q < mlx5_rxqs(); q++) {
            if (!now.oob_valid[q]) continue;
            const uint32_t d = now.out_of_buffer[q] - b->out_of_buffer[q];
            sum += d;
            if (d) uart_printf(" q%u=%u", q, d);
        }
        uart_printf(" 合計 %u\n", sum);
    }
}

/* ---- 自己検査 ---- */
static int selftest_crc32c(void)
{
    const uint32_t d = ~crc32c(0xFFFFFFFFu, "123456789", 9);
    static uint8_t buf[4096 + 8];
    for (unsigned i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)(i * 31u + 7u);
    int ok = d == 0xE3069283u;
    for (unsigned off = 0; off < 8u && ok; off++) {
        uint32_t ref = 0xFFFFFFFFu;
        for (unsigned i = 0; i < 4096u; i++) ref = crc32c(ref, &buf[off + i], 1);
        ok = crc32c(0xFFFFFFFFu, &buf[off], 4096u) == ref;
    }
    uart_printf("[selftest] crc32c(\"123456789\" = 0xE3069283、開始位置 0〜7)-> %s\n", ok ? "OK" : "NG");
    return ok ? 0 : -1;
}

static int selftest_crc16(void)
{
    crc16_t10dif_init();   /* 最初の crc16_t10dif() より前に 1 回(osal_crc16_t10dif もこれを使う) */
    int ok = crc16_t10dif("123456789", 9) == 0xD0DBu;
    static uint8_t buf[8192 + 16];
    uint32_t x = 0x12345678u;
    for (unsigned i = 0; i < sizeof(buf); i++) { x = x * 1103515245u + 12345u; buf[i] = (uint8_t)(x >> 16); }
    for (unsigned len = 16; len <= 8192u && ok; len += (len < 1024u ? 16u : 528u))
        for (unsigned off = 0; off < 16u && ok; off++)
            ok = crc16_t10dif(&buf[off], len) == crc16_t10dif_ref(&buf[off], len);
    uart_printf("[selftest] crc16 t10dif(\"123456789\" = 0xD0DB、長さ 16〜8192 / 開始位置 0〜15 で基準と一致)-> %s\n",
                ok ? "OK" : "NG");
    return ok ? 0 : -1;
}

static int selftest_all(void)
{
    int rc = 0;
    char err[64];
    rc |= selftest_crc32c();
    rc |= selftest_crc16();
    const int c = crypto_selftest(err, sizeof(err));
    uart_printf("[selftest] crypto(SHA-2 / SHA-3 / HMAC / HKDF / AES-GCM / X25519 / ML-KEM)-> %s%s\n",
                c == 0 ? "OK" : "NG ", c == 0 ? "" : err);
    rc |= c;
    const int pc = crypto_p256_selftest(err, sizeof(err));
    uart_printf("[selftest] ECDSA P-256(RFC 6979、参照実装と OpenSSL で確かめた値)-> %s%s\n", pc == 0 ? "OK" : "NG ", pc == 0 ? "" : err);
    rc |= pc;
    const int sc = crypto_smb_selftest(err, sizeof(err));
    uart_printf("[selftest] SMB の暗号(MD4 / RC4 / AES-CMAC / SP800-108 KDF)-> %s%s\n", sc == 0 ? "OK" : "NG ", sc == 0 ? "" : err);
    rc |= sc;
    const int kc = krb5_crypto_selftest(err, sizeof(err));
    uart_printf("[selftest] Kerberos の暗号の型(RFC 3961 n-fold・RFC 3962 CTS / string-to-key・RFC 8009)-> %s%s\n", kc == 0 ? "OK" : "NG ", kc == 0 ? "" : err);
    rc |= kc;
    const int gc = krb5_gss_selftest(err, sizeof(err));
    uart_printf("[selftest] Kerberos の GSS(RFC 4121 の MIC / Wrap の往復・向き違い・改ざん・RRC、区切った暗号化と復号)-> %s%s\n",
                gc == 0 ? "OK" : "NG ", gc == 0 ? "" : err);
    rc |= gc;
    const int t = tls13_selftest(err, sizeof(err));
    uart_printf("[selftest] TLS 1.3(RFC 8448)-> %s%s\n", t == 0 ? "OK" : "NG ", t == 0 ? "" : err);
    rc |= t;
    rc |= klib_selftest();
    rc |= rpc_selftest();
    rpc_svc_stat_clear();   /* 自己検査で数えた分を消す */
    return rc ? -1 : 0;
}

/* RPC のサービス(rpcbind 111 tcp/udp、NFS 2049 tcp、mountd 20048 tcp/udp)を立てる。NIC を立てた後に 1 回。 */
static int rpc_services_start(void)
{
    int rc = 0;
    if (rpc_find_program(RPCB_PROG) == NULL) rc |= rpcbind_init();
    if (rpc_find_program(NFS_PROG) == NULL) rc |= nfs3_init();
    rc |= rpc_svc_tcp_start(RPCB_PORT);
    rc |= rpc_svc_udp_start(RPCB_PORT);
    rc |= rpc_svc_tcp_start(NFS_PORT);
    rc |= rpc_svc_tcp_start(MOUNT_PORT);
    rc |= rpc_svc_udp_start(MOUNT_PORT);
    if (rpc_find_program(NLM_PROG) == NULL) rc |= nlm_init();
    rc |= nfs4_init();
    rc |= rpc_svc_tcp_start(NLM_PORT);
    rc |= rpc_svc_udp_start(NLM_PORT);
    uart_printf("[main] RPC: rpcbind(111 tcp/udp)+ NFS 3(2049 tcp)+ mountd(20048 tcp/udp)+ NLM 4 / NSM(%u tcp/udp)-> %s\n",
                NLM_PORT, rc == 0 ? "OK" : "NG");
    return rc;
}

/* ---- nfs コマンド(段階 3)----
 *   nfs start [MiB] [fresh]  ボリューム 1(/dev/shm/ufs_vol1。プロセスが落ちても残る)を作るか前のものを使い、
 *                            fresh か新しく作ったなら mkfs、mount して /ufs をエクスポート。最初の start で安定記憶から
 *                            NFSv4 の client と NSM の客を読んで grace に入る(段階 6。mkfs したなら記録は捨てる)
 *   nfs start ... noboot     起動の処理(安定記憶・grace・SM_NOTIFY)を後の nfs boot に回す
 *   nfs start ... ci         mkfs するとき、名前を大小文字を区別せずに引く FS にする(D6。SMB の既定に合わせて試すとき)
 *   nfs boot                 起動の処理をする(1 回だけ効く)
 *   nfs stop                 unmount(エクスポートは残る。客の操作は失敗する)
 *   nfs allow <a.b.c.d/p|*>  接続元を許す(何も許さないと誰も mount できない)
 *   nfs export <名前> <ディレクトリ> [ro] [allow=a.b.c.d/p] [id=N] [fs=<nfs vol の名前>] [mkdir] [squash=off]、nfs unexport <名前>
 *                            ディレクトリを根にするエクスポート(段階 17.2)
 *   nfs many <数> [del]      試験用に /many/s0001… をエクスポートと SMB の共有にする。nfs fhmac on|off は陰性対照
 *   nfs squash on|off、nfs ro on|off、nfs stat、nfs clear */
#define NFS_VOL 1u
static int s_nfs_export = -1;
static int s_boot_fresh;   /* nfs boot で記録を捨てる(mkfs した)*/

/* ---- スナップショット(段階 7、PLAN.md 3.5)----
 *   nfs snap take <名前> [nofreeze]  freeze → ブロック側のスナップショット → thaw → 読み出し専用で mount して
 *                                    /ufs/.snapshot/<名前> に見せる(nofreeze は陰性対照: freeze せずに取る)
 *   nfs snap del <名前>              unmount してボリュームを消す
 *   nfs snap list
 * スナップショットのボリュームはメモリの中だけ(落ちたら消える。模擬)。*/
#define SNAPS 3u
static struct { int in_use; char name[32]; blk_vol_t vol; ufs_fs_t fs; } s_snaps[SNAPS];
static volatile int s_sw_done;
static int s_sw_st;
static void sw_cb(void *arg, int st) { (void)arg; s_sw_st = st; s_sw_done = 1; }
static int sw_wait(uint32_t ms)
{
    const uint64_t t0 = timer_now();
    while (!s_sw_done) {
        job_scheduler_tick();
        if (timeout_ms(t0, ms)) return -1;
    }
    return s_sw_st;
}

static void snap_cmd(const char *what, const char *name, const char *opt)
{
    const blk_ops_t *bo = blk_emul_ops();
    if (!strcmp(what, "list") || what[0] == 0) {
        for (unsigned i = 0; i < SNAPS; i++)
            if (s_snaps[i].in_use) uart_printf("nfs: snap %s(ボリューム %u、FS %u)\n", s_snaps[i].name, s_snaps[i].vol, s_snaps[i].fs);
        return;
    }
    if (name == NULL || name[0] == 0 || strlen(name) >= 32 || strchr(name, '/')) { uart_printf("nfs: snap take|del <名前>\n"); return; }
    int slot = -1;
    for (unsigned i = 0; i < SNAPS; i++) if (s_snaps[i].in_use && !strcmp(s_snaps[i].name, name)) slot = (int)i;
    if (!strcmp(what, "del")) {
        if (slot < 0) { uart_printf("nfs: snap %s が無い\n", name); return; }
        s_sw_done = 0;
        int r = ufs_unmount_ex(s_snaps[slot].fs, sw_cb, NULL);
        if (r == 0) r = sw_wait(30000);
        blk_emul_vol_delete(s_snaps[slot].vol);
        s_snaps[slot].in_use = 0;
        uart_printf("nfs: snap del %s -> %d\n", name, r);
        return;
    }
    if (strcmp(what, "take") != 0) { uart_printf("nfs: snap take|del|list\n"); return; }
    if (slot >= 0) { uart_printf("nfs: snap %s はもうある\n", name); return; }
    for (unsigned i = 0; i < SNAPS && slot < 0; i++) if (!s_snaps[i].in_use) slot = (int)i;
    if (slot < 0) { uart_printf("nfs: snap の枠が無い(%u 個まで)\n", SNAPS); return; }
    const int nofreeze = opt && !strcmp(opt, "nofreeze");
    const uint64_t t0 = timer_now();
    int r = 0;
    if (!nofreeze) {
        s_sw_done = 0;
        r = ufs_freeze(0, sw_cb, NULL);
        if (r == 0) r = sw_wait(30000);
        if (r != 0) { uart_printf("nfs: freeze -> %d\n", r); return; }
    }
    const uint64_t t1 = timer_now();
    s_sw_done = 0;
    r = bo->snap_create(NFS_VOL, name, sw_cb, NULL);
    if (r == BLK_OK) r = sw_wait(60000);
    const uint64_t t2 = timer_now();
    if (!nofreeze) {
        s_sw_done = 0;
        const int tr = ufs_thaw_ex(0, sw_cb, NULL);
        if (tr != 0 || sw_wait(30000) != 0) uart_printf("nfs: !! thaw -> %d\n", tr);
    }
    const uint64_t t3 = timer_now();
    if (r != 0) { uart_printf("nfs: スナップショットを取れない(%d)\n", r); return; }
    blk_snap_t list[8];
    const int ns = bo->snap_list(NFS_VOL, list, 8);
    blk_vol_t sv = 0;
    int found = 0;
    for (int k = 0; k < ns; k++) if (!strcmp(list[k].name, name) && bo->snap_open(NFS_VOL, list[k].id, &sv) == BLK_OK) found = 1;
    if (!found) { uart_printf("nfs: スナップショット %s が一覧に無い\n", name); return; }
    vfs_fh_t root;
    (void)vfs_root(0, &root);
    ufs_fs_t sid = 0;
    s_sw_done = 0;
    r = ufs_mount_snap(sv, 0, name, root.fsid ^ (0x5300000000000000ull | ((uint64_t)sv << 40)), &sid, sw_cb, NULL);
    if (r == 0) r = sw_wait(30000);
    const uint64_t f = timer_freq();
    uart_printf("nfs: snap take %s%s: freeze %llu us、写し %llu us、thaw %llu us(止めた間 %llu us)、読み出し専用の mount -> %d(FS %u)\n",
                name, nofreeze ? "(freeze しない)" : "", (unsigned long long)((t1 - t0) * 1000000u / f),
                (unsigned long long)((t2 - t1) * 1000000u / f), (unsigned long long)((t3 - t2) * 1000000u / f),
                (unsigned long long)((t3 - t0) * 1000000u / f), r, sid);
    if (r != 0) { blk_emul_vol_delete(sv); return; }
    s_snaps[slot].in_use = 1;
    kstrlcpy(s_snaps[slot].name, name, sizeof(s_snaps[slot].name));
    s_snaps[slot].vol = sv;
    s_snaps[slot].fs = sid;
}

static void snap_drop_all(void)
{
    for (unsigned i = 0; i < SNAPS; i++) if (s_snaps[i].in_use) snap_cmd("del", s_snaps[i].name, NULL);
}
/* 段階 14.2〜14.4: 設定の置き場の keytab を 1 回だけ読む。krb5.keytab は自分の IP の名前(nfs/ cifs/ host/)、
 * krb5.peer.keytab は相手側のコントローラの IP の名前(2 台のとき)。相手側の IP を引き取ったら、クライアントはその名前の
 * チケットで繋ぎ直すので、生き残った側が両方の鍵を持っている必要がある(チケットはサービスの名前で鍵を選ぶので、
 * 2 つの keytab を足し合わせる)。相手側の名前は、IP を引き取っている間だけ受ける(dc_take_ip / dc_release_ip)。 */
static void krb_keytab_load_once(const char *who)
{
    if (krb5_keytab_count() != 0u) return;
    const int nk = krb5_keytab_load_conf("krb5.keytab", 0);
    if (nk < 0) return;
    const int np = krb5_keytab_load_conf("krb5.peer.keytab", 1);
    if (np >= 0) {
        const uint32_t npeer = krb5_keytab_mark_peer((uint32_t)nk);
        uart_printf("%s: keytab krb5.keytab から %d 項目、krb5.peer.keytab から %u 項目(相手側の IP を引き取っている間だけ受ける)\n",
                    who, nk, npeer);
    }
    else uart_printf("%s: keytab krb5.keytab から %d 項目(Kerberos を受ける)\n", who, nk);
}

/* 段階 13.3: 所有者でない側として相方の FS を使う(nfs remote)。FS の番号は 0(自分が mount)か VFS_FWD_FS0(相方の FS)*/
static vfs_fs_t s_nfs_fs;
static volatile int s_fwd_done;
static int s_fwd_st;
static void fwd_open_cb(void *a, int st) { (void)a; s_fwd_st = st; s_fwd_done = 1; }

/* 段階 13.4: 相方の死の後、所有者でない FS(相方の FS 0 = VFS_FWD_FS0)を引き継ぐ。主ループから(mount はジョブを回して待つので
 * ジョブの外で)。ボリュームは両方の共有の領域にあり、相方は見張りが締め出し済み。mount は全部のジャーナルを再生する */
static int      s_dc_rejoin;
static uint32_t s_dc_own_ip, s_dc_peer_ip;   /* 段階 13.4: 自分と相方の IP(相方は UFS_PEER_IP。既定は番号の隣)*/
static netif_t  s_dc_alias;                  /* 引き取った相方の IP を名乗る別名 */
static int      s_dc_ip_taken;

/* Gratuitous ARP を間を空けて出す(段階 13.4)。同じ瞬間にまとめて出すと、1 つ落ちたときに全部が落ちる。0・1.2・2.5・5 秒に出す
 * (Linux の客は Gratuitous ARP なら locktime の間でも近隣の項目を上書きする。客の長い止まりの原因は ARP ではなく、送るものが無い客が
 * 古い接続のまま待つことだった。dc_tickle)*/
static netif_t *s_garp_if;
static uint64_t s_garp_t0;
static uint32_t s_garp_n;
static uint32_t s_garp_tk_ip;   /* GARP の 2 回目以降に合わせて tickle ACK も送り直す IP(0 = 送らない)*/
static uint32_t dc_tickle(uint32_t ip);
static void dc_garp_start(netif_t *ni, uint32_t tickle_ip)
{
    s_garp_if = ni;
    s_garp_t0 = timer_now();
    s_garp_n = 0;
    s_garp_tk_ip = tickle_ip;
}
static void dc_garp_tick(void)
{
    static const uint32_t at_ms[4] = { 0, 1200, 2500, 5000 };
    if (s_garp_if == NULL || s_garp_n >= 4u) return;
    if ((timer_now() - s_garp_t0) * 1000ull / timer_freq() < at_ms[s_garp_n]) return;
    netif_t *prev = g_active_ctx;
    netif_activate(s_garp_if);
    (void)arp_announce();
    netif_activate(prev);
    /* tickle ACK も送り直す(1 回目は呼び元が送る)。客の ARP の表が変わる前に送った tickle ACK への返事は古い MAC へ行って
     * 失われる(100 回の 45 周目で 1 回、tickle ACK を送ったのに客が 52 秒止まった)。Linux は窓の外の ACK への返事を
     * 500 ms に 1 回に抑える(tcp_invalid_ratelimit)ので、この間隔なら毎回返る。CTDB も複数回送る */
    if (s_garp_n > 0u && s_garp_tk_ip != 0u) (void)dc_tickle(s_garp_tk_ip);
    s_garp_n++;
}

/* 段階 13.4: 相方の安定記憶のコピーの接続の記録のうち、自分のアドレスが ip のものへ tickle ACK を送る。客が答えを待っているだけで
 * 送るものが無いと、客は古い接続のまま次の要求まで(数十秒)何も送らず、繋ぎ直さない(殺した瞬間に ACK 待ちのデータが無いときに
 * 42〜88 秒止まった)。tickle ACK に客が正しい番号の ACK を返し、こちらには接続が無いので RST を返して、客はすぐ繋ぎ直す */
static uint32_t dc_tickle(uint32_t ip)
{
    uint32_t msz = 0, csz = 0, n = 0;
    const uint8_t *pm = dc_ntb_peer_mirror(&msz);
    const vfs_conn_rec_t *t = (const vfs_conn_rec_t *)vfs_stable_area_in(pm, msz, VFS_ST_CONN, &csz);
    if (t == NULL) return 0;
    for (uint32_t i = 0; i < VFS_CONN_SLOTS && (i + 1u) * sizeof(*t) <= csz; i++) {
        if (!t[i].in_use || t[i].lip != ip) continue;
        const netaddr_t l = netaddr_v4(t[i].lip), r = netaddr_v4(t[i].rip);
        tcp_send_tickle(&l, t[i].lport, &r, t[i].rport);
        n++;
    }
    return n;
}

/* 相方の IP を自分の NIC の別名として名乗り、Gratuitous ARP(RFC 5227 の Announcement)を出す */
static void dc_take_ip(void)
{
    netif_t *pf = netif_find("mlx5-pf1");
    if (pf == NULL || s_dc_peer_ip == 0 || s_dc_ip_taken) return;
    s_dc_alias = *pf;   /* 同じ NIC・MAC・近隣の表(同じサブネット)*/
    s_dc_alias.name = "dc-peer";
    s_dc_alias.ip = s_dc_peer_ip;
    s_dc_alias.ip6_global_set = 0;
    s_dc_alias.ip6_extra_cnt = 0;
    s_dc_alias.arp_quiet = 0;
    krb5_keytab_peer_enable(1);   /* 段階 14.4: 引き取った IP の名前のチケットも受ける(繋ぎ直しが届く前に)*/
    netif_register_alias(&s_dc_alias);
    s_dc_ip_taken = 1;
    dc_garp_start(&s_dc_alias, s_dc_peer_ip);
    dc_garp_tick();
    uart_printf("dc: 相方の IP %u.%u.%u.%u を引き取った(Gratuitous ARP を 0・1.2・2.5・5 秒に)\n", (unsigned)(s_dc_peer_ip >> 24),
                (unsigned)((s_dc_peer_ip >> 16) & 0xffu), (unsigned)((s_dc_peer_ip >> 8) & 0xffu), (unsigned)(s_dc_peer_ip & 0xffu));
}

/* 段階 13.4 の復帰の知らせ(vfs_fwd の M_CTL。転送のジョブ = コア 0 で呼ばれる)*/
enum { DC_CTL_IPREQ = 1, DC_CTL_IPREL = 2 };
static volatile uint32_t s_ctl_req, s_ctl_rel;   /* 番号 + 1 */
static void dc_ctl(uint32_t kind, uint32_t arg)
{
    if (kind == DC_CTL_IPREQ) s_ctl_req = arg + 1u;
    else if (kind == DC_CTL_IPREL) s_ctl_rel = arg + 1u;
}

/* 相方の死: 相方の安定記憶のコピーから NFSv4 の client の記録を取り、grace に入ってから相方の IP を名乗る */
static void dc_take_peer_ip(void)
{
    const uint32_t peer_id = blk_emul_dc_id() ^ 1u;
    nfs4_set_vsrv(peer_id, s_dc_peer_ip);
    uint32_t msz = 0, asz = 0;
    const uint8_t *pm = dc_ntb_peer_mirror(&msz);
    const void *a4 = vfs_stable_area_in(pm, msz, VFS_ST_NFS4, &asz);
    if (a4 == NULL) uart_printf("dc: !! 相方の安定記憶のコピーが読めない(客の取り戻しは断られる)\n");
    nfs4_takeover(a4, asz, peer_id);
    dc_take_ip();
    const uint32_t nt = dc_tickle(s_dc_peer_ip);
    if (nt) uart_printf("dc: 相方の IP の接続 %u 本へ tickle ACK を送った\n", nt);
    /* NFSv3 の客: 相方の NSM の記録から、相方の IP に繋いでいた客を取り込み、その IP から SM_NOTIFY を送る(別名を名乗った後)*/
    uint32_t nsz = 0;
    const void *an = vfs_stable_area_in(pm, msz, VFS_ST_NSM, &nsz);
    (void)nlm_takeover(an, nsz, s_dc_peer_ip, 1);
}

/* 相方が戻って自分の IP を返せと言ってきた: その仮想サーバの client を捨て、別名を外して答える */
static void dc_release_ip(uint32_t tag)
{
    const uint64_t t0 = timer_now();
    nfs4_release_vsrv(tag);
    while (!nfs4_release_done() && (timer_now() - t0) < 2ull * timer_freq()) job_scheduler_tick();
    if (tag == (blk_emul_dc_id() ^ 1u) && s_dc_peer_ip) {
        (void)nlm_release_ip(s_dc_peer_ip);   /* NFSv3 の客(記録も消す)*/
        const uint32_t ns = smb_svc_drop_ip(s_dc_peer_ip);   /* SMB の客(相手側へ繋ぎ直させる)*/
        const uint32_t nr = rpc_svc_tcp_drop_ip(s_dc_peer_ip);   /* NFS の客の接続(この IP の client はもう捨てた)*/
        if (ns || nr) uart_printf("dc: 相方の IP で受けた接続を閉じた(SMB %u 本、RPC %u 本)\n", ns, nr);
    }
    if (s_dc_ip_taken && tag == (blk_emul_dc_id() ^ 1u)) {
        if (s_garp_if == &s_dc_alias) s_garp_if = NULL;
        netif_unregister(&s_dc_alias);
        s_dc_ip_taken = 0;
        krb5_keytab_peer_enable(0);   /* 段階 14.4: 返した IP の名前のチケットはもう受けない */
    }
    vfs_fwd_ctl_send(DC_CTL_IPREL, tag);
    uart_printf("dc: 相方へ IP を返した(仮想サーバ %u、%llu ms)\n", tag, (unsigned long long)((timer_now() - t0) * 1000ull / timer_freq()));
}

/* dc rejoin: 戻った側(UFS_DC_REJOIN=1 で起こし、nfs remote の後)。相方が自分の IP を名乗っていた間の客の記録を取って grace に入り、
 * IP を返してもらってから Gratuitous ARP を出す */
static void dc_rejoin(void)
{
    if (!vfs_fwd_on() || s_dc_own_ip == 0) { uart_printf("dc rejoin: DC の形で起動していない\n"); return; }
    const uint32_t id = blk_emul_dc_id();
    uint32_t msz = 0, asz = 0;
    const uint8_t *pm = dc_ntb_peer_mirror(&msz);
    const void *a4 = vfs_stable_area_in(pm, msz, VFS_ST_NFS4, &asz);
    nfs4_takeover(a4, asz, id);
    /* NFSv3 の客: 相方が自分の IP で記録した客を取り込む。SM_NOTIFY は IP を返してもらってから(取り戻しがこちらへ来るように)*/
    uint32_t nsz = 0;
    const void *an = vfs_stable_area_in(pm, msz, VFS_ST_NSM, &nsz);
    const uint32_t nn = nlm_takeover(an, nsz, s_dc_own_ip, 0);
    const uint64_t t0 = timer_now();
    s_ctl_rel = 0;
    vfs_fwd_ctl_send(DC_CTL_IPREQ, id);
    while (s_ctl_rel != id + 1u && (timer_now() - t0) < 5ull * timer_freq()) job_scheduler_tick();
    netif_t *pf = netif_find("mlx5-pf1");
    if (pf == NULL) return;
    pf->arp_quiet = 0;
    pf->ipv4_dup = NETIF_DAD_PASSED;
    dc_garp_start(pf, s_dc_own_ip);
    dc_garp_tick();
    const uint32_t nt = dc_tickle(s_dc_own_ip);   /* 相方が自分の IP で受けていた接続(相方は閉じた。客を早く繋ぎ直させる)*/
    if (nt) uart_printf("dc rejoin: 相方が自分の IP で受けていた接続 %u 本へ tickle ACK を送った\n", nt);
    if (nn) (void)nlm_notify_ip(s_dc_own_ip);
    uart_printf("dc rejoin: %s(%llu ms)。自分の IP で Gratuitous ARP を出し始めた\n", s_ctl_rel == id + 1u ? "相方が IP を返した" : "!! 相方が答えない",
                (unsigned long long)((timer_now() - t0) * 1000ull / timer_freq()));
}

static void dc_takeover(void)
{
    if (s_ctl_req) { const uint32_t t = s_ctl_req - 1u; s_ctl_req = 0; dc_release_ip(t); }
    const uint32_t want = vfs_fwd_takeover_wanted();
    if (!(want & 1u)) {   /* 所有者でない FS は無い(自分が所有者): IP と客だけ */
        if (vfs_fwd_peer_dead() && !s_dc_ip_taken && s_dc_peer_ip) dc_take_peer_ip();
        return;
    }
    const uint64_t t0 = timer_now();
    uart_printf("dc: 相方の FS を引き継ぐ(ボリューム %u を mount)\n", NFS_VOL);
    (void)blk_emul_vol_create_shm(NFS_VOL, 1024ul);   /* 1 = あるものを使う */
    int rc = s_nfs_fs == 0 ? 0 : fs_test_mount(NFS_VOL);
    vfs_fh_t root, old;
    if (rc == 0 && (vfs_root(0, &root) != 0 || vfs_fwd_root(VFS_FWD_FS0, &old) != 0 || root.fsid != old.fsid)) rc = -100;
    if (rc != 0) {
        uart_printf("dc: !! 引き継げない(mount -> %d)。所有者でない FS の操作は止まったまま\n", rc);
        (void)vfs_fwd_takeover(VFS_FWD_FS0, 0);   /* 待っている操作は出し直して誤りで返る */
        return;
    }
    (void)vfs_fwd_takeover(VFS_FWD_FS0, 0);
    s_nfs_fs = 0;
    if (!s_dc_ip_taken && s_dc_peer_ip) dc_take_peer_ip();
    uart_printf("dc: 引き継いだ(fsid %llx、mount まで %llu ms)\n", (unsigned long long)root.fsid,
                (unsigned long long)((timer_now() - t0) * 1000ull / timer_freq()));
}

/* 殻と同じコアで回す(初めは main のループ、プロトコルのコアが止まった後は殻のジョブ。段階 29.6b)*/
static void dc_tick(void)
{
    if (vfs_fwd_takeover_wanted() || s_ctl_req || (s_dc_peer_ip && !s_dc_ip_taken && vfs_fwd_peer_dead())) dc_takeover();
    dc_garp_tick();
}

/* 段階 17.1c: 2 つ目からの FS。nfs vol <名前> <ボリューム 2..> [MiB] [fresh] で mount して /<名前> にエクスポートし(接続元と sec= は
 * /ufs と同じ)、smb share <名前> で共有に足す。nfs unvol <名前> で外して下ろす */
static struct { char name[32]; int exp, share; ufs_fs_t fs; } s_xvol[3];
static volatile int s_xv_done, s_xv_st;
static void xv_cb(void *a, int st) { (void)a; s_xv_st = st; __atomic_store_n(&s_xv_done, 1, __ATOMIC_RELEASE); }
static int xv_wait(int rc)
{
    const uint64_t t0 = timer_now();
    if (rc != 0) return rc;
    while (!__atomic_load_n(&s_xv_done, __ATOMIC_ACQUIRE)) { job_scheduler_tick(); if (timer_now() - t0 > 30ull * timer_freq()) return -999; }
    return s_xv_st;
}
static int xv_find(const char *name)
{
    for (int i = 0; i < 3; i++) if (name[0] && !strcmp(s_xvol[i].name, name)) return i;
    return -1;
}
static void xvol_add(const char *name, const char *args)
{
    unsigned vol = 0;
    unsigned long mib = 1024ul;
    (void)sscanf(args, "%*s %*s %u %lu", &vol, &mib);
    int k = -1;
    for (int i = 0; i < 3; i++) if (!s_xvol[i].name[0]) { k = i; break; }
    if (!name[0] || strlen(name) >= sizeof(s_xvol[0].name) || vol < 2u || vol >= BLKEMUL_MAX_VOLS || k < 0 || xv_find(name) >= 0 || s_nfs_export < 0) {
        uart_printf("nfs vol <名前> <ボリューム 2..%u> [MiB] [fresh](先に nfs start。3 つまで)\n", BLKEMUL_MAX_VOLS - 1u);
        return;
    }
    const int vr = blk_emul_vol_create_shm(vol, mib);   /* 1 = 前の起動のもの、0 = 新しい、負 = もうある */
    int rc = 0;
    if (vr == 0 || strstr(args, " fresh")) rc = fs_test_mkfs(vol, 0);
    s_xv_done = 0;
    if (rc == 0) rc = xv_wait(ufs_mount_ex(vol, &s_xvol[k].fs, xv_cb, NULL));
    vfs_fh_t root;
    if (rc != 0 || vfs_root(s_xvol[k].fs, &root) != 0) { uart_printf("nfs vol: %s を mount できない(%d)\n", name, rc); return; }
    char path[40];
    snprintf(path, sizeof(path), "/%s", name);
    nfs_export_edit_begin();   /* 足してから制限を写し終えるまで、ほかのコアに見せない(段階 29.5b)*/
    const int e = nfs_export_add(path, s_xvol[k].fs, &root);
    if (e >= 0) {
        nfs_export_t *x = nfs_export_mut((uint32_t)e);
        const nfs_export_t *b = nfs_export_get((uint32_t)s_nfs_export);
        x->nclients = b->nclients;
        memcpy(x->clients, b->clients, sizeof(x->clients));
        x->root_squash = b->root_squash; x->anon_uid = b->anon_uid; x->anon_gid = b->anon_gid;
        x->xprtsec_tls = b->xprtsec_tls; x->nsec = b->nsec;
        memcpy(x->sec, b->sec, sizeof(x->sec));
    }
    nfs_export_edit_end();
    snprintf(s_xvol[k].name, sizeof(s_xvol[k].name), "%s", name);
    s_xvol[k].exp = e;
    s_xvol[k].share = -1;
    uart_printf("nfs vol: ボリューム %u を FS %u として %s にエクスポート(番号 %d、fsid %llx)\n", vol, s_xvol[k].fs, path, e, (unsigned long long)root.fsid);
}
/* 段階 17.2: ディレクトリを根にするエクスポートと共有 */
static void sh_op_done(vfs_op_t *op) { __atomic_store_n((int *)op->ctx, 1, __ATOMIC_RELEASE); }
static int sh_op(vfs_fs_t fs, vfs_op_t *op, int type)
{
    int done = 0;
    op->type = type;
    op->done = sh_op_done;
    op->ctx = &done;
    if (vfs_submit(fs, op) != 0) return VFS_EINVAL;
    while (!__atomic_load_n(&done, __ATOMIC_ACQUIRE)) job_scheduler_tick();
    return op->status;
}
/* FS の根から path を root の権限で辿る。mk = 無ければ作る(0777)。0 = 成功、VFS_E* */
int share_walk(vfs_fs_t fs, const char *path, int mk, vfs_fh_t *fh)
{
    char buf[1024], *sv = NULL;
    if (vfs_root(fs, fh) != 0) return VFS_EINVAL;
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = strtok_r(buf, "/", &sv); p; p = strtok_r(NULL, "/", &sv)) {
        vfs_op_t op;
        if (!strcmp(p, "..")) return VFS_EINVAL;
        memset(&op, 0, sizeof(op));
        op.fh = *fh; op.name = p;
        int st = sh_op(fs, &op, VFS_OP_LOOKUP);
        if (st == VFS_ENOENT && mk) {
            memset(&op, 0, sizeof(op));
            op.fh = *fh; op.name = p; op.flags = VFS_CF_EXCL;
            op.sattr.mask = VFS_SA_MODE; op.sattr.mode = 0777u;
            st = sh_op(fs, &op, VFS_OP_MKDIR);
        }
        if (st != VFS_OK) return st;
        if (op.attr.type != VFS_DIR) return VFS_ENOTDIR;
        *fh = op.out_fh;
    }
    return VFS_OK;
}
/* " key=value" の値(無ければ NULL を返し、out は空)*/
static const char *opt_val(const char *args, const char *key, char *out, size_t cap)
{
    const char *p = strstr(args, key);
    size_t n = 0;
    out[0] = 0;
    if (p == NULL) return NULL;
    for (p += strlen(key); *p && *p != ' ' && n + 1u < cap; p++) out[n++] = *p;
    out[n] = 0;
    return out;
}
static int parse_net(const char *s, netaddr_t *na, uint8_t *pfx)
{
    unsigned b0, b1, b2, b3, p = 32;
    if (sscanf(s, "%u.%u.%u.%u/%u", &b0, &b1, &b2, &b3, &p) < 4 || p == 0 || p > 32 || (b0 | b1 | b2 | b3) > 255u) return -1;
    *na = netaddr_v4((b0 << 24) | (b1 << 16) | (b2 << 8) | b3);
    *pfx = (uint8_t)p;
    return 0;
}
/* 共通の引数: <名前> <ディレクトリ> [fs=<nfs vol の名前>] [mkdir] */
static int share_args(const char *args, const char *path, vfs_fs_t *fs, vfs_fh_t *root)
{
    char v[64];
    *fs = s_nfs_fs;
    if (opt_val(args, " fs=", v, sizeof(v))) {
        const int k = xv_find(v);
        if (k < 0) { uart_printf("share: FS %s は無い\n", v); return -1; }
        *fs = s_xvol[k].fs;
    }
    const int st = share_walk(*fs, path, strstr(args, " mkdir") != NULL, root);
    if (st != 0) uart_printf("share: %s を辿れない(%d)\n", path, st);
    return st == 0 ? 0 : -1;
}
/* nfs export <名前> <ディレクトリ> [ro] [allow=a.b.c.d/p] [id=N] [fs=…] [mkdir] [squash=off]。allow が無ければ /ufs の設定を継ぐ */
static void export_cmd(const char *arg)
{
    char name[96] = "", path[1000] = "", pub[100], v[64];
    vfs_fs_t fs; vfs_fh_t root;
    netaddr_t na; uint8_t pfx = 0;
    if (sscanf(arg, "%*s %95s %999s", name, path) < 2) { uart_printf("nfs export <名前> <ディレクトリ> [ro] [allow=a.b.c.d/p] [id=N] [fs=…] [mkdir] [squash=off]\n"); return; }
    const int al = opt_val(arg, " allow=", v, sizeof(v)) != NULL;
    if (al && parse_net(v, &na, &pfx) != 0) { uart_printf("nfs: allow=a.b.c.d/p\n"); return; }
    if (share_args(arg, path, &fs, &root) != 0) return;
    const uint32_t id = opt_val(arg, " id=", v, sizeof(v)) ? (uint32_t)strtoul(v, NULL, 0) : 0u;
    snprintf(pub, sizeof(pub), "%s%s", name[0] == '/' ? "" : "/", name);
    nfs_export_edit_begin();
    const int e = nfs_export_add_at(id, pub, fs, &root);
    if (e < 0) { nfs_export_edit_end(); uart_printf("nfs: %s をエクスポートできない(名前は 1 段。同じ名前・番号が無いこと)\n", pub); return; }
    nfs_export_t *x = nfs_export_mut((uint32_t)e);
    const nfs_export_t *b = s_nfs_export > 0 ? nfs_export_get((uint32_t)s_nfs_export) : NULL;
    if (b) {
        x->root_squash = b->root_squash; x->xprtsec_tls = b->xprtsec_tls; x->nsec = b->nsec;
        memcpy(x->sec, b->sec, sizeof(x->sec));
        if (!al) { memcpy(x->clients, b->clients, sizeof(x->clients)); x->nclients = b->nclients; }
    }
    if (al) (void)nfs_export_allow(e, &na, pfx);
    if (strstr(arg, " squash=off")) x->root_squash = 0;
    x->ro = strstr(arg, " ro") != NULL;
    nfs_export_edit_end();
    uart_printf("nfs: %s = %s をエクスポート(番号 %d、inode %llu%s)\n", pub, path, e, (unsigned long long)root.ino, x->ro ? "、ro" : "");
}
/* smb share <名前> <ディレクトリ> [ro] [encrypt] [allow=…] [fs=…] [mkdir] */
static void smb_share_cmd(const char *arg)
{
    char name[96] = "", path[1000] = "", v[64];
    vfs_fs_t fs; vfs_fh_t root;
    netaddr_t na; uint8_t pfx = 0;
    if (sscanf(arg, "%*s %95s %999s", name, path) < 2) { uart_printf("smb share <名前> <ディレクトリ> [ro] [encrypt] [allow=a.b.c.d/p] [fs=…] [mkdir]\n"); return; }
    const int al = opt_val(arg, " allow=", v, sizeof(v)) != NULL;
    if (al && parse_net(v, &na, &pfx) != 0) { uart_printf("smb: allow=a.b.c.d/p\n"); return; }
    if (share_args(arg, path, &fs, &root) != 0) return;
    const int s = smb_share_add(name, fs, &root);
    if (s < 0) { uart_printf("smb: 共有 %s を足せない(同じ名前がある・一杯)\n", name); return; }
    smb_share_t *sh = smb_share_get(s);
    sh->ro = strstr(arg, " ro") != NULL;
    sh->encrypt = strstr(arg, " encrypt") != NULL;
    if (al) (void)smb_share_allow(s, &na, pfx);
    uart_printf("smb: 共有 %s = %s(番号 %d%s%s)\n", name, path, s, sh->ro ? "、ro" : "", sh->encrypt ? "、暗号" : "");
}
/* nfs many <数> [del]: 試験用。/many/s0001… のディレクトリ(中に印のディレクトリ d0001)を作り、エクスポートと共有にする */
static void many_cmd(const char *arg)
{
    unsigned n = 0, ok = 0, oks = 0;
    char nm[32], p[80];
    (void)sscanf(arg, "%*s %u", &n);
    const uint64_t t0 = timer_now();
    if (strstr(arg, " del")) {
        for (unsigned i = 1; i <= n; i++) {
            snprintf(p, sizeof(p), "/s%04u", i);
            const nfs_export_t *x = nfs_export_find(p);
            if (x) ok += nfs_export_del(x->id) == 0;
            oks += smb_share_del(smb_share_find(p + 1)) == 0;
        }
        uart_printf("nfs many: エクスポート %u 個・共有 %u 個を外した、閉じたツリー %u\n", ok, oks, smb2_share_gone());
        return;
    }
    for (unsigned i = 1; i <= n; i++) {
        vfs_fh_t fh, in;
        snprintf(nm, sizeof(nm), "s%04u", i);
        snprintf(p, sizeof(p), "/many/%s/d%04u", nm, i);
        if (share_walk(s_nfs_fs, p, 1, &in) != 0) break;
        snprintf(p, sizeof(p), "/many/%s", nm);
        if (share_walk(s_nfs_fs, p, 0, &fh) != 0) break;
        snprintf(p, sizeof(p), "/%s", nm);
        nfs_export_edit_begin();
        const int e = nfs_export_add(p, s_nfs_fs, &fh);
        const nfs_export_t *b = nfs_export_get((uint32_t)s_nfs_export);
        if (e > 0) {
            nfs_export_t *x = nfs_export_mut((uint32_t)e);
            memcpy(x->clients, b->clients, sizeof(x->clients)); x->nclients = b->nclients; x->root_squash = b->root_squash;
            ok++;
        }
        nfs_export_edit_end();
        oks += smb_share_add(nm, s_nfs_fs, &fh) >= 0;
    }
    uart_printf("nfs many: エクスポート %u 個・共有 %u 個を足した(計 %u・%u)、%llu ms\n", ok, oks, nfs_export_count(), smb_share_count(),
                (unsigned long long)((timer_now() - t0) * 1000ull / timer_freq()));
}
static void xvol_del(const char *name)
{
    const int k = xv_find(name);
    if (k < 0) { uart_printf("nfs unvol: %s は無い\n", name); return; }
    /* その FS のエクスポートと共有を先に全部外す(ディレクトリのものも)*/
    const uint32_t ne = nfs_export_del_fs(s_xvol[k].fs), ns = smb_share_del_fs(s_xvol[k].fs), nt = ns ? smb2_share_gone() : 0;
    s_xv_done = 0;
    const int rc = xv_wait(ufs_unmount_ex(s_xvol[k].fs, xv_cb, NULL));
    uart_printf("nfs unvol: %s の unmount -> %d(エクスポート %u・共有 %u を外し、ツリー %u を閉じた)\n", name, rc, ne, ns, nt);
    if (rc == 0) s_xvol[k].name[0] = 0;
}

static void nfs_cmd(const char *arg)
{
    char a1[64] = "", a2[64] = "", a3[64] = "";
    (void)sscanf(arg, "%63s %63s %63s", a1, a2, a3);
    if (!strcmp(a1, "start")) {
        const unsigned long mib = a2[0] && isdigit((unsigned char)a2[0]) ? strtoul(a2, NULL, 0) : 1024ul;
        const int fresh = !strcmp(a2, "fresh") || !strcmp(a3, "fresh");
        int created = 0;
        const int huge = mib >= (1ul << 20);   /* 1 TiB から: まばらなボリューム(段階 16.3。/dev/shm に置かず、プロセスが終われば消える)*/
        const int vr = huge ? blk_emul_vol_create_sparse(NFS_VOL, mib) : blk_emul_vol_create_shm(NFS_VOL, mib);   /* 1 = 前のものを使う、0 = 新しい、負 = もうある */
        if (vr == 0) created = 1;
        if (vr == 1) uart_printf("nfs: ボリューム %u は前の起動のものを使う(/dev/shm/ufs_vol%u)\n", NFS_VOL, NFS_VOL);
        int rc = 0;
        if (fresh || created) {
            if (!created) { blk_emul_vol_delete(NFS_VOL); if (huge) (void)blk_emul_vol_create_sparse(NFS_VOL, mib); else (void)blk_emul_vol_create_shm(NFS_VOL, mib); }
            const int ci = strstr(arg, " ci") != NULL;
            rc = fs_test_mkfs(NFS_VOL, ci);
            uart_printf("nfs: ボリューム %u(%lu MiB)を mkfs%s -> %d\n", NFS_VOL, mib, ci ? "(大小文字を区別しない)" : "", rc);
        }
        if (rc == 0) rc = fs_test_mount(NFS_VOL);
        uart_printf("nfs: mount -> %d\n", rc);
        if (rc != 0) return;
        s_boot_fresh |= fresh || created;
        vfs_fh_t root;
        if (vfs_root(0, &root) != 0) { uart_printf("nfs: 根のハンドルが無い\n"); return; }
        s_nfs_fs = 0;
        if (s_nfs_export < 0) s_nfs_export = nfs_export_add("/ufs", 0, &root);
        else (void)nfs_export_set_root((uint32_t)s_nfs_export, 0, &root);
        uart_printf("nfs: /ufs をエクスポート(番号 %d、fsid %llx)\n", s_nfs_export, (unsigned long long)root.fsid);
        /* 段階 14.3: 設定の置き場に keytab があれば読む(RPCSEC_GSS の nfs/名前@REALM)*/
        krb_keytab_load_once("nfs");
        /* noboot: 起動の処理(安定記憶を読んで grace、SM_NOTIFY)は後の `nfs boot` で。落ちて戻るでは、エクスポートの設定と
         * RPC の口を開けた後にする(先に SM_NOTIFY を送ると、客の取り戻しが設定の前に届いて断ってしまう)*/
        if (strstr(arg, "noboot") != NULL) { uart_printf("nfs: noboot(起動の処理は nfs boot で)\n"); return; }
        nfs4_boot(s_boot_fresh);
        nlm_boot(s_boot_fresh);
    } else if (!strcmp(a1, "remote")) {
        /* nfs remote [loop] [fresh] [noboot]: 相方の FS 0 を所有者でない側として使う(mount しない)。loop = 自分へ折り返す試験の形
         * (先に nfs start で FS 0 を mount しておく)*/
        const int loop = strstr(arg, "loop") != NULL;
        if (!vfs_fwd_on()) {
            if (!loop) { uart_printf("nfs: 相方との転送が無い(DC の形で起動する。試験なら nfs remote loop)\n"); return; }
            if (vfs_fwd_attach(blk_emul_ops(), 1, 0) != 0) { uart_printf("nfs: 転送を始められない\n"); return; }
        }
        s_fwd_done = 0;
        if (vfs_fwd_open(VFS_FWD_FS0, 0, fwd_open_cb, NULL) != 0) { uart_printf("nfs: 相方の FS を開けない\n"); return; }
        const uint64_t t0 = timer_now();
        while (!s_fwd_done && (timer_now() - t0) < 10ull * timer_freq()) job_scheduler_tick();
        if (!s_fwd_done || s_fwd_st != 0) { uart_printf("nfs: 相方が根を返さない(%s)\n", s_fwd_done ? "断られた" : "時間切れ"); return; }
        vfs_fh_t root;
        (void)vfs_root(VFS_FWD_FS0, &root);
        s_nfs_fs = VFS_FWD_FS0;
        krb_keytab_load_once("nfs");
        if (s_nfs_export < 0) s_nfs_export = nfs_export_add("/ufs", VFS_FWD_FS0, &root);
        else (void)nfs_export_set_root((uint32_t)s_nfs_export, VFS_FWD_FS0, &root);
        uart_printf("nfs: 相方の FS を /ufs としてエクスポート(番号 %d、FS %u、fsid %llx)\n", s_nfs_export, VFS_FWD_FS0,
                    (unsigned long long)root.fsid);
        s_boot_fresh |= strstr(arg, "fresh") != NULL;
        if (strstr(arg, "noboot") != NULL) return;
        nfs4_boot(s_boot_fresh);
        nlm_boot(s_boot_fresh);
    } else if (!strcmp(a1, "boot")) {
        nfs4_boot(s_boot_fresh);
        nlm_boot(s_boot_fresh);
        uart_printf("nfs: boot 済み\n");
    } else if (!strcmp(a1, "vol")) {
        xvol_add(a2, arg);
    } else if (!strcmp(a1, "unvol")) {
        xvol_del(a2);
    } else if (!strcmp(a1, "export")) {
        export_cmd(arg);
    } else if (!strcmp(a1, "unexport")) {
        char p[100];
        snprintf(p, sizeof(p), "%s%s", a2[0] == '/' ? "" : "/", a2);
        const nfs_export_t *x = nfs_export_find(p);
        uart_printf("nfs: %s のエクスポートを外す -> %d\n", p, x ? nfs_export_del(x->id) : -1);
    } else if (!strcmp(a1, "many")) {
        many_cmd(arg);
    } else if (!strcmp(a1, "fhmac")) {   /* 陰性対照: ハンドルの検査値を見ない */
        g_nfs_test_fh_nomac = !strcmp(a2, "off");
        uart_printf("nfs: ハンドルの検査値を見%s\n", g_nfs_test_fh_nomac ? "ない(陰性対照)" : "る");
    } else if (!strcmp(a1, "stop")) {
        snap_drop_all();
        uart_printf("nfs: unmount -> %d\n", fs_test_umount());
    } else if (!strcmp(a1, "snap")) {
        char a4[64] = "";
        (void)sscanf(arg, "%*s %*s %*s %63s", a4);
        snap_cmd(a2, a3, a4);
    } else if (!strcmp(a1, "allow")) {
        nfs_export_t *x = s_nfs_export > 0 ? nfs_export_mut((uint32_t)s_nfs_export) : NULL;
        if (x == NULL) { uart_printf("nfs: 先に nfs start\n"); return; }
        if (!strcmp(a2, "*")) { (void)nfs_export_allow(s_nfs_export, NULL, 0); return; }
        unsigned b0, b1, b2, b3, p = 32;
        if (sscanf(a2, "%u.%u.%u.%u/%u", &b0, &b1, &b2, &b3, &p) < 4 || p == 0 || p > 32) { uart_printf("nfs: allow a.b.c.d/p | *\n"); return; }
        const netaddr_t na = netaddr_v4((b0 << 24) | (b1 << 16) | (b2 << 8) | b3);
        uart_printf("nfs: allow %s -> %d\n", a2, nfs_export_allow(s_nfs_export, &na, (uint8_t)p));
    } else if (!strcmp(a1, "squash") || !strcmp(a1, "ro")) {
        nfs_export_t *x = s_nfs_export > 0 ? nfs_export_mut((uint32_t)s_nfs_export) : NULL;
        if (x == NULL) { uart_printf("nfs: 先に nfs start\n"); return; }
        nfs_export_edit_begin();
        if (!strcmp(a1, "squash")) x->root_squash = !strcmp(a2, "on");
        else x->ro = !strcmp(a2, "on");
        nfs_export_edit_end();
        nfs_export_show();
    } else if (!strcmp(a1, "clear")) {
        nfs3_stat_clear();
    } else if (!strcmp(a1, "tls")) {
        tls_nfs_cmd(a2, a3);   /* 段階 8: RPC-with-TLS(tls_test.c)*/
    } else if (!strcmp(a1, "sec")) {
        /* nfs sec krb5p:krb5i:krb5:sys(段階 14.3: 受ける資格の強さ。knfsd の sec=)*/
        nfs_export_t *x = s_nfs_export > 0 ? nfs_export_mut((uint32_t)s_nfs_export) : NULL;
        if (x == NULL) { uart_printf("nfs: 先に nfs start\n"); return; }
        if (nfs_export_set_sec(x, a2) != 0) { uart_printf("nfs: sec sys|krb5|krb5i|krb5p を : で並べる(4 つまで)\n"); return; }
        nfs_export_show();
    } else if (!strcmp(a1, "gssuser") || !strcmp(a1, "gssgroup")) {
        /* nfs gssuser <名前> <uid> <gid> [補助 gid,…] / nfs gssgroup <名前> <gid>(段階 14.3: krb5 の客の名前を uid / gid に)*/
        char a4[128] = "";
        (void)sscanf(arg, "%*s %*s %*s %*s %127s", a4);
        if (!strcmp(a1, "gssgroup")) {
            uart_printf("nfs: gssgroup %s -> %d\n", a2, rpc_gss_group_add(a2, (uint32_t)strtoul(a3, NULL, 0)));
            return;
        }
        char a5[64] = "";
        (void)sscanf(arg, "%*s %*s %*s %63s", a5);
        uint32_t g[RPC_AUTH_SYS_GIDS], ng = 0;
        for (char *p = a4; *p && ng < RPC_AUTH_SYS_GIDS;) {
            g[ng++] = (uint32_t)strtoul(p, &p, 0);
            if (*p == ',') p++; else break;
        }
        uart_printf("nfs: gssuser %s -> %d\n", a2,
                    rpc_gss_user_add(a2, (uint32_t)strtoul(a3, NULL, 0), (uint32_t)strtoul(a5, NULL, 0), ng, g));
    } else if (!strcmp(a1, "xprtsec")) {
        /* nfs xprtsec tls|none(段階 8: TLS でない要求を断る。knfsd の xprtsec=tls)*/
        nfs_export_t *x = s_nfs_export > 0 ? nfs_export_mut((uint32_t)s_nfs_export) : NULL;
        if (x == NULL) { uart_printf("nfs: 先に nfs start\n"); return; }
        if (strcmp(a2, "tls") != 0 && strcmp(a2, "none") != 0) { uart_printf("nfs: xprtsec tls|none\n"); return; }
        nfs_export_edit_begin();
        x->xprtsec_tls = !strcmp(a2, "tls");
        nfs_export_edit_end();
        nfs_export_show();
    } else {
        nfs3_show();
        mount3_show();
    }
}

/* ---- smb コマンド(段階 9)----
 *   smb start                       445 で待ち受け、共有 ufs(nfs start で mount した FS の根)と IPC$ を出す
 *   smb user <名前> <パスワード> [uid gid]   利用者を足す(NTLMv2。既定の uid / gid は 1000)
 *   smb encrypt all|share on|off    全部のセッション / 共有 ufs を暗号化する
 *   smb sign on|off                 署名を必ず求める
 *   smb drop                        接続を全部閉じる
 *   smb clear                       統計を消す
 *   smb iomax <バイト>              MaxReadSize / MaxWriteSize(段階 10。64 KiB〜8 MiB、既定 8 MiB)
 *   smb bigpool <MiB>               試験用: 大きい I/O の共有の置き場を絞る(0 = 全部)
 *   smb [show]                      状態と統計 */
static int s_smb_share = -1;
static int s_smb_started;

static void smb_cmd(const char *arg)
{
    char a1[32] = "", a2[128] = "", a3[128] = "", a4[32] = "", a5[32] = "";
    (void)sscanf(arg, "%31s %127s %127s %31s %31s", a1, a2, a3, a4, a5);
    if (!strcmp(a1, "hold")) {   /* 段階 10 の区切り I: 受信のリングに留める WRITE の最小の長さ(0 = 留めない、写す)*/
        if (a2[0]) smb_svc_set_hold_min((uint32_t)strtoul(a2, NULL, 0));
        uart_printf("smb: 受信のリングに留める WRITE = %u バイト以上(0 = 留めない、写す)\n", smb_svc_hold_min());
        return;
    }
    if (!strcmp(a1, "home")) {   /* 段階 29.5d: 全部の要求をプロトコルのコアの独占の中で動かす(調べと比べのため)*/
        if (a2[0]) smb2_set_all_home(!strcmp(a2, "on"));
        uart_printf("smb: 全部の要求をプロトコルのコアで = %s\n", smb2_all_home() ? "on" : "off");
        return;
    }
    if (!strcmp(a1, "holdwrap")) {   /* 区切り O: 受信のリングの端で折り返す WRITE も留める(0 = 写す)*/
        if (a2[0]) smb_svc_set_hold_wrap((uint32_t)strtoul(a2, NULL, 0));
        uart_printf("smb: 端で折り返す WRITE も留める = %u\n", smb_svc_hold_wrap());
        return;
    }
    if (!strcmp(a1, "holdenc")) {   /* 区切り M: 暗号の要求をリングに留めて直に解く(0 = 写してから解く)*/
        if (a2[0]) smb_svc_set_hold_enc((uint32_t)strtoul(a2, NULL, 0));
        uart_printf("smb: 暗号の要求をリングに留めて直に解く = %u\n", smb_svc_hold_enc());
        return;
    }
    if (!strcmp(a1, "ref")) {   /* 段階 10: 写さずに参照で送る応答の最小の長さ(0 = いつも写す)*/
        if (a2[0]) smb_svc_set_ref_min((uint32_t)strtoul(a2, NULL, 0));
        uart_printf("smb: 写さずに参照で送る応答 = %u バイト以上(0 = いつも送信のリングへ写す)\n", smb_svc_ref_min());
        return;
    }
    if (!strcmp(a1, "bigpool")) {   /* 試験用: 大きい I/O の共有の置き場を絞る(MiB、0 = 全部)*/
        const int r = smb_svc_big_limit((uint32_t)strtoul(a2, NULL, 0));
        uart_printf("smb: 共有の置き場を %s MiB に%s\n", a2, r == 0 ? "した" : "できない(使っている)");
        return;
    }
    if (!strcmp(a1, "iomax")) {   /* 段階 10: MaxReadSize / MaxWriteSize(次の NEGOTIATE から。64 KiB〜8 MiB)*/
        if (a2[0]) smb_svc_set_iomax((uint32_t)strtoul(a2, NULL, 0));
        uart_printf("smb: MaxReadSize / MaxWriteSize = %u バイト(次の NEGOTIATE から)\n", smb_svc_iomax());
        return;
    }
    if (!strcmp(a1, "start")) {
        vfs_fh_t root;
        if (vfs_root(s_nfs_fs, &root) != 0) { uart_printf("smb: 先に nfs start(FS を mount する)か nfs remote\n"); return; }
        if (!s_smb_started) {
            (void)smb2_init();
            s_smb_started = 1;
        }
        /* 段階 14.2: 設定の置き場に keytab があれば読み、SPNEGO で Kerberos も受ける(無ければ NTLMv2 だけ)*/
        krb_keytab_load_once("smb");
        if (s_smb_share < 0) s_smb_share = smb_share_add("ufs", s_nfs_fs, &root);
        else { smb_share_t *sh = smb_share_get(s_smb_share); if (sh) { sh->fs = s_nfs_fs; sh->root = root; } }
        uart_printf("smb: 共有 ufs(番号 %d)、TCP %u で待ち受け -> %d\n", s_smb_share, SMB_PORT,
                    s_nic ? smb_svc_start(SMB_PORT) : -1);
    } else if (!strcmp(a1, "oldu33")) {   /* 陰性対照(U33): 1 = FS の完了の後に、セッションとツリーが残っているかを見ない */
        extern int g_smb2_old_u33;
        g_smb2_old_u33 = atoi(a2);
        uart_printf("smb: oldu33 %d\n", g_smb2_old_u33);
    } else if (!strcmp(a1, "share")) {   /* 段階 17.1c: nfs vol で足した FS を共有に */
        const int k = xv_find(a2);
        vfs_fh_t root;
        if (a3[0] == '/') { smb_share_cmd(arg); return; }   /* ディレクトリを根に(段階 17.2)*/
        if (!s_smb_started || k < 0 || vfs_root(s_xvol[k].fs, &root) != 0) { uart_printf("smb share <nfs vol の名前>(先に smb start と nfs vol)\n"); return; }
        if (s_xvol[k].share < 0) s_xvol[k].share = smb_share_add(a2, s_xvol[k].fs, &root);
        uart_printf("smb: 共有 %s(番号 %d、FS %u)\n", a2, s_xvol[k].share, s_xvol[k].fs);
    } else if (!strcmp(a1, "unshare")) {
        const int r = smb_share_del(smb_share_find(a2));
        uart_printf("smb: 共有 %s を外す -> %d、閉じたツリー %u\n", a2, r, r == 0 ? smb2_share_gone() : 0u);
    } else if (!strcmp(a1, "user")) {
        if (!a2[0] || !a3[0]) { uart_printf("smb user <名前> <パスワード> [uid gid]\n"); return; }
        const uint32_t uid = a4[0] ? (uint32_t)strtoul(a4, NULL, 0) : 1000u, gid = a5[0] ? (uint32_t)strtoul(a5, NULL, 0) : 1000u;
        uart_printf("smb: 利用者 %s(uid %u gid %u)-> %d\n", a2, uid, gid, smb2_user_add(a2, a3, uid, gid));
    } else if (!strcmp(a1, "encrypt")) {
        const int on = !strcmp(a3, "on");
        if (!strcmp(a2, "all")) smb2_set_encrypt_all(on);
        else if (!strcmp(a2, "share")) { smb_share_t *sh = smb_share_get(s_smb_share); if (sh) sh->encrypt = (uint8_t)on; }
        else { uart_printf("smb encrypt all|share on|off\n"); return; }
        uart_printf("smb: 暗号 %s %s\n", a2, on ? "on" : "off");
    } else if (!strcmp(a1, "sign")) {
        smb2_set_signing_required(!strcmp(a2, "on"));
        uart_printf("smb: 署名の必須 %s\n", !strcmp(a2, "on") ? "on" : "off");
    } else if (!strcmp(a1, "drop")) {
        uart_printf("smb: 接続 %u 本を閉じる\n", smb_svc_drop());
    } else if (!strcmp(a1, "clear")) {
        smb_svc_stat_clear();
    } else {
        smb_svc_show();
        smb2_show();
        smb_share_show();
    }
}

/* ---- NIC の bring-up(vfio_nvme の bringup_pf() / run_shell() の前半と同じ手順)---- */
static int bringup_pf(int slot, mlx5_dev_t *dev, uint8_t pf_index, const char *label)
{
    if (slot < 0) {
        uart_printf("[main] %s: vfio_init 失敗 -- vfio-pci へのバインド / IOMMU / modprobe vfio-pci を確かめる\n", label);
        return -1;
    }
    (void)vfio_device_reset(slot);   /* 前のプロセスが残した状態から始めない */
    vfio_enable_bus_master(slot);
    const uint32_t id = vfio_cfg_read32(slot, 0x00);
    uart_printf("[main] %s Vendor=0x%04X Device=0x%04X\n", label, id & 0xffffu, (id >> 16) & 0xffffu);
    uint64_t bar_size = 0;
    void *bar0 = vfio_map_bar(slot, 0, &bar_size);
    if (bar0 == NULL) {
        uart_printf("[main] %s BAR0 の mmap に失敗\n", label);
        return -1;
    }
    memset(dev, 0, sizeof(*dev));
    dev->bar0_base = (uint64_t)(uintptr_t)bar0;
    dev->pf_index = pf_index;
    dev->is_vf = ((id >> 16) & 0xffffu) == 0x1014u;   /* 段階 13: ConnectX-4 の VF */
    const int rc = mlx5_hca_bringup(dev, label, 0);
    uart_printf("[main] %s mlx5_hca_bringup -> %d (%s)\n", label, rc, rc == 0 ? "OK" : "FAILED");
    return rc;
}

/* netmt all(段階 29.5e): 受信を全部のコアへ配る。コア c が受信キュー c を見る。
 * netmt N(SMP、段階 10): TCP / UDP の受信を NIC の RSS で core1..coreN へ配る(1 = 全部をコア 0 で。陰性対照)。
 * ファイル側(SMB / NFS の運び手・FS・ブロック側の模擬)とシェルはコア 0 のまま。TCP の接続は tcpq の
 * リングで、UDP は udp.c の待ち行列でコア 0 へ渡す。**接続が 1 本も無いときだけ変えられる**
 * (確立した接続の持ち主のコアは変わらないので、混ざると受信が届かないコアに接続が残る)。 */
static void cmem_walk(cmem_t *m, size_t *net);
static int set_netmt_lo(unsigned lo, unsigned n)
{
    if (!s_nic) { uart_printf("netmt: NIC を立てていない\n"); return -1; }
    if (n < 1u || lo + n > smp_ncores()) { uart_printf("usage: netmt [all | 1..%u]\n", smp_ncores() - 1u); return -1; }
    if (n == g_net_mt_cores && (n == 1u || lo == g_net_mt_lo)) return 0;
    if (tcpq_live() != 0u) { uart_printf("[!] netmt: 接続が %u 本ある(切ってから変える)\n", tcpq_live()); return -1; }
    /* 受信キューを持たせるコアを先に起こす(起きていないコアの RQ は誰も見ない)*/
    if (n > 1u && smp_boot_cores_upto(lo + n - 1u) != 0) { uart_printf("[!] netmt: core1..core%u の起動に失敗\n", lo + n - 1u); return -1; }
    if (g_net_mt_cores > 1u && lo != g_net_mt_lo) {   /* コアと受信キューの対応を変える: ほかのコアが受信の巡回を抜けるまで待つ */
        g_net_mt_cores = 1u;
        usleep(10000);
    }
    if (n > 1u) g_net_mt_lo = lo;
    if (mlx5_net_set_rss(n) != 0) { uart_printf("[!] netmt: RSS の切り替えに失敗\n"); return -1; }
    g_net_rss_table_step = mlx5_net_rss_table_step;
    g_net_rss_adopt = mlx5_cmd_async_adopt;
    net_rss_place_reset(n);
    g_net_mt_cores = n;
    for (unsigned c = 0; c < smp_ncores(); c++) g_net_mt_consumed[c].v = 0;
    net_core_duty(0u, NET_DUTY_HOME, n > 1u && lo == 0u);
    return 0;
}
static int set_netmt(unsigned n) { return set_netmt_lo(1u, n); }
static int set_netmt_all(void) { return set_netmt_lo(0u, smp_ncores()); }

/* blkcore N(SMP、段階 10): ブロック側の模擬の実行(PI の照合・写し)をコア N へ。製品ではブロック側は
 * ファイル側のコアの外で動くので、ファイル側のコアの重さを製品に近づける。0 = コア 0(前と同じ)。
 * netmt の網のコア(1..netmt)と重ねないこと。要求が残っていないときだけ変えられる。
 * blkcore self(段階 29.5e): 読み書きを、出したコアがその場で実行する(注入を使う間とほかの要求はコア N のまま)。 */
static int set_blkcore(unsigned n)
{
    if (n >= smp_ncores()) { uart_printf("usage: blkcore [0..%u]\n", smp_ncores() - 1u); return -1; }
    if (n != 0u && smp_boot_core(n) != 0) { uart_printf("[!] blkcore: core%u を起こせない\n", n); return -1; }
    const int r = blk_emul_set_exec_core(n);
    if (r == 0) (void)blk_emul_set_self(0);
    if (r == 0) for (unsigned c = 0; c < smp_ncores(); c++) net_core_duty(c, NET_DUTY_BLK, c == n);
    return r;
}

/* layout auto(段階 29.5e): 全部のコアを同じ役にする。どのコアも受信・プロトコル・FS のノード・ブロック側の模擬を持つ。
 * コア 0 には、1 つだけの仕事(受け付け・状態の時計・シェル)が加わる。FS を mount する前に使う */
static int layout_auto(void)
{
    const unsigned n = smp_ncores(), nodes = n < FS_NODES_MAX ? n : FS_NODES_MAX;
    if (n > 1u && smp_boot_cores_upto(n - 1u) != 0) return -1;
    if (s_nic && n > 1u && set_netmt_all() != 0) return -1;
    if (set_blkcore(0u) != 0 || blk_emul_set_self(1) != 0) return -1;
    net_core_duty(0u, NET_DUTY_BLK, 0);   /* どのコアも同じ */
    char b[256];
    unsigned k = (unsigned)snprintf(b, sizeof(b), "nodes %u", nodes);
    for (unsigned i = 1; i < nodes; i++) k += (unsigned)snprintf(b + k, sizeof(b) - k, " %u", i);
    uart_printf("layout: コア %u 個が全部同じ役(受信%s・プロトコル・ブロック側の模擬、FS のノード %u 個)\n", n, s_nic ? "" : "(NIC なし)", nodes);
    fs_cmd(b);
    return 0;
}

/* layout split(段階 29.2): コアの数から役割を決める。網の受信は 1..N-2、ブロック側の模擬の実行は N-1、FS のノードは 0・N-1・3..N-2
 * (網の若いコアにはノードを載せず、足りない分だけ網の後ろのコアと重ねる)。今まで 6 コアで手で指定していた形と同じになる。
 * 29.5e より前の配り方(比べるために残す)。FS を mount する前に使う */
static int layout_split(void)
{
    const unsigned n = smp_ncores(), net = n > 2u ? n - 2u : 1u;
    char b[256];
    unsigned nodes = 0, k = 0, list[FS_NODES_MAX];
    list[nodes++] = 0;
    if (n > 1u) list[nodes++] = n - 1u;
    for (unsigned c = 3; c + 1u < n && nodes < FS_NODES_MAX; c++) list[nodes++] = c;
    if (s_nic && set_netmt(net) != 0) return -1;
    if (set_blkcore(n - 1u) != 0) return -1;
    k = (unsigned)snprintf(b, sizeof(b), "nodes %u", nodes);
    for (unsigned i = 1; i < nodes; i++) k += (unsigned)snprintf(b + k, sizeof(b) - k, " %u", list[i]);
    uart_printf("layout: コア %u 個 -> 網 1..%u%s、ブロック側の模擬 %u、FS のノード %u 個(コア 0%s)\n", n, net, s_nic ? "" : "(NIC なし)", n - 1u, nodes,
                nodes > 1u ? strchr(b + 6, ' ') : "");
    fs_cmd(b);
    return 0;
}

static int nic_start_rest(void);

static int nic_start(const char *bdf0, const char *bdf1)
{
    uart_printf("\n==== bring-up: %s + %s ====\n", bdf0, bdf1);
    s_slot[0] = vfio_init(bdf0);
    s_slot[1] = vfio_init(bdf1);
    if (bringup_pf(s_slot[0], &s_dev0, 0u, "PF0") != 0) return -1;
    if (bringup_pf(s_slot[1], &s_dev1, 1u, "PF1") != 0) return -1;
    arp_init();
    ip_init();
    ipv6_init();
    udp_init();
    mlx5_net_register_dual(&s_dev0, &s_dev1);
    /* アドレスを使い始める前に重複の検出(RFC 5227 / RFC 4862)、RS、MLD の報告(この順で。vfio_nvme と同じ) */
    net_dup_addr_detect(netif_find("mlx5-pf0"));
    net_dup_addr_detect(netif_find("mlx5-pf1"));
    ipv6_slaac_solicit(netif_find("mlx5-pf0"), SLAAC_RS_NUM, SLAAC_RS_INTERVAL_MS);
    ipv6_slaac_solicit(netif_find("mlx5-pf1"), SLAAC_RS_NUM, SLAAC_RS_INTERVAL_MS);
    ipv6_mld_report_all(netif_find("mlx5-pf0"));
    ipv6_mld_report_all(netif_find("mlx5-pf1"));
    return nic_start_rest();
}

/* 段階 13: 装置 1 つ(VM に渡した VF)だけで立てる。IP は UFS_IP(既定 192.168.101.11)。"mlx5-pf1" として登録する */
static int nic_start_single(const char *bdf)
{
    const char *ips = getenv("UFS_IP");
    unsigned o[4] = { 192u, 168u, 101u, 11u };
    if (ips != NULL && *ips && sscanf(ips, "%u.%u.%u.%u", &o[0], &o[1], &o[2], &o[3]) != 4) { uart_printf("UFS_IP が読めない: %s\n", ips); return -1; }
    uart_printf("\n==== bring-up(装置 1 つ): %s、%u.%u.%u.%u ====\n", bdf, o[0], o[1], o[2], o[3]);
    s_slot[1] = vfio_init(bdf);
    if (bringup_pf(s_slot[1], &s_dev1, 1u, "VF") != 0) return -1;
    arp_init();
    ip_init();
    ipv6_init();
    udp_init();
    const uint32_t ip = ip_from_octets((uint8_t)o[0], (uint8_t)o[1], (uint8_t)o[2], (uint8_t)o[3]);
    mlx5_net_register_single(&s_dev1, ip);
    if (blk_emul_dc_on()) {   /* 段階 13.4: 仮想サーバの番号(nfs4 の client を IP で分ける)と相方の IP */
        const unsigned id = blk_emul_dc_id();
        s_dc_own_ip = ip;
        s_dc_peer_ip = id == 0 ? ip + 1u : ip - 1u;
        const char *pips = getenv("UFS_PEER_IP");
        unsigned q[4];
        if (pips && *pips && sscanf(pips, "%u.%u.%u.%u", &q[0], &q[1], &q[2], &q[3]) == 4)
            s_dc_peer_ip = ip_from_octets((uint8_t)q[0], (uint8_t)q[1], (uint8_t)q[2], (uint8_t)q[3]);
        nfs4_set_node(id);
        nfs4_set_vsrv(id, ip);
        const char *rj = getenv("UFS_DC_REJOIN");   /* 戻った側: 相方から IP を返してもらうまで ARP に答えない(dc rejoin で下ろす)*/
        if (rj && *rj == '1') { netif_t *pf = netif_find("mlx5-pf1"); if (pf) pf->arp_quiet = 1; s_dc_rejoin = 1; nlm_set_rejoin(1); }
    }
    if (blk_emul_dc_on()) {   /* 段階 13.2: 相方との RC QP(NTB の模擬)*/
        const netif_t *ni = netif_find("mlx5-pf1");
        if (ni == NULL || dc_ntb_start(&s_dev1, ip, ni->mac) != 0) uart_printf("[main] NTB の模擬を立てられない\n");
        else if (vfs_fwd_attach(blk_emul_ops(), 0, 0) != 0) uart_printf("[main] 所有者への転送を立てられない\n");   /* 段階 13.3 */
        else vfs_fwd_set_ctl(dc_ctl);   /* 段階 13.4 */
    }
    if (!s_dc_rejoin) net_dup_addr_detect(netif_find("mlx5-pf1"));   /* 戻った側は相方がまだ名乗っているので調べない */
    ipv6_slaac_solicit(netif_find("mlx5-pf1"), SLAAC_RS_NUM, SLAAC_RS_INTERVAL_MS);
    ipv6_mld_report_all(netif_find("mlx5-pf1"));
    return nic_start_rest();
}

/* NIC を立てた後の共通の部分(網のコア・RPC の口)*/
static int nic_start_rest(void)
{
    s_nic = 1;
    tcpq_init();   /* 網のコアのジョブ(コアごと)。TCP の接続はファイル側のコアとこれの間のリングで受け渡す */
    {
        /* UFS_NETMT=N: 起動のときに受信を core1..coreN へ配る(SMP、段階 10)*/
        const char *mt = getenv("UFS_NETMT");
        if (mt != NULL && *mt) (void)set_netmt((unsigned)atoi(mt));
    }
    /* UFS_NORPC=1: RPC の口を開けない(落ちて戻るで、mount・エクスポートの設定の後に rpc start で開ける。段階 6)*/
    const char *norpc = getenv("UFS_NORPC");
    if (norpc == NULL || *norpc != '1') (void)rpc_services_start();
    return 0;
}

/* 終了の手順(戻らない)。ワーカを止め、FW を止め(TEARDOWN_HCA)、Bus Master を落とし、装置を返す。 */
static void app_shutdown(const char *reason, int code)
{
    static int s_in;
    if (s_in) { uart_flush(); _exit(code); }
    s_in = 1;
    uart_printf("\n[終了] 理由: %s\n", reason);
    const unsigned left = smp_halt_workers(1000u);
    if (left) uart_printf("[終了] 止まらないワーカが %u 本ある(このまま進める)\n", left);
    if (s_nic) {
        mlx5_dev_t *devs[2] = { &s_dev0, &s_dev1 };
        for (int i = 0; i < 2; i++) {
            if (s_slot[i] < 0) continue;
            (void)mlx5_hca_shutdown(devs[i], i ? "PF1" : "PF0");
            vfio_disable_bus_master(s_slot[i]);
        }
    }
    vfio_close_all();
    uart_printf("[終了] bye\n");
    exit(code);
}

static void on_stop_signal(int sig)
{
    s_stop_sig = sig;
    g_uart_abort = 1;
}

/* 致命的なシグナル: 片付けはできないが NIC の DMA だけは止めてから死ぬ(async-signal-safe な関数だけ) */
static void put_hex(char *p, uint64_t v)
{
    for (int i = 15; i >= 0; i--) { p[i] = "0123456789abcdef"[v & 15u]; v >>= 4; }
}

static void on_fatal_signal(int sig, siginfo_t *si, void *uc_)
{
    static const char msg[] = "\n[シグナル] 致命的なシグナル。NIC の DMA を止めて終わる\n";
    uart_flush_unlocked();   /* 溜めたログを先に出す */
    (void)!write(2, msg, sizeof(msg) - 1);
    /* 落ちた場所(addr2line で引く: rip - base + on_fatal_signal の nm の値)*/
    char b[] = "[シグナル] sig=00 addr=0000000000000000 rip=0000000000000000 base=0000000000000000\n";
    const ucontext_t *uc = (const ucontext_t *)uc_;
    char *q = b + sizeof("[シグナル] sig=") - 1;
    q[0] = (char)('0' + sig / 10); q[1] = (char)('0' + sig % 10);
    put_hex(q + 8, (uint64_t)(uintptr_t)(si ? si->si_addr : 0));
    put_hex(q + 8 + 16 + 5, uc ? (uint64_t)uc->uc_mcontext.gregs[REG_RIP] : 0u);
    put_hex(q + 8 + 16 + 5 + 16 + 6, (uint64_t)(uintptr_t)&on_fatal_signal);
    (void)!write(2, b, sizeof(b) - 1);
    vfio_emergency_stop_dma();
    signal(sig, SIG_DFL);
    raise(sig);
}

static void signals_setup(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    const int fatal[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT };
    for (unsigned i = 0; i < sizeof(fatal) / sizeof(fatal[0]); i++) {
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = on_fatal_signal;
        sa.sa_flags = SA_RESETHAND | SA_NODEFER | SA_SIGINFO;
        sigemptyset(&sa.sa_mask);
        sigaction(fatal[i], &sa, NULL);
    }
}

/* ---- コマンド ---- */
static void cmd_help(void)
{
    uart_printf("commands:\n"
                "  help                     この一覧\n"
                "  selftest                 起動時の自己検査をもう一度(crc / crypto / TLS / klib)\n"
                "  klib test                klib と osal の自己検査(glibc と突き合わせる)\n"
                "  blkemul ...              ブロック側の模擬(`blkemul help`)。`blkemul selftest` で注入の陽性 / 陰性の対\n"
                "  jobs                     協調ジョブの一覧\n"
                "  osal                     実時刻・領域の残り\n"
                "  uart                     ログを溜める領域の統計\n"
                "  net                      NIC の受信の統計(NIC を立てたときだけ)\n"
                "  tcpconns                 TCP の接続の一覧\n"
                "  netmt [1..8]             受信を NIC の RSS で core1..coreN へ配る(1 = コア 0 だけ。接続が無いときだけ変えられる)\n"
                "  blkcore [0..8]           ブロック側の模擬の実行を回すコア(0 = コア 0。網のコアと重ねない。要求が無いときだけ)\n"
                "  kpar [1..3 | min <n>]    PI を付ける写しの手伝いをコア 6 から立てる / 配る区間の最小のブロック数(0 = 配らない)\n"
                "  tcpq [clear]             網のコアとファイル側のコアの受け渡し(TCP のリング / UDP の待ち行列)の統計\n"
                "  txdrop <N>               試験: データを持つ送信のセグメントを N 個に 1 個捨てる(0 = 止める)\n"
                "  fs ...                   FS(fs help)。fsmodel <種> <回数> [間隔] / fscrash <種> <回数> [k の間隔] / fsreuse <同じ>(前の FS が残ったボリュームで) / fstorn <種> <回数>\n"
                "  rpc [stat|clear|test|maxrec <n>|hold <n>|bigpool <MiB>|syncclose on|off|gsswin <n>|start]  ONC RPC(rpcbind 111 / NFS 2049)の統計・自己検査\n"
                "  smb [start|hold <n>|iomax <n>|bigpool <MiB>|user <名前> <パスワード> [uid gid]|encrypt all|share on|off|sign on|off|drop|clear]  SMB 3.1.1(445)\n"
                "  krb5 [keytab [名前]|apreq <名前>|rcclear|stat]  Kerberos(段階 14): keytab・AP-REQ の検証(設定の置き場のファイル)\n"
                "  quit                     終わる(NIC を返す)\n");
}

/* 段階 14.1 の確かめ: keytab を読む、設定の置き場の AP-REQ を検証して中身を出し、AP-REP を <key>.rep に書く。 */
static void cmd_krb5(char *arg)
{
    char sub[32] = "", a1[128] = "";
    (void)sscanf(arg, "%31s %127s", sub, a1);
    if (!strcmp(sub, "keytab")) {
        if (a1[0]) {
            const int n = krb5_keytab_load_conf(a1, 0);
            uart_printf("krb5: keytab %s から %d 項目\n", a1, n);
        }
        char name[KRB5_NAME_MAX];
        uint32_t kvno;
        int32_t et;
        for (uint32_t i = 0; krb5_keytab_entry(i, name, sizeof(name), &kvno, &et) == 0; i++)
            uart_printf("  %s kvno %u 型 %d\n", name, kvno, et);
    } else if (!strcmp(sub, "apreq") && a1[0]) {
        static uint8_t req[16384], rep[1024];
        size_t len = sizeof(req);
        if (osal_conf_get(a1, req, &len) != 0) { uart_printf("krb5: %s を読めない\n", a1); return; }
        /* GSS の包み([APPLICATION 0] { OID, 01 00, AP-REQ })なら外す */
        const uint8_t *p = req;
        uint32_t n = (uint32_t)len;
        if (n > 2u && p[0] == 0x60u) {
            kder_t d = { p, n }, b, oid;
            uint8_t t;
            if (kder_get(&d, &t, &b) == 0 && kder_want(&b, 0x06u, &oid) == 0 && b.n > 2u && b.p[0] == 1u && b.p[1] == 0u) {
                p = b.p + 2; n = b.n - 2u;
            }
        }
        static krb5_ap_t ap;
        const int64_t now = (int64_t)(osal_wallclock_ns() / 1000000000ull);
        const uint64_t t0 = timer_now();
        const int r = krb5_ap_req_verify(p, n, now, &ap);
        const uint64_t us = get_us_from(t0);
        if (r != 0) { uart_printf("krb5: AP-REQ を断った(KRB-ERROR %d、%llu us、krb5_ap.c:%u)\n", -r, (unsigned long long)us, krb5_ap_last_error()); return; }
        uart_printf("krb5: AP-REQ OK(%llu us)客 %s サービス %s セッション鍵の型 %d サブキー %s seq %s%u 相互 %s cksum 型 0x%x 長さ %u\n",
                    (unsigned long long)us, ap.cname, ap.sname, ap.skey.et, ap.subkey.len ? "あり" : "なし",
                    ap.has_seq ? "" : "なし ", ap.seq, (ap.ap_options & KRB5_AP_MUTUAL) ? "要" : "不要", (unsigned)ap.cksumtype, ap.cksumlen);
        if (ap.pac.ok) {
            char sid[160];
            int o = snprintf(sid, sizeof(sid), "S-%u-%llu", ap.pac.dom_sid[0],
                             (unsigned long long)((uint64_t)ap.pac.dom_sid[2] << 40 | (uint64_t)ap.pac.dom_sid[3] << 32 |
                                                  (uint64_t)ap.pac.dom_sid[4] << 24 | (uint64_t)ap.pac.dom_sid[5] << 16 |
                                                  (uint64_t)ap.pac.dom_sid[6] << 8 | ap.pac.dom_sid[7]));
            for (uint32_t i = 0; i < ap.pac.dom_sid[1] && o > 0 && o < (int)sizeof(sid); i++)
                o += snprintf(sid + o, sizeof(sid) - (size_t)o, "-%u", kld_le32(ap.pac.dom_sid + 8 + 4 * i));
            uart_printf("krb5: PAC 利用者 %s(%s)ドメイン %s RID %u 主グループ %u グループ %u 個(先頭 %u)ExtraSids %u サーバの署名 %s\n",
                        ap.pac.user, sid, ap.pac.domain, ap.pac.user_rid, ap.pac.group_rid, ap.pac.ngroups,
                        ap.pac.ngroups ? ap.pac.groups[0] : 0u, ap.pac.nextra, ap.pac.server_sig_ok ? "OK" : "NG");
        } else uart_printf("krb5: PAC なし / 読めない\n");
        uint32_t rl;
        const uint32_t seq = 0x12345678u;
        if (krb5_ap_rep_build(&ap, NULL, &seq, rep, sizeof(rep), &rl) != 0) { uart_printf("krb5: AP-REP を作れない\n"); return; }
        char key[160];
        snprintf(key, sizeof(key), "%s.rep", a1);
        uart_printf("krb5: AP-REP %u バイトを %s に書いた(%s)\n", rl, key, osal_conf_put(key, rep, rl) == 0 ? "OK" : "失敗");
        crypto_wipe(&ap, sizeof(ap));
    } else if (!strcmp(sub, "bench") && a1[0]) {
        /* 同じ AP-REQ を n 回検証して時間の最小・中央・最大を出す(リプレイの表は毎回空にする。空にする時間は数えない) */
        static uint8_t req[16384];
        static uint64_t t[256];
        size_t len = sizeof(req);
        if (osal_conf_get(a1, req, &len) != 0) { uart_printf("krb5: %s を読めない\n", a1); return; }
        const uint8_t *p = req;
        uint32_t n = (uint32_t)len;
        if (n > 2u && p[0] == 0x60u) {
            kder_t d = { p, n }, b, oid;
            uint8_t tg;
            if (kder_get(&d, &tg, &b) == 0 && kder_want(&b, 0x06u, &oid) == 0 && b.n > 2u) { p = b.p + 2; n = b.n - 2u; }
        }
        static krb5_ap_t ap;
        const int64_t now = (int64_t)(osal_wallclock_ns() / 1000000000ull);
        uint32_t cnt = 100, bad = 0;
        for (uint32_t i = 0; i < cnt; i++) {
            krb5_replay_clear();
            const uint64_t t0 = timer_now();
            if (krb5_ap_req_verify(p, n, now, &ap) != 0) bad++;
            t[i] = get_us_from(t0);
        }
        for (uint32_t i = 1; i < cnt; i++) for (uint32_t j = i; j > 0 && t[j - 1] > t[j]; j--) { const uint64_t x = t[j]; t[j] = t[j - 1]; t[j - 1] = x; }
        uart_printf("krb5: bench %s %u 回(断った %u)最小 %llu 中央 %llu 最大 %llu us\n", a1, cnt, bad,
                    (unsigned long long)t[0], (unsigned long long)t[cnt / 2], (unsigned long long)t[cnt - 1]);
        crypto_wipe(&ap, sizeof(ap));
    } else if (!strcmp(sub, "cbench")) {
        /* 暗号の部品の速さ(1 MiB を 8 回。RPCSEC_GSS の krb5i / krb5p の重さを見る)*/
        static uint8_t buf[1u << 20];
        static const uint8_t key[32] = { 1, 2, 3 };
        uint8_t iv[16] = { 0 }, out[64];
        crypto_hmac_ctx_t h;
        crypto_aes_t a;
        (void)crypto_aes_init(&a, key, 32);
        const char *nm[4] = { "HMAC-SHA1", "HMAC-SHA256", "AES-256-CBC 暗号化", "AES-256-CBC 復号" };
        for (int k = 0; k < 4; k++) {
            uint64_t best = ~0ull;
            for (int r = 0; r < 8; r++) {
                const uint64_t t0 = timer_now();
                if (k < 2) {
                    crypto_hmac_init(&h, k == 0 ? CRYPTO_SHA1 : CRYPTO_SHA256, key, 32);
                    crypto_hmac_update(&h, buf, sizeof(buf));
                    crypto_hmac_final(&h, out);
                } else if (k == 2) crypto_aes_cbc_enc(&a, iv, buf, buf, sizeof(buf) / 16u);
                else crypto_aes_cbc_dec(&a, iv, buf, buf, sizeof(buf) / 16u);
                const uint64_t us = get_us_from(t0);
                if (us < best) best = us;
            }
            uart_printf("krb5: cbench %s: 1 MiB に %llu us(%llu MB/s)\n", nm[k], (unsigned long long)best,
                        (unsigned long long)(best ? (1048576ull / best) : 0));
        }
        crypto_wipe(&a, sizeof(a));
    } else if (!strcmp(sub, "rcclear")) {
        krb5_replay_clear();
        uart_printf("krb5: リプレイの表を空にした\n");
    } else if (!strcmp(sub, "stat")) {
        uint32_t ok, fail, rep, ev;
        krb5_ap_stats(&ok, &fail, &rep, &ev);
        uart_printf("krb5: AP-REQ 通した %u 断った %u リプレイ %u 表から追い出した %u、keytab %u 項目(相手側の IP の名前は%s)\n", ok, fail, rep, ev,
                    krb5_keytab_count(), krb5_keytab_peer_enabled() ? "受ける" : "受けない");
    } else uart_printf("krb5 keytab [設定の名前] | apreq <設定の名前> | rcclear | stat\n");
}

/* netstop / core0stop の lock [名前] [n] [番号]: コア c を、そのロックを取ってから n 命令進んだ所で止める(段階 29.6d。0 = やめる)*/
static void lock_stop(unsigned c, const char *a)
{
    char name[24] = "listener";
    unsigned long n = 1, i = 0;
    (void)sscanf(a, " %23s %lu %lu", name, &n, &i);
    smp_spinlock_t *const l = smp_lock_named(name, (unsigned)i);
    if (l == NULL) { uart_printf("ロック %s は無い(`locks` で一覧)\n", name); return; }
    uart_printf("[試験] core%u を、ロック %s の中の %lu 命令目で止める(0 = やめる)\n", c, name, n);
    uart_flush();
    (void)smp_lk_stop_at(n ? l : NULL, c, (uint32_t)n, 0, NULL);
}

static void dispatch1(char *line);
/* 命令の中の待ち(job_scheduler_tick() を回す所)でも、このコアが受信を見ていれば受信を回す(段階 29.5e)。命令はジョブの外か、
 * 入れ子の tick を許したジョブ(shell_job_step)で動くので、tcp_poll() の中から呼ばれることはない */
static void shell_net_poll(void) { if (s_nic && g_net_mt_cores > 1u && net_core_in(smp_core_index())) tcp_poll(); }
static void dispatch(char *line)
{
    t_job_tick_hook = shell_net_poll;
    dispatch1(line);
    t_job_tick_hook = NULL;
}
static void dispatch1(char *line)
{
    while (*line == ' ' || *line == '\t') line++;
    size_t n = strlen(line);
    while (n && (line[n - 1] == ' ' || line[n - 1] == '\r' || line[n - 1] == '\n')) line[--n] = 0;
    if (!*line) return;
    char *arg = strchr(line, ' ');
    if (arg) { *arg++ = 0; while (*arg == ' ') arg++; } else arg = line + n;

    if (!strcmp(line, "help")) cmd_help();
    else if (!strcmp(line, "quit") || !strcmp(line, "exit")) app_shutdown("quit", 0);
    else if (!strcmp(line, "selftest")) uart_printf("self-tests %s\n", selftest_all() == 0 ? "PASSED" : "had FAILURES");
    else if (!strcmp(line, "klib")) (void)klib_selftest();
    else if (!strcmp(line, "blkemul")) blk_emul_cmd(arg);
    else if (!strcmp(line, "krb5")) cmd_krb5(arg);
    else if (!strcmp(line, "datawin")) {
        /* 段階 10 の区切り J: データの割り当てで、続きが取られていたら丸ごと空いた 256 ブロックの窓から取る(0 = 前の形)*/
        extern uint32_t g_fs_data_win;
        if (*arg) g_fs_data_win = (uint32_t)atoi(arg);
        uart_printf("datawin: %u(1 = 続きが取られていたら空いた窓から、0 = 次の空きから)\n", g_fs_data_win);
    }
    else if (!strcmp(line, "lazymtime")) {
        /* 段階 10 の区切り J: 上書きの WRITE は時刻の確定を待たずに答える(0 = 待つ、前の形)*/
        extern uint32_t g_fs_lazy_mtime;
        if (*arg) g_fs_lazy_mtime = (uint32_t)atoi(arg);
        uart_printf("lazymtime: %u(1 = 上書きは時刻の確定を待たない、0 = 待つ)\n", g_fs_lazy_mtime);
    }
    else if (!strcmp(line, "fsoporder")) {
        extern uint32_t g_fs_op_lifo;
        if (*arg) g_fs_op_lifo = !strcmp(arg, "lifo");
        uart_printf("fsoporder: %s(fifo = 来た順、lifo = 新しい順 = 段階 15.2 より前の形)\n", g_fs_op_lifo ? "lifo" : "fifo");
    }
    else if (!strcmp(line, "rangelock")) {
        /* 段階 10 の区切り J: READ / WRITE はブロックの範囲だけを錠に(0 = inode 全体、前の形)*/
        extern uint32_t g_fs_range_lock;
        if (*arg) g_fs_range_lock = (uint32_t)atoi(arg);
        uart_printf("rangelock: %u(1 = READ / WRITE は範囲の錠、0 = inode 全体)\n", g_fs_range_lock);
    }
    else if (!strcmp(line, "segmerge")) {
        /* 段階 10 の区切り J: READ / WRITE の区間で、続いた書いてある extent をまとめる(0 = まとめない)*/
        extern uint32_t g_fs_seg_merge;
        if (*arg) g_fs_seg_merge = (uint32_t)atoi(arg);
        uart_printf("segmerge: %u(1 = 続いた書いてある extent を 1 つの I/O に、0 = extent ごと)\n", g_fs_seg_merge);
    }
    else if (!strcmp(line, "iodepth")) {
        /* 段階 10: 1 つの READ / WRITE の中で同時に出す区間の I/O の数(1 = 区間ごとに待つ、前の形)*/
        extern uint32_t g_fs_io_depth;
        if (*arg && atoi(arg) > 0) g_fs_io_depth = (uint32_t)atoi(arg);
        uart_printf("iodepth: %u(1 つの READ / WRITE の中で同時に出す 64 KiB の区間の I/O)\n", g_fs_io_depth);
    }
    else if (!strcmp(line, "kpar")) {
        /* 段階 10 の区切り J: PI を付ける写しの手伝いのコア。`kpar <数>` で番号の大きいほうのコアから立てる(立て直しはしない)、
         * `kpar min <ブロック>` で配る区間の最小(0 = 配らない) */
        extern uint32_t g_fs_par_min;
        if (!strncmp(arg, "min", 3)) {
            g_fs_par_min = (uint32_t)strtoul(arg + 3, NULL, 0);
        } else if (*arg) {
            unsigned n = (unsigned)atoi(arg), cores[SMP_MAX_CORES];
            if (n > smp_ncores() - 1u) n = smp_ncores() - 1u;
            for (unsigned i = 0; i < n; i++) {
                cores[i] = smp_ncores() - n + i;   /* 番号の大きいほうの n 個 */
                if (smp_boot_core(cores[i]) != 0) { uart_printf("[!] kpar: core%u を起こせない\n", cores[i]); n = i; break; }
            }
            if (kpar_start(cores, n) != 0) uart_printf("[!] kpar: 立てられない(立て直しはしない)\n");
        }
        uart_printf("kpar: 配る区間の最小 %u ブロック(0 = 配らない)\n", g_fs_par_min);
        kpar_show();
    }
    else if (!strcmp(line, "layout")) {
        const int sp = !strcmp(arg, "split");
        if (!sp && strcmp(arg, "auto")) uart_printf("usage: layout auto | split(auto = 全部のコアを同じ役に、split = 役を分ける前の形)\n");
        else if ((sp ? layout_split() : layout_auto()) != 0) uart_printf("[!] layout: 決められない\n");
    }
    else if (!strcmp(line, "blkcore")) {
        if (!strcmp(arg, "self")) { if (blk_emul_set_self(1) != 0) uart_printf("[!] blkcore: self にできない\n"); }
        else if (*arg) (void)set_blkcore((unsigned)atoi(arg));
        uart_printf("blkcore: %u%s(ブロック側の模擬の実行のコア)\n", blk_emul_exec_core(), blk_emul_self() ? " self = 読み書きは出したコアで" : "");
    }
    else if (!strcmp(line, "memplan")) {   /* 段階 29.2: コアの数を変えたときの固定のメモリ(取らずに計算だけ)*/
        extern size_t fs_memplan(unsigned cores, unsigned nodes, size_t cut);
        char *e = NULL;
        const unsigned nc = *arg ? (unsigned)strtoul(arg, &e, 0) : smp_ncores();
        const unsigned nn = e != NULL && *e ? (unsigned)strtoul(e, NULL, 0) : nc;
        if (nc < 1u || nc > SMP_MAX_CORES || nn < 1u || nn > nc) uart_printf("usage: memplan [コアの数 1..%u] [ノードの数](既定はコアの数)\n", SMP_MAX_CORES);
        else {
            cmem_t m;
            size_t net = 0;
            memset(&m, 0, sizeof(m));
            m.ncores = nc;
            m.nnodes = nn;
            m.show = 1;
            uart_printf("memplan: コア %u、FS のノード %u\n", nc, nn);
            cmem_walk(&m, &net);
            uart_printf("  ネットワークとジョブの側の切り分け %llu MiB\n", (unsigned long long)(net >> 20));
            (void)fs_memplan(nc, nn, m.used - net);
        }
    }
    else if (!strcmp(line, "jobs")) job_list_dump();
    else if (!strcmp(line, "cpustat")) {   /* 段階 12: コアの稼働率。start で計り始め、引数なしで表示、stop で止める */
        if (!strcmp(arg, "start")) job_cpustat_start();
        else if (!strcmp(arg, "stop")) job_cpustat_stop();
        job_cpustat_dump();
    }
    else if (!strcmp(line, "netstop")) {   /* 段階 12: 網のコアを止める試験。netstop <コア> [lock | sec | undo <n> | lost <n> [neg]](lock = ロックを持ったまま、sec = プロトコルの状態を書いている途中で。段階 29.5c)*/
        const unsigned c = (unsigned)strtoul(arg, NULL, 0);
        if (c == g_net_role_core || g_net_mt_cores <= 1u || !net_core_in(c)) uart_printf("netstop: 網のコアは %u から %u 個(プロトコルのコア %u は core0stop)\n", (unsigned)g_net_mt_lo, (unsigned)g_net_mt_cores, (unsigned)g_net_role_core);
        else if (strstr(arg, "lock")) lock_stop(c, strstr(arg, "lock") + 4);
        else if (strstr(arg, "lost")) {   /* このコアを止め、その要求を片付けるコアも、片付けの n 個目の点で止める(neg = 直す前の形)*/
            extern int g_n4_lost_stop, g_n4_lost_neg;
            g_n4_lost_neg = strstr(arg, "neg") != NULL;
            g_n4_lost_stop = (int)strtol(strstr(arg, "lost") + 4, NULL, 0);
            uart_printf("[試験] core%u を止め、片付けるコアを %d 個目の点で止める\n", c, g_n4_lost_stop);
            smp_core_halt(c);
        }
        else if (strstr(arg, "undo")) {   /* 状態を書いている途中の n 個目の点で(段階 29.6a)*/
            extern void vundo_stop_at(unsigned core, uint32_t n, void (*fn)(void));
            const unsigned long n = strtoul(strstr(arg, "undo") + 4, NULL, 0);
            uart_printf("[試験] core%u を、状態を書いている途中の %lu 個目の点で止める(0 = やめる)\n", c, n);
            vundo_stop_at(c, (uint32_t)n, NULL);
        }
        else if (strstr(arg, "ntb")) { uart_printf("[試験] core%u を、NTB の錠を持ったところで止める\n", c); dc_ntb_test_die(c); }
        else if (strstr(arg, "sec")) { uart_printf("[試験] core%u を、状態を書いている途中で止める\n", c); g_vsec_stop = c; }
        else { uart_printf("[試験] core%u を止める\n", c); smp_core_halt(c); }
    }
    else if (!strcmp(line, "core0")) {   /* 段階 12: プロトコルのコアの停止の引き継ぎ。core0 arm [コア] / deadms <ms> / 引数なしで状態 */
        extern int core0_arm(unsigned core);
        extern void core0_show(void);
        extern volatile uint32_t g_core0_dead_ms;
        if (!strncmp(arg, "arm", 3)) (void)core0_arm((unsigned)strtoul(arg + 3, NULL, 0));
        else if (!strncmp(arg, "discard", 7)) { extern void core0_set_discard(int on); core0_set_discard((int)strtol(arg + 7, NULL, 0)); }   /* 陰性対照: 状態を残さず像へ戻す */
        else if (!strncmp(arg, "deadms", 6)) g_core0_dead_ms = (uint32_t)strtoul(arg + 6, NULL, 0);
        core0_show();
    }
    else if (!strcmp(line, "coreback")) {   /* 段階 12: 止めたコアを戻す。coreback <コア> */
        extern void core0_back(unsigned core);
        const unsigned c = (unsigned)strtoul(arg, NULL, 0);
        if (!*arg || c >= smp_ncores() || !smp_core_halted(c)) uart_printf("coreback: core%u は止まっていない\n", c);
        /* 書きかけのまま動き出すと、区間が閉じず、独占を始めるコアが待ち続ける */
        else if (c == g_net_role_core || vsec_inside(c) || (g_net_mt_cores > 1u && net_core_in(c) && !net_core_taken(c)))
            uart_printf("coreback: core%u は、まだ引き継ぎの途中(後でもう一度)\n", c);
        else if (smp_core_resume(c) != 0) uart_printf("coreback: core%u が動き出さない\n", c);
        else {
            dc_ntb_test_die(~0u);   /* 起きなかった試験の停止を取り消す */
            const blk_ops_t *bo = blk_emul_ops();
            if (bo && bo->core_unfence) bo->core_unfence(c);   /* ブロック側の締め出しを外す(FS のノードが戻ってくる前に)*/
            const int net = (g_net_mt_cores > 1u && net_core_in(c)) ? net_core_back(c) : -1;
            extern int fs_node_core_back(unsigned core);
            const uint32_t nn = (uint32_t)fs_node_core_back(c);
            core0_back(c);
            uart_printf("coreback: core%u を戻した(受信キュー%s、FS のノード %u 個を戻す)\n", c, net == 0 ? "を返させる" : "なし", nn);
        }
    }
    else if (!strcmp(line, "core0stop")) {   /* 段階 12: プロトコルのコア(初めはコア 0。殻もここ)を止める試験。core0stop [lock | sec | undo <n>](netstop と同じ)*/
        const unsigned c = smp_core_index();
        if (c != g_net_role_core) uart_printf("core0stop: 殻のコア %u はプロトコルのコア(%u)ではない\n", c, (unsigned)g_net_role_core);
        else if (strstr(arg, "lock")) lock_stop(c, strstr(arg, "lock") + 4);
        else if (strstr(arg, "ntb")) { uart_printf("[試験] core%u を、NTB の錠を持ったところで止める\n", c); uart_flush(); dc_ntb_test_die(c); }
        else if (strstr(arg, "undo")) {
            extern void vundo_stop_at(unsigned core, uint32_t n, void (*fn)(void));
            const unsigned long n = strtoul(strstr(arg, "undo") + 4, NULL, 0);
            uart_printf("[試験] core%u を、状態を書いている途中の %lu 個目の点で止める(0 = やめる)\n", c, n);
            uart_flush();
            vundo_stop_at(c, (uint32_t)n, NULL);
        }
        else if (strstr(arg, "sec")) { uart_printf("[試験] core%u を、状態を書いている途中で止める\n", c); uart_flush(); g_vsec_stop = c; if (c == 0u) g_vsec_stop = 0x80000000u; }
        else { uart_printf("[試験] core%u を止める\n", c); uart_flush(); smp_core_halt(c); }
    }
    else if (!strcmp(line, "locks")) smp_locks_show();   /* 段階 29.6d: コアの間のロックと、止まったコアから取り上げた回数 */
    else if (!strcmp(line, "netcore")) {   /* 段階 12: 見張りの状態。netcore deadms <ms> / lockms <ms> で変える */
        if (!strncmp(arg, "deadms", 6)) g_net_dead_ms = (uint32_t)strtoul(arg + 6, NULL, 0);
        else if (!strncmp(arg, "tickle", 6)) g_tcp_no_tickle = strtoul(arg + 6, NULL, 0) == 0u;   /* tickle 0 = 止まったコアの接続の相手に言わせない(陰性対照)*/
        else if (!strncmp(arg, "lockms", 6)) g_smp_lock_dead_ms = (uint32_t)strtoul(arg + 6, NULL, 0);
        net_core_watch_dump();
        uart_printf("ロックを待つ上限 %u ms(過ぎたらコントローラの障害)\n", (unsigned)g_smp_lock_dead_ms);
    }
    else if (!strcmp(line, "uart")) uart_buffer_show();
    else if (!strcmp(line, "osal")) {
        const uint64_t w = osal_wallclock_ns();
        uart_printf("osal: wallclock %llu.%09llu、領域の残り %llu MiB\n", (unsigned long long)(w / 1000000000ull),
                    (unsigned long long)(w % 1000000000ull), (unsigned long long)(osal_region_avail() >> 20));
    } else if (!strcmp(line, "net")) {
        if (s_nic) netif_rxstat_show(!strcmp(arg, "clear"));
        else uart_printf("net: NIC を立てていない(./ufs <BDF0> <BDF1> で起動する)\n");
    } else if (!strcmp(line, "netmt")) {
        if (!strcmp(arg, "all")) (void)set_netmt_all();
        else if (*arg) (void)set_netmt((unsigned)atoi(arg));
        uart_printf("netmt: %u%s(1 = コア 0 だけ、N = 受信を core1..coreN へ、all = 全部のコアへ)\n", g_net_mt_cores,
                    g_net_mt_cores > 1u && g_net_mt_lo == 0u ? " all" : "");
    } else if (!strcmp(line, "rssplace")) {   /* 段階 29.0b: 新しい接続を空いているコアへ向ける(0 = 元の表。陰性対照)*/
        if (*arg) { g_net_rss_place = atoi(arg) != 0; net_rss_place_dirty(); }
        net_rss_place_show();
    } else if (!strcmp(line, "tcpq")) {
        if (!strcmp(arg, "clear")) tcpq_stat_clear();
        else if (!strncmp(arg, "inflight", 8)) {   /* 段階 10: 1 本の接続で ACK を待つ量の上限(0 = 決めない)*/
            extern uint32_t g_tcpq_inflight;
            if (arg[8]) g_tcpq_inflight = (uint32_t)strtoul(arg + 8, NULL, 0);
            uart_printf("tcpq: 1 本の接続で ACK を待つ量の上限 = %u バイト(0 = 決めない)\n", g_tcpq_inflight);
        }
        else if (!strncmp(arg, "deep", 4)) {   /* 段階 29.0b: たまりがこれ以下なら ACK 待ちの上限を 128 KiB にする(0 = 分けない)*/
            extern uint32_t g_tcpq_deep;
            if (arg[4]) g_tcpq_deep = (uint32_t)strtoul(arg + 4, NULL, 0);
            uart_printf("tcpq: ACK 待ちの上限を 128 KiB にするたまりの境 = %u バイト(0 = 分けない)\n", g_tcpq_deep);
        }
        else if (!strncmp(arg, "huge", 4)) {   /* 段階 29.0b: 特に大きい受信のリングを渡す接続の数(0 = 渡さない)。次に確立する接続から */
            extern uint32_t g_tcpq_huge;
            if (arg[4]) g_tcpq_huge = (uint32_t)strtoul(arg + 4, NULL, 0);
            uart_printf("tcpq: 特に大きい受信のリングを渡す接続の数 = %u\n", g_tcpq_huge);
        }
        else {
            tcpq_show();
            uint32_t uq = 0, ud = 0;
            udp_deliver_stats(&uq, &ud);
            uart_printf("udp: 別のコアに届いてバインドしたコアへ渡した %u、待ち行列が一杯 / 大きすぎて捨てた %u\n", uq, ud);
            unsigned rt = 0;
            for (unsigned c = 0; c < smp_ncores(); c++) rt += g_tcp_retransmit_count[c];
            uart_printf("tcp: 受信の共有の塊の空き %u 個(借りられなかった %u 回)、再送 %u 回、送信で捨てる %u 個に 1 個\n",
                        tcp_rxpool_free_count(), g_tcp_rxpool_empty, rt, g_tcp_tx_drop_every);
            unsigned bc = 0, be = 0, to = 0, tr = 0;
            for (unsigned c = 0; c < smp_ncores(); c++) {
                bc += g_tcp_ack_by_count[c]; be += g_tcp_ack_by_expiry[c]; to += g_tcp_ack_thin_off[c]; tr += g_tcp_ack_thin_retry[c];
            }
            uart_printf("tcp: 間引いた ACK: 溜まって返した %u / 期限切れで返した %u、間引きをやめた %u 回 / 試し直した %u 回\n", bc, be, to, tr);
        }
    } else if (!strcmp(line, "ackthresh") || !strcmp(line, "ackhold") || !strcmp(line, "ackstream") || !strcmp(line, "ackstreamhold")) {
        /* 試験: ACK の間引き(ackthresh N = N セグメントごとに 1 回、ackhold N = 返していない ACK を返すまでの受信の周回、
         * ackstream N = メッセージの途中の満杯のセグメントは N 個ごと(0 = 使わない)、ackstreamhold N = その期限の周回)*/
        volatile uint32_t *v = !strcmp(line, "ackthresh") ? &g_tcp_ack_threshold : !strcmp(line, "ackhold") ? &g_tcp_ack_hold
                             : !strcmp(line, "ackstream") ? &g_tcp_ack_stream : &g_tcp_ack_stream_hold;
        if (*arg) *v = (uint32_t)strtoul(arg, NULL, 0);
        uart_printf("%s: %u\n", line, *v);
    } else if (!strcmp(line, "tcprwin")) {
        /* 試験(段階 10 の区切り R): 広告する受信窓の上限(バイト、0 = 既定 = 受信キューの枠 x MSS / 2)。次に送る ACK から */
        if (*arg) g_tcp_rwin_cap = (uint32_t)strtoul(arg, NULL, 0);
        uart_printf("tcprwin: %u(0 = 既定 = 受信キューの枠 x MSS / 2)\n", g_tcp_rwin_cap);
    } else if (!strcmp(line, "dc")) {
        if (!strncmp(arg, "rejoin", 6)) dc_rejoin(); else dc_ntb_cmd(arg);
    } else if (!strcmp(line, "fwd")) {   /* 段階 13.3: 所有者への転送の状態(fwd [clear])。13.4 の試験: fwd hold remove|rename|mkdir|create|off、fwd nofix 0|1 */
        static int hold, nofix;
        if (!strncmp(arg, "clear", 5)) vfs_fwd_clear();
        else if (!strncmp(arg, "hold", 4)) {
            const char *v = arg + 4;
            while (*v == ' ') v++;
            hold = !strncmp(v, "remove", 6) ? VFS_OP_REMOVE : !strncmp(v, "rename", 6) ? VFS_OP_RENAME : !strncmp(v, "mkdir", 5) ? VFS_OP_MKDIR :
                   !strncmp(v, "create", 6) ? VFS_OP_CREATE : 0;
            vfs_fwd_set_test(hold, nofix);
            uart_printf("fwd: hold %d(所有者で、この種類の転送された操作の答えを返さない。0 = 止める)\n", hold);
            return;
        } else if (!strncmp(arg, "nofix", 5)) {
            nofix = atoi(arg + 5);
            vfs_fwd_set_test(hold, nofix);
            uart_printf("fwd: nofix %d(1 = 陰性対照: 確定済みの出し直しを直さない)\n", nofix);
            return;
        }
        else if (!strncmp(arg, "oldu34", 6)) {   /* 陰性対照(U34): 答えている途中の枠に来た新しい操作を捨てる(前の形)*/
            g_fwd_old_u34 = atoi(arg + 6);
            uart_printf("fwd: oldu34 %d\n", g_fwd_old_u34);
            return;
        } else if (!strncmp(arg, "stopreply", 9)) {   /* 試験: 答えを N 個送った所で、送ったコアを止める */
            g_fwd_stop_reply = atoi(arg + 9);
            uart_printf("fwd: 答えを %d 個送った所で止める\n", g_fwd_stop_reply);
            return;
        }
        else if (!strncmp(arg, "noresync", 8)) {
            vfs_fwd_set_noresync(atoi(arg + 8));
            uart_printf("fwd: プロトコルを立て直した後に相方と合わせ直%s\n", atoi(arg + 8) ? "さない(陰性対照)" : "す");
            return;
        }
        vfs_fwd_show();
    } else if (!strcmp(line, "nicstat")) {
        nicstat_cmd(arg);
    } else if (!strcmp(line, "txdrop")) {
        /* 試験: データを持つ送信のセグメントを N 個に 1 個捨てる(0 = 止める)。再送の道を通す */
        g_tcp_tx_drop_every = (uint32_t)atoi(arg);
        uart_printf("txdrop: %u(0 = 捨てない)\n", g_tcp_tx_drop_every);
    } else if (!strcmp(line, "fs")) {
        fs_cmd(arg);
    } else if (!strcmp(line, "fslane")) {
        char *e1;
        const long nf = strtol(arg, &e1, 0);
        (void)fs_lane_test(nf > 0 ? (int)nf : 2000, (int)strtol(e1, NULL, 0));
    } else if (!strcmp(line, "fsorph")) {
        const long nf = strtol(arg, NULL, 0);
        (void)fs_orph_test(nf > 0 ? (int)nf : 1000);
    } else if (!strcmp(line, "fsname") || !strcmp(line, "fsext")) {
        char *e1;
        const unsigned long sd = strtoul(arg, &e1, 0);
        const long rn = strtol(e1, NULL, 0);
        if (line[2] == 'n') (void)fs_name_test((uint32_t)sd, rn > 0 ? (int)rn : 6000);
        else (void)fs_ext_test((uint32_t)sd, rn > 0 ? (int)rn : 2000);
    } else if (!strcmp(line, "fsbig")) {
        char *e1;
        const long gb = strtol(arg, &e1, 0);
        (void)fs_big_test(gb > 0 ? (uint32_t)gb : 64u, (uint32_t)strtoul(e1, NULL, 0));
    } else if (!strcmp(line, "fsckbad")) {
        (void)fs_fsckbad_test();
    } else if (!strcmp(line, "fsresize")) {   /* fsresize [AG のブロック数] [止める点 | crash [nodesc]](段階 16.4)*/
        char *e1;
        const uint32_t agb = (uint32_t)strtoul(arg, &e1, 0);
        while (*e1 == ' ') e1++;
        static const struct { const char *n; int p; } pts[] = { { "step", 1 }, { "dirty", 2 }, { "copy", 3 }, { "home", 4 }, { "yield", 5 }, { "size", 9 } };
        int p = 0;
        for (unsigned i = 0; i < sizeof(pts) / sizeof(pts[0]); i++) if (!strcmp(e1, pts[i].n)) p = pts[i].p;
        if (!strncmp(e1, "crash", 5)) (void)fs_resize_crash(1, 80, 4, strstr(e1, "nodesc") != NULL);
        else (void)fs_resize_test(agb ? agb : 2048u, p);
    } else if (!strcmp(line, "fsmkfs")) {
        (void)fs_mkfs_test(!strcmp(arg, "noclear"));
    } else if (!strcmp(line, "fsbal") && !strncmp(arg, "stop", 4)) {
        unsigned sd = 1, nd = 1, us = 0;
        char pt[16] = "merge";
        (void)sscanf(arg + 4, "%u %u %15s %u", &sd, &nd, pt, &us);
        (void)fs_bal_stop_test(sd, (int)nd, pt, (int)us);
    } else if (!strcmp(line, "fsbal") && !strncmp(arg, "crash", 5)) {
        char *e1, *e2;
        const unsigned long sd = strtoul(arg + 5, &e1, 0);
        const long no = strtol(e1, &e2, 0), st = strtol(e2, NULL, 0);
        (void)fs_crash_bal_test((uint32_t)sd, no > 0 ? (int)no : 200, st > 0 ? (int)st : 1);
    } else if (!strcmp(line, "fsbal")) {
        char *e1;
        const unsigned long nf = strtoul(arg, &e1, 0);
        (void)fs_bal_test(nf ? (uint32_t)nf : 20000u, strstr(e1, "nomerge") ? 1 : strstr(e1, "nounmap") ? 2 : 0);
    } else if (!strcmp(line, "fsmany")) {
        (void)fs_many_test(arg[0] ? (uint32_t)strtoul(arg, NULL, 0) : 20000u);
    } else if (!strcmp(line, "fsfrag")) {
        (void)fs_frag_test();
    } else if (!strcmp(line, "fsfull")) {   /* fsfull [MiB] [neg](U25: 一杯に近い FS で書きが止まらず、予約まで使い切れる)*/
        char *e1;
        const unsigned long mb = strtoul(arg, &e1, 0);
        (void)fs_full_test(mb ? (uint32_t)mb : 1024u, strstr(e1, "neg") != NULL);
    } else if (!strcmp(line, "fsgive")) {
        char *e1;
        const long nd = strtol(arg, &e1, 0);
        while (*e1 == ' ') e1++;
        (void)fs_give_test((int)nd, !strcmp(e1, "gift") ? 8 : !strcmp(e1, "give") ? 7 : 0);
    } else if (!strcmp(line, "fsfeat")) {
        (void)fs_feat_test();
    } else if (!strcmp(line, "fsacl")) {
        (void)fs_acl_test();
    } else if (!strcmp(line, "p256")) {
        p256_cmd(arg);   /* 段階 8: ECDSA P-256 の検算 */
    } else if (!strcmp(line, "smbcrypto")) {
        smbcrypto_cmd(arg);   /* 段階 9: SMB の暗号部品の検算 */
    } else if (!strcmp(line, "tlssrv")) {
        tlssrv_cmd(arg);   /* 段階 8: 証明書の握手を Python の ssl と */
    } else if (!strcmp(line, "fsonly")) {
        (void)fs_only_test(!strcmp(arg, "nocond"));   /* U16: REMOVE / RENAME の条件 */
    } else if (!strcmp(line, "fwdgate")) {
        (void)fs_fwd_gate_test(!strcmp(arg, "hol"));   /* U18: 転送の門で待つ操作が後ろを止めない */
    } else if (!strcmp(line, "fsgate")) {
        (void)fs_gate_test(!strcmp(arg, "nogate"));   /* 段階 10: ディレクトリの門と口 */
    } else if (!strcmp(line, "fsbusy")) {
        /* fsbusy [nowake](段階 7: ブロック側に断られた読みが止まらない)*/
        (void)fs_busy_test(!strcmp(arg, "nowake"));
    } else if (!strcmp(line, "fsshare")) {
        (void)fs_share_test(!strcmp(arg, "nowake"));   /* 段階 17.1b: 資源を FS の間で分け合う */
    } else if (!strcmp(line, "fsload")) {   /* 段階 29.2: 客を使わずに、中から FS へ操作を入れる */
        extern int fs_load_test(uint32_t depth, uint32_t ms, uint32_t nf, uint32_t cores);
        unsigned d = 64, ms = 2000, nf = 4096, nc = 0;
        (void)sscanf(arg, "%u %u %u %u", &d, &ms, &nf, &nc);
        (void)fs_load_test(d, ms, nf, nc);
    } else if (!strcmp(line, "fshot")) {
        unsigned sd = 1, no = 60000;
        (void)sscanf(arg, "%u %u", &sd, &no);
        (void)fs_hot_test(sd, no, strstr(arg, "neg") != NULL);
    } else if (!strcmp(line, "fssnd")) {   /* 段階 29.5a: 全部のコアから同時に操作を出す */
        extern int fs_snd_test(uint32_t seed, uint32_t n, const char *mode, uint32_t node);
        unsigned sd = 1, n = 3000, k = 1;
        char mode[16] = "";
        (void)sscanf(arg, "%u %u %15s %u", &sd, &n, mode, &k);
        (void)fs_snd_test(sd, n, mode, k);
    } else if (!strcmp(line, "fspart")) {
        unsigned nf = 256, nl = 8;
        (void)sscanf(arg, "%u %u", &nf, &nl);
        if (!strncmp(arg, "stop", 4)) (void)fs_part_stop_test();
        else if (!strncmp(arg, "off", 3)) (void)fs_part_off_test();
        else if (!strncmp(arg, "lead", 4)) (void)fs_part_lead_test(strtoul(arg + 4, NULL, 0) == 2u);
        else (void)fs_part_test(nf, nl);
    } else if (!strcmp(line, "fsmax")) {
        unsigned nf = 256, ms = 4000;
        int st = 0;
        (void)sscanf(arg, "%u %u %d", &nf, &ms, &st);
        (void)fs_max_test(nf, ms, st);
    } else if (!strcmp(line, "fsmff")) {
        (void)fs_mff_test(arg);
    } else if (!strcmp(line, "fsmfs")) {
        (void)fs_mfs_test(!strcmp(arg, "noidle"));   /* 段階 17.1c: 複数の本体の FS */
    } else if (!strcmp(line, "fsfilock")) {
        extern int fs_fi_lock_test(int neg);
        (void)fs_fi_lock_test(!strcmp(arg, "neg"));
    } else if (!strcmp(line, "fssnaplink")) {
        (void)fs_snap_link_test();   /* U22 */
    } else if (!strcmp(line, "fssnap")) {
        /* fssnap <種> <回数> <間隔> [nofreeze|nostop|late](段階 7。late は U22 で、複数ノードで流す)*/
        unsigned long seed = 1;
        long nops = 400, every = 10;
        char mode[16] = "";
        (void)sscanf(arg, "%lu %ld %ld %15s", &seed, &nops, &every, mode);
        (void)fs_snap_test((uint32_t)seed, nops > 0 ? (int)nops : 400, every > 1 ? (int)every : 10,
                           !strcmp(mode, "nofreeze") ? 1 : !strcmp(mode, "nostop") ? 2 : !strcmp(mode, "late") ? 3 : 0);
    } else if (!strcmp(line, "fsmodel") || !strcmp(line, "fscrash") || !strcmp(line, "fsreuse") || !strcmp(line, "fstorn") || !strcmp(line, "fsconc") || !strcmp(line, "fsdir") || !strcmp(line, "fssb") || !strcmp(line, "fsorder")) {
        char *e1;
        const unsigned long seed = strtoul(arg, &e1, 0);
        char *e2;
        const long nops = strtol(e1, &e2, 0);
        const long x = strtol(e2, NULL, 0);
        if (!strcmp(line, "fsmodel")) (void)fs_model_test((uint32_t)seed, nops > 0 ? (int)nops : 200, x > 0 ? (int)x : 50);
        else if (!strcmp(line, "fsreuse")) (void)fs_crash_reuse_test((uint32_t)seed, nops > 0 ? (int)nops : 60, x > 0 ? (int)x : 1);
        else if (!strcmp(line, "fscrash")) (void)fs_crash_test((uint32_t)seed, nops > 0 ? (int)nops : 60, x > 0 ? (int)x : 1);
        else if (!strcmp(line, "fsorder")) {
            char *e3;
            (void)strtol(e2, &e3, 0);
            const long nops2 = strtol(e3, NULL, 0);
            (void)fs_order_test((uint32_t)seed, nops > 0 ? (int)nops : 10, x > 0 ? (int)x : 150, (uint32_t)(nops2 > 0 ? nops2 : 300));
        }
        else if (!strcmp(line, "fssb")) (void)fs_sb_test((uint32_t)seed, nops > 0 ? (int)nops : 100);
        else if (!strcmp(line, "fsdir")) (void)fs_dir_test((uint32_t)seed, nops > 0 ? (int)nops : 100);
        else if (!strcmp(line, "fsconc")) (void)fs_conc_test((uint32_t)seed, nops > 0 ? (int)nops : 32, x > 0 ? (int)x : 10);
        else (void)fs_torn_test((uint32_t)seed, nops > 0 ? (int)nops : 60);
    } else if (!strcmp(line, "fsnodechg")) {
        unsigned long seed = 1;
        long nops = 100, stride = 7;
        char mode[8] = "";
        (void)sscanf(arg, "%lu %ld %ld %7s", &seed, &nops, &stride, mode);
        (void)fs_nodechg_test((uint32_t)seed, (int)nops, (int)stride, !strcmp(mode, "few"), !strcmp(mode, "big"));
    } else if (!strcmp(line, "sharetest")) {
        (void)share_test_run(s_nfs_fs);   /* 段階 17.2 */
    } else if (!strcmp(line, "nfs")) {
        nfs_cmd(arg);
    } else if (!strcmp(line, "smb")) {
        smb_cmd(arg);   /* 段階 9: SMB 3.1.1 */
    } else if (!strcmp(line, "nfs4") && !strncmp(arg, "oldu35", 6)) {   /* 陰性対照(U35): 単位が確定する前に、要求を動かしている印を消す */
        extern int g_rpc_old_u35;
        g_rpc_old_u35 = atoi(arg + 6);
        uart_printf("nfs4: oldu35 %d\n", g_rpc_old_u35);
    } else if (!strcmp(line, "nfs4") && !strncmp(arg, "stophome", 8)) {   /* 試験(U35): 渡された要求が FS の完了を待ちに入って、単位が確定する前にコアを止める */
        extern int g_n4_stop_home;
        g_n4_stop_home = atoi(arg + 8);
        uart_printf("nfs4: stophome %d\n", g_n4_stop_home);
    } else if (!strcmp(line, "nfs4") && !strncmp(arg, "olddup", 6)) {   /* 陰性対照(段階 29.6c): 処理中のスロットへの再送に、すぐ DELAY を返す */
        extern int g_n4_dup_neg;
        g_n4_dup_neg = atoi(arg + 6);
        uart_printf("nfs4: olddup %d\n", g_n4_dup_neg);
    } else if (!strcmp(line, "nfs4")) {
        /* nfs4 [show] | restart | grace <秒> | rcache <数> | dirdeleg 0|1 | stat clear */
        if (!strncmp(arg, "restart", 7)) { nfs4_restart(); uart_printf("nfs4: 2049 の接続を %u 本閉じた\n", rpc_svc_tcp_drop(NFS_PORT)); }
        else if (!strncmp(arg, "grace", 5)) {
            nfs4_set_grace((uint32_t)strtoul(arg + 5, NULL, 0));
            uart_printf("nfs4: grace %lu 秒(次の restart から)\n", strtoul(arg + 5, NULL, 0));
        } else if (!strncmp(arg, "rcache", 6)) {
            /* 陰性対照(区切り E): 応答のキャッシュの置き場で使ってよい塊の数 */
            nfs4_set_rcache((uint32_t)strtoul(arg + 6, NULL, 0));
            nfs4_show();
        } else if (!strncmp(arg, "dirdeleg", 8)) {
            /* ディレクトリの delegation を渡すか(段階 10。比べるため。持っているものは返るまで残る)*/
            nfs4_set_dirdeleg((uint32_t)strtoul(arg + 8, NULL, 0));
            nfs4_show();
        } else if (!strncmp(arg, "stat clear", 10)) nfs4_stat_clear();
        else nfs4_show();
    } else if (!strcmp(line, "stable")) {
        /* stable [show] | late <秒>(陰性対照: 応答の前に確定せず、その秒数ごとにまとめて確定する。0 = 戻す)*/
        if (!strncmp(arg, "late", 4)) vfs_stable_set_late((uint32_t)strtoul(arg + 4, NULL, 0));
        vfs_stable_show();
    } else if (!strcmp(line, "nlm")) {
        /* nlm [show] | restart | grace <秒> | clear | stat clear */
        if (!strncmp(arg, "restart", 7)) nlm_restart();
        else if (!strncmp(arg, "grace", 5)) {
            nlm_set_grace((uint32_t)strtoul(arg + 5, NULL, 0));
            uart_printf("nlm: grace %lu 秒(次の restart から)\n", strtoul(arg + 5, NULL, 0));
        } else if (!strncmp(arg, "clear", 5)) { nlm_clear(); uart_printf("nlm: 全部捨てた\n"); }
        else if (!strncmp(arg, "stat clear", 10)) nlm_stat_clear();
        else { nlm_show(); rpc_clnt_show(); }
    } else if (!strcmp(line, "vpart")) {
        /* vpart [show] | set <区画の数 1〜64> | shake <1 秒に渡す組の数。0 = 止める> | nolock <0|1>(段階 29.4。nolock は陰性対照)*/
        if (!strncmp(arg, "set", 3)) {
            if (vpart_set((uint32_t)strtoul(arg + 3, NULL, 0)) < 0) uart_printf("vpart: 1〜%u\n", VPART_MAX);
        } else if (!strncmp(arg, "shake", 5)) part_shake((uint32_t)strtoul(arg + 5, NULL, 0));
        else if (!strncmp(arg, "nolock", 6)) { extern int g_vpart_nolock; g_vpart_nolock = atoi(arg + 6); uart_printf("vpart: ロックを取らない = %d(陰性対照)\n", g_vpart_nolock); }
        vpart_show();
    } else if (!strcmp(line, "lktest")) {   /* lktest [neg | nofix]: ロックを持ったままの停止(段階 29.6d)。ほかのコアを起こす前に */
        extern int lk_test(const char *mode);
        (void)lk_test(arg);
    } else if (!strcmp(line, "undotest")) {
        /* undotest <seed> <単位の数> [neg]: 状態を書いている途中の全部の点で止めて、元へ戻す(段階 29.6a)*/
        unsigned long seed = 1, n = 200;
        char mode[8] = "";
        (void)sscanf(arg, "%lu %lu %7s", &seed, &n, mode);
        (void)undo_test((uint32_t)seed, (uint32_t)n, !strcmp(mode, "neg"));
    } else if (!strcmp(line, "undo")) {   /* undo [off | on | check <N>]: 取り消しの記録の様子・切り替え */
        extern int g_vundo_off;
        extern void vundo_show(void);
        if (!strncmp(arg, "check", 5)) { undo_check((uint32_t)strtoul(arg + 5, NULL, 0)); return; }
        if (!strncmp(arg, "leak", 4)) {   /* 単位の外の書き込み(包み忘れ)を数える(段階 29.6c)*/
            extern int g_vundo_leak;
            extern void vundo_leak_show(void);
            if (arg[4]) g_vundo_leak = strstr(arg, "on") != NULL;
            vundo_leak_show();
            return;
        }
        if (*arg) g_vundo_off = !strcmp(arg, "off");
        vundo_show();
    } else if (!strcmp(line, "parttest")) {
        /* parttest <seed> <回数> <スレッド> [neg | stop]: 状態の表を区画ごとに別のスレッドから同時に触る(段階 29.4)*/
        unsigned long seed = 1, ops = 200000, thr = 4;
        char mode[8] = "";
        (void)sscanf(arg, "%lu %lu %lu %7s", &seed, &ops, &thr, mode);
        (void)part_test((uint32_t)seed, (uint32_t)ops, (uint32_t)thr, !strcmp(mode, "neg") ? 1 : !strcmp(mode, "stop") ? 2 : 0);
    } else if (!strcmp(line, "locktest")) {
        /* locktest <seed> <回数>: 範囲ロックの表をバイトごとの模型と突き合わせる */
        char *e1;
        const unsigned long seed = strtoul(arg, &e1, 0);
        const long n = strtol(e1, NULL, 0);
        (void)lock_model_test((uint32_t)seed, n > 0 ? (int)n : 20000);
    } else if (!strcmp(line, "tcpconns")) {
        tcp_conns_show();
    } else if (!strcmp(line, "rpc")) {
        if (!strncmp(arg, "test", 4)) (void)rpc_selftest();
        else if (!strncmp(arg, "clear", 5)) rpc_svc_stat_clear();
        else if (!strncmp(arg, "syncclose", 9)) {
            rpc_svc_set_sync_close(strstr(arg, "on") != NULL);
            uart_printf("rpc: 閉じ方 = %s\n", rpc_svc_sync_close() ? "tcp_close()(その場で待つ。陰性対照)" : "tcp_close_begin()(待たない)");
        } else if (!strncmp(arg, "holdwrap", 8)) {   /* 区切り O: 受信のリングの端で折り返す記録も留める(0 = 写す)*/
            if (arg[8]) rpc_svc_set_hold_wrap((uint32_t)strtoul(arg + 8, NULL, 0));
            uart_printf("rpc: 端で折り返す記録も留める = %u\n", rpc_svc_hold_wrap());
        } else if (!strncmp(arg, "hold", 4)) {
            if (arg[4]) rpc_svc_set_hold_min((uint32_t)strtoul(arg + 4, NULL, 0));
            uart_printf("rpc: 受信のリングに留める記録 = %u バイト以上(0 = 留めない、写す)\n", rpc_svc_hold_min());
        } else if (!strncmp(arg, "ref", 3)) {   /* 段階 10: 写さずに参照で送る応答の最小の長さ(0 = いつも写す)*/
            if (arg[3]) rpc_svc_set_ref_min((uint32_t)strtoul(arg + 3, NULL, 0));
            uart_printf("rpc: 写さずに参照で送る応答 = %u バイト以上(0 = いつも送信のリングへ写す)\n", rpc_svc_ref_min());
        } else if (!strncmp(arg, "bigpool", 7)) {
            const int r = rpc_svc_big_limit((uint32_t)strtoul(arg + 7, NULL, 0));
            uart_printf("rpc: 共有の置き場を %lu MiB に%s\n", strtoul(arg + 7, NULL, 0), r == 0 ? "した" : "できない(使っている)");
        } else if (!strncmp(arg, "maxrec", 6)) {
            const unsigned long v = strtoul(arg + 6, NULL, 0);
            rpc_svc_set_max_record((uint32_t)v);
            uart_printf("rpc: 記録の上限 %lu(0 = 既定 %u。次に受ける接続から)\n", v, RPC_SVC_MAX_RECORD);
        } else if (!strncmp(arg, "start", 5)) (void)rpc_services_start();
        else if (!strncmp(arg, "gsswin", 6)) uart_printf("rpc: RPCSEC_GSS の通番の窓 = %u\n", rpc_gss_set_window((uint32_t)strtoul(arg + 6, NULL, 0)));
        else if (!strncmp(arg, "gssdrop", 7)) uart_printf("rpc: RPCSEC_GSS の文脈 %u を消した\n", rpc_gss_drop_all());
        else if (!strncmp(arg, "gss", 3)) rpc_gss_show();
        else rpc_svc_show();
    } else uart_printf("知らないコマンド: %s(help)\n", line);
}

static void run_shell(void)
{
    const int fl = fcntl(0, F_GETFL, 0);
    if (fl != -1) (void)fcntl(0, F_SETFL, fl | O_NONBLOCK);
    setvbuf(stdout, NULL, _IONBF, 0);
    uart_buffer_start();   /* ここからログは溜めて、プロトコルのコアのジョブが書き出す */
    const int in_tty = isatty(0);

    const char *init = getenv("UFS_INIT");
    if (init != NULL && *init) {
        char buf[SHELL_LINE_MAX];
        kstrlcpy(buf, init, sizeof(buf));
        for (char *c = strtok(buf, ";"); c != NULL; c = strtok(NULL, ";")) {
            uart_printf("> %s\n", c);
            dispatch(c);
        }
    }
    uart_printf("\n==== ufs 常駐シェル(%s)help で一覧 ====\n> ", s_nic ? "NIC あり" : "NIC なし");
    char line[SHELL_LINE_MAX];
    size_t len = 0;
    /* コア 0 の 1 周を軽くする(SMP、段階 10): 標準入力の read(システムコール)は 1 ms に 1 回、コア 0 が受信を見ない形
     * (netmt N、受信は core1..N)のときのコア 0 の tcp_poll() は 10 us に 1 回にする。コア 0 の受信に残るのは UDP の受け渡し・ARP など */
    uint64_t t_in = 0, t_net = 0;
    for (;;) {
        unsigned char ch;
        ssize_t r = -1;
        const int read_in = t_in == 0 || get_us_from(t_in) >= 1000u;
        if (read_in) t_in = timer_now();
        while (read_in && (r = read(0, &ch, 1)) == 1) {
            if (ch == '\n') {
                line[len] = 0;
                dispatch(line);
                len = 0;
                uart_printf("> ");
            } else if (len + 1u < sizeof(line)) {
                line[len++] = (char)ch;
            }
            if (s_stop_sig) break;
        }
        if (s_stop_sig) app_shutdown(s_stop_sig == SIGINT ? "SIGINT" : s_stop_sig == SIGTERM ? "SIGTERM" : "SIGHUP", 0);
        if (r == 0 && !in_tty) app_shutdown("標準入力が閉じた", 0);
        job_scheduler_tick();
        dc_tick();
        /* tcp_poll(): 受信に加えて、時間で進む TCP の処理(待たずに閉じた接続の FIN の再送・FIN_WAIT_2 の
         * 時間切れ、TIME_WAIT の掃除など)も回す。net_poll_all_and_dispatch() だけでは進まない。 */
        if (s_nic) {
            if (g_net_mt_cores <= 1u || net_core_in(0u) || t_net == 0 || get_us_from(t_net) >= 10u) {
                t_net = timer_now();
                job_cpustat_poll(tcp_poll);
            }
        } else usleep(200);
    }
}

/* 段階 12: プロトコルのコアが止まった後の殻(core0.c が立て直した後に、立て直したコアのジョブとして回す)。読むのは 1 ms に 1 回。
 * コマンドの中でスケジューラを回して待つもの(mount など)のために、dispatch の間は入れ子の tick を許す */
static char   s_sh_line[SHELL_LINE_MAX];
static size_t s_sh_len;
static job_t *s_sh_job;
static job_result_t shell_job_step(job_t *self)
{
    (void)self;
    char *const line = s_sh_line;
    size_t len = s_sh_len;
    static uint64_t t_in;
    job_tick_reenter_begin();   /* 引き継ぎの mount はスケジューラを回して待つ */
    dc_tick();
    job_tick_reenter_end();
    if (t_in != 0u && get_us_from(t_in) < 1000u) return JOB_WAITING;
    t_in = timer_now();
    unsigned char ch;
    ssize_t r;
    while ((r = read(0, &ch, 1)) == 1) {
        if (ch == '\n') {
            line[len] = 0;
            job_tick_reenter_begin();
            s_sh_len = 0;   /* 先に空ける(この行の途中でコアが止まると、引き継いだ殻がこの行を続けて読む)*/
            dispatch(line);
            job_tick_reenter_end();
            len = s_sh_len;
            uart_printf("> ");
        } else if (len + 1u < sizeof(s_sh_line)) {
            line[len++] = (char)ch;
        }
        s_sh_len = len;
        if (s_stop_sig) break;
    }
    s_sh_len = len;
    if (s_stop_sig) app_shutdown(s_stop_sig == SIGINT ? "SIGINT" : s_stop_sig == SIGTERM ? "SIGTERM" : "SIGHUP", 0);
    if (r == 0 && !isatty(0)) app_shutdown("標準入力が閉じた", 0);
    return JOB_WAITING;
}

void shell_start_on(unsigned from, unsigned core)
{
    s_sh_len = 0;   /* 止まったコアが打ちかけていた行は捨てる */
    if (s_sh_job != NULL) {   /* 2 度目から: 止まったコアに残った殻のジョブを移す(新しく作ると、コアが戻ったときに 2 つの殻が読む)*/
        static const char *const nm[] = { "shell" };
        (void)job_repin_halted(from, core, nm, 1u);
        uart_printf("\n==== 殻を core%u へ移した ====\n> ", core);
        return;
    }
    job_t *j = job_spawn(shell_job_step, NULL, "shell");
    s_sh_job = j;
    if (j == NULL) { uart_printf("[!] 殻のジョブを作れない\n"); return; }
    job_pin_to_core(j, core);
    uart_printf("\n==== 殻を core%u へ移した ====\n> ", core);
}

void smp_pin_main(void);   /* hal_smp.c */

/* ---- コアの数で大きさが決まるメモリ(段階 29.2、kcmem.h)----
 * 同じ関数を 2 回通す: 大きさを足す → 1 つの領域を取る → 切り分ける。net = FS のほかの分 */
static size_t s_cmem_bytes;
static void cmem_walk(cmem_t *m, size_t *net)
{
    job_cmem(m);
    kpar_cmem(m);
    krb5_ap_cmem(m);
    rpc_svc_cmem(m);
    smb_svc_cmem(m);
    vundo_cmem(m);
    ts_cmem(m);
    net_buf_cmem(m);
    icmp_cmem(m);
    ipfrag_cmem(m);
    ipv6_cmem(m);
    udp_cmem(m);
    tcp_cmem(m);
    if (net) *net = m->used;
    fs_cmem(m);
}
static int cmem_init(void)
{
    const char *as = getenv("UFS_SHARE_AS");   /* 試験: ノードが N 個の装置の取り分で動かす */
    cmem_t m;
    memset(&m, 0, sizeof(m));
    m.ncores = smp_ncores();
    m.nnodes = m.ncores < FS_NODES_MAX ? m.ncores : FS_NODES_MAX;
    m.nshare = as != NULL && atoi(as) > 0 ? (unsigned)atoi(as) : 0u;
    cmem_walk(&m, NULL);
    m.size = m.used;
    m.used = 0;
    void *p = mmap(NULL, m.size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return -1;
    m.base = (uint8_t *)p;
    cmem_walk(&m, NULL);
    s_cmem_bytes = m.size;
    return m.used == m.size ? 0 : -1;
}

int main(int argc, char **argv)
{
    signals_setup();
    if (smp_cores_init() != 0) return 1;
    smp_pin_main();
    { extern void proto_undo_setup(void); proto_undo_setup(); }   /* 取り消しの記録を取る領域(段階 29.6a)*/
    if (cmem_init() != 0) { uart_printf("[main] コアごとのメモリを取れない\n"); return 1; }
    {   /* プロトコルの状態を分ける数 = 区画のロックの細かさ(コアの数によらない。段階 29.5c)。UFS_PARTS で変えられる(試験)*/
        const char *np = getenv("UFS_PARTS");
        if (vpart_set(np != NULL && atoi(np) > 0 ? (uint32_t)atoi(np) : VPART_MAX) < 0) { uart_printf("[main] UFS_PARTS は 1〜%u\n", VPART_MAX); return 1; }
    }
    uart_puts("\nufs -- ファイルストレージの試作(NFS / SMB -> 自製 FS -> ブロック側の模擬)\n\n");
    /* ファイル側に渡す領域を起動時に取る(RTOS で起動時に受け取る領域の代わり)*/
    const size_t arena = osal_region_avail();
    if (arena == 0) { uart_printf("[main] ファイル側の領域を取れない\n"); return 1; }
    uart_printf("[main] ファイル側の領域: %llu MiB、コアの数(%u)で切り分けた領域: %llu MiB\n", (unsigned long long)(arena >> 20), smp_ncores(),
                (unsigned long long)(s_cmem_bytes >> 20));
    const int rc = selftest_all();
    uart_printf("self-tests %s\n", rc == 0 ? "PASSED" : "had FAILURES");
    if (blk_emul_init(BLKEMUL_VOL0_MIB, 0u) != 0) return 1;
    {
        /* UFS_BLKCORE=N: ブロック側の模擬の実行をコア N へ(SMP、段階 10)*/
        const char *bc = getenv("UFS_BLKCORE");
        if (bc != NULL && *bc) (void)set_blkcore((unsigned)atoi(bc));
    }
    (void)vfs_stable_attach(blk_emul_ops());   /* 安定記憶(段階 6): 写しの領域から前の起動の記録を読む */
    if (argc >= 3) {
        if (nic_start(argv[1], argv[2]) != 0) app_shutdown("bring-up に失敗", 1);
    } else if (argc == 2) {   /* 段階 13: 装置 1 つ(VF。IP は UFS_IP)*/
        if (nic_start_single(argv[1]) != 0) app_shutdown("bring-up に失敗", 1);
    }
    /* 段階 12: コア 0 を止めて戻すと、ここから立ち上げ直す。殻はほかのコアのジョブ(core0.c が移した)のままなので、ここでは
     * ワーカと同じくジョブと TCP の時間の仕事だけを回す(殻のジョブとプロトコルの仕事は、引き継いだコアに残る。段階 29.6c)*/
    {
        extern sigjmp_buf g_smp_rejoin[];
        extern volatile int g_smp_rejoin_ok[];
        if (sigsetjmp(g_smp_rejoin[0], 1)) {
            t_job_tick_hook = NULL;   /* シェルの命令の途中で止まっていた */
            uart_printf("[コアを戻す] core0 が動き出した\n");
            uint64_t t_net = 0;
            for (;;) {
                job_scheduler_tick();
                if (s_nic) {
                    if (net_core_in(0u) || t_net == 0 || get_us_from(t_net) >= 10u) { t_net = timer_now(); job_cpustat_poll(tcp_poll); }
                } else usleep(200);
            }
        }
        g_smp_rejoin_ok[0] = 1;
    }
    run_shell();
    return 0;
}
