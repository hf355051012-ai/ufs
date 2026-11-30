# vfio_nvme から写した部品の記録

ufs のネットワーク(自製 TCP/IP)・ConnectX-4 の mlx5 ドライバ・VFIO の HAL・協調ジョブ・暗号・T10-DIF の部品は、
`C:\Users\fukud\Documents\vfio_nvme`(以下 vfio_nvme)から写して独立させた(submodule や相対パスの参照はしない。CLAUDE.md)。
**vfio_nvme 側で直った不具合は手で取り込み、この記録の「取り込み」の表に追記する。**

## 写した時点

| 項目 | 値 |
|---|---|
| 写した日 | 2026-11-29(段階 0) |
| vfio_nvme の HEAD | `bff23cbbc8e027a21f0a8da6c3156708cb821e2c`(2026-11-28 16:07:59 +0900「仕様書に第 29 章(100GbE 1 ポートでのターゲットの性能)を足す」) |
| 未コミットの変更を含むか | **含む**。写したとき vfio_nvme の作業ツリーには未コミットの変更があり(RAM ディスクを 1 ブロック 520 バイトにする作業と、iSER / NVMe-oF RDMA の署名 mkey の作業の途中と見られる)、**作業ツリーのまま写した**。写したファイルのうち該当するのは下の表の「状態」が `M`(変更あり)/ `??`(未追跡)のもの |
| 未コミットの差分 | `M` の 6 ファイルについて、HEAD との差分を `NOTICE_vfio_nvme.uncommitted.patch` に残した(`git diff -- <6 ファイル>`、538 行)。`??` の 4 ファイル(crc16t10.c/h、dif.c/h)は HEAD に無い新しいファイルで、写したものが全部 |
| vfio_nvme 側の変更 | しない(読むだけ) |

取り込みのときの注意: vfio_nvme の HEAD から先の差分を当てるときは、`M` / `??` のファイルが**未コミットの版**から始まっている
ことに気をつける(vfio_nvme 側でその変更が後で直されてコミットされると、差分の元が HEAD と合わない)。比べるときは下の
sha256 で写した時点の中身を確かめる。

## 写したファイル(62 個)

sha256 は**写した時点の vfio_nvme 側のファイル**の先頭 12 桁。「ufs の変更」が空のものは vfio_nvme と同じ中身。

| 状態 | ファイル | sha256(先頭 12) | ufs の変更 |
|---|---|---|---|
| | include/platform.h | 69d36ae2e18a | |
| | src/arp.c | 72032bf06b5d | |
| | src/arp.h | bf8bd96a6b55 | |
| | src/cache.h | e075e1d8af57 | |
| ?? | src/crc16t10.c | 169eac00e26c | |
| ?? | src/crc16t10.h | 44b432364891 | |
| | src/crc32c.c | 674b965762b3 | |
| | src/crc32c.h | 7bb082b17a4b | |
| | src/crypto.c | 3c6206b87f0a | |
| | src/crypto.h | f94e87c83ddf | |
| | src/crypto_aes.c | 38fc78ee356f | |
| | src/crypto_aes_x86.S | 2419df4423ba | |
| | src/crypto_dh.c | 60e642df5c7e | |
| | src/crypto_mlkem.c | 68c4de4a904d | |
| | src/crypto_x25519.c | aecbf5ffb24c | |
| ?? | src/dif.c | f3bd6580d348 | |
| ?? | src/dif.h | 1d6d6e17cd3f | |
| | src/ffdhe_primes.h | dd75e7fd1397 | |
| | src/ib_mad.h | e766b16b97f7 | |
| | src/icmp.c | a97097e519c8 | |
| | src/icmp.h | bd0fdf1a0dca | |
| | src/ip.c | a70ba0f42c09 | |
| | src/ip.h | c690155978d7 | |
| | src/ipfrag.c | f6d3cb7bdab0 | |
| | src/ipfrag.h | e285346244b2 | |
| | src/ipv6.c | d3415489e185 | |
| | src/ipv6.h | b628415a6439 | |
| | src/job.c | 97a82e47f93f | |
| | src/job.h | 133bece92802 | |
| M | src/mlx5.c | 6d8debc23dad | **`rdma_cm.h` / `nvme_rdma.h` / `nvmet_rdma.h` の include を外した**(3 行。中の記号は使っていなかった。コメントに残る呼び出し元の名前はそのまま) |
| M | src/mlx5.h | 438c42f7d2fa | |
| | src/mlx5_net.c | 4ff58a6169db | |
| M | src/mlx5_qp.c | 275832fef59c | |
| M | src/mlx5_qp.h | aecccf3486d8 | |
| | src/mmio.h | c0efc273f98d | |
| | src/net.h | 777247eb8b3e | |
| | src/net_buf.c | 35873bba81d4 | |
| | src/net_buf.h | 92406d658a16 | |
| | src/netaddr.h | 5e586cb4fd07 | |
| | src/netif.c | ce29c8f91392 | |
| | src/netif.h | 85376a38b043 | |
| | src/platform/x86-linux/console.c | 2bd043dbf7f2 | |
| M | src/platform/x86-linux/hal_dma.c | 9a3b00d70eda | (DMA のプール 640 MB は NVMe-oF の RAM ディスク向けの大きさのまま。NIC を立てるときだけ効く) |
| | src/platform/x86-linux/hal_smp.c | 56f491a97bdf | |
| | src/platform/x86-linux/hal_timer.c | cc48cb965be4 | |
| | src/platform/x86-linux/vfio.c | 3b8e0e2a8105 | |
| | src/platform/x86-linux/vfio.h | bba4d691ae43 | |
| | src/pmtu.c | 5b64a6570f7d | |
| | src/pmtu.h | fe42d0d53faa | |
| | src/smp.h | 951a96a5b4a5 | |
| M | src/tcp.c | 5e6ac9c30f55 | **待たずに閉じる口・ポーリングしない受信を足した**(下の「ufs 側で変えたもの」) |
| | src/tcp.h | 47e1e492fa97 | **`tcp_close_begin()` / `tcp_close_done()` / `tcp_recv_nopoll()` の宣言を足した**(同上) |
| | src/timer.c | abec660011b4 | |
| | src/timer.h | de12962de45b | |
| | src/timestamp.c | 87a0aba3c0da | **`nvme_tcp_pdu.h` の include を、使う 9 個の定数(`NVME_TCP_PDU_*`、PDU の種類の文字列化だけに使う)の定義に置き換えた** |
| | src/timestamp.h | 379a682eb47d | |
| | src/tls13.c | 3cdc4022e629 | |
| | src/tls13.h | 3d14497bcafd | |
| | src/tls13_vectors.h | 6e41efd9e262 | |
| | src/uart.h | 6320d93d5c23 | |
| | src/udp.c | eb455a3fa403 | |
| | src/udp.h | d1add7e8aeb0 | |

## 写さなかったもの・置き換えたもの

| vfio_nvme | ufs での扱い | 理由 |
|---|---|---|
| `src/ipsec.c` / `ipsec.h` / `ike.c` / `ike.h` | **写さない。`src/ipsec.h` を ufs 独自の空の版にした**(`g_ipsec_npol` を定数 0、呼ばれる 5 つの関数を何もしない inline にする) | iSCSI 用の ESP / IKEv2 でファイル側には要らない。`tcp.c` / `ip.c` / `netif.c` を vfio_nvme と同じ中身に保ち、不具合の取り込みの差分がそのまま当たるようにした。要るようになったら写して空の版を置き換える |
| `src/platform/x86-linux/main.c`(9,781 行) | **写さず新しく書いた**(ufs 用の小さい常駐シェル) | NVMe-oF / iSCSI / RFC の試験のコマンドが大半。bring-up(`bringup_pf()`)と終了の手順・致命的なシグナルで DMA を止めるところは同じ考え方で書き直した |
| `rfctest_*.c`、`rdma_cm.c`、`rdma_short.c`、`nvme*.c`、`nvmet*.c`、`iscsi*.c`、`scsi.c` | 写さない | ブロックのプロトコル。必要になったら(NFS over RDMA で RC QP の CM が要るなど)写してここに記録する |
| `nvmet_tls.c` | 写さない | NVMe/TCP の TLS の口。RPC-with-TLS(段階 8)は `tls13.c` の上に ufs 用の口を書いた(`src/proto/rpc/rpc_svc.c`)|

## ufs 側で変えたもの(写した後)

vfio_nvme 側は変えていない。vfio_nvme から不具合の直しを取り込むときは、ここに挙げた箇所の差分がぶつかる。

| 日付 | ファイル | 中身 | 理由 |
|---|---|---|---|
| 2026-11-29 | `src/tcp.c` / `src/tcp.h` | **待たずに閉じる口を足した**: `tcp_close_begin()`(FIN を 1 回送って FIN_WAIT_1 / LAST_ACK にして戻る)と `tcp_close_done()`(表から外れたか)。進行は `tcp_poll_once_ex()` の接続ごとの段から呼ぶ `tcp_close_progress()`(静的): CLOSED / TIME_WAIT を見たら表から外す(TIME_WAIT は TIME_WAIT の表へ)、FIN_WAIT_2 が `TCP_CLOSE_FIN_WAIT_MS` 続いたら TIME_WAIT の表へ載せて外す、FIN が確認されなければ RTO の倍々で `TCP_MAX_RETRIES` 回まで再送して RST で外す(時刻は 64 回に 1 回)。`tcp_priv_t` に `closing` ほか 6 つの欄、`tcp_priv_init()` にその初期化、数え `g_tcp_close_*` 6 つ。**既存の `tcp_close()` は変えていない**(同じ終わり方になるように書いた) | `tcp_close()` は FIN の ACK と相手の FIN をその場で待つので、協調ジョブ(1 step 50 us)から呼ぶと閉じる step が最大 200 ms になった(段階 1)。vfio_nvme の呼び出し元は使っていない |
| 2026-11-29 | `src/tcp.c` / `src/tcp.h` | **ポーリングしない受信 `tcp_recv_nopoll()` を足した**: `tcp_recv_internal()` を `tcp_recv_internal2()`(引数 `do_poll` を足しただけ)の薄い包みにし、`do_poll = 0` で `tcp_poll_once_ex()` を呼ばない口を足した。ACK の出し方は `tcp_recv_no_ack()` と同じ。**既存の関数の振る舞いは変えていない** | RPC の協調ジョブ(段階 3)の受信の中で NIC の受信の束まで処理すると、1 step が最大 57 us になった(64 KiB の WRITE)。ufs の主ループは別に `tcp_poll()` を回している |
| 2026-11-29 | `src/ipsec.h` | 空の版(写していない ipsec.c の代わり) | 「写さなかったもの・置き換えたもの」の表 |
| 2026-11-29 | `src/mlx5.c` / `src/timestamp.c` | NVMe-oF の include を外した | 上の「写したファイル」の表 |
| 2026-12-01 | `src/tls13.c` / `src/tls13.h` | **サーバの証明書の握手を足した**(段階 8): ClientHello に `pre_shared_key` が無く証明書を設定してあれば、`signature_algorithms` の `ecdsa_secp256r1_sha256` で EncryptedExtensions + Certificate + CertificateVerify + Finished。状態 `TLS13_ST_KX` / `TLS13_ST_SIGNING` と `tls13_server_set_cert()` / `tls13_busy()` / `tls13_work()`(x25519 と署名を区切って進める)。ServerHello から先を `server_flight()` / `server_finish()` に括り出した(PSK の握手は同じ順で同じバイト列。RFC 8448 の自己検査が通る)。握手の途中の客の平文の alert を受けた alert として扱う。`tls13_t` の `early` をサーバも使う | RPC-with-TLS(RFC 9289)は証明書で認証する。1 step 50 us のため重い計算を区切る |
| 2026-12-01 | `src/crypto_x25519.c` / `src/crypto.h` | **区切って進める x25519 を足した**: `crypto_x25519_begin()` / `crypto_x25519_step()`(梯子と最後の逆元を予算ずつ)。**既存の `crypto_x25519()` は変えていない** | 一度に 55〜71 us で 1 step 50 us を超える(段階 8)|
| 2026-12-01 | `src/crypto.h` | ECDSA P-256 の宣言を足した(本体は新しく書いた `src/crypto_p256.c`。写したものではない) | 段階 8 |

## 取り込み(vfio_nvme 側で直った不具合)

| 日付 | vfio_nvme のコミット | ファイル | 中身 |
|---|---|---|---|
| (まだ無い) | | | |
