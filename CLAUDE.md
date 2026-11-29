## Language Rules
- Respond in Japanese for all interactions, explanations, and code commentary.
- Show all intermediate thinking, progress updates, tool explanations, and final outputs in Japanese.
- Maintain Japanese even when editing code comments or writing commit messages (unless instructed otherwise).

# ufs

既存のブロックストレージ製品(RTOS 上、デュアルコントローラ)をユニファイドストレージにするための、
**ファイルストレージ部分の事前の試作**。NFS(v3 / v4.1)と SMB 3.1.1 を受け、自製のファイルシステムで
ブロックアクセスに変換して、ブロック側の API(この試作では模擬)へ書く。
**Linux のライブラリに頼らず作り、後で RTOS へ移植できる形にする。**

**計画は `PLAN.md`**(2026-11-29 に `vfio_nvme/PLAN_unified_file.md` から写した。以後はこちらが正)。
決まったこと(D1〜D29)・範囲(0.1)・段階(7 章)・進捗(10 章)はそこにある。**段階を進めたら 10 章の表を更新すること。**

## 出どころ: vfio_nvme

ネットワーク(自製 TCP/IP)・ConnectX-4 の mlx5 ドライバ・VFIO の HAL・協調ジョブ・暗号・T10-DIF の部品は、
**`C:\Users\fukud\Documents\vfio_nvme`(以下 vfio_nvme)から必要な分を写して独立させる**(利用者の判断。submodule や
相対パスの参照はしない)。

- 写すのは段階 0 で行う。**写した元のコミットを `NOTICE_vfio_nvme.md` に記録する**(写した日・コミット・ファイルの一覧・
  写す前に vfio_nvme 側で未コミットだった変更を含むかどうか)。
- vfio_nvme 側で直った不具合は**手で取り込む**。取り込んだら同じ記録に追記する。
- 仕組みの説明は vfio_nvme の `SPEC.md`、実機で踏んだ落とし穴は vfio_nvme の `CLAUDE.md` にある。**ネットワーク層・mlx5・VFIO の
  振る舞いで迷ったら、まずそちらを読む**(TCP の長経路と短経路を混ぜない、送信キューは 8 枠、1 ブロック 520 バイトの写し方、など)。
- `mlx5.c` は `nvme_rdma.h` / `nvmet_rdma.h` を include している(NVMe-oF の都合が入り込んでいる)。写すときに切り離す。

## 層の決まり(PLAN.md 4 章)

- `src/fs/` `src/vfs/` `src/proto/` `src/klib/` は **`include/osal.h` と `include/blk_api.h`、TCP / ジョブの API だけ**を使う。
  libc も Linux のシステムコールも使わない(`tools/fs_freestanding_check.sh` で機械的に検査する)。
- Linux に依存してよいのは `src/platform/x86-linux/` だけ(ブロック側の模擬 `blk_emul.c` もここ)。
- メモリは静的に確保する(`malloc` を使わない)。
- 全部の処理は協調ジョブ(ポーリング型、ブロックしない)の上で動き、**1 回の step は 50 us 以内**。

## 編集とビルド

**編集は Windows 側 `%USERPROFILE%\Documents\ufs` が正。** ビルドと実機の試験は Precision(`ssh p5820`、ConnectX-4 MCX456A
`b3:00.x`)で行い、OptiPlex(`ssh rpi5-rdma-target`)の Linux を NFS / SMB の客にする(PLAN.md の D13)。

```bash
wsl -e bash -lc "/mnt/c/Users/<ユーザ名>/Documents/ufs/tools/sync_to_remote.sh"            # 既定 p5820:~/ufs
wsl -e bash -lc "REMOTE=rpi5-rdma-target /mnt/c/Users/<ユーザ名>/Documents/ufs/tools/sync_to_remote.sh"
```

同期は `--delete` 付きの一方向。**同期先で直接編集すると次の同期で失われる。**

- **vfio_nvme と ufs は同じ ConnectX を使う**ので、同時に動かさない。動かす前に `pgrep -x vfio_nvme` / `pgrep -x ufs` と、
  ConnectX が mlx5_core か vfio-pci かを確かめる(vfio_nvme 側の測定と取り合うと両方壊れる)。
- Windows の `python` は Microsoft Store のスタブ。スクリプトは WSL の `python3` で動かす。Git Bash からヒアドキュメントで
  日本語や `\n` を含む Python を流すと化けるので、ファイルに書いてから流す。
- Precision は再起動すると `vfio-pci` のモジュールが読み込まれていない(`sudo modprobe vfio-pci`)。
- 単発のプロセスの起動を繰り返さず、常駐シェルの中で作業する(vfio_nvme と同じ理由)。

## 公開

このリポジトリはまだどこにも公開していない(`.gitignore` は vfio_nvme と違い `.md` を外していない)。公開するかは利用者が決める。
**コミットは利用者が求めたときだけ行う。**
