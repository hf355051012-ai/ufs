#!/usr/bin/env bash
#
# Windows 側(作業の正)-> ビルド・試験の機械への一方向同期。
# 同期先で直接編集すると次回の同期で --delete により失われる。
#
# WSL から実行する:
#   wsl -e bash -lc "/mnt/c/Users/<ユーザ名>/Documents/ufs/tools/sync_to_remote.sh"
#
# 環境変数で上書きできる:
#   REMOTE      ssh 先             (既定: p5820 = Precision)
#   REMOTE_DIR  同期先ディレクトリ (既定: ~/ufs)
#
set -euo pipefail

REMOTE="${REMOTE:-p5820}"
REMOTE_DIR="${REMOTE_DIR:-ufs}"

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "sync: ${SRC}/ -> ${REMOTE}:~/${REMOTE_DIR}/"

ssh "$REMOTE" "mkdir -p ~/${REMOTE_DIR}"

rsync -a --delete \
      --exclude '.git/' \
      --exclude '.claude/' \
      --exclude 'build/' \
      --exclude 'build-san/' \
      --exclude 'build-analyze/' \
      --exclude 'ufs_conf/' \
      --exclude '*.swp' \
      --exclude '*.o' \
      --exclude '*.d' \
      "${SRC}/" "${REMOTE}:~/${REMOTE_DIR}/"

echo "sync: done"
