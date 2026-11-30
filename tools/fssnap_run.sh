#!/usr/bin/env bash
#
# FS のスナップショットの整合の試験(段階 7)を NIC なしで回す。ビルド・試験の機械(Precision)で動かす:
#   ssh p5820 "ufs/tools/fssnap_run.sh '<コマンド>' ['<コマンド>' ...]"
#   例: ufs/tools/fssnap_run.sh 'fssnap 1 400 10' 'fssnap 1 400 10 nofreeze' 'fssnap 1 400 10 nostop'
#
# ConnectX には触らない。常駐の ufs の /dev/shm とは取り合わない(UFS_SHM_DIR を別に置く)。
set -u
cd "$(dirname "$0")/.."
SHM=/tmp/ufs_fssnap_shm; rm -rf "$SHM"; mkdir -p "$SHM"
{ for c in "$@"; do echo "$c"; done; echo quit; } |
    UFS_CONF_DIR=/tmp/ufs_conf UFS_SHM_DIR="$SHM" timeout -s KILL 900 ./build/ufs 2>&1 |
    grep -E '^\[fs|^  |^fs:' | grep -v '^\[fs\] mount'
rm -rf "$SHM"
