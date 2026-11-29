#!/usr/bin/env bash
#
# NIC なしの ufs にコマンドを順に流す(シェルは 1 行ずつ同期で実行するので sleep は要らない)。
#   tools/ufs_run.sh [-s] [-t 秒] "コマンド 1" "コマンド 2" ...
#     -s     サニタイザのビルド(build-san/ufs。make SAN=address,undefined)
#     -t 秒  上限(既定 600。超えたら KILL)
# 全文は /tmp/ufs_run.log。表示は起動時の自己検査の後から。
#
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/build/ufs"
LIM=600
while [ $# -gt 0 ]; do
    case "$1" in
        -s) BIN="$ROOT/build-san/ufs"; shift ;;
        -t) LIM="$2"; shift 2 ;;
        *) break ;;
    esac
done
{ for c in "$@"; do echo "$c"; done; echo quit; } | UFS_CONF_DIR=/tmp/ufs_conf timeout -s KILL "$LIM" "$BIN" > /tmp/ufs_run.log 2>&1
rc=$?
sed -n '/常駐シェル/,$p' /tmp/ufs_run.log | grep -v '^> $' | grep -v '常駐シェル'
[ "$rc" = 137 ] && echo "!! ${LIM} 秒で KILL した"
exit "$rc"
