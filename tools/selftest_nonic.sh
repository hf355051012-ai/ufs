#!/usr/bin/env bash
#
# NIC を使わない試験をまとめて回す(段階 0〜2 の確かめ方、PLAN.md 7 章)。ビルド・試験の機械(Precision)で動かす:
#   ssh p5820 ufs/tools/selftest_nonic.sh
#
#   1. make(警告が出たら表示する)
#   2. make freestanding(tools/fs_freestanding_check.sh、陰性対照つき)
#   3. ./build/ufs を NIC なしで起動し、起動時の自己検査(crc / crypto / TLS / klib + osal / rpc)、
#      `blkemul selftest`(注入の陽性 / 陰性の対)を REPEAT 回(既定 2)、
#      FS の短い試験(fsmodel / fscrash / fstorn / fsconc / fsdir / fssb / fsacl / fssnap / fsbusy)と範囲ロックの模型(locktest)。FS=0 で FS の試験を飛ばす
#
# シェルは 1 行ずつ同期で実行するので、コマンドは並べて流すだけでよい(sleep は要らない)。
# ConnectX には触らない(vfio_nvme と取り合わない)。終了コード 0 = 全部合格。
#
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPEAT="${REPEAT:-2}"
FS="${FS:-1}"
cd "$ROOT"

rc=0
echo "== make"
if ! make -j"$(nproc)" 2>&1 | tee /tmp/ufs_make.log | grep -E 'error|warning'; then :; fi
if [ "${PIPESTATUS[0]}" != 0 ] || [ ! -x build/ufs ]; then echo "make: 失敗"; exit 1; fi
grep -qE 'warning|error' /tmp/ufs_make.log && { echo "make: 警告あり"; rc=1; }

echo "== freestanding"
tools/fs_freestanding_check.sh || rc=1

echo "== ufs(NIC なし)"
LOG=/tmp/ufs_selftest.log
# 写しの領域とボリュームの置き場(常駐の ufs の /dev/shm と取り合わない。段階 6)
SHM=/tmp/ufs_selftest_shm; rm -rf "$SHM"; mkdir -p "$SHM"
{
    for _ in $(seq "$REPEAT"); do echo "blkemul selftest"; done
    if [ "$FS" = 1 ]; then
        echo "fsmodel 1 1000 100"
        echo "fscrash 1 150 1"
        echo "fstorn 1 200"
        echo "fsconc 1 32 5"
        echo "fsdir 1 100"
        echo "fssb 1 100"
        echo "fsacl"
        echo "fssnap 1 500 5"
        echo "fsbusy"
        echo "locktest 1 20000"
        echo "locktest 2 20000"
        echo "fsorder 1 3 100 300"
        echo "fs unordered on"
        echo "fsorder 1 2 100 300"
        echo "fs unordered off"
        echo "fssnap 1 200 5 nofreeze"
        echo "fssnap 1 200 5 nostop"
        echo "fsbusy nowake"
    fi
    echo quit
} | UFS_CONF_DIR=/tmp/ufs_conf UFS_SHM_DIR="$SHM" timeout -s KILL 600 ./build/ufs >"$LOG" 2>&1
urc=$?
# 陰性対照(fs unordered on の後)は落ちるのが正しいので、NG の検査はその前までの部分で行う
POS=/tmp/ufs_selftest_pos.log
sed '/fs: unordered 1/,$d' "$LOG" > "$POS"
grep -E '^  NG|PASSED|FAILURES|\] 合格|不合格|\(参考\)|fsstat|終了' "$POS"
grep -E '^\[fsorder\]|^\[fssnap\] 像|^\[fsbusy\] 断られた' "$LOG"
[ "$urc" = 0 ] || { echo "ufs: 終了コード $urc"; rc=1; }
grep -q 'self-tests PASSED' "$LOG" || rc=1
[ "$(grep -c '\[blkemul selftest\] 合格' "$LOG")" = "$REPEAT" ] || rc=1
grep -q '^  NG ' "$POS" && rc=1
if [ "$FS" = 1 ]; then
    for t in fsmodel fscrash fstorn fsconc fsdir fssb fsacl fssnap fsbusy locktest; do
        grep -q "\[$t\] 合格" "$POS" || { echo "$t: 合格の行が無い"; rc=1; }
    done
    grep -q '^\[fsorder\] .* -- 合格' "$LOG" || { echo "fsorder(陽性): 合格の行が無い"; rc=1; }
    grep -q '^\[fsorder\] .* -- 陰性対照どおり' "$LOG" || { echo "fsorder(陰性): 陰性対照どおりの行が無い"; rc=1; }
    # スナップショット(段階 7): freeze しない / 止めない、の 2 つとも、きれいでない像が出ること
    [ "$(grep -c '^\[fssnap\] .* -- 陰性対照どおり' "$LOG")" = 2 ] || { echo "fssnap(陰性 2 つ): 陰性対照どおりの行が 2 つ無い"; rc=1; }
    # ブロック側に断られた待ちを起こさないと、スナップショットの READ が止まること
    grep -q '^\[fsbusy\] .* -- 陰性対照どおり' "$LOG" || { echo "fsbusy(陰性): 陰性対照どおりの行が無い"; rc=1; }
fi

if [ "$rc" = 0 ]; then echo "== 全部合格"; else echo "== 不合格あり(全文は $LOG)"; fi
exit "$rc"
