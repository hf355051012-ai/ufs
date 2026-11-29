#!/usr/bin/env bash
#
# 落ちて戻る(段階 6、PLAN.md 6.2): 常駐の ufs(ufs_start.sh)を kill -9 し、ConnectX は vfio-pci のまま、同じ FIFO で
# 起動し直して前のボリューム(/dev/shm/ufs_vol1)と安定記憶(/dev/shm/ufs_mirror)から戻す。
#
#   ssh p5820 "ufs/tools/ufs_crash.sh [MiB]"
#   GRACE=<秒>  NFSv4 / NLM の grace(既定 90)
#   NOKILL=1    落とさない(`blkemul crash` などで既に落ちている)
#   PRE='cmd1;cmd2'  起動の後、nfs start の前に送るコマンド
#   POST='cmd1;cmd2' nfs start の後に送るコマンド
#   FSCK=1      mount の前に、ジャーナルを再生してから fsck する(mount → umount → fsck → mount)
#   FRESH=1     mkfs し直す(安定記憶の記録も捨てる。客は mount し直す)
#
# 出力の最後の行: 「戻った <秒>」(kill から /ufs をエクスポートし直すまで)か「!! ...」
set -u
BDFS=(0000:b3:00.0 0000:b3:00.1)
FIFO=/tmp/ufs_in
LOG=/tmp/ufs.log
BIN=${BIN:-$HOME/ufs/build/ufs}
MIB=${1:-2048}
GRACE=${GRACE:-90}

[ -p "$FIFO" ] || { echo "!! $FIFO が無い(ufs_start.sh を先に)"; exit 1; }
for b in "${BDFS[@]}"; do
    [ "$(basename "$(readlink -f /sys/bus/pci/devices/$b/driver)")" = vfio-pci ] || { echo "!! $b が vfio-pci でない"; exit 1; }
done
t0=$(date +%s.%N)
if [ -z "${NOKILL:-}" ]; then sudo pkill -KILL -x ufs; fi
for _ in $(seq 1 100); do pgrep -x ufs > /dev/null || break; sleep 0.1; done
pgrep -x ufs > /dev/null && { echo "!! 古い ufs が消えない"; exit 1; }

BEFORE=$(wc -l < "$LOG")
# RPC の口は mount とエクスポートの設定の後に開ける(UFS_NORPC=1 → rpc start)。knfsd も準備が済むまで待ち受けない
setsid sudo env UFS_CONF_DIR=/tmp/ufs_conf_root UFS_NORPC=1 "$BIN" "${BDFS[@]}" < "$FIFO" >> "$LOG" 2>&1 &
wait_for() {   # wait_for <正規表現> <0.1 秒の回数>
    for _ in $(seq 1 "$2"); do tail -n +$((BEFORE + 1)) "$LOG" | grep -qE "$1" && return 0; sleep 0.1; done
    return 1
}
send() { timeout 5 bash -c "echo '$1' > $FIFO" || { echo "!! FIFO への書き込みがタイムアウト"; exit 1; }; }
wait_for "常駐シェル" 900 || { echo "!! 起動し直せない"; tail -n +$((BEFORE + 1)) "$LOG" | tail -20; exit 1; }
send "nfs4 grace $GRACE"
send "nlm grace $GRACE"
IFS=';' read -ra pre <<< "${PRE:-}"
for c in "${pre[@]}"; do [ -n "$c" ] && send "$c"; done
if [ -n "${FSCK:-}" ]; then
    # 再生してから見る: 1 度 mount して umount し、fsck してからもう 1 度 mount する。
    send "nfs start $MIB noboot"
    wait_for "nfs: noboot|nfs: mount -> -" 600 || { echo "!! mount が終わらない"; exit 1; }
    send "nfs stop"
    wait_for "nfs: unmount -> " 300 || { echo "!! unmount が終わらない"; exit 1; }
    BEFORE2=$(wc -l < "$LOG")
    send "fs fsck 1"
    for _ in $(seq 1 600); do tail -n +$((BEFORE2 + 1)) "$LOG" | grep -q "fsck vol 1:" && break; sleep 0.1; done
    tail -n +$((BEFORE2 + 1)) "$LOG" | grep -E "fsck vol 1:" | tail -1
    BEFORE=$(wc -l < "$LOG")
fi
# mount とエクスポート → 接続元と squash → 起動の処理(安定記憶を読んで grace)→ RPC の口を開ける(→ SM_NOTIFY)
send "nfs start $MIB${FRESH:+ fresh} noboot"
wait_for "nfs: noboot|nfs: mount -> -" 600 || { echo "!! nfs start が終わらない"; tail -n +$((BEFORE + 1)) "$LOG" | tail -20; exit 1; }
tail -n +$((BEFORE + 1)) "$LOG" | grep -qE "nfs: mount -> -" && { echo "!! mount に失敗"; tail -n +$((BEFORE + 1)) "$LOG" | tail -20; exit 1; }
send "nfs allow 192.168.101.21/32"
send "nfs squash off"
IFS=';' read -ra post <<< "${POST:-}"
for c in "${post[@]}"; do [ -n "$c" ] && send "$c"; done
# grace に入ってから口を開ける(先に開けると、grace の前に繋ぎ直した客の取り戻しが NO_GRACE で断られる)。
# SM_NOTIFY は印だけ立て、口を開けた後に NLM のジョブが送る
send "nfs boot"
wait_for "nfs: boot 済み" 100 || { echo "!! nfs boot が終わらない"; exit 1; }
send "rpc start"
wait_for "\\[main\\] RPC: " 100 || { echo "!! rpc start が終わらない"; exit 1; }
sleep 0.3
tail -n +$((BEFORE + 1)) "$LOG" | grep -E "stable:|nfs4: 起動|nlm: 起動|ボリューム|replay|再生|!!" | head -12
echo "戻った $(echo "$(date +%s.%N) - $t0" | bc | cut -c1-5) 秒"
