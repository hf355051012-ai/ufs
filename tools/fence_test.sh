#!/usr/bin/env bash
#
# 安定記憶の確定(ダミーリード)の位置の確かめ(段階 6、PLAN.md 7 章の陰性対照 (2))。WSL で動かす:
#   tools/fence_test.sh [late の秒]      late を付けなければ陽性(応答の前に確定)、付ければ陰性(その秒数だけ確定を遅らせる)
#
# 1. 客の mount を外し、ufs を fresh で起動し直す(安定記憶の記録が空。陰性なら `stable late <秒>`)
# 2. 客が v4.1 と v3 で mount し、ロックを取る(v4.1 の client の記録と NSM の客が新しく書かれる)
# 3. すぐに kill -9 して起動し直す(遅らせた確定がまだなら、記録は消える)
# 4. grace の後、別の客として TEST: 陽性は 2 つとも DENIED(取り戻せた)、陰性は GRANTED(記録が欠けて取り戻せない)
set -u
LATE=${1:-0}
GRACE=${GRACE:-60}
SRV=p5820
CL=rpi5-rdma-target
HERE=$(cd "$(dirname "$0")" && pwd)
scp -q "$HERE/crash_hold.py" "$HERE/nlm_probe.py" "$HERE/nfs3_probe.py" "$CL:/tmp/" || exit 1
scp -q "$HERE/ufs_crash.sh" "$SRV:ufs/tools/" || exit 1

ssh "$CL" '[ -f /tmp/crash_pids ] && kill $(cat /tmp/crash_pids) 2>/dev/null; sudo pkill -x fio; rm -f /tmp/crash_pids /tmp/crash_app_pids
sleep 1; for m in /mnt/u4 /mnt/ufs; do mountpoint -q $m && sudo umount -f -l $m; done; true'
# fresh の起動の処理(記録を消す)は確定させてから遅らせる(先に遅らせると消したことも確定せず、前の記録が残る)
ssh "$SRV" "GRACE=$GRACE FRESH=1 ufs/tools/ufs_crash.sh 2048" | tail -3
ssh "$SRV" "ufs/tools/ufs_cmd.sh 'stable late $LATE' 1 | grep stable:"
ssh "$CL" 'set -e
sudo mount -t nfs -o vers=4.1 192.168.101.11:/ufs /mnt/u4
sudo mount -t nfs -o vers=3 192.168.101.11:/ufs /mnt/ufs
sudo mkdir -p /mnt/u4/t; sudo chmod 777 /mnt/u4/t; touch /mnt/u4/t/a /mnt/u4/t/b
setsid python3 /tmp/crash_hold.py hold /mnt/u4/t/a > /tmp/hold4.log 2>&1 < /dev/null & echo $! >> /tmp/crash_pids
setsid python3 /tmp/crash_hold.py hold /mnt/ufs/t/b > /tmp/hold3.log 2>&1 < /dev/null & echo $! >> /tmp/crash_pids
sleep 2; cat /tmp/hold4.log /tmp/hold3.log'
ssh "$SRV" 'ufs/tools/ufs_cmd.sh stable 1 | grep "stable:"'
ssh "$SRV" "GRACE=$GRACE FSCK=1 ufs/tools/ufs_crash.sh 2048" | grep -E "nfs4: 起動|nlm: 起動|戻った"
sleep "$GRACE"
for _ in $(seq 1 8); do
    c=$(ssh "$CL" 'sudo python3 -I /tmp/crash_hold.py test 192.168.101.11 /ufs t a; sudo python3 -I /tmp/crash_hold.py test 192.168.101.11 /ufs t b' | tr '\n' ' ')
    [ "$(echo "$c" | grep -o DENIED | wc -l)" = 2 ] && break
    sleep 2
done
echo "late $LATE: $c"
ssh "$CL" 'sudo dmesg | grep -v apparmor | tail -2'
