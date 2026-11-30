#!/usr/bin/env bash
#
# スナップショットを客から確かめる(段階 7、PLAN.md 7 章)。WSL で動かす:
#   tools/snap_test.sh <回数> [ラベル]
#
# 前提: ufs が常駐(ufs_start.sh、nfs start fresh / allow / squash off 済み)、OptiPlex に 192.168.101.21 があり、
#       v3 を /mnt/ufs、v4.1 を /mnt/u4 に mount してある。
# 始めに: 64 MiB のデータを書いて md5 を控え、fio を 2 本(v3 / v4.1 の O_DIRECT randwrite、verify つき)と追記係 2 本を流す。
# 1 回ごとに(負荷を流したまま):
#   1. 追記係の「答えた記録」を控えてから、`nfs snap take s<i>`(freeze → ブロック側のスナップショット → thaw → 読み出し専用で mount)
#   2. 客から: 根の ls に .snapshot が出ない(名前で引くときだけ)、.snapshot に s<i> がある、
#      v3 と v4.1 の両方で s<i>/t/data の md5 が取る前の値、取る前に答えた追記が全部ある、s<i> の中に書くと読み出し専用で断られる
#   3. サーバで: スナップショットのボリュームの fsck が誤り 0・SB clean・再生の要る txn 0
#   4. 本体の data の先頭 1 MiB を書き換え(本体は変わり、前の像は変わらない)、客の下の mount を外して `nfs snap del`
# 最後に陰性対照: `nfs snap take n<k> nofreeze`(freeze せずに取る)を 5 回。再生の要る像を読み出し専用では mount できない
set -u
N=${1:-10}
LABEL=${2:-snap}
SRV=p5820
CL=rpi5-rdma-target
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/../build/$LABEL.log
: > "$OUT"
log() { echo "$*" | tee -a "$OUT"; }
cmd() { ssh "$SRV" "ufs/tools/ufs_cmd.sh '$1' ${2:-3}"; }

scp -q "$HERE/crash_hold.py" "$CL:/tmp/" || exit 1
ssh "$CL" 'set -e
[ -f /tmp/crash_pids ] && kill $(cat /tmp/crash_pids) 2>/dev/null || true; rm -f /tmp/crash_pids /tmp/crash_app_pids
sudo pkill -x fio || true; sleep 1
sudo mkdir -p /mnt/u4/t; sudo chmod 777 /mnt/u4/t
dd if=/dev/urandom of=/mnt/u4/t/data bs=1M count=64 status=none conv=fsync
md5sum < /mnt/u4/t/data | cut -d" " -f1 > /tmp/data.cur
for v in 3 4; do
  d=/mnt/ufs; [ $v = 4 ] && d=/mnt/u4
  rm -f $d/t/fio$v /tmp/fio$v.out
  setsid fio --name=c$v --filename=$d/t/fio$v --size=128M --bs=16k --rw=randwrite --direct=1 --ioengine=psync \
     --verify=crc32c --verify_backlog=64 --verify_fatal=1 --time_based --runtime=86400 --output=/tmp/fio$v.out > /dev/null 2>&1 < /dev/null &
  rm -rf $d/t/ap$v; mkdir -p $d/t/ap$v; rm -f /tmp/app$v.state
  setsid python3 /tmp/crash_hold.py append $d/t/ap$v /tmp/app$v.state > /tmp/app$v.log 2>&1 < /dev/null & echo $! >> /tmp/crash_pids; echo $! >> /tmp/crash_app_pids
done
sleep 3; pgrep -c -x fio; cat /tmp/app3.state /tmp/app4.state'
log "== $LABEL: $N 回 $(date '+%F %T')"
bad=0
for i in $(seq 1 "$N"); do
    s=s$i
    sleep $((RANDOM % 5 + 1))
    # 取る前に答えた追記を控える(この後に答えたものは像に入っていてもいなくてもよい)
    ssh "$CL" 'cp /tmp/app3.state /tmp/app3.snap; cp /tmp/app4.state /tmp/app4.snap; cp /tmp/data.cur /tmp/data.snap'
    t=$(cmd "nfs snap take $s" 4 | grep -o 'snap take .*')
    vol=$(cmd "nfs snap list" 1 | grep "snap $s(" | grep -o 'ボリューム [0-9]*' | grep -o '[0-9]*')
    fk=$(cmd "fs fsck ${vol:-99}" 3 | grep -o "fsck vol ${vol:-99}: .*")
    c=$(ssh "$CL" "s=$s
ls -a /mnt/ufs | grep -c '^\.snapshot\$' | sed 's/^/hidden_v3=/'
ls -a /mnt/u4 | grep -c '^\.snapshot\$' | sed 's/^/hidden_v4=/'
ls /mnt/ufs/.snapshot/ | tr '\n' ',' | sed 's/^/list=/'; echo
want=\$(cat /tmp/data.snap)
for m in /mnt/ufs /mnt/u4; do h=\$(md5sum < \$m/.snapshot/\$s/t/data | cut -d' ' -f1); [ \"\$h\" = \"\$want\" ] && echo \"md5ok \$m\" || echo \"md5NG \$m \$h\"; done
python3 /tmp/crash_hold.py verify /mnt/ufs/.snapshot/\$s/t/ap3 /tmp/app3.snap
python3 /tmp/crash_hold.py verify /mnt/u4/.snapshot/\$s/t/ap4 /tmp/app4.snap
touch /mnt/ufs/.snapshot/\$s/t/x 2>&1 | grep -o 'Read-only file system' | sed 's/^/v3 /'
touch /mnt/u4/.snapshot/\$s/t/x 2>&1 | grep -o 'Read-only file system' | sed 's/^/v4 /'
grep ' /mnt/u4/.snapshot/\$s \| /mnt/ufs/.snapshot/\$s ' /proc/mounts | awk '{print \"submount \" \$2 \" \" \$3}'
pgrep -c -x fio | sed 's/^/fio=/'
grep -h -i -E 'verify|error|bad' /tmp/fio3.out /tmp/fio4.out | head -3
grep -h -v '^\$' /tmp/app3.log /tmp/app4.log | head -2
# 本体を変える(前の像は変わらない)
dd if=/dev/urandom of=/mnt/u4/t/data bs=1M count=1 conv=notrunc,fsync status=none
md5sum < /mnt/u4/t/data | cut -d' ' -f1 > /tmp/data.cur
for m in /mnt/ufs /mnt/u4; do sudo umount \$m/.snapshot/\$s 2>/dev/null; done; true" 2>&1 | tr '\n' ' ')
    d=$(cmd "nfs snap del $s" 2 | grep -o 'snap del .*')
    ok=1
    echo "$t" | grep -q 'mount -> 0' || ok=0
    echo "$fk" | grep -q '誤り無し(誤り 0.*SB clean、再生の要る txn 0' || ok=0
    echo "$c" | grep -q 'hidden_v3=0 hidden_v4=0' || ok=0
    echo "$c" | grep -q "list=.*$s," || ok=0
    [ "$(echo "$c" | grep -o 'md5ok' | wc -l)" = 2 ] || ok=0
    [ "$(echo "$c" | grep -o 'append ([0-9 ,]*) ok' | wc -l)" = 2 ] || ok=0
    [ "$(echo "$c" | grep -o 'Read-only file system' | wc -l)" = 2 ] || ok=0
    echo "$c" | grep -q 'fio=4' || ok=0
    echo "$c" | grep -q -i -E 'md5NG|verify|error|bad|lost|short|Traceback' && ok=0
    [ $ok = 1 ] || bad=$((bad + 1))
    log "$i/$N $t | $fk | $c | $d | $([ $ok = 1 ] && echo OK || echo NG)"
done
log "== 結果: $N 回中 NG $bad"
# 陰性対照: freeze せずに取る(負荷の下では、たいてい再生の要る像になり、読み出し専用で mount できない)
neg=0
for k in 1 2 3 4 5; do
    sleep 1
    t=$(cmd "nfs snap take n$k nofreeze" 4 | grep -E -o 'snap take .*|再生の要る txn [0-9]*' | tr '\n' ' ')
    echo "$t" | grep -q 'mount -> 0' || neg=$((neg + 1))
    echo "$t" | grep -q 'mount -> 0' && cmd "nfs snap del n$k" 2 > /dev/null
    log "陰性 $k: $t"
done
log "== 陰性対照: freeze せずに取った 5 個のうち $neg 個が読み出し専用で mount できない(再生が要る)"
ssh "$CL" 'sudo pkill -x fio; [ -f /tmp/crash_pids ] && kill $(cat /tmp/crash_pids) 2>/dev/null; rm -f /tmp/crash_pids; sleep 1
grep -h "err=" /tmp/fio3.out /tmp/fio4.out' | tee -a "$OUT"
