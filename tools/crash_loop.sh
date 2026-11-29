#!/usr/bin/env bash
#
# 落ちて戻るを繰り返す(段階 6、PLAN.md 7 章の確かめ)。WSL で動かす:
#   tools/crash_loop.sh <回数> [ラベル]
#
# 前提: ufs が常駐(ufs_start.sh、nfs start / allow / squash off 済み)、OptiPlex に 192.168.101.21 があり、
#       v4.1 を /mnt/u4、v3(lock あり)を /mnt/ufs に mount してある。
# 始めに: 客で 64 MiB のデータを書いて md5 を控え、2 つのロックを持たせ(v4.1 で t/a、v3 で t/b)、fio を 2 本流す
#         (v3 と v4.1、O_DIRECT の randwrite に verify_backlog。verify の誤りで止まる)。
# 追記係も 2 本(v3 と v4.1、答えを返した追記を控える)。
# 1 回ごとに: 戻ってから 1〜40 秒の乱数の後に kill -9 → ufs_crash.sh(再生 → fsck → mount)→ grace の後に
#         fsck の誤り 0・データの md5・fio が生きていて誤りが無い・追記係の答えた記録が全部ある・
#         2 つのロックを別の客から TEST すると DENIED、を見る。
# 環境: GRACE(既定 90)、MIB(2048)、PRE / POST(ufs_crash.sh へ)、NOLOCK=1(ロックを見ない)
set -u
N=${1:-10}
LABEL=${2:-crash}
GRACE=${GRACE:-90}
MIB=${MIB:-2048}
SRV=p5820
CL=rpi5-rdma-target
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/../build/$LABEL.log
mkdir -p "$(dirname "$OUT")"
: > "$OUT"
log() { echo "$*" | tee -a "$OUT"; }

scp -q "$HERE/crash_hold.py" "$HERE/nlm_probe.py" "$HERE/nfs3_probe.py" "$CL:/tmp/" || exit 1
scp -q "$HERE/ufs_crash.sh" "$SRV:ufs/tools/" || exit 1
ssh "$CL" 'set -e
sudo mkdir -p /mnt/u4/t; sudo chmod 777 /mnt/u4/t
# 止める相手は pid のファイルで持つ(pkill -f は、この文字列を持つ受け側の bash 自身にも当たる)
[ -f /tmp/crash_pids ] && kill $(cat /tmp/crash_pids) 2>/dev/null || true; rm -f /tmp/crash_pids /tmp/crash_app_pids
sudo pkill -x fio || true; sleep 1
dd if=/dev/urandom of=/mnt/u4/t/data bs=1M count=64 status=none conv=fsync
md5sum /mnt/u4/t/data > /tmp/data.md5
rm -f /mnt/u4/t/fio3 /mnt/u4/t/fio4 /tmp/fio3.out /tmp/fio4.out
setsid python3 /tmp/crash_hold.py hold /mnt/u4/t/a > /tmp/hold4.log 2>&1 < /dev/null & echo $! >> /tmp/crash_pids
setsid python3 /tmp/crash_hold.py hold /mnt/ufs/t/b > /tmp/hold3.log 2>&1 < /dev/null & echo $! >> /tmp/crash_pids
for v in 3 4; do
  d=/mnt/ufs; [ $v = 4 ] && d=/mnt/u4
  setsid fio --name=c$v --filename=$d/t/fio$v --size=128M --bs=16k --rw=randwrite --direct=1 --ioengine=psync \
     --verify=crc32c --verify_backlog=64 --verify_fatal=1 --time_based --runtime=86400 --output=/tmp/fio$v.out > /dev/null 2>&1 < /dev/null &
  # 追記係: 答えを返した追記(割り当て・大きさ・作る・消すの確定が要る)が残るか
  rm -rf $d/t/ap$v; mkdir -p $d/t/ap$v; rm -f /tmp/app$v.state
  setsid python3 /tmp/crash_hold.py append $d/t/ap$v /tmp/app$v.state > /tmp/app$v.log 2>&1 < /dev/null & echo $! >> /tmp/crash_pids; echo $! >> /tmp/crash_app_pids
done
sleep 3; cat /tmp/hold4.log /tmp/hold3.log; pgrep -c -x fio; cat /tmp/app3.state /tmp/app4.state'
log "== $LABEL: $N 回(grace $GRACE 秒)$(date '+%F %T')"
bad=0
for i in $(seq 1 "$N"); do
    w=$((RANDOM % 40 + 1))
    sleep "$w"
    r=$(ssh "$SRV" "GRACE=$GRACE FSCK=1 PRE='${PRE:-}' POST='${POST:-}' ufs/tools/ufs_crash.sh $MIB" 2>&1)
    fs=$(echo "$r" | grep -o 'fsck vol 1: [^(]*(誤り [0-9]*' | grep -o '誤り [0-9]*$')
    back=$(echo "$r" | grep -o '戻った [0-9.]* 秒')
    # grace の間は NLM の TEST が断られる(GRACE_PERIOD)ので、grace の後に、両方 DENIED になるまで最大 15 秒見る
    sleep "$GRACE"
    for _ in $(seq 1 8); do
        c=$(ssh "$CL" "md5sum -c --quiet /tmp/data.md5 >/dev/null 2>&1 && echo md5ok || echo md5NG
pgrep -c -x fio
grep -h -i -E 'verify|error|bad' /tmp/fio3.out /tmp/fio4.out | head -3
grep -c held /tmp/hold4.log /tmp/hold3.log | tr '\n' ' '; grep -h -i -E 'error|lost' /tmp/hold4.log /tmp/hold3.log | head -2
kill -STOP \$(cat /tmp/crash_app_pids); python3 /tmp/crash_hold.py verify /mnt/ufs/t/ap3 /tmp/app3.state; python3 /tmp/crash_hold.py verify /mnt/u4/t/ap4 /tmp/app4.state; kill -CONT \$(cat /tmp/crash_app_pids)
grep -h -v '^\$' /tmp/app3.log /tmp/app4.log | head -2
[ -n \"${NOLOCK:-}\" ] || { sudo python3 -I /tmp/crash_hold.py test 192.168.101.11 /ufs t a; sudo python3 -I /tmp/crash_hold.py test 192.168.101.11 /ufs t b; }" 2>&1 | tr '\n' ' ')
        [ -n "${NOLOCK:-}" ] && break
        [ "$(echo "$c" | grep -o 'DENIED' | wc -l)" = 2 ] && break
        sleep 2
    done
    rt=$(ssh "$SRV" "grep -o '取り戻し終えた(起動の処理から [0-9]* ms)' /tmp/ufs.log | tail -1 | grep -o '[0-9]* ms'")
    ok=1
    [ "$fs" = "誤り 0" ] || ok=0
    [ -n "$back" ] || ok=0
    echo "$c" | grep -q md5ok || ok=0
    echo "$c" | grep -q -E 'md5ok 4 ' || ok=0                # fio が 2 本とも生きている(親と子で 4)
    echo "$c" | grep -q -i -E 'verify|error|bad|lost|short|unlink|Traceback' && ok=0
    [ "$(echo "$c" | grep -o 'append ([0-9 ,]*) ok' | wc -l)" = 2 ] || ok=0   # 追記係 2 本とも欠けが無い
    if [ -z "${NOLOCK:-}" ]; then [ "$(echo "$c" | grep -o 'DENIED' | wc -l)" = 2 ] || ok=0; fi
    [ $ok = 1 ] || bad=$((bad + 1))
    log "$i/$N 待ち ${w}s: ${back:-戻れない} fsck ${fs:-?} v4 の取り戻し ${rt:-?} | $c | $([ $ok = 1 ] && echo OK || echo NG)"
    if [ $ok = 0 ] && ! echo "$r" | grep -q '戻った'; then log "$r"; break; fi
done
log "== 結果: $N 回中 NG $bad"
ssh "$CL" 'sudo pkill -x fio; [ -f /tmp/crash_pids ] && kill $(cat /tmp/crash_pids) 2>/dev/null; rm -f /tmp/crash_pids; sleep 1
tail -n 5 /tmp/fio3.out /tmp/fio4.out' | tee -a "$OUT"
