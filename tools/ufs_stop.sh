#!/usr/bin/env bash
#
# ufs_start.sh の後始末: ufs を終え(quit、残れば kill)、ConnectX を mlx5_core へ戻し、
# ufs_start.sh が控えた IP・MTU・経路・arp_ignore・hugepages を戻す。何度呼んでもよい。
#
set -u
BDFS=(0000:b3:00.0 0000:b3:00.1)
STATE=/tmp/ufs_prev_state

if pgrep -x ufs > /dev/null; then
    timeout 5 bash -c "echo quit > /tmp/ufs_in" 2>/dev/null
    for _ in $(seq 1 10); do pgrep -x ufs > /dev/null || break; sleep 1; done
    if pgrep -x ufs > /dev/null; then echo "quit で終わらないので kill する"; sudo pkill -KILL -x ufs; sleep 1; fi
fi
[ -f /tmp/ufs_holder.pid ] && kill "$(cat /tmp/ufs_holder.pid)" 2>/dev/null
rm -f /tmp/ufs_in /tmp/ufs_holder.pid
# 落ちて戻るためにプロセスの外へ置いたボリュームと安定記憶(段階 6)。KEEP_SHM=1 なら残す
[ -z "${KEEP_SHM:-}" ] && sudo rm -f /dev/shm/ufs_vol* /dev/shm/ufs_mirror
grep -E "終了|bye" /tmp/ufs.log 2>/dev/null | tail -2

for b in "${BDFS[@]}"; do
    echo | sudo tee /sys/bus/pci/devices/$b/driver_override > /dev/null
    d=$(basename "$(readlink -f /sys/bus/pci/devices/$b/driver 2>/dev/null)")
    if [ "$d" != mlx5_core ]; then
        [ -e /sys/bus/pci/devices/$b/driver ] && echo "$b" | sudo timeout 20 tee /sys/bus/pci/devices/$b/driver/unbind > /dev/null
        echo "$b" | sudo tee /sys/bus/pci/drivers_probe > /dev/null
    fi
    echo "$b -> $(basename "$(readlink -f /sys/bus/pci/devices/$b/driver)")"
done

if [ -f "$STATE" ]; then
    for _ in $(seq 1 20); do [ -e /sys/class/net/ens1f1np1 ] && break; sleep 1; done
    sleep 2
    # **戻ったことを確かめ、当たるまで繰り返す**(netdev を作り直した直後は設定が当たらないことがあった。
    # 当たらないまま控えを消すと、次の ufs_start.sh が「IP の無い状態」を控えてしまう。2026-11-29)
    restored=0
    for _ in $(seq 1 10); do
        # NM の管理から外すのを先に(管理下のままだと DHCP が静的な IP を消す)
        while read -r kind i rest; do
            [ "$kind" = NMUNMANAGED ] && sudo nmcli device set "$i" managed no
        done < "$STATE"
        while read -r kind i rest; do
            case "$kind" in
                NOLL6)  sudo ip -6 addr flush dev "$i" scope link ;;
                HUGE=*) echo "${kind#HUGE=}" | sudo tee /proc/sys/vm/nr_hugepages > /dev/null ;;
                MTU)    [ -n "$rest" ] && sudo ip link set "$i" mtu "$rest" up ;;
                ARPIGN) [ -n "$rest" ] && sudo sysctl -q -w "net.ipv4.conf.$i.arp_ignore=$rest" ;;
                ADDR)   sudo ip addr replace "$rest" dev "$i" ;;
                ROUTE)  sudo ip route replace $rest dev "$i" ;;
            esac
        done < "$STATE"
        ok=1
        while read -r kind i rest; do
            case "$kind" in
                NMUNMANAGED) nmcli -t -f DEVICE,STATE device 2>/dev/null | grep -q "^$i:unmanaged" || ok=0 ;;
                NOLL6)  ip -6 -o addr show dev "$i" scope link 2>/dev/null | grep -q . && ok=0 ;;
                MTU)    [ -n "$rest" ] && [ "$(cat /sys/class/net/$i/mtu 2>/dev/null)" != "$rest" ] && ok=0 ;;
                ARPIGN) [ -n "$rest" ] && [ "$(sysctl -n net.ipv4.conf.$i.arp_ignore 2>/dev/null)" != "$rest" ] && ok=0 ;;
                ADDR)   ip -4 -o addr show dev "$i" | grep -q " ${rest} " || ok=0 ;;
                ROUTE)  ip -4 route show dev "$i" | grep -q "^${rest%% *} " || ok=0 ;;
            esac
        done < "$STATE"
        [ "$ok" = 1 ] && { restored=1; break; }
        sleep 1
    done
    if [ "$restored" = 1 ]; then
        rm -f "$STATE"
        echo "戻した: hugepages $(cat /proc/sys/vm/nr_hugepages)"
    else
        echo "!! 控え($STATE)のとおりに戻らない。控えは残す(手で戻すか、もう一度 ufs_stop.sh)"; cat "$STATE"
    fi
    ip -br addr | grep ens1
    ip route | grep 192.168.101
fi
pgrep -a ufs || echo "残存プロセス無し"
