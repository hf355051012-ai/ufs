#!/usr/bin/env bash
#
# Precision で ConnectX(b3:00.0 / b3:00.1)を vfio-pci へ付け替え、ufs を FIFO で常駐させる。
# 戻すのは tools/ufs_stop.sh(mlx5_core へ戻し、控えた IP・MTU・経路・arp_ignore・hugepages を戻す)。
#
#   ssh p5820 ufs/tools/ufs_start.sh
#   ssh p5820 "ufs/tools/ufs_cmd.sh 'rpc stat' 2"
#   ssh p5820 ufs/tools/ufs_stop.sh
#
# **vfio_nvme と ConnectX を取り合わない**: vfio_nvme が動いていたら何もしない(CLAUDE.md)。
#
set -u
BDFS=(0000:b3:00.0 0000:b3:00.1)
IFS_NET=(ens1f0np0 ens1f1np1)
FIFO=/tmp/ufs_in
LOG=/tmp/ufs.log
STATE=/tmp/ufs_prev_state
BIN=${BIN:-$HOME/ufs/build/ufs}

if pgrep -x vfio_nvme > /dev/null || pgrep -f "[v]fio_nvme/build/vfio_nvme" > /dev/null; then
    echo "!! vfio_nvme が動いている。ConnectX を取り合うので始めない"; exit 1
fi
if pgrep -x ufs > /dev/null; then echo "already running: $(pgrep -x ufs | tr '\n' ' ')"; exit 0; fi
[ -x "$BIN" ] || { echo "!! $BIN が無い(make する)"; exit 1; }

# ---- 戻すために控える(mlx5_core のときだけ。控えが残っていれば上書きしない = 前の戻しが済んでいない)----
if [ -f "$STATE" ]; then
    echo "!! 前の控え $STATE が残っている(ufs_stop.sh が戻し切れていない)。上書きせずに使う"; cat "$STATE"
elif [ "$(basename "$(readlink -f /sys/bus/pci/devices/${BDFS[1]}/driver)")" = mlx5_core ]; then
    {
        echo "HUGE=$(cat /proc/sys/vm/nr_hugepages)"
        for i in "${IFS_NET[@]}"; do
            # NetworkManager の管理の外だったか(作り直した netdev を NM が拾って DHCP を始め、静的な IP を
            # 消して fe80:: を付ける。2026-11-29 に踏んだ)と、IPv6 のリンクローカルが無かったか
            nmcli -t -f DEVICE,STATE device 2>/dev/null | grep -q "^$i:unmanaged" && echo "NMUNMANAGED $i"
            ip -6 -o addr show dev "$i" scope link 2>/dev/null | grep -q . || echo "NOLL6 $i"
            echo "MTU $i $(cat /sys/class/net/$i/mtu 2>/dev/null)"
            echo "ARPIGN $i $(sysctl -n net.ipv4.conf.$i.arp_ignore 2>/dev/null)"
            ip -4 -o addr show dev "$i" | awk -v i="$i" '{print "ADDR", i, $4}'
            ip -4 route show dev "$i" | grep -v 'proto kernel' | sed "s|^|ROUTE $i |"
        done
    } > "$STATE"
    echo "控え: $STATE"; cat "$STATE"
fi

sudo modprobe vfio-pci
echo 1024 | sudo tee /proc/sys/vm/nr_hugepages > /dev/null
for b in "${BDFS[@]}"; do
    echo vfio-pci | sudo tee /sys/bus/pci/devices/$b/driver_override > /dev/null
    [ -e /sys/bus/pci/devices/$b/driver ] && echo "$b" | sudo tee /sys/bus/pci/devices/$b/driver/unbind > /dev/null
    echo "$b" | sudo tee /sys/bus/pci/drivers_probe > /dev/null
    d=$(basename "$(readlink -f /sys/bus/pci/devices/$b/driver)")
    echo "$b -> $d"
    [ "$d" = vfio-pci ] || { echo "!! vfio-pci に付かない"; exit 1; }
done

rm -f "$FIFO"; mkfifo "$FIFO"
: > "$LOG"
setsid bash -c "sleep infinity > $FIFO" < /dev/null > /dev/null 2>&1 &
echo $! > /tmp/ufs_holder.pid
# 設定の置き場(osal_conf)は /tmp に置く(root で ~/ufs/ufs_conf を作ると同期の --delete が消せない)
setsid sudo env UFS_CONF_DIR=/tmp/ufs_conf_root "$BIN" "${BDFS[@]}" < "$FIFO" >> "$LOG" 2>&1 &
for _ in $(seq 1 60); do grep -q "常駐シェル" "$LOG" && break; sleep 1; done
grep -E "selftest\] .*(合格|不合格)|self-tests|mlx5_hca_bringup|RPC:|rpc: |常駐シェル|!!" "$LOG" | head -20
