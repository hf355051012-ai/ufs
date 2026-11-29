#!/usr/bin/env python3
"""
自作の RPC サーバの「閉じる経路」を客(OptiPlex)から揺さぶる(tcp_close_begin() の確かめ)。
サーバ側の数(`rpc` の「TCP の待たない close」と step の最大)は ufs_cmd.sh で別に見る。

    python3 tools/rpc_close_probe.py <host> fin2 [秒]     サーバに能動で閉じさせ(長すぎる記録の頭)、こちらは
                                                          FIN を返さずに握ったまま [秒] 待つ(FIN_WAIT_2 の時間切れ)
    python3 tools/rpc_close_probe.py <host> active [回数]  能動で閉じさせる(すぐ閉じ返す)を繰り返す
    python3 tools/rpc_close_probe.py <host> passive [回数] NULL を 1 つ呼んでこちらから閉じる(受動)を繰り返す
    python3 tools/rpc_close_probe.py <host> load [秒]      その間 NULL を 1 本で流し続け、往復の最大を出す

相手が FIN に応えない場合は、客の側でサーバからの FIN を落として作る(iptables。PLAN.md 段階 1 の記録)。
"""
import socket
import struct
import sys
import time

LAST = 0x80000000


def u32(*v):
    return b"".join(struct.pack(">I", x & 0xFFFFFFFF) for x in v)


def null_call(xid):
    return u32(LAST | 40, xid, 0, 2, 100000, 2, 0, 0, 0, 0, 0)


def recv_n(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            return None
        b += d
    return b


def main():
    h, mode = sys.argv[1], sys.argv[2]
    arg = float(sys.argv[3]) if len(sys.argv) > 3 else None
    if mode == "fin2":
        s = socket.create_connection((h, 111), timeout=5)
        s.sendall(u32(LAST | 0x7FFFFFF0))
        s.settimeout(3)
        try:
            eof = s.recv(10) == b""
        except socket.timeout:
            eof = False
        print(f"fin2: サーバの FIN を受けた {eof}。FIN を返さずに {arg or 4} 秒握る")
        time.sleep(arg or 4)
        s.close()
    elif mode in ("active", "passive"):
        n = int(arg or 50)
        ok = 0
        for i in range(n):
            s = socket.create_connection((h, 111), timeout=5)
            if mode == "active":
                s.sendall(u32(LAST | 0x7FFFFFF0))
                try:
                    ok += s.recv(10) == b""
                except socket.timeout:
                    pass
            else:
                s.sendall(null_call(i + 1))
                r = recv_n(s, 28)
                ok += r is not None and struct.unpack(">I", r[4:8])[0] == i + 1
            s.close()
        print(f"{mode}: {n} 回、期待どおり {ok}")
    elif mode == "load":
        s = socket.create_connection((h, 111), timeout=5)
        t_end = time.time() + (arg or 5)
        n = worst = 0
        bad = 0
        while time.time() < t_end:
            t0 = time.perf_counter()
            s.sendall(null_call(n + 1))
            r = recv_n(s, 28)
            dt = time.perf_counter() - t0
            if r is None or struct.unpack(">I", r[4:8])[0] != n + 1:
                bad += 1
            worst = max(worst, dt)
            n += 1
        s.close()
        print(f"load: NULL {n} 回、NG {bad}、往復の最大 {worst * 1e3:.2f} ms")
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
