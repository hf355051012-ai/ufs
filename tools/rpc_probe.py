#!/usr/bin/env python3
"""
ONC RPC の外からの検査(PLAN.md 7 章の段階 1)。客の機械(OptiPlex)から自作のサーバへ、正しい呼び出しと
壊した記録を送り、応答(や接続の閉じ方)の形を確かめる。陽性 / 陰性の対で並べる。

    python3 tools/rpc_probe.py 192.168.101.11            # 自作
    python3 tools/rpc_probe.py 127.0.0.1 --knfsd         # 比べる: OptiPlex 自身の knfsd(共通の項目だけ)

比べる相手は knfsd(カーネルの sunrpc)にする。Linux の rpcbind(libtirpc)は、rpcvers の違い・REPLY・
複数の断片・長さ 0 の断片のどれでも接続を閉じ、知らない資格を AUTH_REJECTEDCRED にする(2026-11-29 に確かめた)
ので、RPC の振る舞いの基準にならない。

標準ライブラリだけを使う。終了コード 0 = 全部合格。
"""
import argparse
import socket
import struct
import sys
import time

RPCB, NFS = 100000, 100003
CALL, REPLY = 0, 1
ACCEPTED, DENIED = 0, 1
SUCCESS, PROG_UNAVAIL, PROG_MISMATCH, PROC_UNAVAIL, GARBAGE_ARGS = 0, 1, 2, 3, 4
RPC_MISMATCH, AUTH_ERROR = 0, 1
AUTH_BADCRED, AUTH_BADVERF = 1, 3
LAST = 0x80000000

results = []


def report(name, ok, detail=""):
    results.append(ok)
    print(f"  {'OK' if ok else 'NG'} {name}" + (f" -- {detail}" if detail else ""))


def u32(*v):
    return b"".join(struct.pack(">I", x & 0xFFFFFFFF) for x in v)


def xstr(s):
    b = s.encode()
    return u32(len(b)) + b + b"\0" * ((4 - len(b) % 4) % 4)


def auth_sys(uid=1000, gid=1000, gids=(4, 24), name="optiplex"):
    body = u32(int(time.time())) + xstr(name) + u32(uid, gid, len(gids), *gids)
    return u32(1, len(body)) + body


def call(xid, prog, vers, proc, args=b"", rpcvers=2, cred=None, verf=None, mtype=CALL):
    cred = cred if cred is not None else u32(0, 0)
    verf = verf if verf is not None else u32(0, 0)
    return u32(xid, mtype, rpcvers, prog, vers, proc) + cred + verf + args


def rec(body, frags=None):
    """記録にする。frags = 断片の長さの並び(最後の断片が残り全部)"""
    if not frags:
        return u32(LAST | len(body)) + body
    out, off = b"", 0
    for n in frags:
        out += u32(n) + body[off:off + n]
        off += n
    return out + u32(LAST | (len(body) - off)) + body[off:]


def parse(reply):
    """(xid, 'acc', accept_stat, rest) / (xid, 'den', reject_stat, rest)"""
    xid, mt, rs = struct.unpack(">III", reply[:12])
    if mt != REPLY:
        return (xid, "bad", mt, b"")
    if rs == ACCEPTED:
        vfl, vlen = struct.unpack(">II", reply[12:20])
        off = 20 + ((vlen + 3) & ~3)
        st = struct.unpack(">I", reply[off:off + 4])[0]
        return (xid, "acc", st, reply[off + 4:])
    st = struct.unpack(">I", reply[12:16])[0]
    return (xid, "den", st, reply[16:])


class Tcp:
    def __init__(self, host, port, timeout=2.0):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(timeout)
        self.buf = b""

    def send(self, data, chunk=None, gap=0.0):
        """送る。途中で相手に閉じられたら False(検査は続ける)"""
        try:
            if chunk is None:
                self.s.sendall(data)
                return True
            for i in range(0, len(data), chunk):
                self.s.sendall(data[i:i + chunk])
                if gap:
                    time.sleep(gap)
            return True
        except (BrokenPipeError, ConnectionResetError):
            return False

    def _need(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError
            self.buf += d

    def recv_record(self):
        """1 記録を読む。タイムアウトは None、閉じられたら 'closed'"""
        try:
            body = b""
            while True:
                self._need(4)
                h = struct.unpack(">I", self.buf[:4])[0]
                n = h & 0x7FFFFFFF
                self._need(4 + n)
                body += self.buf[4:4 + n]
                self.buf = self.buf[4 + n:]
                if h & LAST:
                    return body
        except socket.timeout:
            return None
        except (EOFError, ConnectionResetError, BrokenPipeError):
            return "closed"

    def closed_by_peer(self, wait=2.0):
        """相手が閉じるのを待つ(FIN / RST)。閉じたら True"""
        self.s.settimeout(wait)
        try:
            while True:
                d = self.s.recv(65536)
                if not d:
                    return True
        except socket.timeout:
            return False
        except (ConnectionResetError, BrokenPipeError):
            return True

    def close(self):
        self.s.close()


def tcp_call(host, port, msg, **kw):
    c = Tcp(host, port)
    c.send(rec(msg), **kw)
    r = c.recv_record()
    c.close()
    return r


def udp_call(host, port, msg, timeout=1.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(msg, (host, port))
    try:
        d, _ = s.recvfrom(65536)
        return d
    except socket.timeout:
        return None
    finally:
        s.close()


def is_acc(r, xid, st):
    return isinstance(r, bytes) and parse(r)[:3] == (xid, "acc", st)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("--knfsd", action="store_true",
                    help="相手が Linux の knfsd(カーネルの sunrpc)。共通の項目を 2049 の NFS 3 で行い、rpcbind と自作だけの項目は飛ばす")
    ap.add_argument("--max-record", type=int, default=64 * 1024, help="相手の記録の上限(自作は 65536)")
    a = ap.parse_args()
    h = a.host
    own = not a.knfsd
    # 共通の項目を当てる相手: 自作は rpcbind(111)、knfsd は NFS 3(2049)
    GP, GPROG, GV = (111, RPCB, 2) if own else (2049, NFS, 3)
    print(f"[rpc_probe] {h} {'自作' if own else 'knfsd'}(共通の項目は TCP {GP} / プログラム {GPROG} v{GV})")

    def null(xid, **kw):
        return call(xid, GPROG, GV, 0, **kw)

    # ---- 共通(自作と knfsd で同じ答えになるはずのもの)----
    r = tcp_call(h, GP, null(0x11))
    report("NULL -> SUCCESS(陰性)", is_acc(r, 0x11, SUCCESS) and len(r) == 24)

    ok = all(is_acc(tcp_call(h, GP, null(x)), x, SUCCESS) for x in (0, 0xFFFFFFFF, 0x80000001))
    report("XID 0 / 0xFFFFFFFF / 0x80000001 がそのまま返る", ok)

    c = Tcp(h, GP)
    c.send(rec(null(0x31), frags=[5, 11, 3]), chunk=1, gap=0.002)
    r = c.recv_record()
    c.close()
    report("断片 4 つ(5 / 11 / 3 / 残り)を 1 バイトずつ送る -> SUCCESS(陰性)", is_acc(r, 0x31, SUCCESS))

    c = Tcp(h, GP)
    c.send(u32(0) * 10 + rec(null(0x32)))
    r = c.recv_record()
    c.close()
    report("長さ 0 の断片 10 個の後に NULL -> SUCCESS", is_acc(r, 0x32, SUCCESS))

    c = Tcp(h, GP)
    c.send(rec(null(0x41)) + rec(null(0x42)))
    r1, r2 = c.recv_record(), c.recv_record()
    c.close()
    report("2 記録を 1 回で送る -> 2 つの応答が順に", is_acc(r1, 0x41, SUCCESS) and is_acc(r2, 0x42, SUCCESS))

    r = tcp_call(h, GP, null(0x51, rpcvers=3))
    p = parse(r) if isinstance(r, bytes) else None
    report("rpcvers = 3 -> MSG_DENIED / RPC_MISMATCH 2..2",
           p is not None and p[:3] == (0x51, "den", RPC_MISMATCH) and p[3][:8] == u32(2, 2))
    r = tcp_call(h, GP, call(0x52, 99999, 1, 0))
    report("知らないプログラム -> PROG_UNAVAIL", is_acc(r, 0x52, PROG_UNAVAIL))
    r = tcp_call(h, GP, null(0x56, cred=u32(9, 0)))
    p = parse(r) if isinstance(r, bytes) else None
    report("知らない資格の種類 9(7 は AUTH_TLS なので避ける)-> AUTH_ERROR / AUTH_BADCRED",
           p is not None and p[:3] == (0x56, "den", AUTH_ERROR) and p[3][:4] == u32(AUTH_BADCRED))
    r = tcp_call(h, GP, null(0x57, cred=auth_sys()))
    report("AUTH_SYS の NULL -> SUCCESS(陰性)", is_acc(r, 0x57, SUCCESS))
    r = tcp_call(h, GP, null(0x58, cred=auth_sys(gids=tuple(range(17)))))
    p = parse(r) if isinstance(r, bytes) else None
    report("AUTH_SYS の gids 17 個 -> AUTH_ERROR / AUTH_BADCRED",
           p is not None and p[:3] == (0x58, "den", AUTH_ERROR) and p[3][:4] == u32(AUTH_BADCRED))
    r = tcp_call(h, GP, null(0x59, verf=u32(1, 0)))
    p = parse(r) if isinstance(r, bytes) else None
    report("検証子が AUTH_SYS -> AUTH_ERROR / AUTH_BADVERF",
           p is not None and p[:3] == (0x59, "den", AUTH_ERROR) and p[3][:4] == u32(AUTH_BADVERF))
    r = tcp_call(h, 2049, call(0x5a, NFS, 4 if own else 5, 0))
    report("NFS の範囲外の版 -> PROG_MISMATCH", is_acc(r, 0x5a, PROG_MISMATCH),
           "範囲 %d..%d" % struct.unpack(">II", parse(r)[3][:8]) if is_acc(r, 0x5a, PROG_MISMATCH) else "")

    c = Tcp(h, GP, timeout=1.0)
    c.send(rec(null(0x61, mtype=REPLY)))
    r1 = c.recv_record()
    c.send(rec(null(0x62)))
    r2 = c.recv_record()
    c.close()
    report("msg_type = REPLY は答えず、同じ接続の次の NULL は答える", r1 is None and is_acc(r2, 0x62, SUCCESS),
           f"1 つ目 {'無し' if r1 is None else r1}")

    c = Tcp(h, GP)
    c.send(u32(0x7FFFFFFF))
    closed = c.closed_by_peer()
    c.close()
    report("長さ 0x7FFFFFFF の記録の頭 -> 中身を待たずに閉じる", closed)

    c = Tcp(h, GP)
    c.send(u32(LAST | 100) + b"\0" * 50)
    c.close()
    time.sleep(0.3)
    r = tcp_call(h, GP, null(0x91))
    report("記録の途中で切った後も、次の接続の NULL は答える", is_acc(r, 0x91, SUCCESS))

    if not own:
        n_ng = results.count(False)
        print(f"[rpc_probe] {'合格' if n_ng == 0 else '不合格'}({len(results)} 項目、NG {n_ng})")
        return 0 if n_ng == 0 else 1

    # ---- rpcbind ----
    r = udp_call(h, 111, call(0x12, RPCB, 2, 0))
    report("UDP 111 rpcbind v2 NULL -> SUCCESS(陰性)", is_acc(r, 0x12, SUCCESS))
    r = tcp_call(h, 111, call(0x53, RPCB, 9, 0))
    report("rpcbind v9 -> PROG_MISMATCH 2..4", is_acc(r, 0x53, PROG_MISMATCH) and parse(r)[3][:8] == u32(2, 4))
    r = tcp_call(h, 111, call(0x54, RPCB, 2, 77))
    report("rpcbind v2 の手続き 77 -> PROC_UNAVAIL", is_acc(r, 0x54, PROC_UNAVAIL))
    r = tcp_call(h, 111, call(0x55, RPCB, 2, 3, args=u32(NFS, 3, 6)))
    report("GETPORT の引数が 1 つ足りない -> GARBAGE_ARGS", is_acc(r, 0x55, GARBAGE_ARGS))
    r = tcp_call(h, 111, call(0x5c, RPCB, 2, 3, args=u32(NFS, 3, 6, 0)))
    report("GETPORT nfs 3 tcp -> 2049(陰性)", is_acc(r, 0x5c, SUCCESS) and parse(r)[3][:4] == u32(2049))
    r = udp_call(h, 111, call(0xa1, RPCB, 2, 0, rpcvers=3))
    p = parse(r) if r else None
    report("UDP rpcvers = 3 -> RPC_MISMATCH", p is not None and p[:3] == (0xa1, "den", RPC_MISMATCH))
    r = udp_call(h, 111, call(0xa2, RPCB, 2, 0, mtype=REPLY))
    report("UDP msg_type = REPLY -> 答えない", r is None)
    r = udp_call(h, 111, call(0xa3, RPCB, 2, 3, args=u32(RPCB, 2, 17, 0)))
    report("UDP GETPORT rpcbind 2 udp -> 111", r is not None and is_acc(r, 0xa3, SUCCESS) and parse(r)[3][:4] == u32(111))

    # ---- NFS 3(段階 1 は NULL だけ)----
    r = tcp_call(h, 2049, call(0x5d, NFS, 3, 0, cred=auth_sys()))
    report("NFS 3 NULL(TCP 2049、AUTH_SYS)-> SUCCESS(陰性)", is_acc(r, 0x5d, SUCCESS))
    r = tcp_call(h, 2049, call(0x5b, NFS, 3, 1))
    report("NFS 3 GETATTR(段階 1 では無い)-> PROC_UNAVAIL", is_acc(r, 0x5b, PROC_UNAVAIL))

    # ---- 自作の記録の上限(64 KiB)と断片の数の上限(1,024)----
    m = call(0x71, RPCB, 2, 0) + b"\0" * (a.max_record - 1024 - 40)
    c = Tcp(h, 111)
    c.send(rec(m))
    r = c.recv_record()
    c.close()
    report(f"上限より小さい {len(m)} バイトの記録 -> SUCCESS(陰性)", is_acc(r, 0x71, SUCCESS))
    c = Tcp(h, 111)
    c.send(u32(LAST | (a.max_record + 4)) + b"\0" * 64)
    closed = c.closed_by_peer()
    c.close()
    report(f"長さ {a.max_record + 4} の記録の頭 -> 中身を待たずに閉じる", closed)
    c = Tcp(h, 111)
    c.send(u32(a.max_record // 2) + b"\0" * (a.max_record // 2) + u32(LAST | (a.max_record // 2 + 8)))
    closed = c.closed_by_peer()
    c.close()
    report("断片を足すと上限を超える -> 閉じる", closed)
    c = Tcp(h, 111)
    c.send(u32(0) * 1100)
    closed = c.closed_by_peer()
    c.close()
    report("長さ 0 の断片 1,100 個 -> 閉じる", closed)
    r = tcp_call(h, 111, call(0x92, RPCB, 2, 0))
    report("閉じさせた後も、次の接続の NULL は答える", is_acc(r, 0x92, SUCCESS))

    n_ng = results.count(False)
    print(f"[rpc_probe] {'合格' if n_ng == 0 else '不合格'}({len(results)} 項目、NG {n_ng})")
    return 0 if n_ng == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
