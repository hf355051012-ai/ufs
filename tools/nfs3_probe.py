#!/usr/bin/env python3
"""
NFSv3 / MOUNT v3 の外からの検査(PLAN.md 7 章の段階 3)。客の機械(OptiPlex)から生の RPC で 22 個の手続きを全部呼び、
陽性 / 陰性の項目ごとに「答えの形」(状態と、比べてよい欄)を 1 行にまとめて出す。

    python3 tools/nfs3_probe.py 192.168.101.11 /ufs --out ufs.txt        # 自作
    python3 tools/nfs3_probe.py <knfsd の ip> /export --out knfsd.txt     # 比べる相手(knfsd)
    python3 tools/nfs3_probe.py --compare knfsd.txt ufs.txt               # 違う項目を出す(0 なら終了コード 0)

前提: エクスポートは no_root_squash(uid 0 の AUTH_SYS で根の下に作業用のディレクトリを作る)。
作業用のディレクトリ(probe.<pid>)は最後に消す。比べる欄は FS の作り(inode 番号・時刻・ハンドルの中身)に
依らないものだけにする。標準ライブラリだけを使う。
"""
import argparse
import os
import socket
import struct
import sys
import time

NFS, MOUNT = 100003, 100005
LAST = 0x80000000
ERRS = {0: "OK", 1: "PERM", 2: "NOENT", 5: "IO", 6: "NXIO", 13: "ACCES", 17: "EXIST", 18: "XDEV", 19: "NODEV",
        20: "NOTDIR", 21: "ISDIR", 22: "INVAL", 27: "FBIG", 28: "NOSPC", 30: "ROFS", 31: "MLINK", 63: "NAMETOOLONG",
        66: "NOTEMPTY", 69: "DQUOT", 70: "STALE", 10001: "BADHANDLE", 10002: "NOT_SYNC", 10003: "BAD_COOKIE",
        10004: "NOTSUPP", 10005: "TOOSMALL", 10006: "SERVERFAULT", 10007: "BADTYPE", 10008: "JUKEBOX"}
TYPES = {1: "REG", 2: "DIR", 3: "BLK", 4: "CHR", 5: "LNK", 6: "SOCK", 7: "FIFO"}


def u32(*v):
    return b"".join(struct.pack(">I", x & 0xFFFFFFFF) for x in v)


def u64(v):
    return struct.pack(">Q", v & 0xFFFFFFFFFFFFFFFF)


def opq(b):
    return u32(len(b)) + b + b"\0" * ((4 - len(b) % 4) % 4)


def xstr(s):
    return opq(s.encode() if isinstance(s, str) else s)


def auth_sys(uid, gid, gids=()):
    body = u32(int(time.time())) + xstr("probe") + u32(uid, gid, len(gids), *gids)
    return u32(1, len(body)) + body


class Dec:
    def __init__(self, b):
        self.b, self.o = b, 0

    def u32(self):
        v = struct.unpack(">I", self.b[self.o:self.o + 4])[0]
        self.o += 4
        return v

    def u64(self):
        v = struct.unpack(">Q", self.b[self.o:self.o + 8])[0]
        self.o += 8
        return v

    def opq(self):
        n = self.u32()
        v = self.b[self.o:self.o + n]
        self.o += (n + 3) & ~3
        return v

    def fixed(self, n):
        v = self.b[self.o:self.o + n]
        self.o += (n + 3) & ~3
        return v

    def left(self):
        return len(self.b) - self.o


def connect(host, port):
    """root なら 1023 から下の口から繋ぐ(knfsd の既定の secure は特権ポートからの要求しか受けない)"""
    if os.geteuid() != 0:
        return socket.create_connection((host, port), timeout=5)
    for lp in range(1023, 600, -1):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        try:
            s.bind(("", lp))
            s.connect((host, port))
            return s
        except OSError:
            s.close()
    raise OSError("特権ポートが空いていない")


class Rpc:
    def __init__(self, host, port):
        self.s = connect(host, port)
        self.buf = b""
        self.xid = int(time.time()) & 0xFFFFFF

    def call(self, prog, vers, proc, args=b"", cred=None):
        self.xid += 1
        cred = cred if cred is not None else auth_sys(0, 0)
        body = u32(self.xid, 0, 2, prog, vers, proc) + cred + u32(0, 0) + args
        self.s.sendall(u32(LAST | len(body)) + body)
        rep = b""
        while True:
            while len(self.buf) < 4:
                self.buf += self.s.recv(1 << 20)
            h = struct.unpack(">I", self.buf[:4])[0]
            n = h & 0x7FFFFFFF
            while len(self.buf) < 4 + n:
                self.buf += self.s.recv(1 << 20)
            rep += self.buf[4:4 + n]
            self.buf = self.buf[4 + n:]
            if h & LAST:
                break
        d = Dec(rep)
        xid, mt, rs = d.u32(), d.u32(), d.u32()
        assert xid == self.xid and mt == 1, "xid / msg_type"
        if rs != 0:
            return ("DENIED", d)
        d.u32(); d.opq()
        ast = d.u32()
        return ("ACC%d" % ast if ast else "OK", d)


def fattr(d):
    t, mode, nlink, uid, gid = d.u32(), d.u32(), d.u32(), d.u32(), d.u32()
    size, used = d.u64(), d.u64()
    r1, r2 = d.u32(), d.u32()
    fsid, fileid = d.u64(), d.u64()
    times = [(d.u32(), d.u32()) for _ in range(3)]
    return {"type": TYPES.get(t, t), "mode": "%o" % mode, "nlink": nlink, "uid": uid, "gid": gid, "size": size,
            "rdev": "%d,%d" % (r1, r2), "fileid": fileid, "fsid": fsid, "atime": times[0], "mtime": times[1],
            "ctime": times[2]}


def post(d):
    return fattr(d) if d.u32() else None


def pre(d):
    if d.u32():
        return (d.u64(), (d.u32(), d.u32()), (d.u32(), d.u32()))
    return None


def wcc(d):
    p = pre(d)
    return p, post(d)


def short(a, keys=("type", "mode", "nlink", "size")):
    if a is None:
        return "-"
    return "/".join("%s" % a[k] for k in keys)


def sattr(mode=None, uid=None, gid=None, size=None, atime=0, mtime=0):
    b = b""
    for v, enc in ((mode, u32), (uid, u32), (gid, u32), (size, u64)):
        b += u32(0) if v is None else u32(1) + enc(v)
    for t in (atime, mtime):
        if isinstance(t, tuple):
            b += u32(2, t[0], t[1])
        else:
            b += u32(t)
    return b


class Probe:
    def __init__(self, host, path):
        pm = Rpc(host, 111)   # rpcbind(portmap v2 の GETPORT)で mountd のポートを聞く
        st, d = pm.call(100000, 2, 3, u32(MOUNT, 3, 6, 0))
        assert st == "OK", "GETPORT"
        m = Rpc(host, d.u32())
        st, d = m.call(MOUNT, 3, 1, xstr(path))
        assert st == "OK" and d.u32() == 0, "MNT"
        self.root = d.opq()
        self.n = Rpc(host, 2049)
        self.out = []

    def rec(self, name, val):
        self.out.append((name, val))
        print("%-40s %s" % (name, val))

    def c(self, proc, args, cred=None):
        st, d = self.n.call(NFS, 3, proc, args, cred)
        if st != "OK":
            return st, None, d
        s = d.u32()
        return ERRS.get(s, str(s)), s, d

    def lookup(self, dfh, name, cred=None):
        st, s, d = self.c(3, opq(dfh) + xstr(name), cred)
        if s == 0:
            fh = d.opq(); a = post(d); post(d)
            return st, fh, a
        return st, None, None

    def create(self, dfh, name, how=0, mode=0o644, verf=b"V" * 8, cred=None):
        args = opq(dfh) + xstr(name) + u32(how) + (verf if how == 2 else sattr(mode=mode))
        st, s, d = self.c(8, args, cred)
        if s == 0:
            fh = d.opq()[0:] if d.u32() else None
            a = post(d); wcc(d)
            return st, fh, a
        return st, None, None

    def run(self):
        R, rec = self.root, self.rec
        st, d = self.n.call(NFS, 3, 0)
        rec("NULL", st)
        st, s, d = self.c(1, opq(R))
        a = fattr(d) if s == 0 else None
        rec("GETATTR root", "%s %s" % (st, a["type"] if a else "-"))
        rec("GETATTR 31 バイトのハンドル", self.c(1, opq(R[:31]))[0] if len(R) > 31 else "skip")
        bad = bytearray(R); bad[0] ^= 0xFF
        rec("GETATTR 壊したハンドル", self.c(1, opq(bytes(bad)))[0])
        # 作業用のディレクトリ
        w = "probe.%d" % os.getpid()
        st, s, d = self.c(9, opq(R) + xstr(w) + sattr(mode=0o777))
        W = d.opq() if s == 0 and d.u32() else None
        rec("MKDIR 作業用", st)
        if W is None:
            return
        self.c(2, opq(W) + sattr(mode=0o777) + u32(0))   # umask を外す
        # CREATE
        st, F, a = self.create(W, "f", 0, 0o644)
        rec("CREATE UNCHECKED 新規", "%s %s" % (st, short(a)))
        st, F2, a2 = self.create(W, "f", 0, 0o600)
        rec("CREATE UNCHECKED 既存", "%s same=%s mode=%s" % (st, a2 and a and a2["fileid"] == a["fileid"], a2 and a2["mode"]))
        rec("CREATE GUARDED 既存", self.create(W, "f", 1)[0])
        rec("CREATE EXCLUSIVE 既存(verifier 無し)", self.create(W, "f", 2)[0])
        st, X, ax = self.create(W, "x", 2, verf=b"12345678")
        rec("CREATE EXCLUSIVE 新規", "%s %s" % (st, ax["type"] if ax else "-"))
        st, X2, ax2 = self.create(W, "x", 2, verf=b"12345678")
        rec("CREATE EXCLUSIVE 再送(同じ verifier)", "%s same=%s" % (st, ax2 and ax and ax2["fileid"] == ax["fileid"]))
        rec("CREATE EXCLUSIVE 違う verifier", self.create(W, "x", 2, verf=b"87654321")[0])
        rec("CREATE 名前 256 文字", self.create(W, "n" * 256)[0])
        rec("CREATE 名前 255 文字", self.create(W, "n" * 255)[0])
        rec("CREATE 親がファイル", self.create(F, "y")[0])
        # LOOKUP
        st, fh, a = self.lookup(W, "f")
        rec("LOOKUP あるもの", "%s %s" % (st, short(a)))
        rec("LOOKUP 無いもの", self.lookup(W, "nope")[0])
        st, fh, a = self.lookup(W, "..")
        rec("LOOKUP ..", "%s same_as_root=%s" % (st, fh == R))
        rec("LOOKUP 長すぎる名前", self.lookup(W, "n" * 300)[0])
        rec("LOOKUP 親がファイル", self.lookup(F, "a")[0])
        # WRITE / READ
        st, s, d = self.c(7, opq(F) + u64(0) + u32(5, 2) + opq(b"hello"))
        if s == 0:
            wcc(d); cnt, com = d.u32(), d.u32(); verf = d.fixed(8)
            rec("WRITE FILE_SYNC 5 バイト", "%s count=%d committed>=2:%s" % (st, cnt, com >= 2))
        else:
            rec("WRITE FILE_SYNC 5 バイト", st)
        st, s, d = self.c(7, opq(F) + u64(8192) + u32(4, 0) + opq(b"abcd"))
        if s == 0:
            wcc(d); cnt, com = d.u32(), d.u32()
            rec("WRITE UNSTABLE 穴の後ろ", "%s count=%d" % (st, cnt))
        else:
            rec("WRITE UNSTABLE 穴の後ろ", st)
        rec("WRITE count > データ", self.c(7, opq(F) + u64(0) + u32(10, 2) + opq(b"abc"))[0])
        rec("WRITE ディレクトリへ", self.c(7, opq(W) + u64(0) + u32(3, 2) + opq(b"abc"))[0])
        st, s, d = self.c(6, opq(F) + u64(0) + u32(100))
        if s == 0:
            a = post(d); cnt, eof = d.u32(), d.u32(); data = d.opq()
            rec("READ 先頭", "%s count=%d eof=%d data=%r size=%s" % (st, cnt, eof, data[:5] + b".." + data[-4:] if cnt > 9 else data, a["size"] if a else "-"))
        else:
            rec("READ 先頭", st)
        st, s, d = self.c(6, opq(F) + u64(8190) + u32(100))
        if s == 0:
            post(d); cnt, eof = d.u32(), d.u32(); data = d.opq()
            rec("READ 穴をまたぐ", "%s count=%d eof=%d data=%r" % (st, cnt, eof, data))
        st, s, d = self.c(6, opq(F) + u64(100000) + u32(100))
        if s == 0:
            post(d); cnt, eof = d.u32(), d.u32()
            rec("READ 末尾の後ろ", "%s count=%d eof=%d" % (st, cnt, eof))
        rec("READ ディレクトリ", self.c(6, opq(W) + u64(0) + u32(10))[0])
        # SETATTR
        st, s, d = self.c(2, opq(F) + sattr(size=3) + u32(0))
        rec("SETATTR size=3", "%s %s" % (st, short(wcc(d)[1]) if s == 0 else ""))
        rec("SETATTR guard が違う", self.c(2, opq(F) + sattr(mode=0o600) + u32(1, 1, 2))[0])
        st, s, d = self.c(2, opq(F) + sattr(mode=0o4755) + u32(0))
        rec("SETATTR mode=4755", "%s %s" % (st, short(wcc(d)[1]) if s == 0 else ""))
        st, s, d = self.c(2, opq(F) + sattr(mtime=(1000000000, 5)) + u32(0))
        rec("SETATTR mtime を指定", "%s mtime=%s" % (st, wcc(d)[1]["mtime"] if s == 0 else ""))
        rec("SETATTR uid を変える(uid 1000)", self.c(2, opq(F) + sattr(uid=1000) + u32(0), auth_sys(1000, 1000))[0])
        rec("SETATTR size をディレクトリに", self.c(2, opq(W) + sattr(size=0) + u32(0))[0])
        st, s, d = self.c(2, opq(F) + sattr(uid=1000, gid=1000) + u32(0))
        rec("SETATTR chown 1000(root)", "%s %s" % (st, short(wcc(d)[1], ("mode", "uid", "gid")) if s == 0 else ""))
        # 書くと suid が落ちる(uid 1000 = 持ち主が書く)
        self.c(2, opq(F) + sattr(mode=0o6755) + u32(0))
        st, s, d = self.c(7, opq(F) + u64(0) + u32(1, 2) + opq(b"Z"), auth_sys(1000, 1000))
        rec("WRITE 持ち主(非 root)で suid が落ちる", "%s mode=%s" % (st, wcc(d)[1]["mode"] if s == 0 else ""))
        # ACCESS
        self.c(2, opq(F) + sattr(mode=0o640) + u32(0))
        for who, cr in (("root", None), ("持ち主 1000", auth_sys(1000, 1000)), ("グループ", auth_sys(2000, 1000)),
                        ("ほか", auth_sys(3000, 3000))):
            st, s, d = self.c(4, opq(F) + u32(0x3F), cr)
            rec("ACCESS 0640 %s" % who, "%s %#x" % (st, (post(d), d.u32())[1]) if s == 0 else st)
        st, s, d = self.c(4, opq(W) + u32(0x3F))
        rec("ACCESS dir root", "%s %#x" % (st, (post(d), d.u32())[1]) if s == 0 else st)
        # 権限
        rec("READ ほかの人(0640)", self.c(6, opq(F) + u64(0) + u32(10), auth_sys(3000, 3000))[0])
        rec("READ 持ち主(0000 でも読める)", (self.c(2, opq(F) + sattr(mode=0) + u32(0)), self.c(6, opq(F) + u64(0) + u32(10), auth_sys(1000, 1000))[0])[1])
        rec("WRITE ほかの人(0000)", self.c(7, opq(F) + u64(0) + u32(1, 2) + opq(b"a"), auth_sys(3000, 3000))[0])
        self.c(2, opq(F) + sattr(mode=0o644) + u32(0))
        st, s, d = self.c(9, opq(W) + xstr("ro") + sattr(mode=0o755))
        RO = d.opq() if s == 0 and d.u32() else None
        rec("CREATE 書けないディレクトリ(uid 3000)", self.create(RO, "z", cred=auth_sys(3000, 3000))[0] if RO else "skip")
        rec("LOOKUP 探索できないディレクトリ", (self.c(2, opq(RO) + sattr(mode=0o700) + u32(0)), self.lookup(RO, "z", auth_sys(3000, 3000))[0])[1] if RO else "skip")
        rec("READDIR 読めないディレクトリ", self.c(16, opq(RO) + u64(0) + b"\0" * 8 + u32(4096), auth_sys(3000, 3000))[0] if RO else "skip")
        # sticky
        st, s, d = self.c(9, opq(W) + xstr("st") + sattr(mode=0o1777))
        ST = d.opq() if s == 0 and d.u32() else None
        if ST:
            self.c(2, opq(ST) + sattr(mode=0o1777) + u32(0))
            self.create(ST, "his", cred=auth_sys(1000, 1000))
            rec("REMOVE sticky の他人の物", self.c(12, opq(ST) + xstr("his"), auth_sys(3000, 3000))[0])
            rec("REMOVE sticky の自分の物", self.c(12, opq(ST) + xstr("his"), auth_sys(1000, 1000))[0])
        # sgid の継承
        st, s, d = self.c(9, opq(W) + xstr("sg") + sattr(mode=0o2775))
        SG = d.opq() if s == 0 and d.u32() else None
        if SG:
            self.c(2, opq(SG) + sattr(mode=0o2777, gid=4242) + u32(0))
            st, fh, a = self.create(SG, "k", cred=auth_sys(1000, 1000))
            rec("CREATE sgid のディレクトリの中", "%s gid=%s" % (st, a["gid"] if a else "-"))
            st, s, d = self.c(9, opq(SG) + xstr("kd") + sattr(mode=0o755), auth_sys(1000, 1000))
            if s == 0:
                d.u32(); d.opq(); a = post(d)
                rec("MKDIR sgid のディレクトリの中", "%s gid=%s mode=%s" % (st, a["gid"], a["mode"]))
        # SYMLINK / READLINK
        st, s, d = self.c(10, opq(W) + xstr("l") + sattr(mode=0o777) + xstr("f"))
        L = d.opq() if s == 0 and d.u32() else None
        a = post(d) if s == 0 else None
        rec("SYMLINK", "%s %s" % (st, short(a)))
        st, s, d = self.c(5, opq(L))
        rec("READLINK", "%s %r" % (st, (post(d), d.opq())[1]) if s == 0 else st)
        rec("READLINK ファイル", self.c(5, opq(F))[0])
        rec("SYMLINK 既存の名前", self.c(10, opq(W) + xstr("l") + sattr() + xstr("f"))[0])
        # MKNOD
        st, s, d = self.c(11, opq(W) + xstr("p") + u32(7) + sattr(mode=0o644))
        rec("MKNOD FIFO", "%s %s" % (st, short((d.u32(), d.opq(), post(d))[2]) if s == 0 else ""))
        st, s, d = self.c(11, opq(W) + xstr("c") + u32(4) + sattr(mode=0o644) + u32(1, 3))
        rec("MKNOD CHR 1,3", "%s %s" % (st, short((d.u32(), d.opq(), post(d))[2], ("type", "rdev")) if s == 0 else ""))
        st, s, d = self.c(11, opq(W) + xstr("s") + u32(6) + sattr(mode=0o644))
        rec("MKNOD SOCK", st)
        rec("MKNOD REG(作れない種類)", self.c(11, opq(W) + xstr("r") + u32(1))[0])
        rec("MKNOD CHR(uid 1000)", self.c(11, opq(W) + xstr("c2") + u32(4) + sattr() + u32(1, 3), auth_sys(1000, 1000))[0])
        # LINK
        st, s, d = self.c(15, opq(F) + opq(W) + xstr("f2"))
        rec("LINK", "%s nlink=%s" % (st, post(d)["nlink"] if s == 0 else ""))
        rec("LINK 既存の名前", self.c(15, opq(F) + opq(W) + xstr("x"))[0])
        rec("LINK ディレクトリ", self.c(15, opq(RO) + opq(W) + xstr("dl"))[0] if RO else "skip")
        rec("LINK 他人の読めないファイル(uid 3000)", (self.c(2, opq(F) + sattr(mode=0o600) + u32(0)), self.c(15, opq(F) + opq(W) + xstr("f9"), auth_sys(3000, 3000))[0])[1])
        # RENAME
        st, s, d = self.c(14, opq(W) + xstr("f2") + opq(W) + xstr("f3"))
        rec("RENAME", "%s" % st)
        rec("RENAME 無いもの", self.c(14, opq(W) + xstr("nope") + opq(W) + xstr("q"))[0])
        rec("RENAME 自分の下へ", self.c(14, opq(W) + xstr("ro") + opq(RO) + xstr("q"))[0] if RO else "skip")
        rec("RENAME ファイルをディレクトリの上へ", self.c(14, opq(W) + xstr("f3") + opq(W) + xstr("ro"))[0])
        rec("RENAME 空でないディレクトリの上へ", self.c(14, opq(W) + xstr("st") + opq(W) + xstr("sg"))[0])
        rec("RENAME 同じもの(ハードリンク)", self.c(14, opq(W) + xstr("f") + opq(W) + xstr("f3"))[0])
        # READDIR / READDIRPLUS
        names, cookie, eof, n = [], 0, 0, 0
        while not eof and n < 50:
            st, s, d = self.c(16, opq(W) + u64(cookie) + b"\0" * 8 + u32(1024))
            n += 1
            if s != 0:
                break
            post(d); d.fixed(8)
            while d.u32():
                d.u64(); names.append(d.opq().decode()); cookie = d.u64()
            eof = d.u32()
        rec("READDIR 全部(count 1024)", "%s n=%d eof=%d names=%s" % (st, len(names), eof, ",".join(sorted(names))[:200]))
        names2, cookie, eof, n, attrs = [], 0, 0, 0, 0
        while not eof and n < 50:
            st, s, d = self.c(17, opq(W) + u64(cookie) + b"\0" * 8 + u32(1024, 4096))
            n += 1
            if s != 0:
                break
            post(d); d.fixed(8)
            while d.u32():
                d.u64(); names2.append(d.opq().decode()); cookie = d.u64()
                if post(d):
                    attrs += 1
                if d.u32():
                    d.opq()
            eof = d.u32()
        rec("READDIRPLUS 全部", "%s n=%d eof=%d same=%s" % (st, len(names2), eof, sorted(names2) == sorted(names)))
        rec("READDIR count 小さすぎ", self.c(16, opq(W) + u64(0) + b"\0" * 8 + u32(50))[0])
        rec("READDIR ファイル", self.c(16, opq(F) + u64(0) + b"\0" * 8 + u32(4096))[0])
        # FSSTAT / FSINFO / PATHCONF / COMMIT
        st, s, d = self.c(18, opq(R))
        rec("FSSTAT", "%s" % st)
        st, s, d = self.c(19, opq(R))
        if s == 0:
            post(d); v = [d.u32() for _ in range(7)]; mfs = d.u64(); d.u32(); d.u32(); props = d.u32()
            rec("FSINFO", "%s rtmax>=32k:%s props=%#x" % (st, v[0] >= 32768, props))
        st, s, d = self.c(20, opq(R))
        if s == 0:
            post(d); v = [d.u32() for _ in range(6)]
            rec("PATHCONF", "%s name_max=%d no_trunc=%d chown_restricted=%d ci=%d cp=%d" % (st, v[1], v[2], v[3], v[4], v[5]))
        rec("COMMIT ファイル", self.c(21, opq(F) + u64(0) + u32(0))[0])
        rec("COMMIT ディレクトリ", self.c(21, opq(W) + u64(0) + u32(0))[0])
        # REMOVE / RMDIR
        rec("REMOVE", self.c(12, opq(W) + xstr("f3"))[0])
        rec("REMOVE 無いもの", self.c(12, opq(W) + xstr("nope"))[0])
        rec("REMOVE ディレクトリ", self.c(12, opq(W) + xstr("ro"))[0])
        rec("RMDIR ファイル", self.c(13, opq(W) + xstr("f"))[0])
        rec("RMDIR 空でない", self.c(13, opq(W) + xstr("sg"))[0])
        rec("REMOVE .", self.c(12, opq(W) + xstr("."))[0])
        rec("RMDIR .", self.c(13, opq(W) + xstr("."))[0])
        rec("CREATE .", self.create(W, ".")[0])
        rec("REMOVE 消したファイル(再)", (self.c(12, opq(W) + xstr("f")), self.c(1, opq(F))[0])[1])
        rec("GETATTR 消したファイルのハンドル", self.c(1, opq(F))[0])
        # 片付け
        self.cleanup(W)
        rec("RMDIR 作業用", self.c(13, opq(R) + xstr(w))[0])

    def cleanup(self, D, depth=0):
        cookie, eof = 0, 0
        ents = []
        while not eof:
            st, s, d = self.c(17, opq(D) + u64(cookie) + b"\0" * 8 + u32(4096, 16384))
            if s != 0:
                return
            post(d); d.fixed(8)
            while d.u32():
                d.u64(); nm = d.opq().decode(); cookie = d.u64()
                a = post(d)
                fh = d.opq() if d.u32() else None
                if nm not in (".", ".."):
                    ents.append((nm, a, fh))
            eof = d.u32()
        for nm, a, fh in ents:
            if a and a["type"] == "DIR":
                self.c(2, opq(fh) + sattr(mode=0o777) + u32(0))
                self.cleanup(fh, depth + 1)
                self.c(13, opq(D) + xstr(nm))
            else:
                self.c(12, opq(D) + xstr(nm))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host", nargs="?")
    ap.add_argument("path", nargs="?", default="/ufs")
    ap.add_argument("--out")
    ap.add_argument("--compare", nargs=2)
    a = ap.parse_args()
    if a.compare:
        def load(p):
            r = {}
            for line in open(p, encoding="utf-8"):
                k, _, v = line.rstrip("\n").partition("\t")
                r[k] = v
            return r
        x, y = load(a.compare[0]), load(a.compare[1])
        diff = 0
        for k in x:
            if "skip" in (x[k], y.get(k)):   # 片方で試せなかった項目(knfsd のハンドルは 32 バイトより短い、など)
                print("飛 %-40s %s: %s / %s: %s" % (k, a.compare[0], x[k], a.compare[1], y.get(k)))
                continue
            if x[k] != y.get(k):
                diff += 1
                print("差 %-40s %s: %s / %s: %s" % (k, a.compare[0], x[k], a.compare[1], y.get(k)))
        for k in y:
            if k not in x:
                diff += 1
                print("差 %-40s(%s だけにある)%s" % (k, a.compare[1], y[k]))
        print("差 %d 項目(全部 %d 項目)" % (diff, len(x)))
        sys.exit(1 if diff else 0)
    p = Probe(a.host, a.path)
    p.run()
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            for k, v in p.out:
                f.write("%s\t%s\n" % (k, v))


if __name__ == "__main__":
    main()
