#!/usr/bin/env python3
"""NFSv4 の ACL の確かめ(段階 5、D7)。客(Linux)で root で動かす: acl_probe.py <mount したディレクトリ>

Linux の NFSv4 の客は ACL を拡張属性 system.nfs4_acl(中身は fattr4_acl の XDR)で見せるので、nfs4-acl-tools
が無くても読み書きできる。ufs と knfsd の両方で動かして出力を比べる(diff)。

  1. 持たないファイル・ディレクトリの ACL(mode からサーバが組み立てるもの)
  2. 置いて読み戻す(並び・who・mask)と、置いた後の mode
  3. 利用者を替えた読み書き(サーバの ACCESS / OPEN の判定)
  4. chmod の後の ACL
  5. ACE 203 個(xfstests の nfs/001 と同じ並び)
"""
import errno
import os
import struct
import sys

XA = "system.nfs4_acl"
R, W, A, X = 0x1, 0x2, 0x4, 0x20
T, TT, C, CC, Y = 0x80, 0x100, 0x20000, 0x40000, 0x100000
GROUP_FLAG = 0x40


def pad(b):
    return b + b"\0" * ((4 - len(b) % 4) % 4)


def enc(aces):
    out = struct.pack(">I", len(aces))
    for t, f, m, who in aces:
        w = who.encode()
        out += struct.pack(">IIII", t, f, m, len(w)) + pad(w)
    return out


def dec(b):
    n, = struct.unpack_from(">I", b, 0)
    o, res = 4, []
    for _ in range(n):
        t, f, m, wl = struct.unpack_from(">IIII", b, o)
        o += 16
        who = b[o:o + wl].decode()
        o += (wl + 3) & ~3
        res.append((t, f, m, who))
    return res


def show(aces):
    return " ".join("%s:%x:%x:%s" % ("ADUL"[t] if t < 4 else t, f, m, who) for t, f, m, who in aces)


def get(p):
    try:
        return show(dec(os.getxattr(p, XA)))
    except OSError as e:
        return "ERR " + errno.errorcode.get(e.errno, str(e.errno))


def setacl(p, aces):
    try:
        os.setxattr(p, XA, enc(aces))
        return "ok"
    except OSError as e:
        return "ERR " + errno.errorcode.get(e.errno, str(e.errno))


def as_user(uid, gid, groups, fn):
    """子で利用者を替えて fn() を動かし、結果の文字列を返す"""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            os.setgroups(groups)
            os.setresgid(gid, gid, gid)
            os.setresuid(uid, uid, uid)
            s = fn()
        except Exception as e:  # noqa
            s = "EXC " + repr(e)
        os.write(w, s.encode())
        os._exit(0)
    os.close(w)
    s = os.read(r, 4096).decode()
    os.close(r)
    os.waitpid(pid, 0)
    return s


def try_open(p, flags):
    def f():
        try:
            fd = os.open(p, flags)
            os.close(fd)
            return "ok"
        except OSError as e:
            return errno.errorcode.get(e.errno, str(e.errno))
    return f


def main():
    base = os.path.join(sys.argv[1], "aclprobe")
    os.system("rm -rf '%s'" % base)
    os.mkdir(base)
    os.chmod(base, 0o777)
    print("== 1. mode から組み立てた ACL")
    for kind, mode in [("f", 0o644), ("f", 0o600), ("f", 0o755), ("f", 0o604), ("f", 0o640), ("f", 0o070),
                       ("f", 0o007), ("f", 0o000), ("f", 0o777), ("d", 0o755), ("d", 0o700), ("d", 0o705)]:
        p = os.path.join(base, "m%s%o" % (kind, mode))
        if kind == "f":
            open(p, "w").close()
        else:
            os.mkdir(p)
        os.chmod(p, mode)
        print("%s %04o  %s" % (kind, mode, get(p)))

    print("== 2. 置いて読み戻す")
    f = os.path.join(base, "f")
    with open(f, "w") as fp:
        fp.write("data")
    os.chown(f, 1000, 100)
    os.chmod(f, 0o600)
    acl = [(1, 0, W, "3000"),                     # bob は書けない
           (0, 0, R | W | A | T | TT | C | CC | Y, "OWNER@"),
           (0, 0, R | T | C | Y, "2000"),            # alice は読める
           (0, GROUP_FLAG, R | W | A | T | C | Y, "500"),   # グループ 500 は読み書き
           (0, GROUP_FLAG, R | W | A | T | C | Y, "GROUP@"),
           (0, 0, T | C | Y, "EVERYONE@")]
    print("set", setacl(f, acl))
    print("get", get(f))
    print("mode %04o" % (os.stat(f).st_mode & 0o7777))

    print("== 3. 利用者を替えた読み書き")
    for who, uid, gid, groups in [("owner", 1000, 100, []), ("alice", 2000, 200, []), ("bob", 3000, 100, []),
                                  ("carol", 4000, 300, [500]), ("dave", 5000, 999, [])]:
        rd = as_user(uid, gid, groups, try_open(f, os.O_RDONLY))
        wr = as_user(uid, gid, groups, try_open(f, os.O_WRONLY))
        print("%-5s read %-6s write %s" % (who, rd, wr))

    print("== 4. chmod の後")
    os.chmod(f, 0o644)
    print("mode %04o  %s" % (os.stat(f).st_mode & 0o7777, get(f)))
    print("dave read", as_user(5000, 999, [], try_open(f, os.O_RDONLY)))

    print("== 5. ACE 203 個(nfs/001)")
    g = os.path.join(base, "many")
    open(g, "w").close()
    RW = R | W | A | T | C | Y
    many = [(0, 0, RW, "OWNER@")] + [(0, 0, RW, str(i)) for i in range(9802, 10002)] + \
           [(0, GROUP_FLAG, RW, "GROUP@"), (0, 0, RW, "EVERYONE@")]
    print("set", setacl(g, many))
    try:
        got = dec(os.getxattr(g, XA))
        print("数 %d、許可 %d" % (len(got), sum(1 for a in got if a[0] == 0)))
    except OSError as e:
        print("get ERR", errno.errorcode.get(e.errno))
    os.system("rm -rf '%s'" % base)


if __name__ == "__main__":
    main()
