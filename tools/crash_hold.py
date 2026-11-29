#!/usr/bin/env python3
"""落ちて戻るの試験(段階 6)の客の側。OptiPlex で動かす。

  crash_hold.py hold <file>                          ファイル全体に書きのロックを取り、持ち続ける(1 分ごとに held と出す)
  crash_hold.py test <server> <export> <dir> <file>  別の客(probe-b)として NLM の TEST を投げる(取り戻されていれば DENIED)
  crash_hold.py append <dir> <state>                 <dir>/app.<k> に 4 KiB の記録を O_DIRECT | O_SYNC で追記し続ける。
                                                     答えが返るたびに (k, i) を <state>(ローカル)に書く。4,096 個ごとに
                                                     次のファイルへ移り、2 つ前のファイルは消す(作る・伸ばす・消すを確定させる)
  crash_hold.py verify <dir> <state>                 <state> の (k, i) までの記録が全部読めるか(答えを返したものの欠けを探す)

範囲ロックの表は NLM と NFSv4 で共通なので、v4.1 で持ったロックも NLM の TEST で見える。
"""
import fcntl
import mmap
import os
import struct
import sys
import time
import zlib

REC = 4096
PER_FILE = 4096


def hold(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o666)
    fcntl.lockf(fd, fcntl.LOCK_EX, 0, 0)
    print("held pid=%d" % os.getpid(), flush=True)
    while True:
        time.sleep(60)
        try:
            os.fstat(fd)
        except OSError as e:  # noqa
            print("error %r" % e, flush=True)
        print("held", flush=True)


def test(host, exp, dname, fname):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from nlm_probe import NlmProbe  # noqa: E402
    p = NlmProbe(host, exp)
    st, d, a = p.p.lookup(p.p.root, dname)
    st, f, a = p.p.lookup(d, fname)
    r = p.test(f, "probe-b", 2, 1, 0, 1)
    # 本当に持たれている(DENIED holder(...))ときだけ DENIED。grace の DENIED_GRACE_PERIOD などは別に出す
    print(fname, "DENIED" if str(r).startswith("DENIED holder") else str(r).split("(")[0])


def record(k, i):
    head = struct.pack(">IIQ", k, i, 0x5546535245434F52)
    body = (head * (REC // len(head)))[:REC - 4]
    return body + struct.pack(">I", zlib.crc32(body))


def append(d, state):
    buf = mmap.mmap(-1, REC)   # O_DIRECT のために揃えた場所
    sfd = os.open(state, os.O_RDWR | os.O_CREAT, 0o644)
    k = 0
    while True:
        path = os.path.join(d, "app.%d" % k)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_DIRECT | os.O_SYNC, 0o644)
        for i in range(PER_FILE):
            buf.seek(0)
            buf.write(record(k, i))
            n = os.pwritev(fd, [buf], i * REC)
            if n != REC:
                print("short %d" % n, flush=True)
                sys.exit(1)
            os.pwrite(sfd, b"%10d %10d\n" % (k, i), 0)   # 答えが返った記録
        os.close(fd)
        if k >= 2:
            try:
                os.unlink(os.path.join(d, "app.%d" % (k - 2)))
            except OSError as e:
                print("unlink %r" % e, flush=True)
        k += 1


def verify(d, state):
    k, i = (int(x) for x in open(state).read().split())
    bad = []
    files = [(k, i + 1)] + ([(k - 1, PER_FILE)] if k >= 1 else [])
    for kk, n in files:
        path = os.path.join(d, "app.%d" % kk)
        try:   # O_DIRECT で読む(客のページキャッシュではなくサーバの中身を見る)
            fd = os.open(path, os.O_RDONLY | os.O_DIRECT)
            buf = mmap.mmap(-1, 1 << 20)
            data = b""
            while len(data) < n * REC:
                got = os.preadv(fd, [buf], len(data))
                if got <= 0:
                    break
                data += buf[:got]
            os.close(fd)
            data = data[:n * REC]
        except OSError as e:
            bad.append("app.%d: %r" % (kk, e))
            continue
        if len(data) < n * REC:
            bad.append("app.%d: 長さ %d(%d 個のはず)" % (kk, len(data), n))
        for j in range(min(n, len(data) // REC)):
            if data[j * REC:(j + 1) * REC] != record(kk, j):
                bad.append("app.%d の %d 番が違う" % (kk, j))
                break
    print("append (%d, %d) %s" % (k, i, "ok" if not bad else "NG " + "; ".join(bad[:3])))


if __name__ == "__main__":
    c = sys.argv[1]
    if c == "hold":
        hold(sys.argv[2])
    elif c == "test":
        test(*sys.argv[2:6])
    elif c == "append":
        append(sys.argv[2], sys.argv[3])
    else:
        verify(sys.argv[2], sys.argv[3])
