#!/usr/bin/env python3
"""
NLM v4 / NSM の外からの検査(PLAN.md 7 章の段階 4)。客の機械(OptiPlex)から生の RPC で NLM と NSM を呼び、
項目ごとに答えの形を 1 行にまとめて出す。nfs3_probe.py と同じく、knfsd の答えと --compare で突き合わせる。

    sudo python3 tools/nlm_probe.py 192.168.101.11 /ufs --out ufs.nlm.txt
    sudo python3 tools/nlm_probe.py <knfsd の ip> /srv/knfs --out knfsd.nlm.txt
    python3 tools/nlm_probe.py --compare knfsd.nlm.txt ufs.nlm.txt

2 つの「客」を caller_name で名乗り分ける(A = probe-a、B = probe-b。同じアドレスからでもサーバは別の客として扱う)。
サーバの衝突の判定・範囲・待つロックと CANCEL・SHARE・FREE_ALL・grace の外の reclaim・壊れたハンドル・NSM の
各手続きを見る。SM_NOTIFY はアドレスの文字列を mon_name にして送る(knfsd は既定で客をアドレスで見張る)ので、
このアドレスから取ったロックが全部外れる(最後に行う)。
前提: エクスポートは no_root_squash(根の下に作業用のファイルを作る)。標準ライブラリだけを使う。
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nfs3_probe import Rpc, Probe, u32, u64, opq, xstr, auth_sys  # noqa: E402

NLM, NSM = 100021, 100024
STAT = {0: "GRANTED", 1: "DENIED", 2: "DENIED_NOLOCKS", 3: "BLOCKED", 4: "DENIED_GRACE_PERIOD", 5: "DEADLCK",
        6: "ROFS", 7: "STALE_FH", 8: "FBIG", 9: "FAILED"}
END = 0


class NlmProbe:
    def __init__(self, host, path):
        self.p = Probe(host, path)
        pm = Rpc(host, 111)
        st, d = pm.call(100000, 2, 3, u32(NLM, 4, 6, 0))
        assert st == "OK", "GETPORT nlm"
        self.l = Rpc(host, d.u32())
        st, d = pm.call(100000, 2, 3, u32(NSM, 1, 6, 0))
        assert st == "OK", "GETPORT nsm"
        port = d.u32()
        self.s = Rpc(host, port) if port else None
        self.host = host
        self.out = []
        self.ck = 0
        self.myip = self.l.s.getsockname()[0]

    def rec(self, name, val):
        self.out.append((name, val))
        print("%-44s %s" % (name, val))

    def cookie(self):
        self.ck += 1
        return opq(b"ck%06d" % self.ck)

    @staticmethod
    def lock(fh, who, svid, off, ln, oh=b"oh"):
        return xstr(who) + opq(fh) + opq(oh) + u32(svid) + u64(off) + u64(ln)

    def call(self, proc, args):
        st, d = self.l.call(NLM, 4, proc, args)
        if st != "OK":
            return st, d
        d.opq()   # cookie
        return STAT.get(d.u32(), "?"), d

    def test(self, fh, who, svid, excl, off, ln):
        st, d = self.call(1, self.cookie() + u32(1 if excl else 0) + self.lock(fh, who, svid, off, ln))
        if st == "DENIED":
            ex, sv, oh, o, n = d.u32(), d.u32(), d.opq(), d.u64(), d.u64()
            return "DENIED holder(excl=%d svid=%d ohlen=%d off=%d len=%d)" % (ex, sv, len(oh), o, n)
        return st

    def lk(self, fh, who, svid, excl, off, ln, block=0, reclaim=0, proc=2):
        return self.call(proc, self.cookie() + u32(block, 1 if excl else 0) + self.lock(fh, who, svid, off, ln) +
                         u32(reclaim, 3))[0]

    def unlk(self, fh, who, svid, off, ln):
        return self.call(4, self.cookie() + self.lock(fh, who, svid, off, ln))[0]

    def cancel(self, fh, who, svid, excl, off, ln):
        return self.call(3, self.cookie() + u32(1, 1 if excl else 0) + self.lock(fh, who, svid, off, ln))[0]

    def share(self, fh, who, oh, mode, access, un=False, reclaim=0):
        st, d = self.l.call(NLM, 4, 21 if un else 20, self.cookie() + xstr(who) + opq(fh) + opq(oh) + u32(mode, access, reclaim))
        if st != "OK":
            return st
        d.opq()
        s = STAT.get(d.u32(), "?")
        return "%s seq=%d" % (s, d.u32())

    def run(self):
        P = self.p
        w = "nlm.%d" % os.getpid()
        st, s, d = P.c(9, opq(P.root) + xstr(w) + P_sattr(0o777))
        assert s == 0, "MKDIR"
        d.u32(); W = d.opq()
        F = P.create(W, "f")[1]
        G = P.create(W, "g")[1]
        A, B = "probe-a", "probe-b"
        self.rec("NULL", self.l.call(NLM, 4, 0, b"")[0])
        self.rec("TEST 空いている", self.test(F, A, 1, 1, 0, 0))
        self.rec("LOCK A 書き [0, 100)", self.lk(F, A, 1, 1, 0, 100))
        self.rec("TEST B 書き [50, 10)", self.test(F, B, 2, 1, 50, 10))
        self.rec("TEST B 読み [99, 1)", self.test(F, B, 2, 0, 99, 1))
        self.rec("TEST B 書き [100, 終わり)", self.test(F, B, 2, 1, 100, 0))
        self.rec("TEST A 自分(svid 1)", self.test(F, A, 1, 1, 0, 0))
        self.rec("TEST A 別の svid 9", self.test(F, A, 9, 1, 0, 1))
        self.rec("LOCK B 書き 待たない", self.lk(F, B, 2, 1, 10, 5))
        self.rec("LOCK B 書き [100, 200)", self.lk(F, B, 2, 1, 100, 100))
        self.rec("UNLOCK B [100, 200)", self.unlk(F, B, 2, 100, 100))
        # 割る: A の [0,100) から [40,60) を外す
        self.rec("UNLOCK A [40, 60)", self.unlk(F, A, 1, 40, 20))
        self.rec("TEST B [45, 1)(割れた真ん中)", self.test(F, B, 2, 1, 45, 1))
        self.rec("TEST B [30, 20)(割れた前)", self.test(F, B, 2, 1, 30, 20))
        self.rec("TEST B [55, 20)(割れた後)", self.test(F, B, 2, 1, 55, 20))
        # 待つロック と CANCEL
        self.rec("LOCK B 待つ [0, 10)", self.lk(F, B, 2, 1, 0, 10, block=1))
        self.rec("CANCEL B [0, 10)", self.cancel(F, B, 2, 1, 0, 10))
        self.rec("CANCEL 待っていない", self.cancel(F, B, 2, 1, 500, 10))
        self.rec("UNLOCK A 全部", self.unlk(F, A, 1, 0, 0))
        self.rec("TEST B 外した後", self.test(F, B, 2, 1, 0, 0))
        self.rec("UNLOCK 持っていない", self.unlk(F, B, 2, 0, 0))
        # 読みどうし・書きへの上げ
        self.rec("LOCK A 読み 終わりまで", self.lk(F, A, 1, 0, 0, 0))
        self.rec("LOCK B 読み [0, 1)", self.lk(F, B, 2, 0, 0, 1))
        self.rec("LOCK B 書きへ上げる", self.lk(F, B, 2, 1, 0, 1))
        self.rec("TEST B 書き(A の読み 終わりまで)", self.test(F, B, 3, 1, 5, 1))
        self.rec("LOCK A 書きへ上げる(B の読みがある)", self.lk(F, A, 1, 1, 0, 0))
        self.rec("UNLOCK B", self.unlk(F, B, 2, 0, 0))
        self.rec("LOCK A 書きへ上げる", self.lk(F, A, 1, 1, 0, 0))
        self.rec("TEST B 上げた後", self.test(F, B, 2, 0, 1 << 40, 1))
        self.rec("UNLOCK A", self.unlk(F, A, 1, 0, 0))
        # 大きな範囲
        top = (1 << 63) - 1
        self.rec("LOCK A [2^63-1, 1)", self.lk(F, A, 1, 1, top, 1))
        self.rec("TEST B [2^63-2, 2)", self.test(F, B, 2, 1, top - 1, 2))
        self.rec("UNLOCK A [2^63-1, 1)", self.unlk(F, A, 1, top, 1))
        self.rec("LOCK A [10, 2^64-1)(あふれる)", self.lk(F, A, 1, 1, 10, (1 << 64) - 1))
        self.rec("TEST B [1000, 1)", self.test(F, B, 2, 1, 1000, 1))
        self.rec("UNLOCK A [10, 終わり)", self.unlk(F, A, 1, 10, 0))
        self.rec("LOCK A [2^63, 1)", self.lk(F, A, 1, 1, 1 << 63, 1))
        self.rec("TEST B [2^63, 1)", self.test(F, B, 2, 1, 1 << 63, 1))
        self.rec("UNLOCK A [2^63, 1)", self.unlk(F, A, 1, 1 << 63, 1))
        # ファイルが違えば衝突しない
        self.rec("LOCK A 書き g", self.lk(G, A, 1, 1, 0, 0))
        self.rec("TEST B 書き f(g だけ持つ)", self.test(F, B, 2, 1, 0, 0))
        self.rec("UNLOCK A g", self.unlk(G, A, 1, 0, 0))
        # ハンドル
        bad = bytes(len(F))
        self.rec("TEST 0 のハンドル", self.test(bad, A, 1, 1, 0, 0))
        self.rec("LOCK 短いハンドル", self.lk(F[:8], A, 1, 1, 0, 0))
        self.rec("LOCK 長さ 0 のハンドル", self.lk(b"", A, 1, 1, 0, 0))
        st, s, d = P.c(12, opq(W) + xstr("g"))
        self.rec("LOCK 消したファイル", self.lk(G, A, 1, 1, 0, 0))
        self.unlk(G, A, 1, 0, 0)
        # grace の外の reclaim、NM_LOCK
        self.rec("LOCK reclaim(grace の外)", self.lk(F, A, 1, 1, 0, 0, reclaim=1))
        self.rec("NM_LOCK A", self.lk(F, A, 7, 1, 0, 10, proc=22))
        self.rec("TEST B(NM_LOCK の後)", self.test(F, B, 2, 1, 0, 1))
        self.rec("UNLOCK A svid 7", self.unlk(F, A, 7, 0, 10))
        # 客の側の手続き
        st, d = self.l.call(NLM, 4, 5, self.cookie() + u32(1) + self.lock(F, A, 1, 0, 0))
        self.rec("GRANTED(サーバへ)", STAT.get((d.opq(), d.u32())[1], "?") if st == "OK" else st)
        st, d = self.l.call(NLM, 4, 11, self.cookie() + u32(0))
        self.rec("TEST_RES(サーバへ)", "%s left=%d" % (st, d.left()) if st == "OK" else st)
        st, d = self.l.call(NLM, 4, 6, self.cookie() + u32(1) + self.lock(F, A, 1, 0, 0))
        self.rec("TEST_MSG", "%s left=%d" % (st, d.left()) if st == "OK" else st)
        # 引数・手続き
        st, d = self.l.call(NLM, 4, 2, self.cookie() + u32(0))
        self.rec("LOCK 引数が足りない", st)
        st, d = self.l.call(NLM, 4, 16, b"")
        self.rec("手続き 16", st)
        st, d = self.l.call(NLM, 4, 24, b"")
        self.rec("手続き 24", st)
        st, d = self.l.call(NLM, 3, 0, b"")
        self.rec("NLM 版 3 の NULL", st)
        st, d = self.l.call(NLM, 5, 0, b"")
        self.rec("NLM 版 5 の NULL", st if st != "ACC2" else "ACC2 %d..%d" % (d.u32(), d.u32()))
        # 版 3(32 ビットの範囲。NFSv2 の客の形。ハンドルは 32 バイトちょうどでないと受けない = knfsd のハンドルでは試せない)
        def l3(who, svid, off, ln):
            return xstr(who) + opq(F) + opq(b"oh") + u32(svid, off, ln)
        if len(F) == 32:
            st, d = self.l.call(NLM, 3, 2, self.cookie() + u32(0, 1) + l3(A, 1, 100, 0) + u32(0, 3))
            self.rec("v3 LOCK A 書き [100, 終わり)", STAT.get((d.opq(), d.u32())[1], "?") if st == "OK" else st)
            st, d = self.l.call(NLM, 3, 1, self.cookie() + u32(1) + l3(B, 2, 0, 0))
            if st == "OK":
                d.opq(); s3 = d.u32()
                self.rec("v3 TEST B 終わりまで", "%s %s" % (STAT.get(s3, "?"), "holder(excl=%d svid=* ohlen=%d off=%d len=%d)" % (
                    d.u32(), (d.u32(), len(d.opq()))[1], d.u32(), d.u32()) if s3 == 1 else ""))
            else:
                self.rec("v3 TEST B 終わりまで", st)
            self.rec("v4 TEST B(v3 で取ったもの)", self.test(F, B, 2, 1, 1 << 40, 1))
            st, d = self.l.call(NLM, 3, 4, self.cookie() + l3(A, 1, 100, 0))
            self.rec("v3 UNLOCK A", STAT.get((d.opq(), d.u32())[1], "?") if st == "OK" else st)
        else:
            for k in ("v3 LOCK A 書き [100, 終わり)", "v3 TEST B 終わりまで", "v4 TEST B(v3 で取ったもの)", "v3 UNLOCK A"):
                self.rec(k, "skip")
        st, d = self.l.call(NLM, 3, 1, self.cookie() + u32(1) + opq(b"") + u32(0))
        self.rec("v3 TEST 引数が足りない", st)
        st, d = self.l.call(NLM, 3, 2, self.cookie() + u32(0, 1) + xstr(A) + opq(F[:8]) + opq(b"") + u32(1, 0, 0) + u32(0, 3))
        self.rec("v3 LOCK 短いハンドル", STAT.get((d.opq(), d.u32())[1], "?") if st == "OK" else st)
        st, d = self.l.call(NLM, 1, 20, b"")
        self.rec("v1 SHARE", st)
        st, d = self.l.call(NLM, 1, 16, b"")
        self.rec("v1 手続き 16", st)
        st, d = self.l.call(NLM, 2, 0, b"")
        self.rec("NLM 版 2 の NULL", st if st != "ACC2" else "ACC2 %d..%d" % (d.u32(), d.u32()))
        st, d = self.l.call(NLM, 4, 2, self.cookie() + u32(0, 1) + xstr("x" * 1025) + opq(F) + opq(b"") + u32(1) + u64(0) +
                            u64(0) + u32(0, 3))
        self.rec("LOCK caller_name 1025", st if st != "OK" else STAT.get((d.opq(), d.u32())[1], "?"))
        # SHARE
        self.rec("SHARE A 読み / 拒否なし", self.share(F, A, b"s1", 0, 1))
        self.rec("SHARE B 書き / 拒否なし", self.share(F, B, b"s2", 0, 2))
        self.rec("SHARE B 読み / 書きを拒否(A は読みだけ)", self.share(F, B, b"s3", 2, 1))
        self.rec("SHARE B 読み / 読みを拒否(A が読む)", self.share(F, B, b"s4", 1, 1))
        self.rec("UNSHARE A", self.share(F, A, b"s1", 0, 1, un=True))
        self.rec("SHARE B 読み / 読みを拒否(A が消えた)", self.share(F, B, b"s4", 1, 1))
        self.rec("UNSHARE 無いもの", self.share(F, A, b"zz", 0, 1, un=True))
        self.rec("SHARE reclaim(grace の外)", self.share(F, A, b"s5", 0, 1, reclaim=1))
        # FREE_ALL(名前の客の全部を外す)
        self.rec("LOCK B 書き [0,1)", self.lk(F, B, 2, 1, 0, 1))
        st, d = self.l.call(NLM, 4, 23, xstr(B) + u32(5))
        self.rec("FREE_ALL B", "%s left=%d" % (st, d.left()) if st == "OK" else st)
        self.rec("TEST A(FREE_ALL の後)", self.test(F, A, 1, 1, 0, 1))
        st, d = self.l.call(NLM, 4, 23, xstr("nobody") + u32(5))
        self.rec("FREE_ALL 知らない名前", st)
        # NSM
        if self.s:
            S = self.s
            st, d = S.call(NSM, 1, 0, b"")
            self.rec("SM_NULL", st)
            st, d = S.call(NSM, 1, 1, xstr("somehost"))
            self.rec("SM_STAT", "%s res=%d state_odd=%d" % (st, d.u32(), d.u32() & 1) if st == "OK" else st)
            st, d = S.call(NSM, 1, 2, xstr("somehost") + xstr("me") + u32(NLM, 4, 16) + b"\0" * 16)
            self.rec("SM_MON(外から)", "%s res=%d" % (st, d.u32()) if st == "OK" else st)
            st, d = S.call(NSM, 1, 3, xstr("somehost") + xstr("me") + u32(NLM, 4, 16))
            self.rec("SM_UNMON(外から)", "%s left=%d" % (st, d.left()) if st == "OK" else st)
            st, d = S.call(NSM, 1, 4, xstr("me") + u32(NLM, 4, 16))
            self.rec("SM_UNMON_ALL(外から)", "%s left=%d" % (st, d.left()) if st == "OK" else st)
            st, d = S.call(NSM, 1, 7, b"")
            self.rec("SM 手続き 7", st)
            st, d = S.call(NSM, 1, 2, b"")
            self.rec("SM_MON 引数が足りない", st)
            # SM_NOTIFY: 関係の無い名前では外れない / アドレスの文字列なら外れる
            self.rec("LOCK A 書き(NOTIFY の前)", self.lk(F, A, 1, 1, 0, 0))
            st, d = S.call(NSM, 1, 6, xstr("no-such-host") + u32(7))
            self.rec("SM_NOTIFY 知らない名前", st)
            self.rec("TEST B(知らない名前の NOTIFY の後)", self.test(F, B, 2, 1, 0, 1))
            st, d = S.call(NSM, 1, 6, xstr(self.myip) + u32(9))
            self.rec("SM_NOTIFY 自分のアドレス", st)
            import time
            time.sleep(1)
            self.rec("TEST B(自分の NOTIFY の後)", self.test(F, B, 2, 1, 0, 1))
        else:
            self.rec("SM", "rpcbind に status が無い")
        # 片付け
        self.unlk(F, A, 1, 0, 0)
        self.share(F, B, b"s2", 0, 2, un=True)
        self.share(F, B, b"s4", 1, 1, un=True)
        P.c(12, opq(W) + xstr("f"))
        P.c(13, opq(P.root) + xstr(w))


def P_sattr(mode):
    from nfs3_probe import sattr
    return sattr(mode=mode)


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
        import re
        diff = known = 0
        for k in x:
            if "skip" in (x[k], y.get(k)):   # 片方で試せない項目
                print("飛 %-44s %s / %s" % (k, x[k], y.get(k)))
                continue
            if x[k] != y.get(k):
                # 既知の差(knfsd の側の振る舞いで、ufs は規格どおりにした。PLAN.md の段階 4 の記録):
                #  (1) TEST の持ち主の svid: knfsd(Linux 7.0)は lockd の pid を返す
                #  (2) 書きの TEST が、相手の読みのロックと衝突しない(knfsd は GRANTED。LOCK は正しく DENIED)
                strip = lambda v: re.sub(r"svid=\d+", "svid=*", v or "")  # noqa: E731
                if strip(x[k]) == strip(y.get(k)):
                    known += 1
                    print("既知 %-44s %s / %s(svid だけ)" % (k, x[k], y.get(k)))
                    continue
                if k == "TEST B 書き(A の読み 終わりまで)" and x[k] == "GRANTED" and (y.get(k) or "").startswith("DENIED holder(excl=0"):
                    known += 1
                    print("既知 %-44s %s / %s(knfsd の TEST が読みのロックを見ない)" % (k, x[k], y.get(k)))
                    continue
                diff += 1
                print("差 %-44s %s / %s" % (k, x[k], y.get(k)))
        for k in y:
            if k not in x:
                diff += 1
                print("差 %-44s(後だけ)%s" % (k, y[k]))
        print("差 %d 項目、既知の差 %d 項目(全部 %d 項目)" % (diff, known, len(x)))
        sys.exit(1 if diff else 0)
    p = NlmProbe(a.host, a.path)
    p.run()
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            for k, v in p.out:
                f.write("%s\t%s\n" % (k, v))


if __name__ == "__main__":
    main()
