#!/usr/bin/env python3
"""
pynfs(nfs4.1/testserver.py --json)の結果を 2 つ比べる(PLAN.md 7 章の段階 5: knfsd と同じ合格の集合を目標)。

    python3 tools/pynfs_cmp.py knfsd.json ufs.json

knfsd が通り(PASS)ufs が通らない(FAIL / WARN / 走らない)項目を出す。終了コード 0 = その項目が無い。
json の形は pynfs の testmod.json_printresults(testsuites[].testcase[] に name / code / failure / skipped)。
標準ライブラリだけを使う。
"""
import json
import sys


def load(path):
    with open(path, encoding="utf-8") as f:
        j = json.load(f)
    r = {}
    suites = j.get("testsuites") or [j]   # pynfs の版によって根に testcase が並ぶ
    for suite in suites:
        for tc in suite.get("testcase", []):
            name = tc.get("code") or tc.get("name")
            if "failure" in tc:
                st = "FAIL"
            elif "skipped" in tc:
                st = "SKIP"
            elif "warning" in tc:
                st = "WARN"
            else:
                st = "PASS"
            msg = ""
            if "failure" in tc:
                msg = (tc["failure"].get("message") or "")[:160]
            r[name] = (st, msg, tc.get("name", ""))
    return r


def main():
    a, b = load(sys.argv[1]), load(sys.argv[2])
    for lab, x in (("knfsd", a), ("ufs", b)):
        c = {}
        for st, _, _ in x.values():
            c[st] = c.get(st, 0) + 1
        print("%-6s %s" % (lab, " ".join("%s %d" % kv for kv in sorted(c.items()))))
    bad = []
    for k, (st, _, nm) in sorted(a.items()):
        if st != "PASS":
            continue
        ub = b.get(k)
        if ub is None or ub[0] != "PASS":
            bad.append((k, nm, ub))
    print("knfsd が通り ufs が通らない: %d" % len(bad))
    for k, nm, ub in bad:
        print("  %-10s %-32s %s %s" % (k, nm[:32], ub[0] if ub else "無い", ub[1] if ub else ""))
    better = [k for k, (st, _, _) in sorted(b.items()) if st == "PASS" and a.get(k, ("無い",))[0] != "PASS"]
    print("ufs だけ通る: %d %s" % (len(better), " ".join(better[:40])))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
