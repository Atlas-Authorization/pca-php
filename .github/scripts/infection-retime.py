#!/usr/bin/env python3
"""Second chance for TIMED-OUT mutants at twice the Infection timeout (only a second timeout counts).

A mutant that overran the limit of ONE test (tests/bootstrap.php, infection-pertest.py: the failure text carries MARK) is a first-pass
timeout as well, although Infection files it under killed: it is run again with the per-test limits at a larger multiple, and only
a second overrun leaves it a timeout.

  plan:  python3 infection-retime.py plan --log infection-out/log.json --src src --base-dir <dir> --config infection.json5
     Prints the number of lines holding a timed-out mutant. For each such file, <base-dir>/<path under src> is the current file
     with those lines altered (a trailing comment): committed as the git base, `infection --git-diff-lines` mutates only them.
     Writes infection.retime.json5: the config with the timeout doubled and its logs under infection-out/retime-*.
  merge: python3 infection-retime.py merge --log infection-out/log.json --retime infection-out/retime-log.json
     Each first-pass timed-out mutant takes the bucket the second pass gave it (same file, line, mutator and diff); every
     other first-pass result stays. The merged log replaces --log; the second pass's time-skipped count is added.
"""
import json, os, re, sys

BUCKETS = ("escaped", "uncovered", "killed", "timeouted", "errored", "syntaxErrors", "ignored")

MARK = "[pertest-timeout]"  # infection-pertest.py, tests/bootstrap.php

def opt(name):
    return sys.argv[sys.argv.index(name) + 1]

def key(m):
    return (m["mutator"]["originalFilePath"], m["mutator"]["originalStartLine"], m["mutator"]["mutatorName"], m["diff"])

def rel(path):
    return re.sub(r"^(?:.*/)?src/", "", path)

def overran(m):
    return MARK in (m.get("processOutput") or "")

def first_dead(log):
    """first-pass timeouts: process timeouts and kills that were a per-test overrun"""
    return list(log.get("timeouted") or []) + [m for m in log.get("killed") or [] if overran(m)]

def second_bucket(second, m):
    b, ov = second.get(key(m), ("timeouted", True))
    return "timeouted" if b == "killed" and ov else b  # a second overrun is not a kill

def selftest():
    def mk(line, out=""):
        return {"mutator": {"originalFilePath": "src/A.php", "originalStartLine": line, "mutatorName": "M"}, "diff": str(line), "processOutput": out}
    hang, slow, real, tout, lost = mk(1, MARK + " t"), mk(2, MARK + " t"), mk(3, "FAILURES"), mk(4), mk(5, MARK)
    log = {"killed": [hang, slow, real, lost], "timeouted": [tout], "escaped": []}
    assert [m["diff"] for m in first_dead(log)] == ["4", "1", "2", "5"]
    rt = {1: ("killed", True), 2: ("escaped", False), 4: ("killed", False)}  # 5 is not reported again
    second = {key(mk(n)): v for n, v in rt.items()}
    got = {m["diff"]: second_bucket(second, m) for m in first_dead(log)}
    # hang: overran again = timeout; slow: passed at the larger multiple = escaped; tout: killed by a test; lost: stays timeout
    assert got == {"1": "timeouted", "2": "escaped", "4": "killed", "5": "timeouted"}, got
    print("infection-retime selftest: ok")

cmd = sys.argv[1]
if cmd == "selftest":
    selftest()
    sys.exit(0)
log = json.load(open(opt("--log")))
if cmd == "plan":
    src, out = opt("--src"), opt("--base-dir")
    lines = {}
    for m in first_dead(log):
        lines.setdefault(rel(m["mutator"]["originalFilePath"]), set()).add(m["mutator"]["originalStartLine"])
    for f, ls in lines.items():
        cur = open(os.path.join(src, f), encoding="utf-8").read().split("\n")
        p = os.path.join(out, f)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w", encoding="utf-8").write("\n".join(l + " //~infection-retime" if i in ls else l for i, l in enumerate(cur, 1)))
    cfg = open(opt("--config"), encoding="utf-8").read()
    t = re.search(r'"timeout":\s*(\d+)', cfg)
    cfg = cfg.replace(t.group(0), f'"timeout": {2 * int(t.group(1))}').replace("infection-out/log.", "infection-out/retime-log.")
    assert "retime-log.json" in cfg, "the config's json log path was not found"
    open("infection.retime.json5", "w", encoding="utf-8").write(cfg)
    print(sum(len(v) for v in lines.values()))
elif cmd == "merge":
    rt = json.load(open(opt("--retime")))
    second = {key(m): (b, overran(m)) for b in BUCKETS for m in rt.get(b) or []}
    dead = first_dead(log)
    gone = {id(m) for m in dead}
    out = {b: [m for m in log.get(b) or [] if id(m) not in gone] for b in BUCKETS}
    moved = 0
    for m in dead:
        b = second_bucket(second, m)
        moved += b != "timeouted"
        out[b].append(m)
    out["stats"] = dict(log.get("stats", {}))
    out["stats"]["skippedCount"] = out["stats"].get("skippedCount", 0) + rt.get("stats", {}).get("skippedCount", 0)
    json.dump(out, open(opt("--log"), "w"))
    print(f"retime: {len(dead)} first-pass timeouts, {moved} decided at twice the limit, "
          f"{len(out['timeouted'])} still timed out")
else:
    sys.exit("infection-retime.py plan|merge|selftest ...")
