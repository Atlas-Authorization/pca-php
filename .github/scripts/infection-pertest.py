#!/usr/bin/env python3
"""Per-test time limits for the mutant runs (the tests/bootstrap.php watchdog reads the file this writes).

  limits:   python3 infection-pertest.py limits --junit coverage/junit.xml --out limits.json --mult 2 --floor 30
     limit of a test = max(floor, mult x its time in the unmutated coverage run (JUnit; the slowest data set of the method)).
  selftest: python3 infection-pertest.py selftest

A mutant is decided test by test: a test that does not end within ITS limit ends the run as a timeout (the watchdog throws a
failure whose text carries MARK), a failing test is a kill, and a mutant survives only when every covering test passes within its
limit. So a hang costs the limit of the test it hangs in, not the sum of all covering tests. A test with no baseline gets the
default limit and is logged (PCA_TEST_LIMITS_LOG). infection-retime.py reads MARK: a first-pass overrun is run again at a larger
multiple and only a second overrun stays a timeout.
"""
import json, re, sys, xml.etree.ElementTree as ET

MARK = "[pertest-timeout]"  # also in tests/bootstrap.php


def key(case):
    cls = case.get("class") or (case.get("classname") or "").replace(".", "\\")
    return f"{cls}::{re.sub(r' with data set.*$', '', case.get('name') or '')}"


def baselines(junit):
    """test key -> seconds in the coverage run (the slowest data set of a method)."""
    out = {}
    for c in ET.parse(junit).iter("testcase"):
        out[key(c)] = max(out.get(key(c), 0.0), float(c.get("time") or 0))
    return out


def build_limits(base, mult, floor):
    return {k: max(float(floor), mult * t) for k, t in base.items()}


def decide(tests, limits, default):
    """tests: [(key, seconds it takes (None = never ends), passes)]. -> (verdict, seconds spent)."""
    spent = 0.0
    for k, secs, ok in tests:
        lim = limits.get(k, default)
        if secs is None or secs > lim:
            return "timeout", spent + lim
        spent += secs
        if not ok:
            return "killed", spent
    return "survived", spent


def selftest():
    base = {"T::one": 5.0, "T::two": 10.0, "T::three": 2.0}
    lim = build_limits(base, 2, 1)
    assert lim == {"T::one": 10.0, "T::two": 20.0, "T::three": 4.0}, lim
    assert build_limits({"T::x": 0.1}, 2, 30) == {"T::x": 30.0}  # the floor
    ok = lambda k, s: (k, s, True)
    # a hang in test 2 times out at test 2's limit; test 3 never runs
    assert decide([ok("T::one", 5), ok("T::two", None), ok("T::three", 1)], lim, 100) == ("timeout", 25.0)
    # slower than its limit is a timeout too, at the limit
    assert decide([ok("T::one", 5), ok("T::two", 21)], lim, 100) == ("timeout", 25.0)
    # a fast failure is a kill, and ends the run
    assert decide([("T::one", 1, False), ok("T::two", None)], lim, 100) == ("killed", 1.0)
    # all pass within their limits: survives
    assert decide([ok("T::one", 9), ok("T::two", 20), ok("T::three", 4)], lim, 100) == ("survived", 33.0)
    # a test with no baseline gets the default limit
    assert decide([ok("T::new", None)], lim, 100) == ("timeout", 100.0)
    # a first-pass overrun is run again at a larger multiple: a slow test passes, a real hang overruns again
    lim4 = build_limits(base, 4, 1)
    assert decide([ok("T::two", 21)], lim, 100)[0] == "timeout" and decide([ok("T::two", 21)], lim4, 100)[0] == "survived"
    assert decide([ok("T::two", None)], lim4, 100) == ("timeout", 40.0)
    # keys: data sets fold into the method, the slowest counts
    import io
    x = io.StringIO('<testsuites><testsuite><testcase class="A\\B" name="testX with data set #0" time="1.5"/>'
                    '<testcase class="A\\B" name="testX with data set #1" time="4"/><testcase classname="A.C" name="testY" time="2"/></testsuite></testsuites>')
    assert baselines(x) == {"A\\B::testX": 4.0, "A\\C::testY": 2.0}
    print("infection-pertest selftest: ok")


if __name__ == "__main__":
    a = sys.argv[1:]
    opt = lambda n: a[a.index(n) + 1]
    if a[:1] == ["selftest"]:
        selftest()
    elif a[:1] == ["limits"]:
        lim = build_limits(baselines(opt("--junit")), float(opt("--mult")), float(opt("--floor")))
        json.dump({"mult": float(opt("--mult")), "floor": float(opt("--floor")), "limits": lim}, open(opt("--out"), "w"))
        big = max(lim.items(), key=lambda kv: kv[1], default=("-", 0))
        print(f"pertest: {len(lim)} test limits (x{opt('--mult')}, floor {opt('--floor')} s), largest {big[1]:.0f} s ({big[0]}), "
              f"sum {sum(lim.values()) / 60:.0f} min")
    else:
        sys.exit("infection-pertest.py limits|selftest ...")
