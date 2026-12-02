"""Three-arm reading of the regression suite.

The campaign compares a candidate with V+ on the regression tests that execute a
file the candidate changes. A difference is only a *regression* when V- and V+
agree on that test: when the developer fix itself changed the test's output
(the CVE's own test, or a fix that also reworded output), a candidate that
differs from V+ has not necessarily broken anything. This pass re-runs, for
every candidate with a regression-suite difference, all tests on V-, V+ and the
candidate and classifies each test with the same rule as the counterexamples
(differential.judge). It adds ``rt3`` to each candidate record.

    python3 -m cexval.rt_recheck [--shard i/n]
"""
from __future__ import annotations

import json
from collections import Counter

from . import config, runner
from .build import CveBuild
from .conventional import regression_tests
from .differential import judge, input_class
from .subjects import subjects_by_cve


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", default="0/1", help="i/n: process every n-th CVE starting at i")
    args = ap.parse_args(argv)
    si, sn = (int(x) for x in args.shard.split("/"))
    subj = subjects_by_cve()
    files = sorted((config.RESULTS / "campaign").glob("CVE-*.json"))
    for f in [f for k, f in enumerate(files) if k % sn == si]:
        d = json.loads(f.read_text())
        cands = [c for c in d.get("candidates", []) if (c.get("rt") or {}).get("failing", 0) > 0 and "rt3" not in c]
        if not cands:
            continue
        s = subj[d["cve"]]
        cb = CveBuild(s)
        tests = regression_tests(cb.tree)
        if not tests:
            continue
        tree = str(cb.tree)

        def suite(binary):
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=2) as ex:
                futs = {n: ex.submit(runner.run, binary, str(cb.tree / cap), fl, None, True, tree)
                        for n, cap, fl in tests}
                return {n: fu.result() for n, fu in futs.items()}

        om, op = suite(cb.binary("vminus")), suite(cb.binary("vplus"))
        for c in cands:
            b = cb.binary(c["cid"].replace(":", "_"))
            if not b:
                continue
            oc = suite(b)
            cnt, ex = Counter(), []
            for n, _, _ in tests:
                cls = input_class(om[n], op[n])
                v = judge(om[n], op[n], oc[n])
                if v:
                    cnt[v] += 1
                    if len(ex) < 5:
                        ex.append({"test": n, "class": cls, "type": v})
                elif oc[n].behaviour() != op[n].behaviour():
                    cnt[f"differs_on_{cls}"] += 1
            c["rt3"] = {"counts": dict(cnt), "examples": ex, "tests": len(tests)}
        f.write_text(json.dumps(d, indent=1))
        print(d["cve"], [(c["cid"], c.get("rt3", {}).get("counts")) for c in cands], flush=True)


if __name__ == "__main__":
    main()
