"""Characterise the behavioural deviations (CE_regress) of conventionally accepted candidates.

A deviation is a benign input (V- and V+ clean and identical) on which the
candidate is clean but prints something else. For every accepted candidate with
deviations we re-run V+ and the candidate on (up to ``--per-cand``) deviating
inputs, capture both outputs and compare them at the first differing line,
ignoring tcpdump's truncation marker ``[|proto]``:

  PRINTS_LESS    the candidate's output is V+'s with tokens removed (it skips a
                 field or gives up on the packet sooner than the developer fix);
  PRINTS_MORE    V+'s output is the candidate's with tokens removed (the
                 candidate decodes more than the developer fix allows);
  PRINTS_OTHER   tokens differ (other values or text);
  STATUS         different exit status.

    python3 -m cexval.deviations [--only CVE-...] [--per-cand 25]

Writes results/deviations.json.
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shlex
import subprocess
from collections import Counter
from typing import Dict, List, Optional, Tuple

from . import config, runner



def capture(binary: str, path: str, flags: str, timeout: float) -> Tuple[Optional[int], List[str]]:
    env = dict(os.environ, ASAN_OPTIONS=config.ASAN_OPTIONS)
    env.pop("LD_PRELOAD", None)
    args = config.ISOLATE + [binary] + shlex.split(flags) + ["-r", path]
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                           env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, []
    return p.returncode, p.stdout.decode("latin-1", "replace").splitlines()


def relation(rc_p, out_p: List[str], rc_c, out_c: List[str]) -> Tuple[str, str, str]:
    """Token-level comparison of V+'s and the candidate's outputs."""
    if rc_p != rc_c:
        return "STATUS", f"exit {rc_p}", f"exit {rc_c}"
    i = 0
    while i < len(out_p) and i < len(out_c) and out_p[i] == out_c[i]:
        i += 1
    a = out_p[i] if i < len(out_p) else ""
    b = out_c[i] if i < len(out_c) else ""
    ta = " ".join(out_p[i:]).split()[:5000]
    tb = " ".join(out_c[i:]).split()[:5000]
    if ta == tb:
        return "SAME", a, b
    ops = {op for op, *_ in difflib.SequenceMatcher(None, ta, tb, autojunk=False).get_opcodes()} - {"equal"}
    if ops == {"delete"}:
        return "PRINTS_LESS", a, b
    if ops == {"insert"}:
        return "PRINTS_MORE", a, b
    return "PRINTS_OTHER", a, b


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--per-cand", type=int, default=25)
    args = ap.parse_args(argv)
    only = set(c for c in args.only.split(",") if c)
    out_path = config.RESULTS / "deviations.json"
    res: Dict = json.loads(out_path.read_text()) if out_path.exists() and only else {}
    for f in sorted((config.RESULTS / "campaign").glob("CVE-*.json")):
        rec = json.loads(f.read_text())
        cve = rec["cve"]
        if only and cve not in only:
            continue
        cands = [c for c in rec.get("candidates", [])
                 if c.get("cv") and (c.get("ce") or {}).get("counts", {}).get("CE_REGRESS")]
        if not cands:
            continue
        root = config.WORK / "cves" / cve
        inputs = json.loads((root / "ce" / "inputs.json").read_text())
        benign = [x for x in inputs if x["class"] == "BENIGN"]
        vp = str(root / "bin" / "vplus")
        timeout = max(2.0, 2 * (rec.get("run_timeout_s") or 1.0))
        for c in cands:
            b = root / "bin" / c["cid"].replace(":", "_")
            if not b.exists():
                continue
            oc = runner.run_many(str(b), [(x["iid"], x["path"]) for x in benign], rec["flags"],
                                 timeout=rec.get("run_timeout_s"))
            dev = []
            for x in benign:
                o, p = oc[x["iid"]], x["vplus"]
                if runner.Outcome.crashed.fget(o) or o.hung:
                    continue
                if (o.status, o.exit, o.out_hash[:12]) != (p["s"], p["x"], p["h"]):
                    dev.append(x)
            rel, gens, ex = Counter(), Counter(x["gen"] for x in dev), []
            for x in dev[: args.per_cand]:
                rp, op = capture(vp, x["path"], rec["flags"], timeout)
                rc, occ = capture(str(b), x["path"], rec["flags"], timeout)
                r, la, lb = relation(rp, op, rc, occ)
                rel[r] += 1
                if len(ex) < 2 and r != "SAME":
                    ex.append({"iid": x["iid"], "gen": x["gen"], "desc": x["desc"], "rel": r,
                               "vplus": la[:220], "cand": lb[:220]})
            res[f"{cve}|{c['cid']}"] = {"cve": cve, "cid": c["cid"], "kind": c["kind"], "n_benign": len(benign),
                                       "n_dev": len(dev), "by_gen": dict(gens), "checked": sum(rel.values()),
                                       "relation": dict(rel), "examples": ex}
            print(f"{cve} {c['cid']}: {len(dev)} deviations {dict(gens)} {dict(rel)}", flush=True)
        out_path.write_text(json.dumps(res, indent=1))
    out_path.write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
