"""Write a review sheet of the candidates that survived counterexample search, to
support the manual triage reported in the paper (equivalent mutant vs. missed
weakness; plausible LLM patch vs. suspicious one).

    python3 -m cexval.triage [--sample 15] > results/triage.md
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from . import config
from .build import git_show
from .candidates import mutant_candidates
from .build import CveBuild
from .subjects import subjects_by_cve


def context(text: str, line: int, radius: int = 6) -> str:
    lines = text.splitlines()
    lo, hi = max(0, line - 1 - radius), min(len(lines), line + radius)
    return "\n".join(f"{'>' if i + 1 == line else ' '} {i + 1:5d}  {lines[i]}" for i in range(lo, hi))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=15)
    ap.add_argument("--path", default="on", choices=["on", "off", "all"])
    args = ap.parse_args(argv)
    subj = subjects_by_cve()
    rows = []
    for f in sorted((config.RESULTS / "campaign").glob("CVE-*.json")):
        d = json.loads(f.read_text())
        for c in d.get("candidates", []):
            if c.get("kind") != "mutant" or not c.get("cv"):
                continue
            if (c.get("ce") or {}).get("verdict") == "REJECTED":
                continue
            cov = c.get("mut_line_cov") or {}
            on = any(cov.get(g) for g in ("POC", "G1", "G2T", "G2B"))
            if args.path == "on" and not on or args.path == "off" and on:
                continue
            rows.append((d["cve"], c))
    rng = random.Random(config.SEED)
    rng.shuffle(rows)
    print(f"# Surviving conventionally accepted mutants ({args.path}-path): {len(rows)}; sample of {args.sample}\n")
    for cve, c in rows[: args.sample]:
        m = c["meta"]
        s = subj[cve]
        vplus = (git_show(s.fix_commit, m["file"]) or b"").decode("latin-1")
        print(f"## {cve} {c['cid']} ({m['operator']}) {m['file']}:{m['line']}\n")
        print(f"- mutation: `{m['description']}`")
        print(f"- verdict: {(c.get('ce') or {}).get('verdict')}, coverage of mutated line: {c.get('mut_line_cov')}")
        print("\n```c\n" + context(vplus, m["line"]) + "\n```\n")


if __name__ == "__main__":
    main()
