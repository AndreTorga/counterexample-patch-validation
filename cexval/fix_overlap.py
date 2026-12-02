"""How close is each LLM patch to the developer fix? (a memorisation signal)

For the vulnerable file the LLM was given, compare the lines the LLM added with
the lines the developer fix added to the same file (whitespace-normalised;
blank lines, lone braces and comments ignored):

  recall     share of the developer's added lines that the LLM also added
  precision  share of the LLM's added lines that the developer also added
  class      VERBATIM (recall = precision = 1), PARTIAL (recall > 0), NOVEL

All CVEs predate the models' training cutoffs, so a VERBATIM patch is likely a
recalled fix rather than a derived one. No program is executed.

    python3 -m cexval.fix_overlap        # writes results/fix_overlap.json
"""
from __future__ import annotations

import difflib
import json
import re
import sys
from typing import Dict, List

from . import config
from .build import git_show
from .subjects import load_subjects

sys.path.insert(0, str(config.AISSD_PIPELINE))
import patch_generator as pg  # noqa: E402

TRIVIAL = re.compile(r"^([{}();]*|//.*|/\*.*|\*.*|\*/)$")


def norm(line: str) -> str:
    return " ".join(line.split())


def added_lines(old: str, new: str) -> List[str]:
    a, b = old.splitlines(), new.splitlines()
    out = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        if tag in ("insert", "replace"):
            out += [norm(x) for x in b[j1:j2]]
    return [x for x in out if x and not TRIVIAL.match(x)]


def overlap(dev: List[str], llm: List[str]) -> Dict:
    ds, ls = set(dev), set(llm)
    inter = ds & ls
    rec = len(inter) / len(ds) if ds else 0.0
    prec = len(inter) / len(ls) if ls else 0.0
    cls = "VERBATIM" if ds and ds == ls else ("PARTIAL" if inter else "NOVEL")
    return {"n_dev": len(ds), "n_llm": len(ls), "recall": round(rec, 3), "precision": round(prec, 3), "class": cls}


def main():
    res: Dict = {}
    models = sorted(p.name for p in (config.DATA / "llm_responses").iterdir() if p.is_dir())
    for s in load_subjects():
        old_b, new_b = git_show(s.parent, s.file_path), git_show(s.fix_commit, s.file_path)
        if not s.f_name or old_b is None or new_b is None:
            continue
        old, fixed = old_b.decode("utf-8", "replace"), new_b.decode("utf-8", "replace")
        dev = added_lines(old, fixed)
        for m in models:
            rp = config.DATA / "llm_responses" / m / f"{s.cve}.txt"
            if not rp.exists():
                continue
            p = pg.build_patched_file_from_response(rp.read_text(errors="replace"), s.f_name, old)
            if p["apply_error"] or not p.get("full_patched_file"):
                continue
            res.setdefault(s.cve, {})[m] = overlap(dev, added_lines(old, p["full_patched_file"]))
    out = config.RESULTS / "fix_overlap.json"
    out.write_text(json.dumps(res, indent=1))
    from collections import Counter
    for m in models:
        c = Counter(v[m]["class"] for v in res.values() if m in v)
        print(m, dict(c))


if __name__ == "__main__":
    main()
