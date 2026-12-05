"""Classify what each fix mutant weakens, from the text it changes in V+.

  CAPTURED  a check on the bytes actually captured: ND_TCHECK*/ND_TTEST*,
            caplen, snapend. Weakening it can let the dissector read past the
            end of the captured packet, which AddressSanitizer reports.
  CLAIMED   a check on a length taken from the packet or the capture header
            (length, len, *len): the claimed size, not the captured one.
  VALUE     any other condition (a field value, a terminator, a type code).
  HUNK      an RH mutant: it reverts a whole hunk of the fix, not one check.

The changed text is the dropped guard (DG), the weakened operand (BW), the
dropped operand (DD) or the reverted hunk (RH). ``backed`` marks a CLAIMED or
VALUE mutant with a capture check within six lines of the weakened line, i.e. a
weakening that defence in depth may make harmless for memory safety (a
heuristic, checked by hand on a sample). ``func`` is the function that holds the
weakened line, to tell sibling code in the crashing function from other functions.
No program is executed.

    python3 -m cexval.mutant_kinds       # writes results/mutant_kinds.json
"""
from __future__ import annotations

import difflib
import json
import re
from typing import Dict

from . import config
from .build import git_show
from .candidates import mutant_candidates
from .subjects import subjects_by_cve

CAPTURED = re.compile(r"ND_TCHECK|ND_TTEST|ND_BYTES|\bcaplen\b|snapend")
CLAIMED = re.compile(r"\b\w*len(gth)?\b", re.I)
SEPS = re.compile(r"\|\||&&|[(),;{}]")
BACK_RADIUS = 6


def classify(text: str) -> str:
    if CAPTURED.search(text):
        return "CAPTURED"
    if CLAIMED.search(text):
        return "CLAIMED"
    return "VALUE"


FUNC_NAME = re.compile(r"([A-Za-z_]\w*)\s*\(")


def enclosing_function(lines, ln: int):
    """Name of the C function around 1-based line ``ln`` (tcpdump style: ``{`` in column 0)."""
    i = min(ln - 1, len(lines) - 1)
    while i > 0 and not lines[i].startswith("{"):
        i -= 1
    j = i - 1
    while j > 0 and not FUNC_NAME.search(lines[j]):
        j -= 1
    m = FUNC_NAME.search(lines[j]) if j >= 0 and lines else None
    return m.group(1) if m else None


def changed_operand(a: str, b: str) -> str:
    """The operand of line ``a`` (V+) that the mutant ``b`` changes."""
    if CAPTURED.search(a) and re.search(r"ND_TCHECK|ND_TTEST", a):
        return a.strip()
    ops = [o for o in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if o[0] != "equal"]
    if not ops:
        return a.strip()
    i1, i2 = ops[0][1], ops[-1][2]
    left, right = 0, len(a)
    for m in SEPS.finditer(a):
        if m.end() <= i1:
            left = m.end()
        elif m.start() >= i2:
            right = m.start()
            break
    return a[left:right].strip()


def changed_text(vplus: str, mutant: str, operator: str) -> str:
    a, b = vplus.splitlines(), mutant.splitlines()
    parts = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if operator in ("BW", "DD") and tag == "replace" and i2 - i1 == 1 and j2 - j1 == 1:
            if operator == "DD":
                # the dropped operand is the part of a missing from b
                sm = difflib.SequenceMatcher(None, a[i1], b[j1], autojunk=False)
                gone = "".join(a[i1][x1:x2] for t, x1, x2, _, _ in sm.get_opcodes() if t in ("delete", "replace"))
                parts.append(gone)
            else:
                parts.append(changed_operand(a[i1], b[j1]))
        else:
            parts += a[i1:i2]
    return " ".join(" ".join(p.split()) for p in parts)


def main():
    subj = subjects_by_cve()
    out: Dict[str, Dict] = {}
    for f in sorted((config.RESULTS / "campaign").glob("CVE-*.json")):
        d = json.loads(f.read_text())
        s = subj.get(d["cve"])
        if s is None:
            continue
        muts = {c.cid: c for c in mutant_candidates(s, None)}
        for c in d.get("candidates", []):
            if c.get("kind") != "mutant" or c["cid"] not in muts:
                continue
            m = muts[c["cid"]]
            path = m.meta["file"]
            vplus = (git_show(s.fix_commit, path) or b"").decode("latin-1")
            txt = changed_text(vplus, m.files[path].decode("latin-1"), m.meta["operator"])
            # a reverted hunk is not a single check: it gets its own class
            kind = "HUNK" if m.meta["operator"] == "RH" else classify(txt)
            # a capture check within BACK_RADIUS lines of the weakened line (defence in depth)
            lines = vplus.splitlines()
            ln = m.meta.get("line") or 0
            near = lines[max(0, ln - 1 - BACK_RADIUS): ln + BACK_RADIUS]
            backed = kind in ("CLAIMED", "VALUE") and any(CAPTURED.search(x) for x in near)
            out[f"{d['cve']}|{c['cid']}"] = {"kind": kind, "backed": backed, "text": txt[:300],
                                             "func": enclosing_function(lines, ln) if ln else None}
    (config.RESULTS / "mutant_kinds.json").write_text(json.dumps(out, indent=1))
    from collections import Counter
    print(Counter(v["kind"] for v in out.values()))


if __name__ == "__main__":
    main()
