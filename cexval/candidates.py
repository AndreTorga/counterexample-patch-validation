"""Candidate patches: LLM-generated (V_LLM) and fix mutants (positive controls).

An LLM candidate is built exactly the way AI-SSD Phase 3 builds one: the
vulnerable tree V- with the response applied to the vulnerable file by AI-SSD's
own ``build_patched_file_from_response`` (SEARCH/REPLACE blocks, falling back
to whole-function replacement). A mutant candidate is V+ with one
security-aware mutation applied to the code the developer fix added.
"""
from __future__ import annotations

import difflib
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from . import config, mutants
from .build import CveBuild, git_show
from .subjects import Subject

sys.path.insert(0, str(config.AISSD_PIPELINE))
import patch_generator as pg  # noqa: E402  (AI-SSD Phase 2: response parsing / application)

LLM_RESPONSES = config.DATA / "llm_responses"


@dataclass
class Candidate:
    cid: str                       # "llm:haiku" | "mut:DG0" ...
    kind: str                      # "llm" | "mutant"
    files: Dict[str, Optional[bytes]] = field(default_factory=dict)
    apply_error: Optional[str] = None
    meta: Dict = field(default_factory=dict)


def _diff_stats(old: str, new: str) -> Dict[str, int]:
    a, b = old.splitlines(), new.splitlines()
    added = removed = hunks = 0
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        hunks += 1
        removed += i2 - i1
        added += j2 - j1
    return {"lines_added": added, "lines_removed": removed, "hunks": hunks}


def llm_candidates(s: Subject, cb: CveBuild, models: Optional[List[str]] = None) -> List[Candidate]:
    out = []
    models = models or sorted(p.name for p in LLM_RESPONSES.iterdir() if p.is_dir())
    v_file_b = git_show(s.parent, s.file_path)
    for m in models:
        rp = LLM_RESPONSES / m / f"{s.cve}.txt"
        if not rp.exists() or v_file_b is None or not s.f_name:
            continue
        resp = rp.read_text(errors="replace")
        if not resp.strip():   # no answer (e.g. the prompt exceeded the model's context window)
            out.append(Candidate(f"llm:{m}", "llm", dict(cb.vminus_files()), meta={"model": m, "mode": "empty"},
                                 apply_error="empty answer"))
            continue
        v_file = v_file_b.decode("utf-8", "replace")
        patch = pg.build_patched_file_from_response(resp, s.f_name, v_file)
        files = dict(cb.vminus_files())
        cand = Candidate(f"llm:{m}", "llm", files, meta={"model": m, "mode": patch["mode"],
                                                          "sr_blocks": patch["sr_blocks"],
                                                          "sr_applied": patch["sr_applied"]})
        if patch["apply_error"] or (patch["mode"] == "whole_function" and not patch["function_replaced"]):
            cand.apply_error = patch["apply_error"] or "response could not be applied"
        else:
            new = patch["full_patched_file"]
            files[s.file_path] = new.encode("utf-8")
            cand.meta.update(_diff_stats(v_file, new))
            cand.meta["patch_text"] = "".join(difflib.unified_diff(
                v_file.splitlines(True), new.splitlines(True), "a/" + s.file_path, "b/" + s.file_path, n=2))
        out.append(cand)
    return out


def mutant_candidates(s: Subject, cb: CveBuild, k: Optional[int] = None) -> List[Candidate]:
    pool: List[mutants.Mutant] = []
    for rel in s.revert_files:
        if not rel.endswith(".c"):
            continue
        a, b = git_show(s.parent, rel), git_show(s.fix_commit, rel)
        if a is None or b is None:
            continue
        pool += mutants.generate(rel, a.decode("latin-1"), b.decode("latin-1"))
    picked = mutants.sample(pool, config.MAX_MUTANTS if k is None else k, seed=config.SEED + int(s.cve.split("-")[-1]))
    out = []
    for mu in picked:
        out.append(Candidate(f"mut:{mu.mid}", "mutant", {mu.file: mu.content.encode("latin-1")},
                             meta={"operator": mu.operator, "file": mu.file, "line": mu.line,
                                   "description": mu.description, "pool_size": len(pool)}))
    return out


def fix_stats(s: Subject) -> Dict:
    """Size of the developer fix (used as a vulnerability characteristic)."""
    tot = {"fix_files": 0, "fix_lines_added": 0, "fix_lines_removed": 0, "fix_hunks": 0}
    funcs = set()
    for rel in s.revert_files:
        a, b = git_show(s.parent, rel), git_show(s.fix_commit, rel)
        if b is None:
            continue
        tot["fix_files"] += 1
        st = _diff_stats((a or b"").decode("latin-1"), b.decode("latin-1"))
        tot["fix_lines_added"] += st["lines_added"]
        tot["fix_lines_removed"] += st["lines_removed"]
        tot["fix_hunks"] += st["hunks"]
    return tot
