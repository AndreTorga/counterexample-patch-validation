"""Line coverage of the developer fix (gcov), used for two things:

  * coverage information for the analysis: which lines of the patched files the
    PoC executes on V+, and which lines each generator's inputs execute. A
    mutant whose mutated line the PoC never executes is *off the PoC path*;
    PoC-based validation cannot distinguish it by construction.
  * regression test selection: a regression test that executes no line of a
    file cannot observe a change confined to that file, so each candidate is
    only run on the TESTLIST entries that execute the file it modifies.

The coverage build is V+ compiled with gcc --coverage (no sanitizer) in its
own tree, linked against the same exact-buffer libpcap.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from . import config, runner
from .build import CveBuild
from .subjects import Subject

COV_CFLAGS = "-O0 -g --coverage -fcommon -w"
_LINE = re.compile(r"^\s*([0-9]+|#####|=====|-)\*?:\s*([0-9]+):")


class CoverageTree:
    def __init__(self, s: Subject, files: Iterable[str]):
        self.s = s
        self.cb = CveBuild(s, root=config.WORK / "cves" / s.cve / "cov", cc="gcc", cflags=COV_CFLAGS,
                           ldflags="--coverage")
        self.files = sorted({f for f in files if f.endswith(".c")})
        self.binary: Optional[str] = None

    def prepare(self) -> bool:
        if not self.cb.prepare():
            return False
        b = self.cb.binary("vplus") or self.cb.build_version("vplus", {})
        self.binary = str(b) if b else None
        return self.binary is not None

    def reset(self):
        for g in self.cb.tree.glob("**/*.gcda"):
            g.unlink(missing_ok=True)

    def executed(self) -> Dict[str, Set[int]]:
        """Executed line numbers per tracked file since the last reset."""
        out: Dict[str, Set[int]] = {}
        for f in self.files:
            src = self.cb.tree / f
            if not src.exists():
                continue
            p = subprocess.run(["gcov", "-t", "-o", str(src.parent), str(src)], cwd=str(self.cb.tree),
                               capture_output=True, text=True)
            lines = set()
            for ln in p.stdout.splitlines():
                m = _LINE.match(ln)
                if m and m.group(1)[0].isdigit() and int(m.group(1)) > 0:
                    lines.add(int(m.group(2)))
            out[f] = lines
        return out

    def run_inputs(self, paths: List[str], flags: str, timeout: float) -> Dict[str, Set[int]]:
        self.reset()
        # The binary must exit normally for its counters to be written; runs are short.
        runner.run_many(self.binary, [(p, p) for p in paths], flags, timeout=max(timeout, 2.0))
        return self.executed()

    def test_selection(self, tests: List[Tuple[str, str, str]]) -> Dict[str, List[str]]:
        """{file: [test names that execute at least one line of file]}."""
        sel: Dict[str, List[str]] = {f: [] for f in self.files}
        for name, cap, flags in tests:
            self.reset()
            runner.run(self.binary, str(self.cb.tree / cap), flags, timeout=10, cwd=str(self.cb.tree))
            ex = self.executed()
            for f, lines in ex.items():
                if lines:
                    sel[f].append(name)
        return sel
