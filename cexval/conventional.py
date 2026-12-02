"""Conventional validation, as AI-SSD Phase 3 performs it, plus a regression-suite baseline.

  CV  = the candidate compiles
        AND the trigger capture no longer fails (tcpdump exits 0, no sanitizer report;
            AI-SSD's in-tree PoC criterion)
        AND SAST reports no NEW critical/high finding relative to the vulnerable
            file (AI-SSD's sast_runner, tcpdump tool set and fail_on policy)
  RT  = CV and the candidate behaves like V+ on every capture of tcpdump's own
        regression suite (tests/TESTLIST at the fix commit). AI-SSD does not run
        the suite; we report it as the strongest *conventional* baseline.
"""
from __future__ import annotations

import shlex
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

from . import config

sys.path.insert(0, str(config.AISSD_PIPELINE))
from master_pipeline.sast_config import _build_config  # noqa: E402
from master_pipeline import sast_runner  # noqa: E402

_SAST_CFG = None


def sast_config():
    global _SAST_CFG
    if _SAST_CFG is None:
        y = yaml.safe_load(open(config.AISSD_PIPELINE / "cve_aggregator" / "tcpdump_config.yaml"))
        _SAST_CFG = _build_config(y.get("sast") or {})
        _SAST_CFG.tool_timeout = min(_SAST_CFG.tool_timeout, 120)
    return _SAST_CFG


def sast_scan(content: bytes, name: str) -> Dict:
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / Path(name).name
        p.write_bytes(content)
        return sast_runner.run_sast_file(p, sast_config())


def sast_gate(baseline: Dict, current: Dict) -> Tuple[bool, Dict]:
    cls = sast_runner.classify(baseline["findings"], current["findings"])
    ok, why = sast_runner.gate(cls["new"], sast_config().fail_on)
    tools_ok = [t["tool"] for t in current["tool_results"] if t.get("success")]
    return ok, {"new": len(cls["new"]), "resolved": len(cls["resolved"]), "reason": why,
                "tools": tools_ok,
                "new_findings": [{k: f.get(k) for k in ("tool", "severity", "rule_id", "message")}
                                 for f in cls["new"]][:20]}


def regression_tests(tree: Path) -> List[Tuple[str, str, str]]:
    """(name, capture path relative to tree, flags) for every TESTLIST entry."""
    tl = tree / "tests" / "TESTLIST"
    out = []
    if not tl.exists():
        return out
    for line in tl.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            parts = shlex.split(line)
        except ValueError:
            parts = line.split()
        if len(parts) < 3:
            continue
        name, pcap, flags = parts[0], parts[1], " ".join(shlex.quote(p) for p in parts[3:])
        cap = f"tests/{pcap}"
        if (tree / cap).exists():
            out.append((name, cap, flags))
    return out
