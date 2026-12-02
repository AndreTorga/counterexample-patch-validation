"""Trivial compiler equivalence (TCE) of fix mutants, after Papadakis et al. (ICSE'15).

A mutant whose compiled code and data are byte-identical to V+'s cannot behave
differently from V+ (typical case: RH reverting a hunk that only touched a
comment or a blank line). Such mutants are excluded from the positive controls.
We compare the .text, .rodata and .data sections of the mutant's binary with
V+'s; both are built by the campaign from the same tree with the same flags.

    python3 -m cexval.tce                # writes results/tce.json
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

from . import config

SECTIONS = (".text", ".rodata", ".data")


def sections(binary: Path) -> bytes:
    out = b""
    with tempfile.TemporaryDirectory() as td:
        for sec in SECTIONS:
            dst = Path(td) / "s"
            p = subprocess.run(["objcopy", "-O", "binary", f"--only-section={sec}", str(binary), str(dst)],
                               capture_output=True)
            out += sec.encode() + b"\0" + (dst.read_bytes() if p.returncode == 0 and dst.exists() else b"?")
    return out


def main():
    res = {}
    for f in sorted((config.RESULTS / "campaign").glob("CVE-*.json")):
        d = json.loads(f.read_text())
        bindir = config.WORK / "cves" / d["cve"] / "bin"
        ref = None
        for c in d.get("candidates", []):
            if c.get("kind") != "mutant" or c.get("stage") in ("BUILD_FAIL", "APPLY_FAIL", "ERROR"):
                continue
            b = bindir / c["cid"].replace(":", "_")
            if not b.exists():
                continue
            if ref is None:
                ref = sections(bindir / "vplus")
            res[f"{d['cve']}|{c['cid']}"] = sections(b) == ref
    (config.RESULTS / "tce.json").write_text(json.dumps(res, indent=1))
    print(f"{sum(res.values())} of {len(res)} built mutants are trivially equivalent to V+")


if __name__ == "__main__":
    main()
