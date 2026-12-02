"""Study subjects: the tcpdump CVEs that AI-SSD's V-/V+ oracle CONFIRMED.

We take the oracle's records as-is (fix commit, revert set, trigger capture and
flags, sanitizer evidence), so the set of vulnerabilities, the definition of
V- and V+, and the PoC oracle are exactly AI-SSD's.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import config


@dataclass
class Subject:
    cve: str
    fix_commit: str
    era: str
    revert_files: List[str]
    pcap: str
    flags: str
    f_name: str
    file_path: str
    gt_asan: Optional[str]
    gt_top_frame: Optional[str]
    gt_frames: List[str] = field(default_factory=list)
    changed_files: List[str] = field(default_factory=list)

    @property
    def parent(self) -> str:
        return self.fix_commit + "^"

    @property
    def pcap_path(self) -> str:
        """Path of the trigger capture inside a materialised tree."""
        return self.pcap if "/" in self.pcap else f"tests/{self.pcap}"


def load_subjects(only: Optional[List[str]] = None) -> List[Subject]:
    with open(config.GT_JSON) as f:
        records = json.load(f)
    out = []
    for r in records:
        if r.get("groundtruth") != "CONFIRMED":
            continue
        if only and r["cve"] not in only:
            continue
        vm = r.get("v_minus") or {}
        out.append(Subject(
            cve=r["cve"], fix_commit=r["fix_commit"], era=r.get("era") or "18.04",
            revert_files=list(r.get("revert_files") or []), pcap=r.get("pcap") or "",
            flags=r.get("flags") or "-nn -v", f_name=r.get("F_NAME") or "",
            file_path=r.get("FilePath") or "", gt_asan=vm.get("asan"),
            gt_top_frame=vm.get("top_frame"), gt_frames=list(vm.get("frames") or []),
            changed_files=list(r.get("changed_files") or []),
        ))
    out.sort(key=lambda s: s.cve)
    return out


def subjects_by_cve() -> Dict[str, Subject]:
    return {s.cve: s for s in load_subjects()}
