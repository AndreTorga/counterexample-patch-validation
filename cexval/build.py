"""Materialise and build the program versions compared by the differential.

  V+      upstream fix commit, unmodified                      (AI-SSD's V+)
  V-      V+ with the vulnerable source files reverted to fix^ (AI-SSD's V-)
  V_cand  a candidate patch: an LLM patch applied to V-, or a security-aware
          mutant of the developer fix (positive control)

Trees are materialised with AI-SSD's own ``snapshot()`` (git archive, no .git),
configured once, and every version is produced by an *incremental* rebuild of
only the files it changes, so one CVE costs one full build plus ~2 s per
version. Each binary is linked against the exact-buffer libpcap; V- and V+ are
also relinked against the stock era libpcap to replicate AI-SSD's verdict.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, Optional

from . import config
from .subjects import Subject

sys.path.insert(0, str(config.AISSD_GROUNDTRUTH))
import run_groundtruth as aissd_gt  # noqa: E402  (AI-SSD oracle helpers: snapshot, blob_exists)


def git_show(rev: str, path: str) -> Optional[bytes]:
    p = subprocess.run(["git", "-C", str(config.TCPDUMP_REPO), "show", f"{rev}:{path}"],
                       capture_output=True)
    return p.stdout if p.returncode == 0 else None


class CveBuild:
    """One CVE's build tree plus the binaries built from it."""

    def __init__(self, subject: Subject, root: Optional[Path] = None, cc: Optional[str] = None,
                 cflags: Optional[str] = None, ldflags: Optional[str] = None,
                 extra_env: Optional[Dict[str, str]] = None):
        self.s = subject
        self.extra_env = dict(extra_env or {})
        self.cc = cc or config.CC
        self.cflags = cflags or config.CFLAGS
        self.ldflags = ldflags if ldflags is not None else config.LDFLAGS
        self.root = Path(root or config.WORK / "cves" / subject.cve)
        self.tree = self.root / "tree"
        self.bin = self.root / "bin"
        self.log = self.root / "logs"
        self.state_file = self.root / "build_state.json"
        self.state = json.loads(self.state_file.read_text()) if self.state_file.exists() else {}
        self._dirty: Dict[str, Optional[bytes]] = {}

    # ------------------------------------------------------------------ setup
    def _env(self, exact: bool = True) -> Dict[str, str]:
        env = dict(os.environ)
        pfx = config.libpcap_prefix(self.s.era, exact)
        env["PATH"] = f"{pfx}/bin:" + env.get("PATH", "")
        env["CC"] = self.cc
        env["CFLAGS"] = self.cflags
        env["LDFLAGS"] = self.ldflags
        env.update(self.extra_env)
        return env

    def _save(self):
        self.state_file.write_text(json.dumps(self.state, indent=1))

    def prepare(self) -> bool:
        """Materialise V+ and configure it (idempotent)."""
        if self.state.get("configured") and (self.tree / "Makefile").exists():
            return True
        if self.tree.exists():
            shutil.rmtree(self.tree)
        for d in (self.tree, self.bin, self.log):
            d.mkdir(parents=True, exist_ok=True)
        aissd_gt.snapshot(str(config.TCPDUMP_REPO), self.s.fix_commit, str(self.tree))
        t0 = time.monotonic()
        if not (self.tree / "configure").exists():
            subprocess.run("./autogen.sh || autoreconf -fi", shell=True, cwd=self.tree,
                           capture_output=True)
        p = subprocess.run(["./configure"], cwd=self.tree, env=self._env(True),
                           capture_output=True, text=True)
        (self.log / "configure.log").write_text(p.stdout + p.stderr)
        self.state["configure_s"] = round(time.monotonic() - t0, 2)
        self.state["configured"] = p.returncode == 0
        self._save()
        return p.returncode == 0

    # ------------------------------------------------------------------ builds
    def _make(self, name: str) -> bool:
        p = subprocess.run(["make", f"-j{config.MAKE_JOBS}", "tcpdump"], cwd=self.tree,
                           env=self._env(True), capture_output=True, text=True)
        (self.log / f"make-{name}.log").write_text(p.stdout[-20000:] + p.stderr[-20000:])
        return p.returncode == 0 and (self.tree / "tcpdump").exists()

    def _objects_for(self, rel: str):
        stem = Path(rel).stem
        return sorted(set(self.tree.glob(f"**/{stem}.o")))

    def _apply_files(self, files: Dict[str, Optional[bytes]]) -> bool:
        """Write version files into the tree; returns True if a header changed."""
        header = False
        for rel, content in files.items():
            dst = self.tree / rel
            if rel not in self._dirty:
                self._dirty[rel] = dst.read_bytes() if dst.exists() else None
            if content is None:
                if dst.exists():
                    dst.unlink()
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(content)
            for o in self._objects_for(rel):
                o.unlink(missing_ok=True)
            header |= rel.endswith(".h")
        return header

    def reset_to_vplus(self, rels) -> int:
        """Write V+'s committed content for ``rels`` where the tree differs; returns the count."""
        n, header = 0, False
        for rel in sorted(rels):
            want = git_show(self.s.fix_commit, rel)
            dst = self.tree / rel
            have = dst.read_bytes() if dst.exists() else None
            if want == have:
                continue
            n += 1
            if want is None:
                dst.unlink()
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(want)
            for o in self._objects_for(rel):
                o.unlink(missing_ok=True)
            header |= rel.endswith(".h")
        if header:
            subprocess.run(["make", "clean"], cwd=self.tree, capture_output=True)
        return n

    def restore(self):
        """Put the V+ contents back (and drop their objects) after a version build."""
        header = False
        for rel, content in self._dirty.items():
            dst = self.tree / rel
            if content is None:
                if dst.exists():
                    dst.unlink()
            else:
                dst.write_bytes(content)
            for o in self._objects_for(rel):
                o.unlink(missing_ok=True)
            header |= rel.endswith(".h")
        self._dirty = {}
        if header:
            subprocess.run(["make", "clean"], cwd=self.tree, capture_output=True)

    def build_version(self, name: str, files: Optional[Dict[str, Optional[bytes]]] = None,
                      stock_too: bool = False) -> Optional[Path]:
        """Build V+ with ``files`` overlaid; returns the binary path or None on build failure."""
        t0 = time.monotonic()
        files = files or {}
        # A run killed mid-build can leave an overlay behind; every build therefore
        # starts from V+'s own content for the files of the fix and of the overlay.
        self.reset_to_vplus(set(files) | set(self.s.revert_files))
        try:
            if self._apply_files(files):
                subprocess.run(["make", "clean"], cwd=self.tree, capture_output=True)
            if (self.tree / "tcpdump").exists():
                (self.tree / "tcpdump").unlink()
            ok = self._make(name)
            out = None
            if ok:
                out = self.bin / name
                # copy, then rename: a binary still executing (e.g. after an interrupted run) is
                # replaced instead of failing with "text file busy"
                tmp = self.bin / f".{name}.tmp"
                shutil.copy2(self.tree / "tcpdump", tmp)
                os.replace(tmp, out)
                if stock_too:
                    self.relink_stock(name)
        finally:
            self.restore()
        self.state.setdefault("builds", {})[name] = {"ok": ok, "seconds": round(time.monotonic() - t0, 2)}
        self._save()
        return out

    def relink_stock(self, name: str) -> Optional[Path]:
        """Relink the current objects against the stock (non-exact) era libpcap."""
        pfx = config.libpcap_prefix(self.s.era, exact=False)
        (self.tree / "tcpdump").unlink()
        libs = f"-lcrypto -L{pfx}/lib -lpcap"
        p = subprocess.run(["make", "tcpdump", f"LIBS={libs}"], cwd=self.tree,
                           env=self._env(False), capture_output=True, text=True)
        if p.returncode != 0:
            return None
        out = self.bin / f"{name}.stock"
        shutil.copy2(self.tree / "tcpdump", out)
        return out

    # ------------------------------------------------------------------ V-, V+
    def vminus_files(self) -> Dict[str, Optional[bytes]]:
        files: Dict[str, Optional[bytes]] = {}
        for rel in self.s.revert_files:
            files[rel] = git_show(self.s.parent, rel)  # None => added by the fix => delete
        return files

    def vplus_file(self, rel: str) -> Optional[bytes]:
        p = self.tree / rel
        if rel in self._dirty:
            return self._dirty[rel]
        return p.read_bytes() if p.exists() else None

    def build_base(self, stock_too: bool = True) -> Dict[str, Optional[str]]:
        """Build V+ and V- (exact libpcap; plus stock libpcap for replication)."""
        if not self.prepare():
            return {"vplus": None, "vminus": None}
        res = {}
        for name, files in (("vplus", {}), ("vminus", self.vminus_files())):
            if (self.bin / name).exists() and (not stock_too or (self.bin / f"{name}.stock").exists()):
                res[name] = str(self.bin / name)
                continue
            b = self.build_version(name, files, stock_too=stock_too)
            res[name] = str(b) if b else None
        return res

    def binary(self, name: str) -> Optional[str]:
        p = self.bin / name
        return str(p) if p.exists() else None

    def trigger(self) -> str:
        return str(self.tree / self.s.pcap_path)

    def prune(self):
        """Delete object files to save disk (the tree can be rebuilt incrementally)."""
        for o in self.tree.glob("*.o"):
            o.unlink()
