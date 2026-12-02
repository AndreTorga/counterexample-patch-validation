"""Execute one tcpdump build on one capture and classify what happened.

The oracle is AI-SSD's tcpdump oracle (ASan-instrumented build, `tcpdump
<flags> -r <capture>`), extended from a PASS/FAIL bit to a behavioural
signature that two builds can be compared on:

  status  OK       exit 0, no sanitizer report
          ERR      non-zero exit without a sanitizer report (libpcap/tcpdump error)
          SAN      AddressSanitizer report (memory-safety violation, SEGV, ...)
          SIG      killed by a signal without a sanitizer report
          TIMEOUT  exceeded the run timeout (hang / unbounded loop)
          OUTLIM   exceeded the output cap (runaway printing, treated like a hang)
  site    for SAN: (sanitizer class, first frame inside the tcpdump binary)
  output  SHA-1 of stdout, for behavioural comparison of non-crashing runs
"""
from __future__ import annotations

import hashlib
import os
import re
import resource
import shlex
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple

from . import config

_FRAME_RE = re.compile(r"#(\d+)\s+0x[0-9a-f]+\s+\((.+?)\+0x([0-9a-f]+)\)")
_CLASS_RE = re.compile(r"ERROR: AddressSanitizer: ([A-Za-z0-9_\-]+)")

CRASHING = ("SAN", "SIG")
# Shared inline accessors that name no dissector (addr2line attributes inlined
# extract.h helpers to the including print-*.c file at -O0).
_ACCESSOR = re.compile(r"^(EXTRACT_|GET_|ND_|unaligned_|cpack_|nd_printn?|fn_print|safeputs|tok2str|bittok2str)")
HANGING = ("TIMEOUT", "OUTLIM")


@dataclass
class Outcome:
    status: str
    exit: Optional[int] = None
    san_class: Optional[str] = None
    frames: List[Tuple[str, int]] = field(default_factory=list)  # (module, offset) in tcpdump binary
    out_hash: str = ""
    out_len: int = 0
    elapsed: float = 0.0
    site: Optional[str] = None       # symbolized "function file:line" of first in-binary frame
    func: Optional[str] = None       # symbolized function name of first in-binary frame
    dissector: Optional[str] = None  # first in-binary frame located in a print-*.c dissector
    stack: List[str] = field(default_factory=list)  # symbolized in-binary frames ("fn file:line")

    @property
    def crashed(self) -> bool:
        return self.status in CRASHING

    @property
    def hung(self) -> bool:
        return self.status in HANGING

    @property
    def clean(self) -> bool:
        return self.status in ("OK", "ERR")

    def behaviour(self) -> Tuple:
        """What two builds must share to be considered behaviourally equal."""
        if self.crashed:
            return ("CRASH", self.san_class, self.dissector or self.func)
        if self.hung:
            return ("HANG",)
        return (self.status, self.exit, self.out_hash)

    def to_dict(self) -> Dict:
        d = asdict(self)
        d["frames"] = [[config.portable(m), o] for m, o in self.frames]
        return d


# ---------------------------------------------------------------- symbolization
_sym_cache: Dict[Tuple[str, int], Tuple[str, str]] = {}
_sym_lock = threading.Lock()


def symbolize(binary: str, offsets: List[int]) -> List[Tuple[str, str]]:
    """addr2line (function, file:line) for PIE offsets, cached per (binary, offset)."""
    todo = [o for o in offsets if (binary, o) not in _sym_cache]
    if todo:
        try:
            p = subprocess.run(["addr2line", "-f", "-C", "-e", binary] + [hex(o) for o in todo],
                               capture_output=True, text=True, timeout=60)
            lines = p.stdout.splitlines()
            if len(lines) == 2 * len(todo):
                for i, o in enumerate(todo):
                    fn, loc = lines[2 * i], lines[2 * i + 1]
                    with _sym_lock:
                        _sym_cache[(binary, o)] = (fn, _short_loc(loc))
            else:
                for o in todo:
                    q = subprocess.run(["addr2line", "-f", "-C", "-e", binary, hex(o)],
                                       capture_output=True, text=True, timeout=30)
                    ls = q.stdout.splitlines() + ["??", "??:0"]
                    with _sym_lock:
                        _sym_cache[(binary, o)] = (ls[0], _short_loc(ls[1]))
        except Exception:
            for o in todo:
                _sym_cache[(binary, o)] = ("??", "??:0")
    return [_sym_cache.get((binary, o), ("??", "??:0")) for o in offsets]


def _short_loc(loc: str) -> str:
    loc = loc.split(" (discriminator")[0]
    return os.path.basename(loc.split(":")[0]) + (":" + loc.split(":")[1] if ":" in loc else "")


# ---------------------------------------------------------------- execution
# Resource limits are set once on this process and inherited by every child, so
# children can be started on the fast (vfork/posix_spawn) path without preexec_fn.
def _set_parent_limits():
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        cap = config.MAX_OUTPUT_BYTES if hard == resource.RLIM_INFINITY else min(config.MAX_OUTPUT_BYTES, hard)
        resource.setrlimit(resource.RLIMIT_FSIZE, (cap, hard))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass


_set_parent_limits()


def run(binary: str, capture_path: str, flags: str, timeout: Optional[float] = None,
        symbolize_site: bool = True, cwd: Optional[str] = None) -> Outcome:
    timeout = timeout or config.RUN_TIMEOUT
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = config.ASAN_OPTIONS
    env.pop("LD_PRELOAD", None)
    try:
        fl = shlex.split(flags)
    except ValueError:
        fl = flags.split()
    args = config.ISOLATE + [binary] + fl + ["-r", capture_path]
    tmpdir = "/dev/shm" if os.path.isdir("/dev/shm") else None
    with tempfile.TemporaryFile(dir=tmpdir) as fo, tempfile.TemporaryFile(dir=tmpdir) as fe:
        t0 = time.monotonic()
        proc = subprocess.Popen(args, stdout=fo, stderr=fe, stdin=subprocess.DEVNULL,
                                env=env, start_new_session=True, cwd=cwd)
        try:
            rc = proc.wait(timeout=timeout)
            status = None
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait()
            rc, status = None, "TIMEOUT"
        elapsed = time.monotonic() - t0
        fo.seek(0)
        out = fo.read()
        fe.seek(0)
        err = fe.read().decode("latin-1", "replace")
    oc = Outcome(status=status or "OK", exit=rc, elapsed=elapsed,
                 out_hash=hashlib.sha1(out).hexdigest(), out_len=len(out))
    if status == "TIMEOUT":
        return oc
    m = _CLASS_RE.search(err)
    if m:
        oc.status = "SAN"
        oc.san_class = m.group(1)
        mod = os.path.realpath(binary)
        for fm in _FRAME_RE.finditer(err):
            if os.path.realpath(fm.group(2)) == mod:
                oc.frames.append((fm.group(2), int(fm.group(3), 16)))
            if len(oc.frames) >= 6:
                break
        if symbolize_site and oc.frames:
            syms = symbolize(binary, [o for _, o in oc.frames])
            oc.stack = [f"{fn} {loc}" for fn, loc in syms]
            oc.func, loc = syms[0]
            oc.site = f"{oc.func} {loc}"
            for fn, loc in syms:
                if loc.startswith("print-") and not _ACCESSOR.match(fn):
                    oc.dissector = fn
                    break
    elif rc is not None and rc < 0:
        oc.status = "OUTLIM" if -rc == signal.SIGXFSZ else "SIG"
    elif rc == 0:
        oc.status = "OK"
    else:
        oc.status = "ERR"
    return oc


def run_many(binary: str, inputs, flags: str, timeout: Optional[float] = None, workers: int = 2,
             cwd: Optional[str] = None):
    """Run ``binary`` on every (input_id, path) pair; returns {input_id: Outcome}."""
    from concurrent.futures import ThreadPoolExecutor
    inputs = list(inputs)
    res = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(run, binary, path, flags, timeout, True, cwd): iid for iid, path in inputs}
        for f, iid in futs.items():
            res[iid] = f.result()
    return res


def confirm_hangs(binary: str, outcomes: Dict[str, "Outcome"], paths: Dict[str, str], flags: str,
                  ids, timeout: float, max_checks: int = 10, cwd: Optional[str] = None):
    """Re-run hung outcomes with a longer ``timeout`` and replace those that now finish.

    A hang verdict is the one outcome that load can fake, so every hang that would
    count as a counterexample is re-checked. Only the first ``max_checks`` are
    re-run while every re-run confirms the hang; once one is refuted, all are.
    Returns (checked, refuted)."""
    ids = [i for i in ids if outcomes[i].hung]
    checked = refuted = 0
    for k, iid in enumerate(ids):
        if k >= max_checks and refuted == 0:
            break
        o = run(binary, paths[iid], flags, timeout=timeout, cwd=cwd)
        checked += 1
        if not o.hung:
            refuted += 1
            outcomes[iid] = o
    return checked, refuted


def outcome_from_dict(d: Dict) -> Outcome:
    d = dict(d)
    d["frames"] = [tuple(x) for x in d.get("frames", [])]
    return Outcome(**d)
