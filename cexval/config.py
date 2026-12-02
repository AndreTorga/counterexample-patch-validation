"""Central configuration for CEXVAL (counterexample-guided validation).

Every path can be overridden through an environment variable so the same code
runs in the Docker image shipped with the repository and on a bare host.
"""
from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# AI-SSD is vendored as a git submodule pinned at the commit we build on.
AISSD_ROOT = Path(os.environ.get("CEXVAL_AISSD", REPO_ROOT / "ai-ssd"))
AISSD_PIPELINE = AISSD_ROOT / "pipeline"
AISSD_GROUNDTRUTH = AISSD_PIPELINE / "groundtruth"
AISSD_COMMIT = "cf46579b26902df6fbd0ec65541760a70569bc84"

# Ground-truth verdicts produced by AI-SSD's V-/V+ oracle (campaign 2026-08-21).
GT_JSON = AISSD_GROUNDTRUTH / "out" / "2026-08-21" / "tcpdump_groundtruth.json"

# Scratch space: source trees, binaries, generated inputs.
WORK = Path(os.environ.get("CEXVAL_WORK", REPO_ROOT / "work"))
TCPDUMP_REPO = Path(os.environ.get("CEXVAL_TCPDUMP_REPO", WORK / "src" / "tcpdump"))


def portable(text: str) -> str:
    """Write the work directory as $CEXVAL_WORK, so stored results do not depend on the machine."""
    if not text:
        return text
    for prefix in sorted({str(WORK.resolve()), str(WORK.absolute())}, key=len, reverse=True):
        text = text.replace(prefix, "$CEXVAL_WORK")
    return text


DATA = REPO_ROOT / "data"
RESULTS = Path(os.environ.get("CEXVAL_RESULTS", REPO_ROOT / "results"))
RESULTS.mkdir(parents=True, exist_ok=True)      # a fresh re-run starts from an empty folder

# Era-matched libpcap, as in AI-SSD's containers (Ubuntu 16.04 -> 1.7.4,
# Ubuntu 18.04 -> 1.8.1). "-exact" builds hand every packet to the dissector in
# an exactly sized heap buffer (see scripts/libpcap-exact-buffer.patch.py).
LIBPCAP_VERSION = {"16.04": "1.7.4", "18.04": "1.8.1"}
LIBPCAP_ROOT = Path(os.environ.get("CEXVAL_LIBPCAP_ROOT", "/opt"))


def libpcap_prefix(era: str, exact: bool = True) -> Path:
    ver = LIBPCAP_VERSION.get(era, "1.8.1")
    return LIBPCAP_ROOT / (f"libpcap-{ver}-exact" if exact else f"libpcap-{ver}")


# Build: same sanitizer configuration as AI-SSD's tcpdump runner
# (-fsanitize=address -fno-omit-frame-pointer -g -O0 -w); -fcommon lets
# 2016-2018 trees link with a modern GCC (default -fno-common since GCC 10).
CC = os.environ.get("CEXVAL_CC", "gcc")
CFLAGS = "-fsanitize=address -fno-omit-frame-pointer -g -O0 -w -fcommon"
LDFLAGS = "-fsanitize=address"
MAKE_JOBS = int(os.environ.get("CEXVAL_MAKE_JOBS", "2"))

# Execution. symbolize=0 makes a crashing run ~15x cheaper (10 ms instead of
# 150 ms); frames are symbolized offline with addr2line, once per unique PC.
ASAN_OPTIONS = ("abort_on_error=0:exitcode=99:detect_leaks=0:halt_on_error=1:"
                "malloc_context_size=0:symbolize=0:handle_segv=1:handle_abort=1:"
                "allocator_may_return_null=1:detect_odr_violation=0")
SAN_EXIT = 99
RUN_TIMEOUT = float(os.environ.get("CEXVAL_RUN_TIMEOUT", "5"))

# Every program run happens in a network namespace with no connectivity. Without
# it, tcpdump's reverse-DNS lookups (flags without -n) stall for the resolver's
# 2-s timeout at random, which a timeout-based oracle would misread as a hang.
# Root uses `unshare -n`; other users need unprivileged user namespaces (`-rn`).
import shutil as _shutil
import subprocess as _subprocess


def _isolation():
    if os.environ.get("CEXVAL_NO_NETNS") == "1" or not _shutil.which("unshare"):
        return []
    for cand in (["unshare", "-n"], ["unshare", "-rn"]):
        try:
            if _subprocess.run(cand + ["true"], capture_output=True, timeout=10).returncode == 0:
                return cand
        except (OSError, _subprocess.SubprocessError):
            pass
    import sys
    print("cexval: WARNING: cannot create a network namespace; runs without -n may stall on DNS "
          "(set CEXVAL_NO_NETNS=1 to silence)", file=sys.stderr)
    return []


ISOLATE = _isolation()
MAX_OUTPUT_BYTES = 64 * 1024 * 1024  # per-file cap inherited by children (runaway printing)

# Counterexample-search budgets (per CVE / per candidate).
BUDGET = {
    "g1_mutants": int(os.environ.get("CEXVAL_G1", "1000")),     # G1: PoC-seeded havoc inputs
    "g1_patch": int(os.environ.get("CEXVAL_G1P", "600")),       # G1p: havoc on inputs that execute the fix
    "g2_boundary": int(os.environ.get("CEXVAL_G2B", "1000")),   # G2b: fix-derived boundary values
    "g2_llm": int(os.environ.get("CEXVAL_G2C", "400")),         # G2c: boundary values from the LLM patches' checks
    "g2_truncation": int(os.environ.get("CEXVAL_G2T", "2000")), # G2a: max truncation points (+ <=92 extensions)
    "reach_sample": int(os.environ.get("CEXVAL_REACH", "300")), # inputs checked (gcov) for executing the fix
    "g3_execs": int(os.environ.get("CEXVAL_G3E", "20000")),     # AFL++ executions per candidate and configuration
    "g3_seconds": int(os.environ.get("CEXVAL_G3S", "120")),     # ... capped at this many seconds
    "g3_mutants": int(os.environ.get("CEXVAL_G3_MUTANTS", "200")),  # surviving mutants fuzzed (0 = all)
}
# Weakened fixes (mutants) tested per CVE; 0 = every mutant the operators generate.
MAX_MUTANTS = int(os.environ.get("CEXVAL_MAX_MUTANTS", "0"))
SEED = int(os.environ.get("CEXVAL_SEED", "20261201"))
