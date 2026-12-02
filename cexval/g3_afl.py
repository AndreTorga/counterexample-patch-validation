"""G3: coverage-guided fuzzing (AFL++) of candidates that survived G1/G2.

For every selected candidate we build an AFL++-instrumented ASan binary of the
candidate (afl-clang-fast, -O1, exact-buffer libpcap) in a per-CVE AFL tree,
fuzz it for a fixed number of executions (20,000, capped at 120 s) from a fixed
random seed, starting from the PoC focus input and a sample of the G1/G2
inputs, and then replay every crash, hang and queue entry on the
ordinary V-, V+ and candidate builds, so G3's findings are judged by exactly
the same three-arm rule as G1/G2.

Two configurations per candidate:
  plain     (G3)  AFL++ as it comes, edge coverage of the whole program;
  directed  (G3d) fuzzing directed at the developer fix, after directed greybox
                  fuzzing (AFLGo, LibAFLGo): only the files the fix changes are
                  instrumented, so only new behaviour there counts as progress;
                  seeds are inputs that execute the fix's lines (gcov, G1P); and
                  AFL++'s MOpt, run alongside its normal havoc (-L -1), adapts
                  the choice of mutation operators while fuzzing, the role
                  DMut's genetic algorithm plays for directed fuzzing. (MOpt
                  alone, -L 0, spins in AFL++ 4.09c: far fewer executions and
                  hundreds of MB of status output.)

    python3 -m cexval.g3_afl [--execs 20000] [--seconds 120] [--only CVE-...] [--kinds llm,mutant] [--max-mutants 200]
                             [--configs plain,directed] [--shard i/n]
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import random
import shutil
import signal
import subprocess
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Dict, List

from . import config, runner
from .build import CveBuild
from .candidates import llm_candidates, mutant_candidates
from .differential import judge, fails
from .subjects import load_subjects

OUT = config.RESULTS / "g3"
AFL_CC = "afl-clang-fast"
AFL_CFLAGS = ("-fsanitize=address -fno-omit-frame-pointer -g -O1 -w -fcommon "
              "-Wno-error=implicit-int -Wno-error=implicit-function-declaration -Wno-error=int-conversion "
              "-Wno-error=incompatible-function-pointer-types -Wno-error=incompatible-pointer-types "
              "-Wno-error=return-type")


def afl_env() -> Dict[str, str]:
    env = dict(os.environ)
    env.update({"AFL_SKIP_CPUFREQ": "1", "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1", "AFL_NO_UI": "1",
                "AFL_NO_AFFINITY": "1", "AFL_FAST_CAL": "1", "AFL_IGNORE_SEED_PROBLEMS": "1",
                "AFL_QUIET": "1",
                "ASAN_OPTIONS": "abort_on_error=1:symbolize=0:detect_leaks=0:allocator_may_return_null=1"})
    return env


def fuzz(binary: str, flags: str, seeds: List[str], workdir: Path, seconds: int, execs: int, seed: int,
         extra: List[str] = ()) -> Dict:
    if workdir.exists():
        shutil.rmtree(workdir)
    (workdir / "seeds").mkdir(parents=True)
    for i, s in enumerate(seeds):
        shutil.copy(s, workdir / "seeds" / f"seed{i:03d}.pcap")
    cmd = config.ISOLATE + ["afl-fuzz", "-i", str(workdir / "seeds"), "-o", str(workdir / "out"), "-t", "500", "-m", "none",
           "-E", str(execs), "-V", str(seconds), "-s", str(seed)] + list(extra) + ["--", binary] + flags.split() + ["-r", "@@"]
    t0 = time.monotonic()
    # afl-fuzz's status output can be large; keep only its tail
    tail = collections.deque(maxlen=40)
    p = subprocess.Popen(cmd, env=afl_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    pump = threading.Thread(target=lambda: tail.extend(p.stdout), daemon=True)
    pump.start()
    try:
        rc = p.wait(timeout=seconds + 120)
    except subprocess.TimeoutExpired:      # afl-fuzz overran -V: stop it and its target
        os.killpg(p.pid, signal.SIGKILL)
        rc = p.wait()
    pump.join(timeout=10)
    out_tail = b"".join(tail).decode("latin-1", "replace")[-400:]
    stats = {}
    sf = workdir / "out" / "default" / "fuzzer_stats"
    if sf.exists():
        for ln in sf.read_text().splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                stats[k.strip()] = v.strip()
    return {"rc": rc, "wall_s": round(time.monotonic() - t0, 1),
            "execs_done": int(stats.get("execs_done", 0) or 0),
            "edges_found": int(stats.get("edges_found", 0) or 0),
            "bitmap_cvg": stats.get("bitmap_cvg"), "saved_crashes": int(stats.get("saved_crashes", 0) or 0),
            "saved_hangs": int(stats.get("saved_hangs", 0) or 0),
            "corpus_count": int(stats.get("corpus_count", 0) or 0),
            "stderr_tail": out_tail if rc else ""}


def collect(workdir: Path, max_queue: int, rng: random.Random) -> List[Path]:
    d = workdir / "out" / "default"
    crashes = sorted(p for p in (d / "crashes").glob("id:*")) if (d / "crashes").exists() else []
    hangs = sorted(p for p in (d / "hangs").glob("id:*")) if (d / "hangs").exists() else []
    queue = sorted(p for p in (d / "queue").glob("id:*")) if (d / "queue").exists() else []
    if len(queue) > max_queue:
        queue = rng.sample(queue, max_queue)
    return crashes + hangs + queue


def replay(files: List[Path], vm: str, vp: str, cand: str, flags: str, timeout: float) -> Dict:
    """Judge AFL++'s crashes, hangs and queue entries with the three-arm rule."""
    tr = time.monotonic()
    pairs = [(p.name, str(p)) for p in files]
    paths = dict(pairs)
    om = runner.run_many(vm, pairs, flags, timeout=timeout)
    op = runner.run_many(vp, pairs, flags, timeout=timeout)
    oc = runner.run_many(cand, pairs, flags, timeout=timeout)
    runner.confirm_hangs(vp, op, paths, flags, list(paths), timeout=max(2.0, 2 * timeout), max_checks=20)
    hang_ce = [iid for iid, _ in pairs if oc[iid].hung and
               judge(om[iid], op[iid], oc[iid]) in ("CE_VULN", "CE_DEFECT")]
    chk, ref = runner.confirm_hangs(cand, oc, paths, flags, hang_ce, timeout=max(2.0, 2 * timeout))
    r: Dict = {"hang_confirm": {"hang_ces": len(hang_ce), "checked": chk, "refuted": ref}}
    cnt, ex = Counter(), []
    for iid, path in pairs:
        ce = judge(om[iid], op[iid], oc[iid])
        src = "crash" if "/crashes/" in path else ("hang" if "/hangs/" in path else "queue")
        cnt[f"{src}:{ce or 'none'}"] += 1
        if ce and len(ex) < 3:
            ex.append({"input": iid, "src": src, "type": ce,
                       "vminus": om[iid].status + "/" + str(om[iid].dissector or om[iid].func),
                       "vplus": op[iid].status, "cand": oc[iid].status + "/" + str(oc[iid].dissector or oc[iid].func)})
    r["replay_s"] = round(time.monotonic() - tr, 1)
    r["replayed"] = len(pairs)
    r["outcomes"] = dict(cnt)
    r["ce"] = {k: sum(v for kk, v in cnt.items() if kk.endswith(":" + k)) for k in ("CE_VULN", "CE_DEFECT", "CE_REGRESS")}
    r["rejected"] = bool(r["ce"]["CE_VULN"] or r["ce"]["CE_DEFECT"])
    r["examples"] = ex
    return r


def target_files(s) -> List[str]:
    """The .c files the developer fix changes (and the file of the function the LLM was given)."""
    fs = {f for f in s.revert_files if f.endswith(".c")}
    if s.file_path.endswith(".c"):
        fs.add(s.file_path)
    return sorted(fs)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--execs", type=int, default=config.BUDGET["g3_execs"])
    ap.add_argument("--seconds", type=int, default=config.BUDGET["g3_seconds"], help="cap per run")
    ap.add_argument("--only", default="")
    ap.add_argument("--kinds", default="llm,mutant")
    ap.add_argument("--max-mutants", type=int, default=config.BUDGET["g3_mutants"], help="0 = all")
    ap.add_argument("--max-queue", type=int, default=300)
    ap.add_argument("--configs", default="plain,directed")
    ap.add_argument("--shard", default="0/1", help="i/n: process every n-th selected CVE starting at i")
    args = ap.parse_args(argv)
    kinds = set(args.kinds.split(","))
    configs = set(args.configs.split(","))
    # ccache makes the per-CVE AFL trees cheap: consecutive fix commits share most files.
    global AFL_CC
    AFL_CC = "ccache afl-clang-fast" if shutil.which("ccache") else "afl-clang-fast"
    os.environ.setdefault("CCACHE_DIR", str(config.WORK / "ccache"))
    os.environ.setdefault("CCACHE_BASEDIR", str(config.WORK))
    os.environ.setdefault("CCACHE_NOHASHDIR", "1")
    os.environ.setdefault("CCACHE_COMPILERTYPE", "clang")
    os.environ.setdefault("AFL_QUIET", "1")
    only = [c for c in args.only.split(",") if c] or None
    OUT.mkdir(parents=True, exist_ok=True)
    camp = config.RESULTS / "campaign"
    subjects = {s.cve: s for s in load_subjects(only)}
    rng = random.Random(config.SEED)

    # Select survivors: conventionally accepted candidates G1/G2 did not reject
    # (trivially equivalent mutants excluded; see tce.py).
    tce_path = config.RESULTS / "tce.json"
    tce = json.loads(tce_path.read_text()) if tce_path.exists() else {}
    selected = []
    for f in sorted(camp.glob("CVE-*.json")):
        rec = json.loads(f.read_text())
        if rec.get("cve") not in subjects or "candidates" not in rec:
            continue
        for c in rec["candidates"]:
            if tce.get(f"{rec['cve']}|{c['cid']}"):
                continue
            if c.get("kind") in kinds and c.get("cv") and (c.get("ce") or {}).get("verdict") in ("AGREES", "DEVIATES"):
                selected.append((rec["cve"], c["cid"], c["kind"]))
    llm_sel = [x for x in selected if x[2] == "llm"]
    mut_sel = [x for x in selected if x[2] == "mutant"]
    rng.shuffle(mut_sel)
    n_mut = len(mut_sel) if args.max_mutants <= 0 else min(len(mut_sel), args.max_mutants)
    selected = llm_sel + mut_sel[:n_mut]
    print(f"G3 selection: {len(llm_sel)} LLM + {n_mut} mutants (of {len(mut_sel)} surviving mutants); "
          f"configurations: {','.join(sorted(configs))}", flush=True)

    by_cve: Dict[str, List] = {}
    for cve, cid, kind in selected:
        by_cve.setdefault(cve, []).append(cid)
    si, sn = (int(x) for x in args.shard.split("/"))
    items = [kv for k, kv in enumerate(sorted(by_cve.items())) if k % sn == si]
    for i, (cve, cids) in enumerate(items, 1):
        out = OUT / f"{cve}.json"
        done = json.loads(out.read_text()) if out.exists() else {"cve": cve, "candidates": {}}

        def missing(cid):
            r = done["candidates"].get(cid)
            return r is None or ("plain" in configs and "fuzz" not in r and "error" not in r) or \
                ("directed" in configs and "directed" not in r and "error" not in r)
        todo = [c for c in cids if missing(c)]
        if not todo:
            continue
        s = subjects[cve]
        gcc = CveBuild(s)
        inputs = json.loads((gcc.root / "ce" / "inputs.json").read_text())
        t0 = time.monotonic()
        afl = CveBuild(s, root=gcc.root / "afl", cc=AFL_CC, cflags=AFL_CFLAGS)
        # G3d: instrument only the files the fix changes; the allowlist's hash is part of the
        # compiler flags so that ccache never mixes objects built with different allowlists.
        allow = "".join(f"src: {Path(f).name}\n" for f in target_files(s))
        (gcc.root / "afl_allowlist.txt").write_text(allow)
        tag = hashlib.sha1(allow.encode()).hexdigest()[:10]
        afld = CveBuild(s, root=gcc.root / "afld", cc=AFL_CC, cflags=AFL_CFLAGS + f" -DCEXVAL_ALLOWLIST_{tag}",
                        extra_env={"AFL_LLVM_ALLOWLIST": str(gcc.root / "afl_allowlist.txt")})
        if ("plain" in configs and not afl.prepare()) or ("directed" in configs and not afld.prepare()):
            done["error"] = "afl configure failed"
            out.write_text(json.dumps(done, indent=1))
            continue
        done.setdefault("afl_prepare_s", round(time.monotonic() - t0, 1))
        done["directed_targets"] = target_files(s)
        cands = {c.cid: c for c in llm_candidates(s, gcc) + mutant_candidates(s, gcc)}
        vm, vp = gcc.binary("vminus"), gcc.binary("vplus")
        # same per-CVE run timeout as the G1/G2 campaign
        timeout = json.loads((camp / f"{cve}.json").read_text()).get("run_timeout_s") or 1.0
        seeds_pool = [x for x in inputs if x["gen"] != "SEED" and x["class"] in ("VULN", "BENIGN")]
        rng_c = random.Random(config.SEED + int(cve.split("-")[-1]))
        afl_seed = (config.SEED + int(cve.split("-")[-1])) % (2 ** 31)
        seeds = [x["path"] for x in inputs if x["gen"] == "SEED"]
        seeds += [x["path"] for x in rng_c.sample(seeds_pool, min(19, len(seeds_pool)))]
        # G3d seeds: inputs that execute the developer fix's lines (measured by the campaign)
        reach_pool = [x for x in seeds_pool if x.get("reach_fix")]
        dseeds = [x["path"] for x in inputs if x["gen"] == "SEED"]
        dseeds += [x["path"] for x in rng_c.sample(reach_pool or seeds_pool, min(19, len(reach_pool or seeds_pool)))]
        done["directed_seeds_reach_fix"] = bool(reach_pool)
        for cid in todo:
            cand = cands.get(cid)
            r: Dict = done["candidates"].get(cid) or {"cid": cid}
            if cand is None:
                r["error"] = "candidate not reproducible"
                done["candidates"][cid] = r
                continue
            name = cid.replace(":", "_")
            tb = time.monotonic()
            gb = gcc.build_version(name, cand.files)
            if "plain" in configs and "fuzz" not in r:
                ab = afl.build_version(name, cand.files)
                r["build_s"] = round(time.monotonic() - tb, 1)
                if not ab or not gb:
                    r["error"] = "build failed"
                else:
                    wd = gcc.root / "g3" / name
                    r["fuzz"] = fuzz(str(ab), s.flags, seeds, wd, args.seconds, args.execs, afl_seed)
                    rq = random.Random(f"{config.SEED}|{cve}|{cid}|plain")   # independent of resume order
                    r.update(replay(collect(wd, args.max_queue, rq), vm, vp, str(gb), s.flags, timeout))
            if "directed" in configs and "directed" not in r and gb:
                td = time.monotonic()
                db = afld.build_version(name, cand.files)
                d: Dict = {"build_s": round(time.monotonic() - td, 1)}
                if not db:
                    d["error"] = "build failed"
                else:
                    wd = gcc.root / "g3d" / name
                    d["fuzz"] = fuzz(str(db), s.flags, dseeds, wd, args.seconds, args.execs, afl_seed, extra=["-L", "-1"])
                    rq = random.Random(f"{config.SEED}|{cve}|{cid}|directed")
                    d.update(replay(collect(wd, args.max_queue, rq), vm, vp, str(gb), s.flags, timeout))
                r["directed"] = d
            done["candidates"][cid] = r
            out.write_text(json.dumps(done, indent=1))
            dd = r.get("directed") or {}
            print(f"[{i}/{len(items)}] {cve} {cid} G3 execs={(r.get('fuzz') or {}).get('execs_done')} "
                  f"rejected={r.get('rejected')} | G3d execs={(dd.get('fuzz') or {}).get('execs_done')} "
                  f"rejected={dd.get('rejected')}", flush=True)
        afl.prune()
        afld.prune()
        gcc.prune()
        out.write_text(json.dumps(done, indent=1))


if __name__ == "__main__":
    main()
