"""G3: coverage-guided fuzzing (AFL++) of candidates that survived G1/G2.

For every selected candidate we build an AFL++-instrumented ASan binary of the
candidate (afl-clang-fast, -O1, exact-buffer libpcap) in a per-CVE AFL tree,
fuzz it for a fixed budget seeded with the PoC focus input and a sample of the
G1/G2 inputs, and then replay every crash, hang and queue entry on the
ordinary V-, V+ and candidate builds, so G3's findings are judged by exactly
the same three-arm rule as G1/G2.

    python3 -m cexval.g3_afl [--seconds 30] [--only CVE-...] [--kinds llm,mutant] [--max-mutants 60]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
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


def fuzz(binary: str, flags: str, seeds: List[str], workdir: Path, seconds: int) -> Dict:
    if workdir.exists():
        shutil.rmtree(workdir)
    (workdir / "seeds").mkdir(parents=True)
    for i, s in enumerate(seeds):
        shutil.copy(s, workdir / "seeds" / f"seed{i:03d}.pcap")
    cmd = config.ISOLATE + ["afl-fuzz", "-i", str(workdir / "seeds"), "-o", str(workdir / "out"), "-t", "500", "-m", "none",
           "-V", str(seconds), "--", binary] + flags.split() + ["-r", "@@"]
    t0 = time.monotonic()
    p = subprocess.run(cmd, env=afl_env(), capture_output=True, text=True, timeout=seconds + 120)
    stats = {}
    sf = workdir / "out" / "default" / "fuzzer_stats"
    if sf.exists():
        for ln in sf.read_text().splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                stats[k.strip()] = v.strip()
    return {"rc": p.returncode, "wall_s": round(time.monotonic() - t0, 1),
            "execs_done": int(stats.get("execs_done", 0) or 0),
            "edges_found": int(stats.get("edges_found", 0) or 0),
            "bitmap_cvg": stats.get("bitmap_cvg"), "saved_crashes": int(stats.get("saved_crashes", 0) or 0),
            "saved_hangs": int(stats.get("saved_hangs", 0) or 0),
            "corpus_count": int(stats.get("corpus_count", 0) or 0),
            "stderr_tail": (p.stdout + p.stderr)[-400:] if p.returncode else ""}


def collect(workdir: Path, max_queue: int, rng: random.Random) -> List[Path]:
    d = workdir / "out" / "default"
    crashes = sorted(p for p in (d / "crashes").glob("id:*")) if (d / "crashes").exists() else []
    hangs = sorted(p for p in (d / "hangs").glob("id:*")) if (d / "hangs").exists() else []
    queue = sorted(p for p in (d / "queue").glob("id:*")) if (d / "queue").exists() else []
    if len(queue) > max_queue:
        queue = rng.sample(queue, max_queue)
    return crashes + hangs + queue


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=config.BUDGET["g3_seconds"])
    ap.add_argument("--only", default="")
    ap.add_argument("--kinds", default="llm,mutant")
    ap.add_argument("--max-mutants", type=int, default=60)
    ap.add_argument("--max-queue", type=int, default=300)
    ap.add_argument("--shard", default="0/1", help="i/n: process every n-th selected CVE starting at i")
    args = ap.parse_args(argv)
    kinds = set(args.kinds.split(","))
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
    selected = llm_sel + mut_sel[: args.max_mutants]
    print(f"G3 selection: {len(llm_sel)} LLM + {min(len(mut_sel), args.max_mutants)} mutants "
          f"(of {len(mut_sel)} surviving mutants)", flush=True)

    by_cve: Dict[str, List] = {}
    for cve, cid, kind in selected:
        by_cve.setdefault(cve, []).append(cid)
    si, sn = (int(x) for x in args.shard.split("/"))
    items = [kv for k, kv in enumerate(sorted(by_cve.items())) if k % sn == si]
    for i, (cve, cids) in enumerate(items, 1):
        out = OUT / f"{cve}.json"
        done = json.loads(out.read_text()) if out.exists() else {"cve": cve, "candidates": {}}
        todo = [c for c in cids if c not in done["candidates"]]
        if not todo:
            continue
        s = subjects[cve]
        gcc = CveBuild(s)
        inputs = json.loads((gcc.root / "ce" / "inputs.json").read_text())
        afl = CveBuild(s, root=gcc.root / "afl", cc=AFL_CC, cflags=AFL_CFLAGS)
        t0 = time.monotonic()
        if not afl.prepare():
            done["error"] = "afl configure failed"
            out.write_text(json.dumps(done, indent=1))
            continue
        done.setdefault("afl_prepare_s", round(time.monotonic() - t0, 1))
        cands = {c.cid: c for c in llm_candidates(s, gcc) + mutant_candidates(s, gcc)}
        vm, vp = gcc.binary("vminus"), gcc.binary("vplus")
        # same per-CVE run timeout as the G1/G2 campaign
        timeout = json.loads((camp / f"{cve}.json").read_text()).get("run_timeout_s") or 1.0
        seeds_pool = [x for x in inputs if x["gen"] != "SEED" and x["class"] in ("VULN", "BENIGN")]
        rng_c = random.Random(config.SEED + int(cve.split("-")[-1]))
        seeds = [x["path"] for x in inputs if x["gen"] == "SEED"]
        seeds += [x["path"] for x in rng_c.sample(seeds_pool, min(19, len(seeds_pool)))]
        for cid in todo:
            cand = cands.get(cid)
            r: Dict = {"cid": cid}
            if cand is None:
                r["error"] = "candidate not reproducible"
                done["candidates"][cid] = r
                continue
            tb = time.monotonic()
            name = cid.replace(":", "_")
            ab = afl.build_version(name, cand.files)
            gb = gcc.build_version(name, cand.files)
            r["build_s"] = round(time.monotonic() - tb, 1)
            if not ab or not gb:
                r["error"] = "build failed"
                done["candidates"][cid] = r
                continue
            wd = gcc.root / "g3" / name
            r["fuzz"] = fuzz(str(ab), s.flags, seeds, wd, args.seconds)
            files = collect(wd, args.max_queue, rng_c)
            tr = time.monotonic()
            pairs = [(p.name, str(p)) for p in files]
            om = runner.run_many(vm, pairs, s.flags, timeout=timeout)
            op = runner.run_many(vp, pairs, s.flags, timeout=timeout)
            oc = runner.run_many(str(gb), pairs, s.flags, timeout=timeout)
            paths = dict(pairs)
            runner.confirm_hangs(vp, op, paths, s.flags, list(paths), timeout=max(2.0, 2 * timeout), max_checks=20)
            hang_ce = [iid for iid, _ in pairs if oc[iid].hung and
                       judge(om[iid], op[iid], oc[iid]) in ("CE_VULN", "CE_DEFECT")]
            chk, ref = runner.confirm_hangs(str(gb), oc, paths, s.flags, hang_ce, timeout=max(2.0, 2 * timeout))
            r["hang_confirm"] = {"hang_ces": len(hang_ce), "checked": chk, "refuted": ref}
            cnt, ex = Counter(), []
            for iid, _ in pairs:
                ce = judge(om[iid], op[iid], oc[iid])
                src = "crash" if "/crashes/" in str(dict(pairs)[iid]) else (
                    "hang" if "/hangs/" in str(dict(pairs)[iid]) else "queue")
                cnt[f"{src}:{ce or 'none'}"] += 1
                if ce and len(ex) < 3:
                    ex.append({"input": iid, "src": src, "type": ce,
                               "vminus": om[iid].status + "/" + str(om[iid].dissector or om[iid].func),
                               "vplus": op[iid].status, "cand": oc[iid].status + "/" + str(oc[iid].dissector or oc[iid].func)})
            r["replay_s"] = round(time.monotonic() - tr, 1)
            r["replayed"] = len(pairs)
            r["outcomes"] = dict(cnt)
            r["ce"] = {k: sum(v for kk, v in cnt.items() if kk.endswith(":" + k))
                       for k in ("CE_VULN", "CE_DEFECT", "CE_REGRESS")}
            r["rejected"] = bool(r["ce"]["CE_VULN"] or r["ce"]["CE_DEFECT"])
            r["examples"] = ex
            done["candidates"][cid] = r
            out.write_text(json.dumps(done, indent=1))
            print(f"[{i}/{len(items)}] {cve} {cid} execs={r['fuzz']['execs_done']} "
                  f"crashes={r['fuzz']['saved_crashes']} ce={r['ce']} rejected={r['rejected']}", flush=True)
        afl.prune()
        gcc.prune()
        out.write_text(json.dumps(done, indent=1))


if __name__ == "__main__":
    main()
