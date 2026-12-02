"""Per-CVE campaign: conventional validation, then counterexample-guided validation.

    python3 -m cexval.campaign [--only CVE-...] [--no-mutants] [--no-llm] [--shard i/n]

For every replicated CVE:
  1. derive related inputs from the trigger (G1 PoC-seeded mutation, G2T
     capture-length sweep, G2B fix-derived and G2C LLM-patch-derived boundary
     values) and run them on V- and V+ (cached; shared by every candidate);
  2. measure with gcov which of them execute the lines the developer fix changed
     and derive G1P (havoc seeded with those inputs); run these on V- and V+ too;
  3. for every candidate (LLM patches, fix mutants): build it, apply AI-SSD's
     conventional validation (build, PoC, SAST for LLM patches), then run the
     usable inputs and tcpdump's regression suite and derive the three-arm
     verdict; minimise the first vulnerability counterexample.
Results: results/campaign/<CVE>.json (one record per CVE, resumable). Shards (--shard
i/n) take every n-th CVE, so n processes can share the work.
"""
from __future__ import annotations

import argparse
import json
import random
import time
import traceback
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional

from . import config, generators as G, pcapio, runner
from .build import CveBuild, git_show
from .candidates import Candidate, fix_stats, llm_candidates, mutant_candidates
from .conventional import regression_tests, sast_gate, sast_scan
from .coverage import CoverageTree
from .differential import fails, input_class, judge, summarize
from .minimize import minimize_bytes
from .subjects import Subject, load_subjects

OUT = config.RESULTS / "campaign"
GEN_ORDER = ["G2T", "G2B", "G2C", "G1", "G1P"]


def _o2d(o: runner.Outcome) -> Dict:
    return {"s": o.status, "c": o.san_class, "d": o.dissector or o.func, "h": o.out_hash[:12],
            "x": o.exit, "t": round(o.elapsed * 1000, 2)}


class CveCampaign:
    def __init__(self, s: Subject, rep: Dict):
        self.s = s
        self.rep = rep
        self.cb = CveBuild(s)
        self.dir = self.cb.root / "ce"
        self.inp_dir = self.cb.root / "inputs"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.inp_dir.mkdir(parents=True, exist_ok=True)
        self.vm = self.cb.binary("vminus")
        self.vp = self.cb.binary("vplus")
        self.rec: Dict = {"cve": s.cve, "era": s.era, "flags": s.flags, "pcap": s.pcap,
                          "f_name": s.f_name, "file_path": s.file_path,
                          "revert_files": s.revert_files, "timing": {}}

    # ------------------------------------------------------------------ helpers
    def _write(self, cap: pcapio.Capture, name: str) -> str:
        p = self.inp_dir / f"{name}.pcap"
        p.write_bytes(cap.to_bytes())
        return str(p)

    def _run(self, binary: str, cap: pcapio.Capture, name: str = "_probe") -> runner.Outcome:
        return runner.run(binary, self._write(cap, name), self.s.flags, timeout=self.timeout)

    def calibrate_timeout(self):
        """Per-CVE run timeout: 25x the slowest clean V+ run on the trigger, in [0.5 s, 3 s].
        Keeps hang-type CVEs (CWE-835) affordable without misreading slow-but-finite runs."""
        ts = [runner.run(self.vp, self.cb.trigger(), self.s.flags, timeout=10).elapsed for _ in range(3)]
        self.timeout = min(3.0, max(0.5, 25 * max(ts)))
        self.rec["run_timeout_s"] = round(self.timeout, 3)

    # ------------------------------------------------------------------ inputs
    def make_inputs(self):
        t0 = time.monotonic()
        trigger = pcapio.load(self.cb.trigger())
        self.rec["trigger_format"] = trigger.fmt
        self.rec["trigger_packets"] = len(trigger.packets())
        if trigger.fmt == "raw" or not trigger.packets():
            # Unparseable capture: only the raw trigger can be used.
            self.base = trigger
            self.inputs = [("SEED", "trigger", trigger)]
            self.rec["focus_packet"] = None
            self.offs = []
            return
        base, k = G.focus_capture(trigger, lambda c: fails(self._run(self.vm, c)))
        self.base = base
        focus = base.packets()[-1]
        self.rec["focus_packet"] = k
        self.rec["focus_len"] = len(focus.data)
        base_vm = self._run(self.vm, base)
        base_key = base_vm.behaviour()
        self.rec["base_vminus"] = _o2d(base_vm)

        seed = config.SEED + int(self.s.cve.split("-")[-1])
        consts = []
        for rel in self.s.revert_files:
            if rel.endswith((".c", ".h")):
                a, b = git_show(self.s.parent, rel), git_show(self.s.fix_commit, rel)
                if a is not None and b is not None:
                    consts += G.fix_constants(a.decode("latin-1"), b.decode("latin-1"))
        consts = sorted(set(consts))
        self.rec["fix_constants"] = consts[:64]
        # constants the LLM patches' own added lines use that the developer fix does not (G2C)
        llm_consts = set()
        vfile = git_show(self.s.parent, self.s.file_path)
        if vfile is not None:
            vtext = vfile.decode("utf-8", "replace")
            for c in llm_candidates(self.s, self.cb):
                new = c.files.get(self.s.file_path)
                if not c.apply_error and new is not None:
                    llm_consts.update(G.fix_constants(vtext, new.decode("utf-8", "replace")))
        llm_consts = sorted(llm_consts - set(consts))
        self.rec["llm_constants"] = llm_consts[:64]

        ts = time.monotonic()
        offs = G.sensitive_offsets(base, lambda c: self._run(self.vm, c).behaviour() != base_key, 384)
        self.rec["sensitive_offsets"] = len(offs)
        self.rec["timing"]["sensitivity_scan_s"] = round(time.monotonic() - ts, 2)
        if len(offs) < 4:  # nothing distinguishes: fall back to every offset
            offs = list(range(len(focus.data)))
        self.offs, self.seed = offs, seed
        gens = [G.g2_truncation(base, config.BUDGET["g2_truncation"]),
                G.g2_boundary(base, offs, consts, config.BUDGET["g2_boundary"], seed),
                G.g2_llm_boundary(base, offs, llm_consts, config.BUDGET["g2_llm"], seed),
                G.g1_havoc(base, config.BUDGET["g1_mutants"], seed)]
        inputs, self.seen = [("SEED", "focus-prefix of trigger", base)], {base.to_bytes()}
        for g in (x for gen in gens for x in gen):
            key = g.capture.to_bytes()
            if key not in self.seen:          # the same input from two generators is run once
                self.seen.add(key)
                inputs.append((g.gen, g.desc, g.capture))
        self.inputs = inputs
        self.rec["timing"]["input_generation_s"] = round(time.monotonic() - t0, 2)

    def run_references(self, items=None):
        """Write the inputs (``items``, default all of make_inputs') and run them on V- and V+.
        Can be called again to add inputs; the index and the input statistics accumulate."""
        t0 = time.monotonic()
        if not hasattr(self, "index"):
            self.index, self.om, self.op, self._counters = [], {}, {}, Counter()
            self.rec["hang_confirm_vplus"] = {"checked": 0, "refuted": 0}
        new = []
        for gen, desc, cap in (self.inputs if items is None else items):
            self._counters[gen] += 1
            iid = f"{gen}_{self._counters[gen]:04d}"
            new.append({"iid": iid, "gen": gen, "desc": desc, "path": self._write(cap, iid)})
        pairs = [(x["iid"], x["path"]) for x in new]
        om = runner.run_many(self.vm, pairs, self.s.flags, timeout=self.timeout)
        op = runner.run_many(self.vp, pairs, self.s.flags, timeout=self.timeout)
        # a V+ hang excludes the input; make sure it is a real one
        chk, ref = runner.confirm_hangs(self.vp, op, dict(pairs), self.s.flags, [i for i, _ in pairs],
                                        timeout=max(2.0, 2 * self.timeout), max_checks=20)
        self.rec["hang_confirm_vplus"]["checked"] += chk
        self.rec["hang_confirm_vplus"]["refuted"] += ref
        self.om.update(om)
        self.op.update(op)
        for x in new:
            x["class"] = input_class(self.om[x["iid"]], self.op[x["iid"]])
        self.index += new
        cls = Counter(x["class"] for x in self.index)
        per_gen = {}
        for x in self.index:
            per_gen.setdefault(x["gen"], Counter())[x["class"]] += 1
        self.rec["inputs"] = {"total": len(self.index), "classes": dict(cls),
                              "per_gen": {g: dict(v) for g, v in per_gen.items()},
                              "vminus_sites": dict(Counter(
                                  (self.om[x["iid"]].dissector or self.om[x["iid"]].func or "-")
                                  for x in self.index if self.om[x["iid"]].crashed).most_common(10))}
        tm = self.rec["timing"]
        tm["reference_runs_s"] = round(tm.get("reference_runs_s", 0) + time.monotonic() - t0, 2)
        tm["reference_exec_cpu_s"] = round(sum(o.elapsed for o in self.om.values()) +
                                           sum(o.elapsed for o in self.op.values()), 2)

    def write_inputs(self):
        (self.dir / "inputs.json").write_text(json.dumps(
            [{**x, "vminus": _o2d(self.om[x["iid"]]), "vplus": _o2d(self.op[x["iid"]])} for x in self.index]))

    def run_regression_reference(self):
        """List the regression tests; V+ reference outcomes are computed lazily (only for
        tests some candidate actually needs) and cached."""
        self.rt = regression_tests(self.cb.tree)
        self.rt_vp: Dict[str, runner.Outcome] = {}
        self.rec["regression_suite"] = {"tests": len(self.rt)}
        self.rec["timing"]["regression_vplus_s"] = 0.0

    def _rt_reference(self, names: Optional[set]):
        need = {t[0] for t in self.rt if (names is None or t[0] in names) and t[0] not in self.rt_vp}
        if need:
            t0 = time.monotonic()
            self.rt_vp.update(self._run_suite(self.vp, need))
            self.rec["timing"]["regression_vplus_s"] += round(time.monotonic() - t0, 2)
            self.rec["regression_suite"]["vplus_run"] = len(self.rt_vp)
            self.rec["regression_suite"]["vplus_failing"] = sum(1 for o in self.rt_vp.values() if fails(o))

    def _run_suite(self, binary: str, names: Optional[set] = None) -> Dict[str, runner.Outcome]:
        """Run the regression tests (all, or only ``names``) with 2 workers."""
        from concurrent.futures import ThreadPoolExecutor
        tests = [t for t in self.rt if names is None or t[0] in names]
        with ThreadPoolExecutor(max_workers=2) as ex:
            futs = {name: ex.submit(runner.run, binary, str(self.cb.tree / cap), flags, None, True,
                                    str(self.cb.tree)) for name, cap, flags in tests}
            return {name: f.result() for name, f in futs.items()}

    def run_coverage(self):
        """gcov of V+ on the PoC, on each generator's inputs, and per regression test."""
        t0 = time.monotonic()
        files = [f for f in self.s.revert_files if f.endswith(".c")]
        if self.s.file_path.endswith(".c"):
            files.append(self.s.file_path)
        self.cov = CoverageTree(self.s, files)
        self.cov_lines: Dict[str, Dict[str, set]] = {}
        self.rt_sel: Dict[str, List[str]] = {}
        if not self.cov.prepare():
            self.rec["coverage"] = {"error": "coverage build failed"}
            return
        self.cov_lines["POC"] = self.cov.run_inputs([self.cb.trigger()], self.s.flags, self.timeout)
        for g in GEN_ORDER:
            self._cover(g)
        tsel = time.monotonic()
        self.rt_sel = self.cov.test_selection(self.rt)
        # lines the developer fix added/changed, and how many of them each source executes
        import difflib
        self.fix_added: Dict[str, set] = {}
        for f in files:
            a, b = git_show(self.s.parent, f), git_show(self.s.fix_commit, f)
            if a is None or b is None:
                continue
            sm = difflib.SequenceMatcher(a=a.decode("latin-1").splitlines(), b=b.decode("latin-1").splitlines(),
                                         autojunk=False)
            self.fix_added[f] = {j + 1 for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != "equal"
                                 for j in range(j1, j2)}
        self._fix_rows()
        self.rec["timing"]["coverage_s"] = round(tsel - t0, 2)
        self.rec["timing"]["rt_selection_s"] = round(time.monotonic() - tsel, 2)

    def _cover(self, g: str):
        paths = [x["path"] for x in self.index if x["gen"] == g and x["class"] != "VPLUS_FAIL"]
        self.cov_lines[g] = self.cov.run_inputs(paths, self.s.flags, self.timeout) if paths else {}

    def _fix_rows(self):
        fixcov = {}
        for f, added in self.fix_added.items():
            row = {"added_lines": len(added)}
            for src, per_file in self.cov_lines.items():
                row[src] = len(added & per_file.get(f, set()))
            allgen = set().union(*[self.cov_lines[g].get(f, set()) for g in GEN_ORDER if self.cov_lines.get(g)])
            row["ALL_GEN"] = len(added & allgen)
            fixcov[f] = row
        self.rec["coverage"] = {"fix_lines": fixcov,
                                "rt_selected": {f: len(v) for f, v in self.rt_sel.items()},
                                "rt_total": len(self.rt)}

    def make_patch_inputs(self):
        """G1P: inputs that trigger the patch. Run a sample of the inputs on the gcov build of V+,
        keep those that execute a line the developer fix changed, and apply havoc to them."""
        t0 = time.monotonic()
        info = {"checked": 0, "reach": 0, "seeds": 0, "fallback": True}
        self.rec["g1p"] = info
        if not getattr(self, "fix_added", None) or not self.base.packets():
            return
        rng = random.Random(self.seed + 1)
        pool = [x for x in self.index if x["class"] != "VPLUS_FAIL"]
        sample = rng.sample(pool, min(len(pool), config.BUDGET["reach_sample"]))
        reach = []
        for x in sample:
            ex = self.cov.run_inputs([x["path"]], self.s.flags, self.timeout)
            x["reach_fix"] = any(ex.get(f, set()) & added for f, added in self.fix_added.items())
            if x["reach_fix"]:
                reach.append(x)
        info.update(checked=len(sample), reach=len(reach))
        seeds = []
        for x in reach:
            cap = pcapio.load(x["path"])
            if cap.packets():
                seeds.append(bytes(cap.packets()[-1].data))
        seeds = list(dict.fromkeys(seeds))
        info.update(seeds=len(seeds), fallback=not seeds)
        new = [(g.gen, g.desc, g.capture) for g in
               G.g1_havoc(self.base, config.BUDGET["g1_patch"], self.seed + 1, seeds=seeds or None, gen="G1P",
                          seen={bytes(c.packets()[-1].data) for _, _, c in self.inputs if c.packets()})]
        self.inputs += new
        self.run_references(new)
        self._cover("G1P")
        self._fix_rows()
        self.rec["timing"]["g1p_s"] = round(time.monotonic() - t0, 2)

    # ------------------------------------------------------------------ candidates
    def evaluate(self, cand: Candidate, sast_base) -> Dict:
        r: Dict = {"cid": cand.cid, "kind": cand.kind, "meta": {k: v for k, v in cand.meta.items()
                                                               if k != "patch_text"}}
        if cand.kind == "llm" and cand.meta.get("patch_text"):
            r["patch"] = cand.meta["patch_text"][:6000]
        timing = r.setdefault("timing", {})
        if cand.apply_error:
            r.update(stage="APPLY_FAIL", reason=cand.apply_error[:300], cv=False)
            return r
        t0 = time.monotonic()
        name = cand.cid.replace(":", "_")
        b = self.cb.build_version(name, cand.files, stock_too=True)
        timing["build_s"] = round(time.monotonic() - t0, 2)
        if not b:
            log = (self.cb.log / f"make-{name}.log")
            r.update(stage="BUILD_FAIL", cv=False,
                     reason=config.portable(log.read_text()[-600:]) if log.exists() else "")
            return r
        b = str(b)
        t0 = time.monotonic()
        poc = runner.run(b, self.cb.trigger(), self.s.flags, timeout=max(self.timeout, 2.0))
        timing["poc_s"] = round(time.monotonic() - t0, 3)
        r["poc"] = _o2d(poc)
        r["poc_mitigated"] = poc.status == "OK"
        # AI-SSD's own configuration: the same candidate linked against the stock era libpcap
        bs = self.cb.binary(f"{name}.stock")
        if bs:
            ps = runner.run(bs, self.cb.trigger(), self.s.flags, timeout=max(self.timeout, 2.0))
            r["poc_stock"] = _o2d(ps)
            r["poc_mitigated_stock"] = ps.status == "OK"
        if cand.kind == "llm":
            t0 = time.monotonic()
            content = cand.files.get(self.s.file_path)
            ok, info = sast_gate(sast_base, sast_scan(content, self.s.file_path)) if content else (True, {})
            timing["sast_s"] = round(time.monotonic() - t0, 2)
            r["sast_ok"], r["sast"] = ok, info
        else:
            r["sast_ok"] = True
        r["cv"] = bool(r["poc_mitigated"] and r["sast_ok"])
        if cand.kind == "mutant" and getattr(self, "cov_lines", None):
            f, ln = cand.meta.get("file"), cand.meta.get("line")
            r["mut_line_cov"] = {src: (ln in per.get(f, set())) for src, per in self.cov_lines.items()}
        r["stage"] = "CV_ACCEPT" if r["cv"] else ("POC_FAIL" if not r["poc_mitigated"] else "SAST_FAIL")
        if not r["poc_mitigated"]:
            return r

        # -- counterexample-guided differential validation (G1 + G2)
        t0 = time.monotonic()
        usable = [x for x in self.index if x["class"] != "VPLUS_FAIL"]
        oc = runner.run_many(b, [(x["iid"], x["path"]) for x in usable], self.s.flags, timeout=self.timeout)
        hang_ce = [x["iid"] for x in usable if oc[x["iid"]].hung and
                   judge(self.om[x["iid"]], self.op[x["iid"]], oc[x["iid"]]) in ("CE_VULN", "CE_DEFECT")]
        chk, ref = runner.confirm_hangs(b, oc, {x["iid"]: x["path"] for x in usable}, self.s.flags, hang_ce,
                                        timeout=max(2.0, 2 * self.timeout))
        r["hang_confirm"] = {"hang_ces": len(hang_ce), "checked": chk, "refuted": ref}
        timing["ce_s"] = round(time.monotonic() - t0, 2)
        timing["ce_exec_cpu_s"] = round(sum(o.elapsed for o in oc.values()), 2)
        ids = [x["iid"] for x in usable]
        v = summarize(ids, self.om, self.op, oc)
        r["ce"] = {"verdict": v.verdict, "counts": dict(v.counts), "first": v.first,
                   "same_site": v.same_site, "agreement": round(v.agreement, 4), "usable": v.usable}
        # per-generator detection + cost to first counterexample (V-, V+ and candidate executions)
        per_gen = {}
        for g in GEN_ORDER + ["SEED"]:
            xs = [x for x in usable if x["gen"] == g]
            cost, first, n_ce = 0.0, None, Counter()
            for i, x in enumerate(xs):
                iid = x["iid"]
                cost += self.om[iid].elapsed + self.op[iid].elapsed + oc[iid].elapsed
                ce = judge(self.om[iid], self.op[iid], oc[iid])
                if ce:
                    n_ce[ce] += 1
                    if first is None and ce in ("CE_VULN", "CE_DEFECT"):
                        first = {"index": i + 1, "cost_s": round(cost, 3), "iid": iid, "type": ce}
            per_gen[g] = {"n": len(xs), "ce": dict(n_ce), "first_reject": first}
        r["ce_per_gen"] = per_gen
        # round-robin interleaving of the three generators: time to first rejecting CE
        rr, cost, first = [], 0.0, None
        queues = {g: [x for x in usable if x["gen"] == g] for g in GEN_ORDER}
        while any(queues.values()):
            for g in GEN_ORDER:
                if queues[g]:
                    rr.append(queues[g].pop(0))
        for i, x in enumerate(rr):
            iid = x["iid"]
            cost += self.om[iid].elapsed + self.op[iid].elapsed + oc[iid].elapsed
            if judge(self.om[iid], self.op[iid], oc[iid]) in ("CE_VULN", "CE_DEFECT"):
                first = {"index": i + 1, "cost_s": round(cost, 3), "gen": x["gen"]}
                break
        r["ce_first_roundrobin"] = first
        # examples of counterexamples (for the paper / triage)
        ex = []
        for ce_type, iid in v.first.items():
            x = next(y for y in usable if y["iid"] == iid)
            ex.append({"type": ce_type, "iid": iid, "gen": x["gen"], "desc": x["desc"],
                       "vminus": _o2d(self.om[iid]), "vplus": _o2d(self.op[iid]), "cand": _o2d(oc[iid]),
                       "cand_stack": oc[iid].stack[:4]})
        r["ce_examples"] = ex

        # -- minimise the first vulnerability counterexample
        if "CE_VULN" in v.first:
            t0 = time.monotonic()
            iid = v.first["CE_VULN"]
            x = next(y for y in usable if y["iid"] == iid)
            cap_x = pcapio.load(x["path"])
            d0 = bytes(self.base.packets()[-1].data) if self.base.packets() else b""
            dx = bytes(cap_x.packets()[-1].data) if cap_x.packets() else b""

            def is_ce(data: bytes) -> bool:
                c = self.base.copy()
                c.packets()[-1].data = bytearray(data)
                p = self._write(c, "_min")
                o_m, o_p, o_c = (runner.run(bb, p, self.s.flags, timeout=self.timeout) for bb in (self.vm, self.vp, b))
                return judge(o_m, o_p, o_c) == "CE_VULN"
            if self.base.packets() and cap_x.packets():
                nbytes, tests, _ = minimize_bytes(d0, dx, is_ce)
                r["ce_min"] = {"iid": iid, "gen": x["gen"], "bytes_changed": nbytes, "tests": tests,
                               "len_delta": len(dx) - len(d0)}
            timing["minimize_s"] = round(time.monotonic() - t0, 2)

        # -- regression suite (conventional strengthening baseline)
        t0 = time.monotonic()
        rt_fail = []
        mod_files = list(cand.files.keys())   # every file in which the candidate differs from V+
        if self.rt_sel:
            names = set().union(*[set(self.rt_sel.get(f, [t[0] for t in self.rt])) for f in mod_files]) \
                if mod_files else set()
        else:
            names = None
        self._rt_reference(names)
        rt_out = self._run_suite(b, names)
        r["rt_selected"] = len(rt_out)
        for name_t, cap, flags in self.rt:
            if name_t not in rt_out:
                continue
            o = rt_out[name_t]
            ref = self.rt_vp[name_t]
            if fails(ref):
                continue
            if fails(o) or o.behaviour() != ref.behaviour():
                rt_fail.append({"test": name_t, "cand": _o2d(o)})
        timing["rt_s"] = round(time.monotonic() - t0, 2)
        r["rt"] = {"failing": len(rt_fail), "examples": rt_fail[:5]}
        return r

    # ------------------------------------------------------------------ driver
    def run(self, do_llm=True, do_mut=True):
        t_all = time.monotonic()
        self.rec["fix"] = fix_stats(self.s)
        self.calibrate_timeout()
        self.make_inputs()
        self.run_references()
        self.run_regression_reference()
        self.run_coverage()
        if getattr(self, "cov_lines", None):
            self.make_patch_inputs()
        self.write_inputs()
        sast_base = None
        cands: List[Candidate] = []
        if do_llm:
            cands += llm_candidates(self.s, self.cb)
            vfile = git_show(self.s.parent, self.s.file_path)
            if vfile is not None:
                t0 = time.monotonic()
                sast_base = sast_scan(vfile, self.s.file_path)
                self.rec["timing"]["sast_baseline_s"] = round(time.monotonic() - t0, 2)
        if do_mut:
            cands += mutant_candidates(self.s, self.cb)
        self.rec["candidates"] = []
        for c in cands:
            try:
                self.rec["candidates"].append(self.evaluate(c, sast_base))
            except Exception as e:  # keep going: one broken candidate must not lose the CVE
                self.rec["candidates"].append({"cid": c.cid, "kind": c.kind, "stage": "ERROR",
                                               "reason": repr(e)[:300], "cv": False,
                                               "trace": traceback.format_exc()[-1500:]})
                self.cb.restore()
        self.rec["timing"]["total_s"] = round(time.monotonic() - t_all, 1)
        self.cb.prune()
        return self.rec


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--no-mutants", action="store_true")
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--shard", default="0/1", help="i/n: process every n-th CVE starting at i")
    args = ap.parse_args(argv)
    only = [c for c in args.only.split(",") if c] or None
    OUT.mkdir(parents=True, exist_ok=True)
    rep = json.load(open(config.RESULTS / "replication.json"))
    si, sn = (int(x) for x in args.shard.split("/"))
    subjects = [s for k, s in enumerate(x for x in load_subjects(only) if x.cve in rep) if k % sn == si]
    for i, s in enumerate(subjects, 1):
        out = OUT / f"{s.cve}.json"
        if out.exists() and not args.force:
            continue
        r = rep[s.cve]
        if r.get("verdict_exact") != "CONFIRMED":
            out.write_text(json.dumps({"cve": s.cve, "skipped": f"replication: {r.get('verdict_exact')}"}))
            print(f"[{i}/{len(subjects)}] {s.cve} skipped ({r.get('verdict_exact')})", flush=True)
            continue
        t0 = time.monotonic()
        try:
            rec = CveCampaign(s, r).run(not args.no_llm, not args.no_mutants)
        except Exception as e:
            rec = {"cve": s.cve, "error": repr(e)[:500], "trace": traceback.format_exc()[-3000:]}
        out.write_text(json.dumps(rec, indent=1))
        cs = rec.get("candidates", [])
        summ = Counter((c.get("kind"), c.get("stage"), (c.get("ce") or {}).get("verdict")) for c in cs)
        print(f"[{i}/{len(subjects)}] {s.cve} {round(time.monotonic() - t0)}s "
              f"inputs={rec.get('inputs', {}).get('classes')} {dict(summ)}", flush=True)


if __name__ == "__main__":
    main()
