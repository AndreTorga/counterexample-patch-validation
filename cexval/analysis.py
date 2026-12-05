"""Turn the raw results into every number, table and figure reported in the paper.

    python3 -m cexval.analysis [--out DIR]   # writes results/summary.json and, under DIR
                                             # (default results/analysis/), macros.tex,
                                             # tables/*.tex and figures/*.pdf

Nothing in the paper is typed by hand: each number is a LaTeX macro computed here, and the
paper includes macros.tex, the tables and the figures exactly as they are written here.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import statistics as st
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List

from . import config

RES = config.RESULTS
OUT = RES / "analysis"          # macros.tex, tables/, figures/: what the paper includes
NVD = config.DATA / "cve_meta" / "nvd_tcpdump_confirmed.json"


def pct(a, b, digits=1):
    return f"{(100.0 * a / b):.{digits}f}" if b else "0.0"


def median(xs):
    return st.median(xs) if xs else 0.0


def p90(xs):
    if not xs:
        return 0.0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(0.9 * (len(xs) - 1))))]


# The LLMs whose patches are compared: one folder per model under data/llm_responses. Names for
# tables and figures; a model not listed here is shown under its folder name.
MODEL_NAMES = {"haiku": "Claude Haiku", "sonnet": "Claude Sonnet",
               "claude-haiku-5-5": "Claude Haiku 5.5", "claude-sonnet-5-5": "Claude Sonnet 5.5",
               "gpt-5.4-mini": "GPT-5.4 mini", "gpt-5-mini": "GPT-5 mini", "gpt-4.1-mini": "GPT-4.1 mini",
               "gpt-4.1-nano": "GPT-4.1 nano", "gpt-4": "GPT-4", "gpt-3.5-turbo": "GPT-3.5 Turbo",
               "qwen2.5-coder-32b": "Qwen2.5-Coder 32B", "qwen2.5-32b": "Qwen2.5 32B",
               "qwen2.5-coder-7b": "Qwen2.5-Coder 7B", "qwen2.5-7b": "Qwen2.5 7B",
               "qwen2.5-coder-14b": "Qwen2.5-Coder 14B", "qwen2.5-14b": "Qwen2.5 14B",
               "qwen2.5-coder-1.5b": "Qwen2.5-Coder 1.5B", "qwen2.5-1.5b": "Qwen2.5 1.5B",
               "qwen3-coder-30b": "Qwen3-Coder 30B", "deepseek-coder-6.7b": "DeepSeek-Coder 6.7B",
               "deepseek-coder-1.3b": "DeepSeek-Coder 1.3B", "codestral-22b": "Codestral 22B"}
SHORT_NAMES = {"haiku": "Haiku", "sonnet": "Sonnet"}     # row labels of the RQ1/RQ4 tables
_DIGITS = "Zero One Two Three Four Five Six Seven Eight Nine".split()


def model_name(tag):
    if tag.startswith("gemini-") and tag not in MODEL_NAMES:      # gemini-3.5-flash -> Gemini 3.5 Flash
        return " ".join(w if w[0].isdigit() else w.capitalize() for w in tag.split("-"))
    return MODEL_NAMES.get(tag, tag)


def short_name(tag):
    return SHORT_NAMES.get(tag, model_name(tag))


def model_stem(tag):
    """Name of a model inside LaTeX macros: haiku -> Haiku, gpt-5.4-mini -> GptFiveFourMini."""
    return "".join(_DIGITS[int(x)] if x.isdigit() else x.capitalize() for x in re.findall(r"[a-z]+|\d", tag.lower()))


def model_order(tags):
    known = list(MODEL_NAMES)
    return sorted(tags, key=lambda t: (known.index(t) if t in known else len(known), t))


def load():
    rep = json.load(open(RES / "replication.json"))
    camp = {}
    for f in sorted((RES / "campaign").glob("CVE-*.json")):
        d = json.load(open(f))
        if "candidates" in d:
            camp[d["cve"]] = d
    g3 = {}
    if (RES / "g3").exists():
        for f in sorted((RES / "g3").glob("CVE-*.json")):
            d = json.load(open(f))
            g3[d["cve"]] = d
    nvd = json.load(open(NVD)) if NVD.exists() else {}
    return rep, camp, g3, nvd


_FIX_IN_FN = {}


# Facts that need the tcpdump clone or the work tree are cached in results/derived.json, so the
# analysis also runs from a bare checkout of the repository (level 1 of the README).
_DERIVED_PATH = RES / "derived.json"
_DERIVED = json.loads(_DERIVED_PATH.read_text()) if _DERIVED_PATH.exists() else {}


def _derived(kind):
    return _DERIVED.setdefault(kind, {})


def fix_in_target_function(cve, d):
    """Is the developer fix confined to the function AI-SSD hands to the LLM (F_NAME)?
    "confined": every changed line of every fixed file lies inside that function;
    "beyond": the fix also changes other functions or other files."""
    if cve in _FIX_IN_FN:
        return _FIX_IN_FN[cve]
    if cve in _derived("fix_location"):
        _FIX_IN_FN[cve] = _derived("fix_location")[cve]
        return _FIX_IN_FN[cve]
    import difflib
    import sys
    sys.path.insert(0, str(config.AISSD_PIPELINE))
    from .build import git_show
    from .subjects import subjects_by_cve
    import patch_generator as pg
    s = subjects_by_cve()[cve]
    res = "beyond"
    src = [f for f in s.revert_files if f.endswith((".c", ".h"))]
    a, b = git_show(s.parent, s.file_path), git_show(s.fix_commit, s.file_path)
    if src == [s.file_path] and a is not None and b is not None and s.f_name:
        bt = b.decode("latin-1")
        st_, en = pg.find_function_boundaries(bt, s.f_name)
        if st_ != -1:
            lo, hi = bt.count("\n", 0, st_) + 1, bt.count("\n", 0, en) + 1
            sm = difflib.SequenceMatcher(a=a.decode("latin-1").splitlines(), b=bt.splitlines(), autojunk=False)
            ok = True
            for tag, i1, i2, j1, j2 in sm.get_opcodes():
                if tag == "equal":
                    continue
                first, last = j1 + 1, max(j1 + 1, j2)
                if not (lo <= first and last <= hi):
                    ok = False
                    break
            res = "confined" if ok else "beyond"
    _FIX_IN_FN[cve] = res
    _derived("fix_location")[cve] = res
    return res


def cwe_class(cwes):
    if "CWE-835" in cwes:
        return "CWE-835"
    if "CWE-125" in cwes:
        return "CWE-125"
    return "CWE-119"


def candidates(camp):
    for cve, d in camp.items():
        for c in d["candidates"]:
            yield cve, d, c


GENS = ("G1", "G1P", "G2T", "G2B", "G2C")
GEN_KEYS = {"G1": "GOne", "G1P": "GOneP", "G2T": "GTwoT", "G2B": "GTwoB", "G2C": "GTwoC"}


def afl_runs(g3, cve, cid):
    """(G3, G3d) results of a candidate; each None if that configuration did not fuzz it."""
    r = g3.get(cve, {}).get("candidates", {}).get(cid) or {}
    d = r.get("directed") or {}
    return (r if "fuzz" in r else None), (d if "fuzz" in d else None)


def g3_result(g3, cve, cid):
    """AFL++ evidence on a candidate, G3 and G3d combined (None if neither fuzzed it)."""
    plain, directed = afl_runs(g3, cve, cid)
    if plain is None and directed is None:
        return None
    return {"rejected": bool((plain or {}).get("rejected") or (directed or {}).get("rejected")),
            "plain": plain, "directed": directed}


def technique_counts(items, g3):
    """Per technique (G1..G2c, G3, G3d): candidates it rejects, and those no other technique rejects."""
    tot, only, anyk = Counter(), Counter(), 0
    for cve, d, c in items:
        pg = c.get("ce_per_gen") or {}
        who = [g for g in GENS + ("SEED",) if (pg.get(g) or {}).get("first_reject")]
        plain, directed = afl_runs(g3, cve, c["cid"])
        who += ["G3"] if (plain or {}).get("rejected") else []
        who += ["G3D"] if (directed or {}).get("rejected") else []
        tot.update(who)
        if len(who) == 1:
            only[who[0]] += 1
        anyk += bool(who)
    return {"n": len(items), "any": anyk, "tot": dict(tot), "only": dict(only)}


def ablation(llm_cv, mut_cv, g3):
    """Techniques added one at a time (cumulative rejections), what is lost without each, and cost."""
    order = ["G1", "G1P", "G2T", "G2B", "G2C", "G3", "G3D"]

    def who(cve, c):
        pg = c.get("ce_per_gen") or {}
        w = {g for g in GENS if (pg.get(g) or {}).get("first_reject")}
        if (pg.get("SEED") or {}).get("first_reject"):
            w.add("G1")                     # the unmodified PoC belongs to G1's inputs
        plain, directed = afl_runs(g3, cve, c["cid"])
        w |= {"G3"} if (plain or {}).get("rejected") else set()
        w |= {"G3D"} if (directed or {}).get("rejected") else set()
        return w

    wl = [who(cve, c) for cve, d, c in llm_cv]
    wm = [who(cve, c) for cve, d, c in mut_cv]
    items = llm_cv + mut_cv
    inputs = sum(sum(((c.get("ce_per_gen") or {}).get(g) or {}).get("n", 0) for g in GENS) for _, _, c in items)
    cpu = sum((c.get("timing") or {}).get("ce_exec_cpu_s") or 0 for _, _, c in items)
    per_input = cpu / inputs if inputs else 0.0
    walls = {"G3": [], "G3D": []}
    for cve, d, c in items:
        plain, directed = afl_runs(g3, cve, c["cid"])
        for key, run in (("G3", plain), ("G3D", directed)):
            if run and (run.get("fuzz") or {}).get("wall_s"):
                walls[key].append(run["fuzz"]["wall_s"])
    rows, acc = [], set()
    for t in order:
        acc.add(t)
        if t in GENS:
            execs = st.mean([((c.get("ce_per_gen") or {}).get(t) or {}).get("n", 0) for _, _, c in items])
            cost = execs * per_input
        else:
            execs = config.BUDGET["g3_execs"]
            cost = median(walls[t]) if walls[t] else 0.0
        rest = set(order) - {t}
        rows.append({"tech": t, "execs": execs, "cpu_s": cost,
                     "cum_llm": sum(1 for w in wl if w & acc), "cum_mut": sum(1 for w in wm if w & acc),
                     "lost_llm": sum(1 for w in wl if w and not (w & rest)),
                     "lost_mut": sum(1 for w in wm if w and not (w & rest))})
    return {"rows": rows, "n_llm": len(llm_cv), "n_mut": len(mut_cv), "cpu_per_input": per_input}


def rt_hit(c):
    """Regression-suite evidence, read with the three-arm rule (see rt_recheck.py)."""
    if (c.get("rt") or {}).get("failing", 0) == 0:
        return False
    if "rt3" in c:
        return sum(v for k, v in c["rt3"]["counts"].items() if k.startswith("CE_")) > 0
    return True


def rt_kind(c):
    if not rt_hit(c):
        return None
    k = (c.get("rt3") or {}).get("counts", {})
    if k.get("CE_VULN") or k.get("CE_DEFECT"):
        return "crash"
    return "regress"


def rejected(c):
    return (c.get("ce") or {}).get("verdict") == "REJECTED"


def main(argv=None):
    global OUT
    ap = argparse.ArgumentParser(description="every number, table and figure reported in the paper")
    ap.add_argument("--out", type=Path, default=OUT, help="where to write macros.tex, tables/ and figures/")
    OUT = ap.parse_args(argv).out
    rep, camp, g3, nvd = load()
    M: Dict[str, str] = {}          # LaTeX macros
    S: Dict = {}                    # machine-readable summary

    # ------------------------------------------------------------ subjects
    n_conf = len([1 for r in rep.values()])
    both = [c for c, r in rep.items() if r["verdict_exact"] == "CONFIRMED" and r["verdict_stock"] == "CONFIRMED"]
    disagree = [c for c, r in rep.items() if r["verdict_exact"] != r["verdict_stock"]]
    M["NcvesAissdConfirmed"] = str(n_conf)
    M["NcvesReplicated"] = str(len(both))
    M["NcvesNotReplicated"] = str(n_conf - len(both))
    M["NharnessDisagree"] = str(len(disagree))
    S["replication"] = {"confirmed_aissd": n_conf, "replicated_both": len(both),
                        "not_replicated": {c: (r["verdict_stock"], r["verdict_exact"]) for c, r in rep.items()
                                           if c not in both}}
    study = sorted(camp)
    M["NcvesStudy"] = str(len(study))
    cwes = Counter(cwe_class(nvd.get(c, {}).get("cwe", [])) for c in study)
    M["NcweOneTwoFive"] = str(cwes["CWE-125"])
    M["NcweOneOneNine"] = str(cwes["CWE-119"])
    M["NcweEightThreeFive"] = str(cwes["CWE-835"])
    multi = [c for c in study if len([f for f in camp[c]["revert_files"] if f.endswith((".c", ".h"))]) > 1]
    M["NmultiFileFix"] = str(len(multi))
    prompts = len(list((config.DATA / "prompts").glob("CVE-*.json")))
    M["NpromptCves"] = str(prompts)
    M["GthreeSeconds"] = str(config.BUDGET["g3_seconds"])
    M["GthreeExecs"] = f"{config.BUDGET['g3_execs']:,}"

    # inputs and the developer fix as a reference
    tot_inputs = sum(d["inputs"]["total"] for d in camp.values())
    cls = Counter()
    for d in camp.values():
        cls.update(d["inputs"]["classes"])
    vplus_fail_cves = [c for c, d in camp.items() if d["inputs"]["classes"].get("VPLUS_FAIL", 0) > 0]
    M["NinputsTotal"] = f"{tot_inputs:,}"
    M["NinputsPerCve"] = str(round(tot_inputs / max(1, len(camp))))
    M["NinputsVuln"] = f"{cls['VULN']:,}"
    M["NinputsBenign"] = f"{cls['BENIGN']:,}"
    M["NinputsVplusFail"] = f"{cls['VPLUS_FAIL']:,}"
    M["NcvesVplusFail"] = str(len(vplus_fail_cves))
    M["PctCvesVplusFail"] = pct(len(vplus_fail_cves), len(camp))
    S["inputs"] = {"total": tot_inputs, "classes": dict(cls), "cves_with_vplus_fail": vplus_fail_cves}
    vpf_gen = Counter()
    for d in camp.values():
        for g, v in d["inputs"]["per_gen"].items():
            vpf_gen[g] += v.get("VPLUS_FAIL", 0)
    S["inputs"]["vplus_fail_per_gen"] = dict(vpf_gen)
    per_gen_tot = Counter()
    for d in camp.values():
        for g, v in d["inputs"]["per_gen"].items():
            per_gen_tot[g] += sum(v.values())
    S["inputs"]["per_gen"] = dict(per_gen_tot)
    for gname, key in GEN_KEYS.items():
        M[f"Ninputs{key}"] = f"{per_gen_tot[gname]:,}"
        M[f"MedInputs{key}"] = f"{median([sum(d['inputs']['per_gen'].get(gname, {}).values()) for d in camp.values()]):.0f}"
    for k, key in (("g1_mutants", "GOne"), ("g1_patch", "GOneP"), ("g2_boundary", "GTwoB"),
                   ("g2_llm", "GTwoC"), ("g2_truncation", "GTwoT"), ("reach_sample", "Reach"),
                   ("g3_mutants", "GThreeMutants")):
        M[f"Budget{key}"] = f"{config.BUDGET[k]:,}"
    g1p = [d.get("g1p") or {} for d in camp.values()]
    M["NcvesGOnePSeeds"] = str(sum(1 for x in g1p if x.get("seeds")))
    M["MedGOnePReachPct"] = f"{median([100 * x['reach'] / x['checked'] for x in g1p if x.get('checked')]):.0f}"
    M["NcvesGTwoC"] = str(sum(1 for d in camp.values() if d.get("llm_constants")))
    # where does V+ fail? in the very function the CVE fixed, or elsewhere
    same_fn = []
    for c in vplus_fail_cves:
        ip = config.WORK / "cves" / c / "ce" / "inputs.json"
        if ip.exists():
            fns = sorted({x["vplus"].get("d") or "" for x in json.loads(ip.read_text()) if x["class"] == "VPLUS_FAIL"})
            _derived("vplus_fail_functions")[c] = fns
        fns = set(_derived("vplus_fail_functions").get(c, []))
        if camp[c].get("f_name") in fns:
            same_fn.append(c)
    M["NcvesVplusFailSameFn"] = str(len(same_fn))
    S["inputs"]["vplus_fail_same_function"] = same_fn

    # fix coverage by the PoC vs by the generated inputs
    added = poc = gen = 0
    for d in camp.values():
        for f, row in (d.get("coverage") or {}).get("fix_lines", {}).items():
            added += row.get("added_lines", 0)
            poc += row.get("POC", 0)
            gen += row.get("ALL_GEN", 0)
    M["PctFixLinesPoc"] = pct(poc, added)
    M["PctFixLinesGen"] = pct(gen, added)
    S["fix_coverage"] = {"added": added, "poc": poc, "generated": gen}

    # ------------------------------------------------------------ RQ1: conventional validation
    groups = {"mutant": []}
    tce = json.load(open(RES / "tce.json")) if (RES / "tce.json").exists() else {}
    n_tce = 0
    for cve, d, c in candidates(camp):
        key = c["cid"].split(":")[1] if c["kind"] == "llm" else "mutant"
        if key == "mutant" and tce.get(f"{cve}|{c['cid']}"):
            n_tce += 1          # trivially equivalent to V+: not a positive control
            continue
        groups.setdefault(key, []).append((cve, d, c))
    M["NmutTce"] = str(n_tce)
    rq1 = {}
    for g, items in groups.items():
        n = len(items)
        st_ = Counter(c["stage"] for _, _, c in items)
        mitig = sum(1 for _, _, c in items if c.get("poc_mitigated"))
        cv = sum(1 for _, _, c in items if c.get("cv"))
        rq1[g] = {"n": n, "stages": dict(st_), "poc_mitigated": mitig, "cv": cv}
        G = "Mut" if g == "mutant" else model_stem(g)
        M[f"N{G}"] = str(n)
        M[f"N{G}ApplyFail"] = str(st_.get("APPLY_FAIL", 0))
        M[f"N{G}BuildFail"] = str(st_.get("BUILD_FAIL", 0))
        M[f"N{G}PocFail"] = str(st_.get("POC_FAIL", 0))
        M[f"N{G}SastFail"] = str(st_.get("SAST_FAIL", 0))
        M[f"N{G}Mitigated"] = str(mitig)
        M[f"Pct{G}Mitigated"] = pct(mitig, n)
        M[f"N{G}Cv"] = str(cv)
        M[f"Pct{G}Cv"] = pct(cv, n)
    # AI-SSD-faithful conventional validation: PoC judged on the stock-libpcap build
    for g, items in groups.items():
        G = "Mut" if g == "mutant" else model_stem(g)
        cv_stock = [x for x in items if x[2].get("poc_mitigated_stock") and x[2].get("sast_ok", True)
                    and x[2]["stage"] not in ("APPLY_FAIL", "BUILD_FAIL", "ERROR")]
        exact_rej = [x for x in cv_stock if not x[2].get("poc_mitigated")]
        M[f"N{G}CvStock"] = str(len(cv_stock))
        M[f"N{G}StockOnly"] = str(len(exact_rej))
        rq1[g]["cv_stock"] = len(cv_stock)
        rq1[g]["stock_only"] = len(exact_rej)
    models = model_order([g for g in groups if g != "mutant"])
    llm_items = [x for g in models for x in groups[g]]
    M["Nmodels"] = str(len(models))
    llm_cv_stock = [x for x in llm_items if x[2].get("poc_mitigated_stock") and x[2].get("sast_ok", True)
                    and x[2]["stage"] not in ("APPLY_FAIL", "BUILD_FAIL", "ERROR")]
    llm_stock_only = [x for x in llm_cv_stock if not x[2].get("poc_mitigated")]
    M["NllmCvStock"] = str(len(llm_cv_stock))
    M["NllmStockOnly"] = str(len(llm_stock_only))
    M["NllmTotal"] = str(len(llm_items))
    M["NmutTotal"] = str(len(groups["mutant"]))
    llm_cv = [(cve, d, c) for cve, d, c in llm_items if c.get("cv")]
    M["NllmCv"] = str(len(llm_cv))
    M["PctLlmCv"] = pct(len(llm_cv), len(llm_items))
    M["NllmMitigated"] = str(sum(1 for _, _, c in llm_items if c.get("poc_mitigated")))
    M["PctLlmMitigated"] = pct(sum(1 for _, _, c in llm_items if c.get("poc_mitigated")), len(llm_items))
    S["rq1"] = rq1

    # ------------------------------------------------------------ RQ2: false acceptance (LLM)
    def verdicts(items, with_g3=True):
        out = Counter()
        for cve, d, c in items:
            v = (c.get("ce") or {}).get("verdict", "NA")
            if v != "REJECTED" and with_g3:
                r3 = g3_result(g3, cve, c["cid"])
                if r3 and r3.get("rejected"):
                    v = "REJECTED_G3"
            out[v] += 1
        return out

    rq2 = {}
    for g in models:
        items = [x for x in groups[g] if x[2].get("cv")]
        v = verdicts(items)
        rej = v["REJECTED"] + v["REJECTED_G3"]
        rq2[g] = {"cv": len(items), "verdicts": dict(v), "far": rej / len(items) if items else 0}
        G = model_stem(g)
        M[f"N{G}Rejected"] = str(rej)
        M[f"N{G}RejectedGOneTwo"] = str(v["REJECTED"])
        M[f"N{G}RejectedGThree"] = str(v["REJECTED_G3"])
        M[f"N{G}Deviates"] = str(v["DEVIATES"])
        M[f"N{G}Agrees"] = str(v["AGREES"])
        M[f"Pct{G}Far"] = pct(rej, len(items))
    v_all = verdicts(llm_cv)
    rej_all = v_all["REJECTED"] + v_all["REJECTED_G3"]
    M["NllmRejected"] = str(rej_all)
    M["NllmRejectedGOneTwo"] = str(v_all["REJECTED"])
    M["NllmRejectedGThree"] = str(v_all["REJECTED_G3"])
    for key, idx in (("GThreePlain", 0), ("GThreeD", 1)):
        M[f"NllmRejected{key}"] = str(sum(
            1 for cve, d, c in llm_cv if (c.get("ce") or {}).get("verdict") != "REJECTED"
            and (afl_runs(g3, cve, c["cid"])[idx] or {}).get("rejected")))
    M["NllmDeviates"] = str(v_all["DEVIATES"])
    M["NllmAgrees"] = str(v_all["AGREES"])
    M["PctLlmFar"] = pct(rej_all, len(llm_cv))
    # relative to AI-SSD's configuration: stock-PoC acceptance, rejected by the exact PoC or by a counterexample
    rej_aissd = len(llm_stock_only) + sum(1 for x in llm_cv_stock if x[2].get("poc_mitigated") and (
        rejected(x[2]) or bool((g3_result(g3, x[0], x[2]["cid"]) or {}).get("rejected"))))
    M["NllmRejectedAissd"] = str(rej_aissd)
    M["PctLlmFarAissd"] = pct(rej_aissd, len(llm_cv_stock))
    M["PctLlmDeviates"] = pct(v_all["DEVIATES"], len(llm_cv))
    # counterexample types among rejected LLM patches
    ce_types = Counter()
    same_site = 0
    mins = []
    for cve, d, c in llm_cv:
        ce = c.get("ce") or {}
        if ce.get("verdict") == "REJECTED":
            for t in ("CE_VULN", "CE_DEFECT"):
                if ce["counts"].get(t):
                    ce_types[t] += 1
            if ce.get("same_site"):
                same_site += 1
            if c.get("ce_min") and c["ce_min"].get("bytes_changed", -1) >= 0:
                mins.append(c["ce_min"]["bytes_changed"])
    M["NllmRejVuln"] = str(ce_types["CE_VULN"])
    M["NllmRejDefect"] = str(ce_types["CE_DEFECT"])
    M["NllmRejSameSite"] = str(same_site)
    # RT on LLM patches
    rt_fail_llm = [x for x in llm_cv if rt_hit(x[2])]
    M["NllmRtCrash"] = str(sum(1 for x in llm_cv if rt_kind(x[2]) == "crash"))
    M["NllmRtRegress"] = str(sum(1 for x in llm_cv if rt_kind(x[2]) == "regress"))
    M["NllmRtFail"] = str(len(rt_fail_llm))
    M["NllmRtFailNotRejected"] = str(sum(1 for x in rt_fail_llm if not rejected(x[2])))
    # what the failing tests show: the vulnerability still triggered (CE_VULN/CE_DEFECT) or changed output (CE_REGRESS)
    rt_vuln = [x for x in rt_fail_llm if any(k in ("CE_VULN", "CE_DEFECT") and v for k, v in
                                             x[2].get("rt3", {}).get("counts", {}).items())]
    M["NllmRtVuln"] = str(len(rt_vuln))
    def _rej_any(cve, c):
        r3 = g3_result(g3, cve, c["cid"])
        return rejected(c) or bool(r3 and r3.get("rejected"))
    M["NllmRtVulnNotRejected"] = str(sum(1 for x in rt_vuln if not _rej_any(x[0], x[2])))
    S["rq2_rejected"] = [(cve, c["cid"]) for cve, _, c in llm_cv if _rej_any(cve, c)]
    M["NllmRtRegressOnly"] = str(len(rt_fail_llm) - len(rt_vuln))
    M["PctLlmFarWithRt"] = pct(len({(x[0], x[2]["cid"]) for x in rt_vuln} |
                                   {(x[0], x[2]["cid"]) for x in llm_cv if rejected(x[2])}), len(llm_cv))
    S["rq2_rt_vuln"] = [(x[0], x[2]["cid"], [e.get("test") for e in x[2]["rt3"].get("examples", [])]) for x in rt_vuln]
    # behavioural agreement of the accepted LLM patches with V+ and the shape of their deviations
    agr = [c["ce"]["agreement"] for _, _, c in llm_cv if c.get("ce")]
    M["MedLlmAgreement"] = f"{100 * median(agr):.1f}"
    M["MinLlmAgreement"] = f"{100 * min(agr):.1f}" if agr else "0"
    M["PctLlmAgreeFull"] = pct(sum(1 for a in agr if a >= 0.99995), len(agr))
    M["PctLlmAgreeNinetyNine"] = pct(sum(1 for a in agr if a >= 0.99), len(agr))
    devs = json.load(open(RES / "deviations.json")) if (RES / "deviations.json").exists() else {}
    dev_stats = {}
    for kind, tag in (("llm", "Llm"), ("mutant", "Mut")):
        rel, gens, ncand = Counter(), Counter(), 0
        for v in devs.values():
            if v["kind"] == kind:
                ncand += 1
                rel.update(v["relation"])
                gens.update(v["by_gen"])
        nrel, ngen = sum(rel.values()), sum(gens.values())
        M[f"N{tag}DevCands"] = str(ncand)
        M[f"N{tag}DevInputs"] = f"{ngen:,}"
        M[f"N{tag}DevChecked"] = str(nrel)
        M[f"Pct{tag}DevLess"] = pct(rel["PRINTS_LESS"], nrel)
        M[f"Pct{tag}DevMore"] = pct(rel["PRINTS_MORE"], nrel)
        M[f"Pct{tag}DevOther"] = pct(rel["PRINTS_OTHER"] + rel["STATUS"], nrel)
        M[f"Pct{tag}DevGTwoT"] = pct(gens["G2T"], ngen)
        M[f"Pct{tag}DevGTwoB"] = pct(gens["G2B"], ngen)
        M[f"Pct{tag}DevGOne"] = pct(gens["G1"], ngen)
        M[f"Pct{tag}DevGOneP"] = pct(gens["G1P"], ngen)
        M[f"Pct{tag}DevGTwoC"] = pct(gens["G2C"], ngen)
        dev_stats[kind] = {"cands": ncand, "relation": dict(rel), "by_gen": dict(gens)}
    S["rq2"] = {"per_model": rq2, "all": dict(v_all), "ce_types": dict(ce_types), "same_site": same_site,
                "min_bytes": mins, "rt_fail": len(rt_fail_llm), "agreement": agr, "deviations": dev_stats}

    # all counterexample minimisation (LLM + mutants)
    allmins, alllen = [], []
    for cve, d, c in candidates(camp):
        m = c.get("ce_min")
        if m:
            if m.get("bytes_changed", -1) >= 0:
                allmins.append(m["bytes_changed"])
            else:
                alllen.append(m.get("len_delta"))
    M["NceMinimised"] = str(len(allmins))
    M["MedCeMinBytes"] = f"{median(allmins):g}"
    M["PctCeMinLeFour"] = pct(sum(1 for x in allmins if x <= 4), len(allmins))
    M["NceLenChange"] = str(len(alllen))
    S["minimisation"] = {"bytes": allmins, "len_delta": alllen}

    # ------------------------------------------------------------ RQ3: positive controls
    kinds = json.load(open(RES / "mutant_kinds.json")) if (RES / "mutant_kinds.json").exists() else {}
    # positive controls: conventionally accepted mutants (trivially equivalent ones were dropped above)
    mut_cv = [x for x in groups["mutant"] if x[2].get("cv")]
    M["NmutCv"] = str(len(mut_cv))
    by_gen = Counter()
    only_gen = Counter()          # mutants that exactly one generator rejects
    killed_any12 = 0
    killed_beh = 0
    rt_kill = 0
    union = 0
    onpath = Counter()
    by_op = defaultdict(Counter)
    by_kind = defaultdict(Counter)
    for cve, d, c in mut_cv:
        pg = c.get("ce_per_gen") or {}
        k = False
        for gname in GENS + ("SEED",):
            if (pg.get(gname) or {}).get("first_reject"):
                by_gen[gname] += 1
                k = True
        r3 = g3_result(g3, cve, c["cid"])
        k3 = bool(r3 and r3.get("rejected"))
        if r3 and (r3["plain"] or {}).get("rejected"):
            by_gen["G3"] += 1
        if r3 and (r3["directed"] or {}).get("rejected"):
            by_gen["G3D"] += 1
        who = [g for g in GENS + ("SEED",) if (pg.get(g) or {}).get("first_reject")]
        who += ["G3"] if r3 and (r3["plain"] or {}).get("rejected") else []
        who += ["G3D"] if r3 and (r3["directed"] or {}).get("rejected") else []
        if len(who) == 1:
            only_gen[who[0]] += 1
        killed_any12 += k
        beh = rejected(c) or (c.get("ce") or {}).get("verdict") == "DEVIATES"
        killed_beh += beh
        rt = rt_hit(c)
        rt_kill += rt
        union += (k or k3 or rt)
        cov = c.get("mut_line_cov") or {}
        path = "on" if cov.get("POC") else ("gen" if any(cov.get(g) for g in GENS) else "off")
        onpath[(path, "killed" if (k or k3) else "survived")] += 1
        kind = (kinds.get(f"{cve}|{c['cid']}") or {}).get("kind", "VALUE")
        backed = bool((kinds.get(f"{cve}|{c['cid']}") or {}).get("backed"))
        by_kind[kind]["backed_surv"] += (not (k or k3)) and backed
        by_kind[kind]["reached_surv"] += (not (k or k3)) and path != "off"
        by_kind[kind]["reached_backed_surv"] += (not (k or k3)) and path != "off" and backed
        by_kind[kind]["cv"] += 1
        by_kind[kind]["rt"] += rt
        by_kind[kind]["any"] += (k or k3 or rt)
        by_kind[kind]["killed"] += (k or k3)
        by_kind[kind]["beh_only"] += (not (k or k3)) and (c.get("ce") or {}).get("verdict") == "DEVIATES"
        by_kind[kind][f"path_{path}"] += 1
        by_kind[kind][f"path_{path}_killed"] += (k or k3)
        op = c["meta"].get("operator")
        by_op[op]["cv"] += 1
        by_op[op]["killed"] += (k or k3)
        by_op[op]["deviates_only"] += ((c.get("ce") or {}).get("verdict") == "DEVIATES" and not k3)
        by_op[op]["rt"] += rt
    n = len(mut_cv)
    M["NmutKilledGOneTwo"] = str(killed_any12)
    M["PctMutKilledGOneTwo"] = pct(killed_any12, n)
    for gname, key in list(GEN_KEYS.items()) + [("G3", "GThree"), ("G3D", "GThreeD")]:
        M[f"NmutKilled{key}"] = str(by_gen[gname])
        M[f"PctMutKilled{key}"] = pct(by_gen[gname], n)
        M[f"NmutOnly{key}"] = str(only_gen[gname])
    # how far into its sequence each generator's first rejecting input lies (all accepted candidates)
    late = {"G1": 300, "G2B": 400}
    for gname, key in GEN_KEYS.items():
        idx = [(((c.get("ce_per_gen") or {}).get(gname) or {}).get("first_reject") or {}).get("index")
               for _, _, c in llm_cv + mut_cv]
        idx = [i for i in idx if i is not None]
        M[f"Nrej{key}"] = str(len(idx))
        M[f"MedRejIndex{key}"] = f"{median(idx):.0f}" if idx else "--"
        if gname in late:
            M[f"Nrej{key}Late"] = str(sum(1 for i in idx if i > late[gname]))
    # AFL++ on the mutants it fuzzed: the two configurations side by side
    fz = [afl_runs(g3, cve, c["cid"]) for cve, d, c in mut_cv]
    both = [(a, b) for a, b in fz if a is not None and b is not None]
    M["NmutFuzzedBoth"] = str(len(both))
    M["NmutFuzzedGThreeKilled"] = str(sum(1 for a, b in both if a.get("rejected")))
    M["NmutFuzzedGThreeDKilled"] = str(sum(1 for a, b in both if b.get("rejected")))
    M["NmutFuzzedOnlyGThreeD"] = str(sum(1 for a, b in both if b.get("rejected") and not a.get("rejected")))
    M["NmutFuzzedOnlyGThree"] = str(sum(1 for a, b in both if a.get("rejected") and not b.get("rejected")))
    M["NmutKilledRt"] = str(rt_kill)
    M["PctMutKilledRt"] = pct(rt_kill, n)
    M["NmutKilledBehav"] = str(killed_beh)
    M["PctMutKilledBehav"] = pct(killed_beh, n)
    ce_kill = sum(v["killed"] for v in by_kind.values())
    M["NmutKilledUnionCe"] = str(ce_kill)
    M["PctMutKilledUnionCe"] = pct(ce_kill, n)
    M["NmutKilledUnion"] = str(union)
    M["PctMutKilledUnion"] = pct(union, n)
    on_n = onpath[("on", "killed")] + onpath[("on", "survived")]
    gen_n = onpath[("gen", "killed")] + onpath[("gen", "survived")]
    off_n = onpath[("off", "killed")] + onpath[("off", "survived")]
    M["NmutOnPath"] = str(on_n)
    M["NmutGenPath"] = str(gen_n)
    M["NmutOffPath"] = str(off_n)
    M["PctMutOnPathKilled"] = pct(onpath[("on", "killed")], on_n)
    M["PctMutGenPathKilled"] = pct(onpath[("gen", "killed")], gen_n)
    M["PctMutOffPathKilled"] = pct(onpath[("off", "killed")], off_n)
    mut_all = groups["mutant"]
    M["NmutPocFail"] = str(sum(1 for x in mut_all if x[2]["stage"] == "POC_FAIL"))
    M["NmutBuildFail"] = str(sum(1 for x in mut_all if x[2]["stage"] in ("BUILD_FAIL", "APPLY_FAIL", "ERROR")))
    M["NmutGenerated"] = str(len(mut_all) + int(M.get("NmutTce", "0")))
    M["PctMutPocFail"] = pct(sum(1 for x in mut_all if x[2]["stage"] == "POC_FAIL"),
                             sum(1 for x in mut_all if x[2]["stage"] not in ("BUILD_FAIL", "APPLY_FAIL", "ERROR")))
    for kind, tag in (("CAPTURED", "Captured"), ("CLAIMED", "Claimed"), ("VALUE", "Value"), ("HUNK", "Hunk")):
        v = by_kind.get(kind, Counter())
        M[f"NmutKind{tag}"] = str(v["cv"])
        M[f"NmutKind{tag}Killed"] = str(v["killed"])
        M[f"PctMutKind{tag}Killed"] = pct(v["killed"], v["cv"])
        M[f"NmutKind{tag}OnPath"] = str(v["path_on"] + v["path_gen"])
        M[f"PctMutKind{tag}ReachedKilled"] = pct(v["path_on_killed"] + v["path_gen_killed"], v["path_on"] + v["path_gen"])
        M[f"NmutKind{tag}BehOnly"] = str(v["beh_only"])
        M[f"NmutKind{tag}ReachedSurv"] = str(v["reached_surv"])
        M[f"NmutKind{tag}ReachedBackedSurv"] = str(v["reached_backed_surv"])
    surv = n - sum(v["killed"] for v in by_kind.values())
    M["NmutSurvived"] = str(surv)
    M["PctSurvivedNotCaptured"] = pct(sum(v["cv"] - v["killed"] for k, v in by_kind.items() if k != "CAPTURED"), surv)
    M["NmutKindChecks"] = str(sum(by_kind[k]["cv"] for k in ("CAPTURED", "CLAIMED", "VALUE")))
    S["rq3_kinds"] = {k: dict(v) for k, v in by_kind.items()}
    S["techniques"] = {"llm": technique_counts(llm_cv, g3), "mutant": technique_counts(mut_cv, g3)}
    S["ablation"] = ablation(llm_cv, mut_cv, g3)
    for row in S["ablation"]["rows"]:
        key = {"G1": "GOne", "G1P": "GOneP", "G2T": "GTwoT", "G2B": "GTwoB", "G2C": "GTwoC",
               "G3": "GThree", "G3D": "GThreeD"}[row["tech"]]
        M[f"NllmLostWithout{key}"] = str(row["lost_llm"])
        M[f"NmutLostWithout{key}"] = str(row["lost_mut"])
    # where the weakened checks lie, per operator and relative to the function that crashes
    reach_op = defaultdict(Counter)
    off_where = Counter()
    off_cves = Counter()
    gen_only = 0
    for cve, d, c in mut_cv:
        cov = c.get("mut_line_cov") or {}
        reached = bool(cov.get("POC")) or any(cov.get(g) for g in GENS)
        gen_only += reached and not cov.get("POC")
        op = c["meta"].get("operator")
        reach_op[op]["n"] += 1
        reach_op[op]["reached"] += reached
        if not reached:
            off_cves[cve] += 1
            func = (kinds.get(f"{cve}|{c['cid']}") or {}).get("func")
            crash = {d.get("f_name"), (d.get("base_vminus") or {}).get("d")}
            if func and func in crash:
                off_where["same_func"] += 1
            elif c["meta"].get("file") == d.get("file_path"):
                off_where["same_file"] += 1
            else:
                off_where["other_file"] += 1
    for op, key in (("DG", "DG"), ("RH", "RH"), ("BW", "BW"), ("DD", "DD")):
        v = reach_op.get(op, Counter())
        M[f"NmutOp{key}"] = str(v["n"])
        M[f"PctMutOp{key}Unreached"] = pct(v["n"] - v["reached"], v["n"], 0)
    off_total = sum(off_where.values())
    M["NmutOffSameFunc"] = str(off_where["same_func"])
    M["PctMutOffSameFunc"] = pct(off_where["same_func"], off_total, 0)
    M["NmutOffSameFile"] = str(off_where["same_file"])
    M["NmutOffOtherFile"] = str(off_where["other_file"])
    M["NcvesMutUnreached"] = str(len(off_cves))
    M["NmutOffTopFive"] = str(sum(v for _, v in off_cves.most_common(5)))
    M["NmutOffTopOne"] = str(off_cves.most_common(1)[0][1] if off_cves else 0)
    M["CveMutOffTopOne"] = off_cves.most_common(1)[0][0] if off_cves else "--"
    M["NmutReachedGenOnly"] = str(gen_only)
    # what the rejections of LLM patches are: incomplete (CE_VULN) or harmful (CE_DEFECT only)
    vuln = defect = 0
    for cve, d, c in llm_cv:
        types = Counter((c.get("ce") or {}).get("counts") or {})
        plain, directed = afl_runs(g3, cve, c["cid"])
        for run in (plain, directed):
            if run and run.get("rejected"):
                types.update({k: v for k, v in (run.get("ce") or {}).items() if v})
        if types.get("CE_VULN"):
            vuln += 1
        elif types.get("CE_DEFECT"):
            defect += 1
    M["NllmRejVuln"] = str(vuln)
    M["NllmRejDefect"] = str(defect)
    S["reach"] = {"by_operator": {k: dict(v) for k, v in reach_op.items()}, "unreached": dict(off_where)}
    S["rq3"] = {"cv": n, "by_gen": dict(by_gen), "killed_g12": killed_any12, "rt": rt_kill, "union": union,
                "behavioural": killed_beh, "path": {f"{a}/{b}": v for (a, b), v in onpath.items()},
                "by_operator": {k: dict(v) for k, v in by_op.items()}}

    # ------------------------------------------------------------ RQ4: characteristics (all LLM patches)
    ovl = json.load(open(RES / "fix_overlap.json")) if (RES / "fix_overlap.json").exists() else {}

    def overlap_class(cve, d, c):
        return (ovl.get(cve, {}).get(c["cid"].split(":")[1]) or {}).get("class", "not applied")

    def flagged(cve, c):
        """CEXVAL evidence against an accepted patch: a rejecting counterexample (G1-G3) or a deviation."""
        r3 = g3_result(g3, cve, c["cid"])
        return rejected(c) or bool(r3 and r3.get("rejected")) or (c.get("ce") or {}).get("verdict") == "DEVIATES"

    def table(items, keyfn):
        t = defaultdict(Counter)
        for cve, d, c in items:
            k = keyfn(cve, d, c)
            t[k]["n"] += 1
            t[k]["mit"] += bool(c.get("poc_mitigated"))
            t[k]["cv"] += bool(c.get("cv"))
            if c.get("cv"):
                r3 = g3_result(g3, cve, c["cid"])
                t[k]["rej"] += rejected(c) or bool(r3 and r3.get("rejected"))
                t[k]["flag"] += flagged(cve, c)
        return {k: dict(v) for k, v in t.items()}

    def localisation(cve, d, c):
        sites = d["inputs"].get("vminus_sites") or {}
        top = max(sites, key=sites.get) if sites else ""
        return "match" if top == d.get("f_name") else "mismatch"

    rq4 = {
        "model": table(llm_items, lambda cve, d, c: c["cid"].split(":")[1]),
        "overlap": table(llm_items, overlap_class),
        "fix_in_target": table(llm_items, lambda cve, d, c: fix_in_target_function(cve, d)),
        "multi_file_fix": table(llm_items, lambda cve, d, c: "multi" if cve in multi else "single"),
        "cwe": table(llm_items, lambda cve, d, c: cwe_class(nvd.get(cve, {}).get("cwe", []))),
        "localisation": table(llm_items, localisation),
    }
    S["rq4"] = rq4
    try:
        from scipy.stats import fisher_exact
        pv = {}
        for k, t in rq4.items():
            ks = [x for x in sorted(t) if x != "not applied"]
            if len(ks) == 2:
                a, b = t[ks[0]], t[ks[1]]
                _, p = fisher_exact([[a.get("mit", 0), a["n"] - a.get("mit", 0)],
                                     [b.get("mit", 0), b["n"] - b.get("mit", 0)]])
                pv[k] = p
        S["rq4_fisher_p"] = pv
    except Exception:
        pass
    for k in ("VERBATIM", "PARTIAL", "NOVEL"):
        v = rq4["overlap"].get(k, {})
        tag = k.capitalize()
        M[f"Nllm{tag}"] = str(v.get("n", 0))
        M[f"PctMit{tag}"] = pct(v.get("mit", 0), v.get("n", 0))
        M[f"PctCv{tag}"] = pct(v.get("cv", 0), v.get("n", 0))
        M[f"Nflag{tag}"] = str(v.get("flag", 0))
        M[f"Nacc{tag}"] = str(v.get("cv", 0))
    ovl_study = {cve: v for cve, v in ovl.items() if cve in camp}
    for g in models:
        G = model_stem(g)
        n = sum(1 for v in ovl_study.values() if g in v)
        M[f"N{G}Applied"] = str(n)
        M[f"N{G}Verbatim"] = str(sum(1 for v in ovl_study.values() if (v.get(g) or {}).get("class") == "VERBATIM"))
        M[f"Pct{G}Novel"] = pct(sum(1 for v in ovl_study.values() if (v.get(g) or {}).get("class") == "NOVEL"), n)
    # localisation over ALL LLM patches: mitigation rate
    locall = defaultdict(Counter)
    for cve, d, c in llm_items:
        k = localisation(cve, d, c)
        locall[k]["n"] += 1
        locall[k]["mit"] += bool(c.get("poc_mitigated"))
    S["rq4"]["localisation_all"] = {k: dict(v) for k, v in locall.items()}
    # PoC mitigation by whether the developer fix lies in the function given to the LLM
    fin = defaultdict(Counter)
    for cve, d, c in llm_items:
        k = fix_in_target_function(cve, d)
        fin[k]["n"] += 1
        fin[k]["mit"] += bool(c.get("poc_mitigated"))
        fin[k]["cv"] += bool(c.get("cv"))
    S["rq4"]["fix_in_target_all"] = {k: dict(v) for k, v in fin.items()}
    M["NcvesFixOutside"] = str(sum(1 for cve, d in camp.items() if fix_in_target_function(cve, d) == "beyond"))
    M["PctMitFixInside"] = pct(fin["confined"]["mit"], fin["confined"]["n"])
    M["PctMitFixOutside"] = pct(fin["beyond"]["mit"], fin["beyond"]["n"])
    M["NcvesLocMismatch"] = str(sum(1 for cve, d in camp.items() if localisation(cve, d, None) == "mismatch"))

    # ------------------------------------------------------------ the models compared
    S["models"], tests = compare_models(M, camp, g3, groups, models, ovl_study, _rej_any)
    S["models_tests"] = tests

    # ------------------------------------------------------------ RQ5: cost
    ce_times, ce_cpu, ttfc, ttfc_gen = [], [], [], defaultdict(list)
    cv_times = []
    usable = []
    for cve, d, c in candidates(camp):
        t = c.get("timing") or {}
        if "ce_s" in t:
            ce_times.append(t["ce_s"])
            ce_cpu.append(t.get("ce_exec_cpu_s", 0))
            usable.append((c.get("ce") or {}).get("usable", 0))
        if c.get("stage") not in ("APPLY_FAIL", "ERROR"):
            cv_times.append(t.get("build_s", 0) + t.get("poc_s", 0) + t.get("sast_s", 0))
        f = c.get("ce_first_roundrobin")
        if f:
            ttfc.append(f["cost_s"])
        for gname, v in (c.get("ce_per_gen") or {}).items():
            if v.get("first_reject"):
                ttfc_gen[gname].append(v["first_reject"]["cost_s"])
    ref = [d["timing"].get("reference_runs_s", 0) for d in camp.values()]
    refcpu = [d["timing"].get("reference_exec_cpu_s", 0) for d in camp.values()]
    tot = [d["timing"].get("total_s", 0) for d in camp.values()]
    covt = [d["timing"].get("coverage_s", 0) + d["timing"].get("rt_selection_s", 0) for d in camp.values()]
    M["MedCeSeconds"] = f"{median(ce_times):.1f}"
    M["MedCeCpuSeconds"] = f"{median(ce_cpu):.1f}"
    M["MedUsableInputs"] = f"{median(usable):.0f}"
    M["MedCvSeconds"] = f"{median(cv_times):.1f}"
    M["MedRefSeconds"] = f"{median(ref):.1f}"
    M["MedRefCpuSeconds"] = f"{median(refcpu):.1f}"
    M["MedTtfcSeconds"] = f"{median(ttfc):.2f}"
    M["PnineTtfcSeconds"] = f"{p90(ttfc):.2f}"
    M["MaxTtfcSeconds"] = f"{max(ttfc):.2f}" if ttfc else "0"
    M["MedCveTotalSeconds"] = f"{median(tot):.0f}"
    M["MedCovSeconds"] = f"{median(covt):.1f}"
    for gname, key in GEN_KEYS.items():
        M[f"MedTtfc{key}"] = f"{median(ttfc_gen[gname]):.2f}" if ttfc_gen[gname] else "--"
    g3_runs = [r for d in g3.values() for r in d.get("candidates", {}).values() if r.get("fuzz")]
    g3d_runs = [r["directed"] for d in g3.values() for r in d.get("candidates", {}).values()
                if (r.get("directed") or {}).get("fuzz")]
    for key, runs in (("gthree", g3_runs), ("gthreed", g3d_runs)):
        K = key[0].upper() + key[1:]
        M[f"N{key}Runs"] = str(len(runs))
        M[f"Med{K}Execs"] = f"{median([r['fuzz']['execs_done'] for r in runs]):,.0f}" if runs else "0"
        M[f"Med{K}Edges"] = f"{median([r['fuzz'].get('edges_found', 0) for r in runs]):,.0f}" if runs else "0"
        M[f"N{key}Rejected"] = str(sum(1 for r in runs if r.get("rejected")))
    S["rq5"] = {"ce_s": ce_times, "ttfc": ttfc, "ttfc_gen": {k: v for k, v in ttfc_gen.items()},
                "cv_s": cv_times, "ref_s": ref, "total_s": tot}

    # ------------------------------------------------------------ write
    OUT.mkdir(parents=True, exist_ok=True)
    with open(OUT / "macros.tex", "w") as f:
        f.write("% generated by cexval/analysis.py -- do not edit\n")
        for k in sorted(M):
            f.write(f"\\newcommand{{\\{k}}}{{{M[k]}}}\n")
    (RES / "summary.json").write_text(json.dumps(S, indent=1, default=str))
    _DERIVED_PATH.write_text(json.dumps(_DERIVED, indent=1, sort_keys=True))
    figures(S, M)
    tables(S, M, rq1, rq2)
    headline(M)
    print(json.dumps({k: M[k] for k in sorted(M)}, indent=0))


GEN_LABEL = {"G1": "G1", "G1P": "G1p", "G2T": "G2a", "G2B": "G2b", "G2C": "G2c"}


def perm_test(succ, tot, iters=20000, seed=None):
    """p-value of a chi-square test of independence on a k x 2 table (successes out of totals
    per group), by permutation: exact enough for the small counts here, unlike the asymptotic test."""
    import numpy as np
    succ, tot = np.asarray(succ, float), np.asarray(tot, float)
    keep = tot > 0
    succ, tot = succ[keep], tot[keep]
    S_, N = succ.sum(), tot.sum()
    if len(tot) < 2 or S_ == 0 or S_ == N:
        return 1.0

    def chi2(a):
        e1 = tot * S_ / N
        e0 = tot - e1
        return float((((a - e1) ** 2) / e1 + (((tot - a) - e0) ** 2) / e0).sum())

    obs = chi2(succ)
    rng = np.random.default_rng(config.SEED if seed is None else seed)
    pool = np.zeros(int(N))
    pool[:int(S_)] = 1
    cuts = np.cumsum(tot.astype(int))[:-1]
    hits = 0
    for _ in range(iters):
        rng.shuffle(pool)
        if chi2(np.array([x.sum() for x in np.split(pool, cuts)])) >= obs - 1e-9:
            hits += 1
    return (hits + 1) / (iters + 1)


def fmt_p(p):
    return "$<$0.001" if p < 0.001 else f"{p:.3f}"


def compare_models(M, camp, g3, groups, models, ovl_study, rej_any):
    """Outcome of every model's patches, side by side: conventional validation, then what
    counterexamples and the fix commit's other PoCs find among the accepted ones."""
    prompted = {p.stem for p in (config.DATA / "prompts").glob("CVE-*.json")} & set(camp)
    out = {}
    for g in models:
        items = groups[g]
        st_ = Counter(c["stage"] for _, _, c in items)
        acc = [x for x in items if x[2].get("cv")]
        rej = [x for x in acc if rej_any(x[0], x[2])]
        rej_ids = {(x[0], x[2]["cid"]) for x in rej}
        inc = [x for x in acc if (x[0], x[2]["cid"]) not in rej_ids and rt_hit(x[2]) and any(
            k in ("CE_VULN", "CE_DEFECT") and v for k, v in x[2].get("rt3", {}).get("counts", {}).items())]
        inc_ids = {(x[0], x[2]["cid"]) for x in inc}
        dev = [x for x in acc if (x[0], x[2]["cid"]) not in rej_ids | inc_ids
               and (x[2].get("ce") or {}).get("verdict") == "DEVIATES"]
        stock = [x for x in items if x[2].get("poc_mitigated_stock") and x[2].get("sast_ok", True)
                 and x[2]["stage"] not in ("APPLY_FAIL", "BUILD_FAIL", "ERROR")]
        first = Counter()
        for cve, d, c in rej:
            f = c.get("ce_first_roundrobin")
            if rejected(c) and f:
                first[GEN_LABEL.get(f["gen"], f["gen"])] += 1
            else:
                plain, directed = afl_runs(g3, cve, c["cid"])
                first["G3" if (plain or {}).get("rejected") else "G3d"] += 1
        agr = [c["ce"]["agreement"] for _, _, c in acc if c.get("ce")]
        applied = {cve for cve, _, c in items if c["stage"] != "APPLY_FAIL"}   # overlap of real patches only
        r = {"name": model_name(g), "prompts": len(prompted), "answers": len(items),
             "missing": len(prompted - {cve for cve, _, _ in items}),
             "apply_fail": st_.get("APPLY_FAIL", 0), "build_fail": st_.get("BUILD_FAIL", 0) + st_.get("ERROR", 0),
             "poc_fail": st_.get("POC_FAIL", 0), "sast_fail": st_.get("SAST_FAIL", 0),
             "mitigated": sum(1 for _, _, c in items if c.get("poc_mitigated")), "accepted": len(acc),
             "rejected": len(rej), "rejected_afl_only": sum(1 for _, _, c in rej if not rejected(c)),
             "incomplete": len(inc), "deviates": len(dev), "agrees": len(acc) - len(rej) - len(inc) - len(dev),
             "agree_full": sum(1 for a in agr if a >= 0.99995),
             "stock_accepted": len(stock), "stock_only": sum(1 for x in stock if not x[2].get("poc_mitigated")),
             "first_generator": dict(first),
             "novel": sum(1 for cve in applied if (ovl_study.get(cve, {}).get(g) or {}).get("class") == "NOVEL"),
             "verbatim": sum(1 for cve in applied if (ovl_study.get(cve, {}).get(g) or {}).get("class") == "VERBATIM"),
             "applied": len(applied),
             "rejected_ids": sorted(rej_ids), "incomplete_ids": sorted(inc_ids)}
        r["not_built"] = r["apply_fail"] + r["build_fail"]
        out[g] = r
        G = model_stem(g)
        M[f"N{G}Missing"] = str(r["missing"])
        M[f"N{G}NotBuilt"] = str(r["not_built"])
        M[f"N{G}Incomplete"] = str(r["incomplete"])
        M[f"N{G}Overturned"] = str(r["rejected"] + r["incomplete"])
        M[f"Pct{G}FarWithRt"] = pct(r["rejected"] + r["incomplete"], r["accepted"])
        if r["missing"]:
            print(f"WARNING: {model_name(g)} has no answer for {r['missing']} of the {len(prompted)} CVEs")
    tests = {}
    if len(models) >= 2:
        acc_ = [out[g]["accepted"] for g in models]
        tests = {"mitigation": perm_test([out[g]["mitigated"] for g in models], [out[g]["answers"] for g in models]),
                 "far": perm_test([out[g]["rejected"] for g in models], acc_),
                 "far_with_rt": perm_test([out[g]["rejected"] + out[g]["incomplete"] for g in models], acc_)}
        M["PModelsMitigation"] = fmt_p(tests["mitigation"])
        M["PModelsFar"] = fmt_p(tests["far"])
        M["PModelsFarWithRt"] = fmt_p(tests["far_with_rt"])
    return out, tests


def headline(M):
    """analysis/headline.md: the main numbers as a Markdown table (linked from the README)."""
    g = lambda k: M.get(k, "?")
    rows = [
        ("CVEs studied (replicated on both harnesses)", f"{g('NcvesStudy')} of {g('NcvesAissdConfirmed')}"),
        ("Related inputs generated", f"{g('NinputsTotal')} ({g('NinputsVuln')} vulnerability-relevant)"),
        ("… per generator: G1 / G1p / G2a / G2b / G2c",
         " / ".join(g(f"Ninputs{k}") for k in ("GOne", "GOneP", "GTwoT", "GTwoB", "GTwoC"))),
        ("LLM patches accepted by conventional validation (build + PoC + SAST)", f"{g('NllmCv')} of {g('NllmTotal')}"),
        ("… rejected by a counterexample (G1–G3d)", f"{g('NllmRejected')} ({g('PctLlmFar')}%)"),
        ("… rejected only by AFL++: G3 / G3d", f"{g('NllmRejectedGThreePlain')} / {g('NllmRejectedGThreeD')}"),
        ("… deviating from V+ on legitimate inputs", g("NllmDeviates")),
        ("… still overflowing on further PoCs committed with the fix", g("NllmRtVuln")),
        ("Accepted on stock libpcap but over-reading on the PoC itself", g("NllmStockOnly")),
        ("Weakened fixes accepted by conventional validation", g("NmutCv")),
        ("… rejected by counterexamples (G1–G3d)", f"{g('NmutKilledUnionCe')} ({g('PctMutKilledUnionCe')}%)"),
        ("… rejected per generator: G1 / G1p / G2a / G2b / G2c / G3 / G3d",
         " / ".join(g(f"NmutKilled{k}") for k in ("GOne", "GOneP", "GTwoT", "GTwoB", "GTwoC", "GThree", "GThreeD"))),
        ("… rejected by counterexamples or the regression suite", f"{g('NmutKilledUnion')} ({g('PctMutKilledUnion')}%)"),
        ("… whose weakened line no G1/G2 input executes", g("NmutOffPath")),
        ("Median time to the first rejecting counterexample", f"{g('MedTtfcSeconds')} s of execution"),
        ("Median wall time to check one candidate on all inputs", f"{g('MedCeSeconds')} s"),
    ]
    text = ("<!-- generated by cexval/analysis.py from results/ -- do not edit -->\n"
            "| | |\n|---|---|\n" + "".join(f"| {a} | {b} |\n" for a, b in rows))
    (OUT / "headline.md").write_text(text)


def tables(S, M, rq1, rq2):
    (OUT / "tables").mkdir(parents=True, exist_ok=True)
    for old in ("rq1.tex", "rq3_ops.tex", "rq4.tex"):     # tables of earlier paper versions
        (OUT / "tables" / old).unlink(missing_ok=True)
    # RQ3: positive controls by the kind of check the mutant weakens
    rows = []
    names = {"CAPTURED": "Captured length", "CLAIMED": "Claimed length", "VALUE": "Other condition",
             "HUNK": "Reverted hunk (RH)"}
    tot = Counter()
    for kind in ("CAPTURED", "CLAIMED", "VALUE", "HUNK"):
        v = S.get("rq3_kinds", {}).get(kind, {})
        reached = v.get("path_on", 0) + v.get("path_gen", 0)
        cells = [v.get("cv", 0), reached, v.get("killed", 0), v.get("beh_only", 0), v.get("rt", 0), v.get("any", 0)]
        for key, val in zip(("cv", "reached", "killed", "beh", "rt", "any"), cells):
            tot[key] += val
        rows.append(f"{names[kind]} & " + " & ".join(str(x) for x in cells) + " \\\\")
    rows.append("\\midrule")
    rows.append("All & " + " & ".join(str(tot[k]) for k in ("cv", "reached", "killed", "beh", "rt", "any")) + " \\\\")
    (OUT / "tables" / "rq3_kinds.tex").write_text("\n".join(rows) + "\n\\bottomrule\n")
    # ablation: techniques added one at a time, their cost, and what is lost without each
    names = {"G1": "G1 PoC havoc", "G1P": "+ G1p fix-reaching havoc", "G2T": "+ G2a length sweep",
             "G2B": "+ G2b fix boundary values", "G2C": "+ G2c LLM-patch constants", "G3": "+ G3 AFL++",
             "G3D": "+ G3d AFL++ at the fix"}
    rows = []
    for r in S["ablation"]["rows"]:
        execs = f"{r['execs']:,.0f}"
        rows.append(f"{names[r['tech']]} & {execs} & {r['cpu_s']:.0f} & {r['cum_llm']} & {r['cum_mut']} & "
                    f"{r['lost_llm']} / {r['lost_mut']} \\\\")
    (OUT / "tables" / "ablation.tex").write_text("\n".join(rows) + "\n\\bottomrule\n")
    # the models side by side: conventional validation, then what CEXVAL finds among the accepted
    rows = []
    for g in model_order(S.get("models", {})):
        r = S["models"][g]
        rows.append(f"{r['name']} & {r['answers']} & {r['not_built']} & {r['poc_fail']} & {r['sast_fail']} & "
                    f"{r['accepted']} & {r['rejected']} & {r['incomplete']} & {r['deviates']} & "
                    f"{pct(r['rejected'], r['accepted'])} & {pct(r['rejected'] + r['incomplete'], r['accepted'])} \\\\")
    if rows:
        (OUT / "tables" / "models.tex").write_text("\n".join(rows) + "\n\\bottomrule\n")


def figures(S, M):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 8, "font.family": "serif", "pdf.fonttype": 42})
    figdir = OUT / "figures"
    figdir.mkdir(parents=True, exist_ok=True)

    # Fig: rejections per technique, on LLM patches and on weakened fixes (positive controls)
    from matplotlib.patches import Patch
    from matplotlib.ticker import MaxNLocator
    tech = [("G1", "G1 PoC havoc"), ("G1P", "G1p fix-reaching havoc"), ("G2T", "G2a length sweep"),
            ("G2B", "G2b fix boundary values"), ("G2C", "G2c LLM-patch constants"),
            ("G3", "G3 AFL++"), ("G3D", "G3d AFL++ at the fix")]
    uniq, shared, anyc, ink = "#1b64be", "#84b9f3", "#666666", "#191919"   # one blue ramp, 550/250
    fig, axes = plt.subplots(1, 2, figsize=(3.45, 2.25), sharey=True, gridspec_kw={"wspace": 0.18})
    ys = list(range(len(tech))) + [len(tech) + 0.4]
    for ax, (grp, title) in zip(axes, (("llm", "LLM patches"), ("mutant", "Weakened fixes"))):
        r = S["techniques"][grp]
        tot = [r["tot"].get(k, 0) for k, _ in tech]
        only = [r["only"].get(k, 0) for k, _ in tech]
        ax.barh(ys[:-1], only, color=uniq, height=0.66, edgecolor="white", linewidth=0.3)
        ax.barh(ys[:-1], [t - o for t, o in zip(tot, only)], left=only, color=shared, height=0.66,
                edgecolor="white", linewidth=0.3)
        ax.barh(ys[-1], r["any"], color=anyc, height=0.66)
        xmax = max(tot + [r["any"], 1])
        for y, t, o in zip(ys, tot + [r["any"]], only + [0]):
            ax.text(t + xmax * 0.03, y, f"{t}" + (f" ({o} only)" if o else ""), va="center", fontsize=6.5, color=ink)
        ax.set_xlim(0, xmax * 1.6)
        ax.xaxis.set_major_locator(MaxNLocator(nbins=4, integer=True, steps=[1, 2, 5, 10]))
        ax.set_xlabel("candidates rejected", fontsize=7, color=ink, labelpad=1.5)
        ax.set_title(f"{title}\n({r['n']} accepted)", fontsize=7.5, color=ink)
        ax.spines[["top", "right"]].set_visible(False)
        for sp in ("left", "bottom"):
            ax.spines[sp].set_color(anyc)
        ax.tick_params(axis="x", labelsize=6.5, length=2, colors=anyc)
        ax.tick_params(axis="y", length=0)
        ax.axhline(len(tech) - 0.3, color="#e7e7e7", lw=0.8)
    axes[0].set_yticks(ys)
    axes[0].set_yticklabels([lab for _, lab in tech] + ["any technique"], fontsize=7, color=ink)
    axes[0].invert_yaxis()
    fig.legend(handles=[Patch(color=uniq, label="found only by this technique"),
                        Patch(color=shared, label="also found by another")],
               loc="lower center", bbox_to_anchor=(0.55, -0.13), ncol=2, frameon=False, fontsize=6.5,
               handlelength=1, columnspacing=1)
    fig.savefig(figdir / "techniques.pdf", bbox_inches="tight", pad_inches=0.02,
                metadata={"CreationDate": None, "ModDate": None})
    with plt.rc_context({"svg.fonttype": "none"}):     # editable text in the SVG
        fig.savefig(figdir / "techniques.svg", bbox_inches="tight", pad_inches=0.02, metadata={"Date": None})
    plt.close(fig)

    for old in ("discovery.pdf", "ttfc.pdf"):              # figures of earlier paper versions
        (figdir / old).unlink(missing_ok=True)

    # Fig: the models side by side. Each bar is a model's conventionally accepted patches; the
    # segments say what CEXVAL makes of them (palette validated for adjacent segments, CVD-safe).
    mods = model_order(S.get("models", {}))
    if len(mods) >= 2:
        segs = [("rejected", "rejected by a counterexample", "#f47230"),
                ("incomplete", "fails the fix commit's other PoCs", "#6a4ce2"),
                ("deviates", "deviates on legitimate input", "#f2a600"),
                ("agrees", "agrees with V+", "#257de0")]
        fig, ax = plt.subplots(figsize=(3.45, 0.8 + 0.3 * len(mods)))
        ys = list(range(len(mods)))[::-1]
        top = max(S["models"][g]["answers"] for g in mods) or 1
        for y, g in zip(ys, mods):
            r = S["models"][g]
            left = 0
            for key, _, col in segs:
                if r[key]:
                    ax.barh(y, r[key], left=left, height=0.62, color=col, edgecolor="white", linewidth=0.6)
                    left += r[key]
            ax.text(left + top * 0.015, y, f"{r['accepted']} accepted"
                    + (f", {r['rejected']} rejected ({pct(r['rejected'], r['accepted'])}%)" if r["accepted"] else ""),
                    va="center", ha="left", fontsize=6.5, color="#191919")
        ax.set_yticks(ys)
        ax.set_ylim(-0.6, len(mods) - 0.4)
        ax.set_yticklabels([S["models"][g]["name"] for g in mods], fontsize=7)
        ax.set_xlim(0, top * 1.5)
        ax.set_xticks(range(0, top + 1, 40 if top > 60 else 10))
        ax.set_xlabel("patches accepted by conventional validation (of 120 per model)", fontsize=7)
        ax.tick_params(axis="x", labelsize=6.5)
        ax.spines[["top", "right"]].set_visible(False)
        handles = [plt.Rectangle((0, 0), 1, 1, color=col) for _, _, col in segs]
        ax.legend(handles, [lab for _, lab, _ in segs], fontsize=6.5, frameon=False, ncol=2,
                  loc="lower left", bbox_to_anchor=(-0.02, 1.0), handlelength=1.0, columnspacing=1.0)
        fig.tight_layout(pad=0.3)
        fig.savefig(figdir / "models.pdf", bbox_inches="tight", pad_inches=0.02,
                    metadata={"CreationDate": None, "ModDate": None})
        with plt.rc_context({"svg.fonttype": "none"}):     # editable text in the SVG
            fig.savefig(figdir / "models.svg", bbox_inches="tight", pad_inches=0.02, metadata={"Date": None})
        plt.close(fig)


if __name__ == "__main__":
    main()
