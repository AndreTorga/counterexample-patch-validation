"""Step 1: rebuild V- and V+ for every CONFIRMED tcpdump CVE and re-run the
trigger capture, replicating AI-SSD's oracle verdict outside its Docker host.

Each arm is run twice: linked against the stock era libpcap (AI-SSD's exact
configuration) and against the exact-buffer libpcap our counterexample search
uses. A CVE enters the study only if V- fails and V+ passes on the trigger.

    python3 -m cexval.replicate [--only CVE-...,CVE-...]
"""
from __future__ import annotations

import argparse
import json
import time

from . import config, runner
from .build import CveBuild
from .subjects import load_subjects


def verdict(vm: runner.Outcome, vp: runner.Outcome) -> str:
    if vm is None or vp is None:
        return "UNCONFIRMABLE"
    fail_m = not (vm.status == "OK")
    fail_p = not (vp.status == "OK")
    if fail_m and not fail_p:
        return "CONFIRMED"
    if not fail_m and not fail_p:
        return "REFUTED(nondiscrim)"
    if fail_m and fail_p:
        return "REFUTED(vplus_fail)"
    return "UNCONFIRMABLE(inverted)"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default=str(config.RESULTS / "replication.json"))
    args = ap.parse_args(argv)
    only = [c for c in args.only.split(",") if c] or None
    subjects = load_subjects(only)
    out_path = config.RESULTS / "replication.json" if not args.out else args.out
    try:
        results = json.load(open(out_path))
    except Exception:
        results = {}
    for i, s in enumerate(subjects, 1):
        if s.cve in results and results[s.cve].get("done"):
            continue
        t0 = time.monotonic()
        cb = CveBuild(s)
        bins = cb.build_base(stock_too=True)
        rec = {"cve": s.cve, "era": s.era, "fix_commit": s.fix_commit, "flags": s.flags,
               "pcap": s.pcap, "gt_asan": s.gt_asan, "gt_top_frame": s.gt_top_frame,
               "build_ok": {k: v is not None for k, v in bins.items()}}
        arms = {}
        for arm in ("vminus", "vplus", "vminus.stock", "vplus.stock"):
            b = cb.binary(arm)
            arms[arm] = runner.run(b, cb.trigger(), s.flags, timeout=10) if b else None
        rec["outcomes"] = {k: (v.to_dict() if v else None) for k, v in arms.items()}
        rec["verdict_exact"] = verdict(arms["vminus"], arms["vplus"])
        rec["verdict_stock"] = verdict(arms["vminus.stock"], arms["vplus.stock"])
        rec["seconds"] = round(time.monotonic() - t0, 1)
        rec["build_state"] = cb.state
        rec["done"] = True
        results[s.cve] = rec
        json.dump(results, open(out_path, "w"), indent=1)
        vm = arms["vminus"]
        print(f"[{i}/{len(subjects)}] {s.cve} stock={rec['verdict_stock']} exact={rec['verdict_exact']} "
              f"V-={vm.status if vm else None}/{vm.san_class if vm else ''}/{vm.dissector if vm else ''} "
              f"({rec['seconds']}s)", flush=True)


if __name__ == "__main__":
    main()
