#!/usr/bin/env bash
# End-to-end reproduction of every number in the paper.
# About 4-5 h and 30 GB of disk on 2 vCPU / 8 GB RAM.
#   1. replicate AI-SSD's V-/V+ verdicts for the 123 confirmed tcpdump CVEs   (~35 min)
#   2. counterexample campaign: conventional validation + G1/G2 + regression suite (~2 h on 2 vCPU)
#   3. trivial compiler equivalence, check kinds, fix overlap, three-arm re-reading of failing
#      regression tests, shape of behavioural deviations                    (minutes)
#   4. G3: AFL++ on candidates that survived G1/G2 (30 s each, two shards; ~1.5 h)
#   5. analysis: summary.json, and the numbers (macros.tex), tables and figures under analysis/
# Steps 0 (prompt reconstruction) and the LLM calls are optional: the prompts and
# the model responses used in the paper are committed under data/.
set -euo pipefail
cd "$(dirname "$0")/.."
export CEXVAL_WORK="${CEXVAL_WORK:-$PWD/work}"
# A fresh run writes to results-rerun/ so the published results/ stay untouched. Every step
# resumes where it stopped, so the script can simply be started again after an interruption.
# `diff -r results/analysis results-rerun/analysis` then shows how this run's numbers, tables
# and figures differ from ours.
export CEXVAL_RESULTS="${CEXVAL_RESULTS:-$PWD/results-rerun}"
export CEXVAL_TCPDUMP_REPO="${CEXVAL_TCPDUMP_REPO:-$CEXVAL_WORK/src/tcpdump}"
[ -f ai-ssd/pipeline/patch_generator.py ] || git submodule update --init ai-ssd
[ -d "$CEXVAL_TCPDUMP_REPO" ] || bash scripts/setup.sh

# CEXVAL_ONLY=CVE-2016-7926[,CVE-...] limits the run to some CVEs (a quick end-to-end check).
ONLY=(); [ -n "${CEXVAL_ONLY:-}" ] && ONLY=(--only "$CEXVAL_ONLY")

if [ "${REBUILD_PROMPTS:-0}" = 1 ]; then python3 -m cexval.llm_prompts; fi
python3 -m cexval.replicate "${ONLY[@]}"
python3 -m cexval.campaign "${ONLY[@]}"
python3 -m cexval.tce
python3 -m cexval.mutant_kinds
python3 -m cexval.fix_overlap
python3 -m cexval.rt_recheck
python3 -m cexval.deviations
python3 -m cexval.g3_afl "${ONLY[@]}" --shard 0/2 & python3 -m cexval.g3_afl "${ONLY[@]}" --shard 1/2; wait
python3 -m cexval.analysis
