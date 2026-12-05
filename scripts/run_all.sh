#!/usr/bin/env bash
# End-to-end reproduction of every number in the paper.
# 6.3 h with two models' patches on a 6-core, 12-thread laptop (13 GB RAM); roughly 25 min more per
# further model in data/llm_responses/. About 100 GB of disk.
#   1. replicate AI-SSD's V-/V+ verdicts for the 123 confirmed tcpdump CVEs
#   2. counterexample campaign: conventional validation of every LLM patch and every weakened
#      fix, then G1, G1p, G2a, G2b, G2c and the regression suite
#   3. trivial compiler equivalence, check kinds, fix overlap, three-arm re-reading of failing
#      regression tests, shape of behavioural deviations
#   4. G3 and G3d (directed): AFL++ on candidates that survived G1/G2
#   5. analysis: summary.json, and the numbers (macros.tex), tables and figures under analysis/
# Steps 2 and 4 run in parallel: CEXVAL_JOBS campaign processes (default: half the CPU threads;
# each runs two executions at a time) and CEXVAL_G3_JOBS AFL++ instances (default: one per thread).
# Steps 0 (prompt reconstruction) and the LLM calls (scripts/gen_models.sh) are optional: the
# prompts and the model responses are committed under data/.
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
NPROC="$(nproc)"
JOBS="${CEXVAL_JOBS:-$(( NPROC > 1 ? NPROC / 2 : 1 ))}"   # campaign shards (each runs 2 executions at a time)
G3_JOBS="${CEXVAL_G3_JOBS:-$NPROC}"                          # AFL++ instances (one core each)

# shards N MODULE [ARGS...]: run N shards of a cexval module in parallel; fail if any fails.
shards() {
    local n=$1; shift
    local pids=() rc=0
    for i in $(seq 0 $((n - 1))); do
        python3 -m "$@" --shard "$i/$n" &
        pids+=($!)
    done
    for p in "${pids[@]}"; do wait "$p" || rc=1; done
    return $rc
}

if [ "${REBUILD_PROMPTS:-0}" = 1 ]; then python3 -m cexval.llm_prompts; fi
python3 -m cexval.replicate "${ONLY[@]}"
shards "$JOBS" cexval.campaign "${ONLY[@]}"
python3 -m cexval.tce
python3 -m cexval.mutant_kinds
python3 -m cexval.fix_overlap
shards "$JOBS" cexval.rt_recheck
python3 -m cexval.deviations
shards "$G3_JOBS" cexval.g3_afl "${ONLY[@]}"
python3 -m cexval.analysis
