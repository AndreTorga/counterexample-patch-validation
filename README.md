# CEXVAL — Counterexample-Guided Differential Validation of LLM-Generated Security Patches

Code, data and results for the paper *Passing the PoC Is Not Enough: Counterexample-Guided Differential Validation of
LLM-Generated Security Patches* (André Teixeira and João Dias, DEI, University of Coimbra; CSL workshop, 2026).

CEXVAL extends the [AI-SSD Patch Generation and Validation pipeline](https://github.com/AI-SSD/ai-ssd-patch-generation-and-validation)
(pinned as the git submodule [`ai-ssd/`](ai-ssd) at commit `cf46579`). AI-SSD accepts an LLM patch when it compiles, when the CVE's
proof-of-concept (PoC) no longer triggers the vulnerability, and when SAST reports no new finding. That judges a patch on **one**
attacking input. CEXVAL adds the LLM-patched version as a third arm next to AI-SSD's vulnerable (V−) and developer-fixed (V+)
versions. It then searches for **counterexamples**: inputs related to the PoC on which the candidate still fails while V+ does
not, or on which the candidate breaks legitimate behaviour.

```
AI-SSD ground truth (V-, V+, PoC) ─┬─> Phase 2 prompt ─> LLM patch ─┐
                                   └─> polarity-aware fix mutants ──┤   (positive controls)
                                                                    v
              conventional validation (AI-SSD Phase 3): build + PoC + SAST
                                                                    │ accepted
                                                                    v
   inputs around the PoC: G1 PoC-seeded mutation | G2 length sweep + boundary values | G3 AFL++
                                                                    v
         differential execution V- / V+ / candidate (ASan)  +  gcov coverage  +  regression suite
                                                                    v
              three-arm verdict per input -> REJECTED / DEVIATES / AGREES (+ minimised counterexample)
```

## What is reused from AI-SSD (and not re-implemented)

| AI-SSD component | used for |
|---|---|
| `pipeline/groundtruth/out/2026-08-21/tcpdump_groundtruth.json` | the 123 CONFIRMED tcpdump CVEs: fix commit, revert set, trigger capture, flags, ASan evidence |
| `groundtruth/run_groundtruth.py::snapshot` | materialising V+ and V− trees exactly as the AI-SSD oracle does |
| `patch_generator.py` (`render_system_prompt`, `_build_vulnerability_context`, `create_patch_prompt`, `_extract_function_text`) | rebuilding the Phase 2 prompts byte-for-byte |
| `patch_generator.py::build_patched_file_from_response` | applying LLM responses (SEARCH/REPLACE, whole-function fallback) |
| `master_pipeline/sast_runner.py`, `sast_config.py`, `cve_aggregator/tcpdump_config.yaml` | the Phase 3 SAST gate (tools, parsers, baseline diff, `fail_on`) |
| tcpdump in-tree oracle (`-fsanitize=address -O0`, `tcpdump <flags> -r <capture>`) | the PoC criterion and the sanitizer configuration |

## Repository layout

| path | content |
|---|---|
| `cexval/` | the extension (Python 3.10+) |
| `cexval/replicate.py` | step 1: rebuild V−/V+ natively and replicate AI-SSD's verdicts |
| `cexval/llm_prompts.py` | step 0: rebuild the Phase 2 prompts with AI-SSD's code |
| `cexval/candidates.py`, `cexval/mutants.py` | LLM candidates and polarity-aware fix mutants (DG, RH, BW, DD) |
| `cexval/generators.py`, `cexval/pcapio.py` | G1 havoc, G2 capture-length sweep and boundary values (fix-derived, capture-relative, generic), structure-preserving pcap/pcapng I/O |
| `cexval/runner.py`, `cexval/differential.py` | ASan execution, behavioural signatures, three-arm verdict |
| `cexval/conventional.py`, `cexval/coverage.py`, `cexval/minimize.py` | CV gate + regression suite, gcov coverage and regression-test selection, ddmin |
| `cexval/campaign.py` | step 2: per-CVE campaign (CV, G1/G2, regression suite, coverage, minimisation) |
| `cexval/g3_afl.py` | step 3: AFL++ on every surviving LLM patch and a sample of surviving mutants |
| `cexval/rt_recheck.py`, `cexval/deviations.py` | regression-test failures read with the three-arm rule; shape of output deviations |
| `cexval/tce.py`, `cexval/mutant_kinds.py`, `cexval/fix_overlap.py`, `cexval/triage.py` | trivial compiler equivalence, kind of weakened check, LLM-vs-fix overlap, review sheet of survivors |
| `cexval/analysis.py` | step 4: every number, table and figure reported in the paper (`results/analysis/`) |
| `data/prompts/` | the 121 Phase 2 prompts (JSON and plain text) |
| `data/llm_responses/{haiku,sonnet}/` | the raw model answers used in the paper |
| `data/cve_meta/` | NVD descriptions/CWEs of the 123 CVEs |
| `results/` | `replication.json`, `campaign/<CVE>.json`, `g3/<CVE>.json`, `deviations.json`, `tce.json`, `mutant_kinds.json`, `fix_overlap.json`, `summary.json`, `derived.json` |
| `results/analysis/` | the paper's numbers as LaTeX macros (`macros.tex`), its tables (`tables/`) and figures (`figures/`) |
| `scripts/` | `setup.sh` (toolchain + era libpcap), `patch_libpcap_exact.py`, `run_all.sh` |

## Reproducing the results

There are three levels, from minutes to hours. All of them start from a checkout with the AI-SSD submodule:

```bash
git clone --recurse-submodules https://github.com/AndreTorga/counterexample-patch-validation.git
cd counterexample-patch-validation
```

**1. Recompute every number from the published results (a minute, any OS with Python 3; `pip install pandas matplotlib scipy pyyaml`).**
`results/` holds the per-CVE records of our run; the analysis turns them into the paper's numbers, tables and figures:

```bash
python3 -m cexval.analysis        # rewrites results/summary.json and results/analysis/ (macros, tables, figures)
git status --short results/       # nothing should change
```

**2. Re-run one CVE end to end (about 15 min including setup).** Needs Ubuntu 24.04 (a VM or WSL2 is fine) or Docker
(see 3). This is the full pipeline, limited to one CVE: it rebuilds V− and V+, regenerates the inputs, re-judges both LLM
patches and the weakened fixes, fuzzes the survivors and re-runs the analysis, in a separate results folder:

```bash
./scripts/setup.sh                     # once: apt packages, tcpdump/libpcap clones, libpcap 1.7.4/1.8.1 (stock + exact-buffer)
sudo -E env CEXVAL_ONLY=CVE-2016-7926 CEXVAL_RESULTS=$PWD/results-check ./scripts/run_all.sh
# compare the verdicts with ours
for r in results results-check; do python3 -c "import json,sys;d=json.load(open(sys.argv[1]+'/campaign/CVE-2016-7926.json'));print([(c['cid'],c['stage'],(c.get('ce') or {}).get('verdict')) for c in d['candidates']])" $r; done
```

(`sudo -E` is only there so that every run can get its own empty network namespace, which Ubuntu 24.04 does not allow
ordinary users by default; see *Determinism* below. Use it for every `cexval` command, so that the work tree keeps one owner.)
Setup and this one-CVE run were tested on a clean Ubuntu 24.04 install, with identical verdicts to ours.

**3. Re-run the whole study (about 4–5 h, 30 GB of disk, 2 vCPU / 8 GB RAM).** Results go to `results-rerun/`, so the
published `results/` stay as they are; every step resumes where it stopped, so just start the script again after an
interruption.

```bash
# Option A: Docker, on any OS (no network inside the container, so name lookups fail at once)
docker build -t cexval .
docker run --rm -it --network none -v "$PWD:/cexval" cexval ./scripts/run_all.sh

# Option B: Ubuntu 24.04
./scripts/setup.sh
sudo -E ./scripts/run_all.sh      # replicate -> campaign -> post-processing -> G3 -> analysis -> PDFs
```

At the end, `results-rerun/analysis/` holds *your* numbers, tables and figures: `diff -r results/analysis
results-rerun/analysis` shows how they differ from ours (expect small differences in timings and in what AFL++ finds).

The individual steps, if you want to run them one by one (each resumes; `--only CVE-…` limits it to some CVEs):

```bash
export CEXVAL_WORK=$PWD/work CEXVAL_RESULTS=$PWD/results-rerun
python3 -m cexval.replicate                     # ~35 min: V-/V+ for 123 CVEs, stock and exact-buffer libpcap
python3 -m cexval.campaign                      # ~2 h: ~1 min per CVE (~25 min for the two infinite-loop CVEs)
python3 -m cexval.tce                           # trivially equivalent mutants (identical code and data)
python3 -m cexval.mutant_kinds                  # what each mutant weakens (captured / claimed length / value / hunk)
python3 -m cexval.fix_overlap                   # LLM patch vs developer fix (memorisation signal)
python3 -m cexval.rt_recheck                    # three-arm reading of failing regression tests
python3 -m cexval.deviations                    # shape of behavioural deviations (prints less / more / other)
python3 -m cexval.g3_afl --shard 0/2 & python3 -m cexval.g3_afl --shard 1/2; wait   # ~1.5 h: 30 s of AFL++ per survivor
python3 -m cexval.analysis                      # summary.json, analysis/macros.tex, analysis/tables, analysis/figures
```

`python3 -m cexval.analysis --out DIR` writes `macros.tex`, `tables/` and `figures/` to `DIR` instead, e.g. straight into
a copy of the paper's LaTeX sources.

**Other LLMs.** The 121 prompts are in `data/prompts/txt/` (exactly what AI-SSD's Phase 2 would send). Put one answer per
CVE in `data/llm_responses/<model>/<CVE>.txt` and run the campaign: every model folder is evaluated the same way.

Budgets are environment variables (`CEXVAL_G1`, `CEXVAL_G2B`, `CEXVAL_G2T`, `CEXVAL_G3S`, `CEXVAL_SEED`); the defaults are the
ones used in the paper. Every input is generated from a fixed seed, so a re-run produces the same inputs and verdicts
(timings, and AFL++'s exploration in G3, vary with the machine).

**Determinism.** Every execution runs in an empty network namespace (`unshare -n` as root, `unshare -rn` otherwise).
Most PoC command lines lack `-n`, so tcpdump resolves addresses; with a reachable resolver a lookup can stall for the
resolver's timeout and a timeout-based oracle reads that as a hang. Every hang that would count against a patch is also
re-run with a longer timeout. Where namespaces are unavailable (e.g. inside Docker), run without a network
(`docker run --network none`; the Dockerfile sets `CEXVAL_NO_NETNS=1`).

**LLM patches.** The prompts in `data/prompts/` were produced by `python3 -m cexval.llm_prompts`. The answers in
`data/llm_responses/` were produced once per prompt by Claude Haiku 5.5 and Claude Sonnet 5.5, each run as an isolated agent that
could only read the prompt file and write its answer (no compilation, execution or retrieval). To evaluate other models, drop
their raw answers into `data/llm_responses/<model>/<CVE>.txt` (one file per CVE, AI-SSD's SEARCH/REPLACE format); the campaign
picks up every sub-directory. AI-SSD's own Phase 2 patch archives can be converted the same way.

**Note on the exact-buffer libpcap.** Stock libpcap hands each packet to tcpdump inside a buffer sized by the capture's snapshot
length, so a read past the end of a short packet is invisible to AddressSanitizer. `scripts/patch_libpcap_exact.py` copies every
packet into an exactly sized heap buffer (an empty packet is handed over as the end of a one-byte block, because ASan treats
`malloc(0)` as one addressable byte). It is applied identically to V−, V+ and every candidate. `cexval.replicate` runs both
variants and reports where their V−/V+ verdicts differ.

## Results

Headline numbers (all generated into `results/analysis/macros.tex` by `cexval.analysis`; per-CVE records in `results/campaign/`):

| | |
|---|---|
| CVEs studied (replicated on both harnesses) | 122 of 123 |
| Related inputs generated | 104,401 (49,061 vulnerability-relevant) |
| LLM patches accepted by conventional validation (build + PoC + SAST) | 148 of 240 |
| … rejected by a counterexample | 1 |
| … deviating from V+ on legitimate inputs | 18 |
| … still overflowing on further PoCs committed with the fix | 2 |
| Accepted on stock libpcap but over-reading on the PoC itself | 2 |
| Weakened fixes accepted by conventional validation | 278 |
| … rejected by counterexamples (G1–G3) | 21 (7.6%) |
| … rejected by counterexamples or the regression suite | 37 (13.3%) |
| … whose weakened line no G1/G2 input executes | 148 |
| Median time to the first rejecting counterexample | 3.33 s of execution |
| Median wall time to check one candidate on all inputs | 3.7 s (2 vCPU) |

In short: passing the PoC is weak evidence. Counterexamples derived from the PoC reject weakened capture-length checks that an
input reaches, within seconds. Weakened checks that no input executes, and claimed-length checks still backed by a capture check,
mostly stay invisible, to our inputs and to the regression suite alike. See Section V of the paper.

## Safety

The pipeline executes crafted inputs against deliberately vulnerable builds. Run it in a VM or container. Nothing here reaches
the network except `git clone` during setup.
