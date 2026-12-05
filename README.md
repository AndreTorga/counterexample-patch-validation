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
                                   └─> polarity-aware fix mutants ──┤   (positive controls: every one)
                                                                    v
              conventional validation (AI-SSD Phase 3): build + PoC + SAST
                                                                    │ accepted
                                                                    v
   inputs around the PoC: G1 PoC-seeded havoc | G1p havoc on inputs that execute the fix
                          G2 length sweep + boundary values from the fix and from the LLM patches
                          G3 AFL++ | G3d AFL++ directed at the fix (+ MOpt)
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

## Input generators

| | per CVE | what it does | technique |
|---|---|---|---|
| G1 | 1,000 inputs | AFL-style havoc (1, 2 or 4 stacked operations) on the PoC's crashing packet | PoC-seeded mutation |
| G1p | 600 inputs | the same havoc, seeded with the generated inputs that execute a line the developer fix changed (gcov on V+, 300 inputs checked) | inputs that trigger the patch (Eberlein et al., APR 2025) |
| G2a | every cut point up to 2,000, and up to 92 extensions | the crashing packet cut at every length from 0, and lengthened by up to 512 bytes | capture-length sweep |
| G2b | 1,000 inputs | values written at the bytes that change V−'s crash: the fix's constants ±1, capture-relative lengths ±1, generic boundaries | fix-derived boundary values |
| G2c | up to 400 inputs | the constants of the checks the LLM patches added that the fix does not use, ±1, at the same bytes | patch-based vulnerability description (PVDF, Sha et al.) |
| G3 | 20,000 executions per candidate | AFL++ with whole-program edge coverage, seeded with the PoC and 19 G1/G2 inputs | coverage-guided fuzzing |
| G3d | 20,000 executions per candidate | AFL++ instrumented only in the files the fix changes, seeded with inputs that execute the fix, with MOpt mutation scheduling alongside normal havoc | directed greybox fuzzing (AFLGo, LibAFLGo); mutation-strategy optimisation (DMut) |

The G1–G2c inputs of a CVE are generated once, from a fixed seed, and shared by every candidate of that CVE; duplicates
across generators are run once. AFL++'s crashes, hangs and queue entries are replayed on V−, V+ and the candidate and
judged by the same three-arm rule. G3 and G3d fuzz every surviving LLM patch and a random sample of 200 surviving mutants,
each from a fixed random seed (`afl-fuzz -s`) and for a fixed number of executions (`-E`, capped at 120 s), so both
configurations get the same budget and a re-run explores the same way on any machine.

## Repository layout

| path | content |
|---|---|
| `cexval/` | the extension (Python 3.10+) |
| `cexval/replicate.py` | step 1: rebuild V−/V+ natively and replicate AI-SSD's verdicts |
| `cexval/llm_prompts.py` | step 0: rebuild the Phase 2 prompts with AI-SSD's code |
| `cexval/gen_patches.py` | optional: patches of AI-SSD's own models (OpenAI, Ollama), through AI-SSD's Phase 2 code and profiles |
| `cexval/candidates.py`, `cexval/mutants.py` | LLM candidates and polarity-aware fix mutants (DG, RH, BW, DD); every mutant is tested by default |
| `cexval/generators.py`, `cexval/pcapio.py` | G1 havoc, G1p havoc on patch-reaching inputs, G2 capture-length sweep and boundary values (fix-derived, capture-relative, generic; G2c: from the LLM patches' own checks), structure-preserving pcap/pcapng I/O |
| `cexval/runner.py`, `cexval/differential.py` | ASan execution, behavioural signatures, three-arm verdict |
| `cexval/conventional.py`, `cexval/coverage.py`, `cexval/minimize.py` | CV gate + regression suite, gcov coverage and regression-test selection, ddmin |
| `cexval/campaign.py` | step 2: per-CVE campaign (CV, G1/G1p/G2, regression suite, coverage, minimisation) |
| `cexval/g3_afl.py` | step 3: AFL++ (G3) and AFL++ directed at the fix with MOpt (G3d) on every surviving LLM patch and a sample of surviving mutants |
| `cexval/rt_recheck.py`, `cexval/deviations.py` | regression-test failures read with the three-arm rule; shape of output deviations |
| `cexval/tce.py`, `cexval/mutant_kinds.py`, `cexval/fix_overlap.py`, `cexval/triage.py` | trivial compiler equivalence, kind of weakened check, LLM-vs-fix overlap, review sheet of survivors |
| `cexval/analysis.py` | step 4: every number, table and figure reported in the paper (`results/analysis/`) |
| `data/prompts/` | the 121 Phase 2 prompts (JSON and plain text) |
| `data/llm_responses/<model>/` | the raw model answers, one folder per model (`haiku`, `sonnet`: Claude; the others from `gen_patches`, with `_model.json` saying where they came from and `_calls.jsonl` logging every call) |
| `data/cve_meta/` | NVD descriptions/CWEs of the 123 CVEs |
| `results/` | `replication.json`, `campaign/<CVE>.json`, `g3/<CVE>.json`, `deviations.json`, `tce.json`, `mutant_kinds.json`, `fix_overlap.json`, `summary.json`, `derived.json` |
| `results/analysis/` | the paper's numbers as LaTeX macros (`macros.tex`), its tables (`tables/`) and figures (`figures/`) |
| `scripts/` | `setup.sh` (toolchain + era libpcap), `patch_libpcap_exact.py`, `run_all.sh`, `gen_models.sh` (patches of AI-SSD's models) |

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

**2. Re-run one CVE end to end (about 30 min including setup).** Needs Ubuntu 24.04 (a VM or WSL2 is fine) or Docker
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
`setup.sh` was tested on a clean Ubuntu 24.04 install.

**3. Re-run the whole study (6.3 h on a 6-core, 12-thread laptop, a Ryzen 5 5600H with 13 GB of RAM; about 100 GB of disk).**
Results go to `results-rerun/`, so the published `results/` stay as they are; every step resumes where it stopped, so
just start the script again after an interruption. The campaign and AFL++ run in parallel: `CEXVAL_JOBS` campaign
processes (default: half the CPU threads; each runs two executions at a time) and `CEXVAL_G3_JOBS` AFL++ instances
(default: one per CPU thread).

```bash
# Option A: Docker, on any OS (no network inside the container, so name lookups fail at once)
docker build -t cexval .
docker run --rm -it --network none -v "$PWD:/cexval" cexval ./scripts/run_all.sh

# Option B: Ubuntu 24.04
./scripts/setup.sh
sudo -E ./scripts/run_all.sh      # replicate -> campaign -> post-processing -> G3/G3d -> analysis
```

At the end, `results-rerun/analysis/` holds *your* numbers, tables and figures: `diff -r results/analysis
results-rerun/analysis` shows how they differ from ours (expect small differences in timings and in what AFL++ finds).

The individual steps, if you want to run them one by one (each resumes; `--only CVE-…` limits it to some CVEs):

```bash
export CEXVAL_WORK=$PWD/work CEXVAL_RESULTS=$PWD/results-rerun
python3 -m cexval.replicate                     # ~35 min: V-/V+ for 123 CVEs, stock and exact-buffer libpcap
python3 -m cexval.campaign --shard 0/4 &        # ~15 h in all: run n shards (0/n ... n-1/n) in parallel
python3 -m cexval.campaign --shard 1/4 & ...; wait
python3 -m cexval.tce                           # trivially equivalent mutants (identical code and data)
python3 -m cexval.mutant_kinds                  # what each mutant weakens (captured / claimed length / value / hunk)
python3 -m cexval.fix_overlap                   # LLM patch vs developer fix (memorisation signal)
python3 -m cexval.rt_recheck                    # three-arm reading of failing regression tests (also takes --shard)
python3 -m cexval.deviations                    # shape of behavioural deviations (prints less / more / other)
python3 -m cexval.g3_afl --shard 0/8 & ...; wait  # ~17 h in all: G3 and G3d, 20,000 executions each per survivor
python3 -m cexval.analysis                      # summary.json, analysis/macros.tex, analysis/tables, analysis/figures
```

`python3 -m cexval.analysis --out DIR` writes `macros.tex`, `tables/` and `figures/` to `DIR` instead, e.g. straight into
a copy of the paper's LaTeX sources.

**4. Compare models, among them AI-SSD's own (a few hours, and access to the models).** AI-SSD ran its Phase 2 with
OpenAI models and with Qwen models on an Ollama server, through the provider profiles in `ai-ssd/pipeline/profiles/`.
`cexval.gen_patches` loads such a profile and calls AI-SSD's own `call_llm_api` with the same Phase 2 prompts, so each model
answers as in an AI-SSD run: once per CVE, attempt 1, no feedback round (as Claude did). It runs no builds, so it can run on
any machine that reaches the models; only `data/llm_responses/` has to be copied back. Secrets are read as AI-SSD reads them
(`OPENAI_API_KEY` or `ai-ssd/pipeline/API-openai-key`; `ai-ssd/pipeline/API-ollama-proxy` for its proxy) and never written out.

```bash
pip install openai requests pandas pyyaml  # what AI-SSD's Phase 2 code needs
python3 -m cexval.gen_patches --list        # AI-SSD's profiles; * marks its current campaign
./scripts/gen_models.sh                     # that campaign's six models: GPT-5 mini, GPT-5.4 mini (OpenAI key) and
                                            # Qwen2.5 / Qwen2.5-Coder 7B and 32B (AI-SSD's Ollama proxy)
# one model at a time, e.g. a Qwen model on a local Ollama (first: ollama pull qwen2.5-coder:7b)
python3 -m cexval.gen_patches --profile ollama-proxy-qwen-coder-7b --endpoint http://localhost:11434/api/chat --timeout 1800
CEXVAL_RESULTS=$PWD/results-models sudo -E ./scripts/run_all.sh   # the whole study again, every model on the same inputs
```

Models AI-SSD has no profile for get one in `profiles/` here, all called through AI-SSD's same OpenAI path at the
provider's OpenAI-compatible endpoint: `gemini.env` (key in `GEMINI_API_KEY`; `--model` picks the exact model) and
`claude-haiku.env`, `claude-sonnet.env` (key in `ANTHROPIC_API_KEY`). The answers in `haiku/` and `sonnet/` were written
by Claude agents that could only read the prompt file; the Claude profiles regenerate them through the API instead, into
`claude-haiku-5-5/` and `claude-sonnet-5-5/`.

The 121 prompts are about 0.5 M input tokens: an OpenAI model answers them in minutes, for at most a few dollars on the
mini models (GPT-4: about $15). A 7B model on a local Ollama takes roughly 5 h on six CPU cores; the 32B models need a GPU
or 24 GB of RAM. Answered CVEs are skipped, so
an interrupted run resumes; a prompt longer than the model's context window gets an empty answer, which counts as a patch
that could not be applied. With more models, the analysis also writes `analysis/tables/models.tex` and
`analysis/figures/models.pdf`: per model, how many patches pass conventional validation, and how many of those a
counterexample rejects, the fix commit's other PoCs expose, or that deviate from V+. Any other model works the same way:
put one answer per CVE in `data/llm_responses/<model>/<CVE>.txt` (the prompts are in `data/prompts/txt/`).

Budgets are environment variables; the defaults are the ones used in the paper:

| variable | default | meaning |
|---|---|---|
| `CEXVAL_MAX_MUTANTS` | 0 (all) | weakened fixes tested per CVE |
| `CEXVAL_G1`, `CEXVAL_G1P` | 1000, 600 | G1 and G1p inputs per CVE |
| `CEXVAL_G2T`, `CEXVAL_G2B`, `CEXVAL_G2C` | 2000, 1000, 400 | G2a cut points, G2b and G2c inputs per CVE |
| `CEXVAL_REACH` | 300 | inputs checked with gcov for executing the fix (G1p's seeds) |
| `CEXVAL_G3E`, `CEXVAL_G3S` | 20000, 120 | AFL++ executions per candidate and configuration, and the time cap in seconds |
| `CEXVAL_G3_MUTANTS` | 200 | surviving mutants fuzzed by G3 and G3d (0 = all) |
| `CEXVAL_SEED` | 20261201 | seed of every random choice |
| `CEXVAL_JOBS`, `CEXVAL_G3_JOBS` | threads/2, threads | parallel campaign processes and AFL++ instances |

Every input, and every AFL++ run, starts from a fixed seed, so a re-run produces the same inputs and, up to timing
(hangs, AFL++'s time cap), the same verdicts.

**Determinism.** Every execution runs in an empty network namespace (`unshare -n` as root, `unshare -rn` otherwise).
Most PoC command lines lack `-n`, so tcpdump resolves addresses; with a reachable resolver a lookup can stall for the
resolver's timeout and a timeout-based oracle reads that as a hang. Every hang that would count against a patch is also
re-run with a longer timeout. Where namespaces are unavailable (e.g. inside Docker), run without a network
(`docker run --network none`; the Dockerfile sets `CEXVAL_NO_NETNS=1`).

**LLM patches.** The prompts in `data/prompts/` were produced by `python3 -m cexval.llm_prompts`. The answers in
`data/llm_responses/` were produced once per prompt by Claude Haiku 5.5 and Claude Sonnet 5.5, each run as an isolated agent that
could only read the prompt file and write its answer (no compilation, execution or retrieval). Answers of AI-SSD's models
come from `cexval.gen_patches` (see 4). The campaign picks up every sub-directory of `data/llm_responses/`.

**Note on the exact-buffer libpcap.** Stock libpcap hands each packet to tcpdump inside a buffer sized by the capture's snapshot
length, so a read past the end of a short packet is invisible to AddressSanitizer. `scripts/patch_libpcap_exact.py` copies every
packet into an exactly sized heap buffer (an empty packet is handed over as the end of a one-byte block, because ASan treats
`malloc(0)` as one addressable byte). It is applied identically to V−, V+ and every candidate. `cexval.replicate` runs both
variants and reports where their V−/V+ verdicts differ.

## Results

The headline numbers are in [`results/analysis/headline.md`](results/analysis/headline.md), every number reported in the
paper is in [`results/analysis/macros.tex`](results/analysis/macros.tex) (both generated by `cexval.analysis`), and the
per-CVE records are in `results/campaign/` and `results/g3/`. See Section V of the paper for the discussion.

## Safety

The pipeline executes crafted inputs against deliberately vulnerable builds. Run it in a VM or container. Nothing here reaches
the network except `git clone` during setup.
