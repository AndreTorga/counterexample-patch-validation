# CEXVAL — Counterexample-Guided Validation of LLM-Generated Security Patches

Code, data and results for the paper *Passing the PoC Is Not Enough: Counterexample-Guided Differential Validation of
LLM-Generated Security Patches* (André Teixeira and João Dias, University of Coimbra, CSL workshop 2026).

CEXVAL extends the [AI-SSD pipeline](https://github.com/AI-SSD/ai-ssd-patch-generation-and-validation) (git submodule
`ai-ssd/`, commit `cf46579`). AI-SSD accepts an LLM patch when it builds, the CVE's proof-of-concept (PoC) no longer
crashes it and static analysis finds nothing new. CEXVAL then runs the vulnerable (V−), developer-fixed (V+) and patched
programs on many inputs derived from the PoC, and rejects the patch when an input still crashes it while V+ is fine.

## Layout

| path | content |
|---|---|
| `cexval/` | the code (Python 3.10+) |
| `data/prompts/` | AI-SSD's Phase 2 prompts, one per CVE |
| `data/llm_responses/<model>/` | the answers of each model |
| `profiles/` | how to reach the Claude and Gemini models |
| `results/` | our results; `results/analysis/` holds every number, table and figure of the paper |
| `scripts/` | `setup.sh`, `gen_models.sh`, `run_all.sh` |

## Run it

Clone with the submodule:

```bash
git clone --recurse-submodules https://github.com/AndreTorga/counterexample-patch-validation.git
cd counterexample-patch-validation
```

**1. Recompute the paper's numbers from our results** (one minute, any OS):

```bash
pip install pandas matplotlib scipy pyyaml
python3 -m cexval.analysis          # rewrites results/analysis/
```

**2. Generate the LLM patches** (optional: our answers are already in `data/llm_responses/`):

```bash
pip install openai requests pandas pyyaml
export ANTHROPIC_API_KEY=...  GEMINI_API_KEY=...
PROFILES="claude-haiku claude-sonnet" ./scripts/gen_models.sh
python3 -m cexval.gen_patches --profile gemini --model gemini-3.5-flash-lite
# Qwen models on a local Ollama (first: ollama pull qwen2.5:7b && ollama pull qwen2.5-coder:7b)
OLLAMA_ENDPOINT=http://localhost:11434/api/chat OLLAMA_TIMEOUT=1800 \
  PROFILES="ollama-proxy-qwen-7b ollama-proxy-qwen-coder-7b" ./scripts/gen_models.sh
```

Answered CVEs are skipped, so an interrupted run resumes when started again.

**3. Run the whole study** (Ubuntu 24.04; about 7 h on a 12-thread laptop and 100 GB of disk):

```bash
./scripts/setup.sh              # once: toolchain, tcpdump, libpcap
sudo -E ./scripts/run_all.sh    # results go to results-rerun/
diff -r results/analysis results-rerun/analysis
```

To try a single CVE first (about 30 min with setup):

```bash
sudo -E env CEXVAL_ONLY=CVE-2016-7926 CEXVAL_RESULTS=$PWD/results-check ./scripts/run_all.sh
```

Without Ubuntu, use Docker:

```bash
docker build -t cexval .
docker run --rm -it --network none -v "$PWD:/cexval" cexval ./scripts/run_all.sh
```

`run_all.sh` resumes where it stopped. Inputs and fuzzing use fixed seeds, so a re-run gives the same inputs and,
up to timing, the same verdicts.

## Safety

The pipeline runs crafted inputs against deliberately vulnerable builds. Run it in a VM or a container.
