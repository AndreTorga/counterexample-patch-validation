# CEXVAL — Counterexample-Guided Differential Validation of LLM-Generated Security Patches

CEXVAL extends the [AI-SSD Patch Generation and Validation pipeline](https://github.com/AI-SSD/ai-ssd-patch-generation-and-validation)
(pinned as the git submodule [`ai-ssd/`](ai-ssd) at commit `cf46579`). AI-SSD accepts an LLM patch when it compiles, when the CVE's
proof-of-concept (PoC) no longer triggers the vulnerability, and when SAST reports no new finding. That judges a patch on **one**
attacking input. CEXVAL adds the LLM-patched version as a third arm next to AI-SSD's vulnerable (V−) and developer-fixed (V+)
versions. It then searches for **counterexamples**: inputs related to the PoC on which the candidate still fails while V+ does
not, or on which the candidate breaks legitimate behaviour.

Work in progress. The first step rebuilds AI-SSD's tcpdump subjects natively and replicates its V−/V+ verdicts.

## What is reused from AI-SSD (and not re-implemented)

| AI-SSD component | used for |
|---|---|
| `pipeline/groundtruth/out/2026-08-21/tcpdump_groundtruth.json` | the 123 CONFIRMED tcpdump CVEs: fix commit, revert set, trigger capture, flags, ASan evidence |
| `groundtruth/run_groundtruth.py::snapshot` | materialising V+ and V− trees exactly as the AI-SSD oracle does |
| tcpdump in-tree oracle (`-fsanitize=address -O0`, `tcpdump <flags> -r <capture>`) | the PoC criterion and the sanitizer configuration |

## Setup (Ubuntu 24.04)

```bash
git clone --recurse-submodules https://github.com/AndreTorga/counterexample-patch-validation.git
cd counterexample-patch-validation
./scripts/setup.sh      # apt packages, tcpdump/libpcap clones, libpcap 1.7.4/1.8.1 (stock + exact-buffer) under /opt
```

## Step 1: replicate AI-SSD's verdicts

```bash
sudo -E python3 -m cexval.replicate     # V- and V+ of every CVE on both libpcap variants -> results/replication.json
```

Every execution runs in an empty network namespace (`unshare -n` as root, `unshare -rn` otherwise). Most PoC command lines
lack `-n`, so tcpdump resolves addresses; with a reachable resolver a lookup can stall for the resolver's timeout, and a
timeout-based oracle reads that as a hang.

**Exact-buffer libpcap.** Stock libpcap hands each packet to tcpdump inside a buffer sized by the capture's snapshot length,
so a read past the end of a short packet is invisible to AddressSanitizer. `scripts/patch_libpcap_exact.py` copies every
packet into an exactly sized heap buffer (an empty packet is handed over as the end of a one-byte block, because ASan treats
`malloc(0)` as one addressable byte). `cexval.replicate` runs both variants and reports where their V−/V+ verdicts differ.

## Safety

The pipeline executes crafted inputs against deliberately vulnerable builds. Run it in a VM or container.
