#!/usr/bin/env bash
# Generate the patches of AI-SSD's models, one profile after the other (cexval/gen_patches.py).
# Each model answers AI-SSD's Phase 2 prompt once per CVE, through AI-SSD's own code; answers
# land in data/llm_responses/<model>/ and the campaign then validates them like Claude's.
#
#   ./scripts/gen_models.sh                                   # AI-SSD's current campaign (below)
#   PROFILES="openai-gpt5-mini openai-gpt54-mini" ./scripts/gen_models.sh
#   OLLAMA_ENDPOINT=http://localhost:11434/api/chat OLLAMA_TIMEOUT=1800 \
#     PROFILES="ollama-proxy-qwen-7b ollama-proxy-qwen-coder-7b" ./scripts/gen_models.sh
#
# Needs network access to the models: an OpenAI key (OPENAI_API_KEY or ai-ssd/pipeline/API-openai-key)
# and/or an Ollama server (AI-SSD's proxy with ai-ssd/pipeline/API-ollama-proxy, or a local one via
# OLLAMA_ENDPOINT). It runs no builds, so it can run on any machine that reaches the models; copy
# data/llm_responses/ to the machine that runs the campaign. Safe to re-run: answered CVEs are skipped.
set -uo pipefail
cd "$(dirname "$0")/.."
read -ra PROFILES <<< "${PROFILES:-openai-gpt5-mini openai-gpt54-mini ollama-proxy-qwen-7b ollama-proxy-qwen-32b ollama-proxy-qwen-coder-7b ollama-proxy-qwen-coder-32b}"
rc=0
for p in "${PROFILES[@]}"; do
    args=(--profile "$p")
    case "$p" in
        openai-*) args+=(--jobs "${OPENAI_JOBS:-4}") ;;
        ollama-*) [ -n "${OLLAMA_ENDPOINT:-}" ] && args+=(--endpoint "$OLLAMA_ENDPOINT")
                  [ -n "${OLLAMA_TIMEOUT:-}" ] && args+=(--timeout "$OLLAMA_TIMEOUT")
                  args+=(--jobs "${OLLAMA_JOBS:-1}") ;;
    esac
    echo "=== $p"
    python3 -m cexval.gen_patches "${args[@]}" || rc=1
done
[ $rc -eq 0 ] || echo "some calls failed or a model was unreachable: run the script again to retry them"
exit $rc
