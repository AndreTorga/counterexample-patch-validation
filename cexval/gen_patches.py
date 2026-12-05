"""Generate LLM patches with the models of AI-SSD's runs, through AI-SSD's own Phase 2 code.

AI-SSD reaches its models through provider profiles (``ai-ssd/pipeline/profiles/<name>.env``):
the OpenAI API, or an Ollama server. This command loads a profile the way AI-SSD's
``run_project.sh`` does and calls AI-SSD's ``call_llm_api`` with the Phase 2 prompt of every
CVE (``data/prompts/<CVE>.json``, built with AI-SSD's prompt functions by ``cexval.llm_prompts``).
Model, temperature, token budget, context-window guard and retries are therefore AI-SSD's.
As for Claude Haiku and Sonnet, each model answers once per CVE: attempt 1 of the profile,
no feedback round.

    python3 -m cexval.gen_patches --list
    python3 -m cexval.gen_patches --profile openai-gpt5-mini --jobs 4
    python3 -m cexval.gen_patches --profile ollama-proxy-qwen-coder-7b \\
        --endpoint http://localhost:11434/api/chat --timeout 1800     # a local Ollama

Secrets, as in AI-SSD: OPENAI_API_KEY or the file ai-ssd/pipeline/API-openai-key; for an
Ollama proxy that needs them, OLLAMA_USERNAME and OLLAMA_PASSWORD or the file
ai-ssd/pipeline/API-ollama-proxy (one line, user:password). Secrets are never written out.

Answers go to data/llm_responses/<model>/<CVE>.txt, where the campaign picks them up as
candidate llm:<model>; _model.json records where they came from and _calls.jsonl logs every
call. CVEs that already have an answer are skipped, so an interrupted run resumes. A prompt
the model's context window cannot hold, or an empty answer, is stored as an empty answer:
the patch then counts as not applied, as it would in AI-SSD. A failed call (timeout,
connection, rate limit) stores nothing, and the next run retries it; a CVE whose call times
out three times gets an empty answer.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse, urlunparse

from . import config

PROFILES = config.AISSD_PIPELINE / "profiles"
# Models AI-SSD has no profile for, reached through AI-SSD's own OpenAI path at the provider's
# OpenAI-compatible endpoint. The key is read from the named environment variable, never written out.
# Claude 5.x rejects a custom temperature, so it keeps the provider default, as AI-SSD does for
# reasoning models. Gemini: pick the exact model with --model.
EXTRA_PROFILES: Dict[str, Dict[str, str]] = {
    "claude-haiku": {"LLM_PROVIDER": "openai", "LLM_OPENAI_BASE_URL": "https://api.anthropic.com/v1/",
                     "LLM_API_KEY_ENV": "ANTHROPIC_API_KEY", "LLM_DEFAULT_SAMPLING": "1",
                     "LLM_MODELS_BY_ATTEMPT": "claude-haiku-5-5"},
    "claude-sonnet": {"LLM_PROVIDER": "openai", "LLM_OPENAI_BASE_URL": "https://api.anthropic.com/v1/",
                      "LLM_API_KEY_ENV": "ANTHROPIC_API_KEY", "LLM_DEFAULT_SAMPLING": "1",
                      "LLM_MODELS_BY_ATTEMPT": "claude-sonnet-5-5"},
    "gemini": {"LLM_PROVIDER": "openai",
               "LLM_OPENAI_BASE_URL": "https://generativelanguage.googleapis.com/v1beta/openai/",
               "LLM_API_KEY_ENV": "GEMINI_API_KEY", "LLM_MODELS_BY_ATTEMPT": "gemini-flash-latest"},
}
PROMPTS = config.DATA / "prompts"
RESPONSES = config.DATA / "llm_responses"
# AI-SSD's current campaign (uniform profiles: one model on all attempts), run_all.sh defaults
CAMPAIGN = ["openai-gpt5-mini", "openai-gpt54-mini", "ollama-proxy-qwen-7b", "ollama-proxy-qwen-32b",
            "ollama-proxy-qwen-coder-7b", "ollama-proxy-qwen-coder-32b"]


def read_profile(name: str) -> Dict[str, str]:
    """The variables a profile exports (``export KEY="value"`` lines)."""
    if name in EXTRA_PROFILES:
        return dict(EXTRA_PROFILES[name])
    path = PROFILES / f"{name}.env"
    if not path.exists():
        raise SystemExit(f"no profile {name!r} in {PROFILES} or {sorted(EXTRA_PROFILES)} (see --list)")
    env: Dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].lstrip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key.strip()):
            continue
        try:
            parts = shlex.split(val, comments=True)
        except ValueError:
            parts = [val.strip().strip("\"'")]
        env[key.strip()] = parts[0] if parts else ""
    return env


def first_model(env: Dict[str, str]) -> str:
    sched = [m.strip() for m in env.get("LLM_MODELS_BY_ATTEMPT", "").split(",") if m.strip()]
    return sched[0] if sched else env.get("LLM_OPENAI_MODEL") or env.get("LLM_MODEL") or ""


def tag_for(model: str) -> str:
    """Folder name for a model: qwen2.5-coder:7b -> qwen2.5-coder-7b."""
    return re.sub(r"[^a-z0-9.]+", "-", model.lower()).strip("-.")


def list_profiles():
    print(f"AI-SSD profiles in {PROFILES} (attempt-1 model is the one used here):\n")
    for name in [p.stem for p in sorted(PROFILES.glob("*.env"))] + list(EXTRA_PROFILES):
        env = read_profile(name)
        sched = [m.strip() for m in env.get("LLM_MODELS_BY_ATTEMPT", "").split(",") if m.strip()]
        mark = "*" if name in CAMPAIGN else " "
        ramp = "" if len(set(sched)) <= 1 else f"   (ramp: {' > '.join(sched)})"
        print(f" {mark} {name:30s} {env.get('LLM_PROVIDER', '?'):7s} {first_model(env)}{ramp}")
    print("\n * AI-SSD's current campaign (run_all.sh defaults); claude-haiku, claude-sonnet and gemini come last")


def load_secrets(provider: str):
    """Fill secrets from AI-SSD's secret files when the environment does not set them."""
    pdir = config.AISSD_PIPELINE
    if provider == "openai" and not os.environ.get("OPENAI_API_KEY"):
        f = pdir / "API-openai-key"
        if f.exists() and f.read_text().strip():
            os.environ["OPENAI_API_KEY"] = f.read_text().strip()
    if provider == "ollama" and not (os.environ.get("OLLAMA_USERNAME") and os.environ.get("OLLAMA_PASSWORD")):
        f = pdir / "API-ollama-proxy"
        if f.exists():
            user, _, pw = f.read_text().strip().splitlines()[0].partition(":")
            if user and pw:
                os.environ["OLLAMA_USERNAME"], os.environ["OLLAMA_PASSWORD"] = user, pw


def ollama_check(endpoint: str, model: str, auth) -> Optional[str]:
    """None if the server answers and has the model, else what is wrong."""
    import requests
    u = urlparse(endpoint)
    tags = urlunparse((u.scheme, u.netloc, "/api/tags", "", "", ""))
    try:
        r = requests.get(tags, timeout=15, auth=auth)
        r.raise_for_status()
    except Exception as e:  # noqa: BLE001
        return f"cannot reach the Ollama server at {u.scheme}://{u.netloc} ({e.__class__.__name__}: {e})"
    names = {m.get("name", "") for m in r.json().get("models", [])}
    want = model if ":" in model else model + ":latest"
    if want not in names:
        return (f"the Ollama server at {u.scheme}://{u.netloc} has no model {model!r}"
                + (" (run: ollama pull " + model + ")" if u.hostname in ("localhost", "127.0.0.1") else ""))
    return None


def redact(text):
    """Error texts go to _calls.jsonl: keep API keys and URL credentials out of them."""
    if not text:
        return text
    text = re.sub(r"sk-[A-Za-z0-9_\-]{6,}", "sk-***", str(text))
    return re.sub(r"//[^/@\s:]+:[^/@\s]+@", "//***@", text)


def is_timeout(err) -> bool:
    return bool(err) and ("timeout" in str(err).lower() or "timed out" in str(err).lower())


def aissd_commit() -> str:
    try:
        return subprocess.run(["git", "-C", str(config.AISSD_ROOT), "rev-parse", "HEAD"], capture_output=True,
                              text=True, timeout=10).stdout.strip()
    except Exception:  # noqa: BLE001
        return ""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", help="AI-SSD profile name (see --list)")
    ap.add_argument("--list", action="store_true", help="list AI-SSD's profiles and exit")
    ap.add_argument("--endpoint", help="Ollama chat endpoint instead of the profile's, "
                                       "e.g. http://localhost:11434/api/chat")
    ap.add_argument("--model", help="model instead of the profile's attempt-1 model")
    ap.add_argument("--tag", help="folder under data/llm_responses (default: derived from the model)")
    ap.add_argument("--only", default="", help="comma-separated CVEs (default: every prompt)")
    ap.add_argument("--jobs", type=int, default=1, help="calls in parallel (OpenAI: 4 is fine; local Ollama: 1)")
    ap.add_argument("--timeout", type=int, help="wall-clock cap per call in seconds (AI-SSD's default: 600)")
    ap.add_argument("--dry-run", action="store_true", help="show what would be generated and exit")
    args = ap.parse_args(argv)
    if args.list:
        list_profiles()
        return 0
    if not args.profile:
        ap.error("--profile is required (see --list)")

    env = read_profile(args.profile)
    if args.endpoint:
        env["LLM_ENDPOINT"] = args.endpoint
    if args.model:
        env["LLM_MODELS_BY_ATTEMPT"] = args.model
    if args.timeout:
        env["LLM_TIMEOUT"] = str(args.timeout)
    provider = env.get("LLM_PROVIDER", "").lower()
    model = first_model(env)
    if provider not in ("openai", "ollama") or not model:
        raise SystemExit(f"profile {args.profile}: provider {provider!r}, model {model!r}: nothing to do")
    tag = args.tag or tag_for(model)
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", tag):
        raise SystemExit(f"bad tag {tag!r}: use lower-case letters, digits, '.' and '-'")

    out = RESPONSES / tag
    meta_path = out / "_model.json"
    if meta_path.exists() and json.loads(meta_path.read_text()).get("model") != model:
        raise SystemExit(f"{out} holds answers of {json.loads(meta_path.read_text()).get('model')!r}, "
                         f"not {model!r}: use another --tag")
    only = {c for c in args.only.split(",") if c}
    prompts = [p for p in sorted(PROMPTS.glob("CVE-*.json")) if not only or p.stem in only]
    todo = [p for p in prompts if not (out / f"{p.stem}.txt").exists()]
    where = env.get("LLM_ENDPOINT", "") if provider == "ollama" else (env.get("LLM_OPENAI_BASE_URL") or "OpenAI API")
    print(f"profile {args.profile}: {provider} {model} via {where}\n"
          f"  -> data/llm_responses/{tag}/   {len(prompts) - len(todo)} answered, {len(todo)} to go", flush=True)
    if args.dry_run or not todo:
        return 0

    # As `source profiles/<name>.env` in run_project.sh: AI-SSD reads its settings from these.
    os.environ.update(env)
    os.environ.setdefault("SSD_GPU_SLOTS", str(max(1, args.jobs)))  # skip AI-SSD's GPU probe
    os.environ.setdefault("SSD_GPU_LOCK_DIR", str(config.WORK / "aissd-locks"))  # not inside the submodule
    Path(os.environ["SSD_GPU_LOCK_DIR"]).mkdir(parents=True, exist_ok=True)
    if env.get("LLM_API_KEY_ENV"):        # a provider with its own key (Gemini): never AI-SSD's OpenAI key
        key = os.environ.get(env["LLM_API_KEY_ENV"], "")
        if not key:
            raise SystemExit(f"set {env['LLM_API_KEY_ENV']} for profile {args.profile}")
        os.environ["OPENAI_API_KEY"] = key
    else:
        load_secrets(provider)
    sys.path.insert(0, str(config.AISSD_PIPELINE))
    import patch_generator as pg  # noqa: E402  (reads the profile from the environment)

    if env.get("LLM_DEFAULT_SAMPLING") == "1":
        # The model rejects a custom temperature (Claude 5.x): send it the way AI-SSD sends its
        # reasoning models, the provider's default sampling and max_completion_tokens.
        _reasoning = pg._is_openai_reasoning_model
        pg._is_openai_reasoning_model = lambda m: m == model or _reasoning(m)
    if provider == "openai":
        try:
            import openai  # noqa: F401
        except ImportError:
            raise SystemExit("the OpenAI client is missing: pip install openai")
        if not pg.OPENAI_API_KEY:
            raise SystemExit("no OpenAI key: set OPENAI_API_KEY or write it to ai-ssd/pipeline/API-openai-key")
    if provider == "ollama":
        problem = ollama_check(pg.API_ENDPOINT, model, pg.OLLAMA_AUTH)
        if problem:
            raise SystemExit(problem)

    out.mkdir(parents=True, exist_ok=True)
    info = {"profile": args.profile, "provider": provider, "model": model,
            "endpoint": redact(pg.API_ENDPOINT if provider == "ollama" else (pg.OPENAI_BASE_URL or "api.openai.com")),
            "temperature": None if provider == "openai" and pg._is_openai_reasoning_model(model) else pg.LLM_TEMPERATURE,
            "max_tokens": pg.LLM_MAX_TOKENS, "num_ctx": pg.NUM_CTX if provider == "ollama" else None,
            "timeout_s": pg.API_TIMEOUT, "attempt": 1, "feedback_rounds": 0,
            "ai_ssd_commit": aissd_commit(), "generated_by": "cexval.gen_patches"}
    meta_path.write_text(json.dumps(info, indent=1) + "\n")
    # a call that times out twice is unlikely to finish: the third timeout stores an empty answer
    timeouts: Dict[str, int] = {}
    if (out / "_calls.jsonl").exists():
        for line in (out / "_calls.jsonl").read_text().splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("status") == "error" and is_timeout(r.get("error")):
                timeouts[r["cve"]] = timeouts.get(r["cve"], 0) + 1

    lock = threading.Lock()
    log = (out / "_calls.jsonl").open("a")
    counts = {"ok": 0, "empty": 0, "context": 0, "timeout": 0, "error": 0}
    t_start = time.monotonic()

    def one(p: Path) -> str:
        d = json.loads(p.read_text())
        t0 = time.monotonic()
        try:
            text, meta = pg.call_llm_api(model, d["user"], system_prompt=d["system"], model_override=model)
        except Exception as e:  # noqa: BLE001  (missing SDK, bad key, ...)
            text, meta = None, {"success": False, "error": f"{e.__class__.__name__}: {e}"[:400]}
        if meta.get("success") and text and text.strip():
            status = "ok"
        elif meta.get("success"):
            status = "empty"
        elif meta.get("context_skip"):
            status = "context"
        elif is_timeout(meta.get("error")) and timeouts.get(p.stem, 0) >= 2:
            status = "timeout"
        else:
            status = "error"
        if status != "error":                      # atomic: an interrupted write leaves no answer
            tmp = out / f".{p.stem}.txt.tmp"
            tmp.write_text(text or "")
            os.replace(tmp, out / f"{p.stem}.txt")
        rec = {"cve": p.stem, "status": status, "model": meta.get("model", model), "profile": args.profile,
               "error": redact(meta.get("error")), "prompt_tokens": meta.get("prompt_tokens"),
               "est_prompt_tokens": meta.get("est_prompt_tokens"), "response_tokens": meta.get("response_tokens"),
               "retries": meta.get("retries"), "seconds": round(time.monotonic() - t0, 1),
               "at": time.strftime("%Y-%m-%dT%H:%M:%S")}
        with lock:
            counts[status] += 1
            log.write(json.dumps(rec) + "\n")
            log.flush()
            done = sum(counts.values())
            note = "" if status == "ok" else f"  {status}: {str(rec['error'] or '')[:120]}"
            print(f"[{done}/{len(todo)}] {p.stem} {status} {rec['seconds']}s"
                  f" tokens={rec['prompt_tokens']}/{rec['response_tokens']}{note}", flush=True)
        return status

    ex = ThreadPoolExecutor(max_workers=max(1, args.jobs))
    try:
        for f in as_completed([ex.submit(one, p) for p in todo]):
            f.result()
    except KeyboardInterrupt:
        with lock:
            log.close()
        print("\ninterrupted: the answers so far are kept; run the same command to continue", flush=True)
        os._exit(130)
    ex.shutdown()
    log.close()
    mins = (time.monotonic() - t_start) / 60
    print(f"done in {mins:.1f} min: {counts['ok']} answers, {counts['empty']} empty, "
          f"{counts['context']} too long for the model, {counts['timeout']} given up after three timeouts, "
          f"{counts['error']} failed", flush=True)
    if counts["error"]:
        print("failed calls stored nothing: run the same command again to retry them", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
