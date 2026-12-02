"""Phase 2 prompts, rebuilt with AI-SSD's own prompt code.

The prompt is produced by AI-SSD's ``patch_generator`` functions, unchanged:
``render_system_prompt`` (tcpdump spear preamble with the CVE's CWE + the
SEARCH/REPLACE contract), ``_build_vulnerability_context`` (NVD description,
weakness class, PoC section) and ``create_patch_prompt`` (vulnerable function +
4000-char file context). The inputs AI-SSD reads from its Phase 0 CSV are
reconstructed from public sources:

  V_FUNCTION / V_FILE  FilePath at fix^ and F_NAME, extracted with AI-SSD's
                       ``_extract_function_text``
  CVE_Description/CWE  NVD record (fkie-cad/nvd-json-data-feeds mirror)
  PoC                  tcpdump reproducers are binary captures, so the PoC
                       section carries the trigger command line and a hexdump
                       of the capture (AI-SSD truncates PoCs to 3000 chars)

    python3 -m cexval.llm_prompts      # writes data/prompts/<CVE>.json
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

import yaml

from . import config
from .build import git_show
from .subjects import load_subjects

sys.path.insert(0, str(config.AISSD_PIPELINE))
import patch_generator as pg  # noqa: E402  (AI-SSD Phase 2)
from cve_aggregator.utils.cwe_lookup import get_cwe_description  # noqa: E402

NVD_META = config.DATA / "cve_meta" / "nvd_tcpdump_confirmed.json"
PROMPTS = config.DATA / "prompts"


def _apply_tcpdump_phase2():
    cfg = yaml.safe_load(open(config.AISSD_PIPELINE / "cve_aggregator" / "tcpdump_config.yaml"))
    pg._apply_phase2(cfg.get("phase2"))


def hexdump(data: bytes, width: int = 16) -> str:
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}: {hx:<{width * 3}} {asc}")
    return "\n".join(lines)


def cwe_columns(cwes):
    ids = [c for c in cwes if c.upper().startswith("CWE-")]
    desc = " | ".join(f"{c}: {get_cwe_description(c)}" for c in ids if get_cwe_description(c))
    return ",".join(ids), desc


def build_prompt(s, meta, exploits_dir: Path):
    v_file_b = git_show(s.parent, s.file_path)
    if v_file_b is None:
        return None, "vulnerable file not found at parent"
    v_file = v_file_b.decode("utf-8", "replace")
    v_func = pg._extract_function_text(v_file, s.f_name) if s.f_name else ""
    if not v_func:
        return None, f"function {s.f_name!r} not found in {s.file_path}"
    cap = git_show(s.fix_commit, s.pcap_path) or b""
    (exploits_dir / f"{s.cve}.txt").write_text(
        f"# Reproducer: tcpdump {s.flags} -r {s.pcap_path}\n"
        f"# Crafted capture ({len(cap)} bytes), hexdump:\n" + hexdump(cap) + "\n")
    cwe, cwe_desc = cwe_columns(meta.get("cwe", []))
    vuln_ctx = pg._build_vulnerability_context(s.cve, description=meta.get("description", ""),
                                               cwe=cwe, cwe_description=cwe_desc, poc_path="")
    user = pg.create_patch_prompt(s.cve, s.f_name, v_func, v_file, vuln_ctx)
    system = pg.render_system_prompt(pg.SYSTEM_PROMPT, s.cve, cwe=cwe, cwe_description=cwe_desc)
    return {"cve": s.cve, "f_name": s.f_name, "file_path": s.file_path, "cwe": cwe,
            "system": system, "user": user, "v_function_lines": v_func.count("\n") + 1}, None


def main():
    _apply_tcpdump_phase2()
    meta = json.load(open(NVD_META))
    PROMPTS.mkdir(parents=True, exist_ok=True)
    exploits = Path(tempfile.mkdtemp(prefix="cexval-exploits-"))
    pg.EXPLOITS_DIR = exploits
    ok, skipped = 0, {}
    for s in load_subjects():
        rec, err = build_prompt(s, meta.get(s.cve, {}), exploits)
        if err:
            skipped[s.cve] = err
            continue
        (PROMPTS / f"{s.cve}.json").write_text(json.dumps(rec, indent=1))
        ok += 1
    (PROMPTS / "_skipped.json").write_text(json.dumps(skipped, indent=1))
    print(f"prompts written: {ok}; skipped: {len(skipped)}")
    for k, v in skipped.items():
        print("  ", k, v)


if __name__ == "__main__":
    main()
