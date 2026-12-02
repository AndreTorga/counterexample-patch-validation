"""Counterexample input generators.

All generators start from the CVE's trigger capture (the PoC AI-SSD validates
with) and produce *related* inputs: the packets before the crashing packet are
kept verbatim (tcpdump keeps per-flow state), packets after it are dropped, and
only the crashing ("focus") packet is changed.

  G1  PoC-seeded mutation      AFL-style havoc on the focus packet: bit flips,
                               interesting 8/16/32-bit values, small arithmetic,
                               block deletion/duplication, truncation
  G1p patch-reaching havoc     the same havoc, seeded with the generated inputs
                               that execute the lines the developer fix changed
                               (measured with gcov on V+) instead of the PoC
                               alone: inputs that trigger the patch, after
                               Eberlein et al., "Which Inputs Trigger My Patch?"
  G2  vulnerability-directed   (a) capture-length sweep: the focus packet cut at
                               every length, probing each bounds check on the
                               path to the vulnerable read; (b) boundary values
                               derived from the developer fix (integer constants
                               the fix compares against, +/-1) written at the
                               input bytes that control the V- crash; (c) the
                               same for the constants the LLM patches' own
                               checks use: a patch-based description of what
                               the candidate guards, after PVDF (Sha et al.)
  G3  coverage-guided fuzzing  AFL++ on the candidate build, seeded with the
                               trigger and G1/G2 inputs; G3d directs it at the
                               fix (feedback only from the files the fix
                               changes, seeds that execute the fix, MOpt
                               mutation scheduling) (g3_afl.py)
"""
from __future__ import annotations

import random
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, List, Optional, Sequence, Tuple

from . import pcapio

INTERESTING8 = [0x00, 0x01, 0x02, 0x7F, 0x80, 0xFE, 0xFF, 0x10, 0x20, 0x40]
INTERESTING16 = [0x0000, 0x0001, 0x00FF, 0x0100, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF, 0x0200, 0x0400]
INTERESTING32 = [0, 1, 0xFF, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF]
GENERIC_BOUNDARIES = [0, 1, 2, 3, 4, 7, 8, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF,
                      0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]


@dataclass
class GenInput:
    gen: str          # SEED | G1 | G1P | G2T | G2B | G2C
    desc: str
    capture: pcapio.Capture


def focus_capture(trigger: pcapio.Capture, crashes: Callable[[pcapio.Capture], bool]) -> Tuple[pcapio.Capture, int]:
    """Shortest packet prefix of the trigger on which V- still fails (binary search;
    failing is monotone in the prefix length because tcpdump stops at the crash)."""
    n = len(trigger.packets())
    if n <= 1:
        return trigger.copy(), max(n, 1)
    lo, hi = 1, n
    if not crashes(trigger.keep_first_packets(n)):
        return trigger.copy(), n
    while lo < hi:
        mid = (lo + hi) // 2
        if crashes(trigger.keep_first_packets(mid)):
            hi = mid
        else:
            lo = mid + 1
    return trigger.keep_first_packets(lo), lo


def _focus(cap: pcapio.Capture) -> pcapio.Packet:
    return cap.packets()[-1]


def _set_len(pkt: pcapio.Packet, data: bytearray):
    pkt.data = data
    if len(data) > pkt.orig_len:
        pkt.orig_len = len(data)


# ---------------------------------------------------------------- G1: havoc
def _havoc_once(data: bytearray, rng: random.Random) -> Tuple[bytearray, str]:
    n = len(data)
    op = rng.randrange(12)
    if n == 0:
        return bytearray(rng.randbytes(rng.randint(1, 8))), "fill"
    pos = rng.randrange(n)
    if op == 0:
        b = 1 << rng.randrange(8)
        data[pos] ^= b
        return data, f"flip@{pos}"
    if op == 1:
        data[pos] = rng.choice(INTERESTING8)
        return data, f"int8@{pos}"
    if op == 2 and n >= 2:
        pos = rng.randrange(n - 1)
        v = rng.choice(INTERESTING16)
        data[pos:pos + 2] = struct.pack(">H" if rng.random() < .7 else "<H", v)
        return data, f"int16@{pos}"
    if op == 3 and n >= 4:
        pos = rng.randrange(n - 3)
        v = rng.choice(INTERESTING32)
        data[pos:pos + 4] = struct.pack(">I" if rng.random() < .7 else "<I", v)
        return data, f"int32@{pos}"
    if op == 4:
        data[pos] = (data[pos] + rng.choice([-1, 1]) * rng.randint(1, 35)) & 0xFF
        return data, f"arith8@{pos}"
    if op == 5 and n >= 2:
        pos = rng.randrange(n - 1)
        v = (struct.unpack(">H", data[pos:pos + 2])[0] + rng.choice([-1, 1]) * rng.randint(1, 35)) & 0xFFFF
        data[pos:pos + 2] = struct.pack(">H", v)
        return data, f"arith16@{pos}"
    if op == 6:
        data[pos] = rng.randrange(256)
        return data, f"rand8@{pos}"
    if op == 7 and n > 2:
        ln = rng.randint(1, max(1, min(16, n // 4)))
        del data[pos:pos + ln]
        return data, f"del{ln}@{pos}"
    if op == 8:
        ln = rng.randint(1, max(1, min(16, n // 4)))
        src = rng.randrange(n)
        chunk = data[src:src + ln]
        data[pos:pos] = chunk
        return data, f"dup{len(chunk)}@{pos}"
    if op == 9 and n > 1:
        cut = rng.randrange(1, n)
        return data[:cut], f"trunc@{cut}"
    if op == 10:
        ln = rng.randint(1, 64)
        if rng.random() < .5:
            data += _extend(bytes(data), ln)[len(data):]
        else:
            data += bytearray(rng.randbytes(ln))
        return data, f"append{ln}"
    data[pos] = rng.randrange(256)
    return data, f"rand8@{pos}"


def g1_havoc(base: pcapio.Capture, count: int, seed: int, seeds: Optional[Sequence[bytes]] = None,
             gen: str = "G1", seen: Optional[set] = None) -> Iterator[GenInput]:
    """``count`` distinct inputs, each 1, 2 or 4 stacked havoc operations applied to the
    focus packet of the PoC or, for G1p, to the focus packet of one of ``seeds``."""
    rng = random.Random(seed)
    seen = seen if seen is not None else set()
    seen.add(bytes(_focus(base).data))
    starts = list(seeds) if seeds else [bytes(_focus(base).data)]
    tries, budget = 0, count
    while count > 0 and tries < budget * 20:
        tries += 1
        cap = base.copy()
        pkt = _focus(cap)
        k = rng.randrange(len(starts))
        data = bytearray(starts[k])
        descs = [f"seed{k}"] if seeds else []
        for _ in range(1 << rng.randint(0, 2)):
            data, d = _havoc_once(data, rng)
            descs.append(d)
        if bytes(data) in seen:
            continue
        seen.add(bytes(data))
        _set_len(pkt, data)
        count -= 1
        yield GenInput(gen, "+".join(descs), cap)


# ---------------------------------------------------------------- G2a: capture-length sweep
def _extend(data: bytes, n: int) -> bytearray:
    """Lengthen a packet by n bytes, cycling its own bytes (plausible field values)."""
    src = data or b"\x00"
    return bytearray(data) + bytearray(src[i % len(src)] for i in range(n))


def g2_truncation(base: pcapio.Capture, max_points: int) -> Iterator[GenInput]:
    """Capture-length sweep. Truncation: the focus packet cut at *every* length below
    its captured length, from 0 (exhaustive up to ``max_points``; for longer packets the
    first 129 and last 64 cut points are kept and the middle is sampled evenly).
    Extension: +1..+64 bytes exhaustively, then every 16 bytes up to +512 (bounded by
    the packet's wire length), so checks on fields the PoC never reached are exercised.
    Wire length is kept >= captured length."""
    pkt0 = _focus(base)
    L = len(pkt0.data)
    if L < 1:
        return
    trunc = list(range(0, L))                         # 0: an empty capture of a non-empty packet
    if len(trunc) > max_points:
        head = list(range(0, min(L, 129)))
        tail = list(range(max(129, L - 64), L))
        room = max(0, max_points - len(head) - len(tail))
        mid_lo, mid_hi = 129, max(129, L - 64)
        mid = sorted({mid_lo + int(i * (mid_hi - mid_lo) / max(room, 1)) for i in range(room)}) if room else []
        trunc = sorted(set(head + mid + tail))
    ext_max = min(512, max(64, pkt0.orig_len - L))
    ext = list(range(1, min(64, ext_max) + 1)) + list(range(80, ext_max + 1, 16))
    for cut in trunc:
        cap = base.copy()
        pkt = _focus(cap)
        pkt.data = bytearray(pkt.data[:cut])          # a genuinely truncated capture
        yield GenInput("G2T", f"caplen={cut}/{L}", cap)
    for e in ext:
        cap = base.copy()
        pkt = _focus(cap)
        _set_len(pkt, _extend(bytes(pkt.data), e))
        yield GenInput("G2T", f"caplen={L + e}/{L}(+{e})", cap)


# ---------------------------------------------------------------- G2b: fix-derived boundary values
_INT_RE = re.compile(r"(?<![\w.])(0[xX][0-9a-fA-F]+|\d+)(?![\w.])")


def fix_constants(vminus_text: str, vplus_text: str) -> List[int]:
    """Integer constants appearing on the lines the developer fix added or changed."""
    import difflib
    a, b = vminus_text.splitlines(), vplus_text.splitlines()
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    consts = set()
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        for ln in b[j1:j2]:
            code = re.sub(r'"([^"\\]|\\.)*"', '""', ln.split("//")[0])
            code = re.sub(r"/\*.*?\*/", "", code)
            for m in _INT_RE.finditer(code):
                lit = m.group(1)
                v = int(lit, 16) if lit.lower().startswith("0x") else int(lit)
                if v <= 0xFFFFFFFF:
                    consts.add(v)
    return sorted(consts)


def sensitive_offsets(base: pcapio.Capture, differs: Callable[[pcapio.Capture], bool],
                      max_offsets: int) -> List[int]:
    """Offsets of the focus packet whose inversion changes V-'s failing behaviour."""
    L = len(_focus(base).data)
    offs = list(range(L))
    if L > max_offsets:
        step = L / max_offsets
        offs = sorted({int(i * step) for i in range(max_offsets)})
    out = []
    for i in offs:
        cap = base.copy()
        pkt = _focus(cap)
        pkt.data[i] ^= 0xFF
        if differs(cap):
            out.append(i)
    return out


def g2_llm_boundary(base: pcapio.Capture, offsets: Sequence[int], llm_consts: Sequence[int],
                    count: int, seed: int) -> Iterator[GenInput]:
    """G2c: boundary values (c-1, c, c+1) of the integer constants on the lines the LLM
    patches added that the developer fix does not use, written as 8/16/32-bit big/little-
    endian integers at the sensitive offsets. They probe the checks a candidate added
    itself, where it can differ from the developer fix."""
    rng = random.Random(seed)
    data0 = bytes(_focus(base).data)
    L = len(data0)
    vals = sorted({c + d for c in llm_consts for d in (-1, 0, 1) if 0 <= c + d <= 0xFFFFFFFF})
    items = []
    for off in offsets:
        for v in vals:
            if v <= 0xFF:
                items.append((off, 1, ">", v))
            for w in (2, 4):
                if v < 256 ** w and off + w <= L:
                    items += [(off, w, ">", v), (off, w, "<", v)]
    items = list(dict.fromkeys(items))
    rng.shuffle(items)
    seen = {data0}
    n = 0
    for off, w, en, v in items:
        if n >= count:
            break
        data = bytearray(data0)
        data[off:off + w] = struct.pack({1: "B", 2: en + "H", 4: en + "I"}[w], v)
        if bytes(data) in seen:
            continue
        seen.add(bytes(data))
        cap = base.copy()
        _focus(cap).data = data
        n += 1
        yield GenInput("G2C", f"llm:{w}{'BE' if en == '>' else 'LE'}={v:#x}@{off}", cap)


def g2_boundary(base: pcapio.Capture, offsets: Sequence[int], fix_consts: Sequence[int],
                count: int, seed: int) -> Iterator[GenInput]:
    """Boundary values written as 8/16/32-bit big/little-endian integers at sensitive
    offsets of the focus packet, from three families:
      fix  the integer constants on the lines the developer fix added, and +-1;
      rel  capture-relative lengths: the bytes left in the captured packet after the
           field and from its start, and +-1 (a length field that ends exactly at,
           just before or just past the captured data);
      gen  generic boundaries (0, 1, 0x7f, 0x80, 0xff, 0x100, ...).
    The budget is split 40/30/30 and a family's unused share goes to the others."""
    rng = random.Random(seed)
    data0 = bytes(_focus(base).data)
    L = len(data0)
    fix_vals = sorted({c + d for c in fix_consts for d in (-1, 0, 1) if 0 <= c + d <= 0xFFFFFFFF})
    gen_vals = GENERIC_BOUNDARIES
    fam = {"fix": [], "rel": [], "gen": []}

    def add(bucket, off, v):
        if v <= 0xFF:
            bucket.append((off, 1, ">", v))
        if v <= 0xFFFF and off + 2 <= L:
            bucket.append((off, 2, ">", v))
            bucket.append((off, 2, "<", v))
        if off + 4 <= L:
            bucket.append((off, 4, ">", v))
            bucket.append((off, 4, "<", v))

    for off in offsets:
        for v in fix_vals:
            add(fam["fix"], off, v)
        for v in gen_vals:
            add(fam["gen"], off, v)
        for w in (1, 2, 4):
            if off + w > L:
                continue
            for r in (L - off - w, L - off):
                for v in (r - 1, r, r + 1):
                    if 0 <= v < 256 ** w:
                        fam["rel"].append((off, w, ">", v))
                        if w > 1:
                            fam["rel"].append((off, w, "<", v))
    for k in fam:
        fam[k] = list(dict.fromkeys(fam[k]))
        rng.shuffle(fam[k])
    quota = {"fix": count * 4 // 10, "rel": count * 3 // 10}
    quota["gen"] = count - quota["fix"] - quota["rel"]
    picked = []
    for k in ("fix", "rel", "gen"):
        picked += [(k,) + x for x in fam[k][: quota[k]]]
    for k in ("fix", "rel", "gen"):          # spill unused budget
        if len(picked) >= count:
            break
        picked += [(k,) + x for x in fam[k][quota[k]: quota[k] + (count - len(picked))]]
    seen = {data0}
    for src, off, w, en, v in picked:
        fmt = {1: "B", 2: en + "H", 4: en + "I"}[w]
        data = bytearray(data0)
        data[off:off + w] = struct.pack(fmt, v)
        if bytes(data) in seen:
            continue
        seen.add(bytes(data))
        cap = base.copy()
        _focus(cap).data = data
        yield GenInput("G2B", f"{src}:{w}{'BE' if en == '>' else 'LE'}={v:#x}@{off}", cap)
