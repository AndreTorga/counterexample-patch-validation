"""Polarity-aware, security-aware mutants of the developer fix (positive controls).

Real LLM patches have no ground truth: when the counterexample search finds
nothing we cannot tell a correct patch from a missed defect. Following
security-aware mutation testing (Loise et al., ICSTW'17) we derive
*known-weakened* patches by mutating only the lines the developer fix added or
changed. Every operator is **polarity-aware**: it only ever makes a check
*more permissive*, so a mutant lets through a superset of the inputs V+ lets
through -- it is either equivalent to V+ or strictly weaker, never stricter.

  DG  drop one guard the fix added: an ND_TCHECK*/ND_TTEST* statement or an
      `if` whose body bails out (goto/return/break/continue)
  RH  revert one hunk of a multi-hunk fix (partial fix)
  BW  weaken one bound:
        bail-out condition   <= -> <,  >= -> >,  x < K -> x < K-1,  x > K -> x > K+1
        acceptance condition <  -> <=, >  -> >=, x <= K -> x <= K+1, x >= K -> x >= K-1
        ND_TCHECK2/ND_TTEST2 length N -> N-1 (checks one byte less)
  DD  drop one operand of a bail-out `||` or of an acceptance `&&`

Mutants identical to V+ or V-, or to another mutant, are discarded; mutants
that do not compile are reported as stillborn. Survivors may still be
*equivalent* (the weakened check is redundant), so discovery rates computed
over them are lower bounds.
"""
from __future__ import annotations

import difflib
import random
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

GUARD_CALL = re.compile(r"^\s*(ND_TCHECK\w*|TCHECK\w*|ND_TTEST\w*)\s*\(.*\)\s*;\s*(/\*.*\*/)?\s*$")
EXIT_STMT = re.compile(r"^\s*(goto\s+\w+|return\b[^;]*|break|continue)\s*;")
EXIT_ANY = re.compile(r"\b(goto\s+\w+|return\b|break\s*;|continue\s*;)")
COND_HEAD = re.compile(r"^(\s*(?:}\s*)?(?:else\s+)?)(if|while|for)\s*\(")
LEN_MACRO = re.compile(r"\b(ND_TCHECK2|ND_TTEST2|TCHECK2|ND_BYTES_AVAILABLE_AFTER|ND_TCHECK_LEN|ND_TTEST_LEN)\s*\(")
INT_LIT = re.compile(r"(0[xX][0-9a-fA-F]+|\d+)([uUlL]*)(?![\w.])")


@dataclass
class Mutant:
    mid: str           # e.g. "DG3"
    operator: str      # DG | RH | BW | DD
    file: str          # repository-relative path
    content: str       # mutated file content
    line: int          # 1-based line in V+ file that was mutated
    description: str


def _code_mask(lines: List[str]) -> List[List[bool]]:
    """Per character: True if it is code (not inside a comment or a string/char literal)."""
    masks, in_block = [], False
    for ln in lines:
        m = [True] * len(ln)
        i, in_str = 0, None
        while i < len(ln):
            c = ln[i]
            if in_block:
                m[i] = False
                if ln.startswith("*/", i):
                    if i + 1 < len(ln):
                        m[i + 1] = False
                    in_block = False
                    i += 2
                    continue
            elif in_str:
                m[i] = False
                if c == "\\":
                    if i + 1 < len(ln):
                        m[i + 1] = False
                    i += 2
                    continue
                if c == in_str:
                    in_str = None
            elif ln.startswith("/*", i):
                in_block = True
                m[i] = False
                if i + 1 < len(ln):
                    m[i + 1] = False
                i += 2
                continue
            elif ln.startswith("//", i):
                for k in range(i, len(ln)):
                    m[k] = False
                break
            elif c in "\"'":
                in_str = c
                m[i] = False
            i += 1
        masks.append(m)
    return masks


def _added_lines(vminus: List[str], vplus: List[str]):
    sm = difflib.SequenceMatcher(a=vminus, b=vplus, autojunk=False)
    added, hunks = [], []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        hunks.append((i1, i2, j1, j2))
        added.extend(range(j1, j2))
    return added, hunks


def _block_end(lines: List[str], start: int) -> Optional[int]:
    depth, seen = 0, False
    for k in range(start, min(len(lines), start + 80)):
        depth += lines[k].count("{") - lines[k].count("}")
        seen |= "{" in lines[k]
        if seen and depth <= 0:
            return k
    return None


def _match_paren(s: str, open_idx: int) -> Optional[int]:
    depth = 0
    for k in range(open_idx, len(s)):
        if s[k] == "(":
            depth += 1
        elif s[k] == ")":
            depth -= 1
            if depth == 0:
                return k
    return None


def _split_top_level(cond: str, op: str) -> List[str]:
    parts, depth, cur, i = [], 0, "", 0
    while i < len(cond):
        c = cond[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if depth == 0 and cond.startswith(op, i):
            parts.append(cur)
            cur = ""
            i += len(op)
            continue
        cur += c
        i += 1
    parts.append(cur)
    return parts


def _negated_at(cond: str, pos: int) -> bool:
    """True if position pos lies inside a parenthesised group preceded by '!'."""
    stack = []
    for k, ch in enumerate(cond[:pos]):
        if ch == "(":
            j = k - 1
            while j >= 0 and cond[j] == " ":
                j -= 1
            stack.append(j >= 0 and cond[j] == "!")
        elif ch == ")" and stack:
            stack.pop()
    return any(stack)


def _condition(lines: List[str], j: int, added: set) -> Optional[Tuple[int, int, str]]:
    """(start, end, polarity) of a single-line if/while/for condition on line j."""
    ln = lines[j]
    m = COND_HEAD.match(ln)
    if not m:
        return None
    op = ln.index("(", m.end() - 1)
    cl = _match_paren(ln, op)
    if cl is None:
        return None
    kw = m.group(2)
    start, end = op + 1, cl
    if kw == "for":
        parts = ln[start:end].split(";")
        if len(parts) != 3:
            return None
        start = start + len(parts[0]) + 1
        end = start + len(parts[1])
        return start, end, "accept"
    if kw == "while":
        return start, end, "accept"
    rest = ln[cl + 1:].strip()
    if EXIT_STMT.match(rest):
        return start, end, "bail"
    if rest.startswith("{"):
        e = _block_end(lines, j)
        body = "".join(lines[j + 1:e]) if e is not None else ""
        return start, end, ("bail" if EXIT_ANY.search(body) else "accept")
    if rest == "" and j + 1 < len(lines):
        nxt = lines[j + 1].strip()
        if nxt == "{":
            e = _block_end(lines, j + 1)
            body = "".join(lines[j + 2:e]) if e is not None else ""
            return start, end, ("bail" if EXIT_ANY.search(body) else "accept")
        return start, end, ("bail" if EXIT_STMT.match(lines[j + 1]) else "accept")
    return start, end, "accept"


def _weaken_comparisons(ln: str, mask: List[bool], start: int, end: int, pol: str):
    """Yield (new_line, description) for every bound-weakening edit in ln[start:end]."""
    cond = ln[start:end]
    for mt in re.finditer(r"<=|>=|<<|>>|->|<|>", cond):
        tok, s = mt.group(0), mt.start()
        a = start + s
        if tok in ("<<", ">>", "->") or not mask[a] or _negated_at(cond, s):
            continue
        after = cond[s + len(tok):]
        lit = INT_LIT.match(after.lstrip())
        lit_pos = a + len(tok) + (len(after) - len(after.lstrip()))
        if pol == "bail":
            if tok in ("<=", ">="):
                rep = tok[0]
                yield ln[:a] + rep + ln[a + 2:], f"bail {tok} -> {rep}"
            elif lit:
                v = int(lit.group(1), 0) if lit.group(1).lower().startswith("0x") else int(lit.group(1))
                nv = v - 1 if tok == "<" else v + 1
                if nv >= 0:
                    nl = hex(nv) if lit.group(1).lower().startswith("0x") else str(nv)
                    yield (ln[:lit_pos] + nl + ln[lit_pos + len(lit.group(1)):],
                           f"bail x {tok} {lit.group(1)} -> x {tok} {nl}")
        else:
            if tok in ("<", ">"):
                yield ln[:a] + tok + "=" + ln[a + 1:], f"accept {tok} -> {tok}="
            elif lit:
                v = int(lit.group(1), 0) if lit.group(1).lower().startswith("0x") else int(lit.group(1))
                nv = v + 1 if tok == "<=" else v - 1
                if nv >= 0:
                    nl = hex(nv) if lit.group(1).lower().startswith("0x") else str(nv)
                    yield (ln[:lit_pos] + nl + ln[lit_pos + len(lit.group(1)):],
                           f"accept x {tok} {lit.group(1)} -> x {tok} {nl}")


def _weaken_len_macros(ln: str, mask: List[bool]):
    """ND_TCHECK2/ND_TTEST2(p, N) -> N-1: the check covers one byte less."""
    for mt in LEN_MACRO.finditer(ln):
        if not mask[mt.start()]:
            continue
        op = mt.end() - 1
        cl = _match_paren(ln, op)
        if cl is None:
            continue
        args = ln[op + 1:cl]
        parts = _split_top_level(args, ",")
        if len(parts) < 2:
            continue
        last = parts[-1]
        s = op + 1 + len(",".join(parts[:-1])) + 1
        core = last.strip()
        lit = INT_LIT.fullmatch(core)
        if lit:
            v = int(core, 0) if core.lower().startswith("0x") else int(lit.group(1))
            if v <= 0:
                continue
            new_arg = last.replace(core, str(v - 1), 1)
        else:
            new_arg = last.replace(core, f"({core}) - 1", 1)
        yield ln[:s] + new_arg + ln[cl:], f"{mt.group(1)} length {core} -> {new_arg.strip()}"


def generate(path: str, vminus_text: str, vplus_text: str) -> List[Mutant]:
    vm = vminus_text.splitlines(keepends=True)
    vp = vplus_text.splitlines(keepends=True)
    added, hunks = _added_lines(vm, vp)
    added_set = set(added)
    masks = _code_mask(vp)
    out: List[Mutant] = []

    def emit(op, new_lines, line, desc):
        out.append(Mutant("", op, path, "".join(new_lines), line + 1, desc))

    for j in added:
        ln = vp[j]
        if ln.lstrip().startswith("#"):
            continue
        # DG: drop a guard the fix added
        if GUARD_CALL.match(ln):
            emit("DG", vp[:j] + vp[j + 1:], j, f"drop guard: {ln.strip()[:80]}")
        cond = _condition(vp, j, added_set)
        if cond and cond[2] == "bail" and COND_HEAD.match(ln).group(2) == "if":
            rest = ln[_match_paren(ln, ln.index("(", COND_HEAD.match(ln).end() - 1)) + 1:].strip()
            if EXIT_STMT.match(rest):
                emit("DG", vp[:j] + vp[j + 1:], j, f"drop guard: {ln.strip()[:80]}")
            elif rest.startswith("{") or (rest == "" and j + 1 < len(vp) and vp[j + 1].strip() == "{"):
                e = _block_end(vp, j)
                if e is not None and all(k in added_set for k in range(j, e + 1)):
                    emit("DG", vp[:j] + vp[e + 1:], j, f"drop guard block: {ln.strip()[:80]}")
            elif rest == "" and (j + 1) in added_set and EXIT_STMT.match(vp[j + 1]):
                emit("DG", vp[:j] + vp[j + 2:], j, f"drop guard: {ln.strip()[:60]} {vp[j + 1].strip()[:30]}")
        # BW: weaken a bound (comparisons in conditions, length arguments of check macros)
        if cond:
            for new, d in _weaken_comparisons(ln, masks[j], cond[0], cond[1], cond[2]):
                emit("BW", vp[:j] + [new] + vp[j + 1:], j, f"{d}: {ln.strip()[:60]}")
            # DD: drop an operand of a bail-out '||' or an acceptance '&&'
            cstr = ln[cond[0]:cond[1]]
            op = "||" if cond[2] == "bail" else "&&"
            parts = _split_top_level(cstr, op)
            if len(parts) >= 2:
                for k in range(len(parts)):
                    rest_c = op.join(p for t, p in enumerate(parts) if t != k).strip()
                    new = ln[:cond[0]] + rest_c + ln[cond[1]:]
                    emit("DD", vp[:j] + [new] + vp[j + 1:], j,
                         f"drop operand {k + 1}/{len(parts)} of {cond[2]} '{op}': {ln.strip()[:60]}")
        for new, d in _weaken_len_macros(ln, masks[j]):
            emit("BW", vp[:j] + [new] + vp[j + 1:], j, f"{d}: {ln.strip()[:60]}")

    # RH: revert one hunk of a multi-hunk fix
    if len(hunks) >= 2:
        for (i1, i2, j1, j2) in hunks:
            emit("RH", vp[:j1] + vm[i1:i2] + vp[j2:], j1, f"revert hunk at V+ line {j1 + 1}")

    seen = {vplus_text, vminus_text}
    uniq: List[Mutant] = []
    for mu in out:
        if mu.content in seen:
            continue
        seen.add(mu.content)
        uniq.append(mu)
    return uniq


def sample(mutants: List[Mutant], k: int, seed: int) -> List[Mutant]:
    """Operator-stratified sample of at most k mutants (round-robin over operators); k <= 0
    keeps every mutant. The order does not depend on k, so a mutant keeps its id."""
    if k <= 0:
        k = len(mutants)
    rng = random.Random(seed)
    by_op: Dict[str, List[Mutant]] = {}
    for mu in mutants:
        by_op.setdefault(mu.operator, []).append(mu)
    for v in by_op.values():
        rng.shuffle(v)
    order = ["DG", "BW", "RH", "DD"]
    picked: List[Mutant] = []
    while len(picked) < k and any(by_op.values()):
        for op in order:
            if by_op.get(op) and len(picked) < k:
                picked.append(by_op[op].pop())
    for i, mu in enumerate(picked):
        mu.mid = f"{mu.operator}{i}"
    return picked
