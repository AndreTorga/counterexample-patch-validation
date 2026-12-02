"""Counterexample minimisation (delta debugging over the bytes that differ from the PoC).

Given the PoC's focus packet d0 and a counterexample's focus packet d of the same
length, ddmin (Zeller & Hildebrandt, TSE 2002) searches a minimal subset of the
differing byte positions whose application to d0 still yields a counterexample
(V- fails, V+ clean, candidate fails). The size of that subset is the
counterexample's distance from the PoC. Inputs whose length differs from the
PoC (truncations, block insertions/deletions) are reported with their length
delta and are not minimised.
"""
from __future__ import annotations

from typing import Callable, List, Tuple


def ddmin(changes: List[int], test: Callable[[List[int]], bool], max_tests: int = 80) -> Tuple[List[int], int]:
    """Classic ddmin; ``test(subset)`` is True when the subset still reproduces."""
    n, tests = 2, 0
    cur = list(changes)
    while len(cur) >= 2 and tests < max_tests:
        chunk = max(1, len(cur) // n)
        subsets = [cur[i:i + chunk] for i in range(0, len(cur), chunk)]
        reduced = False
        for sub in subsets:
            tests += 1
            if test(sub):
                cur, n, reduced = sub, 2, True
                break
        if not reduced:
            for sub in subsets:
                comp = [c for c in cur if c not in sub]
                if not comp:
                    continue
                tests += 1
                if test(comp):
                    cur, n, reduced = comp, max(n - 1, 2), True
                    break
        if not reduced:
            if n >= len(cur):
                break
            n = min(len(cur), n * 2)
    return cur, tests


def minimize_bytes(d0: bytes, d: bytes, is_ce: Callable[[bytes], bool]) -> Tuple[int, int, bytes]:
    """Return (#differing bytes after minimisation, tests used, minimised data)."""
    if len(d0) != len(d):
        return -1, 0, d
    diff = [i for i in range(len(d)) if d[i] != d0[i]]
    if len(diff) <= 1:
        return len(diff), 0, d

    def build(sub: List[int]) -> bytes:
        b = bytearray(d0)
        for i in sub:
            b[i] = d[i]
        return bytes(b)

    best, tests = ddmin(diff, lambda sub: is_ce(build(sub)))
    return len(best), tests, build(best)
