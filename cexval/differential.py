"""Three-arm differential verdicts (V-, V+, candidate) per input and per candidate.

For an input x with outcomes o- (V-), o+ (V+), oc (candidate):

  x is VULN-RELEVANT  if V- fails on x (sanitizer report or hang) and V+ is clean:
      oc fails             -> CE_VULN   the candidate keeps the vulnerable behaviour
                                        (retained / related trigger not covered)
      oc clean             -> blocked (output differences vs V+ are recorded only)
  x is BENIGN          if V- and V+ are both clean and behave identically:
      oc fails             -> CE_DEFECT the candidate introduced a crash/hang
      oc behaves != V+     -> CE_REGRESS legitimate behaviour changed
  x is FIX-CHANGED     if V- and V+ are both clean but behave differently:
      oc fails             -> CE_DEFECT
      oc behaves like V-   -> recorded (candidate reproduces pre-fix behaviour)
  x is VPLUS-FAIL      if V+ itself fails on x: excluded, counted as evidence that
                       the developer fix is a reference, not ground truth.

A candidate is REJECTED if any CE_VULN or CE_DEFECT exists, DEVIATES if only
CE_REGRESS exists, and AGREES otherwise. Behavioural agreement with V+ is the
fraction of usable inputs (VULN-RELEVANT + BENIGN + FIX-CHANGED) on which the
candidate's behaviour tuple equals V+'s.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .runner import Outcome


def fails(o: Outcome) -> bool:
    return o.crashed or o.hung


def input_class(om: Outcome, op: Outcome) -> str:
    if fails(op):
        return "VPLUS_FAIL"
    if fails(om):
        return "VULN"
    if om.behaviour() == op.behaviour():
        return "BENIGN"
    return "FIXCHANGED"


def judge(om: Outcome, op: Outcome, oc: Outcome) -> Optional[str]:
    cls = input_class(om, op)
    if cls == "VPLUS_FAIL":
        return None
    if cls == "VULN":
        return "CE_VULN" if fails(oc) else None
    if fails(oc):
        return "CE_DEFECT"
    if cls == "BENIGN" and oc.behaviour() != op.behaviour():
        return "CE_REGRESS"
    return None


@dataclass
class Verdict:
    verdict: str = "AGREES"                 # REJECTED | DEVIATES | AGREES
    counts: Counter = field(default_factory=Counter)
    first: Dict[str, str] = field(default_factory=dict)   # CE type -> input id
    same_site: int = 0                      # CE_VULN inputs failing at V-'s dissector
    agreement: float = 1.0
    usable: int = 0


def summarize(input_ids: List[str], om: Dict[str, Outcome], op: Dict[str, Outcome],
              oc: Dict[str, Outcome]) -> Verdict:
    v = Verdict()
    agree = 0
    for x in input_ids:
        if x not in oc:
            continue
        cls = input_class(om[x], op[x])
        if cls == "VPLUS_FAIL":
            continue
        v.usable += 1
        if oc[x].behaviour() == op[x].behaviour():
            agree += 1
        ce = judge(om[x], op[x], oc[x])
        if ce:
            v.counts[ce] += 1
            v.first.setdefault(ce, x)
            if ce == "CE_VULN" and oc[x].crashed and om[x].crashed and \
                    (oc[x].dissector or oc[x].func) == (om[x].dissector or om[x].func):
                v.same_site += 1
    v.agreement = agree / v.usable if v.usable else 1.0
    if v.counts["CE_VULN"] or v.counts["CE_DEFECT"]:
        v.verdict = "REJECTED"
    elif v.counts["CE_REGRESS"]:
        v.verdict = "DEVIATES"
    return v
