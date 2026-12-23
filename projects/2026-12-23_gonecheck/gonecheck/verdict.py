"""From findings to answers, and from the answer to the verdict and the exit code.

    any HIGH finding                                  unhealthy         2
    no HIGH, and the answer is "cannot tell"          unknown           1, --strict: 2
    no HIGH, answer "still live" or "switched off"    needs-attention   1
    answer "gone", with INFO findings and --strict    needs-attention   1
    answer "gone"                                     healthy           0
"""

from __future__ import annotations

from typing import List, Tuple

from .rules import RULES
from .types import Answer, Finding, Options, Severity, Verdict

_STRENGTH = list(Answer).index


def answers(findings: List[Finding], things: int) -> Tuple[List[Answer], Answer]:
    """The answer for each retired thing, and the one for the run: the strongest wins."""
    each = [Answer.GONE] * things
    overall = Answer.GONE if things else Answer.CANNOT_TELL
    # GONE-000 is not a rule. Many findings can be about the same many things.
    for about, rule in dict.fromkeys((f.about, RULES.get(f.rule_id)) for f in findings):
        says = rule.says if rule else Answer.CANNOT_TELL
        if says is None:
            continue
        overall = max(overall, says, key=_STRENGTH)
        for i in range(things) if about is None else about:
            each[i] = max(each[i], says, key=_STRENGTH)
    return each, overall


def rollup(findings: List[Finding], answer: Answer, options: Options) -> Verdict:
    severities = {f.severity for f in findings}
    if Severity.HIGH in severities:
        return Verdict.UNHEALTHY
    if answer is Answer.CANNOT_TELL:
        return Verdict.UNKNOWN
    if answer is not Answer.GONE or (options.strict and findings):
        return Verdict.NEEDS_ATTENTION
    return Verdict.HEALTHY


def exit_code(verdict: Verdict, options: Options) -> int:
    worst = verdict is Verdict.UNHEALTHY or (verdict is Verdict.UNKNOWN and options.strict)
    return 2 if worst else int(verdict is not Verdict.HEALTHY)
