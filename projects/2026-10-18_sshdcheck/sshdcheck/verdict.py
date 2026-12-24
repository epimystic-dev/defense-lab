"""Verdict rollup. Severity -> verdict -> exit code mapping follows the
pattern locked by the lab's shared CONVENTIONS.md.

Rules:
  - any HIGH finding                           -> UNHEALTHY       (rc 2)
  - any MEDIUM finding, no HIGH                -> NEEDS_ATTENTION (rc 1)
  - no HIGH or MEDIUM, but a part of the
    configuration is missing here, or no
    file was scanned                           -> UNKNOWN         (rc 1)
  - only INFO findings                         -> NEEDS_ATTENTION (rc 1)
                                                   if options.strict,
                                                   else HEALTHY   (rc 0)
  - no findings at all                         -> HEALTHY         (rc 0)

With options.strict a missing part gives rc 2, whatever is found beside.
"""

from __future__ import annotations

from typing import List

from .types import Finding, Options, Severity, Verdict


def compute_verdict(
    findings: List[Finding], files_scanned: int, options: Options,
    settled: bool = True,
) -> Verdict:
    """``settled`` is False if a part of the configuration is missing, so
    that a result without findings proves nothing.
    """
    highs = [f for f in findings if f.severity is Severity.HIGH]
    if highs:
        return Verdict.UNHEALTHY
    if files_scanned == 0:
        return Verdict.UNKNOWN
    meds = [f for f in findings if f.severity is Severity.MEDIUM]
    if meds:
        return Verdict.NEEDS_ATTENTION
    if not settled:
        return Verdict.UNKNOWN
    infos = [f for f in findings if f.severity is Severity.INFO]
    if infos and options.strict:
        return Verdict.NEEDS_ATTENTION
    return Verdict.HEALTHY


def exit_code(
    verdict: Verdict, options: Options, settled: bool = True,
) -> int:
    if options.strict and not settled:
        return 2
    if verdict is Verdict.HEALTHY:
        return 0
    if verdict is Verdict.NEEDS_ATTENTION:
        return 1
    if verdict is Verdict.UNHEALTHY:
        return 2
    return 2 if options.strict else 1


__all__ = ["compute_verdict", "exit_code"]
