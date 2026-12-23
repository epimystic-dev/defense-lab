"""Shared datatypes for headerscheck."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Set, Tuple


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    INFO = "INFO"


class Verdict(str, Enum):
    HEALTHY = "healthy"
    NEEDS_ATTENTION = "needs-attention"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Finding:
    """One rule firing against one response."""

    rule_id: str
    severity: Severity
    message: str
    header: str
    path: str = ""
    hint: str = ""
    citation: str = ""
    # Which response of the file: its position, from 0, and its address
    # without user name, query string and fragment. None and "" when the
    # finding is about the file as a whole or the address is unknown.
    entry: Optional[int] = None
    url: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "header": self.header,
            "path": self.path,
            "hint": self.hint,
            "citation": self.citation,
            "entry": self.entry,
            "url": self.url,
        }


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    responses_scanned: int = 0
    verdict: Verdict = Verdict.UNKNOWN
    error: Optional[str] = None
    # Blocks that are not the site's answer (1xx, proxy tunnel).
    interim_skipped: int = 0
    # Files of a directory scan that hold no response.
    files_skipped: int = 0
    # For the scanner and the text report only, not part of the JSON.
    no_response: bool = False
    multi_response_paths: Set[str] = field(default_factory=set)

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value,
            "files_scanned": self.files_scanned,
            "responses_scanned": self.responses_scanned,
            "files_skipped": self.files_skipped,
            "interim_skipped": self.interim_skipped,
            "findings": [f.to_dict() for f in self.findings],
            "error": self.error,
        }


@dataclass(frozen=True)
class Options:
    strict: bool = False
    include_info: bool = False
    disabled: Tuple[str, ...] = ()
    only: Tuple[str, ...] = ()
    # Operators can declare upfront whether the captured response was
    # over HTTPS. When unknown, header-URL-side scheme inference is
    # applied by the parser; fallback is HTTPS.
    assume_https: Optional[bool] = None

    def rule_enabled(self, rule_id: str) -> bool:
        if self.only and rule_id not in self.only:
            return False
        if rule_id in self.disabled:
            return False
        return True


__all__ = [
    "Severity",
    "Verdict",
    "Finding",
    "ScanResult",
    "Options",
]
