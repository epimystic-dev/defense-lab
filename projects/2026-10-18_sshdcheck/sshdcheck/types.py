"""Shared datatypes for sshdcheck.

Severity, Verdict, Finding, ScanResult, and Options are the shape
surface the rest of the package - and the lab-wide shared contract -
agrees on.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Tuple


# The files in it are parts of the configuration next to it.
DROP_IN_FOLDER = "sshd_config.d"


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
    """One rule firing against one sshd_config directive at one line."""

    rule_id: str
    severity: Severity
    message: str
    directive: str
    line: int
    path: str = ""
    hint: str = ""
    citation: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "directive": self.directive,
            "line": self.line,
            "path": self.path,
            "hint": self.hint,
            "citation": self.citation,
        }


@dataclass(frozen=True)
class NotFollowed:
    """An Include pattern that was not followed, and why."""

    path: str
    line: int
    pattern: str
    reason: str

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "line": self.line,
            "pattern": self.pattern,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class MatchBlock:
    """A Match block that holds for some connections only."""

    path: str
    line: int
    criteria: str

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "line": self.line,
            "criteria": self.criteria,
        }


@dataclass
class ScanResult:
    """The outcome of scanning one or more sshd_config files."""

    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    directives_scanned: int = 0
    verdict: Verdict = Verdict.UNKNOWN
    error: Optional[str] = None
    # Folders named by the user in which no file name was recognised.
    unmatched_folders: List[str] = field(default_factory=list)
    # Every file that was read, each one once.
    files: List[str] = field(default_factory=list)
    # The files behind these patterns are missing in the result, so it is
    # "unknown" at best.
    includes_not_followed: List[NotFollowed] = field(default_factory=list)
    match_blocks_not_judged: List[MatchBlock] = field(default_factory=list)
    # Files in sshd_config.d that the main file does not load, as far as its
    # Include lines were followed, and files that only a copy of it loads.
    files_not_loaded: List[str] = field(default_factory=list)
    # Folders sshd_config.d whose main file was not read, and the settings
    # that the files in them leave open.
    main_file_not_read: List[str] = field(default_factory=list)
    settings_left_open: List[str] = field(default_factory=list)
    # Files that hold the output of "sshd -T", which has no Match blocks.
    effective_output: List[str] = field(default_factory=list)

    @property
    def settled(self) -> bool:
        """False if a part of the configuration is missing in the result.
        A folder sshd_config.d may be empty.
        """
        return not (
            self.includes_not_followed or self.main_file_not_read
            or any(os.path.basename(os.path.abspath(folder)) != DROP_IN_FOLDER
                   for folder in self.unmatched_folders))

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value,
            "files_scanned": self.files_scanned,
            "directives_scanned": self.directives_scanned,
            "findings": [f.to_dict() for f in self.findings],
            "error": self.error,
            "files": self.files,
            "includes_not_followed": [
                n.to_dict() for n in self.includes_not_followed],
            "match_blocks_not_judged": [
                b.to_dict() for b in self.match_blocks_not_judged],
            "files_not_loaded": self.files_not_loaded,
            "main_file_not_read": self.main_file_not_read,
            "settings_left_open": self.settings_left_open,
            "unmatched_folders": self.unmatched_folders,
            "effective_output": self.effective_output,
        }


@dataclass(frozen=True)
class Options:
    """Scan-time options surfaced by the CLI."""

    strict: bool = False
    include_info: bool = False
    disabled: Tuple[str, ...] = ()
    only: Tuple[str, ...] = ()
    # A saved copy of the whole file system of the server.
    root: Optional[str] = None

    def rule_enabled(self, rule_id: str) -> bool:
        if self.only and rule_id not in self.only:
            return False
        if rule_id in self.disabled:
            return False
        return True


__all__ = [
    "DROP_IN_FOLDER",
    "Severity",
    "Verdict",
    "Finding",
    "MatchBlock",
    "NotFollowed",
    "ScanResult",
    "Options",
]
