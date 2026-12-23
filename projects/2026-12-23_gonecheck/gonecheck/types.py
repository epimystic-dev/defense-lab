"""Shared datatypes for gonecheck, and the one way to write a day."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    INFO = "INFO"


class Verdict(str, Enum):
    HEALTHY = "healthy"
    NEEDS_ATTENTION = "needs-attention"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


class Answer(str, Enum):
    """The answer to "is it gone?", weakest first: the strongest one wins."""

    GONE = "gone"
    CANNOT_TELL = "cannot tell"
    SWITCHED_OFF = "switched off"
    STILL_LIVE = "still live"


class State(str, Enum):
    LIVE = "live"       # it acts, or can act without anybody touching it
    OFF = "off"         # complete, switched off, and can be switched on again
    TRACE = "trace"     # history: it proves that the thing existed


KINDS = ("dns", "jobs", "logins", "config", "list")

# What an entry is, where the rules have to tell it from the others.
COMMENT = "a comment"
REMARK = "a remark"
UNREAD = "a line that was not understood"


class InputError(Exception):
    """An input or an option that cannot be used. The run ends with exit code 2."""


@dataclass(frozen=True)
class Entry:
    """One thing read from a file: a record, a job, a key, an account, a row."""

    kind: str
    path: str
    line: int
    state: State
    what: str                               # phrase for messages, never file content
    text: str = ""                          # searched for names
    subject: str = ""                       # the entry's own name
    owner: str = ""                         # DNS only: the complete owner name
    rtype: str = ""                         # DNS only: the record type
    data_names: Tuple[str, ...] = ()        # DNS only: complete names in the data
    data_nets: Tuple[object, ...] = ()      # DNS only: the address in the data
    key: str = ""                           # identity, to compare old and new copies
    why: str = ""                           # the reason for the state, for messages


@dataclass(frozen=True)
class Gap:
    """A part of a file that was not understood or not followed."""

    line: int
    why: str
    wants: str = ""                         # the file that an $INCLUDE line asks for


@dataclass
class Reading:
    """What one file says."""

    path: str
    kind: str
    entries: List[Entry] = field(default_factory=list)
    gaps: List[Gap] = field(default_factory=list)
    zones: List[str] = field(default_factory=list)      # DNS only: zones it holds
    cuts: List[str] = field(default_factory=list)       # DNS only: zones it delegates
    rows: List[object] = field(default_factory=list)    # tables only

    def add(self, line: int, state: State, what: str, text: str = "", subject: str = "",
            key: str = "", why: str = "", **more: object) -> None:
        self.entries.append(Entry(self.kind, self.path, line, state, what, text, subject,
                                  key=key, why=why, **more))

    def add_lines(self, lines: List[str], wanted: str,
                  read: Callable[[str, bool], Optional[Tuple[object, ...]]]) -> None:
        """A file in which every line stands for itself. `read` gets a line without the
        comment sign, and whether there was one, and returns what add() needs, or None."""
        for number, raw in enumerate(lines, 1):
            line = raw.strip(" \t")
            commented = line.startswith("#")
            found = read(line.lstrip("# \t") if commented else line, commented) if line else None
            if found:
                self.add(number, *found)
            elif commented:
                self.add(number, State.TRACE, COMMENT, line)
            elif line:
                self.unread(number, wanted, line)

    def unread(self, line: int, why: str, text: str) -> None:
        """Keep a line that was not understood as a gap and, so that a name in it is
        still found, as a live entry."""
        self.gaps.append(Gap(line, why))
        self.add(line, State.LIVE, UNREAD, text, key=text)

    def unread_lines(self, lines: List[str], first: int, last: int, why: str) -> None:
        """The same for something that takes several lines of the file."""
        for number in range(first, last + 1):
            if lines[number - 1].strip():
                self.unread(number, why, lines[number - 1])


@dataclass(frozen=True)
class Target:
    """One retired thing with all its names."""

    label: str
    dns: Tuple[str, ...] = ()
    words: Tuple[str, ...] = ()
    nets: Tuple[object, ...] = ()
    origin: str = ""                        # "--retired", "note.json", "assets.csv:12"
    not_searched: Tuple[str, ...] = ()      # names of the row that are in use again


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    target: str = ""                        # label; empty for the whole run
    path: str = ""
    line: int = 0
    hint: str = ""
    citation: str = ""
    # Positions of the retired things whose answer it changes. None: all of them.
    about: Optional[Tuple[int, ...]] = None

    def to_dict(self) -> dict:
        """"path" and "line" are left out where the finding has none."""
        d = {"rule_id": self.rule_id, "severity": self.severity.value, "target": self.target,
             "message": self.message, "hint": self.hint, "citation": self.citation}
        return {**d, **({"path": self.path} if self.path else {}),
                **({"line": self.line} if self.line else {})}


_DAY = re.compile(r"[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}\Z")


def is_day(text: str) -> bool:
    """Is this a real day, written YYYY-MM-DD? Such days can be compared as text. Some
    programs write 0001-01-01 for "never", so that year is not one."""
    try:
        return bool(_DAY.match(text) and date.fromisoformat(text))
    except ValueError:
        return False


@dataclass(frozen=True)
class Options:
    strict: bool = False
    include_info: bool = False
    disabled: Tuple[str, ...] = ()
    today: Optional[str] = None             # a day; the clock is never read


@dataclass
class ScanResult:
    """Everything the reports show. The keys of `summary` are those of the JSON report."""

    findings: List[Finding] = field(default_factory=list)
    answer: Answer = Answer.CANNOT_TELL
    verdict: Verdict = Verdict.UNKNOWN
    sources: List[str] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
