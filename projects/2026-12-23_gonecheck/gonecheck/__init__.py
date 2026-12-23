"""gonecheck - is a retired system really gone?

Looks for the names of a retired system in files that the operator has saved: DNS zone
files, crontabs and unit lists, SSH keys and account lists, configuration, and lists of
things that exist. It says what is still live, what is only switched off and what it
could not tell, and never calls a name gone that no file has ever shown. It connects to
nothing.

Standard library only. Python 3.9 or later.
"""

from __future__ import annotations

__version__ = "0.1.0"

from .rules import ALL_RULES, Rule
from .types import Answer, Finding, Options, ScanResult, Severity, Verdict

__all__ = [
    "__version__",
    "ALL_RULES",
    "Answer",
    "Finding",
    "Options",
    "Rule",
    "ScanResult",
    "Severity",
    "Verdict",
]
