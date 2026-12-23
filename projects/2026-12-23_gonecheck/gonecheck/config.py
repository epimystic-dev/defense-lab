"""Any line-based configuration. Only comments are told apart from the rest."""

from __future__ import annotations

from typing import List, Tuple

from .types import COMMENT, Reading, State


def read_config(path: str, lines: List[str]) -> Reading:
    out = Reading(path, "config")
    for number, raw in enumerate(lines, 1):
        line = raw.strip(" \t")
        # "#include" acts in some formats, and "//server/share" is a mount.
        if line.startswith((";", "#")) and not line.startswith("#include"):
            active, comment = "", line
        else:
            active, comment = _split(line)
        if active:
            out.add(number, State.LIVE, "a configuration line that is in use", active,
                    key=active)
        if comment:
            out.add(number, State.TRACE, COMMENT, comment)
    return out


def _split(line: str) -> Tuple[str, str]:
    """Cut off a comment at the end: a # after a blank, outside quotes. A backslash makes
    the next character an ordinary one."""
    if "#" not in line:
        return line, ""
    quote = previous = ""
    i = 0
    while i < len(line):
        char = line[i]
        if char == "\\":
            i += 1
            char = ""
        elif quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == "#" and previous and previous in " \t":
            return line[:i].rstrip(" \t"), line[i:]
        previous = char
        i += 1
    return line, ""
