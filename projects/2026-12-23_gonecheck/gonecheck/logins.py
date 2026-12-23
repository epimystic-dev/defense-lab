"""Logins: authorized_keys, passwd, or a table of accounts.

Keys and password hashes are left behind while a line is taken apart: no entry of a line
that was understood holds one.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .tables import Words, read_table
from .types import Reading, State, is_day

_KEY_TYPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9@.-]*\Z")
_KEY = re.compile(r"AAAA[0-9A-Za-z+/]+={0,2}\Z")
_OPTION = re.compile(r'([^",=]+)(?:="((?:[^"\\]|\\.)*)")?(?:,|\Z)')
_EXPIRY = re.compile(r"([0-9]{4})([0-9]{2})([0-9]{2})(?:[0-9]{4}(?:[0-9]{2})?)?Z?\Z")
_ID = re.compile(r"-?[0-9]+\Z")


def read_logins(path: str, lines: List[str], text: str, words: Words,
                today: Optional[str]) -> Reading:
    active = [line.strip(" \t") for line in lines]
    active = [line for line in active if line and not line.startswith("#")]
    out = Reading(path, "logins")
    if not active or any(_key_line(line) for line in active):
        out.add_lines(lines, "not a public key line",
                      lambda line, commented: _key(line, commented, today))
    elif any(_fields(line) for line in active):
        out.add_lines(lines, "not an account line", _account)
    else:
        return read_table(path, "logins", text, words, today)
    return out


# -- authorized_keys -----------------------------------------------------------

def _key(line: str, commented: bool, today: Optional[str]) -> Optional[Tuple[object, ...]]:
    key = _key_line(line)
    if key is None:
        return None
    state, what, why = _key_state(key[0], commented, today)
    text = " ".join(key).strip()
    return state, what, text, key[1], text, why


def _key_line(line: str) -> Optional[Tuple[str, str]]:
    """Options and comment of a public key line, or None."""
    for options in ("", _leading_options(line)):
        words = line[len(options):].split(None, 2)
        if len(words) > 1 and _KEY_TYPE.match(words[0]) and _KEY.match(words[1]):
            return options, words[2] if len(words) > 2 else ""
    return None


def _leading_options(line: str) -> str:
    """Everything before the first blank outside quotes."""
    i, quoted = 0, False
    while i < len(line) and (quoted or line[i] not in " \t"):
        if line.startswith('\\"', i):
            i += 1
        elif line[i] == '"':
            quoted = not quoted
        i += 1
    return line[:i]


def _key_state(options: str, commented: bool,
               today: Optional[str]) -> Tuple[State, str, str]:
    if commented:
        return State.OFF, "an SSH key that is commented out", ""
    day = _expiry(options)
    if not day:
        return State.LIVE, "an SSH key that is still listed", ""
    if today is not None and day < today:
        return State.TRACE, "an SSH key that has expired", ""
    return (State.LIVE, "an SSH key that is valid until " + day,
            "" if today else "there is no --today to compare the day with")


def _expiry(options: str) -> str:
    """The earliest day in an expiry-time option, or "" if there is none."""
    days = []
    m = _OPTION.match(options)
    while m:
        if m.group(1).lower() == "expiry-time":
            parts = _EXPIRY.match(m.group(2) or "")
            day = "-".join(parts.groups()) if parts else ""
            if is_day(day):
                days.append(day)
        m = _OPTION.match(options, m.end())
    return min(days, default="")


# -- passwd --------------------------------------------------------------------

def _fields(line: str) -> Optional[Tuple[str, ...]]:
    """Name, description, home and shell. The second field can hold a password hash."""
    fields = line.split(":")
    if len(fields) == 7 and fields[0] and _ID.match(fields[2]) and _ID.match(fields[3]):
        return (fields[0], *fields[4:])
    return None


def _account(line: str, commented: bool) -> Optional[Tuple[object, ...]]:
    fields = _fields(line)
    if fields is None:
        return None
    state, what = State.LIVE, "an account with a login shell"
    if commented:
        state, what = State.OFF, "an account that is commented out"
    elif fields[-1].rsplit("/", 1)[-1] in ("nologin", "false"):
        state, what = State.OFF, "an account without a login shell"
    return state, what, " ".join(fields), fields[0], fields[0]
