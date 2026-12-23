"""Scheduled jobs: crontabs, and saved output of "systemctl list-unit-files"."""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .names import UNIT_SUFFIXES
from .types import Gap, InputError, Reading, State


def read_jobs(path: str, lines: List[str]) -> Reading:
    first = next((line for line in lines if line.strip()), "")
    head = first.upper().split()
    if head[:2] == ["NEXT", "LEFT"]:
        raise InputError('is output of "systemctl list-timers", which can leave out timers'
                         ' that are switched off; save "systemctl list-unit-files" instead')
    if head[:2] == ["UNIT", "FILE"] or _unit_row(first):
        return _read_units(path, lines)
    return _read_crontab(path, lines)


# -- crontabs ------------------------------------------------------------------

def _field(atom: str) -> "re.Pattern":
    one = r"(?:\*|~|(?:%s)(?:[-~](?:%s))?)(?:/[0-9]{1,3})?" % (atom, atom)
    return re.compile(r"%s(?:,%s)*\Z" % (one, one), re.ASCII | re.IGNORECASE)


_NUMBER = r"[0-9]{1,2}"
_FIELDS = (_field(_NUMBER), _field(_NUMBER), _field(_NUMBER),
           _field(_NUMBER + "|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec"),
           _field(_NUMBER + "|sun|mon|tue|wed|thu|fri|sat"))
_AT = re.compile(r"@[A-Za-z0-9_]+\Z")
# In a comment only these: "# @todo ask the owner" is not a job.
_AT_IN_COMMENT = re.compile(r"@(?:reboot|yearly|annually|monthly|weekly|daily|midnight"
                            r"|hourly|every_minute|every_second|[0-9]+)\Z",
                            re.ASCII | re.IGNORECASE)
# PERIOD DELAY JOB-ID COMMAND, a line of anacrontab.
_ANACRON = re.compile(r"[0-9]{1,5}[ \t]+[0-9]{1,5}[ \t]+([A-Za-z][A-Za-z0-9_.-]*)[ \t]+(.+)\Z")
_SETTING = re.compile(r"[A-Za-z_][A-Za-z0-9_]*[ \t]*=")


def _read_crontab(path: str, lines: List[str]) -> Reading:
    out = Reading(path, "jobs")
    out.add_lines(lines, "neither a job nor a setting nor a comment", _crontab_line)
    return out


def _crontab_line(line: str, commented: bool) -> Optional[Tuple[object, ...]]:
    job = _job_in_comment(line) if commented else _job(line, _AT)
    if job:
        text, subject = job
        if commented:
            return State.OFF, "a scheduled job that is commented out", text, subject, text
        return State.LIVE, "a scheduled job that is switched on", text, subject, text
    if not commented and _SETTING.match(line):
        return State.LIVE, "a crontab setting that is in use", line, "", line
    return None


def _job(line: str, at: "re.Pattern") -> Optional[Tuple[str, str]]:
    """What a job says, and its own name: the program, and in an anacrontab also the
    identifier in front of the command."""
    command = _command(line, at)
    if command:
        return command, _program(command)
    m = _ANACRON.match(line)
    return (" ".join(m.groups()), "%s %s" % (m.group(1), _program(m.group(2)))) if m else None


def _command(line: str, at: "re.Pattern") -> str:
    """What a job runs, with the user name in a system crontab. "" if it is no job."""
    line = line[1:] if line.startswith("-") else line
    if line.startswith("@"):
        words = line.split(None, 1)
        return words[1] if len(words) == 2 and at.match(words[0]) else ""
    words = line.split(None, 5)
    if len(words) == 6 and all(f.match(w) for f, w in zip(_FIELDS, words)):
        return words[5]
    return ""


def _job_in_comment(line: str) -> Optional[Tuple[str, str]]:
    """The same for a job that was switched off, also with up to four words in front of it:
    "#DISABLED 0 3 * * * x"."""
    job = _job(line, _AT_IN_COMMENT)
    for _ in range(4):
        line = "".join(line.split(None, 1)[1:])
        job = job or _job(line, _AT_IN_COMMENT)
    return job


def _program(command: str) -> str:
    """The file name of the first word. A word without a slash before a path is the user
    name of a system crontab, and then the path counts as well."""
    words = command.split(None, 2)[:2]
    if "/" in words[0] or not words[-1].startswith("/"):
        words = words[:1]
    return " ".join(word.rsplit("/", 1)[-1] for word in words)


# -- unit lists ----------------------------------------------------------------

_STATES = dict.fromkeys(
    ("enabled", "enabled-runtime", "generated", "transient"),
    (State.LIVE, "a system unit that is switched on"))
_STATES.update(dict.fromkeys(
    ("static", "indirect", "alias", "linked", "linked-runtime"),
    (State.LIVE, "a system unit that another unit can start")))
_STATES.update(dict.fromkeys(
    ("disabled", "masked", "masked-runtime"),
    (State.OFF, "a system unit that is switched off")))
_UNKNOWN = (State.LIVE, "a system unit in a state this tool does not know")
_FOOTER = re.compile(r"([0-9]{1,9}) unit files listed\.\Z")
_HEX = re.compile(r"\\x([0-9a-fA-F]{2})")


def _unit_row(line: str) -> Optional[List[str]]:
    words = line.split()
    return words if len(words) in (2, 3) and words[0].endswith(UNIT_SUFFIXES) else None


def _read_units(path: str, lines: List[str]) -> Reading:
    out = Reading(path, "jobs")
    units = 0                                   # since the last footer
    header = 0                                  # line of a header without its footer
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        if line.upper().split()[:2] == ["UNIT", "FILE"]:
            _end_list(out, header)
            header = number
            continue
        footer = _FOOTER.match(line)
        if footer:
            if int(footer.group(1)) > units:
                out.gaps.append(Gap(number, "a count of units that is larger than the list"
                                            " above it"))
            units = header = 0
            continue
        units += 1
        row = _unit_row(line)
        if row is None:
            out.unread(number, "not a unit with its state", line)
            continue
        if "\u2026" in row[0] or "..." in row[0]:
            out.gaps.append(Gap(number, "a name that the terminal cut off; save the output"
                                " straight to a file"))
        name = _HEX.sub(lambda m: chr(int(m.group(1), 16)), row[0])
        state, what = _STATES.get(row[1], _UNKNOWN)
        out.add(number, state, "%s (%s)" % (what, row[1][:40]), name, name, name)
    _end_list(out, header)
    if not any(entry.subject for entry in out.entries):
        raise InputError("holds no unit")
    return out


def _end_list(out: Reading, header: int) -> None:
    """systemctl writes the headers and the count at the end, or neither of them."""
    if header:
        out.gaps.append(Gap(header, "a list of units without the count that ends it; save"
                                    " the whole output"))
