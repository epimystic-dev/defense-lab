"""Retired things out of an asset list: every row whose status says so is one."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Dict, Iterable, List, Set, Tuple

from .names import (Groups, Index, folded, host_or_range, make_target, name_key, net_text,
                    parse_name, short_name)
from .note import is_placeholder
from .rules import finding
from .tables import SEARCHED, STATUS_ROLES, Row, day_of, letters_of
from .types import Finding, InputError, Reading, State, Target

_BETWEEN_NAMES = re.compile(r"[,;|\n]")
_BETWEEN_ADDRESSES = re.compile(r"[,;|\s]")


@dataclass
class Claims:
    """What the asset lists say about retired things."""

    targets: List[Target] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)   # `about`: positions in targets
    nameless: bool = False                                  # a retired row has no name
    not_searched_for: List[dict] = field(default_factory=list)
    switched_off: List[str] = field(default_factory=list)   # rows that nobody checks

    def leave_out(self, name: str, row: str, why: str) -> None:
        self.not_searched_for.append({"name": name, "row": row, "why": why})


def refuse_without_status(reading: Reading) -> None:
    if not any(role in STATUS_ROLES for row in reading.rows for role, _, _ in row.cells):
        raise InputError("has no status column that this tool knows; name it with"
                         " --column status=HEADER")


def from_inventories(readings: List[Reading], by_hand: Iterable[Target]) -> Claims:
    """Every retired row of all asset lists. A name that a row in use has as well belongs to
    something else now and is left out, unless it was given by hand."""
    claims = Claims()
    given = {key for target in by_hand
             for key in (*target.dns, *(name_key("word", w) for w in target.words),
                         *target.nets)}
    in_use = _in_use(readings)
    for reading in readings:
        _read_rows(claims, reading, in_use, given)
    return claims


def _read_rows(claims: Claims, reading: Reading, in_use: Dict[object, str],
               given: Set[object]) -> None:
    nameless: List[int] = []
    odd: List[Tuple[int, str]] = []             # position of the thing, the name
    for row in reading.rows:
        place = "%s:%d" % (reading.path, row.line)
        if not row.says_retired:
            if row.state is State.OFF:
                claims.switched_off.append(place)
            continue
        names, unusable = _names(row)
        for name, _ in unusable:
            claims.leave_out(name, place, "it cannot be searched for")
        if not names:
            nameless.append(row.line)
            continue
        label = next(iter(names.values()))
        position = len(claims.targets)
        odd += [(position, name) for name, may_be_a_host in unusable if may_be_a_host]
        again = {key: (name, in_use[key])
                 for key, name in {**names, **_short_names(names)}.items() if key in in_use}
        free = [name for key, name in names.items() if key not in again or key in given]
        target = make_target(free, place) if free else Target("", origin=place)
        claims.targets.append(replace(target, label=label, not_searched=tuple(
            name for key, (name, _) in again.items() if key not in given)))
        for key, (name, where) in again.items():
            rule_id, about = "GONE-012", ()
            said = "%s is in use again (%s)" % (name, where)
            if key not in given:
                said += ", so it was not searched for"
                claims.leave_out(name, place, "it is in use again (%s)" % where)
                if key in names and (isinstance(key, str) or not free):
                    rule_id, about = "GONE-010", (position,)
            claims.findings.append(finding(rule_id, said, label, reading.path, row.line,
                                           about))
    claims.findings += _unknown_status(reading.path, reading.rows)
    if nameless:
        claims.nameless = True
        claims.findings.append(finding(
            "GONE-010", "%s no name that can be searched for (the first is line %d)"
            % (_count(nameless, "retired row"), nameless[0]), "", reading.path, nameless[0],
            ()))
    if odd:
        first = claims.targets[odd[0][0]]
        claims.findings.append(finding(
            "GONE-010", '%d of the names of retired rows cannot be searched for, the first is'
            ' "%s"; write one bare name in a cell, and an international name in its xn-- form'
            % (len(odd), odd[0][1][:80]),
            first.label if len(odd) == 1 else "", reading.path,
            int(first.origin.rpartition(":")[2]), tuple(position for position, _ in odd)))


# In a text with blanks: "old-crm", "db7", "crm.example", and no plain words or numbers.
_LIKE_A_HOST = re.compile(r"[A-Za-z][0-9]|[0-9][A-Za-z]|[A-Za-z0-9][._-][A-Za-z]"
                          r"|[A-Za-z][._-][0-9]")


def _may_be_a_host(text: str, is_address: bool) -> bool:
    """"CRM server Berlin" is a description. What has no blank, or a part that looks like a
    host name, may be the very name that the other files use, with something beside it."""
    if " " in text:
        return bool(_LIKE_A_HOST.search(text))
    return "." in text or not text.isascii() or (
        not is_address and len(text) > 2 and any(c.isalpha() for c in text))


# -- columns that nobody explained ---------------------------------------------

_WORDS = re.compile(r"[^0-9A-Za-z._:-]+")
_TOP = re.compile(r"(?:[a-z]{2,63}|xn--[0-9a-z-]+)\Z")


def _may_name_it(role: str, piece: str) -> bool:
    """Does a cell look like a host name, a machine, an account or an address? In a column
    with facts, such as "Location", a single word is no surprise."""
    for word in _WORDS.split(piece):
        for part in (word, word.partition(":")[0]):     # with a port behind it
            if not part.startswith("255.") and (host_or_range(part) or (
                    "." in part and _key_of(part)
                    and _TOP.match(part.lower().rstrip(".").rpartition(".")[2]))):
                return True
    return role == "" and any(c.isalpha() for c in piece) and _may_be_a_host(piece, False) \
        and not (is_placeholder(piece) or day_of(piece)
                 or piece.lower() in ("true", "false", "yes", "no"))


def _key_of(piece: str) -> object:
    """What a name or an address is compared with, or "" if it is none."""
    net = host_or_range(piece)
    try:
        return net or name_key(*parse_name(piece))
    except ValueError:
        return ""


# In a row in use these are history; in a retired row they may be one more name to look for.
_FORMER_NAME = frozenset(("formername", "oldname", "previousname"))


def unknown_columns(claims: Claims, readings: List[Reading], inventories: int,
                    targets: List[Target], index: Index, groups: Groups) -> List[Finding]:
    """A retired row may have another name in a column that this tool does not know. Every
    such column is asked about once, for the retired things that the rows name. The first
    readings are the inventories: there every retired row counts."""
    keys = [{*t.dns, *t.nets, *map(_key_of, t.words + t.not_searched)} for t in targets]
    findings = []
    for number, reading in enumerate(readings):
        columns: Dict[str, List[Tuple[int, Set[int]]]] = {}
        for row in reading.rows if reading.kind == "list" else ():
            pieces = [(header, piece) for role, text, header in row.cells
                      if role in ("", "fact") or letters_of(header) in _FORMER_NAME
                      for piece in map(str.strip, _BETWEEN_NAMES.split(folded(text)))
                      if _may_name_it("" if role == "remark" else role, piece)
                      ] if row.says_retired else []
            hits = {hit.target for hit in index.find(" ".join(row.texts(*SEARCHED)))} \
                if pieces else set()
            # An address that many have says less than a name that one has.
            things = {i for i in hits if i < len(targets)} or {
                i for hit in hits for i in groups.members[hit]}
            for header, piece in pieces if things or number < inventories else ():
                if not any(_key_of(piece) in keys[i] for i in things):
                    columns.setdefault(header.strip(), []).append((row.line, things))
                    claims.leave_out(piece, "%s:%d" % (reading.path, row.line),
                                     "nobody said whether its column holds names")
        for header, found in columns.items():
            about = tuple(sorted({i for _, things in found for i in things}))
            rows = len({line for line, _ in found})
            settles = '--column "name=%s" searches for it, and --column "other=%s" says that' \
                " it is none" % (header, header) if letters_of(header) else "give it a header"
            findings.append(finding(
                "GONE-010", 'nobody said what the column "%s" holds, and it may be another name'
                " of %d retired row%s: %s" % (header, rows, "" if rows == 1 else "s", settles),
                targets[about[0]].label if len(about) == 1 else "", reading.path, found[0][0],
                about))
    return findings


def _count(lines: List[int], noun: str) -> str:
    return "%d %s" % (len(lines), noun + " has" if len(lines) == 1 else noun + "s have")


def _names(row: Row) -> Tuple[Dict[object, str], List[Tuple[str, bool]]]:
    """The names of a row by what they are compared with, and the texts that are none, each
    with whether a host name may be in it."""
    names: Dict[object, str] = {}
    unusable: List[Tuple[str, bool]] = []
    pieces = [(folded(piece).strip(), False) for text in row.texts("name")
              for piece in _BETWEEN_NAMES.split(text)]
    pieces += [(piece, True) for text in row.texts("address")
               for piece in _BETWEEN_ADDRESSES.split(text)]
    for piece, is_address in pieces:
        net = host_or_range(piece)
        if net is not None and net.num_addresses == 2:      # one end of a /31 or /127
            net = host_or_range(piece.partition("/")[0])
        if net is not None:
            names.setdefault(net, net_text(net))
            continue
        try:
            kind, value = parse_name(piece)
        except ValueError:
            kind, value = "", ""
        if kind == "dns" or (kind == "word" and len(value) > 2 and not is_address
                             and not is_placeholder(piece)):
            names.setdefault(name_key(kind, value), piece)
        elif not is_placeholder(piece):
            unusable.append((piece, _may_be_a_host(piece, is_address)))
    return names, unusable


def _short_names(names: Dict[object, str]) -> Dict[object, str]:
    """web1 for web1.example.com: whoever uses the full name uses the short one too."""
    short = [short_name(name) for name in names
             if isinstance(name, str) and "." in name and "@" not in name]
    return {name_key("word", name): name for name in short if name}


def _in_use(readings: List[Reading]) -> Dict[object, str]:
    """The names in the rows that say live, and the retired ranges that hold one of their
    addresses, with the place where each stands first."""
    retired = list(dict.fromkeys(
        key for reading in readings for row in reading.rows if row.says_retired
        for key in _names(row)[0] if not isinstance(key, str)))
    ranges = Index([Target("", nets=(net,)) for net in retired])
    places: Dict[object, str] = {}
    for reading in readings:
        for row in reading.rows:
            names = _names(row)[0] if row.says_live and not row.says_retired else {}
            for key in {**names, **_short_names(names)}:
                holders = [] if isinstance(key, str) else [
                    retired[hit.target] for hit in ranges.find_net(key)]
                for name in [key, *holders]:
                    places.setdefault(name, "%s:%d" % (reading.path, row.line))
    return places


def _unknown_status(path: str, rows: List[Row]) -> List[Finding]:
    """Rows that might be retired as well: their status is not known, or not given."""
    unknown: Dict[str, List[int]] = {}
    for row in rows:
        if not row.says_retired:
            for value in row.unknown or ([] if row.texts(*STATUS_ROLES) else [""]):
                unknown.setdefault(value, []).append(row.line)
    if not unknown:
        return []
    lines = sorted({line for some in unknown.values() for line in some})
    common = sorted(unknown, key=lambda value: (-len(unknown[value]), value))
    listed = ", ".join('"%s" (%d)' % (value if len(value) <= 40 else value[:37] + "...",
                                      len(unknown[value])) for value in common[:5])
    return [finding(
        "GONE-010", "%s a status this tool does not know, so it cannot say whether they are"
        " retired: %s%s" % (_count(lines, "row"), listed, ", and more" if common[5:] else ""),
        "", path, lines[0], ())]
