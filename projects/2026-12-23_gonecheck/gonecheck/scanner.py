"""From the options and the names of files to a ScanResult."""

from __future__ import annotations

import os
from dataclasses import replace
from typing import Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple, TypeVar

from .config import read_config
from .inventory import from_inventories, refuse_without_status, unknown_columns
from .jobs import read_jobs
from .logins import read_logins
from .names import is_host_name, make_target, merge_targets, net_text
from .note import Note, parse_note
from .rules import Evidence, run_rules
from .tables import Words, read_table
from .textio import read_text
from .types import (KINDS, Finding, InputError, Options, Reading, ScanResult, Severity,
                    Target)
from .verdict import answers, rollup
from .zone import ROOT, read_zone

T = TypeVar("T")
_RANK = list(Severity).index


class Source(NamedTuple):
    """A file to look in, and what it is."""

    kind: str
    path: str
    zone: Optional[str] = None


def scan(retired: Sequence[str], inventories: Sequence[str], note_path: Optional[str],
         files: Sequence[Tuple[str, str]], before: Sequence[Tuple[str, str]],
         words: Words, options: Options) -> ScanResult:
    """`files` and `before` are pairs of a kind and a name, as on the command line.
    InputError means that the options as a whole cannot be used."""
    targets = [_from_option(names) for names in retired]
    current = list(dict.fromkeys(_source(kind, name) for kind, name in files))
    older = list(dict.fromkeys(_source(kind, name) for kind, name in before))
    inputs = _Inputs(words, options.today)
    note = Note()
    if note_path is not None:
        read = inputs.attempt(note_path, lambda: parse_note(note_path, read_text(note_path)))
        note = read or note
    targets += note.retired

    now: Dict[Source, Reading] = {}
    for path in dict.fromkeys(inventories):
        reading = inputs.file(Source("list", path), needs_status=True)
        if reading is not None:
            now[Source("list", path)] = reading
    asset_lists = len(now)
    claims = from_inventories(list(now.values()), targets)
    for source in current:
        reading = now.get(source) or inputs.file(source)
        if reading is not None:
            now[source] = reading
    old = [reading for reading in map(inputs.file, older) if reading is not None]

    if not inputs.broken:
        words.refuse_not_met()
        if not targets and not claims.targets and not claims.nameless:
            raise InputError("; ".join(
                ["nothing to check: no name was given with --retired or in the note, and no"
                 " row of an --inventory says retired"] + [f.message for f in claims.findings]))
    by_hand, readings = len(targets), list(now.values())
    targets, position = merge_targets(targets + claims.targets)
    evidence = Evidence(targets, readings, old, note,
                        {source.kind for source in current if source in now},
                        {source.kind for source in current if source not in now})
    said = [replace(f, about=tuple(position[by_hand + i] for i in f.about or ()))
            for f in claims.findings]
    said += unknown_columns(claims, readings, asset_lists, targets, evidence.index,
                            evidence.groups)
    findings = inputs.broken + run_rules(evidence, options) + [
        f for f in said if f.rule_id not in options.disabled]
    findings.sort(key=lambda f: (_RANK(f.severity), f.path, f.line, f.rule_id, f.message))
    each, overall = answers(findings, len(targets))
    # The order of the keys is the one of the JSON report.
    return ScanResult(findings, overall, rollup(findings, overall, options), inputs.sources, {
        "looked_at": {**{kind: sum(source.kind == kind and source in now for source in current)
                         for kind in KINDS}, "inventory": asset_lists},
        "zones": sorted({zone for reading in now.values() for zone in reading.zones}),
        "retired": [{"name": t.label, "names": [*t.dns, *t.words, *map(net_text, t.nets)],
                     "named_by": t.origin, "answer": answer.value}
                    for t, answer in zip(targets, each)],
        "kept": [{"name": k.name, "in": list(k.where), "owner": k.owner, "until": k.until,
                  "why": k.why, "found_at": list(places)}
                 for k, places in zip(note.kept, evidence.kept_at)],
        "left_out": [{"name": name, "found_at": list(places)}
                     for name, places in zip(note.not_part_of_it, evidence.left_out_at)],
        "rules_switched_off": sorted(options.disabled),
        "gone_since_before": evidence.gone_since_before,
        "mentioned_in_comments": list(evidence.comments),
        "not_searched_for": claims.not_searched_for,
        "switched_off_rows": claims.switched_off,
        "files_read": len(now) + len(old) + bool(note.path),
        "files_not_read": len(inputs.broken)})


class _Inputs:
    """Reads the files. One that cannot be used becomes a finding, and the others go on."""

    def __init__(self, words: Words, today: Optional[str]) -> None:
        self.words, self.today = words, today
        self.sources: List[str] = []
        self.broken: List[Finding] = []

    def attempt(self, path: str, read: Callable[[], T]) -> Optional[T]:
        self.sources.append(path)
        try:
            return read()
        except InputError as e:
            self.broken.append(Finding("GONE-000", Severity.HIGH, "this input %s" % e,
                                       path=path))
            return None

    def file(self, source: Source, needs_status: bool = False) -> Optional[Reading]:
        def read() -> Reading:
            text = read_text(source.path)
            lines = text.split("\n")
            if source.kind == "dns":
                return read_zone(source.path, lines, source.zone)
            if source.kind == "jobs":
                return read_jobs(source.path, lines)
            if source.kind == "logins":
                return read_logins(source.path, lines, text, self.words, self.today)
            if source.kind == "config":
                return read_config(source.path, lines)
            reading = read_table(source.path, source.kind, text, self.words, self.today)
            if needs_status:
                refuse_without_status(reading)
            return reading

        return self.attempt(source.path, read)


def _source(kind: str, name: str) -> Source:
    """A zone file can be ZONE=FILE. The = belongs to the path if that file exists."""
    if not name:
        raise InputError("the name of a file is empty")
    if kind != "dns" or "=" not in name or os.path.exists(name):
        return Source(kind, name)
    zone, path = name.split("=", 1)
    zone = zone.lower()
    if zone != ROOT:
        zone = zone.rstrip(".")
        if not is_host_name(zone):
            raise InputError('"%s" is neither a file nor ZONE=FILE' % name)
    return Source(kind, path, zone)


def _from_option(names: str) -> Target:
    try:
        return make_target(names.split(","), "--retired")
    except InputError as e:
        raise InputError("--retired %s" % e)
