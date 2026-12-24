"""Scanner: open file(s), parse, run rules, roll up verdict."""

from __future__ import annotations

import os
from dataclasses import replace
from typing import Iterable, List, Optional, Tuple, Union

from .parse import BareText, parse_bare, parse_zone
from .rules import ZoneIndex, run_all
from .textio import UnreadableText, read_text
from .types import (
    Finding, Options, ScanResult, Severity, Verdict, ZoneText,
)
from .verdict import compute_verdict


Parsed = Union[ZoneText, BareText]


def _input_finding(
    severity: Severity, message: str, path: str, line: int = 0,
    hint: str = "",
) -> Finding:
    """A DNSREC-000 finding: something about the input itself. These
    cannot be disabled, because they report what was not checked.
    """
    return Finding(
        rule_id="DNSREC-000",
        severity=severity,
        message=message,
        owner="",
        line=line,
        path=path,
        hint=hint,
        citation="",
    )


def _parse(content: str, options: Options) -> Parsed:
    if options.force_kind is not None:
        return parse_bare(content, options.force_kind)
    return parse_zone(content)


def _nothing_recognised(
    parsed: Parsed, path: str, options: Options,
) -> Optional[Finding]:
    """Return a HIGH finding when the input holds nothing to judge."""
    if isinstance(parsed, BareText):
        if parsed.records or options.force_kind is None:
            return None
        return _input_finding(
            Severity.HIGH,
            "no " + options.force_kind.value + " record in this input ("
            + str(parsed.dropped) + " line(s) dropped)",
            path,
            hint="With --kind, every line is one bare TXT value. Check that the lookup returned a record and that --kind names the right record kind.",
        )
    if parsed.types:
        return None
    return _input_finding(
        Severity.HIGH,
        "no DNS record recognised in this file ("
        + str(len(parsed.unrecognised)) + " line(s) not understood)",
        path,
        hint="Pass a zone file with an owner name and a record type on each line. For bare TXT values, one per line, use --kind.",
    )


def _input_notes(parsed: Parsed, note: str, path: str) -> List[Finding]:
    """INFO findings about input that was changed or left out."""
    out: List[Finding] = []
    if note:
        out.append(_input_finding(Severity.INFO, note, path))
    if isinstance(parsed, BareText):
        if parsed.dropped:
            out.append(_input_finding(
                Severity.INFO,
                str(parsed.dropped)
                + " line(s) dropped that are not a record of this kind",
                path,
            ))
        return out
    for line, directive in parsed.not_followed:
        out.append(_input_finding(
            Severity.INFO, directive + " is not followed", path, line,
            hint="Records that this directive adds were not checked. Scan the expanded zone, or pass the included file as well.",
        ))
    if parsed.types and parsed.unrecognised:
        out.append(_input_finding(
            Severity.INFO,
            str(len(parsed.unrecognised)) + " line(s) not understood,"
            " the first at line " + str(parsed.unrecognised[0]),
            path, parsed.unrecognised[0],
            hint="These lines were not checked.",
        ))
    return out


def _unread_mail(parsed: Parsed, path: str) -> List[Finding]:
    """A line that could not be read must not lead to an all-clear when
    it seems to hold one of the records this tool judges.
    """
    if not isinstance(parsed, ZoneText):
        return []
    return [_input_finding(
        Severity.MEDIUM,
        "line not understood, but it seems to hold an SPF, DMARC or DKIM record",
        path, line,
        hint="This record was not checked. Write it as <owner> [<ttl>] [<class>] TXT \"<value>\": fill in template placeholders, delete extra fields, and put a semicolon in front of a comment.",
    ) for line in parsed.unread_mail]


def _cut_short(parsed: Parsed, path: str) -> List[Finding]:
    """A record that was read only in part must not lead to an all-clear
    either. The rules still judge the part that was read.
    """
    if isinstance(parsed, BareText):
        reason = "it seems to run over more than one line"
        advice = "With --kind, every line is one record: put all quoted strings of this record on one line. In a zone file, scanned without --kind, they can stay on several lines, but only inside one pair of parentheses."
    else:
        reason = "a quoted string or a parenthesis is not closed"
        advice = "Close each quoted string on the line where it starts, open a new one on the next line, and close every parenthesis."
    return [_input_finding(
        Severity.MEDIUM, "record read only in part: " + reason, path, line,
        hint="The rest of this record was not checked, and other findings for it may be wrong. " + advice,
    ) for line in parsed.cut_short]


def _judge(
    parsed: Parsed, content: str, note: str, path: str, options: Options,
) -> ScanResult:
    """Run the rules over one parsed input."""
    findings: List[Finding] = []
    if options.include_info or options.strict:
        findings.extend(_input_notes(parsed, note, path))
    empty = _nothing_recognised(parsed, path, options)
    if empty is not None:
        findings.append(empty)
    else:
        findings.extend(_unread_mail(parsed, path))
        findings.extend(_cut_short(parsed, path))
        findings.extend(run_all(parsed.records, content, path, options))
    r = ScanResult(
        findings=findings,
        files_scanned=1,
        records_scanned=len(parsed.records),
    )
    r.verdict = compute_verdict(findings, r.files_scanned, options)
    return r


def scan_text(content: str, path: str, options: Options) -> ScanResult:
    """Scan one text buffer. ``path`` is the display label."""
    parsed = _parse(content, options)
    zones = ZoneIndex([parsed] if isinstance(parsed, ZoneText) else [])
    return _judge(parsed, content, "", path, replace(options, zones=zones))


def scan_file(path: str, options: Options) -> ScanResult:
    """Scan one file. IO errors and any other error while judging it
    become a single HIGH finding so the verdict rollup stays uniform.
    """
    return _scan_files([path], options)[0]


def _unreadable(path: str, error: Exception) -> ScanResult:
    """Return the result for a file that was not judged. An error that
    nobody expected is named by its type as well.
    """
    reason = str(error)
    if not isinstance(error, (OSError, UnreadableText)):
        reason = type(error).__name__ + ": " + reason
    return ScanResult(
        findings=[_input_finding(
            Severity.HIGH, "cannot read file: " + reason, path)],
        files_scanned=0,
        records_scanned=0,
        verdict=Verdict.UNHEALTHY,
        error=reason,
    )


def _scan_files(paths: List[str], options: Options) -> List[ScanResult]:
    """Scan files as one run. All of them are parsed before the first is
    judged, because DMARC-015 also looks at the other zones. A file that
    fails in either step is reported, and the others are still judged.
    """
    zones = ZoneIndex()
    loaded: List[Union[ScanResult, Tuple[str, Parsed, str, str]]] = []
    for path in paths:
        try:
            content, note = read_text(path)
            parsed = _parse(content, options)
            if isinstance(parsed, ZoneText):
                zones.add(parsed)
        except Exception as e:
            loaded.append(_unreadable(path, e))
            continue
        loaded.append((path, parsed, content, note))
    options = replace(options, zones=zones)
    out: List[ScanResult] = []
    for item in loaded:
        if isinstance(item, ScanResult):
            out.append(item)
            continue
        path, parsed, content, note = item
        try:
            out.append(_judge(parsed, content, note, path, options))
        except Exception as e:
            out.append(_unreadable(path, e))
    return out


def scan_paths(paths: Iterable[str], options: Options) -> ScanResult:
    """Scan every path, merging into one ScanResult."""
    merged = ScanResult()
    files: List[str] = []
    for p in paths:
        if os.path.isdir(p):
            # dnsrec does not auto-walk directories for zone files
            # (zone names are too varied to guess). Operators pass
            # explicit paths.
            merged.findings.append(_input_finding(
                Severity.HIGH,
                "path is a directory; pass zone files explicitly", p))
            continue
        files.append(p)
    for r in _scan_files(files, options):
        merged.findings.extend(r.findings)
        merged.files_scanned += r.files_scanned
        merged.records_scanned += r.records_scanned
    merged.verdict = compute_verdict(
        merged.findings, merged.files_scanned, options,
    )
    merged.findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return merged


__all__ = ["scan_text", "scan_file", "scan_paths"]
