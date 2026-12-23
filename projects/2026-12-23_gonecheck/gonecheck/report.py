"""Text and JSON reports."""

from __future__ import annotations

import json
from typing import Iterator, List, TextIO

from . import __version__
from .types import Answer, Finding, ScanResult, Severity


def visible(text: str) -> str:
    """Every character that is not printable ASCII as <U+XXXX>, line breaks included. No
    console fails on the result, and nothing in it can hide or reorder text."""
    return "".join(c if " " <= c <= "~" else "<U+%04X>" % ord(c) for c in text)


def write_text(result: ScanResult, with_info: bool, out: TextIO) -> None:
    shown = _shown(result, with_info)
    lines = [_finding(f) for f in shown]
    hints = {f.rule_id: f for f in shown if f.hint}
    lines += [""] if hints else []
    for rule_id in sorted(hints):
        lines.append("%s: %s" % (rule_id, hints[rule_id].hint))
        lines.append("    source: %s" % hints[rule_id].citation)
    lines += [""] if lines else []
    lines += _summary(result, len(result.findings) - len(shown))
    out.write("".join(visible(line) + "\n" for line in lines))


def write_json(result: ScanResult, with_info: bool, out: TextIO) -> None:
    out.write(json.dumps({
        "tool": "gonecheck",
        "version": __version__,
        "source": result.sources,
        "findings": [f.to_dict() for f in _shown(result, with_info)],
        "summary": {
            "answer": result.answer.value,
            "verdict": result.verdict.value,
            "total_findings": len(result.findings),
            "by_severity": {s.value: _count(result, s) for s in Severity},
            **result.summary,
        },
    }, indent=2, ensure_ascii=True) + "\n")


def _shown(result: ScanResult, with_info: bool) -> List[Finding]:
    return [f for f in result.findings if with_info or f.severity is not Severity.INFO]


def _count(result: ScanResult, severity: Severity) -> int:
    return sum(f.severity is severity for f in result.findings)


def _finding(f: Finding) -> str:
    place = " %s%s" % (f.path, ":%d" % f.line if f.line else "") if f.path else ""
    target = " [%s]" % f.target if f.target else ""
    return "%s %s%s%s: %s" % (f.severity.value, f.rule_id, place, target, f.message)


def _summary(result: ScanResult, hidden: int) -> Iterator[str]:
    """What stands below the findings. The last line has the answer."""
    said = result.summary
    for kept in said["kept"]:
        yield "kept: %s (owner: %s%s)%s" % (
            kept["name"], kept["owner"] or "nobody named",
            ", until " + kept["until"] if kept["until"] else "",
            " at " + _first_three(kept["found_at"]) if kept["found_at"]
            else ", not found in these files")
    for name in said["left_out"]:
        yield "left out on request: %s, %s" % (
            name["name"], _number(len(name["found_at"]), "place"))
    if said["rules_switched_off"]:
        yield "rules switched off: " + ", ".join(said["rules_switched_off"])
    if hidden:
        yield "%s not shown; add --include-info" % _number(hidden, "INFO finding")
    if len(said["retired"]) > 1:
        given = [thing["answer"] for thing in said["retired"]]
        yield "%d retired things: %s" % (len(given), ", ".join(
            "%d %s" % (given.count(answer.value), answer.value) for answer in Answer))
    if said["not_searched_for"]:
        yield "not searched for: %s (%s)" % (
            _number(len(said["not_searched_for"]), "name of a retired row",
                    "names of retired rows"),
            _first_three(["%s in %s" % (left["name"], left["row"])
                          for left in said["not_searched_for"]]))
    if said["switched_off_rows"]:
        yield "not checked: %s, not retired (%s); --status-word retired=WORD changes that" % (
            _number(len(said["switched_off_rows"]), "inventory row that is switched off",
                    "inventory rows that are switched off"),
            _first_three(said["switched_off_rows"]))
    comments = said["mentioned_in_comments"]
    if comments:
        yield "not counted: %s it (%s)" % (
            _number(len(comments), "comment or remark that names",
                    "comments or remarks that name"), _first_three(comments))
    if said["gone_since_before"]:
        yield "%s of the older copies %s no longer there" % (
            _number(said["gone_since_before"], "entry", "entries"),
            "is" if said["gone_since_before"] == 1 else "are")
    if said["zones"]:
        yield "zones: %s%s" % (", ".join(said["zones"][:5]),
                               ", and more" if said["zones"][5:] else "")
    files = said["looked_at"].items()
    yield "looked at: %s; not looked at: %s" % (
        ", ".join("%d %s" % (n, kind) for kind, n in files if n) or "nothing",
        ", ".join(kind for kind, n in files if not n and kind != "inventory") or "nothing")
    yield "gonecheck: %s (%s); high=%d medium=%d info=%d files=%d" % (
        result.answer.value, result.verdict.value, *(_count(result, s) for s in Severity),
        said["files_read"])


def _first_three(places: List[str]) -> str:
    return ", ".join(places[:3] + (["and more"] if places[3:] else []))


def _number(n: int, one: str, many: str = "") -> str:
    return "%d %s" % (n, one if n == 1 else many or one + "s")
