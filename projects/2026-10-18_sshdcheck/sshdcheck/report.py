"""Text and JSON output formatting for sshdcheck."""

from __future__ import annotations

import json
from typing import TextIO

from .scanner import FOLDER_NAMES
from .types import ScanResult, Severity


_SEVERITY_ORDER = (Severity.HIGH, Severity.MEDIUM, Severity.INFO)
_MANY = 20


def _severity_label(sev: Severity) -> str:
    return sev.value


def _visible(text: str) -> str:
    """Render ``text`` so every character is printable ASCII.

    Any character outside printable ASCII is written as ``<U+XXXX>``.
    This has two purposes, each from a hard-won lesson in the sibling
    lab:

    * A report must never crash on a console that cannot encode what
      it is reporting. A Windows console on code page 1252 cannot
      encode a non-Latin-1 character, and echoing one raw crashes the
      reporter mid-write (traceback, no finding).
    * sshd_config does occasionally pick up embedded non-ASCII (a
      bidi override pasted from a chat client, a stray zero-width),
      and a report that re-echoed those raw would reconceal them in
      the output meant to expose them.
    """
    out = []
    for ch in text:
        cp = ord(ch)
        if 32 <= cp < 127:
            out.append(ch)
        else:
            out.append("<U+%04X>" % cp)
    return "".join(out)


def _write_notes(result: ScanResult, stream: TextIO) -> None:
    """Say in one line each what was not checked, and why."""
    if result.unmatched_folders:
        stream.write(
            "no file name recognised in "
            + _visible(", ".join(result.unmatched_folders))
            + "; a folder scan reads " + FOLDER_NAMES
            + "; to check another file, name the file itself\n"
        )
    for n in result.includes_not_followed:
        stream.write(
            "not followed: Include " + _visible(n.pattern) + " ("
            + _visible(n.path) + ":" + str(n.line) + "): "
            + _visible(n.reason) + "\n"
        )
    if result.files_not_loaded:
        more = len(result.files_not_loaded) - _MANY
        stream.write(
            "not judged, because the main file does not load them, as far"
            " as its Include lines were followed: "
            + _visible(", ".join(result.files_not_loaded[:_MANY]))
            + (" and " + str(more) + " more; --json names them"
               if more > 0 else "") + "\n"
        )
    if result.main_file_not_read:
        stream.write(
            "not judged: the main file of the drop-in files in "
            + _visible(", ".join(result.main_file_not_read))
            + ". A line above its Include line wins over them"
            + ("; these files do not set "
               + ", ".join(result.settings_left_open)
               if result.settings_left_open else "") + "\n"
        )
    for b in result.match_blocks_not_judged[:_MANY]:
        stream.write(
            "not judged: Match " + _visible(b.criteria) + " ("
            + _visible(b.path) + ":" + str(b.line)
            + ") holds for some connections only\n"
        )
    if len(result.match_blocks_not_judged) > _MANY:
        stream.write(
            "not judged: "
            + str(len(result.match_blocks_not_judged) - _MANY)
            + " more Match blocks; --json names them\n")
    if result.effective_output:
        stream.write(
            "output of sshd -T, which leaves out Match blocks; if the server"
            " has any, scan its files too: "
            + _visible(", ".join(result.effective_output)) + "\n"
        )


def _write_summary(result: ScanResult, stream: TextIO) -> None:
    stream.write(
        "sshdcheck: " + result.verdict.value
        + "; files=" + str(result.files_scanned)
        + " directives=" + str(result.directives_scanned)
        + " findings=" + str(len(result.findings))
    )
    if result.includes_not_followed:
        stream.write(
            " includes-not-followed=" + str(len(result.includes_not_followed)))
    if result.match_blocks_not_judged:
        stream.write(
            " match-blocks-not-judged="
            + str(len(result.match_blocks_not_judged)))
    stream.write("\n")


def write_text(result: ScanResult, stream: TextIO) -> None:
    """Emit a human-readable report. Each finding occupies up to three
    lines (header, hint, citation) so grep-based CI pipelines can anchor
    on the rule-id line.
    """
    by_sev = {s: [f for f in result.findings if f.severity is s]
              for s in _SEVERITY_ORDER}
    for sev in _SEVERITY_ORDER:
        for f in by_sev[sev]:
            location = _visible(f.path)
            if f.line:
                location += ":" + str(f.line)
            directive = f.directive or "(none)"
            stream.write(
                _severity_label(sev) + " " + f.rule_id
                + " " + location
                + " [" + _visible(directive) + "]: "
                + _visible(f.message) + "\n"
            )
            if f.hint:
                stream.write("    hint: " + _visible(f.hint) + "\n")
            if f.citation:
                stream.write("    cite: " + _visible(f.citation) + "\n")
    _write_notes(result, stream)
    _write_summary(result, stream)


def write_json(result: ScanResult, stream: TextIO) -> None:
    json.dump(result.to_dict(), stream, indent=2)
    stream.write("\n")


__all__ = ["write_text", "write_json"]
