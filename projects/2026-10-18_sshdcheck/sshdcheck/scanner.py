"""Scanner: open file(s), parse, run rules, roll up verdict."""

from __future__ import annotations

import os
from typing import Iterable

from ._walk import walk
from .parse import parse_text
from .rules import run_all
from .textio import UnreadableText, read_text
from .types import Finding, Options, ScanResult, Severity, Verdict
from .verdict import compute_verdict


# Filename shapes that are usually sshd_config files. Used when a user
# passes a directory - we only scan plausible candidates. A user can
# still pass any single file explicitly.
_SSHD_NAMES = ("sshd_config", "sshd.conf")
# What the report says about them; keep it in step with the function below.
FOLDER_NAMES = "sshd_config* and *sshd*.conf"


def _looks_like_sshd_config(name: str) -> bool:
    base = os.path.basename(name)
    if base in _SSHD_NAMES:
        return True
    if base.startswith("sshd_config"):
        return True
    if base.endswith(".conf") and "sshd" in base:
        return True
    return False


def scan_text(content: str, path: str, options: Options) -> ScanResult:
    """Scan one sshd_config string. ``path`` is the display label."""
    directives = parse_text(content)
    findings = run_all(directives, content, path, options)
    r = ScanResult(
        findings=findings,
        files_scanned=1,
        directives_scanned=len(directives),
    )
    r.verdict = compute_verdict(findings, r.files_scanned, options)
    return r


def _reason(error: Exception) -> str:
    """Say why an input could not be judged. An error that nobody
    expected is named by its type as well.
    """
    if isinstance(error, (OSError, UnreadableText)):
        return str(error)
    return type(error).__name__ + ": " + str(error)


def _unreadable(path: str, what: str, error: Exception) -> ScanResult:
    """Return the result for a file or folder that was not judged."""
    return ScanResult(
        findings=[Finding(
            rule_id="SSH-000",
            severity=Severity.HIGH,
            message="cannot read " + what + ": " + _reason(error),
            directive="",
            line=0,
            path=path,
            hint="If this is expected, name the files instead of the folder." if what == "folder" else "",
            citation="",
        )],
        files_scanned=0,
        directives_scanned=0,
        verdict=Verdict.UNHEALTHY,
        error=_reason(error),
    )


def scan_file(path: str, options: Options) -> ScanResult:
    """Scan one file. IO errors, files that are not text and any other
    error while judging this file become a single HIGH finding, so the
    verdict rollup stays uniform and the next files are still judged.
    """
    try:
        return _judge_file(path, options)
    except Exception as e:
        return _unreadable(path, "file", e)


def _judge_file(path: str, options: Options) -> ScanResult:
    content, note = read_text(path)
    r = scan_text(content, path, options)
    if note.startswith("UTF-8") and (options.strict or options.include_info):
        r.findings.insert(0, Finding(
            rule_id="SSH-000",
            severity=Severity.INFO,
            message=(
                "the file starts with a byte-order mark; if this is the"
                " live file, sshd rejects line 1"
            ),
            directive="",
            line=1,
            path=path,
            hint="save the live file as UTF-8 without a byte-order mark",
            citation="",
        ))
        r.verdict = compute_verdict(r.findings, r.files_scanned, options)
    return r


def scan_paths(paths: Iterable[str], options: Options) -> ScanResult:
    """Scan every path, merging into one ScanResult."""
    merged = ScanResult()

    def locked(e: OSError) -> None:
        # os.walk() passes over a folder it cannot list unless told.
        merged.findings.extend(
            _unreadable(e.filename or p, "folder", e).findings)

    for p in paths:
        if os.path.isdir(p):
            recognised = False
            before = len(merged.findings)
            for root, _dirs, files in walk(p, locked):
                for name in files:
                    full = os.path.join(root, name)
                    if _looks_like_sshd_config(full):
                        recognised = True
                        r = scan_file(full, options)
                        merged.findings.extend(r.findings)
                        merged.files_scanned += r.files_scanned
                        merged.directives_scanned += r.directives_scanned
            # A folder that cannot be listed is a finding already.
            if not recognised and len(merged.findings) == before:
                merged.unmatched_folders.append(p)
        else:
            r = scan_file(p, options)
            merged.findings.extend(r.findings)
            merged.files_scanned += r.files_scanned
            merged.directives_scanned += r.directives_scanned
    merged.verdict = compute_verdict(
        merged.findings, merged.files_scanned, options
    )
    merged.findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return merged


__all__ = ["FOLDER_NAMES", "scan_text", "scan_file", "scan_paths"]
