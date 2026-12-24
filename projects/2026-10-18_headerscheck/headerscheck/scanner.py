"""Scanner: open file(s), parse, run rules, roll up verdict."""

from __future__ import annotations

import os
from typing import Iterable

from ._walk import walk
from .parse import read_capture
from .rules import run_all
from .textio import UnreadableText, read_text
from .types import Finding, Options, ScanResult, Severity, Verdict
from .verdict import compute_verdict


def scan_text(content: str, path: str, options: Options) -> ScanResult:
    capture = read_capture(content)
    responses, err = capture.responses, capture.error
    if err is not None:
        return ScanResult(
            findings=[Finding(
                rule_id="HDR-000",
                severity=Severity.HIGH,
                message=err,
                header="",
                path=path,
                hint="file is not a parseable HTTP response or HAR entry",
                citation="",
            )],
            files_scanned=1,
            responses_scanned=0,
            verdict=Verdict.UNHEALTHY,
            error=err,
            interim_skipped=capture.interim_skipped,
            no_response=capture.no_response,
        )
    findings: list[Finding] = []
    for response in responses:
        findings.extend(run_all(response, path, options))
    r = ScanResult(
        findings=findings,
        files_scanned=1,
        responses_scanned=len(responses),
        interim_skipped=capture.interim_skipped,
    )
    if len(responses) > 1:
        r.multi_response_paths.add(path)
    r.verdict = compute_verdict(findings, r.files_scanned, options)
    return r


def _read_file(path: str) -> str:
    """Return the text of a capture. The body is ignored, so a binary
    body (an image, a compressed page) does not make the file unreadable.
    """
    try:
        return read_text(path)[0]
    except UnreadableText:
        with open(path, "rb") as f:
            text = f.read().decode("utf-8", errors="replace")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        # The headers must end before the first NUL. In UTF-16 text the
        # NUL bytes start inside the status line.
        head = "\n" + text.partition("\0")[0]
        start = head.find("\nHTTP/")
        if start < 0 or "\n\n" not in head[start:]:
            raise
        return text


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
            rule_id="HDR-000",
            severity=Severity.HIGH,
            message="cannot read " + what + ": " + _reason(error),
            header="",
            path=path,
            hint="If this is expected, name the files instead of the folder." if what == "folder" else "",
            citation="",
        )],
        files_scanned=0,
        responses_scanned=0,
        verdict=Verdict.UNHEALTHY,
        error=_reason(error),
    )


def scan_file(path: str, options: Options) -> ScanResult:
    """Scan one file. Any error while judging it becomes a single HIGH
    finding, so the next files are still judged.
    """
    try:
        return scan_text(_read_file(path), path, options)
    except Exception as e:
        return _unreadable(path, "file", e)


def scan_paths(paths: Iterable[str], options: Options) -> ScanResult:
    merged = ScanResult()
    for p in paths:
        if os.path.isdir(p):
            _merge(merged, _scan_directory(p, options))
        else:
            _merge(merged, scan_file(p, options))
    merged.verdict = compute_verdict(
        merged.findings, merged.files_scanned, options
    )
    merged.findings.sort(key=lambda f: (
        f.path, -1 if f.entry is None else f.entry, f.rule_id,
    ))
    return merged


def _scan_directory(top: str, options: Options) -> ScanResult:
    merged = ScanResult()

    def locked(e: OSError) -> None:
        # os.walk() passes over a folder it cannot list unless told.
        _merge(merged, _unreadable(e.filename or top, "folder", e))

    for root, _dirs, files in walk(top, locked):
        for name in files:
            if not _plausible_filename(name):
                continue
            r = scan_file(os.path.join(root, name), options)
            if r.no_response and name.lower().endswith((".json", ".txt")):
                # Common file types that are often something else.
                merged.files_skipped += 1
                continue
            _merge(merged, r)
    if not merged.responses_scanned and not merged.findings:
        merged.findings.append(Finding(
            rule_id="HDR-000",
            severity=Severity.HIGH,
            message="no HTTP response found in this directory",
            header="",
            path=top,
            hint="point the tool at the folder that holds the captures",
            citation="",
        ))
    return merged


def _merge(into: ScanResult, r: ScanResult) -> None:
    into.findings.extend(r.findings)
    into.files_scanned += r.files_scanned
    into.responses_scanned += r.responses_scanned
    into.interim_skipped += r.interim_skipped
    into.files_skipped += r.files_skipped
    into.multi_response_paths |= r.multi_response_paths


def _plausible_filename(name: str) -> bool:
    low = name.lower()
    return (
        low.endswith(".txt")
        or low.endswith(".http")
        or low.endswith(".headers")
        or low.endswith(".har")
        or low.endswith(".json")
        or "headers" in low
        or "response" in low
    )


__all__ = ["scan_text", "scan_file", "scan_paths"]
