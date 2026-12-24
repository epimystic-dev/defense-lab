"""Scanner: open file(s), classify, parse, run rules, roll up verdict."""

from __future__ import annotations

import os
from typing import Iterable, List, Optional

from ._walk import walk
from .parse_compose import ComposeTree, parse_compose
from .parse_dockerfile import Instruction, parse_dockerfile
from .rules import run_all
from .textio import UnreadableText, read_text
from .types import FileKind, Finding, Options, ScanResult, Severity, Verdict
from .verdict import compute_verdict


_DOCKERFILE_NAMES = {"dockerfile", "containerfile"}
_COMPOSE_NAMES = {
    "docker-compose.yml", "docker-compose.yaml",
    "compose.yml", "compose.yaml",
}
# Compose merges these onto the base file next to them.
_OVERRIDE_NAMES = {
    "docker-compose.override.yml", "docker-compose.override.yaml",
    "compose.override.yml", "compose.override.yaml",
}
# What the report says about the names that classify_filename() knows.
FOLDER_NAMES = (
    "Dockerfile, Containerfile, Dockerfile.*, *.Dockerfile, compose.yml,"
    " compose.override.yml, docker-compose.yml, docker-compose.*.yml and"
    " *.compose.yml (or .yaml)"
)


def classify_filename(path: str) -> FileKind:
    base = os.path.basename(path).lower()
    if base in _DOCKERFILE_NAMES:
        return FileKind.DOCKERFILE
    if base in _COMPOSE_NAMES or base in _OVERRIDE_NAMES:
        return FileKind.COMPOSE
    # Common variants
    if base.startswith("dockerfile.") or base.endswith(".dockerfile"):
        return FileKind.DOCKERFILE
    if (base.startswith("docker-compose.")
            and base.endswith((".yml", ".yaml"))) \
            or base.endswith(".compose.yml") \
            or base.endswith(".compose.yaml"):
        return FileKind.COMPOSE
    return FileKind.UNKNOWN


def classify_content(content: str) -> FileKind:
    for raw in content.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        up = s.split(None, 1)[0].upper()
        if up == "FROM":
            return FileKind.DOCKERFILE
        if up in ("ARG", "RUN", "COPY", "ADD", "ENV", "USER",
                  "WORKDIR", "LABEL"):
            return FileKind.DOCKERFILE
        if s.startswith("services:") or s == "services:" \
                or s.startswith("version:"):
            return FileKind.COMPOSE
        break
    # Fall back on scanning: if we see 'services:' at column 0 anywhere,
    # treat it as compose.
    for raw in content.splitlines():
        if raw.strip().lower() == "services:":
            return FileKind.COMPOSE
    return FileKind.UNKNOWN


def _not_scanned(path: str, message: str, hint: str, error: str) -> ScanResult:
    """Return the result for an input that no rule could look at."""
    return ScanResult(
        findings=[Finding(
            rule_id="COMPOSE-000",
            severity=Severity.HIGH,
            message=message,
            subject="",
            line=0,
            path=path,
            hint=hint,
            citation="",
        )],
        files_scanned=0,
        instructions_scanned=0,
        verdict=Verdict.UNHEALTHY,
        error=error,
    )


def _unreadable(path: str, what: str, error: Exception) -> ScanResult:
    """Return the result for a file or folder that was not judged. An
    error that nobody expected is named by its type as well.
    """
    reason = str(error)
    if not isinstance(error, (OSError, UnreadableText)):
        reason = type(error).__name__ + ": " + reason
    hint = "If this is expected, name the files instead of the folder."
    return _not_scanned(path, "cannot read " + what + ": " + reason,
                        hint if what == "folder" else "", reason)


def _nothing_recognised(k: FileKind, instructions: List[Instruction],
                        compose: Optional[ComposeTree]) -> str:
    """Say what is missing from a file that gave the rules nothing."""
    if k is FileKind.DOCKERFILE:
        return "" if instructions else "no Dockerfile instruction found"
    if compose is None or compose.services:
        return ""
    if "services" in compose.root:
        return "no service could be read from the services: key"
    if "include" in compose.root:
        return ""
    return "no services: key found at the start of a line"


def scan_text(content: str, path: str, options: Options,
              kind: Optional[FileKind] = None) -> ScanResult:
    """Scan one text buffer. ``path`` is the display label."""
    k = kind if kind is not None else classify_filename(path)
    if k is FileKind.UNKNOWN:
        k = classify_content(content)
    instructions: list = []
    compose: Optional[ComposeTree] = None
    if k is FileKind.DOCKERFILE:
        instructions = parse_dockerfile(content)
    elif k is FileKind.COMPOSE:
        compose = parse_compose(content)
    else:
        return _not_scanned(
            path,
            "cannot classify as Dockerfile or docker-compose: " + path,
            "Rename the file to Dockerfile / docker-compose.yml or pass --as dockerfile|compose.",
            "unknown file kind",
        )
    missing = _nothing_recognised(k, instructions, compose)
    if missing:
        return _not_scanned(
            path,
            "nothing to check: " + missing,
            "Check that this is the intended file and that it is complete.",
            missing,
        )
    if compose is not None:
        compose.override = os.path.basename(path).lower() in _OVERRIDE_NAMES
    findings = run_all(instructions, compose, path, options)
    if (compose is not None and compose.override
            and (options.include_info or options.strict)
            and any(options.rule_enabled(r)
                    for r in ("DC-005", "DC-008", "DC-009"))):
        findings.append(Finding(
            rule_id="COMPOSE-000",
            severity=Severity.INFO,
            message=(
                "override file: missing settings (DC-005, DC-008, DC-009)"
                " are not reported, because the base file normally"
                " supplies them"
            ),
            subject="<file>",
            line=0,
            path=path,
        ))
    n_instr = len(instructions) if instructions else (
        len(compose.services) if compose is not None else 0)
    r = ScanResult(
        findings=findings,
        files_scanned=1,
        instructions_scanned=n_instr,
    )
    r.verdict = compute_verdict(findings, r.files_scanned, options)
    return r


def scan_file(path: str, options: Options,
              kind: Optional[FileKind] = None) -> ScanResult:
    """Scan one file. Input that cannot be read, and any other error while
    judging this file, becomes a single HIGH finding, so the next files
    are still judged.
    """
    try:
        content, _note = read_text(path)
        return scan_text(content, path, options, kind)
    except Exception as e:
        return _unreadable(path, "file", e)


def scan_paths(paths: Iterable[str], options: Options,
               kind: Optional[FileKind] = None) -> ScanResult:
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
                    k = classify_filename(full)
                    if k is FileKind.UNKNOWN:
                        continue
                    recognised = True
                    r = scan_file(full, options, k)
                    merged.findings.extend(r.findings)
                    merged.files_scanned += r.files_scanned
                    merged.instructions_scanned += r.instructions_scanned
            # A folder that cannot be listed is a finding already.
            if not recognised and len(merged.findings) == before:
                merged.unmatched_folders.append(p)
            continue
        r = scan_file(p, options, kind)
        merged.findings.extend(r.findings)
        merged.files_scanned += r.files_scanned
        merged.instructions_scanned += r.instructions_scanned
    merged.verdict = compute_verdict(
        merged.findings, merged.files_scanned, options,
    )
    merged.findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return merged


__all__ = [
    "FOLDER_NAMES",
    "classify_filename",
    "classify_content",
    "scan_text",
    "scan_file",
    "scan_paths",
]
