"""Scanner: open file(s), follow their Include lines, run rules, roll up
the verdict.
"""

from __future__ import annotations

import errno
import os
import stat
from dataclasses import replace
from typing import Dict, Iterable, List, Optional, Set, Tuple

from ._walk import _is_junction, _opens_another, walk
from .include import SSH_FOLDER, Config, Saved, read_config, read_drop_ins
from .parse import SOME, is_unclear
from .rules import is_effective_output, run_all
from .textio import UnreadableText, read_text
from .types import (
    DROP_IN_FOLDER, Finding, MatchBlock, Options, ScanResult, Severity,
)
from .verdict import compute_verdict


# The file that sshd reads.
MAIN_NAME = "sshd_config"
# Filename shapes that are usually sshd_config files. Used when a user
# passes a directory - we only scan plausible candidates. A user can
# still pass any single file explicitly.
_SSHD_NAMES = (MAIN_NAME, "sshd.conf")
# What the report says about them; keep it in step with the functions
# below.
FOLDER_NAMES = (
    "sshd_config* and *sshd*.conf, and *.conf in " + DROP_IN_FOLDER)


def _looks_like_sshd_config(name: str) -> bool:
    base = os.path.basename(name)
    if base in _SSHD_NAMES:
        return True
    if base.startswith("sshd_config"):
        return True
    if base.endswith(".conf") and "sshd" in base:
        return True
    return False


def _looks_like_drop_in(name: str) -> bool:
    return name.endswith(".conf") and not name.startswith(".")


def _is_drop_in_folder(folder: str) -> bool:
    return os.path.basename(os.path.abspath(folder)) == DROP_IN_FOLDER


def _around(folder: str) -> str:
    """The folder that holds this sshd_config.d, in the same spelling."""
    head, name = os.path.split(folder)
    if name == DROP_IN_FOLDER:
        return head or os.curdir
    return os.path.join(folder, os.pardir)


def scan_text(content: str, path: str, options: Options) -> ScanResult:
    """Scan one sshd_config string. ``path`` is the display label. There
    is no folder in which an Include line could be looked up.
    """
    return _judge(read_config(content, path), content, options)


def _judge(
    config: Config, content: str, options: Options, alone: str = "",
) -> ScanResult:
    """Run the rules over one configuration. ``alone`` is the folder of
    drop-in files whose main file was not read. Then a setting that is not
    there is left open.
    """
    path = config.files[0] if config.files else ""
    findings = run_all(config.directives, content, path, options)
    missing = [f for f in findings if not f.line and f.directive]
    left_open: List[str] = []
    if alone:
        findings = [f for f in findings if f not in missing]
        left_open = list(dict.fromkeys(f.directive for f in missing))
    elif config.stopped is not None:
        # What was not read may set it. SSH-000 says that.
        findings = [f for f in findings if f not in missing]
    elif config.not_followed or config.unreadable:
        findings = [
            replace(f, message=f.message
                    + "; a file that was not read may set it")
            if f in missing else f for f in findings
        ]
    findings.extend(_reading_problems(config, options))
    r = ScanResult(
        findings=findings,
        files_scanned=len(config.files),
        directives_scanned=len({(d.path, d.line) for d in config.directives}),
        files=list(config.files),
        includes_not_followed=list(config.not_followed),
        match_blocks_not_judged=list(dict.fromkeys(
            MatchBlock(d.path, d.line, d.value) for d in config.directives
            if d.keyword == "Match" and d.reach == SOME)),
        files_not_loaded=list(config.passed_over),
        main_file_not_read=[alone] if alone else [],
        settings_left_open=left_open,
        effective_output=(
            [path] if is_effective_output(config.directives, content) else []),
    )
    r.verdict = compute_verdict(
        r.findings, r.files_scanned, options, r.settled)
    return r


def _holds_configuration(folder: str) -> bool:
    return any(os.path.lexists(os.path.join(folder, *names)) for names in (
        (MAIN_NAME,), ("ssh", MAIN_NAME), ("etc", "ssh", MAIN_NAME),
        (DROP_IN_FOLDER,)))


def _reading_problems(config: Config, options: Options) -> List[Finding]:
    out = [
        _unreadable(path, what, error)
        for path, what, error in config.unreadable
    ]
    for d, pattern in config.folders:
        better = pattern.rstrip("/")
        if not better.endswith(".conf"):
            better += "/*.conf"
        out.append(Finding(
            rule_id="SSH-000", severity=Severity.MEDIUM,
            message="sshd loads nothing here, because the pattern names a"
                    " folder and not the files in it",
            directive=d.keyword, line=d.line, path=d.path,
            hint="write Include " + better,
        ))
    for d in config.directives:
        if is_unclear(d):
            out.append(Finding(
                rule_id="SSH-000", severity=Severity.MEDIUM,
                message="this block applies to every connection in some"
                        " versions of OpenSSH and not in others",
                directive=d.keyword, line=d.line, path=d.path,
                hint="write the line without quotes, backslashes and blanks"
                     " around =, for example Match User *",
            ))
    if config.stopped is not None:
        d, reason, hint = config.stopped
        out.append(Finding(
            rule_id="SSH-000", severity=Severity.HIGH, message=reason,
            directive=d.keyword, line=d.line, path=d.path, hint=hint,
        ))
    if options.strict or options.include_info:
        for path in config.marked:
            out.append(Finding(
                rule_id="SSH-000",
                severity=Severity.INFO,
                message=(
                    "the file starts with a byte-order mark; if this is"
                    " the live file, sshd rejects line 1"
                ),
                directive="",
                line=1,
                path=path,
                hint="save the live file as UTF-8 without a byte-order mark",
                citation="",
            ))
    return out


def _reason(error: Exception) -> str:
    """Say why an input could not be judged. An error that nobody
    expected is named by its type as well.
    """
    if isinstance(error, (OSError, UnreadableText)):
        return str(error)
    return type(error).__name__ + ": " + str(error)


def _unreadable(path: str, what: str, error: Exception, named: bool = False) -> Finding:
    """The finding for a file or folder that was not judged."""
    return Finding(
        rule_id="SSH-000",
        severity=Severity.HIGH,
        message="cannot read " + what + ": " + _reason(error),
        directive="",
        line=0,
        path=path,
        hint="If this is expected, name the files instead of the folder." if named else "",
        citation="",
    )


# The path as the user sees it, and the folder scan that found it, or ""
# if the user named the file itself.
_Entry = Tuple[str, str]


class _Run:
    """One call of the tool. Every file gets one role, however it was
    named: a main file, a part of one, or a drop-in file alone.
    """

    def __init__(self, options: Options):
        self.options = options
        self.merged = ScanResult()
        self.error: Optional[str] = None
        self.mains: Dict[str, _Entry] = {}
        # For each folder sshd_config.d its files, and those with other
        # names, which a scan came across.
        self.drop_ins: Dict[str, Dict[str, _Entry]] = {}
        self.others: Dict[str, List[str]] = {}
        # Links to folders that a scan did not enter, and the scan.
        self.links: List[_Entry] = []
        self.loaded: Dict[str, Tuple[str, Config]] = {}
        # What a judged main file includes, by key() and by identity().
        self.covered: Set[str] = set()
        self.real_paths: Dict[str, str] = {}

    # Names. The file system is asked once for each path.

    def identity(self, path: str) -> str:
        """One spelling for each file. Links are followed."""
        if path not in self.real_paths:
            self.real_paths[path] = os.path.realpath(path)
        return self.real_paths[path]

    def key(self, path: str) -> str:
        """One spelling for each path. Links are not followed. Windows
        opens a file under other capital letters too, and knows the right
        ones.
        """
        plain = os.path.abspath(path)
        if os.name != "nt":
            return plain
        real = self.identity(path)
        same = os.path.normcase(real) == os.path.normcase(plain)
        return real if same else plain

    def is_inside(self, path: str, folder: str) -> bool:
        inner, outer = (
            os.path.normcase(self.identity(p)) for p in (path, folder))
        try:
            return os.path.commonpath([inner, outer]) == outer
        except ValueError:
            return False  # on Windows, two different drives

    def parts_of(self, config: Config) -> Set[str]:
        """The included files, also those that could not be read."""
        return {self.key(path) for path in config.files[1:] + config.found} | {
            self.identity(path) for path in config.files[1:]}

    # Which files there are.

    def add(self, path: str) -> None:
        folder = path
        if self.options.root is not None:
            # A link in the copy does not lead to a folder of this machine.
            try:
                folder = Saved(self.options.root).resolve(path)
            except OSError:
                folder = ""  # load() says what is wrong
        if folder and os.path.isdir(folder):
            self.add_folder(
                path if self.key(folder) == self.key(path) else folder)
        else:
            self.add_file(path, "")

    def add_file(self, path: str, top: str) -> None:
        folder = os.path.dirname(path) or os.curdir
        if _is_drop_in_folder(folder):
            group = self.drop_ins.setdefault(self.key(folder), {})
            if not top or self.key(path) not in group:
                group[self.key(path)] = (path, top)
        elif not top:
            self.mains[self.key(path)] = (path, top)
        else:
            self.mains.setdefault(self.key(path), (path, top))

    def add_folder(self, top: str) -> None:
        # Without a slash at its end, so that every path has one spelling.
        top = os.path.dirname(os.path.join(top, ""))
        recognised = False
        before = len(self.merged.findings)

        def locked(e: OSError) -> None:
            # os.walk() passes over a folder it cannot list unless told.
            self.merged.findings.append(
                _unreadable(e.filename or top, "folder", e, named=True))

        for root, dirs, files in walk(top, locked):
            if not os.access(root, os.X_OK):
                # Its names can be listed, but nothing in it can be read.
                locked(PermissionError(
                    errno.EACCES, os.strerror(errno.EACCES), root))
                continue
            dirs.sort(key=os.fsencode)
            for name in list(dirs):
                # A folder inside is found under its own name.
                path = os.path.join(root, name)
                if os.path.islink(path) or _is_junction(path):
                    self.links.append((path, top))
                    dirs.remove(name)
            parts = _is_drop_in_folder(root)
            wanted = _looks_like_drop_in if parts else _looks_like_sshd_config
            for name in sorted(files, key=os.fsencode):
                path = os.path.join(root, name)
                if wanted(name):
                    recognised = True
                    if _opens_another(name):
                        self.fail(path, OSError("Windows cannot open this name"))
                    else:
                        self.add_file(path, top)
                elif parts and not name.startswith("."):
                    self.others.setdefault(self.key(root), []).append(path)
        # A folder that cannot be listed is a finding already.
        if not recognised and len(self.merged.findings) == before:
            self.merged.unmatched_folders.append(top)

    # Reading them.

    def saved(self, folder: str) -> Tuple[Saved, str]:
        """Where Include lines are looked up for a main file in ``folder``."""
        if self.options.root is not None:
            return Saved(self.options.root), ""
        whole = os.path.abspath(folder)
        parts = whole.replace(os.sep, "/").split("/")
        if parts[-3:] == ["usr", "etc", "ssh"]:
            # Some systems keep the main file there, apart from /etc/ssh.
            return Saved(folder, tuple(parts[-3:])), ""
        return Saved(folder, SSH_FOLDER), whole if os.sep == "/" else ""

    def real_file(self, entry: _Entry, saved: Saved) -> str:
        """The file to open. In a copy of a file system a link leads to a
        place in the copy, and the scan of a folder does not leave it.
        """
        path, top = entry
        real = path
        if self.options.root is not None:
            real = saved.resolve(path)
        elif top and not self.is_inside(path, top):
            if not self.is_inside(os.path.dirname(path) or os.curdir, top):
                raise OSError(
                    path + " leads outside " + top + "; to read it, name the"
                    " file itself")
            real = saved.resolve(path)
        if (top or self.options.root is not None) and not stat.S_ISREG(
                os.stat(real).st_mode):
            # Reading a pipe that a scan came across would never end.
            raise OSError(path + " is not a regular file")
        return real

    def load(self) -> None:
        for key, entry in self.mains.items():
            path = entry[0]
            try:
                saved, own = self.saved(os.path.dirname(path) or os.curdir)
                text, note = read_text(self.real_file(entry, saved))
                self.loaded[key] = (
                    text, read_config(text, path, note, saved, own))
            except Exception as e:
                self.fail(path, e)

    def fail(self, path: str, error: Exception, what: str = "file") -> None:
        self.error = _reason(error)
        self.merged.findings.append(_unreadable(path, what, error))

    # Judging them.

    def is_copy(self, key: str) -> bool:
        """True for sshd_config.bak and the like, next to the file that
        sshd reads. A file that the user named is judged as a whole, and so
        is one with another name, which can belong to a second sshd.
        """
        path, top = self.mains[key]
        folder, name = os.path.split(path)
        return (bool(top)
                and name.startswith(tuple(MAIN_NAME + c for c in ".~-"))
                and self.key(os.path.join(folder, MAIN_NAME)) in self.loaded)

    def judge_copy(self, path: str, text: str, config: Config) -> ScanResult:
        """The findings in the lines of the copy itself. sshd does not read
        it, so what its Include lines load is no matter of this server.
        """
        r = _judge(config, text, replace(
            self.options, disabled=self.options.disabled + ("SSH-016",)))
        findings = [f for f in r.findings if f.path == path]
        if self.options.rule_enabled("SSH-016"):
            own = [d for d in config.directives if d.path == path]
            findings += [f for f in run_all(own, text, path, self.options)
                         if f.rule_id == "SSH-016"]
        return ScanResult(
            findings=findings, files=[path],
            directives_scanned=sum(d.path == path for d in config.directives),
            files_not_loaded=[
                p for p in config.files[1:] if self.is_left(p)])

    def judge_mains(self) -> None:
        parts = {
            key: self.parts_of(config) for key, (_text, config) in
            self.loaded.items()}
        included_by: Dict[str, Set[str]] = {}
        for key, names in parts.items():
            if not self.is_copy(key):
                for name in names:
                    included_by.setdefault(name, set()).add(key)

        def is_part(key: str) -> bool:
            path = self.mains[key][0]
            by = included_by.get(key, set()) | included_by.get(
                self.identity(path), set())
            if os.path.basename(path) == MAIN_NAME:
                by = {k for k in by
                      if os.path.basename(self.mains[k][0]) == MAIN_NAME}
            return bool(by - {key})

        # A part is judged alone only if no main file covers it, as with
        # two files that include each other. A copy is not judged if the
        # main file is a link to it.
        for key in sorted(
                self.loaded, key=lambda k: (is_part(k), self.is_copy(k))):
            if key in self.covered and (is_part(key) or self.is_copy(key)):
                continue
            path = self.mains[key][0]
            text, config = self.loaded[key]
            try:
                if self.is_copy(key):
                    self.add_result(self.judge_copy(path, text, config))
                    continue
                self.covered |= parts[key] | {key, self.identity(path)}
                self.add_result(_judge(config, text, self.options))
            except Exception as e:
                self.fail(path, e)

    def main_beside(self, folder: str) -> bool:
        """True if the main file that a folder sshd_config.d belongs to
        was read.
        """
        return self.key(os.path.join(
            os.path.dirname(os.path.abspath(folder)), MAIN_NAME)
        ) in self.loaded

    def is_left(self, path: str) -> bool:
        """True if no main file that was judged loads the file."""
        return (self.key(path) not in self.covered
                and self.identity(path) not in self.covered)

    def judge_drop_ins(self) -> None:
        for folder in sorted(set(self.drop_ins) | set(self.others)):
            entries = [e for e in self.drop_ins.get(folder, {}).values()
                       if self.is_left(e[0])]
            entries.sort(key=lambda e: os.fsencode(os.path.basename(e[0])))
            others = [p for p in self.others.get(folder, ())
                      if self.is_left(p)]
            if self.main_beside(folder):
                there = []
                for path, _top in entries:
                    if os.path.lexists(path):
                        there.append(path)
                    else:
                        self.fail(path, FileNotFoundError(
                            errno.ENOENT, os.strerror(errno.ENOENT), path))
                others = there + others
            elif entries:
                self.judge_alone(entries)
            elif others:
                self.merged.main_file_not_read.append(
                    os.path.dirname(others[0]))
            self.merged.files_not_loaded.extend(others)

    def judge_links(self) -> None:
        """A scan does not follow links to folders. It says so if one leads
        out of the folder that was named, to files that it looks for.
        """
        for path, top in self.links:
            real = path
            if self.options.root is not None:
                try:
                    real = Saved(self.options.root).resolve(path)
                except OSError:
                    continue  # it leads to nothing in the copy
            parts = _is_drop_in_folder(path)
            if self.is_inside(real, top) or (parts and self.main_beside(path)):
                continue
            if parts or _holds_configuration(real):
                self.fail(path, OSError(
                    "this link leads outside " + top + "; to read what is"
                    " there, name it itself"), "folder")

    def judge_alone(self, entries: List[_Entry]) -> None:
        """Judge drop-in files whose main file is not in this run."""
        first, top = entries[0]
        folder = os.path.dirname(first) or os.curdir
        saved, own = self.saved(_around(folder))
        if self.options.root is None and (
                not top or self.key(top) == self.key(folder)):
            # Only this folder was named, not the one around it.
            saved = Saved(folder, saved.at + (DROP_IN_FOLDER,))
        paths = []
        for entry in entries:
            try:
                paths.append(self.real_file(entry, saved))
            except Exception as e:
                self.fail(entry[0], e)
        try:
            config = read_drop_ins(paths, saved, own)
            self.add_result(
                _judge(config, "", self.options, folder) if config.files
                else ScanResult(
                    findings=_reading_problems(config, self.options)))
        except Exception as e:
            self.fail(first, e)

    def add_result(self, r: ScanResult) -> None:
        for name in _LISTS:
            getattr(self.merged, name).extend(getattr(r, name))
        self.merged.directives_scanned += r.directives_scanned

    def finish(self) -> ScanResult:
        self.load()
        self.judge_mains()
        self.judge_drop_ins()
        self.judge_links()
        r = self.merged
        for name in _LISTS:
            # Two main files can include the same drop-in file.
            setattr(r, name, list(dict.fromkeys(getattr(r, name))))
        spelled: Dict[str, str] = {}
        for path in r.files_not_loaded:
            spelled.setdefault(self.key(path), path)
        r.files_not_loaded = list(spelled.values())
        r.files_scanned = len(r.files)
        r.verdict = compute_verdict(
            r.findings, r.files_scanned, self.options, r.settled)
        r.findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
        return r


_LISTS = (
    "findings", "files", "includes_not_followed", "match_blocks_not_judged",
    "files_not_loaded", "main_file_not_read", "settings_left_open",
    "effective_output",
)


def scan_file(path: str, options: Options) -> ScanResult:
    """Scan one file with the files that it includes. IO errors, files
    that are not text and any other error while judging this file become
    a single HIGH finding, so the verdict rollup stays uniform.
    """
    run = _Run(options)
    run.add_file(path, "")
    r = run.finish()
    r.error = run.error
    return r


def scan_paths(paths: Iterable[str], options: Options) -> ScanResult:
    """Scan every path, merging into one ScanResult. An error in one file
    is a finding, and the other files are still judged.
    """
    run = _Run(options)
    for p in paths:
        run.add(p)
    return run.finish()


__all__ = ["FOLDER_NAMES", "scan_text", "scan_file", "scan_paths"]
