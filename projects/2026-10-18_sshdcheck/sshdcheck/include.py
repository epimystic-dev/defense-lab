"""Follow Include lines the way sshd does, but only inside a saved copy.

sshd reads an included file at the place of the Include line. The values
in such a file therefore win over the lines below it, and a Match line in
it ends with the file.

A tool that follows paths from its input must not leave the place that
the user named. Two things can stand for the server:

  * a folder, which stands for /etc/ssh. That is the folder of the
    sshd_config that is judged. Nothing outside it is read.
  * a copy of a whole file system (``--root``). Every path of the server
    is looked up in it, also the targets of symbolic links. ``--root /``
    means the server itself.

What cannot be followed is never passed over: it is listed in
``Config.not_followed``, ``unreadable`` or ``stopped``. Only what stands in
a Match block for some connections is left out of ``not_followed``, because
such a block is not judged.
"""

from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from ._walk import _opens_another
from .parse import SOME, Directive, parse_text
from .textio import read_text
from .types import NotFollowed


# sshd refuses to start when Include lines are nested deeper than this.
MAX_DEPTH = 16
# sshd has no such limits. They end a scan of files that load each other
# in ever new combinations, and of patterns such as */../*/../x that find
# more names with every part.
MAX_FILES = 1000
MAX_TEXT = 8 * 1024 * 1024
MAX_NAMES = 100000
# The same number that Linux allows in one path.
_MAX_LINKS = 40

SSH_FOLDER = ("etc", "ssh")

Place = Tuple[str, ...]  # the parts of an absolute path on the server


class _NotFollowed(Exception):
    """An Include pattern cannot be looked up; the text says why."""


class _TooManyNames(Exception):
    """The patterns of one configuration find more than MAX_NAMES."""


@dataclass
class Matches:
    """What an Include pattern names."""

    files: List[str] = field(default_factory=list)  # to be read, in order
    # The same files as the pattern found them, before links were
    # followed, and also those that cannot be read.
    found: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)  # not followed
    # What cannot be read: "file" or "folder", and the error.
    errors: List[Tuple[str, OSError]] = field(default_factory=list)
    # Files in a folder such as sshd_config.d that the pattern leaves out.
    passed_over: List[str] = field(default_factory=list)
    # True if the pattern has no wildcard at its end and names a folder.
    is_folder: bool = False


@dataclass
class Config:
    """One sshd configuration: a main file and what it includes."""

    # In the order in which sshd reads them.
    directives: List[Directive] = field(default_factory=list)
    # Every file that was read, each one once.
    files: List[str] = field(default_factory=list)
    # Of these, the ones that start with a UTF-8 byte-order mark.
    marked: List[str] = field(default_factory=list)
    # Every file that an Include pattern found, whether it was read or not.
    found: List[str] = field(default_factory=list)
    # Files next to these that no Include pattern found.
    passed_over: List[str] = field(default_factory=list)
    not_followed: List[NotFollowed] = field(default_factory=list)
    # Include lines that name a folder, and the pattern.
    folders: List[Tuple[Directive, str]] = field(default_factory=list)
    # Files and folders that cannot be read: path, "file" or "folder",
    # and the error.
    unreadable: List[Tuple[str, str, Exception]] = field(
        default_factory=list)
    # Why sshd or this tool stops reading: the Include line, the reason
    # and a hint.
    stopped: Optional[Tuple[Directive, str, str]] = None


# ---------------------------------------------------------------------------
# File names with wildcards, as in OpenSSH's own glob()
# ---------------------------------------------------------------------------

def _bytes(name: str) -> str:
    """One character for each byte of a file name, because ? stands for
    one byte.
    """
    return os.fsencode(name).decode("latin-1")


def _wildcards(part: str) -> Tuple[List[Optional[Callable[[str], bool]]], bool]:
    """Turn one part of a pattern into a list of tests, one for each
    character of the name. None stands for ``*``. The second value is
    False if the part has no wildcard and names one file.
    """
    tests: List[Optional[Callable[[str], bool]]] = []
    wild = False
    i = 0
    while i < len(part):
        ch = part[i]
        i += 1
        if ch == "*":
            tests.append(None)
            wild = True
        elif ch == "?":
            tests.append(lambda c: True)
            wild = True
        elif ch == "[":
            chosen = _bracket(part, i)
            if chosen is None:
                tests.append("[".__eq__)
            else:
                test, i = chosen
                tests.append(test)
                wild = True
        else:
            if ch == "\\" and i < len(part):
                ch = part[i]
                i += 1
            tests.append(ch.__eq__)
    return tests, wild


def _bracket(part: str, i: int) -> Optional[Tuple[Callable[[str], bool], int]]:
    """Read ``[...]`` from the character after the bracket. None if the
    bracket is never closed, which makes it an ordinary character. Only
    ``!`` negates it; ``^`` is a character like any other there.
    """
    negated = part[i:i + 1] == "!"
    if negated:
        i += 1
    ranges: List[Tuple[str, str]] = []
    first = True
    while True:
        ch = part[i:i + 1]
        if not ch:
            return None
        if ch == "]" and not first:
            return (lambda c: any(
                a <= c <= b for a, b in ranges) != negated), i + 1
        if ch == "[" and part[i + 1:i + 2] in (":", "=", "."):
            raise _NotFollowed("this tool does not know the pattern " + part)
        first = False
        if ch == "\\" and part[i + 1:i + 2]:
            i += 1
            ch = part[i]
        i += 1
        last = ch
        if part[i:i + 1] == "-" and part[i + 1:i + 2] not in ("", "]"):
            last = part[i + 1]
            i += 2
            if last == "\\" and part[i:i + 1]:
                last = part[i]
                i += 1
        ranges.append((ch, last))


def wildcard_match(
    text: str, tests: Sequence[Optional[Callable[[str], bool]]]
) -> bool:
    """Does the whole text pass the tests? The time grows with the length
    of both at most, whatever the pattern is.
    """
    i = j = 0
    star = -1
    mark = 0
    while i < len(text):
        test = tests[j] if j < len(tests) else False
        if test is None:
            star, mark = j, i
            j += 1
        elif test and test(text[i]):
            i += 1
            j += 1
        elif star >= 0:
            mark += 1
            i, j = mark, star + 1
        else:
            return False
    return all(test is None for test in tests[j:])


# ---------------------------------------------------------------------------
# The saved copy
# ---------------------------------------------------------------------------

# A Windows file can be a reparse point without being a link.
_LINK_TAGS = tuple(
    getattr(stat, name) for name in
    ("IO_REPARSE_TAG_SYMLINK", "IO_REPARSE_TAG_MOUNT_POINT")
    if hasattr(stat, name))


class Saved:
    """The files of a server, as far as they were saved.

    ``top`` is a folder on this machine and ``at`` the path that it has
    on the server. All look-ups take place in the paths of the server, so
    that ``..`` and symbolic links cannot leave ``top``.
    """

    def __init__(self, top: str, at: Place = ()):
        self.top = top
        self.at = at
        # With --root / the server itself is read. What is not there is
        # not missing in a copy: sshd does not find it either. On Windows
        # such a folder is a drive or a share, on which a copy may lie.
        whole = os.path.abspath(top)
        self.live = (
            not at and os.name != "nt" and os.path.dirname(whole) == whole)
        self.names_seen = 0
        self.listings: Dict[str, List[str]] = {}

    # What the class asks the file system. Tests replace these.

    def _names(self, path: str) -> List[str]:
        return os.listdir(path)

    def _link(self, path: str) -> Optional[str]:
        """The target if the path is a symbolic link or a Windows
        junction, "" if it is not one, and None if it does not exist.
        """
        try:
            info = os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        if (stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_reparse_tag", None) in _LINK_TAGS):
            return os.readlink(path)
        return ""

    def _mode(self, path: str) -> int:
        return os.lstat(path).st_mode

    # The look-up.

    def _listing(self, path: str) -> List[str]:
        if path not in self.listings:
            self.listings[path] = self._names(path)
        return self.listings[path]

    def here(self, place: Place) -> str:
        """The path on this machine."""
        if place[:len(self.at)] != self.at:
            raise self._outside()
        return os.path.join(self.top, *place[len(self.at):])

    def _outside(self) -> _NotFollowed:
        at = "/" + "/".join(self.at)
        return _NotFollowed(
            "this leads outside " + self.top
            + (", which stands for " + at if self.top != at else "")
            + "; if more of the server was saved, name that copy with"
            " --root, or --root / on the server itself")

    def _above(self, place: Place) -> bool:
        """True for the folders on the way from / down to the copy."""
        return (len(place) <= len(self.at)
                and self.at[:len(place)] == place)

    def _child(
        self, folder: Place, name: str, links: List[int], listed: bool = False,
    ) -> Optional[Place]:
        """The place that a name in a folder leads to, or None if there is
        no such name. ``listed`` names come from a listing of the folder.
        """
        if name in (".", ".."):
            if not self._above(folder) and not stat.S_ISDIR(
                    self._mode(self.here(folder))):
                return None  # there is no "file/.."
            return folder if name == "." else folder[:-1]
        place = folder + (name,)
        if self._above(place):
            return place
        parent = self.here(folder)
        if not listed and (os.name == "nt" or sys.platform == "darwin"):
            # There a name also opens under another spelling, and with a
            # backslash, a colon or a full stop at its end it opens
            # something else.
            try:
                names = self._listing(parent)
            except (FileNotFoundError, NotADirectoryError):
                return None
            if name not in names:
                if sys.platform == "darwin" and name.lower() in [
                        n.lower() for n in names]:
                    raise _NotFollowed(
                        name + " has other capital letters in its folder; it"
                        " depends on the file system whether sshd finds it")
                return None
        if _opens_another(name):
            raise _NotFollowed(name + " is a name that Windows cannot open")
        target = self._link(os.path.join(parent, name))
        if target is None:
            if listed:
                raise _NotFollowed(
                    name + " is in the folder but cannot be opened")
            return None
        if not target:
            return place
        links[0] -= 1
        if links[0] < 0:
            raise _NotFollowed("too many symbolic links in " + name)
        if os.name == "nt":
            target = target.replace("\\", "/")
            if target.startswith("//?/"):
                target = target[4:]
            if target[1:2] == ":":
                raise _NotFollowed(name + " is a link to " + target)
        start = () if target.startswith("/") else folder
        found = self._descend(start, _parts(target), links)
        if found is None:
            # A pattern finds such a link, and sshd then refuses to start.
            raise _NotFollowed(
                name + " is a link to " + target + ", which is not there"
                + ("" if self.live else "; if this is a copy, the server"
                   " may have it"))
        return found

    def _descend(self, place: Place, names: List[str], links: List[int]) -> Optional[Place]:
        for name in names:
            found = self._child(place, name, links)
            if found is None:
                return None
            place = found
        return place

    def resolve(self, path: str) -> str:
        """The file that a path below ``top`` leads to on the server. A
        link in the copy of a file system must not lead to the files of
        this machine.
        """
        inner = os.path.relpath(path, self.top)
        if inner.split(os.sep)[0] == os.pardir:
            # It is inside only if links are followed on the way to it.
            inner = os.path.relpath(
                os.path.realpath(path), os.path.realpath(self.top))
        try:
            place = self._descend(
                self.at, _parts(inner.replace(os.sep, "/")), [_MAX_LINKS])
        except _NotFollowed as e:
            raise OSError(str(e))
        if place is None:
            raise FileNotFoundError(2, "No such file or directory", path)
        return self.here(place)

    def match(self, pattern: str) -> Matches:
        """The regular files that a pattern names, in the order of sshd.
        A folder is passed over, because sshd reads nothing from it.
        """
        out = Matches()
        parts = _parts(pattern)
        # The path as glob(3) builds it, which sets the order, and the
        # place that it leads to.
        found: List[Tuple[str, Place]] = [("", ())]
        listed = wild = False
        for number, part in enumerate(parts, start=1):
            tests, wild = _wildcards(_bytes(part))
            next_found: List[Tuple[str, Place]] = []
            for text, folder in found:
                if not wild:
                    names = [_literal(part)]
                else:
                    named = not listed
                    listed = True
                    try:
                        names = self._listing(self.here(folder))
                    except FileNotFoundError:
                        continue
                    except NotADirectoryError:
                        if named and not self.live:
                            out.reasons.append(
                                self.here(folder) + " is a file; in a copy"
                                " it can stand for a link to a folder")
                        continue
                    except OSError as e:
                        out.errors.append(("folder", e))
                        continue
                    if part.startswith((".", "\\.")):
                        seen = names + [".", ".."]
                    else:
                        seen = [n for n in names if not n.startswith(".")]
                    names = [
                        n for n in seen if wildcard_match(_bytes(n), tests)]
                    if number == len(parts) and folder[-1:] \
                            and folder[-1].endswith(".d"):
                        out.passed_over.extend(
                            os.path.join(self.here(folder), n)
                            for n in seen if n not in names)
                self.names_seen += len(names)
                if self.names_seen > MAX_NAMES:
                    raise _TooManyNames()
                for name in names:
                    try:
                        place = self._child(folder, name, [_MAX_LINKS], wild)
                    except _NotFollowed as e:
                        # The other names that the pattern finds count.
                        reason = str(e)
                        if wild and not reason.startswith(name + " "):
                            reason = name + ": " + reason
                        out.reasons.append(reason)
                    except OSError as e:
                        out.errors.append(("file", e))
                    else:
                        if place is not None:
                            next_found.append((text + "/" + name, place))
                        elif not listed and not self.live:
                            # Behind a folder that was listed, no match is
                            # an answer. Here something may be missing.
                            out.reasons.append(
                                os.path.join(self.here(folder), name)
                                + " is not there; if this is a copy, the"
                                " server may have it")
                        if place is None:
                            continue
                    if number == len(parts) and name not in (
                            ".", "..") and (
                            folder == self.at or not self._above(folder)):
                        out.found.append(
                            os.path.join(self.here(folder), name))
            found = next_found
        found.sort(key=lambda entry: os.fsencode(entry[0]))
        for _text, place in found:
            if self._above(place):
                out.is_folder = not wild
                continue
            path = self.here(place)
            try:
                mode = self._mode(path)
            except OSError as e:
                out.errors.append(("file", e))
                continue
            if stat.S_ISREG(mode):
                out.files.append(path)
            elif stat.S_ISDIR(mode):
                out.is_folder = not wild
            else:
                out.reasons.append(path + " is not a regular file")
        if pattern.endswith(("/", "/.")) and out.files:
            # A file is not found under a name that ends with a slash.
            out.files = []
            out.found = []
            out.is_folder = True
        return out


def _parts(path: str) -> List[str]:
    return [part for part in path.split("/") if part not in ("", ".")]


def _literal(part: str) -> str:
    """The name that a part without wildcards stands for."""
    name = []
    i = 0
    while i < len(part):
        if part[i] == "\\" and i + 1 < len(part):
            i += 1
        name.append(part[i])
        i += 1
    return "".join(name)


# ---------------------------------------------------------------------------
# Reading a configuration
# ---------------------------------------------------------------------------

class _Stop(Exception):
    """The rest of this configuration is not read."""


class _Reader:
    def __init__(self, saved: Optional[Saved], own_folder: str):
        self.saved = saved
        # On the server a pattern may name the folder of the main file by
        # another path than /etc/ssh, if sshd was built for that path.
        self.own_folder = own_folder
        self.config = Config()
        self.texts: Dict[str, Optional[str]] = {}
        # The first spelling of each path that was read.
        self.spelled: Dict[str, str] = {}
        self.loaded = 0
        self.size = 0

    def add(self, text: str, path: str, inside: Optional[Directive], depth: int) -> None:
        for d in parse_text(text, path, inside):
            self.config.directives.append(d)
            if d.keyword == "Include":
                self.include(d, depth)

    def include(self, d: Directive, depth: int) -> None:
        # What stands in a narrower Match block is not judged, so it is
        # no loss there if a file cannot be followed.
        judged = d.reach != SOME
        for pattern in d.args or ("",):
            try:
                matches = self.find(pattern)
            except _NotFollowed as e:
                matches = Matches(reasons=[str(e)])
            except ValueError:
                matches = Matches(reasons=["this is not a file name"])
            except _TooManyNames:
                self.stop(d, (
                    "the Include lines name more than " + str(MAX_NAMES)
                    + " files and folders; the rest was not read"),
                    "look for a pattern with several wildcards")
            self.config.found.extend(matches.found)
            self.config.passed_over.extend(matches.passed_over)
            if matches.is_folder and judged:
                self.config.folders.append((d, pattern))
            for what, e in matches.errors:
                self.config.unreadable.append(
                    (e.filename or pattern, what, e))
            if judged:
                self.config.not_followed.extend(
                    NotFollowed(d.path, d.line, pattern, reason)
                    for reason in matches.reasons)
            for path in matches.files:
                if depth == MAX_DEPTH:
                    self.stop(d, (
                        "Include lines are nested more than "
                        + str(MAX_DEPTH) + " deep, which sshd refuses"),
                        "look for a file that includes itself")
                if self.loaded == MAX_FILES:
                    self.stop(d, (
                        "more than " + str(MAX_FILES) + " included files;"
                        " the rest was not read"),
                        "look for files that include each other")
                self.loaded += 1
                path = self.spelled.get(_key(path), path)
                self.size += _size(path)
                if self.size > MAX_TEXT:
                    self.stop(d, (
                        "more than " + str(MAX_TEXT // 1024 // 1024)
                        + " MB of included text; the rest was not read"),
                        "look for a file that is no configuration")
                text = self.read(path)
                if text is not None:
                    self.add(text, path, d.block, depth + 1)

    def stop(self, d: Directive, reason: str, hint: str) -> None:
        self.config.stopped = (d, reason, hint)
        raise _Stop()

    def result(self) -> Config:
        found = {_key(path) for path in self.config.found}
        self.config.passed_over = [
            path for path in dict.fromkeys(self.config.passed_over)
            if _key(path) not in found and not os.path.isdir(path)]
        return self.config

    def find(self, pattern: str) -> Matches:
        if not pattern:
            raise _NotFollowed("the Include line names no file")
        if pattern.startswith("~"):
            raise _NotFollowed("sshd does not expand ~ and loads nothing here")
        if "\ufffd" in pattern:
            raise _NotFollowed("the name holds bytes that are not UTF-8")
        if self.saved is None:
            raise _NotFollowed("the text was not read from a file")
        if not pattern.startswith("/"):
            pattern = "/" + "/".join(SSH_FOLDER) + "/" + pattern
        elif self.own_folder and pattern.startswith(self.own_folder + "/"):
            pattern = "/" + "/".join(SSH_FOLDER) + pattern[len(self.own_folder):]
        return self.saved.match(pattern)

    def read(self, path: str) -> Optional[str]:
        key = _key(path)
        if key not in self.texts:
            try:
                text, note = read_text(path)
            except Exception as e:
                self.texts[key] = None
                self.config.unreadable.append((path, "file", e))
            else:
                self.note(path, text, note)
        return self.texts[key]

    def note(self, path: str, text: str, note: str) -> None:
        self.texts[_key(path)] = text
        self.spelled[_key(path)] = path
        self.config.files.append(path)
        if note.startswith("UTF-8"):
            self.config.marked.append(path)


def _key(path: str) -> str:
    """One spelling for each path. The name itself is spelled as in its
    folder already.
    """
    return os.path.abspath(path)


def _size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0  # reading it will tell what is wrong


def read_config(
    text: str, path: str, note: str = "", saved: Optional[Saved] = None,
    own_folder: str = "",
) -> Config:
    """Put a configuration together, starting with the text of its main
    file. Without ``saved`` no Include line is followed.
    """
    reader = _Reader(saved, own_folder)
    reader.note(path, text, note)
    try:
        reader.add(text, path, None, 0)
    except _Stop:
        pass
    return reader.result()


def read_drop_ins(
    paths: Sequence[str], saved: Saved, own_folder: str = "",
) -> Config:
    """Put a configuration together from drop-in files alone, as if a
    main file loaded them and set nothing itself.
    """
    reader = _Reader(saved, own_folder)
    try:
        for path in paths:
            text = reader.read(path)
            if text is not None:
                reader.add(text, path, None, 1)
    except _Stop:
        pass
    return reader.result()


__all__ = [
    "Config", "MAX_DEPTH", "MAX_FILES", "MAX_TEXT", "Matches", "SSH_FOLDER",
    "Saved",
    "read_config", "read_drop_ins", "wildcard_match",
]
