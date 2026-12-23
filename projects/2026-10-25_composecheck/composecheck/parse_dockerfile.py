"""Dockerfile parser.

The Dockerfile grammar is line-oriented: each non-blank non-comment
line is an instruction consisting of a case-insensitive keyword plus
arguments. A trailing ``\\`` at end of line joins the next line into
the current instruction (continuation). Comment lines and blank lines
between continued lines are removed, as Docker does. An ``# escape=``
directive at the top of the file replaces the continuation character.
The body of a here-document (``RUN <<EOF``) belongs to its instruction.

Parser outputs ``Instruction`` records in file order. A later rule-
runner reads the list and emits findings. The parser is deliberately
permissive about whitespace and keyword case; the shape-rule layer is
where the strict interpretation lives.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Tuple


# The Dockerfile keywords composecheck's rules address. Keywords unknown
# to this set are still captured (so a rule can see them) but their
# canonical case defaults to upper-case.
_KEYWORDS = {
    "FROM", "RUN", "CMD", "LABEL", "MAINTAINER", "EXPOSE", "ENV",
    "ADD", "COPY", "ENTRYPOINT", "VOLUME", "USER", "WORKDIR",
    "ARG", "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL",
}


@dataclass(frozen=True)
class Instruction:
    """One Dockerfile instruction, possibly spanning several physical
    lines via ``\\`` continuations.
    """

    keyword: str          # upper-cased keyword (e.g. "RUN")
    args: str             # arguments as a single space-joined string
    line: int             # 1-based line number of the first physical line
    raw_lines: List[str] = field(default_factory=list)
    heredocs: List[str] = field(default_factory=list)   # here-document bodies


@dataclass(frozen=True)
class FromLine:
    """The parts of a FROM instruction."""

    platform: str
    image: str
    alias: str


@dataclass(frozen=True)
class Stage:
    """One FROM and the instructions that follow it."""

    line: int
    base: FromLine
    instructions: List[Instruction] = field(default_factory=list)


_DIRECTIVE_RE = re.compile(r"^\s*#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.*?)\s*$")
_HEREDOC_RE = re.compile(
    r"\d*<<(?P<dash>-?)"
    r"(?:\"(?P<double>[^\"]+)\"|'(?P<single>[^']+)'|(?P<bare>[A-Za-z_][\w.-]*))")


def _escape_char(lines: List[str]) -> str:
    """Return the continuation character. Directives count only above the
    first line that is something else.
    """
    for physical in lines:
        m = _DIRECTIVE_RE.match(physical)
        if not m or m.group(1).lower() not in ("syntax", "escape", "check"):
            break
        if m.group(1).lower() == "escape" and m.group(2) in ("`", "\\"):
            return m.group(2)
    return "\\"


def heredoc_marks(args: str) -> List[Tuple[int, int, str, bool]]:
    """Return (start, end, word, strip tabs) for every here-document that
    ``args`` opens. A mark counts at the start of a word, outside quotes.
    """
    out: List[Tuple[int, int, str, bool]] = []
    quote = ""
    pos = 0
    while pos < len(args):
        ch = args[pos]
        if ch == "\\" and quote != "'":
            pos += 2
            continue
        if quote:
            if ch == quote:
                quote = ""
        elif pos == 0 or args[pos - 1].isspace():
            m = _HEREDOC_RE.match(args, pos)
            if m:
                word = m.group("double") or m.group("single") or m.group("bare")
                out.append((m.start(), m.end(), word, bool(m.group("dash"))))
                pos = m.end()
                continue
            if ch in "\"'":
                quote = ch
        elif ch in "\"'":
            quote = ch
        pos += 1
    return out


def _read_heredoc(lines: List[str], start: int, word: str,
                  strip_tabs: bool) -> Tuple[int, List[str]]:
    """Return (index after the closing line, body lines). Without a
    closing line nothing is consumed and the index is ``start``.
    """
    body: List[str] = []
    for i in range(start, len(lines)):
        text = lines[i].lstrip("\t") if strip_tabs else lines[i]
        if text == word:
            return i + 1, body
        body.append(text)
    return start, []


def parse_dockerfile(content: str) -> List[Instruction]:
    """Parse the full text of a Dockerfile into Instructions."""
    out: List[Instruction] = []
    lines = content.splitlines()
    i = 0
    escape = _escape_char(lines)
    while i < len(lines):
        physical = lines[i]
        stripped = physical.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        # Collect continuation lines.
        start = i
        parts = [physical]
        text = physical.rstrip()
        while text.endswith(escape) and i + 1 < len(lines):
            i += 1
            parts.append(lines[i])
            following = lines[i].strip()
            if not following or following.startswith("#"):
                continue
            # Drop the continuation character and append the next line.
            text = text[:-1] + " " + lines[i].rstrip()
        if len(parts) > 1 and text.endswith(escape):
            # Only comments or blank lines followed.
            text = text[:-1]
        # Tokenise the joined logical line.
        logical = text.strip()
        if not logical:
            i += 1
            continue
        toks = logical.split(None, 1)
        if not toks:
            i += 1
            continue
        kw_raw = toks[0]
        kw = kw_raw.upper()
        if kw not in _KEYWORDS:
            # A keyword we do not recognise - still capture so a rule
            # can inspect it. Set keyword to upper-case for stability.
            pass
        args = toks[1].strip() if len(toks) == 2 else ""
        heredocs: List[str] = []
        if kw in ("RUN", "COPY", "ADD"):
            for _start, _end, word, strip_tabs in heredoc_marks(args):
                next_i, body = _read_heredoc(lines, i + 1, word, strip_tabs)
                if next_i > i + 1:
                    parts.extend(lines[i + 1:next_i])
                    heredocs.append("\n".join(body))
                    i = next_i - 1
        out.append(Instruction(
            keyword=kw,
            args=args,
            line=start + 1,
            raw_lines=list(parts),
            heredocs=heredocs,
        ))
        i += 1
    return out


def by_keyword(instructions: List[Instruction], keyword: str) -> List[Instruction]:
    """Return every instruction with the given upper-case keyword."""
    kw = keyword.upper()
    return [ins for ins in instructions if ins.keyword == kw]


def parse_from(args: str) -> FromLine:
    """Split the arguments of FROM: [--platform=<p>] <image> [AS <name>]."""
    toks = args.split()
    platform = ""
    while toks and toks[0].startswith("--"):
        if toks[0].lower().startswith("--platform="):
            platform = toks[0].split("=", 1)[1]
        toks.pop(0)
    image = toks[0] if toks else ""
    alias = toks[2] if len(toks) > 2 and toks[1].upper() == "AS" else ""
    return FromLine(platform=platform, image=image, alias=alias)


def stages(instructions: List[Instruction]) -> List[Stage]:
    """Group the instructions into build stages, in file order."""
    out: List[Stage] = []
    for ins in instructions:
        if ins.keyword == "FROM":
            out.append(Stage(line=ins.line, base=parse_from(ins.args)))
        elif out:
            out[-1].instructions.append(ins)
    return out


__all__ = [
    "Instruction",
    "FromLine",
    "Stage",
    "parse_dockerfile",
    "parse_from",
    "stages",
    "heredoc_marks",
    "by_keyword",
]
