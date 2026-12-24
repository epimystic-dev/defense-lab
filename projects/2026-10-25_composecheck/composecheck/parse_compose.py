"""Minimal docker-compose shape parser.

This is NOT a full YAML parser. It walks a docker-compose file by
indentation and recognises the subset of shapes composecheck's rules
need:

  * A top-level mapping (``services:``, ``volumes:``, ``networks:``,
    ``version:``).
  * Nested mappings two or four spaces per indent level.
  * Scalar values ``key: value`` (quoted or unquoted).
  * Block mappings ``key:`` followed by nested indented keys.
  * Sequences ``- item`` or ``- key: value`` as list elements, also at
    the indentation of the key they belong to.
  * Flow collections (``[a, b]``, ``{a: 1, b: 2}``), nested and over
    several lines.
  * Line and inline ``#`` comments outside quoted strings.

What this parser does NOT handle:

  * Block scalars (``|``, ``>``). A block scalar body is captured as
    a plain-text concatenation; composecheck does not need the YAML
    semantics for its rules.
  * YAML tags, anchors and aliases (``!!tag``, ``&a``, ``*a``), merge
    keys (``<<:``) and ``extends:``. These are passed through verbatim.
  * Flow text that does not parse. It stays a scalar string.

A service that uses anything from the last two points gets one entry in
``ComposeTree.notes``, so that a rule can say what was not evaluated.
More than 256 levels of indented mappings and lists raise
``UnreadableText``. Flow text nested deeper than 50 levels counts as flow
text that does not parse.

The parser returns a ``Service`` list plus a top-level ``Node`` tree.
A service is a direct child of the top-level ``services:`` key; its
properties are indexed on first use for easy rule queries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union

from .textio import UnreadableText


# ---------------------------------------------------------------------------
# Datatypes
# ---------------------------------------------------------------------------

@dataclass
class Scalar:
    """A scalar value with its source line number."""
    value: str
    line: int
    unread: str = ""   # what this parser did not interpret here, or ""


# A tree node is either a Scalar, a Mapping (dict[str, Node]) or a
# Sequence (list[Node]).
Node = Union[Scalar, Dict[str, "Node"], List["Node"]]


@dataclass
class Service:
    """One docker-compose service entry under ``services:``."""
    name: str
    line: int
    body: Dict[str, Any] = field(default_factory=dict)

    def get(self, key: str, default: Any = None) -> Any:
        return self.body.get(key, default)

    def has(self, key: str) -> bool:
        return key in self.body

    def scalar(self, key: str) -> Optional[Scalar]:
        v = self.body.get(key)
        if isinstance(v, Scalar):
            return v
        return None

    def sequence(self, key: str) -> List[Any]:
        v = self.body.get(key)
        if isinstance(v, list):
            return v
        return []


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

_INDENT_RE = re.compile(r"^(\s*)")
# As in YAML, a colon separates key and value only when white space or
# the end of the line follows it.
_KEY_VALUE_RE = re.compile(r"^([^\s\[{\"'].*?)\s*:(?:\s+(.*))?$")
_QUOTED_KEY_RE = re.compile(
    r"^(\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*')\s*:(?:\s+(.*))?$")
_UNREAD_MARKS = {"*": "an alias", "&": "an anchor", "!": "a tag"}


def _strip_inline_comment(text: str) -> str:
    """Remove a ``#`` comment, respecting double / single quoted strings.
    As in YAML, a comment starts only at the beginning or after white space.
    """
    out = []
    in_s = False
    in_d = False
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            out.append(ch)
            continue
        if ch == "\\" and in_d:
            escaped = True
            out.append(ch)
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
            out.append(ch)
            continue
        if ch == '"' and not in_s:
            in_d = not in_d
            out.append(ch)
            continue
        if (ch == "#" and not in_s and not in_d
                and (not out or out[-1].isspace())):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _dequote(text: str) -> str:
    s = text.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"')
                        or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def _split_key(text: str) -> Optional[Tuple[str, str]]:
    """Return (key, value text) for a ``key: value`` line, else None."""
    m = _QUOTED_KEY_RE.match(text) or _KEY_VALUE_RE.match(text)
    if not m:
        return None
    return _dequote(m.group(1)), (m.group(2) or "").strip()


def _scalar(text: str, line: int) -> Scalar:
    s = text.strip()
    unread = _UNREAD_MARKS.get(s[:1], "") if len(s) > 1 else ""
    return Scalar(_dequote(s), line, unread)


# ---------------------------------------------------------------------------
# Flow collections
# ---------------------------------------------------------------------------

_FLOW_SCALAR_RE = re.compile(
    r"\"(?P<double>(?:[^\"\\]|\\.)*)\""
    r"|'(?P<single>(?:[^']|'')*)'"
    r"|(?P<plain>(?![\"'])(?:[^,\[\]{}:]|:(?![\s,\[\]{}]|$))+)",
    re.S)
_FLOW_MAX_DEPTH = 50


class _FlowError(ValueError):
    """The text is not a flow collection this parser can read."""


def _skip_space(text: str, pos: int) -> int:
    while pos < len(text) and text[pos].isspace():
        pos += 1
    return pos


def _flow_next(text: str, pos: int, closer: str) -> int:
    """Step over the comma after an element, or stop at the closer."""
    pos = _skip_space(text, pos)
    if text[pos:pos + 1] == ",":
        return _skip_space(text, pos + 1)
    if text[pos:pos + 1] == closer:
        return pos
    raise _FlowError("expected , or " + closer)


def _flow_node(text: str, pos: int, line: int, depth: int) -> Tuple[Node, int]:
    pos = _skip_space(text, pos)
    if depth > _FLOW_MAX_DEPTH:
        raise _FlowError("nested too deeply")
    ch = text[pos:pos + 1]
    if ch == "[":
        items: List[Node] = []
        pos = _skip_space(text, pos + 1)
        while text[pos:pos + 1] != "]":
            item, pos = _flow_node(text, pos, line, depth + 1)
            items.append(item)
            pos = _flow_next(text, pos, "]")
        return items, pos + 1
    if ch == "{":
        pairs: Dict[str, Node] = {}
        pos = _skip_space(text, pos + 1)
        while text[pos:pos + 1] != "}":
            key, pos = _flow_node(text, pos, line, depth + 1)
            if not isinstance(key, Scalar):
                raise _FlowError("a collection as a key")
            value: Node = {}
            pos = _skip_space(text, pos)
            if text[pos:pos + 1] == ":":
                pos = _skip_space(text, pos + 1)
                if text[pos:pos + 1] not in (",", "}"):
                    value, pos = _flow_node(text, pos, line, depth + 1)
            pairs[key.value] = value
            pos = _flow_next(text, pos, "}")
        return pairs, pos + 1
    m = _FLOW_SCALAR_RE.match(text, pos)
    if not m or not m.group(0).strip():
        raise _FlowError("expected a value")
    if m.group("double") is not None:
        value_text = re.sub(r"\\([\"\\/])", r"\1", m.group("double"))
        return Scalar(value_text, line), m.end()
    if m.group("single") is not None:
        return Scalar(m.group("single").replace("''", "'"), line), m.end()
    return _scalar(m.group("plain"), line), m.end()


def _parse_flow(text: str, line: int) -> Node:
    """Parse ``[a, b]`` or ``{a: 1}``. Every node gets ``line``. Text that
    does not parse stays a Scalar.
    """
    try:
        node, end = _flow_node(text, 0, line, 0)
    except _FlowError:
        end = -1
    if end < 0 or text[end:].strip():
        return Scalar(text, line, "flow text that did not parse")
    return node


def _join_flow(lines: List["_Line"], i: int, text: str) -> Tuple[int, str]:
    """Join lines to ``text``, which starts on ``lines[i]``, until its
    brackets balance. Returns (next_index, joined text). Brackets that
    never balance leave ``text`` as it is.
    """
    parts: List[str] = []
    depth = 0
    quote = ""
    before = ""        # last character that is not white space
    k = i
    part = text
    while True:
        pos = 0
        while pos < len(part):
            ch = part[pos]
            if quote:
                if ch == "\\" and quote == '"':
                    pos += 1
                elif ch == quote:
                    quote = ""
            elif ch in "\"'" and before in ("[", "{", ",", ":"):
                quote = ch
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            if not ch.isspace():
                before = ch
            pos += 1
        parts.append(part)
        k += 1
        if depth <= 0 and not quote:
            return k, " ".join(parts)
        if k >= len(lines):
            return i + 1, text
        part = lines[k].text


def _indent_of(line: str) -> int:
    m = _INDENT_RE.match(line)
    return len(m.group(1)) if m else 0


@dataclass
class _Line:
    indent: int
    text: str      # content without leading whitespace, with inline comment stripped
    line: int      # 1-based physical line number


def _preprocess(content: str) -> List[_Line]:
    out: List[_Line] = []
    for i, physical in enumerate(content.splitlines(), start=1):
        # Preserve indent; strip inline comments; drop pure-comment /
        # blank lines.
        stripped_right = physical.rstrip()
        if not stripped_right.strip():
            continue
        if stripped_right.lstrip().startswith("#"):
            continue
        bare = _strip_inline_comment(stripped_right)
        if not bare.strip():
            continue
        indent = _indent_of(bare)
        out.append(_Line(indent=indent, text=bare[indent:], line=i))
    return out


def _parse_value(lines: List[_Line], i: int, text: str) -> Tuple[int, Node]:
    """Parse the value ``text`` that starts on ``lines[i]``: a scalar or a
    flow collection. Returns (next_index, value).
    """
    line = lines[i].line
    if text[0] not in "[{":
        return i + 1, _scalar(text, line)
    next_i, joined = _join_flow(lines, i, text)
    node = _parse_flow(joined, line)
    # Lines of a collection that did not parse are read again as usual.
    return (i + 1 if isinstance(node, Scalar) else next_i), node


def _is_item(text: str) -> bool:
    return text == "-" or text.startswith("- ")


# The parser calls itself for each nested mapping or list. The limit is
# fixed, so that the answer does not depend on the Python version.
_MAX_DEPTH = 256


def _check_depth(depth: int, line: int) -> None:
    if depth > _MAX_DEPTH:
        raise UnreadableText(
            "nesting deeper than " + str(_MAX_DEPTH) + " levels at line "
            + str(line))


def _parse_block(lines: List[_Line], start: int, indent: int, depth: int
                 ) -> Tuple[int, Any]:
    """Parse a block starting at ``lines[start]`` whose contents are
    indented to exactly ``indent`` columns. ``depth`` counts the mappings
    and lists down to this one. Returns (next_index, value).
    """
    if start >= len(lines) or lines[start].indent < indent:
        return start, Scalar("", lines[start - 1].line if start else 0)
    first = lines[start]
    if _is_item(first.text):
        return _parse_sequence(lines, start, indent, depth)
    if first.text[0] in "[{":
        return _parse_value(lines, start, first.text)
    return _parse_mapping(lines, start, indent, depth)


def _parse_mapping(lines: List[_Line], start: int, indent: int, depth: int
                   ) -> Tuple[int, Dict[str, Any]]:
    _check_depth(depth, lines[start].line)
    out: Dict[str, Any] = {}
    i = start
    while i < len(lines):
        ln = lines[i]
        if ln.indent < indent:
            break
        if ln.indent > indent:
            # Should not happen if parsing is well-aligned; skip.
            i += 1
            continue
        pair = _split_key(ln.text)
        if pair is None:
            # Not a key-value shape at this level; skip.
            i += 1
            continue
        key, value_text = pair
        if value_text == "":
            # Block value - look at next line's indent to decide if it
            # is a sequence or mapping.
            next_i = i + 1
            if next_i < len(lines) and lines[next_i].indent > indent:
                nested_indent = lines[next_i].indent
                next_i, value = _parse_block(
                    lines, next_i, nested_indent, depth + 1)
                out[key] = value
                i = next_i
                continue
            elif (next_i < len(lines) and lines[next_i].indent == indent
                    and _is_item(lines[next_i].text)):
                # YAML 1.2.2 section 8.2.3: a list may stand at the
                # indentation of its key.
                i, out[key] = _parse_sequence(
                    lines, next_i, indent, depth + 1)
                continue
            else:
                # Empty block (common for secrets etc.) - represent as
                # empty mapping.
                out[key] = {}
                i += 1
                continue
        else:
            i, out[key] = _parse_value(lines, i, value_text)
            continue
    return i, out


def _parse_sequence(lines: List[_Line], start: int, indent: int, depth: int
                    ) -> Tuple[int, List[Any]]:
    _check_depth(depth, lines[start].line)
    out: List[Any] = []
    i = start
    while i < len(lines):
        ln = lines[i]
        if ln.indent < indent:
            break
        if ln.indent > indent:
            i += 1
            continue
        if not _is_item(ln.text):
            break
        if ln.text == "-":
            # Element body is on the next line(s), more-indented.
            next_i = i + 1
            if next_i < len(lines) and lines[next_i].indent > indent:
                nested_indent = lines[next_i].indent
                next_i, value = _parse_block(
                    lines, next_i, nested_indent, depth + 1)
                out.append(value)
                i = next_i
                continue
            else:
                out.append(Scalar("", ln.line))
                i += 1
                continue
        body = ln.text[2:].strip()
        if body[0] in "[{":
            i, value = _parse_value(lines, i, body)
            out.append(value)
            continue
        # ``- key: value`` with FOLLOWING deeper-indented lines is a
        # multi-line inline mapping (compose's long volume form). But
        # a lone ``- key: value`` with no continuation is almost always
        # a scalar in compose land (``- /var/run/docker.sock:/var/run
        # /docker.sock``, ``- no-new-privileges:true``,
        # ``- 8080:80``). Default to scalar unless we see continuation,
        # or a value that cannot be part of a scalar.
        pair = _split_key(body)
        has_continuation = (
            i + 1 < len(lines)
            and lines[i + 1].indent > indent
        )
        if pair and (has_continuation or pair[1] == "" or pair[0] == "<<"
                     or pair[1][0] in "[{*"):
            # The mapping opens on the dash line. Read it as a mapping
            # that is indented to the column of its first key.
            body_indent = indent + len(ln.text) - len(ln.text[1:].lstrip())
            lines[i] = _Line(indent=body_indent, text=body, line=ln.line)
            i, value = _parse_mapping(lines, i, body_indent, depth + 1)
            out.append(value)
            continue
        out.append(_scalar(body, ln.line))
        i += 1
    return i, out


# ---------------------------------------------------------------------------
# Public surface
# ---------------------------------------------------------------------------

@dataclass
class ComposeTree:
    """Parsed compose file. The ``root`` dict is the top-level mapping;
    ``services`` is a convenience view onto its ``services:`` child.
    ``notes`` lists (line, text) for the parts that were not evaluated.
    ``override`` is set by the scanner for a file that Compose merges
    onto a base file.
    """
    root: Dict[str, Any] = field(default_factory=dict)
    services: List[Service] = field(default_factory=list)
    notes: List[Tuple[int, str]] = field(default_factory=list)
    override: bool = False


def parse_compose(content: str) -> ComposeTree:
    lines = _preprocess(content)
    if not lines:
        return ComposeTree()
    _, root = _parse_mapping(lines, 0, 0, 1)
    tree = ComposeTree(root=root)
    if "include" in root:
        tree.notes.append((
            _node_line(root["include"]),
            "the top-level include: names other files, which were not read",
        ))
    svc_block = root.get("services")
    if isinstance(svc_block, dict):
        for name, body in svc_block.items():
            if name == "<<":
                # A merge key among the services is not a service.
                tree.notes.append((
                    _node_line(body),
                    "services: uses a merge key, which was not evaluated",
                ))
                continue
            unread = _unread_parts(body)
            if isinstance(body, dict) and "extends" in body:
                unread.append((_node_line(body["extends"]), "extends:"))
            if unread:
                what = ", ".join(dict.fromkeys(text for _, text in unread))
                tree.notes.append((
                    min(line for line, _ in unread),
                    "service " + name + " uses " + what
                    + ", which was not evaluated",
                ))
            # The service's starting line is the line of its first
            # child, or of its first scalar key. We approximate from the
            # body's first child line.
            start_line = 0
            if isinstance(body, dict):
                for v in body.values():
                    ln = _node_line(v)
                    if ln:
                        start_line = ln
                        break
            tree.services.append(Service(
                name=name,
                line=start_line,
                body=body if isinstance(body, dict) else {},
            ))
    return tree


def _unread_parts(node: Any) -> List[Tuple[int, str]]:
    """Return (line, what) for each part below ``node`` that the parser
    passed through without interpreting it.
    """
    if isinstance(node, Scalar):
        return [(node.line, node.unread)] if node.unread else []
    out: List[Tuple[int, str]] = []
    if isinstance(node, dict):
        for key, v in node.items():
            if key == "<<":
                out.append((_node_line(v), "a merge key"))
            else:
                out.extend(_unread_parts(v))
    elif isinstance(node, list):
        for v in node:
            out.extend(_unread_parts(v))
    return out


def _node_line(node: Any) -> int:
    if isinstance(node, Scalar):
        return node.line
    if isinstance(node, dict):
        for v in node.values():
            ln = _node_line(v)
            if ln:
                return ln
    if isinstance(node, list):
        for v in node:
            ln = _node_line(v)
            if ln:
                return ln
    return 0


__all__ = [
    "ComposeTree",
    "Service",
    "Scalar",
    "parse_compose",
]
