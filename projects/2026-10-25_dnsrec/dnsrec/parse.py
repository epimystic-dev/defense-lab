"""Zone-file and bare-record parser for dnsrec.

Two input shapes are accepted:

  1. BIND-style zone-file snippet (the default). Lines look like

         example.com.         IN TXT "v=spf1 -all"
         _dmarc.example.com.  3600 IN TXT "v=DMARC1; p=reject"
         sel._domainkey       IN TXT ( "v=DKIM1; k=rsa; "
                                       "p=MIGf..." )

     Comments (``;`` to end of line), blank lines, quoted strings,
     backslash escapes, ``$ORIGIN`` and ``$TTL`` follow the lexical
     rules of RFC 1035 section 5.1. Multi-line records joined
     with ``( )`` are collapsed. A line that starts with a blank
     belongs to the owner of the record above it. ``$INCLUDE`` and
     ``$GENERATE`` are noted but not followed. The numbers of the
     lines that cannot be read, or only in part, are kept, so that the
     scanner can report them.

  2. Bare TXT record value, one per line, when the CLI is run with
     ``--kind {spf, dmarc, dkim}``. The parser then treats each
     non-blank non-comment line as the TXT body of a record of the
     declared kind, with the owner synthesised from the kind (``@`` for
     SPF, ``_dmarc`` for DMARC, ``selector._domainkey`` for DKIM).
     ``dig +short`` also prints alias targets and unrelated TXT
     records; those lines are dropped and counted. Lines are never
     joined, so a record that runs on to another line is reported.

Classification by kind is a shape call:

  * SPF: owner is a plain domain name, value starts with ``v=spf1``.
  * DMARC: owner begins ``_dmarc.`` (or is literally ``_dmarc``),
    value starts with ``v=DMARC1``.
  * DKIM: owner contains ``._domainkey`` or starts with
    ``selector`` where ``selector._domainkey.`` precedes the apex,
    value starts with ``v=DKIM1`` or declares ``k=`` or ``p=``.
  * A record at ``<domain>._report._dmarc.<destination>`` only permits
    another domain to send its DMARC reports here (RFC 9990 section 4).
    It is not a policy record, so it is classified as OTHER.

The parser is deliberately permissive about owner-name case and
whitespace, because real-world zone files vary. Case is folded to
lowercase in the returned ``Record.owner``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Set, Tuple

from .types import Record, RecordKind, ZoneText


_DMARC_OWNER_RE = re.compile(r"(^|\.)_dmarc(\.|$)", re.IGNORECASE)
_DMARC_REPORT_OWNER_RE = re.compile(
    r"(^|\.)_report\._dmarc(\.|$)", re.IGNORECASE)
_DKIM_OWNER_RE = re.compile(r"(^|\.)_domainkey(\.|$)", re.IGNORECASE)

_TTL_RE = re.compile(
    r"^[0-9]+(?:[smhdw][0-9]+)*[smhdw]?$", re.IGNORECASE)
# A class by name, or by number as in RFC 3597 section 5.
_CLASS_RE = re.compile(r"^(?:IN|CH|HS|CS|CLASS[0-9]+)$", re.IGNORECASE)

# Record types from the IANA registry of DNS parameters. A line whose
# type is not listed here is counted as unrecognised.
_KNOWN_TYPES = frozenset("""
    A A6 AAAA AFSDB AMTRELAY APL ATMA AVC CAA CDNSKEY CDS CERT CNAME
    CSYNC DHCID DLV DNAME DNSKEY DS EID EUI48 EUI64 GID GPOS HINFO HIP
    HTTPS IPSECKEY ISDN KEY KX L32 L64 LOC LP MB MD MF MG MINFO MR MX
    NAPTR NID NIMLOC NINFO NS NSAP NSAP-PTR NSEC NSEC3 NSEC3PARAM NULL
    NXT OPENPGPKEY PTR PX RESINFO RKEY RP RRSIG RT SIG SINK SMIMEA SOA
    SPF SRV SSHFP SVCB TA TALINK TLSA TXT UID UINFO UNSPEC URI WALLET
    WKS X25 ZONEMD
""".split())
_GENERIC_TYPE_RE = re.compile(r"^TYPE[0-9]+$")
# Types that are also English words. Their data starts with a digit, or
# with the ``\#`` of RFC 3597, so that prose is not taken for a record.
_WORD_TYPES = frozenset(("A", "HIP", "KEY", "NULL", "SINK"))

_MAIL_TEXT_RE = re.compile(r"v\s*=\s*(?:spf|dmarc|dkim)", re.IGNORECASE)

# One token of a zone-file line and whether it was a quoted string.
Token = Tuple[str, bool]


@dataclass
class BareText:
    """What one file of bare record values holds (``--kind``)."""

    records: List[Record] = field(default_factory=list)
    # How many lines were not a record of the declared kind.
    dropped: int = 0
    # The lines of records that were read only in part, because they seem
    # to run over more than one line.
    cut_short: List[int] = field(default_factory=list)


def _canonical_owner(owner: str, origin: Optional[str]) -> str:
    """Lower-case the owner; append the current $ORIGIN when it is
    unqualified; strip a trailing dot. Returns the empty string for an
    owner we cannot interpret.
    """
    o = owner.strip()
    if not o:
        return ""
    if o == "@":
        return (origin or "").lower().rstrip(".")
    if o.endswith("."):
        return o.lower().rstrip(".")
    if origin:
        base = origin.rstrip(".")
        return (o + "." + base).lower().rstrip(".")
    return o.lower()


def _unescape(text: str, i: int) -> Tuple[str, int]:
    """Decode the escape that starts at the backslash ``text[i]``.
    ``\\DDD`` is the character with that decimal code, ``\\X`` is a
    literal X. Returns the character and the index after the escape.
    """
    digits = text[i + 1:i + 4]
    if (len(digits) == 3 and digits.isascii() and digits.isdigit()
            and int(digits) <= 255):
        return (chr(int(digits)), i + 4)
    return (text[i + 1:i + 2], i + 2)


def _tokenize(text: str) -> Tuple[List[Token], str, bool]:
    """Split one physical line into tokens. Its parentheses, which only
    join lines, are returned separately, in file order. A quoted string
    that is not closed ends with the line; the last value says whether
    all of them were closed.
    """
    tokens: List[Token] = []
    parens: List[str] = []
    cur: List[str] = []
    in_q = False
    i = 0

    def flush() -> None:
        if cur:
            tokens.append(("".join(cur), False))
            del cur[:]

    while i < len(text):
        ch = text[i]
        if ch == "\\":
            decoded, i = _unescape(text, i)
            cur.append(decoded)
            continue
        i += 1
        if in_q:
            if ch == '"':
                tokens.append(("".join(cur), True))
                del cur[:]
                in_q = False
            else:
                cur.append(ch)
        elif ch == '"':
            flush()
            in_q = True
        elif ch == ";":
            break
        elif ch in "()":
            flush()
            parens.append(ch)
        elif ch.isspace():
            flush()
        else:
            cur.append(ch)
    if in_q:
        tokens.append(("".join(cur), True))
    else:
        flush()
    return (tokens, "".join(parens), not in_q)


def _classify(owner: str, body: str) -> RecordKind:
    """Classify a parsed TXT record body.

    The version-tag match is intentionally loose (``v=dmarc``, ``v=dkim``,
    ``v=spf`` rather than ``v=dmarc1`` / ``v=dkim1`` / ``v=spf1``) so a
    near-miss on the version string lands in the right kind-bucket and
    is caught by the version rule (DMARC-004, DKIM-001, SPF-008) rather
    than silently classified as OTHER and dropped.
    """
    b = body.strip()
    bl = b.lower()
    o = owner.lower()
    if _DMARC_REPORT_OWNER_RE.search(o):
        return RecordKind.OTHER
    if _DMARC_OWNER_RE.search(o) or bl.startswith("v=dmarc"):
        return RecordKind.DMARC
    if _DKIM_OWNER_RE.search(o) or bl.startswith("v=dkim"):
        return RecordKind.DKIM
    if bl.startswith("v=spf"):
        return RecordKind.SPF
    return RecordKind.OTHER


def _group_ends(parens: List[str]) -> Dict[int, int]:
    """Map each line that leaves a ``(`` open to the line at whose end
    everything opened since then is closed again. A line whose group is
    never closed is mapped to itself. ``parens`` holds the parentheses
    of each line. One pass over the file is enough, because a ``)``
    always closes the latest ``(``.
    """
    ends: Dict[int, int] = {}
    opened: List[int] = []   # the line of each parenthesis still open
    waiting: List[int] = []  # lines whose group is not closed yet
    for number, marks in enumerate(parens):
        for mark in marks:
            if mark == "(":
                opened.append(number)
            elif opened:
                opened.pop()
        latest = opened[-1] if opened else -1
        if latest == number:
            waiting.append(number)
        while waiting and waiting[-1] > latest:
            ends[waiting.pop()] = number
    ends.update((number, number) for number in waiting)
    return ends


def _logical_lines(
    lines: List[str],
) -> Iterator[Tuple[int, List[Token], bool]]:
    """Yield (index of the first line, tokens, whole) for each record.
    An open ``(`` joins the lines up to the matching ``)``. When it is
    never closed, only the first line counts, so that one lost
    parenthesis cannot hide the rest of the file. ``whole`` is False
    then, and when a quoted string is not closed on its line.
    """
    split = [_tokenize(line) for line in lines]
    ends = _group_ends([parens for _tokens, parens, _closed in split])
    i = 0
    while i < len(split):
        end = ends.get(i, i)
        group = split[i:end + 1]
        whole = ends.get(i) != i and all(closed for _t, _p, closed in group)
        yield (i, [t for tokens, _p, _c in group for t in tokens], whole)
        i = end + 1


def _type_and_data(tokens: List[Token]) -> Optional[Tuple[str, List[str]]]:
    """Read ``[<ttl>] [<class>] <type> <rdata>`` with the first two in
    either order. Returns (type, rdata), or None when the line holds no
    known record type or no data for it.
    """
    i = 0
    seen_ttl = seen_class = False
    while i < len(tokens) and not tokens[i][1]:
        word = tokens[i][0]
        if not seen_ttl and _TTL_RE.match(word):
            seen_ttl = True
        elif not seen_class and _CLASS_RE.match(word):
            seen_class = True
        else:
            break
        i += 1
    if i + 1 >= len(tokens) or tokens[i][1]:
        return None
    rtype = tokens[i][0].upper()
    if rtype not in _KNOWN_TYPES and not _GENERIC_TYPE_RE.match(rtype):
        return None
    data = [text for text, _quoted in tokens[i + 1:]]
    if rtype in _WORD_TYPES and not (
            data[0][:1].isdigit() or data[0] == "#"):
        return None
    return (rtype, data)


def _starts_with_owner(tokens: List[Token]) -> bool:
    """True when an indented line starts with its owner although that
    word is also a record type, as in ``mx IN TXT "x"``. This is so when
    a class or TTL and a known type follow, or TXT and a quoted string.
    """
    if len(tokens) < 3 or tokens[0][0].upper() not in _KNOWN_TYPES:
        return False
    rest = _type_and_data(tokens[1:])
    if rest is None:
        return False
    word = tokens[1][0]
    if _TTL_RE.match(word) or _CLASS_RE.match(word):
        return True
    return rest[0] == "TXT" and tokens[2][1]


def _note_unread(zone: ZoneText, line: int, tokens: List[Token]) -> None:
    """Remember a line that could not be read as a record."""
    zone.unrecognised.append(line)
    text = "".join(word for word, _quoted in tokens)
    if (_MAIL_TEXT_RE.search(text)
            or _classify(tokens[0][0], "") is not RecordKind.OTHER):
        zone.unread_mail.append(line)


def parse_zone(content: str) -> ZoneText:
    """Parse a BIND-style zone file. Only TXT records become Records;
    for the other known types the owner and the type are remembered.
    """
    zone = ZoneText()
    lines = content.splitlines()
    origin: Optional[str] = None
    owner: Optional[str] = None
    for start, tokens, whole in _logical_lines(lines):
        physical = lines[start]
        if not tokens:
            continue
        word, quoted = tokens[0]
        if word.startswith("$") and not quoted:
            directive = word.upper()
            if directive == "$ORIGIN" and len(tokens) >= 2:
                # A relative $ORIGIN is relative to the current one.
                origin = _canonical_owner(tokens[1][0], origin) + "."
                zone.origins.append(origin.rstrip("."))
            elif directive in ("$INCLUDE", "$GENERATE"):
                zone.not_followed.append((start + 1, directive))
            elif directive != "$TTL":
                _note_unread(zone, start + 1, tokens)
            continue
        parsed = None
        if physical[:1].isspace() and not _starts_with_owner(tokens):
            # RFC 1035 section 5.1: a blank owner field stands for the
            # owner of the record above.
            parsed = _type_and_data(tokens)
            if parsed is not None and owner is None:
                owner = _canonical_owner("@", origin)
        if parsed is None and not quoted:
            # The line names its owner. This also reads snippets that
            # were indented as a whole when they were copied.
            parsed = _type_and_data(tokens[1:])
            if parsed is not None or not physical[:1].isspace():
                owner = _canonical_owner(word, origin)
        if parsed is None:
            _note_unread(zone, start + 1, tokens)
            continue
        rtype, data = parsed
        name = owner or ""
        zone.types.setdefault(name, set()).add(rtype)
        if rtype != "TXT":
            if rtype != "SPF" and _MAIL_TEXT_RE.search("".join(data)):
                # No other type holds such text, so the line was misread.
                _note_unread(zone, start + 1, tokens)
            continue
        # RFC 7208 section 3.3: the strings of one record are joined
        # without adding spaces. Unquoted strings count too.
        body = "".join(data)
        kind = _classify(name, body)
        zone.records.append(Record(
            owner=name,
            kind=kind,
            value=body,
            line=start + 1,
            raw=physical,
        ))
        if not whole and kind is not RecordKind.OTHER:
            zone.cut_short.append(start + 1)
    return zone


def parse_zone_text(content: str) -> List[Record]:
    """Parse a BIND-style zone-file snippet into Records.

    Only TXT records are returned. Non-TXT lines, directives, and
    comments are skipped. Multi-line records joined with ``( )`` are
    collapsed before classification.
    """
    return parse_zone(content).records


# ``dig +short`` prints the target of an alias as a bare name.
_ALIAS_TARGET_RE = re.compile(r"^[^\s\"=;]+\.$")
_BARE_KIND_RE = {
    RecordKind.SPF: re.compile(r"^\s*v=spf", re.IGNORECASE),
    RecordKind.DMARC: re.compile(r"^\s*v\s*=\s*dmarc", re.IGNORECASE),
    RecordKind.DKIM: re.compile(
        r"^\s*v\s*=\s*dkim|(?:^|;)\s*p\s*=", re.IGNORECASE),
}
# How a further piece of a record of each kind can be recognised.
_PIECE_RE = {
    RecordKind.SPF: re.compile(
        r"(?:^|\s)[-+~?]?(?:(?:include|exists|ip4|ip6):|(?:a|mx|ptr)[:/]"
        r"|(?:redirect|exp)=)|(?:^|\s)[-+~?](?:all|a|mx|ptr)(?:\s|$)",
        re.IGNORECASE),
    RecordKind.DMARC: re.compile(
        r"^[\s;]*(?:p|sp|np|t|psd|rua|ruf|adkim|aspf|fo|pct|rf|ri)\s*=",
        re.IGNORECASE),
    RecordKind.DKIM: re.compile(r"^[\s;]*[hkpstgn]\s*=", re.IGNORECASE),
}
_KEY_TAG_RE = re.compile(r"(?:^|;)\s*p\s*=", re.IGNORECASE)
# ``name=value`` as in the many TXT records that prove who owns a domain.
_OTHER_TXT_RE = re.compile(r"^[^\s;=]+=[^\s;=][^;]*$")
# Sender ID (RFC 4406), a record of its own that uses the terms of SPF.
_SENDER_ID_RE = re.compile(r"^\s*spf2\.0/", re.IGNORECASE)


def _balanced(parens: str) -> bool:
    """True when every parenthesis is closed, and none before it opens."""
    depth = 0
    for mark in parens:
        depth += 1 if mark == "(" else -1
        if depth < 0:
            return False
    return depth == 0


def _bare_body(line: str) -> Tuple[str, bool]:
    """Return the record value of one line and whether the line is
    complete: its quoted strings are closed and its parentheses match.
    The strings are joined, as ``dig +short`` prints a long record as
    several of them.
    """
    if '"' not in line:
        return (line, _balanced("".join(c for c in line if c in "()")))
    tokens, parens, closed = _tokenize(line)
    body = "".join(text for text, quoted in tokens if quoted)
    return (body or line, closed and _balanced(parens))


def _runs_on(first: Record, second: Record) -> bool:
    """True when the quoted string on one line seems to go on in the
    quoted string on the next line. They can also be two TXT records of
    one name, so this looks at the text of both. Only the first line may
    have text such as an owner name in front of the quote; on the second
    line, that text starts a record of its own.
    """
    if ('"' not in first.raw
            or not second.raw.lstrip("( \t").startswith('"')):
        return False
    kind = first.kind
    piece = _PIECE_RE.get(kind)
    if piece is None:
        return False
    if not (_BARE_KIND_RE[kind].search(first.value)
            or piece.search(first.value)):
        return False
    if (_MAIL_TEXT_RE.match(second.value.lstrip())
            or _SENDER_ID_RE.match(second.value)):
        return False
    if (kind is RecordKind.DKIM and _KEY_TAG_RE.search(first.value)
            and _KEY_TAG_RE.search(second.value)):
        return False  # two keys
    if piece.search(second.value):
        return True
    if _OTHER_TXT_RE.match(second.value):
        return False
    if kind is not RecordKind.SPF:
        # Such a name holds one record, so the string belongs to it.
        return True
    # A domain name holds many TXT records; only an indent tells.
    indents = [len(r.raw) - len(r.raw.lstrip()) for r in (first, second)]
    return indents[1] > indents[0]


def parse_bare(content: str, kind: RecordKind) -> BareText:
    """Treat each non-blank non-comment line as a bare TXT record
    value of the declared kind. Lines may optionally be wrapped in
    double quotes. Lines that are not a record of that kind are dropped
    and counted; when no DMARC line has the version tag, all are kept
    so that DMARC-004 can report it. A record that seems to run over
    more than one line is listed in ``cut_short``.
    """
    out = BareText()
    synthetic_owners = {
        RecordKind.SPF: "example.invalid",
        RecordKind.DMARC: "_dmarc.example.invalid",
        RecordKind.DKIM: "selector._domainkey.example.invalid",
    }
    owner = synthetic_owners.get(kind, "example.invalid")
    found: List[Record] = []
    partial: Set[int] = set()
    pairs: List[Tuple[Record, Record]] = []
    previous: Optional[Record] = None
    for i, physical in enumerate(content.splitlines(), start=1):
        stripped = physical.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if _ALIAS_TARGET_RE.match(stripped):
            out.dropped += 1
            previous = None
            continue
        body, complete = _bare_body(stripped)
        if not complete:
            partial.add(i)
        record = Record(
            owner=owner,
            kind=kind,
            value=body,
            line=i,
            raw=physical,
        )
        if previous is not None and _runs_on(previous, record):
            pairs.append((previous, record))
        found.append(record)
        previous = record
    shape = _BARE_KIND_RE.get(kind)
    kept = [r for r in found if shape is None or shape.search(r.value)]
    if not kept and kind is RecordKind.DMARC:
        kept = found
    out.records = kept
    out.dropped += len(found) - len(kept)
    kept_lines = {r.line for r in kept}
    for first, second in pairs:
        # When the first line was dropped, the start of the record is lost.
        partial.add((first if first.line in kept_lines else second).line)
    out.cut_short = [r.line for r in kept if r.line in partial]
    return out


def parse_bare_text(content: str, kind: RecordKind) -> List[Record]:
    """Return only the records of :func:`parse_bare`."""
    return parse_bare(content, kind).records


__all__ = [
    "BareText",
    "parse_zone",
    "parse_zone_text",
    "parse_bare",
    "parse_bare_text",
]
