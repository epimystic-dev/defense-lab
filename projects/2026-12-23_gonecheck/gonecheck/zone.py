"""Zone files in the master-file format of RFC 1035, section 5.1."""

from __future__ import annotations

import io
import ipaddress
import re
from typing import List, NamedTuple, Optional, Set, Tuple

from .names import MAX_NAME, host_or_range, net_text
from .types import COMMENT, Entry, Gap, InputError, Reading, State

TYPES = frozenset(
    "A AAAA AFSDB ALIAS ANAME APL CAA CDNSKEY CDS CERT CNAME CSYNC DHCID DLV DNAME"
    " DNSKEY DS EUI48 EUI64 HINFO HIP HTTPS IPSECKEY KEY KX LOC MB MG MINFO MR MX"
    " NAPTR NS NSEC NSEC3 NSEC3PARAM OPENPGPKEY PTR RP RRSIG SIG SMIMEA SOA SPF SRV"
    " SSHFP SVCB TA TLSA TSIG TXT URI ZONEMD".split())
# Made from the other records, or for the transfer: read, but not judged.
SIGNING = frozenset("CDNSKEY CDS DNSKEY NSEC NSEC3 NSEC3PARAM RRSIG TSIG ZONEMD"
                    " TYPE65534".split())

ROOT = "."
_CLASSES = frozenset(("IN", "CH", "HS", "CS"))
_TEXT = frozenset(("TXT", "SPF"))
# The data of a record, one letter per token: n a name, # a number, t a time, T a record
# type, b encoded bytes, x any text. A final + repeats the letter before it, and a final *
# makes it optional as well. Types that are not listed are searched as text.
_DATA = {"CNAME": "n", "DNAME": "n", "NS": "n", "PTR": "n", "ALIAS": "n", "ANAME": "n",
         "MX": "#n", "KX": "#n", "AFSDB": "#n", "SVCB": "#nx*", "HTTPS": "#nx*",
         "SRV": "###n", "RP": "nn", "SOA": "nn#tttt", "NAPTR": "##xxxn",
         "RRSIG": "T######nb+", "NSEC": "nT+", "NSEC3": "###bbT*", "NSEC3PARAM": "###b",
         "DNSKEY": "###b+", "CDNSKEY": "###b+", "CDS": "###b+", "ZONEMD": "###b+"}
_NUMBER = re.compile(r"[0-9]+\Z")
_TIME = re.compile(r"(?:[0-9]+|(?:[0-9]+[SMHDW])+)\Z", re.ASCII | re.IGNORECASE)
_ENCODED = re.compile(r"[0-9A-Za-z+/=-]+\Z")
_BYTE = re.compile(r"(?:1?[0-9]{1,2}|2[0-4][0-9]|25[0-5])\Z")
_TYPE_N = re.compile(r"TYPE[0-9]{1,5}\Z")
_ESCAPE = re.compile(r"\\([0-9]{3}|.|\Z)")
# RFC 3597 lets every type be written by its number.
_BY_NUMBER = {"TYPE1": "A", "TYPE28": "AAAA", "TYPE64": "SVCB", "TYPE65": "HTTPS"}
# A parameter of a service record that has a number and no name here.
_KEY_N = re.compile(r"key[0-9]", re.IGNORECASE)
_SERVICE = ("SVCB", "HTTPS")
_ADDRESS = ("A", "AAAA")
# What dig and similar programs write as comments when a transfer went wrong.
_BROKE_OFF = re.compile(r"transfer failed|communications error|connection timed out"
                        r"|no servers could be reached|connection to [^ ]+ for .*failed"
                        r"|(?:error|warning): .*(?:fail|time|refused|reset|unreachable)")
# What they write at the end, when all went well.
_COUNT = re.compile(r"(?:xfr size: |received [0-9]+ b \([0-9]+ messages?, )([0-9]{1,12}) records")
_NEVER_CLOSED = "a parenthesis that is never closed"


class _Bad(Exception):
    """Not a record that can be read. The message says why."""


class _Token(NamedTuple):
    text: str                   # as written, with its escapes
    quoted: bool


def read_zone(path: str, lines: List[str], zone: Optional[str] = None) -> Reading:
    """`zone` is the origin at the start of the file; "." says that names are complete."""
    return _Reader(path, zone).read(lines)


class _Reader:
    def __init__(self, path: str, zone: Optional[str]) -> None:
        self.out = Reading(path, "dns")
        self.origin = zone
        self.origins = {zone} if zone and zone != ROOT else set()
        self.owner: Optional[str] = None        # of the record before this one
        self.complete = zone == ROOT
        self.transfer = 0                       # line of the banner of a zone transfer
        self.ends = 0                           # SOA records since that banner
        self.records = 0                        # all records since then
        self.question = 0                       # line that shows a single question

    def read(self, lines: List[str]) -> Reading:
        tokens: List[_Token] = []
        depth = first = 0
        for number, line in enumerate(lines, 1):
            if depth and _starts_anew(line, depth):     # the closing parenthesis got lost
                self._skip(tokens, lines, first, number - 1, _NEVER_CLOSED)
                depth = 0
            if not depth:
                tokens, first = [], number
            try:
                depth, comment = _cut(line, tokens, depth)
            except _Bad as e:
                self._skip(tokens, lines, first, number, str(e))
                depth = 0
                continue
            if comment:
                self._comment(comment, number, alone=first == number and not tokens)
            if tokens and not depth:
                self._statement(tokens, first, _is_indented(lines[first - 1]))
        if depth:
            self._skip(tokens, lines, first, len(lines), _NEVER_CLOSED)
        return self._finish()

    def _skip(self, tokens: List[_Token], lines: List[str], first: int, last: int,
              why: str) -> None:
        """Lines that make no record. Their name still counts for a record without one."""
        if not _is_indented(lines[first - 1]):
            try:
                self.owner = self._complete(tokens[0].text, first) if tokens else None
            except (_Bad, InputError):
                self.owner = None
        self.out.unread_lines(lines, first, last, why)

    def _statement(self, tokens: List[_Token], line: int, indented: bool) -> None:
        try:
            if tokens[0].text.startswith("$") and not indented:
                self._control(tokens, line)
            else:
                self.out.entries.append(self._record(tokens, line, State.LIVE, indented))
                self.records += 1
        except _Bad as e:
            self.out.unread(line, str(e), " ".join(t.text for t in tokens))

    def _control(self, tokens: List[_Token], line: int) -> None:
        word = tokens[0].text.upper()
        if word == "$ORIGIN" and len(tokens) == 2:
            self.origin = self._complete(tokens[1].text, line)
            if "." in self.origin.strip("."):   # nobody holds all of a top-level domain
                self.origins.add(self.origin)
        elif word == "$INCLUDE" and len(tokens) > 1:
            text = " ".join(token.text for token in tokens[1:])
            self.out.gaps.append(Gap(line, "$INCLUDE is not followed; give that file with"
                                     " --dns as well", wants=base_name(tokens[1].text)))
            self.out.add(line, State.LIVE, "an $INCLUDE line", text, key=text)
        elif word == "$GENERATE":
            raise _Bad("$GENERATE is not expanded")
        elif word != "$TTL":
            raise _Bad("an unknown control line")

    def _comment(self, comment: str, line: int, alone: bool) -> None:
        body = comment.strip("; \t")
        low = body.lower()
        if _BROKE_OFF.match(low):
            self.out.gaps.append(Gap(line, "the zone transfer failed before its end"))
        elif low.startswith("axfr for ") or (
                low.startswith("<<>> dig") and {"axfr", "-taxfr"} & set(low.split())):
            self._end_transfer()
            self.transfer, self.ends, self.records = line, 0, 0
        elif low.startswith(("->>header<<-", "<<>> dig", "ixfr for ")):
            self.question = self.question or line
        count = _COUNT.match(low)
        if count:
            if int(count.group(1)) > self.records:
                self.out.gaps.append(Gap(line, "a count of records that is larger than what"
                                               " stands above it"))
            self.records = 0
        entry = self._switched_off(body, line) if alone else None
        if entry:
            self.out.entries.append(entry)
        else:
            self.out.add(line, State.TRACE, COMMENT, body)

    def _end_transfer(self) -> None:
        """A whole transfer ends with the SOA record that it began with."""
        if self.transfer and self.ends < 2:
            self.out.gaps.append(Gap(self.transfer, "a zone transfer without the SOA record"
                                                    " that ends it"))

    def _switched_off(self, body: str, line: int) -> Optional[Entry]:
        """The complete, ready-to-use record in a comment, if it holds one. Up to four words
        may stand in front of it, as in ";DISABLED old A 192.0.2.1"."""
        words = body.upper().split(None, 8)[:8]
        if not any(word in TYPES for word in words):
            return None
        # "mx A 192.0.2.1" begins with a name, "MX 10 mx1" and "IN A 192.0.2.1" do not.
        nameless = words[0] in _CLASSES or _TIME.match(words[0])
        ways = [(0, True)] if nameless else [(0, False), (0, True)]
        if _BYTE.match(words[0]) and (self.origin or "").endswith(".arpa"):
            ways.insert(0, (0, False))              # "20 PTR x" in a reverse zone
        tokens: List[_Token] = []
        try:
            if _cut(body, tokens, 0)[0]:
                return None
        except _Bad:
            return None
        for front, inherit in ways + [(front, False) for front in range(1, 5)]:
            try:
                return self._record(tokens[front:], line, State.OFF, inherit)
            except (_Bad, InputError):
                continue
        return None

    def _record(self, tokens: List[_Token], line: int, state: State,
                inherit: bool) -> Entry:
        owner = self.owner
        if not inherit:
            if not tokens:
                raise _Bad("a record without data")
            owner = self._complete(tokens[0].text, line)
            tokens = tokens[1:]
            if state is State.LIVE:
                self.owner = owner
        if owner is None:
            raise _Bad("a record without a name, and no name before it")
        rtype, data = _type_and_data(tokens)
        rtype = _BY_NUMBER.get(rtype, rtype)
        if rtype == "SOA" and state is State.LIVE:
            self.ends += 1
            if owner == "%s.%s" % (self.origin, self.origin):
                raise InputError("has the SOA record of %s, so its names are complete without"
                                 " a dot at the end; write --dns .=FILE, and take out an"
                                 " $ORIGIN line" % owner)
        data, known = _decoded(rtype, data)
        if state is State.OFF and not _ready(rtype, data):
            raise _Bad("a comment, not a record")
        names: List[str] = []
        nets: List[object] = []
        text = ""
        if state is State.LIVE and not known:
            self.out.gaps.append(Gap(line, "data of a kind this tool cannot decode"))
        if rtype in _ADDRESS:
            nets = [_address(rtype, data)]
        elif rtype in _DATA and known:
            pairs = list(zip(data, _shape(rtype, data)))
            names = [self._complete(token.text, line) for token, kind in pairs
                     if kind == "n" and token.text != ROOT]
            text = " ".join(_plain(token.text) for token, kind in pairs if kind != "n")
        else:
            text = _free_text(rtype, data)
        addresses = [net_text(net) for net in nets]
        return Entry("dns", self.out.path, line, state,
                     " ".join([owner, rtype] + addresses + names[:1]), text=text,
                     subject=owner, owner=owner, rtype=rtype, data_names=tuple(names),
                     data_nets=tuple(nets),
                     key=" ".join([owner, rtype] + addresses + names + [text.lower()]))

    def _complete(self, token: str, line: int) -> str:
        """The complete name in lower case, without its final dot."""
        name = _plain(token).lower()
        if _ESCAPE.sub("x", token).endswith("."):
            name = name[:-1] or ROOT
        elif self.origin is None:
            raise InputError(
                "has a name on line %d that is not complete, and no $ORIGIN before it; if"
                " it is a zone file, name the zone with --dns ZONE=FILE, or write --dns"
                " .=FILE if all names are complete" % line)
        elif token == "@":
            name = self.origin
        elif self.origin != ROOT:
            name += "." + self.origin
        if len(name) > MAX_NAME:
            raise _Bad("a name that is too long")
        return name

    def _finish(self) -> Reading:
        records = [e for e in self.out.entries if e.rtype and e.state is State.LIVE]
        if not records:
            raise InputError("holds no DNS record that this tool can read")
        self._end_transfer()
        if self.question:
            self.out.gaps.append(Gap(self.question, "the answer to a single question, not a"
                                                    " zone; save a zone transfer"))
        elif not self.out.gaps:
            self._look_for_more_than_soa(records)
        zones = {e.owner for e in records if e.rtype == "SOA"} or self.origins
        if self.complete and not zones:
            zones = _parents({e.owner for e in records})
        self.out.zones = sorted(zones)
        self.out.cuts = sorted({e.owner for e in records if e.rtype == "NS"} - zones)
        return self.out

    def _look_for_more_than_soa(self, records: List[Entry]) -> None:
        """Every zone has name servers. Exports may leave them out, but not everything."""
        filled: Set[str] = set()
        for entry in records:
            if entry.rtype != "SOA" and entry.rtype not in SIGNING:
                above = entry.owner
                while above and above not in filled:
                    filled.add(above)
                    above = above.partition(".")[2]
                filled.add(ROOT)
        bare = [e.line for e in records if e.rtype == "SOA" and e.owner not in filled]
        if bare:
            self.out.gaps.append(Gap(bare[0], "a zone with nothing in it but its SOA record,"
                                              " as in the answer to a single question"))


def _is_indented(line: str) -> bool:
    return line.startswith((" ", "\t"))


def _cut(line: str, tokens: List[_Token], depth: int) -> Tuple[int, str]:
    """Add the tokens of a line. Return how many parentheses are open, and the comment."""
    i, size = 0, len(line)
    while i < size:
        char = line[i]
        if char == ";":
            return depth, line[i:]
        if char == '"':
            end = _token_end(line, i + 1, '"')
            if end >= size:
                raise _Bad("a quoted text that does not end on its line")
            tokens.append(_Token(line[i + 1:end], True))
            i = end + 1
        elif char in " \t()":
            depth += (char == "(") - (char == ")")
            if depth < 0:
                raise _Bad("a closing parenthesis without an opening one")
            i += 1
        else:
            end = _token_end(line, i, ' \t;()"')
            tokens.append(_Token(line[i:end], False))
            i = end
    return depth, ""


def _token_end(line: str, i: int, stop: str) -> int:
    while i < len(line) and line[i] not in stop:
        i += 2 if line[i] == "\\" else 1
    return i


def _plain(token: str) -> str:
    """The token without its escapes: \\DDD is a character by number, \\X is X itself."""
    def character(m: "re.Match") -> str:
        code = m.group(1)
        if code == "" or (code[0] in "0123456789" and (len(code) < 3 or int(code) > 255)):
            raise _Bad("an escape that is not valid")
        return chr(int(code)) if len(code) == 3 else code

    return _ESCAPE.sub(character, token)


def _type_and_data(tokens: List[_Token]) -> Tuple[str, List[_Token]]:
    """Step over one TTL and one class, in either order."""
    ttl = rclass = False
    if [token.text.upper() for token in tokens[1:3]] == ["ANY", "TSIG"]:
        tokens = tokens[2:]                 # the signature of a transfer: 0 ANY TSIG ...
    for i, token in enumerate(tokens):
        word = token.text.upper()
        if token.quoted:
            break
        if not rclass and word in _CLASSES:
            rclass = True
        elif not ttl and _TIME.match(word):
            ttl = True
        elif not _is_type(word):
            raise _Bad("an unknown record type")
        elif i + 1 == len(tokens):
            raise _Bad("a record without data")
        else:
            return word, tokens[i + 1:]
    raise _Bad("a record without a type")


def _is_type(word: str) -> bool:
    return word.upper() in TYPES or bool(_TYPE_N.match(word.upper()))


def _starts_anew(line: str, depth: int) -> bool:
    """Is a line inside parentheses a control line or the begin of another record? In the
    first column a name and a type are enough; behind a blank the record has to be whole."""
    if line.startswith("$"):
        return True
    indented = _is_indented(line)
    tokens: List[_Token] = []
    try:
        _cut(line, tokens, depth)
        rtype, data = _type_and_data(tokens if indented else tokens[1:])
        if indented and rtype in _DATA:
            _shape(rtype, data)
        elif indented and rtype in _ADDRESS:
            _address(rtype, data)
    except _Bad:
        return False
    return not indented or _ready(rtype, data)


def _ready(rtype: str, data: List[_Token]) -> bool:
    """Tell a commented record from prose that begins with the name of a type."""
    if rtype in _TEXT:
        return all(token.quoted for token in data)
    return (rtype in _DATA or rtype in _ADDRESS or data[0].quoted
            or bool(_NUMBER.match(data[0].text)))


def _address(rtype: str, data: List[_Token]) -> object:
    text = data[0].text
    net = None if "/" in text or len(data) > 1 else host_or_range(text)
    if net is None or (":" in text) != (rtype == "AAAA"):
        raise _Bad("an address that is not valid")
    return net


def _shape(rtype: str, data: List[_Token]) -> str:
    """One letter of _DATA for each token of this record."""
    shape = _DATA[rtype]
    if shape[-1] in "+*":
        fixed = shape[:-2]
        shape = fixed + shape[-2] * max(len(data) - len(fixed), shape[-1] == "+")
    if len(data) != len(shape):
        raise _Bad("a record with too much or too little data")
    for token, kind in zip(data, shape):
        if not _fits(token.text, kind):
            raise _Bad("a record with data of the wrong form")
    return shape


def _fits(text: str, kind: str) -> bool:
    if kind == "#":
        return bool(_NUMBER.match(text))
    if kind == "t":
        return bool(_TIME.match(text))
    if kind == "T":
        return _is_type(text)
    if kind == "b":                                 # a type here is a record gone astray
        return bool(_ENCODED.match(text)) and not _is_type(text)
    return True


def _free_text(rtype: str, data: List[_Token]) -> str:
    strings = [_plain(token.text) for token in data]
    if rtype in _TEXT:
        # One long text cut into pieces, or several texts: a name is found in both cases.
        return "".join(strings) + (" " + " ".join(strings) if strings[1:] else "")
    return " ".join(strings)


def _decoded(rtype: str, data: List[_Token]) -> Tuple[List[_Token], bool]:
    """The data without the generic form of RFC 3597, which is \\# LENGTH and hexadecimal
    bytes. False: nobody here knows what it says, only names in it can be read."""
    known = not rtype.startswith("TYPE")
    if data[0].text == "\\#" and not data[0].quoted:
        try:
            raw = bytes.fromhex("".join(token.text for token in data[2:]))
        except ValueError:
            raise _Bad("raw data that is not hexadecimal")
        if len(data) < 2 or data[1].text.lstrip("0") != str(len(raw)).lstrip("0"):
            raise _Bad("raw data of another length than it says")
        if rtype == "TYPE65534" and len(raw) == 5:  # how far a name server is with signing
            return data, True
        if rtype in _ADDRESS:
            if len(raw) != (4 if rtype == "A" else 16):
                raise _Bad("an address that is not valid")
            return [_Token(str(ipaddress.ip_address(raw)), False)], True
        if rtype not in _SERVICE:
            return [_Token(_readable(raw), True)], False
        data = _service(raw)
    if rtype in _SERVICE:
        known = not any(_KEY_N.match(token.text) for token in data[2:])
    return data, known


def _readable(raw: bytes) -> str:
    """A name in raw data has a length byte where the dots are, so that putting a dot for
    every such byte makes it readable."""
    return "".join(chr(b) if 32 < b < 127 and b != 92 else "." for b in raw)


def _service(raw: bytes) -> List[_Token]:
    """The data of an SVCB or HTTPS record (RFC 9460, section 2.2) as it is written in a
    zone file: priority, target, and parameters, of which 4 and 6 hold addresses."""
    stream = io.BytesIO(raw)

    def take(size: int) -> bytes:
        part = stream.read(size)
        if len(part) < size:
            raise _Bad("raw data that ends too early")
        return part

    words = [str(int.from_bytes(take(2), "big")), ""]
    while True:
        label = take(take(1)[0])
        if not label:
            break
        words[1] += "".join(chr(b) if chr(b).isalnum() and b < 128 or b in b"-_"
                            else "\\%03d" % b for b in label) + "."
    words[1] = words[1] or ROOT
    while stream.tell() < len(raw):
        key = int.from_bytes(take(2), "big")
        value = take(int.from_bytes(take(2), "big"))
        size = {4: 4, 6: 16}.get(key)
        if size and (not value or len(value) % size):
            raise _Bad("an address that is not valid")
        words += [str(ipaddress.ip_address(value[i:i + size]))
                  for i in range(0, len(value), size)] if size else [
                      ("" if key < 10 else "key%d=" % key) + _readable(value)]
    return [_Token(word, False) for word in words]


def _parents(owners: Set[str]) -> Set[str]:
    """The zones of a file with complete names (--dns .=FILE): what they lie below. A name
    that has others below it is itself a zone, and nobody holds all of a top-level
    domain."""
    above = {owner.partition(".")[2] for owner in owners}
    zones = {owner if owner in above else owner.partition(".")[2] for owner in owners}
    return {zone for zone in zones if "." in zone}


def base_name(path: str) -> str:
    return re.split(r"[/\\]", path)[-1]
