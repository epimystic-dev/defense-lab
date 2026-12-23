"""Names of retired things, and the search for them in text.

A name is one of three kinds:

  network   an IP address or range: found in every address or range inside it
  DNS name  has a dot: found in itself and in every name below it
  word      has no dot, or an @, or is the name of a unit such as "old-crm.timer":
            found where the characters before and after it are not letters or digits, and
            - and _ are the same. "old-crm" is found in "old_crm-backup.timer" and not in
            "old-crm2".
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from functools import lru_cache
from typing import Dict, FrozenSet, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple

from .types import InputError, Target

_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\Z")
_WORD = re.compile(r"[a-z0-9](?:[a-z0-9._@-]*[a-z0-9])?\Z")
_LETTER = re.compile(r"[a-z]")
MAX_NAME = 253

# Letters and digits of every script, on purpose: a letter that is not ASCII makes a
# longer word and is no boundary. Left out are the scripts that write a foreign word
# without a blank beside it: Thai, Lao, Burmese, Khmer, Japanese, Chinese and Korean.
_RUN = re.compile(r"[^\W_\u0e00-\u0eff\u1000-\u109f\u1100-\u11ff\u1780-\u17ff"
                  r"\u3040-\u31ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\uf900-\ufaff"
                  r"\uff65-\uffdc\U00020000-\U0003ffff]+")
# What may be a host name, an address or a file name.
_PIECE = re.compile(r"[0-9a-z_.*-]+")
_NUMBERS = re.compile(r"(?<![0-9a-z])[0-9]{1,3}(?:\.[0-9]{1,3}){3,}(?![0-9a-z])")
_NUMBER = re.compile(r"[0-9]+")
_IPV6 = re.compile(r"(?<![0-9a-z])(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}"
                   r"(?:(?:\.[0-9]{1,3}){3})?(?![0-9a-z])")
_LENGTH = re.compile(r"/([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9]{1,3})(?![0-9a-z]|\.[0-9])")

# What stands for a character: "\x2d" in a unit name, "\u002d" in JSON, "%2F" in an
# address, "\." and "[.]" in a pattern. What stands for something else: a color in a
# script, "\n" and, in a pattern, the letters behind a backslash such as "\b".
_ESCAPED = re.compile(r"(?:\x1b|\\(?:033|e|x1b|u001b))\[[0-9;]*m"
                      r"|(?:\\x|%(?:25)*)(?P<two>[0-9a-f]{2})|\\u(?P<four>[0-9a-f]{4})"
                      r"|(?<!\\)\\+(?P<sign>[.-])|\[(?P<dot>\.)\]|\\[abdefnqrstvwz]",
                      re.ASCII | re.IGNORECASE)
# "-hold-crm": an option of one letter with its value right behind it.
_GLUED = re.compile(r"""(?<![^\s"'`=(|;&,\[])-[A-Za-z](?=[0-9A-Za-z])""")

UNIT_SUFFIXES = (".service", ".timer", ".socket", ".path", ".mount", ".automount",
                 ".target", ".slice", ".scope", ".swap", ".device", ".busname")
# What a file name ends with after the name of a host. Units are files as well.
_ENDINGS = frozenset(
    "7z access apache bak bz2 cer cert cfg cnf conf config crl crt csr csv d db der disabled"
    " dpkg-dist dpkg-new dpkg-old dump env error gpg gz htm html img inc ini iso jks jpg js"
    " json kdbx key lock log md nginx old orig ovpn p12 pdf pem pfx php pid pl png properties"
    " ps1 pub py qcow2 rb rdp repo rpmnew rpmorig rpmsave rrd rules save sh sock sql sqlite"
    " tar tgz tmp toml txt ucf-dist ucf-old vhost vmdk xml xz yaml yml zip zone zst".split()
) | {suffix[1:] for suffix in UNIT_SUFFIXES}
_NO_NAME = re.compile(r"[0-9-]+\Z")        # a date or a number in a file name
# Usual directories: a short name that is one of these words says nothing in a path.
_DIRECTORIES = frozenset(
    "api app backup backups bin cache data db dev etc ftp git home lib log logs mail media"
    " news opt proc run spool srv sys test tmp usr var web www".split())


# -- names ---------------------------------------------------------------------

def parse_name(raw: str) -> Tuple[str, object]:
    """("net", network), ("dns", name) or ("word", word). ValueError says why not."""
    text = raw.strip()
    if not text:
        raise ValueError("a name is empty")
    if not all("!" <= c <= "~" for c in text):
        raise ValueError("a name can hold ASCII letters, digits and . _ - @ only; write"
                         " an international host name in its xn-- form")
    name = text.lower()
    name = name[:-1] if name.endswith(".") else name
    face = _interface(name)
    if face is not None:
        if not _is_range(face):
            raise ValueError("the address is not the first one of the range that its"
                             " prefix length describes; write the address alone, or the"
                             " range")
        return "net", _as_ipv4(face.network)
    if "/" in name or ":" in name:
        raise ValueError("give the bare name or address, without scheme, port or path")
    if "." in name and "@" not in name and not name.endswith(UNIT_SUFFIXES):
        if is_host_name(name) and _LETTER.search(name.rsplit(".", 1)[1]):
            return "dns", name
        raise ValueError("neither a host name nor an address; the names below a name are"
                         " always included, so no * is needed")
    if len(name) >= 2 and _WORD.match(name) and _LETTER.search(name):
        return "word", name
    raise ValueError("a name needs two or more characters and at least one letter, and"
                     " begins and ends with a letter or a digit")


def is_host_name(name: str) -> bool:
    return len(name) <= MAX_NAME and all(
        len(label) <= 63 and _LABEL.match(label) for label in name.split("."))


def name_key(kind: str, value: object) -> object:
    """Two names are the same if this is the same."""
    return _dashed(value) if kind == "word" else value


def short_name(name: str) -> str:
    """web1 for web1.example.com, or "" if it could not be searched for as a word."""
    label = name.partition(".")[0].strip("_-")
    return label if len(label) > 1 and _LETTER.search(label) else ""


def is_label(name: str, host: str) -> bool:
    """Is a name that was found in a host name more than a part of one of its labels? "crm"
    in crm.example.com is, and in new-crm.example.com it is not."""
    return "." in name or ":" in name or _dashed(name) in _dashed(host).split(".")


def covers(wide: object, narrow: object) -> bool:
    """Is every place that names `narrow` also inside `wide`? Both from parse_name."""
    if isinstance(wide, str) and isinstance(narrow, str):
        if "." in wide and not wide.endswith(UNIT_SUFFIXES):
            return narrow == wide or narrow.endswith("." + wide)
        return _dashed(narrow) == _dashed(wide)
    return (not isinstance(wide, str) and not isinstance(narrow, str)
            and wide.version == narrow.version and narrow.subnet_of(wide))


def make_target(names: Iterable[str], origin: str) -> Target:
    """One retired thing. The first name is its label."""
    label = ""
    found: Dict[str, Dict[object, None]] = {"dns": {}, "word": {}, "net": {}}
    for raw in names:
        try:
            kind, value = parse_name(raw)
        except ValueError as e:
            raise InputError('holds "%s": %s' % (raw.strip()[:80], e))
        found[kind][value] = None
        label = label or raw.strip()
    return Target(label, tuple(found["dns"]), tuple(found["word"]), tuple(found["net"]),
                  origin)


def merge_targets(targets: List[Target]) -> Tuple[List[Target], List[int]]:
    """The things, and for each of the given ones its position among them. What shares a
    DNS name or a word is joined, so that one thing is judged once. A shared address does
    not join, because two things may have had it one after the other; things without any
    other name are the same if all their addresses are."""
    group: Dict[int, List[int]] = {}            # for each target the ones it is joined with
    first: Dict[object, int] = {}
    for i, target in enumerate(targets):
        group[i] = [i]
        names = target.dns + tuple(name_key("word", word) for word in target.words)
        for name in names or (target.nets or i,):
            small, large = sorted((group[first.setdefault(name, i)], group[i]), key=len)
            if small is not large:
                large += small
                group.update(dict.fromkeys(small, large))
    leaders = sorted({min(joined) for joined in {id(g): g for g in group.values()}.values()})
    merged = []
    for leader in leaders:
        same = [targets[i] for i in sorted(group[leader])]
        merged.append(Target(same[0].label, *(
            tuple(dict.fromkeys(name for t in same for name in getattr(t, names)))
            for names in ("dns", "words", "nets")), same[0].origin, tuple(
                dict.fromkeys(name for t in same for name in t.not_searched))))
    position = {i: at for at, leader in enumerate(leaders) for i in group[leader]}
    return merged, [position[i] for i in range(len(targets))]


# -- addresses -----------------------------------------------------------------

@lru_cache(maxsize=100000)
def host_or_range(text: str) -> Optional[object]:
    """192.0.2.16/28 is a range, 192.0.2.20/24 is one host with its netmask."""
    face = _interface(text)
    if face is None:
        return None
    return _as_ipv4(face.network if _is_range(face) else ipaddress.ip_network(face.ip))


def _interface(text: str) -> Optional[object]:
    if ":" not in text and text[:1] not in "0123456789":
        return None
    try:
        return ipaddress.ip_interface(text)
    except ValueError:
        return None


def _is_range(face: object) -> bool:
    return int(face.ip) == int(face.network.network_address)


def _as_ipv4(net: object) -> object:
    """::ffff:192.0.2.20 is 192.0.2.20."""
    if net.version == 6 and net.prefixlen >= 96 and net.network_address.ipv4_mapped:
        return ipaddress.ip_network("%s/%d" % (net.network_address.ipv4_mapped,
                                               net.prefixlen - 96))
    return net


def net_text(net: object) -> str:
    return str(net.network_address if net.num_addresses == 1 else net)


def reverse_address(owner: str) -> Optional[object]:
    """20.2.0.192.in-addr.arpa is 192.0.2.20, and so is 20.16/28.2.0.192.in-addr.arpa in a
    zone for a part of a network (RFC 2317). None for every other name."""
    labels = owner.split(".")
    if owner.endswith(".in-addr.arpa") and len(labels) == 7 and _PART.match(labels[1]):
        del labels[1]
    if owner.endswith(".in-addr.arpa") and len(labels) == 6:
        return host_or_range(".".join(reversed(labels[:4])))
    if owner.endswith(".ip6.arpa") and len(labels) == 34:
        digits = "".join(reversed(labels[:32]))
        if len(digits) == 32:
            return host_or_range(":".join(digits[i:i + 4] for i in range(0, 32, 4)))
    return None


_PART = re.compile(r"[0-9]{1,3}[/-][0-9]{1,3}\Z")


# -- the search ----------------------------------------------------------------

class Hit(NamedTuple):
    target: int                 # position in the list that the Index was made from, or
                                # a number from Groups for a name that several things have
    name: str                   # the name that was found
    start: int
    end: int
    sure: bool = True           # False: it may be a part of the name of something else


Table = Dict[object, List[Tuple[int, str]]]


class Groups:
    """Numbers for sets of things that have a name in common, such as fifty sites with one
    address. A place that names it is then one hit and not fifty. The numbers below
    `things` stand for the single things."""

    def __init__(self, things: int) -> None:
        self.members: List[Tuple[int, ...]] = [(i,) for i in range(things)]
        self._numbers: Dict[FrozenSet[int], int] = {frozenset((i,)): i for i in range(things)}
        self._sets = list(self._numbers)

    def gather(self, table: Table) -> None:
        for key, found in table.items():
            things: Dict[str, Set[int]] = {}
            for i, name in found:
                things.setdefault(name, set()).add(i)
            table[key] = [(self._number(frozenset(some)), name) for name, some in things.items()]

    def _number(self, group: FrozenSet[int]) -> int:
        if group not in self._numbers:
            self._numbers[group] = len(self.members)
            self.members.append(tuple(sorted(group)))
            self._sets.append(group)
        return self._numbers[group]

    def holds(self, group: int, other: int) -> bool:
        """Is this one thing, given by its number, in the group?"""
        return len(self.members[other]) == 1 and other in self._sets[group]


class Index:
    """All names of all things. One pass over a text finds them, however many they are."""

    def __init__(self, targets: List[Target], groups: Optional[Groups] = None) -> None:
        self._words: Table = {}
        self._dns: Table = {}
        self._plain: Table = {}             # first labels that nobody listed: "mail"
        self._marked: Table = {}            # the same with a digit, - or _: "db7"
        self._nets: Dict[Tuple[int, int], Table] = {}
        for i, target in enumerate(targets):
            listed = {_dashed(word) for word in target.words + target.not_searched}
            for word in target.words:
                self._words.setdefault(_dashed(word), []).append((i, word))
            for name in target.dns:
                self._dns.setdefault(_dashed(name).strip("-"), []).append((i, name))
                short = short_name(name)
                if short and _dashed(short) not in listed:
                    marked = any(c in "0123456789_-" for c in short)
                    table = self._marked if marked else self._plain
                    table.setdefault(_dashed(short), []).append((i, short))
            for net in target.nets:
                key = int(net.network_address) >> (net.max_prefixlen - net.prefixlen)
                table = self._nets.setdefault((net.version, net.prefixlen), {})
                table.setdefault(key, []).append((i, net_text(net)))
        if groups is not None:
            for table in (self._plain, self._marked, *self._nets.values()):
                groups.gather(table)
        self._sizes = {id(table): {len(_RUN.findall(key)) for key in table}
                       for table in (self._words, self._dns, self._marked)}

    def find(self, text: str, whole: bool = False) -> List[Hit]:
        """Every place where a listed name stands. `whole`: the text is one complete host
        name out of a zone, so that new-crm.example.com is certainly not crm.example.com."""
        return [hit for hit in self._all(text, whole) if hit.sure]

    def questions(self, text: str, short: bool) -> List[Hit]:
        """Every place where a listed name may be meant, with or without the first labels
        that nobody listed."""
        return [hit for hit in self._all(text, False) if not hit.sure] + (
            self._short(text) if short else [])

    def _all(self, text: str, whole: bool) -> Iterator[Hit]:
        """The one matcher for every place. A word and an IPv6 address end where no letter
        or digit follows. A host name or an IPv4 address may go on behind a dot, and a host
        name in front of a hyphen as well: what then stands there may be another host, and
        the hit is not sure, unless a file name goes on in that way."""
        low = _lower(text)
        yield from self._whole_words(_dashed(low), self._words)
        for m in _PIECE.finditer(low) if self._dns or self._nets else ():
            piece, at = m.group().rstrip("."), m.start()
            if "." not in piece:
                continue
            # From here on a dot belongs to a file name: "old.example.com.log.1".
            ending = len(piece) if _in_path(low, at, m.end()) else _ending(piece)
            for i, name, start, _, _ in self._whole_words(_dashed(piece), self._dns):
                start -= len(name) - len(name.lstrip("_"))      # _dmarc.example.com
                end = start + len(name)
                if start >= 0 and _dashed(piece[start:end]) == _dashed(name):
                    sure = piece[start - 1:start] != "-" and (
                        piece[end:end + 1] != "." or end <= ending and not whole)
                    if sure or not whole:
                        yield Hit(i, name, at + start, at + end, sure)
            for start, end, alone in _addresses(piece) if self._nets else ():
                sure = alone and (piece[end:end + 1] != "." or end <= ending and not whole)
                if sure or not whole:
                    yield from self._find_text(low, at + start, at + end, sure)
        for m in _IPV6.finditer(low) if self._nets else ():
            start, end = m.span()
            if m.group().endswith(":") and not m.group().endswith("::"):
                end -= 1
            # The first part may be a tag or a port, and the last one a port, or numbers of
            # a file name: ip6:2001:db8::20, 8080:2001:db8::20, 2001:db8::20:443.
            for first in (start, low.index(":", start) + 1):
                yield from self._find_text(low, first, end)
                for last in (low.rfind(":", first, end), low.find(".", first, end)):
                    yield from self._find_text(low, first, last, False) if last > first else ()

    def _find_text(self, low: str, start: int, end: int, sure: bool = True) -> Iterator[Hit]:
        """The address, read as a range if a prefix length or a netmask follows it."""
        address = low[start:end]
        m = _LENGTH.match(low, end)
        if m and low[max(0, start - 2):start] != "//":  # http://192.0.2.20/30 has a path
            net = host_or_range(address + m.group())
            if net is not None:
                yield from self.find_net(net, start, m.end(), sure)
                if net.num_addresses != 2:          # /31 and /127: both ends are hosts
                    return
        net = host_or_range(address)
        if net is not None:
            yield from self.find_net(net, start, end, sure)

    def find_net(self, net: object, start: int = 0, end: int = 0,
                 sure: bool = True) -> List[Hit]:
        """The listed addresses and ranges that hold this one as a whole."""
        hits = []
        for (version, length), table in self._nets.items():
            if version == net.version and length <= net.prefixlen:
                key = int(net.network_address) >> (net.max_prefixlen - length)
                hits += [Hit(i, name, start, end, sure) for i, name in table.get(key, ())]
        return hits

    def _short(self, text: str) -> List[Hit]:
        """The first label of a listed DNS name, where the label itself was not listed.

        A label that is a plain word, such as "mail", counts only where it stands alone. A
        dotted name with three or more labels, not counting the endings of a file name, is
        the full name of something else."""
        hits: List[Hit] = []
        low = _lower(text)
        for m in _PIECE.finditer(low) if self._plain or self._marked else ():
            name = _dashed(m.group()).strip(".")
            start = m.end() - len(m.group().lstrip("."))
            labels = name.split(".")
            while len(labels) > 1 and (labels[-1] in _ENDINGS or _NO_NAME.match(labels[-1])):
                labels.pop()
            if len(labels) > 2:
                continue
            hits += self._whole_words(".".join(labels), self._marked, start)
            label = labels[0]
            if label not in _DIRECTORIES or not _in_path(low, m.start(), m.end()):
                hits += [Hit(i, found, start, start + len(label))
                         for i, found in self._plain.get(label, ())]
        return hits

    def _whole_words(self, text: str, table: Table, offset: int = 0) -> Iterator[Hit]:
        """Keys of the table that stand in the text between two boundaries."""
        runs = [m.span() for m in _RUN.finditer(text)] if table else []
        for size in self._sizes[id(table)]:
            for (start, _), (_, end) in zip(runs, runs[size - 1:]):
                for i, name in table.get(text[start:end], ()):
                    yield Hit(i, name, offset + start, offset + end)


def _addresses(piece: str) -> Iterator[Tuple[int, int, bool]]:
    """Four numbers with dots between them, and whether they stand alone: 1.192.0.2.20 may
    be a version, and 20.2.0.192.in-addr.arpa is another address."""
    for run in _NUMBERS.finditer(piece):
        spans = [m.span() for m in _NUMBER.finditer(piece, *run.span())]
        for (start, _), (_, end) in zip(spans, spans[3:]):
            if not piece.startswith(".in-addr.arpa", end):
                yield start, end, len(spans) == 4


def _ending(name: str) -> int:
    """Where the ending of a file name begins, or -1: ".log.1" in old.example.com.log.1."""
    at = -1
    end = len(name)
    while True:
        dot = name.rfind(".", 0, end)
        label = name[dot + 1:end]
        if dot == -1 or not (label in _ENDINGS or _NO_NAME.match(label)):
            return at
        if label in _ENDINGS:
            return dot
        at = end = dot


def spellings(text: str) -> List[str]:
    """The text, and the same text with escapes and glued options taken apart, where it has
    any. What only one of them shows is found in that one."""
    plain = text
    if any(sign in text for sign in "\\%[\x1b"):
        plain = _ESCAPED.sub(_unescaped, text)
    return list(dict.fromkeys((text, plain, _GLUED.sub("- ", plain))))


def _unescaped(m: "re.Match") -> str:
    if m.group("two"):
        code = int(m.group("two"), 16)
        return chr(code) if code < 128 else " "     # a part of a character
    if m.group("four"):
        return chr(int(m.group("four"), 16))
    return m.group("sign") or m.group("dot") or " "


class _Folding(dict):
    """Office programs write other dashes and put invisible characters into names. Each
    character is looked up once."""

    _INVISIBLE = {0x34f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x3164, 0xffa0,
                  *range(0x180b, 0x1810), *range(0xfe00, 0xfe10), *range(0xe0100, 0xe01f0)}

    def __missing__(self, code: int) -> object:
        category = unicodedata.category(chr(code))
        if category == "Pd" or code in (0x2043, 0x2212):
            self[code] = "-"
        elif category == "Cf" or code in self._INVISIBLE:
            self[code] = None
        else:
            self[code] = code
        return self[code]


_FOLDING = _Folding()


def folded(text: str) -> str:
    """Every hyphen as "-", and nothing invisible."""
    return text if text.isascii() else text.translate(_FOLDING)


def _lower(text: str) -> str:
    """Folded and in lower case. Letters that grow in lower case keep their size, so that
    two searches in one text agree about the places."""
    text = folded(text)
    low = text.lower()
    if len(low) != len(text):
        low = "".join(c.lower() if len(c.lower()) == 1 else c for c in text)
    return low


def _dashed(text: str) -> str:
    return text.replace("_", "-")


def _in_path(text: str, start: int, end: int) -> bool:
    before = text[max(0, start - 2):start]
    if before.endswith(("/", "\\")):
        return before not in ("//", "\\\\")         # a host: https://mail, \\mail\share
    return text[end:end + 1] in ("/", "\\") and not before.endswith("@")
