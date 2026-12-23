"""Tables: CSV or JSON lists in which one row stands for one thing."""

from __future__ import annotations

import csv
import io
import re
from functools import lru_cache
from typing import Dict, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple

from . import strictjson
from .types import COMMENT, REMARK, Gap, InputError, Reading, State, is_day

ROLES = ("name", "address", "account", "status", "enabled", "disabled", "owner", "expires",
         "remark", "other")
STATUS_ROLES = ("status", "enabled", "disabled")
# "": a header that says nothing. "other": no name of the row itself. "fact": the same, by
# its header alone, so that a full host name or an address in it is asked about.
SEARCHED = ("", "name", "address", "account", "other", "fact")
STATES = ("live", "off", "retired")

_HEADERS = {
    "name": "name hostname host fqdn dnsname server servername asset assetname device"
            " devicename system systemname computer computername machine machinename node"
            " nodename instance instancename vm vmname ciname alias aliases",
    "address": "ip ips ipaddress ipaddresses ipv4 ipv6 ipv4address ipv6address address"
               " primaryip primaryip4 primaryip6 privateip publicip managementip",
    "account": "user username userid login loginname account accountname principal"
               " principalname samaccountname userprincipalname email",
    "status": "status state lifecycle lifecyclestatus lifecyclestate lifecyclestage"
              " installstatus operationalstatus assetstatus accountstatus powerstate",
    "enabled": "enabled active isenabled isactive accountenabled",
    "disabled": "disabled inactive locked suspended isdisabled accountdisabled",
    "owner": "owner ownedby assetowner technicalowner businessowner responsible team"
             " supportgroup managedby",
    "expires": "expires expiry expiration expirydate expirationdate expireson validto"
               " validuntil notafter enddate",
    "remark": "note notes comment comments remark remarks history reason replaces"
              " replacedby formername previousname oldname migratedfrom",
    "fact": "site location city country region zone availabilityzone rack room building floor"
            " datacenter datacentre environment env os operatingsystem osname osversion version"
            " firmware model manufacturer vendor supplier serial serialnumber assettag"
            " inventorynumber uuid guid key type assettype devicetype category class department"
            " costcenter costcentre cpu cpus cores ram memory disk size port ports protocol mac"
            " macaddress architecture priority criticality created updated modified",
}
_STATUS_WORDS = {
    "live": "active, live, enabled, running, production, in use, in production, in service,"
            " operational, online, up, on, powered on, poweredon, maintenance, ok, ready,"
            " deployed, installed, valid, current, issued, decommissioning, retiring,"
            " to be retired, to be decommissioned, pending retirement,"
            " pending disposal, phasing out",
    "off": "disabled, inactive, suspended, stopped, paused, locked, offline, powered off,"
           " poweredoff, shut down, shutdown, shut off, off, parked, on hold, standby,"
           " dormant, blocked, not in use, non operational, not operational",
    "retired": "retired, decommissioned, decommed, disposed, disposed of, removed, deleted,"
               " terminated, ended, closed, destroyed, scrapped, withdrawn, revoked,"
               " expired",
}
# Beside one of the first headers, the others say where a thing runs, not what it is called.
_OWN_NAME = frozenset("name hostname servername assetname devicename systemname computername"
                      " machinename nodename instancename vmname ciname".split())
_WHERE = frozenset("host server system device node".split())
# {"status": {"value": "x"}} is the column status.
_WRAPPERS = ("value", "label", "display", "address")
_HEADER = "the header of the list"          # searched like everything else
_ERRORS = frozenset("error errors errorcode errormessage message".split())

# Fields beside a JSON list, by the letters and digits of their keys. These say that the
# list goes on, or that something came before it, if they hold anything at all,
_MORE = re.compile(
    r"(?:(?:odata)?(?:next|prev(?:ious)?)(?:page|results?|records?)?"
    r"(?:link|token|cursor|marker|key|offset|start|id|ur[il]|href|number)?"
    r"|has(?:next|more|prev(?:ious)?)[a-z]*|more|(?:is)?truncated|incompleteresults"
    r"|(?:end|scroll)?cursor|marker|scrollid|continue|(?:continuation|pagination)token"
    r"|lastevaluatedkey|offset|startat|skip(?:ped)?)\Z")
_HAS_NEXT = re.compile(r"has(?:next|more)[a-z]*\Z")
_CURSOR = re.compile(r"(?:end|scroll)?cursor\Z")
# these if they are true, by one word of the key, and these if they are false.
_PARTIAL = frozenset(("more", "partial", "truncated", "incomplete"))
_WHOLE = re.compile(r"(?:is)?(?:last|first)(?:page)?|(?:is)?complete|completed|done|finished"
                    r"|final|endofrecords|eof|ok|success")
# These count rows, or what was left out in front, and these count pages.
_TOTAL = re.compile(r"(?:total(?:size|counts?|items|results|records|elements|hits|rows)?"
                    r"|(?:records|results|items|rows|elements|entries|hits)(?:total|count|found"
                    r"|remaining)?|(?:record|result|item|row|element|entry|hit)?count"
                    r"|num(?:found|results|records|items|rows)|remainingitemcount)\Z")
_COUNTS = frozenset("total totals count counts found matched matches hits remaining".split())
_NO_COUNTS = frozenset("max maximum min minimum per limit page pages time ms seconds duration"
                       " elapsed bytes error errors warning warnings failed retry retries"
                       " timeout".split())
_PAGES = re.compile(r"(?:(?:total|num|numberof|last|current)?pages?(?:counts?|total|number|no|num"
                    r"|index)?|start|startindex|startrow|from)\Z")
_NUMBER = re.compile(r"(?:[~>]=?[ ]?)?([0-9]{1,3}(?:[,.' _][0-9]{3})+|[0-9]{1,18})(?:\.0+)?\+?\Z")
_OUT_OF = re.compile(r"(?:showing )?[0-9][0-9,.]*(?: ?(?:-|to) ?[0-9][0-9,.]*)? of ([0-9].*)\Z")
_DAY_AND_TIME = re.compile(r"([0-9-]{10})(?:[T ][0-9:.,]*(?: ?(?:Z|UTC|GMT|[+-][0-9:]{2,6}))?)?\Z")

Cell = Tuple[str, object, str]              # role, value, header
Source = Iterator[Tuple[int, List[Cell]]]   # the line of a row, and its cells


class Words:
    """What the headers and the status values of a table mean."""

    def __init__(self) -> None:
        self._roles = {h: role for role, hs in _HEADERS.items() for h in hs.split()}
        self._states = {w: state for state, ws in _STATUS_WORDS.items()
                        for w in ws.split(", ")}
        self._given: Dict[Tuple[str, str], str] = {}    # what the options added
        self._not_met: Dict[str, str] = {}      # headers from the options, not met so far

    def add_header(self, role: str, header: str) -> None:
        if not letters_of(header):
            raise InputError('"%s" is no header: it has no letter and no digit' % header)
        self._add("header", letters_of(header), header, role)
        self._roles[letters_of(header)] = role
        self._not_met[letters_of(header)] = header

    def add_status(self, state: str, word: str) -> None:
        self._add("status word", _spaced(word), word, state)
        self._states[_spaced(word)] = state

    def _add(self, what: str, key: str, text: str, meaning: str) -> None:
        if self._given.setdefault((what, key), meaning) != meaning:
            raise InputError('the %s "%s" is given two meanings, %s and %s'
                             % (what, text, self._given[what, key], meaning))

    def refuse_not_met(self) -> None:
        """A mistyped header would change nothing, and nobody would notice."""
        if self._not_met:
            raise InputError('--column: no table that was read has the header "%s"'
                             % next(iter(self._not_met.values())))

    def role(self, header: str) -> str:
        """The role of a column, or "" if its header says nothing."""
        self._not_met.pop(letters_of(header), None)
        fact = letters_of(header).endswith(("date", "time"))
        return self._roles.get(letters_of(header), "fact" if fact else "")

    def is_given(self, header: str) -> bool:
        """Did an option say what this column holds?"""
        return ("header", letters_of(header)) in self._given

    def roles(self, headers: Iterable[str]) -> List[str]:
        """The roles of all columns of a table. "Host" beside "Name" may be where it runs,
        so that nothing is known about it."""
        letters = [letters_of(header) for header in headers]
        roles = [self.role(header) for header in letters]
        if any(role == "name" and header in _OWN_NAME
               for role, header in zip(roles, letters)):
            roles = ["" if role == "name" and header in _WHERE
                     and not self.is_given(header) else role
                     for role, header in zip(roles, letters)]
        return roles

    def state(self, status: str) -> Optional[str]:
        return self._states.get(_spaced(status))


@lru_cache(maxsize=1000)
def letters_of(header: str) -> str:
    """IP Address, ip_address and ipAddress are the same header."""
    return "".join(c for c in header.lower() if c.isalnum())


def _spaced(status: str) -> str:
    """In-Use, in_use and " in use" are the same status."""
    low = status.lower()
    if low.isascii() != status.isascii():       # the Kelvin sign is no k
        low = status
    return " ".join(low.replace("_", " ").replace("-", " ").split())


class Row(NamedTuple):
    line: int                               # in a JSON file the position of the item
    cells: Tuple[Tuple[str, str, str], ...]     # (role or "", text, header)
    state: State
    why: str                                # what the state rests on, for messages
    unknown: Tuple[str, ...]                # status values that nobody explained
    unclear: Tuple[str, ...]                # those, and expiry dates that are none
    says_retired: bool
    says_live: bool

    def texts(self, *roles: str) -> List[str]:
        return [text for role, text, _ in self.cells if role in roles and text]


def read_table(path: str, kind: str, text: str, words: Words,
               today: Optional[str]) -> Reading:
    out = Reading(path, kind)
    start = text.lstrip()[:1]
    if start == "<":
        raise InputError("is a web page or XML, not a table")
    is_json = start in ("[", "{")
    source = _json_rows(out, text, words) if is_json else _csv_rows(out, text, words)
    out.rows = [_row(line, cells, is_json, words, today) for line, cells in source]
    if not out.rows:
        raise InputError("holds no row that this tool can read")
    if not any(role in SEARCHED for row in out.rows for role, _, _ in row.cells):
        raise InputError("has no column that could name a thing, only states, dates, owners"
                         " or remarks")
    if kind == "logins" and not any(role in ("name", "account")
                                    for row in out.rows for role, _, _ in row.cells):
        raise InputError("is neither authorized_keys nor passwd, and no table with a column"
                         " that names accounts; if it is one, name the column with --column"
                         " account=HEADER")
    noun = "an account that " if kind == "logins" else "a list row that "
    what = {State.LIVE: noun + ("is not disabled" if kind == "logins" else "is in use"),
            State.OFF: noun + "is switched off",
            State.TRACE: noun + "is marked as over"}
    for row in out.rows:
        # What is no status, flag or date after all is searched like any other cell.
        searched = " ".join([*row.texts(*SEARCHED), *row.unclear])
        own = ("name", "account") if kind == "logins" else ("name",)
        out.add(row.line, row.state, what[row.state], searched, " ".join(row.texts(*own)),
                searched, row.why)
        if row.says_retired and row.unknown and row.state is State.TRACE:
            out.gaps.append(Gap(row.line, 'a status that this tool does not know beside one'
                                          ' that says retired'))
        remark = " ".join(row.texts("remark", "owner"))
        if remark:
            out.add(row.line, State.TRACE, REMARK, remark)
    return out


def _refuse_messages(headers: Iterable[str], roles: List[str]) -> None:
    """The answer of a program that found no list: an error code, a message, no name."""
    if not {"name", "address", "account"} & set(roles):
        for header in headers:
            if letters_of(header) in _ERRORS:
                raise InputError('has a column "%s" and none that names a thing, so it looks'
                                 ' like an error message; if it is a list, name the column'
                                 ' with --column name=HEADER' % header[:40])


# -- CSV -----------------------------------------------------------------------

def _csv_rows(out: Reading, text: str, words: Words) -> Source:
    lines = text.split("\n")
    above = 0
    while lines[above].strip()[:1] in ("", "#"):    # "#TYPE ..." above the headers
        if lines[above].strip():
            out.add(above + 1, State.TRACE, COMMENT, lines[above])
        above += 1
        if above == len(lines):
            return
    delimiter = max(",;\t|", key=re.sub(r'"[^"]*"', "", lines[above]).count)
    reader = csv.reader(io.StringIO("\n".join(lines[above:])), delimiter=delimiter,
                        strict=True)
    roles: List[str] = []
    headers: List[str] = []
    first = above + 1                               # line of the row that comes next
    try:
        for cells in reader:
            last = above + reader.line_num
            if not any(cell.strip() for cell in cells):
                pass
            elif not roles:
                headers, roles = cells, words.roles(cells)
                _refuse_twins(cells, words)
                _refuse_messages(cells, roles)
                # Without headers, the first row stands there.
                out.add(first, State.LIVE, _HEADER, " ".join(cells))
            elif len(cells) != len(roles):
                out.unread_lines(lines, first, last,
                                 "a row whose cells do not match the headers")
            elif _holds_rows(cells, roles, delimiter, words):
                out.unread_lines(lines, first, last,
                                 "a quoted cell with other rows of the table in it")
            else:
                yield first, list(zip(roles, cells, headers))
            first = last + 1
    except csv.Error as e:
        raise InputError("is not a readable CSV table: %s in the row at line %d" % (e, first))


def _refuse_twins(headers: List[str], words: Words) -> None:
    known = [letters_of(header) for header in headers
             if words.role(header) not in ("", "other", "fact")]
    for header in known:
        if known.count(header) > 1:
            raise InputError('has two columns with the header "%s"' % header)


def _holds_rows(cells: List[str], roles: List[str], delimiter: str, words: Words) -> bool:
    """Did a stray quote put other rows of the table into a cell? A line in a cell is one
    if it has enough parts, with a status or a date where this table has them."""
    def is_row(line: str) -> bool:
        parts = line.split(delimiter)
        if len(parts) < len(roles):
            return False
        telling = [(role, part.strip()) for role, part in zip(roles, parts)
                   if role in STATUS_ROLES or role == "expires"]
        if not telling:
            return len(parts) == len(roles)
        return any(day_of(part) if role == "expires" else _status(role, part, False, words)
                   for role, part in telling)

    return len(roles) > 1 and any(is_row(line) for cell in cells if "\n" in cell
                                  for line in cell.split("\n"))


# -- JSON ----------------------------------------------------------------------

def _json_rows(out: Reading, text: str, words: Words) -> Source:
    value = strictjson.loads(text)
    outside: Dict[str, object] = {}
    if isinstance(value, dict):
        lists = [key for key, inner in value.items() if isinstance(inner, list)]
        if len(lists) != 1:
            raise InputError("must be a list of objects, or an object with exactly one list")
        outside = {key: inner for key, inner in value.items() if key != lists[0]}
        rows = value[lists[0]]
        if letters_of(lists[0]) in ("error", "errors"):
            raise InputError("holds error messages and no list of things")
        _refuse_a_page(outside, len(rows))
    else:
        rows = value
    out.add(1, State.LIVE, _HEADER, " ".join([*dict.fromkeys(_keys(value)),
                     *(_cell(leaf) for _, leaf, _ in _leaves("", outside, "", words, set()))]))
    for number, item in enumerate(rows, 1):
        if not isinstance(item, dict):
            raise InputError("must hold objects only, and item %d is none" % number)
        roles = words.roles(item)
        if number == 1:
            _refuse_messages(item, roles)
        yield number, [cell for role, (key, inner) in zip(roles, item.items())
                       for cell in _leaves(role, inner, key, words, set(roles))]


def _refuse_a_page(value: object, rows: int, name: str = "") -> None:
    """Does anything beside the list say that there is more of it than these rows, or that
    it is no list at all? `name` is the key that holds the value."""
    if not isinstance(value, dict):
        return
    ended = any(_HAS_NEXT.match(letters_of(key)) and _says_no(inner)
                for key, inner in value.items())
    for key, inner in value.items():
        if letters_of(key) in _WRAPPERS:              # "total": {"value": 1234}
            key = name or key
        if letters_of(key) in ("error", "errors") and inner and not _is_nothing(inner) or (
                letters_of(key) in ("status", "result") and _cell_or_nothing(inner).lower()
                in ("error", "fail", "failed", "failure")):
            raise InputError('is an error message, or a list that broke off: it says "%s"'
                             % key[:40])
        if isinstance(inner, list):
            _refuse_a_list(key, inner, rows)
            continue
        if isinstance(inner, dict):
            _refuse_a_page(inner, rows, key)        # "next": {"href": "..."}
            goes_on = _MORE.match(letters_of(key)) and not all(map(_is_nothing, inner.values()))
        else:
            goes_on = _goes_on(key, inner, rows)
        if goes_on and not (ended and _CURSOR.match(letters_of(key))):
            raise InputError('is one page of a longer list, or a part of it: beside its %d'
                             ' rows stands "%s"; save the whole list, or only the list if'
                             ' that means something else' % (rows, key[:40]))


def _refuse_a_list(key: str, items: List[object], rows: int) -> None:
    """A list further down. Links to other pages are none, unless one leads on."""
    items = [item for item in items if isinstance(item, dict)]
    if letters_of(key) not in ("link", "links"):
        if items:
            raise InputError('holds a second list of objects, "%s"; save each list in a file'
                             ' of its own' % key[:40])
        return
    for item in items:
        found = {letters_of(name): _cell_or_nothing(inner) for name, inner in item.items()}
        if (found.get("href") or found.get("url")) and letters_of(
                found.get("rel") or found.get("label") or "").startswith("next"):
            raise InputError("is one page of a longer list, or a part of it: beside its %d"
                             " rows stands a link to the next page; save the whole list"
                             % rows)


def _goes_on(key: str, value: object, rows: int) -> bool:
    """What a field with a single value says about the list beside it."""
    name = letters_of(key)
    words = {word.lower() for word in _KEY_WORDS.findall(key)}
    text = _cell(value).lower()
    number = _number(value)
    if _WHOLE.fullmatch(name) and text in ("false", "no"):
        return True
    if _is_nothing(value):
        return False
    out_of = _OUT_OF.match(text)
    if out_of:
        number = _number(out_of.group(1))
        return number > (1 if _PAGES.match(name) else rows)
    return bool(_MORE.match(name)          # an offset of 0 is nothing
                or words & _PARTIAL and (text in ("true", "yes") or number)
                or _TOTAL.match(name) and number > rows
                or words & _COUNTS and not words & _NO_COUNTS and number > rows
                or _PAGES.match(name) and 1 < number < 10 ** 9)     # else it is a time


_KEY_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_NOTHING = ("", "false", "no", "null", "none", "0")


def _cell_or_nothing(value: object) -> str:
    return "" if isinstance(value, (dict, list)) else _cell(value)


def _is_nothing(value: object) -> bool:
    return not isinstance(value, (dict, list)) and _cell(value).lower() in _NOTHING


def _says_no(value: object) -> bool:
    return _cell_or_nothing(value).lower() in ("false", "no")


def _number(value: object) -> int:
    """1234, 1234.0, "1,234" and "1234+" are the same number. 0 if it is none."""
    if isinstance(value, float):
        return int(value)
    m = _NUMBER.match(_cell(value))
    return int(re.sub("[^0-9]", "", m.group(1))) if m else 0


def _keys(value: object) -> Iterator[str]:
    if isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from _keys(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _keys(inner)


def _leaves(role: str, value: object, header: str, words: Words,
            own: Set[str]) -> Iterator[Cell]:
    """Every single value inside a value, with the key that an option can give a role to.
    `own` are the roles that the item has itself: in {"name": "a", "site": {"name": "b"}}
    only "a" is its name, and "b" belongs to the column "site"."""
    if isinstance(value, dict):
        for key, inner in value.items():
            known, letters = words.role(key), letters_of(key)
            if role and letters == "name" or letters in _WRAPPERS and (role or not known):
                yield from _leaves(role, inner, header or key, words, own)
            elif known and known in own and not words.is_given(key):
                beside = role or ("" if known in ("name", "address", "account") else "fact")
                yield from _leaves(beside, inner, header or key, words, own)
            else:
                yield from _leaves(known, inner, key, words, own)
    elif isinstance(value, list):
        for inner in value:
            yield from _leaves(role, inner, header, words, own)
    else:
        yield role, value, header


# -- the state of a row --------------------------------------------------------

def _cell(value: object) -> str:
    if value is None:
        return ""
    return str(value).lower() if isinstance(value, bool) else str(value).strip()


def _row(line: int, source: List[Cell], is_json: bool, words: Words,
         today: Optional[str]) -> Row:
    cells = tuple((role, _cell(value), header) for role, value, header in source)
    states: List[str] = []
    unknown: List[str] = []
    not_locked = False
    for role, value, _ in source:
        if role in STATUS_ROLES and _cell(value):
            state = _status(role, value, is_json, words)
            if state is None:
                unknown.append(_cell(value))
            elif role == "disabled" and state == "live":
                not_locked = True           # says little: a scrapped machine is not locked
            else:
                states.append(state)
    if not_locked and not states and not unknown:
        states = ["live"]
    expiry = [text for role, text, _ in cells if role == "expires" and text]
    if "live" not in states and ("retired" in states
                                 or (not unknown and _is_over(expiry, today))):
        state, why = State.TRACE, ""
    elif states and "live" not in states and not unknown:
        state, why = State.OFF, ""
    else:
        state, why = State.LIVE, _why_live(states, unknown, expiry, today)
    unclear = unknown + [text for text in expiry if not day_of(text)]
    return Row(line, cells, state, why, tuple(unknown), tuple(unclear), "retired" in states,
               "live" in states and not unknown)


def _status(role: str, value: object, is_json: bool, words: Words) -> Optional[str]:
    """live, off or retired; None for a value that nobody explained."""
    if role == "status":
        return words.state(value) if isinstance(value, str) else None
    flag = value.strip().lower() if isinstance(value, str) else value
    if flag is True or flag in ("true", "yes", "y") or (flag == "1" and not is_json):
        return "live" if role == "enabled" else "off"
    if flag is False or flag in ("false", "no", "n") or (flag == "0" and not is_json):
        return "off" if role == "enabled" else "live"
    return None


def day_of(text: str) -> str:
    """The day that a date begins with, or ""."""
    m = _DAY_AND_TIME.match(text)
    return m.group(1) if m and is_day(m.group(1)) else ""


def _is_over(expiry: List[str], today: Optional[str]) -> bool:
    return bool(expiry) and today is not None and all(
        day_of(text) and day_of(text) < today for text in expiry)


def _why_live(states: List[str], unknown: List[str], expiry: List[str],
              today: Optional[str]) -> str:
    if unknown:
        return "its status is not a word this tool knows"
    if "retired" in states:
        return "its status values contradict each other"
    if _is_over(expiry, today):
        return "its last day has passed, but its status says that it is in use"
    if expiry:
        days = [day_of(text) for text in expiry]
        if not all(days):
            return "its expiry date is not written YYYY-MM-DD"
        return "valid until %s%s" % (max(days), "" if today else
                                     ", and there is no --today to compare it with")
    return "" if states else "the list has no status for it"
