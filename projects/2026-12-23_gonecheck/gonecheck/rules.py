"""The twelve rules, and the evidence that they are decided from."""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from itertools import accumulate
from typing import Dict, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple

from .names import (Groups, Hit, Index, covers, is_label, make_target, net_text, parse_name,
                    reverse_address, spellings)
from .note import Note
from .types import (COMMENT, KINDS, REMARK, Answer, Entry, Finding, Gap, InputError, Options,
                    Reading, Severity, State, Target)
from .zone import ROOT, SIGNING, base_name


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    title: str
    says: Optional[Answer]      # what a finding means for the answer; None: nothing
    hint: str
    citation: str


ALL_RULES: Tuple[Rule, ...] = (
    Rule("GONE-001", Severity.HIGH, "its own DNS record is still published",
         Answer.STILL_LIVE,
         "Delete the record. A name that outlives its system can be answered by whoever"
         " gets the address or the hosting next.",
         "NIST SP 800-81r3 Appendix B (glossary entry DNS hygiene) and section 3.6.2;"
         " OWASP WSTG v4.2 WSTG-CONF-10"),
    Rule("GONE-002", Severity.HIGH, "another DNS record still leads to it",
         Answer.STILL_LIVE,
         "Point the record at its successor or delete it. Start at the end of the chain"
         " that is printed.",
         "NIST SP 800-81r3 section 3.6.1; OWASP WSTG v4.2 WSTG-CONF-10; CWE-672"),
    Rule("GONE-003", Severity.HIGH, "a job or unit for it is still switched on",
         Answer.STILL_LIVE,
         "Remove the job, or change it to the successor if the work is still needed.",
         "NIST SP 800-53 Rev. 5 CM-7(1); CIS Controls v8 4.8"),
    Rule("GONE-004", Severity.HIGH, "a login for it is still there",
         Answer.STILL_LIVE,
         "Remove the key or disable the account. A private key made on the retired machine"
         " may still be on its disk.",
         "NIST SP 800-53 Rev. 5 AC-2(3); NISTIR 7966 section 5.2; CIS Controls v8 6.2"),
    Rule("GONE-005", Severity.MEDIUM, "a configuration line or list row still uses it",
         Answer.STILL_LIVE,
         "Look at the line: if it sends traffic or data there, it is as urgent as a HIGH"
         " finding. Then remove it, or correct the list. If the column of a list only"
         " describes things, use --column remark=HEADER.",
         "CWE-672; NIST SP 800-53 Rev. 5 CM-8(1)"),
    Rule("GONE-006", Severity.MEDIUM, "it is switched off, not removed",
         Answer.SWITCHED_OFF,
         "Remove it. If it stays on purpose, for example a disabled account kept for the"
         " audit trail, list it under kept in the --note file, with an owner.",
         "CWE-459"),
    Rule("GONE-007", Severity.MEDIUM, "the shutdown work itself is not finished",
         Answer.STILL_LIVE,
         "Finish the shutdown work and remove what it needed.",
         "CWE-459"),
    Rule("GONE-008", Severity.MEDIUM, "something was kept without an owner or a valid date",
         Answer.STILL_LIVE,
         "Name the team or role that owns it now, and correct or extend the date. If only"
         " the day to compare with is missing, give --today YYYY-MM-DD.",
         "NIST SP 800-53 Rev. 5 CM-8(4); CIS Controls v8 1.1"),
    Rule("GONE-009", Severity.MEDIUM, "no file shows that it was ever there",
         Answer.CANNOT_TELL,
         "Give the zone file that would hold the name, or an older copy with --before."
         " Also check the spelling. A zone file without an SOA record or $ORIGIN line does"
         " not say which zone it holds; write --dns ZONE=FILE. Leave out a name in a zone"
         " that is not yours.",
         "NIST SP 800-53A Rev. 5 section 3.3"),
    Rule("GONE-010", Severity.MEDIUM, "a part of a file was not understood",
         Answer.CANNOT_TELL,
         "Look at the lines yourself, or save the file in a supported form. A name that is"
         " in use again is searched for if you give it with --retired.",
         "NIST SP 800-53A Rev. 5 section 3.3"),
    Rule("GONE-011", Severity.MEDIUM,
         "its short name, a longer one, or something that was once its own appears, and"
         " nobody said whose it is",
         Answer.CANNOT_TELL,
         "If it is the same thing, add it to --retired. If not, list it under not_part_of_it"
         " in the --note file.",
         "NIST SP 800-53A Rev. 5 section 3.3"),
    Rule("GONE-012", Severity.INFO, "its name or address lives on under something else",
         None,
         "Nothing to do if this is intended. What an old system left under a name that is"
         " in use again cannot be told apart from the new one.",
         "NIST SP 800-53 Rev. 5 IA-4; RFC 4592 section 3.3.1"),
)
RULES: Dict[str, Rule] = {rule.id: rule for rule in ALL_RULES}
# The rules that report what is live, for each kind of file.
LIVE_RULES: Dict[str, Tuple[str, ...]] = {
    "dns": ("GONE-001", "GONE-002"), "jobs": ("GONE-003",), "logins": ("GONE-004",),
    "config": ("GONE-005",), "list": ("GONE-005",)}


# -- the evidence --------------------------------------------------------------

class Mention(NamedTuple):
    """An entry that names a retired thing."""

    entry: Entry
    target: int                 # position of the thing, or the number of a group
    name: str                   # the name that was found
    own: bool = False           # DNS only: it stands in the owner name
    at: str = ""                # DNS only: the name or address in the data that holds it


class _Part(NamedTuple):
    """A part of an entry that is searched on its own."""

    what: object                # a text or a network
    own: bool = False
    at: str = ""

    def find(self, index: Index) -> List[Hit]:
        if not isinstance(self.what, str):
            return index.find_net(self.what)
        return index.find(self.what, whole=self.own or bool(self.at))


def _parts(entry: Entry) -> List[_Part]:
    if not entry.rtype:
        return [_Part(text) for text in spellings(entry.text)] if entry.text else []
    reverse = reverse_address(entry.owner)
    return [_Part(entry.owner, own=True),
            *([] if reverse is None else [_Part(reverse, own=True)]),
            *(_Part(name, at=name) for name in entry.data_names),
            *(_Part(net, at=net_text(net)) for net in entry.data_nets),
            *([_Part(entry.text)] if entry.text else [])]


_LEADS_TO = ("A", "AAAA", "CNAME", "ALIAS", "ANAME")
_FORWARD = _LEADS_TO + ("DNAME",)
Places = Dict[str, None]        # "zone.txt:13", each once and in the order of reading


def _place(entry: Entry) -> str:
    return "%s:%d" % (entry.path, entry.line)


def _index_of(names: Iterable[str]) -> Index:
    """An index of single names. An empty name keeps its position and is never found."""
    return Index([make_target([name], "") if name else Target("") for name in names])


class _Spans:
    """The places of some hits in a text. Looks up in one step whether one of them holds
    another place, so that a long line with many names takes no longer than many lines.
    `sign` -1 turns the line around: then a place is held if it has one of the hits inside."""

    def __init__(self, hits: List[Hit], sign: int = 1) -> None:
        spans = sorted((sign * hit.start, sign * hit.end) for hit in hits)
        self._sign, self._starts = sign, [start for start, _ in spans]
        self._ends = list(accumulate((end for _, end in spans), max))

    def hold(self, start: int, end: int) -> bool:
        i = bisect_right(self._starts, self._sign * start)
        return i > 0 and self._ends[i - 1] >= self._sign * end

    def split(self, hits: List[Hit]) -> Tuple[List[Hit], List[Hit]]:
        """Those that are held, and the others."""
        held = [self.hold(hit.start, hit.end) for hit in hits]
        return ([hit for hit, yes in zip(hits, held) if yes],
                [hit for hit, yes in zip(hits, held) if not yes])

    def outside(self, hits: List[Hit]) -> List[Hit]:
        return self.split(hits)[1]


class Evidence:
    """Every entry of every file, sorted by what it says about the retired things."""

    def __init__(self, targets: List[Target], now: List[Reading], before: List[Reading],
                 note: Note, kinds: Set[str], broken: Set[str]) -> None:
        _refuse_blankets(note, targets)
        self.targets, self.now, self.note = targets, now, note
        self.kinds = kinds                          # of the current files, no inventory
        self.groups = Groups(len(targets))
        self.seen: Set[str] = set()
        self.accounts: Set[str] = set()             # names that were seen as an account
        self.no_account: Set[str] = set()           # names that were seen in another way
        self.work_seen: Set[int] = set()
        self.records: List[Entry] = []              # live DNS records
        self.live: List[Mention] = []
        self.off: List[Mention] = []
        self.work: List[Tuple[Entry, str]] = []     # with the item of the shutdown work
        # (thing or group, name that nobody listed): the entries that hold it
        self.unlisted: Dict[Tuple[int, str], Dict[str, Entry]] = {}
        self.former: Dict[Tuple[int, str], str] = {}    # such an address: what is known
        self._settled: Dict[int, Set[int]] = {}     # entry: the things it is reported for
        self.recalled: Dict[str, Dict[int, str]] = {}   # kind: thing, place in an old copy
        self.comments: Places = {}                  # comments and remarks that name one
        self.kept_at: List[Places] = [{} for _ in note.kept]
        self.left_out_at: List[Places] = [{} for _ in note.not_part_of_it]
        self.index = Index(targets, self.groups)
        self._work_index = _index_of(note.shutdown_work)
        self._look_alikes = _index_of(note.not_part_of_it)
        self._kept = {kind: _index_of(kept.name if kind in kept.where else ""
                                      for kept in note.kept) for kind in KINDS}
        self._zones = {zone for reading in now for zone in reading.zones}
        self._cuts = {cut for reading in now for cut in reading.cuts}
        gone: Set[Tuple[str, str]] = set()
        for entry in (entry for reading in before for entry in reading.entries):
            if self._recall(entry) and (not entry.owner or self.holds(entry.owner)):
                gone.add((entry.kind, entry.key))
        for entry in (entry for reading in now for entry in reading.entries):
            if self._judge(entry):
                gone.discard((entry.kind, entry.key))
        self._given = Counter(base_name(reading.path) for reading in now
                              if reading.kind == "dns")
        # A file with something missing cannot show that an entry is no longer there.
        whole = kinds - broken - {reading.kind for reading in now if self.open_gaps(reading)}
        self.gone_since_before = sum(kind in whole for kind, _ in gone)
        self._ask_former_addresses([*before, *now])

    def holds(self, name: str) -> bool:
        """Does a zone that was given hold this name?"""
        labels = name.split(".")
        for i in range(len(labels)):
            above = ".".join(labels[i:])
            if above in self._zones:
                return True
            if i and above in self._cuts:
                return False                        # a zone of its own, and not given
        return ROOT in self._zones

    def open_gaps(self, reading: Reading) -> List[Gap]:
        """What is missing in a file, without the included files that were given as well."""
        return [gap for gap in reading.gaps
                if not self._given[gap.wants] - (gap.wants == base_name(reading.path))]

    def lacks_zone(self, name: str) -> bool:
        """Does a zone have to be given before anything can be said about this DNS name?
        Not if it is an account such as svc.crm, and nothing ever used it as a host."""
        return not self.holds(name) and not (
            name.count(".") == 1 and name in self.accounts and name not in self.no_account)

    def _find(self, part: _Part) -> Tuple[List[Hit], List[Hit]]:
        """The names of retired things in a part of an entry, and the look-alikes that are
        not part of it. What stands inside a look-alike is no name and proves nothing."""
        hits = part.find(self.index)
        others = part.find(self._look_alikes) if hits else []
        if not others:
            return hits, []
        return _Spans(others).outside(hits), _Spans(hits, -1).split(others)[0]

    def _notice(self, entry: Entry, found: List[List[Hit]]) -> Set[int]:
        """The things that an entry names. Being named at all proves an earlier life."""
        hits = [hit for some in found for hit in some]
        names = {hit.name for hit in hits}
        self.seen.update(names)
        accounts = set(entry.subject.lower().split()) if entry.what.startswith(
            "an account") else set()
        self.accounts.update(names & accounts)
        self.no_account.update(names - accounts)
        return {hit.target for hit in hits}

    def _notice_work(self, parts: List[_Part], found: List[List[Hit]]) -> List[int]:
        """The items of the shutdown work that an entry names. "crm" in "old-crm" is not
        one if "old-crm" is a retired name."""
        items = []
        for part, hits in zip(parts, found):
            work = part.find(self._work_index)
            spans = _Spans(hits) if work else None
            items += [w.target for w in work if not (spans.hold(w.start - 1, w.end)
                                                     or spans.hold(w.start, w.end + 1))]
        self.work_seen.update(items)
        return items

    def _recall(self, entry: Entry) -> bool:
        """Read an entry of an older copy. Did it act, or could it, for a retired thing?"""
        if entry.rtype in SIGNING:
            return False
        parts = _parts(entry)
        found = [self._find(part)[0] for part in parts]
        self._notice_work(parts, found)
        named = self._notice(entry, found)
        if entry.state is State.TRACE:
            return False
        for target in named:
            self.recalled.setdefault(entry.kind, {}).setdefault(target, _place(entry))
        return bool(named) and bool(entry.key)

    def _judge(self, entry: Entry) -> bool:
        """Sort a current entry. Does it act, or can it, for a retired thing?"""
        if entry.rtype in SIGNING:
            return False
        parts = _parts(entry)
        both = [self._find(part) for part in parts]
        found = [hits for hits, _ in both]
        named = self._notice(entry, found)
        items = self._notice_work(parts, found)
        if entry.state is State.TRACE:
            if named and entry.what in (COMMENT, REMARK):
                self.comments[_place(entry)] = None
            return False
        for _, look_alikes in both:
            self._remember(self.left_out_at, look_alikes, entry)
        live = entry.state is State.LIVE
        if entry.rtype and live:
            self.records.append(entry)
        if items and (live or not named):
            self.work.append((entry, self.note.shutdown_work[items[0]]))
            self._settled[id(entry)] = named
        elif not self._is_kept(entry):
            mentions = self._one_each(entry, self._not_kept(entry, parts, found))
            (self.live if live else self.off).extend(mentions)
            if not any(m.own for m in mentions):    # the record of a retired thing goes
                self._settled[id(entry)] = {m.target for m in mentions}
            # The names in a zone are complete, so a short one says nothing.
            for text in spellings(entry.text):
                self._ask(entry, _Part(text), [
                    hit for hit in self.index.questions(text, entry.kind != "dns")
                    if not self.is_told(hit.target, named)])
        return bool(named)

    def _is_kept(self, entry: Entry) -> bool:
        """Does the entry's own name hold a kept name, and no retired one beside it? The
        parts of a DNS record are judged one by one instead."""
        if entry.rtype or not entry.subject:
            return False
        kept = self._kept[entry.kind].find(entry.subject)
        if not kept or _Spans(kept).outside(self._find(_Part(entry.subject))[0]
                                            + self.index.questions(entry.subject, False)):
            return False
        self._remember(self.kept_at, kept, entry)
        return True

    def _not_kept(self, entry: Entry, parts: List[_Part],
                  found: List[List[Hit]]) -> List[Mention]:
        left = []
        for part, hits in zip(parts, found):
            kept = part.find(self._kept[entry.kind])
            self._remember(self.kept_at, kept, entry)
            left += [Mention(entry, hit.target, hit.name, part.own, part.at)
                     for hit in (_Spans(kept).outside(hits) if kept else hits)]
        return left

    def _one_each(self, entry: Entry, mentions: List[Mention]) -> List[Mention]:
        """One mention for each retired thing: by the owner of a record first, then by a
        name in the entry's own name, then by the longest name. What several things have
        in common adds nothing to an entry that names one of them alone."""
        if len(mentions) < 2:
            return mentions
        subject = {hit.name for hit in self.index.find(entry.subject)}
        best: Dict[int, Mention] = {}
        for m in sorted(mentions, key=lambda m: (not m.own, m.name not in subject,
                                                 -len(m.name), m.name)):
            best.setdefault(m.target, m)
        return [m for m in best.values()
                if not any(self.groups.holds(m.target, other) for other in best
                           if other != m.target)]

    def is_told(self, what: int, told: Set[int]) -> bool:
        """Is this thing among these, or in a group among them? Is one of this group?"""
        return what in told or any(self.groups.holds(what, other)
                                   or self.groups.holds(other, what) for other in told)

    def _ask(self, entry: Entry, part: _Part, hits: List[Hit]) -> None:
        """Remember an unlisted name, unless the note says something about the place."""
        if not hits:
            return
        others = part.find(self._look_alikes)
        self._remember(self.left_out_at, _Spans(hits, -1).split(others)[0], entry)
        aside = _Spans(part.find(self._kept[entry.kind]) + others)
        for hit in aside.outside(hits):
            self.unlisted.setdefault((hit.target, hit.name), {}).setdefault(
                _place(entry), entry)

    def _ask_former_addresses(self, readings: List[Reading]) -> None:
        """Zones, old and new, tell the address of a retired name and where its alias led.
        If nobody listed that and it still stands somewhere, it may be a leftover. Whether
        another name had the same address does not matter: that name may be the leftover."""
        others: Dict[object, Dict[str, None]] = {}  # address: names that had it as well
        for entry in (entry for reading in readings for entry in reading.entries):
            if entry.state is State.LIVE and entry.rtype in _LEADS_TO:
                owners = self._own_things(entry.owner)
                for value in map(net_text, entry.data_nets) if entry.data_nets \
                        else entry.data_names:
                    if not owners:
                        others.setdefault(value, {})[entry.owner] = None
                    for target in owners:
                        self.former.setdefault((target, value), "once %s (%s)" % (
                            "its address" if entry.data_nets else "the target of its alias",
                            _place(entry)))
        lost: List[List[str]] = [[] for _ in self.targets]
        for (target, value), said in list(self.former.items()):
            try:                                    # nobody could list what is no name
                known = "." not in value and ":" not in value or any(
                    self.groups.holds(hit.target, target)
                    for hit in _Part(parse_name(value)[1], at=value).find(self.index))
            except ValueError:
                known = True
            if known or value in self.targets[target].not_searched:
                del self.former[target, value]
                continue
            lost[target].append(value)
            if value in others:
                self.former[target, value] = "%s and also that of %s" % (
                    said, _some(list(others[value]), ", "))
        if not self.former:
            return
        index = Index([make_target(some, "") for some in lost], self.groups)
        for entry in (entry for reading in self.now for entry in reading.entries):
            settled = self._settled.get(id(entry))
            if settled is None:                     # history, kept as a whole, or it goes
                continue
            for part in _parts(entry):
                self._ask(entry, part, [
                    hit for hit in part.find(index)
                    if not self.is_told(hit.target, settled)])

    def _own_things(self, owner: str) -> Set[int]:
        """The retired things that a DNS name belongs to, if it was not kept."""
        part = _Part(owner, own=True)
        hits = [hit for hit in self._find(part)[0] if is_label(hit.name, owner)]
        kept = part.find(self._kept["dns"]) if hits else []
        return {thing for hit in (_Spans(kept).outside(hits) if kept else hits)
                for thing in self.groups.members[hit.target]}

    def label(self, group: int) -> str:
        """The first of the things, and how many more there are."""
        things = self.groups.members[group]
        return self.targets[things[0]].label + (
            " and %d more" % (len(things) - 1) if len(things) > 1 else "")

    def _remember(self, places: List[Places], names: List[Hit], entry: Entry) -> None:
        for name in names:
            places[name.target][_place(entry)] = None


def _refuse_blankets(note: Note, targets: List[Target]) -> None:
    """A name in the note that covers a retired name as a whole would hide everything."""
    asides = [(kept.name, "kept", kept.where) for kept in note.kept]
    asides += [(name, "shutdown_work", KINDS) for name in note.shutdown_work]
    asides += [(name, "not_part_of_it", KINDS) for name in note.not_part_of_it]
    values = [parse_name(name)[1] for name, _, _ in asides]
    index = _index_of(name for name, _, _ in asides)
    for target in targets:
        for retired in target.dns + target.words + target.nets:
            hidden: Set[str] = set()
            for i in sorted({hit.target for hit in _Part(retired).find(index)}):
                name, key, where = asides[i]
                if covers(values[i], retired):
                    hidden.update(where)
                if hidden == set(KINDS):
                    raise InputError(
                        '%s lists "%s" under "%s"; that covers a name of %s as a whole, so'
                        " that no file could show it" % (note.path, name, key, target.label))


# -- the rules -----------------------------------------------------------------

def run_rules(ev: Evidence, options: Options) -> List[Finding]:
    found = [*_own_records(ev), *_leading_records(ev), *_in_use(ev), *_switched_off(ev),
             *_shutdown_work(ev), *_kept(ev, options.today), *_not_understood(ev),
             *_unlisted(ev), *_wildcards(ev)]
    if ev.now:                                  # else GONE-000 says what went wrong
        found += [*_never_seen(ev), *_no_zone(ev), *_no_current_file(ev)]
    return [f for f in found if f.rule_id not in options.disabled]


def finding(rule_id: str, message: str, target: str = "", path: str = "", line: int = 0,
            about: Optional[Tuple[int, ...]] = None) -> Finding:
    rule = RULES[rule_id]
    return Finding(rule_id, rule.severity, message, target, path, line, rule.hint,
                   rule.citation, about)


def _at(ev: Evidence, rule_id: str, message: str, entry: Entry, target: int) -> Finding:
    return finding(rule_id, message, ev.label(target), entry.path, entry.line,
                   ev.groups.members[target])


def _own_records(ev: Evidence) -> Iterator[Finding]:
    for m in ev.live:
        if m.own:
            what = "its DNS record"
            if not is_label(m.name, m.entry.owner):
                what = "a DNS record whose name contains %s" % m.name
            if reverse_address(m.entry.owner) is not None:
                what = "the reverse DNS record of its address"
            yield _at(ev, "GONE-001", "%s is still published: %s" % (what, m.entry.what),
                      m.entry, m.target)


_LONGEST_PATH = 8


def _leading_records(ev: Evidence) -> Iterator[Finding]:
    """Records that name a retired thing in their data, the records that lead to those,
    and so on. Each record is visited once, so that a loop ends."""
    working = {id(entry) for entry, _ in ev.work}
    leading: Dict[str, List[Entry]] = {}
    for entry in ev.records:
        if id(entry) not in working:
            for name in entry.data_names:
                leading.setdefault(name, []).append(entry)
    done: Dict[int, Set[int]] = {}                  # entry: the things it is told for
    for m in ev.live:
        done.setdefault(id(m.entry), set()).add(m.target)
    queue = []
    for m in ev.live:
        if m.entry.kind != "dns" or m.own:
            continue
        if m.at:
            queue.append((m.target, m.entry, (m.entry.owner, m.at), "it" if is_label(
                m.name, m.at) else "a name that contains %s" % m.name))
        elif m.entry.rtype:
            yield _at(ev, "GONE-002", "the %s record of %s still names %s"
                      % (m.entry.rtype, m.entry.owner, m.name), m.entry, m.target)
        else:                                       # a line without a record
            yield _at(ev, "GONE-002", _names(m.entry, m.name), m.entry, m.target)
    for target, entry, path, it in queue:           # grows while it is read
        yield _at(ev, "GONE-002", "the %s record of %s still leads to %s: %s"
                  % (entry.rtype, entry.owner, it, " -> ".join(path)), entry, target)
        if entry.rtype in _FORWARD:
            for other in leading.get(entry.owner, ()):
                told = done.setdefault(id(other), set())
                if not ev.is_told(target, told):
                    told.add(target)
                    queue.append((target, other, _shortened((other.owner,) + path), it))


def _shortened(path: Tuple[str, ...]) -> Tuple[str, ...]:
    return path if len(path) <= _LONGEST_PATH else path[:3] + ("...",) + path[-4:]


_IN_USE = {"jobs": "GONE-003", "logins": "GONE-004", "config": "GONE-005",
           "list": "GONE-005"}


def _in_use(ev: Evidence) -> Iterator[Finding]:
    for m in ev.live:
        if m.entry.kind in _IN_USE:
            yield _at(ev, _IN_USE[m.entry.kind], _names(m.entry, m.name), m.entry, m.target)


def _names(entry: Entry, name: str) -> str:
    return "%s names %s%s" % (entry.what, name, " (%s)" % entry.why if entry.why else "")


def _switched_off(ev: Evidence) -> Iterator[Finding]:
    for m in ev.off:
        said = _off_record(m.entry) if m.entry.rtype else _names(m.entry, m.name)
        yield _at(ev, "GONE-006", said, m.entry, m.target)


def _off_record(entry: Entry) -> str:
    return "a DNS record that is commented out: " + entry.what


def _shutdown_work(ev: Evidence) -> Iterator[Finding]:
    # Nobody said which of several things it belongs to, so it counts for all of them.
    label = ev.targets[0].label if len(ev.targets) == 1 else ""
    for entry, item in ev.work:
        if entry.state is State.LIVE:
            what = "the DNS record " + entry.what if entry.rtype else entry.what
            yield finding("GONE-007", "the shutdown work is not finished: %s belongs to %s"
                          % (what, item), label, entry.path, entry.line)
        else:
            said = _off_record(entry) if entry.rtype else _names(entry, item)
            yield finding("GONE-006", said + ", which is shutdown work", label, entry.path,
                          entry.line)
    unseen = [item for i, item in enumerate(ev.note.shutdown_work) if i not in ev.work_seen]
    if unseen:
        yield finding("GONE-009", "no file, old or new, shows that the shutdown work %s ever"
                      " existed; a mistyped name looks the same" % _some(unseen, " or "),
                      label, ev.note.path)


def _some(names: List[str], word: str) -> str:
    more = [] if len(names) <= 5 else ["%d more" % (len(names) - 5)]
    return word.join(names[:5] + more)


def _kept(ev: Evidence, today: Optional[str]) -> Iterator[Finding]:
    everything = tuple(range(len(ev.targets)))
    for kept in ev.note.kept:
        about = tuple(sorted({thing for hit in ev.index.find(kept.name)
                              for thing in ev.groups.members[hit.target]}))
        about = about or everything                 # nobody said whose it is
        wrong = []
        if not kept.owner:
            wrong.append("is kept, and the note names no owner for it")
        if kept.until and today is None:
            wrong.append("is kept until %s, and there is no --today to compare it with"
                         % kept.until)
        elif kept.until and kept.until < today:
            wrong.append("was to be kept until %s, and that day has passed" % kept.until)
        for said in wrong:
            yield finding("GONE-008", "%s %s" % (kept.name, said),
                          ev.targets[about[0]].label if len(about) == 1 else "",
                          ev.note.path, about=about)


def _never_seen(ev: Evidence) -> Iterator[Finding]:
    for i, target in enumerate(ev.targets):
        names = [name for name in target.dns if not ev.lacks_zone(name)] \
            + list(target.words) + [net_text(net) for net in target.nets]
        unseen = [name for name in names if name not in ev.seen]
        if unseen:
            yield finding("GONE-009", "no file, old or new, shows that %s ever existed; a"
                          " mistyped name looks the same" % _some(unseen, " or "),
                          target.label, about=(i,))


def _no_zone(ev: Evidence) -> Iterator[Finding]:
    """One finding for each parent domain, not one for each name."""
    missing: Dict[str, List[Tuple[int, str]]] = {}
    for i, target in enumerate(ev.targets):
        for name in target.dns:
            if ev.lacks_zone(name):
                missing.setdefault(name.partition(".")[2], []).append((i, name))
    for lost in missing.values():
        about = tuple(sorted({i for i, _ in lost}))
        yield finding("GONE-009", "no zone file that holds %s was given, so %s DNS records"
                      " were not looked at" % (_some([name for _, name in lost], ", "),
                                               "its" if len(lost) == 1 else "their"),
                      ev.targets[about[0]].label if len(about) == 1 else "", about=about)


def _no_current_file(ev: Evidence) -> Iterator[Finding]:
    """An older copy shows a thing, and no newer file of that kind can say what became of
    it. Names whose zone is missing are reported already."""
    for kind in KINDS:
        things = {} if kind in ev.kinds else {
            i: place for group, place in ev.recalled.get(kind, {}).items()
            for i in ev.groups.members[group]
            if kind != "dns" or not any(map(ev.lacks_zone, ev.targets[i].dns))}
        if things:
            about = tuple(sorted(things))
            yield finding("GONE-009", "an older %s copy shows %s (%s), and no current --%s file"
                          " was read, so nobody knows what became of it"
                          % (kind, _some([ev.targets[i].label for i in about], ", "),
                             things[about[0]], kind),
                          ev.targets[about[0]].label if len(about) == 1 else "", about=about)


def _not_understood(ev: Evidence) -> Iterator[Finding]:
    """One finding for each file and reason."""
    for reading in ev.now:
        lines: Dict[str, List[int]] = {}
        for gap in ev.open_gaps(reading):
            lines.setdefault(gap.why, []).append(gap.line)
        for why, at in lines.items():
            said = "1 line was not understood"
            if len(at) > 1:
                said = "%d lines were not understood, the first is line %d" % (len(at), at[0])
            yield finding("GONE-010", "%s: %s" % (said, why), "", reading.path, at[0])


def _unlisted(ev: Evidence) -> Iterator[Finding]:
    for (target, name), entries in sorted(ev.unlisted.items()):
        what, said = "the short name " + name, " and is not listed as one of its names"
        former = ev.former.get((ev.groups.members[target][0], name))
        if former:
            what = "%s, %s," % (name, former)
        elif "." in name or ":" in name:
            what = name
            said = ", and nobody said whether that is the same thing"
        places = list(entries)
        yield _at(ev, "GONE-011", "%s appears %sin %d place%s (%s%s)%s"
                  % (what, "" if what != name else "inside a longer name ", len(places),
                     "" if len(places) == 1 else "s", ", ".join(places[:3]),
                     ", and more" if places[3:] else "", said), entries[places[0]], target)


def _wildcards(ev: Evidence) -> Iterator[Finding]:
    """RFC 4592: a wildcard answers for a name that does not exist if it stands directly
    below the closest name above it that does exist."""
    owners = {entry.owner: entry for entry in ev.records}
    exists = {ROOT}
    for owner in owners:
        while owner and owner not in exists:        # a name makes all names above it exist
            exists.add(owner)
            owner = owner.partition(".")[2]
    for i, target in enumerate(ev.targets):
        for name in target.dns:
            if name in exists or not ev.holds(name):
                continue
            above = name
            while above not in exists:
                above = above.partition(".")[2] or ROOT
            wildcard = owners.get("*." + above)
            if wildcard is not None:
                yield _at(ev, "GONE-012", "%s has no record of its own any more, but the"
                          " wildcard %s still answers for it" % (name, wildcard.owner),
                          wildcard, i)
