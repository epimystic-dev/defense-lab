"""The optional closing note: what was kept and by whom, the shutdown work, look-alikes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Tuple

from . import strictjson
from .names import make_target, parse_name
from .types import KINDS, InputError, Target, is_day

_PLACEHOLDERS = frozenset(("", "na", "none", "nobody", "null", "tbd", "tba", "todo",
                           "unknown", "x"))


@dataclass(frozen=True)
class Kept:
    name: str
    where: Tuple[str, ...] = KINDS      # the kinds of files that it is kept in
    owner: str = ""                     # empty: nobody, or only a placeholder
    until: str = ""
    why: str = ""


@dataclass(frozen=True)
class Note:
    path: str = ""
    retired: Tuple[Target, ...] = ()
    kept: Tuple[Kept, ...] = ()
    shutdown_work: Tuple[str, ...] = ()
    not_part_of_it: Tuple[str, ...] = ()


def is_placeholder(text: str) -> bool:
    """"-", "n/a", "TBD" and the like: the field was filled in, but nothing is said."""
    return "".join(c for c in text.lower() if c.isalnum()) in _PLACEHOLDERS


def parse_note(path: str, text: str) -> Note:
    note = _object(strictjson.loads(text), "the note",
                   ("retired", "kept", "shutdown_work", "not_part_of_it"))
    return Note(
        path,
        tuple(make_target(_name_list(names), path) for names in _list(note, "retired")),
        tuple(_kept(item) for item in _list(note, "kept")),
        tuple(_name(name) for name in _list(note, "shutdown_work")),
        tuple(_name(name) for name in _list(note, "not_part_of_it")))


def _object(value: Any, what: str, keys: Tuple[str, ...]) -> dict:
    if not isinstance(value, dict):
        raise InputError("needs an object for %s" % what)
    for key in value:
        if key not in keys:
            raise InputError('has the unknown key "%s" in %s; the keys are %s'
                             % (key[:40], what, ", ".join(keys)))
    return value


def _list(note: dict, key: str) -> List[Any]:
    value = note.get(key, [])
    if not isinstance(value, list):
        raise InputError('needs a list for "%s"' % key)
    return value


def _name_list(value: Any) -> List[str]:
    names = [value] if isinstance(value, str) else value
    if not isinstance(names, list) or not names or not all(
            isinstance(name, str) for name in names):
        raise InputError('needs names, or lists of names, in "retired"')
    return names


def _name(value: Any) -> str:
    if not isinstance(value, str):
        raise InputError("needs a text for every name")
    try:
        parse_name(value)
    except ValueError as e:
        raise InputError('holds "%s": %s' % (value.strip()[:80], e))
    return value.strip()


def _kept(value: Any) -> Kept:
    item = _object(value, "a kept entry", ("name", "in", "owner", "until", "why"))
    if "name" not in item:
        raise InputError("has a kept entry without a name")
    name = _name(item["name"])
    where = item.get("in", list(KINDS))
    if not isinstance(where, list) or not where or not all(
            isinstance(kind, str) and kind in KINDS for kind in where):
        raise InputError('needs a list for "in" of %s, with one or more of %s'
                         % (name, ", ".join(KINDS)))
    for key in ("owner", "until", "why"):
        if not isinstance(item.get(key, ""), str):
            raise InputError('needs a text for "%s" of %s' % (key, name))
    if "until" in item and not is_day(item["until"].strip()):
        raise InputError('needs a day written YYYY-MM-DD for "until" of %s' % name)
    owner = item.get("owner", "").strip()
    return Kept(name, tuple(kind for kind in KINDS if kind in where),
                "" if is_placeholder(owner) else owner, item.get("until", "").strip(),
                item.get("why", "").strip())
