"""Command line: python -m gonecheck."""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import sys
from typing import List, Optional, Sequence, TextIO, Tuple

from . import __version__
from .report import visible, write_json, write_text
from .rules import ALL_RULES, LIVE_RULES
from .scanner import scan
from .tables import ROLES, STATES, Words
from .types import KINDS, InputError, Options, is_day
from .verdict import exit_code


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        """Every usage error leaves in the same way, whoever finds it."""
        raise InputError("%s (see gonecheck --help)" % message)


def _parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="gonecheck", allow_abbrev=False,
        usage="gonecheck WHAT WAS RETIRED  FILES TO LOOK IN  [OPTIONS]",
        description="Is a retired system really gone? Looks for its names in saved DNS"
                    " zones, job lists, logins, configuration and lists. Reads files only"
                    " and connects to nothing.",
        epilog="Exit codes: 0 gone; 1 still in use without a HIGH finding, switched off, or"
               " cannot tell; 2 a HIGH finding, an input that cannot be used, or a usage"
               " error.")

    def files(flag: str, metavar: str, text: str) -> None:
        looked_at.add_argument(flag, action="extend", nargs="+", default=[],
                               metavar=metavar, help=text)

    p.add_argument("--version", action="version", version="gonecheck " + __version__)
    what = p.add_argument_group("what was retired")
    what.add_argument("--retired", action="append", default=[], metavar="NAME[,NAME...]",
                      help="all names of one retired thing: host names, addresses or ranges,"
                           " accounts, services (repeatable)")
    what.add_argument("--inventory", action="extend", nargs="+", default=[], metavar="FILE",
                      help="CSV or JSON asset list; every row whose status says retired is"
                           " one retired thing")
    what.add_argument("--note", action="append", default=[], metavar="FILE",
                      help="JSON note: retired names, what was kept and by whom, shutdown"
                           " work, look-alikes")
    looked_at = p.add_argument_group("files to look in")
    files("--dns", "[ZONE=]FILE", "zone files; .=FILE if all names in the file are complete")
    files("--jobs", "FILE", 'crontabs, or saved output of "systemctl list-unit-files"')
    files("--logins", "FILE", "authorized_keys, passwd, or a CSV or JSON account list")
    files("--config", "FILE", "any line-based configuration")
    files("--list", "FILE", "CSV or JSON lists of things that exist: certificates, monitors,"
                            " backup jobs")
    looked_at.add_argument("--before", action="append", default=[], metavar="KIND=FILE",
                           help="an older copy, which shows that the thing was once there;"
                                " KIND is one of %s (repeatable)" % ", ".join(KINDS))
    how = p.add_argument_group("how to read them")
    how.add_argument("--today", action="append", default=[], metavar="YYYY-MM-DD",
                     help="the day that dates are compared with; the clock is never read")
    how.add_argument("--column", action="append", default=[], metavar="ROLE=HEADER",
                     help="read a table column as one of %s (repeatable)" % ", ".join(ROLES))
    how.add_argument("--status-word", action="append", default=[], metavar="STATE=WORD",
                     help="read a status value as one of %s (repeatable)" % ", ".join(STATES))
    report = p.add_argument_group("the report")
    report.add_argument("--json", action="store_true", help="print one JSON document")
    report.add_argument("--strict", action="store_true",
                        help='exit 2 for "cannot tell", and let INFO findings count')
    report.add_argument("--include-info", action="store_true", help="print INFO findings too")
    report.add_argument("--disable", action="append", default=[], metavar="RULE",
                        help="switch a rule off (repeatable)")
    return p


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    try:
        try:
            with contextlib.redirect_stdout(out):
                args = _parser().parse_args(argv)
        except SystemExit as e:                 # --help and --version
            out.flush()
            return e.code or 0
        return _run(args, out, err)
    except InputError as e:
        _say(err, "error: %s" % e)
    except Exception as e:                      # exit code 1 never means "crashed"
        _say(err, "internal error: %s: %s" % (type(e).__name__, e))
        _give_up(out)
    return 2


def _say(err: Optional[TextIO], text: str) -> None:
    """A diagnostic. A stderr that is closed or broken must not change the exit code."""
    try:
        err.write("gonecheck: %s\n" % visible(text))
        err.flush()
    except (AttributeError, OSError, ValueError):
        pass


def _give_up(out: Optional[TextIO]) -> None:
    """If stdout is a pipe that nobody reads any more, Python would try once more at its end
    and turn the exit code into 120. What is left goes nowhere instead."""
    try:
        out.flush()
    except (AttributeError, ValueError):
        pass
    except OSError:
        with contextlib.suppress(AttributeError, OSError, ValueError):
            nowhere = os.open(os.devnull, os.O_WRONLY)
            os.dup2(nowhere, out.fileno())
            os.close(nowhere)


def _run(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    files = [(kind, name) for kind in KINDS for name in getattr(args, kind)]
    if not files:
        raise InputError("no file to look in: give one or more of --%s" % ", --".join(KINDS))
    words = Words()
    for role, header in _pairs("--column ROLE=HEADER", args.column, ROLES):
        words.add_header(role, header)
    for state, word in _pairs("--status-word STATE=WORD", args.status_word, STATES):
        words.add_status(state, word)
    kinds = [kind for kind in KINDS if getattr(args, kind)] + ["list"] * bool(args.inventory)
    options = Options(args.strict, args.include_info, _disabled(args.disable, kinds),
                      _only("--today", args.today))
    if options.today is not None and not is_day(options.today):
        raise InputError("--today needs a day written YYYY-MM-DD")
    result = scan(args.retired, args.inventory, _only("--note", args.note), files,
                  _pairs("--before KIND=FILE", args.before, KINDS), words, options)

    report = io.StringIO()                      # nothing is printed if this fails
    write = write_json if args.json else write_text
    write(result, options.include_info or options.strict, report)
    for f in result.findings:
        if f.rule_id == "GONE-000":
            _say(err, "error: %s: %s" % (f.path, f.message))
    out.write(report.getvalue())
    out.flush()
    return exit_code(result.verdict, options)


def _only(option: str, values: List[str]) -> Optional[str]:
    if len(values) > 1:
        raise InputError("%s can be given once only" % option)
    return values[0] if values else None


def _disabled(rules: List[str], kinds: List[str]) -> Tuple[str, ...]:
    for rule in rules:
        if rule not in [known.id for known in ALL_RULES]:
            raise InputError('--disable: there is no rule "%s"' % rule)
    if all(rule in rules for kind in kinds for rule in LIVE_RULES[kind]):
        raise InputError("--disable: no rule is left that could find something live in these"
                         " files")
    return tuple(dict.fromkeys(rules))


def _pairs(form: str, values: List[str], allowed: Tuple[str, ...]) -> List[Tuple[str, str]]:
    pairs = []
    for value in values:
        left, _, right = value.partition("=")
        if left not in allowed or not right.strip():
            raise InputError('%s cannot be "%s"; before the = stands one of %s'
                             % (form, value, ", ".join(allowed)))
        pairs.append((left, right))
    return pairs
