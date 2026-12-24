"""Command-line entry for sshdcheck.

Invokable as ``python -m sshdcheck`` (via __main__.py). argparse owns
``--help`` and unknown-flag handling, which keeps the exit-code
contract documented in defense-lab/docs/CONVENTIONS.md intact.
"""

from __future__ import annotations

import argparse
import sys
from typing import Optional, Sequence, TextIO

from . import __version__
from .report import write_json, write_text
from .rules import REGISTRY
from .scanner import scan_paths
from .types import Options
from .verdict import exit_code


def _parse_argv(argv: Sequence[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="sshdcheck",
        description=(
            "Static hardening linter for sshd_config files. Reads an"
            " OpenSSH sshd_config the operator has saved and reports"
            " posture defects against CIS, Mozilla OpenSSH, and NIST"
            " SP 800-53 controls. Does not touch any live service."
        ),
    )
    # action='version' exits before argparse checks the required
    # positional, so `sshdcheck --version` works without a path - the
    # shared CLI contract requires that.
    p.add_argument(
        "--version", action="version", version="sshdcheck " + __version__,
    )
    p.add_argument(
        "paths", nargs="+",
        help="sshd_config file(s) or director(y|ies) to scan",
    )
    p.add_argument(
        "--json", action="store_true",
        help="emit machine-readable JSON instead of text",
    )
    p.add_argument(
        "--strict", action="store_true",
        help=(
            "surface INFO findings and treat INFO-only outcomes as"
            " needs-attention"
        ),
    )
    p.add_argument(
        "--include-info", action="store_true",
        help="surface INFO findings in output (without upgrading verdict)",
    )
    p.add_argument(
        "--disable", action="append", default=[],
        metavar="RULE_ID",
        help="disable a rule (repeatable)",
    )
    p.add_argument(
        "--only", action="append", default=[],
        metavar="RULE_ID",
        help="run only the given rule (repeatable)",
    )
    args = p.parse_args(list(argv))
    known = {rule.id for rule in REGISTRY}
    for rule_id in args.disable + args.only:
        if rule_id not in known:
            p.error("unknown rule id: " + rule_id)
    return args


def _main(
    argv: Optional[Sequence[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    args = _parse_argv(argv if argv is not None else sys.argv[1:])
    options = Options(
        strict=args.strict,
        include_info=args.include_info,
        disabled=tuple(args.disable),
        only=tuple(args.only),
    )
    result = scan_paths(args.paths, options)
    if args.json:
        write_json(result, stdout)
    else:
        write_text(result, stdout)
    return exit_code(result.verdict, options)


def main(
    argv: Optional[Sequence[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    """Run the command. A crash exits with 2, because 1 means "warnings only"."""
    try:
        return _main(argv, stdout, stderr)
    except Exception as exc:
        try:
            text = ascii(str(exc))[1:-1]
        except Exception:
            text = "(no message)"
        err = stderr if stderr is not None else sys.stderr
        try:
            err.write("sshdcheck: internal error: %s: %s\n" % (type(exc).__name__, text))
        except Exception:
            # stderr is closed or full; the exit code still counts. Python would
            # flush sys.stderr again at exit and end with 120.
            if err is sys.stderr:
                sys.stderr = None
        return 2


__all__ = ["main"]
