"""File-shape parser for sshdcheck.

An ``sshd_config`` file is a line-oriented keyword-value configuration
(see sshd_config(5)). This parser:

  * skips blank lines and comments, including a comment that follows a
    value,
  * splits each remaining line into a keyword and its arguments the way
    sshd does (see ``tokenize_line``),
  * folds the keyword to its canonical case (sshd_config is
    case-insensitive for keywords),
  * records the physical line number so a finding can anchor on it,
  * surfaces an ``Include`` directive as a Directive with the include
    glob as its value - this tool does NOT follow includes, since the
    operator-saved file is the only trusted input.

The parser returns a list of ``Directive`` records, in file order. A
rule reads the list (and a small by-keyword index) and emits findings.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


# Canonical case for the subset of sshd_config keywords sshdcheck's rules
# address. The sshd_config file is case-insensitive for keywords; this
# table lets reporting show the keyword as sshd_config(5) spells it.
_CANONICAL: Dict[str, str] = {
    "allowtcpforwarding": "AllowTcpForwarding",
    "authenticationmethods": "AuthenticationMethods",
    "banner": "Banner",
    "ciphers": "Ciphers",
    "clientaliveinterval": "ClientAliveInterval",
    "clientalivecountmax": "ClientAliveCountMax",
    "hostbasedauthentication": "HostbasedAuthentication",
    "ignorerhosts": "IgnoreRhosts",
    "include": "Include",
    "kexalgorithms": "KexAlgorithms",
    "logingracetime": "LoginGraceTime",
    "loglevel": "LogLevel",
    "macs": "MACs",
    "match": "Match",
    "maxauthtries": "MaxAuthTries",
    "passwordauthentication": "PasswordAuthentication",
    "permitemptypasswords": "PermitEmptyPasswords",
    "permitrootlogin": "PermitRootLogin",
    "protocol": "Protocol",
    "pubkeyauthentication": "PubkeyAuthentication",
    "usepam": "UsePAM",
    "x11forwarding": "X11Forwarding",
}


def canonical_keyword(raw: str) -> str:
    """Return the canonical case for a keyword, or the raw spelling if
    we have no entry for it.
    """
    return _CANONICAL.get(raw.lower(), raw)


@dataclass(frozen=True)
class Directive:
    """One non-blank, non-comment line parsed from sshd_config."""

    keyword: str          # canonical case (e.g. "PermitRootLogin")
    value: str            # the arguments, joined by one blank
    line: int             # 1-based line number in the source file
    raw: str              # the physical line, with its newline stripped
    in_match: bool        # True if the line appears inside a Match block
    args: Tuple[str, ...] = ()  # the arguments, quotes and escapes resolved


_BLANKS = " \t\r\n"


def _split_keyword(line: str) -> Tuple[str, str]:
    """Split a stripped line into its keyword and the text after it."""
    if line.startswith("="):
        # sshd skips one separator in front of the keyword.
        line = line[1:].lstrip(_BLANKS)
    if line.startswith('"'):
        keyword, closing, rest = line[1:].partition('"')
        # sshd skips a line whose quoted keyword is not closed.
        return (keyword if closing else ""), rest.lstrip(_BLANKS)
    end = 0
    while end < len(line) and line[end] not in _BLANKS + '"=':
        end += 1
    rest = line[end:].lstrip(_BLANKS)
    if rest.startswith("="):
        rest = rest[1:].lstrip(_BLANKS)
    return line[:end], rest


def _split_args(text: str) -> Optional[List[str]]:
    """Split the text after the keyword into arguments. None when a
    quote is not closed.
    """
    args: List[str] = []
    i = 0
    while i < len(text):
        if text[i] in " \t":
            i += 1
            continue
        if text[i] == "#":
            break
        token: List[str] = []
        quote = ""
        while i < len(text):
            ch = text[i]
            following = text[i + 1:i + 2]
            if ch == "\\" and following and (
                following in "\\\"'" or (not quote and following == " ")
            ):
                token.append(following)
                i += 1
            elif not quote and ch in " \t":
                break
            elif not quote and ch in "\"'":
                quote = ch
            elif quote and ch == quote:
                quote = ""
            else:
                token.append(ch)
            i += 1
        if quote:
            return None
        args.append("".join(token))
    return args


def tokenize_line(line: str) -> Optional[Tuple[str, List[str]]]:
    """Split one line into (keyword, arguments), or return None for a
    line without a setting.

    This follows sshd's own reader:

      * The keyword ends at the first blank, ``"`` or ``=``. One ``=``
        may stand between the keyword and its arguments.
      * The arguments are split at blanks. Single and double quotes
        group text. A backslash escapes a quote, a backslash and,
        outside quotes, a blank.
      * A ``#`` at the start of an argument begins a comment. Inside an
        argument it is an ordinary character.

    sshd refuses a line with an unclosed quote. Such a line is split at
    white space only, so that its value stays visible to the rules.
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    keyword, rest = _split_keyword(line)
    if not keyword or keyword.startswith("#"):
        return None
    args = _split_args(rest)
    return keyword, rest.split() if args is None else args


def parse_text(content: str) -> List[Directive]:
    """Parse the full text of an sshd_config file into Directives."""
    out: List[Directive] = []
    in_match = False
    for i, physical in enumerate(content.splitlines(), start=1):
        # sshd_config does not define a line-continuation escape; a
        # trailing backslash is not a continuation and is preserved
        # verbatim in the keyword's value.
        tokens = tokenize_line(physical)
        if tokens is None:
            continue
        keyword = canonical_keyword(tokens[0])
        args = tuple(tokens[1])
        value = " ".join(args)
        # Match blocks: once seen, every subsequent directive is scoped
        # to that match - the sshdcheck rules apply to the pre-Match
        # (global) directives; Match-scoped overrides are reported but
        # not re-evaluated to avoid false confidence.
        if keyword == "Match":
            in_match = True
            out.append(Directive(keyword, value, i, physical, False, args))
            continue
        out.append(Directive(keyword, value, i, physical, in_match, args))
    return out


def index_by_keyword(
    directives: List[Directive],
) -> Dict[str, List[Directive]]:
    """Return canonical-keyword -> ordered list of directives.

    sshd applies the first value it obtains for a keyword, so rules
    judge the first global (non-Match) entry (see ``first_global``).
    """
    idx: Dict[str, List[Directive]] = {}
    for d in directives:
        idx.setdefault(d.keyword, []).append(d)
    return idx


def first_global(
    index: Dict[str, List[Directive]], keyword: str
) -> Optional[Directive]:
    """First directive of the given canonical keyword outside any Match
    block, or None. This is the one that sshd applies at the global
    scope: "for each keyword, the first obtained value will be used"
    (sshd_config(5)).
    """
    for d in index.get(keyword, []):
        if not d.in_match:
            return d
    return None


def effective_global(
    index: Dict[str, List[Directive]], keyword: str
) -> Optional[Directive]:
    """Deprecated alias of ``first_global``, kept for existing callers."""
    return first_global(index, keyword)


def split_csv_or_space(value: str) -> List[str]:
    """Split an sshd_config list value. The algorithm fields (Ciphers,
    MACs, KexAlgorithms) are documented as comma-separated, but
    operators sometimes write them space-separated; we accept both.
    """
    # Split on commas first; then on whitespace within each part.
    pieces: List[str] = []
    for piece in value.split(","):
        for tok in piece.split():
            if tok:
                pieces.append(tok)
    return pieces


def value_truthy(value: str) -> Optional[bool]:
    """Return True / False / None for an sshd_config yes-no value.

    sshd_config accepts ``yes`` / ``no`` (case-insensitive) and a few
    keyword-specific extensions. Unknown values return None.
    """
    v = value.strip().lower()
    if v == "yes":
        return True
    if v == "no":
        return False
    return None


__all__ = [
    "Directive",
    "parse_text",
    "tokenize_line",
    "canonical_keyword",
    "index_by_keyword",
    "first_global",
    "effective_global",
    "split_csv_or_space",
    "value_truthy",
]
