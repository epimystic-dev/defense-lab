"""File-shape parser for sshdcheck.

An ``sshd_config`` file is a line-oriented keyword-value configuration
(see sshd_config(5)). This parser:

  * skips blank lines and comments, including a comment that follows a
    value,
  * splits each remaining line into a keyword and its arguments the way
    sshd does (see ``tokenize_line``),
  * folds the keyword to its canonical case (sshd_config is
    case-insensitive for keywords) and an old name to the new one,
  * records the file and the line, so a finding can anchor on them,
  * notes for every line which connections it reaches: all of them,
    or only those that satisfy a ``Match`` line (see ``reach_of``).

It reads one text. ``include.py`` puts the files together that an
``Include`` line loads.

The parser returns a list of ``Directive`` records, in file order. A
rule reads the list (and a small by-keyword index) and emits findings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple


# Canonical case for the subset of sshd_config keywords sshdcheck's rules
# address. The sshd_config file is case-insensitive for keywords; this
# table lets reporting show the keyword as sshd_config(5) spells it.
_CANONICAL: Dict[str, str] = {
    "allowgroups": "AllowGroups",
    "allowtcpforwarding": "AllowTcpForwarding",
    "allowusers": "AllowUsers",
    "authenticationmethods": "AuthenticationMethods",
    "banner": "Banner",
    "casignaturealgorithms": "CASignatureAlgorithms",
    "ciphers": "Ciphers",
    "clientaliveinterval": "ClientAliveInterval",
    "clientalivecountmax": "ClientAliveCountMax",
    "denygroups": "DenyGroups",
    "denyusers": "DenyUsers",
    "disableforwarding": "DisableForwarding",
    "gatewayports": "GatewayPorts",
    "hostbasedacceptedalgorithms": "HostbasedAcceptedAlgorithms",
    "hostbasedauthentication": "HostbasedAuthentication",
    "hostkeyalgorithms": "HostKeyAlgorithms",
    "ignorerhosts": "IgnoreRhosts",
    "include": "Include",
    "kbdinteractiveauthentication": "KbdInteractiveAuthentication",
    "kexalgorithms": "KexAlgorithms",
    "logingracetime": "LoginGraceTime",
    "loglevel": "LogLevel",
    "macs": "MACs",
    "match": "Match",
    "maxauthtries": "MaxAuthTries",
    "maxsessions": "MaxSessions",
    "maxstartups": "MaxStartups",
    "passwordauthentication": "PasswordAuthentication",
    "permitemptypasswords": "PermitEmptyPasswords",
    "permitrootlogin": "PermitRootLogin",
    "permittunnel": "PermitTunnel",
    "permituserenvironment": "PermitUserEnvironment",
    "protocol": "Protocol",
    "pubkeyacceptedalgorithms": "PubkeyAcceptedAlgorithms",
    "pubkeyauthentication": "PubkeyAuthentication",
    "strictmodes": "StrictModes",
    "usepam": "UsePAM",
    "x11forwarding": "X11Forwarding",
    # Old names that sshd still accepts. For sshd both names are one
    # setting, so the first line of either counts.
    "challengeresponseauthentication": "KbdInteractiveAuthentication",
    "dsaauthentication": "PubkeyAuthentication",
    "hostbasedacceptedkeytypes": "HostbasedAcceptedAlgorithms",
    "hostdsakey": "HostKey",
    "keepalive": "TCPKeepAlive",
    "pubkeyacceptedkeytypes": "PubkeyAcceptedAlgorithms",
    "skeyauthentication": "KbdInteractiveAuthentication",
}

# The settings that sshd accepts after a Match line. There they override
# the global section. (sshd_config(5), Match; the keyword table of
# OpenSSH's servconf.h names a few that the manual page leaves out.)
MATCH_KEYWORDS = frozenset("""
    acceptenv agentsocketpath allowagentforwarding allowgroups
    allowstreamlocalforwarding allowtcpforwarding allowusers
    authenticationmethods authorizedkeyscommand
    authorizedkeyscommanduser authorizedkeysfile
    authorizedprincipalscommand authorizedprincipalscommanduser
    authorizedprincipalsfile banner casignaturealgorithms channeltimeout
    chrootdirectory clientalivecountmax clientaliveinterval denygroups
    denyusers disableforwarding exposeauthinfo forcecommand gatewayports
    gssapiauthentication hostbasedacceptedalgorithms
    hostbasedauthentication hostbasedusesnamefrompacketonly ignorerhosts
    ipqos kbdinteractiveauthentication kerberosauthentication loglevel
    logverbose maxauthtries maxsessions pamservicename
    passwordauthentication permitemptypasswords permitlisten permitopen
    permitrootlogin permittty permittunnel permituserrc
    pubkeyacceptedalgorithms pubkeyauthentication pubkeyauthoptions
    rdomain refuseconnection rekeylimit requiredrsasize revokedkeys
    setenv streamlocalbindmask streamlocalbindunlink subsystem
    trustedusercakeys unusedconnectiontimeout x11displayoffset
    x11forwarding x11uselocalhost
""".split())


def canonical_keyword(raw: str) -> str:
    """Return the canonical case for a keyword, or the raw spelling if
    we have no entry for it. An old name gives the new one.
    """
    return _CANONICAL.get(raw.lower(), raw)


# Which connections a line reaches.
GLOBAL = "global"        # it stands outside every Match block
ALL = "all"              # in "Match all", which holds from the start
EVERYONE = "everyone"    # in a block such as "Match User *"
SOME = "some"            # in any other Match block


@dataclass(frozen=True)
class Directive:
    """One non-blank, non-comment line parsed from sshd_config."""

    keyword: str          # canonical case (e.g. "PermitRootLogin")
    value: str            # the arguments, joined by one blank
    line: int             # 1-based line number in the source file
    raw: str              # the physical line, with its newline stripped
    in_match: bool        # True if the line appears inside a Match block
    args: Tuple[str, ...] = ()  # the arguments, quotes and escapes resolved
    path: str = ""        # the file, or "" if the text was parsed alone
    reach: str = GLOBAL   # which connections the line reaches; for a
                          # Match line, which ones its block reaches
    block: Optional["Directive"] = None  # the Match line around it

    @property
    def spelled(self) -> str:
        """The keyword as the file spells it."""
        tokens = tokenize_line(self.raw)
        return tokens[0] if tokens else self.keyword


# sshd skips these in front of a line, and these at its end.
_LEADING = " \t\r"
_TRAILING = " \t\r\n\f"
_BLANKS = " \t\r\n"


def _next_word(line: str) -> Tuple[str, str]:
    """Split off the text before the next blank, ``"`` or ``=`` and the
    separator behind it. A quoted part belongs to the word, also in the
    middle of it: ``Us"er" a`` is ``User a``.
    """
    end = 0
    while end < len(line) and line[end] not in _BLANKS + '"=':
        end += 1
    if line[end:end + 1] == '"':
        closing = line.find('"', end + 1)
        if closing < 0:
            return "", ""  # sshd skips the line
        return (line[:end] + line[end + 1:closing],
                line[closing + 1:].lstrip(_BLANKS))
    rest = line[end + 1:].lstrip(_BLANKS)
    if rest.startswith("=") and line[end] != "=":
        rest = rest[1:].lstrip(_BLANKS)
    return line[:end], rest


def _split_keyword(line: str) -> Tuple[str, str]:
    """Split a stripped line into its keyword and the text after it."""
    keyword, rest = _next_word(line)
    if not keyword:
        # Such as =User a or ""User a.
        keyword, rest = _next_word(rest)
    return keyword, rest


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

      * The keyword ends at the first blank or ``=``. A part of it may
        be quoted. One ``=`` may stand between the keyword and its
        arguments.
      * The arguments are split at blanks. Single and double quotes
        group text. A backslash escapes a quote, a backslash and,
        outside quotes, a blank.
      * A ``#`` at the start of an argument begins a comment. Inside an
        argument it is an ordinary character.

    sshd skips a line with an unclosed ``"`` in the keyword, and refuses
    one with an unclosed quote in the arguments. The latter is split at
    white space only, so that its value stays visible to the rules.
    """
    line = line.lstrip(_LEADING).rstrip(_TRAILING)
    if not line or line.startswith("#"):
        return None
    keyword, rest = _split_keyword(line)
    if not keyword or keyword.startswith("#"):
        return None
    args = _split_args(rest)
    return keyword, rest.split() if args is None else args


def _all_names(patterns: str) -> bool:
    """True if a pattern list accepts every name. No name is empty, so
    ``?*`` does too.
    """
    parts = patterns.split(",")
    return (any("*" in p and p.replace("*", "") in ("", "?") for p in parts)
            and not any(p.startswith("!") for p in parts))


def _all_addresses(patterns: str) -> bool:
    """True if a pattern list accepts every IPv4 and IPv6 address."""
    parts = patterns.split(",")
    return _all_names(patterns) or (
        {"0.0.0.0/0", "::/0"} <= set(parts)
        and not any(p.startswith("!") for p in parts))


# A criterion that is missing here (LocalPort, RDomain, Invalid-User) is
# never taken for one that every connection satisfies.
_CRITERIA = {
    "user": _all_names, "group": _all_names, "host": _all_names,
    "address": _all_addresses, "localaddress": _all_addresses,
}


def reach_of(args: Sequence[str]) -> str:
    """Which connections satisfy a Match line with these arguments:
    ALL, EVERYONE or SOME. All criteria of the line must hold at once.
    """
    if [a.lower() for a in args] == ["all"]:
        return ALL
    words = list(args)
    if not words:
        return SOME
    while words:
        name, equals, patterns = words.pop(0).partition("=")
        if not equals and words:
            patterns = words.pop(0)
            equals = patterns[:1] if patterns.startswith("=") else ""
            patterns = patterns[len(equals):]
        if equals and not patterns and words:
            patterns = words.pop(0)
        accepts = _CRITERIA.get(name.lower())
        if accepts is None or not accepts(patterns):
            return SOME
    return EVERYONE


def _depends_on_version(match_line: str, args: Sequence[str]) -> bool:
    """Up to OpenSSH 9.8 a single quote or a backslash in a Match line is a
    part of the pattern, and later it is not. With ``=`` it is the other
    way round if a blank stands beside it. Then nobody can say whom the
    line means.
    """
    rest = _split_keyword(match_line.lstrip(_LEADING))[1]
    before_comment = re.split(r"(?:^|[ \t])#", rest, maxsplit=1)[0]
    return ("'" in before_comment or "\\" in before_comment
            or any(a.startswith("=") or a.endswith("=") for a in args))


def is_unclear(d: "Directive") -> bool:
    """True for a Match line that some versions of OpenSSH apply to every
    connection and others do not.
    """
    return (d.keyword == "Match" and d.reach == SOME
            and reach_of(d.args) != SOME
            and _depends_on_version(d.raw, d.args))


def _narrow(outer: str, inner: str) -> str:
    """The reach of a Match block in a file that is loaded from inside
    another block. Both conditions must hold.
    """
    if SOME in (outer, inner):
        return SOME
    return EVERYONE if EVERYONE in (outer, inner) else ALL


def parse_text(
    content: str, path: str = "", inside: Optional[Directive] = None,
) -> List[Directive]:
    """Parse the full text of one sshd_config file into Directives.

    ``inside`` is the Match line around the Include line that loads the
    file, if there is one. The text starts in that block. A Match line
    in the text ends with the text, because sshd returns to the outer
    block afterwards.
    """
    out: List[Directive] = []
    block = inside
    # For sshd only a line feed ends a line. Any other character that
    # looks like a line end stays part of the line, so that nothing
    # behind a comment is taken for a setting.
    for i, physical in enumerate(content.split("\n"), start=1):
        # sshd_config does not define a line-continuation escape; a
        # trailing backslash is not a continuation and is preserved
        # verbatim in the keyword's value.
        tokens = tokenize_line(physical)
        if tokens is None:
            continue
        keyword = canonical_keyword(tokens[0])
        args = tuple(tokens[1])
        value = " ".join(args)
        if keyword == "Match":
            reach = (SOME if _depends_on_version(physical, args)
                     else reach_of(args))
            if inside is not None:
                reach = _narrow(inside.reach, reach)
            block = Directive(
                keyword, value, i, physical, False, args, path, reach)
            out.append(block)
            continue
        out.append(Directive(
            keyword, value, i, physical, block is not None, args, path,
            block.reach if block is not None else GLOBAL, block))
    return out


def index_by_keyword(
    directives: List[Directive],
) -> Dict[str, List[Directive]]:
    """Return canonical-keyword -> ordered list of directives.

    sshd applies the first value it obtains for a keyword, so a rule
    judges one entry of the list (see ``applied``).
    """
    idx: Dict[str, List[Directive]] = {}
    for d in directives:
        idx.setdefault(d.keyword, []).append(d)
    return idx


def first_global(
    index: Dict[str, List[Directive]], keyword: str
) -> Optional[Directive]:
    """First directive of the given canonical keyword outside any Match
    block, or None. "For each keyword, the first obtained value will be
    used" (sshd_config(5)). Rules ask ``applied``, which also knows the
    Match blocks that reach every connection.
    """
    for d in index.get(keyword, []):
        if not d.in_match:
            return d
    return None


def applied(
    index: Dict[str, List[Directive]], keyword: str
) -> Optional[Directive]:
    """The directive that sshd applies to a connection that satisfies no
    narrower Match line, or None if the keyword is not set for it.

    A setting in a Match block that every connection satisfies overrides
    the global section; between several such blocks the first value
    counts. sshd refuses most other keywords after a Match line. Only
    "Match all" already holds when sshd starts, so there it reads them
    as if they stood in the global section.
    """
    found = index.get(keyword, [])
    if keyword.lower() in MATCH_KEYWORDS:
        for d in found:
            if d.reach in (ALL, EVERYONE):
                return d
        return first_global(index, keyword)
    for d in found:
        if d.reach in (GLOBAL, ALL):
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
    "ALL",
    "EVERYONE",
    "GLOBAL",
    "MATCH_KEYWORDS",
    "SOME",
    "Directive",
    "parse_text",
    "is_unclear",
    "reach_of",
    "tokenize_line",
    "canonical_keyword",
    "index_by_keyword",
    "applied",
    "first_global",
    "effective_global",
    "split_csv_or_space",
    "value_truthy",
]
