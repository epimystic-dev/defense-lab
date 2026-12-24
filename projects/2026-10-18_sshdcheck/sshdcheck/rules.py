"""Rule registry for sshdcheck.

Twenty-six hardening-posture rules on the sshd_config directive surface,
each citing the public control it implements. Rule IDs use the ``SSH-``
prefix; the lab-wide shared surface exposes this list as ``ALL_RULES``.

Most rules are grounded in three public sources:

  * CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0, section 5.1 (Configure
    SSH Server) - the per-directive hardening settings most rules here
    are anchored on. Every CIS number in this file belongs to that
    edition.
  * Mozilla OpenSSH Guidelines (infosec.mozilla.org/guidelines/openssh)
    - the Modern lists that SSH-011, SSH-012 and SSH-013 start from.
    SSH-013 also follows RFC 9142 and the OpenSSH defaults.
  * NIST SP 800-53 revision 5 - AC-6, AC-7, AU-2, IA-2 and IA-5.

The others cite the manual page sshd_config(5), an RFC, NIST SP 800-63B
or SP 800-131A, or a CWE entry. CITATIONS below names the source of each
rule.

The rules capture SHAPE defects visible in the operator's saved file;
they do not test a live sshd server. A clean run is origin-valid, not
verified-safe.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Callable, Dict, List, Optional, Set, Tuple, Union

from .parse import (
    ALL,
    EVERYONE,
    GLOBAL,
    MATCH_KEYWORDS,
    SOME,
    Directive,
    applied,
    index_by_keyword,
    split_csv_or_space,
    value_truthy,
)
from .include import wildcard_match
from .types import Finding, Options, Severity


# A check receives the index of the directives (keyword -> list in the
# order of sshd), the path of the main file, its raw text, the options,
# and the context dict, whose entry "directives" is the whole list. It
# returns zero or more Findings.
Check = Callable[
    [Dict[str, List[Directive]], str, str, Options, dict],
    List[Finding],
]


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    title: str
    description: str
    citation: str
    check: Check


# ---------------------------------------------------------------------------
# Citations, one per rule. They are printed with every finding.
# ---------------------------------------------------------------------------

_CIS = "CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0, "
_MOZILLA = "Mozilla OpenSSH Guidelines (Modern)"

CITATIONS: Dict[str, str] = {
    "SSH-001": (
        _CIS + "5.1.20 PermitRootLogin is disabled;"
        " NIST SP 800-53 AC-6(2)"
    ),
    "SSH-002": (
        "sshd_config(5); NIST SP 800-63B-4 (July 2025) section 3.1.1"
    ),
    "SSH-003": (
        _CIS + "5.1.19 PermitEmptyPasswords is disabled;"
        " NIST SP 800-53 IA-5"
    ),
    "SSH-004": "CWE-327; SSH protocol 1 is cryptographically broken",
    "SSH-005": _CIS + "5.1.8 DisableForwarding is enabled",
    "SSH-006": (
        _CIS + "5.1.16 MaxAuthTries is configured; NIST SP 800-53 AC-7"
    ),
    "SSH-007": _CIS + "5.1.13 LoginGraceTime is configured",
    "SSH-008": (
        _CIS + "5.1.7 ClientAliveInterval and ClientAliveCountMax are"
        " configured"
    ),
    "SSH-009": (
        _CIS + "5.1.10 HostbasedAuthentication is disabled;"
        " NIST SP 800-53 IA-2"
    ),
    "SSH-010": _CIS + "5.1.11 IgnoreRhosts is enabled",
    "SSH-011": (
        _CIS + "5.1.6 Ciphers are configured; " + _MOZILLA + "; CWE-327"
    ),
    "SSH-012": (
        _CIS + "5.1.15 MACs are configured; " + _MOZILLA + "; CWE-327"
    ),
    "SSH-013": (
        _CIS + "5.1.12 KexAlgorithms is configured; " + _MOZILLA
        + "; RFC 9142; CWE-327"
    ),
    "SSH-014": (
        _CIS + "5.1.14 LogLevel is configured; NIST SP 800-53 AU-2"
    ),
    "SSH-015": _CIS + "5.1.22 UsePAM is enabled; NIST SP 800-53 AC-7",
    "SSH-016": "sshd_config(5), DESCRIPTION",
    "SSH-017": (
        "sshd_config(5), UsePAM and KbdInteractiveAuthentication;"
        " NIST SP 800-63B-4 (July 2025) section 3.1.1"
    ),
    "SSH-018": _CIS + "5.1.21 PermitUserEnvironment is disabled",
    "SSH-019": _CIS + "5.1.8 DisableForwarding is enabled",
    "SSH-020": _CIS + "5.1.8 DisableForwarding is enabled",
    "SSH-021": _CIS + "5.1.8 DisableForwarding is enabled",
    "SSH-022": (
        _CIS + "5.1.18 MaxStartups is configured; sshd_config(5)"
    ),
    "SSH-023": _CIS + "5.1.17 MaxSessions is configured",
    "SSH-024": _CIS + "5.1.4 sshd access is configured",
    "SSH-025": "RFC 8332; NIST SP 800-131A Rev. 2",
    "SSH-026": "sshd_config(5), StrictModes",
}


# ---------------------------------------------------------------------------
# Algorithm lists. A name in the weak list, or one that starts with a
# weak prefix, is HIGH. A name in neither list is MEDIUM: this tool does
# not know it. The lists are finite and need a review when OpenSSH
# changes its defaults.
# ---------------------------------------------------------------------------

CLEAN_CIPHERS = {
    "chacha20-poly1305@openssh.com",  # Mozilla Modern
    "aes256-gcm@openssh.com",         # Mozilla Modern
    "aes128-gcm@openssh.com",         # Mozilla Modern
    "aes256-ctr",                     # Mozilla Modern
    "aes192-ctr",                     # Mozilla Modern
    "aes128-ctr",                     # Mozilla Modern
}

WEAK_CIPHERS = (
    "3des-cbc",                       # CWE-327: CBC mode, 64-bit block
    "aes128-cbc",                     # CWE-327: CBC mode
    "aes192-cbc",                     # CWE-327: CBC mode
    "aes256-cbc",                     # CWE-327: CBC mode
    "rijndael-cbc@lysator.liu.se",    # CWE-327: old name of aes256-cbc
    "blowfish-cbc",                   # CWE-327: CBC mode, 64-bit block
    "cast128-cbc",                    # CWE-327: CBC mode, 64-bit block
    "arcfour",                        # RFC 8758
    "arcfour128",                     # RFC 8758
    "arcfour256",                     # RFC 8758
)

CLEAN_MACS = {
    "hmac-sha2-512-etm@openssh.com",  # Mozilla Modern
    "hmac-sha2-256-etm@openssh.com",  # Mozilla Modern
    "umac-128-etm@openssh.com",       # Mozilla Modern
    "hmac-sha2-512",                  # Mozilla Modern
    "hmac-sha2-256",                  # Mozilla Modern
    "umac-128@openssh.com",           # Mozilla Modern
}

# Prefixes, so that the -96 and -etm@openssh.com forms are included.
WEAK_MAC_PREFIXES = (
    "hmac-md5",                       # CWE-327: MD5
    "hmac-sha1",                      # CWE-327: SHA-1
    "hmac-ripemd160",                 # CWE-327: RIPEMD-160
    "umac-64",                        # CWE-327: 64-bit tag
)

CLEAN_KEX = {
    "mlkem768x25519-sha256",                 # OpenSSH default
    "mlkem768nistp256-sha256",               # the same with P-256
    "mlkem1024nistp384-sha384",              # the same with P-384
    "sntrup761x25519-sha512",                # OpenSSH default
    "sntrup761x25519-sha512@openssh.com",    # OpenSSH default
    "curve25519-sha256",                     # RFC 9142: SHOULD
    "curve25519-sha256@libssh.org",          # Mozilla Modern
    "ecdh-sha2-nistp256",                    # Mozilla Modern; RFC 9142
    "ecdh-sha2-nistp384",                    # Mozilla Modern; RFC 9142
    "ecdh-sha2-nistp521",                    # Mozilla Modern; RFC 9142
    "diffie-hellman-group-exchange-sha256",  # Mozilla Modern
    "diffie-hellman-group14-sha256",         # RFC 9142: MUST
    "diffie-hellman-group16-sha512",         # RFC 9142: SHOULD
    "diffie-hellman-group18-sha512",         # RFC 9142: MAY
}

WEAK_KEX = (
    "diffie-hellman-group1-sha1",            # RFC 9142: SHOULD NOT
    "diffie-hellman-group-exchange-sha1",    # RFC 9142: SHOULD NOT
    "rsa1024-sha1",                          # RFC 9142: MUST NOT
    # RFC 9142 says MAY. HIGH is this lab's policy, because the method
    # uses SHA-1.
    "diffie-hellman-group14-sha1",
)

# The rest of each name identifies the GSS-API mechanism.
WEAK_KEX_PREFIXES = (
    "gss-group1-sha1-",                      # RFC 9142: SHOULD NOT
    "gss-group14-sha1-",                     # RFC 9142: SHOULD NOT
    "gss-gex-sha1-",                         # RFC 9142: SHOULD NOT
)

# Key types for host keys, user keys and certificates.
WEAK_KEY_TYPES = (
    "ssh-rsa",                               # RFC 8332: SHA-1
    "ssh-rsa-cert-v01@openssh.com",          # RFC 8332: SHA-1
    "ssh-dss",                               # DSA with 1024 bits
    "ssh-dss-cert-v01@openssh.com",          # DSA with 1024 bits
)


# ---------------------------------------------------------------------------
# Rule check implementations.
# ---------------------------------------------------------------------------

def _line(d: Directive, path: str) -> str:
    """Name the line of a directive for a reader who looks at ``path``."""
    line = "line " + str(d.line)
    return line + " of " + d.path if d.path not in ("", path) else line


def _mk(
    rule_id: str,
    severity: Severity,
    message: str,
    where: Union[Directive, str],
    path: str,
    hint: str,
    citation: str,
) -> Finding:
    """A finding at a directive, or about a keyword that is not set
    (line 0). ``path`` is the main file. A directive from an included
    file names its own.
    """
    if isinstance(where, str):
        return Finding(
            rule_id=rule_id, severity=severity, message=message,
            directive=where, line=0, path=path, hint=hint,
            citation=citation,
        )
    if where.spelled.lower() != where.keyword.lower():
        message += "; " + where.spelled + " is an old name for it"
    if where.block is not None:
        message += "; the Match block of " + _line(where.block, where.path) \
            + " applies to every connection"
    return Finding(
        rule_id=rule_id, severity=severity, message=message,
        directive=where.keyword, line=where.line, path=where.path or path,
        hint=hint, citation=citation,
    )


def _check_permit_root_login(index, path, content, options, context):
    d = applied(index, "PermitRootLogin")
    citation = CITATIONS["SSH-001"]
    if d is None:
        # OpenSSH's compiled default has drifted across versions; a
        # saved file that omits it is a HIGH finding because the
        # posture is unspecified in the operator's own artifact.
        return [_mk(
            "SSH-001", Severity.HIGH,
            "PermitRootLogin is not set; the saved file does not pin"
            " a posture",
            "PermitRootLogin", path,
            "set PermitRootLogin no, or 'prohibit-password' only if"
            " key-only root login is a documented requirement",
            citation,
        )]
    v = d.value.strip().lower()
    if v == "yes":
        return [_mk(
            "SSH-001", Severity.HIGH,
            "PermitRootLogin is yes",
            d, path,
            "set PermitRootLogin no; require login as a regular user"
            " followed by sudo",
            citation,
        )]
    if v in ("without-password", "prohibit-password"):
        return [_mk(
            "SSH-001", Severity.MEDIUM,
            "PermitRootLogin is " + v + "; direct root login remains"
            " enabled, keyed-only",
            d, path,
            "set PermitRootLogin no unless key-only root login is a"
            " documented requirement",
            citation,
        )]
    if v == "forced-commands-only":
        return [_mk(
            "SSH-001", Severity.INFO,
            "PermitRootLogin is forced-commands-only; root can still log"
            " in with a key that is bound to a command",
            d, path,
            "set PermitRootLogin no if your policy forbids every form of"
            " root login",
            citation,
        )]
    if v == "no":
        return []
    return [_mk(
        "SSH-001", Severity.MEDIUM,
        "PermitRootLogin has an unrecognised value: " + d.value,
        d, path,
        "accepted values are yes / no / prohibit-password /"
        " forced-commands-only",
        citation,
    )]


def _password_login_ruled_out(index) -> bool:
    """True when AuthenticationMethods is set and none of its
    alternatives lets a password take part.

    Each argument is one alternative, a comma-separated list of methods.
    A method may carry a submethod after a colon, as in
    ``keyboard-interactive:pam``.
    """
    d = applied(index, "AuthenticationMethods")
    if d is None or not d.args:
        return False
    methods = {
        method.split(":")[0].strip().lower()
        for alternative in d.args
        for method in alternative.split(",")
    }
    return not methods & {"password", "keyboard-interactive", "any"}


def _check_password_authentication(index, path, content, options, context):
    d = applied(index, "PasswordAuthentication")
    citation = CITATIONS["SSH-002"]
    if d is None:
        # OpenSSH defaults to yes; a saved file that omits it inherits
        # the weak default, unless AuthenticationMethods asks for
        # methods that take no password.
        if _password_login_ruled_out(index):
            return []
        return [_mk(
            "SSH-002", Severity.HIGH,
            "PasswordAuthentication is not set; the OpenSSH default is"
            " yes",
            "PasswordAuthentication", path,
            "set PasswordAuthentication no and rely on PubkeyAuthentication",
            citation,
        )]
    v = value_truthy(d.value)
    if v is True:
        return [_mk(
            "SSH-002", Severity.HIGH,
            "PasswordAuthentication is yes",
            d, path,
            "set PasswordAuthentication no and rely on PubkeyAuthentication;"
            " passwords over SSH are the primary brute-force surface",
            citation,
        )]
    if v is False:
        return []
    return [_mk(
        "SSH-002", Severity.MEDIUM,
        "PasswordAuthentication has an unrecognised value: " + d.value,
        d, path,
        "set PasswordAuthentication no", citation,
    )]


def _check_permit_empty_passwords(index, path, content, options, context):
    d = applied(index, "PermitEmptyPasswords")
    citation = CITATIONS["SSH-003"]
    if d is None:
        return []  # the default is no
    v = value_truthy(d.value)
    if v is True:
        return [_mk(
            "SSH-003", Severity.HIGH,
            "PermitEmptyPasswords is yes",
            d, path,
            "set PermitEmptyPasswords no", citation,
        )]
    return []


def _check_protocol(index, path, content, options, context):
    d = applied(index, "Protocol")
    citation = CITATIONS["SSH-004"]
    if d is None:
        return []
    tokens = {t.strip() for t in d.value.replace(",", " ").split()}
    if "1" in tokens:
        return [_mk(
            "SSH-004", Severity.HIGH,
            "Protocol declares SSH protocol 1 (" + d.value + ")",
            d, path,
            "remove '1' and leave only '2'; SSH 1 is cryptographically"
            " broken and no modern sshd honours it",
            citation,
        )]
    return []


def _check_x11_forwarding(index, path, content, options, context):
    d = applied(index, "X11Forwarding")
    citation = CITATIONS["SSH-005"]
    if d is None:
        return []
    v = value_truthy(d.value)
    if v is True:
        return [_mk(
            "SSH-005", Severity.MEDIUM,
            "X11Forwarding is yes" + _still_open(index, "10.0"),
            d, path,
            "set X11Forwarding no unless the host explicitly exports X;"
            " others on the server can read keystrokes from the"
            " forwarded display",
            citation,
        )]
    return []


def _check_max_auth_tries(index, path, content, options, context):
    d = applied(index, "MaxAuthTries")
    citation = CITATIONS["SSH-006"]
    if d is None:
        return [_mk(
            "SSH-006", Severity.MEDIUM,
            "MaxAuthTries is not set; the OpenSSH default is 6",
            "MaxAuthTries", path,
            "set MaxAuthTries to 4 or less", citation,
        )]
    try:
        n = int(d.value.split()[0])
    except (ValueError, IndexError):
        return [_mk(
            "SSH-006", Severity.MEDIUM,
            "MaxAuthTries value is not an integer: " + d.value,
            d, path,
            "set MaxAuthTries to 4 or less", citation,
        )]
    if n > 4:
        return [_mk(
            "SSH-006", Severity.MEDIUM,
            "MaxAuthTries is " + str(n) + " (threshold 4)",
            d, path,
            "lower MaxAuthTries to 4 or less to shrink the brute-force"
            " surface per TCP connection",
            citation,
        )]
    return []


def _check_login_grace_time(index, path, content, options, context):
    d = applied(index, "LoginGraceTime")
    citation = CITATIONS["SSH-007"]
    if d is None:
        return [_mk(
            "SSH-007", Severity.MEDIUM,
            "LoginGraceTime is not set; the OpenSSH default is 120s",
            "LoginGraceTime", path,
            "set LoginGraceTime 60 or lower", citation,
        )]
    seconds = _parse_time_spec(d.value)
    if seconds is None:
        return [_mk(
            "SSH-007", Severity.MEDIUM,
            "LoginGraceTime value is not a parseable duration: " + d.value,
            d, path,
            "set LoginGraceTime 60", citation,
        )]
    if seconds == 0:
        return [_mk(
            "SSH-007", Severity.HIGH,
            "LoginGraceTime is 0 (unlimited); unauthenticated connections"
            " can hold file descriptors indefinitely",
            d, path,
            "set LoginGraceTime 60", citation,
        )]
    if seconds > 60:
        return [_mk(
            "SSH-007", Severity.MEDIUM,
            "LoginGraceTime is " + str(seconds) + "s (threshold 60s)",
            d, path,
            "lower LoginGraceTime to 60 or less", citation,
        )]
    return []


def _check_client_alive(index, path, content, options, context):
    """ClientAliveInterval must be > 0 and ClientAliveCountMax must be
    in 1..3.

    Per sshd_config(5), ``ClientAliveCountMax 0`` "disables connection
    termination" entirely - the alive messages are still sent, but no
    missed reply ever drops the session. An operator who paired a
    short ``ClientAliveInterval`` with ``ClientAliveCountMax 0`` sees
    a hardened-looking file that in fact defeats the whole mechanism.
    The ``cmax == 0`` branch flags this shape alongside the existing
    ``cmax > 3`` branch.
    """
    citation = CITATIONS["SSH-008"]
    interval = applied(index, "ClientAliveInterval")
    count = applied(index, "ClientAliveCountMax")
    out: List[Finding] = []
    interval_seconds: Optional[int] = None
    if interval is None:
        out.append(_mk(
            "SSH-008", Severity.MEDIUM,
            "ClientAliveInterval is not set; sshd keeps the session of a"
            " client that no longer answers",
            "ClientAliveInterval", path,
            "set ClientAliveInterval 300 (5 minutes)", citation,
        ))
    else:
        interval_seconds = _parse_time_spec(interval.value)
        if interval_seconds is None:
            # Unparseable duration: the operator's intent is undefined,
            # so the posture is not pinned. Parity with SSH-006 and
            # SSH-007, which flag unparseable values on their own
            # keywords.
            out.append(_mk(
                "SSH-008", Severity.MEDIUM,
                "ClientAliveInterval value is not a parseable duration: "
                + interval.value,
                interval, path,
                "set ClientAliveInterval 300 (5 minutes)", citation,
            ))
        elif interval_seconds == 0:
            out.append(_mk(
                "SSH-008", Severity.MEDIUM,
                "ClientAliveInterval is 0; sshd keeps the session of a"
                " client that no longer answers",
                interval, path,
                "set ClientAliveInterval 300 (5 minutes)", citation,
            ))
    if count is not None:
        try:
            cmax = int(count.value.split()[0])
        except (ValueError, IndexError):
            cmax = None
        if cmax is None:
            # Unparseable integer: parity with the SSH-006 branch that
            # flags a non-integer MaxAuthTries value.
            out.append(_mk(
                "SSH-008", Severity.MEDIUM,
                "ClientAliveCountMax value is not an integer: "
                + count.value,
                count, path,
                "set ClientAliveCountMax to 3 or less (and greater than 0)",
                citation,
            ))
        elif cmax == 0:
            # sshd_config(5): "Setting a zero ClientAliveCountMax
            # disables connection termination." The alive messages
            # still ride the connection, so a packet trace looks
            # healthy, but no missed reply ever drops the session.
            out.append(_mk(
                "SSH-008", Severity.MEDIUM,
                "ClientAliveCountMax is 0; sshd_config(5) documents this"
                " as disabling connection termination entirely, so"
                " ClientAliveInterval has no effect and sshd keeps the"
                " session of a client that no longer answers",
                count, path,
                "set ClientAliveCountMax to a positive value no greater"
                " than 3, the OpenSSH default",
                citation,
            ))
        elif cmax > 3:
            out.append(_mk(
                "SSH-008", Severity.MEDIUM,
                "ClientAliveCountMax is " + str(cmax) + " (threshold 3)",
                count, path,
                "lower ClientAliveCountMax to 3 or less", citation,
            ))
    return out


def _check_hostbased(index, path, content, options, context):
    d = applied(index, "HostbasedAuthentication")
    citation = CITATIONS["SSH-009"]
    if d is None:
        return []
    if value_truthy(d.value) is True:
        return [_mk(
            "SSH-009", Severity.HIGH,
            "HostbasedAuthentication is yes",
            d, path,
            "set HostbasedAuthentication no; host-based trust transfers"
            " authentication to the client host and is a lateral-movement"
            " enabler",
            citation,
        )]
    return []


def _check_ignore_rhosts(index, path, content, options, context):
    d = applied(index, "IgnoreRhosts")
    citation = CITATIONS["SSH-010"]
    if d is None:
        return [_mk(
            "SSH-010", Severity.MEDIUM,
            "IgnoreRhosts is not set; the OpenSSH default is yes, but the"
            " saved file does not pin it",
            "IgnoreRhosts", path,
            "set IgnoreRhosts yes", citation,
        )]
    v = value_truthy(d.value)
    if v is False:
        return [_mk(
            "SSH-010", Severity.MEDIUM,
            "IgnoreRhosts is no; .rhosts and .shosts files are honoured",
            d, path,
            "set IgnoreRhosts yes", citation,
        )]
    if d.value.strip().lower() == "shosts-only":
        return [_mk(
            "SSH-010", Severity.MEDIUM,
            "IgnoreRhosts is shosts-only; .shosts files are honoured",
            d, path,
            "set IgnoreRhosts yes", citation,
        )]
    return []


def _check_ciphers(index, path, content, options, context):
    return _check_algorithms(
        index, path,
        keyword="Ciphers",
        rule_id="SSH-011",
        clean=CLEAN_CIPHERS,
        weak=WEAK_CIPHERS,
        weak_prefixes=(),
        hint=(
            "replace with the Mozilla modern cipher set:"
            " chacha20-poly1305@openssh.com, aes256-gcm@openssh.com,"
            " aes128-gcm@openssh.com, aes256-ctr, aes192-ctr, aes128-ctr"
        ),
    )


def _check_macs(index, path, content, options, context):
    if applied(index, "MACs") is None:
        return [_mk(
            "SSH-012", Severity.INFO,
            "MACs is not set; the OpenSSH default list holds codes with"
            " SHA-1 and with a 64-bit tag",
            "MACs", path,
            "set MACs to the Mozilla modern MAC set", CITATIONS["SSH-012"],
        )]
    return _check_algorithms(
        index, path,
        keyword="MACs",
        rule_id="SSH-012",
        clean=CLEAN_MACS,
        weak=(),
        weak_prefixes=WEAK_MAC_PREFIXES,
        hint=(
            "replace with the Mozilla modern MAC set:"
            " hmac-sha2-512-etm@openssh.com,"
            " hmac-sha2-256-etm@openssh.com, umac-128-etm@openssh.com,"
            " hmac-sha2-512, hmac-sha2-256, umac-128@openssh.com"
        ),
    )


def _check_kex(index, path, content, options, context):
    return _check_algorithms(
        index, path,
        keyword="KexAlgorithms",
        rule_id="SSH-013",
        clean=CLEAN_KEX,
        weak=WEAK_KEX,
        weak_prefixes=WEAK_KEX_PREFIXES,
        hint=(
            "use only key-exchange methods accepted by this tool:"
            " mlkem768x25519-sha256, mlkem768nistp256-sha256,"
            " mlkem1024nistp384-sha384, sntrup761x25519-sha512,"
            " sntrup761x25519-sha512@openssh.com, curve25519-sha256,"
            " curve25519-sha256@libssh.org, ecdh-sha2-nistp256,"
            " ecdh-sha2-nistp384, ecdh-sha2-nistp521,"
            " diffie-hellman-group-exchange-sha256,"
            " diffie-hellman-group14-sha256,"
            " diffie-hellman-group16-sha512,"
            " diffie-hellman-group18-sha512"
        ),
    )


def _check_algorithms(
    index: Dict[str, List[Directive]],
    path: str,
    keyword: str,
    rule_id: str,
    clean: Set[str],
    weak: Tuple[str, ...],
    weak_prefixes: Tuple[str, ...],
    hint: str,
) -> List[Finding]:
    """Judge every algorithm that the list switches on.

    ``+list`` appends to the built-in defaults and ``^list`` puts names
    in front of them, so the named algorithms are in use and are judged
    like those of a plain list. ``-list`` only removes names. With any
    of the three the rest of the list is not visible in the file, which
    is noted at INFO.
    """
    d = applied(index, keyword)
    if d is None:
        return []
    citation = CITATIONS[rule_id]
    val = d.value.strip()
    prefix = val[0] if val.startswith(("+", "-", "^")) else ""
    names = [] if prefix == "-" else split_csv_or_space(val[len(prefix):])
    bad = [
        n for n in names if n in weak or n.startswith(weak_prefixes)
    ]
    unknown = [n for n in names if n not in clean and n not in bad]
    out: List[Finding] = []
    if bad:
        out.append(_mk(
            rule_id, Severity.HIGH,
            keyword + " enables weak algorithm(s): " + ", ".join(bad),
            d, path, hint, citation,
        ))
    if unknown:
        out.append(_mk(
            rule_id, Severity.MEDIUM,
            keyword + " names algorithm(s) that this tool lists neither"
            " as accepted nor as weak: " + ", ".join(unknown),
            d, path, hint, citation,
        ))
    if prefix:
        out.append(_mk(
            rule_id, Severity.INFO,
            keyword + " uses a prefix modifier (" + prefix
            + "); the rest of the list depends on the OpenSSH version"
            " and is not pinned in this file",
            d, path,
            "pin the full algorithm list explicitly to make the"
            " posture visible in the file",
            citation,
        ))
    return out


def _check_log_level(index, path, content, options, context):
    d = applied(index, "LogLevel")
    citation = CITATIONS["SSH-014"]
    if d is None:
        return []
    v = d.value.strip().upper()
    weak = {"QUIET", "FATAL", "ERROR"}
    if v in weak:
        return [_mk(
            "SSH-014", Severity.INFO,
            "LogLevel is " + v + "; authentication events may not be"
            " recorded",
            d, path,
            "set LogLevel INFO (or VERBOSE if key-fingerprint logging is"
            " a documented requirement)",
            citation,
        )]
    return []


def _check_use_pam(index, path, content, options, context):
    d = applied(index, "UsePAM")
    citation = CITATIONS["SSH-015"]
    if d is None:
        return [_mk(
            "SSH-015", Severity.INFO,
            "UsePAM is not set; the OpenSSH default is no",
            "UsePAM", path,
            "set UsePAM yes if the system has PAM", citation,
        )]
    if value_truthy(d.value) is False:
        return [_mk(
            "SSH-015", Severity.MEDIUM,
            "UsePAM is no; PAM-mediated controls (account lockout,"
            " session recording) are bypassed",
            d, path,
            "set UsePAM yes unless there is a documented reason to"
            " bypass PAM",
            citation,
        )]
    return []


# sshd adds a second line of these keywords to a list instead of
# ignoring it. In PerSourcePenalties every penalty is a setting of its
# own, and in RekeyLimit the size and the time are. Include and Match are
# not settings.
_REPEATABLE = {
    "port", "listenaddress", "hostkey", "hostcertificate", "acceptenv",
    "allowusers", "denyusers", "allowgroups", "denygroups",
    "persourcepenalties", "rekeylimit", "include", "match",
}

# sshd applies the first value of a setting. For these it applied the last
# one, up to and including the version of OpenSSH that stands here.
_LAST_LINE_UNTIL = {
    "fingerprinthash": "10.6",
    "ipqos": "10.2",
    "maxstartups": "10.0",
    "persourcemaxstartups": "9.4",
    "persourcenetblocksize": "10.0",
    "streamlocalbindmask": "10.5",
}

# "sshd -T" prints the settings in force. These are some of those that it
# always prints and that hardly any configuration file sets all at once.
_EFFECTIVE = {
    "addressfamily", "authorizedkeysfile", "chrootdirectory", "ciphers",
    "clientalivecountmax", "clientaliveinterval", "forcecommand",
    "ignorerhosts", "ipqos", "kexalgorithms", "logingracetime", "macs",
    "maxauthtries", "maxsessions", "maxstartups", "permitrootlogin",
    "permittunnel", "port", "rekeylimit", "streamlocalbindmask",
    "strictmodes", "versionaddendum", "x11displayoffset",
}


def is_effective_output(directives: List[Directive], content: str) -> bool:
    """True for the saved output of ``sshd -T`` or ``sshd -G``. It has no
    comment, no Include and no Match, and every line of it counts.
    """
    names = {d.keyword.lower() for d in directives}
    return (names >= _EFFECTIVE and not names & {"include", "match"}
            and not any(line.lstrip().startswith("#")
                        for line in content.split("\n")))


def _check_repeated_keyword(index, path, content, options, context):
    """Report every line that sshd ignores because an earlier line
    already set the keyword.

    A Match block that every connection satisfies overrides the global
    section, so for the settings that sshd accepts there the two are
    counted apart.
    """
    directives = context.get("directives")
    if directives is None:
        directives = sorted(
            (d for ds in index.values() for d in ds), key=lambda d: d.line)
    if is_effective_output(directives, content):
        return []
    counted: Dict[Tuple[str, ...], Directive] = {}
    weights: Dict[Tuple[str, Tuple[str, ...]], Tuple[int, int]] = {}

    def weight(chosen: Directive) -> Tuple[int, int]:
        """How many findings the configuration has with this line."""
        key = (chosen.keyword, chosen.args)
        if key not in weights:
            trial = dict(index)
            trial[chosen.keyword] = [
                replace(chosen, reach=GLOBAL, block=None)]
            found = [
                f.severity for rule in REGISTRY if rule.id != "SSH-016"
                for f in rule.check(trial, path, "", options, {})]
            weights[key] = (
                found.count(Severity.HIGH), found.count(Severity.MEDIUM))
        return weights[key]

    out: List[Finding] = []
    for d in directives:
        name = d.keyword.lower()
        if d.reach == SOME or name in _REPEATABLE:
            continue
        section = GLOBAL
        if d.reach != GLOBAL and name in MATCH_KEYWORDS:
            section = EVERYONE
        elif d.reach == EVERYONE:
            continue  # sshd refuses this keyword there
        key: Tuple[str, ...] = (section, name)
        if name == "subsystem":
            # Each subsystem name is a setting of its own.
            key += d.args[:1]
        first = counted.setdefault(key, d)
        if (first.path, first.line) == (d.path, d.line):
            continue  # the line itself, or its file is included twice
        same = _same_value(d.args, first.args)
        if same and d.spelled.lower() != first.spelled.lower():
            continue  # the old name and the new one, for servers of any age
        if name == "unusedconnectiontimeout" and d.value.lower() == "none":
            continue  # this value counts in every line
        line = _line(first, d.path)
        effect = (
            "sshd applies " + line + " (" + first.value
            + "); this line has no effect")
        if name in _LAST_LINE_UNTIL:
            effect = (
                "already set in " + line + " (" + first.value
                + "); up to OpenSSH " + _LAST_LINE_UNTIL[name]
                + " the last line counts, later the first one")
        elif name == "subsystem":
            effect = (
                "this subsystem is already set in " + line + " ("
                + first.value + "); before OpenSSH 9.5 sshd refuses to"
                " start, later this line has no effect")
        if name == "subsystem":
            severity = Severity.MEDIUM
        elif same:
            severity = Severity.INFO
        elif d.path != first.path and not (
                weight(d) != weight(first) if name in _LAST_LINE_UNTIL
                else weight(d) < weight(first)):
            # Drop-in files are there to override lines of other files.
            # It matters only if the ignored line is the stricter one.
            severity = Severity.INFO
        else:
            severity = Severity.MEDIUM
        out.append(_mk(
            "SSH-016", severity,
            effect,
            d, path,
            "remove this line" if d.args == first.args else
            "keep one line per keyword: remove this line, or change "
            + line + " if this value is the intended one",
            CITATIONS["SSH-016"],
        ))
    return out


def _same_value(a: Tuple[str, ...], b: Tuple[str, ...]) -> bool:
    """sshd does not care about upper and lower case in words like yes."""
    words = ("yes", "no", "none", "any")
    return a == b or (
        [x.lower() for x in a] == [x.lower() for x in b]
        and all(x.lower() in words for x in a))


def _check_pam_passwords(index, path, content, options, context):
    """Passwords are switched off for the method "password", but PAM asks
    for the same password through the keyboard-interactive method.
    """
    pam = applied(index, "UsePAM")
    if pam is not None and value_truthy(pam.value) is not True:
        return []
    password = applied(index, "PasswordAuthentication")
    if password is None or value_truthy(password.value) is not False:
        return []  # SSH-002 reports that
    if not _sufficient(index, "keyboard-interactive"):
        return []
    d = applied(index, "KbdInteractiveAuthentication")
    if d is not None and value_truthy(d.value) is False:
        return []
    message = "KbdInteractiveAuthentication is " + (
        "not set and the OpenSSH default is yes" if d is None else d.value)
    if pam is None:
        message += (
            "; if UsePAM is yes by default, as on FreeBSD, the"
            " keyboard-interactive method accepts passwords, although"
            " PasswordAuthentication is no")
    else:
        message += (
            "; with UsePAM yes the keyboard-interactive method accepts the"
            " same passwords, although PasswordAuthentication is no")
    hint = (
        "set KbdInteractiveAuthentication no (before OpenSSH 8.7:"
        " ChallengeResponseAuthentication no)")
    methods = applied(index, "AuthenticationMethods")
    if methods is not None and "keyboard" in methods.value.lower():
        # sshd does not start if a listed method is switched off.
        hint += (
            " and take keyboard-interactive out of AuthenticationMethods in "
            + _line(methods, path))
    hint += (
        "; if PAM asks for a second factor, set AuthenticationMethods"
        " publickey,keyboard-interactive instead")
    return [_mk(
        "SSH-017", Severity.INFO if pam is None else Severity.HIGH, message,
        d or "KbdInteractiveAuthentication", path, hint,
        CITATIONS["SSH-017"],
    )]


def _sufficient(index, method: str) -> bool:
    """True if this method alone can complete a login, as far as
    AuthenticationMethods is concerned.
    """
    d = applied(index, "AuthenticationMethods")
    if d is None or not d.args:
        return True
    for alternative in d.args:
        methods = {
            m.split(":")[0].strip().lower() for m in alternative.split(",")}
        if methods in ({"any"}, {method}):
            return True
    return False


def _check_user_environment(index, path, content, options, context):
    d = applied(index, "PermitUserEnvironment")
    if d is None or value_truthy(d.value) is False:
        return []
    names = "environment variables of their session, such as LD_PRELOAD"
    if value_truthy(d.value) is not True:
        patterns = d.value.split(",")
        names = "these environment variables of their session"
        if any(_name_match("LD_PRELOAD", p) for p in patterns) and not any(
                _name_match("LD_PRELOAD", p[1:]) for p in patterns
                if p.startswith("!")):
            names += ", also LD_PRELOAD"
    return [_mk(
        "SSH-018", Severity.MEDIUM,
        "PermitUserEnvironment is " + d.value + "; users can set " + names,
        d, path,
        "set PermitUserEnvironment no", CITATIONS["SSH-018"],
    )]


def _forwarding_disabled(index) -> bool:
    d = applied(index, "DisableForwarding")
    return d is not None and value_truthy(d.value) is True


def _still_open(index, version: str) -> str:
    """Older versions do not obey DisableForwarding everywhere."""
    if not _forwarding_disabled(index):
        return ""
    return "; DisableForwarding stops it only since OpenSSH " + version


def _check_tcp_forwarding(index, path, content, options, context):
    if _forwarding_disabled(index):
        return []
    d = applied(index, "AllowTcpForwarding")
    if d is None:
        return [_mk(
            "SSH-019", Severity.INFO,
            "AllowTcpForwarding is not set; the OpenSSH default is yes",
            "AllowTcpForwarding", path,
            "set DisableForwarding yes, or AllowTcpForwarding no",
            CITATIONS["SSH-019"],
        )]
    if value_truthy(d.value) is False:
        return []
    effect = "a login can reach other hosts through this server"
    if d.value.strip().lower() == "remote":
        effect = "a login can open ports on this server that lead to its side"
    return [_mk(
        "SSH-019", Severity.MEDIUM,
        "AllowTcpForwarding is " + d.value + "; " + effect,
        d, path,
        "set DisableForwarding yes, or AllowTcpForwarding no, unless"
        " forwarding is a documented requirement",
        CITATIONS["SSH-019"],
    )]


def _check_gateway_ports(index, path, content, options, context):
    if _forwarding_disabled(index):
        return []
    tcp = applied(index, "AllowTcpForwarding")
    if tcp is not None and tcp.value.strip().lower() in ("no", "local"):
        return []  # there are no remote forwardings that could be opened
    d = applied(index, "GatewayPorts")
    if d is None or value_truthy(d.value) is False:
        return []
    return [_mk(
        "SSH-020", Severity.MEDIUM,
        "GatewayPorts is " + d.value + "; other hosts can connect to ports"
        " that a client forwards",
        d, path,
        "set GatewayPorts no", CITATIONS["SSH-020"],
    )]


def _check_permit_tunnel(index, path, content, options, context):
    d = applied(index, "PermitTunnel")
    if d is None or value_truthy(d.value) is False:
        return []
    return [_mk(
        "SSH-021", Severity.MEDIUM,
        "PermitTunnel is " + d.value + "; a login can connect networks"
        " through a tun device" + _still_open(index, "10.4"),
        d, path,
        "set PermitTunnel no", CITATIONS["SSH-021"],
    )]


def _check_max_startups(index, path, content, options, context):
    """CIS asks for 10:30:60 or stricter. Up to OpenSSH 10.0 the last
    line counts, later the first one, so both are judged.
    """
    citation = CITATIONS["SSH-022"]
    hint = "set MaxStartups 10:30:60"
    lines = [
        d for d in index.get("MaxStartups", []) if d.reach in (GLOBAL, ALL)]
    if not lines:
        return [_mk(
            "SSH-022", Severity.MEDIUM,
            "MaxStartups is not set; the OpenSSH default is 10:30:100",
            "MaxStartups", path, hint, citation,
        )]
    return [
        _mk("SSH-022", Severity.MEDIUM, problem, d, path, hint, citation)
        for d in dict.fromkeys((lines[0], lines[-1]))
        for problem in _startups_problem(d.value.strip())
    ]


def _startups_problem(value: str) -> List[str]:
    """start:rate:full, or a single number for start and full."""
    parts = value.split(":")
    if (len(parts) not in (1, 3)
            or not all(re.fullmatch("[0-9]{1,9}", p) for p in parts)):
        return ["MaxStartups has an unrecognised value: " + value]
    numbers = [int(p) for p in parts]
    too_high = []
    if numbers[0] > 10:
        too_high.append("start is " + str(numbers[0]) + " (threshold 10)")
    if numbers[-1] > 60:
        too_high.append("full is " + str(numbers[-1]) + " (threshold 60)")
    if len(numbers) == 3 and numbers[1] < 30:
        too_high.append(
            "rate is " + str(numbers[1]) + " (at least 30 is expected)")
    if not too_high:
        return []
    return ["MaxStartups is " + value + ": " + ", ".join(too_high)]


def _check_max_sessions(index, path, content, options, context):
    d = applied(index, "MaxSessions")
    if d is None:
        return []
    value = d.value.strip()
    if re.fullmatch("[0-9]{1,9}", value) and int(value) <= 10:
        return []
    return [_mk(
        "SSH-023", Severity.INFO,
        "MaxSessions is " + d.value + " (threshold 10)",
        d, path,
        "set MaxSessions to 10 or less", CITATIONS["SSH-023"],
    )]


def _check_access_lists(index, path, content, options, context):
    names = ("AllowUsers", "AllowGroups", "DenyUsers", "DenyGroups")
    if any(_collected(index, name) for name in names[2:]):
        return []
    # A list with * lets everyone in, whatever else it names.
    allowed = [_collected(index, name) for name in names[:2]]
    if any(names_ and "*" not in names_ for names_ in allowed):
        return []
    return [_mk(
        "SSH-024", Severity.INFO,
        "none of " + ", ".join(names) + " keeps anyone out; every account"
        " may log in",
        "AllowGroups", path,
        "name the accounts or groups that may log in, for example with"
        " AllowGroups",
        CITATIONS["SSH-024"],
    )]


def _collected(index, keyword: str) -> List[str]:
    """All arguments of a setting that adds up. The list in a Match block
    for everyone replaces the global one.
    """
    found = index.get(keyword, [])
    in_blocks = [a for d in found if d.reach in (ALL, EVERYONE) for a in d.args]
    return in_blocks or [
        a for d in found if d.reach == GLOBAL for a in d.args]


_KEY_LISTS = (
    "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms",
    "HostbasedAcceptedAlgorithms", "CASignatureAlgorithms",
)


def _check_old_key_types(index, path, content, options, context):
    """These four lists may name key types with the wildcards * and ?."""
    out: List[Finding] = []
    for keyword in _KEY_LISTS:
        d = applied(index, keyword)
        if d is None or d.value.strip().startswith("-"):
            continue
        weak = [
            name for name in split_csv_or_space(d.value.strip().lstrip("+^"))
            if any(_name_match(w, name) for w in WEAK_KEY_TYPES)
        ]
        if weak:
            out.append(_mk(
                "SSH-025", Severity.HIGH,
                keyword + " accepts old key type(s): " + ", ".join(weak),
                d, path,
                "name rsa-sha2-512,rsa-sha2-256 in place of ssh-rsa"
                " (signatures with SHA-1), which keeps RSA keys working,"
                " and leave ssh-dss (DSA) out; if the line only adds old"
                " types after + or ^, delete it",
                CITATIONS["SSH-025"],
            ))
    return out


def _check_strict_modes(index, path, content, options, context):
    d = applied(index, "StrictModes")
    if d is None or value_truthy(d.value) is not False:
        return []
    return [_mk(
        "SSH-026", Severity.MEDIUM,
        "StrictModes is no; sshd accepts key files that other users can"
        " change",
        d, path,
        "set StrictModes yes", CITATIONS["SSH-026"],
    )]


# ---------------------------------------------------------------------------
# Small helpers used above.
# ---------------------------------------------------------------------------

def _name_match(name: str, pattern: str) -> bool:
    """Match a name against a pattern of ssh_config(5), PATTERNS."""
    return wildcard_match(name, [
        None if ch == "*" else (lambda c: True) if ch == "?" else ch.__eq__
        for ch in pattern
    ])


def _parse_time_spec(value: str) -> Optional[int]:
    """Parse an sshd_config time duration into seconds.

    sshd_config documents a duration spec: an integer suffixed by one
    of s / m / h / d / w, or a bare integer (seconds). Values can be
    concatenated (e.g. '1h30m'). Return None on parse failure.
    """
    value = value.strip()
    if not value:
        return None
    total = 0
    i = 0
    saw_any = False
    while i < len(value):
        j = i
        while j < len(value) and value[j] in "0123456789":
            j += 1
        if j == i or j - i > 10:
            return None
        n = int(value[i:j])
        unit = ""
        if j < len(value) and value[j].isalpha():
            unit = value[j].lower()
            j += 1
        multiplier = {
            "": 1, "s": 1, "m": 60, "h": 3600,
            "d": 86400, "w": 604800,
        }.get(unit)
        if multiplier is None:
            return None
        total += n * multiplier
        saw_any = True
        i = j
    return total if saw_any else None


# ---------------------------------------------------------------------------
# The registry. Order matters: the shared contract tests assert the
# first rule is SSH-001.
# ---------------------------------------------------------------------------

REGISTRY: List[Rule] = [
    Rule(
        id="SSH-001",
        severity=Severity.HIGH,
        title="PermitRootLogin is yes (or unspecified)",
        description=(
            "Direct root SSH login is the single most-attacked remote"
            " surface on Linux; the saved file must pin the posture."
        ),
        citation=CITATIONS["SSH-001"],
        check=_check_permit_root_login,
    ),
    Rule(
        id="SSH-002",
        severity=Severity.HIGH,
        title="PasswordAuthentication is yes (or unspecified)",
        description=(
            "Passwords over SSH are the primary brute-force target on"
            " internet-facing servers; key-only authentication closes"
            " it."
        ),
        citation=CITATIONS["SSH-002"],
        check=_check_password_authentication,
    ),
    Rule(
        id="SSH-003",
        severity=Severity.HIGH,
        title="PermitEmptyPasswords is yes",
        description=(
            "Empty-password accounts can be reached from the network;"
            " empty passwords are categorically forbidden."
        ),
        citation=CITATIONS["SSH-003"],
        check=_check_permit_empty_passwords,
    ),
    Rule(
        id="SSH-004",
        severity=Severity.HIGH,
        title="Protocol declares SSH protocol 1",
        description=(
            "SSH protocol 1 is cryptographically broken; a saved file"
            " that declares it is a hard misconfiguration."
        ),
        citation=CITATIONS["SSH-004"],
        check=_check_protocol,
    ),
    Rule(
        id="SSH-005",
        severity=Severity.MEDIUM,
        title="X11Forwarding is yes",
        description=(
            "Whoever gets around the file permissions on the server can"
            " read keystrokes and screen content of the client through"
            " the forwarded display."
        ),
        citation=CITATIONS["SSH-005"],
        check=_check_x11_forwarding,
    ),
    Rule(
        id="SSH-006",
        severity=Severity.MEDIUM,
        title="MaxAuthTries exceeds 4",
        description=(
            "Each additional attempt enlarges the brute-force surface"
            " per TCP connection; CIS requires <=4."
        ),
        citation=CITATIONS["SSH-006"],
        check=_check_max_auth_tries,
    ),
    Rule(
        id="SSH-007",
        severity=Severity.MEDIUM,
        title="LoginGraceTime exceeds 60s (or is unlimited)",
        description=(
            "Longer grace times let unauthenticated connections hold"
            " file descriptors, enabling a slow-exhaustion DoS surface."
        ),
        citation=CITATIONS["SSH-007"],
        check=_check_login_grace_time,
    ),
    Rule(
        id="SSH-008",
        severity=Severity.MEDIUM,
        title="ClientAlive settings keep dead sessions open",
        description=(
            "With ClientAliveInterval 0 or missing, or with"
            " ClientAliveCountMax 0, sshd keeps the session of a client"
            " that no longer answers. The limit of 3 for"
            " ClientAliveCountMax is the OpenSSH default and this lab's"
            " policy. A client that answers stays connected in any case."
        ),
        citation=CITATIONS["SSH-008"],
        check=_check_client_alive,
    ),
    Rule(
        id="SSH-009",
        severity=Severity.HIGH,
        title="HostbasedAuthentication is yes",
        description=(
            "Host-based trust transfers authentication to the client"
            " host and is a documented lateral-movement enabler."
        ),
        citation=CITATIONS["SSH-009"],
        check=_check_hostbased,
    ),
    Rule(
        id="SSH-010",
        severity=Severity.MEDIUM,
        title="IgnoreRhosts is no (or unspecified)",
        description=(
            "Honouring .rhosts / .shosts widens the trust surface to"
            " every user's home directory. It takes effect together with"
            " HostbasedAuthentication."
        ),
        citation=CITATIONS["SSH-010"],
        check=_check_ignore_rhosts,
    ),
    Rule(
        id="SSH-011",
        severity=Severity.HIGH,
        title="Ciphers enables a weak or unknown cipher",
        description=(
            "CBC-mode, 3DES and arcfour ciphers are cryptographically"
            " deprecated (HIGH). A name that this tool does not know is"
            " MEDIUM. The accepted names are Mozilla's Modern list."
        ),
        citation=CITATIONS["SSH-011"],
        check=_check_ciphers,
    ),
    Rule(
        id="SSH-012",
        severity=Severity.HIGH,
        title="MACs enables a weak or unknown MAC",
        description=(
            "MACs built on MD5, SHA-1, RIPEMD-160 or a 64-bit tag are"
            " cryptographically weak (HIGH). A name that this tool does"
            " not know is MEDIUM. The accepted names are Mozilla's"
            " Modern list."
        ),
        citation=CITATIONS["SSH-012"],
        check=_check_macs,
    ),
    Rule(
        id="SSH-013",
        severity=Severity.HIGH,
        title="KexAlgorithms enables a weak or unknown method",
        description=(
            "SHA-1-based KEX methods (group1-sha1, group14-sha1,"
            " group-exchange-sha1) are deprecated (HIGH). A name that"
            " this tool does not know is MEDIUM. The accepted names are"
            " Mozilla's Modern list, further RFC 9142 methods and the"
            " OpenSSH defaults."
        ),
        citation=CITATIONS["SSH-013"],
        check=_check_kex,
    ),
    Rule(
        id="SSH-014",
        severity=Severity.INFO,
        title="LogLevel is below INFO",
        description=(
            "At QUIET / FATAL / ERROR, authentication events may not"
            " be recorded, breaking the audit trail."
        ),
        citation=CITATIONS["SSH-014"],
        check=_check_log_level,
    ),
    Rule(
        id="SSH-015",
        severity=Severity.MEDIUM,
        title="UsePAM is no",
        description=(
            "Disabling PAM bypasses lockout, session recording, and"
            " account-expiry controls that live in PAM, not sshd."
        ),
        citation=CITATIONS["SSH-015"],
        check=_check_use_pam,
    ),
    Rule(
        id="SSH-016",
        severity=Severity.MEDIUM,
        title="A repeated keyword has no effect",
        description=(
            "sshd applies the first value it obtains for a keyword and"
            " ignores later ones, so a hardening line further down"
            " changes nothing. A repetition with the same value is INFO."
        ),
        citation=CITATIONS["SSH-016"],
        check=_check_repeated_keyword,
    ),
    Rule(
        id="SSH-017",
        severity=Severity.HIGH,
        title="Passwords are still accepted through PAM",
        description=(
            "With UsePAM yes the keyboard-interactive method asks for the"
            " same passwords as the password method. PasswordAuthentication"
            " no alone does not switch password logins off."
        ),
        citation=CITATIONS["SSH-017"],
        check=_check_pam_passwords,
    ),
    Rule(
        id="SSH-018",
        severity=Severity.MEDIUM,
        title="PermitUserEnvironment is not no",
        description=(
            "Users can set environment variables for their session and so"
            " get around access restrictions."
        ),
        citation=CITATIONS["SSH-018"],
        check=_check_user_environment,
    ),
    Rule(
        id="SSH-019",
        severity=Severity.MEDIUM,
        title="TCP forwarding is allowed",
        description=(
            "A login can reach other hosts through the server. INFO if"
            " the setting is missing, because the default is yes. Not"
            " judged if DisableForwarding is yes."
        ),
        citation=CITATIONS["SSH-019"],
        check=_check_tcp_forwarding,
    ),
    Rule(
        id="SSH-020",
        severity=Severity.MEDIUM,
        title="GatewayPorts opens forwarded ports to other hosts",
        description=(
            "With yes or clientspecified, remote forwardings listen on"
            " more than the loopback address. Not judged if"
            " DisableForwarding is yes or if AllowTcpForwarding is no or"
            " local."
        ),
        citation=CITATIONS["SSH-020"],
        check=_check_gateway_ports,
    ),
    Rule(
        id="SSH-021",
        severity=Severity.MEDIUM,
        title="PermitTunnel allows tun device forwarding",
        description=(
            "A login can connect networks through the server. Also judged"
            " if DisableForwarding is yes, which stops tunnels only since"
            " OpenSSH 10.4."
        ),
        citation=CITATIONS["SSH-021"],
        check=_check_permit_tunnel,
    ),
    Rule(
        id="SSH-022",
        severity=Severity.MEDIUM,
        title="MaxStartups is missing or weaker than 10:30:60",
        description=(
            "Many connections that never log in can keep others out. The"
            " OpenSSH default is 10:30:100."
        ),
        citation=CITATIONS["SSH-022"],
        check=_check_max_startups,
    ),
    Rule(
        id="SSH-023",
        severity=Severity.INFO,
        title="MaxSessions exceeds 10",
        description=(
            "One connection can open more sessions than CIS recommends."
        ),
        citation=CITATIONS["SSH-023"],
        check=_check_max_sessions,
    ),
    Rule(
        id="SSH-024",
        severity=Severity.INFO,
        title="No access list",
        description=(
            "None of AllowUsers, AllowGroups, DenyUsers and DenyGroups"
            " keeps anyone out, so every account may log in."
        ),
        citation=CITATIONS["SSH-024"],
        check=_check_access_lists,
    ),
    Rule(
        id="SSH-025",
        severity=Severity.HIGH,
        title="An old key type is accepted",
        description=(
            "ssh-rsa stands for signatures with SHA-1, ssh-dss for DSA."
            " Judged in HostKeyAlgorithms, PubkeyAcceptedAlgorithms,"
            " HostbasedAcceptedAlgorithms and CASignatureAlgorithms."
        ),
        citation=CITATIONS["SSH-025"],
        check=_check_old_key_types,
    ),
    Rule(
        id="SSH-026",
        severity=Severity.MEDIUM,
        title="StrictModes is no",
        description=(
            "sshd does not check whether other users can change the files"
            " that decide who may log in."
        ),
        citation=CITATIONS["SSH-026"],
        check=_check_strict_modes,
    ),
]


def run_all(
    directives: List[Directive],
    content: str,
    path: str,
    options: Options,
) -> List[Finding]:
    """Run every enabled rule once over the directive index.

    INFO findings are dropped unless ``strict`` or ``include_info`` asks
    for them, whatever the severity of the rule that made them.
    """
    index = index_by_keyword(directives)
    out: List[Finding] = []
    context: dict = {"directives": directives}
    for rule in REGISTRY:
        if not options.rule_enabled(rule.id):
            continue
        try:
            out.extend(rule.check(index, path, content, options, context))
        except Exception as e:
            # A rule bug must not hide the other findings; report that
            # the scan is incomplete.
            out.append(_mk(
                rule.id, Severity.HIGH,
                "rule crashed: " + repr(e),
                "", path,
                "this is a sshdcheck bug; please report it with the"
                " input that triggered it",
                rule.citation,
            ))
    if not (options.strict or options.include_info):
        out = [f for f in out if f.severity is not Severity.INFO]
    out.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return out


__all__ = ["Rule", "Check", "REGISTRY", "is_effective_output", "run_all"]
