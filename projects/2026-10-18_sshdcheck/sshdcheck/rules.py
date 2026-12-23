"""Rule registry for sshdcheck.

Sixteen hardening-posture rules on the sshd_config directive surface,
each citing the public control it implements. Rule IDs use the ``SSH-``
prefix; the lab-wide shared surface exposes this list as ``ALL_RULES``.

Rules are grounded in three public sources:

  * CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0, section 5.1 (Configure
    SSH Server) - the per-directive hardening settings most rules here
    are anchored on. Every CIS number in this file belongs to that
    edition.
  * Mozilla OpenSSH Guidelines (infosec.mozilla.org/guidelines/openssh)
    - the Modern lists that SSH-011, SSH-012 and SSH-013 start from.
    SSH-013 also follows RFC 9142 and the OpenSSH defaults.
  * NIST SP 800-53 revision 5 - AC-17 (Remote Access), IA-2 (Identifier
    and Authentication), SC-8 (Transmission Confidentiality).

The rules capture SHAPE defects visible in the operator's saved file;
they do not test a live sshd server. A clean run is origin-valid, not
verified-safe.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Set, Tuple

from .parse import (
    Directive,
    first_global,
    index_by_keyword,
    split_csv_or_space,
    value_truthy,
)
from .types import Finding, Options, Severity


# A check receives the index of global directives (keyword ->
# ordered list), the raw text (unused by most rules but passed for
# future rules), the path label, options, and the context dict (for
# tools that need to share state across rules). It returns zero or
# more Findings.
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
        "sshd_config(5); NIST SP 800-63B (August 2025) section 3.1.1"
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


# ---------------------------------------------------------------------------
# Rule check implementations.
# ---------------------------------------------------------------------------

def _mk(
    rule_id: str,
    severity: Severity,
    message: str,
    directive: str,
    line: int,
    path: str,
    hint: str,
    citation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        directive=directive,
        line=line,
        path=path,
        hint=hint,
        citation=citation,
    )


def _check_permit_root_login(index, path, content, options, context):
    d = first_global(index, "PermitRootLogin")
    citation = CITATIONS["SSH-001"]
    if d is None:
        # OpenSSH's compiled default has drifted across versions; a
        # saved file that omits it is a HIGH finding because the
        # posture is unspecified in the operator's own artifact.
        return [_mk(
            "SSH-001", Severity.HIGH,
            "PermitRootLogin is not set; the saved file does not pin"
            " a posture",
            "PermitRootLogin", 0, path,
            "set PermitRootLogin no, or 'prohibit-password' only if"
            " key-only root login is a documented requirement",
            citation,
        )]
    v = d.value.strip().lower()
    if v == "yes":
        return [_mk(
            "SSH-001", Severity.HIGH,
            "PermitRootLogin is yes",
            "PermitRootLogin", d.line, path,
            "set PermitRootLogin no; require login as a regular user"
            " followed by sudo",
            citation,
        )]
    if v in ("without-password", "prohibit-password"):
        return [_mk(
            "SSH-001", Severity.MEDIUM,
            "PermitRootLogin is " + v + "; direct root login remains"
            " enabled, keyed-only",
            "PermitRootLogin", d.line, path,
            "set PermitRootLogin no unless key-only root login is a"
            " documented requirement",
            citation,
        )]
    if v == "forced-commands-only":
        return [_mk(
            "SSH-001", Severity.INFO,
            "PermitRootLogin is forced-commands-only; root can still log"
            " in with a key that is bound to a command",
            "PermitRootLogin", d.line, path,
            "set PermitRootLogin no if your policy forbids every form of"
            " root login",
            citation,
        )]
    if v == "no":
        return []
    return [_mk(
        "SSH-001", Severity.MEDIUM,
        "PermitRootLogin has an unrecognised value: " + d.value,
        "PermitRootLogin", d.line, path,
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
    d = first_global(index, "AuthenticationMethods")
    if d is None or not d.args:
        return False
    methods = {
        method.split(":")[0].strip().lower()
        for alternative in d.args
        for method in alternative.split(",")
    }
    return not methods & {"password", "keyboard-interactive", "any"}


def _check_password_authentication(index, path, content, options, context):
    d = first_global(index, "PasswordAuthentication")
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
            "PasswordAuthentication", 0, path,
            "set PasswordAuthentication no and rely on PubkeyAuthentication",
            citation,
        )]
    v = value_truthy(d.value)
    if v is True:
        return [_mk(
            "SSH-002", Severity.HIGH,
            "PasswordAuthentication is yes",
            "PasswordAuthentication", d.line, path,
            "set PasswordAuthentication no and rely on PubkeyAuthentication;"
            " passwords over SSH are the primary brute-force surface",
            citation,
        )]
    if v is False:
        return []
    return [_mk(
        "SSH-002", Severity.MEDIUM,
        "PasswordAuthentication has an unrecognised value: " + d.value,
        "PasswordAuthentication", d.line, path,
        "set PasswordAuthentication no", citation,
    )]


def _check_permit_empty_passwords(index, path, content, options, context):
    d = first_global(index, "PermitEmptyPasswords")
    citation = CITATIONS["SSH-003"]
    if d is None:
        # Default is no; absent is fine but we still note at INFO under strict.
        return []
    v = value_truthy(d.value)
    if v is True:
        return [_mk(
            "SSH-003", Severity.HIGH,
            "PermitEmptyPasswords is yes",
            "PermitEmptyPasswords", d.line, path,
            "set PermitEmptyPasswords no", citation,
        )]
    return []


def _check_protocol(index, path, content, options, context):
    d = first_global(index, "Protocol")
    citation = CITATIONS["SSH-004"]
    if d is None:
        return []
    tokens = {t.strip() for t in d.value.replace(",", " ").split()}
    if "1" in tokens:
        return [_mk(
            "SSH-004", Severity.HIGH,
            "Protocol declares SSH protocol 1 (" + d.value + ")",
            "Protocol", d.line, path,
            "remove '1' and leave only '2'; SSH 1 is cryptographically"
            " broken and no modern sshd honours it",
            citation,
        )]
    return []


def _check_x11_forwarding(index, path, content, options, context):
    d = first_global(index, "X11Forwarding")
    citation = CITATIONS["SSH-005"]
    if d is None:
        return []
    v = value_truthy(d.value)
    if v is True:
        return [_mk(
            "SSH-005", Severity.MEDIUM,
            "X11Forwarding is yes",
            "X11Forwarding", d.line, path,
            "set X11Forwarding no unless the host explicitly exports X;"
            " a compromised client can hijack keystrokes through the"
            " forwarded display",
            citation,
        )]
    return []


def _check_max_auth_tries(index, path, content, options, context):
    d = first_global(index, "MaxAuthTries")
    citation = CITATIONS["SSH-006"]
    if d is None:
        return [_mk(
            "SSH-006", Severity.MEDIUM,
            "MaxAuthTries is not set; the OpenSSH default is 6",
            "MaxAuthTries", 0, path,
            "set MaxAuthTries to 4 or less", citation,
        )]
    try:
        n = int(d.value.split()[0])
    except (ValueError, IndexError):
        return [_mk(
            "SSH-006", Severity.MEDIUM,
            "MaxAuthTries value is not an integer: " + d.value,
            "MaxAuthTries", d.line, path,
            "set MaxAuthTries to 4 or less", citation,
        )]
    if n > 4:
        return [_mk(
            "SSH-006", Severity.MEDIUM,
            "MaxAuthTries is " + str(n) + " (threshold 4)",
            "MaxAuthTries", d.line, path,
            "lower MaxAuthTries to 4 or less to shrink the brute-force"
            " surface per TCP connection",
            citation,
        )]
    return []


def _check_login_grace_time(index, path, content, options, context):
    d = first_global(index, "LoginGraceTime")
    citation = CITATIONS["SSH-007"]
    if d is None:
        return [_mk(
            "SSH-007", Severity.MEDIUM,
            "LoginGraceTime is not set; the OpenSSH default is 120s",
            "LoginGraceTime", 0, path,
            "set LoginGraceTime 60 or lower", citation,
        )]
    seconds = _parse_time_spec(d.value)
    if seconds is None:
        return [_mk(
            "SSH-007", Severity.MEDIUM,
            "LoginGraceTime value is not a parseable duration: " + d.value,
            "LoginGraceTime", d.line, path,
            "set LoginGraceTime 60", citation,
        )]
    if seconds == 0:
        return [_mk(
            "SSH-007", Severity.HIGH,
            "LoginGraceTime is 0 (unlimited); unauthenticated connections"
            " can hold file descriptors indefinitely",
            "LoginGraceTime", d.line, path,
            "set LoginGraceTime 60", citation,
        )]
    if seconds > 60:
        return [_mk(
            "SSH-007", Severity.MEDIUM,
            "LoginGraceTime is " + str(seconds) + "s (threshold 60s)",
            "LoginGraceTime", d.line, path,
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
    interval = first_global(index, "ClientAliveInterval")
    count = first_global(index, "ClientAliveCountMax")
    out: List[Finding] = []
    interval_seconds: Optional[int] = None
    if interval is None:
        out.append(_mk(
            "SSH-008", Severity.MEDIUM,
            "ClientAliveInterval is not set; idle sessions can persist"
            " indefinitely",
            "ClientAliveInterval", 0, path,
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
                "ClientAliveInterval", interval.line, path,
                "set ClientAliveInterval 300 (5 minutes)", citation,
            ))
        elif interval_seconds == 0:
            out.append(_mk(
                "SSH-008", Severity.MEDIUM,
                "ClientAliveInterval is 0; idle sessions can persist"
                " indefinitely",
                "ClientAliveInterval", interval.line, path,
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
                "ClientAliveCountMax", count.line, path,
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
                " ClientAliveInterval has no effect and idle sessions"
                " can persist indefinitely",
                "ClientAliveCountMax", count.line, path,
                "set ClientAliveCountMax to a positive value no greater"
                " than 3 (CIS 5.1.7 recommends 3)",
                citation,
            ))
        elif cmax > 3:
            out.append(_mk(
                "SSH-008", Severity.MEDIUM,
                "ClientAliveCountMax is " + str(cmax) + " (threshold 3)",
                "ClientAliveCountMax", count.line, path,
                "lower ClientAliveCountMax to 3 or less", citation,
            ))
    return out


def _check_hostbased(index, path, content, options, context):
    d = first_global(index, "HostbasedAuthentication")
    citation = CITATIONS["SSH-009"]
    if d is None:
        return []
    if value_truthy(d.value) is True:
        return [_mk(
            "SSH-009", Severity.HIGH,
            "HostbasedAuthentication is yes",
            "HostbasedAuthentication", d.line, path,
            "set HostbasedAuthentication no; host-based trust transfers"
            " authentication to the client host and is a lateral-movement"
            " enabler",
            citation,
        )]
    return []


def _check_ignore_rhosts(index, path, content, options, context):
    d = first_global(index, "IgnoreRhosts")
    citation = CITATIONS["SSH-010"]
    if d is None:
        return [_mk(
            "SSH-010", Severity.MEDIUM,
            "IgnoreRhosts is not set; the posture is unspecified",
            "IgnoreRhosts", 0, path,
            "set IgnoreRhosts yes", citation,
        )]
    v = value_truthy(d.value)
    if v is False:
        return [_mk(
            "SSH-010", Severity.MEDIUM,
            "IgnoreRhosts is no; .rhosts and .shosts files are honoured",
            "IgnoreRhosts", d.line, path,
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
            " mlkem768x25519-sha256, sntrup761x25519-sha512,"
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
    d = first_global(index, keyword)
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
            keyword, d.line, path, hint, citation,
        ))
    if unknown:
        out.append(_mk(
            rule_id, Severity.MEDIUM,
            keyword + " names algorithm(s) that this tool lists neither"
            " as accepted nor as weak: " + ", ".join(unknown),
            keyword, d.line, path, hint, citation,
        ))
    if prefix:
        out.append(_mk(
            rule_id, Severity.INFO,
            keyword + " uses a prefix modifier (" + prefix
            + "); the rest of the list depends on the OpenSSH version"
            " and is not pinned in this file",
            keyword, d.line, path,
            "pin the full algorithm list explicitly to make the"
            " posture visible in the file",
            citation,
        ))
    return out


def _check_log_level(index, path, content, options, context):
    d = first_global(index, "LogLevel")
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
            "LogLevel", d.line, path,
            "set LogLevel INFO (or VERBOSE if key-fingerprint logging is"
            " a documented requirement)",
            citation,
        )]
    return []


def _check_use_pam(index, path, content, options, context):
    d = first_global(index, "UsePAM")
    citation = CITATIONS["SSH-015"]
    if d is None:
        return []
    if value_truthy(d.value) is False:
        return [_mk(
            "SSH-015", Severity.MEDIUM,
            "UsePAM is no; PAM-mediated controls (account lockout,"
            " session recording) are bypassed",
            "UsePAM", d.line, path,
            "set UsePAM yes unless there is a documented reason to"
            " bypass PAM",
            citation,
        )]
    return []


# sshd adds a second line of these keywords to a list instead of
# ignoring it. Include and Match are not settings.
_REPEATABLE = {
    "port", "listenaddress", "hostkey", "hostcertificate", "acceptenv",
    "allowusers", "denyusers", "allowgroups", "denygroups",
    "include", "match",
}


def _check_repeated_keyword(index, path, content, options, context):
    """Report every global line that sshd ignores because an earlier
    line already set the keyword.
    """
    directives = sorted(
        (d for ds in index.values() for d in ds if not d.in_match),
        key=lambda d: d.line,
    )
    applied: Dict[Tuple[str, ...], Directive] = {}
    out: List[Finding] = []
    for d in directives:
        key: Tuple[str, ...] = (d.keyword.lower(),)
        if key[0] in _REPEATABLE:
            continue
        if key[0] == "subsystem":
            # Each subsystem name is a setting of its own.
            key += d.args[:1]
        first = applied.setdefault(key, d)
        if first is d:
            continue
        same = d.args == first.args
        out.append(_mk(
            "SSH-016", Severity.INFO if same else Severity.MEDIUM,
            "sshd applies line " + str(first.line) + " (" + first.value
            + "); this line has no effect",
            d.keyword, d.line, path,
            "remove this line" if same else
            "keep one line per keyword: remove this line, or change line "
            + str(first.line) + " if this value is the intended one",
            CITATIONS["SSH-016"],
        ))
    return out


# ---------------------------------------------------------------------------
# Small helpers used above.
# ---------------------------------------------------------------------------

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
        while j < len(value) and value[j].isdigit():
            j += 1
        if j == i:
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
            "A compromised client can hijack keystrokes and screen"
            " content through the forwarded display."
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
        title="ClientAlive settings leave idle sessions open",
        description=(
            "ClientAliveInterval 0 or missing leaves orphaned sessions"
            " reachable indefinitely; ClientAliveCountMax > 3 enlarges"
            " the idle-session window; ClientAliveCountMax == 0"
            " disables connection termination per sshd_config(5)"
            " regardless of the interval."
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
            " every user's home directory."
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
    context: dict = {}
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
                "", 0, path,
                "this is a sshdcheck bug; please report it with the"
                " input that triggered it",
                rule.citation,
            ))
    if not (options.strict or options.include_info):
        out = [f for f in out if f.severity is not Severity.INFO]
    out.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return out


__all__ = ["Rule", "Check", "REGISTRY", "run_all"]
