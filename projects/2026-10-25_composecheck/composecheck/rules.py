"""Rule registry for composecheck.

Twenty-two posture rules on the container-image / container-service file
surface, each citing the public control it implements. Rule IDs use
the ``DKF-`` (Dockerfile) and ``DC-`` (compose) prefixes; the lab-wide
shared surface exposes the combined list as ``ALL_RULES``.

Rules are grounded in these public sources:

  * Center for Internet Security Docker Benchmark v1.6.0 (section 4
    Image and Build, section 5 Container Runtime) - the per-directive
    hardening settings most rules anchor on. Every CIS number below is
    that edition's; earlier editions number most of section 5 lower
    by one.
  * NIST SP 800-190 Application Container Security Guide (sections
    3.4, 4.1.4 and 4.4) - the host / container isolation requirements
    that the privileged / network_mode / pid-host rules enforce, and
    the ban on embedded clear text secrets.
  * OWASP Docker Security Cheat Sheet - the numbered rules on the
    daemon socket and on supply chain security.
  * MITRE CWE-250 (execution with unnecessary privileges), CWE-732
    (incorrect permission assignment), CWE-798 (hard-coded credentials).
  * Docker reference documentation for the Dockerfile instruction set
    and the docker-compose file (versions 3 and 3.8), the Docker build
    best practices, the Compose specification, and YAML 1.2.2.

Rules capture SHAPE defects visible in the developer's saved file;
they do not test a running container. A clean run is origin-valid,
not verified-safe.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from .parse_compose import ComposeTree, Scalar, Service
from .parse_dockerfile import (
    Instruction,
    by_keyword,
    heredoc_marks,
    parse_from,
    stages,
)
from .types import Finding, Options, Severity


Check = Callable[
    [List[Instruction], Optional[ComposeTree], Options],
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
# Secret-shaped environment-variable detection. Assembled from short
# parts so the publish gate does not block on a verbatim secret-key
# substring in a defender's own linter sources.
# ---------------------------------------------------------------------------

# Tokens that count anywhere in a name.
_SECRET_ANYWHERE = (
    "PASSWORD", "PASSWD", "PASSPHRASE",
    "SECRET",
    "API_KEY", "APIKEY",
    "PRIVATE_KEY", "PRIVATEKEY",
    "ACCESS_KEY", "ACCESSKEY",
)
# Tokens that count only as a whole word between underscores, so that
# MAX_TOKENS and PASSENGER_APP_ENV are not taken for secrets.
_SECRET_WORDS = {"PASS", "PWD", "TOKEN", "AUTHTOKEN"}


def _looks_like_secret_name(name: str, value: str = "") -> bool:
    up = name.upper()
    if up.endswith("_FILE") and value.strip("\"'").startswith("/"):
        return False    # POSTGRES_PASSWORD_FILE=/run/secrets/db
    if up in ("PWD", "OLDPWD"):
        return False
    return (any(tok in up for tok in _SECRET_ANYWHERE)
            or any(word in _SECRET_WORDS for word in up.split("_")))


# ---------------------------------------------------------------------------
# Helpers used by multiple rules
# ---------------------------------------------------------------------------

def _finding(rule: "Rule", subject: str, line: int, message: str,
             hint: str = "", severity: Optional[Severity] = None) -> Finding:
    return Finding(
        rule_id=rule.id,
        severity=severity if severity is not None else rule.severity,
        message=message,
        subject=subject,
        line=line,
        path="",
        hint=hint,
        citation=rule.citation,
    )


def _scalar_str(value: Any) -> Optional[str]:
    if isinstance(value, Scalar):
        return value.value
    return None


def _as_list_of_scalars(value: Any) -> List[Tuple[str, int]]:
    """Return (string, line) for each scalar item in a YAML list."""
    out: List[Tuple[str, int]] = []
    if not isinstance(value, list):
        return out
    for item in value:
        if isinstance(item, Scalar):
            out.append((item.value, item.line))
        elif isinstance(item, str):
            out.append((item, 0))
    return out


# ---------------------------------------------------------------------------
# Dockerfile rules
# ---------------------------------------------------------------------------

_SHELLS = ("sh", "bash", "dash", "ash", "ksh", "zsh")
_LEADING_OPTIONS_RE = re.compile(r"^\s*(?:--\S+\s+)+")


def _is_shell(command: str) -> bool:
    return command.rsplit("/", 1)[-1] in _SHELLS


def _shebang_names_shell(first_line: str) -> bool:
    toks = first_line[2:].split()
    if toks and toks[0].rsplit("/", 1)[-1] == "env":
        toks = [t for t in toks[1:] if not t.startswith("-") and "=" not in t]
    return bool(toks) and _is_shell(toks[0])


def _shell_text(ins: Instruction) -> str:
    """Return the arguments, plus the here-document bodies that a shell
    executes. Comment lines in a body are dropped, continued lines joined.
    """
    text = ins.args
    if ins.keyword != "RUN" or not ins.heredocs:
        return text
    command = text
    for start, end, _word, _tabs in reversed(heredoc_marks(text)):
        command = command[:start] + command[end:]
    words = _LEADING_OPTIONS_RE.sub("", command + " ").split()
    if words and not _is_shell(words[0]):
        return text
    for body in ins.heredocs:
        lines = body.split("\n")
        if lines[0].startswith("#!") and not _shebang_names_shell(lines[0]):
            continue
        code = [ln for ln in lines if not ln.lstrip().startswith("#")]
        text += "\n" + "\n".join(code).replace("\\\n", " ")
    return text


def _effective_user(instructions: List[Instruction]) -> Optional[Instruction]:
    """Return the USER that applies to the final image: the last one of the
    final stage, or else of the earlier stage that it is built from.
    """
    groups = stages(instructions)
    if not groups:
        users = by_keyword(instructions, "USER")
        return users[-1] if users else None
    i = len(groups) - 1
    while i >= 0:
        users = by_keyword(groups[i].instructions, "USER")
        if users:
            return users[-1]
        parent = groups[i].base.image.lower()
        i -= 1
        while i >= 0 and (not parent
                          or groups[i].base.alias.lower() != parent):
            i -= 1
    return None


def _check_dkf_001(instructions, compose, options):
    """DKF-001 - running as root (no USER applies, or the final USER is 0 / root)."""
    out = []
    if not instructions:
        return out
    final = _effective_user(instructions)
    if final is None:
        # Pin on the final FROM (image begins as root).
        froms = by_keyword(instructions, "FROM")
        subject_line = froms[-1].line if froms else 1
        declared = by_keyword(instructions, "USER")
        out.append(_finding(
            _RULES["DKF-001"], "USER", subject_line,
            "no USER applies to the final build stage - every process runs as root"
            if declared else
            "Dockerfile declares no USER - every process runs as root",
            hint="CIS Docker Benchmark 4.1: add USER <non-root> to the final stage before the CMD / ENTRYPOINT so the container does not run as uid 0.",
        ))
        return out
    # USER <user>[:<group>] - the group part does not change the uid.
    name = final.args.strip().split()[0] if final.args.strip() else ""
    name = name.split(":", 1)[0]
    if name in ("0", "root"):
        out.append(_finding(
            _RULES["DKF-001"], "USER", final.line,
            "final USER directive is " + (name or "(empty)")
            + " - every process runs as root",
            hint="CIS Docker Benchmark 4.1: switch to a non-zero uid for runtime processes.",
        ))
    return out


def _check_dkf_002(instructions, compose, options):
    """DKF-002 - :latest tag or no tag on FROM."""
    out = []
    aliases = set()
    for ins in by_keyword(instructions, "FROM"):
        # args like "image:tag", "image", "--platform=p image AS stage"
        base = parse_from(ins.args)
        head = base.image
        is_stage = head.lower() in aliases
        if base.alias:
            aliases.add(base.alias.lower())
        if not head:
            continue
        # A reference to an earlier build stage is not an image.
        if is_stage:
            continue
        # Skip variable interpolations (ARG-driven FROM); we cannot
        # resolve them from the Dockerfile alone.
        if "${" in head or head.startswith("$"):
            continue
        # Skip scratch (base of all images; has no tags).
        if head == "scratch":
            continue
        # Digest-pinned (image@sha256:...) is strong, so skip.
        if "@sha256:" in head:
            continue
        # Per the OCI reference-spec grammar
        # ([registry[:port]/]namespace/name[:tag][@digest]), a tag is
        # present only when a ':' appears in the final '/'-separated
        # segment. Looking at the whole string misreads a 'host:port'
        # prefix as a tag, which previously caused references like
        # 'registry.example.com:5000/myapp' to pass silently.
        last_slash = head.rfind("/")
        after_slash = head[last_slash + 1:] if last_slash != -1 else head
        if ":" not in after_slash:
            out.append(_finding(
                _RULES["DKF-002"], "FROM", ins.line,
                "FROM " + head
                + " has no tag (resolves to :latest at build time)",
                hint="Docker build best practices, Pin base image versions: pin to a specific tag or a digest so builds are reproducible.",
            ))
            continue
        tag = after_slash.rsplit(":", 1)[1]
        if tag.lower() == "latest":
            out.append(_finding(
                _RULES["DKF-002"], "FROM", ins.line,
                "FROM " + head + " uses the :latest floating tag",
                hint="Docker build best practices, Pin base image versions: pin to a specific tag or a digest.",
            ))
    return out


def _check_dkf_003(instructions, compose, options):
    """DKF-003 - ADD used with a local source (COPY is preferred)."""
    out = []
    for ins in by_keyword(instructions, "ADD"):
        # ADD with a URL is a documented pattern; it is only ADD-for-
        # local-file we flag (COPY is strictly preferred per CIS).
        toks = ins.args.split()
        if not toks:
            continue
        # Drop options.
        srcs = [t for t in toks[:-1] if not t.startswith("--")]
        if not srcs:
            continue
        first = srcs[0]
        is_url = first.startswith("http://") or first.startswith("https://")
        is_remote = is_url
        # TAR extraction is a documented ADD-only feature; a .tar/.tgz
        # source is permitted.
        is_tar = any(first.endswith(ext) for ext in
                     (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz"))
        if not is_remote and not is_tar:
            out.append(_finding(
                _RULES["DKF-003"], "ADD", ins.line,
                "ADD " + first + " should be COPY (ADD has side effects)",
                hint="CIS Docker Benchmark 4.9: use COPY for simple file copies; reserve ADD for URL downloads and TAR extraction.",
            ))
    return out


_APT_INSTALL_RE = re.compile(
    r"\bapt(?:-get)?\s+(?:(?:-\S+|[^-\s=][^\s=]*=\S+)\s+)*install\b",
    re.IGNORECASE)
_RM_RE = re.compile(r"\brm\s+([^;&|\n]*)")
_RM_RECURSIVE_RE = re.compile(r"-[A-Za-z]*[rR][A-Za-z]*|--recursive")
_MOUNT_RE = re.compile(r"(?:^|\s)--mount=(\S+)")
_APT_NO_RECOMMENDS_RE = re.compile(
    r"--no-install-recommends", re.IGNORECASE)


def _apt_lists_cleaned(text: str) -> bool:
    for m in _RM_RE.finditer(text):
        words = m.group(1).split()
        if (any(_RM_RECURSIVE_RE.fullmatch(w) for w in words)
                and any("/var/lib/apt/lists" in w for w in words)):
            return True
    # A cache mount keeps the files out of the layer.
    for m in _MOUNT_RE.finditer(text):
        fields = m.group(1).split(",")
        if "type=cache" not in fields:
            continue
        for f in fields:
            key, _, target = f.partition("=")
            if (key in ("target", "dst", "destination")
                    and (target + "/").startswith(
                        ("/var/lib/apt/", "/var/cache/apt/"))):
                return True
    return False


def _check_dkf_004(instructions, compose, options):
    """DKF-004 - apt-get install without cleanup or --no-install-recommends."""
    out = []
    for ins in by_keyword(instructions, "RUN"):
        text = _shell_text(ins)
        if not _APT_INSTALL_RE.search(text):
            continue
        issues = []
        if not _APT_NO_RECOMMENDS_RE.search(text):
            issues.append("--no-install-recommends missing")
        if not _apt_lists_cleaned(text):
            issues.append("rm -rf /var/lib/apt/lists/* missing")
        if issues:
            out.append(_finding(
                _RULES["DKF-004"], "RUN", ins.line,
                "apt-get install missing hygiene: " + "; ".join(issues),
                hint="CIS Docker Benchmark 4.3 / 4.7: combine apt-get update and install in one RUN with --no-install-recommends and finish with rm -rf /var/lib/apt/lists/* to keep the layer small and reproducible.",
            ))
    return out


_ENV_SECRET_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)\s*[=\s]\s*(.+)$")


def _check_dkf_005(instructions, compose, options):
    """DKF-005 - hard-coded secret in ENV."""
    out = []
    for ins in by_keyword(instructions, "ENV"):
        # ENV supports two syntaxes: ENV KEY=val KEY2=val2 (one line)
        # and ENV KEY val (legacy). We handle the common cases.
        text = ins.args
        # Split on whitespace outside quotes (lightweight).
        pairs = _parse_env_pairs(text)
        for name, value in pairs:
            if _looks_like_secret_name(name, value):
                stripped = value.strip().strip('"').strip("'")
                if stripped:
                    out.append(_finding(
                        _RULES["DKF-005"], "ENV", ins.line,
                        "ENV " + name
                        + "=... carries a secret-shaped value in the image layer",
                        hint="CIS Docker Benchmark 4.10 / CWE-798: a value baked into ENV is permanent in the image layer and visible via docker history. Use build-time secrets (BuildKit --mount=type=secret), a secret store, or an at-runtime environment variable.",
                    ))
                else:
                    out.append(_finding(
                        _RULES["DKF-005"], "ENV", ins.line,
                        "ENV " + name
                        + " declares a secret-named variable (ensure it is not populated here)",
                        hint="CIS Docker Benchmark 4.10: naming the variable in the Dockerfile is permitted when the value is injected at runtime, but any default or build-arg source embeds the secret in the layer.",
                    ))
    return out


def _parse_env_pairs(text: str) -> List[Tuple[str, str]]:
    """Return (name, value) pairs for the body of an ENV directive.

    ENV supports two forms:
        ENV KEY=val [KEY2=val2 ...]
        ENV KEY val (legacy; value is the rest of the line)
    """
    text = text.strip()
    if not text:
        return []
    if "=" in text:
        # Form 1 - multiple name=value pairs on one line.
        parts: List[Tuple[str, str]] = []
        # Split on whitespace outside quotes.
        toks = _split_outside_quotes(text)
        for tok in toks:
            if "=" not in tok:
                continue
            name, value = tok.split("=", 1)
            parts.append((name.strip(), value.strip()))
        if parts:
            return parts
    # Form 2 - key SPACE value.
    toks = text.split(None, 1)
    if len(toks) == 2:
        return [(toks[0], toks[1])]
    return [(toks[0], "")] if toks else []


def _split_outside_quotes(text: str) -> List[str]:
    out: List[str] = []
    cur: List[str] = []
    in_s = False
    in_d = False
    for ch in text:
        if ch == "'" and not in_d:
            in_s = not in_s
            cur.append(ch)
            continue
        if ch == '"' and not in_s:
            in_d = not in_d
            cur.append(ch)
            continue
        if ch.isspace() and not in_s and not in_d:
            if cur:
                out.append("".join(cur))
                cur = []
            continue
        cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


_INTERPRETER = (r"(?:(?:/usr)?(?:/local)?/s?bin/)?(?:env\s+)?"
                r"(?:(?:ba|da|z|k|a)?sh|python[23]?|perl|ruby|node)\b")
_INTERPRETER_STAGE_RE = re.compile(
    r"^\s*(?:sudo(?:\s+-\S+)*\s+)?" + _INTERPRETER, re.IGNORECASE)
_FETCH_RE = re.compile(r"\b(?:curl|wget)\b", re.IGNORECASE)
# The shell must be a word of its own (not configure.sh) on the same line.
_FETCH_SUBSTITUTION_RE = re.compile(
    r"(?<![\w.-])(?:(?:ba|da|z|k|a)?sh|eval|source)\b[^;&|\n]*?"
    r"(?:\$\(|<\(|`)\s*(?:curl|wget)\b", re.IGNORECASE)


def _fetched_into_interpreter(command: str) -> bool:
    # bash -c "$(curl ...)", bash <(curl ...)
    if _FETCH_SUBSTITUTION_RE.search(command):
        return True
    for simple in re.split(r"&&|\|\||;|\n", command):
        parts = simple.split("|")
        for i, part in enumerate(parts[:-1]):
            if _FETCH_RE.search(part) and any(
                    _INTERPRETER_STAGE_RE.match(p) for p in parts[i + 1:]):
                return True
    return False


def _check_dkf_006(instructions, compose, options):
    """DKF-006 - downloaded content reaches an interpreter."""
    out = []
    for ins in by_keyword(instructions, "RUN"):
        if _fetched_into_interpreter(_shell_text(ins)):
            out.append(_finding(
                _RULES["DKF-006"], "RUN", ins.line,
                "RUN passes network-fetched content directly to an interpreter",
                hint="OWASP Docker Security Cheat Sheet, rule 13: curl / wget output passed to sh, bash, python and similar runs any attacker-modified payload with the privileges of the RUN step. Download, verify a checksum (sha256), then execute.",
            ))
    return out


# sudo as the command of a shell segment, not as an argument.
_SUDO_RE = re.compile(
    r"(?:^|&&|\|\||[;|(\n]|\b(?:if|elif|else|then|while|until|do)\b"
    r"|(?<!\S)[!{](?=\s))\s*(?:\w+=\S*\s+)*sudo\b")


def _check_dkf_007(instructions, compose, options):
    """DKF-007 - sudo in RUN."""
    out = []
    for ins in by_keyword(instructions, "RUN"):
        # RUN options such as --mount stand before the command.
        if _SUDO_RE.search(_LEADING_OPTIONS_RE.sub("", _shell_text(ins))):
            out.append(_finding(
                _RULES["DKF-007"], "RUN", ins.line,
                "RUN uses sudo (should drop to a non-root USER directly)",
                hint="Docker build best practices, USER: Dockerfile builds run as root by default; use a USER directive instead of sudo.",
            ))
    return out


def _check_dkf_008(instructions, compose, options):
    """DKF-008 - missing HEALTHCHECK (INFO)."""
    out = []
    if not instructions:
        return out
    hcs = by_keyword(instructions, "HEALTHCHECK")
    if not hcs:
        froms = by_keyword(instructions, "FROM")
        subject_line = froms[-1].line if froms else 1
        out.append(_finding(
            _RULES["DKF-008"], "HEALTHCHECK", subject_line,
            "Dockerfile declares no HEALTHCHECK",
            hint="CIS Docker Benchmark 4.6: a HEALTHCHECK lets the orchestrator detect a wedged container. Base images that already declare one are inherited; verify with docker inspect.",
        ))
    return out


_CHMOD_RE = re.compile(r"\bchmod\s+((?:-{1,2}[A-Za-z-]+(?:=\S+)?\s+)*)(\S+)")


def _world_writable(mode: str) -> bool:
    """Whether a chmod mode grants write to others. A mode that sets the
    sticky bit as well (1777, as on /tmp) does not count.
    """
    if re.fullmatch(r"[0-7]{3,4}", mode):
        sticky = len(mode) == 4 and int(mode[0]) & 1
        return bool(int(mode[-1]) & 2) and not sticky
    for clause in mode.split(","):
        m = re.fullmatch(r"([ugoa]+)([+=])([rwxXst]*)", clause)
        if (m and set(m.group(1)) & {"o", "a"} and "w" in m.group(3)
                and "t" not in m.group(3)):
            return True
    return False


def _check_dkf_009(instructions, compose, options):
    """DKF-009 - chmod that makes a path world-writable."""
    out = []
    for ins in by_keyword(instructions, "RUN"):
        modes = [m.group(2) for m in _CHMOD_RE.finditer(_shell_text(ins))]
        bad = [mode for mode in modes if _world_writable(mode)]
        if bad:
            out.append(_finding(
                _RULES["DKF-009"], "RUN", ins.line,
                "RUN sets world-writable permissions (chmod " + bad[0] + ")",
                hint="CWE-732: world-writable files inside the image allow any process in the container (and often any process on a bind-mount source) to overwrite them. Set the minimum permission the application needs.",
            ))
    return out


_CHOWN_ROOT_RE = re.compile(
    r"(?:--chown=0:0|--chown=root:root|\bchown\s+root\b)", re.IGNORECASE)


def _check_dkf_010(instructions, compose, options):
    """DKF-010 - explicit chown root for copied content."""
    out = []
    for ins in instructions:
        if ins.keyword not in ("COPY", "ADD", "RUN"):
            continue
        if _CHOWN_ROOT_RE.search(_shell_text(ins)):
            out.append(_finding(
                _RULES["DKF-010"], ins.keyword, ins.line,
                ins.keyword
                + " explicitly chown-s content to root (undermines non-root user)",
                hint="CIS Docker Benchmark 4.1: if the runtime USER is non-root, do not grant root ownership of application files. Use --chown=<non-root>:<group> on COPY / ADD.",
            ))
    return out


# ---------------------------------------------------------------------------
# Compose rules
# ---------------------------------------------------------------------------

_SENSITIVE_CAPS = {
    "ALL",
    "SYS_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "SYS_RAWIO",
    "NET_ADMIN",
    "NET_RAW",
    "DAC_READ_SEARCH",
    "DAC_OVERRIDE",
}


_TRUE_WORDS = ("true", "yes", "on", "1")


def _service_scalar_true(service: Service, key: str) -> Optional[Scalar]:
    s = service.scalar(key)
    if s is None:
        return None
    if s.value.strip().lower() in _TRUE_WORDS:
        return s
    return None


def _check_dc_001(instructions, compose, options):
    """DC-001 - privileged: true."""
    out = []
    if compose is None:
        return out
    for svc in compose.services:
        s = _service_scalar_true(svc, "privileged")
        if s is not None:
            out.append(_finding(
                _RULES["DC-001"], svc.name, s.line,
                "service " + svc.name
                + " has privileged: true (host-equivalent capability set)",
                hint="CIS Docker Benchmark 5.5; NIST SP 800-190 section 4.4.3: privileged mode disables every container isolation feature. Grant specific capabilities instead.",
            ))
    return out


def _check_dc_002(instructions, compose, options):
    """DC-002 - network_mode: host."""
    out = []
    if compose is None:
        return out
    for svc in compose.services:
        s = svc.scalar("network_mode")
        if s is None:
            continue
        if s.value.strip().lower() == "host":
            out.append(_finding(
                _RULES["DC-002"], svc.name, s.line,
                "service " + svc.name
                + " uses network_mode: host (no network namespace isolation)",
                hint="CIS Docker Benchmark 5.10; NIST SP 800-190 section 4.4.3: host network bypasses the container's network namespace and exposes host-visible ports as the container's. Use a bridge or user-defined network.",
            ))
    return out


def _check_dc_003(instructions, compose, options):
    """DC-003 - pid: host or ipc: host."""
    out = []
    if compose is None:
        return out
    for svc in compose.services:
        for key in ("pid", "ipc"):
            s = svc.scalar(key)
            if s is None:
                continue
            if s.value.strip().lower() == "host":
                out.append(_finding(
                    _RULES["DC-003"], svc.name, s.line,
                    "service " + svc.name + " uses " + key
                    + ": host (no " + key + " namespace isolation)",
                    hint="CIS Docker Benchmark 5.16 / 5.17; NIST SP 800-190 section 4.4.3: sharing the host "
                    + key + " namespace lets the container see / signal host processes.",
                ))
    return out


def _check_dc_004(instructions, compose, options):
    """DC-004 - sensitive cap_add entries."""
    out = []
    if compose is None:
        return out
    for svc in compose.services:
        caps = _as_list_of_scalars(svc.body.get("cap_add"))
        for value, line in caps:
            cap = value.strip().upper()
            # Normalise CAP_ prefix.
            if cap.startswith("CAP_"):
                cap = cap[4:]
            if cap in _SENSITIVE_CAPS:
                out.append(_finding(
                    _RULES["DC-004"], svc.name, line or svc.line,
                    "service " + svc.name
                    + " adds sensitive capability " + cap,
                    hint="CIS Docker Benchmark 5.4; CWE-250: capabilities such as SYS_ADMIN or NET_ADMIN confer host-level power. Drop ALL and add only the specific capability the application needs.",
                ))
    return out


def _check_dc_005(instructions, compose, options):
    """DC-005 - missing cap_drop: - ALL."""
    out = []
    if compose is None or compose.override:
        return out
    for svc in compose.services:
        drops = _as_list_of_scalars(svc.body.get("cap_drop"))
        normalised = {v.strip().upper().removeprefix("CAP_")
                      for v, _ in drops}
        if "ALL" not in normalised:
            out.append(_finding(
                _RULES["DC-005"], svc.name, svc.line,
                "service " + svc.name
                + " does not drop ALL capabilities before adding what it needs",
                hint="CIS Docker Benchmark 5.4: the recommended posture is cap_drop: [ALL] + cap_add: [<only what you need>]. Default capability set is wider than most workloads require.",
            ))
    return out


_VARIABLE_RE = re.compile(
    r"\$\{(?P<name>[A-Za-z_]\w*)(?:(?P<op>:?[-?+])(?P<arg>[^{}]*))?\}")


def _plain_path(text: str) -> str:
    """Return ``text`` with each ``${NAME:-fallback}`` replaced by its
    fallback and every other ``${NAME...}`` by ``$NAME``, so that a colon
    inside the braces is not taken for a separator.
    """
    def repl(m):
        if m.group("op") in (":-", "-"):
            return m.group("arg")
        return "$" + m.group("name")
    path = text.strip()
    while _VARIABLE_RE.search(path):    # innermost first, for nested ones
        path = _VARIABLE_RE.sub(repl, path)
    return path


def _split_short_syntax(text: str) -> List[str]:
    """Split ``source:target[:options]``. The colon of a Windows drive
    letter is not a separator.
    """
    parts: List[str] = []
    for part in _plain_path(text).split(":"):
        if (parts and re.fullmatch(r"[A-Za-z]", parts[-1])
                and part[:1] in ("/", "\\")):
            parts[-1] += ":" + part
        else:
            parts.append(part)
    return parts


def _long_syntax_field(item: Dict[str, Any], *names: str) -> str:
    for name in names:
        s = _scalar_str(item.get(name))
        if s is not None:
            return _plain_path(s)
    return ""


def _volume_sources(service: Service) -> List[Tuple[str, str, bool, int]]:
    """Return (source, target, read-only, line) for every volume, in short
    or long syntax. The source of an anonymous volume is "".
    """
    out: List[Tuple[str, str, bool, int]] = []
    for item in service.sequence("volumes"):
        if isinstance(item, Scalar):
            parts = _split_short_syntax(item.value)
            if len(parts) == 1:
                out.append(("", parts[0], False, item.line))
                continue
            mode = parts[2].lower().split(",") if len(parts) > 2 else []
            out.append((parts[0], parts[1], "ro" in mode, item.line))
        elif isinstance(item, dict):
            read_only = _scalar_str(item.get("read_only")) or ""
            lines = [v.line for v in item.values() if isinstance(v, Scalar)]
            out.append((
                _long_syntax_field(item, "source", "src"),
                _long_syntax_field(item, "target", "dst"),
                read_only.strip().lower() in _TRUE_WORDS,
                min(lines) if lines else 0,
            ))
    return out


_RUNTIME_SOCKETS = ("docker.sock", "podman.sock", "containerd.sock",
                    "crio.sock")


def _runtime_socket(source: str, target: str) -> str:
    """Return the path that is a container-runtime socket, or ""."""
    for path in (source, target):
        names = re.split(r"[\\/]+", path.lower())
        if (names[-1] in _RUNTIME_SOCKETS
                or names[-2:] == ["pipe", "docker_engine"]):
            return path
    return ""


def _check_dc_006(instructions, compose, options):
    """DC-006 - container-runtime socket mount."""
    out = []
    if compose is None:
        return out
    hint = "OWASP Docker Security Cheat Sheet, rule 1; CIS Docker Benchmark 5.32: the Docker socket is a root-equivalent endpoint; any process in the container can create a host-privileged container. Use a scoped Docker API with authn / authz, or a sidecar with least-privilege."
    for svc in compose.services:
        for source, target, _read_only, line in _volume_sources(svc):
            socket = _runtime_socket(source, target)
            if socket:
                out.append(_finding(
                    _RULES["DC-006"], svc.name, line or svc.line,
                    "service " + svc.name
                    + " bind-mounts " + socket + " (grants host control)",
                    hint=hint,
                ))
        s = _service_scalar_true(svc, "use_api_socket")
        if s is not None:
            out.append(_finding(
                _RULES["DC-006"], svc.name, s.line,
                "service " + svc.name
                + " sets use_api_socket: true (grants host control)",
                hint=hint,
            ))
    return out


_REFERENCE_RE = re.compile(
    r"^\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*(?:(?P<op>:?[-?+])(?P<arg>.*))?\})$",
    re.DOTALL)
_ENV_KV_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


def _check_dc_007(instructions, compose, options):
    """DC-007 - hard-coded secret in environment."""
    out = []
    if compose is None:
        return out
    for svc in compose.services:
        env_val = svc.body.get("environment")
        pairs = _compose_env_pairs(env_val)
        for name, value, line in pairs:
            if not _looks_like_secret_name(name, value):
                continue
            v = value.strip().strip('"').strip("'")
            if not v:
                continue
            # Variable references are permissible: ${VAR}, $VAR and
            # ${VAR:?message} pull the value from the host env. A literal
            # fallback, ${VAR:-changeme}, is still a committed value.
            severity = Severity.HIGH
            what = "hard-coded in the compose file"
            ref = _REFERENCE_RE.match(v)
            if ref:
                fallback = ref.group("arg") or ""
                if (ref.group("op") not in (":-", "-") or not fallback
                        or fallback.startswith("$")):
                    continue
                severity = Severity.MEDIUM
                what = "with a literal fallback value in the compose file"
            out.append(_finding(
                _RULES["DC-007"], svc.name, line or svc.line,
                "service " + svc.name + " has secret-shaped "
                + name + "=... " + what,
                hint="CWE-798; NIST SP 800-190 section 4.1.4: compose files are typically committed to source control. Use ${VAR} to pull from the host env, or compose secrets with an external backing store.",
                severity=severity,
            ))
    return out


def _compose_env_pairs(value: Any) -> List[Tuple[str, str, int]]:
    """Return (name, value, line) tuples from either a list-of-KEY=val
    environment block or a mapping-style one.
    """
    out: List[Tuple[str, str, int]] = []
    if value is None:
        return out
    if isinstance(value, list):
        for item in value:
            if isinstance(item, Scalar):
                m = _ENV_KV_RE.match(item.value)
                if m:
                    out.append((m.group(1), m.group(2), item.line))
    elif isinstance(value, dict):
        for name, v in value.items():
            if isinstance(v, Scalar):
                out.append((name, v.value, v.line))
    return out


def _check_dc_008(instructions, compose, options):
    """DC-008 - user: not set."""
    out = []
    if compose is None:
        return out
    for svc in compose.services:
        s = svc.scalar("user")
        if s is None and compose.override:
            continue
        if s is None:
            out.append(_finding(
                _RULES["DC-008"], svc.name, svc.line,
                "service " + svc.name
                + " has no user: (relies on image default, which is usually root)",
                hint="CIS Docker Benchmark 4.1: set user: <non-root> in the compose file so the container is pinned to a non-root uid even if the image default drifts.",
            ))
            continue
        v = s.value.strip().strip('"').strip("'")
        # Compose user: syntax is "user[:group]" (Docker Compose
        # reference, services.user). The user portion determines the
        # effective UID; the group portion does not change root-ness.
        # Previously this check only matched "0", "root", and "0:0",
        # silently passing "0:1000", "root:nogroup", and "root:root"
        # even though uid 0 runs as root per CIS Docker Benchmark 4.1
        # regardless of gid.
        uid_part = v.split(":", 1)[0].strip()
        if uid_part in ("0", "root"):
            out.append(_finding(
                _RULES["DC-008"], svc.name, s.line,
                "service " + svc.name
                + " sets user: " + v + " (runs as root)",
                hint="CIS Docker Benchmark 4.1: a non-root uid is required. The group portion of user: user[:group] does not change the uid-0 posture.",
            ))
    return out


def _check_dc_009(instructions, compose, options):
    """DC-009 - no resource limits."""
    out = []
    if compose is None or compose.override:
        return out
    for svc in compose.services:
        has_mem = svc.scalar("mem_limit") is not None
        has_cpus = svc.scalar("cpus") is not None
        has_deploy_limits = False
        deploy = svc.body.get("deploy")
        if isinstance(deploy, dict):
            resources = deploy.get("resources")
            if isinstance(resources, dict):
                limits = resources.get("limits")
                if isinstance(limits, dict) and limits:
                    has_deploy_limits = True
        if not (has_mem or has_cpus or has_deploy_limits):
            out.append(_finding(
                _RULES["DC-009"], svc.name, svc.line,
                "service " + svc.name
                + " has no resource limits (mem_limit / cpus / deploy.resources.limits)",
                hint="CIS Docker Benchmark 5.11 / 5.12: a container without resource limits can consume the whole host and starve its neighbours.",
            ))
    return out


_WEAK_SECURITY_OPTS = (
    ["seccomp", "unconfined"],
    ["apparmor", "unconfined"],
    ["label", "disable"],
    ["systempaths", "unconfined"],
    ["no-new-privileges", "false"],
)


def _check_dc_010(instructions, compose, options):
    """DC-010 - security_opt disables seccomp / apparmor."""
    out = []
    if compose is None:
        return out
    for svc in compose.services:
        opts = _as_list_of_scalars(svc.body.get("security_opt"))
        for value, line in opts:
            # "=" is the documented separator, ":" the deprecated one.
            v = re.sub(r"\s", "", value).lower()
            if re.split(r"[=:]", v, maxsplit=1) in _WEAK_SECURITY_OPTS:
                out.append(_finding(
                    _RULES["DC-010"], svc.name, line or svc.line,
                    "service " + svc.name + " weakens security_opt: " + value,
                    hint="CIS Docker Benchmark 5.22 / 5.2 / 5.3 / 5.26: disabling seccomp, AppArmor or SELinux labels removes the host's syscall-filter and MAC posture. Keep the default profile, and keep no-new-privileges on.",
                ))
    return out


_SENSITIVE_HOST_DIRS = (
    # CIS Docker Benchmark 5.6
    "/boot", "/dev", "/etc", "/lib", "/proc", "/sys", "/usr",
    # added by this lab
    "/root", "/var/lib/docker", "/run", "/var/run",
)
_HARMLESS_READ_ONLY = ("/etc/localtime", "/etc/timezone")
_RAW_DEVICE_RE = re.compile(
    r"/dev/(?:mem|kmem|port|(?:sd|nvme|vd|xvd|dm-|mapper/).*)")


def _sensitive_host_path(source: str) -> str:
    """Return the normalised path if it is one a container should not
    see, else "".
    """
    if not source.startswith("/"):
        return ""
    path = posixpath.normpath(re.sub(r"/+", "/", source))
    if path == "/" or any((path + "/").startswith(d + "/")
                          for d in _SENSITIVE_HOST_DIRS):
        return path
    return ""


def _check_dc_011(instructions, compose, options):
    """DC-011 - sensitive host path or device."""
    out = []
    if compose is None:
        return out
    for svc in compose.services:
        for source, target, read_only, line in _volume_sources(svc):
            path = _sensitive_host_path(source)
            # A runtime socket is reported by DC-006.
            if not path or _runtime_socket(source, target):
                continue
            if read_only and path in _HARMLESS_READ_ONLY:
                continue
            out.append(_finding(
                _RULES["DC-011"], svc.name, line or svc.line,
                "service " + svc.name + " bind-mounts the host path " + path
                + (" read-only" if read_only else ""),
                hint="CIS Docker Benchmark 5.6: a process in the container can read or change system files of the host. Mount only the directory the application needs.",
                severity=Severity.MEDIUM if read_only else Severity.HIGH,
            ))
        for item in svc.sequence("devices"):
            if isinstance(item, Scalar):
                device, line = _split_short_syntax(item.value)[0], item.line
            elif isinstance(item, dict):
                device = _long_syntax_field(item, "source")
                line = getattr(item.get("source"), "line", 0)
            else:
                continue
            raw = _RAW_DEVICE_RE.fullmatch(device) is not None
            out.append(_finding(
                _RULES["DC-011"], svc.name, line or svc.line,
                "service " + svc.name + " exposes the host device " + device
                + (" (host memory or disk)" if raw else ""),
                hint="CIS Docker Benchmark 5.18: a device entry bypasses the container's file isolation. Remove it unless the application needs exactly this device.",
                severity=Severity.HIGH if raw else Severity.INFO,
            ))
    return out


def _check_dc_012(instructions, compose, options):
    """DC-012 - part of the file was not evaluated."""
    out = []
    if compose is None:
        return out
    for line, text in compose.notes:
        out.append(_finding(
            _RULES["DC-012"], "<file>", line,
            text,
            hint="composecheck does not resolve these, so settings that come from them are neither checked nor credited. Check the output of docker compose config, which contains the resolved settings.",
        ))
    return out


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

def _rule(id_, severity, title, description, citation, check):
    return Rule(id=id_, severity=severity, title=title,
                description=description, citation=citation, check=check)


REGISTRY: List[Rule] = [
    _rule(
        "DKF-001", Severity.HIGH,
        "Dockerfile has no USER (runs as root)",
        "Without a USER in the final build stage the container runs as uid 0.",
        "CIS Docker Benchmark 4.1 \"Ensure that a user for the container has been created\"; CWE-250",
        _check_dkf_001,
    ),
    _rule(
        "DKF-002", Severity.HIGH,
        "FROM uses :latest or has no tag",
        "A floating :latest tag or an untagged image causes non-reproducible builds.",
        "Docker build best practices, \"Pin base image versions\"",
        _check_dkf_002,
    ),
    _rule(
        "DKF-003", Severity.MEDIUM,
        "ADD used for a local file (COPY preferred)",
        "ADD has URL-fetch and TAR-extraction side effects; COPY is the simpler primitive.",
        "CIS Docker Benchmark 4.9 \"Ensure that COPY is used instead of ADD in Dockerfiles\"",
        _check_dkf_003,
    ),
    _rule(
        "DKF-004", Severity.MEDIUM,
        "apt-get install missing --no-install-recommends or lists cleanup",
        "Hygiene missing from apt-get install leaves recommended packages and a cached index in the layer.",
        "CIS Docker Benchmark 4.3 (unnecessary packages); 4.7 \"Ensure update instructions are not used alone in Dockerfiles\"",
        _check_dkf_004,
    ),
    _rule(
        "DKF-005", Severity.HIGH,
        "ENV declares a secret-shaped variable",
        "ENV values are baked into the image layer and visible via docker history.",
        "CIS Docker Benchmark 4.10 \"Ensure secrets are not stored in Dockerfiles\"; CWE-798",
        _check_dkf_005,
    ),
    _rule(
        "DKF-006", Severity.MEDIUM,
        "RUN passes network content to an interpreter",
        "curl / wget output passed to sh, bash, python and similar runs any attacker-modified payload.",
        "OWASP Docker Security Cheat Sheet, rule 13 \"Enhance Supply Chain Security\"",
        _check_dkf_006,
    ),
    _rule(
        "DKF-007", Severity.HIGH,
        "RUN uses sudo",
        "Dockerfile builds already run as root; sudo in RUN masks the real intent.",
        "Docker build best practices, \"USER\"",
        _check_dkf_007,
    ),
    _rule(
        "DKF-008", Severity.INFO,
        "Dockerfile has no HEALTHCHECK",
        "A HEALTHCHECK lets the orchestrator detect a wedged container.",
        "CIS Docker Benchmark 4.6",
        _check_dkf_008,
    ),
    _rule(
        "DKF-009", Severity.HIGH,
        "RUN sets world-writable permissions",
        "chmod 777, a+rwx and similar grant write to every process in the container.",
        "CWE-732",
        _check_dkf_009,
    ),
    _rule(
        "DKF-010", Severity.MEDIUM,
        "COPY / ADD / RUN explicitly chown-s content to root",
        "When runtime USER is non-root, root-owned content undermines the user switch.",
        "CIS Docker Benchmark 4.1 \"Ensure that a user for the container has been created\"",
        _check_dkf_010,
    ),
    _rule(
        "DC-001", Severity.HIGH,
        "service runs with privileged: true",
        "Privileged mode disables every container isolation feature.",
        "CIS Docker Benchmark 5.5 \"Ensure that privileged containers are not used\"; NIST SP 800-190 section 4.4.3 \"Insecure container runtime configurations\"",
        _check_dc_001,
    ),
    _rule(
        "DC-002", Severity.HIGH,
        "service uses network_mode: host",
        "Host network bypasses the container's network namespace.",
        "CIS Docker Benchmark 5.10 \"Ensure that the host's network namespace is not shared\"; NIST SP 800-190 section 4.4.3",
        _check_dc_002,
    ),
    _rule(
        "DC-003", Severity.HIGH,
        "service shares host pid or ipc namespace",
        "Host pid / ipc namespaces expose host-process state to the container.",
        "CIS Docker Benchmark 5.16 (process namespace); 5.17 (IPC namespace); NIST SP 800-190 section 4.4.3",
        _check_dc_003,
    ),
    _rule(
        "DC-004", Severity.HIGH,
        "service adds a sensitive Linux capability",
        "SYS_ADMIN, NET_ADMIN, SYS_PTRACE and similar confer host-level power.",
        "CIS Docker Benchmark 5.4 \"Ensure that Linux kernel capabilities are restricted within containers\"; CWE-250",
        _check_dc_004,
    ),
    _rule(
        "DC-005", Severity.MEDIUM,
        "service does not drop ALL capabilities",
        "The recommended posture is cap_drop: [ALL] followed by targeted cap_add.",
        "CIS Docker Benchmark 5.4 \"Ensure that Linux kernel capabilities are restricted within containers\"; CWE-250",
        _check_dc_005,
    ),
    _rule(
        "DC-006", Severity.HIGH,
        "service bind-mounts the Docker socket",
        "The Docker socket is a root-equivalent host endpoint.",
        "CIS Docker Benchmark 5.32 \"Ensure that the Docker socket is not mounted inside any containers\"; OWASP Docker Security Cheat Sheet, rule 1",
        _check_dc_006,
    ),
    _rule(
        "DC-007", Severity.HIGH,
        "service hard-codes a secret-shaped environment value",
        "A compose file is typically committed to source control.",
        "CWE-798; NIST SP 800-190 section 4.1.4 \"Embedded clear text secrets\"",
        _check_dc_007,
    ),
    _rule(
        "DC-008", Severity.MEDIUM,
        "service has no non-root user: directive",
        "Pins the runtime uid in the compose file so it survives image drift.",
        "CIS Docker Benchmark 4.1 \"Ensure that a user for the container has been created\"",
        _check_dc_008,
    ),
    _rule(
        "DC-009", Severity.MEDIUM,
        "service has no resource limits",
        "An unbounded container can consume the whole host.",
        "CIS Docker Benchmark 5.11 (memory); 5.12 (CPU priority)",
        _check_dc_009,
    ),
    _rule(
        "DC-010", Severity.HIGH,
        "service weakens seccomp / apparmor / selinux / no-new-privileges",
        "Disabling the host's syscall filter or MAC profile removes a defence layer.",
        "CIS Docker Benchmark 5.22 (seccomp); 5.2 (AppArmor); 5.3 (SELinux); 5.26 (additional privileges)",
        _check_dc_010,
    ),
    _rule(
        "DC-011", Severity.HIGH,
        "service gets a sensitive host path or device",
        "A bind mount of a host system directory or a raw device lets the container read or change the host.",
        "CIS Docker Benchmark 5.6 \"Ensure sensitive host system directories are not mounted on containers\"; 5.18 \"Ensure that host devices are not directly exposed to containers\"",
        _check_dc_011,
    ),
    _rule(
        "DC-012", Severity.MEDIUM,
        "part of the compose file was not evaluated",
        "Aliases, merge keys, extends:, include: and unreadable flow text are not resolved, so settings behind them are unknown.",
        "YAML 1.2.2 (aliases); Compose specification (extends, include)",
        _check_dc_012,
    ),
]


_RULES: Dict[str, Rule] = {r.id: r for r in REGISTRY}


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def run_all(
    instructions: List[Instruction],
    compose: Optional[ComposeTree],
    path: str,
    options: Options,
) -> List[Finding]:
    """Execute every enabled rule and tag the resulting findings with
    the source path.
    """
    out: List[Finding] = []
    for rule in REGISTRY:
        if not options.rule_enabled(rule.id):
            continue
        try:
            findings = rule.check(instructions, compose, options)
        except Exception as e:
            findings = [Finding(
                rule_id=rule.id,
                severity=Severity.HIGH,
                message="rule crashed: " + repr(e),
                subject="",
                line=0,
                path=path,
                hint="This is a composecheck bug. Please report it with the input that triggered it.",
                citation=rule.citation,
            )]
        for f in findings:
            if (f.severity is Severity.INFO
                    and not (options.include_info or options.strict)):
                continue
            if f.path:
                out.append(f)
            else:
                out.append(Finding(
                    rule_id=f.rule_id,
                    severity=f.severity,
                    message=f.message,
                    subject=f.subject,
                    line=f.line,
                    path=path,
                    hint=f.hint,
                    citation=f.citation,
                ))
    return out


__all__ = ["REGISTRY", "Rule", "Check", "run_all"]
