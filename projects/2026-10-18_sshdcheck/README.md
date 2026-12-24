# sshdcheck

Static hardening linter for sshd_config files. Reads an OpenSSH
`sshd_config` the operator has saved and reports posture defects
against public hardening guidance - the CIS Ubuntu Linux 24.04 LTS
Benchmark v1.0.0 section 5.1, the Mozilla OpenSSH Guidelines, and NIST
SP 800-53 Revision 5. Zero dependencies, Python 3.9+.

Part of [defense-lab](https://github.com/epimystic-dev/defense-lab).

## What it is - and what it is not

- **It is**: a parser-plus-rulepack that reads one file surface
  (`sshd_config`) and emits findings keyed by rule id, with a public
  source (CIS recommendation, Mozilla guideline, NIST control, RFC, CWE
  id or manual page) on every rule.
- **It is not**: a live SSH scanner. sshdcheck never connects to any
  host, service, network or user. It never fetches anything at
  runtime. It never tests credentials. A clean run on your sshd_config
  does not prove the running sshd is hardened; it means **the saved
  file does not match any rule**. The sshd process may be loading a
  different config (an `Include` directive, a packaging override, a
  config-management template). Verify the live server separately.

## Install

```
python -m pip install -e .
```

Standard library only; no `pip install` is required for a one-off run
if you keep this folder on `PYTHONPATH`.

## Run

```
python -m sshdcheck /etc/ssh/sshd_config
python -m sshdcheck --json /etc/ssh/sshd_config > posture.json
python -m sshdcheck --strict /etc/ssh/sshd_config    # surface INFO
python -m sshdcheck --only SSH-002 /etc/ssh/sshd_config
python -m sshdcheck --disable SSH-005 /etc/ssh/sshd_config
```

The CLI exits:

- `0` healthy
- `1` needs-attention (MEDIUM findings only, or INFO under `--strict`),
  or unknown (no file was checked, because no file name in the folder
  was recognised); under `--strict`, unknown gives `2`
- `2` unhealthy (any HIGH finding, or unreadable input), and for a
  usage error such as an unknown rule id after `--only` or `--disable`,
  or for an internal error, which prints one line on stderr

A folder is searched with its subfolders. The scan reads files whose
name starts with `sshd_config`, and files whose name holds `sshd` and
ends in `.conf`; the names are case-sensitive. Files with other names are
passed over, also the usual drop-in files such as
`sshd_config.d/50-cloud-init.conf`. If no name in a folder is
recognised, the text report says so. A file that you name yourself is
read whatever it is called.

INFO findings are shown only with `--include-info` or `--strict`.

Results go to stdout; diagnostics go to stderr, so `--json` output can
be piped into another tool unread.

## Rules

Every rule cites the public control it implements. The citation is
printed alongside each finding under `cite:`. Every CIS number belongs
to the CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0.

sshd applies the first value it obtains for a keyword. Every rule
therefore judges the first line that sets a keyword, and SSH-016 reports
the later lines that sshd ignores.

| ID | Severity | What it catches | Citation |
|---|---|---|---|
| SSH-001 | HIGH / MEDIUM / INFO | PermitRootLogin is `yes` or unspecified (MEDIUM for key-only root login, INFO for `forced-commands-only`) | CIS 5.1.20 PermitRootLogin is disabled; NIST SP 800-53 AC-6(2) |
| SSH-002 | HIGH / MEDIUM | PasswordAuthentication is `yes`, or unspecified while AuthenticationMethods does not rule passwords out (MEDIUM for an unrecognised value) | `sshd_config(5)`; NIST SP 800-63B (August 2025) section 3.1.1 |
| SSH-003 | HIGH | PermitEmptyPasswords is `yes` | CIS 5.1.19 PermitEmptyPasswords is disabled; NIST SP 800-53 IA-5 |
| SSH-004 | HIGH | Protocol declares SSH protocol 1 | CWE-327 |
| SSH-005 | MEDIUM | X11Forwarding is `yes` | CIS 5.1.8 DisableForwarding is enabled |
| SSH-006 | MEDIUM | MaxAuthTries exceeds 4 | CIS 5.1.16 MaxAuthTries is configured; NIST SP 800-53 AC-7 |
| SSH-007 | MEDIUM / HIGH | LoginGraceTime exceeds 60s (HIGH when 0) | CIS 5.1.13 LoginGraceTime is configured |
| SSH-008 | MEDIUM | ClientAliveInterval 0 / missing, ClientAliveCountMax > 3, or ClientAliveCountMax == 0 (sshd_config(5) documents 0 as disabling connection termination) | CIS 5.1.7 ClientAliveInterval and ClientAliveCountMax are configured |
| SSH-009 | HIGH | HostbasedAuthentication is `yes` | CIS 5.1.10 HostbasedAuthentication is disabled; NIST SP 800-53 IA-2 |
| SSH-010 | MEDIUM | IgnoreRhosts is `no` or unspecified | CIS 5.1.11 IgnoreRhosts is enabled |
| SSH-011 | HIGH / MEDIUM | Ciphers enables a weak cipher (MEDIUM for a name this tool does not know) | CIS 5.1.6 Ciphers are configured; Mozilla OpenSSH Guidelines; CWE-327 |
| SSH-012 | HIGH / MEDIUM | MACs enables a weak message authentication code (MEDIUM for a name this tool does not know) | CIS 5.1.15 MACs are configured; Mozilla OpenSSH Guidelines; CWE-327 |
| SSH-013 | HIGH / MEDIUM | KexAlgorithms enables a weak key-exchange method (MEDIUM for a name this tool does not know) | CIS 5.1.12 KexAlgorithms is configured; Mozilla OpenSSH Guidelines; RFC 9142; CWE-327 |
| SSH-014 | INFO | LogLevel is below INFO | CIS 5.1.14 LogLevel is configured; NIST SP 800-53 AU-2 |
| SSH-015 | MEDIUM | UsePAM is `no` | CIS 5.1.22 UsePAM is enabled; NIST SP 800-53 AC-7 |
| SSH-016 | MEDIUM / INFO | A keyword is repeated and sshd ignores the later line (INFO when both values are the same). Never fires for keywords that sshd collects into a list, such as Port, HostKey or AllowUsers. | `sshd_config(5)`, DESCRIPTION |

SSH-011 to SSH-013 use two lists each. A name in the weak list is HIGH,
a name in neither list is MEDIUM:

- The accepted ciphers and MACs are Mozilla's Modern lists.
- The key-exchange methods accepted by this tool are Mozilla's Modern
  list, further methods from RFC 9142 and the OpenSSH defaults:
  `mlkem768x25519-sha256`, `sntrup761x25519-sha512` (also with
  `@openssh.com`), `curve25519-sha256` (also with `@libssh.org`),
  `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`,
  `diffie-hellman-group-exchange-sha256`,
  `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512` and
  `diffie-hellman-group18-sha512`.
- The weak lists hold the CBC-mode and arcfour ciphers, the MACs built
  on MD5, SHA-1, RIPEMD-160 or a 64-bit tag, and the key-exchange
  methods built on SHA-1. RFC 9142 still allows
  `diffie-hellman-group14-sha1`; HIGH is this lab's policy.

An internal rule `SSH-000` surfaces input that cannot be read, or that
is not text, as a HIGH finding so every result shares one verdict
rollup. Files with a UTF-8 or UTF-16 byte-order mark are read normally;
a UTF-8 mark is noted at INFO, because sshd rejects line 1 of a live
file that starts with one. `SSH-000` cannot be disabled.

## Honest scope

- The rules fire on the **saved file surface**. If a packaging drop-in
  (`/etc/ssh/sshd_config.d/*.conf`), an `Include` directive, or a
  config-management overlay overrides a global setting at runtime,
  sshdcheck does not see it. Pass each file explicitly to catch the
  override, or verify the live config with `sshd -T` outside sshdcheck.
- `Match` blocks: once a `Match` directive appears, every subsequent
  directive is scoped to that match. sshdcheck reports global
  (pre-`Match`) directives, not the match-scoped overrides, to avoid
  false confidence.
- The accepted and weak algorithm lists are finite and were last
  reviewed for version 0.2.0 against OpenSSH 10.2; they need a new
  review when OpenSSH changes its defaults. If your organisation has a
  documented reason to allow another value, use `--disable <RULE_ID>`
  and record the exception in your own policy.
- A space-separated algorithm list is judged like a comma-separated
  one, although sshd rejects it.

## False-positive modes

- **Prefix modifiers (`+`, `-`, `^`)** on `Ciphers` / `MACs` /
  `KexAlgorithms`: names after `+` or `^` are judged like those of a
  plain list. The rest of the list depends on the OpenSSH version and
  is not visible in the file, which is noted at INFO. `-` only removes
  names and gives nothing but that INFO finding.
- **Match-scoped overrides** are intentionally not evaluated. A posture
  weakness that only applies inside a `Match User git` block does not
  fire; this is a documented limitation, not a bug.
- **PermitRootLogin forced-commands-only** is an INFO finding, so it
  leaves the default verdict healthy. If your policy forbids every form
  of root login, use `--only SSH-001` with `--strict`; the exit code is
  then 1.

## Changes in 0.2.2

- When no file name in a folder is recognised, the text report says so
  in one line and lists the names that a folder scan reads. Before, it
  gave only the verdict, or nothing at all when other files were
  checked in the same run. Verdicts, exit codes and the JSON output are
  unchanged.

## Changes in 0.2.1

- An internal error ends with exit code 2 and one line on stderr.
  Before, it printed a traceback and ended with 1, the code for
  warnings only.
- A folder that cannot be listed is reported as SSH-000 HIGH (exit 2),
  like a file that cannot be read; before, it was left out without a
  word. If that is expected, name the files instead of the folder. An
  unexpected error in one file is reported the same way, and the other
  files are still judged.
- Symbolic links to folders are not followed. A folder that a Windows
  junction leads to is read once; before, a junction back to a folder
  above it made the scan read the same files up to 64 times.
- Building from source needs setuptools 77.0.3 or later, because the
  package states its licence in the current form.

## Changed verdicts in 0.2.0

Version 0.2.0 corrects wrong verdicts, so exit codes can change for a
file that has not changed:

- Repeated keywords: the first line counts, as in sshd. Version 0.1.0
  judged the last one and could report `healthy` for a server that
  accepts passwords. The ignored lines are reported by the new rule
  SSH-016, which alone gives exit 1 when the values differ.
- A comment after a value (`PermitEmptyPasswords yes # temporary`) no
  longer hides the value. `Keyword=value` and quoted values are read.
- Weak algorithms after `+` or `^` are HIGH instead of INFO.
- `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521` and
  `sntrup761x25519-sha512` are accepted. Algorithm names that are
  neither accepted nor known to be weak are MEDIUM instead of HIGH.
- SSH-002 no longer reports an unset PasswordAuthentication when
  AuthenticationMethods demands methods without a password.
- `PermitRootLogin forced-commands-only` is INFO, which means exit 1
  under `--strict`.
- INFO findings are hidden without `--include-info` or `--strict`,
  whichever rule they come from.
- Files with a byte-order mark and UTF-16 files are read correctly. A
  file with NUL bytes and no mark is refused with SSH-000 HIGH.
- An unknown rule id after `--only` or `--disable` is a usage error
  (exit 2) instead of being ignored.
- An unexpected error inside a rule is a HIGH finding instead of a
  traceback.

No rule id was renamed. The CIS numbers now name their edition.

## A tool like this exists because

Default OpenSSH server configurations ship permissive settings - root
login allowed, password authentication on, weak cipher defaults
inherited from compile-time, no session idle timeout. CIS Linux
Benchmark revisions through 2026 continue to flag the same list; the
hardening-posture gap is a configuration-pinning problem, not a
knowledge problem. sshdcheck pins the posture in a form the operator
can grep.

## Clean room

This is an **independent implementation**, not affiliated with or
endorsed by the authors of CIS, Mozilla, NIST, OpenSSH, or any
other ssh-hardening tool. The rules are derived from the public
documents named above and from the public `sshd_config(5)` manual
page; no reference implementation of any ssh-hardening scanner was
read, vendored, or mirrored.

## License

MIT. See `LICENSE`.
