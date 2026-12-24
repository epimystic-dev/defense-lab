# sshdcheck

Static hardening linter for sshd_config files. Reads an OpenSSH
`sshd_config` the operator has saved, together with the files that it
includes, and reports posture defects against public hardening guidance -
the CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0 section 5.1, the Mozilla
OpenSSH Guidelines, and NIST SP 800-53 Revision 5. Zero dependencies,
Python 3.9+.

Part of [defense-lab](https://github.com/epimystic-dev/defense-lab).

## What it is - and what it is not

- **It is**: a parser-plus-rulepack that reads one file surface
  (`sshd_config` and what its `Include` lines load) and emits findings
  keyed by rule id, with a public source (CIS recommendation, Mozilla
  guideline, NIST control, RFC, CWE id or manual page) on every rule.
- **It is not**: a live SSH scanner. sshdcheck never connects to any
  host, service, network or user. It never fetches anything at
  runtime. It never tests credentials. A clean run on your sshd_config
  does not prove the running sshd is hardened; it means **the saved
  files do not match any rule**. The sshd process may be loading a
  different config (options on its command line, files that changed
  since). Verify the live server separately.

## Install

```
python -m pip install -e .
```

Standard library only; no `pip install` is required for a one-off run
if you keep this folder on `PYTHONPATH`.

## Run

```
python -m sshdcheck /etc/ssh/sshd_config
python -m sshdcheck --root /                         # on the server itself
python -m sshdcheck --root saved/server1             # a copy of its files
python -m sshdcheck --json /etc/ssh/sshd_config > posture.json
python -m sshdcheck --strict /etc/ssh/sshd_config    # surface INFO
python -m sshdcheck --only SSH-002 /etc/ssh/sshd_config
python -m sshdcheck --disable SSH-005 /etc/ssh/sshd_config
```

The CLI exits:

- `0` healthy (no finding, or INFO findings only)
- `1` needs-attention (MEDIUM findings only, or INFO under `--strict`),
  or unknown; under `--strict`, unknown gives `2`
- `2` unhealthy (any HIGH finding, or unreadable input), and for a
  usage error such as an unknown rule id after `--only` or `--disable`,
  or for an internal error, which prints one line on stderr

The verdict is unknown if nothing HIGH or MEDIUM was found but a part is
missing: an `Include` line could not be followed, drop-in files were
judged without their main file, or no file name in a folder was
recognised. The report names what is missing. Under `--strict` a missing
part gives `2`, whatever else was found.

A folder is searched with its subfolders. The scan reads files whose
name starts with `sshd_config` and files whose name holds `sshd` and ends
in `.conf`; in a folder `sshd_config.d` it reads `*.conf`. The names are
case-sensitive. Files with other names are passed over. Links to folders
are not followed; one that leads out of the folder to an `sshd_config` is
an SSH-000 HIGH finding. A file that you name yourself is read whatever it
is called and wherever it leads.

A file that another one includes is judged as a part of that one. A copy
such as `sshd_config.bak` next to `sshd_config` is judged too, although
sshd does not read it; a file that only the copy loads is named, but not
judged. Any other name, such as `sshd_config_sftp`, can belong to a second
sshd and is judged with everything that it includes.

INFO findings are shown only with `--include-info` or `--strict`.

Results go to stdout; diagnostics go to stderr, so `--json` output can
be piped into another tool unread.

## Include files

Most distributions load `/etc/ssh/sshd_config.d/*.conf` near the top of
`sshd_config`. sshd keeps the first value of each setting, so those files
win over the lines below. In this example the main file is a good one,
and a file that cloud-init writes switches passwords on again:

```
$ python -m sshdcheck examples/cloud_image
HIGH SSH-002 examples/cloud_image/sshd_config.d/50-cloud-init.conf:1 [PasswordAuthentication]: PasswordAuthentication is yes
    hint: set PasswordAuthentication no and rely on PubkeyAuthentication; passwords over SSH are the primary brute-force surface
    cite: sshd_config(5); NIST SP 800-63B-4 (July 2025) section 3.1.1
MEDIUM SSH-016 examples/cloud_image/sshd_config:11 [PasswordAuthentication]: sshd applies line 1 of examples/cloud_image/sshd_config.d/50-cloud-init.conf (yes); this line has no effect
    hint: keep one line per keyword: remove this line, or change line 1 of examples/cloud_image/sshd_config.d/50-cloud-init.conf if this value is the intended one
    cite: sshd_config(5), DESCRIPTION
sshdcheck: unhealthy; files=2 directives=26 findings=2
```

Included files are read as sshd reads them: at the place of the `Include`
line, in lexical order, up to 16 levels deep. sshd refuses deeper ones,
which is an SSH-000 HIGH finding. An `Include` line that names a folder
instead of the files in it loads nothing; that is SSH-000 MEDIUM.

Nothing is read outside the place that you name. A scan of a folder does
not follow a link that leads out of it, either:

- Without `--root`, the folder of the `sshd_config` stands for
  `/etc/ssh`, wherever it lies. `Include /etc/ssh/sshd_config.d/*.conf`
  is looked up in the `sshd_config.d` next to the file. Only a main file
  in `usr/etc/ssh` stands for itself, because the systems that keep it
  there have an `/etc/ssh` too.
- `--root DIR` takes DIR for a copy of the server's whole file system.
  Every path is looked up in it, also the targets of symbolic links. You
  need it if an included file loads another one from outside `/etc/ssh`,
  for example the system-wide lists of algorithms in
  `/etc/crypto-policies`. Without a path, `etc/ssh/sshd_config` in DIR is
  judged, or `usr/etc/ssh/sshd_config` if there is none. On the server
  itself, use `--root /`.

Make a copy as root, because drop-in files are often readable for root
only, and save the targets of links too, for example with `tar -h`.

What is not followed is listed, and counted as `includes-not-followed` in
the last line:

```
$ python -m sshdcheck saved/etc/ssh/sshd_config
not followed: Include /etc/ssh/sshd_config.d/*.conf (saved/etc/ssh/sshd_config:5): saved/etc/ssh/sshd_config.d is not there; if this is a copy, the server may have it
sshdcheck: unknown; files=1 directives=25 findings=0 includes-not-followed=1
```

If the folder is there and holds no such file, the verdict stays. Files in
a folder such as `sshd_config.d` that no `Include` line loads, for example
because of another ending, are named as not judged. sshdcheck stops at
1000 included files, 8 MB of included text or 100000 names that the
patterns find; that is an SSH-000 HIGH finding too.

Drop-in files are parts, not configurations of their own. Without their
main file only what they set is judged, the report names the settings that
they leave open, and the verdict is unknown at best: a line above the
`Include` line, or a file that sorts first, wins over them. It makes no
difference whether you name the main file, its folder or the single files,
as long as the main file is among them.

## Match blocks

The settings in a `Match` block override the global ones for the
connections that satisfy it. sshdcheck judges a block that every
connection satisfies: `Match all`, or only `User`, `Group`, `Host`,
`Address` and `LocalAddress` with `*` (for addresses also
`0.0.0.0/0,::/0`). The finding then names the block. Some lines hold for
every connection only in some versions of OpenSSH: `User '*'` since 9.9,
`User = *` up to 9.8. That is an SSH-000 MEDIUM finding.

All other blocks are listed and counted as `match-blocks-not-judged` in
the last line. They do not change the verdict. Look at them yourself:
`Match User backup` with `PasswordAuthentication yes` is a weakness that
this tool does not report. `Include` lines in such a block are left out of
`includes-not-followed`.

## The output of `sshd -T`

`sshd -T` checks whether sshd accepts its files and prints the settings
that they lead to, with all included files and the defaults of this
version:

```
sudo sshd -T > effective.txt
python -m sshdcheck effective.txt
```

It leaves out `Match` blocks, except `Match all`; the report reminds you to
scan the files too if there are any. It does not know the options with
which the running sshd was started. Because it shows the defaults, there
are more findings than for the file: the default list of `MACs`, for
example, still holds `umac-64@openssh.com` and `hmac-sha1`.

## JSON output

`--json` prints one object: `verdict`, `files_scanned`,
`directives_scanned`, `findings`, `error`, and since 0.3.0 `files` (every
file that was read), `includes_not_followed` (`path`, `line`, `pattern`,
`reason`), `match_blocks_not_judged` (`path`, `line`, `criteria`),
`files_not_loaded` (files in `sshd_config.d` that the main file does not
load, as far as its `Include` lines were followed, and files that only a
copy of it loads), `main_file_not_read` (folders `sshd_config.d` whose
main file was not read), `settings_left_open` (what the files in them do
not set), `unmatched_folders` (folders in which no file name was
recognised) and `effective_output` (files that hold the output of
`sshd -T`).

## Rules

Every rule cites the public control it implements. The citation is
printed alongside each finding under `cite:`. Every CIS number belongs
to the CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0; in later editions the
numbers can differ.

sshd applies the first value it obtains for a keyword. Every rule
therefore judges the line that sshd applies, in whichever file it stands,
and SSH-016 reports the later lines that sshd ignores. An old name such as
`ChallengeResponseAuthentication` counts as the new one.

Older versions applied the last value of six settings:
PerSourceMaxStartups up to OpenSSH 9.4, MaxStartups and
PerSourceNetBlockSize up to 10.0, IPQoS up to 10.2, StreamLocalBindMask up
to 10.5 and FingerprintHash up to 10.6. SSH-016 says so there, and SSH-022
judges the first and the last MaxStartups line.

| ID | Severity | What it catches | Citation |
|---|---|---|---|
| SSH-001 | HIGH / MEDIUM / INFO | PermitRootLogin is `yes` or unspecified (MEDIUM for key-only root login, INFO for `forced-commands-only`) | CIS 5.1.20 PermitRootLogin is disabled; NIST SP 800-53 AC-6(2) |
| SSH-002 | HIGH / MEDIUM | PasswordAuthentication is `yes`, or unspecified while AuthenticationMethods does not rule passwords out (MEDIUM for an unrecognised value) | `sshd_config(5)`; NIST SP 800-63B-4 (July 2025) section 3.1.1 |
| SSH-003 | HIGH | PermitEmptyPasswords is `yes` | CIS 5.1.19 PermitEmptyPasswords is disabled; NIST SP 800-53 IA-5 |
| SSH-004 | HIGH | Protocol declares SSH protocol 1 | CWE-327 |
| SSH-005 | MEDIUM | X11Forwarding is `yes` | CIS 5.1.8 DisableForwarding is enabled |
| SSH-006 | MEDIUM | MaxAuthTries exceeds 4 | CIS 5.1.16 MaxAuthTries is configured; NIST SP 800-53 AC-7 |
| SSH-007 | MEDIUM / HIGH | LoginGraceTime exceeds 60s (HIGH when 0) | CIS 5.1.13 LoginGraceTime is configured |
| SSH-008 | MEDIUM | ClientAliveInterval 0 / missing, ClientAliveCountMax > 3, or ClientAliveCountMax == 0 (sshd_config(5) documents 0 as disabling connection termination) | CIS 5.1.7 ClientAliveInterval and ClientAliveCountMax are configured |
| SSH-009 | HIGH | HostbasedAuthentication is `yes` | CIS 5.1.10 HostbasedAuthentication is disabled; NIST SP 800-53 IA-2 |
| SSH-010 | MEDIUM | IgnoreRhosts is `no`, `shosts-only` or unspecified | CIS 5.1.11 IgnoreRhosts is enabled |
| SSH-011 | HIGH / MEDIUM | Ciphers enables a weak cipher (MEDIUM for a name this tool does not know) | CIS 5.1.6 Ciphers are configured; Mozilla OpenSSH Guidelines; CWE-327 |
| SSH-012 | HIGH / MEDIUM / INFO | MACs enables a weak message authentication code (MEDIUM for a name this tool does not know, INFO if unspecified, because the default list holds weak ones) | CIS 5.1.15 MACs are configured; Mozilla OpenSSH Guidelines; CWE-327 |
| SSH-013 | HIGH / MEDIUM | KexAlgorithms enables a weak key-exchange method (MEDIUM for a name this tool does not know) | CIS 5.1.12 KexAlgorithms is configured; Mozilla OpenSSH Guidelines; RFC 9142; CWE-327 |
| SSH-014 | INFO | LogLevel is below INFO | CIS 5.1.14 LogLevel is configured; NIST SP 800-53 AU-2 |
| SSH-015 | MEDIUM / INFO | UsePAM is `no` (INFO if unspecified, because the OpenSSH default is `no`) | CIS 5.1.22 UsePAM is enabled; NIST SP 800-53 AC-7 |
| SSH-016 | MEDIUM / INFO | A keyword is repeated and sshd ignores the later line. INFO when both values are the same, or when the lines stand in different files and the ignored one is not the stricter one, because drop-in files are there to override. Always MEDIUM for a second Subsystem line of the same name, with which sshd before 9.5 does not start. Never fires for keywords that sshd collects into a list, such as Port, HostKey or AllowUsers, for an old and a new name with the same value, or for the output of `sshd -T`. | `sshd_config(5)`, DESCRIPTION |
| SSH-017 | HIGH / INFO | Passwords are still accepted through PAM: UsePAM is `yes`, PasswordAuthentication is `no`, and KbdInteractiveAuthentication is `yes` or unspecified. INFO if UsePAM is unspecified: the OpenSSH default is `no`, that of FreeBSD is `yes`. Does not fire if AuthenticationMethods never lets keyboard-interactive suffice alone, as in `publickey,keyboard-interactive`. | `sshd_config(5)`, UsePAM and KbdInteractiveAuthentication; NIST SP 800-63B-4 (July 2025) section 3.1.1 |
| SSH-018 | MEDIUM | PermitUserEnvironment is `yes` or a list of names | CIS 5.1.21 PermitUserEnvironment is disabled |
| SSH-019 | MEDIUM / INFO | AllowTcpForwarding is `yes`, `all`, `local` or `remote` (INFO when unspecified, because the default is `yes`) | CIS 5.1.8 DisableForwarding is enabled |
| SSH-020 | MEDIUM | GatewayPorts is `yes` or `clientspecified`, unless AllowTcpForwarding is `no` or `local` | CIS 5.1.8 DisableForwarding is enabled |
| SSH-021 | MEDIUM | PermitTunnel is `yes`, `point-to-point` or `ethernet` | CIS 5.1.8 DisableForwarding is enabled |
| SSH-022 | MEDIUM | MaxStartups is unspecified or weaker than `10:30:60`. A single number sets the first and the last value. | CIS 5.1.18 MaxStartups is configured; `sshd_config(5)` |
| SSH-023 | INFO | MaxSessions exceeds 10 | CIS 5.1.17 MaxSessions is configured |
| SSH-024 | INFO | None of AllowUsers, AllowGroups, DenyUsers and DenyGroups is set, or the only list is `*` | CIS 5.1.4 sshd access is configured |
| SSH-025 | HIGH | HostKeyAlgorithms, PubkeyAcceptedAlgorithms, HostbasedAcceptedAlgorithms or CASignatureAlgorithms accepts `ssh-rsa` (signatures with SHA-1) or `ssh-dss` (DSA), also through a wildcard such as `ssh-*` | RFC 8332; NIST SP 800-131A Rev. 2 |
| SSH-026 | MEDIUM | StrictModes is `no` | `sshd_config(5)`, StrictModes |

SSH-019 and SSH-020 do not fire if DisableForwarding is `yes`. SSH-005 and
SSH-021 still do, because older versions of sshd do not obey it there: it
stops X11 forwarding since OpenSSH 10.0 (CVE-2025-32728) and tunnels since
10.4 (CVE-2026-59999).

In SSH-022 the middle number of MaxStartups is the chance in percent that
sshd refuses a connection, so 30 or more is expected. The audit command of
CIS 5.1.18 reads it the other way round; `10:30:60` satisfies both.

SSH-011 to SSH-013 use two lists each. A name in the weak list is HIGH,
a name in neither list is MEDIUM:

- The accepted ciphers and MACs are Mozilla's Modern lists. The audit
  command of CIS 5.1.15 also rejects `umac-128-etm@openssh.com`, which is
  on Mozilla's list.
- The key-exchange methods accepted by this tool are Mozilla's Modern
  list, further methods from RFC 9142 and the OpenSSH defaults:
  `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`,
  `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512` (also with
  `@openssh.com`), `curve25519-sha256` (also with `@libssh.org`),
  `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`,
  `diffie-hellman-group-exchange-sha256`,
  `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512` and
  `diffie-hellman-group18-sha512`.
- The weak lists hold the CBC-mode and arcfour ciphers, the MACs built
  on MD5, SHA-1, RIPEMD-160 or a 64-bit tag, and the key-exchange
  methods built on SHA-1. RFC 9142 still allows
  `diffie-hellman-group14-sha1`; HIGH is this lab's policy.

An internal rule `SSH-000` surfaces input that cannot be read, that is
not text, or that sshd refuses because of its nesting, as a HIGH finding
so every result shares one verdict rollup. Files with a UTF-8 or UTF-16
byte-order mark are read normally; a UTF-8 mark is noted at INFO, because
sshd rejects line 1 of a live file that starts with one. `SSH-000` cannot
be disabled.

## Honest scope

- The rules fire on the **saved file surface**. sshdcheck does not know
  the options with which sshd is started, and it does not check whether
  sshd accepts the files; `sshd -t` does that.
- Settings that are missing are judged by the defaults of OpenSSH. A
  system can change them: on FreeBSD, for example, UsePAM is `yes`. A
  missing Ciphers, KexAlgorithms or key list gives no finding.
- `Match` blocks for some connections only are counted, not judged.
- Files are read by the rules of OpenSSH 8.7 and later. Before 8.7, only
  `ChallengeResponseAuthentication no` switches keyboard-interactive
  logins off, and `KbdInteractiveAuthentication no` alone does not;
  sshdcheck takes both for the same setting. `Include` exists since 8.2;
  up to 8.3 a `Match` block in an included file has no effect.
- The accepted and weak algorithm lists are finite and were last
  reviewed for version 0.3.0 against OpenSSH 10.6; they need a new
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
- **Keyboard-interactive logins without a password** (SSH-017): PAM may
  ask for a one-time code only. sshdcheck cannot see the PAM files. If
  that is so, use `--disable SSH-017` and record the exception.
- **Settings that a missing file makes**: if an `Include` line could not
  be followed or an included file could not be read, a finding "is not
  set" ends with "a file that was not read may set it".
- **PermitRootLogin forced-commands-only** is an INFO finding, so it
  leaves the default verdict healthy. If your policy forbids every form
  of root login, use `--only SSH-001` with `--strict`; the exit code is
  then 1.

## Changed verdicts in 0.3.1

- A file such as `sshd_config_sftp` next to `sshd_config` is judged with
  the files that it includes. Version 0.3.0 took it for a copy.
- A `Match` line that only some versions of OpenSSH apply to every
  connection is MEDIUM, such as `User '*'` or `User = *`. `User ?*` counts
  as everyone.
- A named file in `sshd_config.d` that does not exist is SSH-000 HIGH
  again, as before 0.3.0.
- A file in the place of the folder `sshd_config.d` turns `healthy` into
  `unknown`, because in a copy it can stand for a link. A folder that can
  be listed but not entered is SSH-000 HIGH.

## Changed verdicts in 0.3.0

Version 0.3.0 reads more than before, so exit codes can change for files
that have not changed:

- `Include` lines are followed. Weak values in included files are found,
  and a good value there counts. Before, only the named file was judged.
- An `Include` line that cannot be followed turns `healthy` into
  `unknown`: exit 1, or 2 under `--strict`. So does a folder without a
  recognised file name next to files that were judged.
- A file in `sshd_config.d` that is named itself is judged as a drop-in
  file. Before, it was judged like a whole configuration.
- SSH-017 is new and HIGH. It fires for `UsePAM yes` with
  `PasswordAuthentication no` if keyboard-interactive logins are left on,
  as in the example `healthy_sshd_config` of version 0.2.2. That file now
  also sets KbdInteractiveAuthentication, MaxStartups, DisableForwarding
  and AllowGroups.
- SSH-018 to SSH-026 are new. SSH-022 fires if `MaxStartups` is missing.
- A missing `MACs` or `UsePAM` line is INFO, because the defaults are weak
  (exit 1 under `--strict`). `IgnoreRhosts shosts-only` is MEDIUM.
- `Match` blocks that every connection satisfies are judged. The other
  ones are counted in the last line.
- A folder scan reads `*.conf` in `sshd_config.d`, and only those there,
  and judges a file that another one includes as a part of it. Before, a
  file there with `sshd` in its name was judged like a whole
  configuration. The scan no longer follows a link or junction out of the
  folder; that is SSH-000 HIGH. A file named twice is judged once.
- Lines are cut as in sshd. Only a line feed ends one, and only a blank, a
  tab or a carriage return may stand in front of the keyword. Before, text
  behind a comment could count as a setting because of a form feed. Quotes
  in the middle of a keyword are read. A file with a NUL byte anywhere is
  refused.
- SSH-016 takes the old and the new name of a setting for one. It no longer
  fires for a second `PerSourcePenalties` or `RekeyLimit` line, because
  sshd takes each part from the first line that names it, or for the output
  of `sshd -T`. `yes` and `Yes` are the same value for it. A second
  Subsystem line of the same name is MEDIUM, also with the same value.
- `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` are accepted.

New are also `--root`, and eight keys in the JSON report. No rule id was
renamed, and no key was removed. `files_scanned` counts included files too.
Findings spell every setting as the manual page does, and an old name as
the new one. For callers from Python: `parse.Directive` has three more
fields, and `parse_text` gives old names as the new ones.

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
login with a key allowed, password authentication on, message
authentication codes with SHA-1 in the default list, no check for clients
that no longer answer. CIS Linux
Benchmark revisions through 2026 continue to flag the same list; the
hardening-posture gap is a configuration-pinning problem, not a
knowledge problem. sshdcheck pins the posture in a form the operator
can grep.

## Clean room

This is an **independent implementation**, not affiliated with or
endorsed by the authors of CIS, Mozilla, NIST, OpenSSH, or any
other ssh-hardening tool. The rules are derived from the public
documents named above and from the public `sshd_config(5)` manual
page. How sshd applies `Include`, `Match` and repeated settings was
checked in its public source (`servconf.c`); no code was taken from it.
No reference implementation of any ssh-hardening scanner was read,
vendored, or mirrored.

## License

MIT. See `LICENSE`.
