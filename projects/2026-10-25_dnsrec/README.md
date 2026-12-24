# dnsrec

Static posture linter for SPF, DMARC, and DKIM DNS records. Reads a
BIND-style zone file (or a one-record-per-line TXT export) the operator
has saved and reports posture defects against public email-
authentication guidance - IETF RFC 7208 (SPF), RFC 9989 (DMARC),
RFC 6376 (DKIM), RFC 8463 (DKIM Ed25519), RFC 8301 (DKIM SHA-1
deprecation), NIST SP 800-177 Revision 1, and the M3AAWG Email
Authentication Best Common Practices. Zero dependencies, Python 3.9+.

Part of [defense-lab](https://github.com/epimystic-dev/defense-lab).

## What it is - and what it is not

- **It is**: a parser-plus-rulepack that reads one file surface
  (a zone file or a bare TXT dump) and emits findings keyed by rule
  id, with a public control (RFC section, NIST control, M3AAWG BCP)
  on every rule.
- **It is not**: a live DNS or email scanner. dnsrec never queries any
  DNS server, SMTP server, or report-URI endpoint. It never fetches
  anything at runtime. It never tests credentials. A clean run on your
  zone file does not prove live mail flow is authenticated; it means
  **the saved record text does not match any rule**. The published
  record at your authoritative server may differ (zone-serial mismatch,
  record not yet propagated, a mail provider overlay). Verify the live
  state separately with `dig TXT <name>`.

## Install

```
python -m pip install -e .
```

Standard library only; no `pip install` is required for a one-off run
if you keep this folder on `PYTHONPATH`.

## Run

```
# A BIND-style zone-file snippet with SPF / DMARC / DKIM records:
python -m dnsrec example.invalid.zone

# JSON output (diagnostics on stderr, so the stream is parse-safe):
python -m dnsrec --json example.invalid.zone > posture.json

# Each line of the file is a bare TXT value for the declared kind
# (useful for feeding `dig +short TXT ...` output). Alias targets and
# TXT records of another kind are dropped; --include-info says how many.
# One line stands for one record, so keep all quoted strings of a long
# record on one line, as dig prints them.
# One file stands for one DNS name, so look up each name into its own file:
python -m dnsrec --kind dmarc dmarc-record.txt
python -m dnsrec --kind spf spf-record.txt
python -m dnsrec --kind dkim dkim-selector.txt

# Surface INFO rules and treat INFO-only outcomes as needs-attention:
python -m dnsrec --strict example.invalid.zone

# Disable or isolate a rule:
python -m dnsrec --disable DMARC-006 example.invalid.zone
python -m dnsrec --only  SPF-002   example.invalid.zone

# Zones that send DMARC reports to each other: scan them in one run, so
# that DMARC-015 can check the receiving zone as well:
python -m dnsrec example.invalid.zone reports.invalid.zone
```

Repeat `--disable` or `--only` for every rule id. An id that is not in
the tables below is a usage error.

The CLI exits:

- `0` healthy
- `1` needs-attention (MEDIUM findings only, or INFO under `--strict`)
- `2` unhealthy (any HIGH finding, or input that is unreadable or holds
  no record), or a usage error, or an internal error, which prints one
  line on stderr

Results go to stdout; diagnostics go to stderr, so `--json` output can
be piped into another tool unread.

## Changes in 0.2.1

- An internal error ends with exit code 2 and one line on stderr.
  Before, it printed a traceback and ended with 1, the code for
  warnings only.
- An unexpected error in one file is reported as DNSREC-000 HIGH (exit
  2), like a file that cannot be read, and the other files are still
  judged.
- Building from source needs setuptools 77.0.3 or later, because the
  package states its licence in the current form.

## Changed verdicts in 0.2.0

Exit codes can change for files that did not change:

- **Zone files are read as RFC 1035 describes.** A line that starts with
  a blank belongs to the owner above it. Such records were skipped or
  filed under a made-up name; they are now judged.
- **Input in which no record is recognised is HIGH (`DNSREC-000`)**
  instead of healthy: an empty file, plain text, UTF-16 without a
  byte-order mark. A zone without any SPF, DMARC or DKIM record gives
  `DNSREC-001` (MEDIUM). Files with a byte-order mark are read.
- **A line that cannot be read** gives `DNSREC-000`: MEDIUM when it seems
  to hold an SPF, DMARC or DKIM record, for example with a template
  placeholder in place of the TTL. Before, dnsrec guessed the owner and
  the value of such a line.
- **A record that is read only in part** gives `DNSREC-000` (MEDIUM). This
  happens when a quoted string runs over the end of its line or a
  parenthesis is never closed, and with `--kind` also when a record seems
  to run over more than one line. The part that was read is still judged.
- **`--kind` ignores lines of another kind**, which gave false HIGH
  findings on ordinary `dig +short` output.
- **One `--kind` file stands for one DNS name.** A list of DMARC records
  from several domains now gives `DMARC-016`, as a list of SPF records
  already gave `SPF-001`. Use one file for each name.
- **`SPF-004` is INFO for a domain that sends mail.** The M3AAWG guide
  recommends `~all` there. It stays MEDIUM for a record that authorises
  no sender.
- **`DMARC-005` is MEDIUM instead of HIGH**, because RFC 9989 removed
  `pct`. `pct=100` gives INFO.
- **`DMARC-004` requires `v=DMARC1` in upper case.** `v=dmarc1` was
  accepted, but receivers ignore it.
- **Ten new rules**: `DNSREC-001`, `SPF-011`, `DMARC-013` to `DMARC-019`
  and `DKIM-011`. Two DMARC records at one name, a repeated tag, a
  report address without `mailto:` and `t=y` were healthy before.
- **Records at `<domain>._report._dmarc.<destination>`** are no longer
  judged as DMARC policies.
- **An unknown rule id** after `--only` or `--disable` is a usage error
  (exit 2). Before, a mistyped `--only` switched every check off.

## Rules

Every rule cites the public control it implements. The citation is
printed alongside each finding under `cite:`.

Where a rule has two or three severities, the text says which applies.
INFO findings are shown with `--include-info` or `--strict`.

### Zone

| ID | Severity | What it catches | Citation |
|---|---|---|---|
| DNSREC-001 | MEDIUM | The zone has records, but none for SPF, DMARC or DKIM | NIST SP 800-177 sections 4.4 to 4.6 |

### SPF (RFC 7208)

| ID | Severity | What it catches | Citation |
|---|---|---|---|
| SPF-001 | HIGH | Multiple SPF records at the same owner | RFC 7208 section 3.2 |
| SPF-002 | HIGH | SPF record exceeds the ten-DNS-lookup cap (include / a / mx / ptr / exists / redirect combined) | RFC 7208 section 4.6.4 |
| SPF-003 | HIGH | SPF ends with `+all` or `?all` (permissive default) | RFC 7208 sections 4.6.1 and 4.6.2 |
| SPF-004 | MEDIUM / INFO | SPF ends with `~all`. MEDIUM when the record authorises no sender (publish `v=spf1 -all`); INFO otherwise, because M3AAWG recommends `~all` for domains that send mail | M3AAWG Email Authentication Recommended Best Practices (September 2020), sender recommendations |
| SPF-005 | HIGH | SPF has no `all` mechanism (defaults to neutral) | RFC 7208 section 4.7 |
| SPF-006 | MEDIUM | SPF uses the deprecated `ptr` mechanism | RFC 7208 section 5.5 |
| SPF-007 | INFO | SPF logical body exceeds a single 255-byte TXT quoted string | RFC 1035 section 3.3.14 |
| SPF-008 | HIGH | SPF-shaped record does not begin with `v=spf1` | RFC 7208 section 4.5 |
| SPF-009 | MEDIUM | SPF contains an any-source wildcard (`+ip4:0.0.0.0/0` or `+ip6:::/0`) | NIST SP 800-177 section 4.4 |
| SPF-010 | HIGH | SPF version section `v=spf1` is not followed by whitespace (e.g. `v=spf1-all`, `v=spf1include:...`); receivers discard the record | RFC 7208 section 4.5 |
| SPF-011 | HIGH | `redirect=` or `exp=` appears more than once (permanent error) | RFC 7208 section 6 |

### DMARC (RFC 9989)

RFC 9989, RFC 9990 and RFC 9991 replaced RFC 7489 in May 2026. The older
document is cited next to them for receivers that still follow it.

| ID | Severity | What it catches | Citation |
|---|---|---|---|
| DMARC-001 | HIGH | DMARC policy is `p=none` (monitor only; non-enforcing) | RFC 9989 section 4.7; RFC 7489 section 6.3; NIST SP 800-177 section 4.6.2 |
| DMARC-002 | MEDIUM | DMARC policy is `p=quarantine` (intermediate; recommend `p=reject`) | RFC 9989 section 4.7; RFC 7489 section 6.3; NIST SP 800-177 section 4.6.2 |
| DMARC-003 | HIGH | DMARC record is missing the required `p=` tag (receivers treat it as `p=none` when `rua=` holds a valid address, and otherwise apply no DMARC) | RFC 9989 sections 4.7 and 4.10.1; RFC 7489 section 6.6.3 |
| DMARC-004 | HIGH | The first tag is not exactly `v=DMARC1` (upper case; blanks around `=` are allowed) | RFC 9989 sections 4.7 and 4.8; RFC 7489 section 6.3 |
| DMARC-005 | MEDIUM / INFO | The obsolete `pct=` tag is present. MEDIUM for every value except 100, because receivers that follow RFC 7489 still apply the policy to only part of the mail; INFO at 100 | RFC 9989 appendix A.6; RFC 7489 section 6.3 |
| DMARC-006 | MEDIUM | `adkim=r` or absent (relaxed DKIM alignment) | RFC 9989 section 4.7; RFC 7489 section 6.3 |
| DMARC-007 | MEDIUM | `aspf=r` or absent (relaxed SPF alignment) | RFC 9989 section 4.7; RFC 7489 section 6.3 |
| DMARC-008 | HIGH | DMARC record has no `rua=` aggregate reporting URI | RFC 9989 section 4.7; RFC 7489 section 6.3; M3AAWG BCP; NIST SP 800-177 section 4.6.2 |
| DMARC-009 | HIGH | `sp=` is weaker than `p=` (sub-domain policy loosens the parent) | RFC 9989 section 4.7; RFC 7489 section 6.3 |
| DMARC-010 | HIGH | DMARC record is not published at `_dmarc.<domain>` | RFC 9989 section 4.10; RFC 7489 section 6.1 |
| DMARC-011 | HIGH | `p=` value is not one of `none`, `quarantine`, `reject` (receivers treat it as `p=none` when `rua=` holds a valid address, and otherwise apply no DMARC) | RFC 9989 sections 4.7 and 4.10.1; RFC 7489 section 6.6.3 |
| DMARC-012 | HIGH | `adkim=` or `aspf=` value is not `r` or `s` (receivers ignore the tag and fall back to the relaxed default) | RFC 9989 section 4.7; RFC 7489 section 6.3 |
| DMARC-013 | HIGH | A tag name appears more than once (receivers differ: the record is invalid, or either value wins) | RFC 6376 section 3.2; RFC 7489 section 6.4 |
| DMARC-014 | HIGH / MEDIUM / INFO | Report addresses that receivers cannot use. HIGH when `rua=` holds no valid `mailto:` address (`mailto:<a@example.invalid>` and `mailto://` are not valid); MEDIUM when some entries of `rua=` or `ruf=` are not addresses with a scheme; INFO for other schemes and for the obsolete `!size` suffix | RFC 9989 sections 4.7 and 4.8 |
| DMARC-015 | MEDIUM / INFO | Reports go to another domain, which must publish `<domain>._report._dmarc.<destination>`. MEDIUM when the destination's zone is part of the same run and has no such record; INFO otherwise | RFC 9990 section 4; RFC 9991 section 5 (`ruf`) |
| DMARC-016 | HIGH | More than one DMARC record at the same owner (receivers discard all of them) | RFC 9989 section 4.10; RFC 7489 section 6.6.3 |
| DMARC-017 | HIGH | `t=y` together with a policy other than `none` (asks receivers not to apply the policy) | RFC 9989 section 4.7 |
| DMARC-018 | MEDIUM | `np=` is weaker than the policy that applies without it: `sp=`, or `p=` when `sp=` is absent | RFC 9989 section 4.7 |
| DMARC-019 | INFO | `psd=` is present (only operators of public suffixes need it) | RFC 9989 section 4.7 |

### DKIM (RFC 6376, RFC 8463, RFC 8301)

| ID | Severity | What it catches | Citation |
|---|---|---|---|
| DKIM-001 | HIGH | `v=` tag is present but is not `DKIM1` | RFC 6376 section 3.6.1 |
| DKIM-002 | HIGH | Key type `k=` is not `rsa` or `ed25519` | RFC 6376 section 3.6.1; RFC 8463 |
| DKIM-003 | HIGH | `p=` is empty (key revoked) | RFC 6376 section 3.6.1 |
| DKIM-004 | HIGH | RSA public key is below 2048 bits | NIST SP 800-131A; M3AAWG BCP |
| DKIM-005 | MEDIUM | Testing-mode flag `t=y` is set | RFC 6376 section 3.6.1 |
| DKIM-006 | INFO | Obsolete `g=` granularity tag is present (removed in RFC 6376) | RFC 6376 section 3.6.1 |
| DKIM-007 | HIGH | `p=` value is not valid base64 | RFC 6376 section 3.6.1; RFC 4648 |
| DKIM-008 | HIGH | DKIM record is not published under `._domainkey.<domain>` | RFC 6376 section 3.6.2.1 |
| DKIM-009 | HIGH | DKIM record is missing the required `p=` tag (no key published; different from `p=` empty, which is explicit revocation) | RFC 6376 section 3.6.1 |
| DKIM-010 | HIGH | `h=` tag lists only deprecated `sha1` (receivers reject every signature per RFC 8301 and mail is treated as unsigned) | RFC 8301 section 3.1; RFC 6376 section 3.6.1 |
| DKIM-011 | HIGH | A tag name appears more than once (the whole key record is invalid) | RFC 6376 section 3.2 |

The internal id `DNSREC-000` reports on the input itself and cannot be
disabled. HIGH: a file that cannot be read, is not text, or holds no
known DNS record; with `--kind`, input without a record of that kind.
MEDIUM: a line that could not be read but seems to hold an SPF, DMARC or
DKIM record, or such a record that was read only in part. INFO: a
byte-order mark was removed, UTF-16 was decoded, `--kind` dropped lines, a
`$INCLUDE` or `$GENERATE` line was not followed, or lines were not
understood (their number and the first of them).

## Honest scope

- dnsrec reads a **saved file**. If the authoritative server returns
  a different record (uncommitted zone-serial change, DNSSEC takeover,
  provider-level overlay), dnsrec cannot see it. Verify the live state
  with `dig TXT` on the authoritative server and feed its output back
  through `--kind` for a point-in-time check.
- The 10-lookup counter counts tokens visible in the saved record;
  `include:_spf.example.net` counts once at the file level, but the
  nested record it points to can itself contain lookups that exhaust
  the cap at validation time. dnsrec cannot see into an include
  without being told to; a passing SPF-002 is a necessary condition,
  not a sufficient one.
- `$INCLUDE` and `$GENERATE` are not followed. Pass included files as
  well, or scan the expanded zone.
- An alias (CNAME) at `_dmarc` or at a DKIM selector is not resolved. Scan
  the zone that holds the target, or feed `dig +short` output through
  `--kind`.
- A quoted string ends with its line, also inside parentheses, although
  RFC 1035 lets it run on. The rest of such a record is not checked, and
  `DNSREC-000` says so. Close the quotes on each line and open them again
  on the next. In a zone file, strings on several lines form one record only
  inside parentheses; without them, the further lines are not understood,
  and only `--include-info` mentions them.
- With `--kind`, lines are never joined. `DNSREC-000` (MEDIUM) reports a
  record whose quotes or parentheses do not close on its line, or that seems
  to go on in a quoted string on the next line. For SPF, the next line must
  hold an SPF term or be indented further, because a domain name can have
  many other TXT records; a record cut inside a word can go unnoticed there.
  Text without quotes that goes on in the next line is not noticed.
- A text file counts as a zone file as soon as one line reads as a record.
  Prose such as "The TXT record ..." or "The MX record ..." can do that and
  then gives DNSREC-001 instead of DNSREC-000.
- DMARC-015 sees only the zones given in the same run. dnsrec has no list
  of public suffixes, so "the same organisation" is an approximation: a
  parent or child of the record's domain, or, for MEDIUM, a name in the
  same zone. An alias (CNAME) at the name of the permission record counts
  as the permission; its target is not checked.
- DMARC-003 and DMARC-004 are mutually exclusive by design: a record
  with the wrong `v=` is already flagged by DMARC-004, so DMARC-003
  skips it to avoid double-reporting.
- `--kind` mode synthesises an owner name (`example.invalid`,
  `_dmarc.example.invalid`, `selector._domainkey.example.invalid`),
  so DMARC-010 and DKIM-008 (owner-position rules) and DMARC-015 (report
  destination) will not fire in that mode. Pass a zone file for those checks.

## False-positive modes

- **DMARC-006 / DMARC-007 default-value firings**: a record without
  `adkim=` or `aspf=` defaults to relaxed per RFC 9989 section 4.7.
  Many operators treat the default as acceptable. If your policy
  accepts relaxed alignment, use
  `--disable DMARC-006 --disable DMARC-007` and record the exception in
  your own policy.
- **DNSREC-001 on internal zones**: a zone that never appears in a mail
  address, such as a reverse zone, needs no such record. Use
  `--disable DNSREC-001`.
- **DNSREC-001 on zones that use aliases**: a zone without an SPF record
  whose `_dmarc` and DKIM names are aliases (CNAME) holds no record that
  dnsrec can judge, although both are published. Check the targets as
  described above.
- **DNSREC-000 on notes without a semicolon**: a line such as
  `# old: v=spf1 ...` is not a comment in a zone file and is reported as
  a record that could not be read. Start it with `;`.
- **DNSREC-000 with `--kind` on a second TXT record**: at a DMARC or DKIM
  name, a quoted string on the next line counts as the rest of the record,
  unless it is a record itself or has the form `name=value` with an unknown
  name. For SPF, this happens only when that string holds an SPF term or is
  indented further. Delete unrelated lines from the file.
- **DMARC-015 on sibling domains**: `mail.example.invalid` reporting to
  `post.example.invalid` is one organisation and needs no permission. It
  is listed as INFO when one zone of the run holds both names or when the
  destination's zone is not part of the run. When the destination has a
  zone of its own in the run, the result is MEDIUM; use
  `--disable DMARC-015`.
- **DKIM-004 skipped on non-RSA keys**: an ed25519 selector will not
  fire DKIM-004 (bit-length does not apply). This is intentional per
  RFC 8463.
- **DMARC-010 on wildcards and alias targets**: dnsrec reads the owner
  literally, so a policy at any name other than `_dmarc.<domain>` is
  reported, even when receivers get it. They get it when a wildcard such as
  `*.example.invalid` answers for `_dmarc.<domain>`, or when
  `_dmarc.<domain>` is an alias (CNAME) that leads to the record. The
  wildcard `*._dmarc.example.invalid` answers only for names below
  `_dmarc.example.invalid`, so receivers get its policy only through such
  an alias. Look up `dig +short TXT _dmarc.<domain>` for the domain that
  the policy is meant for. If this record is printed, the finding is false;
  use `--disable DMARC-010`, which switches the rule off for every record
  of the run. If nothing is printed, receivers do not find the record;
  publish it at `_dmarc.<domain>`.

## A tool like this exists because

Email-authentication posture is the biggest "defender gap that lives
in a file the operator already owns" that still sees daily rollouts of
mail infrastructure with `p=none`, `pct=50`, missing `rua=`,
1024-bit DKIM selectors, and SPF records that silently exceed the
ten-lookup cap. The 2024 bulk-sender enforcement wave at major
mailbox providers made the posture visible at the inbox but did not
make it visible in the operator's zone editor. dnsrec pins the
posture in a form the operator can grep.

## Clean room

This is an **independent implementation**, not affiliated with or
endorsed by the IETF, NIST, M3AAWG, or any mailbox provider, nor by
the authors of any other DNS or email-authentication linter. The
rules are derived from the public text of IETF RFC 7208, RFC 9989,
RFC 9990, RFC 9991, RFC 7489, RFC 6376, RFC 8463, RFC 8301, RFC 1035,
RFC 4648, RFC 6068, NIST SP 800-177 Revision 1, NIST SP 800-131A, and
the public M3AAWG Email Authentication Best Common Practices; no
reference implementation of any DNS or email-authentication linter was
read, vendored, or mirrored.

## License

MIT. See `LICENSE`.
