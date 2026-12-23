# gonecheck

Is a retired system really gone? gonecheck looks for what was shut down in
files you have already saved: DNS zones, crontabs, SSH keys, account lists,
configuration and inventories. It lists what is still live, what is only
switched off, and what it cannot tell. It is meant for administrators, and for
whoever has to sign off that a shutdown is finished. It reads files and
connects to nothing. Python 3.9 or later, standard library only.

Part of [defense-lab](https://github.com/epimystic-dev/defense-lab).

## The four answers

| Answer | What it means | Exit code |
|---|---|---|
| `still live` | Something still works or still leads there: a DNS record, a job, a login, a line of configuration. | 2, or 1 if nothing is rated HIGH |
| `switched off` | Nothing is live, but something was only disabled or commented out and can come back. | 1 |
| `cannot tell` | The files do not settle it. For example, none of them ever showed the name. | 1, or 2 with `--strict` |
| `gone` | It was there once, and these files hold nothing of it that is live, switched off or unclear, apart from what the report itself lists as kept, left out or not searched for. | 0 |

If more than one fits, the upper one wins. A file that cannot be used makes the
exit code 2 in any case. A rule that you switch off with `--disable` no longer
looks, so `gone` then says nothing about what it would have found.

## First run

A customer database called `old-crm` was shut down. `examples/live/` holds
three files that were saved afterwards. Run this from the project folder;
nothing has to be installed:

```
python -m gonecheck --retired old-crm.example.com,old-crm,192.0.2.20 --dns examples/live/zone.txt --jobs examples/live/crontab.txt --logins examples/live/authorized_keys
```

Exit code 2, and this report:

```
HIGH GONE-004 examples/live/authorized_keys:1 [old-crm.example.com]: an SSH key that is still listed names old-crm
HIGH GONE-003 examples/live/crontab.txt:3 [old-crm.example.com]: a scheduled job that is switched on names old-crm
HIGH GONE-002 examples/live/zone.txt:6 [old-crm.example.com]: the TXT record of example.com still names 192.0.2.20
HIGH GONE-001 examples/live/zone.txt:10 [old-crm.example.com]: its DNS record is still published: old-crm.example.com A 192.0.2.20
HIGH GONE-002 examples/live/zone.txt:11 [old-crm.example.com]: the CNAME record of shop.example.com still leads to it: shop.example.com -> old-crm.example.com
HIGH GONE-002 examples/live/zone.txt:12 [old-crm.example.com]: the CNAME record of help.example.com still leads to it: help.example.com -> shop.example.com -> old-crm.example.com
MEDIUM GONE-006 examples/live/crontab.txt:4 [old-crm.example.com]: a scheduled job that is commented out names old-crm

GONE-001: Delete the record. A name that outlives its system can be answered by whoever gets the address or the hosting next.
    source: NIST SP 800-81r3 Appendix B (glossary entry DNS hygiene) and section 3.6.2; OWASP WSTG v4.2 WSTG-CONF-10
(the same two lines for each of the other rules that fired)

zones: example.com
looked at: 1 dns, 1 jobs, 1 logins; not looked at: config, list
gonecheck: still live (unhealthy); high=6 medium=1 info=0 files=3
```

Each finding gives the severity, the rule, the place, the retired thing in
brackets, and what was found. Below that stands, once per rule, what to do and
the public source behind it.

A text search for `old-crm` finds five of these seven places. It misses line
6 of the zone, where the mail policy holds only the address, and line 12,
where `help` gets there by way of `shop`. It also cannot tell the job that
runs from the one that is commented out.

One leftover is not in the list: the export job on line 5 of the crontab. It
was written for the move, and nothing in it names the old system, so only you
can say that it belongs to the shutdown, in [the closing note](#the-closing-note).

## How to name what was retired

`--retired` takes all names of one thing, separated by commas: the full host
name, the short name, the address, the service account. Repeat the option for
the next thing. The first name is the label in the report. `--inventory` and
[the closing note](#the-closing-note) can name things as well.

| You give | It finds | It does not find |
|---|---|---|
| a word: `old-crm` | the whole word: `rsync old-crm:/data`, `backup@old-crm`, `OLD_CRM_URL`, `old-crm-backup.timer`, `mysqldump -hold-crm` | `old-crm2`, `gold-crm` |
| a DNS name: `old-crm.example.com` | itself and every name below it: `https://old-crm.example.com:8443/x`, `db.old-crm.example.com`, `old-crm.example.com.pem`, `tunnel@old-crm.example.com.service`, `^old-crm\.example\.com$` | `gold-crm.example.com`; it asks about `my-old-crm.example.com` |
| an address or range: `192.0.2.16/28` | every address and smaller range inside it: `ip4:192.0.2.20`, `192.0.2.20:22`, `wg-192.0.2.20.service`, `192.0.2.20/24` (one host with its netmask), `192.0.2.16/30` | the wider range `192.0.2.0/24` |

The same search is used everywhere: in units, jobs, paths, configuration and
lists. Case does not matter, and in a word `-` and `_` are the same. The name of
a systemd unit, such as `old-crm.timer`, counts as a word. Not accepted are
URLs, ports, `*`, bare numbers and non-ASCII letters; write an international
name in its `xn--` form.

Where a name may mean something else, gonecheck does not guess. It asks
(GONE-011):

- The full name or the address stands inside a longer name:
  `my-old-crm.example.com`, `backup-old-crm.example.com@22.service`,
  `old-crm.example.com.other.test`. Only in a zone file, where every name is
  complete, `my-old-crm` is certainly another host.
- You gave only the full name, and its first part turns up alone, for example
  in a crontab.
- An address that a zone shows for the name, now or in an older copy, still
  stands somewhere, or the host that its alias led to does. If another name had
  the same address, the report says which one: it may be the leftover.

Leave out a name in a zone that is not yours, such as the one that a hosting
provider gave you. Nobody could give its zone file, so the answer would stay
`cannot tell` (GONE-009), and gonecheck asks about it by itself if your zone
shows that the retired name led there. An account with one dot in its name, such
as `svc.crm`, needs no zone file as long as it is only seen as an account.

## Older copies

A search that finds nothing proves little, because a misspelled name finds
nothing either. Here `old-crm` is written with an `n` at the end:

```
python -m gonecheck --retired old-crn.example.com --dns examples/gone/zone.txt
```

Exit code 1:

```
MEDIUM GONE-009 [old-crn.example.com]: no file, old or new, shows that old-crn.example.com ever existed; a mistyped name looks the same

(what to do about it)

zones: example.com
looked at: 1 dns; not looked at: jobs, logins, config, list
gonecheck: cannot tell (unknown); high=0 medium=1 info=0 files=1
```

So gonecheck says `gone` only if some file has shown the name. An older copy
does that: `--before dns=old/zone.txt`, where the word before `=` is `dns`,
`jobs`, `logins`, `config` or `list`. Older copies prove that something was
there and never cause a finding. A comment that mentions the name is proof
enough too, and so is a retired row in the inventory.

The answer is also `cannot tell` when the zone that would hold the name was not
given, when an older copy shows a live entry and no current file of that kind
was given, or when part of a file was not understood. An `--inventory` file
does not count as the current copy of a list; give it with `--list` as well if
it is one.

## After the clean-up

The records, the job and the key have been removed, the aliases lead to the
new shop, and an archive stays on purpose. A short note names its owner and
says that the export job belonged to the shutdown. The files from the first
run now serve as older copies:

```
python -m gonecheck --note examples/gone/note.json --dns examples/gone/zone.txt --jobs examples/gone/crontab.txt --logins examples/gone/authorized_keys --before dns=examples/live/zone.txt --before jobs=examples/live/crontab.txt --today 2026-12-23
```

Exit code 0:

```
kept: archive.old-crm.example.com (owner: records team, until 2031-12-31) at examples/gone/zone.txt:13
5 entries of the older copies are no longer there
zones: example.com
looked at: 1 dns, 1 jobs, 1 logins; not looked at: config, list
gonecheck: gone (healthy); high=0 medium=0 info=0 files=6
```

## A whole inventory

If your asset list says what was retired, you do not have to type any names.
Every row whose status says "Retired", "Decommissioned" or the like is
checked:

```
python -m gonecheck --inventory examples/inventory/assets.csv --dns examples/live/zone.txt
```

Exit code 2:

```
HIGH GONE-002 examples/live/zone.txt:6 [old-crm]: the TXT record of example.com still names 192.0.2.20
(three more)

(what to do, as above)

1 INFO finding not shown; add --include-info
2 retired things: 1 gone, 0 cannot tell, 0 switched off, 1 still live
not searched for: 1 name of a retired row (192.0.2.10 in examples/inventory/assets.csv:4)
not counted: 2 comments or remarks that name it (examples/inventory/assets.csv:3, examples/inventory/assets.csv:5)
zones: example.com
looked at: 1 dns, 1 inventory; not looked at: jobs, logins, config, list
gonecheck: still live (unhealthy); high=4 medium=0 info=1 files=2
```

The list holds two retired rows. `old-crm` is still live. `fax-gw` is gone;
its address now belongs to `www`, which the list shows as in use, so that
address was not searched for, and the report says so. If a host name is in use
again, or if nothing of a row is left to search for, the answer for that row is
`cannot tell` (GONE-010). Remarks such as "replaces old-crm" are history: they
are listed and do not count. `--json` gives the answer for each row.

A real list has columns that gonecheck does not know. If one of them holds what
may be another name of a retired row, for example a host name under "Display
Name", the answer is `cannot tell` (GONE-010), and the report gives the two
options that settle it: `--column "name=Display Name"` searches for these names,
and `--column "other=Display Name"` says that they are none.

Good moments for a run are the end of a shutdown, some weeks later, because
leftovers can come back, and once a year for the whole inventory.

Nothing has to be installed. `python -m pip install -e .` gives you the
`gonecheck` command everywhere.

## Files to save

Each of these options takes one or more files, so `--dns zones/*.txt` works
where the shell expands the `*`.

| Option | What it reads | Where it comes from |
|---|---|---|
| `--dns` | zone files | the export of your DNS provider, the zone file of your name server, or saved `dig axfr` output |
| `--jobs` | crontabs and unit lists | `crontab -l > crontab.txt` for each user, `/etc/crontab`, the files in `/etc/cron.d`, and `systemctl list-unit-files > units.txt` |
| `--logins` | SSH keys and accounts | copies of each `authorized_keys`, `/etc/passwd`, or an account list as CSV or JSON |
| `--config` | configuration made of lines | copies of web server files, `/etc/hosts`, `/etc/fstab`, unit files, scripts |
| `--list` | lists of things that exist | certificates, monitors or backup jobs, as CSV or JSON |
| `--inventory` | the asset list | an export as CSV or JSON; it is searched like a `--list` file as well |

Leave out `/etc/shadow` and private keys; gonecheck has no use for them. The
report shows DNS names and targets, the names and notes you gave, names in
retired rows, unit states, dates, and status words it does not know. It never
prints a command, a configuration line, a key or an account entry. Look those up
by file and line.

- A zone file has to say which zone it is, with an SOA record or `$ORIGIN`.
  Otherwise, or if its names are incomplete, write `--dns example.com=zone.txt`.
  If its names are complete and only the final dot is missing, write
  `--dns .=zone.txt`.
- Save a zone transfer with everything `dig` prints: the first line, the closing
  SOA record and the count of records show whether it is whole. The answer to a
  single question is not a zone and is reported (GONE-010).
- If a zone file has `$INCLUDE` lines, give the files they name as well.
- Save `systemctl list-unit-files`, with its headers and its last line.
  `list-timers` can leave out timers that are switched off, so it is refused.
- Text may be UTF-8, or UTF-16 with a byte-order mark, with any line endings.
  Everything else is refused, not guessed.

### Live, switched off, or history

| Option | Live | Switched off | History, never a finding |
|---|---|---|---|
| `--dns` | a record | a complete record behind `;`, also with up to four words before it, as in `;DISABLED old-crm A 192.0.2.20` | other comments |
| `--jobs` | a job, a crontab setting, a unit that is enabled or that another unit can start | a complete job behind `#`, also with up to four words before it, as in `#DISABLED 0 3 * * * ...`; a unit that is disabled or masked | other comments |
| `--logins` | a key, an account | a complete key or account behind `#`, an account that is disabled or has the shell `nologin` or `false` | a key that expired before `--today`, other comments |
| `--config` | every line that is not a comment | - | comments |
| `--list` | a row in use, also one without a status | a row marked as disabled, stopped, parked and so on | a row marked as retired, removed, expired and so on; remarks |

History is not a leftover, but it proves that the thing was there once. A
line that is not understood counts as live: it is searched as plain text and
reported (GONE-010). So is a DNS record of a type that gonecheck does not know,
or with data in the generic form `\#`, unless it is an address or a service
record.

## The closing note

Files do not know what you decided. An optional JSON note says it. It can
also hold the names, so that the next check needs no `--retired`. This is
`examples/gone/note.json`:

```json
{
  "retired": [["old-crm.example.com", "old-crm", "192.0.2.20"]],
  "kept": [
    {"name": "archive.old-crm.example.com", "owner": "records team",
     "until": "2031-12-31", "why": "invoices must be kept"}
  ],
  "shutdown_work": ["crm-export"],
  "not_part_of_it": []
}
```

| Key | What it holds |
|---|---|
| `retired` | names, or lists of names that belong to one thing |
| `kept` | what stays on purpose. `name` is required. `owner` is a team or a role; if it is missing or a placeholder such as `tbd`, the entry is reported (GONE-008). `until` is the last day it may stay, compared with `--today`. `why` is free text. `in` limits the entry to some kinds of files, for example `["dns"]` for a name that lives on as a redirect. |
| `shutdown_work` | jobs, accounts or units that exist only for the shutdown. As long as one is live, the shutdown is not finished (GONE-007). One that no file has ever shown is reported too (GONE-009). |
| `not_part_of_it` | look-alikes that belong to something else |

Every key is optional, and an unknown key is an error, so a typing mistake
cannot pass. The report lists what was kept and left out. An entry that would
hide the retired name everywhere is refused.

## Rules

There are 12 rules. Eight say what is there, three say what could not be
decided, and one is a remark.

| ID | Severity | What it catches | Citation |
|---|---|---|---|
| GONE-001 | HIGH | A DNS record of its own is still published: under its name, under a name below it or one that contains it, or as the reverse record of its address | NIST SP 800-81r3 Appendix B (glossary entry DNS hygiene) and section 3.6.2; OWASP WSTG v4.2 WSTG-CONF-10 |
| GONE-002 | HIGH | Another DNS record still leads to it, directly or through other aliases, or names it in its text | NIST SP 800-81r3 section 3.6.1; OWASP WSTG v4.2 WSTG-CONF-10; CWE-672 |
| GONE-003 | HIGH | A scheduled job, crontab setting or system unit that is switched on names it | NIST SP 800-53 Rev. 5 CM-7(1); CIS Controls v8 4.8 |
| GONE-004 | HIGH | An SSH key that is still listed, or an account that is not disabled, names it | NIST SP 800-53 Rev. 5 AC-2(3); NISTIR 7966 section 5.2; CIS Controls v8 6.2 |
| GONE-005 | MEDIUM | A configuration line or a list row that is in use names it | CWE-672; NIST SP 800-53 Rev. 5 CM-8(1) |
| GONE-006 | MEDIUM | Something that names it was switched off or commented out, but not removed | CWE-459 |
| GONE-007 | MEDIUM | Work that exists only for the shutdown is still live | CWE-459 |
| GONE-008 | MEDIUM | Something was kept without an owner, its last day has passed, or there is no `--today` to compare that day with | NIST SP 800-53 Rev. 5 CM-8(4); CIS Controls v8 1.1 |
| GONE-009 | MEDIUM | No file, old or new, has ever shown a name you gave, no zone file that would hold it was given, or an older copy shows it and no current file of that kind was given | NIST SP 800-53A Rev. 5 section 3.3 |
| GONE-010 | MEDIUM | Part of a file is missing or was not understood, a retired row has no usable name, one that is in use again, or what may be one in a column nobody explained, or the status of a row is missing or not known | NIST SP 800-53A Rev. 5 section 3.3 |
| GONE-011 | MEDIUM | The first part of a retired DNS name turns up alone, its full name or address stands inside a longer name, or its former address or alias target turns up, and nobody said whether that belongs to it | NIST SP 800-53A Rev. 5 section 3.3 |
| GONE-012 | INFO | The name or address lives on under something else: a wildcard record still answers for it, or another row in use has the address | NIST SP 800-53 Rev. 5 IA-4; RFC 4592 section 3.3.1 |

GONE-001 to GONE-005, GONE-007 and GONE-008 mean `still live`; what was kept
without an owner still belongs to the retired system. GONE-006 means `switched
off`. GONE-009 to GONE-011 mean `cannot tell`. GONE-012 does not change the
answer.

`GONE-000` is not a rule. It reports an input that could not be used at all:
missing, unreadable, empty, wrongly encoded, or not in the format of its
option. It is always HIGH, cannot be switched off, and is printed on stderr
as well. The other files are still checked.

The severities are this lab's choice, not the standards'. HIGH is what works
for an attacker, or fails in operation, without anybody doing anything.
MEDIUM is what somebody should look at. CWE-459 is a loose fit: it is about
resources that a product leaves behind.

## Tables

Inventories, lists and account lists are tables: CSV separated by commas,
semicolons, tabs or vertical bars, or JSON: a list of objects, or one object
that holds exactly one such list. [TABLES.md](TABLES.md) lists the headers and
status words that gonecheck knows and how it reads them. If yours differ,
`--column status=Phase` reads the column "Phase" as a status, and
`--status-word retired=Mothballed` teaches a status word.

Save the whole list. A JSON file with a field such as `nextToken`, `hasMore` or
`recordsTotal` that says there is more is refused. A bare JSON list and a CSV
file cannot say so.

## Options and exit codes

Besides the options above there are these:

| Option | Meaning |
|---|---|
| `--today YYYY-MM-DD` | the day that dates are compared with; the clock is never read. Like `--note`, it can be given once only. |
| `--strict` | exit code 2 for `cannot tell`; INFO findings are shown and count |
| `--include-info` | show INFO findings |
| `--disable GONE-012` | switch a rule off (repeatable). The report says so, and `gone` then no longer covers what that rule looks for. It is an error if no rule is left that could find something live in the files given. |
| `--json` | one JSON document instead of the text report |
| `--version`, `--help` | print the version or the help and stop |

The exit codes stand with the four answers above. Code 2 also means that a file
could not be used, that an option was wrong, or that the tool itself failed, and
with `--strict` INFO findings beside the answer `gone` give code 1.

Results go to stdout, errors to stderr. The text report always ends
with the line `gonecheck: ANSWER (VERDICT); high=N medium=N info=N files=N`.
The verdict is the word that every linter in this lab uses: `healthy`,
`needs-attention`, `unhealthy` or `unknown`. A character outside printable
ASCII appears as `<U+XXXX>`.

The JSON document has the keys `tool`, `version`, `source` (the files),
`findings` and `summary`. A finding has `rule_id`, `severity`, `target` (the
retired thing; if several have the address that was found, the first of them
"and 3 more"), `message`, `hint` and `citation`, and `path` and `line` where
it has a place. `summary` holds the overall `answer` and `verdict`, the answer
for every retired thing under `retired`, the counts (INFO findings included),
what was kept and left out, which names of retired rows were not searched for
and why (`not_searched_for`), which inventory rows are only switched off and
were therefore not checked, and what was and was not looked at.

## Honest scope

gonecheck searches the files you give for the names you give. It follows DNS
aliases, understands address ranges, tells live from switched off, and says
what it did not look at. It is not a scanner: it asks no name server, opens no
connection and tries no login. A clean run means that these files hold no trace
of these names. It is not a security assessment.

What it cannot see:

- Kinds of files you did not give. Without a `--logins` file, `gone` says
  nothing about logins. The line `looked at` names what was missing.
- Firewalls, registrars, hosted services and other people's zones, unless you
  save a list of them and give it with `--list`.
- What a script or an included file does. A job that calls a script is judged
  by its own line. Give those files with `--config` as well.
- Lines that only look like comments. In a `--config` file every line that
  starts with `#` or `;` is taken for one, except `#include`. Where your
  format says otherwise, look at the places after `not counted` in the report.
- Where an alias leads once it leaves the zones you gave, and whether a
  leftover name could really be taken over.
- Names that are spelled differently (`oldcrm`, `ip-192-0-2-20`) or put together
  at run time. `%2F`, `\x2d` and `\u002d` are decoded, other encodings are not.
  The reverse form of an address (`20.2.0.192.in-addr.arpa`) is understood only in
  zone files.
- A range of addresses written with its two ends, such as
  `192.0.2.10-192.0.2.30`. Only the ends are seen.
- A zone that was deleted as a whole. No current file can show that, so the
  answer stays `cannot tell`.
- Whether a login really opens. gonecheck sees that a key is listed or that an
  account has a shell, and not that a password is locked in `/etc/shadow`.
- A first part made of letters only, such as `crm`, inside a longer word
  (`crm-export`), or as a usual directory name in a path (`/var/mail`).
  GONE-011 does not ask about those; list the word with `--retired`.
- What stands in a column that usually holds people or remarks, such as "Owner"
  or "Notes", or a single word in one that usually holds facts, such as
  "Location" or "Model", in a retired row. [TABLES.md](TABLES.md) lists these
  kinds. A column for a former name, such as "Previous Name", is asked about.
- That a file was shortened, or is not the list you meant, if nothing in it
  shows it.
- Parts of the system under a name nobody listed. `gone` speaks about the
  names you gave.
- Data on disks (NIST SP 800-88 Rev. 2 covers that), running processes and
  backups.

## False positives

- **An address that was given to another system.** Its records look as if they
  led to the old one. `--inventory` notices this if the new row is in the list.
  Otherwise leave the address out.
- **Short or common names.** `crm` is also found in `new-crm`, and `web1` in the
  `web1` of another domain; the finding then says that a name contains it.
  `mail` is also an account and a command, and GONE-011 asks about it. Use the
  full name, or list the look-alike under `not_part_of_it`.
- **A former address that a new system took over, or that several sites
  shared**, and the host that an alias led to. GONE-011 asks. If it is no
  leftover, list it under `not_part_of_it`.
- **Another host whose name ends like the retired one.** For
  `crm.example.com`, GONE-011 asks about `new-crm.example.com` wherever it
  stands outside a zone file. List it under `not_part_of_it`.
- **Sentences in comments that read like a job or a record**, such as
  "# 3 4 servers of old-crm". They count as switched off.
- **Columns that say what a thing was.** A column such as "Description" that says
  "replaces old-crm" in a live row counts as use. Read it with
  `--column remark=Description`.
- **Columns in a retired row that hold one word**, such as "Project". GONE-010
  asks once for each column whether that is a name.
- **The comment of an SSH key is only a label.** A key that was made on the
  old machine may be in use on a new one. It is still worth replacing.
- **A name that lives on as a redirect.** List it under `kept` with
  `"in": ["dns"]` and an owner. If it still points at the retired address, it
  is reported all the same.
- **Accounts that are disabled on purpose**, for example for the audit trail.
  CIS Controls v8 6.2 allows that. List them under `kept`.
- **Configuration that blocks or only labels the old address**, and comments
  that begin with `//`, `/*` or `<!--`: only `#` and `;` start one here.
- **Units that nothing starts any more.** A unit in the state `static` counts
  as live, because another unit can start it.
- **Lists without a status column.** Every row counts as in use.

## Other ways to do this

- **Text search** (`grep -r`) is a good first look. It misses short names in a
  zone file, chains of aliases and address ranges, cannot tell live from switched
  off, and an empty result looks the same for "gone", "misspelled" and "wrong
  file".
- **Scanners for subdomain takeover** ask live servers what can be taken over
  today. gonecheck needs no network and also covers internal names.
- **Zone checkers**, such as [dnsrec](../2026-10-25_dnsrec/) in this lab, **host
  audits** and **asset databases** do not know which names are dead, or know one
  platform only.

## Where the rules come from

Each of the twelve rules cites a public control or standard. Which questions
are asked, and in which order, was worked out from the DIYAN Sciences by
Devaraj S: what exactly has ended, was it ever there, what still runs, what
depends on it, what may stay and under whose care.
[DERIVATION.md](DERIVATION.md) goes through it rule by rule and says what is
not from the books. The books are their author's claims and no evidence that
this tool works; its tests are.

## Clean room

This is an independent implementation, not affiliated with or endorsed by
NIST, CIS, OWASP, MITRE or the IETF. The file formats follow RFC 1035 and the
public manual pages of cron, systemctl and sshd. No code or rule text of
another tool was read, vendored or mirrored.

## License

MIT. See `LICENSE`. The quotations in `DERIVATION.md` are not covered by it;
that file names their licence.
