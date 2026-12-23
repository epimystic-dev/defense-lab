# Where the rules of gonecheck come from

## Read this first

gonecheck asks its questions in a certain order: what exactly was retired, was
it ever there, what still runs, what depends on it, what may stay, and what
cannot be known. That order, and the distinctions behind it, were worked out
from the DIYAN Sciences, a body of eight sciences by Devaraj S. This page
shows which passage led to which rule, so that anybody can check the step from
one to the other.

It is evidence for one thing only: that a rule has an origin that can be looked
up, or that it has none in the books. It is no evidence

- **that the tool works.** Only the tests in `tests/` say something about that.
- **that a rule is worth having.** For that, the README cites a public control
  or standard with every rule.
- **that the books are right.** What they say is reported here as their
  author's claim. We did not test it. Whoever rejects all of it can still use
  the tool.
- **that the books speak about name servers and crontabs.** They speak about
  tasks, organisations, technical systems and records in general. Applying
  their statements to saved files is our step, and that step can be wrong.

The books are published under CC BY-NC-ND 4.0. This page, and the rules that
were worked out from the books, are published with the author's permission. The
permission does not say that the derivation is right or that the tool works.

Everything on this page is in our own words, except the sentences in the last
section.

### How to read the references

`X91 91.12` means layer 91 of the book on the dimensional universe, section
91.12. The letters are only short names for the books.

| Code | Book | Layer or law |
|---|---|---|
| X38 | DIYAN Sciences of Dimensional Universe | 38, -5D: De-Creation and Deconstruction |
| X41 | same | 41, Negative Dimensional Convergence Toward the Terminal Reference |
| X53 | same | 53, Surviving Operation After Dimensional Cancellation |
| X82 | same | 82, The Negative Dimensional Field |
| X83 | same | 83, The 0D Terminal Reference |
| X91 | same | 91, Unified Law of 0D Terminality |
| M3 | DIYAN Sciences of Money | 3, Memory Continuity and the Persistence of Claims |
| M218 | same | 218, When a Monetary Record Becomes Inactive |

The books call a completed ending 0D or terminality. This page simply says that
something has ended.

## From the books to the rules

| Rule or step | Layer and section | What the layer says, in our words | What was built from it |
|---|---|---|---|
| Name it first: GONE-010, GONE-011 | X91 91.7, 91.87; X41 41.75 | One can only say that something has ended after naming it. While it is unclear what belongs to it, the statement has to wait. | Without a name or a retired inventory row there is no run (exit code 2). GONE-011 asks when a short name, a former address or a former alias target turns up that nobody listed, or when the name stands inside a longer one. GONE-010 asks what a column of a retired row holds that may be another name of it. |
| It must have been there: GONE-009 | X91 91.12, 91.118 (condition II); X38 38.14; X82 82.10 | What never ran has not come to an end. Only something that was really there can be taken away. | GONE-009 reports a name that no file has ever shown. `--before` takes older copies as proof; comments and retired inventory rows count as proof too. |
| Look everywhere it could be, and say where you did not look: GONE-009 | X91 91.9, 91.118 (conditions III and V); X83 83.9 to 83.11 | Whoever speaks about the whole has to look at every part that matters for it. | Five kinds of files. Every report says what was looked at and what was not. GONE-009 also reports a zone that was not given, and a kind of file that only an older copy covers. |
| Its own face to the outside: GONE-001 | X38 38.18, 38.19, 38.91 | Only some of its connections make a system what it is. When a technical platform is shut down, its services and interfaces go, while hardware and archives may stay. | GONE-001. The name it published is its own interface; a mention anywhere else falls under another rule. |
| What depends on it: GONE-002, GONE-005 | X82 82.20, 82.29, 82.30 | A loss reaches something else only through a real dependency, and that has to be shown for each thing it reaches. A place in some order does not show it. | GONE-002 follows the records themselves, one step at a time, and prints the path. GONE-005 reports configuration lines and list rows that name it. A similar name is not proof: a word is also found inside a longer name (`crm` in `new-crm`), and the finding then says "contains". The README lists this under false positives. |
| What runs by itself: GONE-003 | X91 91.36, 91.38 | Work that a machine carries on after the people have left still belongs to the whole, however little of it can be seen. | GONE-003, for scheduled jobs, crontab settings and system units. |
| Claims that are still honoured: GONE-004 | M3, the mechanism and the challenge condition; M218, the opening and the mechanism | A claim from the past keeps its force while some system holds the record and accepts it. A record is mere information only when no way to use it is left. | GONE-004: a key that is still listed for a server, or an account that is not disabled there. The next section names the limit of this step. |
| A pause is not an end: GONE-006 | X91 91.31 to 91.33; X83 83.29, 83.30; X38 38.28, 38.29, 38.47 | Idle, suspended or switched off is a different state from ended, as long as the thing can simply be taken up again. | GONE-006 and the answer `switched off`. |
| The shutdown is work too: GONE-007 | X41 41.7, 41.21, 41.74, 41.77; X91 91.35, 91.102 | Taking something apart is itself an activity. While it goes on, the end has not come. | GONE-007 and the list `shutdown_work` in the note. |
| What stays must belong elsewhere: GONE-008 | X83 83.36, 83.55, 83.58; X82 82.33; X53 53.45 | Results, parts and records may outlive a thing without casting doubt on its end, if they stand under something else that can be identified. | The list `kept` in the note, GONE-008, and the list of what was kept in every report. |
| No quiet narrowing | X83 83.98; X91 91.3, 91.10 | It is fine to speak about a small part only. It is not fine to leave out parts that still run and to speak about the whole all the same. In the other direction, the end of a part says nothing about what surrounds it. | What was left out is named in the report. An entry in the note that would hide the retired name everywhere is refused. An address range that is wider than the retired one is not a hit. |
| A label is not an end | X91 91.20, 91.85, 91.113; X83 83.17, 83.135; X41 41.85 | Saying that something is over, or wanting it to be, does not make it so. Somebody has to look. | `--inventory`: a status of `retired` is a claim to be checked. |
| Not knowing is an answer: GONE-009, GONE-010, GONE-011 | X91 91.88; X83 83.50; X41 41.86 | Seeing nothing is not the same as there being nothing. What is not known stays open. | The answer `cannot tell`, given by GONE-009, GONE-010 and GONE-011. |
| One is enough | X41 41.79; X91 91.15 | One activity that goes on prevents the end as surely as a thousand. There is no threshold. | One live entry decides the answer. There is no score and no percentage. |
| A later thing under the same name: GONE-012, GONE-010 | X91 91.81, 91.82; X83 83.63, 83.128; X38 38.84, 38.85 | What starts after an end is something new, even under the old name. X91 91.82 adds a second possibility that has to be kept apart from this one: the first ending was declared too early, and what looks new is the old thing going on. | A name or an address that another row has in use is not searched for. For an address that is a remark (GONE-012). For a host name, or if nothing of the row is left, the answer is `cannot tell` (GONE-010), because an asset list does not show which of the two cases it is. |
| History is not operation | X41 41.17, 41.82; X53 53.46; X38 38.48; X91 91.45 | Records may stay. They do not show that anything still runs. | A remark, a retired row, or a comment without a complete entry in it does not count as something that is left. It only proves that the thing was there. A complete entry behind a comment sign can come back and is GONE-006. A retired row without a usable name is reported as a gap (GONE-010). |
| Entries, not people | X91 91.90; X83 83.137 | That something ended is a statement about an activity. It says nothing about anybody's worth. | The report is about entries and ranks nobody. Inventory columns that usually hold people are not used as names. |

## Ours, not the books'

### Where the tool decides otherwise than the books would

- **Every login that is still there counts as live (GONE-004).** X41 41.18, X53
  53.44 and X83 83.56 say the opposite about unused ability: that something
  could be used does not keep a task from having ended. gonecheck reports the
  login whether anybody uses it or not, because NIST SP 800-53 Rev. 5 AC-2(3)
  asks for accounts to be disabled that nobody needs any more, and NISTIR 7966
  section 5.2 for access to be ended when an application is retired. M3 and M218 support only
  the narrower point that a claim which a system still accepts is more than
  history.
- **A published DNS record counts as live (GONE-001, GONE-002).** By X41 41.17,
  a structure that is left over is not automatically an activity. We count it
  because a name server keeps answering for it, and because of the takeover
  risk that NIST SP 800-81r3 describes.
- **`gone` says less than the books' ending.** The books also ask that the
  undertaking was closed (X91 91.16, 91.118, condition VII) and that the time
  of its end can be stated (condition IV). Files show neither. `gone` means:
  it was there once, and the files that were given hold nothing of it that is
  live, switched off or unclear. What the note keeps or leaves out, names that
  the report lists as not searched for, a wildcard record that still answers
  (GONE-012) and what a disabled rule would have looked for are not covered.
- **An address that is in use again is taken for a new thing without a check
  (GONE-012).** X91 91.82 asks that this be told apart from an ending that was
  declared too early. gonecheck cannot do that for an address. It names it in
  the report and leaves the question to the reader.

### What the books do not say

- **Anything technical.** The file formats, the matching of names, the lists of
  words, the severities, the exit codes and the wording of the four answers are
  ours. The same goes for wildcard records (RFC 4592), delegated zones,
  netmasks, and reading `-` like `_`.
- **That a leftover needs a named owner and an end date (GONE-008).** The books
  ask only that it belongs to something that can be identified (X83 83.55,
  83.58). The owner comes from NIST SP 800-53 Rev. 5 CM-8(4) and CIS Controls
  v8 1.1. The end date is ours, and so are the rules that `tbd` is not an owner
  and that a leftover without an owner counts as `still live`.
- **That a mistyped name looks like a removed one (GONE-009).** X91 91.12 gives
  the condition that the thing was once active. The typing mistake is our
  reason to test it.
- **What a comment means (GONE-006).** We treat a comment that holds a complete
  entry as switched off, and every other comment as history.
- **Anything about keys and accounts.** M3 and M218 are about balances, debts
  and records of money. Reading them as a statement about logins is our
  transfer. What X91 91.37 calls delegated is work that somebody else carries
  on, not a right to log in.
- **That survivors have to be listed.** X82 82.33 says that parts of a whole may
  survive it, and X82 82.34 that the survival of what lay beneath it has to be
  established. The list in the report is our conclusion.
- **How to tell what makes a system from what merely takes part.** X38 38.18
  leaves this to the single case. gonecheck uses the weakest form: the names
  it published itself on one side, a mention anywhere else on the other.
- **How two passages fit together.** X53 53.44 says that an ability at rest does
  not prevent an ending; X91 91.33 says that rest is not an ending. We read
  them together as: nothing is active, but nobody has shown that it is over.
  That is the answer `switched off`.

## Where this meets existing work

None of these steps is new when taken alone.

- **Shutdown runbooks.** Public runbooks for retiring a server already ask for
  its DNS records, jobs, keys and accounts to be removed, and for its name and
  addresses to be searched for in the configuration. gonecheck does the part of
  that work which saved files can answer.
- **Laboratory practice.** A test that finds nothing counts only if a control
  sample shows that it could have found something. `--before` is that control
  for a search.
- **Work on subdomain takeover.** That a DNS record can outlive what it points
  to, and that others can then answer for it, is well known. Scanners look for
  it from the outside. gonecheck looks at saved files from the inside and
  starts from what the operator says was retired.

Public controls and standards already ask for most of what the rules check:

| What is asked for | Where |
|---|---|
| Remove DNS records and delegations that are no longer in use | NIST SP 800-81r3 sections 3.6.1 and 3.6.2 and Appendix B (glossary entry DNS hygiene); OWASP WSTG v4.2 WSTG-CONF-10 |
| End access together with the application, and disable accounts that expired, belong to nobody or are not used | NISTIR 7966 section 5.2; NIST SP 800-53 Rev. 5 AC-2(3); CIS Controls v8 6.2 |
| Remove services that are no longer needed | NIST SP 800-53 Rev. 5 CM-7(1); CIS Controls v8 4.8 |
| Update the inventory at a removal, and name who is accountable | NIST SP 800-53 Rev. 5 CM-8(1) and CM-8(4); CIS Controls v8 1.1 |
| Do not give a used identifier to something else too early | NIST SP 800-53 Rev. 5 IA-4 |
| Do not use something after its release, and clean up after use | CWE-672, CWE-459 |
| Say so when the evidence is not enough to decide | NIST SP 800-53A Rev. 5 section 3.3; this is the public basis for `cannot tell` |

What the derivation contributed is the combination: the demand that the thing
was once seen, an answer of its own for what is only paused, the shutdown as
work that can itself be left running, a list of what may stay and under whose
care, names in use again as something new, and an answer that one live entry
decides. A web search in December 2026 for a tool that checks DNS, jobs, logins
and configuration together for retired names found runbooks and single-purpose
tools. That is a search, not a proof.

## Quotations

The sentences in this table are quoted word for word. They are (c) Devaraj S,
DIYAN Sciences, CC BY-NC-ND 4.0, https://sarvasunya.com, used with the author's
permission and not covered by this project's licence.

| # | Layer | Section | Quotation |
|---|---|---|---|
| 1 | X91 | 91.7 | "Terminality Cannot Be Assigned Without Specifying What Has Ended." |
| 2 | X91 | 91.12 | "A Function Never Activated Must Not Automatically Be Classified as Having Completed an Operational Episode." |
| 3 | X91 | 91.20 | "Formal Declaration Cannot Replace Actual Operational Closure Conditions." |
| 4 | X91 | 91.33 | "Dormancy Is Not Identical to Terminality." |
| 5 | X91 | 91.88 | "Incomplete Evidence Cannot Establish Complete Terminality." |
| 6 | X41 | 41.21 | "Where terminal closure is claimed, the convergence process itself must no longer constitute a remaining relevant fluctuation." |
| 7 | X82 | 82.29 | "Loss Propagation Is Determined by Actual Dependencies, Not Automatically by Dimensional Index Order." |
| 8 | X83 | 83.55 | "Surviving Result = Persisting Constituted State Under a Separately Identifiable Reference." |
| 9 | X83 | 83.98 | "A system cannot be declared terminal by excluding its operating components while retaining the claim that the whole system is terminal." |
| 10 | X83 | 83.128 | "The name alone does not merge the intervals." |
| 11 | X53 | 53.44 | "A Dormant Capacity Must Not Be Mistaken for an Active Dimensional Function When Determining Local 0D." |
| 12 | M3 | none | "A stored record alone is not sufficient if no system can interpret it." |

The layers of the book on money have no numbered sections; number 12 stands in
the challenge condition of M3. A program found all twelve sentences word for
word in the sections named here, and confirmed that every section cited on this
page exists, on 2026-12-23.
