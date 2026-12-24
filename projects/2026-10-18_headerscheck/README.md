# headerscheck

Static security-header posture linter for saved HTTP responses. Reads
a raw HTTP response, a headers-only file (what `curl -D` writes), or
a HAR entry the operator has captured, and reports posture defects
against the OWASP Secure Headers Project baseline, OWASP ASVS v4
sections V3.4 and V14.4, the IETF Internet-Draft rfc6265bis
(cookies), RFC 6797 (HSTS), and the W3C Content Security Policy
Level 3 draft. Zero dependencies, Python 3.9+.

Part of [defense-lab](https://github.com/epimystic-dev/defense-lab).

## What it is - and what it is not

- **It is**: a parser-plus-rulepack that reads one file surface (an
  HTTP response the operator has saved) and emits findings keyed by
  rule id, with the public control (OWASP section, RFC number, W3C
  draft) printed on every finding.
- **It is not**: a live web scanner. headerscheck never connects to
  any host, service, network or user. It never fetches anything at
  runtime. It judges a policy from its text, as a browser would read
  it; it never observes a browser or a server. A clean run on your
  captured response does not prove the running server is hardened: a
  different route, a different endpoint, or a different method may
  return a different header set. Capture the responses you care about
  and run headerscheck on each.

## Install

```
python -m pip install -e .
```

Standard library only.

## Capture a response, then lint it

```
# raw response (headers + body)
curl -i https://example.test/ > response.http

# headers only
curl -D headers.txt -o /dev/null https://example.test/

# HAR entries from your browser's DevTools "Save all as HAR with content"
```

## Run

```
python -m headerscheck response.http
python -m headerscheck --json headers.txt > posture.json
python -m headerscheck session.har       # treats each entry separately
python -m headerscheck --strict response.http
python -m headerscheck --assume-http response.http   # internal HTTP endpoint
python -m headerscheck --only HDR-006 response.http
python -m headerscheck --disable HDR-010 response.http
```

The CLI exits:

- `0` healthy
- `1` needs-attention (MEDIUM findings only, or INFO under `--strict`)
- `2` unhealthy (any HIGH finding, or unreadable input), and also a
  usage error such as an unknown rule id after `--only` or `--disable`,
  or an internal error, which prints one line on stderr

Results on stdout; diagnostics on stderr.

When a file holds more than one response, each finding names the
request: `session.har#entry=3 https://b.example.test/login`. The number
is the position in the file, from 0. User name, query string and
fragment are removed from the address, because captured URLs often
carry session tokens there; a token in the path itself stays. The JSON
output has the same data in `entry` and `url`.

Blocks that are not the site's answer are not judged: interim `1xx`
responses, and a `200` block before another status line that says
"Connection established" or has no header at all (a proxy tunnel). In a
directory scan, `.json` and `.txt` files without a response are passed
over. When something was left out, the summary line ends with
`files-skipped=N` or `interim-skipped=N`; the JSON output always has
`files_skipped` and `interim_skipped`.

Files may be UTF-8, or UTF-16 with a byte-order mark. A binary body
after the headers, such as an image or a compressed page, is ignored
like any other body.

## Rules

Every rule cites the public control it implements. The citation
appears under `cite:` for every finding.

| ID | Severity | What it catches | Citation |
|---|---|---|---|
| HDR-001 | HIGH | Strict-Transport-Security is missing on an HTTPS response | OWASP Secure Headers; RFC 6797; ASVS V14.4.5 |
| HDR-002 | HIGH / MEDIUM | HSTS max-age is 0 (HIGH, disables HSTS) or below 15552000 (MEDIUM) | OWASP Secure Headers; RFC 6797 6.1.1 |
| HDR-003 | INFO | HSTS omits includeSubDomains | OWASP Secure Headers |
| HDR-004 | INFO | HSTS omits preload | hstspreload.org eligibility criteria |
| HDR-005 | MEDIUM | Content-Security-Policy is missing on an HTML response, or no enforced policy limits scripts | OWASP Secure Headers; ASVS V14.4.3 |
| HDR-006 | HIGH / MEDIUM | CSP allows inline scripts or `'unsafe-eval'` (HIGH), or only inline styles or `'unsafe-hashes'` (MEDIUM) | W3C CSP Level 3 6.7.3.2, 6.8.3; OWASP Secure Headers |
| HDR-007 | MEDIUM / INFO | CSP accepts scripts from `*` or a scheme-only wildcard without `'strict-dynamic'` (MEDIUM), or has `'strict-dynamic'` without a nonce or hash, which blocks every script (INFO) | W3C CSP Level 3 6.8.3, 8.2 |
| HDR-008 | MEDIUM | X-Content-Type-Options is missing or not `nosniff` | OWASP Secure Headers; ASVS V14.4.4 |
| HDR-009 | MEDIUM | No clickjacking protection: X-Frame-Options and CSP frame-ancestors are absent, ignored by browsers (`ALLOW-FROM`), or open to any site (`frame-ancestors *` or a bare `https:`) | OWASP Secure Headers; HTML Standard, The X-Frame-Options header |
| HDR-010 | INFO | Referrer-Policy is missing or weak | W3C Referrer Policy; OWASP Secure Headers |
| HDR-011 | INFO | Permissions-Policy is missing on an HTML response | W3C Permissions Policy; OWASP Secure Headers |
| HDR-012 | INFO | Server / X-Powered-By exposes a version banner | OWASP ASVS v4.0.3 V14.3.3 |
| HDR-013 | HIGH | Set-Cookie on HTTPS is missing the Secure attribute | rfc6265bis draft 4.1.2.5, 5.6.5; ASVS V3.4.1 |
| HDR-014 | MEDIUM | Set-Cookie is missing HttpOnly | rfc6265bis draft 4.1.2.6, 5.6.6; ASVS V3.4.2 |
| HDR-015 | MEDIUM | Set-Cookie is missing SameSite | rfc6265bis draft 4.1.2.7, 5.6.7; ASVS V3.4.3 |
| HDR-016 | HIGH | `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true` | Fetch Living Standard; W3C CORS |
| HDR-017 | HIGH | Set-Cookie with `__Secure-` or `__Host-` prefix violates its constraints (silently rejected by the browser) | rfc6265bis draft 4.1.3, 5.7 |

The cookie rules cite `draft-ietf-httpbis-rfc6265bis-22`, which is
still an Internet-Draft.

An internal rule `HDR-000` surfaces IO / parse errors, and input that
holds no HTTP response, as a HIGH finding so every result shares one
verdict rollup. It cannot be disabled.

## Honest scope

- The rules fire on the **captured response surface**. A different
  route or endpoint on the same host may return a different header
  set. headerscheck does not infer coverage; capture the responses
  that matter.
- HTTPS inference: when a HAR entry URL is available, the scheme is
  taken from the URL. When captured as raw HTTP text with no URL
  (e.g. `curl -D`), the default is HTTPS. Override with
  `--assume-http` on internal endpoints that are legitimately HTTP.
- CSP semantics: the rules evaluate a documented subset of CSP Level
  3. All enforced policies are read (several headers, or several
  policies in one header separated by commas), with the fallback from
  `script-src-elem` to `script-src` to `default-src` and the like for
  event handlers and styles. A weakness counts only when every policy
  that limits this kind of content has it. `'unsafe-inline'` does not
  count next to a nonce, a hash or, for scripts, `'strict-dynamic'`,
  because current browsers ignore it there. `sandbox` without
  `allow-scripts` counts as a policy that blocks every script. A
  report-only policy does not count as protection. Not evaluated:
  whether a nonce is random, whether a host source matches the page's
  own address, and host wildcards with a scheme or port such as
  `https://*`, which admit any site but are not reported.
- Cookie attributes: the parser reads the first cookie name/value
  pair and every subsequent `; attribute` or `; attribute=value`.
  Non-standard cookie syntax (encoded commas, legacy folds) is
  tolerated, not deeply validated.

## False-positive modes

- **Headers-only captures with no URL** are treated as HTTPS. If your
  capture is an internal plaintext endpoint, pass `--assume-http`. The
  same goes for a plain-HTTP redirect captured with `curl -iL`: the
  file does not contain the address.
- **API responses that are not HTML** silently skip HDR-005 (CSP),
  HDR-009 (clickjacking), and HDR-011 (Permissions-Policy); CSP is a
  browser-rendering control, not an API control. If your API feeds
  HTML downstream, add those headers anyway and the rules fire again.
- **Server header with no version** (e.g. `Server: cloudflare`) is
  not flagged under HDR-012; the probe only triggers when the Server
  value carries a digit.

## Changes

### 0.2.1

An internal error ends with exit code 2 and one line on stderr. Before,
it printed a traceback and ended with 1, the code for warnings only.
A folder that cannot be listed is reported as HDR-000 HIGH (exit 2),
like a file that cannot be read; before, it was left out without a word.
If that is expected, name the files instead of the folder. Symbolic links
to folders are not followed, and a folder that a Windows junction leads to
is read once. An unexpected error in one file is reported the same way, and the other
files are still judged. JSON with more than 256 nested levels is refused
with HDR-000 on every Python version.
Building from source needs setuptools 77.0.3 or later, because the
package states its licence in the current form.

### 0.2.0

Policies are now judged as browsers judge them, and only the site's own
answer is judged. Exit codes change for these inputs:

| Input | 0.1.0 | 0.2.0 |
|---|---|---|
| `'unsafe-inline'` next to a nonce, a hash or `'strict-dynamic'`; `https:` next to `'strict-dynamic'` | HDR-006 HIGH, HDR-007 | no finding |
| Several policies, only one of them weak | judged on the first header alone | no finding for a weakness that another policy closes |
| Inline styles alone, or `'unsafe-hashes'` for scripts | HDR-006 HIGH | HDR-006 MEDIUM |
| `script-src-elem *` next to a strict `script-src` | no finding | HDR-007 MEDIUM |
| A policy that limits no scripts, such as `upgrade-insecure-requests` | no finding | HDR-005 MEDIUM |
| Unsafe script sources next to `sandbox` without `allow-scripts` | HDR-006 HIGH, HDR-007 | no finding |
| `X-Frame-Options: ALLOW-FROM ...`, `ALLOWALL` or an unknown value | no finding | HDR-009 MEDIUM |
| `frame-ancestors *` or `frame-ancestors https:` | no finding | HDR-009 MEDIUM |
| `100 Continue`, `103 Early Hints` and proxy tunnel blocks | judged as responses | dropped and counted |
| JSON without a response, or a directory without one | `healthy`, exit 0, for JSON; `unknown`, exit 1, for an empty directory | HDR-000 HIGH, exit 2 |
| `.json` or `.txt` files without a response in a directory that has one elsewhere | `.txt`: HDR-000 HIGH; `.json`: counted as scanned | skipped and counted |
| HAR entries without a `response` object | judged as a response without headers | not judged |
| UTF-16 with a byte-order mark | HDR-000 or false findings | read correctly |
| NUL bytes before the end of the headers: UTF-16 without a byte-order mark, or a file that is binary from the start | HDR-000 or false findings | HDR-000 HIGH |
| `__Host-` cookie with a `Path` that has no value; HAR with `"entries": null` | crash, exit 1 | HDR-017 HIGH; HDR-000 HIGH |
| Unknown rule id after `--only` or `--disable` | ignored; `--only` then checked nothing | usage error, exit 2 |

An unexpected error inside a rule is reported as a HIGH finding with
that rule's id. The JSON output gained `entry` and `url` per finding and
`files_skipped` and `interim_skipped` per result. Findings are sorted by
path, entry and rule id. The citations of HDR-012 to HDR-015 and HDR-017
were corrected.

## A tool like this exists because

Response-header posture is one of the most common defensive gaps that
public standards (OWASP Top 10, OWASP ASVS v4, OWASP Web Security
Testing Guide 4.14) flag year after year, and it is one of the
easiest to miss in a configuration pipeline that focuses on
application code. Pinning the posture against a saved response makes
it a reviewable artifact.

## Clean room

This is an **independent implementation**, not affiliated with or
endorsed by OWASP, the W3C, the IETF, or any other HTTP-posture
scanner. The rules are derived from the public documents named
above; no reference implementation of any security-header scanner
was read, vendored, or mirrored.

## License

MIT. See `LICENSE`.
