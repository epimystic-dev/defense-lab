"""Rule registry for headerscheck.

Seventeen security-header posture rules on a captured HTTP response,
each citing the public control it implements. Rule IDs use the
``HDR-`` prefix; the lab-wide shared surface exposes this list as
``ALL_RULES``.

Rules are grounded in three public sources:

  * OWASP Secure Headers Project (owasp.org/www-project-secure-headers)
    - the baseline set of headers every production HTTPS site is
    recommended to carry, with per-header guidance.
  * OWASP ASVS v4, section V14.4 (HTTP Security Headers), and V3.4
    (Session Management - Cookies).
  * IETF RFC 6797 (HSTS), the Internet-Draft
    draft-ietf-httpbis-rfc6265bis-22 (cookies - including section
    4.1.3 cookie-name prefix constraints), and the CSP Level 3
    specification published by the W3C.

The rules capture SHAPE defects visible in the operator's saved
response; they do not test a live server. A clean run is origin-valid,
not verified-safe.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Callable, List, Optional, Tuple

from . import csp
from .parse import (
    Response,
    is_html_like,
    parse_cookie_attributes,
    parse_hsts_directives,
    printable_url,
)
from .types import Finding, Options, Severity


Check = Callable[[Response, str, Options, dict], List[Finding]]


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    title: str
    description: str
    citation: str
    check: Check


# ---------------------------------------------------------------------------
# Shared helpers.
# ---------------------------------------------------------------------------

# RFC 6797 recommends a max-age of at least 6 months (15552000 s) for
# any site intending to seriously commit to HTTPS; preload lists
# require a year (31536000 s). The OWASP Secure Headers Project
# documents the same threshold.
HSTS_MIN_MAX_AGE_SECONDS = 15552000


def _mk(
    rule_id: str,
    severity: Severity,
    message: str,
    header: str,
    path: str,
    hint: str,
    citation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        header=header,
        path=path,
        hint=hint,
        citation=citation,
    )


def _is_https(response: Response, options: Options) -> bool:
    if options.assume_https is True:
        return True
    if options.assume_https is False:
        return False
    if response.scheme == "https":
        return True
    if response.scheme == "http":
        return False
    # Unknown scheme - default to HTTPS, since the rules we gate on
    # scheme (HSTS, Secure cookies) are the ones the operator is most
    # likely to need to check.
    return True


# ---------------------------------------------------------------------------
# Rule implementations.
# ---------------------------------------------------------------------------

def _check_hsts_missing(response, path, options, context):
    citation = (
        "OWASP Secure Headers Project; IETF RFC 6797 (HSTS);"
        " OWASP ASVS v4 V14.4.5"
    )
    if not _is_https(response, options):
        return []
    if response.has("Strict-Transport-Security"):
        return []
    return [_mk(
        "HDR-001", Severity.HIGH,
        "Strict-Transport-Security header is missing on an HTTPS"
        " response",
        "Strict-Transport-Security", path,
        "add 'Strict-Transport-Security: max-age=31536000;"
        " includeSubDomains' (preload if the apex domain is ready)",
        citation,
    )]


def _check_hsts_max_age(response, path, options, context):
    citation = (
        "OWASP Secure Headers Project; IETF RFC 6797 section 6.1.1;"
        " below 15552000 (6 months) is not treated as a durable commit"
    )
    v = response.get("Strict-Transport-Security")
    if not v:
        return []
    d = parse_hsts_directives(v)
    raw = d.get("max-age")
    if raw is None:
        return [_mk(
            "HDR-002", Severity.MEDIUM,
            "Strict-Transport-Security has no max-age directive",
            "Strict-Transport-Security", path,
            "add 'max-age=31536000'",
            citation,
        )]
    try:
        n = int(raw)
    except ValueError:
        return [_mk(
            "HDR-002", Severity.MEDIUM,
            "Strict-Transport-Security max-age is not an integer: " + raw,
            "Strict-Transport-Security", path,
            "set max-age=31536000",
            citation,
        )]
    if n < 0:
        # RFC 6797 section 6.1.1 requires max-age to be a non-negative
        # integer. A negative value makes the header syntactically
        # invalid, so browsers discard it entirely - leaving the client
        # with no HSTS commit, operationally equivalent to the header
        # being absent.
        return [_mk(
            "HDR-002", Severity.HIGH,
            "Strict-Transport-Security max-age is negative ("
            + str(n) + "); browsers reject the header and apply no HSTS",
            "Strict-Transport-Security", path,
            "set max-age=31536000; RFC 6797 section 6.1.1 requires a"
            " non-negative integer, so a negative value yields no HSTS"
            " at all",
            citation,
        )]
    if n == 0:
        # max-age=0 is explicitly used to disable HSTS; flag HIGH.
        return [_mk(
            "HDR-002", Severity.HIGH,
            "Strict-Transport-Security max-age is 0 (HSTS disabled)",
            "Strict-Transport-Security", path,
            "set max-age=31536000; max-age=0 instructs the browser to"
            " discard its HSTS state",
            citation,
        )]
    if n < HSTS_MIN_MAX_AGE_SECONDS:
        return [_mk(
            "HDR-002", Severity.MEDIUM,
            "Strict-Transport-Security max-age is " + str(n) + " seconds"
            " (threshold " + str(HSTS_MIN_MAX_AGE_SECONDS) + ")",
            "Strict-Transport-Security", path,
            "raise max-age to at least 15552000 (6 months); 31536000"
            " (1 year) is the preload-list requirement",
            citation,
        )]
    return []


def _check_hsts_include_subdomains(response, path, options, context):
    citation = "OWASP Secure Headers Project"
    v = response.get("Strict-Transport-Security")
    if not v:
        return []
    d = parse_hsts_directives(v)
    if d.get("includesubdomains"):
        return []
    return [_mk(
        "HDR-003", Severity.INFO,
        "Strict-Transport-Security omits includeSubDomains",
        "Strict-Transport-Security", path,
        "add includeSubDomains to cover every subdomain of this host",
        citation,
    )]


def _check_hsts_preload(response, path, options, context):
    citation = "hstspreload.org eligibility criteria"
    v = response.get("Strict-Transport-Security")
    if not v:
        return []
    d = parse_hsts_directives(v)
    if d.get("preload"):
        return []
    return [_mk(
        "HDR-004", Severity.INFO,
        "Strict-Transport-Security omits preload",
        "Strict-Transport-Security", path,
        "add preload once max-age>=31536000 and includeSubDomains are"
        " in place, then submit at hstspreload.org",
        citation,
    )]


def _check_csp_missing(response, path, options, context):
    citation = "OWASP Secure Headers Project; OWASP ASVS v4 V14.4.3"
    if not is_html_like(response):
        return []
    found = csp.policies(response)
    if csp.limiting_scripts(found, *csp.SCRIPT_ELEMENTS):
        return []
    if response.has("Content-Security-Policy"):
        return [_mk(
            "HDR-005", Severity.MEDIUM,
            "Content-Security-Policy does not limit scripts: it has no"
            " script-src, script-src-elem or default-src",
            "Content-Security-Policy", path,
            "add script-src or default-src to the policy, for example"
            " default-src 'self'",
            citation,
        )]
    return [_mk(
        "HDR-005", Severity.MEDIUM,
        "Content-Security-Policy header is missing on an HTML response",
        "Content-Security-Policy", path,
        "define a baseline policy: default-src 'self'; object-src 'none';"
        " base-uri 'none'; frame-ancestors 'none'",
        citation,
    )]


def _check_csp_unsafe(response, path, options, context):
    citation = (
        "W3C CSP Level 3 sections 6.7.3.2 and 6.8.3 (unsafe-inline and"
        " unsafe-eval defeat XSS mitigation); OWASP Secure Headers"
        " Project"
    )
    found = csp.policies(response)
    script_elements = csp.limiting_scripts(found, *csp.SCRIPT_ELEMENTS)
    script_attributes = csp.limiting_scripts(found, *csp.SCRIPT_ATTRIBUTES)
    script_eval = csp.limiting_scripts(found, *csp.SCRIPT_EVAL)
    severity = Severity.MEDIUM
    allowed: List[str] = []
    hints: List[str] = []

    inline: List[str] = []
    if csp.all_match(script_elements, csp.allows_inline_script):
        inline.append("inline scripts")
    if csp.all_match(script_attributes, csp.allows_inline_script):
        inline.append("inline event handlers")
    if inline:
        severity = Severity.HIGH
        allowed.append(" and ".join(inline) + " ('unsafe-inline')")
        hints.append(
            "replace 'unsafe-inline' with a nonce or hash-source"
        )
    if csp.all_match(
        script_eval, lambda s: csp.has_keyword(s, "'unsafe-eval'")
    ):
        severity = Severity.HIGH
        allowed.append("code built from strings ('unsafe-eval')")
        hints.append("drop 'unsafe-eval' entirely")
    if any(
        csp.all_match(
            lists, lambda s: csp.has_keyword(s, "'unsafe-hashes'")
        )
        for lists in (script_elements, script_attributes)
    ):
        allowed.append("hashed inline event handlers ('unsafe-hashes')")
        hints.append(
            "move event handlers into a script file and drop"
            " 'unsafe-hashes'"
        )
    if any(
        csp.all_match(
            csp.limiting(found, *chain), csp.allows_inline_style
        )
        for chain in (csp.STYLE_ELEMENTS, csp.STYLE_ATTRIBUTES)
    ):
        allowed.append("inline styles ('unsafe-inline')")
        hints.append(
            "move inline styles into a stylesheet, or allow them with a"
            " nonce or hash-source"
        )
    if not allowed:
        return []
    return [_mk(
        "HDR-006", severity,
        "Content-Security-Policy allows " + ", ".join(allowed),
        "Content-Security-Policy", path,
        "; ".join(hints),
        citation,
    )]


def _check_csp_wildcard_script(response, path, options, context):
    citation = (
        "W3C CSP Level 3 sections 6.8.3 and 8.2; a wildcard script-src"
        " accepts any origin"
    )
    lists = csp.limiting_scripts(
        csp.policies(response), *csp.SCRIPT_ELEMENTS
    )
    if csp.all_match(
        lists,
        lambda s: bool(csp.wildcard_sources(s))
        and not csp.has_keyword(s, "'strict-dynamic'"),
    ):
        seen: List[str] = []
        for sources in lists:
            for source in csp.wildcard_sources(sources):
                if source not in seen:
                    seen.append(source)
        parts: List[str] = []
        if csp.all_match(lists, lambda s: bool(csp.any_site_sources(s))):
            any_site = csp.any_site_sources(seen)
            seen = [s for s in seen if s not in any_site]
            parts.append(
                "accepts scripts from any host ("
                + ", ".join(any_site) + ")"
            )
        if seen:
            # blob: and data: name no host.
            parts.append(
                "uses a scheme-only script source ("
                + ", ".join(seen) + ")"
            )
        return [_mk(
            "HDR-007", Severity.MEDIUM,
            "Content-Security-Policy " + " and ".join(parts),
            "Content-Security-Policy", path,
            "replace '*' and scheme-only sources with specific hosts or"
            " nonce-based sources",
            citation,
        )]
    # Every policy is enforced, so one that blocks all scripts is enough.
    if any(
        csp.has_keyword(s, "'strict-dynamic'")
        and not csp.has_nonce_or_hash(s)
        for s in lists
    ):
        return [_mk(
            "HDR-007", Severity.INFO,
            "Content-Security-Policy has 'strict-dynamic' without a"
            " nonce or hash; such a policy blocks every script",
            "Content-Security-Policy", path,
            "add a nonce or hash-source for the scripts the page needs",
            citation,
        )]
    return []


def _check_x_content_type_options(response, path, options, context):
    citation = "OWASP Secure Headers Project; OWASP ASVS v4 V14.4.4"
    v = response.get("X-Content-Type-Options")
    if v.lower() == "nosniff":
        return []
    if v:
        return [_mk(
            "HDR-008", Severity.MEDIUM,
            "X-Content-Type-Options is not 'nosniff' (saw: " + v + ")",
            "X-Content-Type-Options", path,
            "set X-Content-Type-Options: nosniff",
            citation,
        )]
    return [_mk(
        "HDR-008", Severity.MEDIUM,
        "X-Content-Type-Options is missing",
        "X-Content-Type-Options", path,
        "set X-Content-Type-Options: nosniff",
        citation,
    )]


# HTML Standard, "The X-Frame-Options header": several different values
# block framing when one of these is among them.
_XFO_KNOWN = frozenset({"deny", "sameorigin", "allowall"})


def _framing_gap(response: Response) -> Optional[Tuple[str, str]]:
    """Return (header, reason) when any site may frame the page, None
    when the page is protected.
    """
    ancestors = csp.limiting(csp.policies(response), "frame-ancestors")
    if ancestors:
        if not all(csp.any_site_sources(s) for s in ancestors):
            return None
        reason = "CSP frame-ancestors accepts any site"
        if response.has("X-Frame-Options"):
            reason += (
                ", and browsers ignore X-Frame-Options when"
                " frame-ancestors is present"
            )
        return "Content-Security-Policy", reason
    values = {
        v.strip().lower()
        for header in response.get_all("X-Frame-Options")
        for v in header.split(",")
    }
    if not values:
        return "X-Frame-Options", (
            "neither X-Frame-Options nor CSP frame-ancestors is set"
        )
    if len(values) > 1:
        if values & _XFO_KNOWN:
            return None
        return "X-Frame-Options", (
            "none of the X-Frame-Options values is one that browsers"
            " know"
        )
    value = values.pop()
    if value in ("deny", "sameorigin"):
        return None
    if value.split()[:1] == ["allow-from"]:
        reason = "ALLOW-FROM is ignored by current browsers"
    elif value == "allowall":
        reason = "X-Frame-Options ALLOWALL lets any site frame the page"
    elif not value:
        reason = "X-Frame-Options is empty"
    else:
        reason = (
            "X-Frame-Options value '" + value + "' is ignored by"
            " browsers"
        )
    return "X-Frame-Options", reason


def _check_frame_protections(response, path, options, context):
    citation = (
        "OWASP Secure Headers Project; HTML Standard, The"
        " X-Frame-Options header; CSP frame-ancestors supersedes"
        " X-Frame-Options; one or the other must be present"
    )
    if not is_html_like(response):
        return []
    gap = _framing_gap(response)
    if gap is None:
        return []
    header, reason = gap
    return [_mk(
        "HDR-009", Severity.MEDIUM,
        "No clickjacking protection: " + reason,
        header, path,
        "set 'X-Frame-Options: DENY' or add \"frame-ancestors 'none'\""
        " to the CSP",
        citation,
    )]


_REFERRER_POLICY_TOKENS = frozenset({
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
})


def _effective_referrer_policy(raw: str) -> Optional[str]:
    """Return the effective referrer policy per the W3C Referrer Policy
    "parse a referrer policy from a Referrer-Policy header" algorithm:
    split on commas and, for each recognised token in list order, set
    the result to that token. The LAST recognised token therefore wins,
    which lets authors declare a modern primary policy with an older
    fallback - but equally lets a weak fallback silently override a
    strong primary. Return None when no token in the list is a known
    policy (browsers then treat the header as if unset).
    """
    policy: Optional[str] = None
    for tok in raw.split(","):
        tok = tok.strip().lower()
        if tok in _REFERRER_POLICY_TOKENS:
            policy = tok
    return policy


def _check_referrer_policy(response, path, options, context):
    citation = (
        "W3C Referrer Policy (parse-a-referrer-policy algorithm);"
        " OWASP Secure Headers Project"
    )
    raw = response.get("Referrer-Policy")
    weak = {"unsafe-url", "no-referrer-when-downgrade"}
    if not raw.strip():
        return [_mk(
            "HDR-010", Severity.INFO,
            "Referrer-Policy is missing",
            "Referrer-Policy", path,
            "set Referrer-Policy: strict-origin-when-cross-origin"
            " (or no-referrer)",
            citation,
        )]
    effective = _effective_referrer_policy(raw)
    if effective is None:
        return [_mk(
            "HDR-010", Severity.INFO,
            "Referrer-Policy carries no recognised policy token (saw: "
            + raw + "); browsers discard the header and fall back to"
            " their default referrer behaviour",
            "Referrer-Policy", path,
            "set Referrer-Policy: strict-origin-when-cross-origin",
            citation,
        )]
    if effective not in weak:
        return []
    # The W3C algorithm walks the list and overwrites, so the LAST
    # recognised token wins. If a weak token sits after a stronger one
    # in a fallback list, the overall posture is still weak - say so
    # explicitly, because the operator may have intended the stronger
    # token to win.
    normalised = raw.strip().lower()
    if normalised == effective:
        return [_mk(
            "HDR-010", Severity.INFO,
            "Referrer-Policy is weak: " + effective,
            "Referrer-Policy", path,
            "set Referrer-Policy: strict-origin-when-cross-origin",
            citation,
        )]
    return [_mk(
        "HDR-010", Severity.INFO,
        "Referrer-Policy effective value is weak: " + effective
        + " (last recognised token in '" + raw + "'); the W3C algorithm"
        " walks the comma-separated list and uses the last token it"
        " recognises, so this weak fallback overrides the stronger"
        " primary",
        "Referrer-Policy", path,
        "put the strongest supported policy LAST in the fallback list,"
        " or declare only strict-origin-when-cross-origin",
        citation,
    )]


def _check_permissions_policy(response, path, options, context):
    citation = "W3C Permissions Policy; OWASP Secure Headers Project"
    if response.has("Permissions-Policy"):
        return []
    if not is_html_like(response):
        return []
    return [_mk(
        "HDR-011", Severity.INFO,
        "Permissions-Policy is missing",
        "Permissions-Policy", path,
        "declare a Permissions-Policy that denies features your page"
        " does not use (camera, microphone, geolocation, etc.)",
        citation,
    )]


def _check_server_banner(response, path, options, context):
    citation = "OWASP ASVS v4.0.3 V14.3.3 (disable verbose version banners)"
    out: List[Finding] = []
    server = response.get("Server")
    if server and _looks_versioned(server):
        out.append(_mk(
            "HDR-012", Severity.INFO,
            "Server header exposes a version banner: " + server,
            "Server", path,
            "remove or minimise the Server header; downstream intel"
            " does not need to know the exact version",
            citation,
        ))
    xp = response.get("X-Powered-By")
    if xp:
        out.append(_mk(
            "HDR-012", Severity.INFO,
            "X-Powered-By exposes an implementation banner: " + xp,
            "X-Powered-By", path,
            "remove X-Powered-By; the client has no business knowing"
            " the application framework",
            citation,
        ))
    return out


def _check_cookie_secure(response, path, options, context):
    citation = (
        "IETF Internet-Draft draft-ietf-httpbis-rfc6265bis-22"
        " sections 4.1.2.5 and 5.6.5 (Secure attribute);"
        " OWASP ASVS v4 V3.4.1"
    )
    if not _is_https(response, options):
        return []
    out: List[Finding] = []
    for raw in response.get_all("Set-Cookie"):
        attrs = parse_cookie_attributes(raw)
        name = attrs.get("__name", "(unnamed)")
        if "secure" not in attrs:
            out.append(_mk(
                "HDR-013", Severity.HIGH,
                "Set-Cookie '" + name + "' on HTTPS is missing the Secure"
                " attribute",
                "Set-Cookie", path,
                "add Secure to every cookie set over HTTPS",
                citation,
            ))
    return out


def _check_cookie_httponly(response, path, options, context):
    citation = (
        "IETF Internet-Draft draft-ietf-httpbis-rfc6265bis-22"
        " sections 4.1.2.6 and 5.6.6 (HttpOnly attribute);"
        " OWASP ASVS v4 V3.4.2"
    )
    out: List[Finding] = []
    for raw in response.get_all("Set-Cookie"):
        attrs = parse_cookie_attributes(raw)
        name = attrs.get("__name", "(unnamed)")
        if "httponly" not in attrs:
            out.append(_mk(
                "HDR-014", Severity.MEDIUM,
                "Set-Cookie '" + name + "' is missing the HttpOnly"
                " attribute",
                "Set-Cookie", path,
                "add HttpOnly to any cookie that does not need to be"
                " read by document.cookie",
                citation,
            ))
    return out


def _check_cookie_samesite(response, path, options, context):
    citation = (
        "IETF Internet-Draft draft-ietf-httpbis-rfc6265bis-22"
        " sections 4.1.2.7 and 5.6.7 (SameSite attribute);"
        " OWASP ASVS v4 V3.4.3"
    )
    out: List[Finding] = []
    for raw in response.get_all("Set-Cookie"):
        attrs = parse_cookie_attributes(raw)
        name = attrs.get("__name", "(unnamed)")
        if "samesite" not in attrs:
            out.append(_mk(
                "HDR-015", Severity.MEDIUM,
                "Set-Cookie '" + name + "' is missing the SameSite"
                " attribute",
                "Set-Cookie", path,
                "add SameSite=Lax (or Strict), or SameSite=None;Secure"
                " only if third-party context is required",
                citation,
            ))
    return out


def _check_cookie_prefix_constraints(response, path, options, context):
    # The rfc6265bis draft, section 4.1.3, attaches additional
    # client-side constraints to two cookie-name prefixes. The match is
    # case-sensitive (sections 4.1.3.1 and 4.1.3.2 of the draft both
    # specify "case-sensitive match"). A cookie that fails a prefix
    # constraint is "ignored entirely" by the browser's storage model
    # (section 5.7), so the operator's intended session posture is dead
    # at the client with no header-level signal: the cookie never
    # stores, the session never persists, yet the server emitted a
    # correct-looking Set-Cookie line.
    citation = (
        "IETF Internet-Draft draft-ietf-httpbis-rfc6265bis-22"
        " sections 4.1.3 (cookie name prefixes) and 5.7 (storage model:"
        " the cookie is ignored when prefix constraints are not met)"
    )
    out: List[Finding] = []
    for raw in response.get_all("Set-Cookie"):
        attrs = parse_cookie_attributes(raw)
        name = attrs.get("__name")
        if not name:
            continue
        if name.startswith("__Secure-"):
            if "secure" not in attrs:
                out.append(_mk(
                    "HDR-017", Severity.HIGH,
                    "Set-Cookie '" + name + "' has the '__Secure-'"
                    " prefix but no Secure attribute; browsers silently"
                    " reject the cookie (rfc6265bis draft,"
                    " section 4.1.3)",
                    "Set-Cookie", path,
                    "add the Secure attribute, or drop the '__Secure-'"
                    " prefix if the cookie is not HTTPS-only",
                    citation,
                ))
            continue
        if name.startswith("__Host-"):
            violations: List[str] = []
            if "secure" not in attrs:
                violations.append("Secure attribute is missing")
            cookie_path = attrs.get("path")
            if cookie_path is True:
                # "Path" without "=" is an empty path.
                cookie_path = ""
            if cookie_path is None:
                violations.append(
                    "Path attribute is missing (must be '/')"
                )
            elif cookie_path.strip() != "/":
                violations.append(
                    "Path is '" + cookie_path + "' (must be '/')"
                )
            if "domain" in attrs:
                violations.append(
                    "Domain attribute is present (must be absent)"
                )
            if violations:
                out.append(_mk(
                    "HDR-017", Severity.HIGH,
                    "Set-Cookie '" + name + "' has the '__Host-' prefix"
                    " but violates its constraints: "
                    + "; ".join(violations)
                    + "; browsers silently reject the cookie"
                    " (rfc6265bis draft, section 4.1.3)",
                    "Set-Cookie", path,
                    "ensure the cookie is set with Secure, Path=/, and"
                    " no Domain attribute; otherwise drop the '__Host-'"
                    " prefix",
                    citation,
                ))
    return out


def _check_cors_credentials_wildcard(response, path, options, context):
    citation = (
        "Fetch Living Standard section 'CORS protocol'; W3C CORS;"
        " a wildcard with credentials is a specification-level"
        " contradiction"
    )
    aco = response.get("Access-Control-Allow-Origin")
    acc = response.get("Access-Control-Allow-Credentials").lower()
    if aco.strip() == "*" and acc == "true":
        return [_mk(
            "HDR-016", Severity.HIGH,
            "Access-Control-Allow-Origin is '*' and"
            " Access-Control-Allow-Credentials is true",
            "Access-Control-Allow-Origin", path,
            "echo a specific allowed origin instead of '*' when credentials"
            " are allowed; browsers refuse this combination at the"
            " network layer but the server posture is still wrong",
            citation,
        )]
    return []


def _looks_versioned(server: str) -> bool:
    """Return True if ``server`` carries a version-looking fragment,
    e.g. 'nginx/1.18.0' or 'Apache/2.4.41 (Ubuntu)'.
    """
    for ch in server:
        if ch.isdigit():
            return True
    return False


# ---------------------------------------------------------------------------
# Registry.
# ---------------------------------------------------------------------------

REGISTRY: List[Rule] = [
    Rule(
        id="HDR-001",
        severity=Severity.HIGH,
        title="Strict-Transport-Security is missing on HTTPS",
        description=(
            "Without HSTS, a downgrade attack can rewrite the client's"
            " request to HTTP."
        ),
        citation=(
            "OWASP Secure Headers Project; IETF RFC 6797; OWASP ASVS"
            " v4 V14.4.5"
        ),
        check=_check_hsts_missing,
    ),
    Rule(
        id="HDR-002",
        severity=Severity.MEDIUM,
        title="Strict-Transport-Security max-age is weak",
        description=(
            "A short max-age (or max-age=0, which disables HSTS) is"
            " not a durable commit."
        ),
        citation="OWASP Secure Headers Project; IETF RFC 6797 6.1.1",
        check=_check_hsts_max_age,
    ),
    Rule(
        id="HDR-003",
        severity=Severity.INFO,
        title="Strict-Transport-Security omits includeSubDomains",
        description=(
            "Without includeSubDomains, subdomains are not covered by"
            " the HSTS commit."
        ),
        citation="OWASP Secure Headers Project",
        check=_check_hsts_include_subdomains,
    ),
    Rule(
        id="HDR-004",
        severity=Severity.INFO,
        title="Strict-Transport-Security omits preload",
        description=(
            "preload is a prerequisite for inclusion in the browser"
            " HSTS preload list."
        ),
        citation="hstspreload.org eligibility criteria",
        check=_check_hsts_preload,
    ),
    Rule(
        id="HDR-005",
        severity=Severity.MEDIUM,
        title=(
            "Content-Security-Policy is missing or limits no scripts on"
            " HTML"
        ),
        description=(
            "CSP is the only header that meaningfully mitigates XSS"
            " once it has reached the browser."
        ),
        citation="OWASP Secure Headers Project; OWASP ASVS v4 V14.4.3",
        check=_check_csp_missing,
    ),
    Rule(
        id="HDR-006",
        severity=Severity.HIGH,
        title="Content-Security-Policy allows inline code or unsafe-eval",
        description=(
            "Inline scripts and unsafe-eval defeat CSP's XSS mitigation"
            " (HIGH). Inline styles alone, or unsafe-hashes, weaken it"
            " (MEDIUM). Fallbacks that current browsers ignore next to a"
            " nonce, a hash or strict-dynamic do not count."
        ),
        citation="W3C CSP Level 3; OWASP Secure Headers Project",
        check=_check_csp_unsafe,
    ),
    Rule(
        id="HDR-007",
        severity=Severity.MEDIUM,
        title=(
            "Content-Security-Policy script-src accepts * or a"
            " scheme-only wildcard"
        ),
        description=(
            "A wildcard script-src accepts any origin, which collapses"
            " CSP's XSS mitigation. strict-dynamic without a nonce or"
            " hash is reported as INFO, because it blocks every script."
        ),
        citation="W3C CSP Level 3",
        check=_check_csp_wildcard_script,
    ),
    Rule(
        id="HDR-008",
        severity=Severity.MEDIUM,
        title="X-Content-Type-Options is missing or not 'nosniff'",
        description=(
            "Without X-Content-Type-Options: nosniff, the browser may"
            " sniff a response's content type."
        ),
        citation="OWASP Secure Headers Project; OWASP ASVS v4 V14.4.4",
        check=_check_x_content_type_options,
    ),
    Rule(
        id="HDR-009",
        severity=Severity.MEDIUM,
        title="No clickjacking protection on HTML",
        description=(
            "Neither X-Frame-Options nor CSP frame-ancestors stops other"
            " sites, either because both are absent or because browsers"
            " ignore the value; the response is framable by any origin."
        ),
        citation=(
            "OWASP Secure Headers Project; HTML Standard, The"
            " X-Frame-Options header"
        ),
        check=_check_frame_protections,
    ),
    Rule(
        id="HDR-010",
        severity=Severity.INFO,
        title="Referrer-Policy is missing, weak, or weak after fallback",
        description=(
            "An absent or weak Referrer-Policy can leak request URLs"
            " cross-origin. For comma-separated fallback lists, the"
            " W3C algorithm uses the LAST recognised token, so a weak"
            " value placed after a stronger primary silently overrides"
            " it."
        ),
        citation=(
            "W3C Referrer Policy (parse-a-referrer-policy algorithm);"
            " OWASP Secure Headers Project"
        ),
        check=_check_referrer_policy,
    ),
    Rule(
        id="HDR-011",
        severity=Severity.INFO,
        title="Permissions-Policy is missing on HTML",
        description=(
            "Without a Permissions-Policy, the page inherits the"
            " browser default allow-set for every feature."
        ),
        citation="W3C Permissions Policy; OWASP Secure Headers Project",
        check=_check_permissions_policy,
    ),
    Rule(
        id="HDR-012",
        severity=Severity.INFO,
        title="Server / X-Powered-By exposes a version banner",
        description=(
            "A versioned Server header or an X-Powered-By line reveals"
            " implementation detail with no benefit to the client."
        ),
        citation="OWASP ASVS v4.0.3 V14.3.3",
        check=_check_server_banner,
    ),
    Rule(
        id="HDR-013",
        severity=Severity.HIGH,
        title="Set-Cookie on HTTPS is missing Secure",
        description=(
            "A cookie set without Secure can be captured over an"
            " unencrypted protocol downgrade."
        ),
        citation=(
            "IETF Internet-Draft draft-ietf-httpbis-rfc6265bis-22"
            " sections 4.1.2.5 and 5.6.5; OWASP ASVS v4 V3.4.1"
        ),
        check=_check_cookie_secure,
    ),
    Rule(
        id="HDR-014",
        severity=Severity.MEDIUM,
        title="Set-Cookie is missing HttpOnly",
        description=(
            "A cookie without HttpOnly is reachable from"
            " document.cookie and widens the XSS impact surface."
        ),
        citation=(
            "IETF Internet-Draft draft-ietf-httpbis-rfc6265bis-22"
            " sections 4.1.2.6 and 5.6.6; OWASP ASVS v4 V3.4.2"
        ),
        check=_check_cookie_httponly,
    ),
    Rule(
        id="HDR-015",
        severity=Severity.MEDIUM,
        title="Set-Cookie is missing SameSite",
        description=(
            "An absent SameSite attribute leaves the cookie attached"
            " to cross-site requests under legacy browser rules."
        ),
        citation=(
            "IETF Internet-Draft draft-ietf-httpbis-rfc6265bis-22"
            " sections 4.1.2.7 and 5.6.7; OWASP ASVS v4 V3.4.3"
        ),
        check=_check_cookie_samesite,
    ),
    Rule(
        id="HDR-016",
        severity=Severity.HIGH,
        title=(
            "Access-Control-Allow-Origin is * with"
            " Access-Control-Allow-Credentials: true"
        ),
        description=(
            "The spec rejects this combination at the network layer,"
            " but the server posture is still misconfigured."
        ),
        citation="Fetch Living Standard; W3C CORS",
        check=_check_cors_credentials_wildcard,
    ),
    Rule(
        id="HDR-017",
        severity=Severity.HIGH,
        title=(
            "Set-Cookie with '__Secure-' or '__Host-' prefix violates"
            " its constraints"
        ),
        description=(
            "A cookie whose name begins with '__Secure-' or '__Host-'"
            " is silently ignored by the browser unless the attached"
            " constraints of the rfc6265bis draft are met; the"
            " session never stores at the client."
        ),
        citation=(
            "IETF Internet-Draft draft-ietf-httpbis-rfc6265bis-22"
            " sections 4.1.3 and 5.7 (storage model)"
        ),
        check=_check_cookie_prefix_constraints,
    ),
]


def run_all(
    response: Response,
    path: str,
    options: Options,
) -> List[Finding]:
    out: List[Finding] = []
    context: dict = {}
    for rule in REGISTRY:
        if not options.rule_enabled(rule.id):
            continue
        try:
            findings = rule.check(response, path, options, context)
        except Exception as e:
            # A rule bug must not crash the scan or pass as clean.
            findings = [_mk(
                rule.id, Severity.HIGH,
                "rule crashed: " + repr(e),
                "", path,
                "This is a headerscheck bug. Please report it with the"
                " input that triggered it.",
                rule.citation,
            )]
        for f in findings:
            # One rule can report several severities, so the finding
            # decides, not the rule.
            if f.severity is Severity.INFO and not (
                options.strict or options.include_info
            ):
                continue
            out.append(replace(
                f, entry=response.entry, url=printable_url(response.url),
            ))
    out.sort(key=lambda f: (f.path, f.rule_id))
    return out


__all__ = ["Rule", "Check", "REGISTRY", "run_all"]
