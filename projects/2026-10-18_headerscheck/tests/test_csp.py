"""Content-Security-Policy and framing rules, judged as browsers do."""

from __future__ import annotations

import unittest

from headerscheck import csp
from headerscheck.parse import Response, load
from headerscheck.types import Options, Severity

from tests.support import rule_ids, scan_string


BASE = (
    "HTTP/1.1 200 OK\n"
    "Content-Type: text/html\n"
    "Strict-Transport-Security: max-age=31536000\n"
    "X-Content-Type-Options: nosniff\n"
)

STRICT = (
    "script-src 'nonce-R4nd0m' 'strict-dynamic' 'unsafe-inline' https:"
)


def page(*headers: str) -> str:
    return BASE + "".join(h + "\n" for h in headers) + "\n"


def scan(*headers: str, **options):
    return scan_string(page(*headers), Options(assume_https=True, **options))


def with_policies(*values: str, **options):
    """Findings for a page that is protected against framing."""
    return scan(
        "X-Frame-Options: DENY",
        *["Content-Security-Policy: " + v for v in values], **options
    )


def response(*values: str) -> Response:
    responses, _err = load(page(
        *["Content-Security-Policy: " + v for v in values]
    ))
    return responses[0]


class PolicyParseTests(unittest.TestCase):
    def test_headers_and_commas_give_separate_policies(self):
        found = csp.policies(response(
            "default-src 'self', script-src a.example.test", "img-src *",
        ))
        self.assertEqual(found, [
            {"default-src": ["'self'"]},
            {"script-src": ["a.example.test"]},
            {"img-src": ["*"]},
        ])

    def test_first_occurrence_of_a_directive_wins(self):
        found = csp.policies(response("script-src 'self'; SCRIPT-SRC *"))
        self.assertEqual(found, [{"script-src": ["'self'"]}])

    def test_effective_follows_the_chain(self):
        policy = {"default-src": ["*"], "script-src": []}
        self.assertEqual(csp.effective(policy, *csp.SCRIPT_ELEMENTS), [])
        self.assertEqual(csp.effective(policy, *csp.STYLE_ELEMENTS), ["*"])
        self.assertIsNone(csp.effective(policy, "frame-ancestors"))


class ScriptPolicyTests(unittest.TestCase):
    def one(self, rule_id, findings):
        self.assertEqual(rule_ids(findings), (rule_id,))
        return findings[0]

    def test_strict_policy_with_fallbacks_is_clean(self):
        self.assertEqual(
            scan("Content-Security-Policy: " + STRICT
                 + "; frame-ancestors 'none'"), [])

    def test_hash_switches_unsafe_inline_off(self):
        self.assertEqual(
            with_policies("script-src 'unsafe-inline' 'SHA256-abc='"), [])

    def test_malformed_nonce_does_not_switch_it_off(self):
        self.one("HDR-006", with_policies(
            "script-src 'unsafe-inline' 'nonce-'"))

    def test_unsafe_inline_is_high(self):
        for value in ("script-src 'unsafe-inline'",
                      "default-src 'self' 'unsafe-inline'"):
            f = self.one("HDR-006", with_policies(value))
            self.assertIs(f.severity, Severity.HIGH, value)

    def test_inline_event_handlers_alone_are_high(self):
        f = self.one("HDR-006", with_policies(
            "script-src 'self'; script-src-attr 'unsafe-inline'"))
        self.assertIs(f.severity, Severity.HIGH)
        self.assertIn("inline event handlers", f.message)

    def test_unsafe_eval_stays_high_next_to_strict_dynamic(self):
        f = self.one("HDR-006", with_policies(
            STRICT + " 'unsafe-eval'"))
        self.assertIs(f.severity, Severity.HIGH)
        self.assertNotIn("'unsafe-inline'", f.message)

    def test_unsafe_eval_uses_script_src_not_the_element_list(self):
        self.assertEqual(with_policies(
            "script-src 'self'; script-src-elem 'self' 'unsafe-eval'"), [])

    def test_inline_styles_alone_are_medium(self):
        for value in (
            "default-src 'self'; style-src 'self' 'unsafe-inline'",
            "default-src 'self'; style-src-attr 'unsafe-inline'",
        ):
            f = self.one("HDR-006", with_policies(value))
            self.assertIs(f.severity, Severity.MEDIUM, value)
            self.assertIn("inline styles", f.message)

    def test_unsafe_hashes_is_medium(self):
        f = self.one("HDR-006", with_policies(
            "script-src 'self' 'unsafe-hashes' 'sha256-abc='"))
        self.assertIs(f.severity, Severity.MEDIUM)

    def test_strict_second_policy_counts(self):
        loose = "default-src 'self'; script-src 'unsafe-inline' *"
        strict = "script-src 'self'"
        self.assertEqual(with_policies(loose, strict), [])
        self.assertEqual(with_policies(strict, loose), [])
        self.assertEqual(with_policies(loose + ", " + strict), [])

    def test_second_policy_that_limits_no_scripts_does_not_count(self):
        self.assertIn("HDR-006", rule_ids(with_policies(
            "script-src 'unsafe-inline'", "img-src 'self'")))

    def test_script_src_elem_wildcard(self):
        f = self.one("HDR-007", with_policies(
            "script-src 'self'; script-src-elem *"))
        self.assertIs(f.severity, Severity.MEDIUM)

    def test_wildcard_message_is_true_for_each_scheme(self):
        any_host = "accepts scripts from any host ("
        scheme_only = "uses a scheme-only script source ("
        for value, text in (
            ("script-src 'self' blob:", scheme_only + "blob:)"),
            ("script-src data:", scheme_only + "data:)"),
            ("script-src *", any_host + "*)"),
            ("script-src HTTPS:", any_host + "HTTPS:)"),
            ("script-src blob: https:",
             any_host + "https:) and " + scheme_only + "blob:)"),
        ):
            f = self.one("HDR-007", with_policies(value))
            self.assertIs(f.severity, Severity.MEDIUM, value)
            self.assertEqual(
                f.message, "Content-Security-Policy " + text, value)

    def test_any_host_only_when_every_policy_accepts_it(self):
        f = self.one("HDR-007", with_policies(
            "script-src https:", "script-src blob:"))
        self.assertNotIn("any host", f.message)

    def test_sandbox_without_allow_scripts_limits_scripts(self):
        for value in ("sandbox", "sandbox allow-forms",
                      "sandbox; script-src * 'unsafe-inline' 'unsafe-eval'"):
            self.assertEqual(with_policies(value), [], value)
        self.assertEqual(
            with_policies("script-src 'unsafe-inline'", "sandbox"), [])

    def test_sandbox_with_allow_scripts_does_not(self):
        self.one("HDR-005", with_policies("sandbox Allow-Scripts"))
        self.one("HDR-006", with_policies(
            "sandbox allow-scripts; script-src 'unsafe-inline'"))

    def test_sandbox_does_not_limit_styles(self):
        f = self.one("HDR-006", with_policies(
            "sandbox; style-src 'unsafe-inline'"))
        self.assertIs(f.severity, Severity.MEDIUM)

    def test_strict_dynamic_without_nonce_is_info(self):
        value = "script-src 'strict-dynamic' https:"
        self.assertEqual(with_policies(value), [])
        f = [x for x in with_policies(value, include_info=True)
             if x.rule_id == "HDR-007"]
        self.assertEqual([x.severity for x in f], [Severity.INFO])

    def test_policy_that_limits_no_scripts(self):
        for value in ("upgrade-insecure-requests", "script-src-attr 'none'",
                      ""):
            f = self.one("HDR-005", with_policies(value))
            self.assertIs(f.severity, Severity.MEDIUM)
            self.assertIn("does not limit scripts", f.message)

    def test_report_only_does_not_count(self):
        self.one("HDR-005", scan(
            "X-Frame-Options: DENY",
            "Content-Security-Policy-Report-Only: default-src 'self'"))

    def test_empty_script_list_limits_scripts(self):
        self.assertEqual(with_policies("script-src"), [])


class FramingTests(unittest.TestCase):
    CSP = "Content-Security-Policy: default-src 'self'"

    def framing(self, *headers):
        findings = scan(*headers)
        self.assertLessEqual(set(rule_ids(findings)), {"HDR-009"})
        return findings

    def test_clean_values(self):
        for value in ("DENY", "SAMEORIGIN, SAMEORIGIN", "DENY, SAMEORIGIN",
                      "sameorigin", "ALLOWALL, foo"):
            self.assertEqual(
                self.framing(self.CSP, "X-Frame-Options: " + value), [],
                value)

    def test_conflicting_headers_block_framing(self):
        self.assertEqual(self.framing(
            self.CSP, "X-Frame-Options: DENY",
            "X-Frame-Options: ALLOW-FROM https://p.example.test"), [])

    def test_values_that_do_not_protect(self):
        for value, reason in (
            ("ALLOW-FROM https://p.example.test",
             "ALLOW-FROM is ignored by current browsers"),
            ("ALLOWALL", "ALLOWALL lets any site"),
            ("nonsense", "'nonsense' is ignored"),
            ("", "is empty"),
            ("foo, bar", "none of the X-Frame-Options values"),
        ):
            f = self.framing(self.CSP, "X-Frame-Options: " + value)
            self.assertEqual(rule_ids(f), ("HDR-009",), value)
            self.assertIn(reason, f[0].message)
            self.assertIs(f[0].severity, Severity.MEDIUM)

    def test_frame_ancestors_overrides_x_frame_options(self):
        for sources in ("*", "'self' https:", "HTTP:", "wss:"):
            f = self.framing(
                self.CSP + "; frame-ancestors " + sources,
                "X-Frame-Options: DENY")
            self.assertEqual(rule_ids(f), ("HDR-009",), sources)
            self.assertEqual(f[0].header, "Content-Security-Policy")

    def test_frame_ancestors_lists_that_protect(self):
        for sources in (" 'self'", " 'none'", "", " https://p.example.test"):
            self.assertEqual(self.framing(
                self.CSP + "; frame-ancestors" + sources), [], sources)

    def test_app_schemes_are_not_any_site(self):
        self.assertEqual(self.framing(
            self.CSP + "; frame-ancestors 'self' capacitor:"
            " chrome-extension:"), [])

    def test_one_strict_frame_ancestors_list_is_enough(self):
        self.assertEqual(self.framing(
            self.CSP + "; frame-ancestors *",
            "Content-Security-Policy: frame-ancestors 'self'"), [])

    def test_hint_has_no_backslash(self):
        f = self.framing(self.CSP)
        self.assertEqual(rule_ids(f), ("HDR-009",))
        self.assertNotIn("\\", f[0].hint)
        self.assertIn("frame-ancestors 'none'", f[0].hint)


if __name__ == "__main__":
    unittest.main()
