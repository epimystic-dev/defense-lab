"""In-process CLI tests."""

from __future__ import annotations

import contextlib
import io
import json
import os
import unittest

from tests import support  # noqa: F401
from tests.support import run_cli, write_temp


HEALTHY = (
    "$ORIGIN example.invalid.\n"
    "@  IN TXT \"v=spf1 -all\"\n"
    "_dmarc  IN TXT \"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; "
    "rua=mailto:a@example.invalid\"\n"
)


WEAK = (
    "$ORIGIN example.invalid.\n"
    "@  IN TXT \"v=spf1 +all\"\n"
    "@  IN TXT \"v=spf1 -all\"\n"
)


def _safe_run(argv):
    """Call run_cli but intercept SystemExit (argparse exits for --help)."""
    try:
        return run_cli(argv)
    except SystemExit as e:
        return (
            int(e.code) if isinstance(e.code, int) else 2,
            "dnsrec ",
            "",
        )


class HelpAndVersionTests(unittest.TestCase):
    def test_help_rc_zero(self):
        rc, out, _err = _safe_run(["--help"])
        self.assertEqual(rc, 0)

    def test_version_rc_zero(self):
        rc, _out, _err = _safe_run(["--version"])
        self.assertEqual(rc, 0)

    def test_unknown_flag_rc_two(self):
        rc, _out, _err = _safe_run(["--not-a-flag", "/tmp/x"])
        self.assertEqual(rc, 2)


class JsonAndTextTests(unittest.TestCase):
    def setUp(self):
        self._d_h, self._healthy = write_temp(HEALTHY, name="h.zone")
        self._d_w, self._weak = write_temp(WEAK, name="w.zone")

    def tearDown(self):
        for p in (self._healthy, self._weak):
            if os.path.exists(p):
                os.remove(p)

    def test_text_output_prints_rule_ids(self):
        rc, out, _ = run_cli([self._weak])
        self.assertNotEqual(rc, 0)
        self.assertIn("SPF-001", out)
        self.assertIn("SPF-003", out)

    def test_json_output_parses(self):
        rc, out, _ = run_cli(["--json", self._weak])
        self.assertNotEqual(rc, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["verdict"], "unhealthy")
        self.assertTrue(parsed["findings"])

    def test_healthy_rc_zero(self):
        rc, _out, _ = run_cli([self._healthy])
        self.assertEqual(rc, 0)

    def test_disable_suppresses_rule(self):
        rc, out, _ = run_cli(["--disable", "SPF-001", self._weak])
        self.assertNotEqual(rc, 0)
        self.assertNotIn("SPF-001", out)


class KindFlagTests(unittest.TestCase):
    def test_kind_spf_bare_input(self):
        bare = "v=spf1 +all\n"
        d, p = write_temp(bare, name="bare.spf")
        try:
            rc, out, _ = run_cli(["--kind", "spf", p])
            self.assertNotEqual(rc, 0)
            self.assertIn("SPF-003", out)
        finally:
            os.remove(p)

    def test_kind_dmarc_bare_input(self):
        bare = "v=DMARC1; p=none\n"
        d, p = write_temp(bare, name="bare.dmarc")
        try:
            rc, out, _ = run_cli(["--kind", "dmarc", p])
            self.assertNotEqual(rc, 0)
            self.assertIn("DMARC-001", out)
        finally:
            os.remove(p)

    def test_kind_dkim_bare_input(self):
        bare = "v=DKIM1; k=rsa; p=\n"
        d, p = write_temp(bare, name="bare.dkim")
        try:
            rc, out, _ = run_cli(["--kind", "dkim", p])
            self.assertNotEqual(rc, 0)
            self.assertIn("DKIM-003", out)
        finally:
            os.remove(p)


class StrictModeTests(unittest.TestCase):
    def test_strict_surfaces_info_rules(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "sel._domainkey  IN TXT \"v=DKIM1; k=rsa; g=*; p=aGVsbG8=\"\n"
        )
        d, p = write_temp(text, name="dkim.zone")
        try:
            rc, out, _ = run_cli(["--strict", p])
            self.assertNotEqual(rc, 0)
            self.assertIn("DKIM-006", out)
        finally:
            os.remove(p)


class RuleIdArgumentTests(unittest.TestCase):
    def _error(self, argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                run_cli(argv)
        self.assertEqual(caught.exception.code, 2)
        return err.getvalue()

    def test_unknown_id_is_a_usage_error(self):
        # Before 0.2.0 a mistyped --only ran no rule and exited 0.
        d, p = write_temp(WEAK)
        try:
            for flag in ("--only", "--disable"):
                for rule_id in ("spf-001", "NOPE", "DNSREC-000",
                                "SPF-001,SPF-003"):
                    with self.subTest(flag=flag, rule_id=rule_id):
                        self.assertIn(
                            repr(rule_id), self._error([flag, rule_id, p]))
        finally:
            os.remove(p)

    def test_disable_twice_as_the_readme_says(self):
        text = (
            "_dmarc.example.test. IN TXT \"v=DMARC1; p=reject;"
            " rua=mailto:a@example.test\"\n"
        )
        d, p = write_temp(text)
        try:
            self.assertEqual(run_cli([p])[0], 1)
            rc, out, _ = run_cli(
                ["--disable", "DMARC-006", "--disable", "DMARC-007", p])
            self.assertEqual(rc, 0, out)
        finally:
            os.remove(p)
        readme = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "README.md")
        with open(readme, encoding="utf-8") as f:
            self.assertNotIn("--disable DMARC-006 DMARC-007", f.read())


class ExitCodeTests(unittest.TestCase):
    def _rc(self, text, *flags):
        d, p = write_temp(text)
        try:
            return run_cli(list(flags) + [p])[0]
        finally:
            os.remove(p)

    def test_empty_file_is_not_clean(self):
        self.assertEqual(self._rc(""), 2)
        self.assertEqual(self._rc("", "--kind", "spf"), 2)

    def test_pct_zero_is_visible_by_default(self):
        self.assertEqual(self._rc(
            "_dmarc.example.test. IN TXT \"v=DMARC1; p=reject; pct=0;"
            " adkim=s; aspf=s; rua=mailto:a@example.test\"\n"), 1)


if __name__ == "__main__":
    unittest.main()
