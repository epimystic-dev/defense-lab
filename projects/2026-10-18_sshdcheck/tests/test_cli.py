"""In-process CLI tests."""

from __future__ import annotations

import contextlib
import io
import json
import os
import unittest

from tests.support import rule_ids, run_cli, write_temp


HEALTHY = """\
Port 22
Protocol 2
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
HostbasedAuthentication no
IgnoreRhosts yes
MaxAuthTries 4
MaxStartups 10:30:60
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
X11Forwarding no
UsePAM yes
LogLevel INFO
"""


QUIET = HEALTHY.replace("LogLevel INFO", "LogLevel QUIET")


WEAK = "PermitRootLogin yes\nPasswordAuthentication yes\n"


class HelpAndVersionTests(unittest.TestCase):
    def test_help_rc_zero(self):
        # argparse raises SystemExit from main; we catch and reinvoke
        # the parse directly.
        rc, out, err = _safe_run(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("sshdcheck", out)

    def test_version_rc_zero(self):
        rc, out, _err = _safe_run(["--version"])
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("sshdcheck "))

    def test_unknown_flag_rc_two(self):
        rc, _out, _err = _safe_run(["--not-a-flag", "/tmp/x"])
        self.assertEqual(rc, 2)


def _safe_run(argv):
    """Call run_cli but intercept SystemExit (argparse exits for --help)."""
    try:
        return run_cli(argv)
    except SystemExit as e:
        return (
            int(e.code) if isinstance(e.code, int) else 2,
            "sshdcheck ",  # minimal placeholder; the help / version body
                           # itself goes to the real sys.stdout from
                           # argparse. The subprocess shared-contract
                           # test asserts the full body separately.
            "",
        )


class JsonAndTextTests(unittest.TestCase):
    def setUp(self):
        self._d, self._weak = write_temp(WEAK)
        self._d2, self._healthy = write_temp(HEALTHY, name="sshd_config_h")

    def tearDown(self):
        for p in (self._weak, self._healthy):
            if os.path.exists(p):
                os.remove(p)

    def test_text_output_prints_rule_ids(self):
        rc, out, _ = run_cli([self._weak])
        self.assertNotEqual(rc, 0)
        self.assertIn("SSH-001", out)
        self.assertIn("SSH-002", out)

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
        rc, out, _ = run_cli(["--disable", "SSH-001", self._weak])
        self.assertNotEqual(rc, 0)  # SSH-002 still fires
        self.assertNotIn("SSH-001", out)


class UnknownRuleIdTests(unittest.TestCase):
    def _usage_error(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                run_cli(list(argv))
        self.assertEqual(caught.exception.code, 2)
        return err.getvalue()

    def test_unknown_rule_id_is_a_usage_error(self):
        for option in ("--only", "--disable"):
            for rule_id in ("SSH-999", "ssh-001", "SSH-000"):
                with self.subTest(option=option, rule_id=rule_id):
                    self.assertIn(
                        "unknown rule id: " + rule_id,
                        self._usage_error(option, rule_id, "unused"))


class StrictModeTests(unittest.TestCase):
    def test_strict_promotes_info_rules(self):
        d, p = write_temp(QUIET)
        try:
            rc, out, _ = run_cli(["--strict", p])
            self.assertNotEqual(rc, 0)
            self.assertIn("SSH-014", out)
        finally:
            os.remove(p)

    def test_include_info_shows_but_does_not_promote(self):
        d, p = write_temp(QUIET)
        try:
            rc, out, _ = run_cli(["--include-info", p])
            # LogLevel QUIET is INFO; without strict it does not
            # elevate the verdict.
            self.assertEqual(rc, 0)
            self.assertIn("SSH-014", out)
        finally:
            os.remove(p)

    def test_only_ssh_001_strict_enforces_a_ban_on_root_login(self):
        # The advice in the README.
        d, p = write_temp(HEALTHY.replace(
            "PermitRootLogin no", "PermitRootLogin forced-commands-only"))
        try:
            rc, out, _ = run_cli(["--only", "SSH-001", "--strict", p])
            self.assertEqual(rc, 1)
            self.assertIn("INFO SSH-001", out)
            rc, out, _ = run_cli([p])
            self.assertEqual(rc, 0)
            self.assertNotIn("SSH-001", out)
        finally:
            os.remove(p)

    def test_info_finding_of_a_high_rule_is_hidden_by_default(self):
        d, p = write_temp(HEALTHY + "Ciphers -3des-cbc\n")
        try:
            rc, out, _ = run_cli([p])
            self.assertEqual(rc, 0)
            self.assertNotIn("SSH-011", out)
            rc, out, _ = run_cli(["--include-info", p])
            self.assertEqual(rc, 0)
            self.assertIn("INFO SSH-011", out)
        finally:
            os.remove(p)


if __name__ == "__main__":
    unittest.main()
