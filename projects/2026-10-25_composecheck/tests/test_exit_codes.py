"""Exit code 1 means "warnings only", so a run that did not finish or
that checked nothing must never end with it, or with 0.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import support  # noqa: F401  (sets the temp folder)

from composecheck import cli


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEAK = os.path.join(PKG_DIR, "examples", "weak_compose.yml")

# Replaces one function of the CLI module and then runs the command.
CRASH = """\
import sys
from composecheck import cli

def crash(*args, **kwargs):
    raise RuntimeError("x\\ny")

setattr(cli, sys.argv[1], crash)
sys.exit(cli.main(["unused"]))
"""


def _python(*args):
    env = os.environ.copy()
    env["PYTHONPATH"] = PKG_DIR + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, *args],
        capture_output=True, text=True, env=env, timeout=60,
    )


def _run(*args):
    return _python("-m", "composecheck", *args)


class CrashTests(unittest.TestCase):
    def test_a_crash_exits_with_two_and_one_line(self):
        for name in ("_main", "scan_paths"):
            with self.subTest(function=name):
                r = _python("-c", CRASH, name)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(r.stdout, "")
                self.assertEqual(
                    r.stderr,
                    "composecheck: internal error: RuntimeError: x\\ny\n")

    def test_the_line_goes_to_the_given_stream_and_is_ascii(self):
        err = io.StringIO()
        with mock.patch.object(
                cli, "scan_paths", side_effect=ValueError("caf\u00e9")):
            rc = cli.main(["unused"], stdout=io.StringIO(), stderr=err)
        self.assertEqual(rc, 2)
        self.assertEqual(
            err.getvalue(),
            "composecheck: internal error: ValueError: caf\\xe9\n")

    def test_ctrl_c_is_not_an_internal_error(self):
        with mock.patch.object(
                cli, "scan_paths", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                cli.main(["unused"])


class HostileFileTests(unittest.TestCase):
    def _assert_refused(self, name, data):
        with tempfile.TemporaryDirectory(prefix="composecheck_") as folder:
            path = os.path.join(folder, name)
            with open(path, "wb") as f:
                f.write(data)
            r = _run(path)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stdout + r.stderr)

    def test_deeply_nested_brackets(self):
        self._assert_refused("compose.yml", b"[" * 20000 + b"]" * 20000)

    def test_a_byte_that_is_not_utf8(self):
        self._assert_refused("compose.yml", b'{"a": "caf\xe9"}')

    def test_deeply_nested_mappings(self):
        # The service is privileged, so the exit code is also 2 where
        # Python can read a file this deep.
        levels = "".join(" " * n + "x:\n" for n in range(2, 1500))
        self._assert_refused(
            "compose.yml",
            ("services:\n a:\n  privileged: true\n" + levels).encode())


class RuleIdTests(unittest.TestCase):
    def test_unknown_rule_id_is_a_usage_error(self):
        for option, rule_id in (
                ("--only", "NOPE-999"), ("--only", "dc-001"),
                ("--disable", "NOPE-999")):
            with self.subTest(option=option, rule_id=rule_id):
                r = _run(option, rule_id, WEAK)
                self.assertEqual(r.returncode, 2)
                self.assertEqual(r.stdout, "")
                self.assertIn("unknown rule id", r.stderr)
                self.assertIn(rule_id, r.stderr)

    def test_valid_rule_id_works(self):
        r = _run("--only", "DC-001", WEAK)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("DC-001", r.stdout)
        r = _run("--disable", "DC-001", WEAK)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("DC-001 ", r.stdout)


if __name__ == "__main__":
    unittest.main()
