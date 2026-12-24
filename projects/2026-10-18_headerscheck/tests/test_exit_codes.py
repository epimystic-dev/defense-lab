"""Exit code 1 means "warnings only", so a run that did not finish or
that checked nothing must never end with it, or with 0.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import support

from headerscheck import cli, scanner


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEAK = os.path.join(PKG_DIR, "examples", "weak_response.http")
HEALTHY = os.path.join(PKG_DIR, "examples", "healthy_response.http")

# Replaces one function of the CLI module and then runs the command.
CRASH = """\
import sys
from headerscheck import cli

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
    return _python("-m", "headerscheck", *args)


class CrashTests(unittest.TestCase):
    def test_a_crash_exits_with_two_and_one_line(self):
        for name in ("_main", "scan_paths"):
            with self.subTest(function=name):
                r = _python("-c", CRASH, name)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(r.stdout, "")
                self.assertEqual(
                    r.stderr,
                    "headerscheck: internal error: RuntimeError: x\\ny\n")

    def test_the_line_goes_to_the_given_stream_and_is_ascii(self):
        err = io.StringIO()
        with mock.patch.object(
                cli, "scan_paths", side_effect=ValueError("caf\u00e9")):
            rc = cli.main(["unused"], stdout=io.StringIO(), stderr=err)
        self.assertEqual(rc, 2)
        self.assertEqual(
            err.getvalue(),
            "headerscheck: internal error: ValueError: caf\\xe9\n")

    def test_a_crash_exits_with_two_when_stderr_cannot_be_written(self):
        closed = io.StringIO()
        closed.close()
        full = mock.Mock()
        full.write.side_effect = OSError(28, "No space left on device")
        for name, stream in (
                ("none", None), ("closed", closed), ("full", full)):
            with self.subTest(stream=name), \
                    mock.patch.object(sys, "stderr", stream), \
                    mock.patch.object(
                        cli, "scan_paths", side_effect=RuntimeError("x")):
                self.assertEqual(cli.main(["unused"]), 2)

    def test_ctrl_c_is_not_an_internal_error(self):
        with mock.patch.object(
                cli, "scan_paths", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                cli.main(["unused"])

    def test_exit_code_of_a_process_that_cannot_write_to_stderr(self):
        # Python flushes its own stderr again at exit. A failure there would
        # replace the exit code with 120.
        project = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = ("import sys\nfrom headerscheck import cli\n"
                "def broken(*args, **kwargs):\n    raise RuntimeError('x')\n"
                "cli._main = broken\nsys.exit(cli.main([]))\n")
        with open(__file__, "rb") as read_only:
            r = subprocess.run([sys.executable, "-c", code], cwd=project, timeout=60,
                               stdout=subprocess.DEVNULL, stderr=read_only)
        self.assertEqual(r.returncode, 2)

    def test_crash_whose_message_cannot_be_read(self):
        class Unprintable(Exception):
            def __str__(self):
                raise RuntimeError("no text")

        err = io.StringIO()
        with mock.patch.object(cli, "_main", side_effect=Unprintable):
            self.assertEqual(cli.main([], stderr=err), 2)
        self.assertEqual(err.getvalue(), "headerscheck: internal error: Unprintable: (no message)\n")


class HostileFileTests(unittest.TestCase):
    def _assert_refused(self, name, data):
        with tempfile.TemporaryDirectory(prefix="headerscheck_") as folder:
            path = os.path.join(folder, name)
            with open(path, "wb") as f:
                f.write(data)
            r = _run(path)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stdout + r.stderr)

    def test_deeply_nested_brackets(self):
        self._assert_refused("session.har", b"[" * 20000 + b"]" * 20000)

    def test_a_byte_that_is_not_utf8(self):
        self._assert_refused("session.har", b'{"a": "caf\xe9"}')

    def test_deeply_nested_value_in_a_har_entry(self):
        self._assert_refused(
            "session.har",
            b'{"log": {"entries": [{"response": {"status": 200,'
            b' "headers": []}, "x": ' + b"[" * 20000 + b"]" * 20000
            + b"}]}}")


class LockedFolderTests(unittest.TestCase):
    """A folder that cannot be listed counts like an unreadable file."""

    def _scan(self, locked):
        with tempfile.TemporaryDirectory(prefix="headerscheck_") as top:
            shutil.copy(HEALTHY, os.path.join(top, "response.http"))
            folder = os.path.join(top, "private")
            os.mkdir(folder)
            path = os.path.join(top, locked)
            with support.locked_folder(path):
                rc, out, err = support.run_cli(["--json", top])
        self.assertEqual((rc, err), (2, ""))
        report = json.loads(out)
        self.assertEqual(len(report["findings"]), 1, out)
        finding = report["findings"][0]
        self.assertEqual(finding["rule_id"], "HDR-000")
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(
            os.path.abspath(finding["path"]), os.path.abspath(path))
        self.assertIn("cannot read folder: ", finding["message"])
        self.assertIn("Permission denied", finding["message"])
        self.assertIn("name the files", finding["hint"])
        return report["files_scanned"]

    def test_a_locked_folder_below_the_named_one(self):
        self.assertEqual(self._scan("private"), 1)

    def test_the_named_folder_itself(self):
        self.assertEqual(self._scan(""), 0)


class OneBadFileTests(unittest.TestCase):
    """An error nobody expected in one file must not end the run."""

    def _scan(self, error):
        real = scanner.read_capture

        def fail(content):
            if "bad-file" in content:
                raise error
            return real(content)

        with tempfile.TemporaryDirectory(prefix="headerscheck_") as top:
            bad = os.path.join(top, "bad.http")
            with open(bad, "w", encoding="ascii") as f:
                f.write("# bad-file\n")
            with mock.patch.object(scanner, "read_capture", fail):
                rc, out, err = support.run_cli(["--json", bad, HEALTHY])
        self.assertEqual((rc, err), (2, ""))
        report = json.loads(out)
        self.assertEqual(report["files_scanned"], 1)
        return bad, report["findings"]

    def test_the_file_is_reported_and_the_next_one_is_judged(self):
        for error in (RecursionError("too deep"), ValueError("4300 digits")):
            with self.subTest(error=error):
                bad, findings = self._scan(error)
                self.assertEqual(
                    [(f["rule_id"], f["severity"], f["path"])
                     for f in findings],
                    [("HDR-000", "HIGH", bad)])
                self.assertEqual(
                    findings[0]["message"],
                    "cannot read file: " + type(error).__name__ + ": "
                    + str(error))

    def test_ctrl_c_still_ends_the_run(self):
        with self.assertRaises(KeyboardInterrupt):
            self._scan(KeyboardInterrupt())


class RuleIdTests(unittest.TestCase):
    def test_unknown_rule_id_is_a_usage_error(self):
        for option, rule_id in (
                ("--only", "NOPE-999"), ("--only", "hdr-001"),
                ("--disable", "NOPE-999")):
            with self.subTest(option=option, rule_id=rule_id):
                r = _run(option, rule_id, WEAK)
                self.assertEqual(r.returncode, 2)
                self.assertEqual(r.stdout, "")
                self.assertIn("unknown rule id", r.stderr)
                self.assertIn(rule_id, r.stderr)

    def test_valid_rule_id_works(self):
        r = _run("--only", "HDR-001", WEAK)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("HDR-001", r.stdout)
        r = _run("--disable", "HDR-001", WEAK)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("HDR-001 ", r.stdout)


if __name__ == "__main__":
    unittest.main()
