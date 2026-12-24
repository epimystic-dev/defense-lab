"""Exit code 1 means "warnings only" or "unknown", so a run that did not
finish must never end with it, or with 0.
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

from sshdcheck import cli, include, scanner


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEAK = os.path.join(PKG_DIR, "examples", "weak_sshd_config")
HEALTHY = os.path.join(PKG_DIR, "examples", "healthy_sshd_config")

# Replaces one function of the CLI module and then runs the command.
CRASH = """\
import sys
from sshdcheck import cli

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
    return _python("-m", "sshdcheck", *args)


class CrashTests(unittest.TestCase):
    def test_a_crash_exits_with_two_and_one_line(self):
        for name in ("_main", "scan_paths"):
            with self.subTest(function=name):
                r = _python("-c", CRASH, name)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(r.stdout, "")
                self.assertEqual(
                    r.stderr,
                    "sshdcheck: internal error: RuntimeError: x\\ny\n")

    def test_the_line_goes_to_the_given_stream_and_is_ascii(self):
        err = io.StringIO()
        with mock.patch.object(
                cli, "scan_paths", side_effect=ValueError("caf\u00e9")):
            rc = cli.main(["unused"], stdout=io.StringIO(), stderr=err)
        self.assertEqual(rc, 2)
        self.assertEqual(
            err.getvalue(),
            "sshdcheck: internal error: ValueError: caf\\xe9\n")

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
        code = ("import sys\nfrom sshdcheck import cli\n"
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
        self.assertEqual(err.getvalue(), "sshdcheck: internal error: Unprintable: (no message)\n")


class HostileFileTests(unittest.TestCase):
    def _assert_refused(self, name, data):
        with tempfile.TemporaryDirectory(prefix="sshdcheck_") as folder:
            path = os.path.join(folder, name)
            with open(path, "wb") as f:
                f.write(data)
            r = _run(path)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stdout + r.stderr)

    def test_deeply_nested_brackets(self):
        self._assert_refused("sshd_config", b"[" * 20000 + b"]" * 20000)

    def test_a_byte_that_is_not_utf8(self):
        self._assert_refused("sshd_config", b'{"a": "caf\xe9"}')


class LockedFolderTests(unittest.TestCase):
    """A folder that cannot be listed counts like an unreadable file."""

    def _scan(self, locked):
        with tempfile.TemporaryDirectory(prefix="sshdcheck_") as top:
            shutil.copy(HEALTHY, os.path.join(top, "sshd_config"))
            folder = os.path.join(top, "private")
            os.mkdir(folder)
            path = os.path.join(top, locked)
            with support.locked_folder(path):
                rc, out, err = support.run_cli(["--json", top])
        self.assertEqual((rc, err), (2, ""))
        report = json.loads(out)
        self.assertEqual(len(report["findings"]), 1, out)
        finding = report["findings"][0]
        self.assertEqual(finding["rule_id"], "SSH-000")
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


class UnmatchedFolderTests(unittest.TestCase):
    """A folder without a recognised file name is named in the text report."""

    LINE = ("no file name recognised in %s; a folder scan reads"
            " sshd_config* and *sshd*.conf, and *.conf in sshd_config.d"
            "; to check another file, name the file itself\n")

    def _folder(self, *names):
        folder = tempfile.TemporaryDirectory(prefix="sshdcheck_")
        self.addCleanup(folder.cleanup)
        for name in names:
            shutil.copy(HEALTHY, os.path.join(folder.name, name))
        return folder.name

    def test_the_line_and_the_exit_codes(self):
        summary = "sshdcheck: unknown; files=0 directives=0 findings=0\n"
        for folder in (self._folder(), self._folder("ssh-server.txt")):
            for options, code in (([], 1), (["--strict"], 2)):
                with self.subTest(options=options, files=os.listdir(folder)):
                    self.assertEqual(
                        support.run_cli(options + [folder]),
                        (code, self.LINE % folder + summary, ""))

    def test_the_line_also_stands_next_to_files_that_were_checked(self):
        # A folder in which nothing was found is a part that is missing.
        empty, other = self._folder(), self._folder("ssh-server.txt")
        for path, options, code in (
                (HEALTHY, [], 1), (HEALTHY, ["--strict"], 2), (WEAK, [], 2)):
            with self.subTest(path=path, options=options):
                rc, out, _err = support.run_cli(
                    options + [path, empty, other])
                self.assertEqual(rc, code)
                self.assertEqual(
                    "sshdcheck: unknown;" in out, path == HEALTHY)
                self.assertEqual(
                    out.splitlines(True)[-2:-1],
                    [self.LINE % (empty + ", " + other)])

    def test_the_json_report_names_the_folder(self):
        empty = self._folder()
        _rc, out, _err = support.run_cli(["--json", HEALTHY, empty])
        self.assertEqual(json.loads(out)["unmatched_folders"], [empty])

    def test_no_line_when_a_name_was_recognised(self):
        rc, out, _err = support.run_cli([self._folder("sshd_config")])
        self.assertEqual(rc, 0)
        self.assertEqual(len(out.splitlines()), 1, out)

    def test_no_line_for_a_folder_that_cannot_be_listed(self):
        folder = self._folder()
        with support.locked_folder(folder):
            rc, out, _err = support.run_cli([folder])
        self.assertEqual(rc, 2)
        self.assertNotIn("no file name recognised", out)

    def test_every_name_in_the_line_is_recognised(self):
        for name in (
                "sshd_configxx", "xxsshdxx.conf",
        ):
            with self.subTest(name=name):
                self.assertIn(name.replace("xx", "*"), self.LINE)
                self.assertTrue(scanner._looks_like_sshd_config(name))
        self.assertIn("*.conf in " + scanner.DROP_IN_FOLDER, self.LINE)
        self.assertTrue(scanner._looks_like_drop_in("xx.conf"))


class OneBadFileTests(unittest.TestCase):
    """An error nobody expected in one file must not end the run."""

    def _scan(self, error):
        real = include.parse_text

        def fail(content, *args):
            if "bad-file" in content:
                raise error
            return real(content, *args)

        with tempfile.TemporaryDirectory(prefix="sshdcheck_") as top:
            bad = os.path.join(top, "sshd_config.bad")
            with open(bad, "w", encoding="ascii") as f:
                f.write("# bad-file\n")
            with mock.patch.object(include, "parse_text", fail):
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
                    [("SSH-000", "HIGH", bad)])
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
                ("--only", "NOPE-999"), ("--only", "ssh-001"),
                ("--disable", "NOPE-999")):
            with self.subTest(option=option, rule_id=rule_id):
                r = _run(option, rule_id, WEAK)
                self.assertEqual(r.returncode, 2)
                self.assertEqual(r.stdout, "")
                self.assertIn("unknown rule id", r.stderr)
                self.assertIn(rule_id, r.stderr)

    def test_valid_rule_id_works(self):
        r = _run("--only", "SSH-001", WEAK)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("SSH-001", r.stdout)
        r = _run("--disable", "SSH-001", WEAK)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("SSH-001 ", r.stdout)


if __name__ == "__main__":
    unittest.main()
