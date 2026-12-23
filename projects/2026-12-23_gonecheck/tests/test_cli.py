"""The command line: options, usage errors, streams."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from tests.support import (
    Case, PROJECT, put_on_disk, run_cli, run_json,
)

import gonecheck
import gonecheck.scanner
from gonecheck.cli import main


OPTIONS = (
    "--retired", "--inventory", "--note", "--dns", "--jobs", "--logins",
    "--config", "--list", "--before", "--today", "--column", "--status-word",
    "--json", "--strict", "--include-info", "--disable", "--version", "--help",
)


class HelpAndVersion(unittest.TestCase):
    def test_help(self):
        code, out, err = run_cli("--help")
        self.assertEqual((code, err), (0, ""))
        for option in OPTIONS:
            with self.subTest(option=option):
                self.assertIn(option, out)
        self.assertTrue(out.isascii())

    def test_version(self):
        self.assertEqual(
            run_cli("--version"),
            (0, "gonecheck %s\n" % gonecheck.__version__, ""))


class UsageErrors(Case):
    """Exit code 2, a message on stderr, nothing on stdout."""

    def setUp(self):
        super().setUp()
        self.write("host old-crm\n", "app.conf")

    def test_nothing_to_do(self):
        for argv in (
            (),
            ("--retired", "old-crm"),                       # no file
            ("--retired", "old-crm", "--before", "config=app.conf"),
            ("--config", "app.conf"),                       # nothing retired
            ("--config", "app.conf", "--json"),
        ):
            with self.subTest(argv=argv):
                self.assert_refused(*argv)

    def test_bad_values(self):
        good = ("--retired", "old-crm", "--config", "app.conf")
        for argv in (
            ("--today", ""),
            ("--today", "today"),
            ("--today", "23.12.2026"),
            ("--today", "2026-12-32"),
            ("--today", "2026-02-30"),
            ("--today", "2026-1-1"),
            ("--today", "20261223"),
            ("--today", "2026-W52-3"),
            ("--today", "2026-12-23T00:00:00"),
            ("--today", "2026-12-23\n"),
            ("--today", " 2026-12-23"),
            ("--today", "\u0662\u0660\u0662\u0666-12-23"),
            ("--disable", "GONE-013"),
            ("--disable", "GONE-1"),
            ("--disable", "GONE-01"),
            ("--disable", "gone-001"),
            ("--disable", "GONE-001 "),
            ("--disable", "GONE-001,GONE-002"),
            ("--disable", ""),
            ("--disable", "all"),
            ("--disable", "GONE-005", "--disable", "GONE-O01"),
            ("--column", "status"),
            ("--column", "state=Phase"),
            ("--column", "=Phase"),
            ("--status-word", "retired"),
            ("--status-word", "zombie=Phase 4"),
            ("--before", "app.conf"),
            ("--before", "zone=app.conf"),
            ("--before", "inventory=app.conf"),
            ("--before", "=app.conf"),
            # Only one of two values could be used.
            ("--today", "2026-12-23", "--today", "2026-12-24"),
            ("--note", "one.json", "--note", "two.json"),
            ("--column", "status=Phase", "--column", "remark=phase"),
            ("--status-word", "off=Idle", "--status-word", "live=IDLE"),
            ("--column", "status=Phaze"),       # no table has it
        ):
            with self.subTest(argv=argv):
                self.assert_refused(*good, *argv)

    def test_unknown_options(self):
        good = ("--retired", "old-crm", "--config", "app.conf")
        for argv in (
            ("--definitely-not-a-flag",),
            ("app.conf",),                  # there are no positional ones
            # If rules can ever be selected, a mistyped id has to be an error.
            ("--only", "GONE-999"),
            ("--select", "GONE-999"),
        ):
            with self.subTest(argv=argv):
                self.assert_refused(*argv, *good)

    def test_options_cannot_be_shortened(self):
        for argv in (
            ("--retire", "old-crm", "--config", "app.conf"),
            ("--retired", "old-crm", "--conf", "app.conf"),
            ("--retired", "old-crm", "--config", "app.conf", "--stric"),
            ("--retired", "old-crm", "--config", "app.conf",
             "--include"),
            ("--retired", "old-crm", "--config", "app.conf",
             "--dis", "GONE-001"),
        ):
            with self.subTest(argv=argv):
                self.assert_refused(*argv)

    def test_options_without_a_value(self):
        for option in ("--retired", "--inventory", "--note", "--dns", "--jobs",
                       "--logins", "--config", "--list", "--before",
                       "--today", "--column", "--status-word", "--disable"):
            with self.subTest(option=option):
                self.assert_refused(
                    "--retired", "old-crm", "--config", "app.conf", option)

    def test_messages_are_ascii(self):
        for argv in (("--b\u00fccher",), ("--disable", "GONE-\u0661"),
                     ("--today", "\u200b"), ("--column", "\u0441tatus=x"),
                     ("--before", "\u0441onfig=app.conf"),
                     ("--status-word", "\u043eff=x")):
            with self.subTest(argv=ascii(argv)):
                err = self.assert_refused(
                    "--retired", "old-crm", "--config", "app.conf", *argv)
                self.assertTrue(err.isascii(), ascii(err))


class Options(Case):
    def test_things_and_their_names(self):
        self.write("a old-crm\nb 192.0.2.20\nc old-fax\n", "app.conf")
        outcome = run_json("--retired", "old-crm,192.0.2.20",
                           "--retired", "old-fax", "--config", "app.conf")
        self.assertEqual(
            sorted((f["line"], f["target"]) for f in outcome.findings),
            [(1, "old-crm"), (2, "old-crm"), (3, "old-fax")])
        self.assertEqual(
            [(t["name"], t["answer"]) for t in outcome.summary["retired"]],
            [("old-crm", "still live"), ("old-fax", "still live")])

    def test_several_files_and_repeated_options(self):
        for name in ("a.conf", "b.conf", "c.conf"):
            self.write("host old-crm\n", name)
        outcome = run_json("--config", "a.conf", "b.conf",
                           "--retired", "old-crm", "--config", "c.conf")
        self.assertEqual(sorted(f["path"] for f in outcome.findings),
                         ["a.conf", "b.conf", "c.conf"])
        self.assertEqual(outcome.summary["looked_at"]["config"], 3)

    def test_a_file_that_is_given_twice_is_read_once(self):
        self.write("host old-crm\n", "app.conf")
        for argv in (("--config", "app.conf", "app.conf"),
                     ("--config", "app.conf", "--config", "app.conf")):
            with self.subTest(argv=argv):
                outcome = run_json("--retired", "old-crm", *argv)
                self.assertEqual(outcome.ids, ["GONE-005"])
                self.assertEqual(outcome.summary["looked_at"]["config"], 1)

    def test_all_five_kinds(self):
        self.write("x IN CNAME old-crm.example.com.\n", "part.txt")
        self.write("5 4 * * * ping old-crm\n", "crontab.txt")
        self.write("old-crm:x:998:998::/srv:/bin/sh\n", "passwd")
        self.write("host old-crm\n", "app.conf")
        self.write("Name,Status\nold-crm,Active\n", "list.csv")
        argv = ("--retired", "old-crm.example.com,old-crm",
                "--dns", "example.com=part.txt", "--jobs", "crontab.txt",
                "--logins", "passwd", "--config", "app.conf",
                "--list", "list.csv")
        outcome = run_json(*argv)
        self.assertEqual(
            sorted((f["rule_id"], f["path"]) for f in outcome.findings), [
                ("GONE-002", "part.txt"), ("GONE-003", "crontab.txt"),
                ("GONE-004", "passwd"), ("GONE-005", "app.conf"),
                ("GONE-005", "list.csv")])
        self.assertEqual(outcome.summary["looked_at"], {
            "dns": 1, "jobs": 1, "logins": 1, "config": 1, "list": 1,
            "inventory": 0})
        _, out, _ = run_cli(*argv)
        self.assertIn("looked at: 1 dns, 1 jobs, 1 logins, 1 config, 1 list",
                      out)

    def test_a_mistyped_header_is_an_error(self):
        self.write("Name,Status,Phase\nold-crm,Active,Retired\n"
                   "old-fax,Retired,x\n", "assets.csv")
        self.write("host old-crm\n", "app.conf")
        argv = ("--inventory", "assets.csv", "--config", "app.conf",
                "--column")
        self.assertIn("Phaze", self.assert_refused(*argv, "status=Phaze"))
        self.assertIn("GONE-005", run_json(*argv, "status=phase").ids)

    def test_several_rules_can_be_switched_off(self):
        self.write("host old-crm\n", "app.conf")
        self.write("5 4 * * * old-crm\n", "crontab.txt")
        outcome = self.judge("--config", "app.conf", "--jobs", "crontab.txt",
                             "--disable", "GONE-005", "--disable", "GONE-003")
        self.assert_gone(outcome)
        self.assertEqual(sorted(outcome.summary["rules_switched_off"]),
                         ["GONE-003", "GONE-005"])

    def test_the_report_of_an_unusable_file_cannot_be_switched_off(self):
        self.write("host old-crm\n", "app.conf")
        code, out, _ = run_cli("--retired", "old-crm", "--config", "app.conf",
                               "missing.conf", "--disable", "GONE-000")
        self.assertEqual(code, 2)
        self.assertNotIn("(healthy)", out)


class Streams(Case):
    def test_json_and_diagnostics_do_not_mix(self):
        self.write("host old-crm\n", "app.conf")
        code, out, err = run_cli("--retired", "old-crm", "--config",
                                 "app.conf", "missing.conf", "--json")
        self.assertEqual(code, 2)
        document = json.loads(out)
        self.assertEqual(
            sorted(f["rule_id"] for f in document["findings"]),
            ["GONE-000", "GONE-005"])
        self.assertIn("missing.conf", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_run_without_trouble_is_quiet_on_stderr(self):
        self.write("host old-crm\n", "app.conf")
        for extra in ((), ("--json",), ("--strict",)):
            with self.subTest(extra=extra):
                _, _, err = run_cli("--retired", "old-crm",
                                    "--config", "app.conf", *extra)
                self.assertEqual(err, "")


class InternalErrors(Case):
    """An exception that nobody expected is exit code 2, never 0 or 1."""

    ARGV = ["--retired", "old-crm", "--config", "app.conf"]

    def setUp(self):
        super().setUp()
        self.write("host old-crm\n", "app.conf")

    def test_an_error_while_looking(self):
        def broken(*_args, **_kwargs):
            raise RuntimeError("boom \u2014 bang")

        # Wherever the package has a name for it, scan() is broken now.
        scan = gonecheck.scanner.scan
        for name, module in sorted(sys.modules.items()):
            if name.split(".")[0] == "gonecheck":
                for key, value in list(vars(module).items()):
                    if value is scan:
                        patch = mock.patch.object(module, key, broken)
                        patch.start()
                        self.addCleanup(patch.stop)
        code, out, err = run_cli(*self.ARGV)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(
            err, "gonecheck: internal error: RuntimeError: "
                 "boom <U+2014> bang\n")

    def test_an_error_while_writing(self):
        class Broken(io.StringIO):
            def write(self, text):
                raise RuntimeError("no paper")

        for extra in ([], ["--json"]):
            with self.subTest(extra=extra):
                err = io.StringIO()
                self.assertEqual(main(self.ARGV + extra, Broken(), err), 2)
                self.assertIn("gonecheck: internal error: RuntimeError: "
                              "no paper", err.getvalue())

    def test_a_stderr_that_cannot_be_written_to(self):
        class Broken(io.StringIO):
            def write(self, text):
                raise OSError("no paper")

        closed = io.StringIO()
        closed.close()
        for err in (Broken(), closed):
            for argv in (["--nope"], self.ARGV + ["--jobs", "missing.txt"]):
                with self.subTest(err=type(err), argv=argv):
                    self.assertEqual(main(argv, io.StringIO(), err), 2)
        with mock.patch.object(sys, "stderr", None):    # python ... 2>&-
            self.assertEqual(main(["--nope"], io.StringIO()), 2)

    def test_a_pipe_that_nobody_reads(self):
        """Python flushes stdout once more at its end, and would end with
        exit code 120 if that failed."""
        for argv in (self.ARGV, ["--help"]):
            with self.subTest(argv=argv):
                put_on_disk()
                process = subprocess.Popen(
                    [sys.executable, "-c", "import sys; sys.stdin.read(1); "
                     "from gonecheck.cli import main; sys.exit(main())",
                     *argv], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=dict(os.environ, PYTHONPATH=PROJECT,
                             PYTHONDONTWRITEBYTECODE="1"))
                process.stdout.close()
                process.stdin.write(b"x")
                process.stdin.close()
                err = process.stderr.read()
                process.stderr.close()
                self.assertEqual(process.wait(120), 2, err)
                self.assertNotIn(b"Exception ignored", err)


if __name__ == "__main__":
    unittest.main()
