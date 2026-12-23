"""python -m gonecheck is the invocation documented in the engineering
contract. This test fails loudly if the __main__ entry stops working.
"""

from __future__ import annotations

import unittest
from concurrent.futures import ThreadPoolExecutor

from tests.support import (
    Case, plain, put_on_disk, run_cli, run_in_project, run_process,
)


class PythonDashMTests(Case):
    def test_version(self):
        r = run_in_project("--version")
        self.assertEqual(r.returncode, 0)
        self.assertTrue(plain(r.stdout).startswith("gonecheck "))

    def test_help(self):
        r = run_in_project("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("gonecheck", plain(r.stdout))

    def test_no_warning_in_development_mode(self):
        # Files that stay open and calls that will go away show up here.
        self.write("host old-crm\n", "app.conf")
        self.write("Name,Status\nold-crm,Active\n", "list.csv")
        self.write("x.example.com. IN CNAME old-crm.example.com.\n", "zone")
        r = run_process(
            "--retired", "old-crm", "--config", "app.conf", "--list",
            "list.csv", "--dns", "zone", "--today", "2026-12-23",
            program=("-X", "dev", "-W", "error", "-m", "gonecheck"), cwd=".")
        self.assertEqual((r.returncode, r.stderr), (2, b""))

    def test_exit_codes_reach_the_shell(self):
        # From another folder, so nothing depends on the current one.
        self.write("host old-crm\n", "app.conf")
        self.write("# old-crm\n", "clean.conf")
        self.write("5 4 * * * ping old-crm\n", "crontab.txt")
        put_on_disk()
        runs = (("--config", "clean.conf"), ("--config", "app.conf"),
                ("--jobs", "crontab.txt"))
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = pool.map(lambda argv: run_process(
                "--retired", "old-crm", *argv, cwd="."), runs)
            for code, r in enumerate(results):
                with self.subTest(argv=runs[code]):
                    self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        # The other ways to a 2 leave through the same return value.
        for argv in (
            ("--config", "missing.conf"),
            ("--config", "clean.conf", "--disable", "GONE-999"),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(run_cli("--retired", "old-crm", *argv)[0], 2)


if __name__ == "__main__":
    unittest.main()
