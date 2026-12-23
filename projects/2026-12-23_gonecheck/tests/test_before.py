"""Older copies: proof that a name was once in use, and never a finding."""

from __future__ import annotations

import unittest

from tests.support import Case, key_line, run_cli, run_json


class OlderCopies(Case):
    KINDS = (
        ("dns", "old-crm.example.com. IN A 192.0.2.9\n"),
        ("jobs", "5 4 * * * ping old-crm\n"),
        ("logins", key_line("backup@old-crm")),
        ("config", "host old-crm\n"),
        ("list", "Name,Status\nold-crm,Active\n"),
    )

    def current(self, kind: str):
        """A newer file of the same kind that does not name the thing."""
        content = dict(self.KINDS)[kind].replace("old-crm", "new-crm")
        content = content.replace("192.0.2.9", "192.0.2.8")
        return "--" + kind, self.write(content, "now.txt")

    def setUp(self):
        super().setUp()
        self.write("host new-crm\n", "app.conf")

    def test_a_name_that_no_file_shows(self):
        outcome = run_json("--retired", "old-crm", "--config", "app.conf")
        self.assert_only(outcome, "GONE-009")
        self.assertEqual(
            outcome.messages("GONE-009"),
            "no file, old or new, shows that old-crm ever existed; a "
            "mistyped name looks the same")
        self.assertEqual((outcome.answer, outcome.verdict, outcome.code),
                         ("cannot tell", "unknown", 1))

    def test_an_older_copy_of_any_kind_is_proof(self):
        for kind, content in self.KINDS:
            with self.subTest(kind=kind):
                self.write(content, "old.txt")
                self.assert_gone(run_json(
                    "--retired", "old-crm", *self.current(kind),
                    "--before", kind + "=old.txt"))

    def test_without_a_newer_file_of_that_kind_it_cannot_be_told(self):
        for kind, content in self.KINDS:
            if kind == "config":
                continue
            with self.subTest(kind=kind):
                self.write(content, "old.txt")
                argv = ("--retired", "old-crm", "--config", "app.conf",
                        "--before", kind + "=old.txt")
                outcome = run_json(*argv)
                self.assert_only(outcome, "GONE-009")
                self.assertRegex(outcome.messages("GONE-009"), (
                    r"\Aan older %s copy shows old-crm \(old\.txt:[12]\), and "
                    r"no current --%s file was read" % (kind, kind)))
                self.assertEqual(outcome.answer, "cannot tell")
                self.assertEqual(outcome.summary["gone_since_before"], 0)
                # An inventory is not the newer list, unless it is given as one.
                self.write("Name,Status\nbox,In use\n", "assets.csv")
                argv += ("--inventory", "assets.csv")
                self.assertEqual(run_json(*argv).answer, "cannot tell")
                self.assertEqual(
                    run_json(*argv, "--list", "assets.csv").answer,
                    "gone" if kind == "list" else "cannot tell")

    def test_history_in_an_older_copy_needs_no_newer_file(self):
        self.write("# old-crm was moved\n", "old.txt")
        self.assert_gone(run_json(
            "--retired", "old-crm", "--config", "app.conf",
            "--before", "jobs=old.txt"))

    def test_a_mistyped_name_stays_undecided(self):
        for kind, content in self.KINDS:
            with self.subTest(kind=kind):
                self.write(content, "old.txt")
                self.assert_only(run_json(
                    "--retired", "old-crn", "--config", "app.conf",
                    "--before", kind + "=old.txt"), "GONE-009")

    def test_every_name_has_to_be_seen(self):
        self.write("host old-crm\n", "old.txt")
        argv = ("--config", "app.conf", "--before", "config=old.txt")
        outcome = run_json("--retired", "old-crm,192.0.2.20,crm-db", *argv)
        self.assert_only(outcome, "GONE-009")
        message = outcome.messages("GONE-009")
        self.assertIn("192.0.2.20", message)
        self.assertIn("crm-db", message)
        self.assertNotIn("old-crm", message)

    def test_an_older_copy_never_gives_a_finding(self):
        # Neither what it holds nor what cannot be read in it.
        self.write("5 4 * * * ping old-crm\n#5 4 * * * ping old-crm\n"
                   "not a job\n", "old.txt")
        self.assert_gone(run_json(
            "--retired", "old-crm", *self.current("jobs"),
            "--before", "jobs=old.txt"))

    def test_a_line_that_is_not_understood_is_proof_too(self):
        self.write("5 4 * * * /bin/x\nnot a job of old-crm\n", "old.txt")
        self.assert_gone(run_json(
            "--retired", "old-crm", *self.current("jobs"),
            "--before", "jobs=old.txt"))

    def test_several_older_copies(self):
        self.write("host old-crm\n", "old.txt")
        self.write("192.0.2.20 crm\n", "older.txt")
        self.assert_gone(run_json(
            "--retired", "old-crm,192.0.2.20", "--config", "app.conf",
            "--before", "config=old.txt", "--before", "config=older.txt"))

    def test_entries_that_are_no_longer_there_are_counted(self):
        for old, new, count in (
            ("host old-crm\n", "host new-crm\n", 1),
            ("host old-crm\nto old-crm\n", "host new-crm\n", 2),
            # They only moved to other lines.
            ("# old-crm\nhost new-crm\n", "\nhost new-crm\n\n# old-crm\n",
             0),
        ):
            with self.subTest(old=old):
                self.write(old, "old.txt")
                self.write(new, "app.conf")
                argv = ("--retired", "old-crm", "--config", "app.conf",
                        "--before", "config=old.txt")
                outcome = run_json(*argv)
                self.assert_gone(outcome)
                self.assertEqual(outcome.summary["gone_since_before"], count)
                _, out, _ = run_cli(*argv)
                self.assertEqual("older cop" in out, count > 0, out)

    def test_an_older_copy_that_cannot_be_read(self):
        self.write("", "empty.txt")
        self.write("a\0b\n", "nul.txt")
        for path in ("missing.txt", "empty.txt", "nul.txt"):
            with self.subTest(path=path):
                self.assert_unusable(
                    path, "--retired", "old-crm", "--config", "app.conf",
                    "--before", "config=" + path)


if __name__ == "__main__":
    unittest.main()
