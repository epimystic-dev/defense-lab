"""Shared contract tests for gonecheck.

Two contracts are locked here:

1. Package-surface invariants - the public API this module exports
   (``__version__``, ``Severity``, ``Verdict``, ``Answer``, ``Finding``,
   ``ScanResult``, ``ALL_RULES``, ``Rule``, and a callable ``main``),
   plus the GONE- rule-ID convention.

2. CI-consumer invariants from defense-lab/docs/CONVENTIONS.md locked
   against the ``python -m <tool>`` subprocess entry:

     a. ``python -m gonecheck --version`` returns rc 0.
     b. ``python -m gonecheck --help`` returns rc 0.
     c. ``python -m gonecheck`` on a known-clean input returns rc 0.
     d. ``python -m gonecheck`` on a known-dirty input returns non-zero
        with the GONE-001 anchor on stdout.
     e. An unknown flag returns rc 2.
     f. Unreadable input returns rc 2.

   The clean / dirty inputs are the shipped demonstration files. Where a
   process of its own would show nothing more, the command line is called in
   this one.
"""

from __future__ import annotations

import json
import os
import unittest

from tests.support import PROJECT, plain, run_cli, run_in_project

import gonecheck
from gonecheck.cli import main


CLEAN = (
    "--note", "examples/gone/note.json",
    "--dns", "examples/gone/zone.txt",
    "--jobs", "examples/gone/crontab.txt",
    "--logins", "examples/gone/authorized_keys",
    "--before", "dns=examples/live/zone.txt",
    "--before", "jobs=examples/live/crontab.txt",
    "--today", "2026-12-23",
)
DIRTY = (
    "--retired", "old-crm.example.com,old-crm,192.0.2.20",
    "--dns", "examples/live/zone.txt",
    "--jobs", "examples/live/crontab.txt",
    "--logins", "examples/live/authorized_keys",
)


class PackageSurfaceTests(unittest.TestCase):
    def test_version_str(self):
        self.assertIsInstance(gonecheck.__version__, str)
        self.assertRegex(
            gonecheck.__version__, r"\A[0-9]+\.[0-9]+\.[0-9]+\Z")

    def test_all_exports_present(self):
        for name in ("Severity", "Verdict", "Answer", "Finding",
                     "ScanResult", "ALL_RULES", "Rule"):
            self.assertTrue(hasattr(gonecheck, name), name)

    def test_the_rule_table_is_the_one_that_is_used(self):
        from gonecheck.rules import ALL_RULES, Rule
        self.assertIs(gonecheck.ALL_RULES, ALL_RULES)
        self.assertIs(gonecheck.Rule, Rule)

    def test_cli_main_callable(self):
        self.assertTrue(callable(main))

    def test_rule_ids_use_the_prefix_and_are_unique(self):
        ids = [rule.id for rule in gonecheck.ALL_RULES]
        self.assertTrue(ids, "the rule table is empty")
        for rule_id in ids:
            self.assertRegex(rule_id, r"\AGONE-[0-9]{3}\Z")
        self.assertEqual(len(set(ids)), len(ids))

    def test_every_rule_is_a_rule_and_cites_a_public_control(self):
        for rule in gonecheck.ALL_RULES:
            self.assertIsInstance(rule, gonecheck.Rule)
            self.assertIsInstance(rule.severity, gonecheck.Severity)
            self.assertTrue(rule.citation.strip(), rule.id)


class SharedContractInvariants(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(PROJECT)

    def test_version_returns_zero(self):
        r = run_in_project("--version")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            plain(r.stdout), "gonecheck " + gonecheck.__version__ + "\n")

    def test_help_returns_zero(self):
        r = run_in_project("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("gonecheck", plain(r.stdout))
        self.assertEqual(r.stderr, b"")

    def test_unknown_flag_returns_two(self):
        r = run_in_project("--definitely-not-a-flag", *DIRTY)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, b"")
        self.assertNotEqual(r.stderr, b"")

    def test_no_arguments_return_two(self):
        code, out, err = run_cli()
        self.assertEqual((code, out), (2, ""))
        self.assertNotEqual(err, "")

    def test_known_clean_input_returns_zero(self):
        r = run_in_project(*CLEAN)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_known_dirty_input_returns_nonzero(self):
        r = run_in_project(*DIRTY)
        self.assertNotEqual(
            r.returncode, 0,
            "gonecheck exited 0 on a known-dirty input",
        )
        self.assertIn(
            "GONE-001", plain(r.stdout),
            "expected GONE-001 anchor on the live example; stdout: "
            + repr(r.stdout),
        )

    def test_unreadable_input_returns_two(self):
        r = run_in_project("--retired", "old-crm",
                        "--config", "examples/live/no-such-file.txt")
        self.assertEqual(r.returncode, 2)
        self.assertNotEqual(r.stderr, b"")
        self.assertNotIn(b"Traceback", r.stderr)

    def test_json_can_be_piped_unread(self):
        r = run_in_project("--json", *DIRTY)
        self.assertEqual(json.loads(plain(r.stdout))["tool"], "gonecheck")
        self.assertEqual(r.stderr, b"")
        _, out, err = run_cli("--json", *CLEAN)
        self.assertEqual(json.loads(out)["tool"], "gonecheck")
        self.assertEqual(err, "")

    def test_the_options_of_every_linter(self):
        # --json, --strict, --include-info and --disable <RULE>
        code, out, err = run_cli(*DIRTY, "--json", "--strict",
                                 "--include-info", "--disable", "GONE-001")
        self.assertEqual(code, 2, err)
        document = json.loads(out)
        self.assertNotIn(
            "GONE-001", [f["rule_id"] for f in document["findings"]])

    def test_the_declared_test_command(self):
        with open(os.path.join(PROJECT, "project.json"),
                  encoding="utf-8") as stream:
            declared = json.load(stream)
        self.assertEqual(declared["test_cmd"],
                         "python -m unittest discover -s tests")
        self.assertEqual(declared["kind"], "linter")


if __name__ == "__main__":
    unittest.main()
