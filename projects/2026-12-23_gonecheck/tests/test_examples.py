"""The shipped examples, with the complete result of each."""

from __future__ import annotations

import os
import unittest

from tests.support import PROJECT, Case, run_cli, run_json

import gonecheck


LIVE = (
    "--retired", "old-crm.example.com,old-crm,192.0.2.20",
    "--dns", "examples/live/zone.txt",
    "--jobs", "examples/live/crontab.txt",
    "--logins", "examples/live/authorized_keys",
)
GONE = (
    "--dns", "examples/gone/zone.txt",
    "--jobs", "examples/gone/crontab.txt",
    "--logins", "examples/gone/authorized_keys",
)
NOTE = ("--note", "examples/gone/note.json")
BEFORE = (
    "--before", "dns=examples/live/zone.txt",
    "--before", "jobs=examples/live/crontab.txt",
)
TODAY = ("--today", "2026-12-23")
AUDIT = (
    "--inventory", "examples/inventory/assets.csv",
    "--dns", "examples/live/zone.txt",
)


class ExampleCase(Case):
    def setUp(self):
        super().setUp()
        os.chdir(PROJECT)       # the paths are those of the README

    def lines(self, *argv: str):
        """Exit code, and the lines of the report that are not blank."""
        code, out, err = run_cli(*argv)
        self.assertEqual(err, "")
        return code, [line for line in out.splitlines() if line.strip()]


class LiveExample(ExampleCase):
    FINDINGS = [
        "HIGH GONE-004 examples/live/authorized_keys:1 [old-crm.example.com]: "
        "an SSH key that is still listed names old-crm",
        "HIGH GONE-003 examples/live/crontab.txt:3 [old-crm.example.com]: "
        "a scheduled job that is switched on names old-crm",
        "HIGH GONE-002 examples/live/zone.txt:6 [old-crm.example.com]: "
        "the TXT record of example.com still names 192.0.2.20",
        "HIGH GONE-001 examples/live/zone.txt:10 [old-crm.example.com]: "
        "its DNS record is still published: old-crm.example.com A 192.0.2.20",
        "HIGH GONE-002 examples/live/zone.txt:11 [old-crm.example.com]: "
        "the CNAME record of shop.example.com still leads to it: "
        "shop.example.com -> old-crm.example.com",
        "HIGH GONE-002 examples/live/zone.txt:12 [old-crm.example.com]: "
        "the CNAME record of help.example.com still leads to it: "
        "help.example.com -> shop.example.com -> old-crm.example.com",
        "MEDIUM GONE-006 examples/live/crontab.txt:4 [old-crm.example.com]: "
        "a scheduled job that is commented out names old-crm",
    ]

    def test_the_whole_report(self):
        rules = {rule.id: rule for rule in gonecheck.ALL_RULES}
        expected = list(self.FINDINGS)
        for rule_id in ("GONE-001", "GONE-002", "GONE-003", "GONE-004",
                        "GONE-006"):
            expected.append("%s: %s" % (rule_id, rules[rule_id].hint))
            expected.append("    source: " + rules[rule_id].citation)
        expected += [
            "zones: example.com",
            "looked at: 1 dns, 1 jobs, 1 logins; not looked at: config, list",
            "gonecheck: still live (unhealthy); high=6 medium=1 info=0 "
            "files=3",
        ]
        code, lines = self.lines(*LIVE)
        self.assertEqual(lines, expected)
        self.assertEqual(code, 2)

    def test_the_work_of_the_shutdown_needs_the_note(self):
        # Line 5 of the crontab names nothing that is retired.
        self.assertNotIn(5, run_json(*LIVE).lines("GONE-003"))
        outcome = run_json(*LIVE[2:], *NOTE, *TODAY)
        self.assertEqual(
            outcome.lines("GONE-007", "examples/live/crontab.txt"), [5])


class GoneExample(ExampleCase):
    def test_the_whole_report(self):
        code, lines = self.lines(*NOTE, *GONE, *BEFORE, *TODAY)
        self.assertEqual(lines, [
            "kept: archive.old-crm.example.com (owner: records team, until "
            "2031-12-31) at examples/gone/zone.txt:13",
            "5 entries of the older copies are no longer there",
            "zones: example.com",
            "looked at: 1 dns, 1 jobs, 1 logins; not looked at: config, list",
            "gonecheck: gone (healthy); high=0 medium=0 info=0 files=6",
        ])
        self.assertEqual(code, 0)
        outcome = run_json(*NOTE, *GONE, *BEFORE, *TODAY)
        self.assert_gone(outcome)
        self.assertEqual(outcome.summary["gone_since_before"], 5)

    def test_without_the_older_copies_it_cannot_be_told(self):
        outcome = run_json(*NOTE, *GONE, *TODAY)
        self.assertEqual(set(outcome.ids), {"GONE-009"})
        self.assertEqual((outcome.answer, outcome.verdict, outcome.code),
                         ("cannot tell", "unknown", 1))
        self.assertEqual(run_json(*NOTE, *GONE, *TODAY, "--strict").code, 2)

    def test_with_a_mistyped_name_it_cannot_be_told(self):
        outcome = run_json("--retired",
                           "old-crn.example.com,old-crn,192.0.2.20",
                           *GONE, *BEFORE)
        self.assertEqual(outcome.ids, ["GONE-009"])
        self.assertEqual((outcome.answer, outcome.code), ("cannot tell", 1))

    def test_after_the_last_day_the_survivor_is_reported(self):
        outcome = run_json(*NOTE, *GONE, *BEFORE, "--today", "2032-01-01")
        self.assertEqual(outcome.ids, ["GONE-008"])
        self.assertEqual(outcome.code, 1)
        outcome = run_json(*NOTE, *GONE, *BEFORE)       # no --today
        self.assertEqual(outcome.ids, ["GONE-008"])


class InventoryExample(ExampleCase):
    def test_the_audit(self):
        outcome = run_json(*AUDIT)
        self.assertEqual(outcome.ids, ["GONE-001"] + ["GONE-002"] * 3)
        self.assertEqual(outcome.lines("GONE-001"), [10])
        self.assertEqual(outcome.lines("GONE-002"), [6, 11, 12])
        self.assertEqual(outcome.summary["by_severity"],
                         {"HIGH": 4, "MEDIUM": 0, "INFO": 1})
        self.assertEqual(outcome.summary["total_findings"], 5)
        self.assertEqual(outcome.summary["not_searched_for"], [{
            "name": "192.0.2.10", "row": "examples/inventory/assets.csv:4",
            "why": "it is in use again (examples/inventory/assets.csv:5)"}])
        self.assertEqual(outcome.summary["looked_at"]["inventory"], 1)
        self.assertEqual(outcome.thing("old-crm")["answer"], "still live")
        self.assertEqual(outcome.thing("fax-gw")["answer"], "gone")
        self.assertEqual(outcome.code, 2)

    def test_the_tally(self):
        code, lines = self.lines(*AUDIT)
        self.assertEqual(code, 2)
        self.assertIn("2 retired things: 1 gone, 0 cannot tell, "
                      "0 switched off, 1 still live", lines)

    def test_the_name_that_is_in_use_again(self):
        outcome = run_json(*AUDIT, "--include-info")
        self.assertEqual(
            outcome.messages("GONE-012"),
            "192.0.2.10 is in use again (examples/inventory/assets.csv:5), "
            "so it was not searched for")


if __name__ == "__main__":
    unittest.main()
