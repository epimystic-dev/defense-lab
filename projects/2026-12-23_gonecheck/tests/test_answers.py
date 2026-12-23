"""From findings to an answer, a verdict and an exit code."""

from __future__ import annotations

import unittest

from tests.support import Case, NAMES, ZONE, note, run_cli, run_json


class Precedence(Case):
    """Still live, then switched off, then cannot tell, then gone."""

    LIVE = ("--config", "live.conf")
    HIGH = ("--jobs", "live-jobs.txt")
    OFF = ("--jobs", "off-jobs.txt")
    GAP = ("--dns", "gap.txt")
    MISSING = ("--config", "missing.conf")

    def setUp(self):
        super().setUp()
        self.write("host old-crm\n", "live.conf")
        self.write("5 4 * * * old-crm\n", "live-jobs.txt")
        self.write("#5 4 * * * old-crm\n", "off-jobs.txt")
        self.write(ZONE + "$INCLUDE more.txt\n", "gap.txt")

    def test_the_table(self):
        for parts, answer, verdict, code, strict in (
            ((), "gone", "healthy", 0, 0),
            ((self.GAP,), "cannot tell", "unknown", 1, 2),
            ((self.OFF,), "switched off", "needs-attention", 1, 1),
            ((self.OFF, self.GAP), "switched off", "needs-attention", 1, 1),
            ((self.LIVE,), "still live", "needs-attention", 1, 1),
            ((self.LIVE, self.OFF, self.GAP),
             "still live", "needs-attention", 1, 1),
            ((self.HIGH,), "still live", "unhealthy", 2, 2),
            ((self.HIGH, self.OFF, self.GAP), "still live", "unhealthy", 2, 2),
            # An unusable file is a HIGH finding that settles nothing.
            ((self.MISSING,), "cannot tell", "unhealthy", 2, 2),
            ((self.MISSING, self.OFF), "switched off", "unhealthy", 2, 2),
            ((self.MISSING, self.LIVE), "still live", "unhealthy", 2, 2),
        ):
            argv = [word for part in parts for word in part]
            with self.subTest(argv=argv):
                outcome = self.judge(*argv)
                self.assertEqual(
                    (outcome.answer, outcome.verdict, outcome.code),
                    (answer, verdict, code))
                outcome = self.judge(*argv, "--strict")
                self.assertEqual(
                    (outcome.answer, outcome.verdict, outcome.code),
                    (answer, verdict, strict))
                self.assertEqual(outcome.thing("old-crm")["answer"], answer)

    def test_the_last_line_says_the_same(self):
        self.judge()    # writes the two zone files
        for argv, last in (
            ((), "gonecheck: gone (healthy); high=0 medium=0 info=0 files=2"),
            (self.GAP, "gonecheck: cannot tell (unknown); "
                       "high=0 medium=1 info=0 files=3"),
            (self.OFF, "gonecheck: switched off (needs-attention); "
                       "high=0 medium=1 info=0 files=3"),
            (self.HIGH, "gonecheck: still live (unhealthy); "
                        "high=1 medium=0 info=0 files=3"),
        ):
            with self.subTest(argv=argv):
                _, out, err = run_cli(
                    "--retired", NAMES, "--dns", "zone.txt",
                    "--before", "dns=old-zone.txt", *argv)
                self.assertEqual(out.splitlines()[-1], last)
                self.assertTrue(out.endswith("\n"))
                self.assertEqual(err, "")


class SeveralThings(Case):
    """Every retired thing has an answer of its own."""

    ARGV = ("--retired", "gone-box", "--retired", "lost-box",
            "--retired", "idle-box", "--retired", "live-box",
            "--jobs", "crontab.txt", "--config", "app.conf",
            "--before", "config=old.conf")

    def setUp(self):
        super().setUp()
        self.write("#5 4 * * * idle-box\n", "crontab.txt")
        self.write("host live-box\n", "app.conf")
        self.write("host gone-box\n", "old.conf")

    def test_each_has_its_own_answer(self):
        outcome = run_json(*self.ARGV)
        self.assertEqual(
            {thing["name"]: thing["answer"]
             for thing in outcome.summary["retired"]},
            {"gone-box": "gone", "lost-box": "cannot tell",
             "idle-box": "switched off", "live-box": "still live"})
        self.assertEqual((outcome.answer, outcome.code), ("still live", 1))

    def test_the_tally(self):
        _, out, _ = run_cli(*self.ARGV)
        self.assertIn(
            "4 retired things: 1 gone, 1 cannot tell, 1 switched off, "
            "1 still live\n", out)

    def test_no_tally_for_one_thing(self):
        _, out, _ = run_cli("--retired", "live-box", "--config", "app.conf")
        self.assertNotIn("retired things", out)

    def test_a_gap_lowers_every_answer(self):
        # Any of them could stand in the part that was not read.
        for extra in (("--config", "missing.conf"), ("--jobs", "app.conf")):
            with self.subTest(extra=extra):
                outcome = run_json(*self.ARGV, *extra)
                self.assertEqual(
                    outcome.thing("gone-box")["answer"], "cannot tell")
                self.assertEqual(
                    outcome.thing("live-box")["answer"], "still live")

    def test_what_belongs_to_none_of_them_counts_for_all(self):
        self.write("# red-box blue-box\n5 4 * * * exporter\n", "crontab.txt")
        for content in ({"shutdown_work": ["exporter"]},
                        {"kept": [{"name": "ledger"}]}):
            with self.subTest(content=content):
                self.write(note(retired=["red-box", "blue-box"], **content),
                           "note.json")
                outcome = run_json("--note", "note.json",
                                   "--jobs", "crontab.txt")
                self.assertEqual(
                    [t["answer"] for t in outcome.summary["retired"]],
                    ["still live", "still live"])

    def test_switching_a_rule_off_changes_the_answer_and_is_reported(self):
        outcome = run_json(*self.ARGV, "--disable", "GONE-005")
        self.assertEqual(outcome.thing("live-box")["answer"], "gone")
        self.assertEqual(outcome.answer, "switched off")
        self.assertEqual(outcome.summary["rules_switched_off"], ["GONE-005"])
        _, out, _ = run_cli(*self.ARGV, "--disable", "GONE-005")
        self.assertIn("GONE-005", out)
        self.assertNotIn("MEDIUM GONE-005", out)


if __name__ == "__main__":
    unittest.main()
