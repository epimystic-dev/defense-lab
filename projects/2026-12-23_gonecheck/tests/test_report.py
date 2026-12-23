"""The two reports: text for people, JSON for programs."""

from __future__ import annotations

import json
import unittest

from tests.support import (
    Case, NAMES, NEAR_MISSES, TRIGGERS, ZONE, key_line, run_cli, run_json,
)

import gonecheck
from gonecheck.report import visible


SUMMARY_KEYS = [
    "answer", "by_severity", "files_not_read", "files_read",
    "gone_since_before", "kept", "left_out", "looked_at",
    "mentioned_in_comments", "not_searched_for", "retired",
    "rules_switched_off", "switched_off_rows", "total_findings", "verdict",
    "zones",
]


class VisibleTests(unittest.TestCase):
    """Every character that is not printable ASCII is written out."""

    def test_printable_ascii_is_unchanged(self):
        text = "".join(map(chr, range(0x20, 0x7F)))
        self.assertEqual(visible(text), text)
        self.assertEqual(visible(""), "")

    def test_everything_else_is_written_as_a_code_point(self):
        for text, expected in (
            ("a\nb", "a<U+000A>b"),
            ("a\r\tb", "a<U+000D><U+0009>b"),
            ("\x00\x1b[31m\x7f", "<U+0000><U+001B>[31m<U+007F>"),
            ("caf\u00e9", "caf<U+00E9>"),
            ("a\u200bb", "a<U+200B>b"),
            ("\u202egnp", "<U+202E>gnp"),
            ("\U0001f600", "<U+1F600>"),
            ("\ud800", "<U+D800>"),
            ("<U+00E9>", "<U+00E9>"),
        ):
            with self.subTest(text=ascii(text)):
                self.assertEqual(visible(text), expected)


class TextTests(Case):
    def setUp(self):
        super().setUp()
        self.write(ZONE + "old-crm IN A 192.0.2.20\nx IN CNAME old-crm\n",
                   "b.txt")
        self.write("host www\nhost old-crm\n", "a.conf")
        self.write("host old-crm\n", "c.conf")
        self.write("5 4 * * * ping old-crm\n#5 4 * * * ping old-crm\n",
                   "a.txt")
        self.argv = ("--retired", NAMES, "--config", "c.conf", "a.conf",
                     "--dns", "b.txt", "--jobs", "a.txt")

    def test_findings_are_sorted(self):
        """HIGH first, then by path and line."""
        _, out, _ = run_cli(*self.argv)
        found = [line.split(" [")[0] for line in out.splitlines()
                 if line.startswith(("HIGH ", "MEDIUM ", "INFO "))]
        self.assertEqual(found, [
            "HIGH GONE-003 a.txt:1", "HIGH GONE-001 b.txt:7",
            "HIGH GONE-002 b.txt:8", "MEDIUM GONE-005 a.conf:2",
            "MEDIUM GONE-006 a.txt:2", "MEDIUM GONE-005 c.conf:1",
        ])

    def test_hint_and_source_once_for_each_rule_that_fired(self):
        _, out, _ = run_cli(*self.argv)
        lines = out.splitlines()
        fired = [line.split(":")[0] for line in lines
                 if line.startswith("GONE-")]
        self.assertEqual(fired, [
            "GONE-001", "GONE-002", "GONE-003", "GONE-005", "GONE-006"])
        rules = {rule.id: rule for rule in gonecheck.ALL_RULES}
        for rule_id in fired:
            with self.subTest(rule=rule_id):
                at = lines.index("%s: %s" % (rule_id, rules[rule_id].hint))
                self.assertEqual(
                    lines[at + 1], "    source: " + rules[rule_id].citation)

    def test_what_was_and_was_not_looked_at(self):
        _, out, _ = run_cli(*self.argv)
        self.assertIn("looked at: 1 dns, 1 jobs, 2 config; "
                      "not looked at: logins, list\n", out)
        self.assertIn("zones: example.com\n", out)

    def test_notes_are_counted_but_not_shown(self):
        self.write(ZONE + "* IN A 192.0.2.10\n", "zone.txt")
        self.write("# %s\n" % NAMES, "app.conf")
        argv = ("--retired", NAMES, "--dns", "zone.txt",
                "--config", "app.conf")
        _, out, _ = run_cli(*argv)
        self.assertNotIn("INFO GONE-012", out)
        self.assertIn("INFO", out)              # one line says that it exists
        for option in ("--include-info", "--strict"):
            _, out, _ = run_cli(*argv, option)
            self.assertIn("INFO GONE-012", out)

    def test_comments_that_name_the_thing(self):
        self.write("# old-crm\n; old-crm\nhost www # old-crm\n# old-crm\n"
                   "# old-crm\n", "app.conf")
        outcome = self.judge("--config", "app.conf")
        self.assert_gone(outcome)
        self.assertTrue(outcome.summary["mentioned_in_comments"])
        _, out, _ = run_cli(
            "--retired", NAMES, "--dns", "zone.txt",
            "--before", "dns=old-zone.txt", "--config", "app.conf")
        # The first three places are given.
        for line in (1, 2, 3):
            self.assertIn("app.conf:%d" % line, out)
        self.assertNotIn("app.conf:4", out)

    def test_nothing_from_a_file_can_change_the_report(self):
        # Line breaks, terminal codes and direction marks are written out.
        name = "a\u202eb\x1b[2Jc.conf"
        code, out, err = run_cli("--retired", "old-crm", "--config", name)
        self.assertEqual(code, 2)
        for stream in (out, err):
            self.assertIn("a<U+202E>b<U+001B>[2Jc.conf", stream)
        self.write("Name,Status\nold-crm,Retired\n"
                   "odd,\"x\nHIGH GONE-001 y\u200b\x1b[1m\"\n", "assets.csv")
        self.write("nothing\n", "app.conf")
        _, out, _ = run_cli("--inventory", "assets.csv",
                            "--config", "app.conf")
        self.assertIn("x<U+000A>HIGH GONE-001 y<U+200B><U+001B>[1m".lower(),
                      out.lower())
        self.assertNotIn("\nHIGH", out)
        self.assertNotIn("\x1b", out)


class JsonTests(Case):
    def test_the_shape_of_the_document(self):
        self.write(ZONE + "old-crm IN A 192.0.2.20\n", "zone.txt")
        self.write("5 4 * * * tidy\n", "crontab.txt")
        outcome = run_json("--retired", NAMES, "--dns", "zone.txt",
                           "--jobs", "crontab.txt")
        document = outcome.document
        self.assertEqual(
            sorted(document),
            ["findings", "source", "summary", "tool", "version"])
        self.assertEqual(document["tool"], "gonecheck")
        self.assertEqual(document["version"], gonecheck.__version__)
        self.assertEqual(document["source"], ["zone.txt", "crontab.txt"])
        rule = gonecheck.ALL_RULES[0]
        self.assertEqual(document["findings"], [{
            "rule_id": "GONE-001",
            "severity": "HIGH",
            "target": "old-crm.example.com",
            "message": "its DNS record is still published: "
                       "old-crm.example.com A 192.0.2.20",
            "hint": rule.hint,
            "citation": rule.citation,
            "path": "zone.txt",
            "line": 7,
        }])
        summary = document["summary"]
        self.assertEqual(sorted(summary), SUMMARY_KEYS)
        self.assertEqual(summary["answer"], "still live")
        self.assertEqual(summary["verdict"], "unhealthy")
        self.assertEqual(summary["total_findings"], 1)
        self.assertEqual(
            summary["by_severity"], {"HIGH": 1, "MEDIUM": 0, "INFO": 0})
        self.assertEqual(summary["looked_at"], {
            "dns": 1, "jobs": 1, "logins": 0, "config": 0, "list": 0,
            "inventory": 0})
        self.assertEqual(summary["zones"], ["example.com"])
        self.assertEqual(
            (summary["files_read"], summary["files_not_read"]), (2, 0))
        self.assertEqual(
            (summary["kept"], summary["left_out"],
             summary["rules_switched_off"], summary["gone_since_before"],
             summary["mentioned_in_comments"],
             summary["not_searched_for"], summary["switched_off_rows"]),
            ([], [], [], 0, [], [], []))
        thing, = summary["retired"]
        self.assertEqual(
            sorted(thing), ["answer", "name", "named_by", "names"])
        self.assertEqual(
            (thing["name"], thing["named_by"], thing["answer"]),
            ("old-crm.example.com", "--retired", "still live"))
        self.assertEqual(len(thing["names"]), 3)

    def test_what_a_finding_does_not_have_is_left_out(self):
        finding, = self.judge(retired=(NAMES, "other-name")).findings
        self.assertEqual(finding["rule_id"], "GONE-009")
        self.assertEqual(finding["target"], "other-name")
        self.assertNotIn("path", finding)
        self.assertNotIn("line", finding)

    def test_a_finding_about_the_whole_run_has_no_target(self):
        finding, = self.judge(zone=ZONE + "$INCLUDE x\n").findings
        self.assertEqual(
            (finding["rule_id"], finding["target"]), ("GONE-010", ""))

    def test_hidden_notes_are_counted(self):
        zone = ZONE + "* IN A 192.0.2.10\n"
        for argv, shown in (((), 0), (("--include-info",), 1),
                            (("--strict",), 1)):
            with self.subTest(argv=argv):
                outcome = self.judge(*argv, zone=zone)
                self.assertEqual(len(outcome.findings), shown)
                self.assertEqual(outcome.summary["total_findings"], 1)
                self.assertEqual(outcome.summary["by_severity"]["INFO"], 1)

    def test_the_output_is_one_ascii_line_end_terminated_document(self):
        self.write("host old-crm\n", "b\u00fccher.conf")
        _, out, _ = run_cli("--retired", "old-crm", "--json",
                            "--config", "b\u00fccher.conf")
        self.assertTrue(out.isascii())
        self.assertTrue(out.endswith("}\n"))
        json.loads(out)


class Consistency(Case):
    """What every document has to fulfil, tried on every situation."""

    CODES = {"healthy": (0,), "needs-attention": (1,), "unhealthy": (2,),
             "unknown": (1, 2)}

    def check(self, outcome, strict: bool) -> None:
        summary = outcome.summary
        severities = summary["by_severity"]
        self.assertEqual(sorted(severities), ["HIGH", "INFO", "MEDIUM"])
        self.assertEqual(sum(severities.values()), summary["total_findings"])
        for severity in ("HIGH", "MEDIUM"):
            self.assertEqual(severities[severity], sum(
                f["severity"] == severity for f in outcome.findings))
        self.assertIn(outcome.answer, (
            "gone", "still live", "switched off", "cannot tell"))
        self.assertIn(outcome.code, self.CODES[outcome.verdict])
        self.assertEqual(outcome.verdict == "unhealthy",
                         severities["HIGH"] > 0)
        if outcome.verdict == "healthy":
            self.assertEqual(outcome.answer, "gone")
        if outcome.verdict == "unknown":
            self.assertEqual(outcome.answer, "cannot tell")
            self.assertEqual(outcome.code, 2 if strict else 1)
        rules = {rule.id: rule for rule in gonecheck.ALL_RULES}
        for finding in outcome.findings:
            rule = rules[finding["rule_id"]]
            self.assertEqual(finding["severity"], rule.severity.value)
            self.assertLessEqual(set(finding), {
                "rule_id", "severity", "target", "message", "hint",
                "citation", "path", "line"})
        for thing in summary["retired"]:
            self.assertTrue(thing["names"])

    def test_every_situation(self):
        for table in (TRIGGERS, NEAR_MISSES):
            for rule_id, setup in table.items():
                for extra in ((), ("--strict",), ("--include-info",)):
                    with self.subTest(rule=rule_id, extra=extra):
                        outcome = self.play(setup, *extra)
                        self.check(outcome, "--strict" in extra + setup.argv)

    def test_text_and_json_agree(self):
        for rule_id, setup in TRIGGERS.items():
            with self.subTest(rule=rule_id):
                outcome = self.play(setup)
                names = [word for name in (NAMES,) + setup.retired
                         for word in ("--retired", name)]
                code, out, _ = run_cli(
                    *names, "--dns", "zone.txt", "--before",
                    "dns=old-zone.txt", *setup.argv)
                self.assertEqual(code, outcome.code)
                counts = outcome.summary["by_severity"]
                last = out.splitlines()[-1]
                self.assertTrue(last.startswith("gonecheck: %s (%s); high=%d "
                                                "medium=%d info=" % (
                                                    outcome.answer,
                                                    outcome.verdict,
                                                    counts["HIGH"],
                                                    counts["MEDIUM"])), last)
                for finding in outcome.findings:
                    self.assertIn(finding["message"], out)


class QuotedContent(Case):
    """No command, no configuration line and no cell is ever printed."""

    SECRET = "NOT-A-REAL-SECRET"

    def test_nothing_that_was_read_is_quoted(self):
        secret = self.SECRET
        for option, content in (
            ("--jobs", "5 4 * * * push --key %s old-crm\n" % secret),
            ("--jobs", "#5 4 * * * push --key %s old-crm\n" % secret),
            ("--jobs", "KEY=%s-old-crm\n" % secret),
            ("--jobs", "# %s old-crm\n" % secret),
            ("--jobs", "what is %s old-crm\n" % secret),
            ("--config", "password %s # old-crm\nto old-crm\n" % secret),
            ("--config", "old-crm %s\n" % secret),
            ("--logins", key_line("old-crm", "environment=\"K=%s\"" % secret)),
            ("--list", "Name,Token,Status\nold-crm,%s,Active\n" % secret),
            ("--list", "Name,Token\nold-crm,%s,1\n" % secret),
            ("--list", "Name,%s\nold-crm,1\n" % secret),
            ("--dns", "x.example.com. IN TXT \"%s old-crm\"\n" % secret),
            ("--dns", "x.example.com. IN BOGUS %s old-crm\n" % secret),
            ("--dns", "; %s old-crm\nx.example.com. IN A 192.0.2.1\n"
             % secret),
        ):
            for extra in (("--strict",), ("--strict", "--json")):
                with self.subTest(option=option, content=content, extra=extra):
                    self.write(content, "file.txt")
                    _, out, err = run_cli("--retired", "old-crm", option,
                                          "file.txt", *extra)
                    self.assertIn("gonecheck", out)
                    self.assertNotIn(secret.lower(), (out + err).lower())


if __name__ == "__main__":
    unittest.main()
