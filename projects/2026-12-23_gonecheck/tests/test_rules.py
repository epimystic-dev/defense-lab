"""One case that sets off each rule, and one near miss for each rule.

The situations stand in ``support.TRIGGERS`` and ``support.NEAR_MISSES``. A
rule that is added without both of them fails here, and so does a rule that
fires together with another one or not at all.
"""

from __future__ import annotations

import re
import unittest

from tests.support import (
    Case, NEAR_MISSES, Setup, TRIGGERS, ZONE, key_line, note, run_cli,
    run_json,
)

from gonecheck import ALL_RULES


# Severity, and what a finding of the rule says about the answer.
MEANING = {
    "GONE-001": ("HIGH", "still live"),
    "GONE-002": ("HIGH", "still live"),
    "GONE-003": ("HIGH", "still live"),
    "GONE-004": ("HIGH", "still live"),
    "GONE-005": ("MEDIUM", "still live"),
    "GONE-006": ("MEDIUM", "switched off"),
    "GONE-007": ("MEDIUM", "still live"),
    "GONE-008": ("MEDIUM", "still live"),
    "GONE-009": ("MEDIUM", "cannot tell"),
    "GONE-010": ("MEDIUM", "cannot tell"),
    "GONE-011": ("MEDIUM", "cannot tell"),
    "GONE-012": ("INFO", None),
}

# The public controls that each rule has to name.
SOURCES = {
    "GONE-001": ("SP 800-81r3", "WSTG-CONF-10"),
    "GONE-002": ("SP 800-81r3", "WSTG-CONF-10", "CWE-672"),
    "GONE-003": ("SP 800-53", "CM-7(1)", "CIS Controls v8", "4.8"),
    "GONE-004": ("SP 800-53", "AC-2(3)", "NISTIR 7966", "6.2"),
    "GONE-005": ("CWE-672", "SP 800-53", "CM-8(1)"),
    "GONE-006": ("CWE-459",),
    "GONE-007": ("CWE-459",),
    "GONE-008": ("SP 800-53", "CM-8(4)", "CIS Controls v8", "1.1"),
    "GONE-009": ("SP 800-53A", "3.3"),
    "GONE-010": ("SP 800-53A", "3.3"),
    "GONE-011": ("SP 800-53A", "3.3"),
    "GONE-012": ("IA-4", "RFC 4592"),
}

IDS = ["GONE-%03d" % number for number in range(1, 13)]


class TableTests(unittest.TestCase):
    """The table of rules itself."""

    def test_twelve_rules_in_order(self):
        self.assertEqual([rule.id for rule in ALL_RULES], IDS)

    def test_every_rule_has_a_case_and_a_near_miss(self):
        ids = sorted(rule.id for rule in ALL_RULES)
        self.assertEqual(sorted(TRIGGERS), ids)
        self.assertEqual(sorted(NEAR_MISSES), ids)

    def test_severity_and_meaning(self):
        for rule in ALL_RULES:
            with self.subTest(rule=rule.id):
                says = None if rule.says is None else rule.says.value
                self.assertEqual(
                    (rule.severity.value, says), MEANING[rule.id])

    def test_every_rule_explains_itself(self):
        for rule in ALL_RULES:
            with self.subTest(rule=rule.id):
                for text in (rule.title, rule.hint, rule.citation):
                    self.assertTrue(text.strip())
                    self.assertTrue(text.isascii(), text)
                self.assertNotIn("\n", rule.title + rule.hint + rule.citation)

    def test_every_rule_names_its_public_source(self):
        for rule in ALL_RULES:
            for source in SOURCES[rule.id]:
                with self.subTest(rule=rule.id, source=source):
                    self.assertIn(source, rule.citation)

    def test_what_is_no_rule_is_not_in_the_table(self):
        self.assertNotIn("GONE-000", [rule.id for rule in ALL_RULES])


class RuleTests(Case):
    """The situations, one by one."""

    def test_without_an_addition_the_answer_is_gone(self):
        # Everything below rests on this: the two zone files alone are clean.
        self.assert_gone(self.judge())
        self.assert_gone(self.judge("--strict"))

    def test_each_case_sets_off_exactly_its_rule(self):
        for rule_id, setup in TRIGGERS.items():
            with self.subTest(rule=rule_id):
                outcome = self.play(setup)
                self.assertEqual(outcome.ids, [rule_id], outcome.findings)
                severity, says = MEANING[rule_id]
                self.assertEqual(outcome.findings[0]["severity"], severity)
                self.assertEqual(outcome.answer, says or "gone")
                self.assertEqual(outcome.code, 2 if severity == "HIGH" else 1)

    def test_each_rule_can_be_switched_off(self):
        for rule_id, setup in TRIGGERS.items():
            with self.subTest(rule=rule_id):
                outcome = self.play(setup, "--disable", rule_id)
                self.assert_gone(outcome)
                self.assertEqual(
                    outcome.summary["rules_switched_off"], [rule_id])

    def test_switching_off_another_rule_changes_nothing(self):
        for rule_id, setup in TRIGGERS.items():
            other = "GONE-001" if rule_id != "GONE-001" else "GONE-002"
            with self.subTest(rule=rule_id):
                outcome = self.play(setup, "--disable", other)
                self.assertEqual(outcome.ids, [rule_id])
                self.assertNotEqual(outcome.code, 0)

    def test_near_misses_stay_silent(self):
        for rule_id, setup in NEAR_MISSES.items():
            with self.subTest(rule=rule_id):
                self.assert_gone(self.play(setup))

    def test_findings_carry_hint_and_source_of_their_rule(self):
        rules = {rule.id: rule for rule in ALL_RULES}
        for rule_id, setup in TRIGGERS.items():
            with self.subTest(rule=rule_id):
                finding = self.play(setup).findings[0]
                self.assertEqual(finding["hint"], rules[rule_id].hint)
                self.assertEqual(finding["citation"], rules[rule_id].citation)
                self.assertTrue(finding["message"].strip())

    def test_all_rules_at_once(self):
        # old-fax is there because the wildcard rule needs a retired name
        # that has no record of its own.
        crontab = "".join(
            TRIGGERS[rule_id].files["crontab.txt"]
            for rule_id in ("GONE-003", "GONE-006", "GONE-007", "GONE-011"))
        everything = Setup(
            ("--strict", "--jobs", "crontab.txt",
             "--logins", "authorized_keys", "--config", "app.conf",
             "--note", "note.json"),
            {
                "crontab.txt": crontab,
                "authorized_keys": key_line("old-crm"),
                "app.conf": "host old-crm\n",
                "note.json": note(shutdown_work=["exporter"],
                                  kept=[{"name": "old-crm-archive"}]),
            },
            zone="".join(setup.zone for setup in TRIGGERS.values()),
            old="db7 IN A 192.0.2.7\nold-fax IN A 192.0.2.8\n",
            retired=("other-name", "db7.example.com", "old-fax.example.com"),
        )
        outcome = self.play(everything)
        self.assertEqual(sorted(set(outcome.ids)), IDS)
        self.assertEqual((outcome.answer, outcome.code), ("still live", 2))


class AllRulesOffTests(Case):
    """A run that checked nothing must not look healthy."""

    def test_never_healthy(self):
        off = [part for rule_id in IDS for part in ("--disable", rule_id)]
        self.write("host old-crm\n", "app.conf")
        for extra in ((), ("--strict",), ("--json",)):
            with self.subTest(extra=extra):
                code, out, _ = run_cli(
                    "--retired", "old-crm", "--config", "app.conf",
                    *off, *extra)
                self.assertNotEqual(code, 0)
                self.assertNotIn("(healthy)", out)
                self.assertIsNone(re.search(r'"verdict": *"healthy"', out))

    def test_a_rule_is_left_but_none_that_could_find_it(self):
        self.write("host old-crm\n", "app.conf")
        self.write("Name,Status\nold-crm,Retired\n", "assets.csv")
        name = ("--retired", "old-crm", "--config", "app.conf")
        for argv, off in (
            (name, IDS[:11]),                   # only the INFO rule is left
            (name, [i for i in IDS if i != "GONE-008"]),
            (name, ["GONE-005", "GONE-006"]),
            (name, ["GONE-005"]),
            (("--inventory", "assets.csv", "--config", "app.conf"),
             ["GONE-005"]),
        ):
            with self.subTest(off=off):
                self.assert_refused(*argv, *(
                    part for rule_id in off for part in ("--disable", rule_id)))


class InventoryRulesOffTests(Case):
    """--disable also works for what is found while an inventory is read."""

    def test_they_are_absent(self):
        for rows, rule_id in (
            ("fax,192.0.2.10,Retired\nwww,192.0.2.10,In use\n", "GONE-012"),
            ("fax,,Retired\nOld CRM server,,Retired\n", "GONE-010"),
            ("fax,,Retired\nbox,,Mothballed\n", "GONE-010"),
        ):
            with self.subTest(rows=rows):
                self.write("Name,IP,Status\n" + rows, "assets.csv")
                self.write("tidy\n", "app.conf")
                argv = ("--inventory", "assets.csv", "--config", "app.conf",
                        "--include-info")
                self.assertEqual(run_json(*argv).ids, [rule_id])
                self.assert_gone(run_json(*argv, "--disable", rule_id))


class WordingTests(Case):
    """The messages claim no more than the files show."""

    def test_a_word_inside_a_longer_label(self):
        outcome = self.judge(retired=("crm",), zone=(
            ZONE + "new-crm IN A 192.0.2.30\nshop IN CNAME new-crm\n"
            "crm.sub IN A 192.0.2.31\n"))
        self.assertEqual(outcome.messages("GONE-001"), (
            "a DNS record whose name contains crm is still published: "
            "new-crm.example.com A 192.0.2.30\n"
            "its DNS record is still published: "
            "crm.sub.example.com A 192.0.2.31"))
        self.assertEqual(outcome.messages("GONE-002"), (
            "the CNAME record of shop.example.com still leads to a name that "
            "contains crm: shop.example.com -> new-crm.example.com"))

    def test_one_mistake_one_message(self):
        code, out, _ = run_cli("--retired", "old-crm", "--dns", "missing.txt")
        self.assertEqual(code, 2)
        self.assertEqual(re.findall(r"(?m)^\w+ (GONE-[0-9]+)", out),
                         ["GONE-000"])

    def test_an_asterisk_that_the_shell_left_alone(self):
        err = self.assert_unusable("none/*.txt", "--retired", "old-crm",
                                   "--dns", "none/*.txt")
        self.assertIn("the shell did not expand", err)

    def test_hints_say_where_their_words_belong(self):
        hints = {rule.id: rule.hint for rule in ALL_RULES}
        for rule_id in ("GONE-006", "GONE-011"):
            self.assertIn("in the --note file", hints[rule_id])
        self.assertIn("--today", hints["GONE-008"])


if __name__ == "__main__":
    unittest.main()
