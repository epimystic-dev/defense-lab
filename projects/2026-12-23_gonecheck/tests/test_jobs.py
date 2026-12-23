"""Crontabs and saved lists of unit files."""

from __future__ import annotations

import unittest

from tests.support import Case


class CrontabTests(Case):
    def judge_lines(self, *lines: str, **options):
        self.write("".join(line + "\n" for line in lines), "crontab.txt")
        return self.judge("--jobs", "crontab.txt", **options)

    SCHEDULES = (
        "5 4 * * *",
        "05 04 * * *",
        "*/5 * * * *",
        "0-30/5 1,13 * * mon-fri",
        "0 0 1 jan *",
        "0 0 1 JAN,Jul *",
        "0 4 1-7 * SUN",
        "~ 3 * * *",
        "0~30 3 * * *",
        "-5 4 * * *",
        "5\t4\t*\t*\t*",
        "  5 4 * * *",
        "@daily",
        "@reboot",
    )

    def test_a_job_is_live(self):
        for schedule in self.SCHEDULES:
            with self.subTest(schedule=schedule):
                outcome = self.judge_lines(schedule + " /bin/x --host old-crm")
                self.assert_only(outcome, "GONE-003")
                self.assertEqual(outcome.lines("GONE-003"), [1])
                self.assertEqual(
                    outcome.messages("GONE-003"),
                    "a scheduled job that is switched on names old-crm")
                self.assertEqual((outcome.answer, outcome.code),
                                 ("still live", 2))

    def test_a_job_behind_a_number_sign_is_switched_off(self):
        for schedule in self.SCHEDULES:
            for mark in ("#", "# "):
                line = mark + schedule.strip() + " /bin/x --host old-crm"
                with self.subTest(line=line):
                    outcome = self.judge_lines(line)
                    self.assert_only(outcome, "GONE-006")
                    self.assertEqual(
                        outcome.messages("GONE-006"),
                        "a scheduled job that is commented out names old-crm")
                    self.assertEqual((outcome.answer, outcome.code),
                                     ("switched off", 1))

    def test_a_job_with_a_user_name(self):
        self.assert_only(
            self.judge_lines("5 4 * * * root /usr/local/bin/x old-crm"),
            "GONE-003")
        self.assert_only(
            self.judge_lines("5 4 * * * old-crm /usr/local/bin/x"),
            "GONE-003")

    def test_a_number_sign_inside_a_command_is_no_comment(self):
        self.assert_only(self.judge_lines("5 4 * * * /bin/x # old-crm"),
                         "GONE-003")

    def test_a_setting_is_live(self):
        outcome = self.judge_lines("MAILTO=ops@old-crm.example.com")
        self.assert_only(outcome, "GONE-003")
        self.assertEqual(
            outcome.messages("GONE-003"),
            "a crontab setting that is in use names old-crm.example.com")
        self.assert_gone(self.judge_lines("MAILTO=ops", "PATH=/bin:/usr/bin",
                                          "SHELL=/bin/sh", "MAILTO=\"\""))

    def test_other_comments_are_history(self):
        for line in (
            "# m h dom mon dow command",
            "# old-crm: the export was moved",
            "# 5 of the 4 old-crm jobs were moved",
            "# 5 4 * * old-crm",
            "# MAILTO=ops@old-crm",
            "#",
            "####",
        ):
            with self.subTest(line=line):
                self.assert_gone(self.judge_lines(line))

    BROKEN = (
        "5 4 * * {}",               # four time fields
        "100 4 * * * {}",           # three digits
        "5 4 * foo * {}",           # not a month
        "5 jan * * * {}",           # a month in the wrong field
        "5 4 * * 1, {}",            # an open list
        "5 4 * * 1- {}",            # an open range
        "5 4 * * */ {}",            # an open step
        "5 4 * * *; {}",
        "\u0665 4 * * * {}",        # an Arabic-Indic five
        "run {} every day",
    )

    def test_a_broken_line_is_a_gap(self):
        for line in self.BROKEN + ("5 4 * * *", "@daily"):
            line = line.format("/bin/x")
            with self.subTest(line=ascii(line)):
                outcome = self.judge_lines("5 4 * * * /bin/ok", line)
                self.assert_only(outcome, "GONE-010")
                self.assertEqual(outcome.lines("GONE-010"), [2])
                self.assertEqual((outcome.answer, outcome.code),
                                 ("cannot tell", 1))

    def test_a_retired_name_in_a_broken_line_is_found(self):
        for line in self.BROKEN:
            line = line.format("old-crm")
            with self.subTest(line=ascii(line)):
                outcome = self.judge_lines("5 4 * * * /bin/ok", line)
                self.assert_only(outcome, "GONE-003", "GONE-010")
                self.assertEqual(
                    outcome.messages("GONE-003"),
                    "a line that was not understood names old-crm")
                self.assertEqual(outcome.lines("GONE-003"), [2])

    def test_a_crontab_with_comments_only_is_read(self):
        outcome = self.judge_lines("# m h dom mon dow command", "", "# end")
        self.assert_gone(outcome)
        self.assertEqual(outcome.summary["looked_at"]["jobs"], 1)


class UnitListTests(Case):
    """Saved output of ``systemctl list-unit-files``."""

    HEADER = "UNIT FILE                 STATE    PRESET\n"

    def judge_units(self, *rows: str, header: str = HEADER):
        footer = "\n%d unit files listed.\n" % len(rows) if header else ""
        self.write(header + "".join(row + "\n" for row in rows) + footer,
                   "units.txt")
        return self.judge("--jobs", "units.txt")

    def test_every_state(self):
        for states, rule_id, phrase in (
            (("enabled", "enabled-runtime", "generated", "transient"),
             "GONE-003", "a system unit that is switched on ({})"),
            (("static", "indirect", "alias", "linked", "linked-runtime"),
             "GONE-003", "a system unit that another unit can start ({})"),
            (("disabled", "masked", "masked-runtime"),
             "GONE-006", "a system unit that is switched off ({})"),
            (("bad", "Enabled", "Disabled", "enable", "retired"),
             "GONE-003", "a system unit in a state this tool does not know"
                         " ({})"),
        ):
            for state in states:
                with self.subTest(state=state):
                    outcome = self.judge_units(
                        "backup.timer          enabled  enabled",
                        "old-crm-backup.timer  %s  enabled" % state)
                    self.assert_only(outcome, rule_id)
                    self.assertEqual(outcome.lines(rule_id), [3])
                    self.assertEqual(
                        outcome.messages(rule_id),
                        phrase.format(state) + " names old-crm")

    def test_two_columns_and_no_preset(self):
        self.write("UNIT FILE STATE\nold-crm.service enabled\n"
                   "1 unit files listed.\n", "units.txt")
        self.assert_only(self.judge("--jobs", "units.txt"), "GONE-003")
        self.assert_only(
            self.judge_units("old-crm.service  static  -"), "GONE-003")

    def test_a_list_without_its_header(self):
        self.assert_only(
            self.judge_units("old-crm.service enabled enabled",
                             "tidy.service static -", header=""), "GONE-003")

    def test_what_the_command_prints_is_read_without_a_gap(self):
        self.assert_gone(self.judge_units(
            "proc-sys.automount  static    -",
            "home.mount          generated -",
            "cups.path           disabled  enabled",
            "session-1.scope     transient -",
            "ssh.service         enabled   enabled",
            "getty@.service      enabled   enabled",
            "user.slice          static    -",
            "ssh.socket          disabled  enabled",
            "data.swap           generated -",
            "basic.target        static    -",
            "tidy.timer          enabled   enabled"))

    def test_encoded_characters_in_names_are_decoded(self):
        self.assert_only(
            self.judge_units("srv-old\\x2dcrm.mount  enabled  enabled"),
            "GONE-003")

    def test_a_name_that_was_cut_off_is_a_gap(self):
        outcome = self.judge_units(
            "tidy.timer                enabled  enabled",
            "a-very-long-name-that-\u2026  enabled  enabled")
        self.assert_only(outcome, "GONE-010")
        self.assertEqual(outcome.lines("GONE-010"), [3])
        self.assertEqual(outcome.answer, "cannot tell")

    def test_a_row_that_is_not_understood_is_a_gap(self):
        for row in ("tidy.timer", "tidy enabled enabled",
                    "tidy.timer enabled enabled enabled"):
            with self.subTest(row=row):
                self.assert_only(
                    self.judge_units("ok.timer enabled enabled", row),
                    "GONE-010")

    def test_a_list_without_a_unit_is_refused(self):
        self.write(self.HEADER, "units.txt")
        self.assert_unusable(
            "units.txt", "--retired", "old-crm", "--jobs", "units.txt")

    def test_the_list_of_timers_is_refused(self):
        self.write(
            "NEXT                        LEFT    LAST                        "
            "PASSED  UNIT                 ACTIVATES\n"
            "Thu 2026-12-24 02:30:00 UTC 5h left Wed 2026-12-23 02:30:00 UTC "
            "18h ago old-crm-backup.timer old-crm-backup.service\n"
            "\n1 timers listed.\n", "timers.txt")
        err = self.assert_unusable(
            "timers.txt", "--retired", "old-crm", "--jobs", "timers.txt")
        self.assertIn("list-unit-files", err)


if __name__ == "__main__":
    unittest.main()
