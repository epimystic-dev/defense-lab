"""GONE-011: the short form of a retired DNS name that nobody listed."""

from __future__ import annotations

import unittest

from tests.support import Case, ZONE, key_line, run_json


class ShortNames(Case):
    def places(self, name: str, *lines: str, more: str = ""):
        """Line numbers of a configuration file that hold the short name."""
        self.write(ZONE, "zone.txt")
        self.write("# %s %s\n" % (name, more), "old.conf")
        self.write("".join(line + "\n" for line in lines), "app.conf")
        outcome = run_json(
            "--retired", ",".join(part for part in (name, more) if part),
            "--dns", "zone.txt", "--config", "app.conf",
            "--before", "config=old.conf")
        self.assertIn(outcome.ids, ([], ["GONE-011"]))
        return outcome

    def assert_asked(self, name: str, *lines: str) -> None:
        for line in lines:
            with self.subTest(name=name, line=line):
                outcome = self.places(name, line)
                self.assertEqual(outcome.ids, ["GONE-011"])
                self.assertEqual((outcome.answer, outcome.code),
                                 ("cannot tell", 1))

    def assert_silent(self, name: str, *lines: str) -> None:
        for line in lines:
            with self.subTest(name=name, line=line):
                self.assert_gone(self.places(name, line))

    def test_a_label_with_a_digit_or_a_dash(self):
        self.assert_asked(
            "db7.example.com", "host db7", "db7-backup.timer", "cd /srv/db7",
            "DB7_URL=x", "root@db7", "db7:5432")
        self.assert_asked(
            "old-crm.example.com", "host old-crm", "old-crm-backup",
            "/srv/old-crm/data", "OLD_CRM=1")

    def test_a_plain_word_only_where_it_stands_alone(self):
        self.assert_asked("mail.example.com", "relay mail", "MAIL",
                          "send to mail now")
        self.assert_silent("mail.example.com", "relay mail-out", "/var/mail",
                           "/var/mail/x", "mailbox", "sendmail", "e_mail")

    def test_other_full_names_never_count(self):
        self.assert_silent(
            "db7.example.com", "host db7.example.org", "host db70",
            "host xdb7", "host a.db7.example.net", "https://db7.other.test/")

    def test_comments_do_not_count(self):
        self.assert_silent("db7.example.com", "# host db7")

    def test_a_line_that_holds_the_full_name_as_well(self):
        self.write(ZONE, "zone.txt")
        self.write("192.0.2.7 db7.example.com db7\n", "app.conf")
        outcome = run_json("--retired", "db7.example.com",
                           "--dns", "zone.txt", "--config", "app.conf")
        self.assert_only(outcome, "GONE-005")

    def test_a_listed_short_name_is_searched_for_instead(self):
        self.write(ZONE, "zone.txt")
        self.write("host db7\n# db7.example.com\n", "app.conf")
        outcome = run_json("--retired", "db7.example.com,db7",
                           "--dns", "zone.txt", "--config", "app.conf")
        self.assert_only(outcome, "GONE-005")

    def test_zone_files_do_not_count(self):
        self.write(ZONE + "db7.other IN A 192.0.2.7\n", "zone.txt")
        self.write("# db7.example.com\n", "app.conf")
        self.assert_gone(run_json(
            "--retired", "db7.example.com", "--dns", "zone.txt",
            "--config", "app.conf"))

    def test_one_finding_with_places_and_count(self):
        outcome = self.places("db7.example.com", "a db7", "b", "c db7")
        self.assertEqual(
            outcome.messages("GONE-011"),
            "the short name db7 appears in 2 places (app.conf:1, app.conf:3) "
            "and is not listed as one of its names")
        outcome = self.places("db7.example.com", *["db7"] * 5)
        self.assertEqual(outcome.ids, ["GONE-011"])
        message = outcome.messages("GONE-011")
        self.assertIn("appears in 5 places", message)
        self.assertIn("app.conf:3", message)
        self.assertNotIn("app.conf:4", message)

    def test_entries_that_are_switched_off_count(self):
        self.write(ZONE, "zone.txt")
        self.write("# db7.example.com\n", "old.conf")
        for kind, content in (
            ("--jobs", "#5 4 * * * ping db7\n"),
            ("--logins", "#" + key_line("backup@db7")),
            ("--list", "Name,Status\ndb7,Disabled\n"),
        ):
            with self.subTest(kind=kind):
                self.write(content, "file.txt")
                self.assert_only(run_json(
                    "--retired", "db7.example.com", "--dns", "zone.txt",
                    kind, "file.txt", "--before", "config=old.conf"),
                    "GONE-011")


if __name__ == "__main__":
    unittest.main()
