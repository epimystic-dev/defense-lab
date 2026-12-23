"""Configuration files: every line is live unless it is a comment."""

from __future__ import annotations

import unittest

from tests.support import Case


class ConfigTests(Case):
    def judge_line(self, line: str):
        self.write("first line\n" + line + "\n", "app.conf")
        return self.judge("--config", "app.conf")

    def test_live_lines(self):
        for line in (
            "host old-crm",
            "    server 192.0.2.20:8080;   # old-crm",
            "server_name old-crm.example.com www.example.com;",
            "192.0.2.20 crm-db",
            "#include old-crm.conf",
            "#include \"old-crm.conf\"",
            "#includedir /etc/sudoers.d/old-crm",
            "//old-crm/share /mnt/crm cifs ro 0 0",
            "url \"http://x/ #old-crm\"",
            "url 'http://x/ #old-crm'",
            "url http://x/#old-crm",
            "OLD_CRM_URL=http://x/",
            "a ; old-crm",
            "<Host old-crm>",
        ):
            with self.subTest(line=line):
                outcome = self.judge_line(line)
                self.assert_only(outcome, "GONE-005")
                self.assertEqual(outcome.lines("GONE-005", "app.conf"), [2])
                self.assertEqual(outcome.answer, "still live")
                self.assertEqual(outcome.code, 1)

    def test_comments_are_history(self):
        for line in (
            "# host old-crm",
            "#old-crm",
            "; host old-crm",
            ";old-crm",
            "    # old-crm",
            "# proxy_pass http://old-crm.example.com;",
            "server 192.0.2.30; # was old-crm",
            "server 192.0.2.30;\t# 192.0.2.20 before",
            "url \"http://x/\" # old-crm",
        ):
            with self.subTest(line=line):
                outcome = self.judge_line(line)
                self.assert_gone(outcome)
                # It is not a finding, but it is not kept quiet either.
                self.assertTrue(outcome.summary["mentioned_in_comments"])

    def test_nothing_is_counted_if_no_comment_names_it(self):
        outcome = self.judge_line("# old-crm2")
        self.assert_gone(outcome)
        self.assertEqual(outcome.summary["mentioned_in_comments"], [])

    def test_comment_styles_that_are_not_known_count_as_live(self):
        # Documented false alarms.
        for line in ("/* old-crm */", "<!-- old-crm -->", "// old-crm",
                     "-- old-crm", "rem old-crm"):
            with self.subTest(line=line):
                self.assert_only(self.judge_line(line), "GONE-005")

    def test_a_comment_proves_that_the_name_was_in_use(self):
        self.write("# old-fax and 192.0.2.8 moved away\n", "app.conf")
        self.assert_gone(self.judge(
            "--config", "app.conf", retired=("old-fax,192.0.2.8",)))
        self.write("# something else\n", "app.conf")
        self.assert_only(self.judge(
            "--config", "app.conf", retired=("old-fax,192.0.2.8",)),
            "GONE-009")

    def test_a_file_that_holds_only_comments_is_read(self):
        self.write("# nothing\n\n; here\n", "app.conf")
        outcome = self.judge("--config", "app.conf")
        self.assert_gone(outcome)
        self.assertEqual(outcome.summary["looked_at"]["config"], 1)

    def test_any_text_is_understood(self):
        self.write("(((\n\"open\n\\\n%%% $$$ }}}\n\t\n[x\n", "app.conf")
        self.assert_gone(self.judge("--config", "app.conf"))


if __name__ == "__main__":
    unittest.main()
