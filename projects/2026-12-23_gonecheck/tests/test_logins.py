"""SSH keys, account files and account tables."""

from __future__ import annotations

import unittest

from tests.support import Case, NAMES, key_line, run_cli


TODAY = ("--today", "2026-12-23")


class KeyTests(Case):
    def judge_keys(self, *lines: str, today=()):
        self.write("".join(lines), "authorized_keys")
        return self.judge("--logins", "authorized_keys", *today)

    def test_a_key_is_live(self):
        outcome = self.judge_keys(key_line("deploy@build1"),
                                  key_line("backup@old-crm", number=2))
        self.assert_only(outcome, "GONE-004")
        self.assertEqual(outcome.lines("GONE-004"), [2])
        self.assertEqual(outcome.messages("GONE-004"),
                         "an SSH key that is still listed names old-crm")
        self.assertEqual((outcome.answer, outcome.code), ("still live", 2))

    def test_other_key_types(self):
        for kind in ("ssh-rsa", "ecdsa-sha2-nistp256", "ssh-dss",
                     "sk-ssh-ed25519@openssh.com"):
            with self.subTest(kind=kind):
                self.assert_only(
                    self.judge_keys(key_line("backup@old-crm", kind=kind)),
                    "GONE-004")

    def test_options_are_searched(self):
        for options in (
            "from=\"192.0.2.20\"",
            "from=\"192.0.2.20\",no-pty",
            "no-pty,from=\"10.0.0.1,old-crm.example.com\"",
            "command=\"rsync --server old-crm\",no-pty",
            "command=\"echo \\\"a, b\\\" old-crm\",no-pty",
            "environment=\"SOURCE=old-crm\"",
        ):
            with self.subTest(options=options):
                outcome = self.judge_keys(key_line("deploy@build1", options))
                self.assert_only(outcome, "GONE-004")

    def test_keys_without_the_name(self):
        self.assert_gone(self.judge_keys(
            key_line("deploy@build1"), key_line(""), "\n",
            key_line("a comment with blanks", "no-pty"),
            key_line("backup@old-crm2")))

    def test_a_key_behind_a_number_sign_is_switched_off(self):
        for mark in ("#", "# "):
            with self.subTest(mark=mark):
                outcome = self.judge_keys(
                    key_line("deploy@build1"),
                    mark + key_line("backup@old-crm", number=2))
                self.assert_only(outcome, "GONE-006")
                self.assertEqual(outcome.lines("GONE-006"), [2])
                self.assertEqual(outcome.answer, "switched off")

    def test_other_comments_are_history(self):
        self.assert_gone(self.judge_keys(
            "# the key of backup@old-crm was removed\n", "#\n",
            key_line("deploy@build1")))

    def test_a_file_that_holds_only_comments_is_read(self):
        outcome = self.judge_keys("# no key is left\n")
        self.assert_gone(outcome)
        self.assertEqual(outcome.summary["looked_at"]["logins"], 1)

    def test_a_damaged_line_is_a_gap(self):
        for line in ("ssh-ed25519 backup@{}\n",
                     "ssh-ed25519 notakey backup@{}\n",
                     "from=\"open " + key_line("x@{}"),
                     "{}\n"):
            with self.subTest(line=line):
                outcome = self.judge_keys(
                    key_line("deploy@build1"), line.format("build2"))
                self.assert_only(outcome, "GONE-010")
                outcome = self.judge_keys(
                    key_line("deploy@build1"), line.format("old-crm"))
                self.assert_only(outcome, "GONE-004", "GONE-010")
                self.assertEqual(
                    outcome.messages("GONE-004"),
                    "a line that was not understood names old-crm")


class ExpiryTests(Case):
    """``expiry-time`` is compared with ``--today`` and nothing else."""

    def judge_key(self, value: str, *argv: str):
        self.write(key_line("backup@old-crm", "expiry-time=\"%s\"" % value),
                   "authorized_keys")
        return self.judge("--logins", "authorized_keys", *argv)

    def test_a_key_that_has_expired_is_history(self):
        for value in ("20261222", "202612222359", "20261222235959",
                      "20261222235959Z", "20010101"):
            with self.subTest(value=value):
                self.assert_gone(self.judge_key(value, *TODAY))

    def test_a_key_that_works_until_a_later_day(self):
        for value in ("20261231", "202612310800"):
            with self.subTest(value=value):
                outcome = self.judge_key(value, *TODAY)
                self.assert_only(outcome, "GONE-004")
                message = outcome.messages("GONE-004")
                self.assertIn("until 2026-12-31", message)
                self.assertIn("old-crm", message)

    def test_the_last_day_still_counts(self):
        self.assert_only(self.judge_key("20261223", *TODAY), "GONE-004")

    def test_without_today_no_date_makes_it_pass(self):
        for value in ("20261222", "20010101"):
            with self.subTest(value=value):
                self.assert_only(self.judge_key(value), "GONE-004")

    def test_a_date_that_is_none_does_not_make_it_pass(self):
        for value in ("", "soon", "2026", "2026-12-01", "20261301",
                      "20260230", "\u0662\u0660\u0660\u0661\u0660\u0661\u0660"
                                  "\u0661"):
            with self.subTest(value=ascii(value)):
                outcome = self.judge_key(value, *TODAY)
                self.assertIn("GONE-004", outcome.ids)
                self.assertEqual(outcome.code, 2)


class AccountFileTests(Case):
    """Files in the form of ``passwd``."""

    def judge_accounts(self, *lines: str):
        self.write("root:x:0:0:root:/root:/bin/bash\n"
                   + "".join(line + "\n" for line in lines), "passwd")
        return self.judge("--logins", "passwd")

    def test_an_account_with_a_login_shell_is_live(self):
        for line in (
            "old-crm:x:998:998::/srv:/bin/bash",
            "svc:x:998:998:for old-crm:/srv:/bin/sh",
            "svc:x:998:998::/srv/old-crm:/bin/sh",
            "svc:x:998:998::/srv:/opt/old-crm/shell",
            "old-crm:x:998:998::/srv:",
            "old-crm:x:998:998::/srv:/usr/sbin/nologin2",
        ):
            with self.subTest(line=line):
                outcome = self.judge_accounts(line)
                self.assert_only(outcome, "GONE-004")
                self.assertEqual(outcome.lines("GONE-004"), [2])
                self.assertEqual(outcome.messages("GONE-004"),
                                 "an account with a login shell names old-crm")

    def test_an_account_without_a_login_shell_is_switched_off(self):
        for shell in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false",
                      "/usr/bin/false"):
            with self.subTest(shell=shell):
                outcome = self.judge_accounts(
                    "svc-crm:x:998:998::/srv/old-crm:" + shell)
                self.assert_only(outcome, "GONE-006")
                self.assertEqual(
                    outcome.messages("GONE-006"),
                    "an account without a login shell names old-crm")
                self.assertEqual(outcome.answer, "switched off")

    def test_other_accounts(self):
        self.assert_gone(self.judge_accounts(
            "svc:x:998:998::/srv/old-crm2:/bin/sh", "",
            "daemon:*:1:1:daemon:/usr/sbin:/usr/sbin/nologin"))

    def test_a_damaged_line_is_a_gap(self):
        for line in ("svc:x:998:998::/srv/{}", "svc:x:a:998::/srv/{}:/bin/sh",
                     "svc:x:998:998::/srv/{}:/bin/sh:more", "{}"):
            with self.subTest(line=line):
                self.assert_only(
                    self.judge_accounts(line.format("other")), "GONE-010")
                outcome = self.judge_accounts(line.format("old-crm"))
                self.assert_only(outcome, "GONE-004", "GONE-010")


class AccountTableTests(Case):
    """Account lists as CSV or JSON."""

    def judge_table(self, text: str, name: str = "accounts.csv"):
        self.write(text, name)
        return self.judge("--logins", name)

    def test_csv(self):
        for value, rule_id in (("TRUE", "GONE-004"), ("FALSE", "GONE-006"),
                               ("maybe", "GONE-004"), ("", "GONE-004")):
            with self.subTest(value=value):
                self.assert_only(self.judge_table(
                    "username,enabled\nroot,TRUE\nsvc-old-crm,%s\n" % value),
                    rule_id)

    def test_json(self):
        for value, rule_id in (("true", "GONE-004"), ("false", "GONE-006"),
                               ("0", "GONE-004"), ("null", "GONE-004")):
            with self.subTest(value=value):
                outcome = self.judge_table(
                    '[{"username": "root", "enabled": true},'
                    ' {"username": "svc-old-crm", "enabled": %s}]' % value,
                    "accounts.json")
                self.assert_only(outcome, rule_id)
                # In JSON the line is the position of the item.
                self.assertEqual(outcome.lines(rule_id), [2])


class SecretTests(Case):
    """Nothing that was read from a login file is printed."""

    SECRET = "NOT-A-REAL-SECRET"

    def test_no_key_and_no_hash_in_any_output(self):
        files = {
            "keys1": key_line("backup@old-crm"),
            "keys2": key_line("x") + "ssh-ed25519 %s old-crm\n" % self.SECRET,
            "keys3": key_line(
                "old-crm", "environment=\"PW=%s\"" % self.SECRET),
            "keys4": key_line("x") + "#" + key_line("old-crm", number=2),
            "keys5": key_line("x") + "# %s old-crm\n" % self.SECRET,
            "passwd1": "old-crm:%s:1:1::/:/bin/sh\n" % self.SECRET,
            "passwd2": "a:x:1:1::/:/bin/sh\nold-crm:%s:1:1::/\n" % self.SECRET,
            "passwd3": "old-crm:%s:1:1::/:/bin/false\n" % self.SECRET,
            "table1": "username,password\nold-crm,%s\n" % self.SECRET,
            "table2": "username,password\nold-crm,%s,x\n" % self.SECRET,
        }
        for name, content in files.items():
            self.write(content, name)
        for name in files:
            for extra in ((), ("--json",)):
                with self.subTest(name=name, extra=extra):
                    _, out, err = run_cli(
                        "--retired", NAMES, "--logins", name, "--strict",
                        *extra)
                    self.assertIn("GONE-", out)
                    for secret in (self.SECRET, "AAAA", "ExampleExample"):
                        self.assertNotIn(secret, out + err)


if __name__ == "__main__":
    unittest.main()
