"""The saved output of "sshd -T" is judged like a configuration."""

from __future__ import annotations

import os
import unittest

from sshdcheck.scanner import scan_file, scan_text
from sshdcheck.types import Options

from tests.support import rule_ids, run_cli


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(PKG_DIR, "examples", "effective_sshd_T.txt")
SHOW_INFO = Options(include_info=True)


def _text():
    with open(EXAMPLE, encoding="ascii") as f:
        return f.read()


class EffectiveOutputTests(unittest.TestCase):
    def test_every_setting_is_there_and_weak_values_fire(self):
        r = scan_file(EXAMPLE, SHOW_INFO)
        # Without an access list the output has no line about it.
        self.assertEqual(
            [f.rule_id for f in r.findings if not f.line], ["SSH-024"])
        self.assertEqual(sorted(set(rule_ids(r.findings))), [
            "SSH-001", "SSH-005", "SSH-006", "SSH-007", "SSH-008", "SSH-012",
            "SSH-017", "SSH-019", "SSH-022", "SSH-024"])

    def test_every_rule_reads_the_names_of_the_output(self):
        text = _text()
        for name, value in (
                ("passwordauthentication", "yes"), ("usepam", "no"),
                ("permitemptypasswords", "yes"), ("loglevel", "QUIET"),
                ("hostbasedauthentication", "yes"), ("strictmodes", "no"),
                ("ignorerhosts", "no"), ("ciphers", "3des-cbc"),
                ("kexalgorithms", "diffie-hellman-group1-sha1"),
                ("gatewayports", "yes"), ("permittunnel", "yes"),
                ("maxsessions", "50"), ("permituserenvironment", "yes"),
                ("hostkeyalgorithms", "ssh-rsa"), ("maxauthtries", "9")):
            self.assertIn("\n" + name + " ", text)
            text = "\n".join(
                name + " " + value if line.startswith(name + " ") else line
                for line in text.split("\n"))
        # No Protocol line and no repetition in this output, and SSH-017
        # needs PasswordAuthentication no.
        self.assertEqual(
            {"SSH-%03d" % i for i in range(1, 27)}
            - set(rule_ids(scan_text(text, "x", SHOW_INFO).findings)),
            {"SSH-004", "SSH-016", "SSH-017"})

    def test_the_spelling_of_newer_versions(self):
        # Since OpenSSH 10.4 the names are in upper and lower case.
        names = {"permitrootlogin": "PermitRootLogin", "setenv": "SetEnv",
                 "kexalgorithms": "KexAlgorithms", "port": "Port"}
        lines = []
        for line in _text().split("\n"):
            name, blank, value = line.partition(" ")
            lines.append(names.get(name, name) + blank + value)
        self.assertEqual(
            rule_ids(scan_text("\n".join(lines), "x", SHOW_INFO).findings),
            rule_ids(scan_text(_text(), "x", SHOW_INFO).findings))

    def test_the_report_says_that_match_blocks_are_missing(self):
        _rc, out, _err = run_cli([EXAMPLE])
        self.assertIn("output of sshd -T, which leaves out Match blocks", out)
        r = scan_file(EXAMPLE, SHOW_INFO)
        self.assertEqual(r.effective_output, [EXAMPLE])
        self.assertEqual(r.to_dict()["effective_output"], [EXAMPLE])
        r = scan_text("# x\n" + _text(), "x", SHOW_INFO)
        self.assertEqual(r.effective_output, [])

    def test_repeated_names_count_in_the_output_but_not_in_a_file(self):
        self.assertEqual(_text().count("\nsetenv "), 2)
        self.assertNotIn(
            "SSH-016", rule_ids(scan_text(_text(), "x", SHOW_INFO).findings))
        for text in ("# my file\n" + _text(),
                     _text().replace("chrootdirectory none\n", ""),
                     _text() + "match user x\n"):
            self.assertIn(
                "SSH-016", rule_ids(scan_text(text, "x", SHOW_INFO).findings))


if __name__ == "__main__":
    unittest.main()
