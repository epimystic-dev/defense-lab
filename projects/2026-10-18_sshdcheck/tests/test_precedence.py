"""Which line sshd applies when a keyword is repeated (SSH-016), and what
the file looks like before the rules see it (byte-order marks, UTF-16).
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from sshdcheck.scanner import scan_file, scan_text
from sshdcheck.types import Options, Severity, Verdict

from tests.support import scan_string


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEALTHY_EXAMPLE = os.path.join(PKG_DIR, "examples", "healthy_sshd_config")

SHOW_INFO = Options(include_info=True)


def _read_healthy() -> str:
    with open(HEALTHY_EXAMPLE, "r", encoding="utf-8") as f:
        return f.read()


def _brief(findings, *rule_ids):
    return [
        (f.rule_id, f.severity, f.line) for f in findings
        if f.rule_id in rule_ids
    ]


class FirstValueWinsTests(unittest.TestCase):
    def test_weak_then_good_is_judged_weak(self):
        f = scan_string(
            "PasswordAuthentication yes\nPasswordAuthentication no\n")
        self.assertEqual(_brief(f, "SSH-002", "SSH-016"), [
            ("SSH-002", Severity.HIGH, 1),
            ("SSH-016", Severity.MEDIUM, 2),
        ])

    def test_good_then_weak_is_only_a_repetition(self):
        f = scan_string(
            "PasswordAuthentication no\nPasswordAuthentication yes\n")
        self.assertEqual(_brief(f, "SSH-002", "SSH-016"), [
            ("SSH-016", Severity.MEDIUM, 2),
        ])

    def test_weak_line_above_the_healthy_example_is_unhealthy(self):
        r = scan_text(
            "PasswordAuthentication yes\n" + _read_healthy(), "x", Options())
        self.assertEqual(r.verdict, Verdict.UNHEALTHY)

    def test_every_single_value_rule_judges_the_first_line(self):
        cases = (
            ("SSH-001", "PermitRootLogin", "yes", "no"),
            ("SSH-002", "PasswordAuthentication", "yes", "no"),
            ("SSH-003", "PermitEmptyPasswords", "yes", "no"),
            ("SSH-004", "Protocol", "1", "2"),
            ("SSH-005", "X11Forwarding", "yes", "no"),
            ("SSH-006", "MaxAuthTries", "10", "4"),
            ("SSH-007", "LoginGraceTime", "300", "60"),
            ("SSH-008", "ClientAliveInterval", "0", "300"),
            ("SSH-008", "ClientAliveCountMax", "10", "3"),
            ("SSH-009", "HostbasedAuthentication", "yes", "no"),
            ("SSH-010", "IgnoreRhosts", "no", "yes"),
            ("SSH-011", "Ciphers", "3des-cbc", "aes256-ctr"),
            ("SSH-012", "MACs", "hmac-md5", "hmac-sha2-512"),
            ("SSH-013", "KexAlgorithms", "diffie-hellman-group1-sha1",
             "curve25519-sha256"),
            ("SSH-014", "LogLevel", "QUIET", "INFO"),
            ("SSH-015", "UsePAM", "no", "yes"),
        )
        for rule_id, keyword, weak, good in cases:
            first, second = keyword + " " + weak, keyword + " " + good
            with self.subTest(keyword=keyword):
                f = scan_string(first + "\n" + second + "\n", SHOW_INFO)
                self.assertIn((rule_id, 1), [
                    (x.rule_id, x.line) for x in f])
                f = scan_string(second + "\n" + first + "\n", SHOW_INFO)
                self.assertNotIn((rule_id, keyword), [
                    (x.rule_id, x.directive) for x in f])


class Ssh016Tests(unittest.TestCase):
    def _repeats(self, text, options=SHOW_INFO):
        return [f for f in scan_string(text, options)
                if f.rule_id == "SSH-016"]

    def test_message_names_the_line_and_value_that_count(self):
        f = self._repeats("# note\nMaxAuthTries 3\n\nMaxAuthTries 4\n")
        self.assertEqual(len(f), 1)
        self.assertEqual(
            f[0].message,
            "sshd applies line 2 (3); this line has no effect")
        self.assertEqual((f[0].line, f[0].directive), (4, "MaxAuthTries"))

    def test_one_finding_per_ignored_line(self):
        f = self._repeats("Banner /a\nBanner /b\nBanner /a\n")
        self.assertEqual(
            [(x.line, x.severity) for x in f],
            [(2, Severity.MEDIUM), (3, Severity.INFO)])

    def test_same_value_is_info_and_hidden_by_default(self):
        text = "UsePAM yes\nUsePAM yes\n"
        self.assertEqual(
            [x.severity for x in self._repeats(text)], [Severity.INFO])
        self.assertEqual(self._repeats(text, Options()), [])

    def test_each_penalty_is_a_setting_of_its_own(self):
        self.assertEqual(self._repeats(
            "PerSourcePenalties crash:90s\nPerSourcePenalties noauth:1s\n"),
            [])

    def test_list_keywords_never_fire(self):
        for keyword in (
            "Port", "ListenAddress", "HostKey", "HostCertificate",
            "AcceptEnv", "AllowUsers", "DenyUsers", "AllowGroups",
            "DenyGroups", "Include",
        ):
            with self.subTest(keyword=keyword):
                self.assertEqual(
                    self._repeats(keyword + " a\n" + keyword + " b\n"), [])

    def test_keywords_that_only_look_like_lists_fire(self):
        for keyword in (
            "SetEnv", "PermitOpen", "PermitListen", "ChannelTimeout",
            "AuthenticationMethods", "AuthorizedKeysFile",
        ):
            with self.subTest(keyword=keyword):
                f = self._repeats(keyword + " a=1\n" + keyword + " b=1\n")
                self.assertEqual(
                    [x.severity for x in f], [Severity.MEDIUM])

    def test_settings_of_which_the_last_line_counted(self):
        for keyword, version in (
                ("MaxStartups", "10.0"), ("PerSourceNetBlockSize", "10.0"),
                ("IPQoS", "10.2"), ("StreamLocalBindMask", "10.5"),
                ("FingerprintHash", "10.6")):
            with self.subTest(keyword=keyword):
                f = self._repeats(keyword + " 1\n" + keyword + " 2\n")
                self.assertEqual([x.severity for x in f], [Severity.MEDIUM])
                self.assertTrue(f[0].message.startswith(
                    "already set in line 1 (1); up to OpenSSH " + version
                    + " the last line counts"), f[0].message)
        self.assertEqual(self._repeats(
            "UnusedConnectionTimeout 5m\nUnusedConnectionTimeout none\n"), [])

    def test_the_old_and_the_new_name_with_the_same_value(self):
        old, new = "ChallengeResponseAuthentication", \
            "KbdInteractiveAuthentication"
        for a, b in ((old, new), (new, old)):
            self.assertEqual(self._repeats(a + " no\n" + b + " no\n"), [])
            f = self._repeats(a + " no\n" + b + " yes\n")
            self.assertEqual([x.severity for x in f], [Severity.MEDIUM])

    def test_upper_and_lower_case_of_a_word(self):
        self.assertEqual(
            [x.severity for x in self._repeats("UsePAM Yes\nUsePAM yes\n")],
            [Severity.INFO])
        self.assertEqual(
            [x.severity for x in self._repeats("Banner /A\nBanner /a\n")],
            [Severity.MEDIUM])

    def test_subsystem_fires_only_when_the_name_repeats(self):
        self.assertEqual(self._repeats(
            "Subsystem sftp internal-sftp\nSubsystem backup /bin/b\n"), [])
        f = self._repeats(
            "Subsystem sftp internal-sftp\nSubsystem sftp /bin/sftp\n")
        self.assertEqual(
            [(x.line, x.severity) for x in f], [(2, Severity.MEDIUM)])
        # Before OpenSSH 9.5 sshd does not start with either of the two.
        f = self._repeats("Subsystem sftp a\nSubsystem sftp a\n")
        self.assertEqual([x.severity for x in f], [Severity.MEDIUM])
        self.assertIn("refuses to start", f[0].message)

    def test_keyword_case_does_not_matter(self):
        f = self._repeats("GatewayPorts no\ngatewayports yes\n")
        self.assertEqual([x.line for x in f], [2])

    def test_match_blocks_are_left_alone(self):
        self.assertEqual(self._repeats(
            "X11Forwarding no\n"
            "Match User a\n    X11Forwarding yes\n"
            "Match User b\n    X11Forwarding yes\n"), [])


class ByteOrderMarkTests(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="sshdcheck_bom_")
        self.addCleanup(shutil.rmtree, self._dir, True)
        self._path = os.path.join(self._dir, "sshd_config")

    def _scan(self, data: bytes, options=Options()):
        with open(self._path, "wb") as f:
            f.write(data)
        return scan_file(self._path, options)

    def test_utf8_mark_changes_nothing_but_adds_one_info(self):
        text = "PermitRootLogin no\nPasswordAuthentication yes\n"
        plain = self._scan(text.encode("utf-8"), SHOW_INFO)
        marked = self._scan(b"\xef\xbb\xbf" + text.encode("utf-8"), SHOW_INFO)
        extra = [f for f in marked.findings if f not in plain.findings]
        self.assertEqual(
            [f for f in marked.findings if f not in extra], plain.findings)
        self.assertEqual(
            [(f.rule_id, f.severity, f.line) for f in extra],
            [("SSH-000", Severity.INFO, 1)])
        self.assertIn("byte-order mark", extra[0].message)

    def test_utf8_mark_note_is_hidden_by_default(self):
        data = b"\xef\xbb\xbf" + _read_healthy().encode("utf-8")
        r = self._scan(data)
        self.assertEqual((r.verdict, r.findings), (Verdict.HEALTHY, []))
        r = self._scan(data, Options(strict=True))
        self.assertEqual(r.verdict, Verdict.NEEDS_ATTENTION)

    def test_a_nul_byte_is_refused_behind_a_mark_too(self):
        # For sshd the line ends there, so the value is "yes".
        text = _read_healthy() + "Match all\nPermitEmptyPasswords yes\0\n"
        far = "# x\n" * 2000
        for data in (
                text.encode(), (far + text).encode(),
                b"\xef\xbb\xbf" + text.encode(),
                b"\xff\xfe" + text.encode("utf-16-le")):
            with self.subTest(start=data[:3]):
                r = self._scan(data)
                self.assertEqual(
                    _brief(r.findings, "SSH-000"),
                    [("SSH-000", Severity.HIGH, 0)])
                self.assertEqual(r.verdict, Verdict.UNHEALTHY)

    def test_utf16_reads_like_utf8(self):
        text = _read_healthy()
        for mark, codec in (
            (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"),
        ):
            with self.subTest(codec=codec):
                r = self._scan(mark + text.encode(codec))
                self.assertEqual(
                    (r.verdict, r.findings), (Verdict.HEALTHY, []))
                r = self._scan(
                    mark + ("PermitEmptyPasswords yes\n" + text).encode(codec))
                self.assertEqual(
                    _brief(r.findings, "SSH-003"),
                    [("SSH-003", Severity.HIGH, 1)])

    def test_nul_bytes_without_a_mark_are_refused(self):
        r = self._scan(_read_healthy().encode("utf-16-le"))
        self.assertEqual(
            _brief(r.findings, "SSH-000"), [("SSH-000", Severity.HIGH, 0)])
        self.assertEqual(len(r.findings), 1)
        self.assertEqual((r.verdict, r.files_scanned), (Verdict.UNHEALTHY, 0))

    def test_windows_line_endings_are_read(self):
        data = _read_healthy().replace("\n", "\r\n").encode("utf-8")
        r = self._scan(data)
        self.assertEqual((r.verdict, r.findings), (Verdict.HEALTHY, []))


if __name__ == "__main__":
    unittest.main()
