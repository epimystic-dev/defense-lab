"""Include lines: which files belong to a configuration, and in which
order sshd reads them.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

from sshdcheck import include, scanner
from sshdcheck.include import SSH_FOLDER, Saved, read_config
from sshdcheck.parse import applied, index_by_keyword
from sshdcheck.scanner import scan_paths, scan_text
from sshdcheck.types import Options, Verdict

from tests import support


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(PKG_DIR, "examples", "healthy_sshd_config"),
          encoding="ascii") as _f:
    HEALTHY = _f.read()
DROP_INS = "Include /etc/ssh/sshd_config.d/*.conf\n"


class TreeCase(unittest.TestCase):
    """Each test writes its own folder, which stands for a server."""

    def setUp(self):
        self.top = tempfile.mkdtemp(prefix="sshdcheck_inc_")
        self.addCleanup(shutil.rmtree, self.top, True)
        self.ssh = os.path.join(self.top, "etc", "ssh")
        self.main = os.path.join(self.ssh, "sshd_config")

    def write(self, files):
        """Paths are relative to /etc/ssh, or start with / ."""
        for name, text in files.items():
            base = self.top if name.startswith("/") else self.ssh
            path = os.path.join(base, *name.strip("/").split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(text)

    def path(self, name):
        return os.path.join(self.ssh, *name.split("/"))

    def scan(self, *paths, **options):
        return scan_paths(list(paths) or [self.main], Options(**options))

    def value(self, keyword, *paths, **options):
        """The value that every connection gets, as "value@file:line"."""
        path = paths[0] if paths else self.main
        with open(path, encoding="utf-8") as f:
            text = f.read()
        root = options.get("root")
        saved = Saved(root) if root else Saved(self.ssh, SSH_FOLDER)
        config = read_config(text, path, "", saved)
        d = applied(index_by_keyword(config.directives), keyword)
        return d and "%s@%s:%d" % (d.value, os.path.basename(d.path), d.line)

    def brief(self, result, *rule_ids):
        return [
            (f.rule_id, f.severity.value, os.path.basename(f.path), f.line)
            for f in result.findings if not rule_ids or f.rule_id in rule_ids]


class OrderTests(TreeCase):
    def test_a_drop_in_file_wins_over_the_lines_below_its_include(self):
        self.write({
            "sshd_config": DROP_INS + HEALTHY,
            "sshd_config.d/50-cloud-init.conf":
                "\nPasswordAuthentication yes\n"})
        line = 1 + HEALTHY.split("\n").index("PasswordAuthentication no") + 1
        want = [
            ("SSH-016", "MEDIUM", "sshd_config", line),
            ("SSH-002", "HIGH", "50-cloud-init.conf", 2)]
        for paths, options in (
                ((), {}), ((self.ssh,), {}), ((self.top,), {}),
                ((), {"root": self.top}), ((self.ssh,), {"root": self.top})):
            with self.subTest(paths=paths, options=options):
                r = self.scan(*paths, **options)
                self.assertEqual(self.brief(r), want)
                self.assertEqual(r.verdict, Verdict.UNHEALTHY)
                self.assertEqual(r.files_scanned, 2)
                self.assertIn("50-cloud-init.conf", r.findings[0].message)

    def test_a_line_above_the_include_wins_over_the_drop_in_file(self):
        self.write({
            "sshd_config": HEALTHY + DROP_INS,
            "sshd_config.d/50.conf": "PasswordAuthentication yes\n"})
        # The ignored line is the weaker one, so nothing is lost.
        r = self.scan()
        self.assertEqual((r.verdict, r.findings), (Verdict.HEALTHY, []))
        r = self.scan(include_info=True)
        self.assertEqual(self.brief(r), [("SSH-016", "INFO", "50.conf", 1)])

    def test_files_are_read_in_the_order_of_their_bytes(self):
        self.write({
            "sshd_config": DROP_INS,
            "sshd_config.d/a.conf": "Banner a\nMaxSessions 1\n",
            "sshd_config.d/9.conf": "Banner 9\n",
            "sshd_config.d/10.conf": "Banner 10\n",
            "sshd_config.d/B.conf": "Banner B\nMaxSessions 3\n"})
        self.assertEqual(self.value("Banner"), "10@10.conf:1")
        os.remove(self.path("sshd_config.d/10.conf"))
        self.assertEqual(self.value("Banner"), "9@9.conf:1")
        self.assertEqual(self.value("MaxSessions"), "3@B.conf:2")

    def test_which_files_a_pattern_names(self):
        self.write({
            "a.conf": "Banner a\n", "b.conf": "Banner b\n",
            "x y.conf": "Banner xy\n", ".hidden.conf": "Banner hidden\n",
            "sub/c.conf": "Banner c\n", "sub/d.txt": "Banner d\n",
            "[z].conf": "Banner z\n", "/etc/other.conf": "Banner other\n"})
        for pattern, want in (
                ("a.conf", "a"), ("/etc/ssh/a.conf", "a"),
                ("//etc//ssh/./a.conf", "a"), ("*.conf", "z"),
                ("b.conf a.conf", "b"), ('"x y.conf"', "xy"),
                ("x\\ y.conf", "xy"), ("[!ab]*.conf", "z"),
                ("?.conf", "a"), ("[b-z].conf", "b"), ("[!a].conf", "b"),
                # Only ! negates in OpenSSH, ^ is a character like others.
                ("[^a].conf", "a"), ("[^x].conf", None),
                ("*.conf/", None), ("sub/*/", None),
                (".*.conf", "hidden"), ("sub/*", "c"), ("s*/c.conf", "c"),
                (".*/a.conf", "a"), ("sub/.*/b.conf", "b"),
                ("a.conf/../b.conf", None), ("s*/../b.conf", "b"),
                ("s*b/*.txt", "d"), ("\\\\[z\\\\].conf", "z"),
                ("a.conf # b.conf", "a"), ("sub/../b.conf", "b"),
                ("sub", None), ("*.none", None), ("*", "z")):
            with self.subTest(pattern=pattern):
                self.write({"sshd_config": "Include " + pattern + "\n"})
                got = self.value("Banner")
                self.assertEqual(got and got.split("@")[0], want)

    def test_several_includes_and_nested_ones_stay_in_place(self):
        self.write({
            "sshd_config": "Include one.conf\nBanner main\nInclude two.conf\n",
            "one.conf": "MaxSessions 1\nInclude three.conf\nMaxAuthTries 1\n",
            "two.conf": "Banner two\nLogLevel ERROR\n",
            "three.conf": "MaxAuthTries 3\nLogLevel QUIET\n"})
        self.assertEqual(self.value("Banner"), "main@sshd_config:2")
        self.assertEqual(self.value("MaxAuthTries"), "3@three.conf:1")
        self.assertEqual(self.value("LogLevel"), "QUIET@three.conf:2")

    def test_a_file_that_a_drop_in_file_shares_with_the_scan(self):
        self.write({"my-sshd.conf": "PermitEmptyPasswords yes\n",
                    "sshd_config.d/a.conf": "Include *.conf\n"})
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.top)
        for path in ("etc/ssh", "etc/ssh/", ".", self.ssh):
            r = self.scan(path)
            self.assertEqual(self.brief(r, "SSH-003"), [
                ("SSH-003", "HIGH", "my-sshd.conf", 1)])
            self.assertEqual(r.files_scanned, 2)

    def test_a_file_that_is_read_under_two_spellings(self):
        self.write({"sshd_config.d/a.conf": "Banner /a\n",
                    "sshd_config.d/b.conf": "Include sshd_config.d/a.conf\n"})
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.path("sshd_config.d"))
        for paths in (["a.conf", "b.conf"], [os.curdir], [os.getcwd()]):
            r = self.scan(*paths, include_info=True)
            self.assertEqual(self.brief(r, "SSH-016"), [])
            self.assertEqual(r.files_scanned, 2)

    def test_a_file_that_is_included_twice_is_not_a_repetition(self):
        self.write({
            "sshd_config": DROP_INS + HEALTHY + "Include sshd_config.d/a.conf\n",
            "sshd_config.d/a.conf": "Banner /x\n"})
        r = self.scan(include_info=True)
        self.assertEqual(self.brief(r), [
            ("SSH-016", "INFO", "sshd_config",
             2 + HEALTHY.split("\n").index("Banner /etc/issue.net"))])
        self.assertEqual(r.files_scanned, 2)


class OverrideTests(TreeCase):
    """Drop-in files are there to override. SSH-016 is MEDIUM only if the
    line that sshd ignores is the stricter one.
    """

    def _severity(self, drop_in, main, rule="SSH-016"):
        name = main.split()[0]
        rest = "".join(
            line + "\n" for line in HEALTHY.split("\n")
            if not line.startswith(name + " "))
        self.write({"sshd_config": DROP_INS + main + "\n" + rest,
                    "sshd_config.d/a.conf": drop_in + "\n"})
        return [f.severity.value for f in self.scan(include_info=True).findings
                if f.rule_id == rule]

    def test_severity(self):
        for drop_in, main, want in (
                ("X11Forwarding no", "X11Forwarding yes", "INFO"),
                ("X11Forwarding yes", "X11Forwarding no", "MEDIUM"),
                ("X11Forwarding no", "X11Forwarding no", "INFO"),
                ("MaxAuthTries 3", "MaxAuthTries 4", "INFO"),
                ("MaxAuthTries 9", "MaxAuthTries 4", "MEDIUM"),
                ("PermitRootLogin yes",
                 "PermitRootLogin prohibit-password", "MEDIUM"),
                ("PermitRootLogin prohibit-password",
                 "PermitRootLogin yes", "INFO"),
                ("Banner /a", "Banner /b", "INFO"),
                ("LogLevel VERBOSE", "LogLevel INFO", "INFO"),
                # Which line counts depends on the version.
                ("MaxStartups 10:30:60", "MaxStartups 99", "MEDIUM"),
                ("MaxStartups 99", "MaxStartups 10:30:60", "MEDIUM"),
                ("MaxStartups 5:30:60", "MaxStartups 10:30:60", "INFO"),
                ("IPQoS none", "IPQoS ef", "INFO"),
                # Before OpenSSH 9.5 sshd does not start.
                ("Subsystem sftp internal-sftp",
                 "Subsystem sftp internal-sftp", "MEDIUM")):
            with self.subTest(drop_in=drop_in, main=main):
                self.assertEqual(self._severity(drop_in, main), [want])

    def test_a_server_hardened_with_a_drop_in_file_is_healthy(self):
        self.write({
            "sshd_config": DROP_INS + "KbdInteractiveAuthentication no\n"
            "UsePAM yes\nX11Forwarding yes\nPrintMotd no\n"
            "AcceptEnv LANG LC_*\n",
            "sshd_config.d/10-hardening.conf": HEALTHY,
            "sshd_config.d/50-cloud-init.conf":
                "PasswordAuthentication yes\n"})
        r = self.scan()
        self.assertEqual((r.verdict, r.findings), (Verdict.HEALTHY, []))


class DepthTests(TreeCase):
    def _chain(self, length):
        files = {"sshd_config": "Include 1.conf\n" + HEALTHY}
        for i in range(1, length + 1):
            files["%d.conf" % i] = "Include %d.conf\n" % (i + 1)
        files["%d.conf" % length] = "PermitEmptyPasswords yes\n"
        self.write(files)
        return self.scan()

    def test_sixteen_levels_are_read(self):
        r = self._chain(16)
        self.assertEqual(self.brief(r, "SSH-000", "SSH-003"), [
            ("SSH-003", "HIGH", "16.conf", 1)])

    def test_sshd_refuses_the_seventeenth(self):
        r = self._chain(17)
        self.assertEqual(self.brief(r, "SSH-000", "SSH-003"), [
            ("SSH-000", "HIGH", "16.conf", 1)])
        self.assertIn("nested more than 16 deep", [
            f.message for f in r.findings if f.rule_id == "SSH-000"][0])
        # The rest was not read, so nothing is called "not set".
        self.assertEqual([f for f in r.findings if not f.line], [])

    def test_files_that_include_each_other_end(self):
        self.write({
            "sshd_config": DROP_INS + HEALTHY,
            "sshd_config.d/a.conf": DROP_INS + "Banner /a\n",
            "sshd_config.d/b.conf": DROP_INS + DROP_INS})
        r = self.scan(self.ssh)
        self.assertEqual(self.brief(r, "SSH-000"), [
            ("SSH-000", "HIGH", "a.conf", 1)])
        self.assertEqual(r.files_not_loaded, [])

    def test_the_number_of_files_and_their_size_are_limited(self):
        files = {"sshd_config": "Include 0/*\n" + HEALTHY}
        for level in range(5):
            for i in range(6):
                files["%d/%d.conf" % (level, i)] = (
                    "Include %d/*\n" % (level + 1) if level < 4 else "")
        self.write(files)
        r = self.scan()
        self.assertEqual(self.brief(r, "SSH-000")[0][:2], ("SSH-000", "HIGH"))
        self.assertIn("more than 1000 included files", str(r.findings))
        config = read_config(
            "Include a.conf\n" * 1000, "x", "", Saved(self.ssh, SSH_FOLDER))
        self.assertEqual(len(config.not_followed), 1000)
        self.write({"a.conf": ""})
        config = read_config(
            "Include a.conf\n" * 1000, "x", "", Saved(self.ssh, SSH_FOLDER))
        self.assertIsNone(config.stopped)
        config = read_config(
            "Include a.conf\n" * 1001, "x", "", Saved(self.ssh, SSH_FOLDER))
        self.assertIn("more than 1000", config.stopped[1])
        with mock.patch.object(include, "MAX_TEXT", 1024 * 1024):
            self.write({"sshd_config": "Include big.conf big.conf\n",
                        "big.conf": "# " + "x" * 700000 + "\n"})
            self.assertIn("more than 1 MB", str(self.scan().findings))
            # A file that is too big is not even opened.
            self.write({"big.conf": "# " + "x" * 1100000 + "\n"})
            with mock.patch.object(include, "read_text") as read:
                self.assertIn("more than 1 MB", str(self.scan().findings))
            read.assert_not_called()

    def test_a_pattern_that_finds_ever_more_names_ends(self):
        self.write({"%s/x" % name: "" for name in "abcde"})
        self.write({"sshd_config": "Include " + "*/../" * 9 + "none.conf\n"
                    + "PermitRootLogin yes\n"})
        with mock.patch.object(include, "MAX_NAMES", 1000):
            r = self.scan()
        self.assertEqual(
            self.brief(r), [("SSH-000", "HIGH", "sshd_config", 1)])
        self.assertIn("more than 1000 files and folders",
                      r.findings[0].message)


class NotFollowedTests(TreeCase):
    """What was not read is said, and the result is never "healthy"."""

    def _reasons(self, text, **options):
        self.write({"sshd_config": text + HEALTHY})
        r = self.scan(**options)
        return r, [n.reason for n in r.includes_not_followed]

    def test_a_missing_folder_or_file(self):
        for line in (DROP_INS, "Include extra.conf\n", "Include a/b/*/c\n"):
            with self.subTest(line=line):
                r, reasons = self._reasons(line)
                self.assertEqual(len(reasons), 1)
                self.assertIn("is not there", reasons[0])
                self.assertEqual((r.verdict, r.findings),
                                 (Verdict.UNKNOWN, []))
                n = r.includes_not_followed[0]
                self.assertEqual((n.path, n.line), (self.main, 1))
                self.assertEqual("Include " + n.pattern + "\n", line)

    def test_no_match_in_a_folder_that_is_there_is_an_answer(self):
        self.write({"sshd_config.d/README": "x", "a/b/x": ""})
        for line in (DROP_INS, "Include a/b/*/c\n", "Include a/*\n"):
            with self.subTest(line=line):
                r, reasons = self._reasons(line)
                self.assertEqual(reasons, [])
                self.assertEqual(r.verdict, Verdict.HEALTHY)

    def test_an_include_line_that_names_a_folder(self):
        self.write({"sshd_config.d/a.conf": "PermitEmptyPasswords yes\n"})
        for pattern, better in (
                ("sshd_config.d", "sshd_config.d/*.conf"),
                ("/etc/ssh/sshd_config.d/", "/etc/ssh/sshd_config.d/*.conf"),
                ("/etc/ssh/*/../sshd_config.d",
                 "/etc/ssh/*/../sshd_config.d/*.conf"),
                ("/etc/ssh", "/etc/ssh/*.conf"),
                ("sshd_config.d/*.conf/", "sshd_config.d/*.conf"),
                ("sshd_config.d/a.conf/", "sshd_config.d/a.conf")):
            with self.subTest(pattern=pattern):
                r, reasons = self._reasons("Include " + pattern + "\n")
                self.assertEqual(reasons, [])
                self.assertEqual(
                    self.brief(r), [("SSH-000", "MEDIUM", "sshd_config", 1)])
                self.assertEqual(
                    r.findings[0].hint, "write Include " + better)

    def test_files_that_the_pattern_leaves_out_are_named(self):
        self.write({"sshd_config.d/a.conf": "Banner /a\n",
                    "sshd_config.d/b.cfg": "x", "sshd_config.d/.c": "x",
                    "sshd_config.d/old/d.conf": "x"})
        for path in (self.main, self.ssh, self.top):
            r, _reasons = self._reasons(DROP_INS)
            self.assertEqual(r.files_not_loaded,
                             [self.path("sshd_config.d/b.cfg")])
            self.assertEqual(r.verdict, Verdict.HEALTHY)
        r, _reasons = self._reasons(DROP_INS + "Include sshd_config.d/b.cfg\n")
        self.assertEqual(r.files_not_loaded, [])
        # In other folders there are files of any kind.
        r, _reasons = self._reasons("Include /etc/ssh/*.conf\n")
        self.assertEqual(r.files_not_loaded, [])

    def test_paths_outside_the_folder_are_not_read(self):
        self.write({"/etc/secret.conf": "PermitEmptyPasswords yes\n",
                    "/usr/x.conf": "PermitEmptyPasswords yes\n"})
        for pattern in ("/etc/secret.conf", "../secret.conf", "/etc/*.conf",
                        "/etc/ssh/../../usr/x.conf", "/usr/x.conf", "/*"):
            with self.subTest(pattern=pattern):
                r, reasons = self._reasons("Include " + pattern + "\n")
                self.assertEqual(len(reasons), 1)
                self.assertIn("outside", reasons[0])
                self.assertIn("--root", reasons[0])
                self.assertEqual((r.verdict, r.findings, r.files_scanned),
                                 (Verdict.UNKNOWN, [], 1))
        r, reasons = self._reasons("Include ../secret.conf\n", root=self.top)
        self.assertEqual(reasons, [])
        self.assertEqual(
            self.brief(r, "SSH-003"), [("SSH-003", "HIGH", "secret.conf", 1)])

    def test_lines_that_name_nothing(self):
        for line, part in (
                ("Include\n", "names no file"), ('Include ""\n', "no file"),
                ("Include ~/x.conf\n", "does not expand ~"),
                ("Include [[:digit:]]*.conf\n", "does not know the pattern"),
                ("Include \ufffd*.conf\n", "not UTF-8"),
                ("Include a\0b.conf\n", None)):
            with self.subTest(line=line):
                if part is None:  # refused as a whole, because of the NUL
                    r, reasons = self._reasons(line)
                    self.assertEqual(self.brief(r)[0][:2], ("SSH-000", "HIGH"))
                    continue
                r, reasons = self._reasons(line)
                self.assertEqual(len(reasons), 1)
                self.assertIn(part, reasons[0])
                self.assertEqual(r.verdict, Verdict.UNKNOWN)

    def test_the_other_patterns_of_the_line_are_read(self):
        self.write({"a.conf": "MaxSessions 1\n"})
        r, reasons = self._reasons("Include none.conf a.conf ../b\n")
        self.assertEqual(len(reasons), 2)
        self.assertEqual(r.files_scanned, 2)

    def test_settings_that_are_not_set_name_the_doubt(self):
        self.write({"sshd_config": DROP_INS + "UsePAM no\n"})
        for _missing_or_unreadable in range(2):
            findings = [f for f in self.scan().findings
                        if f.rule_id != "SSH-000"]
            self.assertGreater(len(findings), 5)
            for f in findings:
                self.assertEqual(
                    f.message.endswith("a file that was not read may set it"),
                    f.line == 0, f)
            self.write({"sshd_config.d/a.conf": "x\0y"})

    def test_exit_codes_and_the_report(self):
        self.write({"sshd_config": DROP_INS + HEALTHY})
        for options, code in (([], 1), (["--strict"], 2)):
            rc, out, err = support.run_cli(options + [self.main])
            self.assertEqual((rc, err), (code, ""))
            lines = out.splitlines()
            self.assertEqual(len(lines), 2, out)
            self.assertTrue(lines[0].startswith(
                "not followed: Include /etc/ssh/sshd_config.d/*.conf ("), out)
            self.assertTrue(lines[1].endswith(
                "findings=0 includes-not-followed=1"), out)
            self.assertIn("sshdcheck: unknown; files=1 ", lines[1])
        rc, out, _err = support.run_cli(["--json", self.main])
        report = json.loads(out)
        self.assertEqual((rc, report["verdict"]), (1, "unknown"))
        self.assertEqual(report["files"], [self.main])
        self.assertEqual(
            sorted(report["includes_not_followed"][0]),
            ["line", "path", "pattern", "reason"])

    def test_an_include_in_a_narrower_block_is_no_loss(self):
        self.write({"sshd_config": HEALTHY + "Match User x\n" + DROP_INS})
        r = self.scan()
        self.assertEqual((r.verdict, r.includes_not_followed),
                         (Verdict.HEALTHY, []))
        self.assertEqual(len(r.match_blocks_not_judged), 1)

    def test_a_text_without_a_folder(self):
        r = scan_text(DROP_INS + HEALTHY, "x", Options())
        self.assertEqual(r.verdict, Verdict.UNKNOWN)
        self.assertEqual(len(r.includes_not_followed), 1)

    def test_an_unreadable_drop_in_file_is_high(self):
        self.write({"sshd_config": DROP_INS + HEALTHY,
                    "sshd_config.d/a.conf": "x\0y", "sshd_config.d/b.conf":
                    "PermitEmptyPasswords yes\n"})
        for path in (self.main, self.ssh):
            r = self.scan(path)
            self.assertEqual(self.brief(r, "SSH-000", "SSH-003"), [
                ("SSH-000", "HIGH", "a.conf", 0),
                ("SSH-003", "HIGH", "b.conf", 1)])

    def test_a_folder_that_cannot_be_listed_is_high(self):
        self.write({"sshd_config": DROP_INS + HEALTHY,
                    "sshd_config.d/a.conf": ""})
        with support.locked_folder(self.path("sshd_config.d")):
            r = self.scan()
            again = self.scan(self.ssh)
        self.assertEqual(
            self.brief(r), [("SSH-000", "HIGH", "sshd_config.d", 0)])
        self.assertEqual(r.findings[0].hint, "")
        self.assertEqual(again.verdict, Verdict.UNHEALTHY)


class FolderScanTests(TreeCase):
    def test_a_part_is_not_judged_as_a_configuration_of_its_own(self):
        self.write({
            "sshd_config": DROP_INS + "Include extra-sshd.conf\n" + HEALTHY,
            "sshd_config.d/10-sshd.conf": "Banner /x\n",
            "extra-sshd.conf": "MaxSessions 2\n"})
        r = self.scan(self.ssh)
        self.assertEqual(self.brief(r, "SSH-001", "SSH-002"), [])
        self.assertEqual(r.files_scanned, 3)
        self.assertEqual(len(r.files), 3)

    def test_one_configuration_named_in_several_ways(self):
        """The same files, however they are named, give the same result."""
        self.write({
            "sshd_config": DROP_INS + HEALTHY,
            "sshd_config.d/a.conf": "MaxSessions 2\n",
            "sshd_config.d/b.conf": "PermitEmptyPasswords yes\n"})
        folder = self.path("sshd_config.d")
        want = self.scan()
        self.assertEqual(self.brief(want, "SSH-003"), [
            ("SSH-003", "HIGH", "b.conf", 1)])
        parts = [os.path.join(folder, n) for n in ("a.conf", "b.conf")]
        for paths in (
                [self.ssh], [self.ssh + os.sep], [self.ssh + os.sep * 2],
                [self.top], [self.main, folder], [folder, self.main],
                [self.main] + parts, parts + [self.main],
                [self.main, self.main], [self.main, self.ssh, self.top],
                [os.path.join(folder, os.pardir, "sshd_config"), folder],
                [self.main, os.path.normcase(self.main)]):
            with self.subTest(paths=[p[len(self.top):] for p in paths]):
                r = self.scan(*paths)
                self.assertEqual(self.brief(r), self.brief(want))
                self.assertEqual(
                    (r.files_scanned, r.directives_scanned, r.verdict),
                    (3, want.directives_scanned, want.verdict))
                self.assertEqual(r.main_file_not_read, [])
        # A shell expands *.conf to the single names.
        os.remove(self.main)
        self.assertEqual(
            self.brief(self.scan(folder)), self.brief(self.scan(*parts)))

    def test_a_main_file_that_another_main_file_includes(self):
        self.write({
            "sshd_config": "Include base/sshd_config\n" + "\n".join(
                HEALTHY.split("\n")[:-20]),
            "base/sshd_config": HEALTHY})
        r = self.scan(self.ssh)
        self.assertEqual(self.brief(r), [])
        self.assertEqual(r.files_scanned, 2)

    def test_an_unreadable_main_file_does_not_stop_the_scan(self):
        self.write({"/a/sshd_config": "x\0", "/b/sshd_config": HEALTHY,
                    "/c/sshd_config": "PermitEmptyPasswords yes\n"})
        r = self.scan(self.top)
        self.assertEqual(self.brief(r, "SSH-000", "SSH-003"), [
            ("SSH-000", "HIGH", "sshd_config", 0),
            ("SSH-003", "HIGH", "sshd_config", 1)])
        self.assertEqual(r.files_scanned, 2)

    def test_an_error_while_judging_does_not_stop_the_scan(self):
        self.write({"/a/sshd_config": HEALTHY,
                    "/b/sshd_config.d/x.conf": "Banner /x\n",
                    "/c/sshd_config": "PermitEmptyPasswords yes\n"})
        real = scanner.run_all

        def fail(directives, content, path, options):
            if os.sep + "c" + os.sep not in path:
                raise RuntimeError("boom")
            return real(directives, content, path, options)

        with mock.patch.object(scanner, "run_all", fail):
            r = self.scan(self.top)
        self.assertEqual(
            [f.message for f in r.findings if f.rule_id == "SSH-000"],
            ["cannot read file: RuntimeError: boom"] * 2)
        self.assertEqual(len(self.brief(r, "SSH-003")), 1)

    def test_two_files_that_include_each_other_are_both_seen(self):
        self.write({"a-sshd.conf": "Include b-sshd.conf\nBanner a\n",
                    "b-sshd.conf": "Include a-sshd.conf\nBanner b\n"})
        r = self.scan(self.ssh)
        self.assertEqual(r.files_scanned, 2)
        self.assertEqual(r.verdict, Verdict.UNHEALTHY)

    def test_a_backup_copy_is_judged_and_a_shared_part_reported_once(self):
        self.write({
            "sshd_config": DROP_INS + HEALTHY,
            "sshd_config.bak": DROP_INS + HEALTHY.replace(
                "MaxAuthTries 4", "MaxAuthTries 9"),
            "sshd_config.d/a.conf": "PermitEmptyPasswords yes\n"})
        r = self.scan(self.ssh)
        self.assertEqual(self.brief(r, "SSH-003", "SSH-006"), [
            ("SSH-006", "MEDIUM", "sshd_config.bak",
             2 + HEALTHY.split("\n").index("MaxAuthTries 4")),
            ("SSH-003", "HIGH", "a.conf", 1)])
        self.assertEqual(r.files_scanned, 3)

    def test_a_copy_that_loads_what_the_main_file_does_not(self):
        # After an upgrade the new Include line may stand in the copy only.
        self.write({
            "sshd_config": HEALTHY,
            "sshd_config.dpkg-dist": DROP_INS + HEALTHY,
            "sshd_config.d/a.conf": "PermitEmptyPasswords yes\n"})
        r = self.scan(self.ssh)
        self.assertEqual((r.verdict, r.findings), (Verdict.HEALTHY, []))
        self.assertEqual(
            r.files_not_loaded, [self.path("sshd_config.d/a.conf")])
        # Named itself, the copy is a configuration like any other.
        r = self.scan(self.path("sshd_config.dpkg-dist"))
        self.assertEqual(
            self.brief(r, "SSH-003"), [("SSH-003", "HIGH", "a.conf", 1)])
        # What only a copy loads is named wherever it lies.
        self.write({"sshd_config.sftp": "Include sftp.d/*\n" + HEALTHY,
                    "sftp.d/x": "PermitEmptyPasswords yes\n"})
        r = self.scan(self.ssh)
        self.assertEqual(r.files_not_loaded, [
            self.path("sshd_config.d/a.conf"), self.path("sftp.d/x")])

    def test_the_main_file_of_a_second_sshd(self):
        for name in ("sshd_config_sftp", "sftp-sshd.conf"):
            self.write({
                "sshd_config": HEALTHY,
                name: "Include sftp.d/*.conf\nInclude none.conf\n" + HEALTHY,
                "sftp.d/x.conf": "PermitEmptyPasswords yes\n"})
            r = self.scan(self.ssh)
            self.assertEqual(
                self.brief(r, "SSH-003"), [("SSH-003", "HIGH", "x.conf", 1)])
            self.assertEqual(len(r.includes_not_followed), 1)
            os.remove(self.path(name))

    def test_a_named_drop_in_file_that_is_not_there(self):
        self.write({"sshd_config": DROP_INS + HEALTHY,
                    "sshd_config.d/a.conf": "MaxSessions 3\n"})
        for path in (self.main, self.ssh):
            r = self.scan(path, self.path("sshd_config.d/99-hardening.conf"))
            self.assertEqual(
                self.brief(r), [("SSH-000", "HIGH", "99-hardening.conf", 0)])
            self.assertIn("No such file", r.findings[0].message)

    def test_the_block_around_an_include_line(self):
        self.write({"weak.conf": "PermitEmptyPasswords yes\n"})
        for criteria, count in (("User git", 0), ("all", 1), ("User *", 1)):
            self.write({"sshd_config": HEALTHY + "Match " + criteria
                        + "\nInclude weak.conf\n"})
            r = self.scan()
            self.assertEqual(len(self.brief(r, "SSH-003")), count)
            self.assertEqual(len(r.match_blocks_not_judged), 1 - count)

    def test_a_file_in_place_of_the_folder(self):
        # In a copy it can hold the target of a link.
        self.write({"sshd_config": DROP_INS + HEALTHY,
                    "sshd_config.d": "../shared/sshd_config.d"})
        for options in ({}, {"root": self.top}):
            r = self.scan(**options)
            self.assertEqual((r.verdict, r.findings), (Verdict.UNKNOWN, []))
            self.assertIn("is a file; in a copy it can stand for a link",
                          r.includes_not_followed[0].reason)

    def test_a_folder_that_can_be_listed_but_not_entered(self):
        self.write({"a/sshd_config": HEALTHY, "b/x/sshd_config": "x"})
        real = os.access

        def access(path, mode):
            return os.path.basename(path) != "b" and real(path, mode)

        with mock.patch.object(os, "access", access):
            r = self.scan(self.ssh)
        self.assertEqual(self.brief(r, "SSH-000"), [
            ("SSH-000", "HIGH", "b", 0)])

    def test_drop_in_files_that_the_main_file_does_not_load(self):
        self.write({"sshd_config": HEALTHY,
                    "sshd_config.d/a.conf": "PermitRootLogin yes\n",
                    "sshd_config.d/b.conf.off": "PermitRootLogin yes\n"})
        r = self.scan(self.ssh)
        self.assertEqual((r.verdict, r.findings), (Verdict.HEALTHY, []))
        both = [self.path("sshd_config.d/a.conf"),
                self.path("sshd_config.d/b.conf.off")]
        self.assertEqual(r.files_not_loaded, both)
        _rc, out, _err = support.run_cli([self.ssh])
        self.assertIn("as far as its Include lines were followed: "
                      + ", ".join(both) + "\n", out)
        # It is named too if a line that was not followed may load it.
        self.write({"sshd_config": "Include sshd_config.d/[[:alpha:]]*\n"
                    + HEALTHY})
        r = self.scan(self.ssh)
        self.assertEqual(r.files_not_loaded, both)
        self.assertEqual(len(r.includes_not_followed), 1)
        self.write({"sshd_config.d/%02d.conf" % n: "" for n in range(30)})
        _rc, out, _err = support.run_cli([self.ssh])
        self.assertIn(self.path("sshd_config.d/19.conf")
                      + " and 12 more; --json names them\n", out)
        # Every folder is named once, however it was spelled.
        self.write({"sshd_config": DROP_INS + HEALTHY})
        r = self.scan(self.ssh + "/", self.main)
        self.assertEqual(r.files_not_loaded, both[1:])

    def test_a_server_of_which_only_files_with_other_names_are_there(self):
        # Some systems load every file in sshd_config.d.
        self.write({"a/sshd_config": HEALTHY,
                    "b/sshd_config.d/50-site": "PermitRootLogin yes\n"})
        r = self.scan(self.ssh)
        self.assertEqual((r.verdict, r.findings), (Verdict.UNKNOWN, []))
        self.assertEqual(
            r.main_file_not_read, [self.path("b/sshd_config.d")])
        self.assertEqual(
            r.files_not_loaded, [self.path("b/sshd_config.d/50-site")])
        self.assertEqual(r.unmatched_folders, [])

    def test_a_drop_in_file_that_cannot_be_read_without_a_main_file(self):
        self.write({"sshd_config.d/b.conf": "x\0y"})
        for path in ("sshd_config.d/b.conf", "sshd_config.d"):
            r = self.scan(self.path(path))
            self.assertEqual(
                self.brief(r), [("SSH-000", "HIGH", "b.conf", 0)])
            self.assertEqual(
                (r.main_file_not_read, r.settings_left_open), ([], []))

    def test_drop_in_files_without_a_main_file(self):
        self.write({"sshd_config.d/b.conf": "PermitRootLogin yes\n",
                    "sshd_config.d/a.conf": "PermitRootLogin no\n"
                    "PermitEmptyPasswords yes\nInclude ../x.conf\n"
                    "Include x.conf\n",
                    "x.conf": "Banner /x\n"})
        folder = self.path("sshd_config.d")
        for path in (self.ssh, folder, folder + os.sep):
            with self.subTest(path=path):
                r = self.scan(path, include_info=True)
                self.assertEqual(self.brief(r), [
                    ("SSH-003", "HIGH", "a.conf", 2),
                    ("SSH-016", "INFO", "b.conf", 1)])
                self.assertIn("MaxAuthTries", r.settings_left_open)
                self.assertNotIn("PermitRootLogin", r.settings_left_open)
                # A folder is not left if it was named itself.
                self.assertEqual(r.files_scanned, 3 if path == self.ssh else 2)
        r = self.scan(self.path("sshd_config.d/b.conf"))
        self.assertEqual(self.brief(r), [("SSH-001", "HIGH", "b.conf", 1)])

    def test_drop_in_files_alone_are_never_healthy(self):
        # A line above the Include line, or a file that sorts first, wins.
        folder = self.path("sshd_config.d")
        self.write({"sshd_config": "PasswordAuthentication yes\n" + DROP_INS,
                    "sshd_config.d/a.conf": "PermitRootLogin no\n"})
        for path in (folder, self.path("sshd_config.d/a.conf")):
            for options, code in (([], 1), (["--strict"], 2)):
                rc, out, _err = support.run_cli(options + [path])
                self.assertEqual(rc, code)
                self.assertIn(
                    "not judged: the main file of the drop-in files in "
                    + folder, out)
                self.assertIn("do not set PasswordAuthentication, MaxAuth", out)
                self.assertIn("sshdcheck: unknown; files=1 ", out)
        self.write({"sshd_config.d/a.conf": HEALTHY})
        r = self.scan(folder, include_info=True)
        self.assertEqual((r.verdict, r.findings, r.settings_left_open),
                         (Verdict.UNKNOWN, [], []))
        self.assertEqual(r.main_file_not_read, [folder])

    def test_two_servers_in_one_folder_stay_apart(self):
        self.write({
            "/a/sshd_config": DROP_INS + HEALTHY,
            "/a/sshd_config.d/x.conf": "GSSAPIAuthentication yes\n"
            "HostKeyAlgorithms ssh-dss\n",
            "/b/sshd_config": DROP_INS + HEALTHY,
            "/b/sshd_config.d/x.conf": "MaxSessions 3\n"})
        r = self.scan(self.top)
        self.assertEqual(
            [(f.rule_id, os.path.relpath(f.path, self.top))
             for f in r.findings],
            [("SSH-025", os.path.join("a", "sshd_config.d", "x.conf"))])
        self.assertEqual(r.files_scanned, 4)


class OtherFoldersTests(TreeCase):
    def test_a_main_file_in_usr_etc_ssh(self):
        """There /etc/ssh is another folder, and the Include lines of the
        main file load both.
        """
        self.write({
            "/usr/etc/ssh/sshd_config": DROP_INS
            + "Include /usr/etc/ssh/sshd_config.d/*.conf\n" + HEALTHY,
            "/usr/etc/ssh/sshd_config.d/a.conf": "MaxSessions 2\n",
            "/etc/ssh/sshd_config.d/b.conf": "PermitEmptyPasswords yes\n"})
        main = os.path.join(self.top, "usr", "etc", "ssh", "sshd_config")
        r = self.scan(main)
        self.assertEqual((r.verdict, r.findings), (Verdict.UNKNOWN, []))
        self.assertEqual(r.files_scanned, 2)
        self.assertEqual([n.line for n in r.includes_not_followed], [1])
        # sshd reads that file if there is none in /etc/ssh.
        rc, out, _err = support.run_cli(["--root", self.top])
        self.assertEqual(rc, 2)
        self.assertIn("HIGH SSH-003", out)
        self.assertIn("files=3 ", out)
        self.write({"/etc/ssh/sshd_config": HEALTHY})
        rc, out, _err = support.run_cli(["--root", self.top])
        self.assertEqual(rc, 0)

    def test_sshd_built_for_another_folder(self):
        # Then a pattern can name the folder of the main file by its path.
        self.write({"sshd_config.d/a.conf": "MaxSessions 2\n"})
        config = read_config(
            "Include /opt/ssh/sshd_config.d/*.conf\n", self.main, "",
            Saved(self.ssh, SSH_FOLDER), "/opt/ssh")
        self.assertEqual(len(config.files), 2)
        config = read_config(
            "Include /opt/ssh2/x.conf\n", self.main, "",
            Saved(self.ssh, SSH_FOLDER), "/opt/ssh")
        self.assertEqual(len(config.not_followed), 1)


class RootTests(TreeCase):
    def _policy(self):
        """Some distributions load the lists of algorithms from a folder
        outside /etc/ssh.
        """
        self.write({
            "sshd_config": DROP_INS + "\n".join(
                line for line in HEALTHY.split("\n")
                if not line.startswith(("Ciphers", "MACs", "Kex"))),
            "sshd_config.d/50-vendor.conf":
                "Include /etc/crypto-policies/back-ends/opensshserver.config\n",
            "/etc/crypto-policies/back-ends/opensshserver.config":
                "Ciphers aes256-ctr\nMACs hmac-sha1\n"})

    def test_a_policy_file_outside_etc_ssh(self):
        self._policy()
        r = self.scan()
        self.assertEqual((r.verdict, r.findings), (Verdict.UNKNOWN, []))
        self.assertEqual(len(r.includes_not_followed), 1)
        for paths in ((), (self.ssh,), (self.main,)):
            r = self.scan(*paths, root=self.top)
            self.assertEqual(self.brief(r), [
                ("SSH-012", "HIGH", "opensshserver.config", 2)])
            self.assertEqual(r.includes_not_followed, [])

    def test_a_missing_folder_is_named_with_root_too(self):
        self.write({"sshd_config": DROP_INS + HEALTHY})
        r = self.scan(root=self.top)
        self.assertEqual(r.verdict, Verdict.UNKNOWN)
        self.assertIn("is not there", r.includes_not_followed[0].reason)

    def test_the_command_line(self):
        self._policy()
        rc, out, _err = support.run_cli(["--root", self.top, self.main])
        self.assertEqual(rc, 2)
        self.assertIn("files=3 ", out)
        rc, out, _err = support.run_cli(["--root", self.top])
        self.assertEqual(rc, 2)
        self.assertIn("HIGH SSH-012", out)
        self.assertIn("files=3 ", out)
        empty = os.path.join(self.top, "usr")
        os.mkdir(empty)
        rc, out, _err = support.run_cli(["--root", empty])
        self.assertEqual(rc, 2)
        self.assertIn("HIGH SSH-000", out)

    def _usage_error(self, *argv):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err), \
                self.assertRaises(SystemExit) as caught:
            support.run_cli(list(argv))
        self.assertEqual(caught.exception.code, 2)
        return err.getvalue()

    def test_usage_errors(self):
        self.write({"sshd_config": HEALTHY, "/usr/x": ""})
        self.assertIn("not a folder", self._usage_error(
            "--root", os.path.join(self.top, "none")))
        self.assertIn("not a folder", self._usage_error("--root", self.main))
        self.assertIn("not inside", self._usage_error(
            "--root", os.path.join(self.top, "usr"), self.main))
        self.assertIn("required: paths", self._usage_error())
        self.assertIn("required: paths", self._usage_error("--strict"))

    def test_the_server_itself_has_no_missing_files(self):
        config = read_config(DROP_INS + "Include none.conf\n", "x", "",
                             Saved(os.path.abspath(os.sep)))
        # On Windows a copy can lie in the first folder of a drive.
        self.assertEqual(
            len(config.not_followed), 2 if os.name == "nt" else 0)


class FakeSaved(Saved):
    """A file system in memory, so that links are tested everywhere.

    The value of a file is its text, that of a link is ("->", target).
    """

    def __init__(self, files, top="/copy", at=()):
        super().__init__(top, at)
        self.files = files
        self.folders = {top}
        for path in files:
            while path != "/" and path:
                path = path.rpartition("/")[0]
                self.folders.add(path or "/")

    def _names(self, path):
        path = path.replace(os.sep, "/")
        if path not in self.folders:
            raise FileNotFoundError(2, "No such file or directory", path)
        return sorted({
            p[len(path.rstrip("/")) + 1:].split("/")[0]
            for p in list(self.files) + list(self.folders)
            if p.startswith(path.rstrip("/") + "/") and p != path})

    def _link(self, path):
        path = path.replace(os.sep, "/")
        entry = self.files.get(path)
        if isinstance(entry, tuple):
            return entry[1]
        return "" if entry is not None or path in self.folders else None

    def _mode(self, path):
        path = path.replace(os.sep, "/")
        return stat.S_IFREG if path in self.files else stat.S_IFDIR


def link(target):
    return ("->", target)


class LinkTests(unittest.TestCase):
    def _match(self, pattern, files, **where):
        saved = FakeSaved(files, **where)
        with mock.patch.object(os, "name", "posix"):
            m = saved.match(pattern)
        return [p.replace(os.sep, "/") for p in m.files], m.reasons

    def test_links_lead_to_places_in_the_copy(self):
        files = {
            "/copy/etc/ssh/a.conf": link("/usr/share/a.txt"),
            "/copy/etc/ssh/b.conf": link("../../usr/share/a.txt"),
            "/copy/etc/ssh/c.conf": link("b.conf"),
            "/copy/etc/ssh/up.conf": link("../../../../../usr/share/a.txt"),
            "/copy/etc/ssh/d": link("/usr/share"),
            "/copy/usr/share/a.txt": "x",
            "/usr/share/a.txt": "a file of this machine"}
        for name in ("a.conf", "b.conf", "c.conf", "up.conf", "d/a.txt",
                     "d/../share/a.txt"):
            with self.subTest(name=name):
                self.assertEqual(
                    self._match("/etc/ssh/" + name, files),
                    (["/copy/usr/share/a.txt"], []))

    def test_links_that_leave_the_folder_are_not_followed(self):
        files = {
            "/copy/10.conf": "x",
            "/copy/20.conf": link("/srv/site.conf"),
            "/copy/30.conf": link("../ssl/x.conf"),
            "/copy/40.conf": link("/etc/ssh/10.conf"),
            "/copy/50.conf": link("sub/../10.conf"),
            "/copy/60.conf": "y", "/copy/sub/x": "",
            "/srv/site.conf": "a file of this machine"}
        found, reasons = self._match(
            "/etc/ssh/*.conf", files, at=SSH_FOLDER)
        self.assertEqual(found, [
            "/copy/10.conf", "/copy/10.conf", "/copy/10.conf",
            "/copy/60.conf"])
        self.assertEqual(
            [r.split(":")[0] for r in reasons], ["20.conf", "30.conf"])

    def test_links_in_a_circle_and_to_nowhere(self):
        files = {"/copy/etc/ssh/a.conf": link("b.conf"),
                 "/copy/etc/ssh/b.conf": link("a.conf"),
                 "/copy/etc/ssh/c.conf": link("nowhere"),
                 "/copy/etc/ssh/d.conf": "x"}
        found, reasons = self._match("/etc/ssh/*.conf", files)
        self.assertEqual(found, ["/copy/etc/ssh/d.conf"])
        self.assertEqual(len(reasons), 3)
        self.assertIn("too many symbolic links", reasons[0])
        self.assertTrue(reasons[2].startswith(
            "c.conf is a link to nowhere, which is not there"), reasons[2])
        # The same if the name is behind a part with a wildcard.
        for pattern in ("/etc/ssh/c.conf", "/etc/s*/c.conf", "/e*/ssh/c.conf"):
            with self.subTest(pattern=pattern):
                found, reasons = self._match(pattern, files)
                self.assertEqual((found, len(reasons)), ([], 1))

    def test_other_spellings_do_not_open_a_file(self):
        """Windows and macOS would open these names; sshd does not."""
        files = {"/copy/etc/ssh/a.conf": "x", "/copy/etc/ssh/sub/b.conf": "y"}
        for name in ("A.conf", "a.conf.", "a.conf ", "SUB/b.conf",
                     "sub\\\\b.conf", "a.conf::$DATA"):
            for system in ("nt", "posix"):
                if system == "posix" and "\\" in name and os.sep == "\\":
                    continue  # the class in this file cannot tell them apart
                with self.subTest(name=name, system=system):
                    with mock.patch.object(os, "name", system):
                        m = FakeSaved(files).match("/etc/ssh/" + name)
                    self.assertEqual((m.files, len(m.reasons)), ([], 1))

    def test_a_name_that_macos_may_take_for_another_one(self):
        files = {"/copy/etc/ssh/a.conf": "x"}
        with mock.patch.object(sys, "platform", "darwin"):
            for pattern in ("/etc/ssh/A.conf", "/etc/*/A.conf"):
                found, reasons = self._match(pattern, files)
                self.assertEqual((found, len(reasons)), ([], 1))
                self.assertIn("other capital letters", reasons[0])

    def test_names_in_the_folder_that_cannot_be_opened(self):
        files = {"/copy/etc/ssh/a.conf": "x", "/copy/etc/ssh/b.conf": "y",
                 "/copy/etc/ssh/b.conf.": "z"}
        saved = FakeSaved(files)
        # Windows finds no file whose path is too long.
        saved._link = lambda path: None if "a.conf" in path else ""
        with mock.patch.object(os, "name", "nt"):
            m = saved.match("/etc/ssh/*")
        self.assertEqual([p.replace(os.sep, "/") for p in m.files],
                         ["/copy/etc/ssh/b.conf"])
        self.assertEqual(m.reasons, [
            "a.conf is in the folder but cannot be opened",
            "b.conf. is a name that Windows cannot open"])


class JunctionTests(TreeCase):
    """A folder scan does not leave the folder that was named. On Windows
    a junction can be made without extra rights, elsewhere a link.
    """

    def _join(self, target, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            if os.name == "nt":
                import _winapi
                _winapi.CreateJunction(target, path)
                self.addCleanup(os.rmdir, path)
            else:
                os.symlink(target, path)
        except (OSError, ImportError, AttributeError):
            self.skipTest("no link can be made here")

    def test_a_drop_in_folder_that_leads_outside(self):
        self.write({"/other/x.conf": "PermitEmptyPasswords yes\n",
                    "/saved/b/sshd_config": "PermitEmptyPasswords yes\n",
                    "/saved/a/sshd_config": DROP_INS + HEALTHY})
        saved = os.path.join(self.top, "saved")
        self._join(os.path.join(self.top, "other"),
                   os.path.join(saved, "a", "sshd_config.d"))
        for root in (None, saved):
            for main in (True, False):
                with self.subTest(root=root, main=main):
                    if not main:
                        self.write({"/saved/a/sshd_config": "x\0"})
                    r = self.scan(saved, root=root)
                    # Nothing from the folder outside, and the other
                    # server is still judged.
                    self.assertEqual(
                        [os.path.relpath(f.path, saved) for f in r.findings
                         if f.rule_id == "SSH-003"],
                        [os.path.join("b", "sshd_config")])
                    self.assertNotIn(
                        "x.conf", [os.path.basename(p) for p in r.files])
                    self.assertTrue(
                        r.includes_not_followed or not main, r)
                    self.write({"/saved/a/sshd_config": DROP_INS + HEALTHY})


class RealLinkTests(TreeCase):
    def setUp(self):
        super().setUp()
        self.write({"sshd_config": DROP_INS + HEALTHY,
                    "/srv/site.conf": "PermitEmptyPasswords yes\n",
                    "sshd_config.d/10.conf": "MaxSessions 3\n"})
        try:
            os.symlink("/srv/site.conf", self.path("sshd_config.d/20.conf"))
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("symbolic links cannot be made here")

    def test_a_link_to_an_absolute_path(self):
        r = self.scan()
        self.assertEqual((r.verdict, r.findings), (Verdict.UNKNOWN, []))
        self.assertEqual(r.files_scanned, 2)
        self.assertIn("20.conf: this leads outside",
                      r.includes_not_followed[0].reason)
        r = self.scan(self.ssh)
        self.assertEqual(r.files_not_loaded, [])
        r = self.scan(root=self.top)
        self.assertEqual(self.brief(r, "SSH-000", "SSH-003"), [
            ("SSH-003", "HIGH", "site.conf", 1)])
        self.assertEqual(r.includes_not_followed, [])

    def test_a_scan_opens_no_link_that_leads_outside(self):
        self.write({"/other": "PermitEmptyPasswords yes\n",
                    "/saved/c/sshd_config": "PermitEmptyPasswords yes\n"})
        saved = os.path.join(self.top, "saved")
        outside = os.path.join(self.top, "other")
        os.makedirs(os.path.join(saved, "a"))
        os.makedirs(os.path.join(saved, "b", "sshd_config.d"))
        os.symlink(outside, os.path.join(saved, "a", "sshd_config"))
        os.symlink(outside, os.path.join(saved, "b", "sshd_config.d", "1.conf"))
        os.symlink("1.conf", os.path.join(saved, "b", "sshd_config.d", "2.conf"))
        for root in (None, saved):
            with self.subTest(root=root):
                r = self.scan(saved, root=root)
                self.assertEqual(
                    [os.path.relpath(f.path, saved) for f in r.findings
                     if f.rule_id == "SSH-003"],
                    [os.path.join("c", "sshd_config")])
                self.assertEqual(
                    sorted(os.path.relpath(f.path, saved) for f in r.findings
                           if f.rule_id == "SSH-000"),
                    [os.path.join("a", "sshd_config"),
                     os.path.join("b", "sshd_config.d", "1.conf"),
                     os.path.join("b", "sshd_config.d", "2.conf")])
        # A file that is named itself is opened.
        r = self.scan(os.path.join(saved, "a", "sshd_config"))
        self.assertEqual(len(self.brief(r, "SSH-003")), 1)

    def test_a_scan_names_a_folder_that_leads_outside(self):
        self.write({"/saved/a/sshd_config": HEALTHY,
                    "/saved/x/y": "", "/other/z": "",
                    "/other/b/sshd_config": "PermitEmptyPasswords yes\n",
                    "/other/c/sshd_config.d/1": "PermitEmptyPasswords yes\n"})
        saved = os.path.join(self.top, "saved")
        other = os.path.join(self.top, "other")
        for name, target in (("inside", "a"), ("nothing", other)):
            os.symlink(target, os.path.join(saved, name))
        r = self.scan(saved)
        self.assertEqual((r.verdict, r.findings), (Verdict.HEALTHY, []))
        os.symlink(os.path.join(other, "b"), os.path.join(saved, "b"))
        os.symlink(os.path.join(other, "c", "sshd_config.d"),
                   os.path.join(saved, "x", "sshd_config.d"))
        os.symlink(os.path.join(other, "c", "sshd_config.d"),
                   os.path.join(saved, "a", "sshd_config.d"))
        r = self.scan(saved)
        # The main file in the folder a does not load its sshd_config.d.
        self.assertEqual(
            self.brief(r), [("SSH-000", "HIGH", "b", 0),
                            ("SSH-000", "HIGH", "sshd_config.d", 0)])
        self.assertIn("x", r.findings[1].path.split(os.sep))
        self.assertIn("leads outside", r.findings[0].message)
        # In a copy of a file system these links lead to nothing.
        r = self.scan(saved, root=saved)
        self.assertEqual((r.verdict, r.findings), (Verdict.HEALTHY, []))

    def test_a_link_to_a_file_that_was_not_saved(self):
        # Some packages put such a link into the folder.
        os.remove(self.path("sshd_config.d/20.conf"))
        os.symlink("/usr/lib/x/20.conf", self.path("sshd_config.d/20.conf"))
        r = self.scan(root=self.top)
        self.assertEqual((r.verdict, r.findings), (Verdict.UNKNOWN, []))
        self.assertIn("20.conf is a link to /usr/lib/x/20.conf, which is not"
                      " there", r.includes_not_followed[0].reason)

    def test_the_main_file_can_be_a_link_in_the_copy(self):
        self.write({"/usr/share/sshd_config": "PermitEmptyPasswords yes\n"})
        os.remove(self.main)
        os.symlink("/usr/share/sshd_config", self.main)
        rc, out, _err = support.run_cli(["--root", self.top])
        self.assertEqual(rc, 2)
        self.assertIn("SSH-003", out)
        # Next to it the file is not taken for a second configuration.
        self.write({"a/sshd_config.real": "PermitEmptyPasswords yes\n"})
        os.symlink("sshd_config.real", self.path("a/sshd_config"))
        r = self.scan(self.path("a"))
        self.assertEqual(
            self.brief(r, "SSH-003"), [("SSH-003", "HIGH", "sshd_config", 1)])
        # A folder is looked up in the copy, too.
        self.write({"/data/ssh/sshd_config": "PermitEmptyPasswords yes\n"})
        os.symlink("/data/ssh", os.path.join(self.top, "ssh"))
        r = self.scan(os.path.join(self.top, "ssh"), root=self.top)
        self.assertEqual(
            self.brief(r, "SSH-003"), [("SSH-003", "HIGH", "sshd_config", 1)])
        # If its target was not saved, no other file takes its place.
        os.remove(os.path.join(self.top, "usr", "share", "sshd_config"))
        self.write({"/usr/etc/ssh/sshd_config": HEALTHY})
        rc, out, _err = support.run_cli(["--root", self.top])
        self.assertEqual(rc, 2)
        self.assertIn("which is not there", out)
        self.assertIn("files=0 ", out)

    def test_a_pipe_is_not_opened(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no named pipes here")
        os.mkfifo(self.path("sshd_config.d/30.conf"))
        r = self.scan()
        self.assertIn("is not a regular file", str(r.includes_not_followed))
        os.remove(self.main)
        os.mkfifo(self.main)
        r = self.scan(self.ssh)
        self.assertEqual(
            sorted(f.path for f in r.findings
                   if "is not a regular file" in f.message),
            [self.main, self.path("sshd_config.d/30.conf")])
        r = self.scan(root=self.top)
        self.assertIn("is not a regular file", r.findings[0].message)


class WildcardTests(unittest.TestCase):
    def test_a_question_mark_is_one_byte(self):
        name = "\u00e4.conf"
        files = {"/copy/etc/ssh/" + name: "x"}
        for pattern, want in (("?.conf", 0), ("??.conf", 1), ("*.conf", 1),
                              (name, 1)):
            with self.subTest(pattern=ascii(pattern)):
                m = FakeSaved(files).match("/etc/ssh/" + pattern)
                self.assertEqual(len(m.files), want)

    def test_the_time_does_not_explode(self):
        tests, wild = include._wildcards("*a" * 100 + "b")
        self.assertTrue(wild)
        start = time.perf_counter()
        self.assertFalse(include.wildcard_match("a" * 255, tests))
        self.assertLess(time.perf_counter() - start, 5)

    def test_stars_and_names(self):
        for pattern, name, want in (
                ("50*.conf", "50.conf", True), ("*", "", True),
                ("*50*", "50", True), ("**.conf", "a.conf", True),
                ("a*b*c", "abbbc", True), ("a*b*c", "abbbd", False),
                ("?*", "a", True), ("?*", "", False), ("a?", "a", False)):
            with self.subTest(pattern=pattern, name=name):
                tests, _wild = include._wildcards(pattern)
                self.assertEqual(include.wildcard_match(name, tests), want)

    def test_brackets(self):
        for pattern, yes, no in (
                ("[ab]", "ab", "c"), ("[!ab]", "c]", "ab"),
                ("[^ab]", "ab^", "c"),
                ("[]a]", "]a", "b"), ("[a-c-]", "abc-", "d"),
                ("[\\]a]", "]a", "\\"), ("[z-a]", "", "az"),
                ("\\*", "*", "a"), ("[[]", "[", "a")):
            tests, _wild = include._wildcards(pattern)
            for ch in yes + no:
                with self.subTest(pattern=pattern, ch=ch):
                    self.assertEqual(
                        include.wildcard_match(ch, tests), ch in yes)
        for pattern in ("[a", "a[", "x\\"):  # no bracket, no wildcard
            tests, wild = include._wildcards(pattern)
            self.assertFalse(wild)
            self.assertTrue(include.wildcard_match(pattern, tests))


if __name__ == "__main__":
    unittest.main()
