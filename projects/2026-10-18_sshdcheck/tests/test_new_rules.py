"""SSH-017 to SSH-026: each has cases that fire and cases that do not."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import unittest

from sshdcheck import include
from sshdcheck.rules import REGISTRY
from sshdcheck.scanner import scan_file
from sshdcheck.types import Options

from tests.support import run_cli, scan_string


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(PKG_DIR, "README.md")
PAM = "UsePAM yes\nPasswordAuthentication no\n"


class RuleCase(unittest.TestCase):
    rule = ""

    def found(self, text):
        return [
            (f.severity.value, f.line)
            for f in scan_string(text, Options(include_info=True))
            if f.rule_id == self.rule]

    def message(self, text):
        return [
            f.message for f in scan_string(text, Options(include_info=True))
            if f.rule_id == self.rule][0]

    def check(self, cases):
        for text, want in cases:
            with self.subTest(text=text):
                self.assertEqual(self.found(text), want)


class Ssh017Tests(RuleCase):
    rule = "SSH-017"

    def test_passwords_through_pam(self):
        self.check((
            (PAM, [("HIGH", 0)]),
            (PAM + "KbdInteractiveAuthentication yes\n", [("HIGH", 3)]),
            (PAM + "ChallengeResponseAuthentication yes\n", [("HIGH", 3)]),
            (PAM + "AuthenticationMethods any\n", [("HIGH", 0)]),
            (PAM + "AuthenticationMethods keyboard-interactive:pam\n",
             [("HIGH", 0)]),
            (PAM + "AuthenticationMethods publickey keyboard-interactive\n",
             [("HIGH", 0)]),
            # A value that sshd does not know: it is not "no".
            (PAM + "KbdInteractiveAuthentication perhaps\n", [("HIGH", 3)]),
        ))

    def test_what_switches_them_off(self):
        self.check((
            (PAM + "KbdInteractiveAuthentication no\n", []),
            (PAM + "ChallengeResponseAuthentication no\n", []),
            (PAM + "SKeyAuthentication no\n", []),
            (PAM + "AuthenticationMethods publickey\n", []),
            # A key first, then PAM: the usual second factor.
            (PAM + "AuthenticationMethods publickey,keyboard-interactive\n",
             []),
            (PAM + "AuthenticationMethods publickey,password"
                   " publickey,keyboard-interactive:pam\n", []),
            ("UsePAM no\nPasswordAuthentication no\n", []),
        ))

    def test_without_use_pam_the_default_of_the_system_counts(self):
        text = "PasswordAuthentication no\n"
        self.check((
            (text, [("INFO", 0)]),
            (text + "KbdInteractiveAuthentication yes\n", [("INFO", 2)]),
            (text + "KbdInteractiveAuthentication no\n", []),
            (text + "AuthenticationMethods publickey\n", []),
        ))
        self.assertIn("UsePAM is yes by default", self.message(text))

    def test_ssh_002_reports_the_others(self):
        self.check((
            ("UsePAM yes\n", []),
            ("UsePAM yes\nPasswordAuthentication yes\n", []),
        ))

    def test_the_first_of_both_names_counts(self):
        text = PAM + "ChallengeResponseAuthentication yes\n" \
            "KbdInteractiveAuthentication no\n"
        self.assertEqual(self.found(text), [("HIGH", 3)])
        self.assertIn("ChallengeResponseAuthentication is an old name for it",
                      self.message(text))

    def test_the_hint_is_right(self):
        def hint(text):
            return [f.hint for f in scan_string(text)
                    if f.rule_id == self.rule][0]

        self.assertIn(
            "set AuthenticationMethods publickey,keyboard-interactive instead",
            hint(PAM))
        self.assertIn("before OpenSSH 8.7", hint(PAM))
        self.assertNotIn(" out of ", hint(PAM + "AuthenticationMethods any\n"))
        # sshd does not start if a listed method is switched off.
        self.assertIn(
            "take keyboard-interactive out of AuthenticationMethods in line 3",
            hint(PAM + "AuthenticationMethods keyboard-interactive\n"))


class Ssh018Tests(RuleCase):
    rule = "SSH-018"

    def test_values(self):
        self.check((
            ("PermitUserEnvironment yes\n", [("MEDIUM", 1)]),
            ("PermitUserEnvironment LANG,LC_*\n", [("MEDIUM", 1)]),
            ("PermitUserEnvironment no\n", []),
            ("", []),
        ))

    def test_a_list_allows_only_the_names_in_it(self):
        for value, preload in (
                ("yes", True), ("*", True), ("LANG,LD_*", True),
                ("LANG,LC_*", False), ("*,!LD_*", False)):
            with self.subTest(value=value):
                message = self.message("PermitUserEnvironment " + value + "\n")
                self.assertEqual("LD_PRELOAD" in message, preload)


class ForwardingTests(RuleCase):
    def test_tcp_forwarding(self):
        self.rule = "SSH-019"
        self.check((
            ("", [("INFO", 0)]),
            ("DisableForwarding no\n", [("INFO", 0)]),
            ("AllowTcpForwarding yes\n", [("MEDIUM", 1)]),
            ("AllowTcpForwarding all\n", [("MEDIUM", 1)]),
            ("AllowTcpForwarding local\n", [("MEDIUM", 1)]),
            ("AllowTcpForwarding remote\n", [("MEDIUM", 1)]),
            ("AllowTcpForwarding no\n", []),
            ("AllowTcpForwarding yes\nDisableForwarding yes\n", []),
        ))
        self.assertIn("reach other hosts",
                      self.message("AllowTcpForwarding local\n"))
        self.assertIn("open ports on this server",
                      self.message("AllowTcpForwarding remote\n"))

    def test_gateway_ports(self):
        self.rule = "SSH-020"
        self.check((
            ("GatewayPorts yes\n", [("MEDIUM", 1)]),
            ("GatewayPorts clientspecified\n", [("MEDIUM", 1)]),
            ("GatewayPorts yes\nAllowTcpForwarding remote\n", [("MEDIUM", 1)]),
            ("GatewayPorts no\n", []),
            ("", []),
            # Without remote forwardings there is no port to open.
            ("GatewayPorts yes\nAllowTcpForwarding no\n", []),
            ("GatewayPorts yes\nAllowTcpForwarding local\n", []),
            ("GatewayPorts yes\nDisableForwarding yes\n", []),
        ))

    def test_permit_tunnel(self):
        self.rule = "SSH-021"
        self.check((
            ("PermitTunnel yes\n", [("MEDIUM", 1)]),
            ("PermitTunnel point-to-point\n", [("MEDIUM", 1)]),
            ("PermitTunnel ethernet\n", [("MEDIUM", 1)]),
            ("PermitTunnel no\n", []),
            ("", []),
            # Before OpenSSH 10.4, DisableForwarding did not stop tunnels.
            ("PermitTunnel yes\nDisableForwarding yes\n", [("MEDIUM", 1)]),
        ))
        for version, text in (
                ("10.4", "PermitTunnel yes\n"), ("10.0", "X11Forwarding yes\n")):
            self.rule = "SSH-021" if "Tunnel" in text else "SSH-005"
            part = "DisableForwarding stops it only since OpenSSH " + version
            self.assertNotIn(part, self.message(text))
            self.assertIn(part, self.message(text + "DisableForwarding yes\n"))

    def test_x11_is_reported_beside_disable_forwarding(self):
        # Before OpenSSH 10.0, DisableForwarding did not stop X11.
        self.rule = "SSH-005"
        self.check((
            ("X11Forwarding yes\nDisableForwarding yes\n", [("MEDIUM", 1)]),
        ))


class Ssh022Tests(RuleCase):
    rule = "SSH-022"

    def test_values(self):
        fires = [("MEDIUM", 1)]
        self.check((
            ("", [("MEDIUM", 0)]),
            ("MaxStartups 10:30:60\n", []),
            ("MaxStartups 5:50:20\n", []),
            ("MaxStartups 5\n", []),
            ("MaxStartups 10\n", []),
            ("MaxStartups 11\n", fires),
            ("MaxStartups 30\n", fires),
            ("MaxStartups 10:30:100\n", fires),
            ("MaxStartups 10:29:60\n", fires),
            ("MaxStartups 11:30:60\n", fires),
            ("MaxStartups 10:30:61\n", fires),
            ("MaxStartups 10:30\n", fires),
            ("MaxStartups ten\n", fires),
            ("MaxStartups\n", fires),
            ("MaxStartups 9999999999999999999999\n", fires),
        ))

    def test_the_first_and_the_last_line_are_judged(self):
        # Up to OpenSSH 10.0 the last line counts, later the first one.
        good, weak = "MaxStartups 10:30:60\n", "MaxStartups 99\n"
        self.check((
            (weak + good, [("MEDIUM", 1)]),
            (good + weak, [("MEDIUM", 2)]),
            (weak + good + weak, [("MEDIUM", 1), ("MEDIUM", 3)]),
            (good + weak + good, []),
            (good + "Match all\n" + weak, [("MEDIUM", 3)]),
        ))
        self.rule = "SSH-016"
        self.assertEqual(self.found(good + weak), [("MEDIUM", 2)])
        self.assertIn("up to OpenSSH 10.0 the last line counts",
                      self.message(good + weak))

    def test_the_message_names_each_part(self):
        self.assertEqual(
            self.message("MaxStartups 20:10:200\n"),
            "MaxStartups is 20:10:200: start is 20 (threshold 10), full is"
            " 200 (threshold 60), rate is 10 (at least 30 is expected)")


class Ssh023Tests(RuleCase):
    rule = "SSH-023"

    def test_values(self):
        self.check((
            ("MaxSessions 11\n", [("INFO", 1)]),
            ("MaxSessions many\n", [("INFO", 1)]),
            ("MaxSessions 10\n", []),
            ("MaxSessions 0\n", []),
            ("", []),
        ))


class Ssh024Tests(RuleCase):
    rule = "SSH-024"

    def test_values(self):
        self.check([("", [("INFO", 0)])] + [
            (name + " x\n", []) for name in
            ("AllowUsers", "AllowGroups", "DenyUsers", "DenyGroups")])
        self.check([
            ("Match all\nAllowUsers x\n", []),
            ("Match User y\nAllowUsers x\n", [("INFO", 0)]),
            ("AllowUsers *\n", [("INFO", 0)]),
            ("AllowUsers a\nAllowUsers b *\n", [("INFO", 0)]),
            ("AllowUsers *\nAllowGroups x\n", []),
            ("AllowUsers *\nDenyUsers x\n", []),
            ("AllowUsers *\nMatch all\nAllowUsers x\n", []),
            ("AllowUsers x\nMatch all\nAllowUsers *\n", [("INFO", 0)])])


class Ssh025Tests(RuleCase):
    rule = "SSH-025"

    def test_every_list(self):
        for keyword in (
                "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms",
                "PubkeyAcceptedKeyTypes", "HostbasedAcceptedAlgorithms",
                "HostbasedAcceptedKeyTypes", "CASignatureAlgorithms"):
            self.check((
                (keyword + " ssh-rsa\n", [("HIGH", 1)]),
                (keyword + " ssh-ed25519,ssh-dss\n", [("HIGH", 1)]),
                (keyword + " +ssh-rsa\n", [("HIGH", 1)]),
                (keyword + " ^ssh-rsa-cert-v01@openssh.com\n",
                 [("HIGH", 1)]),
                # Wildcards are allowed in these lists.
                (keyword + " *\n", [("HIGH", 1)]),
                (keyword + " +ssh-r?a\n", [("HIGH", 1)]),
                (keyword + " ssh-*\n", [("HIGH", 1)]),
                (keyword + " -ssh-rsa\n", []),
                (keyword + " -ssh-rsa,ssh-dss\n", []),
                (keyword + " rsa-sha2-512,rsa-sha2-256,ssh-ed25519\n", []),
                (keyword + " rsa-*,ssh-ed*\n", []),
            ))
        self.check((("", []),))


class Ssh026Tests(RuleCase):
    rule = "SSH-026"

    def test_values(self):
        self.check((
            ("StrictModes no\n", [("MEDIUM", 1)]),
            ("StrictModes yes\n", []),
            ("", []),
        ))


class DocumentTests(unittest.TestCase):
    """The README, the rule table and the examples say the same."""

    def test_every_rule_has_a_row_and_no_row_is_left_over(self):
        with open(README, encoding="ascii") as f:
            rows = [
                line.split("|") for line in f
                if line.startswith("| SSH-")]
        self.assertEqual(
            [row[1].strip() for row in rows], [r.id for r in REGISTRY])
        for row, rule in zip(rows, REGISTRY):
            self.assertIn(rule.severity.value, row[2], rule.id)

    def _samples(self):
        with open(README, encoding="ascii") as f:
            blocks = re.findall(
                r"\n```\n\$ python -m sshdcheck (.*?)\n(.*?)```\n",
                f.read(), re.S)
        return dict(blocks)

    def test_the_sample_output_is_what_the_tool_prints(self):
        samples = self._samples()
        self.assertEqual(sorted(samples), [
            "examples/cloud_image", "saved/etc/ssh/sshd_config"])
        folder = tempfile.mkdtemp(prefix="sshdcheck_doc_")
        self.addCleanup(shutil.rmtree, folder, True)
        os.makedirs(os.path.join(folder, "saved", "etc", "ssh"))
        shutil.copy(
            os.path.join(PKG_DIR, "examples", "cloud_image", "sshd_config"),
            os.path.join(folder, "saved", "etc", "ssh"))
        self.addCleanup(os.chdir, os.getcwd())
        for path, want in samples.items():
            with self.subTest(path=path):
                os.chdir(PKG_DIR if path.startswith("examples") else folder)
                _rc, out, _err = run_cli([path])
                self.assertEqual(out.replace(os.sep, "/"), want)

    def test_the_limits_are_the_documented_ones(self):
        with open(README, encoding="ascii") as f:
            text = " ".join(f.read().split())
        self.assertIn(
            "stops at %d included files, %d MB of included text or %d names"
            % (include.MAX_FILES, include.MAX_TEXT // 1024 // 1024,
               include.MAX_NAMES), text)
        self.assertIn("up to %d levels deep" % include.MAX_DEPTH, text)

    def test_the_number_of_rules_is_stated_everywhere(self):
        self.assertEqual(len(REGISTRY), 26)
        for name in ("project.json", "pyproject.toml"):
            with open(os.path.join(PKG_DIR, name), encoding="ascii") as f:
                self.assertIn("26 posture defects", f.read())

    def test_the_weak_example_shows_every_rule_that_it_can(self):
        path = os.path.join(PKG_DIR, "examples", "weak_sshd_config")
        r = scan_file(path, Options(include_info=True))
        # SSH-016 needs a repetition, and SSH-017 a file in which
        # PasswordAuthentication is no.
        self.assertEqual(
            {rule.id for rule in REGISTRY} - {f.rule_id for f in r.findings},
            {"SSH-016", "SSH-017"})


if __name__ == "__main__":
    unittest.main()
