"""Rule-level tests - one focused suite per rule in REGISTRY."""

from __future__ import annotations

import re
import unittest
from unittest import mock

from sshdcheck import rules
from sshdcheck.parse import parse_text
from sshdcheck.rules import REGISTRY, Rule, run_all
from sshdcheck.types import Options, Severity

from tests.support import fixture_path, scan_string, rule_ids


def _of(rule_id, text, options=Options(include_info=True)):
    """(severity, message) of every finding of one rule."""
    return [(f.severity, f.message) for f in scan_string(text, options)
            if f.rule_id == rule_id]


def _severities(rule_id, text):
    return [severity for severity, _message in _of(rule_id, text)]


def _fixture(name):
    with open(fixture_path(name), "r", encoding="utf-8") as f:
        return f.read()


class Ssh001Tests(unittest.TestCase):
    def test_yes_fires_high(self):
        f = scan_string("PermitRootLogin yes\n")
        self.assertIn("SSH-001", rule_ids(f))
        self.assertEqual(f[0].severity, Severity.HIGH)

    def test_absent_fires_high(self):
        self.assertIn("SSH-001", rule_ids(scan_string("")))

    def test_prohibit_password_is_medium(self):
        f = [x for x in scan_string("PermitRootLogin prohibit-password\n")
             if x.rule_id == "SSH-001"]
        self.assertTrue(f)
        self.assertEqual(f[0].severity, Severity.MEDIUM)

    def test_no_is_clean(self):
        self.assertNotIn("SSH-001", rule_ids(scan_string("PermitRootLogin no\n")))

    def test_forced_commands_only_is_clean(self):
        text = "PermitRootLogin forced-commands-only\n"
        self.assertNotIn("SSH-001", rule_ids(scan_string(text)))

    def test_forced_commands_only_is_info(self):
        self.assertEqual(
            _severities("SSH-001", "PermitRootLogin forced-commands-only\n"),
            [Severity.INFO])


class Ssh002Tests(unittest.TestCase):
    def test_yes_fires_high(self):
        f = scan_string("PasswordAuthentication yes\n")
        self.assertIn("SSH-002", rule_ids(f))

    def test_absent_fires_high(self):
        self.assertIn("SSH-002", rule_ids(scan_string("")))

    def test_no_is_clean(self):
        self.assertNotIn(
            "SSH-002",
            rule_ids(scan_string("PasswordAuthentication no\n")))

    def test_ways_to_write_no_are_clean(self):
        for text in (
            "PasswordAuthentication=no\n",
            "PasswordAuthentication = no\n",
            'PasswordAuthentication "no"\n',
            "PasswordAuthentication no # note\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(_of("SSH-002", text), [])

    def test_authentication_methods_without_a_password_is_clean(self):
        for methods in (
            "publickey",
            "publickey,publickey hostbased",
            '"publickey" "gssapi-with-mic"',
        ):
            with self.subTest(methods=methods):
                self.assertEqual(
                    _of("SSH-002", "authenticationmethods " + methods + "\n"),
                    [])

    def test_authentication_methods_with_a_password_still_fires(self):
        for methods in (
            "any",
            "publickey,password",
            "publickey password",
            "publickey keyboard-interactive:pam",
            "",
        ):
            with self.subTest(methods=methods):
                self.assertEqual(
                    _severities(
                        "SSH-002", "AuthenticationMethods " + methods + "\n"),
                    [Severity.HIGH])

    def test_explicit_yes_fires_despite_authentication_methods(self):
        text = "AuthenticationMethods publickey\nPasswordAuthentication yes\n"
        self.assertEqual(_severities("SSH-002", text), [Severity.HIGH])


class Ssh003Tests(unittest.TestCase):
    def test_yes_fires(self):
        self.assertIn(
            "SSH-003",
            rule_ids(scan_string("PermitEmptyPasswords yes\n")))

    def test_absent_is_clean(self):
        self.assertNotIn("SSH-003", rule_ids(scan_string("")))

    def test_comment_after_the_value_does_not_hide_it(self):
        for rule_id, keyword in (
            ("SSH-003", "PermitEmptyPasswords"),
            ("SSH-005", "X11Forwarding"),
            ("SSH-009", "HostbasedAuthentication"),
        ):
            with self.subTest(keyword=keyword):
                self.assertIn(rule_id, rule_ids(
                    scan_string(keyword + " yes # temporary\n")))


class Ssh004Tests(unittest.TestCase):
    def test_protocol_one_fires(self):
        self.assertIn("SSH-004", rule_ids(scan_string("Protocol 2,1\n")))

    def test_protocol_two_only_is_clean(self):
        self.assertNotIn("SSH-004", rule_ids(scan_string("Protocol 2\n")))


class Ssh005Tests(unittest.TestCase):
    def test_x11_yes_fires(self):
        self.assertIn("SSH-005", rule_ids(scan_string("X11Forwarding yes\n")))

    def test_x11_no_is_clean(self):
        self.assertNotIn(
            "SSH-005", rule_ids(scan_string("X11Forwarding no\n")))


class Ssh006Tests(unittest.TestCase):
    def test_six_fires(self):
        self.assertIn("SSH-006", rule_ids(scan_string("MaxAuthTries 6\n")))

    def test_four_is_clean(self):
        self.assertNotIn("SSH-006", rule_ids(scan_string("MaxAuthTries 4\n")))

    def test_absent_fires(self):
        self.assertIn("SSH-006", rule_ids(scan_string("")))

    def test_non_integer_fires(self):
        self.assertIn(
            "SSH-006", rule_ids(scan_string("MaxAuthTries banana\n")))


class Ssh007Tests(unittest.TestCase):
    def test_long_grace_time_fires(self):
        self.assertIn(
            "SSH-007", rule_ids(scan_string("LoginGraceTime 300\n")))

    def test_zero_fires_high(self):
        f = [x for x in scan_string("LoginGraceTime 0\n")
             if x.rule_id == "SSH-007"]
        self.assertTrue(f)
        self.assertEqual(f[0].severity, Severity.HIGH)

    def test_sixty_seconds_is_clean(self):
        self.assertNotIn(
            "SSH-007", rule_ids(scan_string("LoginGraceTime 60\n")))

    def test_time_spec_minutes_parses(self):
        # 1m = 60s = clean
        self.assertNotIn(
            "SSH-007", rule_ids(scan_string("LoginGraceTime 1m\n")))
        # 2m = 120s = fires
        self.assertIn(
            "SSH-007", rule_ids(scan_string("LoginGraceTime 2m\n")))


class Ssh008Tests(unittest.TestCase):
    def test_absent_interval_fires(self):
        self.assertIn("SSH-008", rule_ids(scan_string("")))

    def test_zero_interval_fires(self):
        text = "ClientAliveInterval 0\n"
        self.assertIn("SSH-008", rule_ids(scan_string(text)))

    def test_high_count_fires(self):
        text = (
            "ClientAliveInterval 300\n"
            "ClientAliveCountMax 10\n"
        )
        self.assertIn("SSH-008", rule_ids(scan_string(text)))

    def test_good_values_are_clean(self):
        text = (
            "ClientAliveInterval 300\n"
            "ClientAliveCountMax 3\n"
        )
        self.assertNotIn("SSH-008", rule_ids(scan_string(text)))

    def test_unparseable_interval_fires(self):
        # Parity with SSH-006 / SSH-007: an unparseable value is a
        # posture defect, not silently clean.
        text = (
            "ClientAliveInterval banana\n"
            "ClientAliveCountMax 3\n"
        )
        f = [x for x in scan_string(text) if x.rule_id == "SSH-008"]
        self.assertTrue(f)
        self.assertIn("not a parseable duration", f[0].message)

    def test_unparseable_count_fires(self):
        text = (
            "ClientAliveInterval 300\n"
            "ClientAliveCountMax banana\n"
        )
        f = [x for x in scan_string(text) if x.rule_id == "SSH-008"]
        self.assertTrue(f)
        self.assertIn("not an integer", f[0].message)

    def test_zero_count_fires_even_with_healthy_interval(self):
        # sshd_config(5) is explicit: a zero ClientAliveCountMax
        # "disables connection termination." The operator who sets a
        # short interval and a zero count has a hardened-looking file
        # that in fact defeats the whole mechanism. Pre-fix regression:
        # this shape returned ZERO SSH-008 findings.
        text = (
            "ClientAliveInterval 300\n"
            "ClientAliveCountMax 0\n"
        )
        f = [x for x in scan_string(text) if x.rule_id == "SSH-008"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, Severity.MEDIUM)
        self.assertIn("ClientAliveCountMax is 0", f[0].message)
        self.assertIn("disabling connection termination", f[0].message)
        self.assertEqual(f[0].directive, "ClientAliveCountMax")

    def test_zero_count_composes_with_zero_interval(self):
        # Composition pin: two independent defects fire two findings.
        text = (
            "ClientAliveInterval 0\n"
            "ClientAliveCountMax 0\n"
        )
        f = [x for x in scan_string(text) if x.rule_id == "SSH-008"]
        self.assertEqual(len(f), 2)
        directives = sorted(x.directive for x in f)
        self.assertEqual(
            directives,
            ["ClientAliveCountMax", "ClientAliveInterval"],
        )

    def test_count_one_is_clean(self):
        # Boundary pin: 1 is a positive value <= 3 and is not the
        # disabled-termination case, so the zero-branch must not fire.
        text = (
            "ClientAliveInterval 300\n"
            "ClientAliveCountMax 1\n"
        )
        self.assertNotIn("SSH-008", rule_ids(scan_string(text)))


class Ssh009Tests(unittest.TestCase):
    def test_hostbased_yes_fires(self):
        self.assertIn(
            "SSH-009",
            rule_ids(scan_string("HostbasedAuthentication yes\n")))

    def test_hostbased_no_is_clean(self):
        self.assertNotIn(
            "SSH-009",
            rule_ids(scan_string("HostbasedAuthentication no\n")))


class Ssh010Tests(unittest.TestCase):
    def test_no_fires(self):
        self.assertIn("SSH-010", rule_ids(scan_string("IgnoreRhosts no\n")))

    def test_absent_fires(self):
        self.assertIn("SSH-010", rule_ids(scan_string("")))

    def test_yes_is_clean(self):
        self.assertNotIn(
            "SSH-010", rule_ids(scan_string("IgnoreRhosts yes\n")))

    def test_shosts_only_fires(self):
        self.assertEqual(
            _severities("SSH-010", "IgnoreRhosts shosts-only\n"),
            [Severity.MEDIUM])


class Ssh011Tests(unittest.TestCase):
    def test_cbc_cipher_fires_high(self):
        f = [x for x in scan_string("Ciphers aes128-cbc\n")
             if x.rule_id == "SSH-011"]
        self.assertTrue(f)
        self.assertEqual(f[0].severity, Severity.HIGH)

    def test_arcfour_fires(self):
        self.assertIn("SSH-011", rule_ids(scan_string("Ciphers arcfour\n")))

    def test_modern_set_is_clean(self):
        text = (
            "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n"
        )
        self.assertNotIn("SSH-011", rule_ids(scan_string(text)))

    def test_prefix_modifier_is_info_only(self):
        self.assertEqual(
            _severities("SSH-011", "Ciphers -aes128-cbc\n"), [Severity.INFO])

    def test_equals_sign_does_not_hide_the_list(self):
        self.assertEqual(
            _severities("SSH-011", "Ciphers=3des-cbc\n"), [Severity.HIGH])

    def test_every_weak_cipher_is_high(self):
        for name in (
            "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
            "rijndael-cbc@lysator.liu.se", "blowfish-cbc", "cast128-cbc",
            "arcfour", "arcfour128", "arcfour256",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    _severities("SSH-011", "Ciphers " + name + "\n"),
                    [Severity.HIGH])

    def test_unknown_cipher_is_medium(self):
        self.assertEqual(
            _severities("SSH-011", "Ciphers made-up-cipher\n"),
            [Severity.MEDIUM])


class Ssh012Tests(unittest.TestCase):
    def test_md5_fires_high(self):
        self.assertIn("SSH-012", rule_ids(scan_string("MACs hmac-md5\n")))

    def test_umac64_fires(self):
        self.assertIn(
            "SSH-012",
            rule_ids(scan_string("MACs umac-64@openssh.com\n")))

    def test_modern_set_is_clean(self):
        self.assertNotIn(
            "SSH-012",
            rule_ids(scan_string("MACs hmac-sha2-512-etm@openssh.com\n")))

    def test_every_weak_family_is_high(self):
        for name in (
            "hmac-md5", "hmac-md5-96-etm@openssh.com", "hmac-sha1",
            "hmac-sha1-96", "hmac-sha1-etm@openssh.com", "hmac-ripemd160",
            "hmac-ripemd160@openssh.com", "umac-64-etm@openssh.com",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    _severities("SSH-012", "MACs " + name + "\n"),
                    [Severity.HIGH])

    def test_a_missing_line_is_info(self):
        # The default list holds umac-64 and hmac-sha1.
        self.assertEqual(_severities("SSH-012", ""), [Severity.INFO])

    def test_unknown_mac_is_medium(self):
        self.assertEqual(
            _severities("SSH-012", "MACs hmac-sha3-512\n"),
            [Severity.MEDIUM])


class Ssh013Tests(unittest.TestCase):
    def test_group1_sha1_fires_high(self):
        self.assertIn(
            "SSH-013",
            rule_ids(scan_string("KexAlgorithms diffie-hellman-group1-sha1\n")))

    def test_curve25519_is_clean(self):
        self.assertNotIn(
            "SSH-013",
            rule_ids(scan_string("KexAlgorithms curve25519-sha256\n")))

    def test_every_weak_method_is_high(self):
        for name in (
            "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1", "rsa1024-sha1",
            "gss-group1-sha1-x", "gss-group14-sha1-x", "gss-gex-sha1-x",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    _severities("SSH-013", "KexAlgorithms " + name + "\n"),
                    [Severity.HIGH])

    def test_unknown_method_is_medium(self):
        for name in (
            "curve448-sha512", "diffie-hellman-group15-sha512",
            "rsa2048-sha256",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    _severities("SSH-013", "KexAlgorithms " + name + "\n"),
                    [Severity.MEDIUM])

    def test_weak_and_unknown_names_are_reported_apart(self):
        f = _of("SSH-013", "KexAlgorithms curve25519-sha256,"
                "diffie-hellman-group1-sha1,curve448-sha512\n")
        self.assertEqual(
            [severity for severity, _ in f], [Severity.HIGH, Severity.MEDIUM])
        self.assertTrue(f[0][1].endswith(": diffie-hellman-group1-sha1"))
        self.assertTrue(f[1][1].endswith(": curve448-sha512"))

    def test_names_behind_plus_and_caret_are_judged(self):
        for prefix in "+^":
            with self.subTest(prefix=prefix):
                self.assertEqual(
                    _severities("SSH-013", "KexAlgorithms " + prefix
                                + "diffie-hellman-group1-sha1\n"),
                    [Severity.HIGH, Severity.INFO])
                self.assertEqual(
                    _severities("SSH-013", "KexAlgorithms " + prefix
                                + "curve25519-sha256\n"),
                    [Severity.INFO])


class PublishedConfigurationTests(unittest.TestCase):
    def test_mozilla_modern_block_is_accepted(self):
        ids = rule_ids(scan_string(
            _fixture("mozilla_modern_sshd_config"),
            Options(include_info=True)))
        for rule_id in ("SSH-001", "SSH-002", "SSH-011", "SSH-012",
                        "SSH-013", "SSH-016"):
            self.assertNotIn(rule_id, ids)

    def test_openssh_default_lists(self):
        text = _fixture("openssh_default_lists_sshd_config")
        self.assertEqual(_of("SSH-011", text), [])
        self.assertEqual(_of("SSH-013", text), [])
        macs = _of("SSH-012", text)
        self.assertEqual([severity for severity, _ in macs], [Severity.HIGH])
        self.assertTrue(macs[0][1].endswith(
            ": umac-64-etm@openssh.com, hmac-sha1-etm@openssh.com,"
            " umac-64@openssh.com, hmac-sha1"))


class Ssh014Tests(unittest.TestCase):
    """SSH-014 is INFO; it only fires under --strict or --include-info."""

    def test_fires_under_include_info(self):
        text = "LogLevel QUIET\n"
        f = rule_ids(scan_string(text, Options(include_info=True)))
        self.assertIn("SSH-014", f)

    def test_silent_in_default_mode(self):
        text = "LogLevel QUIET\n"
        self.assertNotIn("SSH-014", rule_ids(scan_string(text)))

    def test_info_level_is_clean_even_in_strict(self):
        text = "LogLevel INFO\n"
        self.assertNotIn(
            "SSH-014", rule_ids(scan_string(text, Options(strict=True))))


class Ssh015Tests(unittest.TestCase):
    def test_use_pam_no_fires(self):
        self.assertIn("SSH-015", rule_ids(scan_string("UsePAM no\n")))

    def test_use_pam_yes_is_clean(self):
        self.assertNotIn("SSH-015", rule_ids(scan_string("UsePAM yes\n")))

    def test_a_missing_line_is_info(self):
        self.assertEqual(_severities("SSH-015", ""), [Severity.INFO])


class RegistryIntegrityTests(unittest.TestCase):
    def test_rule_ids_are_unique(self):
        ids = [r.id for r in REGISTRY]
        self.assertEqual(len(ids), len(set(ids)))

    def test_all_rules_use_ssh_prefix(self):
        for r in REGISTRY:
            self.assertTrue(r.id.startswith("SSH-"))

    def test_first_rule_is_ssh_001(self):
        self.assertEqual(REGISTRY[0].id, "SSH-001")

    def test_cis_numbers_are_unique_and_name_their_edition(self):
        edition = "CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0, "
        seen = {}
        # One recommendation covers every kind of forwarding.
        forwarding = {"SSH-005", "SSH-019", "SSH-020", "SSH-021"}
        for r in REGISTRY:
            for part in r.citation.split("; "):
                if not part.startswith("CIS"):
                    continue
                self.assertTrue(part.startswith(edition), r.id)
                number = re.match(r"5\.1\.\d+ ", part[len(edition):])
                self.assertIsNotNone(number, r.id)
                if r.id in forwarding:
                    self.assertEqual(number.group(), "5.1.8 ")
                    continue
                self.assertNotIn(number.group(), seen, r.id)
                seen[number.group()] = r.id
        self.assertNotIn("5.1.8 ", seen)
        self.assertEqual(len(seen), 16)

    def test_findings_carry_the_citation_of_their_rule(self):
        cited = {r.id: r.citation for r in REGISTRY}
        text = (
            "PermitRootLogin yes\nPasswordAuthentication yes\n"
            "PermitEmptyPasswords yes\nProtocol 1\nX11Forwarding yes\n"
            "HostbasedAuthentication yes\nCiphers arcfour\nMACs hmac-md5\n"
            "KexAlgorithms rsa1024-sha1\nLogLevel QUIET\nUsePAM no\n"
            "UsePAM yes\nPermitUserEnvironment yes\nGatewayPorts yes\n"
            "PermitTunnel yes\nMaxSessions 11\nStrictModes no\n"
            "HostKeyAlgorithms ssh-rsa\n"
        )
        options = Options(include_info=True)
        findings = list(scan_string(text, options))
        # SSH-002 and SSH-017 exclude each other.
        findings += scan_string("UsePAM yes\nPasswordAuthentication no\n", options)
        self.assertEqual({f.rule_id for f in findings}, set(cited))
        for f in findings:
            self.assertEqual(f.citation, cited[f.rule_id])

    def test_crashing_rule_becomes_a_high_finding(self):
        def boom(index, path, content, options, context):
            raise RuntimeError("boom")

        broken = Rule("SSH-901", Severity.INFO, "t", "d", "c", boom)
        with mock.patch.object(rules, "REGISTRY", [broken] + REGISTRY):
            f = scan_string("PermitRootLogin yes\n")
        self.assertIn("SSH-001", rule_ids(f))
        crashed = [x for x in f if x.rule_id == "SSH-901"]
        self.assertEqual([x.severity for x in crashed], [Severity.HIGH])
        self.assertIn("rule crashed", crashed[0].message)

    def test_findings_from_run_all_are_sorted(self):
        text = (
            "PermitRootLogin yes\n"
            "PasswordAuthentication yes\n"
            "MaxAuthTries 10\n"
        )
        directives = parse_text(text)
        findings = run_all(
            directives, text, "fx", Options(include_info=True))
        for a, b in zip(findings, findings[1:]):
            self.assertLessEqual(
                (a.path, a.line, a.rule_id),
                (b.path, b.line, b.rule_id),
            )


class DisableAndOnlyTests(unittest.TestCase):
    def test_disable_suppresses_a_rule(self):
        text = "PermitRootLogin yes\nPasswordAuthentication yes\n"
        f = scan_string(text, Options(disabled=("SSH-001",)))
        self.assertNotIn("SSH-001", rule_ids(f))
        self.assertIn("SSH-002", rule_ids(f))

    def test_only_restricts_to_a_rule(self):
        text = "PermitRootLogin yes\nPasswordAuthentication yes\n"
        f = scan_string(text, Options(only=("SSH-002",)))
        self.assertEqual(set(rule_ids(f)), {"SSH-002"})


if __name__ == "__main__":
    unittest.main()
