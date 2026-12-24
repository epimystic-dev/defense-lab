"""Match blocks that every connection satisfies are judged. The others are
counted, so that nobody takes them for judged.
"""

from __future__ import annotations

import json
import os
import unittest

from sshdcheck.scanner import scan_text
from sshdcheck.types import Options, Severity, Verdict

from tests import support


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEALTHY_PATH = os.path.join(PKG_DIR, "examples", "healthy_sshd_config")
with open(HEALTHY_PATH, encoding="ascii") as _f:
    HEALTHY = _f.read()
WEAK_BLOCK = "    PasswordAuthentication yes\n    PermitRootLogin yes\n"


def _scan(text, **options):
    return scan_text(text, "x", Options(**options))


def _brief(result):
    return [(f.rule_id, f.severity.value, f.line) for f in result.findings]


class EveryoneTests(unittest.TestCase):
    first = HEALTHY.count("\n") + 1

    def test_weak_values_for_everyone_are_high(self):
        for criteria in ("all", "User *", "Address 0.0.0.0/0,::/0",
                         "Group * Host *"):
            with self.subTest(criteria=criteria):
                r = _scan(HEALTHY + "Match " + criteria + "\n" + WEAK_BLOCK)
                self.assertEqual(sorted(_brief(r)), [
                    ("SSH-001", "HIGH", self.first + 2),
                    ("SSH-002", "HIGH", self.first + 1)])
                self.assertEqual(r.match_blocks_not_judged, [])
                for f in r.findings:
                    self.assertTrue(f.message.endswith(
                        "; the Match block of line %d applies to every"
                        " connection" % self.first), f.message)

    def test_weak_values_for_some_are_only_counted(self):
        r = _scan(HEALTHY + "Match User git\n" + WEAK_BLOCK
                  + "Match Address 10.0.0.0/8\n" + WEAK_BLOCK)
        self.assertEqual((r.verdict, r.findings), (Verdict.HEALTHY, []))
        self.assertEqual(
            [(b.path, b.line, b.criteria) for b in r.match_blocks_not_judged],
            [("x", self.first, "User git"),
             ("x", self.first + 3, "Address 10.0.0.0/8")])

    def test_good_values_for_everyone_repair_the_global_part(self):
        text = HEALTHY.replace(
            "PasswordAuthentication no", "PasswordAuthentication yes")
        self.assertEqual(_scan(text).verdict, Verdict.UNHEALTHY)
        r = _scan(text + "Match all\nPasswordAuthentication no\n")
        self.assertEqual((r.verdict, r.findings), (Verdict.HEALTHY, []))

    def test_between_two_blocks_the_first_value_counts(self):
        r = _scan(HEALTHY + "Match all\nMaxAuthTries 9\n"
                  "Match User *\nMaxAuthTries 3\n")
        self.assertEqual(_brief(r), [
            ("SSH-006", "MEDIUM", self.first + 1),
            ("SSH-016", "MEDIUM", self.first + 3)])
        self.assertIn("sshd applies line %d (9)" % (self.first + 1),
                      r.findings[1].message)

    def test_a_block_for_everyone_is_no_repetition_of_the_global_part(self):
        r = _scan(HEALTHY + "Match all\nMaxAuthTries 3\nUsePAM yes\n",
                  include_info=True)
        # UsePAM is not allowed after Match, so there it is a repetition.
        self.assertEqual(
            _brief(r), [("SSH-016", "INFO", self.first + 2)])

    def test_a_setting_that_sshd_refuses_there_does_not_count(self):
        text = "\n".join(
            line for line in HEALTHY.split("\n")
            if not line.startswith("LoginGraceTime"))
        self.assertEqual(
            _brief(_scan(text + "Match User *\nLoginGraceTime 60\n")),
            [("SSH-007", "MEDIUM", 0)])
        self.assertEqual(
            _brief(_scan(text + "Match all\nLoginGraceTime 60\n")), [])

    def test_match_all_ends_a_narrower_block(self):
        r = _scan(HEALTHY + "Match User git\nX11Forwarding yes\nMatch all\n"
                  "X11Forwarding yes\n")
        self.assertEqual(
            _brief(r), [("SSH-005", "MEDIUM", self.first + 3)])


    def test_a_line_that_not_every_version_takes_for_everyone(self):
        good = HEALTHY.replace(
            "PasswordAuthentication no", "PasswordAuthentication yes")
        for criteria in ("User '*'", "User = *", "User =*", "User= *",
                         "'all'", "Host '*' User *"):
            with self.subTest(criteria=criteria):
                line = "Match " + criteria + "\n"
                # Some versions apply the weak block, others do not.
                r = _scan(HEALTHY + line + WEAK_BLOCK)
                self.assertEqual(
                    _brief(r), [("SSH-000", "MEDIUM", self.first)])
                self.assertEqual(len(r.match_blocks_not_judged), 1)
                # A good block does not repair the global part.
                r = _scan(good + line + "PasswordAuthentication no\n")
                self.assertEqual(_brief(r)[0][:2], ("SSH-002", "HIGH"))
        for criteria in ("User 'a b'", "User = git", "Group '*x'"):
            with self.subTest(criteria=criteria):
                r = _scan(HEALTHY + "Match " + criteria + "\n" + WEAK_BLOCK)
                self.assertEqual(r.findings, [])


class ReportTests(unittest.TestCase):
    def test_the_counter_in_both_reports(self):
        _folder, path = support.write_temp(
            HEALTHY + "Match User a\n    Banner none\nMatch all\n")
        self.addCleanup(os.remove, path)
        rc, out, _err = support.run_cli([path])
        self.assertEqual(rc, 0)
        self.assertEqual(out.splitlines()[0], (
            "not judged: Match User a (%s:%d) holds for some connections only"
            % (path, HEALTHY.count("\n") + 1)))
        self.assertTrue(
            out.endswith(" findings=0 match-blocks-not-judged=1\n"), out)
        rc, out, _err = support.run_cli(["--json", "--strict", path])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["match_blocks_not_judged"], [
            {"path": path, "line": HEALTHY.count("\n") + 1,
             "criteria": "User a"}])

    def test_many_blocks_do_not_fill_the_report(self):
        _folder, path = support.write_temp(HEALTHY + "".join(
            "Match User u%d\n    Banner none\n" % i for i in range(50)))
        self.addCleanup(os.remove, path)
        _rc, out, _err = support.run_cli([path])
        self.assertEqual(len(out.splitlines()), 22)
        self.assertIn("not judged: 30 more Match blocks", out)

    def test_nothing_is_added_without_a_reason(self):
        rc, out, _err = support.run_cli([HEALTHY_PATH])
        self.assertEqual((rc, len(out.splitlines())), (0, 1), out)
        self.assertTrue(out.endswith(" findings=0\n"), out)

    def test_severity_of_a_rule_in_a_block_is_the_usual_one(self):
        r = _scan(HEALTHY + "Match all\nGatewayPorts clientspecified\n"
                  "DisableForwarding no\nAllowTcpForwarding remote\n")
        self.assertEqual(
            {f.rule_id: f.severity for f in r.findings},
            {"SSH-019": Severity.MEDIUM, "SSH-020": Severity.MEDIUM})


if __name__ == "__main__":
    unittest.main()
