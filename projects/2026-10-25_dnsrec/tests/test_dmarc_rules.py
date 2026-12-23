"""DMARC rule tests (DMARC-001..DMARC-019)."""

from __future__ import annotations

import unittest

from tests import support  # noqa: F401
from tests.support import rule_ids, scan_zone_string

from dnsrec.scanner import scan_text
from dnsrec.types import Options, RecordKind, Severity


def _ids(text):
    return rule_ids(scan_zone_string(text))


class DMARC001PNoneTests(unittest.TestCase):
    def test_p_none_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=none; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-001", _ids(text))

    def test_p_reject_clean(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertNotIn("DMARC-001", _ids(text))


class DMARC002PQuarantineTests(unittest.TestCase):
    def test_p_quarantine_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=quarantine; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-002", _ids(text))


class DMARC003MissingPTests(unittest.TestCase):
    def test_missing_p_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-003", _ids(text))

    def test_missing_v_does_not_double_report(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"p=none\"\n"
        )
        # DMARC-004 fires (bad version), DMARC-003 does not (to avoid
        # double-reporting a record that is already flagged on the
        # version level).
        ids = _ids(text)
        self.assertIn("DMARC-004", ids)
        self.assertNotIn("DMARC-003", ids)


class DMARC004WrongVersionTests(unittest.TestCase):
    def test_v_dmarc2_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC2; p=reject; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-004", _ids(text))


class DMARC005PctTests(unittest.TestCase):
    def test_pct_50_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; pct=50; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-005", _ids(text))

    def test_pct_100_clean(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; pct=100; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertNotIn("DMARC-005", _ids(text))

    def test_pct_absent_clean(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertNotIn("DMARC-005", _ids(text))

    def test_pct_non_integer_fires(self):
        # RFC 7489 section 6.3 requires pct to be a plain-text integer.
        # A non-integer value (operator typo, zone-editor artefact) is
        # ignored by receivers and silently defaults to pct=100, so the
        # operator's intended partial rollout is lost. Previously the
        # rule caught ValueError and returned silently clean.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; pct=banana; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-005", _ids(text))

    def test_pct_above_100_fires(self):
        # Out-of-range pct is a shape defect: receivers ignore the tag.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; pct=150; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-005", _ids(text))

    def test_pct_negative_fires(self):
        # Negative pct is also out-of-range per RFC 7489 section 6.3.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; pct=-5; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-005", _ids(text))

    def test_pct_zero_fires(self):
        # pct=0 is in-range but still a partial-deployment posture
        # (nothing is enforced); the existing partial-deployment branch
        # covers it. Pin that branch so a future refactor cannot drop it.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; pct=0; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-005", _ids(text))


class DMARC006AdkimTests(unittest.TestCase):
    def test_adkim_r_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=r; aspf=s; rua=mailto:a@example.invalid\"\n"
        )
        self.assertIn("DMARC-006", _ids(text))

    def test_default_adkim_r_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; aspf=s; rua=mailto:a@example.invalid\"\n"
        )
        self.assertIn("DMARC-006", _ids(text))


class DMARC007AspfTests(unittest.TestCase):
    def test_aspf_r_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=s; aspf=r; rua=mailto:a@example.invalid\"\n"
        )
        self.assertIn("DMARC-007", _ids(text))


class DMARC008MissingRuaTests(unittest.TestCase):
    def test_no_rua_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-008", _ids(text))

    def test_rua_present_clean(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:a@example.invalid\"\n"
        )
        self.assertNotIn("DMARC-008", _ids(text))


class DMARC009SpWeakerTests(unittest.TestCase):
    def test_sp_weaker_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; sp=none; adkim=s; aspf=s; rua=mailto:a@example.invalid\"\n"
        )
        self.assertIn("DMARC-009", _ids(text))

    def test_sp_equal_clean(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:a@example.invalid\"\n"
        )
        self.assertNotIn("DMARC-009", _ids(text))


class DMARC010WrongOwnerTests(unittest.TestCase):
    def test_wrong_owner_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "wrong  IN TXT \"v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:a@example.invalid\"\n"
        )
        self.assertIn("DMARC-010", _ids(text))

    def test_correct_owner_clean(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:a@example.invalid\"\n"
        )
        self.assertNotIn("DMARC-010", _ids(text))


class DMARC011InvalidPolicyValueTests(unittest.TestCase):
    # RFC 9989 section 4.7 fixes p= to one of none, quarantine, reject;
    # with any other value receivers act as if p=none was published, or
    # apply no DMARC (section 4.10.1). Pre-DMARC-011, a typo on p= passed
    # entirely clean, so the operator believed a reject policy was in
    # force when no receiver was enforcing it.

    def test_p_rejects_typo_fires(self):
        # The exact pre-fix reproducer: `rejects` is a very plausible
        # typo for `reject`.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=rejects; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-011", _ids(text))

    def test_p_arbitrary_value_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=banana; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertIn("DMARC-011", _ids(text))

    def test_p_reject_uppercase_clean(self):
        # Policy and alignment values are case-insensitive.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=REJECT; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertNotIn("DMARC-011", _ids(text))

    def test_p_reject_clean(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        self.assertNotIn("DMARC-011", _ids(text))

    def test_p_none_disjoint_from_dmarc_011(self):
        # p=none is a valid-but-weak policy. DMARC-001 owns that case;
        # DMARC-011 must not double-report it.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=none; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        ids = _ids(text)
        self.assertIn("DMARC-001", ids)
        self.assertNotIn("DMARC-011", ids)

    def test_p_quarantine_disjoint_from_dmarc_011(self):
        # p=quarantine is DMARC-002's territory.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=quarantine; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        ids = _ids(text)
        self.assertIn("DMARC-002", ids)
        self.assertNotIn("DMARC-011", ids)

    def test_missing_p_disjoint_from_dmarc_011(self):
        # DMARC-003 handles the missing-p= case; DMARC-011 only fires
        # when a value is present but invalid.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        ids = _ids(text)
        self.assertIn("DMARC-003", ids)
        self.assertNotIn("DMARC-011", ids)

    def test_wrong_version_disjoint_from_dmarc_011(self):
        # DMARC-004 handles the wrong-version case; DMARC-011 is gated
        # off until the version section is intact so a single defect is
        # reported once.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC2; p=banana; rua=mailto:a@example.invalid; adkim=s; aspf=s\"\n"
        )
        ids = _ids(text)
        self.assertIn("DMARC-004", ids)
        self.assertNotIn("DMARC-011", ids)


class DMARC012InvalidAlignmentValueTests(unittest.TestCase):
    # RFC 9989 section 4.7 fixes adkim and aspf to one of r or s; a
    # receiver ignores a value it cannot parse (RFC 7489 section 6.3),
    # and the default for both is r. Pre-DMARC-012, a typo
    # on either tag passed without a dedicated finding, so the operator
    # believed strict alignment was in force while every receiver
    # applied relaxed.

    def test_adkim_strict_word_fires(self):
        # The exact pre-fix reproducer: 'strict' is a very plausible
        # long-form typo for the single-letter 's'.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=strict; aspf=s;"
            " rua=mailto:a@example.invalid\"\n"
        )
        self.assertIn("DMARC-012", _ids(text))

    def test_aspf_arbitrary_value_fires(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=s; aspf=banana;"
            " rua=mailto:a@example.invalid\"\n"
        )
        self.assertIn("DMARC-012", _ids(text))

    def test_both_tags_invalid_fire_twice(self):
        # One finding per invalid tag so the operator sees exactly
        # which tag needs fixing.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=strict; aspf=lax;"
            " rua=mailto:a@example.invalid\"\n"
        )
        ids = _ids(text)
        self.assertEqual(2, sum(1 for i in ids if i == "DMARC-012"))

    def test_adkim_s_uppercase_clean(self):
        # Policy and alignment values are case-insensitive.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=S; aspf=S;"
            " rua=mailto:a@example.invalid\"\n"
        )
        self.assertNotIn("DMARC-012", _ids(text))

    def test_adkim_s_clean(self):
        # Baseline: both tags set to the strict value should not fire.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=s; aspf=s;"
            " rua=mailto:a@example.invalid\"\n"
        )
        self.assertNotIn("DMARC-012", _ids(text))

    def test_adkim_r_disjoint_from_dmarc_012(self):
        # DMARC-006 owns the explicit-relaxed-adkim case; DMARC-012
        # must not double-report it.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=r; aspf=s;"
            " rua=mailto:a@example.invalid\"\n"
        )
        ids = _ids(text)
        self.assertIn("DMARC-006", ids)
        self.assertNotIn("DMARC-012", ids)

    def test_aspf_r_disjoint_from_dmarc_012(self):
        # DMARC-007 owns the explicit-relaxed-aspf case.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject; adkim=s; aspf=r;"
            " rua=mailto:a@example.invalid\"\n"
        )
        ids = _ids(text)
        self.assertIn("DMARC-007", ids)
        self.assertNotIn("DMARC-012", ids)

    def test_missing_tags_disjoint_from_dmarc_012(self):
        # Absent adkim and aspf default to r at the receiver; DMARC-006
        # and DMARC-007 fire. DMARC-012 only fires when a value is
        # present but invalid.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject;"
            " rua=mailto:a@example.invalid\"\n"
        )
        ids = _ids(text)
        self.assertNotIn("DMARC-012", ids)

    def test_wrong_version_disjoint_from_dmarc_012(self):
        # DMARC-004 handles the wrong-version case; DMARC-012 is gated
        # off until the version section is intact so a single defect is
        # reported once.
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC2; p=reject; adkim=strict; aspf=s;"
            " rua=mailto:a@example.invalid\"\n"
        )
        ids = _ids(text)
        self.assertIn("DMARC-004", ids)
        self.assertNotIn("DMARC-012", ids)


GOOD = "v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:a@example.test"
INFO = Options(include_info=True)


def _record(body, owner="_dmarc.example.test."):
    return owner + "  IN TXT \"" + body + "\"\n"


def _found(rule_id, text, options=INFO):
    """The severities at which one rule reports."""
    return [f.severity for f in scan_text(text, "z", options).findings
            if f.rule_id == rule_id]


class BaselineTests(unittest.TestCase):
    def test_good_record_has_no_finding_at_all(self):
        r = scan_text(_record(GOOD), "z", INFO)
        self.assertEqual(r.findings, [])


class NoPolicyTextTests(unittest.TestCase):
    def test_hint_says_what_receivers_do(self):
        for rule_id, body in (
                ("DMARC-003", GOOD.replace("p=reject; ", "")),
                ("DMARC-011", GOOD.replace("p=reject", "p=rejects"))):
            with self.subTest(rule_id=rule_id):
                hint, = [f.hint for f in scan_zone_string(_record(body))
                         if f.rule_id == rule_id]
                self.assertIn("as p=none when rua= holds a valid", hint)
                self.assertIn("otherwise apply no DMARC", hint)


class DMARC004ExactVersionTests(unittest.TestCase):
    def _version(self, version):
        return _found("DMARC-004", _record(GOOD.replace("v=DMARC1", version)))

    def test_other_spellings_fire(self):
        for version in ("v=dmarc1", "v=Dmarc1", "v=DMARC1.0", "v=DMARC1 x",
                        "x=1; v=DMARC1"):
            with self.subTest(version=version):
                self.assertEqual(self._version(version), [Severity.HIGH])

    def test_blanks_around_the_equals_sign_clean(self):
        for version in ("v=DMARC1", "v = DMARC1 ", "V=DMARC1"):
            with self.subTest(version=version):
                self.assertEqual(self._version(version), [])

    def test_version_alone_is_a_missing_policy(self):
        ids = _ids(_record("v=DMARC1"))
        self.assertIn("DMARC-003", ids)
        self.assertNotIn("DMARC-004", ids)


class DMARC005SeverityTests(unittest.TestCase):
    def _pct(self, value, options=INFO):
        return _found(
            "DMARC-005", _record(GOOD + "; pct=" + value), options)

    def test_every_value_except_100_is_medium(self):
        for value in ("0", "50", "150", "-5", "banana", ""):
            with self.subTest(value=value):
                self.assertEqual(
                    self._pct(value, Options()), [Severity.MEDIUM])

    def test_100_is_info(self):
        self.assertEqual(self._pct("100"), [Severity.INFO])

    def test_hint_names_the_replacement(self):
        f, = scan_zone_string(_record(GOOD + "; pct=0"))
        self.assertIn("t=y replaces pct=0", f.hint)


class DMARC013RepeatedTagTests(unittest.TestCase):
    def test_repeated_policy_fires(self):
        # Before DMARC-013 the last value won and the record was clean.
        body = "v=DMARC1; p=none; rua=mailto:a@example.test; adkim=s; aspf=s; P=reject"
        self.assertEqual(
            _found("DMARC-013", _record(body)), [Severity.HIGH])

    def test_each_tag_once_clean(self):
        self.assertEqual(_found("DMARC-013", _record(GOOD + ";")), [])


class DMARC014ReportAddressTests(unittest.TestCase):
    def _rua(self, value, extra=""):
        return _found("DMARC-014", _record(
            "v=DMARC1; p=reject; adkim=s; aspf=s; rua=" + value + extra))

    def test_no_mailto_address_is_high(self):
        for value in ("a@example.test", "https://example.test/r",
                      "mailto:example.test", "mailto:", ","):
            with self.subTest(value=value):
                self.assertEqual(self._rua(value), [Severity.HIGH])

    def test_address_in_brackets_or_after_slashes_is_not_valid(self):
        for value in ("mailto:<a@example.test>", "mailto://a@example.test"):
            with self.subTest(value=value):
                self.assertEqual(self._rua(value), [Severity.HIGH])
                self.assertEqual(
                    self._rua("mailto:a@example.test," + value),
                    [Severity.MEDIUM])

    def test_some_broken_entries_are_medium(self):
        self.assertEqual(
            self._rua("mailto:a@example.test,b@example.test"),
            [Severity.MEDIUM])
        self.assertEqual(
            self._rua("mailto:a@example.test", "; ruf=b@example.test"),
            [Severity.MEDIUM])

    def test_other_scheme_next_to_mailto_is_info(self):
        self.assertEqual(
            self._rua("mailto:a@example.test, https://example.test/r"),
            [Severity.INFO])

    def test_size_suffix_is_info(self):
        self.assertEqual(
            self._rua("mailto:a@example.test!10m"), [Severity.INFO])

    def test_valid_addresses_clean(self):
        self.assertEqual(
            self._rua("mailto:a@example.test, MAILTO:b@example.test?subject=x"),
            [])

    def test_empty_rua_is_left_to_dmarc_008(self):
        self.assertEqual(self._rua(""), [])


class DMARC015OtherDomainTests(unittest.TestCase):
    OURS = _record(GOOD.replace("a@example.test", "a@reports.test"))
    ZONE = "$ORIGIN reports.test.\n@ IN SOA ns1 h 1 2 3 4 5\n"

    def test_other_domain_is_info(self):
        self.assertEqual(
            _found("DMARC-015", self.OURS), [Severity.INFO])
        self.assertEqual(_found("DMARC-015", self.OURS, Options()), [])

    def test_failure_reports_count_too(self):
        text = _record(GOOD + "; ruf=mailto:a@reports.test")
        self.assertEqual(_found("DMARC-015", text), [Severity.INFO])

    def test_parent_and_child_domains_clean(self):
        for dest in ("example.test", "in.example.test", "test"):
            with self.subTest(dest=dest):
                text = _record(GOOD.replace("a@example.test", "a@" + dest))
                self.assertEqual(_found("DMARC-015", text), [])

    def test_similar_name_is_another_domain(self):
        text = _record(GOOD.replace("a@example.test", "a@myexample.test"))
        self.assertEqual(_found("DMARC-015", text), [Severity.INFO])

    def test_destination_zone_without_permission_is_medium(self):
        self.assertEqual(
            _found("DMARC-015", self.OURS + self.ZONE, Options()),
            [Severity.MEDIUM])

    def test_destination_zone_with_permission_clean(self):
        for name in ("example.test._report._dmarc", "*._report._dmarc"):
            with self.subTest(name=name):
                text = (self.OURS + self.ZONE
                        + name + " IN TXT \"v=DMARC1\"\n")
                r = scan_text(text, "z", INFO)
                self.assertEqual(r.findings, [])

    def test_permission_through_an_alias_clean(self):
        for name in ("example.test._report._dmarc", "*._report._dmarc"):
            with self.subTest(name=name):
                text = (self.OURS + self.ZONE
                        + name + " IN CNAME permit.elsewhere.test.\n")
                self.assertEqual(_found("DMARC-015", text), [])
        text = (self.OURS + self.ZONE
                + "other.test._report._dmarc IN CNAME p.elsewhere.test.\n")
        self.assertEqual(_found("DMARC-015", text), [Severity.MEDIUM])

    def test_permission_for_someone_else_does_not_count(self):
        text = (self.OURS + self.ZONE
                + "other.test._report._dmarc IN TXT \"v=DMARC1\"\n")
        self.assertEqual(_found("DMARC-015", text), [Severity.MEDIUM])

    def test_delegated_destination_is_info(self):
        text = (
            _record(GOOD.replace("a@example.test", "a@in.reports.test"))
            + self.ZONE + "in IN NS ns.elsewhere.test.\n")
        self.assertEqual(_found("DMARC-015", text), [Severity.INFO])

    def test_two_names_in_one_zone_are_info(self):
        text = (
            "$ORIGIN example.test.\n@ IN SOA ns1 h 1 2 3 4 5\n"
            + _record(GOOD.replace("a@example.test", "a@post.example.test"),
                      "_dmarc.shop"))
        self.assertEqual(_found("DMARC-015", text), [Severity.INFO])

    def test_silent_when_the_own_domain_is_unknown(self):
        options = Options(include_info=True, force_kind=RecordKind.DMARC)
        self.assertEqual(_found("DMARC-015", GOOD, options), [])
        self.assertEqual(_found("DMARC-015", _record(GOOD, "_dmarc")), [])


class DMARC016SeveralRecordsTests(unittest.TestCase):
    def test_two_records_at_one_name_fire(self):
        self.assertEqual(
            _found("DMARC-016", _record(GOOD) * 2), [Severity.HIGH])

    def test_two_names_clean(self):
        text = _record(GOOD) + _record(GOOD, "_dmarc.www.example.test.")
        self.assertEqual(_found("DMARC-016", text), [])

    def test_record_that_receivers_ignore_does_not_count(self):
        text = _record(GOOD) + _record("unrelated")
        self.assertEqual(_found("DMARC-016", text), [])


class DMARC017TestModeTests(unittest.TestCase):
    def _tags(self, tags):
        return _found("DMARC-017", _record(
            "v=DMARC1; rua=mailto:a@example.test; " + tags))

    def test_enforcing_policy_fires(self):
        for tags in ("p=reject; t=y", "p=quarantine; t=Y",
                     "p=none; sp=reject; t=y"):
            with self.subTest(tags=tags):
                self.assertEqual(self._tags(tags), [Severity.HIGH])

    def test_clean(self):
        for tags in ("p=none; t=y", "p=reject; t=n", "p=reject"):
            with self.subTest(tags=tags):
                self.assertEqual(self._tags(tags), [])


class DMARC018NonexistentSubdomainTests(unittest.TestCase):
    def _tags(self, tags):
        return _found("DMARC-018", _record(
            "v=DMARC1; rua=mailto:a@example.test; " + tags))

    def test_weaker_fires(self):
        for tags in ("p=reject; np=none", "p=none; sp=reject; np=quarantine"):
            with self.subTest(tags=tags):
                self.assertEqual(self._tags(tags), [Severity.MEDIUM])

    def test_clean(self):
        for tags in ("p=reject; np=reject", "p=reject; sp=none; np=none",
                     "p=none; np=reject", "p=reject"):
            with self.subTest(tags=tags):
                self.assertEqual(self._tags(tags), [])


class DMARC019PublicSuffixTests(unittest.TestCase):
    def test_present_is_info(self):
        self.assertEqual(
            _found("DMARC-019", _record(GOOD + "; psd=y")), [Severity.INFO])

    def test_absent_clean(self):
        self.assertEqual(_found("DMARC-019", _record(GOOD)), [])


if __name__ == "__main__":
    unittest.main()
