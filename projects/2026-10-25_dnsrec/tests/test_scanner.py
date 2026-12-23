"""Scanner tests (scan_text, scan_file, scan_paths)."""

from __future__ import annotations

import os
import unittest
from unittest import mock

from tests import support  # noqa: F401
from tests.support import make_rsa_spki_base64, write_temp

from dnsrec import rules
from dnsrec.scanner import scan_file, scan_paths, scan_text
from dnsrec.types import Options, RecordKind, Severity, Verdict


HEALTHY = (
    "$ORIGIN example.invalid.\n"
    "@  IN TXT \"v=spf1 -all\"\n"
    "_dmarc  IN TXT \"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; "
    "rua=mailto:a@example.invalid\"\n"
)


WEAK = (
    "$ORIGIN example.invalid.\n"
    "@  IN TXT \"v=spf1 +all\"\n"
    "@  IN TXT \"v=spf1 -all\"\n"
)


class ScanTextTests(unittest.TestCase):
    def test_healthy_text_verdict_healthy(self):
        r = scan_text(HEALTHY, "in-memory", Options())
        self.assertEqual(r.verdict, Verdict.HEALTHY)

    def test_weak_text_verdict_unhealthy(self):
        r = scan_text(WEAK, "in-memory", Options())
        self.assertEqual(r.verdict, Verdict.UNHEALTHY)


class ScanFileTests(unittest.TestCase):
    def test_missing_file_reports_dnsrec_000(self):
        r = scan_file("definitely-not-here.zone", Options())
        self.assertEqual(r.verdict, Verdict.UNHEALTHY)
        self.assertEqual(r.findings[0].rule_id, "DNSREC-000")

    def test_file_round_trip(self):
        d, p = write_temp(HEALTHY)
        try:
            r = scan_file(p, Options())
            self.assertEqual(r.verdict, Verdict.HEALTHY)
        finally:
            os.remove(p)


class ScanPathsTests(unittest.TestCase):
    def test_many_files_merge(self):
        d1, p1 = write_temp(HEALTHY)
        d2, p2 = write_temp(WEAK)
        try:
            r = scan_paths([p1, p2], Options())
            # Weak wins the merged verdict.
            self.assertEqual(r.verdict, Verdict.UNHEALTHY)
            self.assertEqual(r.files_scanned, 2)
        finally:
            os.remove(p1)
            os.remove(p2)

    def test_directory_input_reports_error(self):
        d, p = write_temp(HEALTHY)
        try:
            r = scan_paths([os.path.dirname(p)], Options())
            # The directory itself is rejected with a DNSREC-000 note.
            self.assertTrue(any(
                f.rule_id == "DNSREC-000" for f in r.findings))
        finally:
            os.remove(p)


EXAMPLES = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples")
STRICT = Options(strict=True)


def _short(result):
    return [(f.rule_id, f.severity) for f in result.findings]


def _scan_bytes(data, options=Options()):
    _d, p = write_temp("")
    try:
        with open(p, "wb") as f:
            f.write(data)
        return scan_file(p, options)
    finally:
        os.remove(p)


class NothingRecognisedTests(unittest.TestCase):
    # Before 0.2.0 each of these was healthy with exit code 0.
    def test_input_without_any_record_is_high(self):
        utf16 = HEALTHY.encode("utf-16-le")
        for data in (b"", b"\n\n", b"; only a comment\n",
                     b"This is not a zone file.\nIt has a line of text.\n",
                     b"The key is stored in the safe.\nAsk for it.\n",
                     b"\"v=spf1 +all\"\n", utf16):
            with self.subTest(data=data[:20]):
                r = _scan_bytes(data)
                self.assertEqual(
                    _short(r), [("DNSREC-000", Severity.HIGH)])
                self.assertEqual(r.verdict, Verdict.UNHEALTHY)

    def test_zone_without_mail_records(self):
        r = scan_text("a.test. IN MX 10 mx.a.test.\n", "z", Options())
        self.assertEqual(_short(r), [("DNSREC-001", Severity.MEDIUM)])
        self.assertEqual(r.verdict, Verdict.NEEDS_ATTENTION)

    def test_unrelated_txt_record_does_not_count(self):
        r = scan_text("a.test. TXT \"x\"\n", "z", Options())
        self.assertEqual(_short(r), [("DNSREC-001", Severity.MEDIUM)])

    def test_zone_rule_can_be_disabled(self):
        r = scan_text("a.test. IN MX 10 mx.a.test.\n", "z",
                      Options(disabled=("DNSREC-001",)))
        self.assertEqual(r.verdict, Verdict.HEALTHY)

    def test_zone_with_a_mail_record_clean(self):
        r = scan_text("a.test. TXT \"v=spf1 -all\"\n", "z", STRICT)
        self.assertEqual(r.findings, [])


class UnreadLineTests(unittest.TestCase):
    # Before 0.2.0 the text in front of TXT was not looked at, so these
    # records were judged. Now they must at least not vanish.
    def test_unread_mail_record_is_not_an_all_clear(self):
        for line in (
                "@ {{ttl}} IN TXT \"v=spf1 +all\"",
                "@ [AGE:3521190] 600 TXT \"v=spf1 +all\"",
                "@ {{ttl}} IN TXT ( \"v=sp\"\n \"f1 +all\" )",
                "sub {{ttl}} TXT \"v=DMARC1; p=none\"",
                "_dmarc {{ttl}} IN TXT \"p=none\"",
                "sel._domainkey {{ttl}} IN TXT \"k=rsa; p=\"",
                "  mx {{ttl}} IN TXT \"v=spf1 +all\"",
                "$X \"v=spf1 +all\""):
            with self.subTest(line=line):
                r = scan_text(HEALTHY + line + "\n", "z", Options())
                self.assertEqual(
                    [(f.rule_id, f.severity, f.line) for f in r.findings],
                    [("DNSREC-000", Severity.MEDIUM, 4)])
                self.assertEqual(r.verdict, Verdict.NEEDS_ATTENTION)

    def test_obsolete_spf_type_is_not_reported(self):
        # RFC 7208 section 3.1 withdrew this record type.
        text = HEALTHY + "@ IN SPF \"v=spf1 -all\"\n"
        self.assertEqual(scan_text(text, "z", STRICT).findings, [])

    def test_other_unread_lines_are_counted_as_info(self):
        text = HEALTHY + "www {{ttl}} IN A 192.0.2.1\n{% endif %}\n"
        self.assertEqual(scan_text(text, "z", Options()).findings, [])
        r = scan_text(text, "z", STRICT)
        self.assertEqual(
            [(f.rule_id, f.severity, f.line, f.message)
             for f in r.findings],
            [("DNSREC-000", Severity.INFO, 4,
              "2 line(s) not understood, the first at line 4")])
        self.assertEqual(r.verdict, Verdict.NEEDS_ATTENTION)


class CutShortTests(unittest.TestCase):
    # A quoted string ends with its line and an unclosed parenthesis joins
    # nothing. What follows was lost, and the result was healthy.
    PART = [("DNSREC-000", Severity.MEDIUM, 4)]
    DMARC = "v=DMARC1; p=reject; rua=mailto:a@a.test; adkim=s; aspf=s;"

    def _found(self, text, options=Options()):
        r = scan_text(HEALTHY + text, "z", options)
        return [(f.rule_id, f.severity, f.line) for f in r.findings]

    def test_dmarc_string_over_a_line_end(self):
        for text in (
                "_dmarc.a.test. IN TXT ( \"" + self.DMARC
                + "\n   sp=none\" )\n",
                "_dmarc.a.test. IN TXT \"" + self.DMARC + "\n   sp=none\"\n",
                "_dmarc.a.test. IN TXT \"" + self.DMARC + "\n"):
            with self.subTest(text=text):
                self.assertEqual(self._found(text), self.PART)

    def test_dkim_key_wrapped_inside_one_pair_of_quotes(self):
        key = make_rsa_spki_base64(1024)
        lines = [key[i:i + 64] for i in range(0, len(key), 64)]
        text = "s._domainkey.a.test. IN TXT ( \"v=DKIM1; k=rsa; p="
        self.assertEqual(
            self._found(text + "\n".join(lines) + "\" )\n"), self.PART)
        # Quotes on each line, as the hint says: the key is judged.
        self.assertEqual(
            self._found(text + "\"\n\"".join(lines) + "\" )\n"),
            [("DKIM-004", Severity.HIGH, 4)])

    def test_parenthesis_that_is_never_closed(self):
        self.assertEqual(
            self._found("_dmarc.a.test. IN TXT ( \"" + self.DMARC
                        + "\"\n   \"sp=none\"\n"),
            self.PART)

    def test_open_string_on_a_later_line_of_a_group(self):
        self.assertEqual(
            self._found("_dmarc.a.test. IN TXT ( \"" + self.DMARC
                        + "\"\n \" sp=reject;\n )\n \"x=1\" )\n"),
            self.PART)

    def test_part_that_was_read_is_still_judged(self):
        self.assertEqual(
            self._found("a.test. IN TXT ( \"v=spf1 +all\n\" )\n"),
            self.PART + [("SPF-003", Severity.HIGH, 4)])

    def test_other_records_are_not_reported(self):
        self.assertEqual(
            self._found("a.test. IN TXT \"note\n"
                        "a.test. IN SOA ns1 h ( 1 2 3 4 5\n"), [])

    def test_kind_mode(self):
        text = "\"" + self.DMARC + "\n   sp=none\"\n"
        r = scan_text(text, "z", Options(force_kind=RecordKind.DMARC))
        self.assertEqual(_short(r), [("DNSREC-000", Severity.MEDIUM)])
        r = scan_text("\"" + self.DMARC + "\"\n", "z",
                      Options(force_kind=RecordKind.DMARC))
        self.assertEqual(r.findings, [])

    def _kind(self, text, kind):
        r = scan_text(text, "z", Options(force_kind=kind))
        return [(f.rule_id, f.severity, f.line) for f in r.findings]

    def test_kind_mode_parentheses(self):
        part = [("DNSREC-000", Severity.MEDIUM, 1)]
        whole = "\"" + self.DMARC + "\""
        for text in ("( " + whole + "\n  \"sp=none\" )\n",
                     "( " + whole + "\n",
                     whole + " (\n",
                     whole + " )\n",
                     ")" + whole + "(\n",
                     self.DMARC + " (\n"):
            with self.subTest(text=text):
                self.assertEqual(self._kind(text, RecordKind.DMARC), part)
        for text in ("( " + whole + " )\n",
                     "( " + whole + " ( \"fo=1\" ) )\n",
                     "\"" + self.DMARC + " x=:(\"\n",
                     whole + " ; note (\n",
                     "(\n" + whole + "\n)\n"):
            with self.subTest(text=text):
                self.assertEqual(self._kind(text, RecordKind.DMARC), [])

    def test_kind_mode_dkim_key_over_two_lines(self):
        key = make_rsa_spki_base64(1024)
        first = "\"v=DKIM1; k=rsa; p=" + key[:100] + "\""
        rest = "\"" + key[100:] + "\""
        for text in ("( " + first + "\n  " + rest + " )\n",
                     first + "\n" + rest + "\n",
                     "\t" + first + "\n\t" + rest + "\n"):
            with self.subTest(text=text):
                self.assertIn(("DNSREC-000", Severity.MEDIUM, 1),
                              self._kind(text, RecordKind.DKIM))
        # On one line, as the hint says: the key is judged.
        self.assertEqual(
            self._kind("( " + first + " " + rest + " )\n", RecordKind.DKIM),
            [("DKIM-004", Severity.HIGH, 1)])

    def test_kind_mode_strings_on_the_next_lines(self):
        dmarc = "\"" + self.DMARC + "\"\n"
        spf = "\"v=spf1 include:a.test -all\"\n"
        for kind, text in (
                (RecordKind.DMARC, dmarc + "\"sp=none\"\n"),
                (RecordKind.DMARC, dmarc + "\n; note\n\" ; sp=none\"\n"),
                (RecordKind.DMARC, dmarc.replace(";\"", "\"")
                 + "\".test; sp=none\"\n"),
                (RecordKind.SPF, spf + "\" exp=e.a.test\"\n"),
                (RecordKind.SPF, "\"v=spf1 redirect=a.te\"\n  \"st\"\n")):
            with self.subTest(text=text):
                self.assertEqual(self._kind(text, kind),
                                 [("DNSREC-000", Severity.MEDIUM, 1)])

    def test_kind_mode_text_in_front_of_the_first_string(self):
        # Only the first line of a record names its owner.
        part = [("DNSREC-000", Severity.MEDIUM, 1)]
        dmarc = "\"" + self.DMARC + "\"\n"
        for head in ("_dmarc.a.test. 300 IN TXT ", "_dmarc.a.test text = "):
            with self.subTest(head=head):
                self.assertEqual(
                    self._kind(head + dmarc + "   \"sp=none\"\n",
                               RecordKind.DMARC), part)
        self.assertEqual(
            self._kind("a.test. IN TXT \"v=spf1 include:a.test\"\n"
                       "   \" -all\"\n", RecordKind.SPF)[:1], part)
        key = make_rsa_spki_base64(1024)
        self.assertIn(part[0], self._kind(
            "s._domainkey IN TXT \"v=DKIM1; k=rsa; p=" + key[:120]
            + "\"\n   \"" + key[120:] + "\"\n", RecordKind.DKIM))
        # A line with its own heading is a record of its own.
        for text in ("a.test. IN TXT \"abcdef\"\n",
                     "   IN TXT \"abcdef\"\n"):
            with self.subTest(text=text):
                self.assertEqual(
                    self._kind("_dmarc.a.test. IN TXT " + dmarc + text,
                               RecordKind.DMARC), [])

    def test_kind_mode_hint_names_the_parentheses(self):
        # In a zone file, strings on further lines are lost without them.
        dmarc = "\"" + self.DMARC + "\"\n"
        r = scan_text(dmarc + "\"sp=none\"\n", "z",
                      Options(force_kind=RecordKind.DMARC))
        self.assertIn("inside one pair of parentheses", r.findings[0].hint)

    def test_kind_mode_start_of_the_record_was_dropped(self):
        # The first line has neither v= nor p=, so only the second is kept.
        key = make_rsa_spki_base64(2048)
        self.assertEqual(
            self._kind("\"k=rsa; t=y;\"\n\"p=" + key + "\"\n",
                       RecordKind.DKIM),
            [("DNSREC-000", Severity.MEDIUM, 2)])

    def test_kind_mode_separate_records_are_not_joined(self):
        dmarc = "\"" + self.DMARC + "\"\n"
        spf = "\"v=spf1 include:a.test -all\"\n"
        key = "\"k=rsa; p=" + make_rsa_spki_base64(2048) + "\"\n"
        for kind, text in (
                (RecordKind.SPF, spf + "\"site-verification=abc\"\n"),
                (RecordKind.SPF, spf + "\"0123456789abcdef\"\n"),
                (RecordKind.SPF, "\"token\"\n" + spf),
                (RecordKind.SPF, spf + "  \"v=DMARC1; p=none\"\n"),
                (RecordKind.SPF, spf + "\"spf2.0/pra include:a.test -all\"\n"),
                (RecordKind.DMARC, dmarc + "\"site-verification=abc\"\n"),
                (RecordKind.DMARC, dmarc + "alias.a.test.\n\"abc\"\n"),
                (RecordKind.DKIM, key + key)):
            with self.subTest(text=text):
                self.assertEqual(self._kind(text, kind), [])


class EncodingTests(unittest.TestCase):
    def test_marked_files_give_the_same_findings(self):
        with open(os.path.join(EXAMPLES, "weak_zone.txt"),
                  encoding="utf-8") as f:
            text = f.read()
        expected = [(f.rule_id, f.owner, f.line)
                    for f in _scan_bytes(text.encode("utf-8")).findings]
        self.assertTrue(expected)
        for data in (
                b"\xef\xbb\xbf" + text.encode("utf-8"),
                b"\xff\xfe" + text.encode("utf-16-le"),
                b"\xfe\xff" + text.encode("utf-16-be"),
                b"\xff\xfe" + text.replace(
                    "\n", "\r\n").encode("utf-16-le")):
            with self.subTest(mark=data[:3]):
                self.assertEqual(expected, [
                    (f.rule_id, f.owner, f.line)
                    for f in _scan_bytes(data).findings])

    def test_mark_is_noted_as_info(self):
        r = _scan_bytes(b"\xef\xbb\xbf" + HEALTHY.encode("utf-8"), STRICT)
        self.assertEqual(_short(r), [("DNSREC-000", Severity.INFO)])


class DirectiveTests(unittest.TestCase):
    TEXT = (HEALTHY + "$TTL 3600\n$INCLUDE other.zone\n"
            "$GENERATE 1-9 h$ A 192.0.2.$\n")

    def test_include_and_generate_are_info(self):
        r = scan_text(self.TEXT, "z", Options(include_info=True))
        self.assertEqual(
            [(f.rule_id, f.severity, f.line, f.message)
             for f in r.findings],
            [("DNSREC-000", Severity.INFO, 5, "$INCLUDE is not followed"),
             ("DNSREC-000", Severity.INFO, 6, "$GENERATE is not followed")])
        self.assertEqual(r.verdict, Verdict.HEALTHY)

    def test_hidden_by_default(self):
        self.assertEqual(
            scan_text(self.TEXT, "z", Options()).findings, [])


class BareKindTests(unittest.TestCase):
    def _scan(self, text, kind, **extra):
        return scan_text(text, "z", Options(force_kind=kind, **extra))

    def test_dig_output_with_correct_spf_is_clean(self):
        text = (
            "alias.example.net.\n"
            "\"v=spf1 include:_spf.example.net -all\"\n"
            "\"site-verification=abc\"\n"
        )
        r = self._scan(text, RecordKind.SPF)
        self.assertEqual(r.findings, [])
        self.assertEqual(r.verdict, Verdict.HEALTHY)
        r = self._scan(text, RecordKind.SPF, include_info=True)
        self.assertEqual(_short(r), [("DNSREC-000", Severity.INFO)])
        self.assertIn("2 line(s) dropped", r.findings[0].message)

    def test_one_file_stands_for_one_name(self):
        # Several DMARC lines are several records of one name.
        text = "\"v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:a@b.test\"\n"
        self.assertEqual(self._scan(text, RecordKind.DMARC).findings, [])
        self.assertEqual(
            _short(self._scan(text * 2, RecordKind.DMARC)),
            [("DMARC-016", Severity.HIGH)])

    def test_alias_in_front_of_dkim_record_is_ignored(self):
        text = (
            "sel.dkim.example.net.\n"
            "\"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPap\""
            " \"iMlrwIaaPcHURo=\"\n"
        )
        self.assertEqual(self._scan(text, RecordKind.DKIM).findings, [])

    def test_no_usable_line_is_high(self):
        for text in ("", "alias.example.net.\n", "\"unrelated\"\n",
                     ";; connection timed out\n"):
            with self.subTest(text=text):
                r = self._scan(text, RecordKind.SPF)
                self.assertEqual(
                    _short(r), [("DNSREC-000", Severity.HIGH)])

    def test_dmarc_without_version_is_reported(self):
        ids = [f.rule_id for f in
               self._scan("\"p=reject\"\n", RecordKind.DMARC).findings]
        self.assertIn("DMARC-004", ids)


class SeveralZonesTests(unittest.TestCase):
    OURS = (
        "_dmarc.example.test. IN TXT \"v=DMARC1; p=reject; adkim=s;"
        " aspf=s; rua=mailto:a@reports.test\"\n"
    )
    THEIRS = "$ORIGIN reports.test.\n@ IN TXT \"v=spf1 -all\"\n"
    PERMIT = "example.test._report._dmarc IN TXT \"v=DMARC1\"\n"

    def _scan(self, *texts):
        paths = [write_temp(t)[1] for t in texts]
        try:
            return _short(scan_paths(paths, Options(include_info=True)))
        finally:
            for p in paths:
                os.remove(p)

    def test_destination_zone_in_the_same_run_is_checked(self):
        # The order of the arguments does not matter.
        for texts in ((self.OURS, self.THEIRS), (self.THEIRS, self.OURS)):
            self.assertEqual(
                self._scan(*texts), [("DMARC-015", Severity.MEDIUM)])
        self.assertEqual(
            self._scan(self.OURS, self.THEIRS + self.PERMIT), [])

    def test_sibling_zones_in_separate_files_are_medium(self):
        # The README says so under "False-positive modes".
        ours = "$ORIGIN a.example.test.\n@ IN SOA ns1 h 1 2 3 4 5\n" + (
            "_dmarc IN TXT \"v=DMARC1; p=reject; adkim=s; aspf=s;"
            " rua=mailto:d@b.example.test\"\n")
        theirs = "$ORIGIN b.example.test.\n@ IN SOA ns1 h 1 2 3 4 5\n" + (
            "@ IN TXT \"v=spf1 -all\"\n")
        self.assertEqual(
            self._scan(ours, theirs), [("DMARC-015", Severity.MEDIUM)])

    def test_zone_names_are_collected_once_per_file(self):
        # They were collected again for every DMARC record of the run.
        text = "".join(
            "$ORIGIN d" + str(i) + ".test.\n@ IN SOA ns1 h 1 2 3 4 5\n"
            "_dmarc IN TXT \"v=DMARC1; p=reject; adkim=s; aspf=s;"
            " rua=mailto:a@reports.test\"\n" for i in range(20))
        with mock.patch.object(
                rules, "_zone_names", wraps=rules._zone_names) as names:
            found = self._scan(text, text, self.THEIRS)
        self.assertEqual(found, [("DMARC-015", Severity.MEDIUM)] * 40)
        self.assertEqual(names.call_count, 3)

    def test_alone_it_is_info(self):
        self.assertEqual(
            self._scan(self.OURS), [("DMARC-015", Severity.INFO)])


class SeverityFilterTests(unittest.TestCase):
    def test_filter_looks_at_the_finding(self):
        # SPF-004 is a MEDIUM rule that can give an INFO finding.
        text = "a.test. TXT \"v=spf1 mx ~all\"\n"
        self.assertEqual(scan_text(text, "z", Options()).findings, [])
        self.assertEqual(
            _short(scan_text(text, "z", STRICT)),
            [("SPF-004", Severity.INFO)])


if __name__ == "__main__":
    unittest.main()
