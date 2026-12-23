"""Parser tests - BIND zone-file shape and bare-record shape."""

from __future__ import annotations

import unittest
from unittest import mock

from tests import support  # noqa: F401

from dnsrec import parse
from dnsrec.parse import parse_bare_text, parse_zone, parse_zone_text
from dnsrec.types import RecordKind


class ZoneParserTests(unittest.TestCase):
    def test_single_spf_record(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "@  IN TXT \"v=spf1 -all\"\n"
        )
        records = parse_zone_text(text)
        self.assertEqual(len(records), 1)
        self.assertIs(records[0].kind, RecordKind.SPF)
        self.assertEqual(records[0].owner, "example.invalid")
        self.assertEqual(records[0].value, "v=spf1 -all")

    def test_dmarc_owner_classification(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject\"\n"
        )
        records = parse_zone_text(text)
        self.assertEqual(len(records), 1)
        self.assertIs(records[0].kind, RecordKind.DMARC)
        self.assertEqual(records[0].owner, "_dmarc.example.invalid")

    def test_dkim_owner_classification(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "sel._domainkey  IN TXT \"v=DKIM1; k=rsa; p=xyz\"\n"
        )
        records = parse_zone_text(text)
        self.assertEqual(len(records), 1)
        self.assertIs(records[0].kind, RecordKind.DKIM)

    def test_comments_and_blank_lines_ignored(self):
        text = (
            "; a comment\n"
            "\n"
            "$ORIGIN example.invalid.\n"
            "@  IN TXT \"v=spf1 -all\"  ; inline comment\n"
        )
        records = parse_zone_text(text)
        self.assertEqual(len(records), 1)
        # The inline comment is stripped from the record body:
        self.assertNotIn(";", records[0].value)

    def test_multi_line_record(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "@  IN TXT ( \"v=spf1 \"\n"
            "            \"include:_spf.example.net \"\n"
            "            \"-all\" )\n"
        )
        records = parse_zone_text(text)
        self.assertEqual(len(records), 1)
        self.assertEqual(
            records[0].value,
            "v=spf1 include:_spf.example.net -all",
        )

    def test_quoted_strings_concatenated(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "sel._domainkey  IN TXT \"v=DKIM1; \" \"k=rsa; p=abc\"\n"
        )
        records = parse_zone_text(text)
        self.assertEqual(len(records), 1)
        self.assertEqual(
            records[0].value, "v=DKIM1; k=rsa; p=abc",
        )

    def test_absolute_owner_preserves_name(self):
        text = (
            "sub.example.invalid.  IN TXT \"v=spf1 -all\"\n"
        )
        records = parse_zone_text(text)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].owner, "sub.example.invalid")

    def test_classifier_catches_v_dmarc2(self):
        # A near-miss on the version is classified by kind so the
        # version rule can fire, rather than being silently dropped as
        # OTHER.
        text = (
            "$ORIGIN example.invalid.\n"
            "sub  IN TXT \"v=DMARC2; p=reject\"\n"
        )
        records = parse_zone_text(text)
        self.assertEqual(len(records), 1)
        self.assertIs(records[0].kind, RecordKind.DMARC)

    def test_semicolon_inside_quoted_string_is_not_a_comment(self):
        text = (
            "$ORIGIN example.invalid.\n"
            "_dmarc  IN TXT \"v=DMARC1; p=reject\"\n"
        )
        records = parse_zone_text(text)
        self.assertEqual(len(records), 1)
        self.assertIn("p=reject", records[0].value)


class BareParserTests(unittest.TestCase):
    def test_bare_spf_lines(self):
        text = (
            "v=spf1 -all\n"
            "v=spf1 include:_spf.example.net -all\n"
        )
        records = parse_bare_text(text, RecordKind.SPF)
        self.assertEqual(len(records), 2)
        for r in records:
            self.assertIs(r.kind, RecordKind.SPF)

    def test_bare_dmarc_strips_surrounding_quotes(self):
        text = (
            "\"v=DMARC1; p=reject\"\n"
        )
        records = parse_bare_text(text, RecordKind.DMARC)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].value, "v=DMARC1; p=reject")

    def test_bare_ignores_blank_and_comments(self):
        text = (
            "# a comment\n"
            "\n"
            "v=spf1 -all\n"
            "; also a comment\n"
        )
        records = parse_bare_text(text, RecordKind.SPF)
        self.assertEqual(len(records), 1)


def _named(text):
    return [(r.owner, r.value) for r in parse_zone_text(text)]


class InheritedOwnerTests(unittest.TestCase):
    # RFC 1035 section 5.1: a line that starts with a blank belongs to
    # the owner of the record above it. Before 0.2.0 such a TXT line was
    # dropped, or filed under the owner "in" when the class was present.
    HEAD = "$ORIGIN example.test.\n@ IN SOA ns1 h 1 2 3 4 5\n"

    def test_without_class(self):
        self.assertEqual(
            _named(self.HEAD + "  TXT \"v=spf1 +all\"\n"),
            [("example.test", "v=spf1 +all")])

    def test_with_class(self):
        self.assertEqual(
            _named(self.HEAD + "\tIN TXT \"v=spf1 +all\"\n"),
            [("example.test", "v=spf1 +all")])

    def test_after_an_intervening_mx_line(self):
        text = (
            self.HEAD
            + "mail 3600 IN MX 10 mx.example.net.\n"
            + "     IN TXT \"v=spf1 -all\"\n"
        )
        self.assertEqual(
            _named(text), [("mail.example.test", "v=spf1 -all")])

    def test_ttl_and_class_in_both_orders(self):
        for prefix in ("3600 IN", "IN 3600", "1h30m IN", "IN 2W", "300", ""):
            with self.subTest(prefix=prefix):
                self.assertEqual(
                    _named(self.HEAD + "  " + prefix + " TXT \"x\"\n"),
                    [("example.test", "x")])
                self.assertEqual(
                    _named("a.example.test. " + prefix + " TXT \"x\"\n"),
                    [("a.example.test", "x")])

    def test_origin_change_keeps_the_previous_owner(self):
        text = (
            self.HEAD + "$ORIGIN other.test.\n"
            + "  TXT \"v=spf1 -all\"\n"
        )
        self.assertEqual(_named(text), [("example.test", "v=spf1 -all")])

    def test_first_record_without_owner_belongs_to_the_origin(self):
        self.assertEqual(
            _named("$ORIGIN example.test.\n  TXT \"v=spf1 -all\"\n"),
            [("example.test", "v=spf1 -all")])

    def test_snippet_that_is_indented_as_a_whole(self):
        # Such snippets were read before 0.2.0 and must stay visible.
        text = (
            "  $ORIGIN example.test.\n"
            "  @       IN TXT \"v=spf1 +all\"\n"
            "  _dmarc  IN TXT \"v=DMARC1; p=none\"\n"
        )
        self.assertEqual(_named(text), [
            ("example.test", "v=spf1 +all"),
            ("_dmarc.example.test", "v=DMARC1; p=none"),
        ])

    def test_indented_owner_that_is_spelled_like_a_type(self):
        # "mx" was read as the type of a record of the owner above.
        for owner in ("mx", "ns", "txt", "a"):
            for middle in ("IN TXT", "300 TXT", "CLASS1 300 TXT", "TXT"):
                with self.subTest(owner=owner, middle=middle):
                    self.assertEqual(
                        _named(self.HEAD + "  " + owner + " " + middle
                               + " \"v=spf1 +all\"\n"),
                        [(owner + ".example.test", "v=spf1 +all")])

    def test_type_after_a_blank_stays_a_type(self):
        for line in (
                "MX 10 mx", "NS ns", "SOA ns mx 1 2 3 4 5", "A 192.0.2.1",
                "RRSIG TXT 8 2 300 20270101000000 20261201000000 1 a. x==",
                "RRSIG A 8 2 300 20270101000000 20261201000000 1 a. x==",
                "NSEC mx A TXT", "NSEC txt TXT RRSIG"):
            with self.subTest(line=line):
                zone = parse_zone(self.HEAD + "  " + line + "\n")
                self.assertEqual(
                    zone.types,
                    {"example.test": {"SOA", line.split()[0]}})


class ZoneTokenTests(unittest.TestCase):
    def test_continuation_line_that_starts_with_a_blank(self):
        text = (
            "$ORIGIN example.test.\n"
            "sel._domainkey IN TXT ( \"v=DKIM1; k=rsa; \" ; comment )\n"
            "    \"p=abc\"\n"
            "    \"def\" )\n"
            "    TXT \"second\"\n"
        )
        self.assertEqual(_named(text), [
            ("sel._domainkey.example.test", "v=DKIM1; k=rsa; p=abcdef"),
            ("sel._domainkey.example.test", "second"),
        ])
        self.assertEqual([r.line for r in parse_zone_text(text)], [2, 5])

    def test_parenthesis_inside_quotes_does_not_join_lines(self):
        text = (
            "a.test. TXT \"note (open\"\n"
            "b.test. TXT \"v=spf1 +all\"\n"
        )
        self.assertEqual(
            _named(text),
            [("a.test", "note (open"), ("b.test", "v=spf1 +all")])

    def test_unclosed_parenthesis_does_not_hide_later_records(self):
        text = (
            "a.test. IN SOA ns1 h ( 1 2 3 4 5\n"
            "b.test. IN TXT \"v=spf1 +all\"\n"
        )
        self.assertEqual(_named(text), [("b.test", "v=spf1 +all")])

    def test_groups_after_an_unclosed_parenthesis_are_still_joined(self):
        text = (
            "a.test. TXT ( \"lost\"\n"
            "b.test. TXT ( \"v=spf1 \"\n"
            "  ( \"mx \" )\n"
            "  \"-all\" )\n"
            "c.test. TXT \"x\"\n"
        )
        self.assertEqual(_named(text), [
            ("a.test", "lost"), ("b.test", "v=spf1 mx -all"),
            ("c.test", "x")])

    def test_each_line_is_split_only_once(self):
        # Every unclosed parenthesis used to read on to the end of the
        # file, which made the run time quadratic.
        text = "x TXT ( \"a\"\n" * 200
        with mock.patch.object(
                parse, "_tokenize", wraps=parse._tokenize) as split:
            self.assertEqual(len(parse_zone_text(text)), 200)
        self.assertEqual(split.call_count, 200)

    def test_class_by_number(self):
        self.assertEqual(
            _named("a.test. CLASS1 TXT \"v=spf1 +all\"\n"),
            [("a.test", "v=spf1 +all")])

    def test_words_that_are_also_types(self):
        for line in ("The key is here.", "It is null and void.",
                     "The sink is full.", "A hip place to be."):
            with self.subTest(line=line):
                self.assertEqual(parse_zone(line + "\n").types, {})
        self.assertEqual(
            parse_zone("a.test. KEY 256 3 8 AQ==\n"
                       "b.test. NULL \\# 1 00\n").types,
            {"a.test": {"KEY"}, "b.test": {"NULL"}})

    def test_decimal_escape(self):
        text = "_dmarc.a.test. TXT \"v=DMARC1\\059 p=none\"\n"
        self.assertEqual(
            _named(text), [("_dmarc.a.test", "v=DMARC1; p=none")])

    def test_character_escape(self):
        text = "a.test. TXT \"say \\\"hi\\\"\\; bye\"\n"
        self.assertEqual(_named(text), [("a.test", "say \"hi\"; bye")])

    def test_owner_that_contains_the_word_txt(self):
        self.assertEqual(
            _named("txt-relay.a.test. IN TXT \"v=spf1 +all\"\n"),
            [("txt-relay.a.test", "v=spf1 +all")])

    def test_unquoted_strings_are_joined_without_a_blank(self):
        self.assertEqual(
            _named("a.test. TXT v=spf1 -all\n"), [("a.test", "v=spf1-all")])

    def test_txt_inside_another_record_is_not_a_record(self):
        self.assertEqual(
            _named("a.test. HINFO \"txt\" \"v=spf1 +all\"\n"), [])

    def test_relative_origin(self):
        text = (
            "$ORIGIN test.\n$ORIGIN example\n"
            "@ TXT \"v=spf1 -all\"\nwww TXT \"x\"\n"
        )
        self.assertEqual(
            _named(text),
            [("example.test", "v=spf1 -all"), ("www.example.test", "x")])

    def test_root_origin(self):
        self.assertEqual(
            _named("$ORIGIN .\nexample.test TXT \"x\"\n"),
            [("example.test", "x")])

    def test_report_permission_is_not_a_policy_record(self):
        text = "a.test._report._dmarc.b.test. TXT \"v=DMARC1\"\n"
        self.assertIs(parse_zone_text(text)[0].kind, RecordKind.OTHER)


class DigOutputTests(unittest.TestCase):
    # ``dig +short TXT`` prints alias targets, every TXT record of the
    # name, and a long record as several quoted strings.
    def _values(self, text, kind):
        return [r.value for r in parse_bare_text(text, kind)]

    def test_spf_keeps_only_spf_lines(self):
        text = (
            "alias.example.net.\n"
            "\"V=SPF1 include:_spf.example.net -all\"\n"
            "\"site-verification=abc\"\n"
        )
        self.assertEqual(
            self._values(text, RecordKind.SPF),
            ["V=SPF1 include:_spf.example.net -all"])

    def test_dkim_keeps_version_or_key(self):
        text = (
            "sel.dkim.example.net.\n\"k=rsa; p=abc\"\n"
            "\"v=DKIM1; k=rsa\"\n\"other\"\n"
        )
        self.assertEqual(
            self._values(text, RecordKind.DKIM),
            ["k=rsa; p=abc", "v=DKIM1; k=rsa"])

    def test_dmarc_keeps_all_lines_only_when_none_has_the_version(self):
        self.assertEqual(
            self._values("\"v=DMARC1; p=none\"\n\"x=1\"\n",
                         RecordKind.DMARC),
            ["v=DMARC1; p=none"])
        self.assertEqual(
            self._values("\"p=none\"\n", RecordKind.DMARC), ["p=none"])

    def test_several_strings_on_one_line_are_joined(self):
        self.assertEqual(
            self._values("\"v=DKIM1; p=abc\" \"def\"\n", RecordKind.DKIM),
            ["v=DKIM1; p=abcdef"])


if __name__ == "__main__":
    unittest.main()
