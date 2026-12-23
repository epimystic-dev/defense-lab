"""What counts as a name, and where a name is found in a text.

Every text is written into a configuration file, because there each line is
one live entry and nothing but the text decides.
"""

from __future__ import annotations

import unittest

from tests.support import Case, NAMES, note, run_cli, run_json


WORD = "old-crm"
DOMAIN = "old-crm.example.com"
RANGE = "192.0.2.16/28"


class Matching(Case):
    """Common helper: does a configuration line name the retired thing?"""

    def found(self, name: str, text: str) -> bool:
        self.write(text + "\n", "app.conf")
        outcome = run_json("--retired", name, "--config", "app.conf")
        return "GONE-005" in outcome.ids

    def assert_found(self, name: str, *texts: str) -> None:
        for text in texts:
            with self.subTest(name=name, text=ascii(text)):
                self.assertTrue(self.found(name, text))

    def assert_not_found(self, name: str, *texts: str) -> None:
        for text in texts:
            with self.subTest(name=name, text=ascii(text)):
                self.assertFalse(self.found(name, text))


class TableTests(Matching):
    """The table in the README, cell by cell."""

    # text; found by the word, by the DNS name, by the address range
    TABLE = (
        ("rsync old-crm:/data", True, False, False),
        ("backup@old-crm", True, False, False),
        ("OLD_CRM_URL=x", True, False, False),
        ("old-crm-backup.timer", True, False, False),
        ("https://old-crm.example.com:8443/x", True, True, False),
        ("db.old-crm.example.com.", True, True, False),
        ("old-crm.example.com.other.test", True, False, False),
        ("old-crm2", False, False, False),
        ("gold-crm", False, False, False),
        ("ip4:192.0.2.20", False, False, True),
        ("192.0.2.20:22", False, False, True),
        ("192.0.2.20/24", False, False, True),
        ("192.0.2.16/30", False, False, True),
        ("::ffff:192.0.2.20", False, False, True),
        ("192.0.2.0/24", False, False, False),
        ("192.0.2.32", False, False, False),
    )

    def test_every_cell(self):
        for text, *expected in self.TABLE:
            for name, wanted in zip((WORD, DOMAIN, RANGE), expected):
                with self.subTest(text=text, name=name):
                    self.assertEqual(self.found(name, text), wanted)


class WordTests(Matching):
    def test_case_and_the_two_dashes_do_not_matter(self):
        self.assert_found("old-crm", "old-crm", "OLD-CRM", "Old_Crm")
        self.assert_found("OLD_CRM", "old-crm", "OLD-CRM", "old_crm")

    def test_only_whole_words(self):
        self.assert_not_found(
            "old-crm", "oldcrm", "old crm", "old.crm", "old--crm", "old/crm",
            "xold-crm", "old-crmx", "0old-crm", "old-crm0", "old-cr", "crm")

    def test_any_other_character_is_a_boundary(self):
        for mark in " \t/:=@\"'()[]{}<>,;!?$%&+~^|\\.-_*":
            with self.subTest(mark=mark):
                self.assertTrue(
                    self.found("old-crm", "a" + mark + "old-crm" + mark + "b"))

    def test_a_letter_or_digit_of_any_script_is_part_of_the_word(self):
        # e acute, Cyrillic a, an Arabic-Indic digit
        for letter in "\u00e9\u0430\u0663":
            self.assert_not_found("old-crm", letter + "old-crm",
                                  "old-crm" + letter)

    def test_scripts_without_blanks_are_boundaries(self):
        # Chinese, Hiragana, Katakana, Korean, Thai, a rare Chinese character
        for letter in "\u65e7\u306e\u30f3\uc740\u0e01\U00020001":
            self.assert_found("old-crm", letter + "old-crm" + letter)
            self.assert_not_found("old-crm", letter + "gold-crm" + letter)

    def test_other_hyphens_and_invisible_characters(self):
        for mark in "\u2010\u2011\u2012\u2013\u2212\uff0d":
            self.assert_found("old-crm", "host old" + mark + "crm x")
            self.assert_found(DOMAIN, "https://old%scrm.example.com/" % mark)
        for mark in "\u00ad\u200b\u200c\u200d\u2060\ufeff":
            self.assert_found("old-crm", "host old-%scrm" % mark)
            self.assert_found("192.0.2.20", "host 192.0.%s2.20" % mark)

    def test_other_non_ascii_characters_are_boundaries(self):
        # em dash, no-break space, zero width space, ideographic full stop
        for mark in "\u2014\u00a0\u200b\u3002":
            self.assert_found("old-crm", mark + "old-crm" + mark)

    def test_letters_that_grow_in_lower_case_move_nothing(self):
        # U+0130 has two characters in lower case.
        self.assert_found(
            "old-crm", "\u0130\u0130\u0130 old-crm", "\u0130 old-crm \u0130")

    def test_a_word_with_an_at_sign(self):
        self.assert_found("backup@old-crm", "ssh backup@old-crm true")
        self.assert_not_found("backup@old-crm", "ssh root@old-crm true",
                              "backup old-crm")

    def test_longer_words(self):
        self.assert_found("old-crm-v2", "ssh old_crm_v2", "x-old-crm-v2-y")
        self.assert_not_found("old-crm-v2", "ssh old-crm", "old-crm-v20")

    def test_a_short_word_is_found_in_longer_names(self):
        # A documented false alarm: list the look-alike as not part of it.
        self.assert_found("crm", "ssh new-crm", "crm.example.org")


class DomainTests(Matching):
    def test_the_name_and_every_name_below_it(self):
        self.assert_found(
            DOMAIN, DOMAIN, DOMAIN + ".", DOMAIN.upper(), "a.b." + DOMAIN,
            "_sip._tcp." + DOMAIN, "*." + DOMAIN, "root@" + DOMAIN,
            "(" + DOMAIN + ")", DOMAIN + ":443", "https://" + DOMAIN + "/")

    def test_other_names_are_not_taken_for_it(self):
        self.assert_not_found(
            DOMAIN, "example.com", "crm.example.com", "x-" + DOMAIN,
            "gold-crm.example.com", DOMAIN + "x", DOMAIN + ".test",
            "old-crm.example.org", "old-crm")

    def test_a_long_run_of_labels(self):
        self.assert_found(DOMAIN, "a." * 200 + DOMAIN)


class AddressTests(Matching):
    def test_the_ways_to_write_one_address(self):
        self.assert_found(
            "192.0.2.20", "192.0.2.20", "(192.0.2.20)", "a=192.0.2.20,b",
            "http://192.0.2.20:8080/x", "root@192.0.2.20", "ip4:192.0.2.20",
            "192.0.2.20/32", "::ffff:192.0.2.20", "\"192.0.2.20\"")

    def test_what_stands_around_an_address_every_day(self):
        self.assert_found(
            "192.0.2.20", "rsync -a 192.0.2.20:/srv/data /backup",
            "192.0.2.20: the old one", "moved away from 192.0.2.20.",
            "ssh -L 8080:192.0.2.20:80 gate", "allow *:192.0.2.20",
            "[192.0.2.20]:22", "tcp://192.0.2.20:443", "!192.0.2.20",
            "192.0.2.20-192.0.2.40", "192.0.2.20 255.255.255.0")
        self.assert_found(
            "2001:db8::20", "rsync -a [2001:db8::20]:/srv /backup",
            "listen [2001:db8::20]:80;", "http://[2001:db8::20]/",
            "2001:db8::20: the old one", "2001:db8::20%eth0")

    def test_a_host_with_its_netmask_is_the_host(self):
        self.assert_found("192.0.2.20", "192.0.2.20/24", "192.0.2.20/8")
        self.assert_found(RANGE, "192.0.2.16/27")

    def test_a_wider_range_is_not_a_hit(self):
        self.assert_not_found(
            "192.0.2.20", "192.0.2.0/24", "192.0.2.16/28", "0.0.0.0/0")
        self.assert_not_found(RANGE, "192.0.2.0/27", "192.0.0.0/16")

    def test_other_addresses(self):
        self.assert_not_found(
            "192.0.2.20", "192.0.2.200", "192.0.2.2", "192.0.2.21",
            "192.0.20.2", "1192.0.2.20", "192.0.2", "192.0.220")

    def test_a_range_and_everything_inside_it(self):
        self.assert_found(RANGE, RANGE, "192.0.2.16", "192.0.2.31",
                          "192.0.2.24/29")
        self.assert_not_found(RANGE, "192.0.2.15", "192.0.2.32",
                              "192.0.2.32/28")

    def test_ip_version_6(self):
        self.assert_found(
            "2001:db8::20", "2001:db8::20", "2001:DB8:0:0:0:0:0:20",
            "2001:0db8:0000:0000:0000:0000:0000:0020", "ip6:2001:db8::20",
            "[2001:db8::20]:443", "2001:db8::20/64", "2001:db8::20/128")
        self.assert_not_found(
            "2001:db8::20", "2001:db8::2", "2001:db8::200", "2001:db8::/32",
            "2001:db8:0:1::20")

    def test_a_range_of_ip_version_6(self):
        self.assert_found(
            "2001:db8:5::/48", "2001:db8:5::1", "2001:db8:5:7::/64",
            "2001:db8:5::/48")
        self.assert_not_found(
            "2001:db8:5::/48", "2001:db8:6::1", "2001:db8::/32")


class FindingTests(Case):
    """How hits become findings."""

    def test_one_finding_for_each_thing_and_line(self):
        self.write("a old-crm\nb 192.0.2.20 old-crm.example.com old-crm\n"
                   "c old-fax and old-crm\n", "app.conf")
        outcome = run_json("--retired", NAMES,
                           "--retired", "old-fax", "--config", "app.conf")
        self.assertEqual(outcome.lines("GONE-005"), [1, 2, 3, 3])
        targets = [f["target"] for f in outcome.of("GONE-005")
                   if f["line"] == 3]
        self.assertEqual(sorted(targets), ["old-crm.example.com", "old-fax"])

    def test_the_longest_name_is_quoted(self):
        self.write("b 192.0.2.20 old-crm old-crm.example.com\n", "app.conf")
        outcome = run_json("--retired", NAMES,
                           "--config", "app.conf")
        self.assertEqual(
            outcome.messages("GONE-005"),
            "a configuration line that is in use names old-crm.example.com")

    def test_the_first_name_is_the_label(self):
        self.write("host old-crm\n", "app.conf")
        for names in ("old-crm,192.0.2.20", "192.0.2.20,old-crm"):
            with self.subTest(names=names):
                _, out, _ = run_cli("--retired", names, "--config", "app.conf")
                label = names.split(",")[0]
                self.assertIn(
                    "MEDIUM GONE-005 app.conf:1 [%s]: a configuration line "
                    "that is in use names old-crm\n" % label, out)


class RefusedNames(Case):
    """A name that cannot be searched for ends the run at once."""

    BAD = (
        "",                                 # nothing
        "https://old-crm.example.com",      # a URL
        "old-crm.example.com/path",
        "old-crm:8080",                     # a port
        "old-crm.example.com:443",
        "192.0.2.20:22",
        "*.example.com",                    # a wildcard
        "old*",
        "12345",                            # digits only
        "10-20",                            # no letter
        "x",                                # one character
        "192.0.2.17/28",                    # not the start of the range
        "old..example.com",                 # an empty label
        "a" * 64 + ".example.com",          # a label of 64 characters
        ".".join(["a" * 60] * 5),           # a name of 304 characters
    )

    def setUp(self):
        super().setUp()
        self.write("host old-crm\n", "app.conf")

    def test_on_the_command_line(self):
        for name in self.BAD:
            with self.subTest(name=name):
                self.assert_refused(
                    "--retired", name, "--config", "app.conf")

    def test_one_bad_name_among_good_ones(self):
        for names in ("old-crm,", ",old-crm", "old-crm,,192.0.2.20",
                      "old-crm,12345", "old-crm,192.0.2.17/28"):
            with self.subTest(names=names):
                self.assert_refused(
                    "--retired", names, "--config", "app.conf")

    def test_in_the_note(self):
        for name in self.BAD:
            for content in (note(retired=[["old-crm", name]]),
                            note(retired=["old-crm", name])):
                with self.subTest(note=content):
                    self.write(content, "note.json")
                    code, out, err = run_cli(
                        "--note", "note.json", "--config", "app.conf")
                    self.assertEqual(code, 2, (out, err))
                    self.assertNotEqual(err.strip(), "")
                    self.assertNotIn("internal error", err)

    def test_the_message_for_an_international_name_says_what_to_do(self):
        for name in ("b\u00fccher.example.com", "old\u2011crm"):
            with self.subTest(name=ascii(name)):
                err = self.assert_refused(
                    "--retired", name, "--config", "app.conf")
                self.assertIn("xn--", err)
                self.assertTrue(err.isascii(), ascii(err))

    def test_the_form_for_international_names_is_accepted(self):
        self.write("host xn--bcher-kva.example.com\n", "app.conf")
        outcome = run_json("--retired", "xn--bcher-kva.example.com",
                           "--config", "app.conf")
        self.assertIn("GONE-005", outcome.ids)


if __name__ == "__main__":
    unittest.main()
