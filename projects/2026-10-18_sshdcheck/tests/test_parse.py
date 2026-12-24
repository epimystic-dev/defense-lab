"""Parser-level tests for sshdcheck."""

from __future__ import annotations

import unittest

from sshdcheck.parse import (
    ALL,
    EVERYONE,
    GLOBAL,
    MATCH_KEYWORDS,
    SOME,
    applied,
    canonical_keyword,
    effective_global,
    first_global,
    index_by_keyword,
    parse_text,
    reach_of,
    split_csv_or_space,
    tokenize_line,
    value_truthy,
)


class CanonicalKeywordTests(unittest.TestCase):
    def test_known_keywords_fold_to_their_sshd_config_spelling(self):
        self.assertEqual(canonical_keyword("permitrootlogin"), "PermitRootLogin")
        self.assertEqual(canonical_keyword("PERMITROOTLOGIN"), "PermitRootLogin")
        self.assertEqual(canonical_keyword("macs"), "MACs")
        self.assertEqual(canonical_keyword("kexalgorithms"), "KexAlgorithms")

    def test_every_keyword_is_known_in_lower_case(self):
        # "sshd -T" and many people write them like that.
        for line in (
                "include x", "match all", "hostkeyalgorithms x",
                "permitemptypasswords x", "strictmodes x", "usepam x",
                "denyusers x", "maxstartups x", "pubkeyacceptedalgorithms x",
                "hostbasedacceptedalgorithms x", "casignaturealgorithms x",
                "permittunnel x", "gatewayports x", "disableforwarding x",
                "permituserenvironment x", "kbdinteractiveauthentication x",
                "allowusers x", "allowgroups x", "denygroups x",
                "maxsessions x", "authenticationmethods x"):
            keyword = parse_text(line + "\n")[0].keyword
            self.assertNotEqual(keyword, keyword.lower(), line)

    def test_unknown_keyword_passes_through(self):
        self.assertEqual(canonical_keyword("InvisibleThing"), "InvisibleThing")

    def test_an_old_name_gives_the_new_one(self):
        for old, new in (
                ("ChallengeResponseAuthentication",
                 "KbdInteractiveAuthentication"),
                ("skeyauthentication", "KbdInteractiveAuthentication"),
                ("PubkeyAcceptedKeyTypes", "PubkeyAcceptedAlgorithms"),
                ("HostbasedAcceptedKeyTypes", "HostbasedAcceptedAlgorithms"),
                ("DSAAuthentication", "PubkeyAuthentication")):
            with self.subTest(old=old):
                self.assertEqual(canonical_keyword(old), new)
                d = parse_text(old + " no\n")[0]
                self.assertEqual((d.keyword, d.spelled), (new, old))


class ParseTextTests(unittest.TestCase):
    def test_strips_blank_lines_and_comments(self):
        text = "\n# a comment\n\nPort 22\n"
        directives = parse_text(text)
        self.assertEqual(len(directives), 1)
        self.assertEqual(directives[0].keyword, "Port")
        self.assertEqual(directives[0].value, "22")

    def test_records_physical_line_numbers(self):
        text = "\n\nPermitRootLogin no\n"
        directives = parse_text(text)
        self.assertEqual(directives[0].line, 3)

    def test_multi_word_value_is_preserved(self):
        text = (
            "Ciphers aes256-ctr,aes128-ctr,chacha20-poly1305@openssh.com\n"
        )
        directives = parse_text(text)
        self.assertEqual(directives[0].keyword, "Ciphers")
        self.assertIn("chacha20-poly1305", directives[0].value)

    def test_match_block_marks_following_lines(self):
        text = (
            "PermitRootLogin no\n"
            "Match User admin\n"
            "    AllowTcpForwarding yes\n"
        )
        directives = parse_text(text)
        # Pre-Match directive is global.
        self.assertFalse(directives[0].in_match)
        # The Match directive itself is a marker; downstream rules see
        # it but don't apply global rules to it.
        self.assertEqual(directives[1].keyword, "Match")
        # Everything after Match is scoped to the match block.
        self.assertTrue(directives[2].in_match)

    def test_tabs_and_spaces_are_both_separators(self):
        text = "PermitRootLogin\tno\n"
        directives = parse_text(text)
        self.assertEqual(directives[0].value, "no")


class LineEndTests(unittest.TestCase):
    """Only a line feed ends a line for sshd. Other characters that look
    like a line end must not turn the rest of a comment into a setting.
    """

    def test_other_line_ends_do_not_split_a_line(self):
        for ch in "\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029":
            with self.subTest(ch=ascii(ch)):
                self.assertEqual(
                    parse_text("# note" + ch + "PermitRootLogin no\n"), [])
                d = parse_text("Banner /a" + ch + "b\nUsePAM yes" + ch + "\n")
                self.assertEqual([(x.keyword, x.line) for x in d],
                                 [("Banner", 1), ("UsePAM", 2)])

    def test_what_sshd_skips_at_both_ends(self):
        for text in ("UsePAM yes\r\n", " \t\rUsePAM yes \t\r\n",
                     "UsePAM yes \f\n", "UsePAM yes"):
            with self.subTest(text=text):
                self.assertEqual(parse_text(text)[0].args, ("yes",))

    def test_a_line_that_starts_with_another_blank_is_no_setting(self):
        # sshd calls it a bad option and does not start.
        for ch in "\x0b\x0c\xa0\u3000\ufeff":
            with self.subTest(ch=ascii(ch)):
                self.assertNotEqual(
                    parse_text(ch + "UsePAM yes\n")[0].keyword, "UsePAM")


class ReachTests(unittest.TestCase):
    def test_which_connections_satisfy_a_match_line(self):
        for line, reach in (
                ("all", ALL), ("ALL", ALL), ("User *", EVERYONE),
                ("User=*", EVERYONE), ("user a,*", EVERYONE),
                ("User **", EVERYONE), ('User "*"', EVERYONE),
                ("Group *", EVERYONE), ("Host *", EVERYONE),
                ("Address *", EVERYONE), ("LocalAddress *", EVERYONE),
                ("Address 0.0.0.0/0,::/0", EVERYONE),
                ("User * Host * Address *", EVERYONE),
                ("User * # note", EVERYONE), ("all # don't", ALL),
                ("User ?*", EVERYONE), ("User *?", EVERYONE),
                # Up to 9.8 these mean "User *", later they do not.
                ("User = *", SOME), ("User =*", SOME), ("User= *", SOME),
                # Up to 9.8 the quotes belong to the pattern.
                ("User '*'", SOME), ("'all'", SOME), ("User \\*", SOME),
                ("User *,!root", SOME), ("User !root,*", SOME),
                ("User a*", SOME), ("User ??*", SOME), ("User ?", SOME),
                ("User", SOME), ("User =", SOME), ("User ''", SOME),
                ("Address 0.0.0.0/0", SOME), ("Address ::/0", SOME),
                ("Address 0.0.0.0/0,::/0,!10.0.0.0/8", SOME),
                ("User * Group git", SOME), ("LocalPort 22", SOME),
                ("Invalid-User", SOME), ("RDomain *", SOME),
                ("Unheard-Of *", SOME), ("all User *", SOME),
                ("User * all", SOME), ("# all", SOME)):
            with self.subTest(line=line):
                self.assertEqual(
                    parse_text("Match " + line + "\n")[0].reach, reach)
        self.assertEqual(reach_of([]), SOME)

    def test_a_block_starts_with_match_and_ends_with_the_next_one(self):
        d = parse_text("Port 1\nMatch all\nPort 2\nMatch User x\nPort 3\n"
                       "Match User *\nPort 4\n")
        self.assertEqual(
            [(x.value, x.reach, x.block and x.block.line) for x in d
             if x.keyword == "Port"],
            [("1", GLOBAL, None), ("2", ALL, 2), ("3", SOME, 4),
             ("4", EVERYONE, 6)])

    def test_the_block_around_an_include_line_narrows_the_file(self):
        want = {
            (ALL, "all"): ALL, (ALL, "User *"): EVERYONE,
            (ALL, "User x"): SOME, (EVERYONE, "all"): EVERYONE,
            (EVERYONE, "User *"): EVERYONE, (EVERYONE, "User x"): SOME,
            (SOME, "all"): SOME, (SOME, "User *"): SOME,
        }
        outer = {ALL: "all", EVERYONE: "User *", SOME: "User y"}
        for (reach, line), expected in want.items():
            with self.subTest(reach=reach, line=line):
                block = parse_text("Match " + outer[reach] + "\n")[0]
                d = parse_text("Port 1\nMatch " + line + "\nPort 2\n",
                               "x", block)
                self.assertEqual(
                    [d[0].reach, d[2].reach], [reach, expected])

    def test_applied(self):
        for text, want in (
                # Allowed after Match: the block wins, wherever it stands.
                ("Banner a\nMatch all\nBanner b\n", "b"),
                ("Match User *\nBanner b\nMatch all\nBanner c\n", "b"),
                ("Banner a\nMatch User x\nBanner b\n", "a"),
                ("Match User x\nBanner b\n", None),
                # Not allowed there: "Match all" continues the global part.
                ("Ciphers a\nMatch all\nCiphers b\n", "a"),
                ("Match all\nCiphers b\n", "b"),
                ("Match User *\nCiphers b\n", None)):
            keyword = "Ciphers" if "Ciphers" in text else "Banner"
            with self.subTest(text=text):
                d = applied(index_by_keyword(parse_text(text)), keyword)
                self.assertEqual(d and d.value, want)

    def test_the_table_of_settings_uses_the_new_names(self):
        for name in MATCH_KEYWORDS:
            self.assertEqual(canonical_keyword(name).lower(), name)
        self.assertIn("passwordauthentication", MATCH_KEYWORDS)
        for name in ("usepam", "ciphers", "macs", "kexalgorithms", "port",
                     "maxstartups", "strictmodes", "permituserenvironment",
                     "hostkeyalgorithms", "logingracetime"):
            self.assertNotIn(name, MATCH_KEYWORDS)


class TokenizeLineTests(unittest.TestCase):
    """The expected results were compared with the OpenSSH 10.2 client,
    which reads its file with the same two functions as sshd.
    """

    def test_lines_that_sshd_accepts(self):
        for line, expected in (
            ("User a", ("User", ["a"])),
            ("  User\ta  ", ("User", ["a"])),
            ("User=a", ("User", ["a"])),
            ("User = a", ("User", ["a"])),
            ("User a=b", ("User", ["a=b"])),
            ('"User" a', ("User", ["a"])),
            ("=User a", ("User", ["a"])),
            ('Us"er" a', ("User", ["a"])),
            ('"Us"er a', ("Us", ["er", "a"])),
            ('""User a', ("User", ["a"])),
            ('"" User=a', ("User", ["a"])),
            ('"User"=a', ("User", ["=a"])),
            ('User"" a', ("User", ["a"])),
            ('User "a b" # c', ("User", ["a b"])),
            ("User 'a b'", ("User", ["a b"])),
            ('User "a"b', ("User", ["ab"])),
            ("User a#b", ("User", ["a#b"])),
            ('User a #"x', ("User", ["a"])),
            ("User a\\ b", ("User", ["a b"])),
            ('User "a\\"b"', ("User", ['a"b'])),
            ('User "a\\ b"', ("User", ["a\\ b"])),
            ("User a\\\\b", ("User", ["a\\b"])),
            ("SetEnv A=b C=d", ("SetEnv", ["A=b", "C=d"])),
            ('User ""', ("User", [""])),
        ):
            with self.subTest(line=line):
                self.assertEqual(tokenize_line(line), expected)

    def test_only_one_equals_sign_is_skipped(self):
        self.assertEqual(tokenize_line("User == a"), ("User", ["=", "a"]))

    def test_lines_without_a_setting(self):
        for line in ("", "   ", "# User a", "  #User a", "=", '"User'):
            with self.subTest(line=line):
                self.assertIsNone(tokenize_line(line))

    def test_keyword_without_arguments(self):
        self.assertEqual(tokenize_line("User # a"), ("User", []))

    def test_unclosed_quote_keeps_the_text(self):
        self.assertEqual(tokenize_line("User 'a b"), ("User", ["'a", "b"]))

    def test_parse_text_stores_arguments_and_joined_value(self):
        d = parse_text('SetEnv  A=b   "C=d e"  # note\n')[0]
        self.assertEqual(d.args, ("A=b", "C=d e"))
        self.assertEqual(d.value, "A=b C=d e")
        self.assertEqual(parse_text("Banner /etc/a#b\n")[0].value,
                         "/etc/a#b")


class IndexByKeywordTests(unittest.TestCase):
    def test_first_and_effective_global_return_the_first_line(self):
        text = (
            "PermitRootLogin yes\n"
            "PermitRootLogin no\n"
        )
        directives = parse_text(text)
        idx = index_by_keyword(directives)
        self.assertEqual(first_global(idx, "PermitRootLogin").value, "yes")
        self.assertEqual(
            effective_global(idx, "PermitRootLogin").value, "yes")

    def test_match_scoped_entries_do_not_count_as_global(self):
        text = (
            "Match User admin\n"
            "    AllowTcpForwarding yes\n"
        )
        directives = parse_text(text)
        idx = index_by_keyword(directives)
        self.assertIsNone(effective_global(idx, "AllowTcpForwarding"))


class CsvOrSpaceTests(unittest.TestCase):
    def test_commas(self):
        self.assertEqual(
            split_csv_or_space("a,b,c"), ["a", "b", "c"])

    def test_whitespace(self):
        self.assertEqual(
            split_csv_or_space("a   b\tc"), ["a", "b", "c"])

    def test_mixed(self):
        self.assertEqual(
            split_csv_or_space("a, b ,c"), ["a", "b", "c"])


class ValueTruthyTests(unittest.TestCase):
    def test_yes_no(self):
        self.assertIs(value_truthy("yes"), True)
        self.assertIs(value_truthy("YES"), True)
        self.assertIs(value_truthy("no"), False)
        self.assertIs(value_truthy("No"), False)

    def test_unknown_returns_none(self):
        self.assertIsNone(value_truthy("prohibit-password"))
        self.assertIsNone(value_truthy(""))


if __name__ == "__main__":
    unittest.main()
