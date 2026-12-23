"""Reading zone files, and the three rules that only look at DNS."""

from __future__ import annotations

import ipaddress
import unittest

from tests.support import Case, NAMES, OLD_ZONE, ZONE, run_cli, run_json


# A line that a test adds to this zone is line 5.
HEAD = (
    "$ORIGIN example.com.\n"
    "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
    "@ IN NS ns1\n"
    "ns1 IN A 192.0.2.2\n"
)
DOMAIN = "old-crm.example.com"


class ZoneCase(Case):
    def look(self, text: str, *argv: str, retired: str = NAMES):
        self.write(text, "zone.txt")
        return run_json("--retired", retired, "--dns", "zone.txt", *argv)


class OwnerTests(ZoneCase):
    """GONE-001 in all the ways an owner can be written."""

    OWNERS = (
        "old-crm A 192.0.2.9",
        "old-crm IN A 192.0.2.9",
        "old-crm 3600 IN A 192.0.2.9",
        "old-crm IN 3600 A 192.0.2.9",
        "old-crm 1h30m IN A 192.0.2.9",
        "old-crm 3600 A 192.0.2.9",
        "old-crm\tIN\tA\t192.0.2.9",
        "old-crm in a 192.0.2.9",
        "OLD-CRM IN A 192.0.2.9",
        "old-crm.example.com. IN A 192.0.2.9",
        "old\\045crm IN A 192.0.2.9",
        "old\\-crm IN A 192.0.2.9",
        "old-crm IN A 192.0.2.9 ; still here",
        "db.old-crm IN A 192.0.2.9",
        "*.old-crm IN A 192.0.2.9",
        "old-crm-db IN A 192.0.2.9",
        "old-crm IN AAAA 2001:db8::9",
        "old-crm IN MX 10 mx.example.net.",
        "old-crm IN NS ns.example.net.",
        "old-crm IN TXT \"x\"",
        "old-crm IN CAA 0 issue \"ca.example.net\"",
        "_443._tcp.old-crm IN TLSA 3 1 1 00ff",
    )

    def test_every_form(self):
        for line in self.OWNERS:
            with self.subTest(line=line):
                outcome = self.look(HEAD + line + "\n")
                self.assertEqual(outcome.lines("GONE-001"), [5])
                self.assertNotIn("GONE-002", outcome.ids)
                self.assertNotIn("GONE-010", outcome.ids)
                self.assertEqual(outcome.code, 2)

    def test_other_owners(self):
        for line in ("old-crm2 IN A 192.0.2.9", "gold-crm IN A 192.0.2.9",
                     "crm IN A 192.0.2.9", "x IN A 192.0.2.9"):
            with self.subTest(line=line):
                outcome = self.look(HEAD + line + "\n")
                self.assertNotIn("GONE-001", outcome.ids)
                self.assertNotIn("GONE-002", outcome.ids)

    def test_the_message(self):
        outcome = self.look(HEAD + "old-crm IN A 192.0.2.20\n")
        self.assertEqual(
            outcome.messages("GONE-001"),
            "its DNS record is still published: "
            "old-crm.example.com A 192.0.2.20")
        # The address in the data does not make a second finding.
        self.assertEqual(outcome.ids, ["GONE-001"])

    def test_a_line_that_starts_with_a_blank_has_the_last_owner(self):
        outcome = self.look(
            HEAD + "old-crm IN A 192.0.2.9\n"
                   "        IN TXT \"x\"\n"
                   "\t\tMX 10 mx.example.net.\n"
                   "other   IN A 192.0.2.8\n"
                   "        IN TXT \"y\"\n")
        self.assertEqual(outcome.lines("GONE-001"), [5, 6, 7])

    def test_the_origin(self):
        outcome = self.look(
            HEAD + "$ORIGIN old-crm.example.com.\n"
                   "@ IN A 192.0.2.9\n"
                   "db IN A 192.0.2.8\n"
                   "$ORIGIN example.com.\n"
                   "db IN A 192.0.2.7\n")
        self.assertEqual(outcome.lines("GONE-001"), [6, 7])
        self.assertNotIn("GONE-010", outcome.ids)

    def test_the_root_as_origin(self):
        # The layout that a name server writes for zones it updates itself.
        outcome = self.look(
            "$ORIGIN .\n"
            "$TTL 86400\n"
            "example.com   IN SOA ns1.example.com. root.example.com. (\n"
            "                 1 7200 3600 1209600 3600 )\n"
            "              NS ns1.example.com.\n"
            "$ORIGIN example.com.\n"
            "ns1           A 192.0.2.2\n"
            "old-crm       A 192.0.2.20\n")
        self.assertEqual(outcome.ids, ["GONE-001"])
        self.assertEqual(outcome.lines("GONE-001"), [8])
        self.assertEqual(outcome.summary["zones"], ["example.com"])

    def test_names_of_the_reverse_zone(self):
        reverse = (
            "$ORIGIN 2.0.192.in-addr.arpa.\n"
            "@ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5\n"
            "@ IN NS ns1.example.com.\n"
        )
        lines = ("20 IN PTR new.example.com.\n"      # its own address
                 "21 IN PTR old-crm.example.com.\n"  # another one names it
                 "22 IN PTR new.example.com.\n")
        self.write(ZONE, "forward.txt")
        outcome = self.look(reverse + lines, "--dns", "forward.txt")
        self.assertEqual(outcome.lines("GONE-001"), [4])
        self.assertEqual(outcome.lines("GONE-002"), [5])
        self.assertTrue(outcome.messages("GONE-001").startswith(
            "the reverse DNS record of its address is still published: "))

    def test_reverse_names_of_a_range_and_of_ip_version_6(self):
        for retired, address in (("192.0.2.16/28", "192.0.2.20"),
                                 ("2001:db8::20", "2001:db8::20")):
            with self.subTest(retired=retired):
                name = ipaddress.ip_address(address).reverse_pointer
                outcome = self.look(
                    name + ". IN PTR new.example.com.\n", retired=retired)
                self.assertEqual(outcome.lines("GONE-001"), [1])


class DataTests(ZoneCase):
    """GONE-002: other records that lead to the thing or name it."""

    # Only the DNS name is listed here, so the short names in the data have
    # to be completed with the origin before they can be found.
    TARGETS = (
        "x IN CNAME old-crm",
        "x IN DNAME old-crm",
        "x IN NS old-crm",
        "x IN PTR old-crm",
        "x IN ALIAS old-crm",
        "x IN ANAME old-crm",
        "x IN MX 10 old-crm",
        "x IN KX 10 old-crm",
        "x IN AFSDB 1 old-crm",
        "x IN SVCB 1 old-crm",
        "x IN HTTPS 1 old-crm alpn=h2",
        "_x._tcp IN SRV 0 5 443 old-crm",
        "x IN RP old-crm x",
        "x IN RP x old-crm",
        "x IN NAPTR 100 10 \"s\" \"SIP+D2U\" \"\" old-crm",
        "x IN CNAME db.old-crm",
        "x IN CNAME old-crm.example.com.",
        "x IN TXT \"see old-crm.example.com\"",
        "x IN CAA 0 iodef \"https://old-crm.example.com/report\"",
        "x IN URI 10 1 \"https://old-crm.example.com/\"",
    )

    def test_names_are_taken_from_the_right_place(self):
        for line in self.TARGETS:
            with self.subTest(line=line):
                outcome = self.look(HEAD + line + "\n", retired=DOMAIN)
                self.assertEqual(outcome.lines("GONE-002"), [5])
                self.assertNotIn("GONE-001", outcome.ids)
                self.assertNotIn("GONE-010", outcome.ids)

    def test_both_names_of_the_start_of_authority(self):
        for names in ("old-crm hostmaster", "ns1 old-crm"):
            with self.subTest(names=names):
                outcome = self.look(
                    "$ORIGIN example.com.\n"
                    "@ IN SOA " + names + " 1 7200 3600 1209600 3600\n",
                    retired=DOMAIN)
                self.assertEqual(outcome.lines("GONE-002"), [2])

    def test_addresses_in_the_data(self):
        for line, retired in (
            ("x IN A 192.0.2.20", "192.0.2.20"),
            ("x IN A 192.0.2.20", "192.0.2.16/28"),
            ("x IN AAAA 2001:db8:0::20", "2001:db8::20"),
            ("x IN TXT \"v=spf1 ip4:192.0.2.20 -all\"", "192.0.2.20"),
            ("x IN TXT \"v=spf1 ip4:192.0.2.16/30 -all\"", "192.0.2.16/28"),
        ):
            with self.subTest(line=line, retired=retired):
                outcome = self.look(HEAD + line + "\n", retired=retired)
                self.assertEqual(outcome.lines("GONE-002"), [5])

    def test_a_wider_range_in_the_data_is_not_a_hit(self):
        outcome = self.look(
            HEAD + "x IN TXT \"v=spf1 ip4:192.0.2.0/24 -all\"\n",
            retired="192.0.2.20")
        self.assertNotIn("GONE-002", outcome.ids)

    def test_strings_of_a_text_record_are_joined_first(self):
        outcome = self.look(
            HEAD + "x IN TXT \"v=spf1 ip4:192.0.\" \"2.20 -all\"\n")
        self.assertEqual(outcome.lines("GONE-002"), [5])
        self.assertEqual(
            outcome.messages("GONE-002"),
            "the TXT record of x.example.com still names 192.0.2.20")

    def test_quotes_escapes_and_comments(self):
        for line, found in (
            ("x IN TXT \"a; old-crm\"", True),
            ("x IN TXT \"say \\\"old-crm\\\" ; yes\"", True),
            ("x IN TXT \"old\\045crm\"", True),
            ("x IN TXT \"a\" ; old-crm", False),
            ("x IN TXT \"a\";old-crm", False),
        ):
            with self.subTest(line=line):
                outcome = self.look(HEAD + line + "\n")
                self.assertEqual("GONE-002" in outcome.ids, found)
                self.assertNotIn("GONE-010", outcome.ids)


class RecordTypes(ZoneCase):
    """Every type of the list is known, with data as it is really written."""

    # The types that name a host at a fixed place are tried in DataTests.
    OTHERS = {
        "APL": "1:198.51.100.0/24 !1:198.51.100.64/28",
        "CERT": "1 0 0 YWJj ZGVm",
        "CSYNC": "1 3 A NS AAAA",
        "DHCID": "YWJj ZGVm",
        "DLV": "1 13 2 00ff 00ff",
        "DS": "1 13 2 00ff 00ff",
        "EUI48": "00-00-5e-00-53-2a",
        "EUI64": "00-00-5e-ef-10-00-00-2a",
        "HINFO": "\"PC\" \"any system\"",
        "HIP": "2 200100107B1A74DF365639CC39F1D578 YWJj",
        "IPSECKEY": "10 1 2 198.51.100.7 YWJj",
        "KEY": "256 3 5 YWJj",
        "LOC": "52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m",
        "MB": "mailbox.example.net.",
        "MG": "mailbox.example.net.",
        "MINFO": "admin.example.net. errors.example.net.",
        "MR": "mailbox.example.net.",
        "OPENPGPKEY": "YWJj ZGVm",
        "SMIMEA": "3 1 1 00ff",
        "SPF": "\"v=spf1 -all\"",
        "SSHFP": "4 2 00ff",
        "TA": "1 13 2 00ff",
        "TLSA": "3 1 1 00ff 00ff",
        "URI": "10 1 \"https://www.example.net/\"",
    }

    def test_no_known_type_is_a_gap(self):
        for kind, data in self.OTHERS.items():
            for written in (kind, kind.lower()):
                with self.subTest(kind=written):
                    self.assert_gone(self.judge(
                        zone=ZONE + "x IN %s %s\n" % (written, data)))

    def test_every_type_can_be_a_leftover(self):
        for kind, data in self.OTHERS.items():
            with self.subTest(kind=kind):
                outcome = self.judge(
                    zone=ZONE + "old-crm IN %s %s\n" % (kind, data))
                self.assert_only(outcome, "GONE-001")
                self.assertIn("old-crm.example.com " + kind,
                              outcome.messages("GONE-001"))


class ChainTests(ZoneCase):
    """Aliases of aliases, with the path that is printed."""

    def test_the_path_is_printed(self):
        outcome = self.look(
            HEAD + "a1 IN CNAME a2\n"
                   "a2 IN CNAME a3\n"
                   "a3 IN CNAME old-crm\n"
                   "a4 IN CNAME www\n")
        self.assertEqual(outcome.lines("GONE-002"), [5, 6, 7])
        self.assertIn(
            "the CNAME record of a1.example.com still leads to it: "
            "a1.example.com -> a2.example.com -> a3.example.com"
            " -> old-crm.example.com",
            outcome.messages("GONE-002").splitlines())

    def test_a_chain_that_ends_at_the_address(self):
        outcome = self.look(
            HEAD + "store IN A 192.0.2.20\n"
                   "shop IN CNAME store\n"
                   "@ IN MX 10 shop\n")
        self.assertEqual(outcome.lines("GONE-002"), [5, 6, 7])
        self.assertEqual(
            sorted(outcome.messages("GONE-002").splitlines()), [
                "the A record of store.example.com still leads to it: "
                "store.example.com -> 192.0.2.20",
                "the CNAME record of shop.example.com still leads to it: "
                "shop.example.com -> store.example.com -> 192.0.2.20",
                "the MX record of example.com still leads to it: "
                "example.com -> shop.example.com -> store.example.com"
                " -> 192.0.2.20",
            ])

    def test_only_addresses_and_aliases_are_followed(self):
        # The mail record of "mail" is reported, but what points at "mail"
        # does not reach the retired system through it.
        outcome = self.look(
            HEAD + "mail IN MX 10 old-crm\n"
                   "mail IN A 192.0.2.8\n"
                   "x IN CNAME mail\n")
        self.assertEqual(outcome.lines("GONE-002"), [5])

    def test_a_loop_of_aliases_ends(self):
        outcome = self.look(
            HEAD + "loop1 IN CNAME loop2\n"
                   "loop2 IN CNAME old-crm\n"
                   "old-crm IN CNAME loop1\n"
                   "self IN CNAME self\n")
        self.assertEqual(outcome.lines("GONE-001"), [7])
        self.assertEqual(outcome.lines("GONE-002"), [5, 6])

    def test_a_chain_through_two_files(self):
        self.write(
            "$ORIGIN example.org.\n"
            "@ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5\n"
            "@ IN NS ns1.example.com.\n"
            "shop IN CNAME old-crm.example.com.\n", "org.txt")
        outcome = self.look(
            HEAD + "help IN CNAME shop.example.org.\n", "--dns", "org.txt")
        self.assertEqual(outcome.lines("GONE-002", "org.txt"), [4])
        self.assertEqual(outcome.lines("GONE-002", "zone.txt"), [5])


class LayoutTests(ZoneCase):
    """Lines, parentheses, control lines, origins."""

    def test_parentheses_join_lines(self):
        outcome = self.look(
            "$ORIGIN example.com.\n"
            "@ IN SOA ns1 hostmaster (\n"
            "        1       ; serial (old)\n"
            "        7200 3600\n"
            "        1209600 3600 )\n"
            "@ IN NS ns1\n"
            "ns1 IN A 192.0.2.2\n"
            "old-crm IN A 192.0.2.9\n")
        self.assertEqual(outcome.lines("GONE-001"), [8])
        self.assertEqual(outcome.summary["zones"], ["example.com"])
        self.assertNotIn("GONE-010", outcome.ids)

    def test_data_on_the_second_line_of_a_record(self):
        outcome = self.look(
            HEAD + "x IN TXT ( \"v=spf1\"\n"
                   "  \" ip4:192.0.2.20\" )\n"
                   "old-crm IN A 192.0.2.9\n")
        self.assertEqual(len(outcome.of("GONE-002")), 1)
        self.assertEqual(outcome.lines("GONE-001"), [7])
        self.assertNotIn("GONE-010", outcome.ids)

    def test_blank_lines_and_a_missing_last_line_end(self):
        outcome = self.look(HEAD + "\n   \n\nold-crm IN A 192.0.2.9")
        self.assertEqual(outcome.lines("GONE-001"), [8])
        self.assertNotIn("GONE-010", outcome.ids)

    def test_lines_that_are_not_understood(self):
        # Each of them is a gap, so the answer cannot be "gone".
        for line in (
            "$GENERATE 1-10 host$ A 192.0.2.$",
            "$INCLUDE more.txt",
            "$UNKNOWN x",
            "x IN BOGUS data",
            "x IN MX mx1",
            "x IN SRV 1 2 mx1",
            "x IN CNAME",
            "x IN CNAME a b",
            "x IN A 192.0.2.999",
            "x IN TXT \"open",
            "x IN TXT ( \"open\"",
            "x",
        ):
            with self.subTest(line=line):
                outcome = self.judge(zone=ZONE + line + "\n")
                self.assertEqual(outcome.ids, ["GONE-010"])
                self.assertEqual(outcome.answer, "cannot tell")
                self.assertEqual(outcome.code, 1)

    def test_a_retired_name_in_such_a_line_is_still_found(self):
        for line in ("x IN MX old-crm", "x IN BOGUS old-crm",
                     "x IN TXT \"old-crm", "$UNKNOWN old-crm",
                     "$GENERATE 1-10 x$ CNAME old-crm.example.com."):
            with self.subTest(line=line):
                outcome = self.judge(zone=ZONE + line + "\n")
                self.assertIn("GONE-010", outcome.ids)
                high = [f for f in outcome.findings if f["severity"] == "HIGH"]
                self.assertEqual([f["line"] for f in high], [7])
                self.assertIn("a line that was not understood names old-crm",
                              high[0]["message"])
                self.assertEqual(outcome.answer, "still live")

    def test_gaps_are_counted_by_reason(self):
        outcome = self.judge(
            zone=ZONE + "a IN BOGUS x\nb IN BOGUS x\nc IN MX mx1\n"
                        "d IN BOGUS x\n")
        messages = outcome.messages("GONE-010").splitlines()
        self.assertEqual(len(messages), 2)
        self.assertIn("3 lines were not understood, the first is line 7: "
                      "an unknown record type", messages)

    def test_an_included_file_that_was_given(self):
        self.write("x.example.com. IN A 192.0.2.77\n", "part.txt")
        line = "$INCLUDE zones/part.txt\n"
        self.assert_gone(self.judge("--dns", "part.txt", zone=ZONE + line))
        self.assert_only(self.judge(zone=ZONE + line), "GONE-010")

    def test_origin_from_the_command_line(self):
        plain = "@ IN NS ns1\nold-crm IN A 192.0.2.9\n"
        self.write(plain, "plain.txt")
        outcome = run_json("--retired", DOMAIN,
                           "--dns", "example.com=plain.txt")
        self.assertEqual(outcome.lines("GONE-001", "plain.txt"), [2])
        self.assertEqual(outcome.summary["zones"], ["example.com"])
        self.assertNotIn("GONE-009", outcome.ids)

    def test_a_dot_says_that_all_names_are_complete(self):
        self.write("old-crm.example.com IN A 192.0.2.9\n"
                   "x.example.com IN CNAME old-crm.example.com\n", "full.txt")
        outcome = run_json("--retired", DOMAIN, "--dns", ".=full.txt")
        self.assertEqual(outcome.lines("GONE-001"), [1])
        self.assertEqual(outcome.lines("GONE-002"), [2])

    def test_a_file_whose_name_holds_an_equals_sign(self):
        self.write(HEAD + "old-crm IN A 192.0.2.9\n", "a=zone.txt",
                   on_disk=True)
        outcome = run_json("--retired", DOMAIN, "--dns", "a=zone.txt")
        self.assertEqual(outcome.lines("GONE-001", "a=zone.txt"), [5])

    def test_a_relative_name_without_origin_refuses_the_file(self):
        self.write("example.com. IN NS ns1.example.com.\n"
                   "old-crm IN A 192.0.2.9\n", "zone.txt")
        self.write("@ IN NS ns1.example.com.\n", "at.txt")
        for path in ("zone.txt", "at.txt"):
            with self.subTest(path=path):
                err = self.assert_unusable(
                    path, "--retired", NAMES, "--dns", path)
                self.assertIn("--dns ZONE=", err)

    def test_a_file_without_a_record_is_refused(self):
        for text in ("$TTL 3600\n", "$ORIGIN example.com.\n",
                     "\n; nothing here\n"):
            with self.subTest(text=text):
                self.write(text, "zone.txt")
                self.assert_unusable(
                    "zone.txt", "--retired", NAMES, "--dns", "zone.txt")


class TransferTests(ZoneCase):
    """Saved output of a zone transfer."""

    TRANSFER = (
        "\n"
        "; <<>> dig <<>> axfr example.com @192.0.2.2\n"
        ";; global options: +cmd\n"
        "example.com.\t\t3600\tIN\tSOA\tns1.example.com. "
        "hostmaster.example.com. 1 7200 3600 1209600 3600\n"
        "example.com.\t\t3600\tIN\tRRSIG\tSOA 13 2 3600 20270101000000 "
        "20261201000000 12345 example.com. c2lnbmF0dXJl\n"
        "example.com.\t\t3600\tIN\tNS\tns1.example.com.\n"
        "example.com.\t\t3600\tIN\tDNSKEY\t257 3 13 a2V5 a2V5\n"
        "example.com.\t\t0\tIN\tNSEC3PARAM 1 0 0 -\n"
        "ns1.example.com.\t3600\tIN\tA\t192.0.2.2\n"
        "old-crm.example.com.\t3600\tIN\tA\t192.0.2.20\n"
        "old-crm.example.com.\t3600\tIN\tRRSIG\tA 13 3 3600 20270101000000 "
        "20261201000000 12345 example.com. c2lnbmF0dXJl\n"
        "old-crm.example.com.\t3600\tIN\tNSEC\tshop.example.com. A RRSIG "
        "NSEC\n"
        "shop.example.com.\t3600\tIN\tCNAME\told-crm.example.com.\n"
        "example.com.\t\t3600\tIN\tSOA\tns1.example.com. "
        "hostmaster.example.com. 1 7200 3600 1209600 3600\n"
        ";; Query time: 4 msec\n"
        ";; SERVER: 192.0.2.2#53(192.0.2.2)\n"
        "\n"
    )

    def test_records_are_judged_and_signatures_are_not(self):
        outcome = self.look(self.TRANSFER)
        self.assertEqual(outcome.lines("GONE-001"), [10])
        self.assertEqual(outcome.lines("GONE-002"), [13])
        self.assertEqual(outcome.ids, ["GONE-001", "GONE-002"])

    def test_signing_records_alone_are_no_finding(self):
        for line in (
            "old-crm IN RRSIG A 13 3 3600 20270101000000 20261201000000 "
            "12345 example.com. c2ln",
            "old-crm IN NSEC x.example.com. A RRSIG NSEC",
            "x IN NSEC old-crm.example.com. A RRSIG NSEC",
            "old-crm IN NSEC3 1 0 0 - 2t7b4g4vsa5smi47k61mv5bv1a22bojr A",
            "old-crm IN NSEC3PARAM 1 0 0 -",
            "old-crm IN DNSKEY 257 3 13 a2V5",
            "old-crm IN CDNSKEY 257 3 13 a2V5",
            "old-crm IN CDS 1 13 2 00ff",
            "old-crm IN ZONEMD 1 1 1 00ff",
        ):
            with self.subTest(line=line):
                self.assert_gone(self.judge(zone=ZONE + line + "\n"))

    SWALLOWING = (
        "RRSIG A 13 3 3600 20270101000000 20261201000000 12345 "
        "example.com. ( c2ln",
        "NSEC ( y.example.com. A RRSIG",
        "NSEC3 1 0 0 - ( 2t7b4g4vsa5smi47k61mv5bv1a22bojr A",
        "NSEC3PARAM 1 0 0 ( -",
        "DNSKEY 257 3 13 ( a2V5",
        "CDNSKEY 257 3 13 ( a2V5",
        "CDS 1 13 2 ( 00ff",
        "ZONEMD 1 1 1 ( 00ff",
    )

    def test_a_damaged_signing_record_does_not_hide_a_live_one(self):
        # The closing parenthesis got lost, so the record goes on until the
        # next one closes. What it swallowed is no part of a signature.
        for data in self.SWALLOWING:
            with self.subTest(data=data):
                self.assert_gone(self.judge(
                    zone=ZONE + "x IN " + data + "\n  )\n"))
                outcome = self.judge(
                    zone=ZONE + "x IN " + data + "\n"
                         "old-crm IN A 192.0.2.20\n"
                         "y IN TXT \"a\" )\n")
                self.assertNotEqual(outcome.answer, "gone")
                self.assertNotEqual(outcome.code, 0)


class CommentTests(ZoneCase):
    """A comment is switched off if it holds a complete record."""

    def test_a_record_that_is_commented_out(self):
        for line in (";old-crm IN A 192.0.2.20", "; old-crm IN A 192.0.2.20",
                     ";old-crm.example.com. 3600 IN A 192.0.2.9",
                     ";x IN CNAME old-crm",
                     ";x IN TXT \"v=spf1 ip4:192.0.2.20 -all\""):
            with self.subTest(line=line):
                outcome = self.judge(zone=ZONE + line + "\n")
                self.assert_only(outcome, "GONE-006")
                self.assertEqual(outcome.lines("GONE-006"), [7])
                self.assertEqual(outcome.answer, "switched off")
                self.assertEqual(outcome.code, 1)

    def test_the_message(self):
        outcome = self.judge(zone=ZONE + ";old-crm IN A 192.0.2.20\n")
        self.assertEqual(
            outcome.messages("GONE-006"),
            "a DNS record that is commented out: "
            "old-crm.example.com A 192.0.2.20")

    def test_prose_is_history(self):
        for line in (
            "; old-crm was switched off in May",
            "; old-crm IN TXT gone since May",
            "; old-crm A server in room 4",
            "; MX for old-crm is gone",
            "; NS and PTR of old-crm were deleted",
            ";",
            ";;;;",
        ):
            with self.subTest(line=line):
                self.assert_gone(self.judge(zone=ZONE + line + "\n"))

    def test_a_comment_behind_a_record_is_history(self):
        self.assert_gone(self.judge(
            zone=ZONE + "new IN A 192.0.2.30 ; old-crm IN A 192.0.2.20\n"))


class HeldNames(ZoneCase):
    """GONE-009: was the zone given that would hold the name?"""

    def missing(self, *argv: str, retired: str = DOMAIN):
        outcome = run_json("--retired", retired, *argv)
        return [f for f in outcome.of("GONE-009")
                if "no zone file that holds" in f["message"]]

    def test_no_zone_file_at_all(self):
        self.write("host old-crm.example.com\n", "app.conf")
        found = self.missing("--config", "app.conf")
        self.assertEqual(len(found), 1)
        self.assertIn(
            "no zone file that holds old-crm.example.com was given, so its "
            "DNS records were not looked at", found[0]["message"])

    def test_the_zones_of_a_file(self):
        self.write(HEAD, "soa.txt")
        self.write("$ORIGIN example.com.\nwww IN A 192.0.2.10\n", "origin.txt")
        self.write("www IN A 192.0.2.10\n", "plain.txt")
        self.write("www.example.com. IN A 192.0.2.10\n", "owners.txt")
        self.write("www.example.org. IN A 192.0.2.10\n", "other.txt")
        for path, held in (("soa.txt", True), ("origin.txt", True),
                           ("example.com=plain.txt", True),
                           # A single record does not say that it is all.
                           ("owners.txt", False), ("other.txt", False),
                           ("example.com=owners.txt", True),
                           (".=owners.txt", True), (".=other.txt", False),
                           ("example.org=plain.txt", False)):
            with self.subTest(path=path):
                self.assertEqual(self.missing("--dns", path) == [], held)

    def test_the_name_of_the_zone_itself_is_held(self):
        self.write("$ORIGIN old-crm.example.com.\n"
                   "@ IN SOA ns1.example.net. h.example.net. 1 2 3 4 5\n"
                   "@ IN NS ns1.example.net.\n", "zone.txt")
        self.assertEqual(self.missing("--dns", "zone.txt"), [])

    def test_a_delegated_zone_that_was_not_given(self):
        self.write(HEAD + "crm IN NS ns1.crm\nns1.crm IN A 192.0.2.53\n",
                   "parent.txt")
        self.write("$ORIGIN crm.example.com.\n"
                   "@ IN SOA ns1 hostmaster 1 2 3 4 5\n"
                   "@ IN NS ns1\n"
                   "ns1 IN A 192.0.2.53\n", "child.txt")
        name = "old.crm.example.com"
        self.assertEqual(
            len(self.missing("--dns", "parent.txt", retired=name)), 1)
        self.assertEqual(
            self.missing("--dns", "parent.txt", "child.txt", retired=name), [])

    def test_one_finding_for_each_parent_domain(self):
        self.write(HEAD, "zone.txt")
        outcome = run_json(
            "--retired", "a1.example.org", "--retired", "b1.example.org",
            "--retired", "c1.example.net", "--dns", "zone.txt")
        # The names were never seen either, but that is not said twice.
        self.assertEqual(outcome.ids, ["GONE-009", "GONE-009"])
        for thing in outcome.summary["retired"]:
            self.assertEqual(thing["answer"], "cannot tell")

    def test_an_older_zone_does_not_replace_the_current_one(self):
        self.write(OLD_ZONE, "old.txt")
        self.write("tidy\n", "app.conf")
        outcome = run_json("--retired", NAMES, "--config", "app.conf",
                           "--before", "dns=old.txt")
        self.assert_only(outcome, "GONE-009")
        self.assertIn("no zone file that holds", outcome.messages("GONE-009"))


class WildcardTests(ZoneCase):
    """GONE-012: a wildcard record answers for a name that is gone."""

    def wildcard(self, lines: str, name: str = "old-crm.example.com"):
        self.write(name + ". IN A 192.0.2.20\n", "before.txt")
        self.write(ZONE + lines, "zone.txt")
        outcome = run_json("--retired", name, "--dns", "zone.txt",
                           "--before", "dns=before.txt", "--strict")
        self.assertIn(outcome.ids, ([], ["GONE-012"]))
        return outcome.messages("GONE-012")

    def test_the_message(self):
        self.assertEqual(
            self.wildcard("* IN A 192.0.2.10\n"),
            "old-crm.example.com has no record of its own any more, but the "
            "wildcard *.example.com still answers for it")

    def test_the_closest_name_that_exists_decides(self):
        name = "a.b.example.com"
        for lines, found in (
            ("* IN A 192.0.2.10\n", True),
            ("*.b IN A 192.0.2.10\n", True),
            # b.example.com exists, so *.example.com does not answer.
            ("* IN A 192.0.2.10\nb IN A 192.0.2.11\n", False),
            # It exists as well if only a name below it has a record.
            ("* IN A 192.0.2.10\nc.b IN A 192.0.2.11\n", False),
            ("*.c IN A 192.0.2.10\n", False),
        ):
            with self.subTest(lines=lines):
                self.assertEqual(self.wildcard(lines, name) != "", found)

    def test_it_is_a_note_and_not_a_defect(self):
        self.write(ZONE + "* IN A 192.0.2.10\n", "zone.txt")
        self.write(OLD_ZONE, "old.txt")
        argv = ("--retired", NAMES, "--dns", "zone.txt",
                "--before", "dns=old.txt")
        self.assert_gone(run_json(*argv))
        self.assertEqual(run_json(*argv, "--include-info").code, 0)
        self.assertEqual(run_json(*argv, "--strict").code, 1)
        _, out, _ = run_cli(*argv)
        self.assertNotIn("INFO GONE-012", out)


if __name__ == "__main__":
    unittest.main()
