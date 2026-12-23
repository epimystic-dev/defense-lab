"""Files that are not what they were taken for: a page of a longer list, the
answer to one question, an error message, a list without its end."""

from __future__ import annotations

import json
import unittest

from tests.support import Case, OLD_ZONE, ZONE, run_cli, run_json

SOA = ("example.com. 3600 IN SOA ns1.example.com. h.example.com. "
       "1 7200 3600 1209600 3600\n")
WWW = "www.example.com. 60 IN A 192.0.2.10\n"
NS = "example.com. 60 IN NS ns1.example.com.\n"
BANNER = "; <<>> DiG 9.18 <<>> example.com axfr\n"


class Lists(Case):
    ROW = {"name": "www", "status": "active"}

    def setUp(self) -> None:
        super().setUp()
        self.write("[{\"name\": \"old-crm\", \"status\": \"active\"}]",
                   "old.json")

    ARGV = ("--retired", "old-crm", "--list", "list.json",
            "--before", "list=old.json")

    def with_fields(self, fields: dict) -> str:
        return self.write(json.dumps({"items": [self.ROW], **fields}),
                          "list.json")

    def test_a_page_of_a_longer_list(self):
        for fields in (
            {"total": {"value": 1234, "relation": "eq"}}, {"total": "1,234"},
            {"total": 1234.0}, {"total": "10000+"}, {"recordsTotal": 1234},
            {"numFound": 1234}, {"rowCount": 1234}, {"resultCount": 1234},
            {"totalResultCount": 1234}, {"num_results": 44}, {"results": 44},
            {"itemCount": 900}, {"@odata.count": 300}, {"total_count": "5,000"},
            {"itemsRemaining": 44}, {"num_pages": 9}, {"pages": 9},
            {"moreRecords": True}, {"more": True}, {"hasMoreData": True},
            {"moreResultsAvailable": True}, {"partial": True},
            {"nextPageNumber": 2}, {"isLast": False}, {"isLastPage": False},
            {"last": False}, {"complete": False}, {"done": False},
            {"page": "1 of 9"}, {"showing": "1-50 of 1,234"},
            {"next": None, "previous": "https://api.test/?page=1"},
            {"hasPreviousPage": True}, {"offset": 50, "limit": 50},
            {"startAt": 50}, {"page": 3, "per_page": 50}, {"pageNumber": 2},
            {"meta": {"links": [{"rel": "next", "href": "/2"}]}},
            {"limit": 1, "offset": 0, "total": None, "more": True},
        ):
            with self.subTest(fields=fields):
                self.with_fields(fields)
                self.assert_unusable("list.json", *self.ARGV)

    def test_a_whole_list(self):
        for fields in (
            {"pageInfo": {"hasNextPage": False, "endCursor": "Y3Vyc29yOnYy"}},
            {"isLast": True, "last": True, "more": False, "partial": False},
            {"page": 1, "pages": 1, "page_size": 100, "offset": 0},
            {"page": "1 of 1", "total": {"value": 1}, "startIndex": 1},
            {"accountId": 4711, "maxResults": 50, "resultsPerPage": 100},
            {"previous": None, "limit": 100, "took": 35, "totalTimeMs": 35},
            {"errors": None, "error": "", "success": True, "country": 49},
            {"meta": {"links": [{"label": "Next", "url": None}]}},
            {"start": 1766480000, "version": "3 of hearts"},
        ):
            with self.subTest(fields=fields):
                self.with_fields(fields)
                self.assert_gone(run_json(*self.ARGV))

    def test_a_cursor_without_the_word_that_it_is_the_last(self):
        for info in ({"endCursor": "abc"},
                     {"endCursor": "abc", "hasNextPage": True},
                     {"nextCursor": "abc", "hasNextPage": False}):
            with self.subTest(info=info):
                self.with_fields({"pageInfo": info})
                self.assert_unusable("list.json", *self.ARGV)

    def test_an_error_message(self):
        for text in (
            '{"errors":[{"message":"Not authenticated","code":401}]}',
            '{"errors":[{"name":"AuthError","message":"token expired"}]}',
            '{"error":[{"name":"x"}]}',
            '[{"message":"Session expired","errorCode":"INVALID"}]',
            '{"items":[{"name":"www"}],"error":"timeout after 1 row"}',
            '{"items":[{"name":"www"}],"success":false}',
            '{"status":"error","details":[{"text":"no access"}]}',
            "<html><head><title>502 Bad Gateway</title></head>\n"
            "<body><h1>502 Bad Gateway</h1></body></html>\n",
            "\n<!DOCTYPE html>\n<p>sign in</p>\n<p>here</p>\n",
            "message,code\nNot authenticated,401\n",
        ):
            for option in ("--list", "--logins"):
                with self.subTest(text=text, option=option):
                    self.write(text, "list.json")
                    self.assert_unusable(
                        "list.json", "--retired", "old-crm", option,
                        "list.json", "--before", "list=old.json")
        # A list of things may have such columns, and unknown ones.
        for text in ('[{"name":"www","error":null,"message":"fine"}]',
                     "monitor\nwww\n"):
            with self.subTest(text=text):
                self.write(text, "list.json")
                self.assert_gone(run_json(*self.ARGV))

    def test_a_second_list_further_down(self):
        self.write(json.dumps({
            "servers": [{"name": "fax-gw", "status": "Retired"}],
            "network": {"devices": [{"name": "old-crm",
                                     "status": "Retired"}]}}), "list.json")
        self.write(OLD_ZONE, "zone.txt")
        err = self.assert_unusable("list.json", "--inventory", "list.json",
                                   "--dns", "zone.txt")
        self.assertIn('"devices"', err)

    def test_the_state_of_a_cloud_instance(self):
        for state, rules in (("terminated", []), ("stopped", ["GONE-006"]),
                             ("running", ["GONE-005"])):
            with self.subTest(state=state):
                self.write(json.dumps([{
                    "State": {"Code": 48, "Name": state},
                    "Tags": [{"Key": "Name", "Value": "old-crm"}]}]),
                    "list.json")
                self.assertEqual(run_json(*self.ARGV).ids, rules)

    def test_the_power_state_of_a_virtual_machine(self):
        for text, rules in (
            ("Name,PowerState\nold-crm,PoweredOff\n", ["GONE-006"]),
            ("Name,State\nold-crm,shut off\n", ["GONE-006"]),
            ("Name,Power State\nold-crm,Powered On\n", ["GONE-005"]),
        ):
            with self.subTest(text=text):
                self.write(text, "list.json")
                self.assertEqual(run_json(*self.ARGV).ids, rules)
        self.write("Name,Status\nold-crm,Retired\nwww,Powered On\n"
                   "esx1,Maintenance\n", "a.csv")
        self.assert_gone(run_json("--inventory", "a.csv", "--dns",
                                  self.write(ZONE, "zone.txt")))


class Zones(Case):
    def zone(self, text: str, *argv: str):
        self.write(text, "zone.txt")
        self.write(OLD_ZONE, "old.txt")
        return run_json("--retired", "old-crm.example.com", "--dns",
                        *(argv or ("zone.txt",)), "--before", "dns=old.txt")

    def test_the_answer_to_one_question(self):
        for text in (
            SOA, SOA + SOA,
            "; <<>> DiG 9.18 <<>> example.com ANY +noall +answer\n"
            + SOA + NS + WWW,
            "; <<>> DiG 9.10.6 <<>> +noall +answer example.com SOA\n"
            ";; global options: +cmd\n" + SOA,
            "; <<>> DiG 9.18 <<>> example.com ixfr=5\n" + SOA + WWW + SOA,
        ):
            with self.subTest(text=text):
                self.assert_only(self.zone(text), "GONE-010")

    def test_transfers_that_broke_off(self):
        other = ";; AXFR for example.com.\n"
        for text in (
            "; <<>> DiG 9.18 <<>> -taxfr example.com\n" + SOA + WWW,
            other + SOA + WWW,
            other + SOA + WWW + ";; ERROR: failed to query server 192.0.2.53\n",
            BANNER + SOA + WWW + SOA
            + ";; XFR size: 400 records (messages 3, bytes 9000)\n",
            other + SOA + WWW + SOA
            + ";; Received 9000 B (3 messages, 400 records)\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(set(self.zone(text).ids), {"GONE-010"})
        for text in (
            "; <<>> DiG 9.18 <<>> -taxfr example.com\n" + SOA + WWW + SOA,
            other + SOA + WWW + SOA
            + ";; Received 90 B (1 messages, 3 records)\n",
            (BANNER + SOA + WWW + SOA
             + ";; XFR size: 3 records (messages 1, bytes 900)\n") * 2,
        ):
            with self.subTest(text=text):
                self.assert_gone(self.zone(text))

    def test_complete_names_without_the_last_dot(self):
        text = ("example.com 3600 IN SOA ns1.host.test. dns.host.test. "
                "1 2 3 4 5\nwww.example.com. 1 IN A 192.0.2.10\n")
        outcome = self.zone(text, "example.com=zone.txt")
        self.assertEqual(outcome.ids[0], "GONE-000")
        self.assertIn("--dns .=FILE", outcome.messages("GONE-000"))
        self.assert_gone(self.zone(text, ".=zone.txt"))


class OtherFiles(Case):
    def test_a_unit_list_without_its_last_line(self):
        head = "UNIT FILE STATE PRESET\n"
        row = "ssh.service enabled enabled\n"
        foot = "\n1 unit files listed.\n"
        self.write("old-crm.timer enabled\n", "old.txt")
        argv = ("--retired", "old-crm", "--jobs", "units.txt",
                "--before", "jobs=old.txt")
        for text, rules in ((head + row, ["GONE-010"]),
                            (head + row + foot + head + row, ["GONE-010"]),
                            (head + row + head + row + foot, ["GONE-010"]),
                            (head + row + foot, []), (row, [])):
            with self.subTest(text=text):
                self.write(text, "units.txt")
                self.assertEqual(run_json(*argv).ids, rules)

    def test_an_inventory_is_no_current_list(self):
        self.write("hostname,status\nold-crm,Retired\n", "i.csv")
        self.write("monitor\nold-crm\n", "m.csv")
        argv = ("--inventory", "i.csv", "--dns", self.write(ZONE, "zone.txt"),
                "--before", "list=m.csv")
        outcome = run_json(*argv)
        self.assert_only(outcome, "GONE-009")
        self.assertIn("no current --list file", outcome.messages("GONE-009"))
        self.assertEqual(outcome.summary["gone_since_before"], 0)
        self.assert_gone(run_json(*argv, "--list", "i.csv"))

    def test_nothing_is_no_longer_there_in_half_a_file(self):
        self.write(SOA + WWW + ";; communications error to 192.0.2.53#53: "
                   "end of file\n", "zone.txt")
        self.write(OLD_ZONE, "old.txt")
        argv = ("--retired", "old-crm.example.com", "--dns", "zone.txt",
                "--before", "dns=old.txt")
        self.assertEqual(run_json(*argv).summary["gone_since_before"], 0)
        self.assertNotIn("no longer there", run_cli(*argv)[1])


if __name__ == "__main__":
    unittest.main()
