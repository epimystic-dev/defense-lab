"""Ways in which a leftover, or a file that is not whole, once passed as "gone".

Every case here was answered with "gone" and exit code 0 by an early version,
or raised an alarm about something healthy.
"""

from __future__ import annotations

import json
import unittest

from tests.support import Case, OLD_ZONE, ZONE, note, run_cli, run_json


SOA = ("example.com. 3600 IN SOA ns1.example.com. h.example.com. "
       "1 7200 3600 1209600 3600\n")
WWW = "www.example.com. 60 IN A 192.0.2.10\n"
BANNER = "; <<>> DiG 9.18 <<>> axfr example.com\n"


class Found(Case):
    """The name is there, written in a way that has to be recognised."""

    def look(self, name: str, option: str, text: str):
        """The rules that fire for one more line in a file."""
        self.write(ZONE, "zone.txt")
        self.write("# %s\n" % name, "old.txt")
        self.write(text, "file.txt")
        return run_json("--retired", name, "--dns", "zone.txt", option,
                        "file.txt", "--before", "config=old.txt")

    def assert_live(self, name: str, *texts: str, option: str = "--config",
                    rule: str = "GONE-005") -> None:
        for text in texts:
            with self.subTest(name=name, text=text):
                self.assert_only(self.look(name, option, text + "\n"), rule)

    def assert_silent(self, name: str, *texts: str) -> None:
        for text in texts:
            with self.subTest(name=name, text=text):
                self.assert_gone(self.look(name, "--config", text + "\n"))

    def test_a_value_right_behind_a_short_option(self):
        self.assert_live(
            "192.0.2.20", "5 4 * * * mysqldump -h192.0.2.20 -uroot crm",
            option="--jobs", rule="GONE-003")
        self.assert_live("192.0.2.20", "check -H192.0.2.20",
                         "[\"-h192.0.2.20\"]", "x '-h192.0.2.20/32'")
        self.assert_live("old-crm", "mysqldump -hold-crm x", "-Hold-crm")
        self.assert_live("db-old.example.com", "ping -hdb-old.example.com")
        self.assert_silent("old-crm", "x --hold-crm", "x-hold-crm",
                           "-hgold-crm")

    def test_escaped_dots_and_dashes(self):
        self.assert_live(
            "crm.example.com",
            r"RewriteCond %{HTTP_HOST} ^crm\.example\.com$ [NC]",
            r"server_name ~^(www\.)?crm\.example\.com$;",
            r"host ~ crm[.]example[.]com$",
            "match \"^crm\\\\.example\\\\.com$\"")
        self.assert_live("192.0.2.20", r"SetEnvIf Addr ^192\.0\.2\.20$ x")
        self.assert_live("old-crm", r"After=srv-old\x2dcrm.mount",
                         r"old\-crm", r'printf "crm\nold-crm\n"')

    def test_file_names_made_of_a_host_name(self):
        self.assert_live(
            "crm.example.com", "ssl_certificate crm.example.com.pem;",
            "gzip crm.example.com_access.log", "crm.example.com-access.log",
            "include crm.example.com.conf;", "crm.example.com.tar.gz")
        self.assert_silent("crm.example.com", "goldcrm.example.com.pem")

    def test_units_with_a_host_name(self):
        outcome = self.look(
            "crm.example.com", "--jobs", "UNIT FILE STATE PRESET\n"
            "tunnel@crm.example.com.service enabled enabled\n"
            "crm.example.com.timer enabled enabled\n\n2 unit files listed.\n")
        self.assertEqual(outcome.lines("GONE-003"), [2, 3])

    def test_the_short_name_in_file_names(self):
        for name, text in (
            ("old-crm.example.com", "gzip > /backup/old-crm.sql.gz"),
            ("old-crm.example.com", "old-crm.2026-01-31.sql.gz"),
            ("crm.example.com", "/srv/crm/run.sh"),
            ("crm.example.com", "/backup/crm.sql.gz"),
            ("crm.example.com", "mysqldump -hcrm x"),
        ):
            with self.subTest(text=text):
                self.assert_only(self.look(name, "--config", text + "\n"),
                                 "GONE-011")
        # The full name of something else, and usual directories.
        self.assert_silent("old-crm.example.com",
                           "/etc/x/old-crm.example.org.conf")
        self.assert_silent("mail.example.com", "/var/mail/x")

    def test_both_ends_of_a_link_are_hosts(self):
        self.assert_live("192.0.2.16", "ip addr add 192.0.2.16/31 dev eth0")
        self.assert_live("192.0.2.17", "ip addr add 192.0.2.17/31 dev eth0")
        self.assert_live("192.0.2.16/31", "route 192.0.2.16/31")
        self.assert_live("2001:db8::10", "addr 2001:db8::10/127")
        self.assert_silent("192.0.2.16", "route 192.0.2.16/30")

    def test_a_job_that_was_switched_off_with_a_word(self):
        for front in ("#DISABLED ", "# off since 2026-01-01: ", "#TODO "):
            with self.subTest(front=front):
                self.assert_only(self.look(
                    "old-crm", "--jobs",
                    front + "0 3 * * * rsync old-crm:/x /y\n"), "GONE-006")
        # Numbers in a sentence are no job.
        self.assert_gone(self.look(
            "old-crm", "--jobs", "# from 10 to 12 servers beside old-crm\n"))

    def test_an_address_in_raw_data(self):
        for line, name, rule in (
            ("app IN TYPE1 \\# 4 C0000214", "192.0.2.20", "GONE-002"),
            ("app IN A \\# 4 C000 0214", "192.0.2.20", "GONE-002"),
            ("app IN TYPE28 \\# 16 20010db8000000000000000000000020",
             "2001:db8::20", "GONE-002"),
            ("app IN TYPE1 \\# 3 C00002", "192.0.2.20", "GONE-010"),
        ):
            with self.subTest(line=line):
                self.write(ZONE + "; %s\n%s\n" % (name, line), "zone.txt")
                self.assert_only(run_json(
                    "--retired", name, "--dns", "zone.txt"), rule)


class FormerAddress(Case):
    """GONE-011 for an address that only the zones tell."""

    SPF = "@ IN TXT \"v=spf1 ip4:192.0.2.20 -all\"\n"

    def look(self, zone: str, *argv: str, old: str = OLD_ZONE):
        return self.judge(*argv, retired=("old-crm.example.com",),
                          zone=zone, old=old)

    def test_it_is_asked_about(self):
        outcome = self.look(ZONE + self.SPF)
        self.assert_only(outcome, "GONE-011")
        self.assertEqual(
            outcome.messages("GONE-011"),
            "192.0.2.20, once its address (old-zone.txt:7), appears in 1 "
            "place (zone.txt:7) and is not listed as one of its names")
        self.assertEqual((outcome.answer, outcome.code), ("cannot tell", 1))
        self.write("curl http://192.0.2.20:8080/hook\n", "app.conf")
        self.assert_only(self.look(ZONE, "--config", "app.conf"), "GONE-011")

    def test_the_note_can_answer(self):
        self.write(note(not_part_of_it=["192.0.2.20"]), "note.json")
        self.assert_gone(self.look(ZONE + self.SPF, "--note", "note.json"))

    def test_silence_without_a_place(self):
        self.assert_gone(self.look(ZONE))
        self.write("# 192.0.2.20\n", "app.conf")
        self.assert_gone(self.look(ZONE, "--config", "app.conf"))

    def test_the_address_of_what_was_kept_is_not_its_address(self):
        self.write(note(kept=[{"name": "db.old-crm.example.com",
                               "owner": "records team"}]), "note.json")
        self.write("host 192.0.2.77\n", "app.conf")
        more = "db.old-crm IN A 192.0.2.77\n"
        self.assert_gone(self.look(
            ZONE + more, "--note", "note.json", "--config", "app.conf",
            old=OLD_ZONE + more))


class NotAWholeFile(Case):
    """What was cut off cannot be searched."""

    def zone(self, text: str):
        self.write(text, "zone.txt")
        self.write(OLD_ZONE, "old.txt")
        return run_json("--retired", "old-crm.example.com", "--dns",
                        "zone.txt", "--before", "dns=old.txt")

    def test_a_transfer_that_broke_off(self):
        for comment in (
            "communications error to 192.0.2.53#53: end of file",
            "communications error to 192.0.2.53#53: timed out",
            "connection timed out; no servers could be reached",
            "Connection to 192.0.2.53#53(192.0.2.53) for x failed: refused.",
            "Transfer failed.",
        ):
            with self.subTest(comment=comment):
                self.assert_only(
                    self.zone(SOA + WWW + ";; " + comment + "\n"), "GONE-010")

    def test_a_transfer_ends_with_its_first_record(self):
        self.assert_gone(self.zone(BANNER + SOA + WWW + SOA))
        self.assert_only(self.zone(BANNER + SOA + WWW), "GONE-010")
        # Two in one file: each is counted for itself.
        self.assert_only(
            self.zone(BANNER + SOA + WWW + BANNER + SOA + WWW + SOA),
            "GONE-010")
        # A zone file has one, and that is all of it.
        self.assert_gone(self.zone(SOA + WWW))

    def test_a_transfer_with_a_key(self):
        self.assert_gone(self.zone(
            BANNER + SOA + WWW + SOA + "key. 0 ANY TSIG hmac-sha256. "
            "1766480000 300 32 c2FtcGxl 4711 NOERROR 0\n"))

    def test_the_answer_to_one_question(self):
        self.assert_only(self.zone(
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
            ";; QUESTION SECTION:\n;old-crm.example.com. IN MX\n"
            ";; AUTHORITY SECTION:\n" + SOA), "GONE-010")

    def test_a_single_record_is_no_zone(self):
        outcome = self.zone(WWW)
        self.assert_only(outcome, "GONE-009")
        self.assertIn("no zone file that holds old-crm.example.com",
                      outcome.messages("GONE-009"))

    def test_a_page_of_a_longer_list(self):
        self.write("[{\"name\": \"old-crm\", \"status\": \"active\"}]",
                   "old.json")
        row = {"name": "www", "status": "active"}
        argv = ("--retired", "old-crm", "--list", "list.json",
                "--before", "list=old.json")
        for more in (
            {"nextToken": "abc"}, {"NextToken": "abc"}, {"next": 2},
            {"@odata.nextLink": "https://x.test/api?page=2"},
            {"meta": {"next": "https://x.test/api?page=2"}},
            {"next": "https://x.test/api/2"}, {"nextPageToken": "abc"},
            {"_links": {"next": {"href": "https://x.test/2"}}},
            {"pageInfo": {"hasNextPage": True, "endCursor": ""}},
            {"has_more": True}, {"isTruncated": "true"}, {"total": 500},
            {"totalSize": "900"}, {"meta": {"total_pages": 4}},
            {"metadata": {"continue": "abc"}},
        ):
            with self.subTest(more=more):
                self.write(json.dumps({"items": [row], **more}), "list.json")
                self.assert_unusable("list.json", *argv)
        for more in (
            {"next": None, "previous": None, "count": 1}, {"nextToken": ""},
            {"has_more": False, "total": 1, "total_pages": 1},
            {"next": "", "generated": "2026-12-23", "limit": 100},
        ):
            with self.subTest(more=more):
                self.write(json.dumps({"items": [row], **more}), "list.json")
                self.assert_gone(run_json(*argv))

    def test_the_count_below_a_unit_list(self):
        text = "UNIT FILE STATE PRESET\nssh.service enabled enabled\n\n"
        self.write("old-crm.timer enabled\n", "old.txt")
        argv = ("--retired", "old-crm", "--jobs", "units.txt",
                "--before", "jobs=old.txt")
        self.write(text + "312 unit files listed.\n", "units.txt")
        self.assert_only(run_json(*argv), "GONE-010")
        self.write((text + "1 unit files listed.\n") * 2, "units.txt")
        self.assert_gone(run_json(*argv))

    def test_a_file_without_logins(self):
        self.write("old-crm:x:1:1::/srv:/bin/sh\n", "old.txt")
        for text in (ZONE, "5 4 * * * tidy\n", "Color,Size\nred,4\n"):
            with self.subTest(text=text):
                self.write(text, "file.txt")
                self.assert_unusable(
                    "file.txt", "--retired", "old-crm", "--logins",
                    "file.txt", "--before", "logins=old.txt")
        self.write("Person,Size\nbob,4\n", "file.txt")
        self.assert_gone(run_json(
            "--retired", "old-crm", "--logins", "file.txt",
            "--column", "account=Person", "--before", "logins=old.txt"))

    def test_an_anacrontab(self):
        self.write("# old-crm\nSHELL=/bin/sh\n"
                   "1\t5\tcron.daily\tnice run-parts /etc/cron.daily\n"
                   "@monthly 45 cron.monthly nice run-parts /x\n", "jobs.txt")
        self.assert_gone(run_json(
            "--retired", "old-crm", "--jobs", "jobs.txt"))
        self.write("7 5 crm.weekly rsync old-crm:/x /y\n", "jobs.txt")
        self.assert_only(run_json(
            "--retired", "old-crm", "--jobs", "jobs.txt"), "GONE-003")
        self.write("5 4 * * /bin/x\n# old-crm\n", "jobs.txt")
        self.assert_only(run_json(
            "--retired", "old-crm", "--jobs", "jobs.txt"), "GONE-010")


class Inventories(Case):
    """A retired row is never passed over without a word."""

    def audit(self, text: str, *argv: str, config: str = "tidy\n"):
        self.write(text, "assets.csv")
        self.write(config, "app.conf")
        return run_json("--inventory", "assets.csv", "--config", "app.conf",
                        *argv)

    def test_a_row_whose_names_are_all_in_use_again(self):
        for text, thing in (
            ("Name,Status\nweb1,Retired\nfax-gw,Retired\n"
             "web1.branch.example.net,In use\n", "web1"),
            ("Name,IP,Status\nOld CRM,192.0.2.20,Retired\n"
             "www,192.0.2.20,In use\n", "192.0.2.20"),
        ):
            with self.subTest(text=text):
                outcome = self.audit(text)
                self.assert_only(outcome, "GONE-010")
                self.assertEqual(
                    {t["name"]: t["answer"]
                     for t in outcome.summary["retired"]}[thing],
                    "cannot tell")
                self.assertEqual(outcome.answer, "cannot tell")

    def test_two_rows_that_contradict_each_other(self):
        text = ("Hostname,FQDN,IP Address,Status\n"
                "old-crm,old-crm.example.com,192.0.2.20,Decommissioned\n"
                "old-crm,,192.0.2.20,In use\n")
        outcome = self.audit(text, config="rsync old-crm:/x /y\n")
        self.assertEqual(outcome.of("GONE-010")[0]["message"],
                         "old-crm is in use again (assets.csv:3), so it was "
                         "not searched for")
        self.assertEqual(outcome.answer, "cannot tell")
        # Given by hand it is searched for, and nothing says otherwise.
        outcome = self.audit(text, "--retired", "old-crm", "--include-info",
                             config="rsync old-crm:/x /y\n")
        self.assertIn(1, outcome.lines("GONE-005", "app.conf"))
        self.assertEqual(len(outcome.summary["retired"]), 1)
        said = [f["message"] for f in outcome.of("GONE-012")]
        self.assertIn("old-crm is in use again (assets.csv:3)", said)
        self.assertNotIn(
            "old-crm", [n["name"] for n in outcome.summary["not_searched_for"]])

    def test_every_inventory_counts(self):
        self.write("Name,IP,Status\nwww,192.0.2.10,In use\n", "second.csv")
        outcome = self.audit(
            "Name,IP,Status\nfax-gw,192.0.2.10,Retired\n",
            "--inventory", "second.csv", "--include-info",
            config="listen 192.0.2.10\n")
        self.assertEqual(outcome.ids, ["GONE-012"])
        self.assertIn("(second.csv:2)", outcome.messages("GONE-012"))

    def test_a_range_with_an_address_in_use(self):
        for address, rules in (("192.0.2.10", ["GONE-012"]),
                               ("192.0.2.77", [])):
            with self.subTest(address=address):
                outcome = self.audit(
                    "Name,IP,Status\nfax-gw,192.0.2.0/28,Retired\n"
                    "www,%s,In use\n" % address, "--include-info")
                self.assertEqual(outcome.ids, rules)

    def test_a_name_that_cannot_be_searched_for(self):
        text = "Name,IP,Status\n%s,192.0.2.20,Retired\n"
        outcome = self.audit(text % "b\u00fccher.example.com")
        self.assert_only(outcome, "GONE-010")
        self.assertIn("b\u00fccher.example.com", outcome.messages("GONE-010"))
        self.assertEqual(outcome.summary["retired"][0]["answer"],
                         "cannot tell")
        # The hyphen of an office program is a hyphen.
        outcome = self.audit(text % "old\u2011crm.example.com",
                             config="server old-crm.example.com;\n")
        self.assertIn("GONE-005", outcome.ids)
        # A description is no name, but it is listed.
        outcome = self.audit(text % "CRM server Berlin")
        self.assert_gone(outcome)
        self.assertEqual(outcome.summary["not_searched_for"], [{
            "name": "CRM server Berlin", "row": "assets.csv:2",
            "why": "it cannot be searched for"}])

    def test_the_machine_that_it_ran_on(self):
        text = ("Name,Host,Status\nold-crm,esx03,Decommissioned\n"
                "www,esx01,Active\n")
        outcome = self.audit(text, config="host esx03\n")
        self.assert_only(outcome, "GONE-010")
        self.assertEqual(
            [n["name"] for n in outcome.summary["not_searched_for"]],
            ["esx03"])
        self.assert_gone(self.audit(
            text, "--column", "other=Host", config="host esx03\n"))
        self.assert_only(self.audit(
            text, "--column", "name=Host", config="host esx03\n"), "GONE-005")
        self.assert_only(self.audit(
            "Host,FQDN,Status\nold-crm,old-crm.example.com,Retired\n",
            config="host old-crm\n"), "GONE-005", "GONE-009")
        # The host still counts as a mention.
        outcome = self.audit(text, "--retired", "esx01")
        self.assertEqual(outcome.lines("GONE-005", "assets.csv"), [3])

    def test_rows_that_are_only_switched_off_are_named(self):
        outcome = self.audit(
            "Name,Status\nfax,Retired\nold-crm,Shut down\n")
        self.assert_gone(outcome)
        self.assertEqual(outcome.summary["switched_off_rows"],
                         ["assets.csv:3"])
        _, out, _ = run_cli("--inventory", "assets.csv",
                            "--config", "app.conf")
        self.assertIn("not checked: 1 inventory row that is switched off, "
                      "not retired (assets.csv:3)", out)

    def test_a_retired_row_in_a_list_names_nothing(self):
        for state in ("Retired", "Active"):
            with self.subTest(state=state):
                self.write("Name,Status\nold-crm,%s\n" % state, "assets.csv")
                self.assertIn("nothing to check", self.assert_refused(
                    "--list", "assets.csv"))


class Accounts(Case):
    def test_a_kept_account_in_a_table(self):
        """The same as in passwd: the account is the row's own name."""
        self.write(note(retired=["old-crm"], kept=[
            {"name": "svc7", "owner": "records team"}]), "note.json")
        self.write("svc7:x:7:7::/srv/old-crm:/bin/false\n", "passwd")
        self.write("username,home,status\nsvc7,/srv/old-crm,disabled\n",
                   "accounts.csv")
        for path in ("passwd", "accounts.csv"):
            with self.subTest(path=path):
                self.assert_gone(run_json(
                    "--note", "note.json", "--logins", path))


if __name__ == "__main__":
    unittest.main()
