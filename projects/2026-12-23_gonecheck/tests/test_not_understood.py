"""What the tool does not understand, it says. Nothing that could change the
answer is passed over quietly: columns, longer names, record types, files."""

from __future__ import annotations

import itertools
import json
import unittest

from tests.support import Case, HEADERS, OLD_ZONE, ZONE, note, run_cli, run_json

FULL = "old-crm.example.com"
FOUR, SIX = "192.0.2.20", "2001:db8::20"


class Columns(Case):
    """GONE-010 for a column of a retired row that nobody explained."""

    LIVE = ZONE + "old-crm IN A 198.51.100.9\n"

    def audit(self, header: str, cell: str, *argv: str, zone: str = LIVE):
        self.write("%s,IP,Status\n%s,192.0.2.20,Retired\n" % (header, cell),
                   "a.csv")
        self.write(zone, "zone.txt")
        return run_json("--inventory", "a.csv", "--dns", "zone.txt", *argv)

    def test_a_name_under_an_unknown_header(self):
        for header in ("Display Name", "Server FQDN", "DNS", "Domain Name",
                       "Configuration Item", "NetBIOS Name", "Whatever"):
            for cell in ("old-crm", FULL, "OLD-CRM$", "CRM (old-crm)", "zeus",
                         "svc-crm", "crm@example.com", "198.51.100.9",
                         "https://old-crm.example.com/x", "2001:db8::9"):
                with self.subTest(header=header, cell=cell):
                    outcome = self.audit(header, cell)
                    self.assert_only(outcome, "GONE-010")
                    self.assertEqual(outcome.answer, "cannot tell")
                    self.assertIn(cell, [
                        n["name"] for n in outcome.summary["not_searched_for"]])

    def test_the_message_gives_the_option_that_settles_it(self):
        message = self.audit("Display Name", "old-crm").messages("GONE-010")
        self.assertEqual(
            message, 'nobody said what the column "Display Name" holds, and '
            'it may be another name of 1 retired row: --column '
            '"name=Display Name" searches for it, and --column '
            '"other=Display Name" says that it is none')
        self.assertIn("GONE-001", self.audit(
            "Display Name", "old-crm", "--column", "name=Display Name").ids)
        self.assert_gone(self.audit(
            "Display Name", "old-crm", "--column", "other=Display Name"))
        self.assertIn("give it a header",
                      self.audit("", "old-crm").messages("GONE-010"))

    def test_a_former_name_of_a_retired_row(self):
        for header in ("Previous Name", "Former Name", "old_name"):
            for cell in (FULL, "old-crm"):
                with self.subTest(header=header, cell=cell):
                    row = "Name,IP,Status,%s\nsrv17,192.0.2.20,Retired,%s\n" % (header, cell)
                    self.write(row, "a.csv")
                    self.write(self.LIVE, "zone.txt")
                    files = ("--inventory", "a.csv", "--dns", "zone.txt")
                    self.assert_only(run_json(*files), "GONE-010")
                    self.assertIn("GONE-001", run_json(*files, "--column", "name=" + header).ids)

    def test_a_former_name_of_a_row_in_use_is_history(self):
        self.write("Name,IP,Status,Previous Name\nsrv17,192.0.2.20,Retired,\n"
                   "web9,198.51.100.7,In use,srv17\n", "a.csv")
        self.write(ZONE, "zone.txt")
        self.assert_gone(run_json("--inventory", "a.csv", "--dns", "zone.txt"))

    def test_what_is_no_name(self):
        for cell in ("", "-", "n/a", "17", "4,5", "true", "No", "2026-01-31",
                     "2026-01-31T10:00:00Z", "CRM server Berlin",
                     "255.255.255.0", "192.0.2.20"):
            with self.subTest(cell=cell):
                self.assert_gone(self.audit("Whatever", '"%s"' % cell))

    def test_facts_and_dates(self):
        for header in HEADERS["fact"] + ("Purchase Date", "Boot-Time"):
            with self.subTest(header=header):
                self.assert_gone(self.audit(header, "debian12"))
                self.assert_only(self.audit(header, FULL), "GONE-010")
                self.assert_gone(self.audit(
                    header, FULL, "--column", "other=" + header))

    def test_one_finding_for_each_column(self):
        self.write("Name,Alt,Ref,Status\napp1,crm1,fax1,Retired\n"
                   "app2,crm2,,Retired\napp3,crm3,fax3,Active\n", "a.csv")
        outcome = run_json("--inventory", "a.csv", "--dns",
                           self.write(ZONE, "zone.txt"))
        self.assert_only(outcome, "GONE-010", "GONE-010")
        self.assertIn('"Alt" holds, and it may be another name of 2 retired '
                      'rows', outcome.messages("GONE-010"))

    def test_json(self):
        for fields, key in (
            ({"displayName": "old-crm"}, "displayName"),
            ({"displayName": {"value": "old-crm"}}, "displayName"),
            ({"tags": ["old-crm"]}, "tags"),
            ({"nic": [{"ip": "192.0.2.77", "status": "up"}]}, "nic"),
            ({"link": {"to": {"name": "old-crm"}}}, "to"),
        ):
            self.write(json.dumps([{"name": "fax", "ip": FOUR, "status":
                                    "Retired", **fields}]), "a.json")
            argv = ("--inventory", "a.json", "--dns",
                    self.write(ZONE, "zone.txt"))
            with self.subTest(fields=fields):
                outcome = run_json(*argv)
                self.assert_only(outcome, "GONE-010")
                self.assertIn('"other=%s"' % key, outcome.messages("GONE-010"))
                for role in ("other", "name"):
                    self.assert_gone(run_json(
                        *argv, "--column", role + "=" + key))

    def test_a_list(self):
        """Another name of what is looked for, and not of something else."""
        self.write("Name,Alt,Status\nold-crm,crm-old,Retired\n"
                   "fax,fax01,Retired\n", "list.csv")
        outcome = run_json("--retired", "old-crm", "--list", "list.csv")
        self.assert_only(outcome, "GONE-010")
        self.assertIn("1 retired row:", outcome.messages("GONE-010"))
        self.assert_gone(run_json(
            "--retired", "old-crm,crm-old", "--list", "list.csv"))

    def test_a_live_row_counts_whatever_the_column_is_called(self):
        for header in HEADERS["fact"] + HEADERS["address"] + (
                "Whatever", "", "Expires", "Status", "Active"):
            with self.subTest(header=header):
                self.write("Name,%s\na,see old-crm\nb,%s\nc,%s\n"
                           % (header, FULL, FOUR), "list.csv")
                self.assertEqual(run_json(
                    "--retired", "old-crm,%s,%s" % (FULL, FOUR), "--list",
                    "list.csv").lines("GONE-005"), [2, 3, 4])
        self.write("Name,Expires\nwww,2031-01-01 old-crm\n", "list.csv")
        self.assertEqual(run_json("--retired", "old-crm", "--list", "list.csv")
                         .lines("GONE-005"), [2])


class OneMatcher(Case):
    """The same names in the same surroundings, in every kind of file."""

    FRONT = ("", "x@", "x-", "x.", "x_", "/srv/x-", "/srv/", "x:")
    BEHIND = ("", ".service", "@22.service", "@.timer", ":22.service", "/x",
              ".conf", ".log.1", "-daily", "_x.log", ".unknown", ".other.test")

    def is_a_question(self, name: str, text: str) -> bool:
        """Might this be the name of something else?"""
        if name == SIX:                 # 2001:db8::20:22 is an address, too
            return name + ":22" in text
        longer = text.endswith((".unknown", ".test"))
        in_path = text.startswith("/srv/")
        return longer and not in_path or name == FULL and "x-" in text

    def test_nothing_hides_a_name(self):
        for name in (FULL, FOUR, SIX):
            self.write("# %s\n" % name, "old.txt")
            for option, line, rule in (
                ("--config", "host %s", "GONE-005"),
                ("--jobs", "5 4 * * * run %s", "GONE-003"),
                ("--jobs", "%s enabled", "GONE-003"),
            ):
                texts = [front + name + behind for front, behind
                         in itertools.product(self.FRONT, self.BEHIND)]
                if line.startswith("%s"):
                    texts = [text for text in texts
                             if text.endswith((".service", ".timer"))]
                self.write("".join(line % text + "\n" for text in texts),
                           "new.txt")
                outcome = self.judge(option, "new.txt", "--before",
                                     "config=old.txt", retired=(name,))
                asked = [number for number, text in enumerate(texts, 1)
                         if self.is_a_question(name, text)]
                with self.subTest(name=name, line=line):
                    self.assertEqual(
                        outcome.lines(rule),
                        sorted({*range(1, len(texts) + 1)} - {*asked}))
                    self.assertEqual(
                        ["in %d places (new.txt:%d," % (len(asked), first)
                         in outcome.messages("GONE-011")
                         for first in asked[:1]],
                        [True] * len(outcome.of("GONE-011")))

    def test_what_may_be_another_host_is_asked_about(self):
        for name, text in (
            (FULL, "my-old-crm.example.com"), (FULL, FULL + ".other.test"),
            (FULL, "https://my-old-crm.example.com/"), (FULL, FULL + ".xyz"),
            (FOUR, FOUR + ".pool.example.net"), (FOUR, "1.192.0.2.20"),
            (FOUR, FOUR + ".1"), (SIX, SIX + ":443"),
        ):
            with self.subTest(text=text):
                self.write("# %s\n%s\n" % (name, text), "app.conf")
                self.assert_only(self.judge(
                    "--config", "app.conf", retired=(name,)), "GONE-011")
        self.write(note(not_part_of_it=["my-old-crm.example.com"]), "n.json")
        self.write("ping my-old-crm.example.com\n", "app.conf")
        self.assert_gone(self.judge("--config", "app.conf", "--note",
                                    "n.json", retired=(FULL,)))

    def test_other_names_and_addresses(self):
        for name, text in (
            (FULL, "gold-crm.example.com"), (FULL, "xold-crm.example.com"),
            (FULL, FULL + "x"), ("_dmarc." + FULL, "dmarc." + FULL),
            (FOUR, "h192.0.2.20"), (FOUR, "192.0.2.200"),
            (FOUR, FOUR + ".in-addr.arpa"), (SIX, SIX + "0"),
            (SIX, "x" + SIX),
        ):
            with self.subTest(text=text):
                self.write("# %s\n%s\n" % (name, text), "app.conf")
                self.assert_gone(self.judge(
                    "--config", "app.conf", retired=(name,)))

    def test_names_in_a_zone_are_complete(self):
        """There new-crm.example.com is another host, but not in a text."""
        argv = {"retired": ("crm.example.com",), "old": ZONE + "crm A 192.0.2.7\n"}
        self.assert_gone(self.judge(
            zone=ZONE + "new-crm A 192.0.2.8\nx CNAME new-crm\n", **argv))
        self.assert_only(self.judge(
            zone=ZONE + "db_crm A 192.0.2.8\n", **argv), "GONE-001")
        self.assert_only(self.judge(
            zone=ZONE + 'x TXT "to new-crm.example.com"\n', **argv), "GONE-011")

    def test_a_kept_name_does_not_hide_a_question(self):
        self.write(note(kept=[{"name": "svc7", "owner": "records team"}]),
                   "n.json")
        self.write("svc7-old-crm.example.com.service enabled\n", "units.txt")
        self.assert_only(self.judge("--jobs", "units.txt", "--note", "n.json",
                                    retired=(FULL,)), "GONE-011")


class RecordData(Case):
    def test_data_that_nobody_here_can_decode(self):
        for data in ("TYPE999 \\# 4 c0000214", "TYPE999 x", "TYPE999 \\# 0",
                     "TXT \\# 5 04c0000214", "MX \\# 4 c0000214",
                     "CAA \\# 4 c0000214", "TYPE257 \\# 4 c0000214",
                     "WALLET \"x\"", "HTTPS 1 . key65000=\"x\""):
            with self.subTest(data=data):
                outcome = self.judge(zone=ZONE + "shop IN " + data + "\n")
                self.assert_only(outcome, "GONE-010")
                self.assertEqual(outcome.lines("GONE-010"), [7])

    def test_what_can_be_read_in_it_still_counts(self):
        name = b"\x07old-crm\x07example\x03com\x00".hex()
        for kind in ("TYPE999", "MX", "TXT"):
            with self.subTest(kind=kind):
                self.assert_only(self.judge(zone=ZONE + "shop IN %s \\# 21 %s\n"
                                            % (kind, name)),
                                 "GONE-002", "GONE-010")
        self.assert_only(self.judge(
            zone=ZONE + "old-crm IN TYPE999 \\# 1 00\n"),
            "GONE-001", "GONE-010")

    def test_the_marks_of_a_name_server_that_signs(self):
        self.assert_gone(self.judge(
            zone=ZONE + "@ TYPE65534 \\# 5 0d12340001\n"))


class NoLongerThere(Case):
    """What was not seen is not called removed."""

    def test_an_incomplete_set_of_files(self):
        self.write("$ORIGIN example.org.\n@ IN SOA ns1 h 1 2 3 4 5\n"
                   "@ IN NS ns1\n", "org.txt")
        self.write(ZONE, "zone.txt")
        self.write(OLD_ZONE, "old.txt")
        for files, count in ((("zone.txt",), 1), (("zone.txt", "lost.txt"), 0),
                             (("org.txt",), 0)):
            with self.subTest(files=files):
                argv = ("--retired", FULL, "--dns", *files,
                        "--before", "dns=old.txt")
                self.assertEqual(
                    run_json(*argv).summary["gone_since_before"], count)
                self.assertEqual("no longer there" in run_cli(*argv)[1],
                                 count > 0)


if __name__ == "__main__":
    unittest.main()
