"""Leftovers in a form that a plain comparison of names does not see.

The retired thing is live, switched off, or at least worth a question in every
case here, and each of them once passed as "gone".
"""

from __future__ import annotations

import json
import unittest

from tests.support import Case, OLD_ZONE, ZONE, note, run_json

FULL = "old-crm.example.com"
SOA = ("example.com. 3600 IN SOA ns1.example.com. h.example.com. "
       "1 7200 3600 1209600 3600\n")
REVERSE = ("$ORIGIN 2.0.192.in-addr.arpa.\n"
           "@ 60 IN SOA ns1.example.com. h.example.com. 1 2 3 4 5\n"
           "@ 60 IN NS ns1.example.com.\n"
           "19 IN PTR a.example.com.\n")


class Spellings(Case):
    def look(self, name: str, text: str, option: str = "--config"):
        self.write("# %s\n" % name, "old.txt")
        self.write(text + "\n", "file.txt")
        return self.judge(option, "file.txt", "--before", "config=old.txt",
                          retired=(name,))

    def assert_rule(self, rule: str, name: str, *texts: str,
                    option: str = "--config") -> None:
        for text in texts:
            with self.subTest(name=name, text=text):
                self.assert_only(self.look(name, text, option), rule)

    def assert_silent(self, name: str, *texts: str,
                      option: str = "--config") -> None:
        for text in texts:
            with self.subTest(name=name, text=text):
                self.assert_gone(self.look(name, text, option))

    def test_escapes_of_patterns(self):
        self.assert_rule(
            "GONE-005", "old-crm", r"failregex = \bold-crm\b",
            r'"\\bold-crm\\b"', r"\Qold-crm\E", r"x\sold-crm", r"\Aold-crm\Z")
        self.assert_rule("GONE-005", FULL, r"\bold-crm\.example\.com\b")
        self.assert_silent("old-crm", r"D:\gold-crm\data")

    def test_encoded_text(self):
        self.assert_rule(
            "GONE-005", FULL,
            "next=https%3A%2F%2Fold-crm.example.com%2Fhome",
            "next=https%253A%252F%252Fold-crm.example.com%252Fhome",
            "to=ops%40old-crm.example.com", r'"old\u002dcrm.example.com"')
        self.assert_rule(
            "GONE-005", "old-crm", r'echo "\033[1mold-crm\033[0m"',
            r'echo -e "\e[31;1mold-crm"', "\x1b[1mold-crm",
            "x=%E2%80%A2old-crm")

    def test_invisible_characters_and_dashes(self):
        for code in (0x200e, 0x200f, 0x202a, 0x202c, 0x2061, 0x2063, 0x2066,
                     0xfe0f, 0x180e, 0x034f, 0x200b, 0x3164):
            self.assert_rule("GONE-005", "old-crm",
                             "host old%s-crm" % chr(code))
        for code in (0x2010, 0x2013, 0x2014, 0x2015, 0x2043, 0xfe58, 0x2212):
            self.assert_rule("GONE-005", "old-crm",
                             "host old%scrm" % chr(code))
        self.assert_rule("GONE-005", "old-crm",
                         "old-crm\uff7b\uff70\uff8a\uff9e")
        # A letter still makes another word.
        self.assert_silent("old-crm", "host old-crm\u00e9")

    def test_an_address_in_a_file_name(self):
        self.assert_rule(
            "GONE-005", "192.0.2.20", "tail 192.0.2.20.log",
            "cat 192.0.2.20.log.1", "x 192.0.2.20.conf.bak")
        self.assert_rule(
            "GONE-003", "192.0.2.20",
            "autossh@192.0.2.20.service enabled enabled",
            "0 1 * * * systemctl start autossh@192.0.2.20.service",
            option="--jobs")
        self.assert_silent("192.0.2.20", "zone 192.0.2.20.in-addr.arpa")

    def test_more_behind_the_full_name(self):
        self.assert_rule(
            "GONE-005", FULL, "certbot --cert-name old-crm.example.com-0001",
            "old-crm.example.com-daily", "old-crm.example.com-backup",
            "backup_old-crm.example.com", "old-crm.example.com.log.1",
            "old-crm.example.com.bak.20251201", "old-crm.example.com.nginx",
            "old-crm.example.com.1", "db.old-crm.example.com-0001")
        self.assert_silent(FULL, "gold-crm.example.com-0001")

    def test_the_full_name_behind_a_dash(self):
        self.assert_rule(
            "GONE-011", FULL, "include /etc/x/01-old-crm.example.com.conf;",
            "tar czf /backup/db-old-crm.example.com.tar.gz",
            "backup-old-crm.example.com.conf",
            "backup-old-crm.example.com-daily")
        self.assert_rule(
            "GONE-011", FULL,
            "autossh-old-crm.example.com.service enabled enabled",
            "0 3 * * * /usr/local/bin/backup-old-crm.example.com.sh",
            option="--jobs")
        outcome = self.look(FULL, "run backup-old-crm.example.com.sh")
        self.assertEqual(
            outcome.messages("GONE-011"),
            "old-crm.example.com appears inside a longer name in 1 place "
            "(file.txt:1), and nobody said whether that is the same thing")
        # The note has the answer.
        self.write(note(not_part_of_it=["new-crm.example.com"]), "note.json")
        self.write("# crm.example.com\n/etc/x/new-crm.example.com.conf\n",
                   "app.conf")
        self.assert_gone(self.judge("--config", "app.conf", "--note",
                                    "note.json", retired=("crm.example.com",)))

    def test_the_short_name_before_other_endings(self):
        self.assert_rule(
            "GONE-011", FULL, "/etc/systemd/system/old-crm.service.d/x.conf",
            "/etc/x/old-crm.conf.dpkg-old", "/etc/x/old-crm.conf.rpmsave")


class Jobs(Case):
    def look(self, name: str, text: str):
        self.write("# %s\n" % name, "old.txt")
        self.write(text, "jobs.txt")
        return self.judge("--jobs", "jobs.txt", "--before", "config=old.txt",
                          retired=(name,))

    def test_the_identifier_of_an_anacrontab_job(self):
        for line in ("7 10 old-crm-sync /usr/local/bin/sync.sh\n",
                     "7 25 old-crm.backup /opt/pull.sh\n",
                     "7 25 weekly rsync old-crm:/x /y\n"):
            with self.subTest(line=line):
                self.assert_only(self.look("old-crm", line), "GONE-003")

    def test_the_identifier_can_be_shutdown_work(self):
        self.write(note(shutdown_work=["crm-export"]), "note.json")
        self.write("7 25 crm-export /opt/export.sh\n", "jobs.txt")
        self.assert_only(self.judge("--jobs", "jobs.txt", "--note",
                                    "note.json"), "GONE-007")

    def test_jobs_behind_a_comment_sign(self):
        for line in (
            "#7 10 weekly rsync old-crm:/data /b\n",
            "#7 10 old-crm.weekly /opt/pull.sh\n",
            "#DISABLED 7 10 weekly rsync old-crm:/data /b\n",
            "#DISABLED @daily rsync old-crm:/x /y\n",
            "#OFF 30 2 1 1 0 rsync old-crm:/x /y\n",
            "# off since 2026-01-01: 30 2 1 1 0 rsync old-crm:/x /y\n",
        ):
            with self.subTest(line=line):
                self.assert_only(self.look("old-crm", line), "GONE-006")
        for line in ("# 4 jobs of old-crm were moved\n",
                     "# from 10 to 12 servers beside old-crm\n",
                     "# on 2026-12-01 old-crm was shut down\n"):
            with self.subTest(line=line):
                self.assert_gone(self.look("old-crm", line))


class Records(Case):
    def look(self, name: str, zone: str, *argv: str, old: str = OLD_ZONE):
        return self.judge(*argv, retired=(name,), zone=zone, old=old)

    def test_a_record_that_was_switched_off_with_a_word(self):
        for front in ("2026-12-01 ", "DISABLED ", "off since 2026: "):
            for record in ("old-crm 300 IN A 192.0.2.20", "old-crm A 192.0.2.20",
                           "shop IN CNAME old-crm"):
                with self.subTest(front=front, record=record):
                    self.assert_only(self.look(
                        "old-crm", ZONE + ";" + front + record + "\n"),
                        "GONE-006")
        self.assert_gone(self.look(
            "old-crm", ZONE + "; in 2026 old-crm got A new address\n"))

    def test_a_number_in_front_of_a_commented_reverse_record(self):
        self.write(REVERSE + ";20 IN PTR mail.example.com.\n", "rev.txt")
        self.write("# 192.0.2.20\n", "old.txt")
        argv = ("--dns", "rev.txt", "--before", "config=old.txt")
        outcome = self.look("192.0.2.20", ZONE, *argv)
        self.assert_only(outcome, "GONE-006")
        self.assertIn("20.2.0.192.in-addr.arpa PTR mail.example.com",
                      outcome.messages("GONE-006"))
        # A lifetime is one everywhere else, and here if it is no address.
        self.write(REVERSE + ";3600 IN PTR old-crm.example.com.\n", "rev.txt")
        outcome = self.look(FULL, ZONE, *argv)
        self.assertIn("19.2.0.192.in-addr.arpa PTR",
                      outcome.messages("GONE-006"))

    def test_a_reverse_zone_for_a_part_of_a_network(self):
        for part in ("16/28", "16-28", "16-31"):
            with self.subTest(part=part):
                self.write(
                    "$ORIGIN %s.2.0.192.in-addr.arpa.\n"
                    "@ 60 IN SOA ns1.example.com. h.example.com. 1 2 3 4 5\n"
                    "20 60 IN PTR shop.example.com.\n" % part, "rev.txt")
                self.assert_only(self.look("192.0.2.20", ZONE, "--dns",
                                           "rev.txt"), "GONE-001")

    def test_raw_service_records(self):
        self.write("# 192.0.2.20 2001:db8::20 crm.example.com\n", "old.txt")
        six = "20010db8000000000000000000000020"
        name = "0363726d076578616d706c6503636f6d00"
        for raw, retired, rules in (
            ("TYPE65 \\# 11 000100 0004 0004 C0000214", "192.0.2.20",
             ["GONE-002"]),
            ("HTTPS \\# 11 000100 0004 0004 c0000214", "192.0.2.20",
             ["GONE-002"]),
            ("TYPE64 \\# 15 000100 0004 0008 c0000201 c0000214",
             "192.0.2.20", ["GONE-002"]),
            ("TYPE65 \\# 23 000100 0006 0010 " + six, "2001:db8::20",
             ["GONE-002"]),
            ("TYPE65 \\# 19 0000 " + name, "crm.example.com", ["GONE-002"]),
            ("TYPE65 \\# 11 000100 0004 0004 c0000215", "192.0.2.20", []),
            ("TYPE65 \\# 9 000100 0004 0004 c000", "192.0.2.20",
             ["GONE-010"]),
            ("TYPE65 \\# 2 0001", "192.0.2.20", ["GONE-010"]),
            ("TYPE65 \\# 9 000100 0009 0002 6869", "192.0.2.20", []),
            ("TYPE65 \\# 11 000100 ff00 0004 c0000214", "192.0.2.20",
             ["GONE-010"]),
        ):
            with self.subTest(raw=raw):
                outcome = self.look(retired, ZONE + "shop 60 IN " + raw + "\n",
                                    "--before", "config=old.txt")
                self.assertEqual(outcome.ids, rules)


class Former(Case):
    """GONE-011: what the zones tell about a name, and nobody listed."""

    def look(self, zone: str, old: str, *argv: str, name: str = FULL):
        return self.judge(*argv, retired=(name,), zone=zone, old=old)

    def test_an_address_that_another_name_had_as_well(self):
        old = OLD_ZONE + "intranet IN A 192.0.2.20\n"
        outcome = self.look(ZONE + "intranet IN A 192.0.2.20\n", old)
        self.assert_only(outcome, "GONE-011")
        self.assertEqual(
            outcome.messages("GONE-011"),
            "192.0.2.20, once its address (old-zone.txt:7) and also that of "
            "intranet.example.com, appears in 1 place (zone.txt:7) and is not "
            "listed as one of its names")
        spf = ZONE + "@ TXT \"v=spf1 ip4:192.0.2.20 -all\"\n"
        self.assert_only(self.look(spf, old), "GONE-011")
        self.write("0 1 * * * rsync 192.0.2.20:/x /y\n", "jobs.txt")
        self.assert_only(self.look(ZONE, old, "--jobs", "jobs.txt"),
                         "GONE-011")
        self.write(note(not_part_of_it=["192.0.2.20"]), "note.json")
        self.assert_gone(self.look(spf, old, "--note", "note.json"))

    def test_beside_a_kept_name(self):
        self.write(note(kept=[{"name": "archive.old-crm.example.com",
                               "owner": "records team"}]), "note.json")
        kept = "archive.old-crm IN A 192.0.2.20\n"
        self.assert_only(self.look(ZONE + kept, OLD_ZONE, "--note",
                                   "note.json"), "GONE-011")
        self.write("192.0.2.20 archive.old-crm.example.com\n", "hosts")
        self.assert_only(self.look(ZONE, OLD_ZONE, "--note", "note.json",
                                   "--config", "hosts"), "GONE-011")

    def test_beside_another_retired_thing(self):
        self.write("# db7\nallow db7 192.0.2.20\n", "app.conf")
        outcome = self.judge("--config", "app.conf", retired=(FULL, "db7"))
        self.assert_only(outcome, "GONE-005", "GONE-011")
        self.assertEqual(outcome.thing(FULL)["answer"], "cannot tell")

    def test_the_former_target_of_an_alias(self):
        for rtype in ("CNAME", "ALIAS", "ANAME"):
            line = "%s IN " + rtype + " crm-7f3.hosting.test.\n"
            old = ZONE + line % "old-crm" + line % "shop"
            with self.subTest(rtype=rtype):
                outcome = self.look(ZONE + line % "shop", old)
                self.assert_only(outcome, "GONE-011")
                self.assertIn("crm-7f3.hosting.test, once the target of its "
                              "alias (old-zone.txt:7) and also that of "
                              "shop.example.com, appears",
                              outcome.messages("GONE-011"))
                self.assert_gone(self.look(ZONE, old))


class NamesWithoutAZone(Case):
    """A dot does not make a name that a zone could hold."""

    def test_an_account(self):
        self.write("root:x:0:0::/root:/bin/sh\n", "pw")
        self.write("svc.crm:x:9:9::/h:/bin/sh\n", "pwold")
        argv = ("--retired", "svc.crm", "--logins", "pw",
                "--before", "logins=pwold")
        self.assert_gone(run_json(*argv))
        self.write("svc.crm:x:9:9::/h:/bin/sh\n", "pw")
        self.assert_only(run_json(*argv), "GONE-004")
        self.write("user,active\nroot,yes\n", "pw")
        self.write("user,active\nSvc.CRM,yes\n", "pwold")
        self.assert_gone(run_json(*argv))

    def test_what_may_be_a_host_still_needs_its_zone(self):
        self.write("root:x:0:0::/root:/bin/sh\n", "pw")
        for name, text in (
            # A computer account, a domain that something else names as well,
            # and a name that is only mentioned.
            (FULL, "old-crm.example.com:x:9:9::/h:/bin/sh\n"),
            ("example.org", "example.org:x:9:9::/h:/bin/sh\n"
                            "web:x:8:8::/srv/example.org:/bin/sh\n"),
            ("svc.crm", "web:x:8:8:for svc.crm:/srv:/bin/sh\n"),
        ):
            with self.subTest(name=name):
                self.write(text, "pwold")
                self.assert_only(run_json(
                    "--retired", name, "--logins", "pw",
                    "--before", "logins=pwold"), "GONE-009")

    def test_a_missing_zone_file_is_still_missed(self):
        """svc.crm needs no zone, but the records of old-crm were there."""
        self.write("root:x:0:0::/root:/bin/sh\n", "pw")
        self.write("svc.crm:x:9:9::/h:/bin/sh\n", "pwold")
        self.write(OLD_ZONE, "zold")
        self.assert_only(run_json(
            "--retired", "old-crm,svc.crm", "--logins", "pw", "--before",
            "logins=pwold", "--before", "dns=zold"), "GONE-009")

    def test_a_unit(self):
        self.write("ssh.service enabled enabled\n", "units")
        self.write("old-crm-backup.timer enabled enabled\n", "unold")
        argv = ("--retired", "old-crm-backup.timer", "--jobs", "units",
                "--before", "jobs=unold")
        self.assert_gone(run_json(*argv))
        self.write("old_crm-backup.timer enabled enabled\n", "units")
        self.assert_only(run_json(*argv), "GONE-003")


class InventoryNames(Case):
    def audit(self, name: str):
        self.write("Name,IP,Status\n%s,192.0.2.20,Retired\n" % name, "a.csv")
        return run_json("--inventory", "a.csv", "--dns", self.write(
            ZONE + "old-crm IN A 198.51.100.9\n", "zone.txt"))

    def test_a_cell_with_a_host_name_in_it(self):
        for name in ("old-crm.example.com (CRM)", "OLD-CRM$", "DOM\\old-crm",
                     "old-crm:8080", "old-crm/db", "[old-crm]", "crm$",
                     "old-crm.example.com old-crm", "CRM (old-crm)"):
            with self.subTest(name=name):
                outcome = self.audit(name)
                self.assert_only(outcome, "GONE-010")
                self.assertEqual(outcome.summary["retired"][0]["answer"],
                                 "cannot tell")
        for name in ("CRM server Berlin", "Old CRM (Berlin)", "4711/2"):
            with self.subTest(name=name):
                self.assert_gone(self.audit(name))


class ManyThingsWithOneAddress(Case):
    """One finding for each record, however many things had its address."""

    COUNT = 40

    def audit(self, *lines: str):
        names = ["app%d.example.com" % i for i in range(self.COUNT)]
        self.write("Name,IP,Status\n" + "".join(
            "%s,192.0.2.20,Retired\n" % name for name in names), "a.csv")
        self.write(ZONE + "".join(lines), "zone.txt")
        return run_json("--inventory", "a.csv", "--dns", "zone.txt")

    def test_their_own_records(self):
        outcome = self.audit(*("app%d IN A 192.0.2.20\n" % i
                               for i in range(self.COUNT)))
        self.assertEqual(outcome.ids, ["GONE-001"] * self.COUNT)
        self.assertEqual({t["answer"] for t in outcome.summary["retired"]},
                         {"still live"})

    def test_the_records_of_others(self):
        outcome = self.audit("lb IN A 192.0.2.20\n", "x IN CNAME lb\n",
                             "app3 IN CNAME lb\n")
        self.assertEqual(
            [i for i in outcome.ids if i != "GONE-011"],
            ["GONE-001", "GONE-002", "GONE-002"])
        self.assertEqual({f["target"] for f in outcome.of("GONE-002")},
                         {"app0.example.com and 39 more"})
        self.assertEqual({t["answer"] for t in outcome.summary["retired"]},
                         {"still live"})

    def test_a_short_name_that_they_share(self):
        self.write("Name,Status\n" + "".join(
            "web1.site%d.example.com,Retired\n" % i
            for i in range(self.COUNT)), "a.csv")
        self.write("host web1\nhost web1\n", "app.conf")
        outcome = run_json("--inventory", "a.csv", "--config", "app.conf",
                           "--dns", self.write(ZONE, "zone.txt"))
        self.assert_only(outcome, "GONE-011")
        self.assertEqual({t["answer"] for t in outcome.summary["retired"]},
                         {"cannot tell"})

    def test_time(self):
        """With a list for each pair, this took minutes."""
        self.COUNT = 3000
        outcome = self.audit(*("app%d IN A 192.0.2.20\nx%d IN A 192.0.2.20\n"
                               % (i, i) for i in range(self.COUNT)))
        self.assertEqual(len(outcome.findings), 2 * self.COUNT)


if __name__ == "__main__":
    unittest.main()
