"""Random damage must never turn a live mention into "gone".

Each file holds one intact line that names the retired thing and is live.
All other lines are damaged at random, from a fixed seed. Whatever the
damage does to the rest of the file, the answer must not be "gone": either
the line is found, or the file is reported as not understood.
"""

from __future__ import annotations

import random
import unittest

from tests.support import Case, key_line, run_cli, run_json


# option; the intact line; the other lines (the first one stays on top)
KINDS = (
    ("--dns", "old-crm.example.com. IN A 192.0.2.20", (
        "$ORIGIN example.com.",
        "$TTL 3600",
        "@ IN SOA ns1 hostmaster ( 1 7200 3600",
        "        1209600 3600 )",
        "@ IN NS ns1",
        "ns1 3600 IN A 192.0.2.2",
        "www IN CNAME ns1",
        "note IN TXT \"some words\" \"and more\"",
        "_x._tcp IN SRV 0 5 443 www",
        "; a comment",
        ";old IN A 192.0.2.4",
    )),
    ("--dns", "old-crm.example.com. IN A 192.0.2.20", (
        "$ORIGIN example.com.",
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600",
        "@ IN RRSIG SOA 13 2 3600 ( 20270101000000",
        "        20261201000000 12345 example.com.",
        "        c2lnbmF0dXJl )",
        "ns1 IN A 192.0.2.2",
        "ns1 IN NSEC ( www.example.com.",
        "        A RRSIG NSEC )",
        "www IN A 192.0.2.10",
        "www IN RRSIG A 13 3 3600 ( 20270101000000",
        "        20261201000000 12345 example.com.",
        "        c2lnbmF0dXJl )",
        "@ IN DNSKEY 257 3 13 ( a2V5a2V5",
        "        a2V5a2V5 )",
    )),
    ("--jobs", "30 2 * * * rsync -a old-crm:/srv /backup", (
        "# m h dom mon dow command",
        "MAILTO=ops",
        "5 4 * * * /usr/local/bin/tidy",
        "@daily /usr/local/bin/rotate",
        "#0 4 * * 0 /usr/local/bin/report",
        "*/5 8-18 * jan-jun mon,wed root /bin/true",
    )),
    ("--jobs", "old-crm-backup.timer enabled enabled", (
        "tidy.timer enabled enabled",
        "rotate.service static -",
        "getty@.service disabled enabled",
        "tmp.mount generated -",
    )),
    ("--logins", key_line("backup@old-crm").strip(), (
        "# keys",
        key_line("deploy@build1", number=2).strip(),
        key_line("deploy@build2", "no-pty,from=\"192.0.2.7\"", 3).strip(),
        "#" + key_line("deploy@build3", number=4).strip(),
    )),
    ("--logins", "old-crm:x:998:998::/srv:/bin/sh", (
        "root:x:0:0:root:/root:/bin/bash",
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        "svc:x:997:997:some service:/srv/svc:/bin/false",
    )),
    ("--config", "server old-crm:8080;", (
        "# the upstream servers",
        "upstream crm {",
        "    server 192.0.2.30:8080;  # new",
        "}",
        "url \"http://www.example.com/ # x\"",
        "; more",
    )),
    ("--list", "old-crm,192.0.2.20,In use", (
        "Name,Address,Status",
        "www,192.0.2.10,In use",
        "\"mail, old\",192.0.2.11,Retired",
        "fax,192.0.2.12,Disabled",
        "print,192.0.2.13,",
    )),
    ("--list", "{\"name\": \"old-crm\", \"status\": \"active\"},", (
        "[",
        "{\"name\": \"www\", \"status\": \"active\"},",
        "{\"name\": \"fax\", \"status\": {\"value\": \"retired\"}},",
        "{\"name\": \"end\", \"status\": \"disabled\"}",
        "]",
    )),
)

# What is inserted: marks with a meaning in one of the formats, white space,
# a control character, an accent, a zero width space and a mark.
BITS = list("\"'();#,:=|\\/*-_.@$[]{}<>%! \t") + [
    "0", "7", "x", "IN", "A", "TXT", "true", "\r", "\x01", "\x0b",
    "\u00e9", "\u200b", "\ufeff", "\u2028",
]


def damage(line: str, chance: random.Random) -> str:
    """One to four random changes to a line."""
    for _ in range(chance.randint(1, 4)):
        place = chance.randint(0, len(line))
        what = chance.randrange(6)
        if what == 0:
            line = line[:place] + line[place + 1:]
        elif what == 1:
            line = line[:place]
        elif what == 2:
            line = line[place:]
        elif what == 3:
            line = line[:place] + line[place:place + 5] + line[place:]
        else:
            line = line[:place] + chance.choice(BITS) + line[place:]
    return line


class DamageTests(Case):
    ROUNDS = 40

    def setUp(self):
        super().setUp()
        self.write("# old-crm\n", "old.conf")

    def run_file(self, option: str, lines):
        self.write("\n".join(lines) + "\n", "file.txt")
        return run_cli("--retired", "old-crm", option, "file.txt",
                       "--before", "config=old.conf")

    def test_the_files_are_fine_before_the_damage(self):
        for option, intact, others in KINDS:
            with self.subTest(option=option, intact=intact):
                self.write("\n".join(others) + "\n", "file.txt")
                self.assert_gone(run_json(
                    "--retired", "old-crm", option, "file.txt",
                    "--before", "config=old.conf"))
                lines = [others[0], intact] + list(others[1:])
                _, out, _ = self.run_file(option, lines)
                self.assertIn("gonecheck: still live (", out)
                self.assertNotIn("GONE-010", out)

    def test_damage_to_the_other_lines(self):
        for index, (option, intact, others) in enumerate(KINDS):
            chance = random.Random(1000 + index)
            for number in range(self.ROUNDS):
                lines = list(others)
                for _ in range(chance.randint(1, len(lines))):
                    at = chance.randrange(len(lines))
                    lines[at] = damage(lines[at], chance)
                lines.insert(chance.randint(1, len(lines)), intact)
                with self.subTest(option=option, index=index, number=number,
                                  lines=[ascii(line) for line in lines]):
                    code, out, err = self.run_file(option, lines)
                    self.assertIn(code, (1, 2))
                    self.assertNotIn("gonecheck: gone", out)
                    self.assertNotIn("internal error", err)

    def test_noise_without_any_shape(self):
        # Nothing is known about these files, so any answer is right, but
        # the program has to end in the ordinary way.
        chance = random.Random(77)
        for number in range(50):
            text = "".join(
                chance.choice(BITS + ["\n", "\n", "old-crm", "192.0.2.20",
                                      "example.com.", "ssh-ed25519", "AAAA"])
                for _ in range(chance.randint(1, 120)))
            for option in ("--dns", "--jobs", "--logins", "--config",
                           "--list", "--inventory"):
                with self.subTest(option=option, number=number,
                                  text=ascii(text)):
                    self.write(text, "file.txt")
                    code, out, err = run_cli(
                        "--retired", "old-crm,192.0.2.20", option, "file.txt",
                        "--before", "config=old.conf")
                    self.assertIn(code, (0, 1, 2))
                    self.assertNotIn("internal error", err)
                    self.assertTrue((out + err).isascii())


if __name__ == "__main__":
    unittest.main()
