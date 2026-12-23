"""Random situations, compared with a small model of the whole tool.

Each situation has up to four retired things and a file of every kind, with
lines that are live, switched off, history, or not understood. The model
knows how each line has to be judged and works out all findings, the answer
for every thing, the verdict and the exit code. The seed is fixed.
"""

from __future__ import annotations

import random
import unittest

from tests.support import Case, key_line, run_json


# For every kind of file: the first lines, and lines for each state.
KINDS = {
    "dns": (
        "$ORIGIN example.com.\n@ IN SOA ns1 h 1 2 3 4 5\n IN NS ns1\n", {
            "live": ("{} IN A 192.0.2.99\n", "db.{} IN TXT \"x\"\n"),
            "off": (";{} IN A 192.0.2.99\n",),
            "history": ("; {} stood here once\n",),
            "gap": ("x IN BOGUS y\n",),
            "other": ("www IN A 192.0.2.10\n", "; a comment\n", "\n"),
        }),
    "jobs": (
        "# m h dom mon dow command\n", {
            "live": ("5 4 * * * ping {}\n", "FROM=root@{}\n",
                     "@daily root /bin/x --host={}\n"),
            "off": ("#5 4 * * * ping {}\n",),
            "history": ("# the jobs of {} were moved\n",),
            "gap": ("5 4 * ping x\n",),
            "other": ("5 4 * * * tidy\n", "# more\n", "\n"),
        }),
    "logins": (
        key_line("deploy@build1"), {
            "live": (key_line("backup@{}"),
                     key_line("x", "from=\"{}\",no-pty")),
            "off": ("#" + key_line("backup@{}"),),
            "history": ("# {} had a key here\n",),
            "gap": ("not a key\n",),
            "other": (key_line("deploy@build2"), "# more\n", "\n"),
        }),
    "config": (
        "first line\n", {
            "live": ("host {}\n", "url http://{}/x # y\n"),
            "history": ("# host {}\n", "host www # was {}\n"),
            "other": ("host www\n", "; more\n", "\n"),
        }),
    "list": (
        "Name,Notes,Status\nbox,,Active\n", {
            "live": ("{},,Active\n", "{},,Mothballed\n", "{},,\n"),
            "off": ("{},,Disabled\n",),
            "history": ("{},,Retired\n", "box,replaces {},Active\n"),
            "gap": ("too,many,cells,here\n",),
            "other": ("www,,Active\n", "www,x,Retired\n"),
        }),
}

RULES = {"dns": "GONE-001", "jobs": "GONE-003", "logins": "GONE-004",
         "config": "GONE-005", "list": "GONE-005"}
HIGH = ("GONE-000", "GONE-001", "GONE-003", "GONE-004")
ORDER = ("still live", "switched off", "cannot tell", "gone")
NAMES = ("old-crm", "old-fax", "web7", "srv_print")


class Situation:
    """A command line with its files, and what has to come out."""

    def __init__(self, chance: random.Random) -> None:
        self.things = chance.sample(NAMES, chance.randint(1, 4))
        self.argv = [part for name in self.things
                     for part in ("--retired", name)]
        self.files = {}
        self.findings = []          # (rule id, path, line, retired thing)
        self.answers = {name: "gone" for name in self.things}
        seen = set()

        kinds = chance.sample(sorted(KINDS), chance.randint(1, 5))
        for kind in kinds:
            text, lines = KINDS[kind]
            path = kind + ".txt"
            gaps = []
            states = [state for state in sorted(lines) if state != "gap"]
            for _ in range(chance.randint(0, 5)):
                # Most situations are free of gaps.
                state = ("gap" if "gap" in lines and chance.random() < 0.06
                         else chance.choice(states))
                name = chance.choice(self.things)
                place = text.count("\n") + 1
                text += chance.choice(lines[state]).format(name)
                if state in ("live", "off"):
                    rule = RULES[kind] if state == "live" else "GONE-006"
                    self.findings.append((rule, path, place, name))
                    self.lower(name, "still live" if state == "live"
                               else "switched off")
                if state in ("live", "off", "history"):
                    seen.add(name)
                if state == "gap":
                    gaps.append(place)
            if gaps:
                self.findings.append(("GONE-010", path, gaps[0], ""))
                self.lower_all("cannot tell")
            self.files[path] = text
            self.argv += ["--" + kind, path]

        if chance.random() < 0.6:           # an older copy of everything
            old = [name for name in self.things if chance.random() < 0.8]
            self.files["old.txt"] = "".join(
                "host %s\n" % name for name in old) + "end\n"
            self.argv += ["--before", "config=old.txt"]
            seen.update(old)
            if old and "config" not in kinds:
                # Nobody looked at what became of those lines.
                self.findings.append(
                    ("GONE-009", None, 0, old[0] if len(old) == 1 else ""))
                for name in old:
                    self.lower(name, "cannot tell")
        if chance.random() < 0.1:
            self.argv += ["--config", "missing.txt"]
            self.findings.append(("GONE-000", "missing.txt", 0, ""))
            self.lower_all("cannot tell")
        for name in self.things:
            if name not in seen:
                self.findings.append(("GONE-009", None, 0, name))
                self.lower(name, "cannot tell")

        self.strict = chance.random() < 0.3
        if self.strict:
            self.argv.append("--strict")
        self.answer = min(self.answers.values(), key=ORDER.index)
        if any(finding[0] in HIGH for finding in self.findings):
            self.verdict, self.code = "unhealthy", 2
        elif self.answer == "cannot tell":
            self.verdict, self.code = "unknown", 2 if self.strict else 1
        elif self.answer == "gone":
            self.verdict, self.code = "healthy", 0
        else:
            self.verdict, self.code = "needs-attention", 1

    def lower(self, name: str, answer: str) -> None:
        if ORDER.index(answer) < ORDER.index(self.answers[name]):
            self.answers[name] = answer

    def lower_all(self, answer: str) -> None:
        for name in self.things:
            self.lower(name, answer)


class ModelTests(Case):
    ROUNDS = 150

    def test_the_tool_agrees_with_the_model(self):
        chance = random.Random(20)
        answers = set()
        for number in range(self.ROUNDS):
            wanted = Situation(chance)
            for path, text in wanted.files.items():
                self.write(text, path)
            with self.subTest(number=number, argv=wanted.argv,
                              files=wanted.files):
                outcome = run_json(*wanted.argv)
                self.assertEqual(
                    sorted((f["rule_id"], f.get("path") or "",
                            f.get("line") or 0, f["target"])
                           for f in outcome.findings),
                    sorted((rule, path or "", line, name)
                           for rule, path, line, name in wanted.findings))
                self.assertEqual(
                    {thing["name"]: thing["answer"]
                     for thing in outcome.summary["retired"]},
                    wanted.answers)
                self.assertEqual(
                    (outcome.answer, outcome.verdict, outcome.code),
                    (wanted.answer, wanted.verdict, wanted.code))
            answers.add(wanted.answer)
        # The situations are not one-sided.
        self.assertEqual(answers, set(ORDER))


class ChainModel(Case):
    """Aliases of aliases: which records are reported, and with what path."""

    HEAD = "$ORIGIN example.com.\n@ IN SOA ns1 h 1 2 3 4 5\n"
    # Other records are followed only as the first step of a path.
    FOLLOWED = ("A", "CNAME", "DNAME")
    ENDS = ("old-crm.example.com", "192.0.2.20")

    def records(self, chance: random.Random):
        """(owner, type, target), written out in full."""
        hosts = ["n%d.example.com" % i for i in range(7)] + [self.ENDS[0]]
        found = []
        for _ in range(chance.randint(4, 14)):
            kind = chance.choice(("CNAME", "CNAME", "CNAME", "DNAME", "A",
                                  "MX", "NS", "PTR"))
            target = (chance.choice(("192.0.2.20", "192.0.2.9", "192.0.2.8"))
                      if kind == "A" else chance.choice(hosts))
            found.append((chance.choice(hosts), kind, target))
        return found

    def test_the_reported_records_and_their_paths(self):
        chance = random.Random(21)
        for number in range(60):
            records = self.records(chance)
            lines = ["%s. IN %s %s%s" % (
                owner, kind, "10 " if kind == "MX" else "",
                target if kind == "A" else target + ".")
                for owner, kind, target in records]
            own = {i for i, record in enumerate(records)
                   if record[0] == self.ENDS[0]}
            leads = set()
            while True:         # repeat until nothing is added
                reached = set(self.ENDS) | {
                    records[i][0] for i in own | leads
                    if records[i][1] in self.FOLLOWED}
                more = {i for i, record in enumerate(records)
                        if record[2] in reached} - own - leads
                if not more:
                    break
                leads |= more
            with self.subTest(number=number, lines=lines):
                self.write(self.HEAD + "\n".join(lines) + "\n", "zone.txt")
                outcome = run_json("--retired", ",".join(self.ENDS),
                                   "--dns", "zone.txt")
                self.assertEqual(outcome.lines("GONE-001"),
                                 [i + 3 for i in sorted(own)])
                self.assertEqual(outcome.lines("GONE-002"),
                                 [i + 3 for i in sorted(leads)])
                for finding in outcome.of("GONE-002"):
                    path = finding["message"].split(": ", 1)[1].split(" -> ")
                    self.check_path(path, records[finding["line"] - 3],
                                    records)

    def check_path(self, path, record, records) -> None:
        """The path starts with the record, uses real ones, and ends."""
        self.assertEqual(tuple(path[:2]), (record[0], record[2]))
        self.assertIn(path[-1], self.ENDS)
        self.assertLessEqual(len(path), len(records) + 1, path)
        for here, there in zip(path[1:], path[2:]):
            self.assertTrue(any(
                owner == here and target == there and kind in self.FOLLOWED
                for owner, kind, target in records), (here, there))


if __name__ == "__main__":
    unittest.main()
