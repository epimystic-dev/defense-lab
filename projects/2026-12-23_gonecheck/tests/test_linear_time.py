"""Very long lines are read in a time that grows with their length only.

A pattern that tries every way to split such a line would need hours. The
limit is generous, so that a slow machine does not fail here: each group of
files gets a minute and needs a few seconds. It is read in a process of its
own, which can be stopped. Four of them run at the same time.
"""

from __future__ import annotations

import os
import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor

from tests.support import (
    IN_MEMORY, NAMES, PROJECT, ZONE, files_in_memory, key_line, note,
    run_batch,
)


SIZE = 100000
LIMIT = 60

SHAPES = {
    "letters": "a" * SIZE,
    "dashes": "a-" * (SIZE // 2),
    "labels": "a." * (SIZE // 2),
    "numbers": "1." * (SIZE // 2),
    "colons": "1:" * (SIZE // 2),
    "fields": "1," * (SIZE // 2),
    "ranges": "1-1/1," * (SIZE // 6),
    "blanks": "x" + " " * SIZE + "x",
    "quotes": "\"" * SIZE,
    "open": "(" * SIZE,
    "backslashes": "\\" * SIZE,
    "names": "old-crm" * (SIZE // 7),
    "marks": "#" * SIZE,
    "percents": "%25" * (SIZE // 3),
    "escapes": "\\b" * (SIZE // 2),
    "endings": ".log" * (SIZE // 4),
    "full names": "old-crm.example.com-" * (SIZE // 20),
    "addresses": "192.0.2.20.a_" * (SIZE // 13),
}


# For each group: the option, and what stands above the long line.
GROUPS = {
    "configuration": ("--config", ""),
    "zones": ("--dns", ZONE),
    "crontabs": ("--jobs", "5 4 * * * /bin/x\n"),
    "units": ("--jobs", "UNIT FILE STATE\n"),
    "accounts": ("--logins", "root:x:0:0:root:/root:/bin/sh\n"),
    "keys": ("--logins", key_line("x")),
    "tables": ("--list", "Name,Status\n"),
}


def runs():
    """The command lines. Every long line ends with a retired name."""
    found = {}
    for group, (option, _) in GROUPS.items():
        found[group] = ["--retired", NAMES, option] + [
            "%s-%s.txt" % (group, name) for name in SHAPES]
    found["time fields"] = ["--retired", "old-crm", "--jobs", "fields.txt",
                            "steps.txt"]
    found["many names"] = ["--inventory", "assets.csv", "--config",
                           "many.conf"]
    # What the note says is looked up for every name in the line.
    found["a long line and a note"] = [
        "--retired", "old-crm.example.com", "--note", "aside.json",
        "--config", "one-line.conf"]
    found["many names and a long note"] = [
        "--inventory", "hosts.csv", "--note", "long-note.json",
        "--config", "one-line.conf"]
    return found


def prepare() -> None:
    """Make the files, in the memory of the process that reads them."""
    files = {"%s-%s.txt" % (group, name): above + text + " old-crm\n"
             for group, (_, above) in GROUPS.items()
             for name, text in SHAPES.items()}
    files["fields.txt"] = "%s %s * * * old-crm\n" % (
        "1,2-3/4," * 40000 + "x", "1-" * 100000)
    files["steps.txt"] = "*/" * 100000 + " * * * * old-crm\n"
    # Two thousand retired things and two thousand lines.
    files["assets.csv"] = "Name,IP,Status\n" + "".join(
        "old-%d,192.0.2.%d,Retired\n" % (i, i % 250) for i in range(2000))
    files["many.conf"] = "host old-7-x old-1999\n" * 2000
    archive = {"name": "archive.old-crm.example.com", "owner": "records team"}
    files["aside.json"] = note(
        kept=[archive], not_part_of_it=["look.old-crm.example.com"],
        shutdown_work=["crm"])
    files["one-line.conf"] = ("archive.old-crm.example.com,"
                              "look.old-crm.example.com,") * 20000 + "\n"
    files["hosts.csv"] = "Name,Status\n" + "".join(
        "h%d.example.com,Retired\n" % i for i in range(8000))
    files["long-note.json"] = note(kept=[
        dict(archive, name="k%d.example.com" % i) for i in range(8000)])
    for name, text in files.items():
        IN_MEMORY[os.path.abspath(name)] = text.encode("ascii")
    files_in_memory().start()


class LongLines(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def read(argv):
            try:
                result, = run_batch(
                    [argv], cwd=PROJECT, timeout=LIMIT,
                    before="from tests import test_linear_time\n"
                           "test_linear_time.prepare()\n")
            except subprocess.TimeoutExpired:
                raise AssertionError("more than %d seconds for %r"
                                     % (LIMIT, argv))
            return result

        commands = runs()
        with ThreadPoolExecutor(max_workers=4) as pool:
            cls.results = dict(zip(
                commands, pool.map(read, commands.values())))

    def test_every_run_ends_in_the_ordinary_way(self):
        for group, (code, out, err) in self.results.items():
            with self.subTest(group=group):
                self.assertIn(code, (1, 2))
                self.assertNotIn("Traceback", err)
                self.assertNotIn("internal error", err)
                self.assertIn("gonecheck: ", out)

    def test_the_name_behind_a_long_line_is_found(self):
        for group, place in (("configuration", "GONE-005 %s:1 "),
                             ("crontabs", "GONE-003 %s:2 ")):
            for name in SHAPES:
                if name == "marks":
                    continue        # a comment
                with self.subTest(group=group, name=name):
                    self.assertIn(place % ("%s-%s.txt" % (group, name)),
                                  self.results[group][1])

    def test_time_fields_of_a_crontab(self):
        self.assertEqual(self.results["time fields"][0], 2)

    def test_long_names_do_not_multiply(self):
        self.assertEqual(self.results["many names"][0], 1)

    def test_a_note_does_not_multiply_the_names(self):
        for group in ("a long line and a note", "many names and a long note"):
            self.assertEqual(self.results[group][0], 1)


if __name__ == "__main__":
    unittest.main()
