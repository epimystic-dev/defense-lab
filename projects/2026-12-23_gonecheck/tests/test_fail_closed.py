"""Input that cannot be read is never healthy.

Every file option is tried with every kind of broken file. The result is
always the same: a GONE-000 finding, one line on stderr, exit code 2, no
traceback, and the other files are still judged.
"""

from __future__ import annotations

import json
import os
import unittest

from tests.support import (
    Case, NAMES, ZONE, key_line, note, run_cli, run_json,
)


# A readable file for every option.
GOOD = {
    "--dns": ZONE,
    "--jobs": "5 4 * * * tidy\n",
    "--logins": key_line("deploy@build1"),
    "--config": "host www\n",
    "--list": "Name,Status\nwww,Active\n",
    "--inventory": "Name,Status\nwww,Active\nold-fax,Retired\n",
}


def broken(text: str):
    """The ways in which a readable text can become unusable."""
    half = len(text) // 2
    return {
        "empty.txt": b"",
        "blank.txt": b" \n\t\n  \n",
        "mark8.txt": b"\xef\xbb\xbf",
        "mark16.txt": b"\xff\xfe",
        "nul.txt": (text[:half] + "\0" + text[half:]).encode("ascii"),
        "bad-byte.txt": text.encode("ascii") + b"# caf\xe9\n",
        "cut-sequence.txt": text.encode("ascii") + b"# \xe2\x80",
        "surrogate.txt": text.encode("ascii") + b"# \xed\xa0\x80\n",
        "utf32.txt": text.encode("utf-32"),
        "utf32be.txt": b"\x00\x00\xfe\xff" + text.encode("utf-32-be"),
        "utf16-no-mark.txt": text.encode("utf-16-le"),
        "utf16-odd.txt": b"\xff\xfe" + text.encode("utf-16-le") + b"\n",
        "utf16-half-pair.txt": b"\xff\xfe" + text.encode("utf-16-le")
                               + b"\x3d\xd8\n\x00",
    }


class BrokenFiles(Case):
    def arguments(self, option: str, path: str):
        """A complete command line with one more file for one option."""
        if not os.path.exists("good.conf"):
            self.write("host www\n# %s\n" % NAMES, "good.conf")
            self.write(ZONE, "good-zone.txt")
        value = "config=" + path if option == "--before" else path
        return ("--retired", NAMES, "--dns", "good-zone.txt",
                "--config", "good.conf", option, value)

    def test_the_command_line_is_fine_with_readable_files(self):
        for option, text in GOOD.items():
            with self.subTest(option=option):
                self.write(text, "file.txt")
                self.assert_gone(run_json(
                    *self.arguments(option, "file.txt")))

    def test_every_broken_file_with_every_option(self):
        for option, text in list(GOOD.items()) + [
                ("--before", "host old-crm\n")]:
            for name, content in broken(text).items():
                with self.subTest(option=option, name=name):
                    # Every option reads its files through the same function,
                    # so real ones are needed for one of them only.
                    self.write(content, name, on_disk=option == "--dns")
                    self.assert_unusable(name, *self.arguments(option, name))

    def test_files_that_are_not_there(self):
        os.mkdir("folder")
        self.write("x\n", "plain.txt")
        for option in list(GOOD) + ["--before"]:
            for path in ("missing.txt", "folder", "plain.txt/x"):
                with self.subTest(option=option, path=path):
                    self.assert_unusable(path, *self.arguments(option, path))

    def test_a_broken_note(self):
        good = note(kept=[{"name": "old-crm-archive", "owner": "a team"}])
        contents = dict(broken(good))
        contents["text.txt"] = b"kept: old-crm-archive\n"
        contents["cut.txt"] = good[:-1].encode("ascii")
        self.write("host www\n", "good.conf")
        for name, content in contents.items():
            self.write(content, name)
        for name in list(contents) + ["missing.txt"]:
            with self.subTest(name=name):
                code, out, err = run_cli(
                    "--retired", "old-crm", "--config", "good.conf",
                    "--note", name)
                self.assertEqual(code, 2, (out, err))
                self.assertIn(name, err)
                self.assertNotIn("internal error", err)
                self.assertNotIn("(healthy)", out)

    def test_the_other_files_are_still_judged(self):
        self.write("host old-crm\n", "a.conf")
        self.write("", "b.conf")
        self.write("host old-crm\n", "c.conf")
        outcome = run_json(
            "--retired", "old-crm", "--config", "a.conf", "b.conf", "c.conf",
            "d.conf")
        self.assertEqual(
            outcome.ids, ["GONE-000", "GONE-000", "GONE-005", "GONE-005"])
        self.assertEqual(
            sorted(f["path"] for f in outcome.of("GONE-000")),
            ["b.conf", "d.conf"])
        self.assertEqual((outcome.answer, outcome.code), ("still live", 2))
        self.assertEqual(outcome.summary["files_read"], 2)
        self.assertEqual(outcome.summary["files_not_read"], 2)
        self.assertEqual(len(outcome.errors.splitlines()), 2)

    def test_only_unusable_files(self):
        outcome = run_json("--retired", "old-crm", "--config", "missing.conf")
        self.assertIn("GONE-000", outcome.ids)
        self.assertEqual((outcome.answer, outcome.verdict, outcome.code),
                         ("cannot tell", "unhealthy", 2))


class BrokenJson(Case):
    ITEM = '{"name": "www", "status": "active"}'

    def test_json_that_is_refused(self):
        deep = 100000
        for name, text in {
            "duplicate key": '[{"name": "www", "name": "old-crm"}]',
            "duplicate key below": '[{"name": "x", "a": {"b": 1, "b": 2}}]',
            "NaN": '[{"name": "www", "size": NaN}]',
            "Infinity": '[{"name": "www", "size": Infinity}]',
            "-Infinity": '[{"name": "www", "size": -Infinity}]',
            "260 levels": '[{"name": "x", "a": %s1%s}]' % (
                "[" * 258, "]" * 258),
            "260 objects": '{"items": [%s1%s]}' % (
                '{"a": ' * 258, "}" * 258),
            "many brackets": "[" * deep + "]" * deep,
            "many open brackets": "[" * deep,
            "many open objects": '{"a":' * deep,
            "text behind it": "[%s] x" % self.ITEM,
            "two documents": "[%s]\n[%s]" % (self.ITEM, self.ITEM),
            "single quotes": "[{'name': 'www'}]",
            "a comment": "[%s] // old-crm" % self.ITEM,
            "a control character": '[{"name": "w\x01w"}]',
        }.items():
            with self.subTest(name=name):
                self.write(text, "list.json")
                self.assert_unusable(
                    "list.json", "--retired", "old-crm",
                    "--list", "list.json")
                # The same text as a note.
                self.write("host www\n", "app.conf")
                code, out, err = run_cli(
                    "--retired", "old-crm", "--config", "app.conf",
                    "--note", "list.json")
                self.assertEqual(code, 2, (out, err))
                self.assertNotIn("internal error", err)

    def test_duplicate_keys_in_the_note(self):
        self.write("host www\n", "app.conf")
        for text in (
            '{"retired": ["old-crm"], "retired": ["old-fax"]}',
            '{"kept": [{"name": "old-crm-a", "owner": "", "owner": "x-y"}]}',
        ):
            with self.subTest(text=text):
                self.write(text, "note.json")
                code, _, err = run_cli(
                    "--retired", "old-crm", "--config", "app.conf",
                    "--note", "note.json")
                self.assertEqual(code, 2)
                self.assertNotIn("internal error", err)

    def test_reasonable_depth_is_read(self):
        text = '[{"name": "x", "a": %s"old-crm"%s}]' % (
            '{"a": ' * 100, "}" * 100)
        self.write(text, "list.json")
        outcome = run_json("--retired", "old-crm", "--list", "list.json")
        self.assert_only(outcome, "GONE-005")

    def test_a_very_long_number_does_not_crash(self):
        self.write('[{"name": "old-crm", "size": %s}]' % ("1" * 6000),
                   "list.json")
        code, _, err = run_cli("--retired", "old-crm", "--list", "list.json")
        self.assertNotEqual(code, 0)
        self.assertNotIn("internal error", err)


class Encodings(Case):
    """The same file in every supported form gives the same findings."""

    FILES = {
        "zone.txt": ZONE + "old-crm IN A 192.0.2.20\n"
                           ";old-crm IN A 192.0.2.21\n"
                           "shop IN CNAME old-crm\n$INCLUDE x\n",
        "crontab.txt": "# m h dom mon dow command\n"
                       "5 4 * * * ping old-crm\n\n#5 4 * * * ping old-crm\n"
                       "broken\n",
        "authorized_keys": "# keys\n" + key_line("backup@old-crm"),
        "app.conf": "\nhost www\nhost old-crm # x\n",
        "list.csv": "Name,Notes,Status\nwww,\"a\nb\",Active\n"
                    "old-crm,,Active\n",
        "list.json": '[{"name": "www"},\n {"name": "old-crm"}]\n',
    }

    def look(self, encode):
        for name, text in self.FILES.items():
            self.write(encode(text), name)
        return run_json(
            "--retired", NAMES, "--dns", "zone.txt", "--jobs", "crontab.txt",
            "--logins", "authorized_keys", "--config", "app.conf",
            "--list", "list.csv", "list.json")

    def test_all_forms(self):
        expected = self.look(lambda text: text.encode("ascii"))
        self.assertEqual(
            sorted((f["path"], f["line"], f["rule_id"])
                   for f in expected.findings), [
                ("app.conf", 3, "GONE-005"),
                ("authorized_keys", 2, "GONE-004"),
                ("crontab.txt", 2, "GONE-003"),
                ("crontab.txt", 4, "GONE-006"),
                ("crontab.txt", 5, "GONE-010"),
                ("list.csv", 4, "GONE-005"),
                ("list.json", 2, "GONE-005"),
                ("zone.txt", 7, "GONE-001"),
                ("zone.txt", 8, "GONE-006"),
                ("zone.txt", 9, "GONE-002"),
                ("zone.txt", 10, "GONE-010"),
            ])
        for name, encode in {
            "UTF-8 with mark": lambda t: b"\xef\xbb\xbf" + t.encode("utf-8"),
            "UTF-16 LE": lambda t: b"\xff\xfe" + t.encode("utf-16-le"),
            "UTF-16 BE": lambda t: b"\xfe\xff" + t.encode("utf-16-be"),
            "CRLF": lambda t: t.replace("\n", "\r\n").encode("utf-8"),
            "CR": lambda t: t.replace("\n", "\r").encode("utf-8"),
            "UTF-16 with CRLF": lambda t: b"\xff\xfe" + t.replace(
                "\n", "\r\n").encode("utf-16-le"),
        }.items():
            with self.subTest(name=name):
                outcome = self.look(encode)
                self.assertEqual(outcome.document, expected.document)
                self.assertEqual(outcome.code, expected.code)

    def test_only_a_line_feed_ends_a_line(self):
        # An editor does not count these either: line separator, next line,
        # form feed, vertical tab, file separator.
        for mark in "\u2028\u2029\u0085\x0c\x0b\x1c":
            with self.subTest(mark=ascii(mark)):
                self.write("a%sb\nhost old-crm\n" % mark, "app.conf")
                outcome = run_json(
                    "--retired", "old-crm", "--config", "app.conf")
                self.assertEqual(outcome.lines("GONE-005"), [2])

    def test_a_comment_cannot_be_left_through_such_a_character(self):
        for mark in "\u2028\u0085\x0b":
            with self.subTest(mark=ascii(mark)):
                self.write("# old-crm%shost old-crm\n" % mark, "app.conf")
                self.assert_gone(self.judge("--config", "app.conf"))


class DocumentTests(Case):
    def test_json_stays_one_document_when_files_are_broken(self):
        self.write("\0", "nul.conf")
        code, out, _ = run_cli("--retired", "old-crm", "--json", "--config",
                               "nul.conf", "missing.conf")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["summary"]["verdict"], "unhealthy")


if __name__ == "__main__":
    unittest.main()
