"""The README tells the truth: rules, numbers, options, examples."""

from __future__ import annotations

import json
import os
import re
import shlex
import unittest
from concurrent.futures import ThreadPoolExecutor

from tests.support import (
    HEADERS, PROJECT, STATUS_WORDS, plain, run_cli, run_in_project,
)

import gonecheck


NUMBERS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "thirteen": 13, "fourteen": 14, "fifteen": 15,
}


def read(name: str) -> str:
    with open(os.path.join(PROJECT, name), encoding="utf-8") as stream:
        return stream.read()


def rule_counts(text: str):
    """Every number that stands directly before the word "rules"."""
    found = []
    for word in re.findall(r"\b([0-9]+|[a-z]+) rules\b", text.lower()):
        if word in NUMBERS:
            found.append(NUMBERS[word])
        elif word.isdigit():
            found.append(int(word))
    return found


class Block:
    """A fenced block of the README: where it stands and what it holds."""

    def __init__(self, start: int, end: int, lines):
        self.start, self.end, self.lines = start, end, lines


def blocks(text: str):
    """All fenced blocks, with positions in the text."""
    found, position, opened = [], 0, None
    for line in text.splitlines(keepends=True):
        position += len(line)
        if line.lstrip().startswith("```"):
            if opened is None:
                opened = (position, [])
            else:
                found.append(Block(opened[0], position - len(line), opened[1]))
                opened = None
        elif opened is not None:
            opened[1].append(line.rstrip("\n"))
    return found


class Command:
    """One command line of the README and what belongs to it: the text
    before and after it, and the blocks that show its output."""

    def __init__(self, line: str, start: int, end: int):
        self.line, self.start, self.end = line, start, end
        self.before = self.after = ""
        self.shown = []
        words = shlex.split(line, comments=True)
        self.argv = words[words.index("gonecheck") + 1:]

    @property
    def folders(self):
        return sorted(set(re.findall(r"examples/([a-z]+)/", self.line)))


def commands(text: str):
    """Every ``python -m gonecheck`` line, continuation lines joined."""
    found = []
    every_block = blocks(text)
    for block in every_block:
        position = block.start
        pending, start = "", 0
        for line in block.lines:
            if not pending:
                start = position
            position += len(line) + 1
            if line.rstrip().endswith("\\"):
                pending += line.rstrip()[:-1] + " "
                continue
            line, pending = (pending + line).strip(), ""
            if re.match(r"(?:\$ )?python3? -m gonecheck\b", line):
                found.append(Command(line, start, position))
    for index, command in enumerate(found):
        first = found[index - 1].end if index else 0
        last = (found[index + 1].start if index + 1 < len(found)
                else len(text))
        command.before = text[first:command.start]
        command.after = text[command.end:last]
        command.shown = [block for block in every_block
                         if command.end <= block.start < last]
    return found


class RuleTable(unittest.TestCase):
    def test_ids_severities_and_order(self):
        rows = re.findall(
            r"^\| *`?(GONE-[0-9]{3})`? *\| *`?([A-Za-z]+)`? *\|",
            read("README.md"), re.MULTILINE)
        rows = [row for row in rows if row[0] != "GONE-000"]
        self.assertEqual(rows, [
            (rule.id, rule.severity.value) for rule in gonecheck.ALL_RULES])

    def test_the_sources_are_those_of_the_rules(self):
        text = read("README.md")
        for rule in gonecheck.ALL_RULES:
            row, = re.findall(
                r"^\| *`?%s`? *\|.*$" % rule.id, text, re.MULTILINE)
            for source in re.findall(
                    r"[A-Z]{2}-[0-9]+(?:\([0-9]+\))?|CWE-[0-9]+|"
                    r"WSTG-CONF-[0-9]+|RFC [0-9]+|NISTIR [0-9]+|"
                    r"SP 800-[0-9]+[A-Za-z0-9]*", rule.citation):
                with self.subTest(rule=rule.id, source=source):
                    self.assertIn(source, row)

    def test_what_is_no_rule_is_explained(self):
        self.assertIn("GONE-000", read("README.md"))

    def test_the_number_of_rules(self):
        count = len(gonecheck.ALL_RULES)
        for name in ("README.md", "project.json", "pyproject.toml"):
            with self.subTest(file=name):
                self.assertEqual(set(rule_counts(read(name))), {count})


class Vocabulary(unittest.TestCase):
    """TABLES.md lists the words that test_tables.py tries."""

    @staticmethod
    def rows(name: str):
        """The words in every table row that begins with this name."""
        found = re.findall(r"^\| *`%s` *\| *(.*?) *\|$" % name,
                           read("TABLES.md"), re.MULTILINE)
        return [sorted(word.strip() for word in row.split(","))
                for row in found]

    def test_status_words(self):
        for state, words in STATUS_WORDS.items():
            with self.subTest(state=state):
                self.assertIn(sorted(words), self.rows(state))

    def test_header_words(self):
        def letters(header: str) -> str:
            return re.sub(r"[^a-z0-9]", "", header.lower())

        for role, headers in HEADERS.items():
            with self.subTest(role=role):
                self.assertIn(
                    sorted(map(letters, headers)),
                    [sorted(map(letters, row)) for row in self.rows(role)])


class Headings(unittest.TestCase):
    def test_scope_and_false_positives_have_a_heading(self):
        headings = "\n".join(
            line for line in read("README.md").lower().splitlines()
            if line.startswith("#"))
        self.assertIn("scope", headings)
        self.assertIn("false positive", headings)

    def test_the_answers_and_the_exit_codes(self):
        text = read("README.md")
        for answer in gonecheck.Answer:
            self.assertIn(answer.value, text.lower())
        self.assertIn("DERIVATION.md", text)
        self.assertIn("MIT", text)


class Examples(unittest.TestCase):
    """Commands with files from ``examples/`` do what the README says."""

    @classmethod
    def setUpClass(cls):
        cls.commands = commands(read("README.md"))
        cls.runnable = [c for c in cls.commands if c.folders]
        with ThreadPoolExecutor(max_workers=4) as pool:
            cls.results = list(pool.map(
                lambda c: run_in_project(*c.argv), cls.runnable))

    def test_each_example_folder_is_used(self):
        used = {name for command in self.runnable for name in command.folders}
        self.assertLessEqual({"live", "gone", "inventory"}, used)

    def test_exit_codes(self):
        """The exit code stands next to the command, and it is right."""
        pattern = re.compile(
            r"\bexit(?:s|ed)?(?: code| status)?\b[^0-9\n]{0,24}([0-2])\b",
            re.IGNORECASE)
        for command, result in zip(self.runnable, self.results):
            with self.subTest(command=command.line):
                # The text behind the command counts first: what stands
                # before it may belong to the previous one.
                stated = (pattern.findall(command.after)[:1]
                          or pattern.findall(command.before)[-1:])
                self.assertTrue(stated, "no exit code is stated")
                self.assertNotIn(b"Traceback", result.stderr)
                self.assertEqual([str(result.returncode)], stated)

    def test_the_output_that_is_shown(self):
        """Every line of a shown report is a line of the real one.

        A line may be cut with "...", and a line that only holds "..." or
        stands in parentheses says that something was left out.
        """
        reports = 0
        for command, result in zip(self.runnable, self.results):
            real = plain(result.stdout).splitlines()
            for block in command.shown:
                shown = [line.rstrip() for line in block.lines]
                if not any(line.startswith("gonecheck: ") for line in shown):
                    continue
                reports += 1
                for line in shown:
                    if not line or re.match(r"\(.*\)\Z|\W+\Z", line):
                        continue
                    with self.subTest(command=command.line, line=line):
                        parts = [re.escape(part.strip())
                                 for part in line.split("...")]
                        pattern = re.compile(".*".join(parts))
                        self.assertTrue(
                            any(pattern.search(text) for text in real)
                            if "..." in line else line in real,
                            "not in the output:\n" + "\n".join(real))
        self.assertGreater(reports, 0, "the README shows no report")

    def test_every_option_exists(self):
        _, known, _ = run_cli("--help")
        for command in self.commands:
            for option in re.findall(r"(?<![\w-])--[a-z][a-z-]*",
                                     command.line):
                with self.subTest(option=option):
                    self.assertRegex(known, re.escape(option) + r"\b")


class Metadata(unittest.TestCase):
    def test_project_json(self):
        data = json.loads(read("project.json"))
        self.assertEqual(data["name"], "gonecheck")
        self.assertRegex(
            data["slug"], r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}_gonecheck\Z")
        self.assertEqual(data["kind"], "linter")
        self.assertEqual(data["language"], "python")
        self.assertEqual(data["deps"], [])
        self.assertEqual(data["license"], "MIT")
        for key in ("one_liner", "problem", "build_cmd", "clean_room"):
            self.assertTrue(data[key].strip(), key)

    def test_pyproject(self):
        text = read("pyproject.toml")
        for line in (
            "name = \"gonecheck\"",
            "version = \"%s\"" % gonecheck.__version__,
            "requires-python = \">=3.9\"",
            "license = \"MIT\"",
            "license-files = [\"LICENSE\"]",
            "gonecheck = \"gonecheck.cli:main\"",
        ):
            with self.subTest(line=line):
                self.assertIn(line, text.splitlines())
        self.assertNotIn("License ::", text)
        needed = re.search(r"setuptools *>= *([0-9]+)", text)
        self.assertIsNotNone(needed)
        self.assertGreaterEqual(int(needed.group(1)), 77)
        # Nothing else is needed to run it.
        dependencies = re.search(
            r"^dependencies *= *\[(.*?)\]", text, re.MULTILINE | re.DOTALL)
        if dependencies:
            self.assertEqual(dependencies.group(1).strip(), "")

    def test_licence(self):
        self.assertTrue(read("LICENSE").startswith("MIT License"))


if __name__ == "__main__":
    unittest.main()
