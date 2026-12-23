"""DERIVATION.md: complete, few quotations, each with its place.

The licence of the quoted books does not cover the code, and the licence of
the code does not cover the quotations. They therefore stay in this one
file. The tests read them from there and do not repeat any.
"""

from __future__ import annotations

import os
import re
import unittest

from tests.support import PROJECT

import gonecheck

from tests.test_source_hygiene import project_files


LIMIT = 12          # quotations
LONGEST = 30        # words

LAYER = re.compile(r"\b(?:X[0-9]{1,3}|M[0-9]{1,3})\b")
QUOTED = re.compile(r"\"([^\"]+)\"")


def derivation() -> str:
    with open(os.path.join(PROJECT, "DERIVATION.md"),
              encoding="utf-8") as stream:
        return stream.read()


def quotations():
    """(line, quoted text) for everything in the section on quotations."""
    found, inside = [], False
    for line in derivation().splitlines():
        if line.startswith("#"):
            inside = "quotation" in line.lower()
        elif inside:
            for text in QUOTED.findall(line):
                if len(text.split()) > 3:
                    found.append((line, text))
    return found


def words(text: str) -> str:
    """The text without marks, line breaks and capitals."""
    return " ".join(re.findall(r"[0-9a-z]+", text.lower()))


class DerivationTests(unittest.TestCase):
    def test_every_rule_is_derived(self):
        text = derivation()
        for rule in gonecheck.ALL_RULES:
            with self.subTest(rule=rule.id):
                self.assertIn(rule.id, text)

    def test_quotations_are_few_and_short(self):
        found = quotations()
        self.assertGreater(len(found), 0)
        self.assertLessEqual(len(found), LIMIT)
        for _, text in found:
            with self.subTest(text=text):
                self.assertLessEqual(len(text.split()), LONGEST)

    def test_every_quotation_names_its_layer_and_section(self):
        for line, text in quotations():
            with self.subTest(text=text):
                rest = line.replace(text, "")
                self.assertRegex(rest, LAYER)
                # A layer without numbered sections says so in words.
                self.assertRegex(rest, r"\b[0-9]{1,3}\.[0-9]{1,3}\b|\bnone\b"
                                       r"|\bno (?:numbered )?section")

    def test_the_licence_of_the_quotations_is_named(self):
        self.assertIn("CC BY-NC-ND 4.0", derivation())

    def test_no_quotation_stands_anywhere_else(self):
        quoted = [words(text) for _, text in quotations()]
        for path in project_files():
            if os.path.basename(path) == "DERIVATION.md":
                continue
            with open(path, encoding="utf-8") as stream:
                content = words(stream.read())
            for text in quoted:
                with self.subTest(path=path, text=text):
                    self.assertNotIn(text, content)

    def test_the_author_is_named_there_and_once_in_the_readme(self):
        # The notice "(c) NAME, ..., CC BY-NC-ND 4.0" gives the name.
        notice = re.search(
            r"\(c\)\s+(?:[0-9]{4}\s+)?([A-Z][a-z]+)\b[^.]{0,80}"
            r"CC BY-NC-ND 4\.0", derivation())
        self.assertIsNotNone(notice, "the notice for the quotations")
        name = notice.group(1).lower()
        for path in project_files():
            base = os.path.basename(path)
            with open(path, encoding="utf-8") as stream:
                count = stream.read().lower().count(name)
            with self.subTest(path=path):
                if base == "DERIVATION.md":
                    self.assertGreater(count, 0)
                else:
                    self.assertLessEqual(count, base == "README.md")


if __name__ == "__main__":
    unittest.main()
