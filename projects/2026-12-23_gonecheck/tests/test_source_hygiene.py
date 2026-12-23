"""What the files of the project must and must not contain."""

from __future__ import annotations

import ast
import os
import re
import sys
import unicodedata
import unittest
import warnings

from tests.support import PACKAGE, PROJECT


# Folders that tools leave behind. They are not part of the project.
SKIPPED = {
    "__pycache__", ".git", ".venv", "venv", "build", "dist", ".pytest_cache",
    ".pytest_tmp", ".mypy_cache", ".ruff_cache",
}


def project_files():
    """Every file of the project, sorted."""
    found = []
    for folder, folders, names in os.walk(PROJECT):
        folders[:] = [name for name in folders
                      if name not in SKIPPED
                      and not name.endswith(".egg-info")]
        found += [os.path.join(folder, name) for name in names
                  if not name.endswith((".pyc", ".pyo"))]
    return sorted(found)


def sources():
    """(name, text) of every module of the package."""
    for name in sorted(os.listdir(PACKAGE)):
        if name.endswith(".py"):
            path = os.path.join(PACKAGE, name)
            with open(path, encoding="utf-8") as stream:
                yield name, stream.read()


def patterns(tree):
    """(line, text) of every literal that is given to a function of re."""
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "re" and node.args):
            for part in ast.walk(node.args[0]):
                if isinstance(part, ast.Constant) and isinstance(
                        part.value, str):
                    yield node.lineno, part.value


def ends_with_dollar(pattern: str) -> bool:
    """True if the pattern uses "$" outside a set of characters."""
    escaped = inside = False
    for char in pattern:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif inside:
            inside = char != "]"
        elif char == "[":
            inside = True
        elif char == "$":
            return True
    return False


class FileTests(unittest.TestCase):
    def test_plain_ascii_and_nothing_invisible(self):
        files = project_files()
        self.assertGreater(len(files), 30)
        for path in files:
            with self.subTest(path=os.path.relpath(path, PROJECT)):
                with open(path, "rb") as stream:
                    content = stream.read()
                text = content.decode("utf-8")
                strange = sorted({
                    "U+%04X" % ord(char) for char in text
                    if ord(char) > 0x7E
                    or (char not in "\n\r\t"
                        and unicodedata.category(char) in ("Cc", "Cf", "Co"))
                })
                self.assertEqual(strange, [])

    def test_line_ends(self):
        # A checkout on Windows may turn every LF into CRLF, this file
        # included. Otherwise there is no CR anywhere.
        with open(os.path.abspath(__file__), "rb") as stream:
            converted = b"\r\n" in stream.read()
        for path in project_files():
            with self.subTest(path=os.path.relpath(path, PROJECT)):
                with open(path, "rb") as stream:
                    content = stream.read()
                if converted:
                    content = content.replace(b"\r\n", b"\n")
                self.assertNotIn(b"\r", content)
                if content:
                    self.assertTrue(content.endswith(b"\n"))

    def test_no_example_looks_like_a_download(self):
        for path in project_files():
            with open(path, encoding="utf-8") as stream:
                text = stream.read()
            with self.subTest(path=os.path.relpath(path, PROJECT)):
                self.assertIsNone(re.search(
                    r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
                    text))


class SourceTests(unittest.TestCase):
    def test_the_clock_is_never_read(self):
        for name, text in sources():
            for node in ast.walk(ast.parse(text)):
                where = "%s:%d" % (name, getattr(node, "lineno", 0))
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name, "time", where)
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotEqual(node.module, "time", where)
                elif isinstance(node, ast.Call):
                    called = getattr(node.func, "attr", None) or getattr(
                        node.func, "id", None)
                    self.assertNotIn(
                        called, ("today", "now", "utcnow"), where)

    def test_patterns(self):
        """[0-9] and not a class for digits, and the end is \\Z."""
        checked = 0
        for name, text in sources():
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(
                        node.value, str):
                    self.assertNotIn("\\" + "d", node.value, "%s:%d" % (
                        name, node.lineno))
            for line, pattern in patterns(tree):
                checked += 1
                with self.subTest(place="%s:%d" % (name, line)):
                    self.assertFalse(ends_with_dollar(pattern), pattern)
        self.assertGreater(checked, 0)

    def test_no_year_in_the_code(self):
        """A year would make a result change with the calendar."""
        year = re.compile(
            r"(?<![0-9A-Za-z+\\])(?:19|20)[0-9]{2}(?![0-9A-Za-z])(?!:db8)",
            re.IGNORECASE)
        for name, text in sources():
            for number, line in enumerate(text.split("\n"), 1):
                with self.subTest(place="%s:%d" % (name, number)):
                    self.assertIsNone(year.search(line), line)

    def test_only_the_standard_library(self):
        known = getattr(sys, "stdlib_module_names", None)
        if known is None:
            self.skipTest("this Python has no list of its own modules")
        for name, text in sources():
            for node in ast.walk(ast.parse(text)):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    names = [node.module or ""]
                for module in names:
                    top = module.split(".")[0]
                    if top != "gonecheck":
                        self.assertIn(top, known, "%s:%d" % (
                            name, node.lineno))

    def test_python_3_9_can_read_it(self):
        """3.9 is promised but not every machine has it, so this looks at
        the syntax and at a few arguments that came later."""
        later = {"dataclass": {"slots", "kw_only", "match_args"},
                 "zip": {"strict"}}
        for name, text in sources():
            with self.subTest(file=name):
                tree = ast.parse(text, feature_version=(3, 9))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        called = getattr(node.func, "id", None) or getattr(
                            node.func, "attr", None)
                        used = {word.arg for word in node.keywords}
                        self.assertEqual(
                            used & later.get(called, set()), set(),
                            "%s:%d" % (name, node.lineno))
                    if isinstance(node, (ast.Import, ast.ImportFrom)):
                        self.assertNotIn("tomllib", ast.dump(node))

    def test_the_code_gives_no_warning(self):
        """For example about an escape that a later Python refuses."""
        for name, text in sources():
            with self.subTest(file=name), warnings.catch_warnings():
                warnings.simplefilter("error")
                compile(text, name, "exec")


if __name__ == "__main__":
    unittest.main()
