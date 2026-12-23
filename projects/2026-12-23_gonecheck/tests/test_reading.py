"""The two modules that every reader rests on: text files and strict JSON."""

from __future__ import annotations

import unittest

from tests.support import Case

from gonecheck.strictjson import loads
from gonecheck.textio import read_text
from gonecheck.types import InputError


class ReadTextTests(Case):
    ON_DISK = True
    TEXT = "caf\u00e9 one\ntwo\u2028still two\n\tthree"

    def test_supported_forms(self):
        for name, content in {
            "UTF-8": self.TEXT.encode("utf-8"),
            "UTF-8 with mark": b"\xef\xbb\xbf" + self.TEXT.encode("utf-8"),
            "UTF-16 LE": b"\xff\xfe" + self.TEXT.encode("utf-16-le"),
            "UTF-16 BE": b"\xfe\xff" + self.TEXT.encode("utf-16-be"),
            "CRLF": self.TEXT.replace("\n", "\r\n").encode("utf-8"),
            "CR": self.TEXT.replace("\n", "\r").encode("utf-8"),
        }.items():
            with self.subTest(name=name):
                self.write(content, "file.txt")
                self.assertEqual(read_text("file.txt"), self.TEXT)

    def test_mixed_line_ends(self):
        self.write(b"a\r\nb\rc\nd\r\r\ne", "file.txt")
        self.assertEqual(read_text("file.txt"), "a\nb\nc\nd\n\ne")

    def test_a_mark_inside_the_text_is_kept(self):
        self.write("a\ufeffb\n", "file.txt")
        self.assertEqual(read_text("file.txt"), "a\ufeffb\n")

    def test_what_is_refused(self):
        self.write(b"", "empty.txt")
        self.write(b"\xef\xbb\xbf", "mark.txt")
        self.write(b"a\x00b", "nul.txt")
        self.write("text".encode("utf-32"), "utf32.txt")
        self.write(b"\xff\xfea\x00b", "odd.txt")
        for path in ("missing.txt", ".", "empty.txt", "mark.txt", "nul.txt",
                     "utf32.txt", "odd.txt"):
            with self.subTest(path=path):
                with self.assertRaises(InputError) as caught:
                    read_text(path)
                self.assertNotEqual(str(caught.exception), "")

    def test_the_place_of_a_byte_that_does_not_fit(self):
        self.write(b"x" * 1234 + b"\xff\n", "file.txt")
        with self.assertRaises(InputError) as caught:
            read_text("file.txt")
        self.assertRegex(str(caught.exception), r"\b123[45]\b")


class StrictJsonTests(unittest.TestCase):
    def test_ordinary_documents(self):
        for text, value in (
            ("{}", {}), ("[]", []), ("null", None), ("true", True),
            (" [1, 2.5, \"x\"] ", [1, 2.5, "x"]),
            ("{\"a\": {\"a\": 1}, \"b\": [{\"a\": 2}]}",
             {"a": {"a": 1}, "b": [{"a": 2}]}),
            ("\"\\u00e9\\n\"", "\u00e9\n"),
        ):
            with self.subTest(text=text):
                self.assertEqual(loads(text), value)

    def test_what_is_refused(self):
        for text in (
            "", " ", "{", "[1,]", "{'a': 1}", "[1] 2", "tru",
            "{\"a\": 1, \"a\": 1}",
            "[{\"x\": {\"a\": 1, \"b\": 2, \"a\": 3}}]",
            "{\"a\": 1, \"\\u0061\": 2}",       # the same key, escaped
            "NaN", "[Infinity]", "{\"a\": -Infinity}",
        ):
            with self.subTest(text=text):
                with self.assertRaises(InputError):
                    loads(text)

    def test_depth(self):
        for before, after in (("[", "]"), ("{\"a\": ", "}")):
            for depth, fine in ((1, True), (200, True), (256, True),
                                (260, False), (5000, False), (200000, False)):
                text = before * depth + "1" + after * depth
                with self.subTest(before=before, depth=depth):
                    if fine:
                        loads(text)
                    else:
                        with self.assertRaises(InputError):
                            loads(text)
                        with self.assertRaises(InputError):
                            loads(before * depth)

    def test_brackets_inside_a_text_have_no_depth(self):
        text = "[\"" + "[{" * 1000 + "\"]"
        self.assertEqual(loads(text), ["[{" * 1000])


if __name__ == "__main__":
    unittest.main()
