"""Dockerfile parser tests."""

from __future__ import annotations

import unittest

from tests import support  # noqa: F401

from composecheck.parse_dockerfile import (
    FromLine,
    Instruction,
    by_keyword,
    parse_dockerfile,
    parse_from,
    stages,
)


class ParseBasicsTests(unittest.TestCase):
    def test_blank_and_comments_ignored(self):
        text = (
            "# a comment\n"
            "\n"
            "FROM alpine\n"
        )
        inst = parse_dockerfile(text)
        self.assertEqual(len(inst), 1)
        self.assertEqual(inst[0].keyword, "FROM")
        self.assertEqual(inst[0].args, "alpine")

    def test_case_folded_keyword(self):
        inst = parse_dockerfile("from alpine\nUser root\n")
        self.assertEqual([i.keyword for i in inst], ["FROM", "USER"])

    def test_line_continuation(self):
        text = (
            "RUN apt-get update \\\n"
            "    && apt-get install -y curl \\\n"
            "    && rm -rf /var/lib/apt/lists/*\n"
        )
        inst = parse_dockerfile(text)
        self.assertEqual(len(inst), 1)
        self.assertIn("apt-get install", inst[0].args)
        self.assertIn("/var/lib/apt/lists", inst[0].args)

    def test_line_number_is_first_physical_line(self):
        text = (
            "# header\n"
            "FROM alpine\n"
            "RUN echo hi\n"
        )
        inst = parse_dockerfile(text)
        self.assertEqual(inst[0].line, 2)
        self.assertEqual(inst[1].line, 3)

    def test_by_keyword(self):
        text = (
            "FROM alpine\n"
            "RUN echo one\n"
            "RUN echo two\n"
            "USER app\n"
        )
        inst = parse_dockerfile(text)
        self.assertEqual(len(by_keyword(inst, "RUN")), 2)
        self.assertEqual(len(by_keyword(inst, "run")), 2)


class ContinuationTests(unittest.TestCase):
    def test_comment_and_blank_line_are_skipped(self):
        inst = parse_dockerfile(
            "RUN a && \\\n  # note \\\n\n  b\nUSER app\n")
        self.assertEqual([(i.keyword, i.args, i.line) for i in inst],
                         [("RUN", "a &&    b", 1), ("USER", "app", 5)])

    def test_continuation_into_comments_only(self):
        inst = parse_dockerfile("RUN a \\\n# note\n\n")
        self.assertEqual([i.args for i in inst], ["a"])

    def test_escape_directive(self):
        inst = parse_dockerfile(
            "# syntax=docker/dockerfile:1\n# escape=`\n"
            "FROM windows:1\nRUN dir C:\\\nRUN a `\n b\n")
        self.assertEqual([i.args for i in inst],
                         ["windows:1", "dir C:\\", "a   b"])

    def test_escape_directive_counts_only_at_the_top(self):
        inst = parse_dockerfile("# a comment\n# escape=`\nRUN a \\\n b\n")
        self.assertEqual([i.args for i in inst], ["a   b"])


class HeredocTests(unittest.TestCase):
    def test_body_belongs_to_the_instruction(self):
        inst = parse_dockerfile(
            "RUN <<EOF\nFROM x\n  EOF\nEOF\nUSER app\n")
        self.assertEqual([i.keyword for i in inst], ["RUN", "USER"])
        self.assertEqual(inst[0].heredocs, ["FROM x\n  EOF"])
        self.assertEqual(inst[1].line, 5)

    def test_two_in_one_instruction(self):
        inst = parse_dockerfile(
            "COPY <<a.txt <<-\"B C\" /x/\none\na.txt\n\ttwo\n\tB C\nUSER app\n")
        self.assertEqual([i.keyword for i in inst], ["COPY", "USER"])
        self.assertEqual(inst[0].heredocs, ["one", "two"])

    def test_not_a_here_document(self):
        for args in ("cat <<<EOF", "echo '<<EOF'", "echo \"<<EOF\"",
                     "echo $((1<<EOF))", "echo \\<<EOF"):
            with self.subTest(args):
                inst = parse_dockerfile("RUN " + args + "\nUSER app\nEOF\n")
                self.assertEqual(inst[1].keyword, "USER")

    def test_missing_end_consumes_nothing(self):
        inst = parse_dockerfile("RUN cat <<EOF\nUSER app\n")
        self.assertEqual([i.keyword for i in inst], ["RUN", "USER"])


class StageTests(unittest.TestCase):
    def test_parse_from(self):
        self.assertEqual(
            parse_from("--platform=linux/amd64 node:20 as Build"),
            FromLine("linux/amd64", "node:20", "Build"))
        self.assertEqual(parse_from("node"), FromLine("", "node", ""))
        self.assertEqual(parse_from(""), FromLine("", "", ""))

    def test_stages(self):
        got = stages(parse_dockerfile(
            "ARG V=1\nFROM a AS x\nRUN b\nUSER c\nFROM x\n"))
        self.assertEqual(
            [(s.line, s.base.image, [i.keyword for i in s.instructions])
             for s in got],
            [(2, "a", ["RUN", "USER"]), (5, "x", [])])


if __name__ == "__main__":
    unittest.main()
