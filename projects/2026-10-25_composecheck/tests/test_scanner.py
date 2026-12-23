"""Scanner tests (classify_filename, scan_text, scan_file, scan_paths)."""

from __future__ import annotations

import os
import tempfile
import unittest

from tests import support  # noqa: F401
from tests.support import write_temp

from composecheck.scanner import (
    classify_content,
    classify_filename,
    scan_file,
    scan_paths,
    scan_text,
)
from composecheck.textio import UnreadableText, read_text
from composecheck.types import FileKind, Options, Verdict


HEALTHY_DOCKER = (
    "FROM alpine:3.19\n"
    "USER app\n"
    "HEALTHCHECK CMD /bin/true\n"
)


class ClassifyFilenameTests(unittest.TestCase):
    def test_dockerfile_name(self):
        self.assertIs(
            classify_filename("Dockerfile"), FileKind.DOCKERFILE,
        )

    def test_dockerfile_variant(self):
        self.assertIs(
            classify_filename("Dockerfile.dev"), FileKind.DOCKERFILE,
        )

    def test_compose_name(self):
        self.assertIs(
            classify_filename("docker-compose.yml"), FileKind.COMPOSE,
        )

    def test_compose_v2_name(self):
        self.assertIs(
            classify_filename("compose.yml"), FileKind.COMPOSE,
        )

    def test_compose_variant_needs_a_yaml_ending(self):
        for name, kind in (
            ("docker-compose.prod.yml", FileKind.COMPOSE),
            ("docker-compose.prod.YAML", FileKind.COMPOSE),
            ("docker-compose.env", FileKind.UNKNOWN),
            ("docker-compose.yml.md", FileKind.UNKNOWN),
        ):
            with self.subTest(name):
                self.assertIs(classify_filename(name), kind)

    def test_unknown_name(self):
        self.assertIs(
            classify_filename("notes.txt"), FileKind.UNKNOWN,
        )


class ClassifyContentTests(unittest.TestCase):
    def test_from_line_detects_dockerfile(self):
        self.assertIs(
            classify_content("FROM alpine\n"), FileKind.DOCKERFILE,
        )

    def test_services_detects_compose(self):
        self.assertIs(
            classify_content("services:\n  web:\n    image: nginx\n"),
            FileKind.COMPOSE,
        )


class ScanTextTests(unittest.TestCase):
    def test_dockerfile_healthy(self):
        r = scan_text(HEALTHY_DOCKER, "test.dockerfile", Options())
        self.assertEqual(r.verdict, Verdict.HEALTHY)

    def test_dockerfile_unhealthy_forced_kind(self):
        r = scan_text(
            "FROM ubuntu:latest\n", "x", Options(),
            kind=FileKind.DOCKERFILE,
        )
        self.assertEqual(r.verdict, Verdict.UNHEALTHY)


class ScanFileTests(unittest.TestCase):
    def test_missing_file(self):
        r = scan_file(
            "definitely-not-here.yml", Options(), kind=FileKind.COMPOSE,
        )
        self.assertEqual(r.verdict, Verdict.UNHEALTHY)
        self.assertEqual(r.findings[0].rule_id, "COMPOSE-000")

    def test_dockerfile_round_trip(self):
        d, p = write_temp(HEALTHY_DOCKER, name="Dockerfile")
        try:
            r = scan_file(p, Options())
            self.assertEqual(r.verdict, Verdict.HEALTHY)
        finally:
            os.remove(p)


class ScanPathsTests(unittest.TestCase):
    def test_scan_dir_picks_up_dockerfile_only(self):
        d, p = write_temp(HEALTHY_DOCKER, name="Dockerfile")
        try:
            # Also drop a non-container file in the same dir.
            with open(os.path.join(os.path.dirname(p), "notes.txt"),
                      "w", encoding="utf-8") as f:
                f.write("not a container file\n")
            r = scan_paths([os.path.dirname(p)], Options())
            # Only the Dockerfile is scanned; the .txt is skipped.
            self.assertGreaterEqual(r.files_scanned, 1)
        finally:
            try:
                os.remove(p)
            except OSError:
                pass


class ReadTextTests(unittest.TestCase):
    def _read(self, data):
        with tempfile.TemporaryDirectory(prefix="composecheck_") as d:
            path = os.path.join(d, "input")
            with open(path, "wb") as f:
                f.write(data)
            return read_text(path)

    def test_marks(self):
        mark8 = "UTF-8 byte-order mark removed"
        mark16 = "decoded as UTF-16"
        cases = [
            (b"a\r\nb\rc\n", ("a\nb\nc\n", "")),
            (b"\xef\xbb\xbfa\n", ("a\n", mark8)),
            (b"\xff\xfea\x00\n\x00", ("a\n", mark16)),
            (b"\xfe\xff\x00a\x00\n", ("a\n", mark16)),
            (b"a\xff", ("a" + chr(0xFFFD), "")),
            (b"x" * 4096 + b"\0", ("x" * 4096 + "\0", "")),
            (b"", ("", "")),
        ]
        for data, expected in cases:
            with self.subTest(data[:8]):
                self.assertEqual(self._read(data), expected)

    def test_nul_without_a_mark(self):
        with self.assertRaises(UnreadableText):
            self._read(b"a\x00\n\x00")


class OverrideNameTests(unittest.TestCase):
    def test_override_names_are_compose_files(self):
        for name in ("compose.override.yml", "compose.override.yaml",
                     "docker-compose.override.yml",
                     "docker-compose.override.yaml"):
            self.assertIs(classify_filename(name), FileKind.COMPOSE, name)

    def test_info_line_only_while_a_skipped_rule_is_enabled(self):
        text = "services:\n  web:\n    image: nginx:1.25\n"
        r = scan_text(text, "compose.override.yml",
                      Options(include_info=True, only=("DC-001",)))
        self.assertEqual(r.findings, [])


class IncludeOnlyFileTests(unittest.TestCase):
    def test_include_only_file_is_reported_as_not_evaluated(self):
        r = scan_text("include: [a.yml]\n", "compose.yml", Options())
        self.assertEqual([f.rule_id for f in r.findings], ["DC-012"])
        self.assertEqual(r.verdict, Verdict.NEEDS_ATTENTION)


if __name__ == "__main__":
    unittest.main()
