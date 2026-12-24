"""Report-layer tests."""

from __future__ import annotations

import io
import json
import unittest

from sshdcheck.report import write_json, write_text
from sshdcheck.types import (
    Finding, MatchBlock, NotFollowed, ScanResult, Severity, Verdict,
)


def _result(*findings: Finding) -> ScanResult:
    r = ScanResult(
        findings=list(findings),
        files_scanned=1,
        directives_scanned=10,
        verdict=(
            Verdict.UNHEALTHY if any(
                f.severity is Severity.HIGH for f in findings
            ) else Verdict.HEALTHY
        ),
    )
    return r


class WriteTextTests(unittest.TestCase):
    def test_clean_summary(self):
        buf = io.StringIO()
        write_text(_result(), buf)
        self.assertIn("findings=0", buf.getvalue())
        self.assertIn("healthy", buf.getvalue())

    def test_finding_includes_citation_and_hint(self):
        f = Finding(
            rule_id="SSH-001", severity=Severity.HIGH,
            message="PermitRootLogin is yes",
            directive="PermitRootLogin", line=7, path="fx",
            hint="set PermitRootLogin no",
            citation="CIS 5.2.7",
        )
        buf = io.StringIO()
        write_text(_result(f), buf)
        text = buf.getvalue()
        self.assertIn("SSH-001", text)
        self.assertIn("fx:7", text)
        self.assertIn("hint:", text)
        self.assertIn("cite:", text)
        self.assertIn("CIS 5.2.7", text)

    def test_non_ascii_message_is_escaped_as_u_plus_hex(self):
        # Simulate a bidi character embedded in a hint / message.
        bidi = chr(0x202E)
        f = Finding(
            rule_id="SSH-004", severity=Severity.HIGH,
            message="unexpected char " + bidi + " in file",
            directive="Protocol", line=1, path="fx",
            hint="",
            citation="",
        )
        buf = io.StringIO()
        write_text(_result(f), buf)
        text = buf.getvalue()
        self.assertNotIn(bidi, text)
        self.assertIn("<U+202E>", text)

    def test_text_report_never_crashes_on_cp1252_console(self):
        """The report must encode cleanly even on a Windows cp1252 console."""
        bidi = chr(0x202E)
        f = Finding(
            rule_id="SSH-004", severity=Severity.HIGH,
            message="unexpected char " + bidi,
            directive="Protocol", line=1, path="fx",
            hint="", citation="",
        )
        buf = io.StringIO()
        write_text(_result(f), buf)
        # Encode under cp1252 (lossless given the <U+...> escape).
        buf.getvalue().encode("cp1252")


class NotesTests(unittest.TestCase):
    """The lines about what was not judged."""

    def _full(self):
        odd = "a" + chr(0x202E) + "\t" + chr(0x7F) + "b"
        r = _result()
        r.unmatched_folders = [odd]
        r.includes_not_followed = [NotFollowed(odd, 3, odd, odd)]
        r.match_blocks_not_judged = [MatchBlock(odd, 4, odd)]
        r.files_not_loaded = [odd]
        r.main_file_not_read = [odd]
        r.settings_left_open = ["UsePAM"]
        r.effective_output = [odd]
        return r

    def test_no_character_is_shown_as_it_is(self):
        buf = io.StringIO()
        write_text(self._full(), buf)
        lines = buf.getvalue().split("\n")
        self.assertEqual(len(lines), 8)
        self.assertEqual(lines.pop(), "")
        for line in lines:
            self.assertTrue(line.isascii() and line.isprintable(), line)
        for line in lines[:-1]:
            self.assertIn("a<U+202E><U+0009><U+007F>b", line)
        self.assertTrue(lines[-1].endswith(
            " includes-not-followed=1 match-blocks-not-judged=1"))

    def test_the_keys_of_the_json_report(self):
        buf = io.StringIO()
        write_json(self._full(), buf)
        report = json.loads(buf.getvalue())
        self.assertEqual(sorted(report), sorted((
            "verdict", "files_scanned", "directives_scanned", "findings",
            "error", "files", "includes_not_followed",
            "match_blocks_not_judged", "files_not_loaded",
            "main_file_not_read", "settings_left_open", "unmatched_folders",
            "effective_output")))
        self.assertEqual(
            sorted(report["includes_not_followed"][0]),
            ["line", "path", "pattern", "reason"])
        self.assertEqual(
            sorted(report["match_blocks_not_judged"][0]),
            ["criteria", "line", "path"])


class WriteJsonTests(unittest.TestCase):
    def test_json_shape(self):
        f = Finding(
            rule_id="SSH-001", severity=Severity.HIGH, message="m",
            directive="PermitRootLogin", line=1, path="p",
        )
        buf = io.StringIO()
        write_json(_result(f), buf)
        d = json.loads(buf.getvalue())
        self.assertEqual(d["verdict"], "unhealthy")
        self.assertEqual(d["findings"][0]["rule_id"], "SSH-001")

    def test_json_default_ensure_ascii_is_safe(self):
        f = Finding(
            rule_id="SSH-004", severity=Severity.HIGH,
            message="x " + chr(0x202E),
            directive="Protocol", line=1, path="p",
        )
        buf = io.StringIO()
        write_json(_result(f), buf)
        # json.dump with default ensure_ascii=True escapes the raw
        # codepoint as the backslash-u-escape form in the output.
        self.assertNotIn(chr(0x202E), buf.getvalue())
        self.assertIn("\\u202e", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
