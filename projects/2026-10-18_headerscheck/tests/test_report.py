"""Report-layer tests."""

from __future__ import annotations

import io
import json
import unittest

from headerscheck.report import write_json, write_text
from headerscheck.scanner import scan_text
from headerscheck.types import (
    Finding, Options, ScanResult, Severity, Verdict,
)


def _result(*findings: Finding) -> ScanResult:
    return ScanResult(
        findings=list(findings),
        files_scanned=1,
        responses_scanned=1,
        verdict=(
            Verdict.UNHEALTHY
            if any(f.severity is Severity.HIGH for f in findings)
            else Verdict.HEALTHY
        ),
    )


class WriteTextTests(unittest.TestCase):
    def test_clean_summary(self):
        buf = io.StringIO()
        write_text(_result(), buf)
        self.assertIn("findings=0", buf.getvalue())

    def test_finding_includes_citation(self):
        f = Finding(
            rule_id="HDR-001", severity=Severity.HIGH,
            message="HSTS missing", header="Strict-Transport-Security",
            path="fx", hint="add it", citation="RFC 6797",
        )
        buf = io.StringIO()
        write_text(_result(f), buf)
        text = buf.getvalue()
        self.assertIn("HDR-001", text)
        self.assertIn("hint:", text)
        self.assertIn("RFC 6797", text)

    def test_non_ascii_is_escaped(self):
        bidi = chr(0x202E)
        f = Finding(
            rule_id="HDR-X", severity=Severity.HIGH,
            message="x " + bidi + " y",
            header="X", path="fx",
        )
        buf = io.StringIO()
        write_text(_result(f), buf)
        text = buf.getvalue()
        self.assertNotIn(bidi, text)
        self.assertIn("<U+202E>", text)

    def test_cp1252_encoding_survives(self):
        bidi = chr(0x202E)
        f = Finding(
            rule_id="HDR-X", severity=Severity.HIGH,
            message="x " + bidi,
            header="X", path="fx",
        )
        buf = io.StringIO()
        write_text(_result(f), buf)
        buf.getvalue().encode("cp1252")


class EntryTests(unittest.TestCase):
    """A finding for a session export names the request."""

    OK = [
        {"name": "Content-Type", "value": "application/json"},
        {"name": "X-Content-Type-Options", "value": "nosniff"},
        {"name": "Strict-Transport-Security", "value": "max-age=31536000"},
    ]

    def _export(self, first_headers):
        return json.dumps({"log": {"entries": [
            {"request": {"url": "https://a.example.test/"},
             "response": {"status": 200, "headers": first_headers}},
            {"request": {
                "url": "https://u:pw@b.example.test/login?token=s3cret#x"},
             "response": {"status": 200, "headers": self.OK[:2]}},
        ]}})

    def test_text_and_json_name_the_entry(self):
        r = scan_text(self._export(self.OK), "file.har", Options())
        buf = io.StringIO()
        write_text(r, buf)
        self.assertIn(
            "HIGH HDR-001 file.har#entry=1 https://b.example.test/login [",
            buf.getvalue())
        out = io.StringIO()
        write_json(r, out)
        for text in (buf.getvalue(), out.getvalue()):
            self.assertNotIn("s3cret", text)
            self.assertNotIn("pw@", text)
        (f,) = json.loads(out.getvalue())["findings"]
        self.assertEqual(f["path"], "file.har")
        self.assertEqual(f["entry"], 1)
        self.assertEqual(f["url"], "https://b.example.test/login")

    def test_single_response_keeps_the_plain_path(self):
        r = scan_text("HTTP/1.1 200 OK\n\n", "one.http", Options())
        buf = io.StringIO()
        write_text(r, buf)
        self.assertIn(" one.http [", buf.getvalue())
        self.assertNotIn("#entry", buf.getvalue())

    def test_summary_counts_what_was_skipped(self):
        r = _result()
        buf = io.StringIO()
        write_text(r, buf)
        self.assertTrue(buf.getvalue().endswith(" findings=0\n"))
        r.files_skipped, r.interim_skipped = 2, 1
        buf = io.StringIO()
        write_text(r, buf)
        self.assertTrue(buf.getvalue().endswith(
            " findings=0 files-skipped=2 interim-skipped=1\n"))


class WriteJsonTests(unittest.TestCase):
    def test_json_shape(self):
        f = Finding(
            rule_id="HDR-001", severity=Severity.HIGH,
            message="m", header="h", path="p",
        )
        buf = io.StringIO()
        write_json(_result(f), buf)
        d = json.loads(buf.getvalue())
        self.assertEqual(d["verdict"], "unhealthy")
        self.assertEqual(d["findings"][0]["rule_id"], "HDR-001")


if __name__ == "__main__":
    unittest.main()
