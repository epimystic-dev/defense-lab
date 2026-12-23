"""Scanner-level tests."""

from __future__ import annotations

import json
import os
import unittest

from headerscheck.scanner import scan_file, scan_paths, scan_text
from headerscheck.types import Options, Verdict

from tests.support import write_temp, rule_ids


HEALTHY = """HTTP/2 200
content-type: text/html; charset=utf-8
strict-transport-security: max-age=31536000; includeSubDomains
content-security-policy: default-src 'self'; frame-ancestors 'none'; script-src 'self'
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
"""

WEAK = """HTTP/1.1 200 OK
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.3
Content-Type: text/html
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
Set-Cookie: sid=abc

"""


class ScanTextTests(unittest.TestCase):
    def test_healthy_is_healthy(self):
        r = scan_text(HEALTHY, "healthy", Options(assume_https=True))
        self.assertEqual(r.verdict, Verdict.HEALTHY, r.to_dict())
        self.assertEqual(r.findings, [])
        self.assertEqual(r.responses_scanned, 1)

    def test_weak_is_unhealthy(self):
        r = scan_text(WEAK, "weak", Options(assume_https=True))
        self.assertEqual(r.verdict, Verdict.UNHEALTHY)
        self.assertIn("HDR-001", rule_ids(r.findings))


class ScanFileTests(unittest.TestCase):
    def test_round_trip(self):
        _d, p = write_temp(HEALTHY)
        try:
            r = scan_file(p, Options(assume_https=True))
            self.assertEqual(r.verdict, Verdict.HEALTHY)
        finally:
            os.remove(p)

    def test_missing_file_is_hdr_000(self):
        r = scan_file(
            os.path.join(os.path.dirname(__file__), "no-such"),
            Options())
        self.assertEqual(r.verdict, Verdict.UNHEALTHY)
        self.assertIn("HDR-000", rule_ids(r.findings))

    def test_unparseable_file_is_hdr_000(self):
        _d, p = write_temp("", name="empty.http")
        try:
            r = scan_file(p, Options(assume_https=True))
            self.assertIn("HDR-000", rule_ids(r.findings))
        finally:
            os.remove(p)


    def _bytes_file(self, data, name):
        d, p = write_temp("", name=name)
        with open(p, "wb") as f:
            f.write(data)
        self.addCleanup(os.remove, p)
        return p

    def test_byte_order_marks_and_utf_16(self):
        for data in (
            b"\xef\xbb\xbf" + HEALTHY.encode("utf-8"),
            b"\xff\xfe" + HEALTHY.encode("utf-16-le"),
            b"\xfe\xff" + HEALTHY.encode("utf-16-be"),
        ):
            p = self._bytes_file(data, "marked.http")
            r = scan_file(p, Options(assume_https=True))
            self.assertEqual(r.verdict, Verdict.HEALTHY, r.to_dict())
            self.assertEqual(r.responses_scanned, 1)

    def test_nul_bytes_are_hdr_000(self):
        p = self._bytes_file(HEALTHY.encode("utf-16-le"), "nomark.txt")
        for r in (scan_file(p, Options()),
                  scan_paths([os.path.dirname(p)], Options())):
            self.assertEqual(rule_ids(r.findings), ("HDR-000",))
            self.assertEqual(r.verdict, Verdict.UNHEALTHY)

    def test_binary_body_is_ignored(self):
        head = HEALTHY.replace("\n", "\r\n").encode("ascii") + b"\r\n"
        png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
        for before in (b"", b"HTTP/1.1 100 Continue\r\n\r\n",
                       b"GET / HTTP/1.1\r\nHost: a.example.test\r\n\r\n"):
            for body in (png, b"\0asm\1\0\0\0", b"\x1f\x8b\x08\0\0"):
                p = self._bytes_file(before + head + body, "image.http")
                r = scan_file(p, Options(assume_https=True))
                self.assertEqual(r.verdict, Verdict.HEALTHY, r.to_dict())
                self.assertEqual(r.responses_scanned, 1)
        weak = head.replace(b"nosniff", b"x")
        p = self._bytes_file(weak + png, "weak.http")
        r = scan_file(p, Options(assume_https=True))
        self.assertEqual(rule_ids(r.findings), ("HDR-008",))

    def test_nul_bytes_before_the_body_are_hdr_000(self):
        for data in (
            b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX-A: \0\r\n\r\nbody",
            HEALTHY.encode("utf-16-be"),
        ):
            p = self._bytes_file(data, "binary.http")
            r = scan_file(p, Options())
            self.assertEqual(rule_ids(r.findings), ("HDR-000",), data[:20])
            self.assertIn("NUL bytes", r.findings[0].message)

    def test_json_without_a_response_is_hdr_000(self):
        for text in ('{"foo": 1}', '{"log": {"entries": []}}',
                     '{"log": {"entries": null}}'):
            p = self._bytes_file(text.encode("ascii"), "other.json")
            r = scan_paths([p], Options())
            self.assertEqual(rule_ids(r.findings), ("HDR-000",), text)
            self.assertEqual(r.verdict, Verdict.UNHEALTHY)


class DirectoryTests(unittest.TestCase):
    def _dir(self, **files):
        d, first = write_temp("", name="unused")
        os.remove(first)
        for name, content in files.items():
            p = os.path.join(d, name.replace("_", "."))
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write(content)
            self.addCleanup(os.remove, p)
        return d

    def test_other_files_are_skipped_and_counted(self):
        d = self._dir(
            package_json='{"name": "x"}', notes_txt="just a note",
            site_http=HEALTHY,
        )
        r = scan_paths([d], Options(assume_https=True))
        self.assertEqual(r.verdict, Verdict.HEALTHY, r.to_dict())
        self.assertEqual((r.files_scanned, r.files_skipped), (1, 2))
        self.assertEqual(r.to_dict()["files_skipped"], 2)

    def test_directory_without_a_response_is_hdr_000(self):
        for files in ({}, {"package_json": '{"name": "x"}'}):
            d = self._dir(**files)
            r = scan_paths([d], Options())
            self.assertEqual(rule_ids(r.findings), ("HDR-000",))
            self.assertEqual(r.findings[0].path, d)
            self.assertEqual(r.verdict, Verdict.UNHEALTHY)

    def test_broken_json_and_captures_are_not_skipped(self):
        d = self._dir(a_json="{broken", b_har="{}", site_http=HEALTHY)
        r = scan_paths([d], Options(assume_https=True))
        self.assertEqual(rule_ids(r.findings), ("HDR-000", "HDR-000"))
        self.assertEqual(r.files_skipped, 0)


class SessionExportTests(unittest.TestCase):
    def test_order_is_path_entry_rule(self):
        entries = [
            {"request": {"url": "https://a.example.test/?t=1"},
             "response": {"status": 200, "headers": []}}
            for _ in range(11)
        ]
        r = scan_text(
            json.dumps({"log": {"entries": entries}}), "s.har", Options())
        self.assertEqual(r.multi_response_paths, {"s.har"})
        d, p = write_temp(json.dumps({"log": {"entries": entries}}))
        self.addCleanup(os.remove, p)
        keys = [(f.entry, f.rule_id)
                for f in scan_paths([p], Options()).findings]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual({k[0] for k in keys}, set(range(11)))


class InterimTests(unittest.TestCase):
    ANSWER = (
        "HTTP/1.1 200 OK\n"
        "Content-Type: application/json\n"
        "Strict-Transport-Security: max-age=31536000\n"
        "X-Content-Type-Options: nosniff\n"
        "\n"
        "{}\n"
    )

    def test_only_the_answer_is_judged(self):
        for block in ("HTTP/1.1 100 Continue\n\n",
                      "HTTP/1.1 103 Early Hints\nLink: </a>\n\n",
                      "HTTP/1.1 200 Connection established\n\n"):
            r = scan_text(block + self.ANSWER, "r", Options())
            self.assertEqual(r.findings, [], block)
            self.assertEqual(r.responses_scanned, 1)
            self.assertEqual(r.to_dict()["interim_skipped"], 1)
            weak = self.ANSWER.replace("nosniff", "x")
            r = scan_text(block + weak, "r", Options())
            self.assertEqual(rule_ids(r.findings), ("HDR-008",))


class ScanPathsTests(unittest.TestCase):
    def test_two_files_merge(self):
        d1, p1 = write_temp(HEALTHY, name="healthy_response.http")
        d2, p2 = write_temp(WEAK, name="weak_response.http")
        try:
            r = scan_paths([p1, p2], Options(assume_https=True))
            self.assertEqual(r.files_scanned, 2)
            self.assertEqual(r.verdict, Verdict.UNHEALTHY)
        finally:
            for p in (p1, p2):
                if os.path.exists(p):
                    os.remove(p)


if __name__ == "__main__":
    unittest.main()
