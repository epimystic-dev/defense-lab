"""Parser-level tests."""

from __future__ import annotations

import json
import unittest

from headerscheck.parse import (
    load,
    parse_cookie_attributes,
    parse_hsts_directives,
    printable_url,
    read_capture,
)


class HttpTextTests(unittest.TestCase):
    def test_minimal_response_parses(self):
        text = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html\r\n"
            "Strict-Transport-Security: max-age=31536000\r\n"
            "\r\n"
            "<html></html>\n"
        )
        responses, err = load(text)
        self.assertIsNone(err)
        self.assertEqual(len(responses), 1)
        r = responses[0]
        self.assertEqual(r.status, 200)
        self.assertEqual(r.get("content-type"), "text/html")
        self.assertTrue(r.has("Strict-Transport-Security"))

    def test_headers_only_file_parses(self):
        text = (
            "content-type: text/html\n"
            "strict-transport-security: max-age=100\n"
        )
        responses, err = load(text)
        self.assertIsNone(err)
        self.assertEqual(len(responses), 1)
        self.assertTrue(responses[0].has("Strict-Transport-Security"))

    def test_multiple_set_cookie_preserved(self):
        text = (
            "HTTP/1.1 200 OK\n"
            "Set-Cookie: a=1; Secure\n"
            "Set-Cookie: b=2; Secure; HttpOnly\n"
            "\n"
        )
        responses, _ = load(text)
        self.assertEqual(len(responses[0].get_all("set-cookie")), 2)

    def test_folded_continuation_is_joined(self):
        text = (
            "HTTP/1.1 200 OK\n"
            "X-Long: part-one,\n"
            " part-two\n"
            "\n"
        )
        responses, _ = load(text)
        self.assertEqual(responses[0].get("X-Long"), "part-one, part-two")

    def test_empty_file_errors(self):
        responses, err = load("")
        self.assertEqual(responses, [])
        self.assertIsNotNone(err)

    def test_malformed_line_is_skipped_not_crashed(self):
        text = "HTTP/1.1 200 OK\nnotaheader\nContent-Type: text/html\n\n"
        responses, err = load(text)
        self.assertIsNone(err)
        self.assertEqual(responses[0].get("Content-Type"), "text/html")

    def test_leading_request_block_is_skipped(self):
        text = (
            "GET /foo HTTP/1.1\n"
            "Host: example.test\n"
            "\n"
            "HTTP/1.1 200 OK\n"
            "Content-Type: text/plain\n"
            "\n"
        )
        responses, err = load(text)
        self.assertIsNone(err)
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0].status, 200)


ANSWER = (
    "HTTP/1.1 200 OK\n"
    "Content-Type: application/json\n"
    "\n"
    "{}\n"
)


class InterimBlockTests(unittest.TestCase):
    def answer_only(self, text, skipped):
        c = read_capture(text)
        self.assertIsNone(c.error)
        self.assertEqual(len(c.responses), 1, text)
        self.assertEqual(
            c.responses[0].get("content-type"), "application/json")
        self.assertEqual(c.interim_skipped, skipped)
        self.assertEqual(c.responses[0].entry, skipped)

    def test_1xx_blocks_are_dropped(self):
        self.answer_only("HTTP/1.1 100 Continue\n\n" + ANSWER, 1)
        self.answer_only(
            "HTTP/2 103\nlink: </a.css>; rel=preload\n\n" + ANSWER, 1)

    def test_proxy_tunnel_is_dropped(self):
        for block in (
            "HTTP/1.1 200 Connection established\n\n",
            "HTTP/1.0 200 CONNECTION ESTABLISHED\nProxy-Agent: p\n\n",
            "HTTP/1.1 200 OK\n\n",
        ):
            self.answer_only(block + ANSWER, 1)
            self.answer_only(
                block + "HTTP/1.1 100 Continue\n\n" + ANSWER, 2)

    def test_missing_blank_line_does_not_swallow_the_answer(self):
        self.answer_only("HTTP/1.1 100 Continue\n" + ANSWER, 1)

    def test_last_block_is_always_the_answer(self):
        c = read_capture("HTTP/1.1 200 OK\n\n")
        self.assertEqual((len(c.responses), c.interim_skipped), (1, 0))

    def test_ordinary_redirect_chain_is_kept(self):
        c = read_capture(
            "HTTP/1.1 301 Moved\nLocation: /a\n\n" + ANSWER)
        self.assertEqual([r.entry for r in c.responses], [0, 1])
        self.assertEqual(c.interim_skipped, 0)

    def test_only_interim_blocks_is_an_error(self):
        c = read_capture("HTTP/1.1 100 Continue\n\n")
        self.assertEqual(c.responses, [])
        self.assertIn("interim", c.error)
        self.assertFalse(c.no_response)


class PrintableUrlTests(unittest.TestCase):
    def test_secrets_are_removed(self):
        for url, shown in (
            ("https://b.example.test/login?token=s3cret#frag",
             "https://b.example.test/login"),
            ("https://user:pw@b.example.test:8443/a",
             "https://b.example.test:8443/a"),
            ("https://user:p@w@b.example.test", "https://b.example.test"),
            ("https://b.example.test/@me", "https://b.example.test/@me"),
            ("/a#t=1", "/a"),
            ("", ""),
            (None, ""),
        ):
            self.assertEqual(printable_url(url), shown)


class JsonTests(unittest.TestCase):
    def test_har_entries_parse(self):
        doc = {
            "log": {"entries": [
                {
                    "request": {"url": "https://example.test/"},
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Content-Type", "value": "text/html"},
                        ],
                    },
                },
            ]},
        }
        responses, err = load(json.dumps(doc))
        self.assertIsNone(err)
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0].scheme, "https")

    def test_single_entry_parses(self):
        doc = {
            "request": {"url": "http://example.test/"},
            "response": {
                "status": 403,
                "headers": [{"name": "X-K", "value": "v"}],
            },
        }
        responses, err = load(json.dumps(doc))
        self.assertIsNone(err)
        self.assertEqual(responses[0].scheme, "http")
        self.assertEqual(responses[0].status, 403)

    def test_headers_dict_blob(self):
        doc = {
            "url": "https://example.test/",
            "headers": {"Content-Type": "text/html"},
        }
        responses, err = load(json.dumps(doc))
        self.assertIsNone(err)
        self.assertEqual(responses[0].scheme, "https")
        self.assertEqual(responses[0].get("Content-Type"), "text/html")

    def test_json_without_a_response_errors(self):
        for text in (
            '{"foo": 1}',
            '{"log": {}}',
            '{"log": {"entries": []}}',
            '{"log": {"entries": null}}',
            '{"log": {"entries": [null, {"request": {}}]}}',
            "[]",
        ):
            c = read_capture(text)
            self.assertEqual(c.responses, [], text)
            self.assertIsNotNone(c.error, text)
            self.assertTrue(c.no_response, text)

    def test_entry_is_the_position_in_the_file(self):
        def entry(status):
            return {"response": {"status": status, "headers": []}}
        doc = {"log": {"entries": [entry(101), None, entry(200)]}}
        c = read_capture(json.dumps(doc))
        self.assertEqual([r.entry for r in c.responses], [2])
        self.assertEqual(c.interim_skipped, 1)
        blobs = [{"foo": 1}, {"headers": {}}, {"headers": {}}]
        c = read_capture(json.dumps(blobs))
        self.assertEqual([r.entry for r in c.responses], [1, 2])

    def test_bad_json_errors(self):
        responses, err = load("{not-json")
        self.assertEqual(responses, [])
        self.assertIsNotNone(err)


class NestingTests(unittest.TestCase):
    """The limit is fixed, whatever depth this Python can read."""

    @staticmethod
    def _har(levels):
        # The outer brace is the first level.
        return ('{"response": {"headers": []}, "x": '
                + "[" * (levels - 1) + "]" * (levels - 1) + "}")

    def test_256_levels_are_read(self):
        self.assertIsNone(read_capture(self._har(256)).error)

    def test_257_levels_are_refused(self):
        c = read_capture(self._har(257))
        self.assertEqual(c.responses, [])
        self.assertIn("nesting deeper than 256 levels", c.error)
        self.assertFalse(c.no_response)

    def test_brackets_in_a_string_do_not_count(self):
        self.assertIsNone(read_capture(
            '{"headers": {}, "x": "' + "[" * 5000 + '"}').error)


class HstsParseTests(unittest.TestCase):
    def test_basic(self):
        d = parse_hsts_directives(
            "max-age=31536000; includeSubDomains; preload"
        )
        self.assertEqual(d["max-age"], "31536000")
        self.assertTrue(d.get("includesubdomains"))
        self.assertTrue(d.get("preload"))

    def test_quotes_stripped(self):
        d = parse_hsts_directives('max-age="100"')
        self.assertEqual(d["max-age"], "100")


class CookieParseTests(unittest.TestCase):
    def test_name_value_recorded(self):
        d = parse_cookie_attributes("sid=abc; Path=/; Secure; HttpOnly")
        self.assertEqual(d["__name"], "sid")
        self.assertEqual(d["__value"], "abc")
        self.assertIn("secure", d)
        self.assertIn("httponly", d)
        self.assertEqual(d["path"], "/")

    def test_samesite_value(self):
        d = parse_cookie_attributes("sid=abc; SameSite=Lax")
        self.assertEqual(d["samesite"], "Lax")


if __name__ == "__main__":
    unittest.main()
