"""Compose parser tests."""

from __future__ import annotations

import shutil
import unittest

from tests import support  # noqa: F401

from composecheck.parse_compose import Scalar, parse_compose
from composecheck.scanner import scan_file
from composecheck.textio import UnreadableText
from composecheck.types import Options


COMPOSE_BASIC = """\
version: "3.8"

services:
  web:
    image: nginx:1.25
    privileged: true
    ports:
      - "8080:80"
    environment:
      - LOG_LEVEL=info
      - PORT=8080
"""


class ParseBasicsTests(unittest.TestCase):
    def test_version_captured(self):
        tree = parse_compose(COMPOSE_BASIC)
        version = tree.root.get("version")
        self.assertIsInstance(version, Scalar)
        self.assertEqual(version.value, "3.8")

    def test_services_block(self):
        tree = parse_compose(COMPOSE_BASIC)
        self.assertEqual(len(tree.services), 1)
        self.assertEqual(tree.services[0].name, "web")

    def test_scalar_value_captured(self):
        tree = parse_compose(COMPOSE_BASIC)
        svc = tree.services[0]
        img = svc.scalar("image")
        self.assertIsNotNone(img)
        self.assertEqual(img.value, "nginx:1.25")

    def test_privileged_captured_as_scalar(self):
        tree = parse_compose(COMPOSE_BASIC)
        svc = tree.services[0]
        s = svc.scalar("privileged")
        self.assertIsNotNone(s)
        self.assertEqual(s.value, "true")

    def test_list_captured(self):
        tree = parse_compose(COMPOSE_BASIC)
        svc = tree.services[0]
        ports = svc.body.get("ports")
        self.assertIsInstance(ports, list)
        self.assertEqual(len(ports), 1)

    def test_environment_env_pairs(self):
        tree = parse_compose(COMPOSE_BASIC)
        svc = tree.services[0]
        env = svc.body.get("environment")
        self.assertIsInstance(env, list)
        self.assertEqual(len(env), 2)


class CommentHandlingTests(unittest.TestCase):
    def test_inline_comment_stripped(self):
        text = (
            "services:\n"
            "  web:\n"
            "    image: nginx # pin me later\n"
        )
        tree = parse_compose(text)
        img = tree.services[0].scalar("image")
        self.assertEqual(img.value, "nginx")

    def test_hash_inside_quotes_preserved(self):
        text = (
            "services:\n"
            "  web:\n"
            "    image: \"nginx # ok\"\n"
        )
        tree = parse_compose(text)
        img = tree.services[0].scalar("image")
        # The dequote strips the surrounding quotes but preserves the #.
        self.assertIn("#", img.value)

    def test_hash_that_starts_no_comment(self):
        svc = _service(
            "    test: [\"CMD-SHELL\", \"grep -v \\\"^#\\\" /etc/app.conf\"]\n"
            "    command: [serve, --color, a#b]   # note\n"
            "    environment:\n"
            "      - DB_PASSWORD=ab#cd\t# note\n"
            "      - PATTERN='a # b'\n"
            "    # note\n"
            "    label: \"a \\\\\" # note\n")
        self.assertEqual(_plain(svc.body), {
            "test": ["CMD-SHELL", "grep -v \"^#\" /etc/app.conf"],
            "command": ["serve", "--color", "a#b"],
            "environment": ["DB_PASSWORD=ab#cd", "PATTERN='a # b'"],
            "label": "a \\\\",
        })


class EmptyFileTests(unittest.TestCase):
    def test_blank(self):
        tree = parse_compose("")
        self.assertEqual(tree.services, [])


def _plain(node):
    """Strip the line numbers from a node."""
    if isinstance(node, Scalar):
        return node.value
    if isinstance(node, dict):
        return {k: _plain(v) for k, v in node.items()}
    return [_plain(v) for v in node]


def _service(body):
    return parse_compose("services:\n  web:\n" + body).services[0]


class ListIndentationTests(unittest.TestCase):
    def test_list_at_the_column_of_its_key(self):
        svc = _service(
            "    cap_add:\n    - SYS_ADMIN\n    - NET_ADMIN\n"
            "    image: nginx:1.25\n")
        self.assertEqual(_plain(svc.body), {
            "cap_add": ["SYS_ADMIN", "NET_ADMIN"], "image": "nginx:1.25"})

    def test_mapping_item_whose_first_key_holds_a_block(self):
        svc = _service(
            "    volumes:\n    - bind:\n        propagation: rprivate\n"
            "      type: bind\n      source: /srv\n    - ./a:/a\n")
        self.assertEqual(_plain(svc.body["volumes"]), [
            {"bind": {"propagation": "rprivate"}, "type": "bind",
             "source": "/srv"},
            "./a:/a"])


class KeyTests(unittest.TestCase):
    def test_quoted_keys(self):
        tree = parse_compose(
            "\"services\":\n  'web':\n    \"privileged\": true\n")
        self.assertEqual(tree.services[0].name, "web")
        self.assertEqual(tree.services[0].scalar("privileged").value, "true")

    def test_colon_needs_white_space(self):
        svc = _service(
            "    environment:\n      a:b: c\n"
            "    ports:\n      - 8080:80\n")
        self.assertEqual(_plain(svc.body), {
            "environment": {"a:b": "c"}, "ports": ["8080:80"]})


class FlowTests(unittest.TestCase):
    def _value(self, text):
        return _service("    x: " + text + "\n    image: nginx\n").body

    def test_values(self):
        cases = {
            "[a, b]": ["a", "b"],
            "[]": [],
            "{}": {},
            "[a, b, ]": ["a", "b"],
            "[\"a, b\", 'it''s', c:d]": ["a, b", "it's", "c:d"],
            "[\"a \\\" ] b\"]": ["a \" ] b"],
            "{limits: {cpus: 0.5, memory: 128M}}":
                {"limits": {"cpus": "0.5", "memory": "128M"}},
            "{\"a\":[1, {b: c}], d: }": {"a": ["1", {"b": "c"}], "d": {}},
        }
        for text, expected in cases.items():
            with self.subTest(text):
                body = self._value(text)
                self.assertEqual(_plain(body["x"]), expected)
                self.assertEqual(_plain(body["image"]), "nginx")

    def test_list_over_three_lines_keeps_the_opening_line(self):
        svc = _service(
            "    cap_add: [\n      SYS_ADMIN,   # comment\n"
            "      NET_ADMIN ]\n    pid: host\n")
        self.assertEqual(_plain(svc.body["cap_add"]),
                         ["SYS_ADMIN", "NET_ADMIN"])
        self.assertEqual([s.line for s in svc.body["cap_add"]], [3, 3])
        self.assertEqual(svc.scalar("pid").line, 6)

    def test_flow_list_below_its_key(self):
        svc = _service("    cap_add:\n      [SYS_ADMIN]\n")
        self.assertEqual(_plain(svc.body["cap_add"]), ["SYS_ADMIN"])

    def test_flow_map_as_a_list_item(self):
        svc = _service(
            "    volumes:\n      - {type: bind, source: /, target: /h}\n"
            "      - ./a:/a\n")
        self.assertEqual(_plain(svc.body["volumes"]), [
            {"type": "bind", "source": "/", "target": "/h"}, "./a:/a"])

    def test_service_body_and_whole_services_value(self):
        expected = {"image": "nginx", "privileged": "true"}
        for text in (
            "services:\n  web: {image: nginx, privileged: true}\n",
            "services: {web: {image: nginx, privileged: true}}\n",
        ):
            with self.subTest(text):
                tree = parse_compose(text)
                self.assertEqual([s.name for s in tree.services], ["web"])
                self.assertEqual(_plain(tree.services[0].body), expected)
                self.assertEqual(tree.notes, [])

    def test_malformed_text_stays_a_scalar_and_gives_a_note(self):
        for text in ("[a", "[a] b", "[a,, b]", "{a: [b}", "{{ name }}",
                     "[\"a]", "[" * 5000, "[" * 200 + "]" * 200):
            with self.subTest(text[:20]):
                tree = parse_compose(
                    "services:\n  web:\n    x: " + text
                    + "\n    image: nginx\n")
                body = tree.services[0].body
                self.assertEqual(body["x"].value, text)
                self.assertEqual(body["image"].value, "nginx")
                self.assertEqual(len(tree.notes), 1)
                self.assertEqual(tree.notes[0][0], 3)


class NoteTests(unittest.TestCase):
    def test_one_note_per_service(self):
        cases = {
            "    <<: *base\n    image: nginx\n": "a merge key",
            "    environment: *env\n": "an alias",
            "    cap_add: [*caps]\n": "an alias",
            "    environment: &env\n      A: b\n": "an anchor",
            "    ports: !reset []\n": "a tag",
            "    extends:\n      service: base\n": "extends:",
            "    <<: *base\n    environment: *env\n    pid: *base\n":
                "a merge key, an alias",
        }
        for body, what in cases.items():
            with self.subTest(body):
                tree = parse_compose("services:\n  web:\n" + body)
                self.assertEqual(tree.notes, [(
                    tree.notes[0][0],
                    "service web uses " + what + ", which was not evaluated",
                )])

    def test_top_level_include(self):
        tree = parse_compose("include:\n- other.yml\n")
        self.assertEqual([line for line, _ in tree.notes], [2])

    def test_merge_key_among_the_services_is_not_a_service(self):
        tree = parse_compose(
            "services:\n  <<: *common\n  web:\n    image: nginx\n")
        self.assertEqual([s.name for s in tree.services], ["web"])
        self.assertEqual(len(tree.notes), 1)

    def test_quoted_and_plain_values_give_no_note(self):
        svc = ("services:\n  web:\n    command: \"*\"\n"
               "    image: nginx\n    test: [\"CMD\", \"*a\", '&b']\n")
        self.assertEqual(parse_compose(svc).notes, [])


class NestingTests(unittest.TestCase):
    """The limit is fixed, whatever depth this Python can reach."""

    # The service sits on the third level: root, services, a.
    HEAD = "services:\n a:\n  privileged: true\n"

    @classmethod
    def _mappings(cls, levels):
        return cls.HEAD + "".join(
            " " * n + "x:\n" for n in range(2, levels - 1)) \
            + " " * (levels - 1) + "x: 1\n"

    @classmethod
    def _lists(cls, levels):
        return cls.HEAD + "  x:\n" + "".join(
            " " * n + "-\n" for n in range(3, levels - 1)) \
            + " " * (levels - 1) + "- 1\n"

    def _scan(self, text):
        folder, path = support.write_temp(text, "compose.yml")
        self.addCleanup(shutil.rmtree, folder)
        return scan_file(path, Options())

    def test_256_levels_are_judged(self):
        for make in (self._mappings, self._lists):
            with self.subTest(shape=make.__name__):
                r = self._scan(make(256))
                self.assertEqual(r.files_scanned, 1)
                self.assertIn("DC-001", support.rule_ids(r.findings))

    def test_257_levels_are_refused(self):
        for make in (self._mappings, self._lists):
            with self.subTest(shape=make.__name__):
                text = make(257)
                with self.assertRaises(UnreadableText):
                    parse_compose(text)
                r = self._scan(text)
                self.assertEqual(r.files_scanned, 0)
                self.assertEqual(
                    support.rule_ids(r.findings), ("COMPOSE-000",))
                self.assertEqual(
                    r.findings[0].message,
                    "cannot read file: nesting deeper than 256 levels at"
                    " line " + str(text.count("\n")))


if __name__ == "__main__":
    unittest.main()
