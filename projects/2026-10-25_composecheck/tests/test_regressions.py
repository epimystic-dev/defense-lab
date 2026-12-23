"""Files that 0.1.0 misread, checked through the command line."""

from __future__ import annotations

import io
import json
import os
import re
import tempfile
import unittest
from contextlib import redirect_stderr

from tests import support  # noqa: F401
from tests.support import run_cli


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(PKG_DIR, "examples")

SERVICE = (
    "services:\n  a:\n    user: \"1000\"\n    cpus: 1\n"
    "    cap_drop:\n      - ALL\n"
)


def _example(name):
    with open(os.path.join(EXAMPLES, name), encoding="ascii") as f:
        return f.read()


class _CliCase(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(prefix="composecheck_")
        self.addCleanup(d.cleanup)
        self.dir = d.name

    def write(self, name, content):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(content if isinstance(content, bytes)
                    else content.encode("utf-8"))
        return path

    def run_json(self, *argv):
        """Return (exit code, [(rule id, severity, line, message)])."""
        rc, out, _err = run_cli(["--json", *argv])
        found = [(f["rule_id"], f["severity"], f["line"], f["message"])
                 for f in json.loads(out)["findings"]]
        return rc, found

    def scan(self, name, content, *flags):
        return self.run_json(*flags, self.write(name, content))

    def check(self, name, content, rc, expected, *flags):
        """Compare the exit code and the (rule id, severity) pairs."""
        got_rc, found = self.scan(name, content, *flags)
        self.assertEqual([f[:2] for f in found], expected, found)
        self.assertEqual(got_rc, rc)
        return found


class ComposeTableTests(_CliCase):
    def test_list_at_the_column_of_its_key(self):
        weak = _example("weak_compose.yml")
        moved = re.sub(r"(?m)^      - ", "    - ", weak)
        self.assertNotEqual(weak, moved)
        rc, before = self.scan("compose.yml", weak)
        rc_moved, after = self.scan("compose.yml", moved)
        self.assertEqual(after, before)
        self.assertEqual((rc, rc_moved), (2, 2))
        self.assertEqual(sum(f[1] == "HIGH" for f in after), 11)

    def test_docker_socket_in_long_syntax(self):
        self.check("compose.yml", SERVICE + (
            "    volumes:\n      - type: bind\n"
            "        source: /var/run/docker.sock\n"
            "        target: /var/run/docker.sock\n"
        ), 2, [("DC-006", "HIGH")])

    def test_docker_socket_under_run(self):
        self.check("compose.yml", SERVICE + (
            "    volumes:\n      - /run/docker.sock:/run/docker.sock\n"
        ), 2, [("DC-006", "HIGH")])

    def test_documented_security_opt_spelling(self):
        healthy = _example("healthy_compose.yml")
        for value in ("seccomp=unconfined", "apparmor=unconfined",
                      "label=disable"):
            with self.subTest(value):
                self.check(
                    "compose.yml",
                    healthy.replace("no-new-privileges:true", value),
                    2, [("DC-010", "HIGH")])

    def test_byte_order_mark(self):
        text = "services:\n  a:\n    privileged: true\n"
        plain = self.scan("compose.yml", text)
        self.assertEqual(plain[0], 2)
        for encoded in (b"\xef\xbb\xbf" + text.encode("utf-8"),
                        b"\xff\xfe" + text.encode("utf-16-le"),
                        b"\xfe\xff" + text.encode("utf-16-be")):
            with self.subTest(encoded[:3]):
                self.assertEqual(self.scan("compose.yml", encoded), plain)

    def test_flow_list(self):
        self.check("compose.yml", SERVICE + "    cap_add: [SYS_ADMIN]\n",
                   2, [("DC-004", "HIGH")])

    def test_flow_cap_drop_is_no_false_alarm(self):
        self.check(
            "compose.yml",
            "services:\n  a:\n    user: \"1000\"\n    cpus: 1\n"
            "    cap_drop: [ALL]\n", 0, [])

    def test_override_file_in_a_directory(self):
        self.write("compose.yaml", _example("healthy_compose.yml"))
        self.write("compose.override.yaml",
                   "services:\n  web:\n    privileged: true\n")
        rc, found = self.run_json(self.dir)
        self.assertEqual([f[0] for f in found], ["DC-001"])
        self.assertEqual(rc, 2)

    def test_env_file_next_to_the_compose_file(self):
        self.write("docker-compose.yml", _example("healthy_compose.yml"))
        self.write("docker-compose.env", "TAG=1.2\n")
        self.assertEqual(self.run_json(self.dir), (0, []))

    def test_hash_in_a_flow_list_is_no_comment(self):
        for line in (
            "    healthcheck:\n      test: [\"CMD-SHELL\","
            " \"grep -v \\\"^#\\\" /etc/app.conf\"]\n",
            "    command: [serve, --color, a#b]\n",
        ):
            with self.subTest(line):
                self.check("compose.yml", SERVICE + line, 0, [])

    def test_indented_top_level_keys_are_an_error(self):
        # A documented limit: an error, not a silent pass.
        for text in ("  services:\n    a:\n      image: x:1\n",
                     "{\n  \"services\": {\"a\": {\"image\": \"x:1\"}}\n}\n"):
            with self.subTest(text):
                found = self.check("compose.yml", text, 2,
                                   [("COMPOSE-000", "HIGH")])
                self.assertIn("at the start of a line", found[0][3])

    def test_override_file_with_ports_only(self):
        text = "services:\n  web:\n    ports:\n      - \"8080:80\"\n"
        for name in ("docker-compose.override.yml",
                     "compose.override.yml", "compose.override.yaml"):
            with self.subTest(name):
                self.check(name, text, 0, [])
        self.check("compose.override.yml", text, 0,
                   [("COMPOSE-000", "INFO")], "--include-info")

    def test_override_file_still_reports_an_explicit_root_user(self):
        self.check("compose.override.yml",
                   "services:\n  web:\n    user: root\n",
                   1, [("DC-008", "MEDIUM")])

    def test_literal_fallback_password(self):
        healthy = _example("healthy_compose.yml")
        self.check(
            "compose.yml",
            healthy.replace("LOG_LEVEL=info",
                            "DB_PASSWORD=${DB_PASSWORD:-changeme}"),
            1, [("DC-007", "MEDIUM")])

    def test_host_filesystem_and_raw_device(self):
        self.check("compose.yml", SERVICE + (
            "    volumes:\n      - /:/host\n"
            "    devices:\n      - /dev/mem:/dev/mem\n"
        ), 2, [("DC-011", "HIGH"), ("DC-011", "HIGH")])

    def test_info_finding_needs_a_flag(self):
        text = SERVICE + "    devices:\n      - /dev/fuse:/dev/fuse\n"
        self.check("compose.yml", text, 0, [])
        self.check("compose.yml", text, 0, [("DC-011", "INFO")],
                   "--include-info")
        self.check("compose.yml", text, 1, [("DC-011", "INFO")], "--strict")


class DockerfileTableTests(_CliCase):
    def test_comment_inside_a_continued_run(self):
        self.check("Dockerfile", (
            "FROM debian:12.5\nRUN set -e; \\\n  # note\n"
            "  chmod 777 /srv\nUSER app\n"
        ), 2, [("DKF-009", "HIGH")])

    def test_user_only_in_the_builder_stage(self):
        found = self.check("Dockerfile", (
            "FROM node:20.11.1 AS build\nUSER node\n"
            "FROM node:20.11.1-slim\nCMD [\"node\"]\n"
        ), 2, [("DKF-001", "HIGH")])
        self.assertEqual(found[0][2], 3)

    def test_user_zero_with_group(self):
        self.check("Dockerfile", "FROM alpine:3.19\nUSER 0:0\n",
                   2, [("DKF-001", "HIGH")])

    def test_platform_option_and_stage_reference(self):
        self.check("Dockerfile", (
            "FROM --platform=$BUILDPLATFORM golang:1.23.4 AS build\n"
            "FROM build AS test\nUSER 65532\n"
        ), 0, [])

    def test_token_as_part_of_a_word(self):
        self.check("Dockerfile", (
            "FROM python:3.12.4\n"
            "ENV MAX_TOKENS=4096 TOKENIZERS_PARALLELISM=false\n"
            "ENV PASSENGER_APP_ENV=production\n"
            "ENV POSTGRES_PASSWORD_FILE=/run/secrets/db\nUSER app\n"
        ), 0, [])

    def test_here_document_for_another_program(self):
        self.check("Dockerfile", (
            "FROM python:3.12.4\nRUN python3 <<EOF\n"
            "from pathlib import Path\nEOF\nUSER app\n"
        ), 0, [])

    def test_common_spellings(self):
        self.check("Dockerfile", (
            "FROM debian:12.5\nRUN apt-get -y install curl\n"
            "RUN chmod 0777 /srv\nRUN chmod a+rwx /srv\n"
            "RUN curl https://example.invalid/i | /bin/bash\n"
            "RUN curl https://example.invalid/i | sudo bash\nUSER app\n"
        ), 2, [("DKF-004", "MEDIUM"), ("DKF-009", "HIGH"),
               ("DKF-009", "HIGH"), ("DKF-006", "MEDIUM"),
               ("DKF-006", "MEDIUM"), ("DKF-007", "HIGH")])

    def test_installing_sudo_is_not_using_it(self):
        self.check("Dockerfile", (
            "FROM debian:12.5\n"
            "RUN apt-get install -y --no-install-recommends sudo"
            " && rm -rf /var/lib/apt/lists/*\nUSER app\n"
        ), 0, [])


class NothingRecognisedTests(_CliCase):
    def test_files_that_give_the_rules_nothing(self):
        cases = {
            "empty compose file": ("compose.yml", b""),
            "volumes only": ("compose.yml", b"volumes:\n  db: {}\n"),
            "services without a service": ("compose.yml", b"services:\n"),
            "services is an alias": ("compose.yml", b"services: *all\n"),
            "UTF-16 without a mark":
                ("compose.yml", SERVICE.encode("utf-16-le")),
            "empty Dockerfile": ("Dockerfile", b""),
            "comments only": ("Dockerfile", b"# FROM alpine:3.19\n\n"),
        }
        for label, (name, content) in cases.items():
            with self.subTest(label):
                self.check(name, content, 2, [("COMPOSE-000", "HIGH")])


class UnknownRuleIdTests(_CliCase):
    def test_unknown_rule_id_is_a_usage_error(self):
        path = self.write("Dockerfile", "FROM ubuntu\n")
        for flag, rule_id in (("--only", "dkf-001"), ("--only", "NOPE"),
                              ("--disable", "DKF-099"),
                              ("--disable", "COMPOSE-000")):
            with self.subTest(flag + " " + rule_id):
                err = io.StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as c:
                    run_cli([flag, rule_id, path])
                self.assertEqual(c.exception.code, 2)
                self.assertIn(rule_id, err.getvalue())


if __name__ == "__main__":
    unittest.main()
