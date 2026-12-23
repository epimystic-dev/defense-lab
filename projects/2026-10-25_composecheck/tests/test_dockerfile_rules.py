"""Dockerfile rule tests (DKF-001..DKF-010)."""

from __future__ import annotations

import unittest

from tests import support  # noqa: F401
from tests.support import rule_ids, scan_dockerfile_string

from composecheck.types import Options


def _ids(text, options=None):
    return rule_ids(scan_dockerfile_string(text, options))


class DKF001RootTests(unittest.TestCase):
    def test_no_user_fires(self):
        self.assertIn("DKF-001", _ids("FROM alpine:3.19\n"))

    def test_user_root_fires(self):
        self.assertIn("DKF-001", _ids("FROM alpine:3.19\nUSER root\n"))

    def test_user_zero_fires(self):
        self.assertIn("DKF-001", _ids("FROM alpine:3.19\nUSER 0\n"))

    def test_non_root_user_clean(self):
        self.assertNotIn("DKF-001", _ids("FROM alpine:3.19\nUSER app\n"))


class DKF002TagTests(unittest.TestCase):
    def test_latest_fires(self):
        self.assertIn("DKF-002", _ids("FROM alpine:latest\n"))

    def test_no_tag_fires(self):
        self.assertIn("DKF-002", _ids("FROM alpine\n"))

    def test_pinned_tag_clean(self):
        self.assertNotIn("DKF-002", _ids("FROM alpine:3.19\n"))

    def test_digest_pin_clean(self):
        text = "FROM alpine@sha256:" + ("a" * 64) + "\n"
        self.assertNotIn("DKF-002", _ids(text))

    def test_scratch_clean(self):
        self.assertNotIn("DKF-002", _ids("FROM scratch\n"))

    def test_registry_port_no_tag_fires(self):
        # Regression: 'host:port/image' with no tag was silently
        # passed because the host-port ':' was misread as a tag
        # separator, so 'tag' was '5000/myapp' and never 'latest'.
        self.assertIn(
            "DKF-002",
            _ids("FROM registry.example.com:5000/myapp\n"),
        )

    def test_localhost_port_no_tag_fires(self):
        self.assertIn("DKF-002", _ids("FROM localhost:5000/foo\n"))

    def test_registry_port_pinned_tag_clean(self):
        self.assertNotIn(
            "DKF-002",
            _ids("FROM registry.example.com:5000/myapp:1.0\n"),
        )

    def test_registry_port_latest_tag_fires(self):
        self.assertIn(
            "DKF-002",
            _ids("FROM registry.example.com:5000/myapp:latest\n"),
        )


class DKF003AddTests(unittest.TestCase):
    def test_add_local_file_fires(self):
        text = "FROM alpine:3.19\nUSER app\nADD ./config.txt /etc/x\n"
        self.assertIn("DKF-003", _ids(text))

    def test_add_tar_clean(self):
        text = "FROM alpine:3.19\nUSER app\nADD ./payload.tar /app\n"
        self.assertNotIn("DKF-003", _ids(text))

    def test_add_url_clean(self):
        text = "FROM alpine:3.19\nUSER app\nADD https://example.invalid/x.sh /x.sh\n"
        self.assertNotIn("DKF-003", _ids(text))


class DKF004AptHygieneTests(unittest.TestCase):
    def test_apt_install_without_hygiene_fires(self):
        text = (
            "FROM debian:12.4\nUSER app\n"
            "RUN apt-get update && apt-get install -y curl\n"
        )
        self.assertIn("DKF-004", _ids(text))

    def test_apt_install_with_hygiene_clean(self):
        text = (
            "FROM debian:12.4\nUSER app\n"
            "RUN apt-get update && apt-get install -y --no-install-recommends curl \\\n"
            " && rm -rf /var/lib/apt/lists/*\n"
        )
        self.assertNotIn("DKF-004", _ids(text))


class DKF005EnvSecretTests(unittest.TestCase):
    def test_env_password_fires(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "ENV DATABASE_PASSWORD=changeme\n"
        )
        self.assertIn("DKF-005", _ids(text))

    def test_env_api_key_fires(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "ENV API_KEY=notasecret\n"
        )
        self.assertIn("DKF-005", _ids(text))

    def test_env_log_level_clean(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "ENV LOG_LEVEL=info\n"
        )
        self.assertNotIn("DKF-005", _ids(text))


class DKF006PipeToShellTests(unittest.TestCase):
    def test_curl_bash_fires(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "RUN curl https://example.invalid/i.sh | bash\n"
        )
        self.assertIn("DKF-006", _ids(text))

    def test_wget_sh_fires(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "RUN wget -O - https://example.invalid/i.sh | sh\n"
        )
        self.assertIn("DKF-006", _ids(text))

    def test_normal_curl_clean(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "RUN curl -o /tmp/i.sh https://example.invalid/i.sh\n"
        )
        self.assertNotIn("DKF-006", _ids(text))


class DKF007SudoTests(unittest.TestCase):
    def test_sudo_fires(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "RUN sudo mkdir /x\n"
        )
        self.assertIn("DKF-007", _ids(text))

    def test_no_sudo_clean(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "RUN mkdir /x\n"
        )
        self.assertNotIn("DKF-007", _ids(text))


class DKF008HealthcheckTests(unittest.TestCase):
    def test_missing_healthcheck_fires_with_strict(self):
        text = "FROM alpine:3.19\nUSER app\n"
        self.assertIn("DKF-008", _ids(text, Options(strict=True)))

    def test_healthcheck_present_clean(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "HEALTHCHECK CMD /bin/true\n"
        )
        self.assertNotIn("DKF-008", _ids(text, Options(strict=True)))


class DKF009Chmod777Tests(unittest.TestCase):
    def test_chmod_777_fires(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "RUN chmod 777 /opt\n"
        )
        self.assertIn("DKF-009", _ids(text))

    def test_chmod_recursive_777_fires(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "RUN chmod -R 777 /opt\n"
        )
        self.assertIn("DKF-009", _ids(text))

    def test_a_rwx_fires(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "RUN chmod a=rwx /opt\n"
        )
        self.assertIn("DKF-009", _ids(text))

    def test_safe_chmod_clean(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "RUN chmod 644 /opt/config\n"
        )
        self.assertNotIn("DKF-009", _ids(text))


class DKF010ChownRootTests(unittest.TestCase):
    def test_chown_root_fires(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "COPY --chown=root:root ./app /app\n"
        )
        self.assertIn("DKF-010", _ids(text))

    def test_chown_zero_fires(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "COPY --chown=0:0 ./app /app\n"
        )
        self.assertIn("DKF-010", _ids(text))

    def test_chown_app_clean(self):
        text = (
            "FROM alpine:3.19\nUSER app\n"
            "COPY --chown=app:app ./app /app\n"
        )
        self.assertNotIn("DKF-010", _ids(text))


def _run_ids(command):
    """Rule ids for one RUN in an otherwise clean Dockerfile."""
    return _ids("FROM alpine:3.19\nRUN " + command + "\nUSER app\n")


class StageTests(unittest.TestCase):
    def test_final_stage_inherits_the_user_of_its_parent(self):
        chain = "FROM alpine:3.19 AS Base\nUSER %s\nFROM base AS mid\nFROM MID\n"
        self.assertEqual(_ids(chain % "app"), ())
        self.assertEqual(_ids(chain % "root:app"), ("DKF-001",))

    def test_unrelated_stage_is_not_inherited(self):
        self.assertEqual(
            _ids("FROM alpine:3.19 AS a\nUSER app\nFROM debian:12.5 AS b\n"
                 "FROM b\n"), ("DKF-001",))

    def test_stage_named_like_its_own_image(self):
        # The second FROM refers to the image: no earlier stage has the name.
        self.assertEqual(
            _ids("FROM debian:12.5 AS x\nFROM alpine AS alpine\nUSER app\n"),
            ("DKF-002",))

    def test_platform_is_not_the_image(self):
        found = scan_dockerfile_string(
            "FROM --platform=linux/amd64 node:latest\nUSER app\n")
        self.assertEqual(rule_ids(found), ("DKF-002",))
        self.assertIn("FROM node:latest ", found[0].message)


class ShellHeredocTests(unittest.TestCase):
    def test_shell_body_is_checked(self):
        for opening in ("<<EOF", "<<-'EOF'", "--mount=type=tmpfs,target=/t <<EOF",
                        "bash -e <<EOF", "/bin/sh <<EOF"):
            with self.subTest(opening):
                self.assertEqual(
                    _run_ids(opening + "\nset -e\nchmod 777 /srv\nEOF"),
                    ("DKF-009",))

    def test_every_shell_rule_reads_the_body(self):
        self.assertEqual(
            _run_ids("<<EOF\napt-get install -y curl\n"
                     "curl https://example.invalid/i \\\n  | bash\n"
                     "sudo id\nchmod 777 /srv\nchown root /srv\nEOF"),
            ("DKF-004", "DKF-006", "DKF-007", "DKF-009", "DKF-010"))

    def test_other_bodies_are_not_checked(self):
        for run in ("python3 <<EOF\nchmod 777 /srv\nEOF",
                    "cat <<EOF > /x\nchmod 777 /srv\nEOF",
                    "<<EOF\n#!/usr/bin/env python3\nchmod 777 /srv\nEOF",
                    "<<EOF\n# chmod 777 /srv\nEOF"):
            with self.subTest(run):
                self.assertEqual(_run_ids(run), ())

    def test_shebang_that_names_a_shell(self):
        self.assertEqual(
            _run_ids("<<EOF\n#!/usr/bin/env bash\nchmod 777 /srv\nEOF"),
            ("DKF-009",))


class CommandSpellingTests(unittest.TestCase):
    def _table(self, rule_id, cases):
        for command, fires in cases.items():
            with self.subTest(command):
                self.assertEqual(_run_ids(command),
                                 (rule_id,) if fires else ())

    def test_apt(self):
        good = " --no-install-recommends curl && rm -rf /var/lib/apt/lists/*"
        self._table("DKF-004", {
            "apt-get -y install curl": True,
            "apt-get -qq -o Dpkg::Use-Pty=0 install curl": True,
            "apt-get update": False,
            "apt-get -y install" + good: False,
            "apt-get -y install" + good.replace("-rf", "-r -f"): False,
            "apt-get -y install" + good.replace("-rf", "-fr /tmp/x"): False,
            "apt-get -y install" + good.replace("-rf", "-f"): True,
            "--mount=type=cache,target=/var/cache/apt apt-get -y install"
            " --no-install-recommends curl": False,
            "--mount=type=cache,target=/root/.cache apt-get -y install"
            " --no-install-recommends curl": True,
        })

    def test_apt_pattern_does_not_backtrack(self):
        # Finishes at once; with overlapping alternatives it never would.
        for word in ("-o=a=b ", "A=b=c "):
            with self.subTest(word):
                self.assertEqual(
                    _run_ids("apt-get " + word * 60 + "update"), ())

    def test_fetch(self):
        url = "https://example.invalid/i"
        self._table("DKF-006", {
            "curl " + url + " | /bin/bash": True,
            "curl " + url + " | tee /x | sh": True,
            "curl " + url + " | python3 -": True,
            "bash -c \"$(curl " + url + ")\"": True,
            "bash <(curl " + url + ")": True,
            "curl " + url + " | tar x": False,
            "curl " + url + " > /x; ls | sh": False,
            "/bin/sh -c \"`curl " + url + "`\"": True,
            "eval \"$(curl " + url + ")\"": True,
            "./configure.sh --version=$(curl " + url + ")": False,
            "/opt/run.bash $(wget -qO- " + url + ")": False,
        })

    def test_fetch_in_a_here_document(self):
        # A shell on one line does not run what a later line downloads.
        store = "V=$(curl -fsSL https://example.invalid/v)\necho $V > /v\nEOF"
        for opening in ("bash <<EOF\n",
                        "<<EOF\napk add --no-cache bash curl\n"):
            with self.subTest(opening):
                self.assertEqual(_run_ids(opening + store), ())
        for line in ("bash -c \"$(curl https://example.invalid/i)\"",
                     "bash <(curl https://example.invalid/i)"):
            with self.subTest(line):
                self.assertEqual(
                    _run_ids("<<EOF\nset -e\n" + line + "\nEOF"),
                    ("DKF-006",))

    def test_sudo(self):
        self._table("DKF-007", {
            "a && sudo b": True, "DEBUG=1 sudo b": True,
            "echo a | sudo tee /x": True, "if a; then sudo b; fi": True,
            "--mount=type=tmpfs,target=/t sudo b": True,
            "if ! sudo -n true; then exit 1; fi": True,
            "if sudo -n true; then a; fi": True,
            "while ! sudo b; do sleep 1; done": True,
            "if a; then b; else sudo c; fi": True,
            "{ sudo b; }": True, "! sudo b": True,
            "echo sudo": False, "adduser app sudo": False,
            "dd if=sudo of=/x": False, "echo done! sudo": False,
        })

    def test_chmod(self):
        self._table("DKF-009", {
            "chmod 0777 /x": True, "chmod a+rwx /x": True,
            "chmod o+w /x": True, "chmod -R --quiet 666 /x": True,
            "chmod u=rwx,o=w /x": True, "chmod 755 /a && chmod 777 /b": True,
            "chmod 1777 /tmp": False, "chmod a+rwxt /tmp": False,
            "chmod 0775 /x": False, "chmod u+w,g+w /x": False,
            "chmod +x /x": False, "chmod o-w /x": False,
        })


if __name__ == "__main__":
    unittest.main()
