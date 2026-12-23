"""Shared helpers for the gonecheck tests.

The tests look at the tool from the outside: they write small files, run
the command line and read what it reports. A test that needs files gets a
folder of its own from ``tempfile.mkdtemp()``, works inside it, so that the
paths in the reports are short, and removes it afterwards. Nothing is ever
written into the project.

Most files never reach the disk: opening thousands of new files takes far
longer than everything else together. A run in this process gets their bytes
from memory, at the one place where the tool opens a file. Whatever is about
reading files uses real ones: test_fail_closed.py, test_reading.py, the
examples, and every run in a process of its own.
"""

from __future__ import annotations

import base64
import builtins
import contextlib
import functools
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import (
    Any, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union,
)
from unittest import mock

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(PROJECT, "gonecheck")

if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)

from gonecheck import textio  # noqa: E402
from gonecheck.cli import main  # noqa: E402


# ---------------------------------------------------------------------------
# Files in memory.
# ---------------------------------------------------------------------------

# Complete path: content. Empty outside of a test.
IN_MEMORY: Dict[str, bytes] = {}


def open_in_memory(path: str, mode: str) -> Any:
    """What the tool gets for open() while a test runs."""
    content = IN_MEMORY.get(os.path.abspath(path))
    if content is None:
        return builtins.open(path, mode)
    return io.BytesIO(content)


def files_in_memory() -> Any:
    """Let the tool see the files in memory, as a context manager."""
    return mock.patch.object(textio, "open", open_in_memory, create=True)


def put_on_disk() -> None:
    """Another process sees real files only."""
    for path, content in IN_MEMORY.items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as stream:
            stream.write(content)
    IN_MEMORY.clear()


# ---------------------------------------------------------------------------
# Running the tool.
# ---------------------------------------------------------------------------

class Outcome(NamedTuple):
    """What one run with ``--json`` returned: exit code, document, stderr."""

    code: int
    document: Dict[str, Any]
    errors: str

    @property
    def findings(self) -> List[Dict[str, Any]]:
        return self.document["findings"]

    @property
    def summary(self) -> Dict[str, Any]:
        return self.document["summary"]

    @property
    def answer(self) -> str:
        return self.summary["answer"]

    @property
    def verdict(self) -> str:
        return self.summary["verdict"]

    @property
    def ids(self) -> List[str]:
        """The rule id of every finding that is shown, sorted."""
        return sorted(f["rule_id"] for f in self.findings)

    def of(self, rule_id: str) -> List[Dict[str, Any]]:
        return [f for f in self.findings if f["rule_id"] == rule_id]

    def lines(self, rule_id: str, path: Optional[str] = None) -> List[int]:
        """The lines at which a rule fired, in one file or in all."""
        return sorted(
            f.get("line", 0) for f in self.of(rule_id)
            if path is None or f.get("path") == path
        )

    def messages(self, rule_id: str) -> str:
        """The messages of a rule, one per line."""
        return "\n".join(f["message"] for f in self.of(rule_id))

    def thing(self, name: str) -> Dict[str, Any]:
        """The entry of the retired thing that has this name."""
        found = [t for t in self.summary["retired"] if name in t["names"]]
        if len(found) != 1:
            raise AssertionError("%d retired things are named %r: %r" % (
                len(found), name, self.summary["retired"]))
        return found[0]


def run_cli(*argv: str) -> Tuple[int, str, str]:
    """Run the command line in this process: (exit code, stdout, stderr).

    argparse leaves through SystemExit and writes to the streams of the
    process, the rest of the tool uses the streams it is given. A caller of
    ``python -m gonecheck`` sees no difference, and neither do the tests.
    """
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code: Any = main(list(argv), out, err)
        except SystemExit as stop:
            code = stop.code
            if code is None:
                code = 0
            elif not isinstance(code, int):
                err.write(str(code) + "\n")
                code = 1
    if "Traceback" in err.getvalue() or "Traceback" in out.getvalue():
        raise AssertionError("a traceback for %r:\n%s" % (
            argv, err.getvalue()))
    return code, out.getvalue(), err.getvalue()


def run_json(*argv: str) -> Outcome:
    """Run with ``--json`` and return exit code, document and stderr."""
    code, out, err = run_cli("--json", *argv)
    try:
        document = json.loads(out)
    except ValueError:
        raise AssertionError("no JSON document for %r (exit code %r)\n"
                             "stdout: %s\nstderr: %s" % (argv, code, out, err))
    return Outcome(code, document, err)


def run_process(
    *argv: str,
    program: Sequence[str] = ("-m", "gonecheck"),
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    timeout: float = 120,
) -> "subprocess.CompletedProcess[bytes]":
    """Run ``python -m gonecheck`` in a process of its own."""
    put_on_disk()
    environment = dict(os.environ)
    for name in ("PYTHONIOENCODING", "PYTHONUTF8", "FORCE_COLOR"):
        environment.pop(name, None)
    environment["PYTHONPATH"] = PROJECT
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment.update(env or {})
    return subprocess.run(
        [sys.executable, *program, *argv],
        cwd=cwd or PROJECT,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )


@functools.lru_cache(maxsize=None)
def run_in_project(*argv: str) -> "subprocess.CompletedProcess[bytes]":
    """The same from the project folder, once for each command line."""
    return run_process(*argv)


# Runs several command lines one after the other in one process.
_BATCH = '''
import contextlib, io, json, sys
from gonecheck.cli import main
results = []
for argv in json.loads(sys.argv[1]):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(argv, out, err)
        except SystemExit as stop:
            code = stop.code
    results.append([code, out.getvalue(), err.getvalue()])
print(json.dumps(results))
'''


def run_batch(
    runs: Sequence[Sequence[str]],
    before: str = "",
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    timeout: float = 120,
) -> List[List[Any]]:
    """[exit code, stdout, stderr] of many runs in one new process.

    ``before`` is Python code that this process executes first.
    """
    process = run_process(json.dumps([list(argv) for argv in runs]),
                          program=("-c", before + _BATCH), cwd=cwd, env=env,
                          timeout=timeout)
    if process.returncode != 0:
        raise AssertionError("the runs ended early:\n%s" % (
            process.stderr.decode("ascii", "backslashreplace")))
    return json.loads(plain(process.stdout))


def plain(stream: bytes) -> str:
    """The text of a stream, which has to be plain ASCII."""
    return stream.decode("ascii").replace("\r\n", "\n")


# ---------------------------------------------------------------------------
# File content.
# ---------------------------------------------------------------------------

# All names of the one thing that is retired in most tests.
NAMES = "old-crm.example.com,old-crm,192.0.2.20"

# A zone after the clean-up. A line that a test adds is line 7.
ZONE = (
    "$ORIGIN example.com.\n"
    "$TTL 3600\n"
    "@    IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
    "     IN NS  ns1\n"
    "ns1  IN A   192.0.2.2\n"
    "www  IN A   192.0.2.10\n"
)

# The older copy. It proves that all three names were once in use.
OLD_ZONE = ZONE + "old-crm IN A 192.0.2.20\n"


def key_line(comment: str = "", options: str = "", number: int = 1,
             kind: str = "ssh-ed25519") -> str:
    """One line of an authorized_keys file. The key is visibly made up."""
    if kind == "ssh-ed25519":
        key = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "Example" * 6 + str(number)
    else:
        # The name of the key type, its length first, and then nonsense.
        head = len(kind).to_bytes(4, "big") + kind.encode("ascii")
        key = base64.b64encode(head + b"made up" * 6).decode("ascii")
    parts = (options, kind, key, comment)
    return " ".join(part for part in parts if part) + "\n"


def note(**content: Any) -> str:
    """The text of a closing note."""
    return json.dumps(content)


class Setup(NamedTuple):
    """One situation: arguments and files besides the two zone files."""

    argv: Tuple[str, ...] = ()
    files: Dict[str, str] = {}
    zone: str = ""                  # lines added to the current zone
    old: str = ""                   # lines added to the older zone
    retired: Tuple[str, ...] = ()   # further retired things


# For every rule the smallest situation that sets off this rule and no other.
TRIGGERS: Dict[str, Setup] = {
    "GONE-001": Setup(zone="old-crm IN A 192.0.2.9\n"),
    "GONE-002": Setup(zone="x IN CNAME old-crm\n"),
    "GONE-003": Setup(
        ("--jobs", "crontab.txt"),
        {"crontab.txt": "5 4 * * * old-crm\n"},
    ),
    "GONE-004": Setup(
        ("--logins", "authorized_keys"),
        {"authorized_keys": key_line("old-crm")},
    ),
    "GONE-005": Setup(
        ("--config", "app.conf"),
        {"app.conf": "host old-crm\n"},
    ),
    "GONE-006": Setup(
        ("--jobs", "crontab.txt"),
        {"crontab.txt": "#5 4 * * * old-crm\n"},
    ),
    "GONE-007": Setup(
        ("--jobs", "crontab.txt", "--note", "note.json"),
        {
            "crontab.txt": "5 4 * * * exporter\n",
            "note.json": note(shutdown_work=["exporter"]),
        },
    ),
    "GONE-008": Setup(
        ("--note", "note.json"),
        {"note.json": note(kept=[{"name": "old-crm-archive"}])},
    ),
    "GONE-009": Setup(retired=("other-name",)),
    "GONE-010": Setup(zone="$INCLUDE x\n"),
    "GONE-011": Setup(
        ("--jobs", "crontab.txt"),
        {"crontab.txt": "5 4 * * * db7\n"},
        old="db7 IN A 192.0.2.7\n",
        retired=("db7.example.com",),
    ),
    "GONE-012": Setup(("--strict",), zone="* IN A 192.0.2.10\n"),
}

# For every rule a situation that comes close and must stay silent.
NEAR_MISSES: Dict[str, Setup] = {
    # Another name that only begins like the retired one.
    "GONE-001": Setup(zone="old-crm2 IN A 192.0.2.9\n"),
    "GONE-002": Setup(zone="x IN CNAME old-crm2\n"),
    "GONE-003": Setup(
        ("--jobs", "crontab.txt"),
        {"crontab.txt": "5 4 * * * old-crm2\n"},
    ),
    "GONE-004": Setup(
        ("--logins", "authorized_keys"),
        {"authorized_keys": key_line("backup@gold-crm")},
    ),
    # A comment is history.
    "GONE-005": Setup(
        ("--config", "app.conf"),
        {"app.conf": "# host old-crm\n"},
    ),
    # A comment that does not hold a complete job is history, too.
    "GONE-006": Setup(
        ("--jobs", "crontab.txt"),
        {"crontab.txt": "# 4 jobs of old-crm were moved\n"},
    ),
    # The shutdown work is done: its job stands in the older copy only.
    "GONE-007": Setup(
        ("--jobs", "crontab.txt", "--note", "note.json",
         "--before", "jobs=old-crontab.txt"),
        {
            "crontab.txt": "5 4 * * * tidy\n",
            "old-crontab.txt": "5 4 * * * exporter\n",
            "note.json": note(shutdown_work=["exporter"]),
        },
    ),
    "GONE-008": Setup(
        ("--note", "note.json"),
        {"note.json": note(
            kept=[{"name": "old-crm-archive", "owner": "records team"}])},
    ),
    # A comment proves that the name was once in use.
    "GONE-009": Setup(
        ("--config", "app.conf"),
        {"app.conf": "# other-name was here\n"},
        retired=("other-name",),
    ),
    # The included file is there.
    "GONE-010": Setup(
        ("--dns", "part.txt"),
        {"part.txt": "x.example.com. IN A 192.0.2.77\n"},
        zone="$INCLUDE part.txt\n",
    ),
    # Somebody's full name is not a short name.
    "GONE-011": Setup(
        ("--jobs", "crontab.txt"),
        {"crontab.txt": "5 4 * * * ping db7.example.org\n"},
        old="db7 IN A 192.0.2.7\n",
        retired=("db7.example.com",),
    ),
    # This wildcard answers for another branch of the zone.
    "GONE-012": Setup(("--strict",), zone="*.sub IN A 192.0.2.10\n"),
}


# ---------------------------------------------------------------------------
# The words that tables may use. TABLES.md lists the same ones.
# ---------------------------------------------------------------------------

STATUS_WORDS: Dict[str, Tuple[str, ...]] = {
    "live": (
        "active", "live", "enabled", "running", "production", "in use",
        "in production", "in service", "operational", "online", "up", "on",
        "powered on", "poweredon", "maintenance",
        "ok", "ready", "deployed", "installed", "valid", "current", "issued",
        "decommissioning", "retiring", "to be retired",
        "to be decommissioned", "pending retirement", "pending disposal",
        "phasing out",
    ),
    "off": (
        "disabled", "inactive", "suspended", "stopped", "paused", "locked",
        "offline", "powered off", "poweredoff", "shut down", "shutdown",
        "shut off", "off", "parked",
        "on hold", "standby", "dormant", "blocked", "not in use",
        "non operational", "not operational",
    ),
    "retired": (
        "retired", "decommissioned", "decommed", "disposed", "disposed of",
        "removed", "deleted", "terminated", "ended", "closed", "destroyed",
        "scrapped", "withdrawn", "revoked", "expired",
    ),
}

# Only letters and digits of a header count, so every spelling below is one
# that has to be understood.
HEADERS: Dict[str, Tuple[str, ...]] = {
    "name": (
        "Name", "Host Name", "host", "FQDN", "dns_name", "Server",
        "serverName", "Asset", "Asset Name", "Device", "Device-Name",
        "System", "System Name", "Computer", "Computer Name", "Machine",
        "machine_name", "Node", "Node Name", "Instance", "Instance Name",
        "VM", "VM Name", "CI Name", "Alias", "Aliases",
    ),
    "address": (
        "IP", "IPs", "IP Address", "ip_addresses", "IPv4", "IPv6",
        "ipv4Address", "IPv6 Address", "Address", "Primary IP",
        "primary_ip4", "primary_ip6", "Private IP", "Public IP",
        "Management IP",
    ),
    "account": (
        "User", "Username", "User ID", "Login", "loginName", "Account",
        "Account Name", "Principal", "Principal Name", "sAMAccountName",
        "userPrincipalName", "Email",
    ),
    "status": (
        "Status", "State", "Lifecycle", "Lifecycle Status",
        "lifecycle_state", "lifecycleStage", "Install Status",
        "Operational Status", "Asset Status", "Account-Status", "PowerState",
    ),
    "enabled": (
        "Enabled", "Active", "isEnabled", "is_active", "Account Enabled",
    ),
    "disabled": (
        "Disabled", "Inactive", "Locked", "Suspended", "isDisabled",
        "Account Disabled",
    ),
    "owner": (
        "Owner", "Owned By", "Asset Owner", "technical_owner",
        "businessOwner", "Responsible", "Team", "Support Group",
        "Managed By",
    ),
    "expires": (
        "Expires", "Expiry", "Expiration", "Expiry Date", "Expiration Date",
        "expires_on", "Valid To", "Valid Until", "notAfter", "End Date",
    ),
    "remark": (
        "Note", "Notes", "Comment", "Comments", "Remark", "Remarks",
        "History", "Reason", "Replaces", "Replaced By", "formerName",
        "previous_name", "Old Name", "Migrated From",
    ),
    "fact": (
        "Site", "Location", "City", "Country", "Region", "Zone",
        "Availability Zone", "Rack", "Room", "Building", "Floor",
        "Datacenter", "Datacentre", "Environment", "env", "OS",
        "Operating System", "OS Name", "osVersion", "Version", "Firmware",
        "Model", "Manufacturer", "Vendor", "Supplier", "Serial",
        "serial_number", "Asset Tag", "Inventory Number", "UUID", "GUID",
        "Key", "Type", "Asset Type", "Device Type", "Category", "Class",
        "Department", "Cost Center", "Cost Centre", "CPU", "CPUs", "Cores",
        "RAM", "Memory", "Disk", "Size", "Port", "Ports", "Protocol", "MAC",
        "MAC Address", "Architecture", "Priority", "Criticality", "Created",
        "Updated", "Modified",
    ),
}


# ---------------------------------------------------------------------------
# The base class.
# ---------------------------------------------------------------------------

class Case(unittest.TestCase):
    """A test with a folder of its own, which is also the current folder."""

    maxDiff = None
    ON_DISK = False         # True: every file is a real one

    def setUp(self) -> None:
        super().setUp()
        folder = tempfile.mkdtemp(prefix="gonecheck-test-")
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder)
        self.addCleanup(IN_MEMORY.clear)
        memory = files_in_memory()
        memory.start()
        self.addCleanup(memory.stop)

    def write(self, content: Union[str, bytes], name: str = "file.txt",
              on_disk: bool = False) -> str:
        """Write a file, as UTF-8 and with the line ends as given."""
        if isinstance(content, str):
            content = content.encode("utf-8")
        IN_MEMORY[os.path.abspath(name)] = content
        if self.ON_DISK or on_disk:
            put_on_disk()
        return name

    def judge(
        self,
        *argv: str,
        retired: Sequence[str] = (NAMES,),
        zone: str = ZONE,
        old: str = OLD_ZONE,
    ) -> Outcome:
        """Run with a cleaned-up zone and its older copy.

        Without further arguments the answer is "gone". Whatever is reported
        therefore comes from what the test added.
        """
        self.write(zone, "zone.txt")
        self.write(old, "old-zone.txt")
        names = [part for name in retired for part in ("--retired", name)]
        return run_json(*names, "--dns", "zone.txt",
                        "--before", "dns=old-zone.txt", *argv)

    def play(self, setup: Setup, *argv: str) -> Outcome:
        """Run one of the situations above."""
        for name, content in setup.files.items():
            self.write(content, name)
        return self.judge(
            *setup.argv, *argv,
            retired=(NAMES,) + setup.retired,
            zone=ZONE + setup.zone,
            old=OLD_ZONE + setup.old,
        )

    # -- assertions ---------------------------------------------------------

    def assert_gone(self, outcome: Outcome) -> None:
        """No finding, the answer "gone", the verdict healthy, exit code 0."""
        self.assertEqual(outcome.findings, [])
        self.assertEqual(
            (outcome.answer, outcome.verdict, outcome.code),
            ("gone", "healthy", 0),
        )

    def assert_only(self, outcome: Outcome, *rule_ids: str) -> None:
        """Exactly these findings, and an exit code that says so."""
        self.assertEqual(outcome.ids, sorted(rule_ids), outcome.findings)
        self.assertNotEqual(outcome.code, 0)

    def assert_refused(self, *argv: str) -> str:
        """A usage error: exit code 2, a message, an empty stdout."""
        code, out, err = run_cli(*argv)
        self.assertEqual(code, 2, (argv, out, err))
        self.assertEqual(out, "", argv)
        self.assertNotEqual(err.strip(), "", argv)
        self.assertNotIn("internal error", err)
        return err

    def assert_unusable(self, path: str, *argv: str) -> str:
        """A file that cannot be used: GONE-000, one line on stderr, 2."""
        code, out, err = run_cli(*argv)
        self.assertEqual(code, 2, (argv, out, err))
        self.assertRegex(out, r"(?m)^HIGH GONE-000 ")
        self.assertIn(path, out)
        self.assertRegex(
            out.splitlines()[-1],
            r"\Agonecheck: [a-z ]+ \(unhealthy\); high=[1-9]")
        self.assertIn(path, err)
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertNotIn("internal error", err)
        return err
