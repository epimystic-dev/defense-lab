"""The boundary of the lab: read the files that were named, nothing else.

The interpreter reports what a program does through its audit hooks. The
tool runs under such a hook here. It must not open a connection, start a
program or write a file, and it must not read a file that nobody named.
"""

from __future__ import annotations

import ast
import json
import os
import unittest

from tests.support import PACKAGE, Case, note, plain, run_process


WATCH = '''
import io, json, os, sys

from gonecheck.cli import main

seen = {"read": [], "wrong": []}
WRITE = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
HERE = os.path.realpath(os.getcwd())

def watch(event, args):
    if event == "open":
        path, mode, flags = args
        if not isinstance(path, (str, bytes)):
            return
        path = os.path.realpath(os.fsdecode(path))
        if flags & WRITE:
            seen["wrong"].append("write " + path)
        elif os.path.dirname(path) == HERE:
            seen["read"].append(os.path.basename(path))
    elif event.split(".")[0] in (
            "socket", "subprocess", "urllib", "http", "ftplib", "smtplib",
            "webbrowser", "ctypes", "shutil", "tempfile", "winreg"):
        seen["wrong"].append(event)
    elif event in (
            "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork",
            "os.startfile", "os.remove", "os.rename", "os.mkdir", "os.rmdir",
            "os.link", "os.symlink", "os.truncate", "os.chmod", "os.kill"):
        seen["wrong"].append(event)

sys.addaudithook(watch)
code = main(sys.argv[1:], io.StringIO(), io.StringIO())
seen["code"] = code
print(json.dumps(seen))
'''

# Modules that could reach a network or another program.
FORBIDDEN = {
    "asyncio", "ctypes", "ftplib", "http", "imaplib", "multiprocessing",
    "nntplib", "poplib", "pty", "select", "selectors", "signal", "smtplib",
    "socket", "socketserver", "ssl", "subprocess", "telnetlib", "threading",
    "urllib", "webbrowser", "winreg", "xmlrpc",
}


class BoundaryTests(Case):
    def test_only_the_named_files_are_read(self):
        files = {
            "zone.txt": "$ORIGIN example.com.\n$INCLUDE secret.txt\n"
                        "old-crm IN CNAME www\n",
            "crontab.txt": "5 4 * * * /bin/sh secret.txt old-crm\n",
            "keys": "# old-crm secret.txt\n",
            "app.conf": "#include \"secret.txt\"\n"
                        "include secret.txt old-crm\n",
            "assets.csv": "Name,Status\nold-fax,Retired\nsecret.txt,Active\n",
            "list.json": "[{\"name\": \"secret.txt\"}]\n",
            "old.txt": "$ORIGIN example.com.\nold-crm IN A 192.0.2.20\n",
            "note.json": note(retired=["old-box"]),
            "secret.txt": "nobody named this file\n",
        }
        for name, content in files.items():
            self.write(content, name)
        process = run_process(
            "--retired", "old-crm.example.com,old-crm", "--dns", "zone.txt",
            "--jobs", "crontab.txt", "--logins", "keys", "--config",
            "app.conf", "--inventory", "assets.csv", "--list", "list.json",
            "--before", "dns=old.txt", "--note", "note.json", "--json",
            program=("-c", WATCH), cwd=".")
        self.assertEqual(process.stderr, b"")
        seen = json.loads(plain(process.stdout))
        self.assertEqual(seen["wrong"], [])
        self.assertEqual(
            sorted(set(seen["read"])), sorted(set(files) - {"secret.txt"}))
        self.assertEqual(seen["code"], 2)

    def test_no_module_can_reach_further(self):
        checked = 0
        for name in sorted(os.listdir(PACKAGE)):
            if not name.endswith(".py"):
                continue
            checked += 1
            with open(os.path.join(PACKAGE, name), encoding="utf-8") as stream:
                tree = ast.parse(stream.read())
            for node in ast.walk(tree):
                modules = []
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    modules = [node.module or ""]
                for module in modules:
                    with self.subTest(file=name, module=module):
                        self.assertNotIn(module.split(".")[0], FORBIDDEN)
                if isinstance(node, ast.Call):
                    called = getattr(node.func, "id", None)
                    self.assertNotIn(
                        called, ("eval", "exec", "compile", "__import__"),
                        "%s:%d" % (name, node.lineno))
        self.assertGreater(checked, 10)


if __name__ == "__main__":
    unittest.main()
