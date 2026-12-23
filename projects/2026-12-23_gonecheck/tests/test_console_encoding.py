"""A console that cannot show a character must not break the report.

A console on code page 1252 or one that only knows ASCII fails on many
characters. The report therefore writes everything outside printable ASCII
as ``<U+XXXX>``, and so do the messages on stderr.
"""

from __future__ import annotations

import json
import unittest

from tests.support import Case, plain, run_cli, run_process


# Several runs that write to the real streams of one process. A line with the
# exit code ends each of them on both streams.
RUNS = '''
import json, sys
from gonecheck.cli import main
for argv in json.loads(sys.argv[1]):
    code = main(argv)
    for stream in (sys.stdout, sys.stderr):
        print("== exit code", code, file=stream, flush=True)
'''


class ConsoleEncodingTests(Case):
    ENCODINGS = ("cp1252", "ascii")

    def run_with(self, encoding: str, *runs):
        """(exit code, stdout, stderr) of each run on such a console."""
        process = run_process(
            json.dumps(runs), program=("-c", RUNS), cwd=".",
            env={"PYTHONIOENCODING": encoding})
        self.assertNotIn(b"Traceback", process.stderr)
        self.assertEqual(process.returncode, 0, process.stderr)
        # plain() fails if one of the streams is not ASCII.
        streams = [plain(stream).split("== exit code ")
                   for stream in (process.stdout, process.stderr)]
        self.assertEqual([len(parts) for parts in streams],
                         [len(runs) + 1] * 2)
        out, err = ([parts[0]] + [part.split("\n", 1)[1]
                                  for part in parts[1:]] for parts in streams)
        codes = [int(part.split("\n", 1)[0]) for part in streams[0][1:]]
        return list(zip(codes, out, err))

    def test_every_encoding(self):
        path = "invent\u0101r-\u4e2d.csv"
        self.write("Name,Status\nold-crm,Retired\n"
                   "odd-box,Mothb\u0101lled\u2026\n", path)
        self.write("nothing\n", "app.conf")
        audit = ("--inventory", path, "--config", "app.conf")
        for encoding in self.ENCODINGS:
            with self.subTest(encoding=encoding):
                text, document, missing, refused = self.run_with(
                    encoding, audit, audit + ("--json",),
                    ("--retired", "old-crm", "--config", "miss\u012bng.conf"),
                    ("--retired", "b\u016bcher.example.com",
                     "--config", "x.conf"))
                # Names of files and status words.
                self.assertEqual(text[0], 1)
                self.assertIn("invent<U+0101>r-<U+4E2D>.csv", text[1])
                self.assertIn("Mothb<U+0101>lled<U+2026>", text[1])
                self.assertEqual(document[0], 1)
                self.assertIn(path, json.loads(document[1])["source"])
                # Messages on stderr.
                self.assertEqual(missing[0], 2)
                self.assertIn("miss<U+012B>ng.conf", missing[2])
                self.assertEqual(refused[:2], (2, ""))
                self.assertIn("xn--", refused[2])

    def test_names_from_the_file_system_that_are_no_text(self):
        # On some systems a file name can hold bytes that are no text. They
        # arrive as single surrogates, which no encoding accepts.
        code, out, err = run_cli("--retired", "old-crm",
                                 "--config", "x\udcff.conf")
        self.assertEqual(code, 2)
        self.assertIn("x<U+DCFF>.conf", out)
        self.assertIn("x<U+DCFF>.conf", err)


if __name__ == "__main__":
    unittest.main()
