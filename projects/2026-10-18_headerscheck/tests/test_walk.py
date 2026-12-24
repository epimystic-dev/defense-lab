"""A scan enters every real folder once and hears of each one that it cannot list."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from headerscheck import _walk


class WalkTest(unittest.TestCase):
    def setUp(self):
        self.top = os.path.realpath(tempfile.mkdtemp(prefix="headerscheck_walk_"))
        self.addCleanup(shutil.rmtree, self.top, ignore_errors=True)
        for name in ("a/f.txt", "a/b/g.txt", "c/h.txt"):
            path = self.path(name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="ascii"):
                pass

    def path(self, name):
        return os.path.join(self.top, *name.split("/"))

    def walk(self, top=None):
        """The files found, and the name and kind of each error."""
        found, errors = [], []
        for root, dirs, files in _walk.walk(top or self.top, errors.append):
            dirs.sort()  # the order of a listing depends on the system
            found += [os.path.relpath(os.path.join(root, name), self.top).replace(os.sep, "/")
                      for name in files]
        return sorted(found), [(os.path.basename(e.filename), type(e)) for e in errors]

    def refuse(self, folder, error):
        """Let the listing of one folder fail, whoever runs the tests."""
        real = os.scandir

        def scandir(path="."):
            if os.path.abspath(path) == self.path(folder):
                raise error(13, "refused", path)
            return real(path)

        return mock.patch.object(os, "scandir", scandir)

    def test_a_plain_tree(self):
        self.assertEqual(self.walk(), (["a/b/g.txt", "a/f.txt", "c/h.txt"], []))

    def test_a_locked_folder_is_reported_and_the_others_are_read(self):
        with self.refuse("a/b", PermissionError):
            self.assertEqual(self.walk(), (["a/f.txt", "c/h.txt"], [("b", PermissionError)]))
        with self.refuse("a", PermissionError):
            self.assertEqual(self.walk(self.path("a")), ([], [("a", PermissionError)]))

    def test_without_a_handler_the_other_folders_are_read(self):
        with self.refuse("a/b", PermissionError):
            found = [name for _root, _dirs, files in _walk.walk(self.top, None) for name in files]
        self.assertEqual(sorted(found), ["f.txt", "h.txt"])

    def test_a_folder_that_is_not_found_is_reported_unless_it_is_a_junction(self):
        with self.refuse("a/b", FileNotFoundError):
            self.assertEqual(self.walk(), (["a/f.txt", "c/h.txt"], [("b", FileNotFoundError)]))
            with mock.patch.object(_walk, "_is_junction", lambda path: path == self.path("a/b")):
                self.assertEqual(self.walk(), (["a/f.txt", "c/h.txt"], []))
        missing = self.path("nothing")
        self.assertEqual(self.walk(missing), ([], [("nothing", FileNotFoundError)]))

    def test_a_folder_that_leads_back_is_not_entered_again(self):
        # Stands for a junction on Windows: c is another name for a.
        real = os.path.realpath
        with mock.patch.object(_walk, "_is_junction", lambda path: path == self.path("c")), \
                mock.patch.object(os.path, "realpath", lambda path: self.path("a")
                                  if path == self.path("c") else real(path)):
            self.assertEqual(self.walk(), (["a/b/g.txt", "a/f.txt"], []))

    def test_folders_that_the_caller_leaves_out(self):
        found = []
        for _root, dirs, files in _walk.walk(self.top, self.fail):
            dirs[:] = [name for name in dirs if name != "b"]
            found += files
        self.assertEqual(sorted(found), ["f.txt", "h.txt"])

    @unittest.skipUnless(os.name == "nt", "junctions exist on Windows only")
    def test_real_junctions(self):
        os.mkdir(self.path("gone"))
        for link, target in (("a/self", "a"), ("a/b/top", "."), ("dead", "gone")):
            subprocess.run(["cmd", "/c", "mklink", "/J", self.path(link),
                            os.path.normpath(self.path(target))],
                           check=True, stdout=subprocess.DEVNULL)
            self.addCleanup(os.rmdir, self.path(link))
        os.rmdir(self.path("gone"))
        self.assertEqual(self.walk(), (["a/b/g.txt", "a/f.txt", "c/h.txt"], []))

    @unittest.skipUnless(os.name == "nt", "other systems open such a folder")
    def test_a_name_that_windows_cannot_open(self):
        for name in ("a/dot.", "a/b.", "a/space "):  # Windows would open a/b for "a/b."
            folder = "\\\\?\\" + self.path(name)
            os.mkdir(folder)
            self.addCleanup(os.rmdir, folder)
        found, errors = self.walk()
        self.assertEqual(found, ["a/b/g.txt", "a/f.txt", "c/h.txt"])
        self.assertEqual(sorted(errors), [("b.", FileNotFoundError), ("dot.", FileNotFoundError),
                                          ("space ", FileNotFoundError)])


if __name__ == "__main__":
    unittest.main()
