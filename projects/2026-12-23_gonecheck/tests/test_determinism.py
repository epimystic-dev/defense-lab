"""The same input gives the same bytes, on every day and in every run."""

from __future__ import annotations

import os
import unittest
from concurrent.futures import ThreadPoolExecutor

from tests.support import (
    PROJECT, Case, key_line, run_batch, run_in_project, run_process,
)

from tests.test_examples import AUDIT, BEFORE, GONE, LIVE, NOTE, TODAY


# A clock that cannot be read.
NO_CLOCK = '''
import datetime, time

def refuse(*args, **kwargs):
    raise RuntimeError("the clock was read")

class Date(datetime.date):
    today = refuse

class DateTime(datetime.datetime):
    today = now = utcnow = refuse

real = {name: getattr(time, name) for name in (
    "localtime", "gmtime", "ctime", "strftime", "asctime")}

def only_with(name, count):
    def call(*args):
        if len(args) < count:
            refuse()
        return real[name](*args)
    return call

datetime.date, datetime.datetime = Date, DateTime
for name in ("time", "time_ns", "monotonic", "perf_counter"):
    setattr(time, name, refuse)
for name, count in (("localtime", 1), ("gmtime", 1), ("ctime", 1),
                    ("asctime", 1), ("strftime", 2)):
    setattr(time, name, only_with(name, count))
'''


class DeterminismTests(Case):
    RUNS = (
        LIVE,
        NOTE + GONE + BEFORE + TODAY,
        NOTE + GONE,
        AUDIT + ("--strict",),
        ("--retired", "b1.example.org,b1,192.0.2.9,crm-z,crm-y,crm-x",
         "--retired", "a1.example.net", "--retired", "c1", *LIVE[2:],
         "--disable", "GONE-004", "--disable", "GONE-003"),
    )

    def test_every_hash_seed_and_every_repetition(self):
        """Nothing depends on the order of a set or on an earlier run."""
        runs = [argv + extra for argv in self.RUNS
                for extra in ((), ("--json",))]
        def look(seed):
            return run_batch(runs + runs if seed == "0" else runs, cwd=PROJECT,
                             env={"PYTHONHASHSEED": seed})

        seeds = ("0", "1", "2", "3")
        with ThreadPoolExecutor(max_workers=4) as pool:
            first, *others = pool.map(look, seeds)
        self.assertEqual(first[:len(runs)], first[len(runs):])
        for _, out, _ in first:
            self.assertNotEqual(out, "")
        for seed, again in zip(seeds[1:], others):
            for argv, expected, found in zip(runs, first, again):
                with self.subTest(seed=seed, argv=argv):
                    self.assertEqual(found, expected)

    def test_two_processes_write_the_same_bytes(self):
        one, two = run_in_project(*LIVE), run_process(*LIVE)
        self.assertNotEqual(one.stdout, b"", one.stderr)
        self.assertEqual((one.returncode, one.stdout, one.stderr),
                         (two.returncode, two.stdout, two.stderr))

    def test_no_result_depends_on_the_day(self):
        """The clock is never read, not even where a date is missing."""
        self.write(
            "Name,Status,Expires\nold-crm,Active,2001-01-01\n"
            "old-crm,Active,2999-01-01\nold-crm,Active,2026-12-23\n",
            "list.csv", on_disk=True)
        self.write(key_line("old-crm", "expiry-time=\"20010101\"")
                   + key_line("old-crm", "expiry-time=\"29990101\""), "keys",
                   on_disk=True)
        dates = ("--retired", "old-crm", "--list", os.path.abspath("list.csv"),
                 "--logins", os.path.abspath("keys"))
        runs = self.RUNS + (dates, dates + TODAY, dates + ("--json",))
        with ThreadPoolExecutor(max_workers=2) as pool:
            usual, without = pool.map(
                lambda before: run_batch(runs, before=before, cwd=PROJECT),
                ("", NO_CLOCK))
        self.assertEqual(len(usual), len(without))
        for argv, expected, found in zip(runs, usual, without):
            with self.subTest(argv=argv):
                self.assertNotEqual(expected[1], "")
                self.assertEqual(found, expected)


if __name__ == "__main__":
    unittest.main()
