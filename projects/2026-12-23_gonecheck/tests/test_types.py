"""The words and the shapes that other programs may rely on."""

from __future__ import annotations

import dataclasses
import unittest

from tests import support  # noqa: F401

from gonecheck import (
    ALL_RULES, Answer, Finding, Rule, ScanResult, Severity, Verdict,
)
from gonecheck.types import InputError


class EnumTests(unittest.TestCase):
    def test_severity(self):
        self.assertEqual(
            {s.name: s.value for s in Severity},
            {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "INFO": "INFO"})

    def test_verdict(self):
        self.assertEqual(
            {v.name: v.value for v in Verdict},
            {"HEALTHY": "healthy", "NEEDS_ATTENTION": "needs-attention",
             "UNHEALTHY": "unhealthy", "UNKNOWN": "unknown"})

    def test_answer(self):
        self.assertEqual(
            sorted(a.value for a in Answer),
            ["cannot tell", "gone", "still live", "switched off"])


class ShapeTests(unittest.TestCase):
    def test_rule(self):
        names = {field.name for field in dataclasses.fields(Rule)}
        self.assertLessEqual(
            {"id", "severity", "title", "says", "hint", "citation"}, names)

    def test_a_rule_cannot_be_changed(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            ALL_RULES[0].severity = Severity.INFO

    def test_finding(self):
        names = {field.name for field in dataclasses.fields(Finding)}
        self.assertLessEqual(
            {"rule_id", "severity", "target", "message", "path", "line"},
            names)

    def test_scan_result_is_a_class(self):
        self.assertIsInstance(ScanResult, type)

    def test_an_input_error_is_an_exception(self):
        self.assertTrue(issubclass(InputError, Exception))


if __name__ == "__main__":
    unittest.main()
