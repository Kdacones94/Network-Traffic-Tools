#!/usr/bin/env python3
"""Tests for rule_engine.py."""
import tempfile
import unittest
from pathlib import Path

import rule_engine as re


class TestRuleEngine(unittest.TestCase):
    def test_helpers(self):
        self.assertEqual(re.safe_int("10"), 10)
        self.assertEqual(re.safe_int("bad", 5), 5)
        self.assertTrue(re.is_private_or_bogon("10.0.0.1"))
        self.assertFalse(re.is_private_or_bogon("8.8.8.8"))
        self.assertEqual(re.levenshtein("kitten", "sitting"), 3)
        self.assertGreaterEqual(re.shannon_entropy("aaaa"), 0)

    def test_make_finding(self):
        f = re.make_finding("TEST-01", 1, "title", "high", "alert", "summary", {"k": "v"})
        self.assertEqual(f["rule_id"], "TEST-01")
        self.assertEqual(f["severity"], "high")
        self.assertIn("evidence", f)

    def test_run_demo(self):
        findings = re.run_demo()
        self.assertGreater(len(findings), 0)

    def test_audit_missing_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = re.audit_data_dir(Path(tmp))
            self.assertTrue(any(a["status"] != "READY" for a in audit))

    def test_evaluate_all_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = re.evaluate_all(tmp)
            self.assertIsInstance(findings, list)


if __name__ == "__main__":
    unittest.main()
