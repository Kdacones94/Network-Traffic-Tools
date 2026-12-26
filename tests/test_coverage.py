#!/usr/bin/env python3
"""Tests for coverage.py."""
import unittest

import coverage


class TestCoverage(unittest.TestCase):
    def test_build_report(self):
        audit = [{"status": "READY", "path": "x.csv", "rules": "R1", "wave": 1, "how_to_get": ""}]
        rep = coverage.build_coverage_report(audit)
        self.assertIsInstance(rep, dict)
        self.assertIn("answered", rep)

    def test_format_markdown_runs(self):
        audit = [{"status": "READY", "path": "x.csv", "rules": "R1", "wave": 1, "how_to_get": ""}]
        rep = coverage.build_coverage_report(audit)
        md = coverage.format_coverage_markdown(rep)
        self.assertIsInstance(md, str)
        self.assertIn("Answered", md)


if __name__ == "__main__":
    unittest.main()
