#!/usr/bin/env python3
"""Tests for mitre_mapping.py."""
import unittest

import mitre_mapping as mm


class TestMitreMapping(unittest.TestCase):
    def test_catalog_has_entries(self):
        self.assertGreater(len(mm.MITRE_CATALOG), 5)
        self.assertIn("BGP-01", mm.MITRE_CATALOG)

    def test_map_finding(self):
        f = {"rule_id": "BGP-01", "severity": "high"}
        mapped = mm.map_finding_to_mitre(f)
        self.assertIn("mitre", mapped)
        self.assertEqual(mapped["mitre"]["tactic"], "Initial Access")

    def test_aggregate(self):
        findings = [
            {"rule_id": "BGP-01"},
            {"rule_id": "BGP-01"},
            {"rule_id": "BOT-01"},
        ]
        agg = mm.aggregate_by_tactic(findings)
        self.assertIn("Initial Access", agg["tactic_counts"])
        self.assertGreaterEqual(agg["tactic_counts"]["Initial Access"], 2)
        self.assertTrue(any(t[0] == "T1190" for t in agg["top_techniques"]))

    def test_hardening(self):
        tips = mm.hardening_for_tactic("Initial Access")
        self.assertGreater(len(tips), 0)

    def test_ascii_graph(self):
        lines = mm.ascii_tactic_graph({"Initial Access": 5, "Reconnaissance": 2})
        self.assertEqual(len(lines), 2)
        self.assertTrue(any("Initial Access" in l for l in lines))


if __name__ == "__main__":
    unittest.main()
