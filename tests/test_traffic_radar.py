#!/usr/bin/env python3
"""Tests for traffic_radar.py (collector)."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import traffic_radar as tr


class TestTrafficRadar(unittest.TestCase):
    def test_flatten_and_extract(self):
        payload = {"result": {"events": [{"id": 1, "asn": 64512}, {"id": 2}]}}
        recs = tr.extract_records(payload, "result.events")
        self.assertEqual(len(recs), 2)
        flat = tr.flatten_record(recs[0])
        self.assertIn("id", flat)
        self.assertEqual(flat["id"], "1")

    def test_append_csv_schema_evolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "out.csv"
            n1 = tr.append_csv_rows(p, [{"a": "1", "b": "2"}])
            n2 = tr.append_csv_rows(p, [{"a": "3", "c": "4"}])
            self.assertEqual(n1, 1)
            self.assertEqual(n2, 1)
            text = p.read_text()
            self.assertIn("a", text)
            self.assertIn("c", text)

    def test_build_request_dry_run_params(self):
        req = tr.build_request("https://example.com/api", params={"limit": 10, "ip": "1.2.3.4"})
        self.assertIn("limit=10", req.full_url)
        self.assertIn("ip=1.2.3.4", req.full_url)

    def test_parse_kv_params(self):
        parsed = tr._parse_kv_params(["ip=203.0.113.1", "limit=50", "bad"])
        self.assertEqual(parsed["ip"], "203.0.113.1")
        self.assertEqual(parsed["limit"], "50")
        self.assertNotIn("bad", parsed)

    def test_load_env_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            env.write_text("FOO=bar\n# comment\nBAZ=qux\n")
            with patch.dict("os.environ", {}, clear=False):
                tr.load_env_file(env)
                import os
                self.assertEqual(os.environ.get("FOO"), "bar")


if __name__ == "__main__":
    unittest.main()
