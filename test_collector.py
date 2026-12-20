#!/usr/bin/env python3
"""Unit tests for traffic_radar.py using mocked HTTP responses."""

import csv
import tempfile
import unittest
from pathlib import Path

import traffic_radar as tr


class TrafficRadarTests(unittest.TestCase):
    def setUp(self) -> None:
        self.providers = {
            "cloudflare_radar": {
                "base_url": "https://api.cloudflare.com/client/v4",
                "auth": {"type": "none"},
                "endpoints": {
                    "ai_bots_summary": {
                        "method": "GET",
                        "path": "/radar/ai/bots/summary/{dimension}",
                        "defaults": {"dimension": "USER_AGENT", "dateRange": "7d"},
                    },
                    "bots_list": {
                        "method": "GET",
                        "path": "/radar/bots",
                        "records_path": "result.bots",
                    },
                },
            },
            "greynoise": {
                "base_url": "https://api.greynoise.io/v3",
                "auth": {"type": "none"},
                "treat_404_as_signal": True,
                "endpoints": {
                    "community_ip": {
                        "method": "GET",
                        "path": "/community/{ip}",
                        "required_params": ["ip"],
                    }
                },
            },
        }

    def test_append_and_schema_evolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)

            def fake_http_1(**_kwargs):
                return 200, {"success": True, "result": {"summary_0": {"GPTBot": "30.5"}}}

            def fake_http_2(**_kwargs):
                return 200, {
                    "success": True,
                    "result": {"summary_0": {"GPTBot": "31.2", "ClaudeBot": "22.0"}},
                }

            r1 = tr.fetch_and_store(
                self.providers, "cloudflare_radar", "ai_bots_summary", {}, data_dir, http_fn=fake_http_1
            )
            r2 = tr.fetch_and_store(
                self.providers, "cloudflare_radar", "ai_bots_summary", {}, data_dir, http_fn=fake_http_2
            )

            self.assertEqual(r1["csv_path"], r2["csv_path"])
            csv_file = Path(r1["csv_path"])
            with csv_file.open("r", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))

            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["result.summary_0.GPTBot"], "30.5")
            self.assertEqual(rows[0]["result.summary_0.ClaudeBot"], "")
            self.assertEqual(rows[1]["result.summary_0.ClaudeBot"], "22.0")

    def test_separate_csv_per_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)

            def fake_list(**_kwargs):
                return 200, {"result": {"bots": [{"slug": "gptbot"}, {"slug": "claudebot"}]}}

            def fake_summary(**_kwargs):
                return 200, {"result": {"summary_0": {"GPTBot": "30.5"}}}

            r_list = tr.fetch_and_store(
                self.providers, "cloudflare_radar", "bots_list", {}, data_dir, http_fn=fake_list
            )
            r_sum = tr.fetch_and_store(
                self.providers, "cloudflare_radar", "ai_bots_summary", {}, data_dir, http_fn=fake_summary
            )

            self.assertNotEqual(r_list["csv_path"], r_sum["csv_path"])
            self.assertEqual(r_list["rows_appended"], 2)
            self.assertEqual(r_sum["rows_appended"], 1)

    def test_greynoise_404_recorded_as_signal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)

            def fake_404(**kwargs):
                self.assertTrue(kwargs["treat_404_as_signal"])
                return 404, {"ip": "203.0.113.10", "noise": False, "message": "IP not observed scanning"}

            res = tr.fetch_and_store(
                self.providers, "greynoise", "community_ip", {"ip": "203.0.113.10"}, data_dir, http_fn=fake_404
            )
            self.assertEqual(res["http_status"], 404)
            self.assertEqual(res["rows_appended"], 1)

    def test_custom_endpoint_storage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)

            def fake_custom(**_kwargs):
                return 200, {"data": {"items": [{"id": "a1", "score": 99}, {"id": "a2", "score": 80}]}}

            res = tr.fetch_custom_and_store(
                provider_label="shodan",
                resource_name="host_search",
                method="GET",
                url="https://api.shodan.io/shodan/host/search?query=port:443",
                headers={},
                body_bytes=None,
                records_path="data.items",
                data_dir=data_dir,
                http_fn=fake_custom,
            )
            self.assertEqual(res["rows_appended"], 2)
            self.assertTrue(res["csv_path"].endswith("shodan/host_search.csv"))


if __name__ == "__main__":
    unittest.main()
