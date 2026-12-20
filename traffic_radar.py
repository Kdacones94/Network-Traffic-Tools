#!/usr/bin/env python3
"""
Traffic Signal Collector (Importable Module & CLI)
----------------------------------------------------
Requests external threat-intel, BGP, CT, and Cloudflare Radar APIs defined in
`providers.json` and appends each response to its own `data/<provider>/<endpoint>.csv`
with automatic header expansion as new JSON fields appear.

Can be imported directly (e.g., `import traffic_radar; traffic_radar.run_suite(...)`)
or executed from the CLI (`python3 traffic_radar.py run-suite --suite radar-ai`).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

__all__ = [
    "DEFAULT_PROVIDERS_PATH",
    "DEFAULT_DATA_DIR",
    "load_env_file",
    "load_config",
    "flatten_record",
    "extract_records",
    "append_csv_rows",
    "build_request",
    "run_endpoint",
    "run_suite",
    "build_parser",
    "main",
]

DEFAULT_PROVIDERS_PATH = Path(__file__).with_name("providers.json")
DEFAULT_DATA_DIR = Path("data")


def load_env_file(env_path: Path = Path(".env")) -> None:
    """Populate os.environ from a simple KEY=VALUE .env file without overwriting existing vars."""
    if not env_path.exists():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            os.environ.setdefault(key, val)
    except OSError:
        return


def load_config(config_path: Union[str, Path] = DEFAULT_PROVIDERS_PATH) -> Dict[str, Any]:
    """Load and return the providers.json configuration dictionary."""
    path = Path(config_path)
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid providers config in {path}: expected top-level object.")
    return data


def flatten_record(obj: Any, prefix: str = "", out: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Flatten nested JSON objects/lists into a single-level string dictionary for CSV storage."""
    if out is None:
        out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}_{k}" if prefix else str(k)
            flatten_record(v, key, out)
    elif isinstance(obj, list):
        out[prefix or "items"] = json.dumps(obj, ensure_ascii=False)
    else:
        out[prefix or "value"] = "" if obj is None else str(obj)
    return out


def extract_records(payload: Any, record_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Extract a list of record dicts from an API JSON payload using an optional dot-path."""
    current = payload
    if record_path:
        for part in record_path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return []
    if isinstance(current, list):
        return [item if isinstance(item, dict) else {"value": item} for item in current]
    if isinstance(current, dict):
        return [current]
    return [{"value": current}]


def append_csv_rows(csv_path: Union[str, Path], rows: Iterable[Dict[str, str]]) -> int:
    """
    Append rows to `csv_path`, expanding the CSV header if new columns appear.
    Returns the number of rows written.
    """
    path = Path(csv_path)
    row_list = list(rows)
    if not row_list:
        return 0

    path.parent.mkdir(parents=True, exist_ok=True)
    existing_rows: List[Dict[str, str]] = []
    existing_fields: List[str] = []

    if path.exists() and path.stat().st_size > 0:
        with path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            existing_fields = list(reader.fieldnames or [])
            existing_rows = list(reader)

    new_fields: List[str] = list(existing_fields)
    for row in row_list:
        for key in row.keys():
            if key not in new_fields:
                new_fields.append(key)

    header_expanded = existing_fields != new_fields
    if header_expanded and existing_rows:
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=new_fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(existing_rows)
            writer.writerows(row_list)
    else:
        write_header = not path.exists() or path.stat().st_size == 0
        with path.open("a", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=new_fields, extrasaction="ignore")
            if write_header:
                writer.writeheader()
            writer.writerows(row_list)

    return len(row_list)


def build_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    body: Optional[Dict[str, Any]] = None,
) -> urllib.request.Request:
    """Construct a urllib Request with optional query parameters and JSON body."""
    final_url = url
    if params:
        encoded = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        if encoded:
            sep = "&" if "?" in final_url else "?"
            final_url = f"{final_url}{sep}{encoded}"

    req_headers = {"User-Agent": "TrafficSignalCollector/1.0", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)

    data_bytes: Optional[bytes] = None
    if body is not None:
        data_bytes = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    return urllib.request.Request(final_url, data=data_bytes, headers=req_headers, method=method.upper())


def run_endpoint(
    provider_name: str,
    endpoint_name: str,
    config: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, Any]] = None,
    custom_url: Optional[str] = None,
    data_dir: Union[str, Path] = DEFAULT_DATA_DIR,
    dry_run: bool = False,
    timeout: int = 20,
) -> Dict[str, Any]:
    """
    Execute a single provider/endpoint request (or ad-hoc custom URL) and append
    flattened records to `data/<provider>/<endpoint>.csv`.
    """
    cfg = config if config is not None else load_config()
    providers = cfg.get("providers", {})
    provider_cfg = providers.get(provider_name, {})
    endpoints = provider_cfg.get("endpoints", {})
    endpoint_cfg = endpoints.get(endpoint_name, {})

    base_url = (provider_cfg.get("base_url") or "").rstrip("/")
    path = endpoint_cfg.get("path", "")
    url = custom_url or f"{base_url}{path}"
    if not url:
        raise ValueError(f"No URL resolved for {provider_name}/{endpoint_name}")

    method = str(endpoint_cfg.get("method", "GET")).upper()
    merged_params: Dict[str, Any] = dict(endpoint_cfg.get("default_params") or {})
    if params:
        merged_params.update(params)

    headers: Dict[str, str] = dict(provider_cfg.get("headers") or {})
    auth_cfg = provider_cfg.get("auth") or {}
    auth_type = auth_cfg.get("type")
    if auth_type == "bearer":
        token = os.environ.get(auth_cfg.get("env", ""), "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
    elif auth_type == "header":
        header_name = auth_cfg.get("header_name", "X-API-Key")
        token = os.environ.get(auth_cfg.get("env", ""), "")
        if token:
            headers[header_name] = token

    csv_path = Path(data_dir) / provider_name / f"{endpoint_name}.csv"
    fetched_at = datetime.now(timezone.utc).isoformat()

    if dry_run:
        req = build_request(url, method=method, headers=headers, params=merged_params)
        return {
            "provider": provider_name,
            "endpoint": endpoint_name,
            "url": req.full_url,
            "method": method,
            "csv_path": str(csv_path),
            "dry_run": True,
            "rows_written": 0,
        }

    req = build_request(url, method=method, headers=headers, params=merged_params)
    status_code = 200
    raw_text = ""

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status_code = getattr(resp, "status", 200)
            raw_text = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        raw_text = exc.read().decode("utf-8", errors="replace")
        # GreyNoise community API returns 404 for unseen/non-scanner IPs.
        if provider_name == "greynoise" and status_code == 404:
            row = {
                "fetched_at_utc": fetched_at,
                "http_status": "404",
                "classification": "unseen",
                "riot": "false",
                "raw_body": raw_text[:500],
            }
            if params:
                for k, v in params.items():
                    row.setdefault(f"param_{k}", str(v))
            written = append_csv_rows(csv_path, [row])
            return {
                "provider": provider_name,
                "endpoint": endpoint_name,
                "url": req.full_url,
                "status": status_code,
                "csv_path": str(csv_path),
                "rows_written": written,
            }
        raise RuntimeError(f"HTTP {status_code} from {req.full_url}: {raw_text[:300]}") from exc

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError:
        payload = {"raw_text": raw_text}

    record_path = endpoint_cfg.get("record_path")
    records = extract_records(payload, record_path=record_path)

    flat_rows: List[Dict[str, str]] = []
    for rec in records:
        flat = flatten_record(rec)
        flat["fetched_at_utc"] = fetched_at
        flat["http_status"] = str(status_code)
        for k, v in merged_params.items():
            flat.setdefault(f"param_{k}", str(v))
        flat_rows.append(flat)

    written = append_csv_rows(csv_path, flat_rows)
    return {
        "provider": provider_name,
        "endpoint": endpoint_name,
        "url": req.full_url,
        "status": status_code,
        "csv_path": str(csv_path),
        "rows_written": written,
    }


def run_suite(
    suite_name: str,
    config: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, Any]] = None,
    data_dir: Union[str, Path] = DEFAULT_DATA_DIR,
    dry_run: bool = False,
) -> List[Dict[str, Any]]:
    """Run all provider/endpoint targets grouped under a named suite in providers.json."""
    cfg = config if config is not None else load_config()
    suites = cfg.get("suites", {})
    if suite_name not in suites:
        available = ", ".join(sorted(suites.keys()))
        raise KeyError(f"Unknown suite '{suite_name}'. Available suites: {available}")

    results: List[Dict[str, Any]] = []
    for target in suites[suite_name]:
        provider = target["provider"]
        endpoint = target["endpoint"]
        target_params = dict(target.get("params") or {})
        if params:
            target_params.update(params)
        results.append(
            run_endpoint(
                provider_name=provider,
                endpoint_name=endpoint,
                config=cfg,
                params=target_params,
                data_dir=data_dir,
                dry_run=dry_run,
            )
        )
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Collect traffic & threat-intel signals into per-endpoint CSVs.")
    parser.add_argument("--config", default=str(DEFAULT_PROVIDERS_PATH), help="Path to providers.json.")
    parser.add_argument("--data-dir", default=str(DEFAULT_DATA_DIR), help="Output root directory for CSVs.")
    parser.add_argument("--dry-run", action="store_true", help="Print resolved URLs without sending requests.")

    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Run a single provider endpoint.")
    run_cmd.add_argument("--provider", required=True)
    run_cmd.add_argument("--endpoint", required=True)
    run_cmd.add_argument("--url", default="", help="Optional override URL for ad-hoc requests.")
    run_cmd.add_argument("--param", action="append", default=[], help="Query param in key=value form.")

    suite_cmd = sub.add_parser("run-suite", help="Run a named suite from providers.json.")
    suite_cmd.add_argument("--suite", required=True)
    suite_cmd.add_argument("--param", action="append", default=[], help="Query param override in key=value form.")

    sub.add_parser("list", help="List configured providers and suites.")
    return parser


def _parse_kv_params(pairs: Sequence[str]) -> Dict[str, str]:
    parsed: Dict[str, str] = {}
    for item in pairs:
        if "=" in item:
            k, v = item.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def main(argv: Optional[Sequence[str]] = None) -> int:
    load_env_file()
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(args.config)

    if args.command == "list":
        print(json.dumps({
            "providers": {k: sorted((v.get("endpoints") or {}).keys()) for k, v in (cfg.get("providers") or {}).items()},
            "suites": sorted((cfg.get("suites") or {}).keys()),
        }, indent=2))
        return 0

    kv = _parse_kv_params(args.param)
    if args.command == "run":
        res = run_endpoint(
            provider_name=args.provider,
            endpoint_name=args.endpoint,
            config=cfg,
            params=kv,
            custom_url=args.url or None,
            data_dir=args.data_dir,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "run-suite":
        res_list = run_suite(
            suite_name=args.suite,
            config=cfg,
            params=kv,
            data_dir=args.data_dir,
            dry_run=args.dry_run,
        )
        print(json.dumps(res_list, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())