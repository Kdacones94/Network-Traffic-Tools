#!/usr/bin/env python3
"""
Traffic Signal Collector (Importable Module & CLI)
----------------------------------------------------
Requests external threat-intel, BGP, CT, and Cloudflare Radar APIs defined in
`providers.json` and appends each response to its own `data/<provider>/<endpoint>.csv`
with pagination support for large result sets.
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

DEFAULT_PROVIDERS_PATH = Path(__file__).with_name("providers.json")
DEFAULT_DATA_DIR = Path("data")

def load_env_file(env_path: Path = Path(".env")) -> None:
    if not env_path.exists():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))
    except OSError:
        return

def load_config(config_path: Union[str, Path] = DEFAULT_PROVIDERS_PATH) -> Dict[str, Any]:
    path = Path(config_path)
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid providers config in {path}")
    return data

def flatten_record(obj: Any, prefix: str = "", out: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    if out is None:
        out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten_record(v, f"{prefix}{k}." if prefix else f"{k}.", out)
    elif isinstance(obj, list):
        out[prefix.rstrip(".") or "list"] = json.dumps(obj)
    else:
        out[prefix.rstrip(".") or "value"] = "" if obj is None else str(obj)
    return out

def extract_records(payload: Any, record_path: Optional[str] = None) -> List[Dict[str, Any]]:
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

def _paginate_endpoint(url, method, headers, base_params, endpoint_cfg, timeout, max_pages=50):
    """Yield records across pages when pagination is configured; otherwise single request."""
    pag = endpoint_cfg.get("pagination") or {}
    record_path = endpoint_cfg.get("record_path")
    if not pag:
        req = build_request(url, method=method, headers=headers, params=base_params)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"raw_text": raw}
        for rec in extract_records(payload, record_path):
            yield rec
        return
    ptype = pag.get("type", "offset")
    limit = int(pag.get("limit", 500))
    limit_param = pag.get("limit_param", "limit")
    offset = page = 0
    cursor = None
    while page < max_pages:
        params = dict(base_params)
        params[limit_param] = limit
        if ptype == "offset":
            params[pag.get("offset_param", "offset")] = offset
        elif ptype == "page":
            params[pag.get("page_param", "page")] = page + 1
        elif ptype == "cursor" and cursor:
            params[pag.get("cursor_param", "cursor")] = cursor
        req = build_request(url, method=method, headers=headers, params=params)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            break
        records = extract_records(payload, record_path)
        if not records:
            break
        for rec in records:
            yield rec
        page += 1
        if ptype == "offset":
            offset += limit
            if len(records) < limit:
                break
        elif ptype == "page":
            if len(records) < limit:
                break
        elif ptype == "cursor":
            cur = payload
            for part in pag.get("cursor_path", "next").split("."):
                cur = cur.get(part) if isinstance(cur, dict) else None
            cursor = cur if isinstance(cur, str) else None
            if not cursor:
                break
        else:
            break

def append_csv_rows(csv_path: Union[str, Path], rows: Iterable[Dict[str, str]]) -> int:
    path = Path(csv_path)
    row_list = list(rows)
    if not row_list:
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    existing_fields: List[str] = []
    if path.exists() and path.stat().st_size > 0:
        with path.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            existing_fields = list(reader.fieldnames or [])
    all_fields = list(existing_fields)
    for row in row_list:
        for k in row:
            if k not in all_fields:
                all_fields.append(k)
    mode = "a" if path.exists() and path.stat().st_size > 0 else "w"
    with path.open(mode, encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=all_fields, extrasaction="ignore")
        if mode == "w":
            writer.writeheader()
        writer.writerows(row_list)
    return len(row_list)

def build_request(url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None,
                  params: Optional[Dict[str, Any]] = None, body: Optional[Any] = None) -> urllib.request.Request:
    final_url = url
    if params and method.upper() == "GET":
        encoded = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None}, doseq=True)
        sep = "&" if "?" in final_url else "?"
        final_url = f"{final_url}{sep}{encoded}"
    req_headers = {"User-Agent": "TrafficSignalCollector/1.0", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data_bytes = None
    if body is not None:
        data_bytes = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    return urllib.request.Request(final_url, data=data_bytes, headers=req_headers, method=method.upper())

def run_endpoint(provider_name: str, endpoint_name: str, config: Optional[Dict[str, Any]] = None,
                 params: Optional[Dict[str, Any]] = None, custom_url: Optional[str] = None,
                 data_dir: Union[str, Path] = DEFAULT_DATA_DIR, dry_run: bool = False, timeout: int = 20) -> Dict[str, Any]:
    cfg = config if config is not None else load_config()
    providers = cfg.get("providers", {})
    provider_cfg = providers.get(provider_name, {})
    endpoints = provider_cfg.get("endpoints", {})
    endpoint_cfg = endpoints.get(endpoint_name, {})
    base_url = (provider_cfg.get("base_url") or "").rstrip("/")
    path = endpoint_cfg.get("path", "")
    url = custom_url or f"{base_url}{path}"
    if not url:
        raise ValueError(f"No URL for {provider_name}/{endpoint_name}")
    method = str(endpoint_cfg.get("method", "GET")).upper()
    merged_params = dict(endpoint_cfg.get("default_params") or {})
    if params:
        merged_params.update(params)
    headers = dict(provider_cfg.get("headers") or {})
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
            "provider": provider_name, "endpoint": endpoint_name,
            "resolved_url": req.full_url, "method": method,
            "would_write_to": str(csv_path), "dry_run": True,
            "note": "No request sent and no CSV written.", "params": merged_params,
        }
    try:
        flat_rows = []
        for rec in _paginate_endpoint(url, method, headers, merged_params, endpoint_cfg, timeout):
            flat = flatten_record(rec)
            flat["fetched_at_utc"] = fetched_at
            flat["http_status"] = "200"
            for k, v in merged_params.items():
                flat.setdefault(f"param_{k}", str(v))
            flat_rows.append(flat)
            if len(flat_rows) >= 500:
                append_csv_rows(csv_path, flat_rows)
                flat_rows.clear()
        written = append_csv_rows(csv_path, flat_rows) if flat_rows else 0
        return {
            "provider": provider_name, "endpoint": endpoint_name, "url": url,
            "status": 200, "csv_path": str(csv_path), "rows_written": written,
            "paginated": bool(endpoint_cfg.get("pagination")),
        }
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        raw_text = exc.read().decode("utf-8", errors="replace")
        if provider_name == "greynoise" and status_code == 404:
            row = {"fetched_at_utc": fetched_at, "http_status": "404", "classification": "unseen", "riot": "false", "raw_body": raw_text[:500]}
            written = append_csv_rows(csv_path, [row])
            return {"provider": provider_name, "endpoint": endpoint_name, "url": url, "status": status_code, "csv_path": str(csv_path), "rows_written": written}
        raise RuntimeError(f"HTTP {status_code} from {url}: {raw_text[:300]}") from exc

def run_suite(suite_name: str, config: Optional[Dict[str, Any]] = None, params: Optional[Dict[str, Any]] = None,
              data_dir: Union[str, Path] = DEFAULT_DATA_DIR, dry_run: bool = False) -> List[Dict[str, Any]]:
    cfg = config if config is not None else load_config()
    suites = cfg.get("suites", {})
    if suite_name not in suites:
        raise KeyError(f"Unknown suite '{suite_name}'. Available: {', '.join(sorted(suites))}")
    results = []
    for target in suites[suite_name]:
        results.append(run_endpoint(
            provider_name=target["provider"], endpoint_name=target["endpoint"],
            config=cfg, params={**dict(target.get("params") or {}), **(params or {})},
            data_dir=data_dir, dry_run=dry_run,
        ))
    return results

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Collect traffic & threat-intel signals into per-endpoint CSVs.")
    parser.add_argument("--config", default=str(DEFAULT_PROVIDERS_PATH))
    parser.add_argument("--data-dir", default=str(DEFAULT_DATA_DIR))
    parser.add_argument("--dry-run", action="store_true", help="Print resolved URLs without sending requests.")
    sub = parser.add_subparsers(dest="command", required=True)
    run_cmd = sub.add_parser("run", help="Run a single provider endpoint.")
    run_cmd.add_argument("--provider", required=True)
    run_cmd.add_argument("--endpoint", required=True)
    run_cmd.add_argument("--url", default="")
    run_cmd.add_argument("--param", action="append", default=[])
    run_cmd.add_argument("--dry-run", action="store_true")
    suite_cmd = sub.add_parser("run-suite", help="Run a named suite from providers.json.")
    suite_cmd.add_argument("--suite", required=True)
    suite_cmd.add_argument("--param", action="append", default=[])
    suite_cmd.add_argument("--dry-run", action="store_true")
    sub.add_parser("list", help="List configured providers and suites.")
    return parser

def _parse_kv_params(pairs: Sequence[str]) -> Dict[str, str]:
    parsed = {}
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
    kv = _parse_kv_params(getattr(args, "param", []) or [])
    dry = getattr(args, "dry_run", False)
    if args.command == "run":
        res = run_endpoint(args.provider, args.endpoint, config=cfg, params=kv, custom_url=args.url or None, data_dir=args.data_dir, dry_run=dry)
        print(json.dumps(res, indent=2))
        if dry:
            print("\n[dry-run] No network request was made.")
        return 0
    if args.command == "run-suite":
        res_list = run_suite(args.suite, config=cfg, params=kv, data_dir=args.data_dir, dry_run=dry)
        print(json.dumps(res_list, indent=2))
        if dry:
            print("\n[dry-run] No network requests were made.")
        return 0
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
