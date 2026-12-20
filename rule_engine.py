#!/usr/bin/env python3
"""
Network Traffic Rule Detection Engine (Waves 1-3 + Interactive TUI)
-------------------------------------------------------------------
Implements the "From Questions to Actionable Network Detections" framework
using zero external dependencies (Python 3.9+ standard library only).

Covers:
  - Wave 1 (External API CSVs): BGP-01, BGP-02, BGP-03, TLS-04, BOT-01, ATK-03, TRIAGE-01
  - Wave 2 (Static / Low-effort): NET-03, NET-05, NET-10, IP-03, HTTP-05, DNS-06
  - Wave 3 (Stateful / Baseline): NET-01, HTTP-04, DNS-01, DNS-04, BOT-05, SCAN-01, ATK-02

Includes:
  - Data Readiness & Missing-Input Audit (inspects data/ directory and reports gaps)
  - Colorful, visual Terminal UI (TUI) with bar charts, directory tree, and interactive menu
  - Built-in `--demo` mode with synthetic Wave 1-3 telemetry

Usage:
  python3 rule_engine.py --tui --demo
  python3 rule_engine.py --tui --data-dir data
  python3 rule_engine.py --data-dir data --output findings.json
  python3 rule_engine.py --data-dir data --audit
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import math
import os
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

__all__ = [
    # Helpers
    "load_csv",
    "safe_int",
    "safe_float",
    "shannon_entropy",
    "is_private_or_bogon",
    "levenshtein",
    "make_finding",
    # Wave 1
    "eval_bgp_01",
    "eval_bgp_02",
    "eval_bgp_03",
    "eval_tls_04",
    "eval_bot_01",
    "eval_atk_03",
    "score_ip_triage_01",
    "eval_triage_01",
    # Wave 2
    "eval_wave2_conn",
    "eval_http_05",
    "eval_dns_06",
    # Wave 3
    "eval_scan_01",
    "eval_dns_wave3",
    "eval_atk_02_beaconing",
    # High-level orchestration & audit
    "EXPECTED_SOURCES",
    "audit_data_dir",
    "run_demo",
    "evaluate_all",
    "main",
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_csv(path: Path) -> List[Dict[str, str]]:
    """Load a CSV file if it exists; return [] otherwise."""
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def is_private_or_bogon(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified
    except ValueError:
        return False


def levenshtein(a: str, b: str) -> int:
    """Simple Levenshtein edit distance for TLS-04 lookalike domain detection."""
    a, b = a.lower(), b.lower()
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def make_finding(
    rule_id: str,
    wave: int,
    title: str,
    severity: str,
    action: str,
    summary: str,
    evidence: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "wave": wave,
        "title": title,
        "severity": severity,
        "action": action,
        "summary": summary,
        "evidence": evidence,
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# Wave 1 Rule Evaluators (External API CSVs)
# ---------------------------------------------------------------------------

def eval_bgp_01(
    hijacks: List[Dict[str, str]],
    leaks: List[Dict[str, str]],
    watched_asns: set[str],
) -> List[Dict[str, Any]]:
    """RULE BGP-01 — Detected Hijack or Route Leak Event."""
    findings = []
    for row in hijacks:
        conf = safe_int(row.get("confidence_score") or row.get("confidence"))
        victim = str(row.get("victim_asns") or row.get("victim_asn") or "")
        hijacker = str(row.get("hijacker_asns") or row.get("hijacker_asn") or "")
        asn_match = any(a in victim or a in hijacker for a in watched_asns if a)
        if conf >= 5 or asn_match:
            findings.append(
                make_finding(
                    "BGP-01", 1, "BGP Hijack Event Detected",
                    "high" if asn_match else "medium", "alert",
                    f"Hijack event (confidence={conf}) involving victim={victim} / hijacker={hijacker}",
                    dict(row),
                )
            )
    for row in leaks:
        involved = str(row.get("involved_asns") or row.get("leak_asn") or "")
        asn_match = any(a in involved for a in watched_asns if a)
        findings.append(
            make_finding(
                "BGP-01", 1, "BGP Route Leak Event Detected",
                "high" if asn_match else "medium", "alert",
                f"Route leak involving ASNs={involved}",
                dict(row),
            )
        )
    return findings


def eval_bgp_02(
    moas_rows: List[Dict[str, str]],
    watched_prefixes: set[str],
) -> List[Dict[str, Any]]:
    """RULE BGP-02 — Multi-Origin AS (MOAS) Conflict."""
    findings = []
    for row in moas_rows:
        prefix = row.get("prefix", "")
        origins_raw = row.get("origins", "")
        origins = [o.strip() for o in origins_raw.replace("[", "").replace("]", "").split(",") if o.strip()]
        if len(set(origins)) > 1 and (not watched_prefixes or prefix in watched_prefixes):
            findings.append(
                make_finding(
                    "BGP-02", 1, "Multi-Origin AS (MOAS) Conflict",
                    "medium", "alert",
                    f"Prefix {prefix} announced by multiple origins: {', '.join(origins)}",
                    {"prefix": prefix, "origins": origins},
                )
            )
    return findings


def eval_bgp_03(rpki_rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """RULE BGP-03 — RPKI / ROA Invalid Announcement."""
    findings = []
    for row in rpki_rows:
        status = (row.get("status") or "").lower().strip()
        prefix = row.get("prefix", "")
        resource = row.get("resource", "")
        if status in ("invalid", "invalid_asn", "invalid_length"):
            findings.append(
                make_finding(
                    "BGP-03", 1, "RPKI / ROA Invalid Announcement",
                    "high", "alert",
                    f"ASN {resource} prefix {prefix} failed RPKI validation ({status})",
                    dict(row),
                )
            )
        elif status == "unknown":
            findings.append(
                make_finding(
                    "BGP-03", 1, "RPKI / ROA Unknown Status",
                    "info", "log",
                    f"ASN {resource} prefix {prefix} has no ROA (status=unknown)",
                    dict(row),
                )
            )
    return findings


def eval_tls_04(
    cert_rows: List[Dict[str, str]],
    brand_domains: List[str],
    owned_domains: set[str],
) -> List[Dict[str, Any]]:
    """RULE TLS-04 — Certificate Transparency Lookalike Burst."""
    findings = []
    if not brand_domains:
        return findings
    brand_labels = [d.lower().split(".")[0] for d in brand_domains]
    for row in cert_rows:
        names = (row.get("name_value") or "").splitlines()
        for raw_name in names:
            name = raw_name.strip().lower().lstrip("*.")
            if not name or name in owned_domains:
                continue
            label = name.split(".")[0]
            for bl in brand_labels:
                dist = levenshtein(label, bl)
                if 0 < dist <= 2:
                    findings.append(
                        make_finding(
                            "TLS-04", 1, "CT Lookalike Certificate Detected",
                            "medium", "alert",
                            f"New cert '{name}' is edit distance {dist} from brand label '{bl}'",
                            {"cert_name": name, "brand": bl, "distance": dist, "issuer": row.get("issuer_name", "")},
                        )
                    )
                    break
    return findings


def eval_bot_01(bot_rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """RULE BOT-01 — AI Bot Purpose & Share Check."""
    findings = []
    for row in bot_rows:
        unverified_share = safe_float(row.get("unverified_share") or row.get("automated_share"))
        delta_7d = safe_float(row.get("delta_7d_pct"))
        if unverified_share > 0.5 or abs(delta_7d) > 20.0:
            findings.append(
                make_finding(
                    "BOT-01", 1, "AI / Automated Bot Traffic Shift",
                    "medium", "report",
                    f"Bot traffic threshold hit (unverified_share={unverified_share:.2f}, delta_7d={delta_7d:.1f}%)",
                    dict(row),
                )
            )
    return findings


def eval_atk_03(
    kev_rows: List[Dict[str, str]],
    inventory_products: set[str],
) -> List[Dict[str, Any]]:
    """RULE ATK-03 — Active CVE Exploitation Watch (CISA KEV)."""
    findings = []
    if not inventory_products:
        return findings
    inv_lower = {p.lower() for p in inventory_products}
    for row in kev_rows:
        product = (row.get("product") or "").lower()
        vendor = (row.get("vendorProject") or "").lower()
        cve = row.get("cveID", "")
        if any(p in product or p in vendor for p in inv_lower):
            findings.append(
                make_finding(
                    "ATK-03", 1, "Active KEV Vulnerability Matches Asset Inventory",
                    "critical", "alert",
                    f"{cve} ({vendor} / {product}) is actively exploited per CISA KEV",
                    {"cveID": cve, "vendor": vendor, "product": product, "dueDate": row.get("dueDate", "")},
                )
            )
    return findings


def score_ip_triage_01(signals: Dict[str, Any]) -> Dict[str, Any]:
    """RULE TRIAGE-01 — Composite Malicious Confidence Score."""
    score = 0
    if safe_int(signals.get("abuseipdb_score")) >= 75:
        score += 35
    if str(signals.get("greynoise_classification", "")).lower() == "malicious":
        score += 30
    if str(signals.get("greynoise_riot", "")).lower() in ("true", "1", "yes"):
        score -= 40
    if safe_int(signals.get("otx_pulse_count")) >= 1:
        score += 20
    if safe_int(signals.get("vt_malicious_engines")) >= 3:
        score += 30
    if str(signals.get("urlhaus_query_status", "")).lower() == "ok":
        score += 35

    if score >= 60:
        verdict, severity = "high_confidence_malicious", "high"
    elif score >= 30:
        verdict, severity = "suspicious_enrich_and_watch", "medium"
    else:
        verdict, severity = "low_risk_or_noise", "info"

    return {"score": score, "verdict": verdict, "severity": severity}


def eval_triage_01(data_dir: Path) -> List[Dict[str, Any]]:
    """Correlate per-IP signals across all collector CSVs."""
    by_ip: Dict[str, Dict[str, Any]] = defaultdict(dict)

    for row in load_csv(data_dir / "abuseipdb" / "check_ip.csv"):
        ip = row.get("ipAddress") or row.get("ip")
        if ip:
            by_ip[ip]["abuseipdb_score"] = row.get("abuseConfidenceScore", 0)
    for row in load_csv(data_dir / "greynoise" / "community_ip.csv"):
        ip = row.get("ip")
        if ip:
            by_ip[ip]["greynoise_classification"] = row.get("classification", "")
            by_ip[ip]["greynoise_riot"] = row.get("riot", False)
    for row in load_csv(data_dir / "alienvault_otx" / "ip_general.csv"):
        ip = row.get("indicator") or row.get("ip")
        if ip:
            by_ip[ip]["otx_pulse_count"] = row.get("pulse_info_count") or row.get("pulse_count", 0)
    for row in load_csv(data_dir / "virustotal" / "ip_report.csv"):
        ip = row.get("id") or row.get("ip")
        if ip:
            by_ip[ip]["vt_malicious_engines"] = row.get("malicious", 0)
    for row in load_csv(data_dir / "urlhaus" / "host_lookup.csv"):
        ip = row.get("host") or row.get("ip")
        if ip:
            by_ip[ip]["urlhaus_query_status"] = row.get("query_status", "")

    findings = []
    for ip, sigs in by_ip.items():
        res = score_ip_triage_01(sigs)
        if res["verdict"] != "low_risk_or_noise":
            findings.append(
                make_finding(
                    "TRIAGE-01", 1, f"IP Triage Verdict: {res['verdict']}",
                    res["severity"], "classify",
                    f"{ip} scored {res['score']} -> {res['verdict']}",
                    {"ip": ip, **sigs, **res},
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Wave 2 Rule Evaluators (Static / Low-effort Internal Telemetry)
# ---------------------------------------------------------------------------

def eval_wave2_conn(conn_rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """
    Wave 2 rules on internal conn.log CSV (columns: src_ip, dst_ip, dst_port, proto, service, tcp_flags, interface):
      - NET-03: Protocol-port mismatch
      - NET-05: Cleartext / legacy protocol presence
      - NET-10: Invalid TCP flag combinations
      - IP-03:  Bogon / RFC 1918 leak on external_wan
    """
    findings = []
    legacy_ports = {21: "FTP", 23: "Telnet", 161: "SNMPv1/v2", 445: "SMB"}
    bad_flags = {"NONE", "NULL", "FIN_ONLY", "FIN+PSH+URG", "XMAS", "SYN+FIN", "SYN+RST"}

    for row in conn_rows:
        src = row.get("src_ip", "")
        dst = row.get("dst_ip", "")
        port = safe_int(row.get("dst_port"))
        service = (row.get("service") or "").lower()
        flags = (row.get("tcp_flags") or "").upper()
        iface = (row.get("interface") or "").lower()

        # NET-03
        if (service == "ssh" and port != 22) or (service == "dns" and port not in (53, 853)):
            findings.append(
                make_finding(
                    "NET-03", 2, "Protocol-Port Mismatch",
                    "medium", "alert",
                    f"Detected {service} traffic on non-standard port {port} ({src} -> {dst})",
                    dict(row),
                )
            )
        # NET-05
        if port in legacy_ports or service in ("telnet", "ftp", "smb1"):
            findings.append(
                make_finding(
                    "NET-05", 2, "Cleartext / Legacy Protocol Presence",
                    "medium", "block",
                    f"Legacy protocol {service or legacy_ports.get(port)} on port {port} ({src} -> {dst})",
                    dict(row),
                )
            )
        # NET-10
        if flags in bad_flags:
            findings.append(
                make_finding(
                    "NET-10", 2, "Invalid TCP Flag Combination",
                    "high", "block",
                    f"Malformed TCP flags '{flags}' from {src} -> {dst}:{port}",
                    dict(row),
                )
            )
        # IP-03
        if iface == "external_wan" and is_private_or_bogon(src):
            findings.append(
                make_finding(
                    "IP-03", 2, "Bogon / RFC 1918 Source on WAN",
                    "high", "block",
                    f"Private/bogon source IP {src} seen on external_wan",
                    dict(row),
                )
            )
    return findings


def eval_http_05(http_rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """RULE HTTP-05 — Direct-to-Origin WAF Bypass."""
    findings = []
    for row in http_rows:
        if str(row.get("bypass_cdn", "")).lower() in ("true", "1", "yes"):
            findings.append(
                make_finding(
                    "HTTP-05", 2, "Direct-to-Origin WAF Bypass",
                    "high", "block",
                    f"Request to {row.get('host', 'origin')} from {row.get('src_ip')} bypassed CDN/WAF",
                    dict(row),
                )
            )
    return findings


def eval_dns_06(dns_rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """RULE DNS-06 — DNS Rebinding (external domain resolving to private IP)."""
    findings = []
    for row in dns_rows:
        query = (row.get("query") or "").lower()
        answer = (row.get("answer") or "").strip()
        if query and not query.endswith((".local", ".internal", ".lan")) and is_private_or_bogon(answer):
            findings.append(
                make_finding(
                    "DNS-06", 2, "DNS Rebinding / Private-IP Answer",
                    "high", "block",
                    f"External query '{query}' resolved to private/bogon IP {answer}",
                    dict(row),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Wave 3 Rule Evaluators (Stateful / Baseline Internal Telemetry)
# ---------------------------------------------------------------------------

def eval_scan_01(conn_rows: List[Dict[str, str]], threshold: int = 15) -> List[Dict[str, Any]]:
    """RULE SCAN-01 — Vertical / Horizontal Port Scan."""
    findings = []
    vert: Dict[Tuple[str, str], set[int]] = defaultdict(set)
    horiz: Dict[Tuple[str, int], set[str]] = defaultdict(set)

    for row in conn_rows:
        src = row.get("src_ip", "")
        dst = row.get("dst_ip", "")
        port = safe_int(row.get("dst_port"))
        if src and dst and port:
            vert[(src, dst)].add(port)
            horiz[(src, port)].add(dst)

    for (src, dst), ports in vert.items():
        if len(ports) >= threshold:
            findings.append(
                make_finding(
                    "SCAN-01", 3, "Vertical Port Scan Detected",
                    "high", "block_temp",
                    f"{src} touched {len(ports)} distinct ports on {dst}",
                    {"src_ip": src, "dst_ip": dst, "distinct_ports": len(ports)},
                )
            )
    for (src, port), dsts in horiz.items():
        if len(dsts) >= threshold:
            findings.append(
                make_finding(
                    "SCAN-01", 3, "Horizontal Port Scan Detected",
                    "high", "block_temp",
                    f"{src} scanned port {port} across {len(dsts)} hosts",
                    {"src_ip": src, "dst_port": port, "distinct_hosts": len(dsts)},
                )
            )
    return findings


def eval_dns_wave3(dns_rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """Wave 3 DNS rules: DNS-01 (high NXDOMAIN ratio) and DNS-04 (high-entropy tunneling)."""
    findings = []
    by_src: Dict[str, Counter[str]] = defaultdict(Counter)
    for row in dns_rows:
        src = row.get("src_ip", "unknown")
        rcode = (row.get("rcode_name") or "").upper()
        query = (row.get("query") or "").strip()
        by_src[src][rcode] += 1
        by_src[src]["__TOTAL__"] += 1

        if query:
            label = query.split(".")[0]
            ent = shannon_entropy(label)
            if len(label) > 35 and ent > 3.8:
                findings.append(
                    make_finding(
                        "DNS-04", 3, "High-Entropy Subdomain Tunneling Candidate",
                        "high", "alert",
                        f"Long high-entropy label ({len(label)} chars, H={ent:.2f}) from {src}: {query[:48]}...",
                        {"src_ip": src, "label_len": len(label), "entropy": round(ent, 2)},
                    )
                )

    for src, cnt in by_src.items():
        total = cnt["__TOTAL__"]
        nxd = cnt["NXDOMAIN"]
        if nxd >= 30 and total > 0 and (nxd / total) > 0.6:
            findings.append(
                make_finding(
                    "DNS-01", 3, "High NXDOMAIN / DGA Ratio",
                    "medium", "alert",
                    f"{src} generated {nxd}/{total} NXDOMAIN ({nxd/total:.0%})",
                    {"src_ip": src, "nxdomain": nxd, "total": total},
                )
            )
    return findings


def eval_atk_02_beaconing(conn_rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """RULE ATK-02 — Periodic C2 Beaconing (low coefficient of variation on inter-arrival gaps)."""
    findings = []
    ts_by_pair: Dict[Tuple[str, str, int], List[float]] = defaultdict(list)
    for row in conn_rows:
        src = row.get("src_ip", "")
        dst = row.get("dst_ip", "")
        port = safe_int(row.get("dst_port"))
        ts = safe_float(row.get("epoch_ts"))
        if src and dst and port and ts > 0:
            ts_by_pair[(src, dst, port)].append(ts)

    for (src, dst, port), timestamps in ts_by_pair.items():
        if len(timestamps) >= 12:
            timestamps.sort()
            gaps = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
            mean_gap = statistics.mean(gaps)
            if mean_gap > 0:
                cv = statistics.pstdev(gaps) / mean_gap
                if cv < 0.15:
                    findings.append(
                        make_finding(
                            "ATK-02", 3, "Periodic C2 Beaconing Candidate",
                            "high", "alert",
                            f"{src} -> {dst}:{port} beaconed {len(timestamps)}x (mean={mean_gap:.1f}s, cv={cv:.3f})",
                            {"src_ip": src, "dst_ip": dst, "dst_port": port, "count": len(timestamps), "cv": round(cv, 3)},
                        )
                    )
    return findings


# ---------------------------------------------------------------------------
# Missing-Information / Data Readiness Audit
# ---------------------------------------------------------------------------

EXPECTED_SOURCES: List[Tuple[str, int, str, str]] = [
    ("cloudflare_radar/bgp_hijacks_events.csv", 1, "BGP-01", "traffic_radar.py run-suite --suite bgp-radar"),
    ("cloudflare_radar/bgp_leaks_events.csv", 1, "BGP-01", "traffic_radar.py run-suite --suite bgp-radar"),
    ("cloudflare_radar/bgp_routes_moas.csv", 1, "BGP-02", "traffic_radar.py run-suite --suite bgp-radar"),
    ("ripestat/rpki_validation.csv", 1, "BGP-03", "traffic_radar.py run --provider ripestat --endpoint rpki_validation"),
    ("crtsh/domain_certs.csv", 1, "TLS-04", "traffic_radar.py run --provider crtsh --endpoint domain_certs"),
    ("cloudflare_radar/ai_bots_summary.csv", 1, "BOT-01", "traffic_radar.py run-suite --suite radar-ai"),
    ("cisa_kev/catalog.csv", 1, "ATK-03", "traffic_radar.py run --provider cisa_kev --endpoint catalog"),
    ("abuseipdb/check_ip.csv", 1, "TRIAGE-01", "traffic_radar.py run-suite --suite ip-triage"),
    ("greynoise/community_ip.csv", 1, "TRIAGE-01", "traffic_radar.py run-suite --suite ip-triage"),
    ("alienvault_otx/ip_general.csv", 1, "TRIAGE-01", "traffic_radar.py run-suite --suite ip-triage"),
    ("virustotal/ip_report.csv", 1, "TRIAGE-01", "traffic_radar.py run-suite --suite ip-triage"),
    ("urlhaus/host_lookup.csv", 1, "TRIAGE-01", "traffic_radar.py run-suite --suite ip-triage"),
    ("internal/conn.log.csv", 2, "NET-03/05/10, IP-03, SCAN-01, ATK-02", "Export Zeek conn.log or NetFlow -> CSV"),
    ("internal/http.log.csv", 2, "HTTP-05, BOT-05", "Export Nginx/Caddy/WAF access logs -> CSV"),
    ("internal/dns.log.csv", 2, "DNS-01/04/06", "Export Zeek dns.log / resolver logs -> CSV"),
]


def audit_data_dir(data_dir: Path) -> List[Dict[str, Any]]:
    report = []
    for rel_path, wave, rules, how_to_get in EXPECTED_SOURCES:
        full = data_dir / rel_path
        exists = full.exists()
        rows = len(load_csv(full)) if exists else 0
        report.append({
            "path": rel_path,
            "wave": wave,
            "rules": rules,
            "status": "READY" if exists and rows > 0 else ("EMPTY" if exists else "MISSING"),
            "rows": rows,
            "how_to_get": how_to_get,
        })
    return report


# ---------------------------------------------------------------------------
# Demo mode (synthetic Waves 1-3 data)
# ---------------------------------------------------------------------------

def run_demo() -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    # Wave 1
    findings.extend(eval_bgp_01(
        hijacks=[{"confidence_score": "8", "victim_asns": "13335", "hijacker_asns": "64512"}],
        leaks=[], watched_asns={"13335"},
    ))
    findings.extend(eval_bgp_03([{"resource": "64512", "prefix": "198.51.100.0/24", "status": "invalid_asn"}]))
    findings.extend(eval_tls_04(
        cert_rows=[{"name_value": "examp1e-login.com", "issuer_name": "Let's Encrypt"}],
        brand_domains=["example.com"], owned_domains={"example.com"},
    ))
    findings.extend(eval_atk_03(
        kev_rows=[{"cveID": "CVE-2026-0001", "vendorProject": "Apache", "product": "HTTP Server", "dueDate": "2026-12-30"}],
        inventory_products={"HTTP Server"},
    ))
    demo_ip = "203.0.113.42"
    demo_sigs = {
        "abuseipdb_score": 88, "greynoise_classification": "malicious",
        "greynoise_riot": False, "otx_pulse_count": 3,
        "vt_malicious_engines": 5, "urlhaus_query_status": "ok",
    }
    res = score_ip_triage_01(demo_sigs)
    findings.append(make_finding(
        "TRIAGE-01", 1, f"IP Triage Verdict: {res['verdict']}",
        res["severity"], "classify", f"{demo_ip} scored {res['score']} -> {res['verdict']}",
        {"ip": demo_ip, **demo_sigs, **res},
    ))
    # Wave 2
    sample_conn = [
        {"src_ip": "10.0.0.5", "dst_ip": "198.51.100.9", "dst_port": "443", "service": "ssh", "tcp_flags": "SYN", "interface": "lan"},
        {"src_ip": "198.51.100.77", "dst_ip": "192.0.2.10", "dst_port": "23", "service": "telnet", "tcp_flags": "XMAS", "interface": "external_wan"},
        {"src_ip": "10.9.9.9", "dst_ip": "192.0.2.10", "dst_port": "80", "service": "http", "tcp_flags": "SYN", "interface": "external_wan"},
    ]
    findings.extend(eval_wave2_conn(sample_conn))
    findings.extend(eval_http_05([{"src_ip": "203.0.113.9", "host": "origin.example.com", "bypass_cdn": "true"}]))
    findings.extend(eval_dns_06([{"src_ip": "10.0.0.8", "query": "evil.example.org", "answer": "127.0.0.1"}]))
    # Wave 3
    scan_rows = [{"src_ip": "203.0.113.55", "dst_ip": "192.0.2.10", "dst_port": str(p)} for p in range(1, 20)]
    beacon_rows = [{"src_ip": "10.0.0.12", "dst_ip": "198.51.100.88", "dst_port": "443", "epoch_ts": str(1700000000 + i * 60)} for i in range(15)]
    findings.extend(eval_scan_01(scan_rows))
    findings.extend(eval_atk_02_beaconing(beacon_rows))
    findings.extend(eval_dns_wave3([
        {"src_ip": "10.0.0.14", "query": "a8f3k9m2p5q7r1s4t6u8v0w2x4y6z8b1c3d5e7f9g0.tunnel.example", "rcode_name": "NOERROR"},
    ]))
    return findings


def evaluate_all(
    data_dir: Union[str, Path] = "data",
    brand_domains: Optional[Sequence[str]] = None,
    owned_domains: Optional[Set[str]] = None,
    watch_asn: Optional[Set[str]] = None,
    watch_prefix: Optional[Set[str]] = None,
    inventory: Optional[Set[str]] = None,
) -> List[Dict[str, Any]]:
    data_path = Path(data_dir)
    brands = list(brand_domains) if brand_domains else []
    owned = {d.lower() for d in owned_domains} if owned_domains else set()
    asns = set(watch_asn) if watch_asn else set()
    prefixes = set(watch_prefix) if watch_prefix else set()
    inv = set(inventory) if inventory else set()

    findings: List[Dict[str, Any]] = []
    # Wave 1
    findings.extend(eval_bgp_01(
        load_csv(data_path / "cloudflare_radar" / "bgp_hijacks_events.csv"),
        load_csv(data_path / "cloudflare_radar" / "bgp_leaks_events.csv"),
        asns,
    ))
    findings.extend(eval_bgp_02(load_csv(data_path / "cloudflare_radar" / "bgp_routes_moas.csv"), prefixes))
    findings.extend(eval_bgp_03(load_csv(data_path / "ripestat" / "rpki_validation.csv")))
    findings.extend(eval_tls_04(load_csv(data_path / "crtsh" / "domain_certs.csv"), brands, owned))
    findings.extend(eval_bot_01(load_csv(data_path / "cloudflare_radar" / "ai_bots_summary.csv")))
    findings.extend(eval_atk_03(load_csv(data_path / "cisa_kev" / "catalog.csv"), inv))
    findings.extend(eval_triage_01(data_path))
    # Wave 2 & 3
    conn_rows = load_csv(data_path / "internal" / "conn.log.csv")
    http_rows = load_csv(data_path / "internal" / "http.log.csv")
    dns_rows = load_csv(data_path / "internal" / "dns.log.csv")
    findings.extend(eval_wave2_conn(conn_rows))
    findings.extend(eval_http_05(http_rows))
    findings.extend(eval_dns_06(dns_rows))
    findings.extend(eval_scan_01(conn_rows))
    findings.extend(eval_dns_wave3(dns_rows))
    findings.extend(eval_atk_02_beaconing(conn_rows))
    return findings


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    from tui import (
        C,
        bar_chart,
        colorize,
        print_banner,
        render_audit,
        render_directory_tree,
        run_tui,
    )

    parser = argparse.ArgumentParser(description="Evaluate Waves 1-3 network detection rules with optional TUI.")
    parser.add_argument("--data-dir", default="data", help="Root folder containing provider & internal CSV subdirectories.")
    parser.add_argument("--brand", action="append", default=[], help="Brand domain for TLS-04 lookalike detection.")
    parser.add_argument("--owned", action="append", default=[], help="Owned domain to exclude from TLS-04.")
    parser.add_argument("--watch-asn", action="append", default=[], help="ASN to highlight in BGP-01.")
    parser.add_argument("--watch-prefix", action="append", default=[], help="Prefix to watch in BGP-02.")
    parser.add_argument("--inventory", action="append", default=[], help="Software product name to match in ATK-03.")
    parser.add_argument("--output", default="", help="Optional path to write findings as JSON.")
    parser.add_argument("--demo", action="store_true", help="Run with synthetic Waves 1-3 demo data.")
    parser.add_argument("--audit", action="store_true", help="Show missing-input / data readiness audit.")
    parser.add_argument("--tui", action="store_true", help="Launch interactive colorful Terminal UI.")
    parser.add_argument("--coverage", action="store_true", help="Show answered vs. unanswered persona questions and gap table.")
    parser.add_argument("--coverage-format", choices=("markdown", "json", "tui"), default="tui", help="Output format for --coverage.")
    args = parser.parse_args(argv)

    data_dir = Path(args.data_dir)
    if args.audit:
        print_banner()
        render_audit(audit_data_dir(data_dir))
        render_directory_tree(data_dir)
        return 0

    if args.coverage:
        from coverage import build_coverage_report, format_coverage_markdown, render_coverage_visuals
        report = build_coverage_report(audit_data_dir(data_dir))
        if args.coverage_format == "json":
            print(json.dumps(report, indent=2))
        elif args.coverage_format == "markdown":
            print(format_coverage_markdown(report))
        else:
            print_banner()
            render_coverage_visuals(report)
            print()
            print(format_coverage_markdown(report))
        return 0

    findings = run_demo() if args.demo else evaluate_all(
        data_dir,
        args.brand,
        {d.lower() for d in args.owned},
        set(args.watch_asn),
        set(args.watch_prefix),
        set(args.inventory),
    )

    if args.tui:
        run_tui(findings, data_dir, audit_data_dir)
        return 0

    print_banner()
    print(f"\n  Evaluated Waves 1-3 -> {len(findings)} finding(s)")
    for line in bar_chart(dict(sorted(Counter(f["rule_id"] for f in findings).items()))):
        print(line)

    if args.output:
        Path(args.output).write_text(json.dumps(findings, indent=2), encoding="utf-8")
        print(colorize(f"\n  Wrote findings to {args.output}", C.GREEN))
    else:
        print(json.dumps(findings, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())