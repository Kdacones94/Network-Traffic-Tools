#!/usr/bin/env python3
"""
Persona Question Coverage & Gap Reporter
----------------------------------------
Maps questions from "Network Questions by persona.md" to rule_engine.py
rule IDs and prints answered questions, a structured gap table, and
terminal-native visual charts (stacked coverage bars, gap breakdown bars,
and a quick ASCII coverage summary matrix).
"""

from __future__ import annotations

import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List


class _C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"


def _supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _col(text: str, color: str) -> str:
    if not _supports_color():
        return text
    return f"{color}{text}{_C.RESET}"


# Each entry represents a persona question:
#   - rule_ids: [] means currently unaddressed by rule_engine.py
#   - gap_type: missing_data_plane | no_baseline | unwired_rule | missing_provider | out_of_scope
QUESTION_REGISTRY: List[Dict[str, Any]] = [
    # --- 1. Blue Team / SOC ---
    {
        "id": "SOC-01",
        "persona": "Blue Team / SOC",
        "category": "Protocols & Ports",
        "question": "Is application traffic running on mismatched ports (e.g., SSH on 443, DNS over non-53)?",
        "rule_ids": ["NET-03"],
        "sources": ["internal/conn.log.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "SOC-02",
        "persona": "Blue Team / SOC",
        "category": "Protocols & Ports",
        "question": "Are legacy or high-risk cleartext protocols (Telnet, FTP, SMB v1, SNMPv1/v2) appearing?",
        "rule_ids": ["NET-05"],
        "sources": ["internal/conn.log.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "SOC-03",
        "persona": "Blue Team / SOC",
        "category": "Protocols & Ports",
        "question": "Are malformed TCP flag combinations (NULL, FIN, Xmas, SYN-FIN) present?",
        "rule_ids": ["NET-10"],
        "sources": ["internal/conn.log.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "SOC-04",
        "persona": "Blue Team / SOC",
        "category": "Protocols & Ports",
        "question": "Which Layer 4 protocols (TCP, UDP, ICMP, SCTP, QUIC) account for the bulk of traffic, and has that ratio shifted?",
        "rule_ids": [],
        "sources": ["internal/conn.log.csv"],
        "gap_type": "no_baseline",
        "how_to_address": "Aggregate bytes/packets/sessions by proto in conn.log.csv and diff against a 7/30-day rolling snapshot.",
    },
    {
        "id": "SOC-05",
        "persona": "Blue Team / SOC",
        "category": "Protocols & Ports",
        "question": "Are private/RFC 1918, loopback, link-local, or bogon ranges appearing on external_wan?",
        "rule_ids": ["IP-03"],
        "sources": ["internal/conn.log.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "SOC-06",
        "persona": "Blue Team / SOC",
        "category": "Applications & HTTP",
        "question": "Is direct-to-origin traffic bypassing the CDN/WAF?",
        "rule_ids": ["HTTP-05"],
        "sources": ["internal/http.log.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "SOC-07",
        "persona": "Blue Team / SOC",
        "category": "Applications & HTTP",
        "question": "Do claimed User-Agents match their JA3/JA4 TLS fingerprints and HTTP/2/3 settings frames?",
        "rule_ids": [],
        "sources": ["internal/ssl.log.csv", "internal/http.log.csv"],
        "gap_type": "missing_data_plane",
        "how_to_address": "Ingest Zeek ssl.log (with JA3/JA4 plugin) or WAF fingerprint headers; join against User-Agent map.",
    },
    {
        "id": "SOC-08",
        "persona": "Blue Team / SOC",
        "category": "Applications & HTTP",
        "question": "Are query strings or request bodies carrying encoded payloads, SQL/command syntax, or path traversal?",
        "rule_ids": [],
        "sources": ["internal/http.log.csv"],
        "gap_type": "missing_data_plane",
        "how_to_address": "Add URI/body inspection rules for ../, base64 blobs, and SQLi keywords on http.log.csv.",
    },
    {
        "id": "SOC-09",
        "persona": "Blue Team / SOC",
        "category": "Applications & HTTP",
        "question": "Are session cookies, JWTs, or API keys being replayed across IPs/ASNs/User-Agents?",
        "rule_ids": [],
        "sources": ["internal/http.log.csv"],
        "gap_type": "no_baseline",
        "how_to_address": "Requires hashed token telemetry + stateful sliding-window session tracking.",
    },
    {
        "id": "SOC-10",
        "persona": "Blue Team / SOC",
        "category": "DNS",
        "question": "Are external domains resolving to private/bogon IPs (DNS rebinding)?",
        "rule_ids": ["DNS-06"],
        "sources": ["internal/dns.log.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "SOC-11",
        "persona": "Blue Team / SOC",
        "category": "DNS",
        "question": "Are NXDOMAIN ratios or high-entropy subdomains indicating DGA or DNS tunneling?",
        "rule_ids": ["DNS-01", "DNS-04"],
        "sources": ["internal/dns.log.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "SOC-12",
        "persona": "Blue Team / SOC",
        "category": "Port Scanning & Recon",
        "question": "Is a single source IP performing a vertical or horizontal port scan?",
        "rule_ids": ["SCAN-01"],
        "sources": ["internal/conn.log.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "SOC-13",
        "persona": "Blue Team / SOC",
        "category": "Connectivity, ARP & Pings",
        "question": "Are there duplicate IP-to-MAC mappings, gratuitous ARP replies, or ARP/ping sweeps?",
        "rule_ids": [],
        "sources": ["internal/arp.log.csv", "internal/dhcp.log.csv"],
        "gap_type": "missing_data_plane",
        "how_to_address": "Add Zeek arp.log/dhcp.log or pcap collector for L2 MAC-to-IP state tracking.",
    },
    {
        "id": "SOC-14",
        "persona": "Blue Team / SOC",
        "category": "Attacks & Malicious Traffic",
        "question": "Do outbound connections exhibit periodic low-volume C2 beaconing?",
        "rule_ids": ["ATK-02"],
        "sources": ["internal/conn.log.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "SOC-15",
        "persona": "Blue Team / SOC",
        "category": "Attacks & Malicious Traffic",
        "question": "Are requests exploiting known vulnerabilities in CISA KEV?",
        "rule_ids": ["ATK-03"],
        "sources": ["cisa_kev/catalog.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "SOC-16",
        "persona": "Blue Team / SOC",
        "category": "Triage & Validation",
        "question": "Does the indicator corroborate across AbuseIPDB, GreyNoise, OTX, URLhaus, and VirusTotal?",
        "rule_ids": ["TRIAGE-01"],
        "sources": [
            "abuseipdb/check_ip.csv",
            "greynoise/community_ip.csv",
            "alienvault_otx/ip_general.csv",
            "virustotal/ip_report.csv",
            "urlhaus/host_lookup.csv",
        ],
        "gap_type": None,
        "how_to_address": "",
    },
    # --- 2. Threat Researcher / Intel ---
    {
        "id": "INTEL-01",
        "persona": "Threat Researcher / Intel",
        "category": "BGP & ASNs",
        "question": "Has a prefix suffered a BGP hijack, route leak, or MOAS conflict?",
        "rule_ids": ["BGP-01", "BGP-02"],
        "sources": [
            "cloudflare_radar/bgp_hijacks_events.csv",
            "cloudflare_radar/bgp_leaks_events.csv",
            "cloudflare_radar/bgp_routes_moas.csv",
        ],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "INTEL-02",
        "persona": "Threat Researcher / Intel",
        "category": "BGP & ASNs",
        "question": "Do target IPs match expected RPKI/ROA validation status?",
        "rule_ids": ["BGP-03"],
        "sources": ["ripestat/rpki_validation.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "INTEL-03",
        "persona": "Threat Researcher / Intel",
        "category": "TLS & Certificates",
        "question": "Are there CT log spikes for lookalike subdomains mimicking owned brands?",
        "rule_ids": ["TLS-04"],
        "sources": ["crtsh/domain_certs.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "INTEL-04",
        "persona": "Threat Researcher / Intel",
        "category": "Bots & AI Traffic",
        "question": "What share of traffic is human vs. verified vs. unverified AI bots over 7-day shifts?",
        "rule_ids": ["BOT-01"],
        "sources": ["cloudflare_radar/ai_bots_summary.csv"],
        "gap_type": None,
        "how_to_address": "",
    },
    {
        "id": "INTEL-05",
        "persona": "Threat Researcher / Intel",
        "category": "TLS & Certificates",
        "question": "Is the same certificate or public key hash reused across unrelated malicious IPs/C2s?",
        "rule_ids": [],
        "sources": ["crtsh/domain_certs.csv"],
        "gap_type": "missing_provider",
        "how_to_address": "Add x509 fingerprint/SPKI extraction and graph/cluster correlation across IPs.",
    },
    {
        "id": "INTEL-06",
        "persona": "Threat Researcher / Intel",
        "category": "Macro Shifts",
        "question": "How do internet outages or subsea cable cuts correlate with scanning, BGP anomalies, or DDoS?",
        "rule_ids": [],
        "sources": [],
        "gap_type": "missing_provider",
        "how_to_address": "Ingest Cloudflare Radar outage/annotation endpoints and correlate by UTC time window.",
    },
    # --- 3. Network Engineer / SRE ---
    {
        "id": "SRE-01",
        "persona": "Network Engineer / SRE",
        "category": "Connectivity & Performance",
        "question": "Where do RTT/latency, jitter, and packet loss change sharply along the path?",
        "rule_ids": [],
        "sources": [],
        "gap_type": "missing_data_plane",
        "how_to_address": "Add traceroute/MTR/SNMP or RUM telemetry ingestion.",
    },
    {
        "id": "SRE-02",
        "persona": "Network Engineer / SRE",
        "category": "Connectivity & Performance",
        "question": "Are MTU/fragmentation mismatches or asymmetric routes causing silent stalls or drops?",
        "rule_ids": [],
        "sources": [],
        "gap_type": "missing_data_plane",
        "how_to_address": "Requires ICMP PTB / packet-level capture and multi-vantage flow exporters.",
    },
    {
        "id": "SRE-03",
        "persona": "Network Engineer / SRE",
        "category": "Connectivity & Performance",
        "question": "What is the CDN cache-hit ratio vs. origin, and are NAT/ephemeral ports nearing exhaustion?",
        "rule_ids": [],
        "sources": [],
        "gap_type": "missing_provider",
        "how_to_address": "Ingest CDN edge analytics and firewall/conntrack state counts.",
    },
    # --- 4. Red Team / Offensive ---
    {
        "id": "RED-01",
        "persona": "Red Team / Offensive",
        "category": "Evasion & Blending In",
        "question": "At what request rate, jitter, or IP rotation speed do WAF/IDS thresholds fail to trigger?",
        "rule_ids": [],
        "sources": [],
        "gap_type": "out_of_scope",
        "how_to_address": "Requires active red-team simulation harness, not passive CSV rule evaluation.",
    },
    {
        "id": "RED-02",
        "persona": "Red Team / Offensive",
        "category": "Recon & Attack Surface",
        "question": "Do internal IPs, versions, or secrets leak in HTTP headers, SSH banners, DNS TXT, or JS bundles?",
        "rule_ids": [],
        "sources": [],
        "gap_type": "missing_data_plane",
        "how_to_address": "Add active banner/header/JS secret scanner feeding a findings CSV.",
    },
    # --- 5. Public Official / Regulator ---
    {
        "id": "POL-01",
        "persona": "Public Official / Regulator",
        "category": "Systemic Risk",
        "question": "How concentrated is essential traffic across CDNs, clouds, DNS resolvers, or subsea cables?",
        "rule_ids": [],
        "sources": [],
        "gap_type": "missing_provider",
        "how_to_address": "Correlate ASN/CDN market-share feeds with critical-infrastructure sector lists.",
    },
    {
        "id": "POL-02",
        "persona": "Public Official / Regulator",
        "category": "Accountability & Governance",
        "question": "Which ASNs consistently tolerate bulletproof hosting, malware, or unmitigated DDoS without enforcement?",
        "rule_ids": [],
        "sources": [],
        "gap_type": "no_baseline",
        "how_to_address": "Track longitudinal per-ASN abuse density over 90+ day windows.",
    },
    # --- 6. Business / Product Leader ---
    {
        "id": "BIZ-01",
        "persona": "Business / Product Leader",
        "category": "Cost & Abuse Impact",
        "question": "What is the crawl-to-referral ratio and CDN egress cost burned by unverified bots?",
        "rule_ids": [],
        "sources": ["internal/http.log.csv", "billing/egress.csv"],
        "gap_type": "missing_data_plane",
        "how_to_address": "Join bot-classified HTTP logs with analytics referral events and CDN billing exports.",
    },
    {
        "id": "BIZ-02",
        "persona": "Business / Product Leader",
        "category": "Cost & Abuse Impact",
        "question": "How many real human users are accidentally blocked by overly aggressive CAPTCHAs/WAF rules?",
        "rule_ids": [],
        "sources": [],
        "gap_type": "missing_data_plane",
        "how_to_address": "Correlate WAF block events with user-session recovery/conversion telemetry.",
    },
    # --- 7. End User / Non-Technical ---
    {
        "id": "USR-01",
        "persona": "End User / Non-Technical",
        "category": "Safety & Privacy",
        "question": "Are unknown phones, laptops, or smart-home gadgets connected to my home Wi-Fi right now?",
        "rule_ids": [],
        "sources": ["internal/arp.log.csv", "internal/dhcp.log.csv"],
        "gap_type": "missing_data_plane",
        "how_to_address": "Add local router DHCP/ARP lease snapshot collector and OUI vendor lookup.",
    },
    {
        "id": "USR-02",
        "persona": "End User / Non-Technical",
        "category": "Safety & Privacy",
        "question": "Is my personal data or password showing up in leaked-login attacks elsewhere on the web?",
        "rule_ids": [],
        "sources": [],
        "gap_type": "missing_provider",
        "how_to_address": "Integrate breach-corpus check API (e.g., HIBP k-anonymity range lookup).",
    },
]


def build_coverage_report(audit_report: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Cross-reference QUESTION_REGISTRY against audit_data_dir() output."""
    status_by_path = {item["path"]: item["status"] for item in audit_report}
    answered: List[Dict[str, Any]] = []
    unanswered: List[Dict[str, Any]] = []

    for q in QUESTION_REGISTRY:
        if q["rule_ids"]:
            ready_sources = [s for s in q["sources"] if status_by_path.get(s) == "READY"]
            answered.append({
                **q,
                "data_ready": len(ready_sources) > 0,
                "ready_sources": ready_sources,
                "missing_sources": [s for s in q["sources"] if s not in ready_sources],
            })
        else:
            unanswered.append(q)

    return {"answered": answered, "unanswered": unanswered}


def render_coverage_visuals(report: Dict[str, Any], width: int = 24) -> None:
    """Render terminal-native stacked coverage bars by persona + gap-type breakdown."""
    by_persona: Dict[str, Dict[str, int]] = defaultdict(lambda: {"ready": 0, "needs_data": 0, "gap": 0})
    gap_counts: Counter[str] = Counter()

    for q in report["answered"]:
        key = "ready" if q["data_ready"] else "needs_data"
        by_persona[q["persona"]][key] += 1
    for q in report["unanswered"]:
        by_persona[q["persona"]]["gap"] += 1
        gap_counts[q["gap_type"] or "unknown"] += 1

    total_q = len(report["answered"]) + len(report["unanswered"])
    ready_q = sum(1 for q in report["answered"] if q["data_ready"])
    needs_q = len(report["answered"]) - ready_q
    gap_q = len(report["unanswered"])

    print(_col("\n  PERSONA QUESTION COVERAGE (STACKED BAR)", _C.BOLD + _C.CYAN))
    print(
        f"  Legend: {_col('█ READY', _C.GREEN)}  "
        f"{_col('▓ NEEDS DATA', _C.YELLOW)}  "
        f"{_col('░ GAP (NO RULE)', _C.RED)}   "
        f"•  Total: {total_q} ({ready_q} ready / {needs_q} needs data / {gap_q} gap)\n"
    )

    max_label = max((len(p) for p in by_persona.keys()), default=10)
    for persona, stats in by_persona.items():
        tot = stats["ready"] + stats["needs_data"] + stats["gap"] or 1
        n_r = int(round((stats["ready"] / tot) * width))
        n_n = int(round((stats["needs_data"] / tot) * width))
        n_g = max(0, width - n_r - n_n)
        bar = (
            _col("█" * n_r, _C.GREEN)
            + _col("▓" * n_n, _C.YELLOW)
            + _col("░" * n_g, _C.RED)
        )
        print(
            f"  {persona:<{max_label}}  {bar}  "
            f"{stats['ready']+stats['needs_data']}/{tot} rule-backed"
        )

    print(_col("\n  UNANSWERED GAPS BY ROOT CAUSE", _C.BOLD + _C.MAGENTA))
    if not gap_counts:
        print(_col("  (no gaps recorded)", _C.DIM))
        return
    max_g = max(gap_counts.values()) or 1
    max_gl = max(len(k) for k in gap_counts.keys())
    for gtype, cnt in gap_counts.most_common():
        filled = int((cnt / max_g) * width)
        bar = "█" * filled + "░" * (width - filled)
        print(f"  {gtype:<{max_gl}}  {_col(bar, _C.RED)}  {cnt}")


def format_coverage_markdown(report: Dict[str, Any]) -> str:
    lines = ["## Answered Questions (Rule Exists)\n"]
    lines.append("| ID | Persona | Rules | Data Status | Question |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for q in report["answered"]:
        state = "READY" if q["data_ready"] else "NEEDS DATA"
        lines.append(
            f"| `{q['id']}` | {q['persona']} | `{', '.join(q['rule_ids'])}` | **{state}** | {q['question']} |"
        )

    lines.append("\n## Unanswered Questions (Gaps)\n")
    lines.append("| ID | Persona | Gap Type | Question | How to Address |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for q in report["unanswered"]:
        lines.append(
            f"| `{q['id']}` | {q['persona']} | `{q['gap_type']}` | {q['question']} | {q['how_to_address']} |"
        )
    return "\n".join(lines)
