#!/usr/bin/env python3
"""
MITRE ATT&CK mapping for network detection findings.
Maps rule IDs / signal types to tactics, techniques, and hardening advice.
"""
from __future__ import annotations
from collections import Counter, defaultdict
from typing import Any, Dict, List

MITRE_CATALOG: Dict[str, Dict[str, Any]] = {
    "BGP-01": {
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique": "Exploit Public-Facing Application",
        "description": "BGP hijack / leak used to redirect or intercept traffic.",
        "mitigations": [
            "Enable RPKI origin validation",
            "Monitor for unexpected AS path changes",
            "Use BGP communities and prefix filters",
        ],
    },
    "BGP-02": {
        "tactic": "Collection",
        "technique_id": "T1040",
        "technique": "Network Sniffing",
        "description": "MOAS / route anomaly that can enable traffic interception.",
        "mitigations": ["RPKI", "Route origin validation", "Alert on MOAS for critical prefixes"],
    },
    "BGP-03": {
        "tactic": "Defense Evasion",
        "technique_id": "T1562",
        "technique": "Impair Defenses",
        "description": "Invalid RPKI / route origin that bypasses validation.",
        "mitigations": ["Enforce RPKI invalid = reject", "Monitor validation status"],
    },
    "TLS-04": {
        "tactic": "Initial Access",
        "technique_id": "T1583.001",
        "technique": "Acquire Infrastructure: Domains",
        "description": "Lookalike / typosquat certificates used for phishing or C2.",
        "mitigations": ["Certificate transparency monitoring", "Domain monitoring", "HSTS"],
    },
    "BOT-01": {
        "tactic": "Reconnaissance",
        "technique_id": "T1595",
        "technique": "Active Scanning",
        "description": "Automated bot / crawler activity against the network.",
        "mitigations": ["Bot management", "Rate limiting", "Challenge suspicious UAs"],
    },
    "ATK-03": {
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique": "Exploit Public-Facing Application",
        "description": "Known exploited vulnerability matching inventory.",
        "mitigations": ["Patch management", "Virtual patching / WAF", "Inventory-driven prioritization"],
    },
    "TRIAGE-01": {
        "tactic": "Command and Control",
        "technique_id": "T1071",
        "technique": "Application Layer Protocol",
        "description": "IP reputation / multi-source triage indicating malicious infrastructure.",
        "mitigations": ["Block high-confidence malicious IPs", "Sinkhole", "Threat intel feeds"],
    },
    "NET-03": {
        "tactic": "Command and Control",
        "technique_id": "T1571",
        "technique": "Non-Standard Port",
        "description": "Protocol on unexpected port (possible tunnel or evasion).",
        "mitigations": ["Protocol-aware inspection", "Block non-standard ports for known services"],
    },
    "NET-05": {
        "tactic": "Command and Control",
        "technique_id": "T1573",
        "technique": "Encrypted Channel",
        "description": "Cleartext / legacy protocol that should be encrypted.",
        "mitigations": ["Disable legacy protocols", "Force TLS", "Network segmentation"],
    },
    "NET-10": {
        "tactic": "Defense Evasion",
        "technique_id": "T1562.001",
        "technique": "Disable or Modify Tools",
        "description": "Invalid TCP flag combinations (scan or evasion).",
        "mitigations": ["Stateful firewall", "Drop invalid flag combos"],
    },
    "IP-03": {
        "tactic": "Defense Evasion",
        "technique_id": "T1090",
        "technique": "Proxy",
        "description": "Bogon / RFC1918 leak on external interface.",
        "mitigations": ["Ingress/egress filtering", "uRPF", "Bogon filters"],
    },
    "SCAN-01": {
        "tactic": "Reconnaissance",
        "technique_id": "T1046",
        "technique": "Network Service Discovery",
        "description": "Vertical or horizontal port scan.",
        "mitigations": ["Rate-limit / tarpit scanners", "Alert on high port diversity"],
    },
    "DNS-01": {
        "tactic": "Command and Control",
        "technique_id": "T1071.004",
        "technique": "DNS",
        "description": "High NXDOMAIN ratio (possible DGA or misconfig).",
        "mitigations": ["DNS logging + analytics", "Block known DGA domains"],
    },
    "DNS-04": {
        "tactic": "Command and Control",
        "technique_id": "T1071.004",
        "technique": "DNS",
        "description": "High-entropy subdomain (possible DNS tunneling).",
        "mitigations": ["Entropy-based DNS detection", "Restrict recursive resolvers"],
    },
    "DNS-06": {
        "tactic": "Collection",
        "technique_id": "T1040",
        "technique": "Network Sniffing",
        "description": "Suspicious DNS answer (possible poisoning or sinkhole).",
        "mitigations": ["DNSSEC", "Monitor unexpected answers"],
    },
    "HTTP-05": {
        "tactic": "Defense Evasion",
        "technique_id": "T1071.001",
        "technique": "Web Protocols",
        "description": "CDN bypass / direct origin access.",
        "mitigations": ["Origin IP protection", "Only allow CDN ranges"],
    },
    "ATK-02": {
        "tactic": "Command and Control",
        "technique_id": "T1071",
        "technique": "Application Layer Protocol",
        "description": "Periodic beaconing pattern.",
        "mitigations": ["Beacon detection", "Egress filtering", "Long-lived connection monitoring"],
    },
    "BOT-05": {
        "tactic": "Impact",
        "technique_id": "T1498",
        "technique": "Network Denial of Service",
        "description": "Bot-driven volumetric or application-layer pressure.",
        "mitigations": ["Rate limiting", "Bot mitigation", "Anycast / scrubbing"],
    },
}


def map_finding_to_mitre(finding: Dict[str, Any]) -> Dict[str, Any]:
    rid = finding.get("rule_id", "")
    entry = MITRE_CATALOG.get(rid, {
        "tactic": "Unknown",
        "technique_id": "T0000",
        "technique": "Unmapped",
        "description": "No MITRE mapping defined for this rule.",
        "mitigations": ["Review rule and add mapping"],
    })
    out = dict(finding)
    out["mitre"] = entry
    return out


def aggregate_by_tactic(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_tactic: Dict[str, Counter] = defaultdict(Counter)
    by_technique: Counter = Counter()
    mapped = []
    for f in findings:
        m = map_finding_to_mitre(f)
        mapped.append(m)
        tactic = m["mitre"]["tactic"]
        tech = m["mitre"]["technique_id"]
        by_tactic[tactic][tech] += 1
        by_technique[tech] += 1
    return {
        "mapped_findings": mapped,
        "by_tactic": {k: dict(v) for k, v in by_tactic.items()},
        "top_techniques": by_technique.most_common(10),
        "tactic_counts": {k: sum(v.values()) for k, v in by_tactic.items()},
    }


def hardening_for_tactic(tactic: str) -> List[str]:
    tips = []
    seen = set()
    for entry in MITRE_CATALOG.values():
        if entry["tactic"] == tactic:
            for m in entry["mitigations"]:
                if m not in seen:
                    seen.add(m)
                    tips.append(m)
    return tips or ["No specific mitigations catalogued yet."]


def ascii_tactic_graph(tactic_counts: Dict[str, int], width: int = 30) -> List[str]:
    if not tactic_counts:
        return ["  (no mapped findings)"]
    max_val = max(tactic_counts.values()) or 1
    lines = []
    for tactic, count in sorted(tactic_counts.items(), key=lambda x: -x[1]):
        filled = int((count / max_val) * width)
        bar = "\u2588" * filled + "\u2591" * (width - filled)
        lines.append(f"  {tactic:<22} {bar}  {count}")
    return lines
