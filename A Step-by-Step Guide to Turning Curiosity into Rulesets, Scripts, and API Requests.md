# From Questions to Actionable Network Detections
### A Step-by-Step Guide to Turning Curiosity into Rulesets, Scripts, and API Requests

Most teams start with logs or threat-intel APIs and ask, *"What should I query?"* Effective security engineering, research, and operations work in reverse: **start with a concrete question**, categorize it by perspective and network layer, map out the required data inputs, formalize the logic as a rule, and only then write code.

This guide demonstrates that complete **pipeline** using real examples across Blue Team, Threat Research, SRE, Red Team, Business, Policy, and End User perspectives.

```text
[ 1. Persona Question ] 
          │
          ▼  (Observable → Layer → Scope → Baseline)
[ 2. Categorized Input Matrix ] 
          │
          ▼  (Static | Ratio Drift | Cardinality Burst | Identity Mismatch)
[ 3. Declarative Rule Blueprint ] 
          │
          ▼  (Target Mapping: Firewall/WAF vs. SQL/Python vs. API)
[ 4. Runnable Code, SQL & API Requests ]
          │
          ▼  (Shadow Mode → Baseline Tuning → Gradual Promotion)
[ 5. Calibrated Production Detection ]
```

---

## Table of Contents

- [Stage 1: Organize Questions by Perspective (Persona)](#stage-1-organize-questions-by-perspective-persona)
- [Stage 2: Categorize & Reverse-Engineer Required Inputs](#stage-2-categorize--reverse-engineer-required-inputs)
  - [The 4-Check Input Framework](#the-4-check-input-framework)
  - [Required Inputs by Question Category](#required-inputs-by-question-category)
  - [Collector App & Data Pipeline Architecture](#collector-app--data-pipeline-architecture)
  - [Rule Pattern Templates](#rule-pattern-templates)
- [Stage 3: Formalize as a Declarative Rule Blueprint](#stage-3-formalize-as-a-declarative-rule-blueprint)
  - [Standard Rule Schema](#standard-rule-schema)
  - [Target & Action Mapping Rule of Thumb](#target--action-mapping-rule-of-thumb)
- [Stage 4: Worked Examples — End-to-End from Question to Code](#stage-4-worked-examples--end-to-end-from-question-to-code)
  - [Walkthrough A: Vertical & Horizontal Port Scan (`SCAN-01` → SQL / DuckDB)](#walkthrough-a-vertical--horizontal-port-scan-scan-01--sql--duckdb)
  - [Walkthrough B: Invalid TCP Flags (`NET-10` → Firewall / `nftables`)](#walkthrough-b-invalid-tcp-flags-net-10--firewall--nftables)
  - [Walkthrough C: RPKI / ROA Validation (`BGP-03` → API Request & Python)](#walkthrough-c-rpki--roa-validation-bgp-03--api-request--python)
  - [Walkthrough D: Composite Triage Scoring (`TRIAGE-01` → Hybrid Python)](#walkthrough-d-composite-triage-scoring-triage-01--hybrid-python)
- [Stage 5: Calibrating Thresholds & Avoiding Alert Fatigue](#stage-5-calibrating-thresholds--avoiding-alert-fatigue)
- [Quick Checklist for Adding a New Rule to Your Documentation](#quick-checklist-for-adding-a-new-rule-to-your-documentation)

---

## Stage 1: Organize Questions by Perspective (Persona)

Different stakeholders care about completely different outcomes from the exact same network traffic. Grouping questions by **persona** prevents alert fatigue and ensures every detection has an owner and an action.

| Persona | Primary Goal | Example Question |
| :--- | :--- | :--- |
| **Blue Team / SOC & Detection Eng** | Detect, triage, contain, and investigate threats | *"Is a single source IP touching many destination ports on one host (vertical scan)?"* |
| **Security / Threat Researcher** | Track macro campaigns, BGP anomalies, and AI bot trends | *"Are prefixes more-specific (`/24` replacing `/22`) suddenly advertised for critical destinations?"* |
| **Network Engineer / SRE** | Keep connectivity fast, resilient, and properly sized | *"Are DNS resolution times or TTL misconfigurations slowing down failover?"* |
| **Red Team / Offensive Hacker** | Find exposed surface, evade controls, and blend in | *"Can my payloads blend into the environment's normal User-Agent and JA4 fingerprint?"* |
| **Public Official / Regulator** | Assess systemic risk, accountability, and infrastructure health | *"Which hosting providers consistently tolerate high shares of bulletproof/DDoS traffic?"* |
| **Business Owner / Publisher** | Protect revenue, compute cost, and brand trust | *"What is the crawl-to-referral ratio for each bot operator?"* |
| **End User / Individual** | Personal safety, privacy, and home network reliability | *"Are there unknown phones, laptops, or smart-home gadgets on my Wi-Fi right now?"* |

> **Documentation Tip:** When documenting a new question, always attach a **Goal** and an **Owner**. If nobody knows what action they would take when the answer is "Yes," the question belongs in an exploratory report—not an automated alert.

---

## Stage 2: Categorize & Reverse-Engineer Required Inputs

### The 4-Check Input Framework

Before writing a line of code, run every question through four quick checks:

1. **Extract the Observable (the noun):** What specific artifact does the question inspect? *(e.g., `dst_port`, `TCP flag`, `JA4`, `Origin ASN`, `NXDOMAIN`, `MAC`, `robots.txt`, `dollar cost`)*
2. **Identify the OSI / Telemetry Layer:** Where does that observable actually live?
   * You **cannot** get `MAC` or `ARP` from HTTP logs.
   * You **cannot** get `POST` bodies or `robots.txt` from NetFlow.
3. **Determine Visibility Scope:**
   * `internal_telemetry` — Requires your own wire, firewall, router, or origin logs (Zeek, Suricata, Nginx, CDN logs).
   * `external_api` — Measurable via public APIs, BGP/CT feeds, or threat-intel sensors (Cloudflare Radar, RIPEstat, `crt.sh`, AbuseIPDB, GreyNoise, CISA KEV).
   * `hybrid` — Requires joining your internal logs against external reference/intel feeds.
4. **Add Baseline & Context Needs:** Any question using words like *"spike," "unusual," "changed,"* or *"unexpected"* automatically requires historical time-series snapshots (7/30/90-day baselines) and/or reference metadata (asset inventory, change-window calendar, official bot IP lists, billing data).

### Required Inputs by Question Category

| Question Category | Primary Persona(s) | Required Internal Telemetry | Required External / Public Inputs | Time & Context Needed |
| :--- | :--- | :--- | :--- | :--- |
| **Protocols & Ports** | Blue Team, Red Team, SRE | NetFlow/IPFIX/sFlow, firewall logs, Zeek `conn.log`, PCAP headers | — (rarely visible externally) | 7–30d port/protocol baseline; firewall exposure inventory |
| **Applications & HTTP** | Blue Team, Red Team, Business | Reverse proxy / CDN / WAF logs, API gateway logs, app auth logs | JA3/JA4 signature catalogs, HTTP exploit signatures | Endpoint catalog (read-only vs. write), auth/session state |
| **TLS & Certificates** | Blue Team, Researcher | TLS handshake logs (`ssl.log`), origin/edge cert inventory | Certificate Transparency (CT) logs, VirusTotal/Censys/Shodan cert hashes, post-quantum telemetry (Cloudflare Radar) | Cert expiration dates, expected CA allowlist |
| **IPs, Ranges & Networks** | Blue Team, Red Team, End User | Flow logs, firewall/WAF logs, DHCP leases, router client list | AbuseIPDB, GreyNoise (noise/RIOT), Tor/VPN/proxy/cloud IP lists, GeoIP DB | Known internal CIDR / RFC 1918 map; user-base geo baseline |
| **BGP & Autonomous Systems** | Researcher, Regulator, SRE | Edge router BGP RIB/neighbor logs (if peered) | RouteViews / RIPE RIS updates, RPKI/ROA validation tables, PeeringDB, Cloudflare Radar netflows/BGP | Historical origin ASN per prefix; peering/transit contracts |
| **DNS** | Blue Team, Researcher, SRE | Passive DNS / resolver query logs (`dns.log`), AD/internal DNS logs | Public passive DNS, WHOIS/RDAP (domain age), DNSSEC validation status, Cloudflare Radar DNS | Approved internal resolver list; newly registered domain feeds |
| **Bots, Crawlers & AI Traffic** | Researcher, Blue Team, Business, Regulator | Edge/CDN logs, `robots.txt` access logs, analytics referral logs | Cloudflare Radar AI/bot/crawler APIs, official crawler IP lists (Google, OpenAI, Anthropic), PTR/forward DNS | Server/CDN compute cost per endpoint; referral-to-crawl baseline |
| **Connectivity, ARP & Pings** | Blue Team, SRE, Red Team, End User | Switch/CAM tables, `arp`/DHCP logs, ICMP logs, SNMP, traceroute/MTR probes | ISP/peering outage monitors, Cloudflare Radar outage annotations | MAC-to-vendor (OUI) table; expected subnet/VLAN device inventory |
| **Port Scanning & Recon** | Blue Team, Red Team | Firewall deny logs, IDS/IPS (Suricata/Snort), WAF 404/path logs | GreyNoise Community (noise vs. targeted), Shodan/Censys | Honeypot/canary hit logs; known scanner allowlist |
| **Attacks & Malicious Traffic** | Blue Team, Researcher, Regulator | Auth/IdP logs, EDR/process telemetry, egress proxy logs, NetFlow | Cloudflare Radar L3/L7 & leaked-credential APIs, URLhaus, AlienVault OTX, CISA KEV | Threat-actor TTP mappings (MITRE ATT&CK) |
| **Triage & Validation** | Blue Team | Cross-correlated SIEM/warehouse tables joining all internal logs above | Multi-feed reputation scores (AbuseIPDB + GreyNoise + OTX + VT) | Change-management calendar, pentest windows, scheduled job list |
| **Cost, Revenue & Policy Impact** | Business, Regulator, End User | Cloud/CDN egress bills, conversion/checkout analytics, fraud/chargeback records | Public breach disclosures, ISP RPKI/DNSSEC scorecards, market/regulatory filings | Pricing/margin data, legal opt-out policies (`robots.txt`/ToS) |

### Collector App & Data Pipeline Architecture

When building a **Traffic Signal Collector** to automate the external/macro column above (Cloudflare Radar, AbuseIPDB, GreyNoise, OTX, URLhaus, VirusTotal, and CISA KEV), appending every CSV snapshot with a `fetched_at_utc` timestamp automatically builds the historical baseline required for time-series questions.

To close the gap on the remaining personas:
* **BGP / ASN & Certs:** Add public endpoints like **RIPEstat** (BGP prefix/ASN history, RPKI status) and **`crt.sh`** (Certificate Transparency logs) via configuration (e.g., `providers.json`).
* **Internal / Blue Team Questions:** Join those external CSVs against your own local logs (Zeek `conn.log` / `dns.log` / `http.log`, Nginx/Caddy access logs, or home-router logs) in **PostgreSQL** or **DuckDB**.

### Rule Pattern Templates

Within each technical category (`Protocols & Ports`, `HTTP`, `TLS`, `IPs`, `BGP`, `DNS`, `Bots`, `L2`, `Scanning`, `Attacks`), rules fall into four repeatable logic patterns:

| Pattern | Description | Example Trigger |
| :--- | :--- | :--- |
| **Static Violation** | Always wrong regardless of baseline | `dst_port == 23 (Telnet)`, RFC 1918 IP on WAN, `TLSv1.0`, invalid RPKI |
| **Ratio / Distribution Drift** | Share of traffic shifts vs. historical norm | `NXDOMAIN > 60%`, `L4 byte_share > 3 * MAD` vs. 30d median |
| **Cardinality / Burst** | Too many distinct entities in a short window | `COUNT(DISTINCT dst_port) >= 15` in `60s`, `/24` burst, IP churn |
| **Identity / Correlation Mismatch** | Two claimed signals contradict each other | `User-Agent` says `GPTBot`, but IP fails PTR/official range check |

---

## Stage 3: Formalize as a Declarative Rule Blueprint

Translate the categorized question into a tool-agnostic schema. This makes your ruleset portable across teams using different stacks.

### Standard Rule Schema
```text
RULE <ID>: <Short Name>
SCOPE:   external_api | internal_telemetry | hybrid
INPUTS:  <exact CSV / log / API source and required fields>
LOGIC:   <declarative IF/WHEN/AND or COMPUTE/COMPARE statement>
TARGET:  <SQL | Python | firewall/nftables | WAF | Suricata/Zeek | policy_audit>
ACTION:  <log | alert | rate_limit | challenge | block | enrich | report>
```

### Target & Action Mapping Rule of Thumb
* **Packet/header fields available right now** → Route to `firewall/nftables` or `WAF` (`block`, `rate_limit`, `challenge`).
* **Stateful windows, multi-CSV joins, or 30-day baselines** → Route to `SQL/dbt` or `Python` (`alert`, `enrich`, `report`).

---

## Stage 4: Worked Examples — End-to-End from Question to Code

Below are four complete walkthroughs showing how a single question becomes a categorized rule and real, runnable implementation code.

---

### Walkthrough A: Vertical & Horizontal Port Scan (`SCAN-01` → SQL / DuckDB)

* **Persona:** Blue Team / SOC Analyst
* **Original Question:** *"Is a single source IP touching many destination ports on one host (vertical scan) or the same port across many hosts (horizontal scan)?"*
* **Framework Breakdown:**
  * *Observable:* `src_ip`, `dst_ip`, `dst_port`, `ts`
  * *Layer:* Layer 3–4 (Network/Transport)
  * *Scope:* `internal_telemetry` (Zeek `conn.log` or firewall deny logs)
  * *Pattern:* Cardinality / Burst
* **Rule Blueprint:**
  ```text
  RULE SCAN-01: Vertical / Horizontal Port Scan
  SCOPE:  internal_telemetry
  INPUTS: conn.log (src_ip, dst_ip, dst_port, ts)
  LOGIC:  VERTICAL:   COUNT(DISTINCT dst_port) >= 15 ON same dst_ip IN 60s
          HORIZONTAL: COUNT(DISTINCT dst_ip)   >= 15 ON same dst_port IN 60s
  TARGET: SQL (DuckDB / PostgreSQL)
  ACTION: alert + feed IP into triage
  ```

#### Implementation (DuckDB / Standard SQL)
```sql
WITH windowed AS (
    SELECT
        date_trunc('minute', CAST(ts AS TIMESTAMP)) AS window_start,
        src_ip,
        dst_ip,
        dst_port
    FROM read_csv_auto('data/internal/conn.log.csv')
),
vertical_scans AS (
    SELECT
        window_start,
        src_ip,
        dst_ip AS target,
        'vertical_scan' AS scan_type,
        COUNT(DISTINCT dst_port) AS distinct_count
    FROM windowed
    GROUP BY window_start, src_ip, dst_ip
    HAVING COUNT(DISTINCT dst_port) >= 15
),
horizontal_scans AS (
    SELECT
        window_start,
        src_ip,
        CAST(dst_port AS VARCHAR) AS target,
        'horizontal_scan' AS scan_type,
        COUNT(DISTINCT dst_ip) AS distinct_count
    FROM windowed
    GROUP BY window_start, src_ip, dst_port
    HAVING COUNT(DISTINCT dst_ip) >= 15
)
SELECT * FROM vertical_scans
UNION ALL
SELECT * FROM horizontal_scans
ORDER BY window_start DESC, distinct_count DESC;
```

---

### Walkthrough B: Invalid TCP Flags (`NET-10` → Firewall / `nftables`)

* **Persona:** Blue Team / Network Engineer
* **Original Question:** *"Are fragmented packets or unusual TCP flag combinations (FIN, NULL, Xmas, SYN-FIN) present?"*
* **Framework Breakdown:**
  * *Observable:* TCP header flags (`FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`)
  * *Layer:* Layer 4 (Transport)
  * *Scope:* `internal_telemetry` (real-time packet headers)
  * *Pattern:* Static Violation (never valid in normal TCP)
* **Rule Blueprint:**
  ```text
  RULE NET-10: Invalid TCP Flag Combinations
  SCOPE:  internal_telemetry
  INPUTS: Packet headers (nftables / firewall)
  LOGIC:  IF tcp_flags IN ['NONE', 'FIN_ONLY', 'FIN+PSH+URG', 'SYN+FIN', 'SYN+RST'] THEN DROP & LOG
  TARGET: firewall/nftables
  ACTION: block
  ```

#### Implementation (`nftables` Ruleset)
```nft
table inet security_filter {
    chain input_tcp_sanity {
        type filter hook input priority -10; policy accept;

        # NULL scan (no flags set)
        tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 log prefix "[NET-10 NULL] " drop

        # Xmas scan (FIN + PSH + URG)
        tcp flags & (fin|psh|urg) == (fin|psh|urg) log prefix "[NET-10 XMAS] " drop

        # SYN + FIN combination
        tcp flags & (syn|fin) == (syn|fin) log prefix "[NET-10 SYN-FIN] " drop

        # SYN + RST combination
        tcp flags & (syn|rst) == (syn|rst) log prefix "[NET-10 SYN-RST] " drop
    }
}
```

---

### Walkthrough C: RPKI / ROA Validation (`BGP-03` → API Request & Python)

* **Persona:** Threat Researcher / Regulator
* **Original Question:** *"Do target IPs match the expected RPKI/ROA validation status (`valid`, `invalid`, `unknown`)?"*
* **Framework Breakdown:**
  * *Observable:* `origin_asn`, `prefix`, `rpki_status`
  * *Layer:* Routing Control Plane (BGP)
  * *Scope:* `external_api` (RIPEstat public API)
  * *Pattern:* Static Violation
* **Rule Blueprint:**
  ```text
  RULE BGP-03: RPKI / ROA Invalid Announcement
  SCOPE:  external_api
  INPUTS: RIPEstat rpki-validation endpoint (resource, prefix)
  LOGIC:  IF status IN ['invalid_asn', 'invalid_length'] THEN ALERT (high hijack/misconfig risk)
  TARGET: Python / API request
  ACTION: alert
  ```

#### Implementation 1: Direct API Request (`curl`)
```bash
curl -s "https://stat.ripe.net/data/rpki-validation/data.json?resource=3333&prefix=193.0.0.0/21" | jq '.data'
```

#### Implementation 2: Python Rule Evaluator
```python
import requests

def check_rpki_rule_bgp_03(origin_asn: int, prefix: str) -> dict:
    url = "https://stat.ripe.net/data/rpki-validation/data.json"
    params = {"resource": origin_asn, "prefix": prefix}
    resp = requests.get(url, params=params, timeout=10)
    resp.raise_for_status()

    status = resp.json().get("data", {}).get("status", "unknown")

    if status in ("invalid_asn", "invalid_length"):
        action = "ALERT"
        severity = "high"
    elif status == "unknown":
        action = "LOG"
        severity = "info"
    else:
        action = "PASS"
        severity = "none"

    return {
        "rule": "BGP-03",
        "asn": origin_asn,
        "prefix": prefix,
        "rpki_status": status,
        "action": action,
        "severity": severity,
    }

if __name__ == "__main__":
    print(check_rpki_rule_bgp_03(3333, "193.0.0.0/21"))
```

---

### Walkthrough D: Composite Triage Scoring (`TRIAGE-01` → Hybrid Python)

* **Persona:** Blue Team / SOC Analyst
* **Original Question:** *"Does the indicator show up negatively across independent sources, or could it be a benign shared NAT/CDN?"*
* **Framework Breakdown:**
  * *Observable:* `ip_address`, reputation scores, `riot` flag
  * *Layer:* Cross-plane (Enrichment / Triage)
  * *Scope:* `hybrid` (flagged internal IP enriched by multiple external APIs)
  * *Pattern:* Identity / Correlation Mismatch (weighs malicious consensus against benign shared-infrastructure signals)
* **Implementation (Python Scoring Function):**
```python
def score_ip_triage_01(signals: dict) -> dict:
    """
    signals keys (from collected CSVs / API responses):
      - abuseipdb_score: int (0-100)
      - greynoise_classification: str ('malicious', 'benign', 'unknown')
      - greynoise_riot: bool
      - otx_pulse_count: int
      - vt_malicious_engines: int
      - urlhaus_hit: bool
    """
    score = 0
    if signals.get("abuseipdb_score", 0) >= 75:
        score += 35
    if signals.get("greynoise_classification") == "malicious":
        score += 30
    if signals.get("greynoise_riot") is True:
        score -= 40  # Known benign shared infrastructure (CDN, cloud, DNS)
    if signals.get("otx_pulse_count", 0) >= 1:
        score += 20
    if signals.get("vt_malicious_engines", 0) >= 3:
        score += 30
    if signals.get("urlhaus_hit") is True:
        score += 35

    if score >= 60:
        verdict = "high_confidence_malicious"
    elif score >= 30:
        verdict = "suspicious_enrich_and_watch"
    else:
        verdict = "low_risk_or_noise"

    return {"rule": "TRIAGE-01", "score": score, "verdict": verdict}
```

---

## Stage 5: Calibrating Thresholds & Avoiding Alert Fatigue

Starting numbers in any ruleset (like `15 ports/60s`, `cv < 0.15`, or `score >= 60`) are conservative heuristics, not universal truths. Before turning an `alert` rule into an automated `block`:

1. **Run in Shadow Mode (`log` only):** Collect 7–30 days of matches without blocking.
2. **Check Against Baselines:** Use `median` and `MAD` (Median Absolute Deviation) or percentiles rather than raw averages so legitimate bursts (deployments, health checks, backups, marketing spikes) don't skew your thresholds.
3. **Add Allowlists / Context:** Suppress known jump hosts, internal health checks, official bot IP ranges, and scheduled pentest windows.
4. **Promote Gradually:** `log` → `enrich` → `alert` → `challenge / rate_limit` → `block`.

---

## Quick Checklist for Adding a New Rule to Your Documentation

- [ ] **Persona & Goal:** Who is asking this, and what will they do if it triggers?
- [ ] **Observable & Layer:** Which exact fields are needed, and which log/API provides them?
- [ ] **Scope Tag:** Is it `internal_telemetry`, `external_api`, or `hybrid`?
- [ ] **Pattern Type:** Static violation, ratio drift, cardinality burst, or identity mismatch?
- [ ] **Declarative Rule Block:** Written using `RULE / SCOPE / INPUTS / LOGIC / TARGET / ACTION`.
- [ ] **Runnable Example:** Includes at least one SQL query, firewall snippet, Python function, or `curl` command.