# How I Determine Required Inputs

For any network-traffic question, I reverse-engineer the input using four quick checks:

## 1. Extract the observable (the noun) What specific artifact does the question inspect? (port, TCP flag, JA4, Origin ASN, NXDOMAIN, MAC, robots.txt, dollar cost.)

## 2. Identify the OSI / telemetry layer Where does that observable actually exist? You can't get MAC/ARP from HTTP logs, and you can't get POST bodies or robots.txt from NetFlow

## 3. Determine visibility scope (internal vs. external) Does the question require your own wire/origin data (private telemetry), or internet-wide measurements (public APIs, BGP/CT feeds, threat-intel sensors)?

## 4. Add baseline & context needs Any question using words like "spike," "unusual," "changed," or "unexpected" automatically requires historical time-series snapshots (7/30/90-day baselines) and/or reference metadata (asset inventory, change-window calendar, official bot IP lists, billing data)

## Required Inputs by Question Category

|                               |                                            |                                                                                 |                                                                                                                     |                                                                  |
| :---------------------------- | :----------------------------------------- | :------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------ | :--------------------------------------------------------------- |
| Question Category             | Primary Persona(s)                         | Required Internal Telemetry                                                     | Required External / Public Inputs                                                                                   | Time & Context Needed                                            |
| Protocols & Ports             | Blue Team, Red Team, SRE                   | NetFlow/IPFIX/sFlow, firewall logs, Zeek conn.log, PCAP headers                 | â€” (rarely visible externally)                                                                                     | 7â€“30d port/protocol baseline; firewall exposure inventory      |
| Applications & HTTP           | Blue Team, Red Team, Business              | Reverse proxy / CDN / WAF logs, API gateway logs, app auth logs                 | JA3/JA4 signature catalogs, HTTP exploit signatures                                                                 | Endpoint catalog (read-only vs. write), auth/session state       |
| TLS & Certificates            | Blue Team, Researcher                      | TLS handshake logs (ssl.log), origin/edge cert inventory                        | Certificate Transparency (CT) logs, VirusTotal/Censys/Shodan cert hashes, post-quantum telemetry (Cloudflare Radar) | Cert expiration dates, expected CA allowlist                     |
| IPs, Ranges & Networks        | Blue Team, Red Team, End User              | Flow logs, firewall/WAF logs, DHCP leases, router client list                   | AbuseIPDB, GreyNoise (noise/RIOT), Tor/VPN/proxy/cloud IP lists, GeoIP DB                                           | Known internal CIDR / RFC 1918 map; user-base geo baseline       |
| BGP & Autonomous Systems      | Researcher, Regulator, SRE                 | Edge router BGP RIB/neighbor logs (if peered)                                   | RouteViews / RIPE RIS updates, RPKI/ROA validation tables, PeeringDB, Cloudflare Radar netflows/BGP                 | Historical origin ASN per prefix; peering/transit contracts      |
| DNS                           | Blue Team, Researcher, SRE                 | Passive DNS / resolver query logs (dns.log), AD/internal DNS logs               | Public passive DNS, WHOIS/RDAP (domain age), DNSSEC validation status, Cloudflare Radar DNS                         | Approved internal resolver list; newly registered domain feeds   |
| Bots, Crawlers & AI Traffic   | Researcher, Blue Team, Business, Regulator | Edge/CDN logs, robots.txt access logs, analytics referral logs                  | Cloudflare Radar AI/bot/crawler APIs, official crawler IP lists (Google, OpenAI, Anthropic), PTR/forward DNS        | Server/CDN compute cost per endpoint; referral-to-crawl baseline |
| Connectivity, ARP & Pings     | Blue Team, SRE, Red Team, End User         | Switch/CAM tables, arp/DHCP logs, ICMP logs, SNMP, traceroute/MTR probes        | ISP/peering outage monitors, Cloudflare Radar outage annotations                                                    | MAC-to-vendor (OUI) table; expected subnet/VLAN device inventory |
| Port Scanning & Recon         | Blue Team, Red Team                        | Firewall deny logs, IDS/IPS (Suricata/Snort), WAF 404/path logs                 | GreyNoise Community (noise vs. targeted), Shodan/Censys                                                             | Honeypot/canary hit logs; known scanner allowlist                |
| Attacks & Malicious Traffic   | Blue Team, Researcher, Regulator           | Auth/IdP logs, EDR/process telemetry, egress proxy logs, NetFlow                | Cloudflare Radar L3/L7 & leaked-credential APIs, URLhaus, AlienVault OTX, CISA KEV                                  | Threat-actor TTP mappings (MITRE ATT\&CK)                        |
| Triage & Validation           | Blue Team                                  | Cross-correlated SIEM/warehouse tables joining all internal logs above          | Multi-feed reputation scores (AbuseIPDB \+ GreyNoise \+ OTX \+ VT)                                                  | Change-management calendar, pentest windows, scheduled job list  |
| Cost, Revenue & Policy Impact | Business, Regulator, End User              | Cloud/CDN egress bills, conversion/checkout analytics, fraud/chargeback records | Public breach disclosures, ISP RPKI/DNSSEC scorecards, market/regulatory filings                                    | Pricing/margin data, legal opt-out policies (robots.txt/ToS)     |

## Key Takeaway for Your Collector App

Right now, your Traffic Signal Collector covers the external/macro column well Cloudflare Radar, AbuseIPDB, GreyNoise, OTX, URLhaus, VirusTotal, and CISA KEV. Because every CSV appends with fetched_at_utc, you automatically build the historical baseline required for time-series questions.

To close the gap on the remaining personas:

- BGP / ASN & Certs add public endpoints like RIPEstat (BGP prefix/ASN history, RPKI status) and crt.sh (Certificate Transparency logs) via providers.json.

- Internal / Blue Team questions require joining those external CSVs against your own local logs (Zeek conn.log / dns.log / http.log, Nginx/Caddy access logs, or home-router logs) in PostgreSQL or DuckDB.

## How Do You Determine Each Rule Category?

I break each rule category down by where the signal lives on the stack and what unit of data you're aggregating, keeping the groups aligned with standard network layers and analyst workflows:

### 1. Scope boundary (layer \+ log source)

A category corresponds to one primary observable plane:

    - Layer 2 (ARP/MAC/DHCP)

    - Layer 3-4 (IP/ports/TCP flags)

    Routing control plane (BGP/ASNs/RPKI)
    Naming (DNS)
    Encryption (TLS/CT certs)
    Application (HTTP/bots/auth).
    Anything that spans multiple planes goes into cross-signal triage (TRIAGE-01) or attack chains (ATK-\*)

### 2. Behavior pattern inside each category

#### Within a layer, rules split into four recurring templates

- Static violation (forbidden port, bogon IP, deprecated TLS, invalid RPKI)

- Ratio / distribution drift (NXDOMAIN share, S0/RST ratio, L4 protocol share vs. 30-day baseline)

- Cardinality / burst (DISTINCT dst_port in 60s, /24 burst, IP churn)

- Identity / correlation mismatch (User-Agent vs. JA4, SNI vs. Host, claimed bot vs. official IP range)

1. Target & action mapping
   Rules that only need packet/header fields right now route to firewall/nftables/WAF (block or rate_limit);
   Rules needing stateful windows, joins across CSVs, or 30-day baselines route to SQL/dbt/Python (alert, enrich, or report).

2. Threshold calibration
   Starting numbers (like 15 ports/60s or cv \< 0.15) are conservative heuristics, not universal truths. You tune them against your own 30 day baseline using median/MAD or percentiles so legitimate bursts (deployments, health checks, backups) don't trigger noise.

---

## Which Rules to Build First

Rank every rule by data you already have × signal-to-noise × blast radius, in three waves:

### Wave 1 — Zero-extra-telemetry rules (run today on your collector CSVs)

- ⁠BGP-01⁠ (hijacks/leaks)
- ⁠BGP-03⁠ (RPKI invalid)
- ⁠TLS-04⁠ (⁠crt.sh⁠ lookalike bursts)
- BOT-01⁠ (AI bot share shifts)
- ⁠ATK-03⁠ (CISA KEV)
- ⁠TRIAGE-01⁠ (composite IP scoring).

### Wave 2 — Low-effort, high-confidence static blocks (if you run a server/router)

- ⁠NET-05⁠ (cleartext/legacy ports)
- ⁠NET-10⁠ (invalid TCP flags)
- ⁠IP-03⁠ (bogon leaks)
- ⁠HTTP-05⁠ (direct-to-origin bypass)
- ⁠DNS-06⁠ (DNS rebinding). Almost zero false positives.

### Wave 3 — Stateful & baseline rules (once you have 7–30 days of logs)

⁠- NET-01⁠ (L4 drift)

- ⁠HTTP-04⁠ (byte asymmetry)
- ⁠BOT-05⁠ (regular-interval scrapers)
- ⁠ATK-02⁠ (C2 beaconing). These catch subtler threats but need history to avoid noise.

### 1. Which Target / Tool Fits

| If the rule needs...                                      | Put it in...                              | Typical Action                          |
| :-------------------------------------------------------- | :---------------------------------------- | :-------------------------------------- |
| Single packet or single request header, right now         | `nftables` / firewall / Cloudflare WAF    | `block`, `rate_limit`, `challenge`      |
| Protocol parsing, payload inspection, or short flow state | Suricata / Zeek / Fail2ban                | `alert`, `block_temp`                   |
| Joins across CSVs/APIs, 7–30d baselines, or scoring       | Python / SQL (PostgreSQL or DuckDB) / dbt | `enrich`, `classify`, `report`, `alert` |
| Cross-referencing vendor lists or compliance status       | Scheduled audit script / report           | `review_policy`, `notify_owner`         |

Rule of thumb: enforce at the earliest layer that can prove the violation with near-zero false positives; push everything requiring context, correlation, or time windows to SQL/Python.

#### 1. What Thresholds to Set

Never treat hard-coded starter numbers (⁠15 ports/60s⁠, ⁠35 chars⁠, ⁠cv \< 0.15⁠) as permanent. Set thresholds in this order:

1. Collect in ⁠log⁠-only mode first (7 days minimum, 30 days ideal) so normal traffic patterns—cron jobs, backups, health checks, traffic peaks—show up in the distribution.

2. Use robust baselines instead of averages — averages get skewed by a single outage or attack. Use median \+ 3 × MAD (Median Absolute Deviation) or the 99th percentile (⁠p99⁠) per hour-of-week.

3. Require a floor (minimum volume) — ratios explode on tiny samples (⁠3/4 NXDOMAIN \= 75%⁠). Always pair a ratio with a count floor (e.g., ⁠nxdomain_ratio \> 0.6 AND count \>= 30⁠).

4. Tune by false-positive budget — tighten or loosen until the rule fires at a rate you can actually review (e.g., ⁠\< 5⁠ high-priority alerts/day) rather than muting the whole channel.
