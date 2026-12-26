# Network Traffic Detection & Rule Blueprint

Converted from the persona-organized network questions using the 4-step **Question to Algorithm Framework** (Observable → Layer → Scope → Baseline/Context). Each rule is written as a declarative or procedural statement ready to translate into SQL, Python, or the project's rule_engine.

## Wave 1 — BGP & Routing

### BGP-01 — Unexpected Origin ASN
**Question:** Are any of our prefixes being announced by an AS that is not us?
**Observable:** Origin ASN of prefix announcements.
**Layer:** BGP.
**Scope:** External (RouteViews, RIPE, Cloudflare Radar).
**Baseline:** Owned prefix list + expected origin ASN.
**Rule:** Alert if prefix in owned inventory has origin_asn not in allowed set.

### BGP-02 — MOAS
**Question:** Is the same prefix announced by multiple origins?
**Rule:** Alert on multi-origin AS (MOAS) for critical prefixes.

### BGP-03 — RPKI Invalid
**Question:** Are there RPKI-invalid announcements for our space?
**Rule:** Alert if RPKI status is invalid for owned prefixes.

## Wave 2 — TLS, Bots, and Application

### TLS-04 — Lookalike Certificates
**Question:** Are there certificates for domains that look like ours?
**Rule:** Flag CT entries with low edit distance to brand domains.

### BOT-01 — Bot / Crawler Activity
**Question:** Which bots are hitting us and has the mix changed?
**Rule:** Aggregate bot traffic by user-agent or ASN and alert on significant shifts.

### ATK-03 — Known Exploited Vulnerabilities
**Question:** Do any of our exposed services match known exploited CVEs?
**Rule:** Join inventory with CISA KEV (or similar) and alert on matches.

## Wave 3 — DNS, Network, and Triage

### DNS-01 — High NXDOMAIN
**Rule:** Alert if NXDOMAIN ratio exceeds threshold over a window.

### DNS-04 — High-Entropy Subdomains
**Rule:** Flag queries with high Shannon entropy in the subdomain.

### NET-03 — Protocol on Unexpected Port
**Rule:** Alert when a known protocol appears on a non-standard port.

### NET-05 — Cleartext Where TLS Expected
**Rule:** Alert on legacy cleartext protocols that should be encrypted.

### TRIAGE-01 — IP Reputation
**Rule:** Score an IP using multiple threat-intel sources and surface high-confidence malicious infrastructure.

## How to use this blueprint

1. Pick a question from the persona list.
2. Apply the four-step framework to identify required inputs.
3. Write the rule in the form above.
4. Implement collection in `traffic_radar.py` and evaluation in `rule_engine.py`.
5. Add a test case.
6. Map the rule to a MITRE ATT&CK tactic in `mitre_mapping.py` when relevant.

This blueprint is the living specification for the detection engine.
