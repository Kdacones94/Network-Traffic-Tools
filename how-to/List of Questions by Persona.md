# List of Questions by Persona

## 1. Blue Team / SOC Analyst & Detection Engineer

**Goal:** Detect, triage, contain, and investigate threats on owned networks and applications.

### Protocols & Ports
- Which Layer 4 protocols (TCP, UDP, ICMP, SCTP, QUIC) account for the bulk of traffic by bytes, packets, and session count, and has that ratio shifted?
- Are any non-standard or ephemeral ports carrying sustained, high-volume, or persistent connections?
- Is application traffic running on mismatched ports (e.g., SSH on 443, DNS on 53/udp vs tcp)?

### Applications & HTTP
- Which endpoints are receiving the highest volume of authenticated vs unauthenticated requests?
- Are there unusual user-agents or JA3/JA4 fingerprints hitting login or API routes?
- Have any endpoints started returning higher 4xx/5xx rates?

### TLS & Certificates
- Are any certificates for our domains approaching expiration or issued by an unexpected CA?
- Are there lookalike or typosquat certificates in Certificate Transparency logs?

### IPs, Ranges & Networks
- Which external IPs are generating the most rejected or suspicious connections?
- Are any internal RFC1918 addresses appearing on external interfaces?

### BGP & Autonomous Systems
- Are any of our prefixes being announced by an unexpected origin ASN?
- Are there MOAS events or RPKI-invalid announcements for our space?

### DNS
- What is the NXDOMAIN ratio from our resolvers?
- Are there high-entropy subdomains that could indicate tunneling?

### Bots, Crawlers & AI Traffic
- Which bots or AI crawlers are hitting our properties, and has the mix changed?
- Are any bots ignoring robots.txt or hitting sensitive paths?

## 2. Red Team / Adversary Simulation

**Goal:** Identify gaps an attacker could exploit and validate detection coverage.

- Which external services are reachable without authentication?
- Are there legacy protocols still enabled that should be disabled?
- What does the BGP announcement surface look like for our prefixes?

## 3. Researcher / Threat Intel

**Goal:** Understand internet-wide patterns and emerging threats.

- What are the dominant bot and AI crawler trends this week?
- Which ASNs are most frequently involved in BGP leaks or hijacks?
- What is the current distribution of RPKI validity?

## 4. SRE / Network Operations

**Goal:** Maintain availability, performance, and correct routing.

- Are there unexpected changes in traffic volume or protocol mix?
- Is any prefix experiencing MOAS or path changes that could affect reachability?
- Are DNS resolvers healthy (low NXDOMAIN, expected answer rates)?

## 5. Business / Product

**Goal:** Understand cost, usage, and customer impact.

- Which bots or crawlers are consuming the most bandwidth or compute?
- Are AI training crawlers a growing share of traffic?

This list is the source for the detection rules and coverage tracking in the project.
