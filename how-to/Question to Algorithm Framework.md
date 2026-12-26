# How I Determine Required Inputs

For any network-traffic question, I reverse-engineer the input using four quick checks:

## 1. Extract the observable (the noun)
What specific artifact does the question inspect? (port, TCP flag, JA4, Origin ASN, NXDOMAIN, MAC, robots.txt, dollar cost.)

## 2. Identify the OSI / telemetry layer
Where does that observable actually exist? You can't get MAC/ARP from HTTP logs, and you can't get POST bodies or robots.txt from NetFlow.

## 3. Determine visibility scope (internal vs. external)
Does the question require your own wire/origin data (private telemetry), or internet-wide measurements (public APIs, BGP/CT feeds, threat-intel sensors)?

## 4. Add baseline & context needs
Any question using words like "spike," "unusual," "changed," or "unexpected" automatically requires historical time-series snapshots (7/30/90-day baselines) and/or reference metadata (asset inventory, change-window calendar, official bot IP lists, billing data).

## Required Inputs by Question Category

| Question Category | Primary Persona(s) | Required Internal Telemetry | Required External / Public Inputs | Time & Context Needed |
|---|---|---|---|---|
| Protocols & Ports | Blue Team, Red Team, SRE | NetFlow/IPFIX/sFlow, firewall logs, Zeek conn.log, PCAP headers | — (rarely visible externally) | 7–30d port/protocol baseline; firewall exposure inventory |
| Applications & HTTP | Blue Team, Red Team, Business | Reverse proxy / CDN / WAF logs, API gateway logs, app auth logs | JA3/JA4 signature catalogs, HTTP exploit signatures | Endpoint catalog (read-only vs. write), auth/session state |
| TLS & Certificates | Blue Team, Researcher | TLS handshake logs (ssl.log), origin/edge cert inventory | Certificate Transparency (CT) logs, VirusTotal/Censys/Shodan cert hashes | Cert expiration dates, expected CA allowlist |
| IPs, Ranges & Networks | Blue Team, Red Team, End User | Flow logs, firewall/WAF logs, DHCP leases | AbuseIPDB, GreyNoise, Tor/VPN/proxy lists, GeoIP | Known internal CIDR map; user-base geo baseline |
| BGP & Autonomous Systems | Researcher, Regulator, SRE | Edge router BGP RIB/neighbor logs | RouteViews / RIPE RIS, RPKI/ROA, PeeringDB, Cloudflare Radar | Historical origin ASN per prefix |
| DNS | Blue Team, Researcher, SRE | Passive DNS / resolver query logs | Public passive DNS, WHOIS/RDAP, DNSSEC status | Approved resolver list; newly registered domain feeds |
| Bots, Crawlers & AI Traffic | Researcher, Blue Team, Business | Edge/CDN logs, robots.txt access logs | Cloudflare Radar AI/bot APIs, official crawler IP lists | Compute cost per endpoint; referral baseline |
| Connectivity, ARP & Pings | Blue Team, SRE, Red Team | Switch/CAM tables, arp/DHCP logs, ICMP logs | ISP outage monitors | MAC-to-vendor table; expected device inventory |

This framework turns any open question into a concrete list of inputs before you write a single line of collection or detection code.
