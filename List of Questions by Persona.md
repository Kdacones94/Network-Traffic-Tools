1. Blue Team / SOC Analyst & Detection Engineer

Goal: Detect, triage, contain, and investigate threats on owned networks and applications.

Protocols & Ports

&nbsp;Which Layer 4 protocols (⁠TCP⁠, ⁠UDP⁠, ⁠ICMP⁠, ⁠SCTP⁠, ⁠QUIC⁠) account for the bulk of traffic by bytes, packets, and session count, and has that ratio shifted?

&nbsp;Are any non-standard or ephemeral ports carrying sustained, high-volume, or persistent connections?

&nbsp;Is application traffic running on mismatched ports (e.g., SSH on ⁠443⁠, HTTP on ⁠8080⁠, DNS over non-⁠53⁠ ports, raw TCP on ⁠53⁠)?

&nbsp;Which privileged ports (⁠\< 1024⁠) are exposed externally, and which actually need to be?

&nbsp;Are legacy or high-risk cleartext protocols (⁠Telnet⁠, ⁠FTP⁠, ⁠HTTP⁠, ⁠SMB v1⁠, ⁠SNMP v1/v2⁠, ⁠RDP⁠ exposed directly) appearing anywhere on the wire?

&nbsp;What is the ratio of ⁠TCP⁠ handshakes (⁠SYN⁠ → ⁠SYN-ACK⁠ → ⁠ACK⁠) to ⁠RST⁠, ⁠FIN⁠, or half-open sessions?

&nbsp;Is there unexpected east-west traffic between segments on administrative ports (⁠22⁠, ⁠3389⁠, ⁠5985/5986⁠, ⁠445⁠, ⁠135⁠)?

&nbsp;Are ⁠ICMP⁠, ⁠GRE⁠, or ⁠DNS⁠ payloads unusually large, suggesting tunneling or encapsulation?

&nbsp;What is the distribution of ⁠IPv4⁠ vs. ⁠IPv6⁠ traffic, and are security controls/logging applied equally to both?

&nbsp;Are fragmented packets or unusual ⁠TTL⁠ / TCP flag combinations (⁠FIN⁠, ⁠NULL⁠, ⁠Xmas⁠, ⁠SYN-FIN⁠) present?

Applications & HTTP

&nbsp;Which User-Agent strings, JA3/JA4 TLS fingerprints, and HTTP/2/HTTP/3 settings frames dominate requests, and do claimed User-Agents match their TLS/HTTP fingerprints?

&nbsp;What is the distribution of HTTP methods (⁠GET⁠, ⁠POST⁠, ⁠PUT⁠, ⁠DELETE⁠, ⁠HEAD⁠, ⁠OPTIONS⁠, ⁠PATCH⁠, ⁠CONNECT⁠)? Are write or ⁠OPTIONS⁠ methods spiking on read-only endpoints?

&nbsp;Which endpoints receive the highest error rates (⁠401⁠, ⁠403⁠, ⁠404⁠, ⁠405⁠, ⁠429⁠, ⁠5xx⁠), and are those concentrated on auth, API, admin, or backup paths?

&nbsp;Are request/response byte ratios asymmetric (small requests triggering huge responses for scraping/amplification, or large outbound ⁠POST⁠ bodies indicating exfiltration)?

&nbsp;What ⁠Referer⁠ and ⁠Origin⁠ headers appear, and is direct-to-origin traffic bypassing the CDN/WAF?

&nbsp;Are session cookies, JWTs, or API keys being replayed across different IPs, ASNs, or User-Agents within impossible travel windows?

&nbsp;Are query strings or request bodies carrying encoded payloads (⁠base64⁠, hex, URL-double-encoding), SQL/command syntax, or path traversal sequences (⁠../⁠)?

&nbsp;What is the ratio of HTTP/1.1 vs. HTTP/2 vs. HTTP/3, and are attackers downgrading to HTTP/1.1 to slip past tooling or exploit smuggling?

&nbsp;Which API versions or deprecated routes are still getting hit, and by whom?

TLS & Certificates

&nbsp;Which TLS versions and cipher suites are negotiated (⁠TLS 1.3⁠, ⁠TLS 1.2⁠, deprecated ⁠1.0/1.1⁠), and are clients attempting downgrade handshakes?

&nbsp;Are certificates self-signed, expired, newly issued (⁠\< 7 days⁠ old), short-lived, or issued by unexpected Certificate Authorities?

&nbsp;Do the Subject Alternative Names (SANs) and Common Name (CN) match the requested ⁠SNI⁠ and HTTP ⁠Host⁠ header?

&nbsp;Are outbound connections bypassing TLS verification, using certificate pinning anomalies, or sending unencrypted credentials?

&nbsp;What is the JA3/JA3S or JA4/JA4S fingerprint prevalence—is a rare fingerprint talking to a single external host repeatedly?

IP Addresses, Address Ranges & Networks

&nbsp;Which source and destination IPs appear for the first time (never-before-seen IPs) in this window?

&nbsp;Is traffic originating from residential/consumer ISPs, cloud/hosting providers, mobile carriers, Tor exit nodes, VPN/proxy ranges, or known bulletproof hosting blocks?

&nbsp;Are private/RFC 1918 (⁠10.0.0.0/8⁠, ⁠172.16.0.0/12⁠, ⁠192.168.0.0/16⁠), loopback, link-local (⁠169.254.0.0/16⁠), or bogon/unallocated ranges appearing where they shouldn't?

&nbsp;Which CIDR blocks (⁠/24⁠, ⁠/16⁠, IPv6 ⁠/48⁠, ⁠/64⁠) generate coordinated bursts even when individual IPs stay below rate limits?

&nbsp;How many distinct ports, URLs, or internal hosts does a single external IP touch?

&nbsp;Is geolocation consistent with the user base, business hours, and expected service regions?

&nbsp;Are high-reputation cloud egress IPs generating unexpected outbound traffic from your own infrastructure?

&nbsp;What is the churn rate of source IPs targeting the same endpoint (low IP reuse often indicates botnets or rotating proxies)?

DNS

&nbsp;Which domain names, TLDs (⁠.zip⁠, ⁠.top⁠, ⁠.xyz⁠, newly registered domains), and subdomains show sudden query spikes?

&nbsp;What is the ratio of ⁠NXDOMAIN⁠ and ⁠SERVFAIL⁠ responses to successful answers (high ⁠NXDOMAIN⁠ rates suggest DGA malware or brute-force subdomain enumeration)?

&nbsp;Which record types are requested (⁠A⁠, ⁠AAAA⁠, ⁠TXT⁠, ⁠MX⁠, ⁠CNAME⁠, ⁠ANY⁠, ⁠NULL⁠, ⁠PTR⁠), and are ⁠TXT⁠/⁠NULL⁠/⁠ANY⁠ queries unusually frequent or oversized?

&nbsp;Are clients bypassing internal/approved resolvers and querying external DNS (⁠8.8.8.8⁠, ⁠1.1.1.1⁠) or DoH/DoT endpoints directly?

&nbsp;Do TTL values drop sharply right before an IP switch (fast-flux infrastructure) or sit abnormally low (⁠\< 60s⁠)?

&nbsp;Are subdomains unusually long, high-entropy, or base32/hex-encoded (classic DNS tunneling/exfiltration)?

&nbsp;Are queried domains resolving to unexpected ASNs, private IPs (DNS rebinding), or known sinkholes?

&nbsp;Is DNSSEC validation enabled and failing unexpectedly for critical domains?

&nbsp;Are ⁠PTR⁠ (reverse DNS) lookups consistent with forward ⁠A⁠/⁠AAAA⁠ records for claiming crawlers and mail servers?

Bots & Automated Traffic

&nbsp;Do requests from claimed bots (e.g., Googlebot, GPTBot, ClaudeBot) actually verify via official IP ranges and reverse/forward DNS?

&nbsp;Do request timings look machine-regular (fixed intervals, zero jitter) or bursty without loading static assets (CSS, JS, images, fonts)?

&nbsp;Are headless browsers leaving automation signatures in TLS, HTTP/2 frame ordering, or missing client-hint headers?

&nbsp;Are bots rotating User-Agents while keeping the exact same IP, subnet, or JA4 fingerprint?

Connectivity, ARP & Pings

&nbsp;Are there duplicate IP-to-MAC mappings, unsolicited gratuitous ARP replies, or high ARP request-to-reply ratios on a LAN segment (ARP spoofing/MITM or host discovery)?

&nbsp;Which hosts are broadcasting excessive ⁠ARP⁠ "who-has" sweeps across unused subnet addresses?

&nbsp;Are ⁠ICMP⁠ Echo Requests (pings) coming sequentially or randomly across an entire subnet (ping sweep)?

&nbsp;Are ⁠ICMP⁠ Time Exceeded, Destination Unreachable, or Redirect messages spiking (routing loops, firewall drops, traceroute probes, or spoofing)?

&nbsp;Are unexpected new MAC addresses (unrecognized OUI vendors) joining the network or sending traffic?

&nbsp;Do DHCP lease patterns show rogue servers, abnormal renewal rates, or sudden exhaustion?

Port Scanning & Reconnaissance

&nbsp;Is a single source IP touching many destination ports on one host (vertical scan) or the same port across many hosts (horizontal scan)?

&nbsp;Are scans stealthy/half-open (⁠SYN⁠-only without completing ⁠ACK⁠, ⁠FIN⁠, ⁠NULL⁠, ⁠Xmas⁠), slow/low-and-slow across hours, or fast bursts?

&nbsp;Which ports are being probed most often right now (e.g., newly disclosed CVE services, database ports, IoT, admin panels)?

&nbsp;Does a source IP follow up a port scan immediately with banner grabbing, version-specific probes, or exploit payloads?

&nbsp;Is the scanning IP classified as broad internet-wide "noise" (mass scanners like Shodan/researchers/opportunistic bots) or targeted specifically at your infrastructure?

&nbsp;Are sequential URL/path probes looking for ⁠.env⁠, ⁠.git/config⁠, ⁠/wp-admin⁠, ⁠/phpmyadmin⁠, ⁠/actuator⁠, ⁠/swagger⁠, or backup archives?

&nbsp;Are distributed IPs dividing the port range or host list among themselves to evade per-IP thresholds?

Types of Attacks & Malicious Traffic

&nbsp;Is the pattern volumetric (⁠Layer 3/4⁠ UDP/SYN/ICMP flood, DNS/NTP/SSDP amplification) or application-layer (⁠Layer 7⁠ HTTP flood, slowloris, cache-busting query strings)?

&nbsp;Are there repeated authentication failures across many usernames from few IPs (brute force), or across many IPs trying a few common passwords (password spraying / credential stuffing)?

&nbsp;Are leaked-credential signals appearing on login or token endpoints?

&nbsp;Do outbound connections exhibit periodic low-volume beaconing (C2 check-ins), long-lived reverse shells, or staging downloads of executables/scripts?

&nbsp;Are lateral movement patterns present (new ⁠SMB⁠, ⁠RDP⁠, ⁠WinRM⁠, ⁠SSH⁠, or ⁠Kerberos⁠ connections between workstations or from DMZ into internal subnets)?

&nbsp;Is there staging/exfiltration behavior (large compressed archives sent outbound to cloud storage, pastebins, Telegram/Discord webhooks, or unknown ASNs off-hours)?

&nbsp;Are requests exploiting known vulnerabilities (check against actively exploited catalogs like CISA KEV)?

&nbsp;Is there evidence of BGP hijacking, DNS poisoning, ARP spoofing, or phishing/typosquatting infrastructure redirecting users?

&nbsp;Are APIs showing scraping, enumeration (sequential IDs/BOLA), replay, or token abuse?

Triage & Validation (How to Tell If Traffic Is Malicious)

&nbsp;Baseline deviation: Is this IP, ASN, port, protocol, URI, volume, or time-of-day unusual compared to the last 7/30/90 days for this specific host or app?

&nbsp;Multi-signal corroboration: Does the indicator show up negatively across independent sources (e.g., high AbuseIPDB confidence, malicious GreyNoise classification, active OTX pulses, URLhaus listing, or VirusTotal detections)?

&nbsp;Noise vs. targeted: Is the source mass-scanning the entire internet (opportunistic noise) or hitting only your specific endpoints/credentials (targeted)?

&nbsp;Shared-infrastructure check: Could the IP be a benign NAT gateway, CDN edge, cloud tenant, corporate VPN, or known RIOT service picking up stray abuse reports?

&nbsp;Intent & sequence: Does the session follow normal human/app flow (DNS → TLS → page → static assets → normal exit), or jump straight into anomalous probes, auth bypasses, or payloads?

&nbsp;Identity consistency: Do the claimed User-Agent, reverse DNS/forward DNS, ASN ownership, TLS fingerprint, and geolocation all tell the same story?

&nbsp;Direction & blast radius: Was the connection initiated inbound or outbound, did it succeed (⁠200 OK⁠ vs. ⁠403/404⁠), and how many internal hosts/accounts interacted with it?

&nbsp;Persistence & repeatability: Was it a one-off probe or a recurring pattern (beaconing interval, retry loop, follow-on lateral movement)?

&nbsp;Business context: Is there a legitimate change window, penetration test, deployment, marketing campaign, or backup job that explains the spike?

2. Security / Threat Researcher & Intel Analyst

Goal: Track macro web patterns, campaigns, attacker infrastructure, and automated AI trends across the open internet (ideal for Cloudflare Radar \+ threat-intel APIs).

BGP & Autonomous Systems (ASNs)

&nbsp;Which origin ASNs send the most legitimate vs. anomalous or blocked traffic?

&nbsp;Has a prefix suddenly changed origin ASN, AS-path length, or upstream transit provider (potential route hijack or leak)?

&nbsp;Are prefixes more-specific (⁠/24⁠ replacing a ⁠/22⁠ or ⁠/16⁠) suddenly being advertised for critical destinations?

&nbsp;Are there new route announcements or withdrawals matching the start time of a latency spike, outage, or DDoS event?

&nbsp;Do target IPs match the expected RPKI/ROA validation status (⁠valid⁠, ⁠invalid⁠, ⁠unknown⁠)?

&nbsp;Which ASNs are disproportionately represented in Layer 7 attacks, credential stuffing, or automated scraping?

&nbsp;Are two seemingly unrelated attacks sharing the same upstream transit ASN or hosting provider?

&nbsp;Are dormant prefixes suddenly waking up to host short-lived phishing, spam, or botnet infrastructure?

Bots, Crawlers & Automated AI Traffic

&nbsp;What share of total HTML and API requests is human vs. verified bot vs. unverified automated traffic?

&nbsp;Among AI bots, what is the breakdown by purpose (⁠training⁠, ⁠search indexing⁠, ⁠user-triggered agent fetch⁠)?

&nbsp;Are crawlers honoring ⁠robots.txt⁠ directives and crawl-delay headers, or hitting disallowed paths anyway?

&nbsp;How is global AI bot traffic shifting across operators, industries, and regions over 7/30/90-day windows?

&nbsp;Are unverified scrapers disguising themselves as residential browsers or adopting legitimate AI bot User-Agents?

&nbsp;How fast do newly disclosed CVEs trigger automated scanning waves across global sensor networks?

TLS, Certificates & Infrastructure Correlation

&nbsp;Are there spikes in Certificate Transparency (CT) logs for lookalike or newly registered subdomains mimicking brands or infrastructure?

&nbsp;Is the same certificate or public key hash reused across unrelated malicious IPs or C2 servers?

&nbsp;Are post-quantum key exchanges enabled on edges/origins, and what share of clients negotiate them?

&nbsp;Which malware families or threat-actor clusters share the same registrar, nameservers, hosting ASN, or JA4S server fingerprint?

&nbsp;How long is the average lifetime of a malicious URL or C2 domain before it goes offline or gets sinkholed?

&nbsp;Are indicators moving from bulletproof hosting into legitimate SaaS/cloud platforms ("living off trusted services")?

Macro Attack & Protocol Shifts

&nbsp;Are attacks shifting from volumetric Layer 3/4 floods toward low-and-slow Layer 7 or API-abuse campaigns?

&nbsp;Which industries and countries are absorbing the largest share of Layer 7 attacks and leaked-credential checks right now?

&nbsp;Are botnet sizes shrinking while per-bot HTTP/2/HTTP/3 request amplification grows?

&nbsp;How do internet outages, subsea cable cuts, or geopolitical events correlate with spikes in scanning, BGP anomalies, or DDoS?

3. Network Engineer / SRE

Goal: Keep connectivity fast, resilient, predictable, and properly sized.

Connectivity, Routing & Performance

&nbsp;Where do RTT/latency, jitter, and packet loss change sharply along the path (local gateway, ISP, transit, origin)?

&nbsp;Are MTU/fragmentation mismatches causing silent stalls on large payloads while small pings succeed?

&nbsp;Is traffic hairpinning or taking an unexpectedly long geographic/AS path before reaching your network?

&nbsp;Are asymmetric routes causing stateful firewalls or load balancers to drop valid packets?

&nbsp;What is the cache hit ratio at the CDN/edge vs. origin, and are cache-busting query strings driving origin load?

&nbsp;Are connection pools, NAT ports, or ephemeral port ranges nearing exhaustion during peak hours?

&nbsp;Are DNS resolution times or TTL misconfigurations slowing down failover or creating uneven traffic distribution?

&nbsp;Is IPv6 routing performing at parity with IPv4, or are clients falling back silently?

4. Red Team / Offensive Hacker

Goal: Discover exposed surface, evade controls, and blend into normal traffic.

Reconnaissance & Attack Surface

&nbsp;Which externally reachable IPs, subdomains, shadow APIs, or forgotten staging hosts lack WAF/CDN protection and allow direct-to-origin requests?

&nbsp;Which services advertise exact software versions in HTTP headers, TLS certs, SSH banners, or error pages?

&nbsp;Are internal IP addresses, usernames, or cloud metadata clues leaking in headers, JS bundles, DNS ⁠TXT⁠ records, or SAN certificates?

&nbsp;Which privileged ports or legacy protocols respond differently depending on source IP or TCP flag probing?

Evasion & Blending In

&nbsp;Which outbound ports, protocols (⁠443⁠, ⁠53⁠, ⁠ICMP⁠, ⁠QUIC⁠), and cloud SaaS destinations pass through egress filtering uninspected?

&nbsp;Can my payloads blend into the environment's normal User-Agent, JA3/JA4 fingerprint, HTTP/2 frame order, and business-hour volume?

&nbsp;At what request rate, jitter interval, or IP rotation speed do WAF rules, IDS thresholds, and account lockouts fail to trigger?

&nbsp;Are security logs dropping IPv6, ⁠UDP⁠, fragmented packets, or specific HTTP/1.1 smuggling edge cases?

&nbsp;Which high-reputation residential proxies, mobile carriers, or shared cloud ASNs are least likely to be blocked by geo/reputation rules?

&nbsp;Does ARP, LLMNR/NBT-NS, or IPv6 SLAAC allow passive credential capture or MITM positioning on the local subnet?

5. Public Official / Regulator & Policy Maker

Goal: Assess systemic risk, accountability, critical-infrastructure exposure, and societal harm.

Systemic Risk & Critical Infrastructure

&nbsp;Which critical sectors (healthcare, power, water, transit, finance, government) are experiencing the sharpest rise in automated or state-aligned attacks?

&nbsp;How concentrated is essential internet traffic across a small number of CDNs, cloud providers, DNS resolvers, or submarine cables (single points of failure)?

&nbsp;Which domestic networks or ISPs still fail to implement RPKI/ROA validation, DNSSEC, or BCP 38 (source-address spoofing prevention)?

&nbsp;Is traffic for domestic citizens routing unexpectedly through foreign or adversarial autonomous systems?

Accountability, Markets & Governance

&nbsp;Which hosting providers or ASNs consistently tolerate high shares of bulletproof hosting, malware distribution, or unmitigated DDoS traffic without enforcement?

&nbsp;Are automated AI crawlers ignoring publisher ⁠robots.txt⁠ opt-outs at scale, and what remedies exist for unauthorized data harvesting?

&nbsp;Are outages or slowdowns caused by accidental misconfiguration, commercial peering disputes, natural disasters, or deliberate censorship/shutdowns?

&nbsp;Do breach notifications and public threat reports accurately reflect the scale and cross-border movement of automated attacks?

6. Business Owner / Publisher / Product Leader

Goal: Protect revenue, infrastructure cost, conversion quality, and brand trust.

Cost, Value & Abuse Impact

&nbsp;What is the crawl-to-referral ratio for each bot operator (how many pages they scrape vs. how much referral traffic they send back)?

&nbsp;Is automated traffic spiking specifically on expensive endpoints (search, pricing, checkout, AI/LLM endpoints, pagination) to scrape or exhaust compute?

&nbsp;How much of our monthly CDN, egress bandwidth, and database bill is being burned by unverified bots and scrapers rather than paying customers?

&nbsp;Are scrapers undercutting our pricing or cloning proprietary content/catalogs in real time?

&nbsp;Are credential stuffing, fake account signups, gift-card checks, or promo-code abuse eroding revenue and skewing analytics?

&nbsp;How many real human users are accidentally getting blocked or delayed by overly aggressive CAPTCHAs, WAF rules, or IP bans?

&nbsp;Are brand-impersonating lookalike domains siphoning customer traffic or trust?

7. Non-Technical Concerned Individual / End User

Goal: Understand personal safety, privacy, cost, and everyday internet reliability without jargon.

Safety, Privacy & Everyday Impact

&nbsp;Is my home Wi-Fi or personal device sending data to servers I don't recognize, especially while I'm asleep or not using it?

&nbsp;Are there unknown phones, laptops, or smart-home gadgets connected to my network right now?

&nbsp;Is this link, email, or website actually run by the company it claims to be, or is it a fake copy trying to steal my login or card info?

&nbsp;Who can see which websites I visit—my internet provider, public Wi-Fi operator, advertiser, or the websites themselves?

&nbsp;Why is my internet suddenly slow—is it my router, a local outage, someone hogging bandwidth, or a problem with the site I'm visiting?

&nbsp;Is my personal data or password already showing up in leaked-login attacks elsewhere on the web?

&nbsp;Are automated programs driving up the price of tickets, shoes, or products I'm trying to buy—or flooding my feed with fake accounts?

&nbsp;If I click "decline" or opt out, is that website or app actually stopping its tracking?