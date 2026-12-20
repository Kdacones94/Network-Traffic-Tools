# Network Traffic Detection & Rule Blueprint

Converted from the persona-organized network questions using the 4-step **Question to Algorithm Framework** (`Observable → Layer → Scope → Baseline/Context`). Each rule is written as a declarative or procedural statement ready to translate into **SQL/dbt**, **Python**, **nftables/firewall rules**, **Cloudflare WAF expressions**, or **Suricata/Zeek** signatures.

---

## Rule Schema Template

```text
RULE <ID>: <Name>
SCOPE:   external_api | internal_telemetry | hybrid
INPUTS:  <exact CSV / log / API source>
LOGIC:   <declarative IF/WHEN/AND or procedural COMPUTE/COMPARE statement>
TARGET:  <SQL | Python | firewall/nftables | WAF | Suricata/Zeek | policy_audit>
ACTION:  <log | alert | rate_limit | challenge | block | enrich>
```

---

## 1. Protocols & Ports (Blue Team / SRE / Red Team Defense)

**RULE NET-01 — Layer 4 Protocol Share Drift**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `conn.log` / NetFlow (`proto`, `orig_bytes`, `resp_bytes`, `ts`)
- **LOGIC:** `COMPUTE byte_share, packet_share, session_share GROUP BY proto, window(1h). COMPARE TO median(last_30d, same_hour_of_week). FLAG IF abs(current - baseline) > 3 * MAD OR > 25%.`
- **TARGET:** SQL/dbt | **ACTION:** `alert`

**RULE NET-02 — Non-Standard / Ephemeral Port Persistence**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `conn.log` (`id.resp_p`, `duration`, `orig_bytes`, `resp_bytes`)
- **LOGIC:** `IF dst_port NOT IN approved_service_ports AND (session_duration > 300s OR total_bytes > 50MB OR repeat_count >= 5 IN 1h) THEN FLAG as persistent_nonstandard_port.`
- **TARGET:** SQL / Zeek | **ACTION:** `alert`

**RULE NET-03 — Protocol-Port Mismatch**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Zeek `conn.log` (`service`, `id.resp_p`) / Suricata `app-layer`
- **LOGIC:** `IF (detected_protocol == 'ssh' AND dst_port != 22) OR (detected_protocol == 'dns' AND dst_port NOT IN [53, 853]) OR (detected_protocol == 'http' AND dst_port NOT IN [80, 443, 8080, 8443]) THEN FLAG as protocol_port_mismatch.`
- **TARGET:** Suricata / Zeek | **ACTION:** `alert`

**RULE NET-04 — Unapproved Exposed Privileged Ports**
- **SCOPE:** `hybrid` | **INPUTS:** Firewall policy / external scan (`Shodan`) + `approved_ports_allowlist`
- **LOGIC:** `IF dst_port < 1024 AND direction == 'inbound' AND dst_port NOT IN approved_external_ports THEN FLAG as unapproved_exposure.`
- **TARGET:** Firewall / nftables | **ACTION:** `block` + `alert`

**RULE NET-05 — Cleartext / Legacy Protocol Presence**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `conn.log` / packet headers (`id.resp_p`, `service`)
- **LOGIC:** `IF proto IN ['telnet', 'ftp', 'smb1', 'snmpv1', 'snmpv2'] OR (dst_port == 3389 AND src_ip NOT IN management_cidrs) OR (dst_port == 80 AND path MATCHES '/(login|auth|token|admin)') THEN FLAG.`
- **TARGET:** Firewall / Suricata | **ACTION:** `block` + `alert`

**RULE NET-06 — Half-Open / Abnormal TCP Handshake Ratio**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `conn.log` (`conn_state`, `history`, `id.orig_h`)
- **LOGIC:** `COMPUTE ratio = count(state IN ['S0', 'REJ', 'RSTOS0', 'RSTR']) / NULLIF(count(total_syn), 0) GROUP BY src_ip, window(5m). IF count(total_syn) >= 50 AND ratio > 0.75 THEN FLAG as syn_anomaly_or_scan.`
- **TARGET:** SQL / nftables rate-limit | **ACTION:** `rate_limit` + `alert`

**RULE NET-07 — Unauthorized East-West Admin Traffic**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `conn.log` (`id.orig_h`, `id.resp_h`, `id.resp_p`) + `segment_map`
- **LOGIC:** `IF src_zone != dst_zone AND dst_port IN [22, 135, 445, 3389, 5985, 5986] AND src_ip NOT IN jump_hosts_allowlist THEN FLAG as lateral_movement_candidate.`
- **TARGET:** Internal firewall / Suricata | **ACTION:** `alert`

**RULE NET-08 — Oversized ICMP / GRE / DNS Tunneling Payloads**
- **SCOPE:** `internal_telemetry` | **INPUTS:** PCAP / Suricata / `dns.log` (`proto`, `payload_len`, `qname`)
- **LOGIC:** `IF (proto == 'ICMP' AND payload_len > 128) OR (proto == 'DNS' AND udp_payload_len > 512) OR (proto == 'GRE' AND src_ip NOT IN approved_tunnel_peers) THEN FLAG as covert_tunnel_candidate.`
- **TARGET:** Suricata / Firewall | **ACTION:** `alert`

**RULE NET-09 — IPv4 / IPv6 Policy & Logging Parity**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `conn.log` (`ip_version`) + firewall ruleset audit
- **LOGIC:** `COMPARE rule_count(ip_version=6) AND logged_events(ip_version=6) AGAINST ip_version=4. IF traffic_share(ipv6) > 1% AND (missing_drop_rules OR logging_gap) THEN FLAG as ipv6_blindspot.`
- **TARGET:** Policy audit / CI check | **ACTION:** `alert`

**RULE NET-10 — Invalid TCP Flag Combinations & Fragmentation**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Packet headers / `nftables` / Suricata
- **LOGIC:** `IF tcp_flags IN ['NONE', 'FIN_ONLY', 'FIN+PSH+URG', 'SYN+FIN', 'SYN+RST'] OR (ip_frag_offset > 0 AND frag_len < 68) THEN DROP AND LOG as malformed_probe.`
- **TARGET:** Firewall / nftables | **ACTION:** `block`

---

## 2. Applications & HTTP (Blue Team / Business / Red Team Defense)

**RULE HTTP-01 — User-Agent vs. TLS/HTTP Fingerprint Mismatch**
- **SCOPE:** `internal_telemetry` | **INPUTS:** CDN/WAF logs (`user_agent`, `ja4`, `http2_settings`) + `known_fingerprint_map`
- **LOGIC:** `IF user_agent MATCHES '(Chrome|Firefox|Safari|GPTBot|ClaudeBot)' AND ja4 NOT IN expected_ja4_set(user_agent_family) THEN FLAG as spoofed_client.`
- **TARGET:** WAF / Python | **ACTION:** `challenge`

**RULE HTTP-02 — Unexpected HTTP Method Spike**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Access logs (`method`, `uri_path`, `status`) + `endpoint_catalog`
- **LOGIC:** `IF uri_path IN read_only_endpoints AND method IN ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'CONNECT'] THEN FLAG.`
- **TARGET:** WAF / SQL | **ACTION:** `block`

**RULE HTTP-03 — Auth / Admin / Backup Error Concentration**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Access logs (`src_ip`, `uri_path`, `status`, `ts`)
- **LOGIC:** `GROUP BY src_ip, window(5m). IF count(status IN [401, 403, 404, 405, 429]) >= 25 AND share(uri_path MATCHES '/(login|auth|api|admin|backup|\\.env|\\.git)') > 0.6 THEN FLAG as targeted_probing.`
- **TARGET:** WAF / Fail2ban / SQL | **ACTION:** `rate_limit`

**RULE HTTP-04 — Asymmetric Request / Response Byte Ratio**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Access logs (`req_bytes`, `resp_bytes`, `method`, `src_ip`)
- **LOGIC:** `IF (method == 'GET' AND resp_bytes / NULLIF(req_bytes, 0) > 500 AND requests_per_min > 30) OR (method IN ['POST', 'PUT'] AND req_bytes > 10MB AND uri_path NOT IN upload_endpoints) THEN FLAG as scraping_or_exfiltration.`
- **TARGET:** SQL / WAF | **ACTION:** `alert`

**RULE HTTP-05 — Direct-to-Origin WAF Bypass**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Origin access logs (`src_ip`, `cf_connecting_ip`, `host`) + `cdn_ip_ranges`
- **LOGIC:** `IF dst_host IN cdn_protected_hosts AND src_ip NOT IN cdn_ip_ranges THEN DROP AND FLAG as origin_bypass.`
- **TARGET:** Origin firewall / nftables | **ACTION:** `block`

**RULE HTTP-06 — Session / Token Replay Across Networks**
- **SCOPE:** `internal_telemetry` | **INPUTS:** App auth logs (`session_id_hash`, `src_ip`, `asn`, `user_agent`, `geo_lat_lon`, `ts`)
- **LOGIC:** `FOR consecutive events WITH SAME session_id_hash WITHIN 15m: IF (asn_changed AND user_agent_changed) OR implied_speed_kmh > 900 THEN FLAG as token_replay.`
- **TARGET:** SQL / SIEM | **ACTION:** `alert` + `revoke_session`

**RULE HTTP-07 — Encoded Attack Payload Detection**
- **SCOPE:** `internal_telemetry` | **INPUTS:** WAF / access logs (`query_string`, `req_body_sample`, `uri_path`)
- **LOGIC:** `NORMALIZE url_decode(2x). IF MATCHES '(union\\s+select|\\.\\./|;|\\|\\||<script|base64_decode|/etc/passwd|cmd\\.exe)' THEN FLAG as injection_or_traversal.`
- **TARGET:** WAF / Suricata | **ACTION:** `block`

**RULE HTTP-08 — Forced HTTP/1.1 Downgrade / Smuggling Check**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Access logs (`http_version`, `headers`)
- **LOGIC:** `IF (both 'Content-Length' AND 'Transfer-Encoding' IN headers) OR (share(http_version == 'HTTP/1.1') spikes > 3x baseline FROM single_asn) THEN FLAG as smuggling_or_downgrade.`
- **TARGET:** WAF / Reverse proxy | **ACTION:** `block`

**RULE HTTP-09 — Deprecated API Version Traffic**
- **SCOPE:** `internal_telemetry` | **INPUTS:** API gateway logs (`uri_path`, `src_ip`, `api_key_id`) + `deprecated_routes`
- **LOGIC:** `IF uri_path IN deprecated_routes THEN GROUP BY api_key_id, src_ip, count(*) AS hits ORDER BY hits DESC.`
- **TARGET:** SQL/dbt | **ACTION:** `log` + `notify_owner`

---

## 3. TLS & Certificates (Blue Team / Researcher)

**RULE TLS-01 — Deprecated TLS / Downgrade Handshake**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Zeek `ssl.log` / CDN logs (`tls_version`, `cipher`)
- **LOGIC:** `IF tls_version IN ['TLSv1.0', 'TLSv1.1', 'SSLv3'] OR cipher CONTAINS ['RC4', '3DES', 'NULL', 'EXPORT'] THEN FLAG as weak_tls.`
- **TARGET:** Edge TLS config / Suricata | **ACTION:** `block` + `log`

**RULE TLS-02 — Suspicious Certificate Age / Issuer**
- **SCOPE:** `hybrid` | **INPUTS:** `ssl.log` + `data/crtsh/domain_certs.csv` (`not_before`, `not_after`, `issuer_name`)
- **LOGIC:** `IF is_self_signed OR now() > not_after OR (now() - not_before) < 7d OR issuer_name NOT IN expected_ca_allowlist THEN FLAG as untrusted_or_fresh_cert.`
- **TARGET:** Python / SQL | **ACTION:** `alert`

**RULE TLS-03 — SNI / SAN / Host Header Mismatch**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `ssl.log` (`server_name`, `san_list`) + `http.log` (`host`)
- **LOGIC:** `IF http_host != tls_sni OR http_host NOT MATCHING any_entry(san_list) THEN FLAG as domain_fronting_or_spoof.`
- **TARGET:** Reverse proxy / Suricata | **ACTION:** `alert`

**RULE TLS-04 — Certificate Transparency Lookalike Burst**
- **SCOPE:** `external_api` | **INPUTS:** `data/crtsh/domain_certs.csv` (`name_value`, `not_before`, `issuer_name`)
- **LOGIC:** `COMPUTE levenshtein_or_homoglyph(name_value, brand_domains). IF distance <= 2 AND name_value NOT IN owned_domains THEN FLAG; IF count(new_certs, window=24h) >= 5 THEN escalate.`
- **TARGET:** Python / SQL | **ACTION:** `alert`

**RULE TLS-05 — Shared Certificate / Key Reuse Across Malicious IPs**
- **SCOPE:** `external_api` | **INPUTS:** CT / VirusTotal / Shodan cert hash + `data/urlhaus/recent_urls.csv`
- **LOGIC:** `IF cert_sha256 APPEARS ON >= 2 DISTINCT IPs AND at_least_one_ip IN threat_feeds THEN FLAG all_sharing_ips AS linked_infrastructure.`
- **TARGET:** SQL / Python | **ACTION:** `enrich` + `alert`

**RULE TLS-06 — Rare JA3/JA4 Persistent Outbound Beacon**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `ssl.log` (`ja4`, `id.orig_h`, `id.resp_h`, `ts`)
- **LOGIC:** `IF count(DISTINCT id.orig_h WHERE ja4 == X) <= 2 AND count(DISTINCT id.resp_h) == 1 AND connection_count >= 10 IN 24h THEN FLAG as rare_fingerprint_beacon.`
- **TARGET:** SQL / SIEM | **ACTION:** `alert`

---

## 4. IP Addresses, Ranges & Networks (Blue Team / End User)

**RULE IP-01 — Never-Before-Seen External IP**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `conn.log` (`id.orig_h`, `id.resp_h`, `ts`) + 30d historical table
- **LOGIC:** `IF src_ip NOT IN seen_ips(last_30d) AND dst_port IN sensitive_ports THEN FLAG for enrichment.`
- **TARGET:** SQL / Python pipeline | **ACTION:** `enrich`

**RULE IP-02 — High-Risk Network Class Tagging**
- **SCOPE:** `hybrid` | **INPUTS:** Flow logs + `data/ripestat/network_info.csv` + Tor/VPN/hosting IP lists
- **LOGIC:** `TAG src_ip WITH network_type IN ['residential', 'hosting', 'mobile', 'tor_exit', 'vpn_proxy', 'bulletproof']. IF network_type IN ['tor_exit', 'bulletproof'] AND uri_path MATCHES auth_endpoints THEN challenge_or_block.`
- **TARGET:** WAF / SQL | **ACTION:** `challenge`

**RULE IP-03 — Bogon / RFC 1918 Leak Detection**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Edge firewall logs (`src_ip`, `dst_ip`, `interface`)
- **LOGIC:** `IF interface == 'external_wan' AND (src_ip IN [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16, 0.0.0.0/8]) THEN DROP AND LOG as spoofed_or_bogon.`
- **TARGET:** Firewall / nftables | **ACTION:** `block`

**RULE IP-04 — Coordinated CIDR Burst Detection**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Access logs (`src_ip`, `uri_path`, `ts`)
- **LOGIC:** `AGGREGATE BY mask(src_ip, /24 OR /48), uri_path, window(5m). IF distinct_ips >= 5 AND total_requests > threshold_per_cidr AND max_req_per_single_ip < single_ip_limit THEN FLAG as distributed_cidr_burst.`
- **TARGET:** SQL / WAF | **ACTION:** `rate_limit`

**RULE IP-05 — High IP Churn on Sensitive Endpoints**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Access logs (`src_ip`, `uri_path`, `ts`)
- **LOGIC:** `COMPUTE churn = distinct(src_ip) / total_requests GROUP BY uri_path, window(15m). IF uri_path IN ['/login', '/api/token', '/checkout'] AND total_requests > 100 AND churn > 0.7 THEN FLAG as rotating_proxy_or_botnet.`
- **TARGET:** SQL / WAF | **ACTION:** `challenge`

---

## 5. BGP & Autonomous Systems (Researcher / Regulator / SRE)

**RULE BGP-01 — Detected Hijack or Route Leak Event**
- **SCOPE:** `external_api` | **INPUTS:** `data/cloudflare_radar/bgp_hijacks_events.csv`, `data/cloudflare_radar/bgp_leaks_events.csv`
- **LOGIC:** `IF event.confidence >= 5 (hijack) OR event.involved_asn IN watched_asns OR event.involved_country IN watched_countries THEN ALERT with prefix, hijacker_asn, victim_asn, start_time.`
- **TARGET:** Python / SQL | **ACTION:** `alert`

**RULE BGP-02 — Multi-Origin AS (MOAS) Conflict**
- **SCOPE:** `external_api` | **INPUTS:** `data/cloudflare_radar/bgp_routes_moas.csv` (`prefix`, `origins`)
- **LOGIC:** `IF prefix IN watched_prefixes AND count(DISTINCT origin_asn) > 1 AND new_origin NOT IN authorized_origin_asns THEN FLAG as moas_conflict.`
- **TARGET:** Python / SQL | **ACTION:** `alert`

**RULE BGP-03 — RPKI / ROA Invalid Announcement**
- **SCOPE:** `external_api` | **INPUTS:** `data/ripestat/rpki_validation.csv` (`resource`, `prefix`, `status`)
- **LOGIC:** `IF status IN ['invalid_asn', 'invalid_length'] THEN FLAG as rpki_invalid (high hijack/misconfig risk). IF status == 'unknown' THEN log_governance_gap.`
- **TARGET:** Python / SQL / Regulator scorecard | **ACTION:** `alert`

**RULE BGP-04 — More-Specific Prefix Injection**
- **SCOPE:** `external_api` | **INPUTS:** `data/ripestat/bgp_state.csv` + `data/cloudflare_radar/bgp_top_prefixes.csv`
- **LOGIC:** `IF announced_prefix IS subnet_of(baseline_prefix) AND prefix_len(announced) > prefix_len(baseline) AND origin_asn != baseline_origin_asn THEN FLAG as subprefix_hijack_candidate.`
- **TARGET:** Python / SQL | **ACTION:** `alert`

**RULE BGP-05 — Disproportionate Attack Share by ASN**
- **SCOPE:** `external_api` | **INPUTS:** `data/cloudflare_radar/layer7_attacks_summary.csv` + `data/cloudflare_radar/bgp_top_ases.csv` + `data/abuseipdb/blacklist.csv`
- **LOGIC:** `JOIN abuse_counts BY origin_asn. COMPUTE abuse_ratio = malicious_ips_or_attacks / total_announced_ips. RANK DESC. FLAG top ASNs exceeding 3x peer median.`
- **TARGET:** SQL/dbt (Researcher & Regulator) | **ACTION:** `report`

**RULE BGP-06 — Cross-Attack Shared Upstream Transit**
- **SCOPE:** `external_api` | **INPUTS:** `data/ripestat/bgp_state.csv` (`path`) + `data/alienvault_otx/subscribed_pulses.csv`
- **LOGIC:** `EXTRACT upstream_asn = path[-2] FOR each malicious indicator. IF >= 3 unrelated campaigns share SAME upstream_asn IN 30d THEN FLAG hosting/transit concentration.`
- **TARGET:** SQL / Python | **ACTION:** `report`

---

## 6. DNS (Blue Team / Researcher / SRE)

**RULE DNS-01 — High NXDOMAIN / DGA Ratio**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `dns.log` (`id.orig_h`, `rcode_name`, `query`)
- **LOGIC:** `GROUP BY src_ip, window(10m). IF count(rcode_name == 'NXDOMAIN') >= 30 AND nxdomain_ratio > 0.6 THEN FLAG as dga_or_enum.`
- **TARGET:** SQL / Zeek | **ACTION:** `alert`

**RULE DNS-02 — Suspicious Record Type & Size**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `dns.log` (`qtype_name`, `query`, `answers`)
- **LOGIC:** `IF qtype_name IN ['TXT', 'NULL', 'ANY'] AND (queries_per_min > 20 OR avg_answer_len > 250) THEN FLAG as dns_tunnel_or_amp.`
- **TARGET:** Suricata / DNS RPZ | **ACTION:** `alert`

**RULE DNS-03 — Unauthorized External Resolver / DoH Bypass**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `conn.log` (`id.orig_h`, `id.resp_h`, `id.resp_p`) + `known_doh_ips`
- **LOGIC:** `IF (dst_port IN [53, 853] AND dst_ip NOT IN internal_resolvers) OR (dst_port == 443 AND dst_ip IN known_doh_ips) THEN FLAG as resolver_bypass.`
- **TARGET:** Firewall / nftables | **ACTION:** `block` + `log`

**RULE DNS-04 — High-Entropy Subdomain Tunneling**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `dns.log` (`query`)
- **LOGIC:** `EXTRACT leftmost_label. IF len(label) > 35 AND shannon_entropy(label) > 3.8 AND query_count(parent_domain) > 20 IN 15m THEN FLAG as dns_exfiltration.`
- **TARGET:** Python / Zeek | **ACTION:** `alert`

**RULE DNS-05 — Fast-Flux Low-TTL Cycling**
- **SCOPE:** `hybrid` | **INPUTS:** `dns.log` (`query`, `answers`, `TTLs`)
- **LOGIC:** `IF min(TTL) < 60s AND count(DISTINCT resolved_ip) >= 5 IN 1h AND count(DISTINCT asn(resolved_ip)) >= 3 THEN FLAG as fast_flux.`
- **TARGET:** SQL / Python | **ACTION:** `alert`

**RULE DNS-06 — DNS Rebinding / Private-IP Answer**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `dns.log` (`query`, `answers`)
- **LOGIC:** `IF domain NOT IN internal_zones AND resolved_ip IN [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8] THEN BLOCK AND FLAG as dns_rebinding.`
- **TARGET:** DNS resolver RPZ / Zeek | **ACTION:** `block`

---

## 7. Bots, Crawlers & Automated AI Traffic (Researcher / Business / Regulator)

**RULE BOT-01 — AI Bot Purpose & Share Shift**
- **SCOPE:** `external_api` | **INPUTS:** `data/cloudflare_radar/ai_bots_summary.csv` + `data/cloudflare_radar/ai_bots_timeseries.csv`
- **LOGIC:** `COMPUTE share(crawl_purpose IN ['training', 'search', 'user_agent_fetch']) BY snapshot_date. FLAG IF 7d_delta > 20% OR unverified_bot_share > 0.5.`
- **TARGET:** SQL/dbt | **ACTION:** `report`

**RULE BOT-02 — Claimed Bot Identity Verification**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Access logs (`src_ip`, `user_agent`) + `official_bot_prefixes` + PTR/A DNS
- **LOGIC:** `IF user_agent MATCHES '(Googlebot|GPTBot|ClaudeBot|PerplexityBot)' AND NOT (src_ip IN official_ranges[bot] OR forward(reverse(src_ip)) == src_ip) THEN DROP AS fake_bot.`
- **TARGET:** WAF / Python | **ACTION:** `block`

**RULE BOT-03 — `robots.txt` Violation Tracking**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Access logs (`src_ip`, `user_agent`, `uri_path`) + parsed `robots.txt`
- **LOGIC:** `IF uri_path MATCHES disallowed_rule(user_agent) AND status == 200 THEN INCREMENT violation_count(bot_operator). FLAG IF violation_count > 10 IN 24h.`
- **TARGET:** SQL / WAF | **ACTION:** `rate_limit` + `report`

**RULE BOT-04 — Crawl-to-Referral Value Ratio**
- **SCOPE:** `hybrid` | **INPUTS:** Access logs / `data/cloudflare_radar/crawlers_summary.csv` + analytics referrals
- **LOGIC:** `COMPUTE ratio = crawl_requests(operator) / NULLIF(referral_sessions(operator), 0). FLAG operators WHERE ratio > 100 AND cost_per_1k_requests > budget_threshold.`
- **TARGET:** SQL/dbt (Business / Publisher) | **ACTION:** `review_policy`

**RULE BOT-05 — Machine-Regular Interval & Zero-Asset Fetch**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Access logs (`src_ip`, `uri_path`, `ts`)
- **LOGIC:** `COMPUTE stddev(inter_request_gap_s) AND asset_ratio = count(CSS|JS|IMG) / count(HTML). IF count(HTML) >= 20 AND stddev(gap) < 0.15s AND asset_ratio == 0 THEN FLAG as automated_scraper.`
- **TARGET:** SQL / Python | **ACTION:** `challenge`

---

## 8. Connectivity, ARP & Pings (Blue Team / SRE / End User)

**RULE L2-01 — ARP Spoofing / Duplicate IP-to-MAC**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `arpwatch` / Zeek `arp.log` (`ip`, `mac`, `op`)
- **LOGIC:** `IF same_ip maps to >= 2 DISTINCT mac_addresses WITHIN 5m OR gratuitous_arp_rate > 10/min FROM single_mac THEN FLAG as arp_spoofing_candidate.`
- **TARGET:** Switch DAI / arpwatch | **ACTION:** `alert`

**RULE L2-02 — ICMP Ping Sweep**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `conn.log` / firewall (`proto == 'ICMP'`, `type == 8`, `src_ip`, `dst_ip`)
- **LOGIC:** `IF count(DISTINCT dst_ip) >= 15 FROM single_src_ip WITHIN 60s THEN FLAG as ping_sweep.`
- **TARGET:** IDS / nftables | **ACTION:** `rate_limit` + `alert`

**RULE L2-03 — Rogue MAC / Unknown Device Join**
- **SCOPE:** `internal_telemetry` | **INPUTS:** DHCP leases / router client list (`mac`, `oui_vendor`) + `known_devices`
- **LOGIC:** `IF mac NOT IN known_devices THEN ALERT owner with oui_vendor, assigned_ip, first_seen_ts.`
- **TARGET:** Home/SMB router script | **ACTION:** `alert`

---

## 9. Port Scanning & Recon (Blue Team / Red Team Defense)

**RULE SCAN-01 — Vertical / Horizontal Port Scan**
- **SCOPE:** `internal_telemetry` | **INPUTS:** Firewall deny logs / `conn.log` (`src_ip`, `dst_ip`, `dst_port`, `ts`)
- **LOGIC:** `VERTICAL: count(DISTINCT dst_port) >= 15 ON same_dst_ip IN 60s. HORIZONTAL: count(DISTINCT dst_ip) >= 15 ON same_dst_port IN 60s.`
- **TARGET:** Suricata / nftables / SQL | **ACTION:** `block_temp` + `alert`

**RULE SCAN-02 — Opportunistic Noise vs. Targeted Scanner Classification**
- **SCOPE:** `hybrid` | **INPUTS:** Scanner IPs from `SCAN-01` + `data/greynoise/community_ip.csv`
- **LOGIC:** `JOIN src_ip ON greynoise.ip. IF http_status == 404 (not seen scanning internet-wide) AND hit_count > 10 THEN escalate AS targeted_recon. IF classification == 'benign' OR riot == True THEN deprioritize.`
- **TARGET:** Python / SQL triage | **ACTION:** `prioritize`

---

## 10. Attacks, Multi-Signal Triage & Policy Checks

**RULE ATK-01 — Credential Stuffing & Leaked Credentials**
- **SCOPE:** `hybrid` | **INPUTS:** Auth logs + `data/cloudflare_radar/leaked_credential_checks_summary.csv`
- **LOGIC:** `IF (failed_logins >= 10 AND distinct_usernames >= 5 FROM single_ip IN 5m) OR (distinct_ips >= 20 ON same_username IN 10m) THEN FLAG as brute_force_or_stuffing.`
- **TARGET:** WAF / IdP / SQL | **ACTION:** `rate_limit` + `challenge`

**RULE ATK-02 — Periodic C2 Beaconing**
- **SCOPE:** `internal_telemetry` | **INPUTS:** `conn.log` (`id.orig_h`, `id.resp_h`, `id.resp_p`, `ts`, `orig_bytes`)
- **LOGIC:** `COMPUTE coefficient_of_variation(inter_arrival_times) = stddev / mean. IF connection_count >= 12 IN 6h AND cv < 0.15 AND dst_ip NOT IN known_services THEN FLAG as beacon.`
- **TARGET:** SQL / Python | **ACTION:** `alert`

**RULE ATK-03 — Active CVE Exploitation Watch**
- **SCOPE:** `hybrid` | **INPUTS:** `data/cisa_kev/catalog.csv` (`cveID`, `vendorProject`, `product`) + asset inventory
- **LOGIC:** `JOIN cisa_kev.product ON asset_inventory.software. IF match AND asset_is_internet_facing THEN PRIORITY_ALERT (patch SLA).`
- **TARGET:** SQL / Python | **ACTION:** `alert`

**RULE TRIAGE-01 — Composite Malicious Confidence Score**
- **SCOPE:** `hybrid` | **INPUTS:** `abuseipdb/check_ip.csv`, `greynoise/community_ip.csv`, `alienvault_otx/ip_general.csv`, `virustotal/ip_report.csv`, `urlhaus/host_lookup.csv`
- **LOGIC:**
  ```text
  score = 0
  IF abuseipdb.abuseConfidenceScore >= 75:  score += 35
  IF greynoise.classification == 'malicious': score += 30
  IF greynoise.riot == True:                  score -= 40  # known benign shared infra
  IF otx.pulse_info.count >= 1:               score += 20
  IF virustotal.malicious_engines >= 3:       score += 30
  IF urlhaus.query_status == 'ok':            score += 35
  IF score >= 60 THEN verdict = 'high_confidence_malicious'
  ELIF score >= 30 THEN verdict = 'suspicious_enrich_and_watch'
  ELSE verdict = 'low_risk_or_noise'
  ```
- **TARGET:** Python / dbt scoring model | **ACTION:** `classify` + `route`
