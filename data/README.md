# Collected Data

This directory holds telemetry collected by `traffic_radar.py` and inputs for `rule_engine.py`.

## Layout

```
data/
├── cloudflare_radar/     # Cloudflare Radar endpoints (BGP, bots, attacks, etc.)
├── cisa_kev/              # CISA Known Exploited Vulnerabilities catalog
├── internal/              # Local Zeek/Suricata-style logs (conn.log.csv, http.log.csv, dns.log.csv)
└── README.md
```

**Important:** Do **not** commit real sensitive internal traffic logs. The `.gitignore` already excludes `data/internal/`.

Placeholders for expected CSV names are listed in the root README.
