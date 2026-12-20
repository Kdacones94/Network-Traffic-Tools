# Network Traffic Detection Engine (Waves 1–3 + Interactive TUI)

> An app to help you take your questions and turn them into real code that you can answer them with.

### Description

Have you ever wondered how to take questions and turn them into actionable insights? Have you ever wondered how to take questions about data you already have and turn that into real procedural rulesets? Have you wanted to learn how to take your questions about something and wanted to know how to turn it into code?

Then this application is for you.

This app not only has a TUI to help you move through and create different datasets and a rich set of help commands. But in the project documentation, there is a framework that I lay out for how to ask questions.

This process asks questions about computer networking concepts and then breaks that down into categories of questions. Next, it breaks them down even further by the perspective of the person who is asking the question. After, you learn how to translate all of that information into real rulesets that are programming language/framework/software agnosticp so you can then use them anywhere. Finally, I translate those rulessets into code and I also have a feature to list out which questions were not answered along with why.

---

## Directory index for `traffic_signal_collector`

- [traffic_radar.py](traffic_radar.py) — External threat-intel, BGP, CT, and Cloudflare Radar API collector and CLI.
- [rule_engine.py](rule_engine.py) — Procedural Waves 1–3 detection engine, data readiness audit, and CLI entrypoint.
- [tui.py](tui.py) — Interactive terminal UI with ANSI styling, bar charts, directory tree, audit view, and coverage menu.
- [coverage.py](coverage.py) — Persona question coverage registry, stacked bar visuals, and gap table reporter.

## Configuration & Environment

- [providers.json](providers.json) — API provider definitions, auth rules, endpoints, and named collection suites.
- [.env](.env) — Local environment variables and API keys present in archive.
- [.env.example](.env.example) — Template for required and optional API keys.

## Documentation & Blueprints

- [README.md](README.md) — Project overview and quick-start commands.
- [Network_Detection_Rules_Blueprint.md](Network_Detection_Rules_Blueprint.md) — Detailed blueprint of network detection rules.

## Tests & Editor Workspace

- [test_collector.py](test_collector.py) — Test suite for the signal collector.
- [traffic_signal_collector.code-workspace](traffic_signal_collector.code-workspace) — VS Code workspace configuration.
- [settings.json](.vscode/settings.json) — VS Code project settings.

## Collected Data

- [data](data) — Root directory for collected external and internal CSV telemetry.
  - [catalog.csv](data/cisa_kev/catalog.csv) — CISA Known Exploited Vulnerabilities catalog.
  - [ai_bots_summary.csv](data/cloudflare_radar/ai_bots_summary.csv) — Cloudflare Radar AI bots summary.
  - [ai_bots_timeseries.csv](data/cloudflare_radar/ai_bots_timeseries.csv) — Cloudflare Radar AI bots time series.
  - [bots_summary.csv](data/cloudflare_radar/bots_summary.csv) — Cloudflare Radar bots summary.
  - [crawlers_summary.csv](data/cloudflare_radar/crawlers_summary.csv) — Cloudflare Radar crawlers summary.
  - [layer7_attacks_summary.csv](data/cloudflare_radar/layer7_attacks_summary.csv) — Cloudflare Radar Layer 7 attacks summary.
  - [layer7_attacks_timeseries.csv](data/cloudflare_radar/layer7_attacks_timeseries.csv) — Cloudflare Radar Layer 7 attacks time series.
  - [leaked_credential_checks_summary.csv](data/cloudflare_radar/leaked_credential_checks_summary.csv) — Cloudflare Radar leaked credential checks summary.
  - [internal](data/internal) — Place your own `conn.log.csv`, `http.log.csv`, and `dns.log.csv` files here for processing by the detection engine. **Do not commit sensitive internal data to version control.**

## Build & Cache Artifacts

> Note: Python `__pycache__` directories and `.pyc` files are auto-generated and not part of the source; they are typically excluded from documentation and version control.
> Note: Python `__pycache__` directories and `.pyc` files are auto-generated and not part of the source; they should be added to your `.gitignore` file to ensure they are excluded from documentation and version control.

## Quick Start

```bash
# 1. Run the interactive TUI with synthetic demo data (Waves 1-3)
python3 rule_engine.py --tui --demo

# 2. Or launch the TUI directly
python3 tui.py --demo

# 3. Audit data readiness for a data directory
python3 rule_engine.py --data-dir data --audit

# 4. Run Wave 1 collectors (after configuring providers.json / .env)
python3 traffic_radar.py list
python3 traffic_radar.py run-suite --suite bgp-radar
python3 traffic_radar.py run-suite --suite ip-triage --param ip=203.0.113.42

# 5. Evaluate real CSVs and export findings to JSON
python3 rule_engine.py --data-dir data --output findings.json
```
