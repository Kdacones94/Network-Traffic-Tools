# From Questions to Actionable Network Detections
### A Step-by-Step Guide to Turning Curiosity into Rulesets, Scripts, and API Requests

Most teams start with logs or threat-intel APIs and ask, *"What can I detect?"* A better starting point is the reverse: *"What questions do I actually need answered?"*

This guide walks through a practical process for turning open-ended curiosity about network traffic into concrete, executable detection rules and the API calls or scripts that feed them.

## 1. Start with a question, not a data source

Write the question in plain language:

- "Are any of our prefixes being hijacked right now?"
- "Which bots are hitting our login endpoints?"
- "Is this IP part of a known botnet or just a scanner?"

Avoid jumping straight to "I have Cloudflare Radar" or "I have BGP data." The question defines what data is sufficient.

## 2. Break the question into sub-questions

A good detection question usually decomposes:

- What signal would indicate the condition?
- What baseline or context do I need to reduce false positives?
- What time window or aggregation makes the signal meaningful?
- What action should be taken if the signal fires?

Example: "Are any of our prefixes being hijacked?"

- Sub-question 1: What prefixes do we own?
- Sub-question 2: What origin AS should announce them?
- Sub-question 3: Are there announcements from other ASes?
- Sub-question 4: Do those announcements have valid RPKI?

## 3. Identify the data sources that can answer each sub-question

Map each sub-question to a concrete source:

| Sub-question | Possible source |
|--------------|-----------------|
| Owned prefixes | Internal inventory, IRR, or RPKI ROAs |
| Current announcements | BGP data (RIPE RIS, RouteViews, Cloudflare Radar) |
| RPKI validity | RPKI validators or Cloudflare Radar RPKI endpoints |
| Bot activity | Cloudflare Radar bots, server logs |

Prefer sources you already have access to. Document gaps.

## 4. Define the detection rule in plain language

Before writing code, write the rule as a sentence or short algorithm:

> Alert if a prefix we own is announced by an AS that is not in our allow-list and the announcement is RPKI-invalid or has a short AS path that differs from the expected path.

This becomes the specification for the code.

## 5. Translate the rule into a data-processing pipeline

Typical pipeline steps:

1. Fetch or load the raw data (API call, log file, CSV).
2. Normalize fields (flatten JSON, parse timestamps, extract IPs/ASNs).
3. Join with context (owned prefixes, brand domains, inventory).
4. Apply the detection logic.
5. Emit findings with evidence.

In this project that maps to:

- `traffic_radar.py` for collection
- `rule_engine.py` for evaluation
- CSV files under `data/` as the intermediate store

## 6. Implement and test with known cases

- Start with dry-run or sample data.
- Confirm the rule fires on a known positive.
- Confirm it does not fire on a known negative.
- Add the case to the test suite.

## 7. Operationalize

- Schedule collection.
- Decide alerting thresholds and destinations.
- Document how to investigate a finding (link back to the original question).
- Periodically review unanswered questions (coverage gaps).

## 8. Iterate

New questions will appear. Repeat the loop: question → sub-questions → data sources → rule → pipeline → test → operationalize.

This process keeps detection work grounded in real operational needs instead of becoming a collection of disconnected scripts.
