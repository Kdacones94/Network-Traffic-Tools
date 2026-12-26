# MITRE ATT&CK Mapping

This feature maps network detection findings (from `rule_engine.py`) to MITRE ATT&CK tactics and techniques, then surfaces the mapping in the TUI as a graph plus hardening advice.

## What it does

- Each rule ID (e.g. `BGP-01`, `BOT-01`, `TRIAGE-01`) is linked to:
  - A **tactic** (Initial Access, Reconnaissance, Command and Control, etc.)
  - A **technique ID** and name (e.g. T1190 Exploit Public-Facing Application)
  - A short description
  - A list of practical mitigations / hardening steps
- The TUI menu option **`m`** shows:
  - An ASCII bar graph of how many findings fall under each tactic
  - The top techniques by count
  - An interactive list of tactics you can open to read the mitigations and related techniques

## Files

- `mitre_mapping.py` — Catalog, mapping functions, aggregation, and ASCII graph helper
- `tui.py` — New main-menu entry and `_mitre_screen()`
- `tests/test_mitre_mapping.py` — Unit tests

## Using the TUI

```bash
python3 tui.py --demo          # or after a real evaluate
# then press m
```

You’ll see the graph, top techniques, and can select a numbered tactic to view hardening advice.

## Adding a new mapping

Edit the `MITRE_CATALOG` dict in `mitre_mapping.py`. Keys are rule IDs; values contain `tactic`, `technique_id`, `technique`, `description`, and `mitigations`.

## Tests

```bash
python3 -m unittest tests.test_mitre_mapping -v
# or the full suite
./run_tests.sh
```
