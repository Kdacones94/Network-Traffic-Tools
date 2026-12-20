#!/usr/bin/env python3
"""
Terminal UI (TUI) & Visual Helpers for Network Detection Engine
---------------------------------------------------------------
Handles ANSI styling, horizontal bar charts, directory tree rendering,
data readiness audit display, and the interactive menu loop.
Keeps all presentation logic separate from rule_engine.py.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"


def supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def colorize(text: str, color: str) -> str:
    if not supports_color():
        return text
    return f"{color}{text}{C.RESET}"


def severity_badge(sev: str) -> str:
    s = sev.lower()
    if s == "critical":
        return colorize(f" {s.upper()} ", C.BOLD + C.RED)
    if s == "high":
        return colorize(f" {s.upper()} ", C.RED)
    if s == "medium":
        return colorize(f" {s.upper()} ", C.YELLOW)
    return colorize(f" {s.upper()} ", C.CYAN)


def bar_chart(counts: Dict[str, int], width: int = 28, color: str = C.CYAN) -> List[str]:
    """Render horizontal Unicode bar chart lines."""
    if not counts:
        return [colorize("  (no data)", C.DIM)]
    max_val = max(counts.values()) or 1
    max_label = max(len(str(k)) for k in counts.keys())
    lines = []
    for label, val in counts.items():
        filled = int((val / max_val) * width)
        bar = "█" * filled + "░" * (width - filled)
        lines.append(f"  {str(label):<{max_label}}  {colorize(bar, color)}  {val}")
    return lines


def print_banner() -> None:
    banner = r"""
  ╔══════════════════════════════════════════════════════════════════╗
  ║   NETWORK TRAFFIC DETECTION ENGINE  •  WAVES 1–3 + TUI           ║
  ║   From Questions  →  Rules  →  Runnable Code  →  Action          ║
  ╚══════════════════════════════════════════════════════════════════╝"""
    print(colorize(banner, C.BOLD + C.CYAN))


def render_directory_tree(data_dir: Path) -> None:
    print(colorize(f"\n  DIRECTORY TREE: {data_dir.resolve()}", C.BOLD + C.BLUE))
    if not data_dir.exists():
        print(colorize("  (directory does not exist yet — run traffic_radar.py or create data/internal/)", C.YELLOW))
        return
    for root, dirs, files in os.walk(data_dir):
        level = Path(root).relative_to(data_dir).parts
        indent = "  " + "│  " * len(level)
        if level:
            print(f"{indent[:-3]}├─ {colorize(Path(root).name + '/', C.CYAN)}")
        for fname in sorted(files):
            fpath = Path(root) / fname
            size = fpath.stat().st_size
            print(f"{indent}├─ {fname} {colorize(f'({size} B)', C.DIM)}")


def render_audit(audit: List[Dict[str, Any]]) -> None:
    print(colorize("\n  DATA READINESS & MISSING-INPUT AUDIT", C.BOLD + C.MAGENTA))
    ready = sum(1 for a in audit if a["status"] == "READY")
    print(f"  Sources ready: {colorize(str(ready), C.GREEN)} / {len(audit)}\n")
    for item in audit:
        st = item["status"]
        badge = (
            colorize("[READY  ]", C.GREEN) if st == "READY"
            else colorize("[EMPTY  ]", C.YELLOW) if st == "EMPTY"
            else colorize("[MISSING]", C.RED)
        )
        print(f"  {badge} W{item['wave']}  {item['path']:<44}  {colorize(item['rules'], C.DIM)}")
        if st != "READY":
            print(f"             └─ how to get: {colorize(item['how_to_get'], C.CYAN)}")


def render_dashboard(findings: List[Dict[str, Any]], data_dir: Path) -> None:
    print_banner()
    by_sev = Counter(f["severity"] for f in findings)
    by_wave = Counter(f"Wave {f['wave']}" for f in findings)
    by_rule = Counter(f["rule_id"] for f in findings)

    print(colorize(f"\n  SUMMARY  •  Total Findings: {len(findings)}  •  Data Dir: {data_dir}", C.BOLD + C.WHITE))
    print(colorize("\n  BY SEVERITY", C.BOLD + C.RED))
    for line in bar_chart(dict(by_sev), color=C.RED):
        print(line)

    print(colorize("\n  BY WAVE", C.BOLD + C.YELLOW))
    for line in bar_chart(dict(sorted(by_wave.items())), color=C.YELLOW):
        print(line)

    print(colorize("\n  BY RULE ID", C.BOLD + C.CYAN))
    for line in bar_chart(dict(sorted(by_rule.items())), color=C.CYAN):
        print(line)

    print(colorize("\n  TOP FINDINGS (up to 12)", C.BOLD + C.GREEN))
    for f in findings[:12]:
        print(f"  {severity_badge(f['severity'])} {colorize(f['rule_id'], C.BOLD)} (W{f['wave']}) — {f['summary']}")


def run_tui(
    findings: List[Dict[str, Any]],
    data_dir: Path,
    audit_fn: Callable[[Path], List[Dict[str, Any]]],
) -> None:
    audit = audit_fn(data_dir)
    while True:
        os.system("clear" if os.name != "nt" else "cls")
        render_dashboard(findings, data_dir)
        print(colorize("\n  ──────────────────────────────────────────────────────────────────", C.DIM))
        print("  [1] Refresh / Dashboard   [2] Data Readiness Audit   [3] Directory Tree")
        print("  [4] Export findings.json  [5] Help & Quick Commands  [6] Coverage & Gaps  [q] Quit")
        choice = input(colorize("\n  Select option > ", C.BOLD + C.CYAN)).strip().lower()
        if choice == "q":
            break
        elif choice == "2":
            render_audit(audit)
            input(colorize("\n  Press Enter to return...", C.DIM))
        elif choice == "3":
            render_directory_tree(data_dir)
            input(colorize("\n  Press Enter to return...", C.DIM))
        elif choice == "4":
            out = Path("findings.json")
            out.write_text(json.dumps(findings, indent=2), encoding="utf-8")
            print(colorize(f"\n  Saved {len(findings)} findings to {out.resolve()}", C.GREEN))
            input(colorize("\n  Press Enter to return...", C.DIM))
        elif choice == "5":
            print(colorize("\n  QUICK COMMANDS", C.BOLD + C.CYAN))
            print("  • Wave 1 AI bots:     python3 traffic_radar.py run-suite --suite radar-ai")
            print("  • Wave 1 BGP radar:   python3 traffic_radar.py run-suite --suite bgp-radar")
            print("  • Wave 1 IP triage:   python3 traffic_radar.py run-suite --suite ip-triage")
            print("  • Run TUI on demo:    python3 rule_engine.py --tui --demo")
            print("  • Audit missing data: python3 rule_engine.py --data-dir data --audit")
            print("  • Question coverage:  python3 rule_engine.py --data-dir data --coverage")
            input(colorize("\n  Press Enter to return...", C.DIM))
        elif choice == "6":
            from coverage import build_coverage_report, format_coverage_markdown, render_coverage_visuals
            rep = build_coverage_report(audit)
            render_coverage_visuals(rep)
            print()
            print(format_coverage_markdown(rep))
            input(colorize("\n  Press Enter to return...", C.DIM))


def main() -> int:
    """Standalone CLI entrypoint for launching the TUI directly."""
    import rule_engine

    parser = argparse.ArgumentParser(description="Launch the Network Detection Engine TUI.")
    parser.add_argument("--data-dir", default="data", help="Root folder containing provider & internal CSV subdirectories.")
    parser.add_argument("--brand", action="append", default=[], help="Brand domain for TLS-04 lookalike detection.")
    parser.add_argument("--owned", action="append", default=[], help="Owned domain to exclude from TLS-04.")
    parser.add_argument("--watch-asn", action="append", default=[], help="ASN to highlight in BGP-01.")
    parser.add_argument("--watch-prefix", action="append", default=[], help="Prefix to watch in BGP-02.")
    parser.add_argument("--inventory", action="append", default=[], help="Software product name to match in ATK-03.")
    parser.add_argument("--demo", action="store_true", help="Run with synthetic Waves 1-3 demo data.")
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    findings = rule_engine.run_demo() if args.demo else rule_engine.evaluate_all(
        data_dir,
        args.brand,
        {d.lower() for d in args.owned},
        set(args.watch_asn),
        set(args.watch_prefix),
        set(args.inventory),
    )
    run_tui(findings, data_dir, rule_engine.audit_data_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())