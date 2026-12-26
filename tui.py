#!/usr/bin/env python3
"""
Terminal UI for Network Detection Engine.
Interactive menus and submenus that drive collector and rule-engine commands.
"""
from __future__ import annotations
import argparse, json, os, sys
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List

class C:
    RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
    RED, GREEN, YELLOW = "\033[91m", "\033[92m", "\033[93m"
    BLUE, MAGENTA, CYAN, WHITE = "\033[94m", "\033[95m", "\033[96m", "\033[97m"

def colorize(text: str, color: str) -> str:
    if not (sys.stdout.isatty() and os.environ.get("NO_COLOR") is None):
        return text
    return f"{color}{text}{C.RESET}"

def clear():
    os.system("clear" if os.name != "nt" else "cls")

def pause(msg="Press Enter to continue..."):
    input(colorize(f"\n  {msg}", C.DIM))

def print_banner():
    print(colorize("""
  ╔════════════════════════════════════════════════════════════════╗
  ║   NETWORK TRAFFIC DETECTION ENGINE  •  WAVES 1–3 + TUI           ║
  ╚════════════════════════════════════════════════════════════════╝""", C.BOLD + C.CYAN))

def menu(options, title="Select"):
    print(colorize(f"\n  {title}", C.BOLD + C.CYAN))
    for k, label in options:
        print(f"  [{k}] {label}")
    return input(colorize("\n  > ", C.BOLD + C.CYAN)).strip().lower()

def render_dashboard(findings, data_dir):
    print_banner()
    by_sev = Counter(f.get("severity","?") for f in findings)
    print(colorize(f"\n  Findings: {len(findings)}  •  data-dir: {data_dir}", C.BOLD + C.WHITE))
    for sev, n in by_sev.most_common():
        print(f"    {sev}: {n}")

def run_tui(findings, data_dir, audit_fn, engine=None, radar=None):
    if engine is None:
        import rule_engine as engine
    if radar is None:
        import traffic_radar as radar
    current = list(findings)
    ddir = data_dir
    flags = {"brand":[], "owned":[], "watch_asn":[], "watch_prefix":[], "inventory":[]}
    while True:
        clear()
        render_dashboard(current, ddir)
        choice = menu([
            ("1","Dashboard / Refresh"),
            ("2","Data readiness audit"),
            ("3","Directory tree"),
            ("4","Coverage & gaps"),
            ("c","Collector (list / run / dry-run)"),
            ("e","Engine (evaluate / demo / flags / export)"),
            ("m","MITRE ATT&CK map & graph"),
            ("h","Help — all commands & flags"),
            ("s","Settings (data-dir + flags)"),
            ("q","Quit"),
        ], "Main Menu")
        if choice in ("q","quit","exit"):
            clear()
            print(colorize("\n  Exiting. Goodbye.\n", C.GREEN))
            break
        elif choice == "1":
            current = engine.evaluate_all(ddir, flags["brand"], set(flags["owned"]), set(flags["watch_asn"]), set(flags["watch_prefix"]), set(flags["inventory"]))
            print(colorize(f"  Refreshed: {len(current)} findings", C.GREEN))
            pause()
        elif choice == "2":
            for item in audit_fn(ddir):
                print(f"  {item.get('status')} {item.get('path')}")
            pause()
        elif choice == "3":
            print(f"  Tree of {ddir}")
            if ddir.exists():
                for root, dirs, files in os.walk(ddir):
                    print(f"  {root}")
                    for f in files[:20]:
                        print(f"    {f}")
            pause()
        elif choice == "4":
            try:
                from coverage import build_coverage_report, format_coverage_markdown
                print(format_coverage_markdown(build_coverage_report(audit_fn(ddir))))
            except Exception as e:
                print(e)
            pause()
        elif choice == "c":
            _collector(radar, ddir)
        elif choice == "e":
            current = _engine(engine, current, ddir, flags)
        elif choice == "m":
            _mitre_screen(current)
        elif choice == "h":
            print("""
  traffic_radar.py
    list
    run --provider NAME --endpoint NAME [--url] [--param k=v] [--dry-run]
    run-suite --suite NAME [--param k=v] [--dry-run]
    Global: --config --data-dir --dry-run

  rule_engine.py
    --data-dir --brand --owned --watch-asn --watch-prefix --inventory
    --output --demo --audit --tui --coverage [--coverage-format markdown|json|tui]

  tui.py supports the same engine flags + interactive menus for all of the above.
  Docs: how-to/
""")
            pause()
        elif choice == "s":
            nd = input(f"  data-dir [{ddir}]: ").strip()
            if nd: ddir = Path(nd)
            for k in list(flags):
                v = input(f"  add {k} (comma-separated, blank=skip): ").strip()
                if v: flags[k].extend([x.strip() for x in v.split(",") if x.strip()])
            print(colorize(f"  Updated flags: {flags}", C.GREEN))
            pause()

def _collector(radar, ddir):
    while True:
        clear()
        c = menu([("l","list"),("s","run suite"),("r","run single"),("b","back")], "Collector")
        if c in ("b",""): return
        if c == "l":
            cfg = radar.load_config()
            print(json.dumps({"providers":{k:list((v.get("endpoints") or {})) for k,v in (cfg.get("providers") or {}).items()}, "suites":list((cfg.get("suites") or {}))}, indent=2))
            pause()
        elif c == "s":
            suite = input("  suite: ").strip()
            dry = input("  dry-run? [y/N]: ").strip().lower() in ("y","yes")
            param = input("  param k=v (optional): ").strip()
            params = {}
            if "=" in param:
                k,v = param.split("=",1); params[k.strip()] = v.strip()
            try:
                res = radar.run_suite(suite, params=params or None, data_dir=ddir, dry_run=dry)
                print(json.dumps(res, indent=2))
            except Exception as e:
                print(e)
            pause()
        elif c == "r":
            prov = input("  provider: ").strip()
            ep = input("  endpoint: ").strip()
            dry = input("  dry-run? [y/N]: ").strip().lower() in ("y","yes")
            try:
                res = radar.run_endpoint(prov, ep, data_dir=ddir, dry_run=dry)
                print(json.dumps(res, indent=2))
            except Exception as e:
                print(e)
            pause()

def _engine(engine, findings, ddir, flags):
    while True:
        clear()
        c = menu([("e","re-evaluate"),("d","demo"),("a","audit"),("x","export findings.json"),("b","back")], "Engine")
        if c in ("b",""): return findings
        if c == "e":
            findings = engine.evaluate_all(ddir, flags["brand"], set(flags["owned"]), set(flags["watch_asn"]), set(flags["watch_prefix"]), set(flags["inventory"]))
            print(colorize(f"  {len(findings)} findings", C.GREEN)); pause()
        elif c == "d":
            findings = engine.run_demo(); print(colorize(f"  demo: {len(findings)}", C.GREEN)); pause()
        elif c == "a":
            for item in engine.audit_data_dir(ddir):
                print(item)
            pause()
        elif c == "x":
            Path("findings.json").write_text(json.dumps(findings, indent=2))
            print(colorize("  wrote findings.json", C.GREEN)); pause()
    return findings

def _mitre_screen(findings):
    import mitre_mapping as mm
    clear()
    print(colorize("\n  MITRE ATT&CK MAPPING", C.BOLD + C.MAGENTA))
    if not findings:
        print(colorize("  No findings loaded. Run evaluate or demo first.", C.YELLOW))
        pause()
        return
    agg = mm.aggregate_by_tactic(findings)
    print(colorize("\n  Tactic prevalence (graph)", C.BOLD + C.CYAN))
    for line in mm.ascii_tactic_graph(agg["tactic_counts"]):
        print(line)
    print(colorize("\n  Top techniques", C.BOLD + C.YELLOW))
    for tech, cnt in agg["top_techniques"][:8]:
        name = next((e["technique"] for e in mm.MITRE_CATALOG.values() if e["technique_id"] == tech), tech)
        print(f"    {tech}  {name:<40}  {cnt}")
    print(colorize("\n  Explore a tactic for mitigations / hardening", C.BOLD + C.GREEN))
    tactics = sorted(agg["tactic_counts"].keys())
    for i, t in enumerate(tactics, 1):
        print(f"    [{i}] {t} ({agg['tactic_counts'][t]})")
    print("    [b] back")
    sel = input(colorize("\n  > ", C.BOLD + C.CYAN)).strip().lower()
    if sel == "b" or not sel:
        return
    try:
        idx = int(sel) - 1
        if 0 <= idx < len(tactics):
            tactic = tactics[idx]
            print(colorize(f"\n  Hardening for: {tactic}", C.BOLD + C.GREEN))
            for tip in mm.hardening_for_tactic(tactic):
                print(f"    • {tip}")
            print(colorize("\n  Techniques in this tactic:", C.CYAN))
            for tech, c in agg["by_tactic"].get(tactic, {}).items():
                name = next((e["technique"] for e in mm.MITRE_CATALOG.values() if e["technique_id"] == tech), tech)
                print(f"    {tech}  {name}  ({c})")
            pause()
    except ValueError:
        pause("Invalid selection")

def main():
    import rule_engine
    p = argparse.ArgumentParser(description="Launch the Network Detection Engine TUI.")
    p.add_argument("--data-dir", default="data")
    p.add_argument("--brand", action="append", default=[])
    p.add_argument("--owned", action="append", default=[])
    p.add_argument("--watch-asn", action="append", default=[])
    p.add_argument("--watch-prefix", action="append", default=[])
    p.add_argument("--inventory", action="append", default=[])
    p.add_argument("--demo", action="store_true")
    args = p.parse_args()
    ddir = Path(args.data_dir)
    findings = rule_engine.run_demo() if args.demo else rule_engine.evaluate_all(
        ddir, args.brand, {d.lower() for d in args.owned}, set(args.watch_asn), set(args.watch_prefix), set(args.inventory))
    run_tui(findings, ddir, rule_engine.audit_data_dir)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
