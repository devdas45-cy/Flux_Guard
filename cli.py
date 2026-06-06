"""
FluxGuard — CLI utility
Run DNS checks, seed test domains, and inspect results from the terminal.

Usage:
  python cli.py seed              # Add example suspicious domains for testing
  python cli.py check <domain>    # One-shot DNS resolve + print results
  python cli.py status            # Show all domains and their latest risk scores
  python cli.py alerts            # Show recent unacknowledged alerts
  python cli.py analyze <id>      # Force an analysis run for a domain by ID
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import argparse
import json
from datetime import datetime

from modules.database import (
    init_db, add_domain, get_all_domains, get_latest_risk, get_alerts,
    insert_dns_record, set_domain_last_checked,
)
from modules.dns_engine import resolve_domain
from modules.geo import get_ip_geo
from modules.analyzer import analyze_domain


DEMO_DOMAINS = [
    ("secure-login-verify.ru",  "manual",    "high"),
    ("paypal-confirm.xyz",      "openphish", "high"),
    ("update-banking.info",     "manual",    "standard"),
    ("netflix-login.top",       "manual",    "standard"),
    ("amazon-rewards.biz",      "manual",    "passive"),
]

SEVERITY_COLORS = {
    "critical": "\033[91m",  # red
    "high":     "\033[33m",  # yellow
    "medium":   "\033[94m",  # blue
    "low":      "\033[92m",  # green
}
RESET = "\033[0m"


def colored(text: str, severity: str) -> str:
    return f"{SEVERITY_COLORS.get(severity, '')}{text}{RESET}"


def cmd_seed(args):
    print("Seeding demo domains...")
    for domain, source, priority in DEMO_DOMAINS:
        did = add_domain(domain, source=source, priority=priority, notes="Demo seed")
        status = f"id={did}" if did else "already exists"
        print(f"  {domain:40s} [{status}]")
    print("Done. Run 'python cli.py status' to inspect.")


def cmd_check(args):
    domain = args.domain
    print(f"\nResolving {domain}...\n")

    records = resolve_domain(domain, "A")
    if not records:
        print("  No records returned (NXDOMAIN or all resolvers failed).")
        return

    for rec in records:
        geo = get_ip_geo(rec["ip"])
        print(
            f"  {rec['ip']:18s}  TTL={rec['ttl']:6d}s  "
            f"via {rec['resolver']:15s}  "
            f"{geo.get('country','?'):20s}  {geo.get('asn_org','?')}"
        )


def cmd_status(args):
    domains = get_all_domains(enabled_only=False)
    if not domains:
        print("No domains in database. Run: python cli.py seed")
        return

    print(f"\n{'ID':>4}  {'Domain':40s}  {'Score':>5}  {'Severity':10s}  {'IPs/hr':>6}  {'TTL':>6}  {'Source'}")
    print("-" * 100)
    for d in domains:
        risk = get_latest_risk(d["id"])
        if risk:
            sev   = risk["severity"]
            score = str(risk["score"])
            ips   = str(risk["unique_ips_1h"])
            ttl   = str(risk["avg_ttl"]) + "s"
        else:
            sev = score = ips = ttl = "-"
        enabled = "" if d["enabled"] else " [disabled]"
        line = f"{d['id']:>4}  {d['domain']:40s}  {score:>5}  {sev:10s}  {ips:>6}  {ttl:>6}  {d['source']}{enabled}"
        print(colored(line, sev) if sev in SEVERITY_COLORS else line)


def cmd_alerts(args):
    alerts = get_alerts(limit=20, unacknowledged_only=True)
    if not alerts:
        print("No unacknowledged alerts.")
        return

    print(f"\nUnacknowledged alerts ({len(alerts)}):\n")
    for a in alerts:
        ts = a["created_at"][:19].replace("T", " ")
        line = f"[{ts}] [{a['severity'].upper():8s}] {a['alert_type']:16s} {a['message']}"
        print(colored(line, a["severity"]))


def cmd_analyze(args):
    domain_id = int(args.domain_id)
    domains   = get_all_domains(enabled_only=False)
    match     = next((d for d in domains if d["id"] == domain_id), None)
    if not match:
        print(f"Domain id={domain_id} not found.")
        return

    print(f"Running analysis for {match['domain']} (id={domain_id})...")
    result = analyze_domain(domain_id, match["domain"])
    print(json.dumps(result, indent=2))


def main():
    # Avoid UnicodeEncodeError on Windows CP1252 consoles by replacing unencodable characters
    if hasattr(sys.stdout, 'reconfigure'):
        try:
            sys.stdout.reconfigure(errors='replace')
        except Exception:
            pass
    if hasattr(sys.stderr, 'reconfigure'):
        try:
            sys.stderr.reconfigure(errors='replace')
        except Exception:
            pass

    init_db()

    parser = argparse.ArgumentParser(description="FluxGuard CLI")
    sub    = parser.add_subparsers(dest="command")

    sub.add_parser("seed",   help="Add demo domains to the database")
    sub.add_parser("status", help="Show all domains and risk scores")
    sub.add_parser("alerts", help="Show unacknowledged alerts")

    p_check = sub.add_parser("check", help="One-shot DNS resolve for a domain")
    p_check.add_argument("domain")

    p_analyze = sub.add_parser("analyze", help="Force analysis run for a domain ID")
    p_analyze.add_argument("domain_id")

    args = parser.parse_args()

    commands = {
        "seed":    cmd_seed,
        "check":   cmd_check,
        "status":  cmd_status,
        "alerts":  cmd_alerts,
        "analyze": cmd_analyze,
    }

    fn = commands.get(args.command)
    if fn:
        fn(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
