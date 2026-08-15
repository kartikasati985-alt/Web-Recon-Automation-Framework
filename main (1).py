#!/usr/bin/env python3
"""
Web Recon Automation Framework
================================
Accepts a domain (CLI arg or interactive prompt), runs every collection
module, and generates a client-ready Markdown reconnaissance report.

Usage:
    python main.py example.com
    python main.py example.com --output reports/example_report.md
    python main.py                       (will prompt for a domain)

IMPORTANT: Only run this against domains you own or are explicitly
authorized to test. This tool only performs passive, publicly-available
information gathering — no port scanning, exploitation, or intrusive
requests — but authorization is still required before pointing it at
any target.
"""

import argparse
import json
import sys
import time
from urllib.parse import urlparse

from modules import whois_lookup
from modules import dns_records
from modules import ip_geo
from modules import http_headers
from modules import ssl_info
from modules import robots_sitemap
from modules import security_observations
from modules import report_generator


def clean_domain(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return urlparse(raw).netloc.split(":")[0]


def run_recon(domain: str) -> dict:
    """Runs every collection module in sequence. Each module is independently
    fault-tolerant (see modules/*.py docstrings), so one failed lookup never
    stops the rest of the recon run — this is the 'never crash' requirement
    from the project brief, enforced at the orchestration level too."""
    base_url = f"https://{domain}"
    results = {"target": domain}

    steps = [
        ("whois", lambda: whois_lookup.get_whois(domain)),
        ("ip", lambda: ip_geo.get_ip(domain)),
        ("dns", lambda: dns_records.get_dns_records(domain)),
        ("http", lambda: http_headers.get_http_headers(base_url)),
        ("ssl", lambda: ssl_info.get_ssl_info(domain)),
        ("robots", lambda: robots_sitemap.get_robots_txt(base_url)),
        ("sitemap", lambda: robots_sitemap.get_sitemap_xml(base_url)),
    ]

    for name, func in steps:
        print(f"[*] Running {name} module...")
        try:
            results[name] = func()
        except Exception as e:
            # Belt-and-suspenders: even if a module has a bug and raises
            # instead of returning an error dict, the framework keeps going.
            print(f"[!] {name} module raised an unexpected error: {e}")
            results[name] = {"ok": False, "error": f"Unexpected error: {e}"}

    # Geolocation depends on IP resolution succeeding first.
    print("[*] Running geolocation module...")
    if results["ip"].get("ok"):
        results["geo"] = ip_geo.get_geolocation(results["ip"]["ip"])
    else:
        results["geo"] = {"ok": False, "error": "Skipped — IP resolution failed"}

    # Security analysis depends on http + ssl results.
    print("[*] Running security observations module...")
    results["security"] = security_observations.analyze_security(results["http"], results["ssl"])

    return results


def main():
    parser = argparse.ArgumentParser(description="Web Recon Automation Framework")
    parser.add_argument("domain", nargs="?", help="Target domain, e.g. example.com")
    parser.add_argument("--output", "-o", help="Output path for the Markdown report (default: reports/<domain>_report.md)")
    parser.add_argument("--json", help="Also save raw findings as JSON to this path")
    args = parser.parse_args()

    raw_target = args.domain or input("Enter target domain (you must be authorized to test it): ").strip()
    domain = clean_domain(raw_target)

    print(f"\n=== Web Recon Automation Framework ===")
    print(f"Target: {domain}")
    print("Only proceed if you own this domain or are explicitly authorized to test it.\n")

    start = time.time()
    results = run_recon(domain)
    elapsed = time.time() - start
    print(f"\n[+] Recon complete in {elapsed:.1f}s")

    report_md = report_generator.generate_markdown_report(domain, results)

    output_path = args.output or f"reports/{domain.replace('.', '_')}_report.md"
    import os
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report_md)
    print(f"[+] Report saved to {output_path}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, default=str)
        print(f"[+] Raw findings saved to {args.json}")


if __name__ == "__main__":
    main()
