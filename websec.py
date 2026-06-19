#!/usr/bin/env python3
"""
WebSec - Web Vulnerability & Security Scanner
Version : 1.0.0
License : MIT
Usage   : python3 websec.py -t example.com
"""

import argparse
import sys
import time
from datetime import datetime

# ── make sure project root is in path ──────────────────────────────────
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.banner import print_banner
from core.scanner import Scanner
from utils.validator import validate_target
from utils.logger import setup_logger


def parse_args():
    parser = argparse.ArgumentParser(
        prog="websec",
        description="WebSec — Web Vulnerability & Security Scanner",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  python3 websec.py -t google.com
  python3 websec.py -t https://example.com -v
  python3 websec.py -t example.com -m headers,ssl,cookies
  python3 websec.py -t example.com -o report.html --format html
  python3 websec.py -t example.com --full-scan -o report.json --format json

Available Modules:
  headers   HTTP security headers audit
  ssl       SSL/TLS certificate & cipher analysis
  ports     Open port scanning (common ports)
  cookies   Cookie security flags
  cors      CORS misconfiguration detection
  dns       DNS records & zone transfer check
  redirect  HTTP→HTTPS redirect & open redirect probe
  all       Run all modules (default)

NOTE: Only use against targets you own or have explicit written
      permission to test. Unauthorized scanning is illegal.
"""
    )
    parser.add_argument("-t", "--target", required=True,
        help="Target domain or URL  (e.g. example.com  or  https://example.com/path)")
    parser.add_argument("-m", "--modules", default="all",
        help="Comma-separated modules to run (default: all)")
    parser.add_argument("-o", "--output", default=None,
        help="Save report to file (e.g. report.html)")
    parser.add_argument("--format", choices=["txt", "html", "json"], default="txt",
        help="Report format: txt | html | json  (default: txt)")
    parser.add_argument("--full-scan", action="store_true",
        help="Run all modules (overrides -m)")
    parser.add_argument("--timeout", type=int, default=10,
        help="Request timeout in seconds (default: 10)")
    parser.add_argument("--threads", type=int, default=5,
        help="Concurrent threads for port scan (default: 5)")
    parser.add_argument("-v", "--verbose", action="store_true",
        help="Verbose output (shows evidence per finding)")
    parser.add_argument("--no-color", action="store_true",
        help="Disable ANSI color output")
    parser.add_argument("--version", action="version", version="WebSec v1.0.0")
    return parser.parse_args()


def main():
    args = parse_args()
    print_banner(args.no_color)

    setup_logger(args.verbose)

    target = validate_target(args.target)
    if not target:
        print("[!] Invalid target. Provide a domain (example.com) or full URL.")
        sys.exit(1)

    modules = (["all"] if args.full_scan
               else [m.strip() for m in args.modules.split(",")])

    print(f"  Target   : {target}")
    print(f"  Modules  : {', '.join(modules)}")
    print(f"  Timeout  : {args.timeout}s   Threads: {args.threads}")
    print(f"  Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("─" * 60)

    scanner = Scanner(
        target=target,
        modules=modules,
        timeout=args.timeout,
        threads=args.threads,
        verbose=args.verbose,
        no_color=args.no_color,
    )

    t0      = time.time()
    results = scanner.run()
    elapsed = time.time() - t0
    s       = results["summary"]

    print("\n" + "═" * 60)
    print(f"  Scan completed in {elapsed:.2f}s")
    print(f"  Total findings : {s['total_findings']}")
    print(f"  Critical={s['critical']}  High={s['high']}  "
          f"Medium={s['medium']}  Low={s['low']}  Info={s['info']}")
    print("═" * 60)

    if args.output:
        from reports.reporter import Reporter
        Reporter(results, target, args.format).save(args.output)
        print(f"\n  Report saved → {args.output}")


if __name__ == "__main__":
    main()
