<p align="center">
  <img src="https://img.shields.io/badge/version-1.0.0-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/python-3.10+-green?style=for-the-badge&logo=python" />
  <img src="https://img.shields.io/badge/license-MIT-yellow?style=for-the-badge" />
  <img src="https://img.shields.io/badge/purpose-security_research-red?style=for-the-badge" />
</p>

<h1 align="center">🔒 WebSec</h1>
<p align="center"><b>Web Vulnerability & Security Posture Scanner</b></p>
<p align="center">A fast, modular CLI tool for auditing the security posture of web targets.</p>

---

## Overview

WebSec is a command-line security scanner that performs passive and semi-passive analysis of web targets. It is designed for security professionals, students, and CTF participants who need a fast, readable report of a site's security posture without deploying active exploitation payloads.

WebSec is built for use in **authorized penetration testing engagements**, **CEH practical labs**, **CTF challenges**, and **bug bounty reconnaissance**.

---

## Features

| Module | What It Checks |
|---|---|
| `headers` | Presence & strength of HTTP security headers (CSP, HSTS, X-Frame-Options, etc.) |
| `ssl` | Certificate validity, expiry, protocol version, cipher strength, self-signed detection |
| `ports` | Common open ports (21, 22, 23, 80, 443, 3306, 6379, 9200, 27017, …) |
| `cookies` | Secure, HttpOnly, SameSite flag analysis on all set cookies |
| `cors` | CORS origin reflection, wildcard policy, null origin, credential leakage |
| `dns` | A/MX/NS/TXT records, SPF/DMARC presence, zone transfer (AXFR) attempt |
| `redirect` | HTTP→HTTPS redirect chain, redirect code correctness, open redirect params |

---

## Installation

### Requirements
- Python 3.10+
- `dig` and `whois` system utilities (optional — enhances DNS module)

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/websec.git
cd websec

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. (Optional) Install system tools
# Ubuntu/Debian:
sudo apt install dnsutils whois -y
# macOS:
brew install bind whois
```

---

## Usage

```
python3 websec.py -t <target> [options]
```

### Basic Examples

```bash
# Scan by domain name
python3 websec.py -t google.com

# Scan by full URL
python3 websec.py -t https://example.com

# Verbose output (shows evidence per finding)
python3 websec.py -t example.com -v

# Run specific modules only
python3 websec.py -t example.com -m headers,ssl,cookies

# Full scan — all modules
python3 websec.py -t example.com --full-scan

# Save HTML report
python3 websec.py -t example.com -o report.html --format html

# Save JSON report (for integration/automation)
python3 websec.py -t example.com -o report.json --format json

# No color (for piping output to file)
python3 websec.py -t example.com --no-color > scan.txt

# Custom timeout and thread count
python3 websec.py -t example.com --timeout 15 --threads 10
```

### All Options

```
Options:
  -t, --target      Target domain or URL (required)
  -m, --modules     Comma-separated modules: headers,ssl,ports,cookies,cors,dns,redirect
  -o, --output      Output file path for report
  --format          Report format: txt | html | json  (default: txt)
  --full-scan       Run all modules
  --timeout         Request timeout in seconds (default: 10)
  --threads         Threads for port scan (default: 5)
  -v, --verbose     Show evidence per finding
  --no-color        Disable ANSI color
  --version         Show version
  -h, --help        Show help
```

---

## Sample Output

```
 ██╗    ██╗███████╗██████╗ ███████╗███████╗ ██████╗
 ██║    ██║██╔════╝██╔══██╗██╔════╝██╔════╝██╔════╝
 ██║ █╗ ██║█████╗  ██████╔╝███████╗█████╗  ██║
 ██║███╗██║██╔══╝  ██╔══██╗╚════██║██╔══╝  ██║
 ╚███╔███╔╝███████╗██████╔╝███████║███████╗╚██████╗
  ╚══╝╚══╝ ╚══════╝╚═════╝ ╚══════╝╚══════╝ ╚═════╝

        Web Vulnerability & Security Scanner
              Version 1.0.0

  Target   : https://example.com
  Modules  : all
  Started  : 2025-06-15 14:22:01
────────────────────────────────────────────────────────────
[~] Running module: HEADERS    → 6 findings (1.3s) [2 high/critical]
[~] Running module: SSL        → 4 findings (0.8s)
[~] Running module: PORTS      → 3 findings (4.1s) [1 high/critical]
[~] Running module: COOKIES    → 3 findings (0.6s) [2 high/critical]
[~] Running module: CORS       → 1 findings (0.9s)
[~] Running module: DNS        → 7 findings (2.2s) [1 high/critical]
[~] Running module: REDIRECT   → 1 findings (0.5s)
────────────────────────────────────────────────────────────

  FINDINGS

  [HIGH]   [HTTP Headers] Missing Header: Content-Security-Policy
           CSP missing — increases risk of XSS and data injection attacks.
           → Define a strict Content-Security-Policy header.

  [HIGH]   [HTTP Headers] Missing Header: Strict-Transport-Security
           HSTS not set — vulnerable to protocol downgrade and MITM.
           → Add: Strict-Transport-Security: max-age=31536000; includeSubDomains

  [MEDIUM] [HTTP Headers] Missing Header: X-Frame-Options
           Site may be vulnerable to clickjacking.
           → Add: X-Frame-Options: DENY

  ...

══════════════════════════════════════════════════════════════
  Scan completed in 10.4s
  Total findings : 25
  Critical=0  High=6  Medium=8  Low=4  Info=7
══════════════════════════════════════════════════════════════
```

---

## Report Formats

WebSec supports three output formats:

- **TXT** — plain text, good for logging and piping
- **HTML** — dark-themed visual report with severity colour-coding
- **JSON** — machine-readable, suitable for CI/CD pipelines and integrations

---

## Modules In Detail

### `headers` — HTTP Security Headers
Checks for 8 security headers including CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, X-XSS-Protection, Cache-Control. Also detects weak CSP directives (`unsafe-inline`, wildcards) and information-leaking headers (`Server`, `X-Powered-By`).

### `ssl` — SSL/TLS Analysis
Validates certificate chain, checks expiry (warns at <30 days, critical if expired), detects deprecated protocols (TLS 1.0/1.1, SSLv3), weak ciphers (<128 bit), and self-signed certificates.

### `ports` — Port Scanner
Scans 27 common ports using concurrent TCP sockets. Flags dangerous services: Telnet (23), SMB (445), RDP (3389), Redis (6379), MongoDB (27017), Elasticsearch (9200), Jupyter (8888).

### `cookies` — Cookie Security
Inspects every `Set-Cookie` header for missing `Secure`, `HttpOnly`, and `SameSite` flags. Detects `SameSite=None` without `Secure`.

### `cors` — CORS Policy
Probes with attacker-controlled origins (`evil.com`, `null`, `attacker.example.com`) to detect origin reflection, wildcard policy, and credential leakage via `Access-Control-Allow-Credentials`.

### `dns` — DNS Reconnaissance
Resolves A/AAAA, MX, NS, TXT records. Checks for SPF and DMARC records. Attempts AXFR zone transfer on discovered name servers.

### `redirect` — Redirect Analysis
Checks HTTP→HTTPS redirect correctness (301 vs 302), and passively detects open redirect parameters (`url=`, `redirect=`, `next=`, `goto=`, `dest=`) in URLs.

---

## Architecture

```
websec/
├── websec.py              ← Entry point / CLI
├── core/
│   ├── banner.py          ← ASCII banner
│   └── scanner.py         ← Module orchestrator
├── modules/
│   ├── headers.py         ← HTTP headers audit
│   ├── ssl_check.py       ← SSL/TLS analysis
│   ├── ports.py           ← Port scanner
│   ├── cookies.py         ← Cookie flags
│   ├── cors.py            ← CORS detection
│   ├── dns_recon.py       ← DNS recon
│   └── redirect_check.py  ← Redirect analysis
├── reports/
│   └── reporter.py        ← TXT / HTML / JSON output
├── utils/
│   ├── colors.py          ← ANSI color helpers
│   ├── validator.py       ← URL/target validation
│   └── logger.py          ← Logging setup
├── requirements.txt
├── setup.py
└── README.md
```

---

## Ethical & Legal Notice

> **WebSec is a security research and educational tool.**
>
> Use only against systems you own or have **explicit written authorization** to test.
> Unauthorized scanning or probing of systems is a criminal offence under:
> - **India:** IT Act 2000, Section 43 & 66
> - **USA:** Computer Fraud and Abuse Act (CFAA)
> - **EU:** Directive on Attacks Against Information Systems
>
> The author accepts no liability for misuse. You are solely responsible for your actions.

---

## Contributing

Pull requests welcome. To add a new module:

1. Create `modules/your_module.py` with a `run(target, timeout, verbose) -> list` function
2. Each finding is a dict: `{module, severity, title, description, recommendation, evidence}`
3. Register it in `core/scanner.py` → `MODULE_MAP`

---

## License

MIT © WebSec
