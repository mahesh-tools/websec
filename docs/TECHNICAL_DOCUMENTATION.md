# WebSec — Technical Documentation

## 1. Overview

WebSec is a modular, Python-based web security reconnaissance and configuration audit tool. It performs passive and semi-passive checks against web targets to identify security misconfigurations, missing hardening controls, and publicly visible attack surface.

It does **not** send exploit payloads to targets. Every check is equivalent to what a browser, curl, or a security auditing service (SSL Labs, SecurityHeaders.io) performs — reading responses and analysing configuration.

---

## 2. Architecture

```
websec/
├── websec.py              Entry point. Parses CLI args, calls Scanner.
├── core/
│   ├── banner.py          Prints ASCII banner.
│   └── scanner.py         Imports and orchestrates modules. Prints live findings.
├── modules/               One file per scan capability.
│   ├── headers.py
│   ├── ssl_check.py
│   ├── ports.py
│   ├── cookies.py
│   ├── cors.py
│   ├── dns_recon.py
│   └── redirect_check.py
├── reports/
│   └── reporter.py        Converts findings list to TXT / HTML / JSON.
└── utils/
    ├── colors.py          ANSI colour constants and severity label helper.
    ├── validator.py       Normalises and validates target URL.
    └── logger.py          Configures Python logging.
```

---

## 3. Data Model

Every module returns a Python list of **finding dicts**:

```python
{
    "module":         str,   # e.g. "HTTP Headers"
    "severity":       str,   # CRITICAL | HIGH | MEDIUM | LOW | INFO
    "title":          str,   # Short finding name
    "description":    str,   # What the issue is and why it matters
    "recommendation": str,   # How to fix it
    "evidence":       str,   # What was observed (header value, port, etc.)
}
```

The Scanner collects all lists, sorts by severity, prints live output, and returns a results dict:

```python
{
    "target":   str,
    "findings": list[dict],
    "summary":  {
        "total_findings": int,
        "critical": int,
        "high": int,
        "medium": int,
        "low": int,
        "info": int
    }
}
```

---

## 4. Module Reference

### 4.1 `headers` — HTTP Security Headers

**Method:** Single GET request to target URL.  
**Checks:**

| Header | Severity if Missing | Notes |
|---|---|---|
| Strict-Transport-Security | HIGH | Also checks max-age directive |
| Content-Security-Policy | HIGH | Also detects unsafe-inline, unsafe-eval, wildcards |
| X-Frame-Options | MEDIUM | |
| X-Content-Type-Options | MEDIUM | |
| Referrer-Policy | LOW | |
| Permissions-Policy | LOW | |
| X-XSS-Protection | INFO | Legacy, still checked |
| Cache-Control | LOW | |

Also detects leaky headers: `Server`, `X-Powered-By`, `X-AspNet-Version`.  
Also checks dangerous HTTP methods via OPTIONS.

---

### 4.2 `ssl` — SSL/TLS Analysis

**Method:** Python `ssl` + `socket` — same handshake a browser performs.  
**Checks:**

- Protocol version (flags SSLv2/3, TLS 1.0/1.1 as HIGH)
- Cipher suite and key strength (< 128 bit → HIGH)
- Certificate expiry (< 30 days → HIGH; expired → CRITICAL)
- Certificate Subject / SAN
- Self-signed detection (issuer == subject)
- Connection on HTTP (no TLS at all → HIGH)

---

### 4.3 `ports` — Port Scanner

**Method:** `socket.create_connection` with short timeout. ThreadPoolExecutor (30 workers) for speed.

**Ports Scanned:** 27 well-known ports — 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 1433, 1521, 2082, 2083, 3000, 3306, 3389, 4444, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 27017

**Severity logic:** Telnet/port 4444 → CRITICAL. Database ports, RDP, SMB, Redis, Elasticsearch → HIGH. Proxy ports → MEDIUM. SSH, HTTP, cPanel → INFO/LOW.

---

### 4.4 `cookies` — Cookie Security Flags

**Method:** Inspects `Set-Cookie` headers from GET response via `requests.cookies`.

**Checks per cookie:**
- Missing `Secure` flag → HIGH
- Missing `HttpOnly` flag → HIGH
- Missing `SameSite` attribute → MEDIUM
- `SameSite=None` without `Secure` → MEDIUM

---

### 4.5 `cors` — CORS Misconfiguration

**Method:** Three GET requests, each with a different crafted `Origin` header.  
Origins tested: `https://evil.com`, `null`, `https://attacker.example.com`

**Checks:**
- `Access-Control-Allow-Origin: *` → MEDIUM
- Reflected arbitrary origin without credentials → MEDIUM
- Reflected arbitrary origin **with** `Access-Control-Allow-Credentials: true` → HIGH
- `ACAO: null` accepted → HIGH

---

### 4.6 `dns` — DNS Reconnaissance

**Method:** `socket.getaddrinfo` for resolution; `subprocess.run(["dig", ...])` for record types.

**Checks:**
- A/AAAA record resolution
- MX records
- NS records
- TXT records (SPF, DMARC presence)
- Missing SPF → MEDIUM
- Missing DMARC → MEDIUM
- AXFR zone transfer attempt per NS → HIGH if successful

*Requires `dig` system utility. Gracefully skips if not available.*

---

### 4.7 `redirect` — Redirect Analysis

**Method:** GET with `allow_redirects=False` to HTTP version of target.

**Checks:**
- HTTP 200 (no redirect) → HIGH
- HTTP redirect to non-HTTPS location → MEDIUM
- HTTP 302/307 to HTTPS (not 301) → LOW
- HTTP 301 to HTTPS → INFO (correct)
- Open redirect parameter keywords in final URL → MEDIUM

---

## 5. Extending WebSec — Adding a Module

1. Create `modules/my_module.py`:

```python
def run(target: str, timeout: int = 10, verbose: bool = False) -> list:
    findings = []
    # ... your checks ...
    findings.append({
        "module":         "My Module",
        "severity":       "MEDIUM",       # CRITICAL|HIGH|MEDIUM|LOW|INFO
        "title":          "Short title",
        "description":    "What was found and why it matters.",
        "recommendation": "How to fix it.",
        "evidence":       "Raw observed value.",
    })
    return findings
```

2. Register in `core/scanner.py`:

```python
MODULE_MAP = {
    ...
    "mymodule": "modules.my_module",
}
```

3. That's it. Users can now run: `python3 websec.py -t example.com -m mymodule`

---

## 6. Report Formats

### TXT
Plain text. Suitable for terminal output, file logging, piping to `grep`.

### HTML
Self-contained dark-theme HTML. No external dependencies. Uses inline CSS only. Severity colour-coded. Suitable for client deliverables.

### JSON
```json
{
  "tool": "WebSec v1.0.0",
  "target": "https://example.com",
  "scan_time": "2025-06-15 14:22:01",
  "summary": { "total_findings": 25, "critical": 0, "high": 6, ... },
  "findings": [
    {
      "module": "HTTP Headers",
      "severity": "HIGH",
      "title": "Missing Header: Content-Security-Policy",
      "description": "...",
      "recommendation": "...",
      "evidence": "..."
    }
  ]
}
```

---

## 7. Dependencies

| Package | Version | Purpose |
|---|---|---|
| `requests` | ≥2.31.0 | HTTP requests for headers, cookies, CORS, redirect modules |
| `urllib3` | ≥2.0.0 | Transitive dependency of requests |
| `ssl` | stdlib | SSL/TLS socket wrapping |
| `socket` | stdlib | TCP port scanning, DNS resolution |
| `concurrent.futures` | stdlib | Threaded port scanning |
| `subprocess` | stdlib | dig / whois system calls |
| `json` | stdlib | JSON report generation |

No third-party libraries beyond `requests` are required.

---

## 8. Limitations

- Port scanning is TCP only (no UDP)
- DNS module requires `dig` for MX/NS/TXT/AXFR (falls back gracefully)
- Does not authenticate to web applications (no login/session scanning)
- CORS checks cover reflection patterns — logic-based CORS errors require manual testing
- Rate limiting or WAFs on the target may block or throttle requests

---

## 9. Tested Environments

| OS | Python | Status |
|---|---|---|
| Ubuntu 22.04 | 3.10, 3.11, 3.12 | ✅ |
| macOS 14 (Sonoma) | 3.11, 3.12 | ✅ |
| Windows 11 (WSL2) | 3.11 | ✅ |
| Kali Linux 2024.1 | 3.11 | ✅ |

---

## 10. Changelog

### v1.0.0
- Initial release
- 7 scan modules: headers, ssl, ports, cookies, cors, dns, redirect
- TXT / HTML / JSON report formats
- Threaded port scanning
- CLI with full option set
