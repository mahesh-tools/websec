"""
Module: HTTP Security Headers Analysis
Checks for presence and correct configuration of security headers.
"""
import requests
from utils.colors import severity_label

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "HIGH",
        "desc": "HSTS not set — site vulnerable to protocol downgrade and MITM attacks.",
        "rec": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
    },
    "Content-Security-Policy": {
        "severity": "HIGH",
        "desc": "CSP missing — increases risk of XSS and data injection attacks.",
        "rec": "Define a strict Content-Security-Policy header."
    },
    "X-Frame-Options": {
        "severity": "MEDIUM",
        "desc": "X-Frame-Options not set — site may be vulnerable to clickjacking.",
        "rec": "Add: X-Frame-Options: DENY or SAMEORIGIN"
    },
    "X-Content-Type-Options": {
        "severity": "MEDIUM",
        "desc": "X-Content-Type-Options missing — browser may MIME-sniff responses.",
        "rec": "Add: X-Content-Type-Options: nosniff"
    },
    "Referrer-Policy": {
        "severity": "LOW",
        "desc": "Referrer-Policy not set — referrer data may leak to third parties.",
        "rec": "Add: Referrer-Policy: strict-origin-when-cross-origin"
    },
    "Permissions-Policy": {
        "severity": "LOW",
        "desc": "Permissions-Policy header absent — browser features not restricted.",
        "rec": "Add Permissions-Policy to restrict camera, mic, geolocation, etc."
    },
    "X-XSS-Protection": {
        "severity": "INFO",
        "desc": "X-XSS-Protection not set (legacy header, but still checked by scanners).",
        "rec": "Add: X-XSS-Protection: 1; mode=block"
    },
    "Cache-Control": {
        "severity": "LOW",
        "desc": "Cache-Control header missing — sensitive data may be cached.",
        "rec": "Add: Cache-Control: no-store for sensitive pages."
    },
}

LEAKY_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]


def run(target: str, timeout: int = 10, verbose: bool = False) -> list:
    findings = []
    try:
        resp = requests.get(target, timeout=timeout, allow_redirects=True,
                            headers={"User-Agent": "WebSec/1.0 Security Scanner"})
        hdrs = {k.lower(): v for k, v in resp.headers.items()}

        # Check missing security headers
        for header, meta in SECURITY_HEADERS.items():
            if header.lower() not in hdrs:
                findings.append({
                    "module": "HTTP Headers",
                    "severity": meta["severity"],
                    "title": f"Missing Header: {header}",
                    "description": meta["desc"],
                    "recommendation": meta["rec"],
                    "evidence": f"Header '{header}' not found in response."
                })
            else:
                val = hdrs[header.lower()]
                # Extra checks
                if header == "Strict-Transport-Security":
                    if "max-age" not in val.lower():
                        findings.append({
                            "module": "HTTP Headers",
                            "severity": "MEDIUM",
                            "title": "HSTS max-age not set",
                            "description": "HSTS header present but max-age directive missing.",
                            "recommendation": "Set max-age=31536000 minimum.",
                            "evidence": f"Strict-Transport-Security: {val}"
                        })
                if header == "Content-Security-Policy":
                    if "unsafe-inline" in val or "unsafe-eval" in val:
                        findings.append({
                            "module": "HTTP Headers",
                            "severity": "HIGH",
                            "title": "Weak CSP — unsafe directives",
                            "description": "CSP contains 'unsafe-inline' or 'unsafe-eval', negating XSS protection.",
                            "recommendation": "Remove unsafe-inline and unsafe-eval from CSP.",
                            "evidence": f"Content-Security-Policy: {val[:120]}"
                        })
                    if "*" in val:
                        findings.append({
                            "module": "HTTP Headers",
                            "severity": "MEDIUM",
                            "title": "CSP wildcard source detected",
                            "description": "CSP uses wildcard (*) which broadly allows content from any origin.",
                            "recommendation": "Replace wildcards with explicit allowed origins.",
                            "evidence": f"Content-Security-Policy: {val[:120]}"
                        })

        # Check leaky information headers
        for lh in LEAKY_HEADERS:
            if lh.lower() in hdrs:
                findings.append({
                    "module": "HTTP Headers",
                    "severity": "INFO",
                    "title": f"Information Disclosure: {lh}",
                    "description": f"Server reveals technology stack via the '{lh}' header.",
                    "recommendation": f"Remove or obscure the '{lh}' header in server config.",
                    "evidence": f"{lh}: {hdrs[lh.lower()]}"
                })

        # HTTP methods check
        try:
            opts = requests.options(target, timeout=timeout,
                                    headers={"User-Agent": "WebSec/1.0"})
            allow = opts.headers.get("Allow", "")
            dangerous = [m for m in ["TRACE", "TRACK", "DELETE", "PUT"] if m in allow]
            if dangerous:
                findings.append({
                    "module": "HTTP Headers",
                    "severity": "MEDIUM",
                    "title": f"Dangerous HTTP Methods Enabled: {', '.join(dangerous)}",
                    "description": "Unsafe HTTP methods enabled that can be abused by attackers.",
                    "recommendation": "Disable TRACE, TRACK, and restrict PUT/DELETE to authenticated endpoints.",
                    "evidence": f"Allow: {allow}"
                })
        except Exception:
            pass

        if verbose:
            print(f"  [v] Headers module: {len(findings)} findings")

    except requests.exceptions.SSLError:
        findings.append({
            "module": "HTTP Headers",
            "severity": "HIGH",
            "title": "SSL Certificate Error",
            "description": "Could not establish secure connection — SSL certificate invalid or untrusted.",
            "recommendation": "Ensure a valid, CA-signed SSL certificate is installed.",
            "evidence": "SSLError on connection attempt."
        })
    except requests.exceptions.ConnectionError:
        findings.append({
            "module": "HTTP Headers",
            "severity": "INFO",
            "title": "Connection Failed",
            "description": "Could not connect to target over HTTPS. Target may be down or blocking requests.",
            "recommendation": "Verify target is accessible.",
            "evidence": "ConnectionError"
        })
    except Exception as e:
        findings.append({
            "module": "HTTP Headers",
            "severity": "INFO",
            "title": "Module Error",
            "description": str(e),
            "recommendation": "Check target availability.",
            "evidence": str(e)
        })

    return findings
