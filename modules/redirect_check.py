"""
Module: Redirect & Mixed Content Analysis
Checks HTTP->HTTPS redirect, redirect chains, and open redirects.
"""
import requests

def run(target: str, timeout: int = 10, verbose: bool = False) -> list:
    findings = []
    from urllib.parse import urlparse, urljoin

    parsed = urlparse(target)
    host = parsed.netloc or parsed.path
    http_target = f"http://{host}/"

    # Check HTTP to HTTPS redirect
    try:
        resp = requests.get(http_target, timeout=timeout, allow_redirects=False,
                            headers={"User-Agent": "WebSec/1.0"})
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("Location", "")
            if loc.startswith("https://"):
                sev = "INFO"
                if resp.status_code != 301:
                    sev = "LOW"
                    findings.append({
                        "module": "Redirects",
                        "severity": sev,
                        "title": f"HTTP→HTTPS Redirect Uses {resp.status_code} (Not 301)",
                        "description": "HTTP redirects to HTTPS but uses non-permanent redirect code.",
                        "recommendation": "Use 301 Permanent Redirect for HTTP→HTTPS to enable browser caching.",
                        "evidence": f"HTTP {resp.status_code} → {loc}"
                    })
                else:
                    findings.append({
                        "module": "Redirects",
                        "severity": "INFO",
                        "title": "HTTP Correctly Redirects to HTTPS (301)",
                        "description": "HTTP traffic is permanently redirected to HTTPS.",
                        "recommendation": "Combine with HSTS to prevent initial HTTP connection.",
                        "evidence": f"HTTP 301 → {loc}"
                    })
            else:
                findings.append({
                    "module": "Redirects",
                    "severity": "MEDIUM",
                    "title": "HTTP Redirect Does Not Go to HTTPS",
                    "description": f"HTTP redirects to non-HTTPS location: {loc}",
                    "recommendation": "Redirect all HTTP to HTTPS.",
                    "evidence": f"HTTP {resp.status_code} → {loc}"
                })
        elif resp.status_code == 200:
            findings.append({
                "module": "Redirects",
                "severity": "HIGH",
                "title": "Site Served Over HTTP Without Redirect",
                "description": "The site responds to HTTP without redirecting to HTTPS.",
                "recommendation": "Configure server to redirect all HTTP traffic to HTTPS.",
                "evidence": f"HTTP 200 OK on {http_target}"
            })
    except Exception as e:
        findings.append({
            "module": "Redirects",
            "severity": "INFO",
            "title": "HTTP Redirect Check Error",
            "description": str(e),
            "recommendation": "Manually verify HTTP→HTTPS redirect.",
            "evidence": str(e)
        })

    # Open redirect probe (passive — tests known param patterns)
    REDIRECT_PARAMS = ["url=", "redirect=", "next=", "return=", "goto=", "dest=", "redir="]
    try:
        resp2 = requests.get(target, timeout=timeout, headers={"User-Agent": "WebSec/1.0"})
        final_url = resp2.url
        for p in REDIRECT_PARAMS:
            if p in final_url.lower():
                findings.append({
                    "module": "Redirects",
                    "severity": "MEDIUM",
                    "title": f"Possible Open Redirect Parameter Detected: {p}",
                    "description": "URL contains a redirect parameter that may be exploitable for open redirect attacks.",
                    "recommendation": "Validate and allowlist redirect destinations. Never reflect user input as a redirect target.",
                    "evidence": f"URL: {final_url[:200]}"
                })
    except Exception:
        pass

    if verbose:
        print(f"  [v] Redirect module: {len(findings)} findings")

    return findings
