"""
Module: Cookie Security Analysis
Checks for missing security flags on cookies.
"""
import requests

def run(target: str, timeout: int = 10, verbose: bool = False) -> list:
    findings = []
    try:
        resp = requests.get(target, timeout=timeout, allow_redirects=True,
                            headers={"User-Agent": "WebSec/1.0 Security Scanner"})
        cookies = resp.cookies

        if not cookies:
            findings.append({
                "module": "Cookies",
                "severity": "INFO",
                "title": "No Cookies Set",
                "description": "No cookies were set on the initial response.",
                "recommendation": "If the application uses sessions, ensure cookies are properly secured.",
                "evidence": "No Set-Cookie headers found."
            })
            return findings

        for cookie in cookies:
            name = cookie.name
            issues = []

            if not cookie.secure:
                issues.append({
                    "module": "Cookies",
                    "severity": "HIGH",
                    "title": f"Cookie Missing 'Secure' Flag: {name}",
                    "description": f"Cookie '{name}' can be transmitted over unencrypted HTTP.",
                    "recommendation": "Set the Secure flag on all cookies.",
                    "evidence": f"Set-Cookie: {name}=...; (no Secure flag)"
                })

            if "httponly" not in str(cookie._rest).lower() and not getattr(cookie, "has_nonstandard_attr", lambda x: False)("HttpOnly"):
                raw = resp.headers.get("Set-Cookie", "")
                if "httponly" not in raw.lower():
                    issues.append({
                        "module": "Cookies",
                        "severity": "HIGH",
                        "title": f"Cookie Missing 'HttpOnly' Flag: {name}",
                        "description": f"Cookie '{name}' is accessible via JavaScript — risk of XSS cookie theft.",
                        "recommendation": "Set the HttpOnly flag to prevent JavaScript access.",
                        "evidence": f"Set-Cookie: {name}=...; (no HttpOnly flag)"
                    })

            # Check SameSite
            raw_headers = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, "getlist") else []
            found_samesite = False
            for raw_cookie in raw_headers:
                if name in raw_cookie and "samesite" in raw_cookie.lower():
                    found_samesite = True
                    if "samesite=none" in raw_cookie.lower() and "secure" not in raw_cookie.lower():
                        issues.append({
                            "module": "Cookies",
                            "severity": "MEDIUM",
                            "title": f"Cookie SameSite=None Without Secure: {name}",
                            "description": "SameSite=None requires the Secure attribute.",
                            "recommendation": "Add Secure flag when using SameSite=None.",
                            "evidence": raw_cookie[:120]
                        })

            if not found_samesite:
                issues.append({
                    "module": "Cookies",
                    "severity": "MEDIUM",
                    "title": f"Cookie Missing 'SameSite' Attribute: {name}",
                    "description": f"Cookie '{name}' has no SameSite attribute — CSRF risk.",
                    "recommendation": "Set SameSite=Strict or SameSite=Lax on all cookies.",
                    "evidence": f"Set-Cookie: {name}=...; (no SameSite)"
                })

            findings.extend(issues)

        if verbose:
            print(f"  [v] Cookies module: {len(findings)} findings")

    except Exception as e:
        findings.append({
            "module": "Cookies",
            "severity": "INFO",
            "title": "Cookie Check Error",
            "description": str(e),
            "recommendation": "Manually inspect cookies using browser DevTools.",
            "evidence": str(e)
        })

    return findings
