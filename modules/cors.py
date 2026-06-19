"""
Module: CORS Misconfiguration Detection
Passively detects overly permissive Cross-Origin Resource Sharing headers.
"""
import requests

ORIGINS_TO_TEST = [
    "https://evil.com",
    "null",
    "https://attacker.example.com",
]

def run(target: str, timeout: int = 10, verbose: bool = False) -> list:
    findings = []
    try:
        for origin in ORIGINS_TO_TEST:
            resp = requests.get(
                target, timeout=timeout,
                headers={
                    "User-Agent": "WebSec/1.0 Security Scanner",
                    "Origin": origin
                }
            )
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "")

            if acao == "*":
                findings.append({
                    "module": "CORS",
                    "severity": "MEDIUM",
                    "title": "CORS Wildcard Origin Allowed",
                    "description": "Server returns Access-Control-Allow-Origin: * — any origin can read responses.",
                    "recommendation": "Restrict CORS to specific trusted origins. Wildcard cannot be used with credentials.",
                    "evidence": f"Access-Control-Allow-Origin: *"
                })
                break

            if acao == origin:
                if acac.lower() == "true":
                    findings.append({
                        "module": "CORS",
                        "severity": "HIGH",
                        "title": f"CORS Reflects Arbitrary Origin with Credentials",
                        "description": (
                            f"Server reflected the attacker-supplied origin '{origin}' and allows credentials. "
                            "This allows cross-origin requests with cookies/auth headers."
                        ),
                        "recommendation": "Validate Origin against a strict allowlist. Never reflect arbitrary origins.",
                        "evidence": f"Origin: {origin} → ACAO: {acao}, ACAC: {acac}"
                    })
                else:
                    findings.append({
                        "module": "CORS",
                        "severity": "MEDIUM",
                        "title": f"CORS Reflects Arbitrary Origin",
                        "description": f"Server reflected the untrusted origin '{origin}' in Access-Control-Allow-Origin.",
                        "recommendation": "Use a strict origin allowlist instead of reflecting the request Origin.",
                        "evidence": f"Origin: {origin} → ACAO: {acao}"
                    })

            if acao == "null":
                findings.append({
                    "module": "CORS",
                    "severity": "HIGH",
                    "title": "CORS Allows 'null' Origin",
                    "description": "Server accepts null origin — can be exploited via sandboxed iframes.",
                    "recommendation": "Never whitelist 'null' as an allowed origin.",
                    "evidence": f"Access-Control-Allow-Origin: null"
                })

        if not findings:
            findings.append({
                "module": "CORS",
                "severity": "INFO",
                "title": "CORS: No Obvious Misconfiguration Detected",
                "description": "Tested origins were not reflected. CORS appears restricted.",
                "recommendation": "Periodically re-test CORS policy as application evolves.",
                "evidence": f"Tested: {', '.join(ORIGINS_TO_TEST)}"
            })

        if verbose:
            print(f"  [v] CORS module: {len(findings)} findings")

    except Exception as e:
        findings.append({
            "module": "CORS",
            "severity": "INFO",
            "title": "CORS Check Error",
            "description": str(e),
            "recommendation": "Manually test CORS using browser DevTools or curl.",
            "evidence": str(e)
        })

    return findings
