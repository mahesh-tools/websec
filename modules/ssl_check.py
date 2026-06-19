"""
Module: SSL/TLS Configuration Analysis
Checks certificate validity, expiry, cipher strength, and protocol versions.
"""
import ssl
import socket
import datetime
from urllib.parse import urlparse


def run(target: str, timeout: int = 10, verbose: bool = False) -> list:
    findings = []
    parsed = urlparse(target)
    host = parsed.netloc or parsed.path
    host = host.split(":")[0]
    port = 443

    # If HTTP only, flag it
    if target.startswith("http://"):
        findings.append({
            "module": "SSL/TLS",
            "severity": "HIGH",
            "title": "Site Not Using HTTPS",
            "description": "Target is served over plain HTTP with no encryption.",
            "recommendation": "Obtain an SSL/TLS certificate and enforce HTTPS site-wide.",
            "evidence": f"Target URL uses http:// scheme."
        })
        return findings

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
                cipher = ssock.cipher()

                # Protocol version check
                if proto in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                    findings.append({
                        "module": "SSL/TLS",
                        "severity": "HIGH",
                        "title": f"Deprecated Protocol in Use: {proto}",
                        "description": f"Server negotiated {proto}, which is considered insecure.",
                        "recommendation": "Disable TLS 1.0 and 1.1; support only TLS 1.2 and TLS 1.3.",
                        "evidence": f"Negotiated protocol: {proto}"
                    })
                else:
                    findings.append({
                        "module": "SSL/TLS",
                        "severity": "INFO",
                        "title": f"TLS Protocol: {proto}",
                        "description": f"Server is using {proto}.",
                        "recommendation": "Continue using TLS 1.2+ and prefer TLS 1.3.",
                        "evidence": f"Negotiated: {proto}"
                    })

                # Cipher strength
                if cipher:
                    cipher_name, tls_ver, bits = cipher
                    if bits and int(bits) < 128:
                        findings.append({
                            "module": "SSL/TLS",
                            "severity": "HIGH",
                            "title": f"Weak Cipher Suite: {cipher_name} ({bits} bits)",
                            "description": "Server is using a weak cipher suite below 128-bit key strength.",
                            "recommendation": "Configure server to use AES-256-GCM or ChaCha20-Poly1305.",
                            "evidence": f"Cipher: {cipher_name}, Bits: {bits}"
                        })
                    else:
                        findings.append({
                            "module": "SSL/TLS",
                            "severity": "INFO",
                            "title": f"Cipher Suite: {cipher_name} ({bits} bits)",
                            "description": "Cipher strength appears adequate.",
                            "recommendation": "Prefer ECDHE-based ciphers for forward secrecy.",
                            "evidence": f"Cipher: {cipher_name}, Bits: {bits}"
                        })

                # Certificate expiry
                expire_str = cert.get("notAfter", "")
                if expire_str:
                    expire_dt = datetime.datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
                    now = datetime.datetime.utcnow()
                    days_left = (expire_dt - now).days
                    if days_left < 0:
                        findings.append({
                            "module": "SSL/TLS",
                            "severity": "CRITICAL",
                            "title": "SSL Certificate EXPIRED",
                            "description": f"Certificate expired {abs(days_left)} days ago.",
                            "recommendation": "Renew the SSL certificate immediately.",
                            "evidence": f"notAfter: {expire_str}"
                        })
                    elif days_left < 30:
                        findings.append({
                            "module": "SSL/TLS",
                            "severity": "HIGH",
                            "title": f"Certificate Expiring Soon ({days_left} days)",
                            "description": "SSL certificate will expire within 30 days.",
                            "recommendation": "Renew certificate before expiration.",
                            "evidence": f"notAfter: {expire_str}"
                        })
                    else:
                        findings.append({
                            "module": "SSL/TLS",
                            "severity": "INFO",
                            "title": f"Certificate Valid ({days_left} days remaining)",
                            "description": "Certificate is valid and not near expiry.",
                            "recommendation": "Set up auto-renewal (e.g. Let's Encrypt + certbot).",
                            "evidence": f"notAfter: {expire_str}"
                        })

                # Subject / SAN
                subject = dict(x[0] for x in cert.get("subject", []))
                cn = subject.get("commonName", "Unknown")
                san = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
                findings.append({
                    "module": "SSL/TLS",
                    "severity": "INFO",
                    "title": f"Certificate Common Name: {cn}",
                    "description": f"Certificate issued for: {cn}. SANs: {', '.join(san) if san else 'None'}",
                    "recommendation": "Ensure certificate covers all subdomains in use.",
                    "evidence": f"CN={cn}, SANs={san}"
                })

                # Self-signed check
                issuer = dict(x[0] for x in cert.get("issuer", []))
                if issuer == subject:
                    findings.append({
                        "module": "SSL/TLS",
                        "severity": "HIGH",
                        "title": "Self-Signed Certificate Detected",
                        "description": "Certificate is self-signed and not trusted by browsers.",
                        "recommendation": "Use a certificate from a trusted CA (e.g. Let's Encrypt).",
                        "evidence": f"Issuer matches Subject: {issuer}"
                    })

        if verbose:
            print(f"  [v] SSL module: {len(findings)} findings")

    except ssl.SSLCertVerificationError as e:
        findings.append({
            "module": "SSL/TLS",
            "severity": "HIGH",
            "title": "SSL Certificate Verification Failed",
            "description": str(e),
            "recommendation": "Ensure a valid, trusted CA certificate is installed.",
            "evidence": str(e)
        })
    except ConnectionRefusedError:
        findings.append({
            "module": "SSL/TLS",
            "severity": "INFO",
            "title": "Port 443 Not Reachable",
            "description": "Could not connect on port 443. HTTPS may not be configured.",
            "recommendation": "Verify that HTTPS (port 443) is open and properly configured.",
            "evidence": "ConnectionRefusedError on port 443"
        })
    except Exception as e:
        findings.append({
            "module": "SSL/TLS",
            "severity": "INFO",
            "title": "SSL Check Error",
            "description": str(e),
            "recommendation": "Manually verify SSL configuration.",
            "evidence": str(e)
        })

    return findings
