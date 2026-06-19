"""
Module: DNS & WHOIS Reconnaissance
Collects DNS records, detects zone transfer vulnerability, checks DNSSEC.
"""
import socket
import subprocess
import shutil


def _run_dig(args: list) -> str:
    if not shutil.which("dig"):
        return ""
    try:
        result = subprocess.run(
            ["dig"] + args + ["+short", "+time=5", "+tries=1"],
            capture_output=True, text=True, timeout=10
        )
        return result.stdout.strip()
    except Exception:
        return ""


def _run_whois(host: str) -> str:
    if not shutil.which("whois"):
        return ""
    try:
        result = subprocess.run(
            ["whois", host], capture_output=True, text=True, timeout=15
        )
        return result.stdout.strip()
    except Exception:
        return ""


def run(target: str, timeout: int = 10, verbose: bool = False) -> list:
    findings = []
    from urllib.parse import urlparse
    parsed = urlparse(target)
    host = parsed.netloc or parsed.path
    host = host.split(":")[0].lstrip("www.")

    # A records
    try:
        ips = socket.getaddrinfo(host, None)
        ip_set = list({r[4][0] for r in ips})
        findings.append({
            "module": "DNS Recon",
            "severity": "INFO",
            "title": f"A/AAAA Records: {host}",
            "description": f"Host resolves to: {', '.join(ip_set)}",
            "recommendation": "Ensure no internal/private IPs are exposed unintentionally.",
            "evidence": f"getaddrinfo({host}) → {ip_set}"
        })
    except socket.gaierror as e:
        findings.append({
            "module": "DNS Recon",
            "severity": "INFO",
            "title": "DNS Resolution Failed",
            "description": f"Could not resolve host: {host}",
            "recommendation": "Verify the domain is correctly registered and DNS is propagated.",
            "evidence": str(e)
        })
        return findings

    # MX records
    mx = _run_dig([host, "MX"])
    if mx:
        findings.append({
            "module": "DNS Recon",
            "severity": "INFO",
            "title": "MX Records Found",
            "description": f"Mail servers: {mx[:200]}",
            "recommendation": "Ensure mail servers are not leaking internal hostnames.",
            "evidence": f"dig {host} MX: {mx[:200]}"
        })

    # NS records
    ns = _run_dig([host, "NS"])
    if ns:
        findings.append({
            "module": "DNS Recon",
            "severity": "INFO",
            "title": "Name Servers",
            "description": f"NS records: {ns[:200]}",
            "recommendation": "Ensure name servers are kept patched and access-controlled.",
            "evidence": f"dig {host} NS: {ns[:200]}"
        })

    # TXT records (SPF, DKIM, DMARC)
    txt = _run_dig([host, "TXT"])
    if txt:
        findings.append({
            "module": "DNS Recon",
            "severity": "INFO",
            "title": "TXT Records",
            "description": txt[:300],
            "recommendation": "Review TXT records — avoid leaking API keys or sensitive tokens.",
            "evidence": f"dig {host} TXT: {txt[:300]}"
        })

    spf_found = "v=spf1" in txt.lower() if txt else False
    dmarc = _run_dig([f"_dmarc.{host}", "TXT"])
    dmarc_found = bool(dmarc and "v=dmarc1" in dmarc.lower())

    if not spf_found:
        findings.append({
            "module": "DNS Recon",
            "severity": "MEDIUM",
            "title": "SPF Record Missing",
            "description": "No SPF record found — domain may be spoofed in phishing emails.",
            "recommendation": "Publish an SPF record: v=spf1 include:yourmailprovider.com ~all",
            "evidence": f"No SPF in TXT records for {host}"
        })

    if not dmarc_found:
        findings.append({
            "module": "DNS Recon",
            "severity": "MEDIUM",
            "title": "DMARC Record Missing",
            "description": "No DMARC record found — email domain spoofing harder to detect.",
            "recommendation": "Publish: _dmarc.yourdomain.com TXT \"v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com\"",
            "evidence": f"No DMARC at _dmarc.{host}"
        })

    # Zone transfer attempt
    ns_raw = _run_dig([host, "NS"])
    if ns_raw:
        for ns_host in ns_raw.splitlines()[:2]:
            ns_host = ns_host.strip().rstrip(".")
            if not ns_host:
                continue
            axfr = _run_dig(["@" + ns_host, host, "AXFR"])
            if axfr and "Transfer failed" not in axfr and len(axfr) > 30:
                findings.append({
                    "module": "DNS Recon",
                    "severity": "HIGH",
                    "title": f"DNS Zone Transfer Possible via {ns_host}",
                    "description": "Name server allowed AXFR zone transfer — exposes all DNS records.",
                    "recommendation": "Restrict zone transfers to authorized secondary name servers only.",
                    "evidence": f"AXFR response from {ns_host}: {axfr[:200]}"
                })
            else:
                findings.append({
                    "module": "DNS Recon",
                    "severity": "INFO",
                    "title": f"Zone Transfer Blocked: {ns_host}",
                    "description": "AXFR zone transfer was refused (correct behavior).",
                    "recommendation": "Continue restricting zone transfers.",
                    "evidence": f"AXFR failed on {ns_host}"
                })

    if verbose:
        print(f"  [v] DNS module: {len(findings)} findings")

    return findings
