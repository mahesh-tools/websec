"""
Module: Open Port Scanner
Checks common web-related ports using raw sockets.
"""
import socket
import concurrent.futures

COMMON_PORTS = {
    21:   ("FTP",        "MEDIUM", "FTP open — unencrypted file transfer. Disable if not needed."),
    22:   ("SSH",        "INFO",   "SSH open — ensure key-based auth and fail2ban are configured."),
    23:   ("Telnet",     "CRITICAL","Telnet open — sends credentials in plaintext. Disable immediately."),
    25:   ("SMTP",       "MEDIUM", "SMTP open — ensure relay is restricted to prevent spam abuse."),
    53:   ("DNS",        "INFO",   "DNS port open — verify zone transfer is restricted."),
    80:   ("HTTP",       "INFO",   "HTTP open — ensure redirects to HTTPS are in place."),
    110:  ("POP3",       "MEDIUM", "POP3 open — unencrypted mail retrieval. Use POP3S (995)."),
    143:  ("IMAP",       "MEDIUM", "IMAP open — unencrypted. Use IMAPS (993)."),
    443:  ("HTTPS",      "INFO",   "HTTPS open — expected. Verify certificate and config."),
    445:  ("SMB",        "HIGH",   "SMB open — high risk. Often targeted (EternalBlue). Restrict access."),
    1433: ("MSSQL",      "HIGH",   "MSSQL port exposed — database should not be publicly accessible."),
    1521: ("Oracle DB",  "HIGH",   "Oracle DB port exposed — restrict to internal network only."),
    2082: ("cPanel HTTP","INFO",   "cPanel HTTP open — verify admin access is restricted."),
    2083: ("cPanel HTTPS","INFO",  "cPanel HTTPS open — ensure strong credentials and 2FA."),
    3000: ("Dev Server", "LOW",    "Port 3000 open — possible dev server exposed publicly."),
    3306: ("MySQL",      "HIGH",   "MySQL port exposed — database must not be publicly accessible."),
    3389: ("RDP",        "HIGH",   "RDP open — high risk of brute force. Restrict with VPN/firewall."),
    4444: ("Metasploit", "CRITICAL","Port 4444 open — commonly used by Metasploit/backdoors."),
    5432: ("PostgreSQL", "HIGH",   "PostgreSQL exposed — restrict to localhost or internal network."),
    5900: ("VNC",        "HIGH",   "VNC open — remote desktop with often weak auth. Restrict access."),
    6379: ("Redis",      "HIGH",   "Redis open — often unauthenticated. Critical exposure risk."),
    8000: ("HTTP-Alt",   "LOW",    "Port 8000 open — possible dev/API server exposed."),
    8080: ("HTTP-Proxy", "MEDIUM", "Port 8080 open — web proxy or alt HTTP. Verify if intentional."),
    8443: ("HTTPS-Alt",  "INFO",   "Port 8443 open — alternate HTTPS. Verify SSL config."),
    8888: ("Jupyter",    "HIGH",   "Port 8888 open — possible unauthenticated Jupyter notebook."),
    9200: ("Elasticsearch","HIGH", "Elasticsearch exposed — often unauthenticated. Critical risk."),
    27017:("MongoDB",    "HIGH",   "MongoDB exposed — often runs with no auth by default."),
}


def check_port(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def run(target: str, timeout: int = 10, verbose: bool = False) -> list:
    findings = []
    from urllib.parse import urlparse
    parsed = urlparse(target)
    host = parsed.netloc or parsed.path
    host = host.split(":")[0]

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as executor:
        future_to_port = {
            executor.submit(check_port, host, port, min(timeout * 0.3, 2.0)): port
            for port in COMMON_PORTS
        }
        for future in concurrent.futures.as_completed(future_to_port):
            port = future_to_port[future]
            try:
                if future.result():
                    open_ports.append(port)
            except Exception:
                pass

    if not open_ports:
        findings.append({
            "module": "Port Scan",
            "severity": "INFO",
            "title": "No Common Ports Found Open",
            "description": "None of the scanned common ports responded. Host may be firewalled.",
            "recommendation": "If this is unexpected, verify firewall rules.",
            "evidence": f"Scanned {len(COMMON_PORTS)} ports on {host}"
        })
        return findings

    for port in sorted(open_ports):
        svc, sev, rec = COMMON_PORTS[port]
        findings.append({
            "module": "Port Scan",
            "severity": sev,
            "title": f"Port {port}/tcp Open — {svc}",
            "description": f"Port {port} ({svc}) is reachable from the internet.",
            "recommendation": rec,
            "evidence": f"{host}:{port} — TCP connection successful"
        })

    if verbose:
        print(f"  [v] Ports module: {len(open_ports)} open ports found")

    return findings
