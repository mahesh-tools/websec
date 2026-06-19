"""
WebSec Reporter — generates TXT, HTML, JSON reports.
"""
import json
from datetime import datetime

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

SEVERITY_COLORS_HTML = {
    "CRITICAL": "#ff4444",
    "HIGH":     "#ff8800",
    "MEDIUM":   "#ffcc00",
    "LOW":      "#44aaff",
    "INFO":     "#aaaaaa",
}


class Reporter:
    def __init__(self, results: dict, target: str, fmt: str = "txt"):
        self.results  = results
        self.target   = target
        self.fmt      = fmt
        self.findings = sorted(
            results.get("findings", []),
            key=lambda x: SEVERITY_ORDER.get(x.get("severity", "INFO"), 99)
        )
        self.summary  = results.get("summary", {})
        self.ts       = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def save(self, path: str):
        if self.fmt == "json":
            content = self._to_json()
            mode    = "w"
        elif self.fmt == "html":
            content = self._to_html()
            mode    = "w"
        else:
            content = self._to_txt()
            mode    = "w"
        with open(path, mode, encoding="utf-8") as f:
            f.write(content)

    def print_summary(self):
        print(self._to_txt())

    # ── TXT ────────────────────────────────────────────────────────────
    def _to_txt(self) -> str:
        lines = []
        lines.append("=" * 64)
        lines.append("  WebSec — Web Vulnerability Scanner Report")
        lines.append("=" * 64)
        lines.append(f"  Target    : {self.target}")
        lines.append(f"  Scan Time : {self.ts}")
        lines.append(f"  Findings  : {self.summary.get('total_findings', 0)}")
        lines.append(
            f"  Critical={self.summary.get('critical',0)}  "
            f"High={self.summary.get('high',0)}  "
            f"Medium={self.summary.get('medium',0)}  "
            f"Low={self.summary.get('low',0)}  "
            f"Info={self.summary.get('info',0)}"
        )
        lines.append("=" * 64)
        lines.append("")

        for f in self.findings:
            sev   = f.get("severity", "INFO")
            lines.append(f"[{sev}] {f.get('module','').upper()} — {f.get('title','')}")
            lines.append(f"  Description   : {f.get('description','')}")
            lines.append(f"  Recommendation: {f.get('recommendation','')}")
            lines.append(f"  Evidence      : {f.get('evidence','')}")
            lines.append("")

        lines.append("=" * 64)
        lines.append("  End of Report — WebSec v1.0.0")
        lines.append("=" * 64)
        return "\n".join(lines)

    # ── JSON ───────────────────────────────────────────────────────────
    def _to_json(self) -> str:
        report = {
            "tool":      "WebSec v1.0.0",
            "target":    self.target,
            "scan_time": self.ts,
            "summary":   self.summary,
            "findings":  self.findings
        }
        return json.dumps(report, indent=2)

    # ── HTML ───────────────────────────────────────────────────────────
    def _to_html(self) -> str:
        s = self.summary
        finding_rows = ""
        for f in self.findings:
            sev   = f.get("severity", "INFO")
            color = SEVERITY_COLORS_HTML.get(sev, "#aaa")
            finding_rows += f"""
            <tr>
              <td><span class="badge" style="background:{color}">{sev}</span></td>
              <td>{f.get('module','')}</td>
              <td><strong>{f.get('title','')}</strong><br>
                  <small style="color:#888">{f.get('description','')}</small></td>
              <td style="color:#2ecc71;font-size:0.85em">{f.get('recommendation','')}</td>
              <td style="font-family:monospace;font-size:0.8em;color:#aaa">{f.get('evidence','')}</td>
            </tr>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WebSec Report — {self.target}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:#0d1117;color:#c9d1d9;font-family:'Segoe UI',system-ui,sans-serif;padding:2rem}}
  h1{{color:#58a6ff;font-size:1.8rem;margin-bottom:0.25rem}}
  .subtitle{{color:#6e7681;margin-bottom:2rem;font-size:0.9rem}}
  .meta{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1.25rem;margin-bottom:2rem;display:flex;gap:2rem;flex-wrap:wrap}}
  .meta-item{{display:flex;flex-direction:column;gap:0.2rem}}
  .meta-label{{font-size:0.75rem;color:#6e7681;text-transform:uppercase;letter-spacing:.05em}}
  .meta-value{{font-size:1.1rem;font-weight:600;color:#e6edf3}}
  .summary-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:1rem;margin-bottom:2rem}}
  .sev-card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1rem;text-align:center}}
  .sev-card .count{{font-size:2rem;font-weight:700}}
  .sev-card .label{{font-size:0.75rem;color:#6e7681;text-transform:uppercase}}
  .critical{{color:#ff4444}}.high{{color:#ff8800}}.medium{{color:#ffcc00}}.low{{color:#44aaff}}.info{{color:#aaaaaa}}
  table{{width:100%;border-collapse:collapse;background:#161b22;border-radius:8px;overflow:hidden;border:1px solid #30363d}}
  th{{background:#21262d;padding:0.75rem 1rem;text-align:left;font-size:0.8rem;text-transform:uppercase;color:#6e7681;letter-spacing:.05em}}
  td{{padding:0.85rem 1rem;border-top:1px solid #21262d;vertical-align:top;font-size:0.875rem}}
  tr:hover td{{background:#1c2128}}
  .badge{{display:inline-block;padding:0.2rem 0.55rem;border-radius:4px;font-size:0.75rem;font-weight:700;color:#fff}}
  footer{{margin-top:2rem;text-align:center;color:#6e7681;font-size:0.8rem}}
</style>
</head>
<body>
<h1>🔒 WebSec Security Report</h1>
<div class="subtitle">Generated: {self.ts}</div>
<div class="meta">
  <div class="meta-item"><span class="meta-label">Target</span><span class="meta-value">{self.target}</span></div>
  <div class="meta-item"><span class="meta-label">Total Findings</span><span class="meta-value">{s.get('total_findings',0)}</span></div>
  <div class="meta-item"><span class="meta-label">Tool</span><span class="meta-value">WebSec v1.0.0</span></div>
</div>
<div class="summary-grid">
  <div class="sev-card"><div class="count critical">{s.get('critical',0)}</div><div class="label">Critical</div></div>
  <div class="sev-card"><div class="count high">{s.get('high',0)}</div><div class="label">High</div></div>
  <div class="sev-card"><div class="count medium">{s.get('medium',0)}</div><div class="label">Medium</div></div>
  <div class="sev-card"><div class="count low">{s.get('low',0)}</div><div class="label">Low</div></div>
  <div class="sev-card"><div class="count info">{s.get('info',0)}</div><div class="label">Info</div></div>
</div>
<table>
  <thead><tr><th>Severity</th><th>Module</th><th>Finding</th><th>Recommendation</th><th>Evidence</th></tr></thead>
  <tbody>{finding_rows}</tbody>
</table>
<footer>WebSec v1.0.0 — For authorized security testing only</footer>
</body></html>"""
