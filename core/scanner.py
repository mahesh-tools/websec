"""
WebSec Core Scanner — orchestrates all modules.
"""
import importlib
import time
from utils.colors import Colors, severity_label

MODULE_MAP = {
    "headers":  "modules.headers",
    "ssl":      "modules.ssl_check",
    "ports":    "modules.ports",
    "cookies":  "modules.cookies",
    "cors":     "modules.cors",
    "dns":      "modules.dns_recon",
    "redirect": "modules.redirect_check",
}

ALL_MODULES = list(MODULE_MAP.keys())

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class Scanner:
    def __init__(self, target, modules, timeout=10, threads=5, verbose=False, no_color=False):
        self.target   = target
        self.modules  = ALL_MODULES if "all" in modules else [m for m in modules if m in MODULE_MAP]
        self.timeout  = timeout
        self.threads  = threads
        self.verbose  = verbose
        self.no_color = no_color
        self.findings = []

    def run(self) -> dict:
        C = Colors
        R = C.RESET if not self.no_color else ""

        for mod_name in self.modules:
            mod_path = MODULE_MAP[mod_name]
            label    = mod_name.upper().ljust(10)
            print(f"{C.CYAN if not self.no_color else ''}[~] Running module: {label}{R}", end=" ", flush=True)

            t0 = time.time()
            try:
                mod     = importlib.import_module(mod_path)
                results = mod.run(self.target, timeout=self.timeout, verbose=self.verbose)
                elapsed = time.time() - t0
                count   = len(results)
                highs   = sum(1 for r in results if r["severity"] in ("CRITICAL", "HIGH"))
                print(f"→ {count} findings ({elapsed:.1f}s)" +
                      (f" {C.RED if not self.no_color else ''}[{highs} high/critical]{R}" if highs else ""))
                self.findings.extend(results)
            except ImportError as e:
                print(f"→ {C.YELLOW if not self.no_color else ''}[SKIP] Module not available{R}")
                if self.verbose:
                    print(f"     {e}")
            except Exception as e:
                print(f"→ {C.RED if not self.no_color else ''}[ERROR]{R} {e}")

        # Print findings as we go
        self._print_findings()

        return {
            "target":   self.target,
            "findings": self.findings,
            "summary":  self._summary()
        }

    def _print_findings(self):
        C    = Colors
        R    = C.RESET if not self.no_color else ""
        BOLD = C.BOLD  if not self.no_color else ""

        print(f"\n{BOLD}{'─'*60}{R}")
        print(f"{BOLD}  FINDINGS{R}")
        print(f"{BOLD}{'─'*60}{R}\n")

        sorted_findings = sorted(
            self.findings,
            key=lambda x: SEVERITY_ORDER.get(x["severity"], 99)
        )

        for f in sorted_findings:
            sev   = f["severity"]
            slbl  = severity_label(sev, self.no_color)
            title = f["title"]
            mod   = f.get("module", "")
            desc  = f.get("description", "")
            rec   = f.get("recommendation", "")
            evid  = f.get("evidence", "")

            print(f"  {slbl} [{mod}] {BOLD}{title}{R}")
            if desc:
                print(f"       {C.DIM if not self.no_color else ''}{desc}{R}")
            if rec:
                print(f"       {C.GREEN if not self.no_color else ''}→ {rec}{R}")
            if evid and self.verbose:
                print(f"       {C.DIM if not self.no_color else ''}Evidence: {evid}{R}")
            print()

    def _summary(self) -> dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            key = f["severity"].lower()
            if key in counts:
                counts[key] += 1
        counts["total_findings"] = sum(counts.values())
        return counts
