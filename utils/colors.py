class Colors:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"
    DIM     = "\033[2m"

    CRITICAL = "\033[91m"  # red
    HIGH     = "\033[93m"  # yellow
    MEDIUM   = "\033[94m"  # blue
    LOW      = "\033[96m"  # cyan
    INFO     = "\033[37m"  # grey

SEVERITY_COLOR = {
    "CRITICAL": Colors.CRITICAL,
    "HIGH":     Colors.HIGH,
    "MEDIUM":   Colors.MEDIUM,
    "LOW":      Colors.LOW,
    "INFO":     Colors.INFO,
}

def severity_label(sev: str, no_color=False) -> str:
    if no_color:
        return f"[{sev}]"
    color = SEVERITY_COLOR.get(sev.upper(), "")
    return f"{color}[{sev}]{Colors.RESET}"
