import sys

def print_banner(no_color=False):
    CYAN   = "\033[96m" if not no_color else ""
    GREEN  = "\033[92m" if not no_color else ""
    YELLOW = "\033[93m" if not no_color else ""
    RED    = "\033[91m" if not no_color else ""
    BOLD   = "\033[1m"  if not no_color else ""
    RESET  = "\033[0m"  if not no_color else ""

    banner = f"""
{CYAN}{BOLD}
 ██╗    ██╗███████╗██████╗ ███████╗███████╗ ██████╗
 ██║    ██║██╔════╝██╔══██╗██╔════╝██╔════╝██╔════╝
 ██║ █╗ ██║█████╗  ██████╔╝███████╗█████╗  ██║
 ██║███╗██║██╔══╝  ██╔══██╗╚════██║██╔══╝  ██║
 ╚███╔███╔╝███████╗██████╔╝███████║███████╗╚██████╗
  ╚══╝╚══╝ ╚══════╝╚═════╝ ╚══════╝╚══════╝ ╚═════╝
{RESET}
{GREEN}        Web Vulnerability & Security Scanner{RESET}
{YELLOW}              Version 1.0.0  |  by websec{RESET}
{RED}  [!] For authorized security testing only{RESET}
"""
    print(banner)
