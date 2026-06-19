import re
import urllib.parse

def validate_target(target: str) -> str | None:
    target = target.strip()
    if not target:
        return None
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    try:
        parsed = urllib.parse.urlparse(target)
        host = parsed.netloc or parsed.path
        # basic domain/IP check
        if not re.match(r'^[a-zA-Z0-9\-\.]+$', host.split(":")[0]):
            return None
        return target
    except Exception:
        return None

def extract_host(target: str) -> str:
    parsed = urllib.parse.urlparse(target)
    return parsed.netloc or parsed.path
