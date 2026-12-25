import re
import sys
from typing import Tuple

PATTERNS = [
    (r"(?i)(bearer\s+)[A-Za-z0-9._\-]+", r"\1[REDACTED_TOKEN]"),
    (r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[^\s'\"]+", r"\1=[REDACTED]"),
    (r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "[REDACTED_IP]"),
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "[REDACTED_EMAIL]"),
]


def redact_text(text: str) -> Tuple[str, int]:
    count = 0
    for pattern, repl in PATTERNS:
        text, n = re.subn(pattern, repl, text)
        count += n
    return text, count


if __name__ == "__main__":
    raw = sys.stdin.read()
    cleaned, _ = redact_text(raw)
    sys.stdout.write(cleaned)
