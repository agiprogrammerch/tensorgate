"""Shared utilities: ANSI colors, formatters, helpers."""

import os
import re
from datetime import datetime

# ── ANSI colors ─────────────────────────────────────────────────────────────
G = "\033[92m"
R = "\033[91m"
B = "\033[94m"
Y = "\033[93m"
M = "\033[95m"
C = "\033[96m"
W = "\033[97m"
DIM = "\033[2m"
BOLD = "\033[1m"
END = "\033[0m"

_ANSI_RE = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

def strip_ansi(s: str) -> str:
    return _ANSI_RE.sub('', s)

def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} PB"

def human_time(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds*1000:.0f}ms"
    if seconds < 60:
        return f"{seconds:.2f}s"
    m, s = divmod(int(seconds), 60)
    return f"{m}m {s}s"

def ts_now() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def ts_iso() -> str:
    return datetime.now().isoformat()

def truncate(s: str, n: int) -> str:
    if not s: return ""
    s = s.replace("\n", " ").strip()
    return s if len(s) <= n else s[:n - 1] + "…"

def safe_filename(s: str, max_len: int = 40) -> str:
    s = re.sub(r'[^A-Za-z0-9_\-]', '_', s)
    return s[:max_len] if len(s) > max_len else s
