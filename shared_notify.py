"""
Shared notification bridge for TensorGate and all sub-modules.

Reads ~/tensorgate/config.json (the single source of truth) and sends
notifications to BOTH Telegram and ntfy.sh in parallel, non-blocking.

Uses Telegram HTML parse mode (not Markdown) — this makes the sender immune
to stray underscores, asterisks, or brackets appearing inside variable
values (IPs, filenames, MACs, chat IDs, etc.).

Usage from any module:
    import sys; sys.path.insert(0, "/home/<username>/tensorgate")
    from shared_notify import notify
    notify("🎯 *Action*\nDetails here.", "TensorGate", "white_check_mark")

Debug: set TENSORGATE_NOTIFY_DEBUG=1 to print per-channel errors to stderr.
"""

import html
import json
import os
import re
import sys
import threading
from pathlib import Path
import requests

CONFIG_PATH = str(Path(__file__).resolve().parent / "config.json")
DEBUG = os.environ.get("TENSORGATE_NOTIFY_DEBUG") == "1"

_config_cache = None
_config_lock = threading.Lock()


def _load_config():
    """Load and cache TensorGate's config.json."""
    global _config_cache
    with _config_lock:
        if _config_cache is not None:
            return _config_cache
        try:
            with open(CONFIG_PATH, "r") as f:
                _config_cache = json.load(f)
        except Exception:
            _config_cache = {}
        return _config_cache


def _log(msg: str):
    """Print debug output to stderr only when TENSORGATE_NOTIFY_DEBUG=1."""
    if DEBUG:
        sys.stderr.write(f"[notify] {msg}\n")
        sys.stderr.flush()


# ── Markdown → Telegram HTML converter ────────────────────────────────────────
# Handles the tiny subset used throughout TensorGate:
#   **bold**   → <b>bold</b>
#   *bold*     → <b>bold</b>
#   `code`     → <code>code</code>
# Everything else (including bare _, ~, [, ]) is HTML-escaped and thus safe.

def md_to_html(msg: str) -> str:
    # Escape HTML special chars first so they can't be interpreted as tags
    s = html.escape(msg, quote=False)
    # **bold** → <b>bold</b>
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s, flags=re.DOTALL)
    # *bold* → <b>bold</b>  (single-asterisk variant)
    s = re.sub(r"\*(.+?)\*", r"<b>\1</b>", s, flags=re.DOTALL)
    # `code` → <code>code</code>
    s = re.sub(r"`([^`]+?)`", r"<code>\1</code>", s, flags=re.DOTALL)
    return s


def _send_telegram(msg: str) -> bool:
    cfg = _load_config().get("telegram", {})
    if not cfg.get("enabled"):
        _log("telegram disabled in config")
        return False
    token = cfg.get("bot_token", "")
    chat = cfg.get("chat_id", "")
    if not token or not chat:
        _log("telegram missing bot_token or chat_id")
        return False
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = {
            "chat_id": chat,
            "text": md_to_html(msg),
            "parse_mode": "HTML",
        }
        r = requests.post(url, json=payload, timeout=8)
        if r.status_code != 200:
            _log(f"telegram HTTP {r.status_code}: {r.text[:300]}")
            return False
        return True
    except Exception as e:
        _log(f"telegram exception: {e}")
        return False


def _send_ntfy(title: str, msg: str, tags: str = "") -> bool:
    cfg = _load_config().get("ntfy", {})
    if not cfg.get("enabled"):
        _log("ntfy disabled in config")
        return False
    topic = cfg.get("topic", "")
    if not topic or topic.startswith("tensorgate-change-this"):
        _log(f"ntfy invalid topic: {topic!r}")
        return False
    try:
        url = f"https://ntfy.sh/{topic}"
        safe_title = title.encode("ascii", "ignore").decode("ascii") or "TensorGate"
        headers = {
            "Title": safe_title,
            "Priority": cfg.get("priority", "high"),
            "Tags": tags or "bell",
        }
        r = requests.post(url, data=msg.encode("utf-8"), headers=headers, timeout=8)
        if r.status_code != 200:
            _log(f"ntfy HTTP {r.status_code}: {r.text[:300]}")
            return False
        return True
    except Exception as e:
        _log(f"ntfy exception: {e}")
        return False


_md_to_html = md_to_html  # backwards-compatible alias


def notify(telegram_msg: str, ntfy_title: str = "TensorGate", ntfy_tags: str = ""):
    """
    Fire-and-forget notification to both Telegram and ntfy.sh.

    Returns immediately; delivery happens in a background thread.
    Safe to call from any thread, including subprocesses and GUI callbacks.

    The thread is non-daemon, so short-lived scripts that call notify()
    and then exit will still deliver the message before the interpreter
    shuts down.
    """
    def _worker():
        try:
            _send_telegram(telegram_msg)
        except Exception as e:
            _log(f"telegram worker crashed: {e}")
        try:
            # ntfy has no markdown — strip the formatting characters
            plain = (telegram_msg
                     .replace("*", "")
                     .replace("`", "")
                     .replace("_", ""))
            _send_ntfy(ntfy_title, plain, tags=ntfy_tags)
        except Exception as e:
            _log(f"ntfy worker crashed: {e}")

    threading.Thread(target=_worker, daemon=False).start()


def notify_sync(telegram_msg: str, ntfy_title: str = "TensorGate",
                ntfy_tags: str = "") -> dict:
    """
    Blocking version — waits for both channels. Returns per-channel status.
    Use in short-lived scripts or for debugging.
    """
    tg_ok = nt_ok = False
    tg_err = nt_err = ""
    try:
        tg_ok = _send_telegram(telegram_msg)
    except Exception as e:
        tg_err = str(e)
    try:
        plain = telegram_msg.replace("*", "").replace("`", "").replace("_", "")
        nt_ok = _send_ntfy(ntfy_title, plain, tags=ntfy_tags)
    except Exception as e:
        nt_err = str(e)
    return {
        "telegram_ok": tg_ok, "telegram_error": tg_err,
        "ntfy_ok": nt_ok, "ntfy_error": nt_err,
    }
