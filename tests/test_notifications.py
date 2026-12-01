"""TensorGate notification tests — every notify() must reach BOTH channels.

These tests pin the rule that Telegram and ntfy.sh are never used in
isolation: any message sent through a notifier goes to both channels.
"""

import importlib
import json
import sys
import threading
import time
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

shared_notify = importlib.import_module("shared_notify")

TELEGRAM_MARKER = "api.telegram.org"
NTFY_MARKER = "ntfy.sh"


class FakeResponse:
    status_code = 200
    text = "ok"


@pytest.fixture
def recorder(monkeypatch):
    """Capture every outbound HTTP call instead of sending it."""

    import requests

    calls = []

    def fake_post(url, **kwargs):
        calls.append({"url": url, "kwargs": kwargs})
        return FakeResponse()

    monkeypatch.setattr(requests, "post", fake_post)
    return calls


@pytest.fixture
def both_channels(monkeypatch, tmp_path):
    """Point the shared bridge at a config with both channels enabled."""

    config = tmp_path / "config.json"
    config.write_text(
        json.dumps(
            {
                "telegram": {
                    "enabled": True,
                    "bot_token": "TOKEN",
                    "chat_id": "CHAT",
                },
                "ntfy": {"enabled": True, "topic": "tensorgate-test-topic"},
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(shared_notify, "CONFIG_PATH", str(config))
    monkeypatch.setattr(shared_notify, "_config_cache", None)
    return config


@pytest.fixture
def channels_of(recorder):
    """Group captured calls by which service they targeted."""

    def _channels():
        return {
            "telegram": [
                call for call in recorder if TELEGRAM_MARKER in call["url"]
            ],
            "ntfy": [
                call for call in recorder if NTFY_MARKER in call["url"]
            ],
        }

    return _channels


# ==============================================================
# Every entry point must reach both channels
# ==============================================================


def test_notify_sends_to_both_channels(both_channels, recorder, channels_of):
    shared_notify.notify("🎯 *message* `body`", "Title", "dart")

    _drain()
    channels = channels_of()

    assert channels["telegram"], "Telegram was not called"
    assert channels["ntfy"], "ntfy.sh was not called"
    assert len(channels["telegram"]) == 1
    assert len(channels["ntfy"]) == 1


def test_notify_sync_sends_to_both_channels(both_channels, recorder, channels_of):
    result = shared_notify.notify_sync("hello", "Title", "bell")

    channels = channels_of()

    assert result["telegram_ok"] is True
    assert result["ntfy_ok"] is True
    assert channels["telegram"]
    assert channels["ntfy"]


def test_notify_and_notify_sync_agree(both_channels, recorder, channels_of):
    shared_notify.notify_sync("first", "T")
    before = {key: len(value) for key, value in channels_of().items()}

    shared_notify.notify("second", "T")
    _drain()
    after = {key: len(value) for key, value in channels_of().items()}

    assert after["telegram"] == before["telegram"] + 1
    assert after["ntfy"] == before["ntfy"] + 1


# ==============================================================
# Channel enable/disable behaviour
# ==============================================================


def test_disabling_one_channel_does_not_break_the_other(
    both_channels, recorder, channels_of
):
    config = json.loads(both_channels.read_text(encoding="utf-8"))
    config["telegram"]["enabled"] = False
    both_channels.write_text(json.dumps(config), encoding="utf-8")
    shared_notify._config_cache = None

    result = shared_notify.notify_sync("partial", "T")
    channels = channels_of()

    assert result["telegram_ok"] is False
    assert result["ntfy_ok"] is True
    assert not channels["telegram"]
    assert channels["ntfy"]


def test_both_channels_disabled_sends_nothing(both_channels, recorder, channels_of):
    config = json.loads(both_channels.read_text(encoding="utf-8"))
    config["telegram"]["enabled"] = False
    config["ntfy"]["enabled"] = False
    both_channels.write_text(json.dumps(config), encoding="utf-8")
    shared_notify._config_cache = None

    result = shared_notify.notify_sync("nothing", "T")
    channels = channels_of()

    assert result["telegram_ok"] is False
    assert result["ntfy_ok"] is False
    assert not channels["telegram"]
    assert not channels["ntfy"]


def test_a_missing_channel_section_is_not_a_crash(both_channels, recorder, channels_of):
    both_channels.write_text(
        json.dumps({"ntfy": {"enabled": True, "topic": "tensorgate-topic"}}),
        encoding="utf-8",
    )
    shared_notify._config_cache = None

    result = shared_notify.notify_sync("no telegram section", "T")
    channels = channels_of()

    assert result["telegram_ok"] is False
    assert result["ntfy_ok"] is True
    assert channels["ntfy"]


# ==============================================================
# Message shaping per channel
# ==============================================================


def test_telegram_receives_html_and_ntfy_receives_plain_text(
    both_channels, recorder, channels_of
):
    message = "🚀 *TensorGate* online — `CASE-13-EXAMPLE`"

    shared_notify.notify_sync(message, "Title", "rocket")
    channels = channels_of()

    telegram_payload = channels["telegram"][0]["kwargs"]["json"]
    ntfy_body = channels["ntfy"][0]["kwargs"]["data"]

    assert telegram_payload["parse_mode"] == "HTML"
    assert "<b>TensorGate</b>" in telegram_payload["text"]
    assert "<code>CASE-13-EXAMPLE</code>" in telegram_payload["text"]
    assert "🚀" in telegram_payload["text"]

    # ntfy has no markup, so the formatting characters must be stripped.
    assert isinstance(ntfy_body, (bytes, bytearray))
    assert b"*" not in bytes(ntfy_body)
    assert b"`" not in bytes(ntfy_body)
    decoded = bytes(ntfy_body).decode("utf-8")
    assert "TensorGate" in decoded


def test_ntfy_title_and_tags_are_forwarded(both_channels, recorder, channels_of):
    shared_notify.notify_sync("body", "My Title", "custom_tag")
    channels = channels_of()

    headers = channels["ntfy"][0]["kwargs"]["headers"]

    assert headers["Title"] == "My Title"
    assert headers["Tags"] == "custom_tag"


def test_unicode_survives_both_channels(both_channels, recorder, channels_of):
    shared_notify.notify_sync("Emoji 🚨 and accents éü", "T")
    channels = channels_of()

    assert "Emoji" in channels["telegram"][0]["kwargs"]["json"]["text"]
    assert "éü" in channels["telegram"][0]["kwargs"]["json"]["text"]

    ntfy_text = bytes(channels["ntfy"][0]["kwargs"]["data"]).decode("utf-8")

    assert "🚨" in ntfy_text
    assert "éü" in ntfy_text


# ==============================================================
# The config check must handle both channels symmetrically
# ==============================================================


def _run_notification_check(tmp_path, config, answers):
    import tensorgate

    path = tmp_path / "config.json"
    path.write_text(json.dumps(config), encoding="utf-8")

    tensorgate.CONFIG_PATH = str(path)
    original_config = tensorgate.CONFIG
    tensorgate.CONFIG = config

    replies = iter(answers)

    import builtins

    real_input = builtins.input
    builtins.input = lambda *a, **k: next(replies)

    try:
        ready = tensorgate.check_notification_config()
    finally:
        builtins.input = real_input
        tensorgate.CONFIG = original_config

    return ready, json.loads(path.read_text(encoding="utf-8"))


def test_check_enables_both_channels(tmp_path):
    config = {
        "telegram": {"enabled": False, "bot_token": "T", "chat_id": "C"},
        "ntfy": {"enabled": False, "topic": "valid-topic"},
    }

    ready, persisted = _run_notification_check(tmp_path, config, ["y", "y"])

    assert ready is True
    assert persisted["telegram"]["enabled"] is True
    assert persisted["ntfy"]["enabled"] is True


def test_check_declining_one_channel_leaves_it_off(tmp_path):
    config = {
        "telegram": {"enabled": True, "bot_token": "T", "chat_id": "C"},
        "ntfy": {"enabled": False, "topic": "valid-topic"},
    }

    ready, persisted = _run_notification_check(tmp_path, config, ["n"])

    assert ready is True
    assert persisted["ntfy"]["enabled"] is False


def test_check_reports_no_channel_when_neither_is_set_up(tmp_path):
    ready, _persisted = _run_notification_check(tmp_path, {}, [])

    assert ready is False


def test_old_name_still_resolves():
    """check_telegram_config must remain callable for existing callers."""

    import tensorgate

    assert tensorgate.check_telegram_config is tensorgate.check_notification_config


# ==============================================================
# tensorgate's local notify() must also reach both channels
# ==============================================================


def test_tensorgate_notify_reaches_both_channels(recorder, channels_of):
    import tensorgate

    tensorgate.notify("🚀 local notify", "TensorGate Online", "rocket")
    channels = channels_of()

    assert channels["telegram"]
    assert channels["ntfy"]


def test_tensorgate_send_telegram_survives_a_broken_config():
    import tensorgate

    original = tensorgate.CONFIG

    for broken in ({}, {"telegram": {}}, {"telegram": {"enabled": True}}):
        tensorgate.CONFIG = broken

        try:
            assert tensorgate.send_telegram("x") is False
        finally:
            tensorgate.CONFIG = original


# ==============================================================
# Sub-project notifiers must route through the shared bridge
# ==============================================================


@pytest.mark.parametrize(
    "module_path,module_name",
    [
        ("QuishStrike/quishstrike.py", "quishstrike"),
        ("droidoverwatch/droidoverwatch.py", "droidoverwatch"),
    ],
)
def test_subproject_notifiers_reach_both_channels(
    module_path, module_name, recorder, channels_of
):
    """A sub-project's notifier must not deliver to a single channel."""

    sys.path.insert(0, str(PROJECT_ROOT / Path(module_path).parent))

    module = importlib.import_module(module_name)

    assert hasattr(module, "notify")
    module.notify("sub-project test message", "Test", "bell")
    _drain()
    channels = channels_of()

    assert channels["telegram"], f"{module_name} did not reach Telegram"
    assert channels["ntfy"], f"{module_name} did not reach ntfy.sh"


def _drain(timeout: float = 2.0):
    """Wait for fire-and-forget delivery threads to finish."""

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        pending = [
            thread
            for thread in threading.enumerate()
            if thread.name.startswith("Thread-")
            and thread.is_alive()
            and thread is not threading.current_thread()
        ]

        if not pending:
            return

        time.sleep(0.05)


# ==============================================================
# tensorgate.py's own senders must not silently drop a channel
# ==============================================================
#
# send_telegram used parse_mode="Markdown", which Telegram rejects when
# the text contains an unescaped underscore. Hostnames, file names and
# package names routinely contain one, so those notifications failed on
# Telegram while ntfy still delivered them.


def _telegram_rejects_bad_entities(url, **kwargs):
    """Model Telegram's parser: reject malformed entities."""

    payload = kwargs["json"]

    if payload.get("parse_mode") != "HTML":
        class Response:
            status_code = 400
            text = "Bad Request: can't parse entities"

        return Response()

    text = payload["text"]
    stripped = (
        text.replace("<b>", "")
        .replace("</b>", "")
        .replace("<code>", "")
        .replace("</code>", "")
    )

    if "<" in stripped:
        class Response:
            status_code = 400
            text = "Bad Request: can't parse entities"

        return Response()

    class Response:
        status_code = 200
        text = "ok"

    return Response()


def _accept_everything(url, **kwargs):
    class Response:
        status_code = 200
        text = "ok"

    return Response()


@pytest.fixture
def both_channels_on(monkeypatch):
    import tensorgate

    monkeypatch.setattr(
        tensorgate,
        "CONFIG",
        {
            "telegram": {"enabled": True, "bot_token": "T", "chat_id": "C"},
            "ntfy": {"enabled": True, "topic": "test-topic"},
        },
    )
    return tensorgate


@pytest.mark.parametrize(
    "message",
    [
        "Hostname: my_server_01",
        "File: report_2026.pdf",
        "Package: com.example.app",
        "Value: a*b*c",
        "Path: /tmp/x",
        "Tag: <script>alert</script>",
        "List: [a](b)",
        "plain text only",
        "emoji \U0001f6a8 and accents \u00fc\u00f1\u00ee",
    ],
)
def test_telegram_accepts_routine_content(message, both_channels_on, monkeypatch):
    """No ordinary value may break Telegram's parser."""

    import requests

    monkeypatch.setattr(requests, "post", _telegram_rejects_bad_entities)

    assert both_channels_on.send_telegram(message) is True


def test_send_telegram_uses_escaped_html(both_channels_on, monkeypatch):
    """The payload must be HTML-escaped, not raw user text."""

    import requests

    captured = []

    def capture(url, **kwargs):
        captured.append(kwargs["json"])
        return _accept_everything(url, **kwargs)

    monkeypatch.setattr(requests, "post", capture)

    both_channels_on.send_telegram("Host: my_server_01")

    payload = captured[0]

    assert payload["parse_mode"] == "HTML"
    assert payload["text"] == "Host: my_server_01"
    assert "<b>" not in payload["text"]


def test_telegram_markdown_still_renders(both_channels_on, monkeypatch):
    """Intentional bold and code markup must survive escaping."""

    import requests

    captured = []

    def capture(url, **kwargs):
        captured.append(kwargs["json"])
        return _accept_everything(url, **kwargs)

    monkeypatch.setattr(requests, "post", capture)

    both_channels_on.send_telegram("Alert: *critical* on `host_01`")

    text = captured[0]["text"]

    assert "<b>critical</b>" in text
    assert "<code>host_01</code>" in text


@pytest.mark.parametrize(
    "message",
    [
        "Hostname: my_server_01",
        "Package: com.example.app",
        "Tag: <script>",
        "plain",
    ],
)
def test_notify_reaches_both_channels_for_routine_content(
    message, both_channels_on, monkeypatch
):
    """The original defect: a routine value reached only one channel."""

    import requests

    deliveries = []

    def route(url, **kwargs):
        if "api.telegram.org" in url:
            deliveries.append("telegram")
            return _telegram_rejects_bad_entities(url, **kwargs)
        deliveries.append("ntfy")
        return _accept_everything(url, **kwargs)

    monkeypatch.setattr(requests, "post", route)

    both_channels_on.notify(message, "Title", "tag")

    assert sorted(deliveries) == ["ntfy", "telegram"]


def test_send_telegram_failure_is_reported_not_swallowed(
    both_channels_on, monkeypatch
):
    """A channel that genuinely refuses must not be mistaken for success."""

    import requests

    def reject(url, **kwargs):
        class Response:
            status_code = 500
            text = "server error"

        return Response()

    monkeypatch.setattr(requests, "post", reject)

    assert both_channels_on.send_telegram("message") is False


def test_send_ntfy_failure_is_reported_not_swallowed(
    both_channels_on, monkeypatch
):
    import requests

    def reject(url, **kwargs):
        class Response:
            status_code = 500
            text = "server error"

        return Response()

    monkeypatch.setattr(requests, "post", reject)

    assert both_channels_on.send_ntfy("Title", "message") is False


def test_md_to_html_is_reused_not_duplicated():
    """There must be a single Markdown-to-HTML implementation."""

    import shared_notify
    import tensorgate

    assert tensorgate.md_to_html is shared_notify.md_to_html


def test_md_to_html_backwards_compatible_alias():
    """The previous private name must keep working."""

    import shared_notify

    assert shared_notify._md_to_html is shared_notify.md_to_html
