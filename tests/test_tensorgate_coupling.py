"""TensorGate coupling tests — sub-projects only run under TensorGate.

Covers the two guarantees:
  1. A sub-project refuses to run unless TensorGate launched it.
  2. Sub-project configuration lives in TensorGate's shared config.json.
"""

import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent

MARKER = "TENSORGATE_LAUNCHED"

# (script path, module import name)
SUBPROJECTS = [
    ("darkvector/darkvector.py", "darkvector"),
    ("QuishStrike/quishstrike.py", "quishstrike"),
    ("EntitySieve/entitysieve.py", "entitysieve"),
    ("MYTH/myth.py", "myth"),
    ("MemQuarry/memquarry.py", "memquarry"),
    ("NovaMend/novamend.py", "novamend"),
]


def _clean_env():
    """Environment with the TensorGate marker removed."""
    return {k: v for k, v in os.environ.items() if k != MARKER}


def _marked_env():
    env = dict(os.environ)
    env[MARKER] = "1"
    return env


# ==============================================================
# Part A — the TensorGate handshake
# ==============================================================


@pytest.mark.parametrize("script,_name", SUBPROJECTS)
def test_subproject_refuses_to_run_without_the_marker(script, _name):
    """A sub-project must not run on its own."""

    result = subprocess.run(
        [sys.executable, script],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
        env=_clean_env(),
    )

    assert result.returncode != 0, "sub-project ran without TensorGate"
    assert "only runs under TensorGate" in (result.stdout + result.stderr)


@pytest.mark.parametrize("script,_name", SUBPROJECTS)
def test_subproject_accepts_the_marker(script, _name):
    """With the marker, the refusal must not be printed."""

    result = subprocess.run(
        [sys.executable, script, "--help"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
        env=_marked_env(),
    )

    assert "only runs under TensorGate" not in (result.stdout + result.stderr)


@pytest.mark.parametrize("script,_name", SUBPROJECTS)
def test_refusal_uses_a_non_zero_exit_code(script, _name):
    """Exit status must be non-zero so callers can detect the refusal."""

    result = subprocess.run(
        [sys.executable, script],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
        env=_clean_env(),
    )

    assert result.returncode == 1


@pytest.mark.parametrize("script,_name", SUBPROJECTS)
def test_guard_does_not_block_import(script, _name):
    """Importing a module must never be blocked by the handshake."""

    directory = str(PROJECT_ROOT / Path(script).parent)
    sys.path.insert(0, directory)

    try:
        module = importlib.import_module(_name)
    finally:
        sys.path.pop(0)

    assert hasattr(module, "_require_tensorgate")
    assert module._require_tensorgate() is False
    assert module.TOOL_NAME


def test_every_subproject_is_gated():
    """No sub-project may ship an ungated entry point."""

    ungated = []

    for script, _name in SUBPROJECTS:
        text = (PROJECT_ROOT / script).read_text(encoding="utf-8")

        if "_require_tensorgate" not in text:
            ungated.append(script)

    assert ungated == [], "ungated sub-projects: " + ", ".join(ungated)


def test_tensorgate_passes_the_marker_in_every_launcher():
    """Each launcher must hand the marker to its sub-project."""

    source = (PROJECT_ROOT / "tensorgate.py").read_text(encoding="utf-8")

    assert 'TENSORGATE_LAUNCH_MARKER = {"TENSORGATE_LAUNCHED": "1"}' in source
    assert "_subproject_env()" in source

    for launcher in (
        "launch_darkvector",
        "launch_droidoverwatch",
        "launch_quishstrike",
        "launch_novamend",
        "launch_myth",
        "launch_entitysieve",
        "launch_memquarry",
        "launch_forensicwave",
    ):
        assert launcher in source, f"{launcher} is missing"

    # The sudo path resets the environment, so it exports instead.
    assert "export TENSORGATE_LAUNCHED=1" in source


def test_subproject_env_carries_the_active_case(monkeypatch):
    """Evidence registration must keep working when a case is selected."""

    import tensorgate

    monkeypatch.setattr(tensorgate, "current_case_id", "CASE-13-EXAMPLE")

    env = tensorgate._subproject_env()

    assert env["TENSORGATE_LAUNCHED"] == "1"
    assert env["TENSORGATE_CASE_ID"] == "CASE-13-EXAMPLE"


def test_subproject_env_omits_case_when_none_selected(monkeypatch):
    import tensorgate

    monkeypatch.setattr(tensorgate, "current_case_id", None)

    env = tensorgate._subproject_env()

    assert env == {"TENSORGATE_LAUNCHED": "1"}


# ==============================================================
# Part C — unified configuration
# ==============================================================


def test_no_subproject_keeps_its_own_config_file():
    """Configuration must live only in TensorGate's config.json."""

    leftovers = [
        name
        for name in ("QuishStrike/config.json", "forensicwave/config.json")
        if (PROJECT_ROOT / name).exists()
    ]

    assert leftovers == [], "duplicate config files: " + ", ".join(leftovers)


@pytest.mark.parametrize("section", ["quishstrike", "forensicwave"])
def test_shared_config_carries_each_subproject_section(section):
    from core.config import load_config

    config = load_config()

    assert section in config, f"config.json has no {section!r} section"
    assert isinstance(config[section], dict)


def test_load_subproject_config_backfills_defaults(tmp_path, monkeypatch):
    from core import config as core_config

    shared = tmp_path / "config.json"
    shared.write_text(json.dumps({"tengate": {}}), encoding="utf-8")
    monkeypatch.setattr(core_config, "CONFIG_PATH", shared)

    result = core_config.load_subproject_config(
        "demo", {"a": 1, "nested": {"b": 2}}
    )

    assert result == {"a": 1, "nested": {"b": 2}}


def test_load_subproject_config_preserves_operator_values(tmp_path, monkeypatch):
    from core import config as core_config

    shared = tmp_path / "config.json"
    shared.write_text(
        json.dumps({"demo": {"a": 99, "nested": {"b": 77}, "extra": "kept"}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(core_config, "CONFIG_PATH", shared)

    result = core_config.load_subproject_config(
        "demo", {"a": 1, "nested": {"b": 2}, "new": "added"}
    )

    # Operator values win; missing defaults are added; unknown keys survive.
    assert result["a"] == 99
    assert result["nested"]["b"] == 77
    assert result["extra"] == "kept"
    assert result["new"] == "added"


def test_load_subproject_config_persists_the_merge(tmp_path, monkeypatch):
    from core import config as core_config

    shared = tmp_path / "config.json"
    shared.write_text(json.dumps({"demo": {"a": 1}}), encoding="utf-8")
    monkeypatch.setattr(core_config, "CONFIG_PATH", shared)

    core_config.load_subproject_config("demo", {"a": 1, "b": 2})

    written = json.loads(shared.read_text(encoding="utf-8"))

    assert written["demo"] == {"a": 1, "b": 2}


def test_load_subproject_config_rejects_a_non_object_section(tmp_path, monkeypatch):
    from core import config as core_config

    shared = tmp_path / "config.json"
    shared.write_text(
        json.dumps({"demo": ["not", "an", "object"]}), encoding="utf-8"
    )
    monkeypatch.setattr(core_config, "CONFIG_PATH", shared)

    with pytest.raises(ValueError):
        core_config.load_subproject_config("demo", {})


def test_quishstrike_config_is_structurally_unchanged():
    """The web UI must see exactly the structure it saw before."""

    sys.path.insert(0, str(PROJECT_ROOT / "QuishStrike"))

    try:
        quishstrike = importlib.import_module("quishstrike")
    finally:
        sys.path.pop(0)

    config = quishstrike.CONFIG

    for section in ("exfil", "server", "tunnel", "qr"):
        assert section in config, f"QuishStrike config lost {section!r}"

    assert set(config["exfil"]) >= {"email", "telegram"}
    assert config["exfil"]["email"]["smtp_port"] == 587
    assert config["server"]["port"] == 8080
    assert config["server"]["redirect_delay"] == 0.8
    assert config["qr"]["dark_char"] == "\u2588"


def test_quishstrike_telegram_credentials_come_from_the_shared_section():
    """The duplicated Telegram credentials must not be stored twice."""

    from core.config import load_config

    shared = load_config()
    quishstrike = shared["quishstrike"]["exfil"]["telegram"]
    project = shared["telegram"]

    assert quishstrike["bot_token"] == project["bot_token"]
    assert quishstrike["chat_id"] == project["chat_id"]


def test_quishstrike_web_ui_still_serves():
    """Re-wiring config must not change the web interface."""

    sys.path.insert(0, str(PROJECT_ROOT / "QuishStrike"))

    try:
        quishstrike = importlib.import_module("quishstrike")
    finally:
        sys.path.pop(0)

    app = quishstrike.build_app("generic", "TESTCAMPAIGN")
    client = app.test_client()

    assert client.get("/").status_code == 200
    assert (
        client.post(
            "/login", data={"email": "a@b.c", "password": "x"}
        ).status_code
        == 302
    )

    rules = {
        rule.rule
        for rule in app.url_map.iter_rules()
        if rule.rule != "/static/<path:filename>"
    }

    assert rules == {"/", "/login", "/collect", "/fingerprint"}


def test_forensicwave_section_matches_the_former_file():
    """ForensicWave's settings must survive the migration unchanged."""

    from core.config import load_config

    config = load_config()["forensicwave"]

    for section in ("nvidia", "speech", "report", "audio"):
        assert section in config, f"forensicwave lost {section!r}"

    assert config["audio"]["target_sample_rate"] == 16000
    assert config["audio"]["max_duration_seconds"] == 3600
    assert config["report"]["default_format"] == "pdf"
    assert config["speech"]["default_language"] == "auto"


def test_saving_forensicwave_settings_stays_in_the_shared_config(
    tmp_path, monkeypatch
):
    """A settings toggle must not recreate a local config file."""

    from core import config as core_config

    shared = tmp_path / "config.json"
    shared.write_text(
        json.dumps({"forensicwave": {"nvidia": {"enabled": True}}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(core_config, "CONFIG_PATH", shared)

    # This is what forensicwave.save_config() now does.
    loaded = core_config.load_config()
    loaded["forensicwave"]["nvidia"]["enabled"] = False
    core_config.save_config(loaded)

    written = json.loads(shared.read_text(encoding="utf-8"))

    assert written["forensicwave"]["nvidia"]["enabled"] is False

    # Writing must not have spawned a per-sub-project config anywhere.
    assert [item.name for item in tmp_path.iterdir()] == ["config.json"]
    assert not any(item.is_dir() for item in tmp_path.iterdir())
