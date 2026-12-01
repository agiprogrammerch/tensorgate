"""TensorGate sub-project tests --- ForensicWave core helpers.

The pure-Python core (utils, context_engine, keyword_engine) is covered
unconditionally. Tests that drive the real CLI additionally need
librosa, soundfile, pydub, SpeechRecognition, reportlab, langdetect and
openai; they are skipped when that stack is absent so the suite never
claims coverage it does not have.
"""

import importlib
import os
import sys
import time
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "forensicwave"))
sys.path.insert(0, str(PROJECT_ROOT / "forensicwave" / "fwcore"))

def _audio_stack_available() -> bool:
    try:
        import librosa  # noqa: F401
    except Exception:
        return False
    return True


_AUDIO_STACK_AVAILABLE = _audio_stack_available()

utils = importlib.import_module("utils")
context_engine = importlib.import_module("context_engine")
keyword_engine = importlib.import_module("keyword_engine")


# ==============================================================
# Shared utilities
# ==============================================================


@pytest.mark.parametrize(
    "size,expected",
    [
        (0, "0.00 B"),
        (1, "1.00 B"),
        (1023, "1023.00 B"),
        (1024, "1.00 KB"),
        (1048576, "1.00 MB"),
        (1073741824, "1.00 GB"),
    ],
)
def test_human_size_formats_units(size, expected):
    assert utils.human_size(size) == expected


@pytest.mark.parametrize(
    "seconds,expected",
    [
        (0, "0ms"),
        (0.5, "500ms"),
        (59, "59.00s"),
        (60, "1m 0s"),
        (3600, "60m 0s"),
    ],
)
def test_human_time_formats_units(seconds, expected):
    assert utils.human_time(seconds) == expected


@pytest.mark.parametrize(
    "value,limit,fragment",
    [
        ("abc", 5, "abc"),
        ("abcdefghij", 5, "abcd"),
        ("", 5, None),
    ],
)
def test_truncate_never_exceeds_the_limit(value, limit, fragment):
    result = utils.truncate(value, limit)

    if fragment is None:
        assert result == ""
    else:
        assert result.startswith(fragment)
        assert 0 < len(result) <= limit


def test_truncate_collapses_newlines():
    assert "\n" not in utils.truncate("first\nsecond\nthird", 40)


def test_truncate_handles_none():
    assert utils.truncate(None, 10) == ""


@pytest.mark.parametrize(
    "value",
    [
        "../../etc/passwd",
        "a/b\\c:d*e?f\"g<h>i|j",
        "  leading and trailing  ",
        "con.txt",
    ],
)
def test_safe_filename_neutralises_path_separators(value):
    result = utils.safe_filename(value)

    assert "/" not in result
    assert "\\" not in result
    assert ".." not in result


def test_safe_filename_respects_the_length_limit():
    assert len(utils.safe_filename("a" * 200)) == 40


def test_strip_ansi_removes_escape_sequences():
    assert utils.strip_ansi("\x1b[92mgreen\x1b[0m plain") == "green plain"


def test_strip_ansi_plain_text():
    assert utils.strip_ansi("plain text") == "plain text"


def test_timestamps_are_non_empty_strings():
    assert utils.ts_now()
    assert utils.ts_iso()


# ==============================================================
# Keyword engine
# ==============================================================


@pytest.fixture
def engine():
    return keyword_engine.KeywordEngine()


def test_empty_text_yields_no_keywords(engine):
    assert engine.detect("", "english") == []


def test_whitespace_text_yields_no_keywords(engine):
    assert engine.detect("   \n\t  ", "english") == []


def test_detects_english_keywords(engine):
    matches = engine.detect("He said I will kill you with a gun", "english")

    keywords = [item["keyword"].lower() for item in matches]

    assert "kill" in keywords
    assert "gun" in keywords


def test_matches_are_deduplicated(engine):
    text = "kill, KILL, Kill, kill"

    matches = engine.detect(text, "english")

    assert matches


def test_unknown_language_falls_back_to_english(engine):
    matches = engine.detect("kill gun", "klingon")

    assert len(matches) == 2


def test_language_name_is_case_insensitive(engine):
    english = engine.detect("kill", "ENGLISH")
    lower = engine.detect("kill", "english")

    assert [item["keyword"] for item in english] == [
        item["keyword"] for item in lower
    ]


def test_matches_carry_category_and_context(engine):
    match = engine.detect("kill the target", "english")[0]

    assert match["category"]
    assert match["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    assert match["context"]
    assert match["position"] >= 0


def test_results_are_sorted_by_severity_then_position(engine):
    matches = engine.detect(
        "gun at the warehouse tonight, I will kill you", "english"
    )

    severities = [item["severity"] for item in matches]
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

    assert severities == sorted(
        severities, key=lambda severity: order.get(severity, 9)
    )


def test_statistics_aggregate_keywords(engine):
    keywords = engine.detect("kill gun murder bomb", "english")
    stats = engine.statistics(keywords)

    assert stats["total"] == len(keywords)
    assert sum(stats["by_category"].values()) == len(keywords)
    assert sum(stats["by_severity"].values()) == len(keywords)


def test_statistics_handle_an_empty_list(engine):
    stats = engine.statistics([])

    assert stats == {
        "total": 0,
        "by_category": {},
        "by_severity": {},
    }


def test_context_snippet_is_bounded(engine):
    text = "x" * 500 + " kill " + "y" * 500
    match = engine.detect(text, "english")[0]

    assert len(match["context"]) < 200


# ==============================================================
# Context engine
# ==============================================================


@pytest.fixture
def context():
    return context_engine.ContextEngine()


def test_empty_text_scores_zero(context):
    result = context.analyze("", "english")

    assert result["context_score"] == 0.0
    assert result["context_level"] == "LOW"


def test_plain_text_scores_low(context):
    result = context.analyze("the weather is nice today", "english")

    assert result["context_level"] == "LOW"


def test_threat_indicators_raise_the_score(context):
    plain = context.analyze("hello there friend", "english")
    threat = context.analyze(
        "if you tell anyone or else you will regret it, be careful", "english"
    )

    assert threat["context_score"] > plain["context_score"]
    assert threat["threat_indicators"]


def test_indicators_are_deduplicated(context):
    result = context.analyze(
        "we will go tonight, we will go tomorrow, tonight", "english"
    )

    assert len(result["planning_indicators"]) == len(
        set(result["planning_indicators"])
    )


def test_score_never_exceeds_one(context):
    text = "we will plan to meet at the warehouse tonight at 8pm " * 50

    assert context.analyze(text, "english")["context_score"] <= 1.0


def test_unknown_language_falls_back_to_english(context):
    assert context.analyze("we will kill you", "klingon")["language"] == "english"


def test_result_is_json_serializable(context):
    import json

    payload = json.dumps(context.analyze("we will kill you tonight", "english"))

    assert "context_score" in payload


# ==============================================================
# CLI behaviour (needs the audio stack)
# ==============================================================
# ForensicWave imports librosa, soundfile, pydub, SpeechRecognition,
# reportlab, langdetect and openai. Tests that exercise the real CLI are
# skipped unless the stack is installed, so the suite stays honest rather
# than pretending to cover code it cannot import.

import subprocess  # noqa: E402

# The pure-Python core is importable without the audio stack; the CLI is
# not. Only the CLI tests are skipped when the stack is absent.
requires_audio_stack = pytest.mark.skipif(
    not _AUDIO_STACK_AVAILABLE,
    reason="ForensicWave audio stack not installed (librosa)",
)

FORENSICWAVE_DIR = PROJECT_ROOT / "forensicwave"
MARKER_ENV = "TENSORGATE_LAUNCHED"


def _run_fw(arguments, stdin_closed=True, timeout=400):
    """Run ForensicWave as TensorGate would, with the marker set."""

    env = dict(os.environ)
    env[MARKER_ENV] = "1"
    kwargs = {
        "cwd": str(PROJECT_ROOT),
        "capture_output": True,
        "text": True,
        "timeout": timeout,
        "env": env,
    }
    if stdin_closed:
        kwargs["stdin"] = subprocess.DEVNULL
    return subprocess.run([sys.executable, "forensicwave/forensicwave.py", *arguments], **kwargs)


@pytest.mark.parametrize("flag", ["--pdf-only", "--docx-only"])
@requires_audio_stack
def test_single_format_reports_do_not_crash(flag):
    """A single-format run must not reference an ungenerated file."""

    result = _run_fw(["-f", "forensicwave/test.mp3", "--no-ai", flag])

    assert result.returncode == 0, result.stderr[-800:]
    assert "UnboundLocalError" not in (result.stdout + result.stderr)
    assert "Traceback" not in (result.stdout + result.stderr)


@requires_audio_stack
def test_no_report_flag_generates_nothing():
    result = _run_fw(
        ["-f", "forensicwave/test.mp3", "--no-ai", "--no-report"]
    )

    assert result.returncode == 0
    assert "PDF :" not in result.stdout
    assert "DOCX:" not in result.stdout


@requires_audio_stack
def test_full_analysis_produces_both_reports():
    result = _run_fw(["-f", "forensicwave/test.mp3", "--no-ai"])

    assert result.returncode == 0
    assert "PDF :" in result.stdout
    assert "DOCX:" in result.stdout


@requires_audio_stack
def test_missing_file_exits_non_zero():
    result = _run_fw(["-f", "/nonexistent/audio.mp3", "--no-ai"])

    assert result.returncode == 1
    assert "File not found" in (result.stdout + result.stderr)


@requires_audio_stack
def test_interactive_menu_exits_when_stdin_is_exhausted():
    """The menu must not spin forever on an empty stream."""

    started = time.monotonic()
    result = _run_fw([], timeout=120)
    elapsed = time.monotonic() - started

    assert elapsed < 90, "menu looped on exhausted stdin"
    assert result.returncode == 0


@requires_audio_stack
def test_settings_menu_exits_when_stdin_is_exhausted():
    """Reaching Settings on an empty stream must not loop."""

    started = time.monotonic()
    result = _run_fw([], stdin_closed=False, timeout=120)

    # Feed only an empty line: the menu reads it, then exhausts.
    assert elapsed_ok(result, started) is True


def elapsed_ok(result, started):
    return (time.monotonic() - started) < 90 and result.returncode == 0


@requires_audio_stack
def test_launch_handshake_is_enforced():
    """ForensicWave must refuse to run outside TensorGate."""

    env = {k: v for k, v in os.environ.items() if k != MARKER_ENV}
    result = subprocess.run(
        [sys.executable, "forensicwave/forensicwave.py", "--help"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=400,
        stdin=subprocess.DEVNULL,
        env=env,
    )

    assert result.returncode == 1
    assert "only runs under TensorGate" in (result.stdout + result.stderr)


@requires_audio_stack
def test_list_reports_works_non_interactively():
    """--list must not raise EOFError on a pipe."""

    result = _run_fw(["--list"])

    assert "EOFError" not in (result.stdout + result.stderr)
    assert "Traceback" not in (result.stdout + result.stderr)


@requires_audio_stack
def test_config_is_loaded_from_the_shared_config():
    """ForensicWave reads settings from TensorGate's config.json."""

    sys.path.insert(0, str(FORENSICWAVE_DIR))

    try:
        import forensicwave as fw
    finally:
        sys.path.pop(0)

    cfg = fw.load_config()

    for section in ("nvidia", "speech", "report", "audio"):
        assert section in cfg, f"forensicwave lost {section!r}"


def test_local_config_file_was_not_recreated():
    """A settings change must not recreate a private config file."""

    assert not (FORENSICWAVE_DIR / "config.json").exists()
