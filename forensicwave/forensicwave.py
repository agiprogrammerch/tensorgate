#!/usr/bin/env python3
"""
ForensicWave — CLI Audio Forensic Analyzer
Part of TensorGate. Also runs standalone.

Usage:
    python3 forensicwave.py                              # interactive menu
    python3 forensicwave.py -f audio.wav                 # quick single-file run
    python3 forensicwave.py -f audio.wav -l hindi        # force language
    python3 forensicwave.py -f audio.wav --no-ai         # skip NVIDIA
    python3 forensicwave.py --list                       # list past reports
"""

import argparse
import json
import logging
import os
import sys
import textwrap
import time
from pathlib import Path

# ── Path setup ────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from fwcore.utils import G, R, B, Y, M, C, W, DIM, BOLD, END, human_size, human_time, ts_now
from fwcore.audio_engine import AudioEngine
from fwcore.speech_engine import SpeechEngine
from fwcore.keyword_engine import KeywordEngine
from fwcore.context_engine import ContextEngine
from fwcore.ai_engine import AIEngine
from fwcore.report_engine import ReportEngine

# ── Shared notifier (TensorGate bridge) ───────────────────────────────────────
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:
    from shared_notify import notify
except Exception:
    def notify(*a, **kw):
        pass

# ── Logging (quiet by default; CLI has its own output) ────────────────────
logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
log = logging.getLogger("forensicwave")


# ── Banner ────────────────────────────────────────────────────────────────
BANNER = r"""
  ______                                   _       __          __
 |  ____|                                 (_)      \ \        / /
 | |__   ___    _ __   ___   _ __    ___   _    ___ \ \  /\  / / __ _  __   __  ___
 |  __| / _ \  | '__| / _ \ | '_ \  / __| | |  / __| \ \/  \/ / / _` | \ \ / / / _ \ 
 | |   | (_) | | |   |  __/ | | | | \__ \ | | | (__   \  /\  / | (_| |  \ V / |  __/
 |_|    \___/  |_|    \___| |_| |_| |___/ |_|  \___|   \/  \/   \__,_|   \_/   \___|
"""

def print_banner():
    os.system("clear")
    print(f"{M}{BANNER}{END}")
    print(f"{C}      ◈ Audio Forensic Analyzer v3.2 ◈ PART OF TENSORGATE ◈{END}")
    print(f"{DIM}       Google STT · NVIDIA Nemotron AI · PDF/DOCX reports{END}")
    print(f"{C}{'═' * 72}{END}\n")


# ── Config loading ────────────────────────────────────────────────────────
DEFAULT_CONFIG = {
    "nvidia": {
        "enabled": True,
        "api_key": "YOUR_API_KEY",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "model": "nvidia/nemotron-3-super-120b-a12b",
        "timeout": 90,
        "max_tokens": 2000,
        "temperature": 0.3,
    },
    "speech": {
        "primary_engine": "google",
        "fallback_engine": "sphinx",
        "default_language": "auto",
        "supported_languages": ["auto", "english", "hindi", "gujarati"],
    },
    "report": {
        "output_dir": str(Path(__file__).resolve().parent.parent / "reports" / "audio_forensic"),
        "default_format": "pdf",
    },
    "audio": {
        "target_sample_rate": 16000,
        "max_duration_seconds": 3600,
    },
}


def load_config() -> dict:
    """Load ForensicWave settings from TensorGate's shared config.

    ForensicWave no longer keeps its own config file; its settings live
    under the "forensicwave" key in TensorGate's config.json.
    """
    from core.config import load_subproject_config

    return load_subproject_config("forensicwave", DEFAULT_CONFIG)


def save_config(cfg: dict):
    """Persist ForensicWave settings back into the shared config."""
    from core.config import load_config as load_shared, save_config as save_shared

    shared = load_shared()
    shared["forensicwave"] = cfg
    save_shared(shared)


# ═════════════════════════════════════════════════════════════════════════
#  ANALYSIS PIPELINE
# ═════════════════════════════════════════════════════════════════════════
def run_analysis(path: str, language: str, use_ai: bool, cfg: dict,
                 verbose: bool = True) -> dict:
    """Full pipeline: audio → STT → keywords → context → AI. Returns results dict."""
    def step(msg):
        if verbose:
            print(f"{B}[*]{END} {msg}", flush=True)

    t_start = time.time()
    results = {"file": path, "started_at": time.time()}
    notify(f"🎧 *ForensicWave — Started*\n"
           f"File: `{os.path.basename(path)}`\n"
           f"Language: `{language}`\n"
           f"AI: `{'on' if use_ai else 'off'}`",
           "ForensicWave", "headphones")

    # 1. Audio analysis
    step("Running audio DSP analysis...")
    audio = AudioEngine(target_sr=cfg["audio"]["target_sample_rate"])
    audio_results = audio.analyze(path)
    raw_data = audio_results.pop("_raw_data", None)
    sr = audio_results.pop("_sample_rate", 16000)
    results.update(audio_results)

    # 2. Speech-to-text
    step("Transcribing audio via Google Speech API...")
    speech = SpeechEngine(
        default_language=cfg["speech"]["default_language"],
        fallback_engine=cfg["speech"]["fallback_engine"],
    )
    transcript = speech.transcribe(path, language=language)
    results["transcription"] = transcript

    # 3. Keyword detection
    step("Scanning for crime keywords...")
    kw = KeywordEngine()
    lang = transcript.get("language", "english")
    keywords = kw.detect(transcript.get("text", ""), lang)
    results["keywords"] = keywords
    results["keyword_stats"] = kw.statistics(keywords)

    # 4. Context scoring
    step("Scoring planning/temporal/location indicators...")
    ctx = ContextEngine()
    results["context"] = ctx.analyze(transcript.get("text", ""), lang)

    # 5. AI analysis
    if use_ai and cfg["nvidia"]["enabled"]:
        step(f"Querying NVIDIA NIM ({cfg['nvidia']['model']})...")
        ai = AIEngine(cfg)
        results["ai"] = ai.analyze(results)
    else:
        results["ai"] = {
            "available": False,
            "model": None,
            "analysis": "AI analysis skipped (disabled)",
            "reasoning": "",
            "processing_time": 0.0,
        }

    results["elapsed"] = time.time() - t_start
    results["finished_at"] = time.time()
    kw_count = len(results.get("keywords", []))
    kw_sev = results.get("keyword_stats", {}).get("by_severity", {})
    sev_str = ", ".join(f"{v} {k.lower()}" for k, v in kw_sev.items()) or "none"
    ctx_lvl = results.get("context", {}).get("context_level", "LOW")
    ai_ok = results.get("ai", {}).get("available", False)
    notify(f"🎧 *ForensicWave — Complete*\n"
           f"File: `{os.path.basename(path)}`\n"
           f"Duration: `{results.get('metadata',{}).get('duration',0):.1f}s`\n"
           f"Quality: `{results.get('quality','?')}`\n"
           f"Language: `{results.get('transcription',{}).get('language','?')}`\n"
           f"Keywords: `{kw_count}` ({sev_str})\n"
           f"Context: `{ctx_lvl}`\n"
           f"AI: `{'available' if ai_ok else 'unavailable'}`\n"
           f"Elapsed: `{results.get('elapsed',0):.1f}s`",
           "ForensicWave", "white_check_mark")
    return results


# ═════════════════════════════════════════════════════════════════════════
#  RESULTS DISPLAY
# ═════════════════════════════════════════════════════════════════════════
def print_ai_block(text: str, max_lines: int = 60, width: int = 70):
    """
    Pretty-print NVIDIA markdown output with proper alignment.

    Handles:
      - '## HEADER'      → colored section header with underline
      - '- bullet'       → unicode bullet with wrapping
      - blank lines      → preserved
      - long paragraphs  → wrapped at `width` characters
    """
    if not text or not text.strip():
        print(f"    {DIM}(no AI output){END}")
        return

    parsed = []  # list of (kind, content)
    for raw in text.split("\n"):
        line = raw.rstrip()

        # Section header
        if line.startswith("## "):
            title = line[3:].strip().upper()
            parsed.append(("header", title))
            continue

        # Blank line
        if not line.strip():
            parsed.append(("blank", ""))
            continue

        stripped = line.lstrip()

        # Bullet
        if stripped.startswith(("- ", "* ", "• ")):
            body = stripped[2:].strip()
            wrapped = textwrap.wrap(body, width=width - 6) or [""]
            for i, w in enumerate(wrapped):
                parsed.append(("bullet" if i == 0 else "cont", w))
            continue

        # Regular paragraph — wrap
        wrapped = textwrap.wrap(stripped, width=width - 4) or [""]
        for w in wrapped:
            parsed.append(("body", w))

    # Trim trailing blanks
    while parsed and parsed[-1][0] == "blank":
        parsed.pop()

    truncated = False
    if len(parsed) > max_lines:
        parsed = parsed[:max_lines]
        truncated = True

    # Render
    for kind, content in parsed:
        if kind == "header":
            print()
            print(f"    {BOLD}{M}▸ {content}{END}")
            print(f"    {M}{'─' * min(len(content) + 4, width)}{END}")
        elif kind == "blank":
            print()
        elif kind == "bullet":
            print(f"    {C}•{END} {content}")
        elif kind == "cont":
            print(f"      {content}")
        else:  # body
            print(f"    {content}")

    if truncated:
        print(f"\n    {DIM}…(truncated — full analysis in the PDF/DOCX report){END}")

def display_results(r: dict):
    meta = r.get("metadata", {})
    noise = r.get("noise", {})
    tx = r.get("transcription", {})
    kws = r.get("keywords", [])
    kstats = r.get("keyword_stats", {})
    ctx = r.get("context", {})
    ai = r.get("ai", {})

    print()
    print(f"{C}╔══════════════════════════════════════════════════════════════════════════╗{END}")
    print(f"║  {B}FORENSIC ANALYSIS RESULTS{END}                                               ║")
    print(f"{C}╠══════════════════════════════════════════════════════════════════════════╣{END}")
    print(f"  {Y}File        :{END} {meta.get('filename', 'unknown')}")
    print(f"  {Y}Duration    :{END} {meta.get('duration', 0):.2f}s")
    print(f"  {Y}Format      :{END} {meta.get('format', '?')} | "
          f"{meta.get('sample_rate', 0)} Hz | {meta.get('file_size_human', '?')}")
    print(f"  {Y}Quality     :{END} {r.get('quality', 'unknown')} | "
          f"SNR {noise.get('snr_estimate_db', 0):.1f} dB | "
          f"Speech {noise.get('speech_ratio', 0):.0%}")
    print(f"{C}╠══════════════════════════════════════════════════════════════════════════╣{END}")
    print(f"  {Y}Transcription:{END} {tx.get('method', 'none')} "
          f"({tx.get('language', '?').title()}, conf {tx.get('confidence', 0):.2f})")
    text = (tx.get("text") or "").strip()
    if text:
        preview = text[:300] + ("…" if len(text) > 300 else "")
        for line in preview.split("\n"):
            print(f"    {DIM}{line}{END}")
    else:
        print(f"    {DIM}(no speech detected){END}")

    print(f"{C}╠══════════════════════════════════════════════════════════════════════════╣{END}")
    if kws:
        sev = kstats.get("by_severity", {})
        sev_str = ", ".join(f"{v} {k.lower()}" for k, v in sev.items())
        print(f"  {Y}Keywords    :{END} {len(kws)} detected ({sev_str})")
        for k in kws[:8]:
            color = {"CRITICAL": R, "HIGH": Y, "MEDIUM": M, "LOW": C}.get(k["severity"], W)
            print(f"    {color}•{END} {k['severity']:<8} {k['keyword']:<20} {DIM}{k['context'][:60]}{END}")
        if len(kws) > 8:
            print(f"    {DIM}… and {len(kws)-8} more{END}")
    else:
        print(f"  {Y}Keywords    :{END} {G}none detected{END}")

    print(f"{C}╠══════════════════════════════════════════════════════════════════════════╣{END}")
    print(f"  {Y}Context     :{END} {ctx.get('context_level', 'LOW')} "
          f"(score {ctx.get('context_score', 0):.2f})")
    if ctx.get("planning_indicators"):
        print(f"    Planning : {', '.join(ctx['planning_indicators'][:5])}")
    if ctx.get("temporal_indicators"):
        print(f"    Temporal : {', '.join(ctx['temporal_indicators'][:5])}")
    if ctx.get("threat_indicators"):
        print(f"    Threat   : {', '.join(ctx['threat_indicators'][:5])}")

    print(f"{C}╠══════════════════════════════════════════════════════════════════════════╣{END}")
    if ai.get("available"):
        print(f"  {Y}AI          :{END} {G}available{END} ({ai.get('model')}, {ai.get('processing_time', 0):.1f}s)")
        print_ai_block(ai.get("analysis", ""))
    else:
        print(f"  {Y}AI          :{END} {R}unavailable{END} — {ai.get('analysis', 'unknown')}")

    print(f"{C}╚══════════════════════════════════════════════════════════════════════════╝{END}")
    print(f"  {DIM}Analysis completed in {human_time(r.get('elapsed', 0))}{END}")
    print()


# ═════════════════════════════════════════════════════════════════════════
#  INTERACTIVE MENU
# ═════════════════════════════════════════════════════════════════════════
def interactive_menu(cfg: dict):
    while True:
        print_banner()
        print(f"{B}MAIN MENU{END}")
        print(f"  {Y}[1]{END}  Analyze audio file")
        print(f"  {Y}[2]{END}  View past reports")
        print(f"  {Y}[3]{END}  Test NVIDIA NIM connectivity")
        print(f"  {Y}[4]{END}  Settings")
        print(f"  {R}[0]{END}  Exit\n")

        choice = _prompt(f"{B}>> {END}").strip()

        if _STDIN_EXHAUSTED:
            return

        if choice == "0":
            return
        elif choice == "1":
            menu_analyze(cfg)
        elif choice == "2":
            menu_reports(cfg)
        elif choice == "3":
            menu_test_ai(cfg)
        elif choice == "4":
            menu_settings(cfg)
        else:
            print(f"{R}[!] Invalid choice.{END}")
            time.sleep(1)


def menu_analyze(cfg: dict):
    print()
    path = _prompt(f"{B}[?] Audio file path: {END}").strip().strip("'\"")
    if not path:
        return
    path = os.path.expanduser(path)
    if not os.path.isfile(path):
        print(f"{R}[!] File not found: {path}{END}")
        _prompt("Press Enter...")
        return

    print(f"\n{B}[?] Language:{END}")
    print(f"  {Y}[1]{END} auto   {Y}[2]{END} english   {Y}[3]{END} hindi   {Y}[4]{END} gujarati")
    lc = _prompt(f"{B}>> {END}").strip()
    language = {"1": "auto", "2": "english", "3": "hindi", "4": "gujarati"}.get(lc, "auto")

    use_ai = cfg["nvidia"]["enabled"]
    if use_ai:
        ans = _prompt(f"{B}[?] Use NVIDIA AI analysis? (Y/n): {END}").strip().lower()
        if ans == "n":
            use_ai = False

    print()
    try:
        results = run_analysis(path, language, use_ai, cfg)
    except Exception as e:
        print(f"{R}[!] Analysis failed: {e}{END}")
        _prompt("Press Enter...")
        return

    display_results(results)

    ans = _prompt(f"{B}[?] Generate report? (Y/n): {END}").strip().lower()
    if ans != "n":
        gen = ReportEngine(cfg["report"]["output_dir"])
        try:
            pdf = gen.generate_pdf(results)
            print(f"{G}[+] PDF :  {pdf}{END}")
            docx = gen.generate_docx(results)
            print(f"{G}[+] DOCX:  {docx}{END}")
        except Exception as e:
            print(f"{R}[!] Report generation failed: {e}{END}")

    _prompt(f"\n{DIM}Press Enter to return...{END}")


def menu_reports(cfg: dict):
    out = Path(cfg["report"]["output_dir"])
    print()
    if not out.exists():
        print(f"{Y}[!] No reports directory yet: {out}{END}")
        _prompt("Press Enter...")
        return
    files = sorted(out.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not files:
        print(f"{Y}[!] No reports yet.{END}")
        _prompt("Press Enter...")
        return
    print(f"{B}Recent reports:{END}\n")
    for i, f in enumerate(files[:20], 1):
        ts = time.strftime("%Y-%m-%d %H:%M", time.localtime(f.stat().st_mtime))
        print(f"  {Y}[{i:>2}]{END}  {f.name:<55} {DIM}{ts} · {human_size(f.stat().st_size)}{END}")
    print()
    _prompt(f"{DIM}Press Enter...{END}")


def menu_test_ai(cfg: dict):
    print()
    print(f"{B}[*] Testing NVIDIA NIM...{END}")
    ai = AIEngine(cfg)
    if not ai.client:
        print(f"{R}[!] NVIDIA client not initialized. Check api_key in config.json.{END}")
        _prompt("Press Enter...")
        return
    result = ai.test()
    if result["ok"]:
        print(f"{G}[+] OK — model={result['model']} latency={result['latency']}s reply={result['reply']!r}{END}")
    else:
        print(f"{R}[!] Failed: {result['reason']}{END}")
    notify(f"🧪 *ForensicWave — AI test*\n"
           f"Model: `{result.get('model','?')}`\n"
           f"Result: `{'OK' if result['ok'] else 'FAIL'}`\n"
           f"Latency: `{result.get('latency','?')}s`",
           "ForensicWave — AI Test", "test_tube")
    _prompt("\nPress Enter...")


def menu_settings(cfg: dict):
    while True:
        print()
        print(f"{B}SETTINGS{END}")
        print(f"  {Y}[1]{END}  Toggle NVIDIA AI  ({G if cfg['nvidia']['enabled'] else R}{cfg['nvidia']['enabled']}{END})")
        print(f"  {Y}[2]{END}  Change model     ({cfg['nvidia']['model']})")
        print(f"  {Y}[3]{END}  Change API key   ({cfg['nvidia']['api_key'][:12]}…)" if cfg["nvidia"]["api_key"] else f"  {Y}[3]{END}  Set API key     (not set)")
        print(f"  {Y}[4]{END}  Output directory ({cfg['report']['output_dir']})")
        print(f"  {R}[0]{END}  Back\n")

        c = _prompt(f"{B}>> {END}").strip()

        if _STDIN_EXHAUSTED:
            return

        if c == "0":
            return
        elif c == "1":
            cfg["nvidia"]["enabled"] = not cfg["nvidia"]["enabled"]
            save_config(cfg)
            print(f"{G}[+] NVIDIA AI now {'enabled' if cfg['nvidia']['enabled'] else 'disabled'}{END}")
        elif c == "2":
            v = _prompt("New model ID: ").strip()
            if v:
                cfg["nvidia"]["model"] = v
                save_config(cfg)
                print(f"{G}[+] Model set to {v}{END}")
        elif c == "3":
            v = _prompt("New API key: ").strip()
            if v:
                cfg["nvidia"]["api_key"] = v
                save_config(cfg)
                print(f"{G}[+] API key saved{END}")
        elif c == "4":
            v = _prompt("New output dir: ").strip()
            if v:
                cfg["report"]["output_dir"] = os.path.expanduser(v)
                save_config(cfg)
                print(f"{G}[+] Output dir set to {cfg['report']['output_dir']}{END}")
        time.sleep(0.6)


# ═════════════════════════════════════════════════════════════════════════
#  CLI (argparse) MODE
# ═════════════════════════════════════════════════════════════════════════
def build_parser():
    p = argparse.ArgumentParser(
        prog="forensicwave",
        description="ForensicWave — Audio Forensic Analyzer (Google STT + NVIDIA NIM)",
    )
    p.add_argument("-f", "--file", help="Audio file to analyze")
    p.add_argument("-l", "--language", default="auto",
                   choices=["auto", "english", "hindi", "gujarati"],
                   help="Language of the audio (default: auto)")
    p.add_argument("--no-ai", action="store_true", help="Skip NVIDIA AI analysis")
    p.add_argument("--no-report", action="store_true", help="Skip report generation")
    p.add_argument("-o", "--output", help="Override report output directory")
    p.add_argument("--pdf-only", action="store_true", help="Generate PDF only")
    p.add_argument("--docx-only", action="store_true", help="Generate DOCX only")
    p.add_argument("-i", "--interactive", action="store_true", help="Launch interactive menu")
    p.add_argument("--list", action="store_true", help="List past reports")
    p.add_argument("--test-ai", action="store_true", help="Test NVIDIA NIM connectivity")
    return p


# ── TensorGate handshake ─────────────────────────────────────────────────────
# This tool is a TensorGate component. It refuses to run on its own so that
# TensorGate remains the single entry point.
TOOL_NAME = "ForensicWave"


# Set when stdin reaches end-of-input. Menu loops check it so they exit
# instead of spinning forever on an empty answer.
_STDIN_EXHAUSTED = False


def _prompt(message: str, default: str = "") -> str:
    """Read from the operator, tolerating a closed or non-TTY stdin.

    ``--list`` and the other non-interactive flags must work when stdin
    is a pipe, so an end-of-input is reported as the default rather than
    raising EOFError out of the call. Callers that loop on input check
    ``_STDIN_EXHAUSTED`` so an exhausted stream ends the loop.
    """

    global _STDIN_EXHAUSTED

    try:
        value = input(message)
    except (EOFError, KeyboardInterrupt):
        _STDIN_EXHAUSTED = True
        print()
        return default

    _STDIN_EXHAUSTED = False
    return value

TENSORGATE_LAUNCH_ENV = "TENSORGATE_LAUNCHED"


def _require_tensorgate() -> bool:
    """Return True only when launched by TensorGate."""

    if os.environ.get(TENSORGATE_LAUNCH_ENV) != "1":
        print(
            f"[!] {TOOL_NAME} only runs under TensorGate. "
            f"Launch it from the TensorGate menu."
        )
        return False
    return True


def main():
    if not _require_tensorgate():
        return 1
    cfg = load_config()
    parser = build_parser()
    args = parser.parse_args()

    if args.interactive or (not args.file and not args.list and not args.test_ai):
        try:
            interactive_menu(cfg)
        except KeyboardInterrupt:
            print(f"\n{Y}[*] Bye.{END}")
        return

    if args.list:
        menu_reports(cfg)
        return

    if args.test_ai:
        menu_test_ai(cfg)
        return

    # Non-interactive: analyze file
    if not os.path.isfile(args.file):
        print(f"{R}[!] File not found: {args.file}{END}")
        sys.exit(1)

    use_ai = not args.no_ai and cfg["nvidia"]["enabled"]

    print_banner()
    try:
        results = run_analysis(args.file, args.language, use_ai, cfg)
    except Exception as e:
        print(f"{R}[!] Analysis failed: {e}{END}")
        sys.exit(2)

    display_results(results)

    if not args.no_report:
        out_dir = args.output or cfg["report"]["output_dir"]
        gen = ReportEngine(out_dir)
        generated = []
        try:
            if not args.docx_only:
                pdf = gen.generate_pdf(results)
                print(f"{G}[+] PDF :  {pdf}{END}")
                generated.append(("PDF", pdf))
            if not args.pdf_only:
                docx = gen.generate_docx(results)
                print(f"{G}[+] DOCX:  {docx}{END}")
                generated.append(("DOCX", docx))
        except Exception as e:
            print(f"{R}[!] Report generation failed: {e}{END}")
            sys.exit(3)

        if generated:
            body = "\n".join(
                f"{label}: `{os.path.basename(path)}`"
                for label, path in generated
            )
            notify(
                f"📄 *ForensicWave — Report saved*\n{body}",
                "ForensicWave — Report",
                "page_facing_up",
            )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print(f"\n{Y}[*] Interrupted.{END}")
        sys.exit(0)
