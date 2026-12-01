#!/usr/bin/env python3
"""NovaMend - TensorGate data-recovery module launcher.

The recovery engine retains its upstream build layout; this entry point provides
TensorGate-friendly branding and launches the compiled recovery applications.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"


def _pause() -> None:
    """Wait for the operator, tolerating a closed or non-TTY stdin."""

    try:
        input("Press Enter to return...")
    except (EOFError, KeyboardInterrupt):
        print()


def locate(binary: str) -> Path | None:
    candidates = [SRC / binary, ROOT / binary, Path(shutil.which(binary) or "")]
    for candidate in candidates:
        if candidate and candidate.exists() and candidate.is_file():
            return candidate
    return None


def run_binary(binary: str) -> int:
    path = locate(binary)
    if path is None:
        print(f"\n[!] NovaMend component '{binary}' is not built/found.")
        print(f"    Expected: {SRC / binary}")
        print("    Build the NovaMend recovery sources first (for example: ./configure && make).")
        _pause()
        return 1

    print(f"\n[*] Launching NovaMend / {binary}")
    print(f"    {path}\n")
    try:
        return subprocess.call([str(path)] + sys.argv[2:], cwd=str(ROOT))
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"[!] Failed to launch {binary}: {exc}")
        _pause()
        return 1


# ── TensorGate handshake ─────────────────────────────────────────────────────
# This tool is a TensorGate component. It refuses to run on its own so that
# TensorGate remains the single entry point.
TOOL_NAME = "NovaMend"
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


def menu() -> int:
    if not _require_tensorgate():
        return 1
    while True:
        print("\n" + "=" * 72)
        print("                         NOVAMEND - Data Recovery")
        print("                          ◈ PART OF TENSORGATE ◈ ")
        print("=" * 72)
        print("[1] Disk / Partition Recovery")
        print("[2] File Recovery / Carving")
        print("[3] Graphical File Recovery")
        print("[0] Return to TensorGate")
        print("=" * 72)
        try:
            choice = input(">> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice == "1":
            run_binary("testdisk")
        elif choice == "2":
            run_binary("photorec")
        elif choice == "3":
            run_binary("qphotorec")
        elif choice == "0":
            return 0
        else:
            print("[!] Invalid selection.")


if __name__ == "__main__":
    raise SystemExit(menu())
