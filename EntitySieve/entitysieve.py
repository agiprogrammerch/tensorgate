#!/usr/bin/env python3
"""
EntitySieve - Bulk Entity Extraction
TensorGate forensic entity-extraction module.

Project-facing name: EntitySieve
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable, Optional

ENTITY_DIR = Path(__file__).resolve().parent
BIN_DIR = ENTITY_DIR / "bin"
RUNTIME_DIR = ENTITY_DIR / "runtime"
RUNTIME_BIN = RUNTIME_DIR / "bin" / "bulk_extractor"
RUNTIME_SCANNERS = RUNTIME_DIR / "lib" / "bulk_extractor"
REPORTS_DIR = ENTITY_DIR.parent / "reports" / "entitysieve"
BUILD_SCRIPT = ENTITY_DIR / "build_entitysieve.sh"

B = "\033[94m"
C = "\033[96m"
G = "\033[92m"
R = "\033[91m"
W = "\033[97m"
Y = "\033[93m"
DIM = "\033[2m"
END = "\033[0m"

# TensorGate evidence integration. EntitySieve can be launched as a standalone script,
# so explicitly add the project root before importing the shared core package.
PROJECT_ROOT = ENTITY_DIR.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.evidence import EvidenceError, EvidenceManager

def run(argv: list[str], *, cwd: Optional[Path] = None, timeout: Optional[int] = None,
        capture: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        timeout=timeout,
        check=False,
    )


def bundled_binary() -> Optional[Path]:
    candidates = [
        RUNTIME_BIN,
        BIN_DIR / "bulk_extractor",
        Path("/usr/local/bin/bulk_extractor"),
        Path("/usr/bin/bulk_extractor"),
    ]
    for p in candidates:
        if p.is_file() and os.access(p, os.X_OK):
            return p
    which = shutil.which("bulk_extractor")
    return Path(which) if which else None


def scanner_env() -> dict[str, str]:
    env = os.environ.copy()
    if RUNTIME_SCANNERS.is_dir():
        env["BE_PATH"] = str(RUNTIME_SCANNERS)
    return env


def engine_version(binary: Path) -> str:
    for args in (["-V"], ["--version"]):
        try:
            p = run([str(binary), *args], capture=True, timeout=15)
            out = (p.stdout or p.stderr).strip()
            if out:
                return out.splitlines()[0]
        except Exception:
            pass
    return "available"


def ensure_report_root() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def new_report_dir(prefix: str = "scan") -> Path:
    ensure_report_root()
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = REPORTS_DIR / f"{stamp}_{prefix}"
    i = 1
    while out.exists():
        out = REPORTS_DIR / f"{stamp}_{prefix}_{i}"
        i += 1
    out.mkdir(parents=True)
    return out


def summarize_report(report_dir: Path) -> list[tuple[str, int]]:
    results: list[tuple[str, int]] = []
    for f in sorted(report_dir.glob("*")):
        if not f.is_file():
            continue
        try:
            with f.open("rb") as fh:
                count = sum(1 for line in fh if line.strip())
            results.append((f.name, count))
        except OSError:
            continue
    return results


def write_run_metadata(report_dir: Path, target: str, mode: str, threads: int,
                      command: list[str], returncode: int) -> None:
    meta = report_dir / "entitysieve_run.txt"
    meta.write_text(
        "\n".join([
            "EntitySieve forensic extraction run",
            f"Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S %z')}",
            f"Mode: {mode}",
            f"Target: {target}",
            f"Threads: {threads}",
            f"Return code: {returncode}",
            "Command: " + " ".join(subprocess.list2cmdline([x]) for x in command),
            "",
        ]),
        encoding="utf-8",
    )


def build_engine() -> bool:
    print(f"{C}[*] Building EntitySieve / bulk_extractor 2.2.0...{END}")
    if not BUILD_SCRIPT.exists():
        print(f"{R}[!] Build script missing: {BUILD_SCRIPT}{END}")
        return False
    try:
        p = run(["bash", str(BUILD_SCRIPT)], cwd=ENTITY_DIR, capture=False, timeout=None)
    except (OSError, subprocess.SubprocessError) as e:
        print(f"{R}[!] Build failed to start: {e}{END}")
        return False
    if p.returncode == 0 and bundled_binary():
        print(f"{G}[+] EntitySieve engine is ready.{END}")
        return True
    print(f"{R}[!] Build failed with exit code {p.returncode}.{END}")
    print(f"{Y}[i] See ENTITYSIEVE.md for dependency installation instructions.{END}")
    return False


def ensure_engine() -> Optional[Path]:
    binary = bundled_binary()
    if binary:
        return binary
    print(f"{Y}[!] bulk_extractor 2.2.0 is not built yet.{END}")
    try:
        choice = input(f"{B}[?] Build it now? (y/n): {END}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        # Non-interactive or abandoned invocation must not crash the tool.
        print()
        return None
    if choice != "y":
        return None
    return bundled_binary() if build_engine() else None


def _read_int(prompt: str, default: int, minimum: int = 1) -> int:
    """Read an integer from the operator, falling back to a default.

    A malformed value used to raise ValueError out of the menu loop and
    terminate the whole interface.
    """
    try:
        raw = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default

    if not raw:
        return default

    try:
        value = int(raw)
    except ValueError:
        print(f"{Y}[!] Not a number; using {default}.{END}")
        time.sleep(1)
        return default

    if value < minimum:
        print(f"{Y}[!] Minimum is {minimum}; using {minimum}.{END}")
        time.sleep(1)
        return minimum

    return value


def register_case_evidence(report_dir: Path) -> None:
    """Register EntitySieve run metadata for an active TensorGate case.

    Only the small run metadata and JSON summary are registered; extracted feature
    files may contain sensitive forensic data and are deliberately not copied here.
    """
    case_id = os.environ.get("TENSORGATE_CASE_ID")
    if not case_id:
        return

    artifacts = (
        report_dir / "entitysieve_run.txt",
        report_dir / "summary.json",
    )

    try:
        manager = EvidenceManager()
    except Exception as exc:
        print(f"{Y}[!] Could not initialize evidence manager: {exc}{END}")
        return

    for artifact in artifacts:
        try:
            if not artifact.is_file() or artifact.stat().st_size == 0:
                continue
            manager.register(
                case_id,
                artifact,
                category="entity_discovery",
            )
        except (EvidenceError, OSError) as exc:
            print(f"{Y}[!] Evidence registration failed for {artifact.name}: {exc}{END}")
        except Exception as exc:
            # Evidence registration must not turn a completed scan into a crash.
            print(f"{Y}[!] Unexpected evidence registration error for {artifact.name}: {exc}{END}")


def execute_scan(target: str, mode: str, recursive: bool = False, threads: int = 2) -> int:
    path = Path(target).expanduser()
    if not path.exists():
        print(f"{R}[!] Target does not exist: {path}{END}")
        return 2
    if threads < 1:
        threads = 1

    binary = ensure_engine()
    if not binary:
        return 2

    report_dir = new_report_dir(mode.lower().replace(" ", "_"))
    cmd = [str(binary), "-o", str(report_dir), "-j", str(threads)]
    if recursive:
        cmd.append("-R")
    cmd.append(str(path))

    print(f"\n{C}[*] Engine : bulk_extractor 2.2.0{END}")
    print(f"{C}[*] Mode   : {mode}{END}")
    print(f"{C}[*] Target : {path}{END}")
    print(f"{C}[*] Threads: {threads}{END}")
    print(f"{C}[*] Output : {report_dir}{END}\n")

    env = scanner_env()
    try:
        proc = subprocess.run(cmd, cwd=ENTITY_DIR, env=env, text=True)
    except KeyboardInterrupt:
        print(f"\n{Y}[!] Scan interrupted. Partial output remains at:{END}\n    {report_dir}")
        return 130
    except OSError as e:
        print(f"{R}[!] Failed to execute bulk_extractor: {e}{END}")
        return 1

    write_run_metadata(report_dir, str(path), mode, threads, cmd, proc.returncode)

    print(f"\n{G}[+] Extraction finished with exit code {proc.returncode}.{END}")
    print(f"{W}Feature files:{END}")
    for name, count in summarize_report(report_dir):
        print(f"  {name:28s} {count:>8d} records")
    print(f"\n{W}Report:{END} {report_dir}")

    # Save a small machine-readable summary without copying forensic data.
    try:
        import json
        summary = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "module": "EntitySieve",
            "engine": "bulk_extractor 2.2.0",
            "mode": mode,
            "target": str(path),
            "threads": threads,
            "returncode": proc.returncode,
            "feature_files": {name: count for name, count in summarize_report(report_dir)},
        }
        (report_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    except Exception as e:
        print(f"{Y}[!] Could not write JSON summary: {e}{END}")

    # Register only after a successful engine run. A missing or empty artifact is
    # skipped, and evidence-registration errors do not change the scan exit code.
    if proc.returncode == 0:
        register_case_evidence(report_dir)

    input(f"{DIM}Press Enter...{END}")
    return proc.returncode


def show_status() -> None:
    print(f"\n{C}{'=' * 72}{END}")
    print(f"{W}EntitySieve — Engine Status{END}")
    print(f"{C}{'=' * 72}{END}")
    binary = bundled_binary()
    if not binary:
        print("Engine : NOT BUILT")
        print("Source : vendor/bulk_extractor-2.2.0")
        print(f"{Y}Build  : ./build_entitysieve.sh{END}")
    else:
        print("Engine :", engine_version(binary))
        print("Path   :", binary)
        print("BE_PATH:", RUNTIME_SCANNERS if RUNTIME_SCANNERS.is_dir() else "system/default")
        try:
            p = run([str(binary), "-H"], capture=True, timeout=20)
            print("Help   :", "available" if p.returncode == 0 else f"exit {p.returncode}")
        except Exception as e:
            print("Help   :", f"error ({e})")
    print(f"{C}{'=' * 72}{END}")
    input(f"{DIM}Press Enter...{END}")


def list_reports() -> None:
    ensure_report_root()
    print(f"\n{C}{'=' * 72}{END}")
    print(f"{W}Recent EntitySieve Reports{END}")
    print(f"{C}{'=' * 72}{END}")
    reports = sorted([p for p in REPORTS_DIR.iterdir() if p.is_dir()], reverse=True)
    if not reports:
        print("No reports yet.")
    else:
        for p in reports[:15]:
            print(f"  {p.name}")
    print(f"{C}{'=' * 72}{END}")
    input(f"{DIM}Press Enter...{END}")


# ── TensorGate handshake ─────────────────────────────────────────────────────
# This tool is a TensorGate component. It refuses to run on its own so that
# TensorGate remains the single entry point.
TOOL_NAME = "EntitySieve"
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


def main() -> int:
    if not _require_tensorgate():
        return 1
    ensure_report_root()
    while True:
        print("\033c", end="")
        print(f"{C}{'=' * 120}{END}")
        print(f"{W}EntitySieve — Entity Extraction & Digital Forensics • local authorized forensic use only{END}".center(130))
        print(f"{DIM}◈ PART OF TENSORGATE ◈{END}".center(130))
        print(f"{C}{'=' * 120}{END}")
        binary = bundled_binary()
        print(f"Engine : {G if binary else R}{engine_version(binary) if binary else 'not built'}{END}")
        print()
        print("[1] Scan file")
        print("[2] Recursive directory scan")
        print("[3] Scan forensic/memory image")
        print("[4] Build / verify engine")
        print("[5] Engine & scanner status")
        print("[6] Recent reports")
        print("[0] Return")
        choice = input(f"\n{B}EntitySieve >> {END}").strip().lower()

        if choice == "1":
            target = input("File path: ").strip()
            threads = _read_int("Threads [2]: ", 2)
            execute_scan(target, "File", recursive=False, threads=threads)
        elif choice == "2":
            target = input("Directory path: ").strip()
            threads = _read_int("Threads [2]: ", 2)
            execute_scan(target, "Recursive Directory", recursive=True, threads=threads)
        elif choice == "3":
            target = input("Forensic/image path: ").strip()
            threads = _read_int("Threads [2]: ", 2)
            execute_scan(target, "Forensic Image", recursive=False, threads=threads)
        elif choice == "4":
            if not build_engine():
                input(f"{DIM}Press Enter...{END}")
        elif choice == "5":
            show_status()
        elif choice == "6":
            list_reports()
        elif choice == "0":
            return
        else:
            print(f"{R}[!] Invalid choice.{END}")
            time.sleep(1)


if __name__ == "__main__":
    raise SystemExit(main())
