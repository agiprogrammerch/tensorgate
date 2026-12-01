#!/usr/bin/env python3
"""
MYTH - Malware Yielding Threat Heuristics
TensorGate's malware analysis module.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable, List, Dict, Any, Optional, Tuple

MYTH_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = MYTH_DIR.parent

# MYTH can run standalone from its own directory. Add the TensorGate
# project root explicitly so the shared core package remains importable.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.evidence import EvidenceError, EvidenceManager

BIN_DIR = MYTH_DIR / "bin"
CACHE_DIR = MYTH_DIR / "cache"
RULES_DIR = MYTH_DIR / "rules"
REPORTS_DIR = MYTH_DIR.parent / "reports" / "myth"

B = "\033[94m"
C = "\033[96m"
G = "\033[92m"
M = "\033[95m"
R = "\033[91m"
W = "\033[97m"
Y = "\033[93m"
DIM = "\033[2m"
END = "\033[0m"

COMPILED_RULES = CACHE_DIR / "myth_rules.yarc"


def ensure_dirs() -> None:
    for p in (CACHE_DIR, RULES_DIR, REPORTS_DIR):
        p.mkdir(parents=True, exist_ok=True)


def find_executable(candidates: Iterable[Path | str], name: str) -> Optional[str]:
    for candidate in candidates:
        candidate = Path(candidate)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def _working_executable(candidates: Iterable[Path | str], name: str) -> Optional[str]:
    for candidate in candidates:
        candidate = Path(candidate)
        if not (candidate.is_file() and os.access(candidate, os.X_OK)):
            continue
        try:
            p = run_capture([str(candidate), "--version"], timeout=10)
            if p.returncode == 0 and (p.stdout or p.stderr).strip():
                return str(candidate)
        except Exception:
            continue
    system = shutil.which(name)
    if system:
        try:
            p = run_capture([system, "--version"], timeout=10)
            if p.returncode == 0:
                return system
        except Exception:
            pass
    return None


def yara_bin() -> Optional[str]:
    return _working_executable(
        [BIN_DIR / "yara", "/usr/local/bin/yara", "/usr/bin/yara", Path.home() / ".local/bin/yara"],
        "yara",
    )


def yarac_bin() -> Optional[str]:
    return _working_executable(
        [BIN_DIR / "yarac", "/usr/local/bin/yarac", "/usr/bin/yarac", Path.home() / ".local/bin/yarac"],
        "yarac",
    )


def run_capture(argv: List[str], cwd: Optional[Path] = None, timeout: Optional[int] = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def build_yara_from_source() -> Tuple[Optional[str], Optional[str]]:
    """Build YARA as a last resort. Returns (yara_path, yarac_path)."""
    bootstrap = VENDOR_YARA / "bootstrap.sh"
    configure = VENDOR_YARA / "configure"
    if not bootstrap.exists():
        return None, None

    try:
        if not configure.exists():
            p = run_capture(["sh", "bootstrap.sh"], cwd=VENDOR_YARA, timeout=180)
            if p.returncode != 0:
                return None, None
        p = run_capture(["./configure", "--disable-shared", "--enable-static"], cwd=VENDOR_YARA, timeout=180)
        if p.returncode != 0:
            return None, None
        jobs = max(1, min(os.cpu_count() or 2, 4))
        p = run_capture(["make", f"-j{jobs}"], cwd=VENDOR_YARA, timeout=600)
        if p.returncode != 0:
            return None, None
        y = VENDOR_YARA / "yara"
        yc = VENDOR_YARA / "yarac"
        if y.exists() and yc.exists():
            return str(y), str(yc)
    except (OSError, subprocess.SubprocessError):
        pass
    return None, None


def engine_paths() -> Tuple[Optional[str], Optional[str]]:
    y = yara_bin()
    yc = yarac_bin()
    if y and yc:
        return y, yc
    built_y, built_yc = build_yara_from_source()
    return built_y, built_yc


def engine_version() -> str:
    y, _ = engine_paths()
    if not y:
        return "unavailable"
    try:
        p = run_capture([y, "--version"], timeout=15)
        if p.returncode == 0:
            return (p.stdout or p.stderr).strip() or "unknown"
    except Exception:
        pass
    return "unknown"


def rule_files() -> List[Path]:
    return sorted(p for p in RULES_DIR.rglob("*.yar") if p.is_file())


def compiled_mtime() -> float:
    try:
        return COMPILED_RULES.stat().st_mtime
    except OSError:
        return 0.0


def newest_rule_mtime() -> float:
    mtimes = [p.stat().st_mtime for p in rule_files()]
    return max(mtimes, default=0.0)


def compile_rules(force: bool = False) -> Tuple[bool, str]:
    ensure_dirs()
    files = rule_files()
    if not files:
        return False, "No .yar rules found."
    yc = yarac_bin()
    if not yc:
        _, yc = build_yara_from_source()
    if not yc:
        return False, "yarac is unavailable. Install/build YARA 4.5.8."

    if not force and COMPILED_RULES.exists() and compiled_mtime() >= newest_rule_mtime():
        return True, str(COMPILED_RULES)

    tmp = COMPILED_RULES.with_suffix(".tmp")
    argv = [yc, *map(str, files), str(tmp)]
    try:
        p = run_capture(argv, timeout=300)
    except subprocess.SubprocessError as e:
        return False, f"Rule compilation failed: {e}"
    if p.returncode != 0 or not tmp.exists():
        try:
            tmp.unlink()
        except OSError:
            pass
        detail = (p.stderr or p.stdout).strip()
        return False, detail or f"yarac exited with {p.returncode}"
    tmp.replace(COMPILED_RULES)
    return True, str(COMPILED_RULES)


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with path.open("rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def report_dir() -> Path:
    stamp = time.strftime("%Y%m%d_%H%M%S")
    p = REPORTS_DIR / stamp
    i = 1
    while p.exists():
        p = REPORTS_DIR / f"{stamp}_{i}"
        i += 1
    p.mkdir(parents=True, exist_ok=False)
    return p


def register_case_evidence(report: Path) -> None:
    """Register completed MYTH artifacts with the active TensorGate case.

    MYTH remains fully standalone when no TensorGate case is active.
    Evidence is registered only after the corresponding files exist.
    """
    case_id = os.environ.get("TENSORGATE_CASE_ID")
    if not case_id:
        return

    try:
        evidence_manager = EvidenceManager()
    except Exception as exc:
        # A broken evidence store must not lose a completed scan.
        print(f"{Y}[!] Could not initialize evidence manager: {exc}{END}")
        return

    for evidence_path in (
        report / "yara_output.txt",
        report / "report.json",
    ):
        if not evidence_path.is_file():
            continue

        try:
            evidence_manager.register(
                case_id,
                evidence_path,
                category="malware_analysis",
            )
        except EvidenceError as exc:
            print(
                f"{Y}[!] Evidence registration failed for "
                f"{evidence_path.name}: {exc}{END}"
            )
        except OSError as exc:
            print(
                f"{Y}[!] Evidence registration failed for "
                f"{evidence_path.name}: {exc}{END}"
            )


def parse_matches(stdout: str) -> List[Dict[str, str]]:
    """Parse standard YARA result lines while ignoring -s string-offset lines."""
    matches: List[Dict[str, str]] = []
    line_re = re.compile(r"^(\S+)(?: \[.*?\])? (.+)$")
    for line in stdout.splitlines():
        if not line.strip() or line.lstrip().startswith("0x"):
            continue
        m = line_re.match(line.strip())
        if not m:
            continue
        matches.append({"rule": m.group(1), "target": m.group(2)})
    return matches


def execute_scan(target: str, recursive: bool = False, pid: bool = False, fast: bool = False, threads: int = 2, show_strings: bool = True) -> int:
    ok, rules_result = compile_rules()
    if not ok:
        print(f"{R}[!] {rules_result}{END}")
        return 1
    y = yara_bin()
    if not y:
        y, _ = build_yara_from_source()
    if not y:
        print(f"{R}[!] YARA engine unavailable.{END}")
        return 1

    if not pid:
        # An empty target silently expands to the current directory, so
        # pressing Enter at the prompt would launch an unintended scan of
        # the working directory.
        if not isinstance(target, str) or not target.strip():
            print(f"{R}[!] A target path is required.{END}")
            return 1

        path = Path(target).expanduser()
        if not path.exists():
            print(f"{R}[!] Target does not exist: {path}{END}")
            return 1
        if not os.access(path, os.R_OK):
            print(f"{R}[!] Target is not readable: {path}{END}")
            return 1

    argv = [y, "-C", "-m"]
    if show_strings:
        argv.append("-s")
    if recursive:
        argv.extend(["-r", "-p", str(max(1, int(threads)))])
    if fast:
        argv.append("-f")

    scan_target = target if pid else str(Path(target).expanduser())
    argv.extend([str(COMPILED_RULES), scan_target])

    print(f"{C}[*] Engine : YARA {engine_version()}{END}")
    print(f"{C}[*] Rules  : {len(rule_files())} source rule file(s){END}")
    print(f"{C}[*] Target : {target}{END}\n")

    started = time.time()
    try:
        proc = run_capture(argv, timeout=None)
    except KeyboardInterrupt:
        print(f"\n{Y}[!] Scan interrupted.{END}")
        return 130
    except Exception as e:
        print(f"{R}[!] Scan failed: {e}{END}")
        return 1
    elapsed = time.time() - started

    print(proc.stdout.rstrip() if proc.stdout.strip() else f"{DIM}[+] No YARA rule matched.{END}")
    if proc.stderr.strip():
        print(f"\n{Y}{proc.stderr.rstrip()}{END}")

    matches = parse_matches(proc.stdout)
    report = report_dir()
    raw_path = report / "yara_output.txt"
    raw_path.write_text(proc.stdout + ("\n" + proc.stderr if proc.stderr else ""), encoding="utf-8", errors="replace")
    metadata: Dict[str, Any] = {
        "module": "MYTH",
        "engine": "YARA",
        "engine_version": engine_version(),
        "target": str(target),
        "pid_scan": pid,
        "recursive": recursive,
        "fast_scan": fast,
        "threads": threads if recursive else None,
        "started_unix": started,
        "elapsed_seconds": elapsed,
        "exit_code": proc.returncode,
        "match_count": len(matches),
        "matches": matches,
        "rules": [str(p.relative_to(RULES_DIR)) for p in rule_files()],
    }
    if not pid:
        tpath = Path(target).expanduser()
        if tpath.is_file():
            try:
                metadata["size_bytes"] = tpath.stat().st_size
                metadata["sha256"] = sha256_file(tpath)
            except OSError:
                pass
    (report / "report.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    # Register evidence only after a successful engine run so a failed
    # scan does not attach empty artifacts to a case.
    if proc.returncode == 0:
        register_case_evidence(report)

    print(f"\n{G}[+] Report: {report}{END}")
    if proc.returncode == 0:
        if matches:
            print(f"{R}[!] {len(matches)} matching rule result(s). Review the report and rule context.{END}")
        else:
            print(f"{G}[+] No matching rules.{END}")
    return 0 if proc.returncode == 0 else proc.returncode


def print_header() -> None:
    print("\n" + "=" * 88)
    print(f"{M}                     MYTH{END} — {W}Malware Yielding Threat Heuristics{END}")
    print(f"{DIM}                              ◈ PART OF TENSORGATE ◈{END}")
    print("=" * 88)


def menu() -> None:
    ensure_dirs()
    while True:
        print_header()
        y = yara_bin()
        yc = yarac_bin()
        print(f"Engine : {G if y else R}{'ready' if y else 'missing'}{END}")
        print(f"Rules  : {len(rule_files())} .yar files")
        print(f"Cache  : {'ready' if COMPILED_RULES.exists() else 'not built'}")
        print()
        print(f"{Y}[1]{END} Scan file")
        print(f"{Y}[2]{END} Recursive directory scan")
        print(f"{Y}[3]{END} Scan Linux process by PID")
        print(f"{Y}[4]{END} Scan forensic/memory image")
        print(f"{Y}[5]{END} Validate & compile rules")
        print(f"{Y}[6]{END} List rules")
        print(f"{Y}[7]{END} Engine status")
        print(f"{R}[0]{END} Return")
        choice = input(f"\n{B}MYTH >> {END}").strip().lower()
        if choice == "0":
            return
        if choice == "1":
            target = input("File path: ").strip()
            execute_scan(target)
        elif choice == "2":
            target = input("Directory path: ").strip()
            threads_raw = input("Threads [2]: ").strip() or "2"
            try:
                threads = max(1, min(int(threads_raw), 32))
            except ValueError:
                threads = 2
            execute_scan(target, recursive=True, threads=threads)
        elif choice == "3":
            pid = input("PID: ").strip()
            if pid.isdigit() and int(pid) > 0:
                execute_scan(pid, pid=True)
            else:
                print(f"{R}[!] Invalid PID.{END}")
        elif choice == "4":
            target = input("Image path (.lime/.raw/.bin/etc.): ").strip()
            execute_scan(target)
        elif choice == "5":
            ok, msg = compile_rules(force=True)
            print(f"{G}[+] Compiled: {msg}{END}" if ok else f"{R}[!] {msg}{END}")
        elif choice == "6":
            print()
            for p in rule_files():
                print(f"  {p.relative_to(RULES_DIR)}")
            if not rule_files():
                print(f"  {DIM}(no rules){END}")
        elif choice == "7":
            y, yc = engine_paths()
            print(f"\nYARA    : {y or 'unavailable'}")
            print(f"yarac   : {yc or 'unavailable'}")
            print(f"Version : {engine_version()}")
            print(f"Rules   : {RULES_DIR}")
            print(f"Reports : {REPORTS_DIR}")
        else:
            print(f"{R}[!] Invalid choice.{END}")
        input(f"\n{DIM}Press Enter...{END}")


# ── TensorGate handshake ─────────────────────────────────────────────────────
# This tool is a TensorGate component. It refuses to run on its own so that
# TensorGate remains the single entry point.
TOOL_NAME = "MYTH"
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
    ensure_dirs()
    if len(sys.argv) > 1:
        if sys.argv[1] in {"--version", "-v"}:
            print(f"MYTH using YARA {engine_version()}")
            return 0
        if sys.argv[1] == "--compile":
            ok, msg = compile_rules(force=True)
            print(msg)
            return 0 if ok else 1
        if sys.argv[1] == "--scan" and len(sys.argv) >= 3:
            return execute_scan(sys.argv[2])
    try:
        menu()
    except KeyboardInterrupt:
        print("\n[!] MYTH interrupted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
