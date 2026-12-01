#!/usr/bin/env python3
"""MemQuarry - TensorGate volatile-memory acquisition and Linux analysis.

This module is intentionally self-contained and does not modify any other
TensorGate component.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable, Optional

ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = ROOT.parent

# Allow standalone execution while reusing TensorGate's evidence manager.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.evidence import EvidenceError, EvidenceManager
SRC = ROOT / "src"
KVER = os.uname().release
MODULE_NAME = "memquarry"
MODULE = SRC / f"memquarry-{KVER}.ko"
REPORTS = PROJECT_ROOT / "reports" / "memory"
ANALYSIS_ROOT = PROJECT_ROOT / "reports" / "memory-analysis"
SYMBOL_ROOT = ROOT / "symbols"
SYMBOL_LINUX = SYMBOL_ROOT / "linux"

ANSI = {
    "R": "\033[91m", "G": "\033[92m", "Y": "\033[93m",
    "B": "\033[94m", "C": "\033[96m", "W": "\033[97m",
    "DIM": "\033[2m", "END": "\033[0m",
}

PLUGINS = {
    "2": ("Kernel banners", "banners", False),
    "3": ("Process list", "linux.pslist", True),
    "4": ("Process tree", "linux.pstree", True),
    "5": ("Bash history", "linux.bash", True),
    "6": ("Loaded kernel modules", "linux.lsmod", True),
    "7": ("Kernel messages", "linux.kmsg", True),
    "8": ("Mapped ELF files", "linux.elfs", True),
    "9": ("Process scan", "linux.psscan", True),
    "a": ("Network socket summary", "linux.sockstat", True),
    "b": ("Network socket scan", "linux.sockscan", True),
    "c": ("Memory-injection triage (malfind)", "linux.malfind", True),
}


def c(code: str, text: str) -> str:
    return f"{ANSI.get(code, '')}{text}{ANSI['END']}"


def pause() -> None:
    """Wait for the operator, tolerating a closed or non-TTY stdin."""

    try:
        input(c("DIM", "Press Enter to return..."))
    except (EOFError, KeyboardInterrupt):
        print()


def require_root() -> bool:
    if os.geteuid() != 0:
        print(c("R", "[!] MemQuarry acquisition/analysis menu should be started with sudo."))
        print("    Start TensorGate with sudo.")
        pause()
        return False
    return True


def kernel_build_dir() -> Path:
    return Path(f"/lib/modules/{KVER}/build")


def build_module() -> bool:
    kdir = kernel_build_dir()
    if not shutil.which("make"):
        print(c("R", "[!] 'make' is not installed."))
        pause()
        return False
    if not kdir.exists():
        print(c("R", f"[!] Kernel build tree not found: {kdir}"))
        print(f"    Install headers matching kernel: {KVER}")
        pause()
        return False

    print(c("B", f"[*] Building MemQuarry for kernel {KVER}..."))
    try:
        result = subprocess.run(
            ["make", "-C", str(SRC), f"KVER={KVER}"],
            check=False,
        )
    except OSError as exc:
        print(c("R", f"[!] Build failed: {exc}"))
        pause()
        return False

    if result.returncode != 0:
        print(c("R", f"[!] Build failed with exit code {result.returncode}."))
        pause()
        return False

    if not MODULE.is_file():
        print(c("R", f"[!] Build completed but module was not found: {MODULE}"))
        pause()
        return False

    print(c("G", f"[+] Built: {MODULE}"))
    return True


def ensure_module() -> bool:
    if MODULE.is_file():
        return True
    print(c("Y", f"[!] No MemQuarry module for kernel {KVER} was found."))
    try:
        answer = input("[?] Build it now? (y/n): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer == "y" and build_module()


def module_loaded() -> bool:
    try:
        with open("/proc/modules", "r", encoding="utf-8", errors="ignore") as fh:
            return any(line.split()[0] == MODULE_NAME for line in fh if line.strip())
    except OSError:
        return False


def unload_module() -> bool:
    if not module_loaded():
        return True
    print(c("B", f"[*] Unloading {MODULE_NAME}..."))
    result = subprocess.run(["rmmod", MODULE_NAME], check=False)
    if result.returncode == 0:
        print(c("G", "[+] MemQuarry unloaded."))
        return True
    print(c("R", f"[!] Could not unload {MODULE_NAME}; exit code {result.returncode}."))
    return False


def default_output() -> Path:
    REPORTS.mkdir(parents=True, exist_ok=True)
    return REPORTS / f"memquarry_{time.strftime('%Y%m%d_%H%M%S')}.lime"


def acquire() -> int:
    if not require_root() or not ensure_module():
        return 1

    if module_loaded():
        print(c("Y", "[!] MemQuarry is already loaded."))
        try:
            unload_answer = input(
                "[?] Unload it before a new acquisition? (Y/n): "
            ).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 1
        if unload_answer not in ("", "y", "yes"):
            return 1
        if not unload_module():
            return 1

    default = default_output()
    try:
        raw_output = input(f"Output file [{default}]: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return 1
    out = Path(raw_output).expanduser() if raw_output else default
    if not out.is_absolute():
        out = (Path.cwd() / out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)

    if out.exists():
        print(c("R", f"[!] File already exists: {out}"))
        pause()
        return 1

    print("\nFormats:")
    print("[1] lime   (recommended for forensic analysis)")
    print("[2] padded")
    print("[3] raw")
    try:
        fmt_choice = input(">> ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return 1
    fmt = {"1": "lime", "2": "padded", "3": "raw"}.get(fmt_choice)
    if fmt is None:
        print(c("R", "[!] Invalid format."))
        pause()
        return 1

    args = [f"path={out}", f"format={fmt}"]
    try:
        digest = input("Digest algorithm (blank = none): ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return 1
    if digest:
        args.append(f"digest={digest}")
    try:
        compress = input("Enable zlib compression? (y/N): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return 1
    if compress == "y":
        args.append("compress=1")

    print(c("B", "\n[*] Loading MemQuarry and acquiring volatile memory..."))
    print(f"    Output: {out}")
    print(f"    Format: {fmt}")
    try:
        result = subprocess.run(["insmod", str(MODULE), *args], check=False)
    except OSError as exc:
        print(c("R", f"[!] Failed to load kernel module: {exc}"))
        pause()
        return 1

    if result.returncode != 0:
        print(c("R", f"[!] insmod failed with exit code {result.returncode}."))
        print("    Check: dmesg | tail -n 50")
        pause()
        return result.returncode or 1

    # The kernel module performs acquisition during module initialization.
    unload_ok = unload_module()

    if out.exists():
        size = out.stat().st_size
        print(c("G", f"[+] Memory capture created: {out}"))
        print(f"    Size: {size:,} bytes")
        if not unload_ok:
            print(c("Y", "[!] Capture exists, but the kernel module could not be unloaded."))
        return 0

    print(c("R", "[!] Capture completed but the output file was not found."))
    pause()
    return 1


def show_status() -> None:
    print("\n" + "=" * 76)
    print("MEMQUARRY STATUS")
    print("=" * 76)
    print(f"Kernel       : {KVER}")
    print(f"Module       : {MODULE}")
    print(f"Exists       : {'yes' if MODULE.is_file() else 'no'}")
    print(f"Loaded       : {'yes' if module_loaded() else 'no'}")
    print(f"Volatility   : {find_volatility() or 'not found'}")
    print(f"Symbols dir  : {SYMBOL_ROOT}")
    print(f"Vmlinux      : {find_vmlinux() or 'not found'}")
    print(f"dwarf2json   : {find_dwarf2json() or 'not found'}")
    print("=" * 76)
    pause()


def find_memory_images() -> list[Path]:
    REPORTS.mkdir(parents=True, exist_ok=True)
    paths = []
    for pattern in ("*.lime", "*.raw", "*.bin"):
        paths.extend(REPORTS.glob(pattern))
    return sorted(set(paths), key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)


def choose_memory_image() -> Optional[Path]:
    images = find_memory_images()
    if not images:
        print(c("Y", f"[!] No memory images found under {REPORTS}"))
        print("    Acquire memory first with [2].")
        pause()
        return None

    while True:
        print("\n" + "=" * 76)
        print("SELECT MEMORY IMAGE")
        print("=" * 76)
        for idx, path in enumerate(images, 1):
            size = path.stat().st_size if path.exists() else 0
            stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(path.stat().st_mtime)) if path.exists() else "unknown"
            print(f"[{idx}] {path.name}  ({size:,} bytes; {stamp})")
        print("[0] Cancel")
        try:
            choice = input(">> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if choice == "0":
            return None
        try:
            selected = images[int(choice) - 1]
        except (ValueError, IndexError):
            print(c("R", "[!] Invalid selection."))
            continue
        return selected


def find_volatility() -> Optional[str]:
    env_candidates = [os.environ.get("MEMQUARRY_VOLATILITY"), os.environ.get("VOLATILITY3_BIN")]
    candidates: list[Path | str] = [item for item in env_candidates if item]
    which = shutil.which("vol")
    if which:
        candidates.append(which)
    home = Path.home()
    candidates.extend([
        home / "anaconda3" / "bin" / "vol",
        home / "miniconda3" / "bin" / "vol",
        home / ".local" / "bin" / "vol",
    ])
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        sudo_home = Path("/home") / sudo_user
        candidates.extend([
            sudo_home / "anaconda3" / "bin" / "vol",
            sudo_home / "miniconda3" / "bin" / "vol",
            sudo_home / ".local" / "bin" / "vol",
        ])
    # TensorGate's known Kali/Anaconda installation path. This is useful
    # when TensorGate is launched through sudo and the user's Anaconda
    # directory is not present in root's PATH.
    candidates.append(Path.home() / "anaconda3/bin/vol")
    candidates.extend([
        Path("/usr/local/bin/vol"),
        Path("/usr/bin/vol"),
    ])
    for candidate in candidates:
        try:
            path = Path(candidate).expanduser()
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
        except (TypeError, ValueError):
            continue
    return None


def find_vmlinux() -> Optional[Path]:
    candidates = [
        Path(f"/usr/lib/debug/lib/modules/{KVER}/vmlinux"),
        Path(f"/usr/lib/debug/boot/vmlinux-{KVER}"),
        Path(f"/usr/lib/modules/{KVER}/vmlinux"),
        Path(f"/boot/vmlinux-{KVER}"),
        Path(f"/boot/vmlinux-{KVER}.debug"),
    ]
    for candidate in candidates:
        if candidate.is_file() and candidate.stat().st_size > 0:
            return candidate
    return None


def find_dwarf2json() -> Optional[str]:
    candidates: list[Path | str] = []
    env = os.environ.get("MEMQUARRY_DWARF2JSON")
    if env:
        candidates.append(env)
    which = shutil.which("dwarf2json")
    if which:
        candidates.append(which)
    candidates.extend([
        PROJECT_ROOT / "dwarf2json" / "dwarf2json",
        ROOT / "tools" / "dwarf2json" / "dwarf2json",
    ])
    for candidate in candidates:
        path = Path(candidate).expanduser()
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return None


def existing_symbol_files() -> list[Path]:
    SYMBOL_LINUX.mkdir(parents=True, exist_ok=True)
    return sorted(SYMBOL_LINUX.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)


def auto_build_dwarf2json() -> Optional[str]:
    direct = find_dwarf2json()
    if direct:
        return direct

    source_dir = PROJECT_ROOT / "dwarf2json"
    go_mod = source_dir / "go.mod"
    if not source_dir.is_dir() or not go_mod.is_file() or not shutil.which("go"):
        return None

    binary = source_dir / "dwarf2json"
    print(c("B", "[*] Building dwarf2json from the local source tree..."))
    result = subprocess.run(
        ["go", "build", "-o", str(binary), "."],
        cwd=source_dir,
        check=False,
    )
    if result.returncode == 0 and binary.is_file() and os.access(binary, os.X_OK):
        print(c("G", f"[+] dwarf2json built: {binary}"))
        return str(binary)
    return None


def ensure_linux_symbols() -> Optional[Path]:
    existing = existing_symbol_files()
    if existing:
        return existing[0]

    vmlinux = find_vmlinux()
    if not vmlinux:
        print(c("R", "[!] Matching Linux vmlinux debug information was not found."))
        print(f"    Expected something like: /usr/lib/debug/lib/modules/{KVER}/vmlinux")
        print(f"    Kernel: {KVER}")
        print("    Install the matching kernel debug package, then run this again.")
        return None

    dwarf2json = auto_build_dwarf2json()
    if not dwarf2json:
        print(c("R", "[!] dwarf2json was not found."))
        print("    Install/build Volatility's dwarf2json utility and retry.")
        return None

    SYMBOL_LINUX.mkdir(parents=True, exist_ok=True)
    target = SYMBOL_LINUX / f"kali-{KVER}.json"
    tmp = target.with_suffix(".json.tmp")
    print(c("B", f"[*] Generating Linux ISF symbols from: {vmlinux}"))
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            result = subprocess.run(
                [dwarf2json, "linux", "--elf", str(vmlinux)],
                stdout=fh,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
        if result.returncode != 0:
            print(c("R", f"[!] dwarf2json failed with exit code {result.returncode}."))
            if result.stderr:
                print(result.stderr[-4000:])
            return None
        if not tmp.exists() or tmp.stat().st_size == 0:
            print(c("R", "[!] dwarf2json produced an empty symbol file."))
            return None
        # Avoid loading a potentially very large ISF fully into RAM; check that
        # the generated file is non-empty and begins like a JSON object.
        with open(tmp, "r", encoding="utf-8", errors="replace") as fh:
            sample = fh.read(4096).lstrip()
        if not sample.startswith("{"):
            raise json.JSONDecodeError("ISF does not begin with a JSON object", sample, 0)
        tmp.replace(target)
    except (OSError, json.JSONDecodeError) as exc:
        print(c("R", f"[!] Could not create/validate the symbol file: {exc}"))
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return None

    print(c("G", f"[+] Linux ISF created: {target}"))
    return target


def analysis_dir(image: Path) -> Path:
    out = ANALYSIS_ROOT / image.stem
    out.mkdir(parents=True, exist_ok=True)
    return out


def register_case_evidence(output_file: Path) -> None:
    """Register completed MemQuarry output when an active case is supplied."""
    case_id = os.environ.get("TENSORGATE_CASE_ID")
    if not case_id or not output_file.is_file() or output_file.stat().st_size == 0:
        return

    try:
        EvidenceManager().register(
            case_id,
            output_file,
            category="memory_analysis",
        )
    except EvidenceError as exc:
        print(c("Y", f"[!] Evidence registration failed: {exc}"))


def run_volatility(image: Path, plugin: str, require_symbols: bool = True, save_name: Optional[str] = None) -> bool:
    vol = find_volatility()
    if not vol:
        print(c("R", "[!] Volatility 3 executable was not found."))
        print("    Set MEMQUARRY_VOLATILITY=/full/path/to/vol or install volatility3.")
        return False

    symbol_dir: Optional[Path] = None
    if require_symbols:
        symbol_file = ensure_linux_symbols()
        if not symbol_file:
            return False
        symbol_dir = SYMBOL_ROOT

    command = [vol]
    if symbol_dir:
        command += ["-s", str(symbol_dir)]
    command += ["-f", str(image), plugin]

    output_name = save_name or plugin.replace(".", "_") + ".txt"
    output_file = analysis_dir(image) / output_name
    print(c("B", f"\n[*] Running: {' '.join(command)}"))
    print(c("DIM", f"    Saving: {output_file}"))

    proc = None
    try:
        with open(output_file, "w", encoding="utf-8", errors="replace") as fh:
            proc = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                print(line, end="")
                fh.write(line)
            return_code = proc.wait()
    except OSError as exc:
        print(c("R", f"[!] Failed to execute Volatility: {exc}"))
        return False
    except BaseException:
        # Any interruption must not leak the child process or leave the
        # output file open: terminate it and let the caller continue.
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
        raise

    if return_code != 0:
        print(c("R", f"[!] Volatility exited with code {return_code}."))
        return False
    if output_file.is_file() and output_file.stat().st_size > 0:
        register_case_evidence(output_file)

    print(c("G", f"[+] Saved: {output_file}"))
    return True


def quick_triage(image: Path) -> None:
    print(c("C", "\n[*] MemQuarry quick Linux triage"))
    for plugin, name in (
        ("banners", "banners.txt"),
        ("linux.pslist", "pslist.txt"),
        ("linux.pstree", "pstree.txt"),
        ("linux.lsmod", "lsmod.txt"),
        ("linux.sockstat", "sockstat.txt"),
    ):
        run_volatility(image, plugin, require_symbols=(plugin != "banners"), save_name=name)


def analyze_image(initial: Optional[Path] = None) -> None:
    image = initial or choose_memory_image()
    if not image:
        return

    while True:
        print("\n" + "=" * 76)
        print("MEMQUARRY — MEMORY ANALYSIS")
        print("=" * 76)
        print(f"Image: {image}")
        print("[1] Quick triage")
        print("[2] Kernel banners")
        print("[3] Process list")
        print("[4] Process tree")
        print("[5] Bash history")
        print("[6] Loaded kernel modules")
        print("[7] Kernel messages")
        print("[8] Mapped ELF files")
        print("[9] Process scan")
        print("[a] Network socket summary")
        print("[b] Network socket scan")
        print("[c] Memory-injection triage (malfind)")
        print("[r] Select a different memory image")
        print("[0] Return")
        print("=" * 76)
        try:
            choice = input(">> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if choice == "0":
            return
        if choice == "r":
            selected = choose_memory_image()
            if selected:
                image = selected
            continue
        if choice == "1":
            quick_triage(image)
            pause()
            continue
        plugin_entry = PLUGINS.get(choice)
        if not plugin_entry:
            print(c("R", "[!] Invalid selection."))
            continue
        title, plugin, needs_symbols = plugin_entry
        run_volatility(image, plugin, require_symbols=needs_symbols)
        pause()


# ── TensorGate handshake ─────────────────────────────────────────────────────
# This tool is a TensorGate component. It refuses to run on its own so that
# TensorGate remains the single entry point.
TOOL_NAME = "MemQuarry"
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
    if not require_root():
        return 1
    while True:
        print("\n" + "=" * 76)
        print("                   MEMQUARRY - Volatile Memory Forensics")
        print("                          ◈ PART OF TENSORGATE ◈")
        print("=" * 76)
        print("[1] Build kernel module for current kernel")
        print("[2] Acquire volatile memory")
        print("[3] Module / analysis status")
        print("[4] Analyze memory image")
        print("[0] Return to TensorGate")
        print("=" * 76)
        try:
            choice = input(">> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if choice == "1":
            build_module()
            pause()
        elif choice == "2":
            acquire()
            pause()
        elif choice == "3":
            show_status()
        elif choice == "4":
            analyze_image()
        elif choice == "0":
            return 0
        else:
            print(c("R", "[!] Invalid selection."))


if __name__ == "__main__":
    raise SystemExit(menu())
