"""
TensorGate Output Manager.

Centralizes application-owned artifact paths and file creation while keeping
module-native output directories under their respective modules.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import TextIO

from core.paths import REPORTS_DIR as REPORTS_DIR_STR


REPORTS_DIR = Path(REPORTS_DIR_STR)

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def ensure_output_dir(directory: str | Path | None = None) -> Path:
    """Ensure an output directory exists and return it as a Path."""
    path = Path(directory) if directory is not None else REPORTS_DIR
    path.mkdir(parents=True, exist_ok=True)
    return path


def sanitize_filename(name: str, fallback: str = "artifact") -> str:
    """
    Convert a filename into a safe single-level artifact name.

    Path separators and other unsafe characters are replaced rather than
    interpreted as directories.
    """
    cleaned = _SAFE_NAME_RE.sub("_", str(name).strip())
    cleaned = cleaned.strip(" .")

    if not cleaned or cleaned in {".", ".."}:
        return fallback

    return cleaned


def artifact_path(
    filename: str,
    directory: str | Path | None = None,
) -> Path:
    """Return a safe path for an application-managed output artifact."""
    output_dir = ensure_output_dir(directory)
    safe_name = sanitize_filename(filename)
    return output_dir / safe_name


def timestamped_filename(
    prefix: str,
    extension: str,
    timestamp: datetime | None = None,
) -> str:
    """
    Build a deterministic local-time artifact filename.

    Example:
        timestamped_filename("scan_normal", ".log")
        -> scan_normal_20261007_183000.log
    """
    stamp = (timestamp or datetime.now()).strftime("%Y%m%d_%H%M%S")

    ext = str(extension).strip()
    if ext and not ext.startswith("."):
        ext = f".{ext}"

    return f"{sanitize_filename(prefix)}_{stamp}{ext}"


def report_path(
    prefix: str,
    extension: str,
    timestamp: datetime | None = None,
) -> Path:
    """Return a timestamped path under the central reports directory."""
    return artifact_path(
        timestamped_filename(prefix, extension, timestamp=timestamp),
        REPORTS_DIR,
    )


def open_artifact(
    filename: str,
    *,
    mode: str = "w",
    directory: str | Path | None = None,
    encoding: str = "utf-8",
    newline: str | None = None,
) -> TextIO:
    """Open an application-managed text artifact."""
    path = artifact_path(filename, directory)

    return path.open(
        mode=mode,
        encoding=encoding,
        newline=newline,
    )


__all__ = [
    "REPORTS_DIR",
    "ensure_output_dir",
    "sanitize_filename",
    "artifact_path",
    "timestamped_filename",
    "report_path",
    "open_artifact",
]
