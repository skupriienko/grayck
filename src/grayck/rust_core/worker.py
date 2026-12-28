"""Subprocess JSON-over-stdio transport for the optional grayck-worker Rust binary."""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

_BIN_NAME = "grayck-worker"


def find_worker_binary() -> Path | None:
    """Locate the compiled grayck-worker binary (env override, release, then debug)."""
    override = os.environ.get("GRAYCK_WORKER_BIN")
    if override:
        override_path = Path(override)
        if override_path.is_file():
            return override_path

    repo_root = Path(__file__).resolve().parents[3]
    for profile in ("release", "debug"):
        candidate = repo_root / "rust" / "target" / profile / _BIN_NAME
        if candidate.is_file():
            return candidate
    return None


def call_worker(payload: dict[str, Any], *, timeout: float = 5.0) -> dict[str, Any] | None:
    """Send a single JSON-over-stdio request to grayck-worker using ``shell=False``."""
    binary = find_worker_binary()
    if binary is None:
        return None
    try:
        proc = subprocess.run(  # nosec B603
            [str(binary)],
            input=json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n",
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    lines = proc.stdout.strip().splitlines()
    if not lines:
        return None
    try:
        parsed = json.loads(lines[0])
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict) or not parsed.get("ok"):
        return None
    return parsed
