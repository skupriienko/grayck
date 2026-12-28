"""High-level bridge selecting Pure Safe Rust worker with transparent Python fallback."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .fallback import (
    canonicalize_text_py,
    fnv1a_64_py,
    scan_text_py,
    sha256_hex_py,
    verify_partition_py,
)
from .worker import call_worker


def worker_ping() -> dict[str, Any] | None:
    """Ping the Rust grayck-worker binary if present."""
    return call_worker({"op": "ping"})


def canonicalize_text(text: str) -> str:
    """Idempotently canonicalize UTF-8 text."""
    return canonicalize_text_py(text)


def fnv1a_64(data: str | bytes) -> int:
    """Compute 64-bit FNV-1a hash."""
    return fnv1a_64_py(data)


def sha256_hex(text: str, *, force_python: bool = False) -> str:
    """Compute FIPS 180-4 SHA-256 hex digest via Rust worker or pure-Python fallback."""
    if not force_python:
        res = call_worker({"op": "sha256", "text": text})
        if res is not None and isinstance(res.get("sha256"), str):
            return str(res["sha256"])
    return sha256_hex_py(text)


def scan_text(
    text: str,
    *,
    scope: str = "auto",
    pins: Sequence[dict[str, str]] | None = None,
    force_python: bool = False,
) -> dict[str, Any]:
    """Scan text for security flags, quotient replacements, normative scope, and gray tokens."""
    if not force_python:
        payload: dict[str, Any] = {
            "op": "scan",
            "text": text,
            "scope": scope,
            "pins": list(pins) if pins is not None else [],
        }
        res = call_worker(payload)
        if res is not None:
            out = dict(res)
            out["engine"] = "rust"
            return out
    return scan_text_py(text, scope=scope, pins=pins)


def verify_partition(
    num_vars: int,
    var_names: Sequence[str],
    base_polarity: int,
    exceptions: Sequence[dict[str, Any]],
    *,
    force_python: bool = False,
) -> dict[str, Any]:
    """Verify total 2-color Boolean partition via Rust worker (bitset/ROBDD) or Python fallback."""
    if not force_python:
        payload: dict[str, Any] = {
            "op": "verify_partition",
            "num_vars": num_vars,
            "var_names": list(var_names),
            "base_polarity": base_polarity,
            "exceptions": list(exceptions),
        }
        res = call_worker(payload)
        if res is not None:
            out = dict(res)
            out["engine"] = "rust"
            return out
    return verify_partition_py(num_vars, var_names, base_polarity, exceptions)
