"""Pure Safe Rust worker bridge with 1:1 pure-Python fallback."""

from __future__ import annotations

from .bridge import (
    canonicalize_text,
    fnv1a_64,
    scan_text,
    sha256_hex,
    verify_partition,
    worker_ping,
)
from .worker import call_worker, find_worker_binary

__all__ = [
    "call_worker",
    "canonicalize_text",
    "find_worker_binary",
    "fnv1a_64",
    "scan_text",
    "sha256_hex",
    "verify_partition",
    "worker_ping",
]
