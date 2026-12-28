"""grayck: Deterministic deontic interlingua compiler and binary Boolean partition verifier."""

from __future__ import annotations

__version__ = "0.1.0"

from .ast_nodes import (
    CanonicalFormula,
    CompilationResult,
    DeonticRule,
    ExceptBranch,
    FlipWitness,
    GrayCodeError,
    GrayTokenDiagnostic,
    PartitionReport,
    Term,
)
from .codegen import emit_pytest_suite, emit_python_function, emit_rust_function
from .compiler import compile_to_csi, converge_chain, render_canonical_cnl
from .contract import rule_contract
from .lexicon import (
    DEFAULT_LEXICON,
    DEFAULT_PINS,
    GlossaryMiner,
    QuotientLexicon,
    QuotientPin,
    damerau_levenshtein,
    suggest_canonical,
)
from .partition import (
    build_partition_spec,
    truth_table,
    verify_explicit_partition,
    verify_rule_partition,
)
from .rust_core import (
    canonicalize_text,
    find_worker_binary,
    fnv1a_64,
    scan_text,
    sha256_hex,
    verify_partition,
    worker_ping,
)

__all__ = [
    "DEFAULT_LEXICON",
    "DEFAULT_PINS",
    "CanonicalFormula",
    "CompilationResult",
    "DeonticRule",
    "ExceptBranch",
    "FlipWitness",
    "GlossaryMiner",
    "GrayCodeError",
    "GrayTokenDiagnostic",
    "PartitionReport",
    "QuotientLexicon",
    "QuotientPin",
    "Term",
    "__version__",
    "build_partition_spec",
    "canonicalize_text",
    "compile_to_csi",
    "converge_chain",
    "damerau_levenshtein",
    "emit_pytest_suite",
    "emit_python_function",
    "emit_rust_function",
    "find_worker_binary",
    "fnv1a_64",
    "render_canonical_cnl",
    "rule_contract",
    "scan_text",
    "sha256_hex",
    "suggest_canonical",
    "truth_table",
    "verify_explicit_partition",
    "verify_partition",
    "verify_rule_partition",
    "worker_ping",
]
