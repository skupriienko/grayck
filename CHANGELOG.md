# Changelog

## [0.1.0] - 2026-12-28

### Added

- Initial standalone OSS release of `grayck` (Black-and-White Code compiler and gray-zone verifier).
- `ast_nodes`: Frozen `slots=True` AST dataclasses (`Term`, `ExceptBranch`, `DeonticRule`, `CanonicalFormula`, `GrayTokenDiagnostic`, `FlipWitness`, `PartitionReport`, `CompilationResult`, `GrayCodeError`).
- `lexicon`: Idempotent multilingual `QuotientLexicon` across 13 languages, deterministic Markdown `GlossaryMiner`, and Damerau-Levenshtein canonical advisor.
- `rust_core`: JSON-over-stdio bridge to the Pure Safe Rust (`#![forbid(unsafe_code)]`) `grayck-worker` binary with 1:1 bit-for-bit pure-Python fallback (packed bitset for `m <= 16` and hash-consed ROBDD for `17 <= m <= 64`).
- `compiler`: Regenerative deontic interlingua compiler (`compile_to_csi`) with deterministic anaphora resolution, gray-token linting, idempotent canonical CNL projection (`P(P(x)) == P(x)`), and `converge_chain`.
- `partition`: Total 2-color Boolean partition checker with sibling-conflict witnesses, vacuous-branch detection, minimal Hamming-1 `FlipWitness` synthesis, and truth-table generator (`m <= 8`).
- `codegen`: Deterministic Python 3.10+, `#![forbid(unsafe_code)]` Rust, and Hamming-1 pytest suite generators.
- `contract`: `@bwc_contract` decorator attaching compiled AST metadata, truth tables, code emitters, and `.bwc_verify()` boundary verification.
- `cli`: `grayck` and `bwc` CLI entrypoints (`compile`, `lint`, `verify`, `codegen`, `converge`, `learn-glossary`, `benchmark`).
- `mcp_server`: 6-tool zero-dependency Stdio JSON-RPC 2.0 MCP server (`grayck-mcp`).
