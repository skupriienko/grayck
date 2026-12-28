---
name: grayck
description: Compile natural-language rules and contracts into canonical deontic predicate ASTs, lint gray zones (unquantified hedges and orphan anaphora), prove total binary Boolean partitions (packed bitset <= 16 vars, hash-consed ROBDD <= 64 vars), emit Python/Rust/pytest code, and verify @rule_contract functions via CLI, Python API, or Stdio MCP server.
---

# grayck

`grayck` (Deterministic deontic rule compiler) eliminates gray zones and multi-hop semantic drift from natural-language contracts, access policies, and compliance rules. It compiles prose into a canonical deontic predicate AST (`HYPOTHETICAL(...) ^ OBLIGATION(..., EXCEPT(...))`), proves total binary Boolean partitioning (`POSITIVE` vs `NEGATIVE`), synthesizes minimal Hamming-1 boundary flip witnesses, and emits deterministic Python, Pure Safe Rust (`#![forbid(unsafe_code)]`), and pytest suites.

Zero third-party Python runtime dependencies; optional Pure Safe Rust worker (`grayck-worker`) with 1:1 pure-Python fallback.

## When to Use

- Canonicalizing contractual or policy rules across paraphrases or multilingual translations (`P(P(x)) == P(x)` fixed-point SHA-256 convergence).
- Linting normative specs for unquantified scalar hedges (`GRAY-HEDGE`), orphan pronouns (`GRAY-ANAPHORA`), or unsafe control characters (`GRAY-SECURITY`).
- Verifying that nested defeasible exception hierarchies have zero sibling conflicts and zero vacuous branches (up to 64 Boolean guard variables).
- Binding Python functions directly to natural-language specs via `@rule_contract` and verifying every Hamming-1 exception boundary.
- Mining domain glossaries from Markdown docs into reusable `QuotientPin` tables.

## CLI Quick Reference (`grayck`)

```bash
# Compile natural language to canonical AST + SHA-256 + canonical CNL
grayck compile "Services must encrypt payloads, except on loopback, unless audit_mode is enabled." --json

# Lint for gray tokens (auto skips non-normative prose; strict checks everything)
grayck lint "Requests usually finish fast. It should retry." --scope strict --json

# Verify total binary Boolean partition, sibling conflicts, vacuous exceptions, and flip witnesses
grayck verify "Users may read documents, except in secrets, except when role is admin." --table

# Generate Python, Pure Safe Rust, or Hamming-1 pytest suite
grayck codegen "Users may read documents, except in secrets, except when role is admin." --lang python
grayck codegen "Users may read documents, except in secrets, except when role is admin." --lang rust
grayck codegen "Users may read documents, except in secrets, except when role is admin." --lang pytest

# Check multi-hop semantic convergence across paraphrases
grayck converge --anchor "Spec A" --candidate "Paraphrase B" --candidate "Paraphrase C" --json

# Mine quotient pins from a Markdown glossary
grayck learn-glossary --file GLOSSARY.md --json

# Benchmark bitset + ROBDD tiers
grayck benchmark --json
```

## Python API

```python
from grayck import (
    compile_to_csi,
    converge_chain,
    emit_pytest_suite,
    emit_python_function,
    emit_rust_function,
    rule_contract,
    verify_rule_partition,
)

spec = (
    "Say you rent a flat with a small garden. Your contract says you pay for repairs, "
    "except in the garden, where the landlord pays, except in winter, "
    "when the garden is your problem again."
)

res = compile_to_csi(spec)
assert compile_to_csi(res.canonical_cnl).sha256 == res.sha256

report = verify_rule_partition(res.formula.rule)
assert report.is_total_partition
assert not report.vacuous_exception_ids
assert report.positive_fraction == 0.75

@rule_contract(spec, positive_value="tenant", negative_value="landlord")
def who_pays(*, garden: bool = False, winter: bool = False) -> str:
    if garden and not winter:
        return "landlord"
    return "tenant"

verification = who_pays.rule_verify()
assert verification["verified"] is True
```

## Stdio MCP Server (`grayck-mcp`)

Run `grayck-mcp --self-test` to verify all 6 JSON-RPC 2.0 tools:

1. `grayck_compile` — Compile prose to canonical AST, SHA-256, CNL, and partition report.
2. `grayck_lint` — Scan for security flags, normative scope, replacements, and gray tokens.
3. `grayck_verify_partition` — Prove binary partition from prose or explicit DNF spec (up to 64 vars).
4. `grayck_codegen` — Emit Python, Rust (`#![forbid(unsafe_code)]`), or Hamming-1 pytest suite.
5. `grayck_converge` — Measure multi-hop fixed-point convergence across candidate paraphrases.
6. `grayck_learn_glossary` — Deterministically mine Markdown glossaries into `QuotientPin`s.
