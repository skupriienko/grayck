# grayck

[![Version: 0.1.0](https://img.shields.io/badge/version-0.1.0-blue.svg)](CHANGELOG.md)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0%20(pure%20stdlib)-10b981.svg)](#installation)
[![Rust: Safe Core](https://img.shields.io/badge/rust-%23!%5Bforbid(unsafe__code)%5D-orange.svg)](docs/ARCHITECTURE.md)
[![Types: Mypy Strict](https://img.shields.io/badge/types-mypy%20strict-blue.svg)](https://mypy-lang.org/)

**`grayck`** (Deterministic deontic rule compiler) compiles natural-language normative rules and nested exceptions into an idempotent canonical deontic AST (`P(P(x)) = P(x)`), lints ambiguous gray tokens, proves total binary Boolean partitioning up to 64 variables (packed `u64` bitset + hash-consed ROBDD), synthesizes Hamming-distance-1 (`HD = 1`) `pytest` flip-tests via `@rule_contract`, and runs with zero third-party dependencies plus an optional `#![forbid(unsafe_code)]` Pure Safe Rust worker and 6-tool Stdio MCP server.

---

## The Problem: Multi-Hop Semantic Drift and "Gray Zones"

Natural-language rules with nested exceptions ("You pay for repairs, except in the garden, except in winter") fail in two predictable ways:

1. **Multi-hop LLM / translation drift ("Telephone Game" collapse):** Passing a rule through paraphrases or 20-language translation chains mutates vocabulary (`flat -> residence -> apartment`, `problem -> worry -> stumbling block`) and drops inner exception guards.
2. **Gray-zone ambiguity & silent code divergence:** Unquantified hedges (`usually`, `fast`), orphan pronouns (`it`), contradictory sibling exceptions, vacuous branches, and hand-written `if/else` code that forgets an inner exception ship undetected to production.

`grayck` acts as a deterministic Schmitt trigger at specification and agent handoff boundaries. Every paraphrase and cross-lingual rewording collapses onto **one canonical deontic formula and one SHA-256 fixed point**:

```text
  Original (EN):   "Say you rent a flat with a small garden. Your contract says you pay
                    for repairs, except in the garden, where the landlord pays, except
                    in winter, when the garden is your problem again."

  20-Lang Drift A: "Suppose you have rented a residence with a small garden. The agreement
                    states that only you will bear the repair expenses, only the garden's
                    expenses will be borne by the owner, though in winter it will become
                    your worry again."

  20-Lang Drift B: "Let's assume you rent an apartment with a small garden. According to
                    the contract, you specifically pay the repair costs, excluding the
                    garden portion, which the landlord pays; however, when winter comes,
                    the garden becomes a stumbling block for you again."

  Ukrainian (UK):  "Prypustymo, vy orenduyete kvartyru z nevelykym sadom..." (native Cyrillic)
                                         |
                                         v  grayck.compile_to_csi()
  Canonical AST:   HYPOTHETICAL(rent(you, flat[garden(small)])) ^
                   OBLIGATION(pay(you, repairs),
                     EXCEPT(garden, pay(landlord),
                       EXCEPT(winter, responsible(you, garden))))
  SHA-256 Digest:  39eb16d498852539b501e408604d72e8a13ffbaa17047e8efd24c71953c3fbd5
  Fixed Point:     compile_to_csi(res.canonical_cnl).sha256 == res.sha256   (100% P(P(x)) == P(x))
  Binary Proof:    total_partition=True, conflicts=0, vacuous=[], positive=0.75, negative=0.25, HD=1 flips=2
```

---

## Quickstart (`@rule_contract`)

Bind a prose specification directly to a live Python function, prove total binary partitioning, catch missing exception branches with minimal `HD = 1` counterexamples, and emit standalone `pytest` or Rust code:

```python
from grayck import GrayCodeError, compile_to_csi, rule_contract

SPEC = (
    "Say you rent a flat with a small garden. Your contract says you pay for repairs, "
    "except in the garden, where the landlord pays, except in winter, "
    "when the garden is your problem again."
)

@rule_contract(SPEC, positive_value="tenant", negative_value="landlord", verify_on_decorate=True)
def who_pays(*, garden: bool = False, winter: bool = False) -> str:
    if garden and not winter:
        return "landlord"
    return "tenant"

assert who_pays.rule_verify()["verified"] is True
assert len(who_pays.rule_table()) == 4
print(who_pays.rule_emit_pytest(module_name="rental_rules"))

# A buggy implementation that forgets the inner winter exception fails immediately:
@rule_contract(SPEC, positive_value="tenant", negative_value="landlord")
def buggy_who_pays(*, garden: bool = False, winter: bool = False) -> str:
    return "landlord" if garden else "tenant"

try:
    buggy_who_pays.rule_verify()
except GrayCodeError as err:
    # Exact minimal HD=1 counterexample:
    # {'state': {'garden': True, 'winter': True}, 'expected': 'tenant', 'actual': 'landlord'}
    print(err.counterexample)
```

---

## Installation

`grayck` requires Python `>= 3.10` with **zero third-party runtime dependencies** (`dependencies = []`).

```bash
# Pure-Python zero-dependency installation
pip install -e .

# Optional: build the Pure Safe Rust worker (#![forbid(unsafe_code)], zero external crates)
cargo build --release --manifest-path rust/Cargo.toml
```

When `rust/target/release/grayck-worker` is built (or pointed to via `GRAYCK_WORKER_BIN`), `grayck` accelerates scanning and partition verification automatically while preserving bit-for-bit 1:1 parity with `--force-python`.

---

## CLI Usage (`grayck`)

`grayck` exposes 7 deterministic subcommands with `--json`, `--strict`, `--scope auto|normative|strict`, `--glossary`, and `--force-python`:

```bash
# 1. Compile prose to canonical AST, SHA-256 digest, canonical CNL, and partition summary
grayck compile "Services must encrypt payloads, except on loopback, unless audit_mode is enabled." --json

# 2. Lint for gray tokens (GRAY-HEDGE, GRAY-ANAPHORA) and security markers (BiDi, null byte, shell)
grayck lint "Requests usually finish fast. It must retry." --scope strict --strict --json

# 3. Verify binary partition completeness, sibling conflicts, vacuous branches, and HD=1 witnesses
grayck verify "Users may read documents, except in secrets, except when role is admin." --table

# 4. Generate typed Python, Pure Safe Rust (#![forbid(unsafe_code)]), or Hamming-1 pytest suites
grayck codegen "Users may read documents, except in secrets, except when role is admin." --lang python
grayck codegen "Users may read documents, except in secrets, except when role is admin." --lang rust
grayck codegen "Users may read documents, except in secrets, except when role is admin." --lang pytest

# 5. Check multi-hop semantic fixed-point convergence across paraphrases or translations
grayck converge --anchor "Spec A" --candidate "Paraphrase B" --candidate "Translation C" --json

# 6. Deterministically mine QuotientPins from Markdown glossaries / RFC tables
grayck learn-glossary --file GLOSSARY.md --json

# 7. Run built-in compiler, bitset (12-var), and ROBDD (24-var) self-benchmark
grayck benchmark --vars 24 --json
```

---

## Stdio MCP Server (`grayck-mcp`)

`grayck-mcp` is a zero-dependency Stdio JSON-RPC 2.0 MCP server exposing **6 strict-schema tools** (`additionalProperties: false`) for AI coding agents and multi-agent pipelines:

| Tool | Purpose |
| :--- | :--- |
| `grayck_compile` | Compile prose into canonical deontic AST, SHA-256 digest, canonical CNL, and partition summary |
| `grayck_lint` | Scan for security flags (`null_byte`, `bidi_control`, `shell_injection`), normative scope, and gray tokens |
| `grayck_verify_partition` | Prove total binary partitioning, sibling conflict freedom, non-vacuity, and `HD = 1` witnesses (`<= 64` vars) |
| `grayck_codegen` | Emit deterministic Python, Pure Safe Rust (`#![forbid(unsafe_code)]`), or `HD = 1` `pytest` suites |
| `grayck_converge` | Verify multi-hop `P(P(x)) = P(x)` convergence between an anchor rule and candidate paraphrases/translations |
| `grayck_learn_glossary` | Mine reusable `QuotientPin` mappings from Markdown glossaries and RFC tables |

```bash
# Run deterministic 6-tool JSON-RPC 2.0 self-test
grayck-mcp --self-test

# Example JSON-RPC 2.0 call over stdio
printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"grayck_verify_partition","arguments":{"text":"Services must encrypt payloads, except on loopback, unless audit_mode is enabled.","include_table":true}}}\n' | grayck-mcp
```

---

## Real-World Benchmarks (Rust vs Pure Python)

Measured on a **9.478 MB real-world multi-source corpus** (29 Markdown publications across NIST AI/CSF/Zero Trust/FIPS/SSDF, OWASP LLM Top 10, EU JRC/EPRS, IETF RFC 9000/9499, and Ukrainian technical/encyclopedic archives; **91,059 paragraphs**, **4,011 mined glossary pins**, **2,014 normative clauses**, **100.00% `P(P(x)) = P(x)` idempotence**, **0 crashes**, **0 Rust-vs-Python parity mismatches**, **95.93% false-positive noise reduction** under `--scope auto`, and **1 real hidden BiDi control caught**), plus a **12-language Wikipedia convergence suite** (EN, UK, DE, FR, ES, PL, JA, ZH, AR, FI, TR, EU across 3 Wikipedia topics: 100% cross-lingual SHA-256 convergence and Rust/Python parity).

### Large-Corpus Full-File Scan Throughput (29 Files, 9.478 MB)

| Engine | Wall Time (s) | Throughput | Speedup vs Python | 1:1 Parity Mismatches |
| :--- | ---: | ---: | ---: | ---: |
| **Rust `grayck-worker` (persistent stdio stream)** | **1.0824 s** | **8.76 MB/s** | **13.62x** | **0 / 29** |
| **Rust `grayck-worker` (oneshot subprocess / file)** | **1.2899 s** | **7.35 MB/s** | **11.43x** | **0 / 29** |
| **Pure-Python fallback (`force_python=True`)** | 14.7393 s | 0.64 MB/s | 1.00x | baseline |

### Dual-Tier Binary Partition Prover Latency (2 to 64 Variables)

| Workload | Tier | State Space | BDD Nodes | `HD=1` Witnesses | Rust Native (`grayck_core`) | Rust Worker (stdio IPC) | Pure-Python Fallback |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **2-var (2 exc)** | `bitset` | `4` | 0 | 2 | `< 5 us` | `99.5 us` | `32.8 us` |
| **16-var (6 exc)** | `bitset` | `65,536` | 0 | 6 | -- | `717.4 us` | `835.1 us` |
| **24-var (8 exc)** | `robdd` | `16.78M` | 258 | 8 | **`127.1 us`** | `871.0 us` | `1,009.4 us` |
| **40-var (13 exc + 1 vacuous)** | `robdd` | `1.10T` | 706 | 12 | **`346.6 us`** | `2,043.5 us` | `3,178.5 us` |
| **64-var (8 exc)** | `robdd` | `1.84e19` | 298 | 8 | -- | `1,572.7 us` | `1,184.4 us` |
| **64-var (2 exc)** | `robdd` | `1.84e19` | 71 | 2 | **`36.3 us`** | `552.7 us` | `209.6 us` |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full methodology, per-group corpus tables, and AIAG-VDA FMEA controls.

---

## 10-Dimension Competitive Comparison Matrix

`grayck` occupies an unoccupied engineering wedge: **turning prose-specified Boolean exception rules (`<= 64` guards) into provably complete, drift-immune, auto-tested Python and Rust code with zero external dependencies.** No existing competitor scores "Yes" on more than 3 of the 10 dimensions below:

| Dimension | `grayck` | Catala | L4 | AWS Cedar | OPA Rego | OpenFGA | Attempto ACE | Dafny / Lean 4 | DSPy / Outlines / NeMo Guardrails |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Natural-Language De-Lexicalization** | **Yes** | No | Partial | No | No | No | **Yes** | No | Partial |
| **2. Gray-Token / Anaphora Lint** | **Yes** | No | No | No | No | No | Partial | No | No |
| **3. Defeasible Exception Priority** | **Yes** | **Yes** | **Yes** | Partial | Partial | Partial | No | Partial | No |
| **4. Binary Completeness & Conflict Prover** | **Yes** | Partial | Partial | **Yes** | No | No | Partial | **Yes** | No |
| **5. Vacuous-Branch Detection** | **Yes** | Partial | Partial | **Yes** | Partial | No | No | Partial | No |
| **6. Auto `HD = 1` Flip-Test Synthesis** | **Yes** | No | No | Partial | No | No | No | No | No |
| **7. Zero-Dep Python + Safe Rust Parity** | **Yes** | No | No | Partial | No | No | No | No | No |
| **8. Inline `@rule_contract` Python Decorator** | **Yes** | No | No | No | No | No | No | Partial | Partial |
| **9. Multi-Hop Drift Immunity (`P^2 = P`)** | **Yes** | No | No | No | No | No | Partial | No | No |
| **10. Native Agentic MCP Compiler Server** | **Yes** | No | No | Partial | Partial | Partial | No | Partial | Partial |

**Why `grayck` Wins Its Wedge:**
- **No DSL tax:** Ingests natural-language normative clauses directly instead of requiring OCaml/OPAM (Catala), Haskell/ASP (L4), Prolog (APE), or bespoke policy stores (Cedar/Rego/OpenFGA) before analysis can run.
- **Exact verification without SMT baggage:** Dual-tier packed `u64` bitset (`<= 16` vars) + hash-consed ROBDD (`17..64` vars) proves sibling conflict-freedom, vacuity, and exact state fractions in sub-millisecond time without external Z3/`cvc5` binaries.
- **Prose-to-code-to-test closure:** `@rule_contract` verifies live Python implementations against synthesized DO-178C MC/DC-style `HD = 1` flip witnesses, while `grayck-mcp` enforces `P(P(x)) = P(x)` fixed-point convergence across multi-agent LLM hops.

See [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md) for deep-dive profiles of all 7 competitor categories, 2024-2026 peer-reviewed/arXiv citations (POPL, ICFP, OOPSLA, MLSys, CAV 2026), and contrarian risk analysis.

---

## When NOT to Use

Choose a specialized tool instead of `grayck` when your primary requirement falls outside finite Boolean exception hierarchies (`<= 64` guards):

- **Numeric statutory tax, payroll, or currency rounding arithmetic:** Use **Catala** (native decimal money/date types, multi-article statutory scopes, `F*`-verified compiler passes).
- **Cloud-scale RBAC/ABAC authorization or MCP gateway IAM:** Use **AWS Cedar** (`cedar-spec` Lean 4 proofs, `SymCC` SMT analysis, `cedar-for-agents`).
- **Kubernetes admission control, Terraform/IaC compliance, or schemaless JSON policies:** Use **OPA Rego** (and **Regal** linter).
- **Multi-tenant relationship graphs (millions of Zanzibar tuples):** Use **OpenFGA**.
- **Unbounded arithmetic, distributed protocols, concurrency, or machine-checked proofs:** Use **Lean 4**, **Dafny**, **Coq / Rocq**, or **TLA+**.
- **LLM token-level JSON Schema/CFG logit masking, prompt optimization, or runtime PII/jailbreak filtering:** Use **Outlines**, **XGrammar**, **`llguidance`**, **DSPy**, or **NVIDIA NeMo Guardrails**.
- **Temporal multi-party legal deadlines/reparations or massive documentation style-guide linting:** Use **L4 / Natural4** or **Vale / ASD-STE100**.

---

## Documentation and Verification

- [Architecture & Mathematical Specification](docs/ARCHITECTURE.md) -- Quotient lexicon algebra, ROBDD prover, `HD = 1` witness synthesis, full benchmarks, and AIAG-VDA FMEA.
- [Competitive Landscape & Academic Research](docs/COMPETITIVE_RESEARCH.md) -- 7 competitor categories, 10-dimension matrix, and 45 primary sources.
- [Agent Skill Reference](SKILL.md) -- Compact operational guide for AI agents.

```bash
# Run full Python 5-tier verification suite + Rust kernel suite
pytest -q tests
ruff check src tests examples
mypy --strict src/grayck
bandit -q -r src
cargo test --manifest-path rust/Cargo.toml
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
grayck-mcp --self-test
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
