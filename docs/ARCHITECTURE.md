# grayck Architecture and Mathematical Specification

This document specifies the formal semantics, data structures, dual-tier Boolean verification algorithms, Rust-Python 1:1 parity contract, empirical benchmarks, and AIAG-VDA FMEA safety analysis of `grayck` (`v0.1.0`).

---

## 1. End-to-End Compiler Pipeline

`grayck` transforms natural-language or semi-structured normative rules into verified, drift-immune, executable binary deontic rules (`POSITIVE = 1`, `NEGATIVE = 0`) through seven deterministic stages:

```text
  Raw UTF-8 Prose / Multilingual Rule
                 |
                 v
  [Stage 1] Raw Security Byte Scanner (null_byte, bidi_control, shell_injection)
                 |
                 v
  [Stage 2] Idempotent Text Canonicalizer (strip controls, CRLF->LF, whitespace)
                 |
                 v
  [Stage 3] Quotient Lexicon Projection pi (Longest-Match-First Unicode/CJK Trie)
                 |
                 v
  [Stage 4] Normative Scope Guard (--scope auto|normative|strict) & GrayToken Linter
                 |     - GRAY-HEDGE (unquantified scalar hedges, > 2 tokens from bound)
                 |     - GRAY-ANAPHORA (clause-initial bare pronouns without antecedent)
                 |     - Damerau-Levenshtein (<= 2) canonical typo advisor
                 v
  [Stage 5] Defeasible Deontic Parser -> Frozen CanonicalFormula AST + SHA-256
                 |     - HYPOTHETICAL(premise) ^ MODALITY(action, EXCEPT(g, a, ...))
                 |     - Canonical CNL renderer satisfying P(P(x)) == P(x)
                 v
  [Stage 6] Dual-Tier Binary Boolean Partition Prover (m <= 64 variables)
                 |     - Tier A (m <= 16): Packed u64 BitSet (2^m states)
                 |     - Tier B (17 <= m <= 64): Hash-Consed ROBDD (UniqueTable + Cache)
                 |     - Sibling conflict proof, vacuous branch detection,
                 |       exact positive/negative measure, HD=1 FlipWitness synthesis
                 v
  [Stage 7] Targets: Python / Rust (#![forbid(unsafe_code)]) / pytest / @rule_contract / MCP
```

---

## 2. Quotient De-Lexicalization (`pi`) and Fixed-Point Convergence (`P(P(x)) = P(x)`)

### 2.1 Quotient Lexicon Algebra

Let `Sigma*` be the set of UTF-8 strings and let `L = {(a_i, c_i)}` be a finite set of alias-to-canonical mappings (`QuotientPin`s) spanning paraphrases and multiple languages (13 built-in languages in `DEFAULT_PINS`, extensible via `QuotientLexicon.with_pins()` or `GlossaryMiner`).

Before compiling the lookup automaton (regex in `src/grayck/lexicon.py`; longest-match-first Unicode/CJK Trie in `rust/src/scanner.rs` and `src/grayck/rust_core/fallback.py`), `grayck` normalizes `L` into an idempotent mapping `pi_0`:

1. **Transitive Closure Resolution:** Any alias chain `a -> b -> c` is collapsed directly to `a -> c` with cycle detection (bounded at 16 hops) so multi-step rewrites complete in a single pass.
2. **Canonical-Domain Disjointness:** Let `Canon(pi_0)` be the set of all word tokens occurring inside any canonical target `c_i`. Every alias `a in Canon(pi_0)` is pruned from `Dom(pi_0)`. Thus:
   ```text
   Dom(pi_0) INTERSECT Canon(pi_0) = EMPTY
   ```
3. **Longest-Match-First Boundary Matching:** At each character index `i`, the Trie selects the longest matching alias `a in Dom(pi_0)` respecting script-aware word boundaries:
   - For non-CJK alphanumeric characters, left and right boundaries require non-word neighbors (`!(ch.isalnum() || ch == '_')`).
   - For CJK codepoints (`U+3040..U+30FF`, `U+3400..U+4DBF`, `U+4E00..U+9FFF`, `U+F900..U+FAFF`), boundary lookarounds are relaxed so unspaced Japanese and Chinese clauses project cleanly.

**Theorem 2.1 (Projection Idempotence).** Because `Dom(pi_0)` and `Canon(pi_0)` are disjoint and replacement is deterministic longest-match-first, the induced string projection `pi: Sigma* -> Sigma*` satisfies:

```text
forall x in Sigma*:  pi(pi(x)) = pi(x)
```

### 2.2 Canonical Text Normalization

`canonicalize_text(x)` executes three linear `O(N)` passes:
1. Strip null bytes (`0x00`) and Unicode BiDi controls (`U+200E`, `U+200F`, `U+202A..U+202E`, `U+2066..U+2069`); normalize `CRLF` and lone `CR` to `LF`.
2. Collapse consecutive horizontal whitespace (`' '`, `'\t'`, `U+00A0`) to a single ASCII space; trim trailing line spaces; strip single spaces immediately preceding `,`, `.`, `;`, `!`, `?`.
3. Collapse 3 or more consecutive newlines to 2 newlines; trim outer whitespace.

Every pass is a contractive normal form, guaranteeing `canonicalize_text(canonicalize_text(x)) = canonicalize_text(x)` for all UTF-8 inputs (verified by Hypothesis property tests and 91,059/91,059 real-world paragraphs).

### 2.3 Compiler Fixed-Point Property (`P(P(x)) = P(x)`)

Let `C(x) = compile_to_csi(x)` produce a frozen `CanonicalFormula` AST, an ASCII canonical formula string `F(x)`, a FIPS 180-4 digest `H(x) = SHA-256(F(x))`, and a Controlled Natural Language rendering `R(x) = render_canonical_cnl(AST(x))`.

To guarantee strict round-trip convergence even on messy real-world technical prose, the parser enforces two structural invariants:
- **Reserved Term Filtering:** Grammatical articles (`the`, `a`, `an`), deontic modals (`must`, `shall`, `may`, `not`), and exception connectives (`except`, `unless`, `however`, `though`, `although`, `yet`) are excluded from raw `Term` predicates and arguments in `_parse_action_term` and `_parse_premise`, preventing rendered CNL from re-triggering article stripping or spurious clause splits on pass 2.
- **Reserved Guard Prefixing:** Any guard atom colliding with a reserved connective/article is deterministically prefixed (`g_<atom>`) in `_canonicalize_guard_atom`.
- **Single-Pass Modality Header Consumption:** Explicit CNL headers (`Obligation:`, `Prohibition:`, `Permission:`) terminate attribution stripping immediately so inner terms are never over-stripped.

**Theorem 2.2 (Compiler Idempotence).** Define the end-to-end projection `P(x) = R(C(x))`. Then for all valid UTF-8 inputs `x`:

```text
F(C(P(x))) = F(C(x))   and   SHA-256(F(C(P(x)))) = SHA-256(F(C(x)))
```

Empirically verified at **100.00% (`2,014 / 2,014`)** across every normative paragraph detected in a 9.48 MB multi-source technical and encyclopedic corpus, plus 100% across 12-language Wikipedia rules and SplitMix64 fuzzing.

### 2.4 GlossaryMiner and Damerau-Levenshtein Advisor

- **`GlossaryMiner.learn_glossary_from_markdown(md)`** deterministically mines `QuotientPin`s from four Markdown idioms without LLMs or external dependencies:
  1. Markdown glossary tables (`| Canonical | Alias1, Alias2 |`),
  2. RFC-2119 style parenthetical definitions (`**MUST** (REQUIRED, SHALL): ...`),
  3. Bold parenthetical alias headers (`**Term (alias1, alias2)** - ...`), and
  4. Bilingual/synonym dash definitions (`**Canonical** - **Translation / Alias**`).
- **`suggest_canonical(token, lexicon, max_distance=2)`** computes exact Optimal String Alignment (restricted Damerau-Levenshtein) edit distance over Unicode scalar values (handling adjacent transpositions like `graden -> garden` at distance 1) with deterministic lexicographical tie-breaking.

---

## 3. GrayToken Borrow-Checker and Normative Scope Guard

Natural-language specifications fail before logic verification begins when authors introduce unquantified hedges or dangling pronouns. `grayck` applies a deterministic borrow-checker discipline to prose:

### 3.1 Security Pre-Scan (`GRAY-SECURITY`)

Executed on raw pre-canonicalization bytes so stripped control characters cannot evade detection:
- `null_byte`: presence of `0x00`.
- `bidi_control`: Unicode bidirectional override/isolate characters (`U+200E`, `U+200F`, `U+202A..U+202E`, `U+2066..U+2069`, Trojan Source CVE-2021-42574 vector).
- `shell_injection`: non-empty `$(...)` command substitution, word-bounded `bash -c` / `sh -c`, or single-line backticks containing shell pipelines, redirections, `/bin/`, `/etc/passwd`, or known shell command invocations -- while deliberately sparing benign Markdown inline code identifiers such as `` `audit_mode` `` and fenced code blocks (` ``` `).

### 3.2 Borrow-Checker Rules for Hedges and Anaphora

1. **`GRAY-HEDGE` (Unpinned Scalar):** Any scalar hedge word (`usually`, `mostly`, `soon`, `fast`, `reasonable`, `approximately`, `roughly`, `generally`, `often`, `sometimes`, plus multilingual Ukrainian equivalents) is rejected unless a token containing an ASCII digit appears within `<= 2` word tokens in the **same sentence** (decimal literals such as `3.14` count as a single numeric token, preventing off-by-one window drift).
   - Valid (pinned): `"Services must respond usually within 200 ms."` (`200` is 2 tokens from `usually`).
   - Invalid (`GRAY-HEDGE`): `"Services must usually respond fast."` (distance > 2 or absent).
2. **`GRAY-ANAPHORA` (Dangling Reference):** Clause-initial bare pronouns (`it`, `this`, `that`, `they`, `these`, `those`, plus multilingual equivalents) are flagged as unowned references unless the compiler's single-antecedent scope resolver binds the pronoun deterministically to a unique active exception guard (for example, resolving `"in winter it will become your worry again"` -> `garden` when `active_antecedents == ["garden"]`).

### 3.3 Normative Scope Guard (`--scope auto|normative|strict`)

Linting narrative documentation or encyclopedic prose with strict deontic rules produces massive false-positive noise. `grayck` gates gray-token linting through a deterministic scope guard:
- `--scope auto` (default): scans for normative modality markers (`must`, `shall`, `except`, `unless`, `prohibited`, `forbidden`, `required`, `contract`, `agreement`, `obligation`, `pay`, `responsible`, `policy`, `prohibition`, `permission`, plus Ukrainian equivalents). Gray-token lint fires **only** if `is_normative == True`.
- `--scope normative`: forces `is_normative = True` and lints the document as a contract/policy.
- `--scope strict`: lints all clauses unconditionally regardless of modality markers.

On the 9.48 MB real-world corpus (91,059 paragraphs), `--scope auto` reduces gray-token alerts from **4,124** (`--scope strict`) to **168** -- a **95.93% false-positive noise reduction** while keeping 100% coverage on normative rules.

---

## 4. Dual-Tier Binary Boolean Partition Prover (`<= 64` Variables)

### 4.1 Formal Exception-Tree Semantics

A compiled `DeonticRule` (or explicit DNF specification) defines:
- Boolean guard variables `X = (x_0, ..., x_{m-1})` with `0 <= m <= 64`,
- Root polarity `p_root in {0, 1}` (`0 = NEGATIVE`, `1 = POSITIVE`),
- A finite acyclic forest of exception nodes `E = {e_1, ..., e_k}`, each with optional `parent(e) in E U {root}`, Disjunctive Normal Form guard `guard(e)` over literals `{+v, -v}`, and declared polarity `pol(e) in {0, 1}`.

First, `validate_and_build_tree` checks `m <= 64`, binary polarities, unique IDs, literal bounds `1 <= |lit| <= m`, valid parent references, and acyclicity via BFS topological order `topo`.

**Top-Down Activation (`active`):** For each exception `e` in topological order:
```text
active(e) = guard(e)                     if parent(e) = root
active(e) = active(parent(e)) & guard(e) otherwise
```

**Bottom-Up Effective Polarity and Exact Sibling Conflict (`eff`, `conflict`):**
For any node `u` (exception or root) with own polarity `p_u` and ordered children `C(u) = [c_1, ..., c_r]`, initialize `seen = FALSE`, `kid_pol = FALSE`, `conflict_u = FALSE`. For each `c in C(u)`:
```text
overlap    = seen & active(c)
disagree   = overlap & (kid_pol XOR eff(c))
conflict_u = conflict_u | disagree
kid_pol    = ITE(active(c), eff(c), kid_pol)
seen       = seen | active(c)
```
Finally:
```text
eff(u) = ITE(seen, kid_pol, const(p_u))
```

Accumulating across all nodes `u in E U {root}`:
```text
total_conflict = OR_{u} conflict_u
has_sibling_conflict = (total_conflict != FALSE)
is_total_partition   = !has_sibling_conflict
```

**Key Semantic Property:** Two overlapping sibling exceptions `c_i` and `c_j` conflict **if and only if** there exists a state `s` where both are active AND their effective subtrees produce **opposite** polarities (`eff(c_i)(s) != eff(c_j)(s)`). Overlapping siblings that agree on polarity (`0` vs `0` or `1` vs `1`) produce zero conflict and remain a valid total binary partition. Whenever `has_sibling_conflict == True`, `grayck` extracts the lexicographically minimal `conflict_witness` state `s* in total_conflict`.

**Exact Semantic Vacuity (`diff_e`):**
For each exception `e in E`, recompute `root_without(e)` by skipping `e` along the ancestor chain `parent(e) -> ... -> root` while reusing unchanged sibling/descendant subtrees:
```text
diff(e) = active(e) & (root_eff XOR root_without(e))
```
Exception `e` is **semantically vacuous** (dead code / unreachable / redundant polarity / completely shadowed by children or siblings) iff `diff(e) == FALSE`. Every vacuous ID is collected into `vacuous_exception_ids`.

**Exact State-Space Measure (`positive_fraction`, `negative_fraction`):**
```text
positive_fraction = |{ s in {0,1}^m : root_eff(s) = 1 }| / 2^m
negative_fraction = 1.0 - positive_fraction
```

### 4.2 Dual-Tier Execution Strategy

| Tier | Variable Range | State Space | Data Structure | Complexity / Properties |
| :--- | :--- | :--- | :--- | :--- |
| **Tier A (`bitset`)** | `0 <= m <= 16` | `1 .. 65,536` states | Packed `Vec<u64>` (`1 .. 1024` words, MSB-first var order) | Exact word-parallel bitwise ops (`&`, `|`, `^`, `ITE`, `count_ones`, `trailing_zeros`). Zero BDD overhead (`bdd_nodes = 0`). |
| **Tier B (`robdd`)** | `17 <= m <= 64` | `131,072 .. 1.84e19` states | Hash-consed ROBDD (`UniqueTable`, `ite_cache`, `not_cache`, `restrict_cache`) | Canonical Bryant ROBDD (`FALSE = 0`, `TRUE = 1`, `mk(var, low, high)` enforces `low != high`). Exact `sat_fraction` via `0.5*P(low) + 0.5*P(high)` memoized DAG walk. Zero external SMT solver. |

Both tiers share identical variable ordering (`x_0` = MSB / top BDD variable, `x_{m-1}` = LSB / bottom BDD variable) and identical lexicographical `first_set_bit` / `any_sat` tie-breaking (preferring `False` for all decision and don't-care variables). Hypothesis differential tests (`test_bitset_and_robdd_exact_equivalence`) and Rust `cargo test` (`test_16_var_bitset_vs_robdd_exact_parity`) verify 100% bit-for-bit equivalence between Tier A and Tier B across all outputs including exact `FlipWitness` maps.

---

## 5. Hamming-Distance-1 (`HD = 1`) Flip-Witness Synthesis

In safety-critical testing (DO-178C Level A Modified Condition/Decision Coverage, MC/DC), proving that an exception rule is truly active requires an adjacent state pair `(s0, s1)` differing in **exactly one** Boolean guard variable `v` (`HD(s0, s1) = 1`) that flips the global decision (`root_eff(s0) != root_eff(s1)`).

For every non-vacuous exception `e` (`diff(e) != FALSE`), `grayck` computes Boolean derivatives (Shannon cofactors):
```text
d(root_eff)/dx_v = root_eff|_{x_v=0} XOR root_eff|_{x_v=1}
d(active(e))/dx_v = active(e)|_{x_v=0} XOR active(e)|_{x_v=1}
```
and extracts the minimal witness across three prioritized phases:
1. **Phase 1 (Guard Toggle):** For `v in vars(guard(e))`, search `cand = diff(e) & d(root_eff)/dx_v & d(active(e))/dx_v`.
2. **Phase 2 (Ancestor/Scope Toggle):** For `v in 0..m`, search `cand = diff(e) & d(root_eff)/dx_v & d(active(e))/dx_v`.
3. **Phase 3 (General Decision Toggle):** For `v in 0..m`, search `cand = diff(e) & d(root_eff)/dx_v`.

In Tier B (ROBDD), `s1 = any_sat(cand)` runs in `O(m)` time down the reduced DAG, and `s0` flips bit `v` of `s1`. In Tier A (bitset), `s1` is the lowest set bit in `diff` whose neighbor `s0 = s1 ^ (1 << (m - 1 - v))` flips `root_eff` (and deactivates `active(e)` in Phases 1-2). The resulting `FlipWitness(exception_id, depth, flipped_var, base_state, flipped_state, polarity_before, polarity_after)` directly drives `emit_pytest_suite()` and `@rule_contract.rule_verify()`.

---

## 6. `@rule_contract` Behavioral Isomorphism and Code Generation

`@rule_contract(spec, positive_value=True, negative_value=False, strict=False, verify_on_decorate=False)` binds a natural-language specification directly to a Python implementation function `fn`:

1. At decoration time, `grayck` compiles `spec` to a `CanonicalFormula` and verifies its binary partition (`PartitionReport`), attaching `.rule_result`, `.rule_partition`, `.rule_sha256`, `.rule_formula`, `.rule_table()`, `.rule_emit_python()`, `.rule_emit_pytest()`, and `.rule_verify()`.
2. Under `strict=True`, decoration fails immediately with `GrayCodeError` if `spec` contains any gray tokens, security flags, sibling conflicts, or vacuous exceptions.
3. Calling `fn.rule_verify()` proves behavioral correspondence between `fn` and the compiled specification `root_eff`:
   - **Base-State Anchor:** Verifies `fn(all False) == expected(root_eff(all False))`.
   - **MC/DC Boundary Verification:** For every synthesized `HD = 1` `FlipWitness`, invokes `fn(base_state)` and `fn(flipped_state)` and proves both match `(polarity_before, polarity_after)` across the exact guard boundary.
   - **Exhaustive Truth-Table Isomorphism (`m <= 8`):** For compact contracts up to 8 variables (`<= 256` rows), checks `fn(s) == expected(root_eff(s))` on **every** state `s in {0, 1}^m`, establishing a total functional bijection between prose specification and live Python code.
   - On any divergence, `rule_verify()` raises `GrayCodeError` carrying the exact minimal `counterexample` dict (`context`, `state`, `expected`, `actual`, `expected_polarity`).

Code generation (`src/grayck/codegen.py`) emits three deterministic artifacts with keyword/identifier sanitization:
- **Python 3.10+ (`emit_python_function`):** Typed nested `if` evaluator matching AST precedence.
- **Pure Safe Rust (`emit_rust_function`):** `#![forbid(unsafe_code)]`, `#[must_use]`, `pub enum Decision { Negative, Positive }`.
- **Standalone pytest (`emit_pytest_suite`):** `test_<fn>_base_state` plus one `test_<fn>_flip_exc_<id>_depth_<d>_<var>` per `HD = 1` witness asserting `before == expected_before`, `after == expected_after`, and `before != after`.

---

## 7. Pure Safe Rust Kernel (`grayck-worker`) and 1:1 Python Parity

The optional Rust kernel (`rust/Cargo.toml`) enforces:
- `#![forbid(unsafe_code)]` across every crate and binary file (`lib.rs`, `canonical.rs`, `scanner.rs`, `bdd.rs`, `main.rs`),
- Zero external crate dependencies (custom `O(N)` zero-copy chunked JSON parser, FIPS 180-4 SHA-256, FNV-1a-64, `OnceLock`-cached Trie with ASCII first-char bitmap, packed `u64` bitset, hash-consed ROBDD),
- Newline-delimited JSON-over-stdio protocol supporting four ops: `ping`, `sha256`, `scan`, and `verify_partition`, invoked strictly with `shell=False`.

When `grayck-worker` is absent (or `--force-python` / `force_python=True` is requested), `src/grayck/rust_core/bridge.py` transparently routes every operation to `src/grayck/rust_core/fallback.py`, maintaining bit-for-bit 1:1 parity across SHA-256 digests, security flags, Unicode/CJK Trie replacements, decimal-aware gray-token offsets, bitset/ROBDD fractions, BDD node counts, and `HD = 1` flip witnesses.

---

## 8. Empirical Benchmarks and Real-World Corpus Calibration

### 8.1 Real-World Multi-Source Technical and Encyclopedic Corpus (29 Files, 9.478 MB)

Calibrated strictly read-only across 29 real-world Markdown publications spanning AI/ML risk standards and glossaries (NIST AI 100-3 / 100-2e2025 / 600-1, OWASP LLM Top 10 v2025, EU JRC/EPRS, OECD, Agentic AI 2026, Ukrainian AI glossaries), IT/cybersecurity & IETF specifications (NIST IR 7298r3 / CSF 2.0 / SP 800-207 Zero Trust / FIPS 203 ML-KEM / SP 800-61r3 / SP 800-190 / SP 800-218 SSDF, IETF RFC 9000 QUIC / RFC 9499 DNS, CNCF Security Whitepaper, KPI/KAI technical dictionaries), and Ukrainian encyclopedic reference archives:

| Corpus Group | Files | Size (MB) | Paragraphs Tested | `GlossaryMiner` Pins | Normative Clauses | Gray (`strict`) | Gray (`auto`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AI Standards & Glossaries | 10 | 1.450 | 17,937 | 0 | 719 | 948 | 73 |
| IT / NIST / IETF RFCs & Glossaries | 17 | 6.433 | 67,816 | 10 | 1,233 | 3,123 | 89 |
| Encyclopedic Letter Archive | 1 | 1.534 | 4,762 | 4,001 | 58 | 51 | 6 |
| Encyclopedic Thematic Anthology | 1 | 0.061 | 544 | 0 | 4 | 2 | 0 |
| **Total** | **29** | **9.478** | **91,059** | **4,011** | **2,014** | **4,124** | **168** |

**Key Calibration Outcomes:**
- **Canonicalization Idempotence (`P(P(x)) == P(x)`):** `91,059 / 91,059` (**100.00%**)
- **Compiler CNL Round-Trip Idempotence (`compile(canonical_cnl).sha256 == sha256`):** `2,014 / 2,014` (**100.00%**)
- **Crash Count:** `0`
- **Rust-vs-Python Full-File Parity Mismatches (all 29 files):** `0`
- **`--scope auto` False-Positive Noise Reduction:** **95.93%** (`4,124 -> 168`)
- **Live Security Scanner Catch:** Detected `1` hidden Unicode BiDi formatting control (`bidi_control`) in real-world publication text.

### 8.2 Rust `grayck-worker` vs Pure-Python Throughput (9.478 MB Corpus Scan)

Full-file scanning (`scope="auto"`, default multilingual Trie, security byte scan, text canonicalization, gray-token lint, SHA-256) across all 29 files (`9,938,763` bytes):

| Engine Mode | Wall Time (s) | Throughput (MB/s) | Speedup vs Python | Parity Mismatches |
| :--- | ---: | ---: | ---: | ---: |
| **Rust `grayck-worker` (persistent stdio stream)** | **1.0824** | **8.76 MB/s** | **13.62x** | **0 / 29** |
| **Rust `grayck-worker` (oneshot subprocess / file)** | **1.2899** | **7.35 MB/s** | **11.43x** | **0 / 29** |
| **Pure-Python fallback (`force_python=True`)** | 14.7393 | 0.64 MB/s | 1.00x | baseline |

### 8.3 Dual-Tier Partition Verification Latency (2 to 64 Variables)

Median latency in microseconds per verification call (`us/call`), exact BDD node counts, and `HD = 1` witnesses across both tiers (100% 1:1 output parity across all 6 workloads):

| Workload | Tier | State Space | BDD Nodes | `HD=1` Witnesses | Rust Native (`grayck_core`) | Rust Worker (stdio IPC) | Pure-Python Fallback | Native / Stream Speedup |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **2-var (2 exc)** | `bitset` | `4` | 0 | 2 | `< 5 us` | `99.5 us` | `32.8 us` | In-proc Python avoids pipe IPC |
| **16-var (6 exc)** | `bitset` | `65,536` | 0 | 6 | -- | `717.4 us` | `835.1 us` | **1.16x** (stream) |
| **24-var (8 exc)** | `robdd` | `16.78M` | 258 | 8 | **`127.1 us`** | `871.0 us` | `1,009.4 us` | **7.94x** (native) / **1.16x** (stream) |
| **40-var (13 exc + 1 vacuous)** | `robdd` | `1.10T` | 706 | 12 | **`346.6 us`** | `2,043.5 us` | `3,178.5 us` | **9.17x** (native) / **1.56x** (stream) |
| **64-var (8 exc)** | `robdd` | `1.84e19` | 298 | 8 | -- | `1,572.7 us` | `1,184.4 us` | JSON serialization of 8x64 witness maps dominates stdio IPC |
| **64-var (2 exc)** | `robdd` | `1.84e19` | 71 | 2 | **`36.3 us`** | `552.7 us` | `209.6 us` | **5.77x** (native) |

*Note on IPC Overhead:* In-process Rust (`grayck_core`, measured via `cargo test --release`) runs **5.8x to 9.2x faster** than Python on 24..64-variable ROBDDs. Over the newline-delimited JSON stdio pipe (`grayck-worker`), serializing/deserializing request payloads and wide 64-variable witness maps adds ~100-500 us per round-trip (and ~3.3 ms for cold oneshot process spawn), making persistent Rust streaming dominant for document scanning (**13.62x**) and dense verification (**1.56x** at 40 vars), while in-process Python stays ultra-fast (`32.8 us`) for tiny 2-variable contract checks.

### 8.4 12-Language Multilingual Wikipedia Convergence Suite

Verified in `tests/integration/test_corpus_and_wikipedia.py` across **12 typologically diverse languages** spanning 8 language families and scripts (**EN, UK, DE, FR, ES, PL, JA, ZH, AR, FI, TR, EU**) on 3 parallel CC-BY-SA 4.0 Wikipedia topics (*Lease / Landlord-Tenant Law*, *Deontic Logic*, and *Boolean Satisfiability Problem*):
- **Cross-Lingual Formula & SHA-256 Convergence:** **12 / 12 languages (100%)** converge onto the exact same canonical AST and SHA-256 digest per topic (`match_rate == 1.0`, `converged == True`).
- **Idempotence (`P(P(x)) == P(x)`):** **100%** across all native leads and canonical rules.
- **Binary Partition Determinism:** **12 / 12** produce `is_total_partition == True`, `has_sibling_conflict == False`, `vacuous_exception_ids == ()`, `positive_fraction == 0.75`, `negative_fraction == 0.25`, and `2` exact `HD = 1` flip witnesses.
- **Rust-vs-Python Multilingual Parity:** **12 / 12 (100%)** exact match across unspaced CJK (JA, ZH), RTL Arabic (AR), Cyrillic (UK), agglutinative (FI, TR, EU), and European Latin scripts.

---

## 9. AIAG-VDA FMEA and Poka-Yoke Verification Matrix

Severity (`S`: 1-10), Occurrence (`O`: 1-10), Detection (`D`: 1-10), and AIAG-VDA Action Priority (`AP`: `H` High, `M` Medium, `L` Low) after implementing Poka-Yoke controls:

| ID | Failure Mode | Effect | S | O | D | AP | Poka-Yoke Control & Automated Test |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| **FM-01** | Multi-hop paraphrase or cross-lingual semantic drift breaks nested exceptions | Downstream agents or services invert obligation polarity | 9 | 2 | 1 | **L** | Quotient Lexicon `pi` + deterministic AST/CNL (`test_five_rental_variants_converge_to_exact_formula_and_sha256`, `test_wikipedia_lease_12_languages_exact_convergence_and_partition_determinism`) |
| **FM-02** | CNL round-trip non-idempotence (`P(P(x)) != P(x)`) via reserved articles/connectives | Hash instability across repeated compilation passes | 8 | 1 | 1 | **L** | `_RESERVED_TERM_TOKENS` & `_RESERVED_GUARD_TOKENS` guards (`test_compiler_cnl_roundtrip_projection_idempotence`, 2,014/2,014 real-world corpus benchmark) |
| **FM-03** | Unquantified scalar hedge or orphan pronoun ships in normative contract | Ambiguous runtime behavior ("gray zone" dispute) | 8 | 2 | 1 | **L** | `GRAY-HEDGE` (<= 2-token same-sentence numeric bound) & `GRAY-ANAPHORA` (`test_mutation_hedge_numeric_bound_distance_exact_2_vs_3`, `test_scope_auto_vs_strict_and_gray_tokens`) |
| **FM-04** | False-positive gray-token alert flood on non-normative documentation | Developer alert fatigue; linter disabled in CI | 5 | 2 | 1 | **L** | `--scope auto` normative modality guard (95.93% noise reduction on 91,059 corpus paragraphs; `test_opt_in_local_corpus_calibration_readonly`) |
| **FM-05** | Hidden BiDi override, null byte, or shell injection in rule text | Trojan Source spoofing or CWE-78 command execution | 10 | 1 | 1 | **L** | Pre-canonical raw byte scanner (`scan_security`) + `shell=False` worker launch (`test_mutation_security_flags_individual_triggers`, `bandit -q -r src`) |
| **FM-06** | Overlapping sibling exceptions with contradictory polarities | Undefined / order-dependent decision on overlapping states | 9 | 2 | 1 | **L** | Exact `active(i) & active(j) & (eff(i) XOR eff(j))` prover emitting minimal `conflict_witness` (`test_mutation_sibling_same_polarity_vs_opposite_polarity`) |
| **FM-07** | Dead / shadowed / redundant exception branch left silently in spec | False compliance assurance; unreachable business rule | 7 | 2 | 1 | **L** | Exact `diff_e = active(e) & (root_eff XOR root_without_e)` check (`test_partition_sibling_conflict_and_vacuous_detection`) |
| **FM-08** | Live Python implementation diverges from prose spec on inner exception | Production bug at boundary (e.g., forgetting `winter` override) | 9 | 2 | 1 | **L** | `@rule_contract` `.rule_verify()` running base + `HD=1` MC/DC witnesses + exhaustive table `m <= 8` (`test_rule_contract_decorator_passes_and_catches_bugs`, `test_mutation_negated_guard_and_contract_boundary`) |
| **FM-09** | Tier A (`u64` bitset, `m <= 16`) diverges from Tier B (ROBDD, `17..64`) | Silent verification discrepancy across variable-count boundary | 9 | 1 | 1 | **L** | Shared MSB-first var ordering + Hypothesis differential oracle (`test_bitset_and_robdd_exact_equivalence`, `test_mutation_tier_boundary_16_bitset_vs_17_robdd`, Rust `test_16_var_bitset_vs_robdd_exact_parity`) |
| **FM-10** | Rust `grayck-worker` diverges from Python fallback on CJK, decimals, or offsets | Non-deterministic CI results between Rust and pure-Python envs | 8 | 1 | 1 | **L** | Shared `_is_cjk_char`, decimal-token retention, and pre-replacement lint parity (`test_rust_worker_1to1_parity_when_available`, `test_wikipedia_12_languages_rust_python_parity`, 29/29 corpus parity) |
| **FM-11** | Long prose paragraph with `> 64` extracted guard tokens crashes compiler | Unhandled `ValueError` during bulk corpus or doc ingestion | 7 | 1 | 1 | **L** | `len(rule.variables) <= 64` guard before auto-partition in `compile_to_csi` + SplitMix64 fuzzing (`test_splitmix64_fuzz_scanner_and_compiler_robustness`, 0/91,059 corpus crashes) |
| **FM-12** | Quadratic `O(N^2)` JSON string parsing stalls worker on multi-MB docs | Worker timeout (`5.0s`) and throughput collapse on large files | 7 | 1 | 1 | **L** | Bulk `O(N)` UTF-8 chunk slicing in `rust/src/lib.rs` + `OnceLock` cached default Trie (`test_large_2mb_json_scan_linear_performance`, 8.76 MB/s on 9.48 MB corpus) |

---

## 10. Related References

- [Competitive Landscape & Academic Research](COMPETITIVE_RESEARCH.md) -- 7 competitor categories, 10-dimension feature matrix, 2024-2026 academic citations, and decision guide.
- [Agent Skill Reference](../SKILL.md) -- Compact CLI, Python SDK, and 6-tool `grayck-mcp` reference.
