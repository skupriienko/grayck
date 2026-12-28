"""Frozen AST, diagnostic, partition, and compilation data structures for grayck."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class GrayCodeError(ValueError):
    """Raised when strict gray-zone linting, partition checking, or contract verification fails."""

    def __init__(
        self,
        message: str,
        *,
        diagnostics: tuple[GrayTokenDiagnostic, ...] = (),
        counterexample: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.diagnostics = diagnostics
        self.counterexample = counterexample


@dataclass(frozen=True, slots=True)
class Term:
    """Canonical predicate term rendering as ``pred(arg1, arg2)[mod1]``."""

    predicate: str
    args: tuple[str | Term, ...] = ()
    modifiers: tuple[Term, ...] = ()

    def render(self) -> str:
        """Render term deterministically into canonical ASCII predicate syntax."""
        rendered_args = ", ".join(
            arg.render() if isinstance(arg, Term) else arg for arg in self.args
        )
        base = f"{self.predicate}({rendered_args})" if self.args else self.predicate
        if not self.modifiers:
            return base
        rendered_mods = ", ".join(mod.render() for mod in self.modifiers)
        return f"{base}[{rendered_mods}]"

    def to_dict(self) -> dict[str, Any]:
        return {
            "predicate": self.predicate,
            "args": [arg.to_dict() if isinstance(arg, Term) else arg for arg in self.args],
            "modifiers": [mod.to_dict() for mod in self.modifiers],
            "rendered": self.render(),
        }


@dataclass(frozen=True, slots=True)
class ExceptBranch:
    """Defeasible exception branch overriding its parent rule or enclosing exception."""

    guard: str
    action: Term
    polarity: int
    exceptions: tuple[ExceptBranch, ...] = ()
    guard_dnf: tuple[tuple[str, ...], ...] = ()
    branch_id: int = 0
    depth: int = 1

    def render(self) -> str:
        """Render branch as ``EXCEPT(guard, action[, EXCEPT(...)...])``."""
        parts = [self.guard, self.action.render()]
        for child in self.exceptions:
            parts.append(child.render())
        return f"EXCEPT({', '.join(parts)})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "guard": self.guard,
            "guard_dnf": [list(conj) for conj in self.guard_dnf],
            "action": self.action.to_dict(),
            "polarity": self.polarity,
            "branch_id": self.branch_id,
            "depth": self.depth,
            "exceptions": [child.to_dict() for child in self.exceptions],
            "rendered": self.render(),
        }


@dataclass(frozen=True, slots=True)
class DeonticRule:
    """Root normative rule (OBLIGATION, PROHIBITION, or PERMISSION) with nested exceptions."""

    modality: str
    action: Term
    polarity: int = 1
    exceptions: tuple[ExceptBranch, ...] = ()
    variables: tuple[str, ...] = ()

    def render(self) -> str:
        """Render rule as ``MODALITY(action[, EXCEPT(...)...])``."""
        parts = [self.action.render()]
        for exc in self.exceptions:
            parts.append(exc.render())
        return f"{self.modality}({', '.join(parts)})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "modality": self.modality,
            "action": self.action.to_dict(),
            "polarity": self.polarity,
            "variables": list(self.variables),
            "exceptions": [exc.to_dict() for exc in self.exceptions],
            "rendered": self.render(),
        }


@dataclass(frozen=True, slots=True)
class CanonicalFormula:
    """Complete canonical formula combining optional HYPOTHETICAL premise and DeonticRule."""

    premise: Term | None
    rule: DeonticRule

    def render(self, *, ascii_only: bool = True) -> str:
        """Render formula using ``^`` (ASCII canonical) or ``∧`` when ``ascii_only=False``."""
        rule_str = self.rule.render()
        if self.premise is None:
            return rule_str
        conj = " ^ " if ascii_only else " \u2227 "
        return f"HYPOTHETICAL({self.premise.render()}){conj}{rule_str}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "premise": self.premise.to_dict() if self.premise is not None else None,
            "rule": self.rule.to_dict(),
            "rendered_ascii": self.render(ascii_only=True),
            "rendered_unicode": self.render(ascii_only=False),
        }


@dataclass(frozen=True, slots=True)
class GrayTokenDiagnostic:
    """Actionable diagnostic for an ambiguous hedge, orphan anaphora, or security marker."""

    code: str
    token: str
    offset: int
    message: str
    suggestion: str | None = None
    severity: str = "error"

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "token": self.token,
            "offset": self.offset,
            "message": self.message,
            "suggestion": self.suggestion,
            "severity": self.severity,
        }


@dataclass(frozen=True, slots=True)
class FlipWitness:
    """Minimal Hamming-distance-1 boundary witness demonstrating polarity flip for an exception."""

    exception_id: int
    depth: int
    flipped_var: str
    base_state: dict[str, bool]
    flipped_state: dict[str, bool]
    polarity_before: int
    polarity_after: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "exception_id": self.exception_id,
            "depth": self.depth,
            "flipped_var": self.flipped_var,
            "base_state": dict(self.base_state),
            "flipped_state": dict(self.flipped_state),
            "polarity_before": self.polarity_before,
            "polarity_after": self.polarity_after,
        }


def _eval_dnf_state(guard_dnf: list[list[int]], state_bits: int) -> bool:
    if not guard_dnf:
        return False
    for clause in guard_dnf:
        matched = True
        for lit in clause:
            var_idx = abs(lit) - 1
            val = bool((state_bits >> var_idx) & 1)
            if (lit > 0 and not val) or (lit < 0 and val):
                matched = False
                break
        if matched:
            return True
    return False


def _evaluate_spec_on_bits(
    base_polarity: int,
    exceptions_spec: tuple[dict[str, Any], ...],
    state_bits: int,
) -> tuple[int, bool]:
    """Evaluate exact polarity and sibling conflict on a bit-encoded state."""
    by_parent: dict[int | None, list[dict[str, Any]]] = {}
    for exc in exceptions_spec:
        parent_raw = exc.get("parent_id")
        parent_id: int | None = int(parent_raw) if parent_raw is not None else None
        by_parent.setdefault(parent_id, []).append(exc)

    def eval_node(node_id: int | None, own_polarity: int) -> tuple[int, bool]:
        children = by_parent.get(node_id, [])
        active_results: list[int] = []
        conflict = False
        for child in children:
            dnf_raw = child.get("guard_dnf", [])
            if _eval_dnf_state(dnf_raw, state_bits):
                c_pol, c_conf = eval_node(int(child["id"]), int(child["polarity"]))
                if c_conf:
                    conflict = True
                active_results.append(c_pol)
        if not active_results:
            return own_polarity, conflict
        if len(set(active_results)) > 1:
            conflict = True
        return active_results[-1], conflict

    return eval_node(None, base_polarity)


@dataclass(frozen=True, slots=True)
class PartitionReport:
    """Verification report from the dual-tier binary Boolean partition prover."""

    tier_used: str
    num_vars: int
    var_names: tuple[str, ...]
    base_polarity: int
    is_total_partition: bool
    has_sibling_conflict: bool
    conflict_witness: dict[str, bool] | None
    vacuous_exception_ids: tuple[int, ...]
    positive_fraction: float
    negative_fraction: float
    bdd_nodes: int
    flip_witnesses: tuple[FlipWitness, ...]
    engine: str = "python"
    exceptions_spec: tuple[dict[str, Any], ...] = field(
        default=(), repr=False, compare=False
    )

    def evaluate_state(self, state: dict[str, bool]) -> tuple[int, bool]:
        """Evaluate exact (polarity, has_conflict) for a named Boolean assignment."""
        bits = 0
        for idx, name in enumerate(self.var_names):
            if state.get(name, False):
                bits |= 1 << idx
        return _evaluate_spec_on_bits(self.base_polarity, self.exceptions_spec, bits)

    def truth_table(self) -> list[dict[str, Any]]:
        """Generate exhaustive truth table rows for ``num_vars <= 8``."""
        if self.num_vars > 8:
            raise ValueError(
                f"truth_table() supports at most 8 variables, got {self.num_vars}"
            )
        rows: list[dict[str, Any]] = []
        total = 1 << self.num_vars
        for idx in range(total):
            # Lexicographical MSB-first order: (F, F), (F, T), (T, F), (T, T)
            state: dict[str, bool] = {}
            bits = 0
            for var_pos, name in enumerate(self.var_names):
                bit_val = bool((idx >> (self.num_vars - 1 - var_pos)) & 1)
                state[name] = bit_val
                if bit_val:
                    bits |= 1 << var_pos
            pol, conflict = _evaluate_spec_on_bits(
                self.base_polarity, self.exceptions_spec, bits
            )
            rows.append(
                {
                    "state": state,
                    "polarity": pol,
                    "decision": "POSITIVE" if pol == 1 else "NEGATIVE",
                    "conflict": conflict,
                }
            )
        return rows

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier_used": self.tier_used,
            "num_vars": self.num_vars,
            "var_names": list(self.var_names),
            "base_polarity": self.base_polarity,
            "is_total_partition": self.is_total_partition,
            "has_sibling_conflict": self.has_sibling_conflict,
            "conflict_witness": (
                dict(self.conflict_witness) if self.conflict_witness is not None else None
            ),
            "vacuous_exception_ids": list(self.vacuous_exception_ids),
            "positive_fraction": self.positive_fraction,
            "negative_fraction": self.negative_fraction,
            "bdd_nodes": self.bdd_nodes,
            "flip_witnesses": [w.to_dict() for w in self.flip_witnesses],
            "engine": self.engine,
        }


@dataclass(frozen=True, slots=True)
class CompilationResult:
    """Output of compiling natural language into a canonical deontic interlingua formula."""

    source_text: str
    normalized_text: str
    scope: str
    is_normative: bool
    security_clean: bool
    security_flags: tuple[str, ...]
    formula: CanonicalFormula
    canonical_formula: str
    canonical_cnl: str
    sha256: str
    replacements: tuple[tuple[str, str], ...]
    resolved_anaphora: tuple[tuple[str, str], ...]
    gray_tokens: tuple[GrayTokenDiagnostic, ...]
    partition: PartitionReport | None = None
    engine: str = "python"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_text": self.source_text,
            "normalized_text": self.normalized_text,
            "scope": self.scope,
            "is_normative": self.is_normative,
            "security_clean": self.security_clean,
            "security_flags": list(self.security_flags),
            "formula": self.formula.to_dict(),
            "canonical_formula": self.canonical_formula,
            "canonical_cnl": self.canonical_cnl,
            "sha256": self.sha256,
            "replacements": [{"alias": a, "canonical": c} for a, c in self.replacements],
            "resolved_anaphora": [
                {"pronoun": p, "antecedent": a} for p, a in self.resolved_anaphora
            ],
            "gray_tokens": [g.to_dict() for g in self.gray_tokens],
            "partition": self.partition.to_dict() if self.partition is not None else None,
            "engine": self.engine,
        }
