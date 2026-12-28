"""Bridge from DeonticRule AST / explicit DNF specs to the dual-tier binary partition prover."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from .ast_nodes import DeonticRule, ExceptBranch, FlipWitness, PartitionReport
from .rust_core import verify_partition

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def parse_guard_to_dnf(guard: str) -> tuple[tuple[str, ...], ...]:
    """Parse a canonical Boolean guard expression into string-literal DNF.

    Supports ``|`` / ``or`` for disjunction, ``&`` / ``and`` for conjunction, and
    ``!`` / ``not`` for negation.
    """
    cleaned = guard.strip()
    if not cleaned:
        return ()
    if cleaned.lower() in ("true", "1"):
        return ((),)
    if cleaned.lower() in ("false", "0"):
        return ()

    or_parts = re.split(r"\s*(?:\||\bor\b)\s*", cleaned, flags=re.IGNORECASE)
    clauses: list[tuple[str, ...]] = []
    for part in or_parts:
        part_s = part.strip()
        if not part_s:
            continue
        and_parts = re.split(r"\s*(?:&|\band\b)\s*", part_s, flags=re.IGNORECASE)
        lits: list[str] = []
        for raw_lit in and_parts:
            lit_s = raw_lit.strip()
            if not lit_s:
                continue
            neg = False
            while lit_s.startswith("!") or re.match(r"^not\s+", lit_s, re.IGNORECASE):
                neg = not neg
                if lit_s.startswith("!"):
                    lit_s = lit_s[1:].strip()
                else:
                    lit_s = re.sub(r"^not\s+", "", lit_s, count=1, flags=re.IGNORECASE).strip()
            var_name = re.sub(r"[^A-Za-z0-9_]+", "_", lit_s.lower()).strip("_")
            if not var_name:
                continue
            if var_name[0].isdigit():
                var_name = f"v_{var_name}"
            lits.append(f"!{var_name}" if neg else var_name)
        if lits:
            clauses.append(tuple(lits))
    return tuple(clauses)


def extract_dnf_variables(dnf: Sequence[Sequence[str]]) -> list[str]:
    """Extract ordered unique variable names from string-literal DNF."""
    seen: list[str] = []
    for clause in dnf:
        for lit in clause:
            name = lit.removeprefix("!")
            if name and name not in seen:
                seen.append(name)
    return seen


def build_partition_spec(rule: DeonticRule) -> dict[str, Any]:
    """Compile a ``DeonticRule`` AST into a ``verify_partition`` specification dict."""
    var_order: list[str] = list(rule.variables)
    flat_branches: list[tuple[ExceptBranch, int | None, int, tuple[tuple[str, ...], ...]]] = []

    def _collect(
        branches: tuple[ExceptBranch, ...],
        parent_id: int | None,
        depth: int,
    ) -> None:
        for branch in branches:
            dnf = branch.guard_dnf if branch.guard_dnf else parse_guard_to_dnf(branch.guard)
            for v in extract_dnf_variables(dnf):
                if v not in var_order:
                    var_order.append(v)
            assigned_id = branch.branch_id if branch.branch_id > 0 else len(flat_branches) + 1
            flat_branches.append((branch, parent_id, depth, dnf))
            _collect(branch.exceptions, assigned_id, depth + 1)

    _collect(rule.exceptions, None, 1)

    # Ensure unique sequential IDs when branches had default branch_id=0 or collisions.
    var_index = {name: idx + 1 for idx, name in enumerate(var_order)}
    exceptions_spec: list[dict[str, Any]] = []
    id_remap: dict[int, int] = {}

    def _emit(
        branches: tuple[ExceptBranch, ...],
        parent_assigned_id: int | None,
        depth: int,
    ) -> None:
        for branch in branches:
            dnf = branch.guard_dnf if branch.guard_dnf else parse_guard_to_dnf(branch.guard)
            eid = len(exceptions_spec) + 1
            if branch.branch_id > 0 and branch.branch_id not in id_remap.values():
                eid = branch.branch_id
            id_remap[id(branch)] = eid
            int_dnf: list[list[int]] = []
            for clause in dnf:
                int_clause: list[int] = []
                for lit in clause:
                    if lit.startswith("!"):
                        int_clause.append(-var_index[lit[1:]])
                    else:
                        int_clause.append(var_index[lit])
                int_dnf.append(int_clause)
            exceptions_spec.append(
                {
                    "id": eid,
                    "depth": depth,
                    "parent_id": parent_assigned_id,
                    "guard_dnf": int_dnf,
                    "polarity": int(branch.polarity),
                }
            )
            _emit(branch.exceptions, eid, depth + 1)

    _emit(rule.exceptions, None, 1)

    return {
        "num_vars": len(var_order),
        "var_names": var_order,
        "base_polarity": int(rule.polarity),
        "exceptions": exceptions_spec,
    }


def _report_from_raw(
    raw: dict[str, Any],
    *,
    num_vars: int,
    var_names: Sequence[str],
    base_polarity: int,
    exceptions_spec: Sequence[dict[str, Any]],
) -> PartitionReport:
    witnesses = tuple(
        FlipWitness(
            exception_id=int(w["exception_id"]),
            depth=int(w["depth"]),
            flipped_var=str(w["flipped_var"]),
            base_state={str(k): bool(v) for k, v in dict(w["base_state"]).items()},
            flipped_state={str(k): bool(v) for k, v in dict(w["flipped_state"]).items()},
            polarity_before=int(w["polarity_before"]),
            polarity_after=int(w["polarity_after"]),
        )
        for w in raw.get("flip_witnesses", [])
    )
    cw_raw = raw.get("conflict_witness")
    conflict_witness = (
        {str(k): bool(v) for k, v in dict(cw_raw).items()} if isinstance(cw_raw, dict) else None
    )
    return PartitionReport(
        tier_used=str(raw["tier_used"]),
        num_vars=num_vars,
        var_names=tuple(var_names),
        base_polarity=base_polarity,
        is_total_partition=bool(raw["is_total_partition"]),
        has_sibling_conflict=bool(raw["has_sibling_conflict"]),
        conflict_witness=conflict_witness,
        vacuous_exception_ids=tuple(int(x) for x in raw.get("vacuous_exception_ids", [])),
        positive_fraction=float(raw["positive_fraction"]),
        negative_fraction=float(raw["negative_fraction"]),
        bdd_nodes=int(raw.get("bdd_nodes", 0)),
        flip_witnesses=witnesses,
        engine=str(raw.get("engine", "python")),
        exceptions_spec=tuple(dict(e) for e in exceptions_spec),
    )


def verify_explicit_partition(
    num_vars: int,
    var_names: Sequence[str],
    base_polarity: int,
    exceptions: Sequence[dict[str, Any]],
    *,
    force_python: bool = False,
) -> PartitionReport:
    """Verify an explicit Boolean DNF exception hierarchy via Rust worker or Python fallback."""
    raw = verify_partition(
        num_vars=num_vars,
        var_names=list(var_names),
        base_polarity=base_polarity,
        exceptions=list(exceptions),
        force_python=force_python,
    )
    return _report_from_raw(
        raw,
        num_vars=num_vars,
        var_names=var_names,
        base_polarity=base_polarity,
        exceptions_spec=exceptions,
    )


def verify_rule_partition(
    rule: DeonticRule,
    *,
    force_python: bool = False,
) -> PartitionReport:
    """Compile a ``DeonticRule`` and verify its total binary Boolean partition."""
    spec = build_partition_spec(rule)
    return verify_explicit_partition(
        num_vars=int(spec["num_vars"]),
        var_names=list(spec["var_names"]),
        base_polarity=int(spec["base_polarity"]),
        exceptions=list(spec["exceptions"]),
        force_python=force_python,
    )


def truth_table(
    rule_or_report: DeonticRule | PartitionReport,
    *,
    force_python: bool = False,
) -> list[dict[str, Any]]:
    """Return the exhaustive truth table (``m <= 8``) for a rule or ``PartitionReport``."""
    if isinstance(rule_or_report, PartitionReport):
        return rule_or_report.truth_table()
    return verify_rule_partition(rule_or_report, force_python=force_python).truth_table()
