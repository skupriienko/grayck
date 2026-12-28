"""Deterministic Python, Pure Safe Rust, and Hamming-1 pytest code generators."""

from __future__ import annotations

import keyword
import re
from typing import Any

from .ast_nodes import DeonticRule, ExceptBranch, PartitionReport
from .partition import extract_dnf_variables, parse_guard_to_dnf


def _safe_py_ident(name: str, *, fallback: str = "var") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", name.strip()).strip("_")
    if not cleaned:
        cleaned = fallback
    if cleaned[0].isdigit():
        cleaned = f"v_{cleaned}"
    if keyword.iskeyword(cleaned):
        cleaned = f"{cleaned}_"
    return cleaned


_RUST_KEYWORDS = frozenset(
    {
        "as", "break", "const", "continue", "crate", "else", "enum", "extern",
        "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod",
        "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct",
        "super", "trait", "true", "type", "unsafe", "use", "where", "while",
        "async", "await", "dyn",
    }
)


def _safe_rust_ident(name: str, *, fallback: str = "var") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", name.strip().lower()).strip("_")
    if not cleaned:
        cleaned = fallback
    if cleaned[0].isdigit():
        cleaned = f"v_{cleaned}"
    if cleaned in _RUST_KEYWORDS:
        cleaned = f"r#{cleaned}"
    return cleaned


def _collect_rule_vars(rule: DeonticRule) -> list[str]:
    out = list(rule.variables)

    def _walk(branches: tuple[ExceptBranch, ...]) -> None:
        for b in branches:
            dnf = b.guard_dnf if b.guard_dnf else parse_guard_to_dnf(b.guard)
            for v in extract_dnf_variables(dnf):
                if v not in out:
                    out.append(v)
            _walk(b.exceptions)

    _walk(rule.exceptions)
    return out


def _dnf_to_py_expr(dnf: tuple[tuple[str, ...], ...]) -> str:
    if not dnf:
        return "False"
    or_parts: list[str] = []
    for clause in dnf:
        if not clause:
            or_parts.append("True")
            continue
        and_parts: list[str] = []
        for lit in clause:
            if lit.startswith("!"):
                and_parts.append(f"not {_safe_py_ident(lit[1:])}")
            else:
                and_parts.append(_safe_py_ident(lit))
        or_parts.append("(" + " and ".join(and_parts) + ")" if len(and_parts) > 1 else and_parts[0])
    return " or ".join(or_parts)


def _dnf_to_rust_expr(dnf: tuple[tuple[str, ...], ...]) -> str:
    if not dnf:
        return "false"
    or_parts: list[str] = []
    for clause in dnf:
        if not clause:
            or_parts.append("true")
            continue
        and_parts: list[str] = []
        for lit in clause:
            if lit.startswith("!"):
                and_parts.append(f"!{_safe_rust_ident(lit[1:])}")
            else:
                and_parts.append(_safe_rust_ident(lit))
        or_parts.append("(" + " && ".join(and_parts) + ")" if len(and_parts) > 1 else and_parts[0])
    return " || ".join(or_parts)


def emit_python_function(
    rule: DeonticRule,
    func_name: str = "evaluate_rule",
    *,
    positive_label: Any = "POSITIVE",
    negative_label: Any = "NEGATIVE",
) -> str:
    """Emit a clean, typed, zero-gray Python 3.10+ evaluator function for ``rule``."""
    fn = _safe_py_ident(func_name, fallback="evaluate_rule")
    var_names = _collect_rule_vars(rule)
    params = ", ".join(f"{_safe_py_ident(v)}: bool = False" for v in var_names)

    if isinstance(positive_label, bool) and isinstance(negative_label, bool):
        ret_type = "bool"
    elif isinstance(positive_label, str) and isinstance(negative_label, str):
        ret_type = "str"
    else:
        ret_type = "object"

    def _val(pol: int) -> str:
        return repr(positive_label if pol == 1 else negative_label)

    lines: list[str] = [
        "from __future__ import annotations",
        "",
        "",
        f"def {fn}({params}) -> {ret_type}:",
        f'    """Deterministic binary evaluator for: {rule.render()}"""',
    ]

    def _emit_branches(branches: tuple[ExceptBranch, ...], indent: int) -> None:
        pad = " " * indent
        for b in branches:
            dnf = b.guard_dnf if b.guard_dnf else parse_guard_to_dnf(b.guard)
            cond = _dnf_to_py_expr(dnf)
            lines.append(f"{pad}if {cond}:")
            if b.exceptions:
                _emit_branches(b.exceptions, indent + 4)
            lines.append(f"{pad}    return {_val(b.polarity)}")

    _emit_branches(rule.exceptions, 4)
    lines.append(f"    return {_val(rule.polarity)}")
    lines.append("")
    return "\n".join(lines)


def emit_rust_function(
    rule: DeonticRule,
    func_name: str = "evaluate_rule",
) -> str:
    """Emit a ``#![forbid(unsafe_code)]`` Pure Safe Rust evaluator function for ``rule``."""
    fn = _safe_rust_ident(func_name, fallback="evaluate_rule")
    var_names = _collect_rule_vars(rule)
    params = ", ".join(f"{_safe_rust_ident(v)}: bool" for v in var_names)

    def _val(pol: int) -> str:
        return "Decision::Positive" if pol == 1 else "Decision::Negative"

    lines: list[str] = [
        "#![forbid(unsafe_code)]",
        "",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "pub enum Decision {",
        "    Negative,",
        "    Positive,",
        "}",
        "",
        f"/// Deterministic binary evaluator for: {rule.render()}",
        "#[must_use]",
        f"pub fn {fn}({params}) -> Decision {{",
    ]

    def _emit_branches(branches: tuple[ExceptBranch, ...], indent: int) -> None:
        pad = " " * indent
        for b in branches:
            dnf = b.guard_dnf if b.guard_dnf else parse_guard_to_dnf(b.guard)
            cond = _dnf_to_rust_expr(dnf)
            lines.append(f"{pad}if {cond} {{")
            if b.exceptions:
                _emit_branches(b.exceptions, indent + 4)
            lines.append(f"{pad}    return {_val(b.polarity)};")
            lines.append(f"{pad}}}")

    _emit_branches(rule.exceptions, 4)
    lines.append(f"    {_val(rule.polarity)}")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def emit_pytest_suite(
    rule: DeonticRule,
    partition: PartitionReport,
    func_name: str = "evaluate_rule",
    module_name: str = "generated_rule",
    *,
    positive_label: Any = "POSITIVE",
    negative_label: Any = "NEGATIVE",
) -> str:
    """Emit deterministic pytest suite covering the base state and every Hamming-1 FlipWitness."""
    fn = _safe_py_ident(func_name, fallback="evaluate_rule")
    mod = ".".join(_safe_py_ident(p, fallback="generated_rule") for p in module_name.split("."))

    def _val(pol: int) -> str:
        return repr(positive_label if pol == 1 else negative_label)

    def _kwargs_str(state: dict[str, bool]) -> str:
        return ", ".join(
            f"{_safe_py_ident(k)}={state[k]!r}" for k in partition.var_names
        )

    base_state = {v: False for v in partition.var_names}
    base_pol, _ = partition.evaluate_state(base_state)

    lines: list[str] = [
        '"""Auto-generated Hamming-1 boundary flip-test suite by grayck."""',
        "",
        "from __future__ import annotations",
        "",
        f"from {mod} import {fn}",
        "",
        "",
        f"def test_{fn}_base_state() -> None:",
        f"    assert {fn}({_kwargs_str(base_state)}) == {_val(base_pol)}",
    ]

    for w in partition.flip_witnesses:
        v_clean = _safe_py_ident(w.flipped_var)
        lines.extend(
            [
                "",
                "",
                f"def test_{fn}_flip_exc_{w.exception_id}_depth_{w.depth}_{v_clean}() -> None:",
                f"    before = {fn}({_kwargs_str(w.base_state)})",
                f"    after = {fn}({_kwargs_str(w.flipped_state)})",
                f"    assert before == {_val(w.polarity_before)}",
                f"    assert after == {_val(w.polarity_after)}",
                "    assert before != after",
            ]
        )

    lines.append("")
    return "\n".join(lines)
