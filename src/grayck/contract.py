"""@rule_contract decorator binding Python functions to verified deterministic deontic rule specs."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable
from typing import Any, Protocol, TypeVar

from .ast_nodes import CompilationResult, GrayCodeError, PartitionReport
from .codegen import emit_pytest_suite, emit_python_function
from .compiler import compile_to_csi
from .lexicon import QuotientLexicon
from .partition import verify_rule_partition

F = TypeVar("F", bound=Callable[..., Any])


class RuleContractFunction(Protocol):
    """Protocol describing attributes attached by ``@rule_contract``."""

    rule_result: CompilationResult
    rule_partition: PartitionReport
    rule_sha256: str
    rule_formula: str

    def rule_table(self) -> list[dict[str, Any]]: ...
    def rule_emit_python(self, func_name: str | None = None) -> str: ...
    def rule_emit_pytest(self, module_name: str = "generated_rule") -> str: ...
    def rule_verify(self) -> dict[str, Any]: ...
    def __call__(self, *args: Any, **kwargs: Any) -> Any: ...


def _invoke_with_state(fn: Callable[..., Any], state: dict[str, bool]) -> Any:
    sig = inspect.signature(fn)
    params = list(sig.parameters.values())
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
    if has_varkw:
        return fn(**state)

    param_names = {
        p.name
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    }
    if state and all(k in param_names for k in state):
        return fn(**state)
    if not state and not param_names:
        return fn()
    if len(params) == 1 and params[0].kind in (
        inspect.Parameter.POSITIONAL_ONLY,
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
    ):
        return fn(dict(state))
    return fn(**state)


def rule_contract(
    spec: str,
    *,
    positive_value: Any = True,
    negative_value: Any = False,
    strict: bool = False,
    verify_on_decorate: bool = False,
    scope: str = "auto",
    lexicon: QuotientLexicon | None = None,
    force_python: bool = False,
) -> Callable[[F], Any]:
    """Attach a compiled & partition-verified deterministic deontic rule contract to a function."""

    def _decorator(fn: F) -> Any:
        compiled = compile_to_csi(
            spec,
            scope=scope,
            lexicon=lexicon,
            strict=strict,
            force_python=force_python,
        )
        partition = verify_rule_partition(
            compiled.formula.rule,
            force_python=force_python,
        )
        if strict and not partition.is_total_partition:
            raise GrayCodeError(
                f"Contract has sibling conflict at {partition.conflict_witness}",
                counterexample={"conflict_witness": partition.conflict_witness},
            )
        if strict and partition.vacuous_exception_ids:
            raise GrayCodeError(
                f"Contract has vacuous exception(s): {partition.vacuous_exception_ids}",
                counterexample={"vacuous_exception_ids": list(partition.vacuous_exception_ids)},
            )

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return fn(*args, **kwargs)

        def _expected_for(pol: int) -> Any:
            return positive_value if pol == 1 else negative_value

        def rule_table() -> list[dict[str, Any]]:
            return partition.truth_table()

        def rule_emit_python(func_name: str | None = None) -> str:
            return emit_python_function(
                compiled.formula.rule,
                func_name=func_name or fn.__name__,
                positive_label=positive_value,
                negative_label=negative_value,
            )

        def rule_emit_pytest(module_name: str = "generated_rule") -> str:
            return emit_pytest_suite(
                compiled.formula.rule,
                partition,
                func_name=fn.__name__,
                module_name=module_name,
                positive_label=positive_value,
                negative_label=negative_value,
            )

        def rule_verify() -> dict[str, Any]:
            checked_keys: set[tuple[tuple[str, bool], ...]] = set()

            def _check_one(
                state: dict[str, bool],
                expected_pol: int,
                context: str,
            ) -> None:
                key = tuple((k, state[k]) for k in partition.var_names)
                if key in checked_keys:
                    return
                checked_keys.add(key)
                expected = _expected_for(expected_pol)
                actual = _invoke_with_state(fn, state)
                if actual != expected:
                    raise GrayCodeError(
                        f"Contract mismatch on {context} state {state}: "
                        f"expected {expected!r}, got {actual!r}",
                        counterexample={
                            "context": context,
                            "state": dict(state),
                            "expected": expected,
                            "actual": actual,
                            "expected_polarity": expected_pol,
                        },
                    )

            # 1. Check all-False base state.
            base_state = {v: False for v in partition.var_names}
            base_pol, _ = partition.evaluate_state(base_state)
            _check_one(base_state, base_pol, "base_state")

            # 2. Check every synthesized Hamming-1 FlipWitness boundary (before & after).
            for w in partition.flip_witnesses:
                _check_one(
                    w.base_state,
                    w.polarity_before,
                    f"flip_witness(exc={w.exception_id},before,{w.flipped_var})",
                )
                _check_one(
                    w.flipped_state,
                    w.polarity_after,
                    f"flip_witness(exc={w.exception_id},after,{w.flipped_var})",
                )

            # 3. For compact state spaces (m <= 8), exhaustively verify remaining rows.
            if partition.num_vars <= 8:
                for row in partition.truth_table():
                    _check_one(row["state"], int(row["polarity"]), "truth_table")

            return {
                "verified": True,
                "checked_states": len(checked_keys),
                "flip_witnesses_checked": len(partition.flip_witnesses),
                "sha256": compiled.sha256,
                "formula": compiled.canonical_formula,
            }

        wrapped: Any = wrapper
        wrapped.rule_result = compiled
        wrapped.rule_partition = partition
        wrapped.rule_sha256 = compiled.sha256
        wrapped.rule_formula = compiled.canonical_formula
        wrapped.rule_table = rule_table
        wrapped.rule_emit_python = rule_emit_python
        wrapped.rule_emit_pytest = rule_emit_pytest
        wrapped.rule_verify = rule_verify

        if verify_on_decorate:
            rule_verify()

        return wrapped

    return _decorator
