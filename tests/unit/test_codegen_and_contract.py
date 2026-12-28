"""Tier 1 unit tests for codegen (Python/Rust/pytest) and @rule_contract."""

from __future__ import annotations

import ast
import types

import pytest

from grayck import (
    GrayCodeError,
    compile_to_csi,
    emit_pytest_suite,
    emit_python_function,
    emit_rust_function,
    rule_contract,
    verify_rule_partition,
)

RENTAL_SPEC = (
    "Say you rent a flat with a small garden. Your contract says you pay for repairs, "
    "except in the garden, where the landlord pays, except in winter, "
    "when the garden is your problem again."
)


def test_codegen_python_rust_and_pytest() -> None:
    res = compile_to_csi(RENTAL_SPEC, force_python=True)
    report = verify_rule_partition(res.formula.rule, force_python=True)

    py_src = emit_python_function(
        res.formula.rule,
        func_name="who_pays",
        positive_label="tenant",
        negative_label="landlord",
    )
    ast.parse(py_src)
    ns: dict[str, object] = {}
    exec(compile(py_src, "<generated>", "exec"), ns)  # noqa: S102
    fn = ns["who_pays"]
    assert callable(fn)
    assert fn(garden=False, winter=False) == "tenant"
    assert fn(garden=True, winter=False) == "landlord"
    assert fn(garden=True, winter=True) == "tenant"
    assert fn(garden=False, winter=True) == "tenant"

    rust_src = emit_rust_function(res.formula.rule, func_name="who_pays")
    assert "#![forbid(unsafe_code)]" in rust_src
    assert "pub enum Decision" in rust_src
    assert "pub fn who_pays(garden: bool, winter: bool) -> Decision" in rust_src
    assert "Decision::Positive" in rust_src
    assert "Decision::Negative" in rust_src

    pytest_src = emit_pytest_suite(
        res.formula.rule,
        report,
        func_name="who_pays",
        module_name="generated_rental",
        positive_label="tenant",
        negative_label="landlord",
    )
    ast.parse(pytest_src)
    assert "def test_who_pays_base_state() -> None:" in pytest_src
    assert "def test_who_pays_flip_exc_1_depth_1_garden() -> None:" in pytest_src
    assert "def test_who_pays_flip_exc_2_depth_2_winter() -> None:" in pytest_src

    # Execute generated pytest functions dynamically against the generated module!
    mod = types.ModuleType("generated_rental")
    mod.__dict__["who_pays"] = fn
    test_ns: dict[str, object] = {"who_pays": fn}
    filtered_src = "\n".join(
        line for line in pytest_src.splitlines() if not line.startswith("from generated_rental")
    )
    exec(compile(filtered_src, "<generated_tests>", "exec"), test_ns)  # noqa: S102
    for name, obj in test_ns.items():
        if name.startswith("test_") and callable(obj):
            obj()


def test_rule_contract_decorator_passes_and_catches_bugs() -> None:
    @rule_contract(
        RENTAL_SPEC,
        positive_value="tenant",
        negative_value="landlord",
        verify_on_decorate=True,
        force_python=True,
    )
    def who_pays(*, garden: bool = False, winter: bool = False) -> str:
        if garden and not winter:
            return "landlord"
        return "tenant"

    assert who_pays(garden=True, winter=False) == "landlord"
    assert who_pays.rule_sha256 == compile_to_csi(RENTAL_SPEC, force_python=True).sha256
    assert "EXCEPT(garden" in who_pays.rule_formula
    assert len(who_pays.rule_table()) == 4
    assert "def who_pays(" in who_pays.rule_emit_python()
    assert "test_who_pays_flip_exc_2_depth_2_winter" in who_pays.rule_emit_pytest()
    report = who_pays.rule_verify()
    assert report["verified"] is True
    assert report["flip_witnesses_checked"] == 2

    # Buggy implementation forgetting the winter exception must fail with minimal counterexample.
    @rule_contract(RENTAL_SPEC, positive_value="tenant", negative_value="landlord", force_python=True)
    def buggy_who_pays(*, garden: bool = False, winter: bool = False) -> str:
        return "landlord" if garden else "tenant"

    with pytest.raises(GrayCodeError) as exc_info:
        buggy_who_pays.rule_verify()
    assert exc_info.value.counterexample is not None
    assert exc_info.value.counterexample["state"] == {"garden": True, "winter": True}
    assert exc_info.value.counterexample["expected"] == "tenant"
    assert exc_info.value.counterexample["actual"] == "landlord"


def test_rule_contract_strict_rejects_gray_spec() -> None:
    with pytest.raises(GrayCodeError):

        @rule_contract(
            "Services must usually encrypt payloads fast.",
            strict=True,
            force_python=True,
        )
        def bad_spec() -> bool:
            return True
