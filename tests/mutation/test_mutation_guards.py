"""Tier 5 mutation-killing boundary tests targeting subtle logic & off-by-one regressions."""

from __future__ import annotations

import pytest

from grayck import (
    GrayCodeError,
    compile_to_csi,
    rule_contract,
    scan_text,
    verify_explicit_partition,
)


def test_mutation_hedge_numeric_bound_distance_exact_2_vs_3() -> None:
    # Distance 2 tokens ("usually within 50") -> quantified, NO GRAY-HEDGE.
    ok = scan_text("Services must respond usually within 50 ms.", scope="strict", force_python=True)
    assert [g for g in ok["gray_tokens"] if g["code"] == "GRAY-HEDGE"] == []

    # Distance 3 tokens ("usually respond within under 50") -> unquantified, MUST emit GRAY-HEDGE.
    bad = scan_text(
        "Services must usually respond within under 50 ms.", scope="strict", force_python=True
    )
    assert any(g["code"] == "GRAY-HEDGE" and g["token"] == "usually" for g in bad["gray_tokens"])


def test_mutation_security_flags_individual_triggers() -> None:
    s_null = scan_text("must pay\0", scope="auto", force_python=True)
    assert s_null["security_clean"] is False
    assert s_null["security_flags"] == ["null_byte"]

    s_bidi = scan_text("must \u202Epay", scope="auto", force_python=True)
    assert s_bidi["security_clean"] is False
    assert s_bidi["security_flags"] == ["bidi_control"]

    s_cmd = scan_text("must pay $(whoami)", scope="auto", force_python=True)
    assert s_cmd["security_clean"] is False
    assert s_cmd["security_flags"] == ["shell_injection"]

    # Harmless inline markdown identifier in backticks MUST NOT trip shell_injection.
    s_safe_bt = scan_text("Services must check `audit_mode`.", scope="auto", force_python=True)
    assert s_safe_bt["security_clean"] is True


def test_mutation_sibling_same_polarity_vs_opposite_polarity() -> None:
    # Overlapping siblings with SAME polarity (0 vs 0) -> total partition, NO conflict.
    same = verify_explicit_partition(
        2,
        ["a", "b"],
        1,
        [
            {"id": 1, "depth": 1, "parent_id": None, "guard_dnf": [[1]], "polarity": 0},
            {"id": 2, "depth": 1, "parent_id": None, "guard_dnf": [[2]], "polarity": 0},
        ],
        force_python=True,
    )
    assert same.has_sibling_conflict is False
    assert same.is_total_partition is True
    assert same.positive_fraction == pytest.approx(0.25)

    # Overlapping siblings with OPPOSITE polarity (0 vs 1) -> conflict witness (True, True).
    opp = verify_explicit_partition(
        2,
        ["a", "b"],
        1,
        [
            {"id": 1, "depth": 1, "parent_id": None, "guard_dnf": [[1]], "polarity": 0},
            {"id": 2, "depth": 1, "parent_id": None, "guard_dnf": [[2]], "polarity": 1},
        ],
        force_python=True,
    )
    assert opp.has_sibling_conflict is True
    assert opp.is_total_partition is False
    assert opp.conflict_witness == {"a": True, "b": True}


def test_mutation_tier_boundary_16_bitset_vs_17_robdd() -> None:
    r16 = verify_explicit_partition(
        16,
        [f"v{i}" for i in range(16)],
        1,
        [{"id": 1, "depth": 1, "parent_id": None, "guard_dnf": [[1]], "polarity": 0}],
        force_python=True,
    )
    assert r16.tier_used == "bitset"
    assert r16.positive_fraction == pytest.approx(0.5)

    r17 = verify_explicit_partition(
        17,
        [f"v{i}" for i in range(17)],
        1,
        [{"id": 1, "depth": 1, "parent_id": None, "guard_dnf": [[1]], "polarity": 0}],
        force_python=True,
    )
    assert r17.tier_used == "robdd"
    assert r17.positive_fraction == pytest.approx(0.5)
    assert r17.bdd_nodes >= 1


def test_mutation_negated_guard_and_contract_boundary() -> None:
    spec = "Services must authenticate requests, except when internal and not external_proxy."
    res = compile_to_csi(spec, force_python=True)
    assert res.formula.rule.variables == ("internal", "external_proxy")
    assert res.partition is not None
    assert res.partition.positive_fraction == pytest.approx(0.75)

    @rule_contract(spec, positive_value=True, negative_value=False, force_python=True)
    def must_auth(*, internal: bool = False, external_proxy: bool = False) -> bool:
        return not (internal and not external_proxy)

    assert must_auth.rule_verify()["verified"] is True

    # Mutating `not external_proxy` -> `external_proxy` must fail rule_verify!
    @rule_contract(spec, positive_value=True, negative_value=False, force_python=True)
    def broken_auth(*, internal: bool = False, external_proxy: bool = False) -> bool:
        return not (internal and external_proxy)

    with pytest.raises(GrayCodeError):
        broken_auth.rule_verify()
