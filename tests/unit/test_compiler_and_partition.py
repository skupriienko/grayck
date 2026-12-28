"""Tier 1 unit tests for compiler fixed-point convergence and dual-tier partition prover."""

from __future__ import annotations

import pytest

from grayck import (
    DeonticRule,
    ExceptBranch,
    GrayCodeError,
    Term,
    compile_to_csi,
    converge_chain,
    verify_explicit_partition,
    verify_rule_partition,
)

EXPECTED_RENTAL_FORMULA = (
    "HYPOTHETICAL(rent(you, flat[garden(small)])) ^ "
    "OBLIGATION(pay(you, repairs), "
    "EXCEPT(garden, pay(landlord), EXCEPT(winter, responsible(you, garden))))"
)

FIVE_RENTAL_VARIANTS = [
    (
        "Original",
        (
            "Say you rent a flat with a small garden. Your contract says you pay for repairs, "
            "except in the garden, where the landlord pays, except in winter, "
            "when the garden is your problem again."
        ),
    ),
    (
        "Path1_20",
        (
            "Suppose you have rented a residence with a small garden. "
            "The agreement states that only you will bear the repair expenses, "
            "only the garden's expenses will be borne by the owner, "
            "though in winter it will become your worry again."
        ),
    ),
    (
        "Path2_20",
        (
            "Let's assume you rent an apartment with a small garden. According to the contract, "
            "you specifically pay the repair costs, excluding the garden portion, "
            "which the landlord pays; however, when winter comes, "
            "the garden becomes a stumbling block for you again."
        ),
    ),
    (
        "Path1_100",
        (
            "Suppose you rent a flat with a small garden. Your contract says you pay for the repairs, "
            "except in the garden, where the landlord pays, except in winter, "
            "when the garden becomes your problem again."
        ),
    ),
    (
        "Path2_100",
        (
            "Let's say you rent a flat with a small garden. "
            "Your contract says you must pay the repair costs, "
            "except in the garden, where the landlord pays, except in winter, "
            "when the garden becomes your difficulty again."
        ),
    ),
]


def test_five_rental_variants_converge_to_exact_formula_and_sha256() -> None:
    digests: set[str] = set()
    for label, text in FIVE_RENTAL_VARIANTS:
        res = compile_to_csi(text, force_python=True)
        assert res.canonical_formula == EXPECTED_RENTAL_FORMULA, f"Mismatch on {label}"
        assert res.gray_tokens == (), f"Unexpected gray tokens on {label}: {res.gray_tokens}"
        assert res.security_clean is True
        assert res.is_normative is True
        # Idempotence: P(P(x)) == P(x)
        recompiled = compile_to_csi(res.canonical_cnl, force_python=True)
        assert recompiled.canonical_formula == res.canonical_formula
        assert recompiled.sha256 == res.sha256
        digests.add(res.sha256)

    assert len(digests) == 1

    # Path1_20 specifically resolves pronoun "it" -> "garden".
    res_p1 = compile_to_csi(FIVE_RENTAL_VARIANTS[1][1], force_python=True)
    assert ("it", "garden") in res_p1.resolved_anaphora

    conv = converge_chain(
        FIVE_RENTAL_VARIANTS[0][1],
        [t for _, t in FIVE_RENTAL_VARIANTS[1:]],
        force_python=True,
    )
    assert conv["converged"] is True
    assert conv["idempotent"] is True
    assert conv["matched_count"] == 4
    assert conv["match_rate"] == 1.0


def test_multilingual_ukrainian_convergence() -> None:
    uk = (
        "Припустимо, ви орендуєте квартиру з невеликим садом. "
        "Договір каже, що ви оплачуєте ремонт, окрім саду, де орендодавець платить, "
        "за винятком зими, коли сад знову стає вашою проблемою."
    )
    res_en = compile_to_csi(FIVE_RENTAL_VARIANTS[0][1], force_python=True)
    res_uk = compile_to_csi(uk, force_python=True)
    assert res_uk.canonical_formula == EXPECTED_RENTAL_FORMULA
    assert res_uk.sha256 == res_en.sha256


def test_generic_software_and_policy_rules() -> None:
    r1 = compile_to_csi(
        "Services must encrypt payloads, except on loopback, unless audit_mode is enabled.",
        force_python=True,
    )
    assert r1.formula.rule.modality == "OBLIGATION"
    assert r1.formula.rule.variables == ("loopback", "audit_mode")
    assert r1.partition is not None
    assert r1.partition.is_total_partition is True
    assert r1.partition.positive_fraction == 0.75
    assert compile_to_csi(r1.canonical_cnl, force_python=True).sha256 == r1.sha256

    r2 = compile_to_csi(
        "Users may read documents, except in secrets, except when role is admin.",
        force_python=True,
    )
    assert r2.formula.rule.modality == "PERMISSION"
    assert r2.formula.rule.variables == ("secrets", "admin")
    assert compile_to_csi(r2.canonical_cnl, force_python=True).sha256 == r2.sha256

    r3 = compile_to_csi(
        "Workers must not delete records, except when archived, unless legal_hold is active.",
        force_python=True,
    )
    assert r3.formula.rule.modality == "PROHIBITION"
    assert r3.formula.rule.variables == ("archived", "legal_hold")
    assert compile_to_csi(r3.canonical_cnl, force_python=True).sha256 == r3.sha256


def test_scope_auto_vs_strict_and_gray_tokens() -> None:
    narrative = "The traveler usually walked fast down the quiet road. It felt peaceful."
    res_auto = compile_to_csi(narrative, scope="auto", force_python=True)
    assert res_auto.is_normative is False
    assert res_auto.gray_tokens == ()

    with pytest.raises(GrayCodeError) as exc_info:
        compile_to_csi(narrative, scope="strict", strict=True, force_python=True)
    codes = {d.code for d in exc_info.value.diagnostics}
    assert "GRAY-HEDGE" in codes
    assert "GRAY-ANAPHORA" in codes

    # Quantified hedge within 2 tokens of numeric bound passes without GRAY-HEDGE.
    quantified = "Services must respond usually within 200 ms."
    res_quant = compile_to_csi(quantified, scope="strict", strict=True, force_python=True)
    assert res_quant.gray_tokens == ()


def test_partition_bitset_and_truth_table() -> None:
    res = compile_to_csi(FIVE_RENTAL_VARIANTS[0][1], force_python=True)
    report = verify_rule_partition(res.formula.rule, force_python=True)
    assert report.tier_used == "bitset"
    assert report.is_total_partition is True
    assert report.has_sibling_conflict is False
    assert report.vacuous_exception_ids == ()
    assert report.positive_fraction == pytest.approx(0.75)
    assert report.negative_fraction == pytest.approx(0.25)
    assert len(report.flip_witnesses) == 2

    w_garden, w_winter = report.flip_witnesses
    assert w_garden.flipped_var == "garden"
    assert w_garden.base_state == {"garden": False, "winter": False}
    assert w_garden.flipped_state == {"garden": True, "winter": False}
    assert (w_garden.polarity_before, w_garden.polarity_after) == (1, 0)

    assert w_winter.flipped_var == "winter"
    assert w_winter.base_state == {"garden": True, "winter": False}
    assert w_winter.flipped_state == {"garden": True, "winter": True}
    assert (w_winter.polarity_before, w_winter.polarity_after) == (0, 1)

    table = report.truth_table()
    assert len(table) == 4
    negative_rows = [row for row in table if row["decision"] == "NEGATIVE"]
    assert len(negative_rows) == 1
    assert negative_rows[0]["state"] == {"garden": True, "winter": False}


def test_partition_sibling_conflict_and_vacuous_detection() -> None:
    # Two siblings sharing parent_id=None with opposite effective polarities on (a=True, b=True).
    rule = DeonticRule(
        modality="OBLIGATION",
        action=Term("pay", ("you", "repairs")),
        polarity=1,
        variables=("a", "b"),
        exceptions=(
            ExceptBranch("a", Term("exempt", ("pay",)), polarity=0, branch_id=1, depth=1),
            ExceptBranch("b", Term("pay", ("you", "repairs")), polarity=1, branch_id=2, depth=1),
        ),
    )
    report = verify_rule_partition(rule, force_python=True)
    assert report.has_sibling_conflict is True
    assert report.is_total_partition is False
    assert report.conflict_witness == {"a": True, "b": True}

    # Vacuous exception: child has same polarity as parent (0 -> 0) and no differing children.
    vacuous_rule = DeonticRule(
        modality="OBLIGATION",
        action=Term("pay", ("you", "repairs")),
        polarity=1,
        variables=("garden", "winter"),
        exceptions=(
            ExceptBranch(
                "garden",
                Term("pay", ("landlord",)),
                polarity=0,
                branch_id=1,
                depth=1,
                exceptions=(
                    ExceptBranch("winter", Term("pay", ("landlord",)), polarity=0, branch_id=2, depth=2),
                ),
            ),
        ),
    )
    vac_report = verify_rule_partition(vacuous_rule, force_python=True)
    assert vac_report.vacuous_exception_ids == (2,)
    assert len(vac_report.flip_witnesses) == 1


def test_partition_robdd_tier_24_and_40_vars() -> None:
    for n_vars in (24, 40):
        var_names = [f"v{i}" for i in range(n_vars)]
        exceptions = [
            {
                "id": 1,
                "depth": 1,
                "parent_id": None,
                "guard_dnf": [[1]],
                "polarity": 0,
            },
            {
                "id": 2,
                "depth": 2,
                "parent_id": 1,
                "guard_dnf": [[2]],
                "polarity": 1,
            },
            {
                "id": 3,
                "depth": 3,
                "parent_id": 2,
                "guard_dnf": [[n_vars]],
                "polarity": 0,
            },
        ]
        report = verify_explicit_partition(
            n_vars, var_names, 1, exceptions, force_python=True
        )
        assert report.tier_used == "robdd"
        assert report.is_total_partition is True
        assert report.vacuous_exception_ids == ()
        # Base 1, -1/2 (v0), +1/4 (v0 & v1), -1/8 (v0 & v1 & v_last) = 0.625
        assert report.positive_fraction == pytest.approx(0.625)
        assert report.negative_fraction == pytest.approx(0.375)
        assert report.bdd_nodes > 0
        assert len(report.flip_witnesses) == 3
        with pytest.raises(ValueError, match="at most 8"):
            report.truth_table()


def test_compiler_handles_over_64_guard_variables_without_crashing() -> None:
    many_guards = " and ".join(f"cond_{i}" for i in range(80))
    long_prose = f"Services must validate input, except when {many_guards}."
    res = compile_to_csi(long_prose, force_python=True)
    assert len(res.formula.rule.variables) == 80
    assert res.partition is None
    assert len(res.sha256) == 64
    assert compile_to_csi(res.canonical_cnl, force_python=True).sha256 == res.sha256


@pytest.mark.parametrize(
    "prose",
    [
        "Information must except restrictions under policy.",
        "Except b a must apply.",
        "Access is provided by the.",
        "Obligation: contract says.",
        "Services must validate tokens, except when except, unless the.",
        "Suppose a b c with the.",
    ],
)
def test_compiler_reserved_words_roundtrip_idempotence(prose: str) -> None:
    r1 = compile_to_csi(prose, force_python=True)
    r2 = compile_to_csi(r1.canonical_cnl, force_python=True)
    assert r2.canonical_formula == r1.canonical_formula
    assert r2.sha256 == r1.sha256
