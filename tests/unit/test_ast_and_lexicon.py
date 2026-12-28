"""Tier 1 unit tests for AST nodes, QuotientLexicon, GlossaryMiner, and Damerau-Levenshtein."""

from __future__ import annotations

import dataclasses

import pytest

from grayck import (
    DEFAULT_LEXICON,
    CanonicalFormula,
    DeonticRule,
    ExceptBranch,
    GlossaryMiner,
    GrayCodeError,
    QuotientLexicon,
    QuotientPin,
    Term,
    damerau_levenshtein,
    suggest_canonical,
)


def test_ast_nodes_frozen_and_render() -> None:
    garden_mod = Term("garden", ("small",))
    flat_term = Term("flat", (), (garden_mod,))
    assert flat_term.render() == "flat[garden(small)]"

    premise = Term("rent", ("you", flat_term))
    assert premise.render() == "rent(you, flat[garden(small)])"

    exc_winter = ExceptBranch("winter", Term("responsible", ("you", "garden")), polarity=1, depth=2)
    exc_garden = ExceptBranch(
        "garden",
        Term("pay", ("landlord",)),
        polarity=0,
        exceptions=(exc_winter,),
        depth=1,
    )
    rule = DeonticRule(
        modality="OBLIGATION",
        action=Term("pay", ("you", "repairs")),
        polarity=1,
        exceptions=(exc_garden,),
        variables=("garden", "winter"),
    )
    formula = CanonicalFormula(premise=premise, rule=rule)

    expected_ascii = (
        "HYPOTHETICAL(rent(you, flat[garden(small)])) ^ "
        "OBLIGATION(pay(you, repairs), "
        "EXCEPT(garden, pay(landlord), EXCEPT(winter, responsible(you, garden))))"
    )
    assert formula.render() == expected_ascii
    assert formula.render(ascii_only=False) == expected_ascii.replace(" ^ ", " \u2227 ")
    assert formula.to_dict()["rendered_ascii"] == expected_ascii

    with pytest.raises(dataclasses.FrozenInstanceError):
        flat_term.predicate = "mutated"  # type: ignore[misc]


def test_gray_code_error_is_value_error() -> None:
    err = GrayCodeError("bad gray token", counterexample={"garden": True})
    assert isinstance(err, ValueError)
    assert err.counterexample == {"garden": True}


@pytest.mark.parametrize(
    ("surface", "expected"),
    [
        ("apartment", "flat"),
        ("residence", "flat"),
        ("квартира", "flat"),
        ("Wohnung", "flat"),
        ("appartement", "flat"),
        ("piso", "flat"),
        ("asunto", "flat"),
        ("daire", "flat"),
        ("бүт", "flat"),
        ("stumbling block", "responsible"),
        ("headache", "responsible"),
        ("проблема", "responsible"),
        ("Sorge", "responsible"),
        ("problème", "responsible"),
        ("ongelma", "responsible"),
        ("sorun", "responsible"),
        ("dificultad", "responsible"),
        ("repair expenses", "repairs"),
        ("repair costs", "repairs"),
        ("ремонт", "repairs"),
        ("орендодавець", "landlord"),
        ("Vermieter", "landlord"),
        ("propriétaire", "landlord"),
        ("vuokranantaja", "landlord"),
        ("puutarha", "garden"),
        ("bahçe", "garden"),
        ("lorategi", "garden"),
        ("взимку", "winter"),
        ("talvi", "winter"),
        ("kış", "winter"),
        ("negu", "winter"),
        ("невеликий", "small"),
        ("txiki", "small"),
    ],
)
def test_default_lexicon_multilingual_projection(surface: str, expected: str) -> None:
    projected, _ = DEFAULT_LEXICON.project(f"The {surface} rule.")
    assert expected in projected
    # Idempotence: f(f(x)) == f(x)
    projected_twice, _ = DEFAULT_LEXICON.project(projected)
    assert projected_twice == projected


def test_lexicon_longest_match_and_idempotence() -> None:
    lex = QuotientLexicon(
        [
            QuotientPin("repairs", ("repair costs", "repair")),
            QuotientPin("flat", ("apartment",)),
        ]
    )
    once, reps = lex.project("You pay repair costs for the apartment.")
    assert once == "You pay repairs for the flat."
    assert len(reps) == 2
    twice, reps2 = lex.project(once)
    assert twice == once
    assert reps2 == ()


def test_glossary_miner_markdown_formats() -> None:
    md = """
# Domain Glossary

- **Flat (apartment, residence, dwelling)** — Residential rental unit.
- **MUST** (REQUIRED, SHALL): Absolute normative obligation.
- **Garden** — **Сад / Yard**

| Canonical | Aliases | Notes |
| --- | --- | --- |
| landlord | owner, lessor, proprietor | Property owner |
| repairs | repair costs; maintenance | Upkeep expenses |
"""
    pins = GlossaryMiner.learn_glossary_from_markdown(md)
    by_canon = {p.canonical: set(p.aliases) for p in pins}
    assert {"apartment", "residence", "dwelling"}.issubset(by_canon["flat"])
    assert {"required", "shall"}.issubset(by_canon["must"])
    assert {"сад", "yard"}.issubset(by_canon["garden"])
    assert {"owner", "lessor", "proprietor"}.issubset(by_canon["landlord"])
    assert {"repair costs", "maintenance"}.issubset(by_canon["repairs"])


def test_damerau_levenshtein_and_suggest_canonical() -> None:
    assert damerau_levenshtein("garden", "garden") == 0
    assert damerau_levenshtein("graden", "garden") == 1  # transposition
    assert damerau_levenshtein("gaden", "garden") == 1
    assert damerau_levenshtein("wintrs", "winter") == 2
    assert suggest_canonical("graden", DEFAULT_LEXICON) == "garden"
    assert suggest_canonical("landlrod", DEFAULT_LEXICON) == "landlord"
    assert suggest_canonical("zzzzzzzzz", DEFAULT_LEXICON) is None
