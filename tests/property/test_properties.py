"""Tier 3 property-based tests (Hypothesis) proving algebraic invariants."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from grayck import (
    DEFAULT_LEXICON,
    canonicalize_text,
    compile_to_csi,
    damerau_levenshtein,
)
from grayck.rust_core.fallback import verify_partition_py


@settings(max_examples=80, deadline=None)
@given(st.text(max_size=120))
def test_canonicalize_text_is_strictly_idempotent(text: str) -> None:
    once = canonicalize_text(text)
    twice = canonicalize_text(once)
    assert twice == once


@settings(max_examples=80, deadline=None)
@given(
    st.lists(
        st.sampled_from(
            [
                "apartment",
                "flat",
                "residence",
                "garden",
                "yard",
                "winter",
                "взимку",
                "landlord",
                "owner",
                "repairs",
                "repair costs",
                "problem",
                "stumbling block",
                "small",
                "квартира",
                "the",
                "in",
                "for",
                ",",
                ".",
            ]
        ),
        min_size=1,
        max_size=20,
    )
)
def test_quotient_lexicon_projection_is_idempotent(words: list[str]) -> None:
    sentence = " ".join(words)
    once, _ = DEFAULT_LEXICON.project(sentence)
    twice, reps2 = DEFAULT_LEXICON.project(once)
    assert twice == once
    assert reps2 == ()


@settings(max_examples=60, deadline=None)
@given(
    st.text(alphabet="abcdefg", max_size=8),
    st.text(alphabet="abcdefg", max_size=8),
    st.text(alphabet="abcdefg", max_size=8),
)
def test_damerau_levenshtein_symmetry_and_identity(a: str, b: str, c: str) -> None:
    assert damerau_levenshtein(a, a) == 0
    assert damerau_levenshtein(a, b) == damerau_levenshtein(b, a)
    assert (damerau_levenshtein(a, b) == 0) == (a == b)
    assert damerau_levenshtein(a, b) <= max(len(a), len(b))
    assert damerau_levenshtein(b, c) >= abs(len(b) - len(c))


@settings(max_examples=50, deadline=None)
@given(
    modality=st.sampled_from(["must", "must not", "may"]),
    subject=st.sampled_from(["services", "users", "clients", "workers"]),
    verb=st.sampled_from(["encrypt", "read", "audit", "archive"]),
    obj=st.sampled_from(["payloads", "documents", "records", "logs"]),
    guards=st.lists(
        st.sampled_from(["loopback", "audit_mode", "secrets", "admin", "staging", "hotfix"]),
        min_size=0,
        max_size=4,
        unique=True,
    ),
)
def test_compiler_cnl_roundtrip_projection_idempotence(
    modality: str,
    subject: str,
    verb: str,
    obj: str,
    guards: list[str],
) -> None:
    text = f"{subject.capitalize()} {modality} {verb} {obj}"
    for idx, g in enumerate(guards):
        conn = "except when" if idx % 2 == 0 else "unless"
        text += f", {conn} {g}"
    text += "."

    r1 = compile_to_csi(text, force_python=True)
    r2 = compile_to_csi(r1.canonical_cnl, force_python=True)
    assert r2.canonical_formula == r1.canonical_formula
    assert r2.sha256 == r1.sha256


@settings(max_examples=60, deadline=None)
@given(
    num_vars=st.integers(min_value=1, max_value=6),
    base_pol=st.integers(min_value=0, max_value=1),
    data=st.data(),
)
def test_bitset_and_robdd_exact_equivalence(
    num_vars: int,
    base_pol: int,
    data: st.DataObject,
) -> None:
    var_names = [f"v{i}" for i in range(num_vars)]
    n_exc = data.draw(st.integers(min_value=0, max_value=5))
    exceptions: list[dict[str, object]] = []
    for eid in range(1, n_exc + 1):
        parent_choices: list[int | None] = [None, *range(1, eid)]
        pid = data.draw(st.sampled_from(parent_choices))
        depth = 1 if pid is None else int(exceptions[pid - 1]["depth"]) + 1  # type: ignore[arg-type]
        n_clauses = data.draw(st.integers(min_value=0, max_value=2))
        dnf: list[list[int]] = []
        for _ in range(n_clauses):
            clause_len = data.draw(st.integers(min_value=1, max_value=min(3, num_vars)))
            vars_chosen = data.draw(
                st.lists(
                    st.integers(min_value=1, max_value=num_vars),
                    min_size=clause_len,
                    max_size=clause_len,
                    unique=True,
                )
            )
            signs = data.draw(
                st.lists(st.sampled_from([-1, 1]), min_size=clause_len, max_size=clause_len)
            )
            dnf.append([s * v for s, v in zip(signs, vars_chosen)])
        pol = data.draw(st.integers(min_value=0, max_value=1))
        exceptions.append(
            {
                "id": eid,
                "depth": depth,
                "parent_id": pid,
                "guard_dnf": dnf,
                "polarity": pol,
            }
        )

    res_bit = verify_partition_py(num_vars, var_names, base_pol, exceptions, force_tier="bitset")
    res_bdd = verify_partition_py(num_vars, var_names, base_pol, exceptions, force_tier="robdd")

    assert res_bit["is_total_partition"] == res_bdd["is_total_partition"]
    assert res_bit["has_sibling_conflict"] == res_bdd["has_sibling_conflict"]
    assert res_bit["conflict_witness"] == res_bdd["conflict_witness"]
    assert res_bit["vacuous_exception_ids"] == res_bdd["vacuous_exception_ids"]
    assert res_bit["positive_fraction"] == res_bdd["positive_fraction"]
    assert res_bit["negative_fraction"] == res_bdd["negative_fraction"]
    assert res_bit["flip_witnesses"] == res_bdd["flip_witnesses"]
