"""Quickstart example demonstrating grayck compilation, convergence, and @rule_contract."""

from __future__ import annotations

from grayck import (
    compile_to_csi,
    converge_chain,
    emit_python_function,
    emit_rust_function,
    rule_contract,
    verify_rule_partition,
)

ORIGINAL = (
    "Say you rent a flat with a small garden. Your contract says you pay for repairs, "
    "except in the garden, where the landlord pays, except in winter, "
    "when the garden is your problem again."
)

PARAPHRASE = (
    "Suppose you have rented a residence with a small garden. "
    "The agreement states that only you will bear the repair expenses, "
    "only the garden's expenses will be borne by the owner, "
    "though in winter it will become your worry again."
)


@rule_contract(ORIGINAL, positive_value="tenant", negative_value="landlord")
def who_pays(*, garden: bool = False, winter: bool = False) -> str:
    if garden and not winter:
        return "landlord"
    return "tenant"


def main() -> None:
    res = compile_to_csi(ORIGINAL)
    print("Canonical formula:", res.canonical_formula)
    print("SHA-256:          ", res.sha256)
    print("Canonical CNL:    ", res.canonical_cnl)

    conv = converge_chain(ORIGINAL, [PARAPHRASE])
    print("Converged:        ", conv["converged"], "idempotent:", conv["idempotent"])

    report = verify_rule_partition(res.formula.rule)
    print(
        f"Partition:        tier={report.tier_used}, total={report.is_total_partition}, "
        f"positive={report.positive_fraction:.2%}, flips={len(report.flip_witnesses)}"
    )

    verified = who_pays.rule_verify()
    print("@rule_contract:   ", verified)
    print("\n--- Generated Python ---\n" + emit_python_function(res.formula.rule, "who_pays"))
    print("--- Generated Rust ---\n" + emit_rust_function(res.formula.rule, "who_pays"))


if __name__ == "__main__":
    main()
