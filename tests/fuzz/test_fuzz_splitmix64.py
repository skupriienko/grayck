"""Tier 4 deterministic SplitMix64 fuzz tests across compiler, scanner, and ROBDD engine."""

from __future__ import annotations

import pytest

from grayck import compile_to_csi, scan_text, verify_explicit_partition


class SplitMix64:
    """Deterministic 64-bit SplitMix64 PRNG for reproducible fuzzing."""

    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def randint(self, lo: int, hi: int) -> int:
        return lo + (self.next_u64() % (hi - lo + 1))

    def choice(self, seq: list[str]) -> str:
        return seq[self.next_u64() % len(seq)]


def test_splitmix64_fuzz_scanner_and_compiler_robustness() -> None:
    rng = SplitMix64(0x67726179636B5F31)
    vocab = [
        "Say", "Suppose", "you", "rent", "flat", "apartment", "garden", "winter",
        "contract", "must", "may", "must not", "except", "unless", "however",
        "usually", "fast", "It", "They", "100", "ms", "services", "encrypt",
        "payloads", "loopback", "audit_mode", "квартира", "сад", "взимку",
        "\0", "\u202E", "$(id)", "`whoami`", "bash -c echo", ",", ";", ".", "  ", "\r\n",
    ]
    for _ in range(150):
        n_tok = rng.randint(1, 24)
        text = " ".join(rng.choice(vocab) for _ in range(n_tok))
        scan = scan_text(text, scope="auto", force_python=True)
        assert isinstance(scan["normalized_text"], str)
        assert len(scan["sha256"]) == 64

        res = compile_to_csi(text, scope="auto", strict=False, force_python=True)
        assert len(res.sha256) == 64
        # Every compiled formula must satisfy CNL round-trip idempotence.
        re_res = compile_to_csi(res.canonical_cnl, scope="auto", strict=False, force_python=True)
        assert re_res.sha256 == res.sha256


def test_splitmix64_fuzz_robdd_partition_invariants() -> None:
    rng = SplitMix64(0x67726179636B5F32)
    for _ in range(40):
        n_vars = rng.randint(17, 36)
        var_names = [f"x{i}" for i in range(n_vars)]
        base_pol = rng.randint(0, 1)
        n_exc = rng.randint(1, 8)
        exceptions: list[dict[str, object]] = []
        for eid in range(1, n_exc + 1):
            pid = None if (eid == 1 or rng.randint(0, 2) == 0) else rng.randint(1, eid - 1)
            depth = 1 if pid is None else int(exceptions[pid - 1]["depth"]) + 1  # type: ignore[arg-type]
            v1 = rng.randint(1, n_vars)
            sign1 = -1 if rng.randint(0, 1) == 0 else 1
            clause = [sign1 * v1]
            if rng.randint(0, 1) == 1:
                v2 = rng.randint(1, n_vars)
                if v2 != v1:
                    sign2 = -1 if rng.randint(0, 1) == 0 else 1
                    clause.append(sign2 * v2)
            exceptions.append(
                {
                    "id": eid,
                    "depth": depth,
                    "parent_id": pid,
                    "guard_dnf": [clause],
                    "polarity": rng.randint(0, 1),
                }
            )

        report = verify_explicit_partition(
            n_vars, var_names, base_pol, exceptions, force_python=True
        )
        assert report.tier_used == "robdd"
        assert report.is_total_partition == (not report.has_sibling_conflict)
        assert report.positive_fraction + report.negative_fraction == pytest.approx(1.0)
        assert 0.0 <= report.positive_fraction <= 1.0
        for w in report.flip_witnesses:
            diffs = [k for k in var_names if w.base_state[k] != w.flipped_state[k]]
            assert diffs == [w.flipped_var]
            assert w.polarity_before != w.polarity_after


@pytest.mark.fuzz_long
def test_splitmix64_long_fuzz_64_vars() -> None:
    rng = SplitMix64(0x67726179636B5F33)
    var_names = [f"v{i}" for i in range(64)]
    for _ in range(10):
        excs = [
            {
                "id": i + 1,
                "depth": i + 1,
                "parent_id": i if i > 0 else None,
                "guard_dnf": [[rng.randint(1, 64)]],
                "polarity": (i + 1) % 2,
            }
            for i in range(10)
        ]
        report = verify_explicit_partition(64, var_names, 1, excs, force_python=True)
        assert report.tier_used == "robdd"
        assert report.positive_fraction + report.negative_fraction == pytest.approx(1.0)
