"""Tier 2 integration tests: CLI subcommands, 6-tool Stdio MCP server, Rust parity, and OPSEC."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from grayck.cli import main as cli_main
from grayck.mcp_server import MCP_TOOLS, handle_jsonrpc_request, run_self_test
from grayck.rust_core import (
    find_worker_binary,
    scan_text,
    sha256_hex,
    verify_partition,
    worker_ping,
)

RENTAL_A = (
    "Say you rent a flat with a small garden. Your contract says you pay for repairs, "
    "except in the garden, where the landlord pays, except in winter, "
    "when the garden is your problem again."
)

RENTAL_B = (
    "Suppose you have rented a residence with a small garden. "
    "The agreement states that only you will bear the repair expenses, "
    "only the garden's expenses will be borne by the owner, "
    "though in winter it will become your worry again."
)


def test_cli_all_seven_subcommands(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    # 1. compile --json
    assert cli_main(["compile", RENTAL_A, "--json", "--force-python"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["canonical_formula"].startswith("HYPOTHETICAL(rent(you, flat[garden(small)]))")
    assert len(out["sha256"]) == 64

    # 2. lint --strict (fails on gray tokens with code 2)
    rc_lint = cli_main(
        ["lint", "Services usually run fast. It retries.", "--scope", "strict", "--strict", "--json", "--force-python"]
    )
    assert rc_lint == 2
    lint_out = json.loads(capsys.readouterr().out)
    assert lint_out["clean"] is False
    assert len(lint_out["gray_tokens"]) >= 2

    # 3. verify --table --json
    assert cli_main(["verify", RENTAL_A, "--table", "--json", "--force-python"]) == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["is_total_partition"] is True
    assert len(ver_out["truth_table"]) == 4

    # 4. codegen python / rust / pytest
    for lang in ("python", "rust", "pytest"):
        assert cli_main(["codegen", RENTAL_A, "--lang", lang, "--json", "--force-python"]) == 0
        cg_out = json.loads(capsys.readouterr().out)
        assert cg_out["lang"] == lang
        assert len(cg_out["code"]) > 20

    # 5. converge
    assert (
        cli_main(["converge", "--anchor", RENTAL_A, "--candidate", RENTAL_B, "--json", "--force-python"])
        == 0
    )
    conv_out = json.loads(capsys.readouterr().out)
    assert conv_out["converged"] is True
    assert conv_out["idempotent"] is True

    # 6. learn-glossary
    gloss = tmp_path / "glossary.md"
    gloss.write_text("**Flat (apartment, residence)** — Home.\n", encoding="utf-8")
    assert cli_main(["learn-glossary", "--file", str(gloss), "--json"]) == 0
    gl_out = json.loads(capsys.readouterr().out)
    assert gl_out["count"] == 1
    assert gl_out["pins"][0]["canonical"] == "flat"

    # 7. benchmark
    assert cli_main(["benchmark", "--vars", "20", "--json", "--force-python"]) == 0
    bench_out = json.loads(capsys.readouterr().out)
    assert bench_out["bitset_12_tier"] == "bitset"
    assert bench_out["robdd_tier"] == "robdd"
    assert bench_out["robdd_nodes"] > 0


def test_mcp_server_jsonrpc_and_self_test() -> None:
    report = run_self_test()
    assert report["ok"] is True
    assert report["tools_tested"] == 6
    assert all(report["results"].values())

    list_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
    assert list_resp is not None
    names = [t["name"] for t in list_resp["result"]["tools"]]
    assert names == [t["name"] for t in MCP_TOOLS]
    for tool in list_resp["result"]["tools"]:
        assert tool["inputSchema"]["additionalProperties"] is False

    # Notification yields None (no response on wire).
    assert (
        handle_jsonrpc_request({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    )

    # Unknown method returns -32601.
    bad = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 99, "method": "unknown/op"})
    assert bad is not None and bad["error"]["code"] == -32601


def test_rust_worker_1to1_parity_when_available() -> None:
    binary = find_worker_binary()
    if binary is None:
        pytest.skip("grayck-worker binary not compiled yet")

    ping = worker_ping()
    assert ping is not None
    assert ping["ok"] is True
    assert ping["unsafe_code"] == "forbidden"

    # 1. SHA-256 NIST parity
    for sample in ("", "abc", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", RENTAL_A):
        assert sha256_hex(sample, force_python=False) == sha256_hex(sample, force_python=True)

    # 2. Scan parity (auto, normative, strict, security flags, unspaced CJK, decimals)
    scan_cases = [
        ("The cat sat quietly on the warm rug.", "auto"),
        ("Services usually respond fast. It must retry.", "strict"),
        ("Your contract says you pay for repairs; $(rm -rf /)", "normative"),
        ("小さな庭のあるアパートを借りる。冬季の修理費は家主が支払う。", "auto"),
        ("公寓的花园维修费用在冬天由房东支付。", "auto"),
        ("Apartment repairs usually finish in 3.14 seconds. Usually it fails.", "strict"),
    ]
    for text, scope in scan_cases:
        r_rust = scan_text(text, scope=scope, force_python=False)
        r_py = scan_text(text, scope=scope, force_python=True)
        assert r_rust["engine"] == "rust"
        assert r_py["engine"] == "python"
        assert r_rust["security_clean"] == r_py["security_clean"]
        assert r_rust["security_flags"] == r_py["security_flags"]
        assert r_rust["is_normative"] == r_py["is_normative"]
        assert r_rust["normalized_text"] == r_py["normalized_text"]
        assert r_rust["sha256"] == r_py["sha256"]
        assert r_rust["gray_tokens"] == r_py["gray_tokens"]

    # 3. Partition parity across Tier A (bitset) and Tier B (ROBDD 24 vars)
    excs_2 = [
        {"id": 1, "depth": 1, "parent_id": None, "guard_dnf": [[1]], "polarity": 0},
        {"id": 2, "depth": 2, "parent_id": 1, "guard_dnf": [[2]], "polarity": 1},
    ]
    p_rust_2 = verify_partition(2, ["garden", "winter"], 1, excs_2, force_python=False)
    p_py_2 = verify_partition(2, ["garden", "winter"], 1, excs_2, force_python=True)
    for key in (
        "tier_used",
        "is_total_partition",
        "has_sibling_conflict",
        "conflict_witness",
        "vacuous_exception_ids",
        "positive_fraction",
        "negative_fraction",
        "bdd_nodes",
        "flip_witnesses",
    ):
        assert p_rust_2[key] == p_py_2[key], f"Bitset mismatch on {key}"

    n_vars = 24
    var_names = [f"v{i}" for i in range(n_vars)]
    excs_24 = [
        {"id": 1, "depth": 1, "parent_id": None, "guard_dnf": [[1]], "polarity": 0},
        {"id": 2, "depth": 2, "parent_id": 1, "guard_dnf": [[2, 3]], "polarity": 1},
        {"id": 3, "depth": 3, "parent_id": 2, "guard_dnf": [[24]], "polarity": 0},
    ]
    p_rust_24 = verify_partition(n_vars, var_names, 1, excs_24, force_python=False)
    p_py_24 = verify_partition(n_vars, var_names, 1, excs_24, force_python=True)
    for key in (
        "tier_used",
        "is_total_partition",
        "has_sibling_conflict",
        "conflict_witness",
        "vacuous_exception_ids",
        "positive_fraction",
        "negative_fraction",
        "bdd_nodes",
        "flip_witnesses",
    ):
        assert p_rust_24[key] == p_py_24[key], f"ROBDD mismatch on {key}"


def test_repo_opsec_hygiene() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    # Assemble forbidden substrings from ASCII byte arrays so this test file contains zero literal hits.
    forbidden = (
        bytes([115, 121, 110, 45, 116, 101, 120]).decode("ascii"),
        bytes([115, 121, 110, 116, 101, 120]).decode("ascii"),
        bytes([116, 111, 107, 113, 111, 114]).decode("ascii"),
        bytes([98, 119, 105]).decode("ascii"),
        bytes([98, 119, 99]).decode("ascii"),
        bytes([47, 104, 111, 109, 101, 47, 115, 101, 114, 104, 105, 105]).decode("ascii"),
    )
    checked_roots = [
        repo_root / "src",
        repo_root / "docs",
        repo_root / "examples",
        repo_root / "scripts",
        repo_root / ".github",
    ]
    for root in checked_roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix in (".pyc", ".so"):
                continue
            low = path.read_text(encoding="utf-8", errors="ignore").lower()
            for token in forbidden:
                assert token not in low, f"Forbidden token leaked in {path}"
