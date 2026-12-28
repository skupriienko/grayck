"""Command-line interface for grayck (deterministic deontic rule compiler)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .ast_nodes import GrayCodeError
from .codegen import emit_pytest_suite, emit_python_function, emit_rust_function
from .compiler import compile_to_csi, converge_chain
from .lexicon import DEFAULT_LEXICON, GlossaryMiner, QuotientLexicon
from .partition import verify_explicit_partition, verify_rule_partition
from .rust_core import find_worker_binary, scan_text, worker_ping


def _read_text_input(text: str | None, file_path: str | None) -> str:
    if file_path is not None:
        if file_path == "-":
            return sys.stdin.read()
        return Path(file_path).read_text(encoding="utf-8")
    if text is not None:
        if text == "-":
            return sys.stdin.read()
        return text
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise ValueError("Provide text as a positional argument, --file, or stdin.")


def _load_lexicon(glossary_path: str | None) -> QuotientLexicon:
    if not glossary_path:
        return DEFAULT_LEXICON
    md = Path(glossary_path).read_text(encoding="utf-8")
    pins = GlossaryMiner.learn_glossary_from_markdown(md)
    return DEFAULT_LEXICON.with_pins(pins)


def _emit_output(payload: dict[str, Any], *, as_json: bool, human: str) -> None:
    if as_json:
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(human.rstrip() + "\n")


def _cmd_compile(args: argparse.Namespace) -> int:
    text = _read_text_input(args.text, args.file)
    lex = _load_lexicon(args.glossary)
    try:
        res = compile_to_csi(
            text,
            scope=args.scope,
            lexicon=lex,
            strict=args.strict,
            force_python=args.force_python,
        )
    except GrayCodeError as exc:
        err_payload = {
            "ok": False,
            "error": str(exc),
            "diagnostics": [d.to_dict() for d in exc.diagnostics],
        }
        if args.json:
            sys.stdout.write(json.dumps(err_payload, indent=2, ensure_ascii=False) + "\n")
        else:
            sys.stderr.write(f"error: {exc}\n")
        return 2

    lines = [
        f"Formula:   {res.canonical_formula}",
        f"SHA-256:   {res.sha256}",
        f"CNL:       {res.canonical_cnl}",
        f"Normative: {res.is_normative} (scope={res.scope}, engine={res.engine})",
        f"Gray:      {len(res.gray_tokens)}",
    ]
    if res.partition is not None:
        lines.append(
            f"Partition: tier={res.partition.tier_used} total_partition={res.partition.is_total_partition} "
            f"positive={res.partition.positive_fraction:.4f} negative={res.partition.negative_fraction:.4f} "
            f"flips={len(res.partition.flip_witnesses)}"
        )
    _emit_output(res.to_dict(), as_json=args.json, human="\n".join(lines))
    return 0


def _cmd_lint(args: argparse.Namespace) -> int:
    text = _read_text_input(args.text, args.file)
    lex = _load_lexicon(args.glossary)
    scan = scan_text(
        text,
        scope=args.scope,
        pins=lex.to_worker_pins(),
        force_python=args.force_python,
    )
    gray_tokens = list(scan.get("gray_tokens", []))
    security_flags = list(scan.get("security_flags", []))
    clean = len(gray_tokens) == 0 and len(security_flags) == 0
    payload = {
        "clean": clean,
        "scope": args.scope,
        "is_normative": bool(scan.get("is_normative", False)),
        "security_clean": bool(scan.get("security_clean", True)),
        "security_flags": security_flags,
        "gray_tokens": gray_tokens,
        "replacements": scan.get("replacements", []),
        "normalized_text": scan.get("normalized_text", ""),
        "sha256": scan.get("sha256", ""),
        "engine": scan.get("engine", "python"),
    }
    lines = [
        f"Clean:     {clean}",
        f"Normative: {payload['is_normative']} (scope={args.scope}, engine={payload['engine']})",
        f"Security:  {'ok' if payload['security_clean'] else ', '.join(security_flags)}",
        f"Issues:    {len(gray_tokens)}",
    ]
    for gt in gray_tokens:
        lines.append(f"  - [{gt['code']}] @{gt['offset']} {gt['token']!r}: {gt['message']}")
    _emit_output(payload, as_json=args.json, human="\n".join(lines))
    if args.strict and not clean:
        return 2
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.spec_json:
        raw = json.loads(Path(args.spec_json).read_text(encoding="utf-8"))
        report = verify_explicit_partition(
            num_vars=int(raw["num_vars"]),
            var_names=[str(v) for v in raw["var_names"]],
            base_polarity=int(raw["base_polarity"]),
            exceptions=list(raw.get("exceptions", [])),
            force_python=args.force_python,
        )
        formula_str = "<explicit-dnf>"
    else:
        text = _read_text_input(args.text, args.file)
        lex = _load_lexicon(args.glossary)
        res = compile_to_csi(
            text,
            scope=args.scope,
            lexicon=lex,
            strict=args.strict,
            force_python=args.force_python,
        )
        report = verify_rule_partition(res.formula.rule, force_python=args.force_python)
        formula_str = res.canonical_formula

    payload = report.to_dict()
    payload["formula"] = formula_str
    if args.table and report.num_vars <= 8:
        payload["truth_table"] = report.truth_table()

    lines = [
        f"Formula:           {formula_str}",
        f"Tier / Engine:     {report.tier_used} / {report.engine}",
        f"Total Partition:   {report.is_total_partition}",
        f"SiblingConflict:   {report.has_sibling_conflict}",
        f"Vacuous IDs:       {list(report.vacuous_exception_ids)}",
        f"Positive/Negative: {report.positive_fraction:.4f} / {report.negative_fraction:.4f}",
        f"BDD Nodes:         {report.bdd_nodes}",
        f"Flip Witnesses:    {len(report.flip_witnesses)}",
    ]
    if report.conflict_witness is not None:
        lines.append(f"ConflictWitness: {report.conflict_witness}")
    for w in report.flip_witnesses:
        lines.append(
            f"  - exc={w.exception_id} depth={w.depth} flip={w.flipped_var}: "
            f"{w.polarity_before} -> {w.polarity_after} "
            f"({w.base_state} -> {w.flipped_state})"
        )
    if args.table and report.num_vars <= 8:
        lines.append("Truth Table:")
        for row in report.truth_table():
            lines.append(f"  {row['state']} -> {row['decision']} ({row['polarity']})")

    _emit_output(payload, as_json=args.json, human="\n".join(lines))
    if not report.is_total_partition:
        return 2
    if args.strict and report.vacuous_exception_ids:
        return 2
    return 0


def _cmd_codegen(args: argparse.Namespace) -> int:
    text = _read_text_input(args.text, args.file)
    lex = _load_lexicon(args.glossary)
    res = compile_to_csi(
        text,
        scope=args.scope,
        lexicon=lex,
        strict=args.strict,
        force_python=args.force_python,
    )
    rule = res.formula.rule
    if args.lang == "python":
        code = emit_python_function(
            rule,
            func_name=args.func_name,
            positive_label=args.positive_label,
            negative_label=args.negative_label,
        )
    elif args.lang == "rust":
        code = emit_rust_function(rule, func_name=args.func_name)
    else:
        report = verify_rule_partition(rule, force_python=args.force_python)
        code = emit_pytest_suite(
            rule,
            report,
            func_name=args.func_name,
            module_name=args.module_name,
            positive_label=args.positive_label,
            negative_label=args.negative_label,
        )

    payload = {
        "lang": args.lang,
        "func_name": args.func_name,
        "formula": res.canonical_formula,
        "sha256": res.sha256,
        "code": code,
    }
    _emit_output(payload, as_json=args.json, human=code)
    return 0


def _cmd_converge(args: argparse.Namespace) -> int:
    candidates: list[str] = list(args.candidate or [])
    if args.file:
        raw_text = Path(args.file).read_text(encoding="utf-8").strip()
        if raw_text.startswith("["):
            loaded = json.loads(raw_text)
            candidates.extend(str(item) for item in loaded)
        else:
            candidates.extend(line.strip() for line in raw_text.splitlines() if line.strip())

    anchor = args.anchor
    if not anchor and candidates:
        anchor = candidates.pop(0)
    if not anchor:
        raise ValueError("Provide --anchor and at least one --candidate or --file.")

    lex = _load_lexicon(args.glossary)
    report = converge_chain(
        anchor,
        candidates,
        lexicon=lex,
        scope=args.scope,
        force_python=args.force_python,
    )
    lines = [
        f"Converged:  {report['converged']} (idempotent={report['idempotent']})",
        f"Matched:    {report['matched_count']}/{report['total_candidates']} ({report['match_rate']:.1%})",
        f"Anchor:     {report['anchor_formula']}",
        f"SHA-256:    {report['anchor_sha256']}",
    ]
    _emit_output(report, as_json=args.json, human="\n".join(lines))
    return 0 if report["converged"] else 2


def _cmd_learn_glossary(args: argparse.Namespace) -> int:
    text = _read_text_input(args.text, args.file)
    pins = GlossaryMiner.learn_glossary_from_markdown(text)
    payload = {
        "count": len(pins),
        "pins": [p.to_dict() for p in pins],
    }
    lines = [f"Mined {len(pins)} QuotientPin(s):"]
    for p in pins:
        lines.append(f"  - {p.canonical} <- {', '.join(p.aliases)} [{p.category}]")
    _emit_output(payload, as_json=args.json, human="\n".join(lines))
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    sample = (
        "Say you rent a flat with a small garden. Your contract says you pay for repairs, "
        "except in the garden, where the landlord pays, except in winter, "
        "when the garden is your problem again."
    )
    t0 = time.perf_counter()
    res = compile_to_csi(sample, scope=args.scope, force_python=args.force_python)
    compile_ms = (time.perf_counter() - t0) * 1000.0

    # Tier A (bitset) benchmark: 12 vars, nested chain of 6 exceptions.
    t1 = time.perf_counter()
    excs_12 = [
        {
            "id": i + 1,
            "depth": i + 1,
            "parent_id": i if i > 0 else None,
            "guard_dnf": [[i + 1]],
            "polarity": (i + 1) % 2,
        }
        for i in range(6)
    ]
    rep_12 = verify_explicit_partition(
        12,
        [f"v{i}" for i in range(12)],
        1,
        excs_12,
        force_python=args.force_python,
    )
    bitset_ms = (time.perf_counter() - t1) * 1000.0

    # Tier B (ROBDD) benchmark: N vars (default 24), nested chain of 8 exceptions.
    n_vars = max(17, min(64, int(args.vars)))
    t2 = time.perf_counter()
    excs_robdd = [
        {
            "id": i + 1,
            "depth": i + 1,
            "parent_id": i if i > 0 else None,
            "guard_dnf": [[i + 1]],
            "polarity": (i + 1) % 2,
        }
        for i in range(8)
    ]
    rep_robdd = verify_explicit_partition(
        n_vars,
        [f"v{i}" for i in range(n_vars)],
        1,
        excs_robdd,
        force_python=args.force_python,
    )
    robdd_ms = (time.perf_counter() - t2) * 1000.0

    worker_bin = find_worker_binary()
    ping = worker_ping() if not args.force_python else None
    payload = {
        "version": __version__,
        "rust_worker_found": worker_bin is not None,
        "rust_worker_healthy": bool(ping and ping.get("ok")),
        "force_python": args.force_python,
        "compile_ms": round(compile_ms, 3),
        "compile_sha256": res.sha256,
        "bitset_12_ms": round(bitset_ms, 3),
        "bitset_12_tier": rep_12.tier_used,
        "bitset_12_engine": rep_12.engine,
        "robdd_vars": n_vars,
        "robdd_ms": round(robdd_ms, 3),
        "robdd_tier": rep_robdd.tier_used,
        "robdd_nodes": rep_robdd.bdd_nodes,
        "robdd_engine": rep_robdd.engine,
    }
    lines = [
        f"grayck v{__version__} benchmark (force_python={args.force_python})",
        f"Rust worker: found={payload['rust_worker_found']} healthy={payload['rust_worker_healthy']}",
        f"Compile:     {payload['compile_ms']} ms (sha256={res.sha256[:16]}...)",
        f"Bitset (12): {payload['bitset_12_ms']} ms [{rep_12.engine}/{rep_12.tier_used}]",
        f"ROBDD ({n_vars}): {payload['robdd_ms']} ms [{rep_robdd.engine}/{rep_robdd.tier_used}, nodes={rep_robdd.bdd_nodes}]",
    ]
    _emit_output(payload, as_json=args.json, human="\n".join(lines))
    return 0


def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    p.add_argument(
        "--strict",
        action="store_true",
        help="Fail with exit code 2 on any gray token, security flag, or vacuous branch.",
    )
    p.add_argument(
        "--scope",
        choices=["auto", "normative", "strict"],
        default="auto",
        help="Gray-token linting scope (default: auto).",
    )
    p.add_argument(
        "--force-python",
        action="store_true",
        help="Bypass the Rust worker and force the 1:1 pure-Python fallback.",
    )
    p.add_argument("--glossary", default=None, help="Optional Markdown glossary file to mine pins.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grayck",
        description="Deterministic deontic interlingua compiler and binary Boolean partition prover.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_compile = sub.add_parser("compile", help="Compile prose to canonical deontic AST + SHA-256.")
    p_compile.add_argument("text", nargs="?", default=None, help="Input text or '-' for stdin.")
    p_compile.add_argument("--file", default=None, help="Read input text from file.")
    _add_common_flags(p_compile)

    p_lint = sub.add_parser("lint", help="Lint text for security markers and gray tokens.")
    p_lint.add_argument("text", nargs="?", default=None, help="Input text or '-' for stdin.")
    p_lint.add_argument("--file", default=None, help="Read input text from file.")
    _add_common_flags(p_lint)

    p_verify = sub.add_parser("verify", help="Verify total binary Boolean partition.")
    p_verify.add_argument("text", nargs="?", default=None, help="Input text or '-' for stdin.")
    p_verify.add_argument("--file", default=None, help="Read input text from file.")
    p_verify.add_argument("--spec-json", default=None, help="Verify explicit DNF partition JSON.")
    p_verify.add_argument("--table", action="store_true", help="Include truth table (m <= 8).")
    _add_common_flags(p_verify)

    p_codegen = sub.add_parser("codegen", help="Emit Python, Rust, or Hamming-1 pytest suite.")
    p_codegen.add_argument("text", nargs="?", default=None, help="Input text or '-' for stdin.")
    p_codegen.add_argument("--file", default=None, help="Read input text from file.")
    p_codegen.add_argument("--lang", choices=["python", "rust", "pytest"], default="python")
    p_codegen.add_argument("--func-name", default="evaluate_rule")
    p_codegen.add_argument("--module-name", default="generated_rule")
    p_codegen.add_argument("--positive-label", default="POSITIVE")
    p_codegen.add_argument("--negative-label", default="NEGATIVE")
    _add_common_flags(p_codegen)

    p_conv = sub.add_parser("converge", help="Check multi-hop fixed-point semantic convergence.")
    p_conv.add_argument("--anchor", default=None, help="Anchor specification text.")
    p_conv.add_argument(
        "--candidate", action="append", default=[], help="Candidate paraphrase/translation."
    )
    p_conv.add_argument("--file", default=None, help="JSON list or newline-delimited candidates.")
    _add_common_flags(p_conv)

    p_gloss = sub.add_parser("learn-glossary", help="Mine QuotientPins from Markdown glossary.")
    p_gloss.add_argument("text", nargs="?", default=None, help="Markdown text or '-' for stdin.")
    p_gloss.add_argument("--file", default=None, help="Markdown glossary file path.")
    _add_common_flags(p_gloss)

    p_bench = sub.add_parser("benchmark", help="Run compiler, bitset, and ROBDD self-benchmark.")
    p_bench.add_argument("--vars", type=int, default=24, help="Variable count for ROBDD tier (17..64).")
    _add_common_flags(p_bench)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "compile":
            return _cmd_compile(args)
        if args.command == "lint":
            return _cmd_lint(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "codegen":
            return _cmd_codegen(args)
        if args.command == "converge":
            return _cmd_converge(args)
        if args.command == "learn-glossary":
            return _cmd_learn_glossary(args)
        if args.command == "benchmark":
            return _cmd_benchmark(args)
        parser.error(f"Unknown command: {args.command}")
        return 1
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        if getattr(args, "json", False):
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}) + "\n")
        else:
            sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
