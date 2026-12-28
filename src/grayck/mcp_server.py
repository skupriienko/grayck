"""6-tool zero-dependency Stdio JSON-RPC 2.0 MCP server for grayck."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from typing import Any

from . import __version__
from .ast_nodes import GrayCodeError
from .codegen import emit_pytest_suite, emit_python_function, emit_rust_function
from .compiler import compile_to_csi, converge_chain
from .lexicon import DEFAULT_LEXICON, GlossaryMiner, QuotientLexicon, QuotientPin
from .partition import verify_explicit_partition, verify_rule_partition
from .rust_core import scan_text

MAX_MCP_CHARS = 8000

MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "grayck_compile",
        "description": (
            "Compile natural-language rules/contracts into a canonical deontic AST, "
            "deterministic SHA-256 digest, idempotent canonical CNL, and partition summary."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["text"],
            "properties": {
                "text": {"type": "string", "description": "Natural-language specification text."},
                "scope": {
                    "type": "string",
                    "enum": ["auto", "normative", "strict"],
                    "default": "auto",
                },
                "strict": {"type": "boolean", "default": False},
                "force_python": {"type": "boolean", "default": False},
                "extra_pins": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["canonical", "aliases"],
                        "properties": {
                            "canonical": {"type": "string"},
                            "aliases": {"type": "array", "items": {"type": "string"}},
                            "category": {"type": "string"},
                        },
                    },
                },
            },
        },
    },
    {
        "name": "grayck_lint",
        "description": (
            "Scan text for security flags (null byte, BiDi controls, shell injection), "
            "normative scope, quotient replacements, and gray tokens (hedges, orphan pronouns)."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["text"],
            "properties": {
                "text": {"type": "string", "description": "Input text to scan."},
                "scope": {
                    "type": "string",
                    "enum": ["auto", "normative", "strict"],
                    "default": "auto",
                },
                "force_python": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "grayck_verify_partition",
        "description": (
            "Verify total binary Boolean partitioning, sibling exception conflicts, "
            "vacuous branches, and Hamming-1 flip witnesses from prose or explicit DNF (up to 64 vars)."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "text": {"type": "string", "description": "Natural-language rule to compile and verify."},
                "num_vars": {"type": "integer", "minimum": 0, "maximum": 64},
                "var_names": {"type": "array", "items": {"type": "string"}},
                "base_polarity": {"type": "integer", "enum": [0, 1]},
                "exceptions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["id", "guard_dnf", "polarity"],
                        "properties": {
                            "id": {"type": "integer"},
                            "depth": {"type": "integer"},
                            "parent_id": {"type": ["integer", "null"]},
                            "guard_dnf": {
                                "type": "array",
                                "items": {"type": "array", "items": {"type": "integer"}},
                            },
                            "polarity": {"type": "integer", "enum": [0, 1]},
                        },
                    },
                },
                "include_table": {"type": "boolean", "default": False},
                "force_python": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "grayck_codegen",
        "description": (
            "Generate deterministic Python, Pure Safe Rust (#![forbid(unsafe_code)]), "
            "or Hamming-1 pytest suites from a natural-language contract."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["text"],
            "properties": {
                "text": {"type": "string"},
                "lang": {"type": "string", "enum": ["python", "rust", "pytest"], "default": "python"},
                "func_name": {"type": "string", "default": "evaluate_rule"},
                "module_name": {"type": "string", "default": "generated_rule"},
                "positive_label": {"type": "string", "default": "POSITIVE"},
                "negative_label": {"type": "string", "default": "NEGATIVE"},
                "force_python": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "grayck_converge",
        "description": (
            "Verify multi-hop semantic fixed-point convergence (P(P(x)) == P(x)) "
            "between an anchor specification and candidate paraphrases or translations."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["anchor", "candidates"],
            "properties": {
                "anchor": {"type": "string"},
                "candidates": {"type": "array", "items": {"type": "string"}},
                "scope": {
                    "type": "string",
                    "enum": ["auto", "normative", "strict"],
                    "default": "auto",
                },
                "force_python": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "grayck_learn_glossary",
        "description": (
            "Deterministically mine QuotientPin alias mappings from Markdown glossary tables, "
            "bold parenthetical definitions, and RFC-2119/bilingual entries."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["markdown"],
            "properties": {
                "markdown": {"type": "string", "description": "Markdown glossary source text."},
            },
        },
    },
)


def _bound_output(payload: Any) -> str:
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if len(text) <= MAX_MCP_CHARS:
        return text
    return text[: MAX_MCP_CHARS - 20] + "\n... [TRUNCATED]"


def _build_lexicon_from_args(raw_pins: Any) -> QuotientLexicon:
    if not raw_pins:
        return DEFAULT_LEXICON
    pins = [
        QuotientPin(
            canonical=str(item["canonical"]),
            aliases=tuple(str(a) for a in item.get("aliases", [])),
            category=str(item.get("category", "custom")),
        )
        for item in raw_pins
    ]
    return DEFAULT_LEXICON.with_pins(pins)


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Dispatch one MCP tool call deterministically."""
    if name == "grayck_compile":
        if "text" not in arguments or not isinstance(arguments["text"], str):
            raise ValueError("'text' (string) is required.")
        lex = _build_lexicon_from_args(arguments.get("extra_pins"))
        res = compile_to_csi(
            arguments["text"],
            scope=str(arguments.get("scope", "auto")),
            lexicon=lex,
            strict=bool(arguments.get("strict", False)),
            force_python=bool(arguments.get("force_python", False)),
        )
        return res.to_dict()

    if name == "grayck_lint":
        if "text" not in arguments or not isinstance(arguments["text"], str):
            raise ValueError("'text' (string) is required.")
        return scan_text(
            arguments["text"],
            scope=str(arguments.get("scope", "auto")),
            pins=DEFAULT_LEXICON.to_worker_pins(),
            force_python=bool(arguments.get("force_python", False)),
        )

    if name == "grayck_verify_partition":
        force_python = bool(arguments.get("force_python", False))
        include_table = bool(arguments.get("include_table", False))
        if "text" in arguments and isinstance(arguments["text"], str):
            res = compile_to_csi(arguments["text"], force_python=force_python)
            report = verify_rule_partition(res.formula.rule, force_python=force_python)
            out = report.to_dict()
            out["formula"] = res.canonical_formula
        elif "num_vars" in arguments:
            report = verify_explicit_partition(
                num_vars=int(arguments["num_vars"]),
                var_names=[str(v) for v in arguments.get("var_names", [])],
                base_polarity=int(arguments.get("base_polarity", 1)),
                exceptions=list(arguments.get("exceptions", [])),
                force_python=force_python,
            )
            out = report.to_dict()
        else:
            raise ValueError("Provide either 'text' or explicit 'num_vars'/'var_names'/'exceptions'.")
        if include_table and report.num_vars <= 8:
            out["truth_table"] = report.truth_table()
        return out

    if name == "grayck_codegen":
        if "text" not in arguments or not isinstance(arguments["text"], str):
            raise ValueError("'text' (string) is required.")
        lang = str(arguments.get("lang", "python"))
        func_name = str(arguments.get("func_name", "evaluate_rule"))
        module_name = str(arguments.get("module_name", "generated_rule"))
        positive_label = str(arguments.get("positive_label", "POSITIVE"))
        negative_label = str(arguments.get("negative_label", "NEGATIVE"))
        force_python = bool(arguments.get("force_python", False))
        res = compile_to_csi(arguments["text"], force_python=force_python)
        rule = res.formula.rule
        if lang == "python":
            code = emit_python_function(
                rule,
                func_name=func_name,
                positive_label=positive_label,
                negative_label=negative_label,
            )
        elif lang == "rust":
            code = emit_rust_function(rule, func_name=func_name)
        elif lang == "pytest":
            report = verify_rule_partition(rule, force_python=force_python)
            code = emit_pytest_suite(
                rule,
                report,
                func_name=func_name,
                module_name=module_name,
                positive_label=positive_label,
                negative_label=negative_label,
            )
        else:
            raise ValueError(f"Unsupported lang: {lang!r}")
        return {
            "lang": lang,
            "func_name": func_name,
            "formula": res.canonical_formula,
            "sha256": res.sha256,
            "code": code,
        }

    if name == "grayck_converge":
        if "anchor" not in arguments or not isinstance(arguments["anchor"], str):
            raise ValueError("'anchor' (string) is required.")
        raw_cands = arguments.get("candidates")
        if not isinstance(raw_cands, list):
            raise ValueError("'candidates' (array of strings) is required.")
        return converge_chain(
            arguments["anchor"],
            [str(c) for c in raw_cands],
            scope=str(arguments.get("scope", "auto")),
            force_python=bool(arguments.get("force_python", False)),
        )

    if name == "grayck_learn_glossary":
        if "markdown" not in arguments or not isinstance(arguments["markdown"], str):
            raise ValueError("'markdown' (string) is required.")
        pins = GlossaryMiner.learn_glossary_from_markdown(arguments["markdown"])
        return {"count": len(pins), "pins": [p.to_dict() for p in pins]}

    raise ValueError(f"Unknown tool: {name!r}")


def handle_jsonrpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 MCP request; return None for JSON-RPC notifications."""
    req_id = req.get("id")
    method = str(req.get("method", ""))
    params = req.get("params") or {}

    if method == "notifications/initialized" and req_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "grayck", "version": __version__},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": list(MCP_TOOLS)},
        }
    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool arguments must be a JSON object."},
            }
        try:
            res = call_tool(tool_name, args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": _bound_output(res)}]},
            }
        except (GrayCodeError, ValueError, KeyError, TypeError, OSError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_self_test() -> dict[str, Any]:
    """Run deterministic JSON-RPC 2.0 self-test across all 6 MCP tools."""
    init_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    list_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    if init_resp is None or list_resp is None:
        return {"ok": False, "tools_tested": 0, "results": {}}
    tools = list_resp["result"]["tools"]

    anchor = (
        "Say you rent a flat with a small garden. Your contract says you pay for repairs, "
        "except in the garden, where the landlord pays, except in winter, "
        "when the garden is your problem again."
    )
    paraphrase = (
        "Let's assume you rent an apartment with a small garden. According to the contract, "
        "you specifically pay the repair costs, excluding the garden portion, "
        "which the landlord pays; however, when winter comes, "
        "the garden becomes a stumbling block for you again."
    )

    samples: list[tuple[str, dict[str, Any]]] = [
        ("grayck_compile", {"text": anchor}),
        ("grayck_lint", {"text": "Services usually respond fast. It must retry.", "scope": "strict"}),
        ("grayck_verify_partition", {"text": anchor, "include_table": True}),
        ("grayck_codegen", {"text": anchor, "lang": "python", "func_name": "who_pays"}),
        ("grayck_converge", {"anchor": anchor, "candidates": [paraphrase]}),
        (
            "grayck_learn_glossary",
            {"markdown": "**Flat (apartment, residence)** — Residential dwelling unit.\n"},
        ),
    ]

    results: dict[str, bool] = {}
    for idx, (tool_name, args) in enumerate(samples, start=3):
        resp = handle_jsonrpc_request(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": args},
            }
        )
        results[tool_name] = (
            resp is not None and "result" in resp and "content" in resp["result"]
        )

    ok = (
        init_resp["result"]["serverInfo"]["name"] == "grayck"
        and len(tools) == len(MCP_TOOLS)
        and all(results.values())
    )
    return {"ok": ok, "tools_tested": len(results), "results": results}


def main(argv: Sequence[str] | None = None) -> int:
    """Run Stdio JSON-RPC 2.0 MCP server loop or ``--self-test``."""
    parser = argparse.ArgumentParser(
        prog="grayck-mcp",
        description="6-tool zero-dependency Stdio JSON-RPC 2.0 MCP server for grayck.",
    )
    parser.add_argument(
        "--self-test", action="store_true", help="Run deterministic MCP self-test."
    )
    args = parser.parse_args(argv)

    if args.self_test:
        report = run_self_test()
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return 0 if report["ok"] else 1

    for line in sys.stdin:
        text = line.strip()
        if not text:
            continue
        try:
            req = json.loads(text)
            if not isinstance(req, dict):
                raise TypeError("JSON-RPC request must be a JSON object.")
            resp = handle_jsonrpc_request(req)
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": str(exc)},
            }
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
