"""Demonstrates calling the 6-tool zero-dependency JSON-RPC 2.0 MCP server in-process."""

from __future__ import annotations

import json

from grayck.mcp_server import handle_jsonrpc_request, run_self_test


def main() -> None:
    print("=== Self-test ===")
    print(json.dumps(run_self_test(), indent=2))

    print("\n=== Direct tools/call (grayck_verify_partition) ===")
    req = {
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "grayck_verify_partition",
            "arguments": {
                "text": "Users may read documents, except in secrets, except when role is admin.",
                "include_table": True,
            },
        },
    }
    print(json.dumps(handle_jsonrpc_request(req), indent=2))


if __name__ == "__main__":
    main()
