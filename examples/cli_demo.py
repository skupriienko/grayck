"""Demonstrates invoking the grayck CLI programmatically."""

from __future__ import annotations

from grayck.cli import main as cli_main


def main() -> None:
    rule = (
        "Services must encrypt payloads, except on loopback, "
        "unless audit_mode is enabled."
    )
    print("=== grayck compile ===")
    cli_main(["compile", rule])
    print("\n=== grayck verify --table ===")
    cli_main(["verify", rule, "--table"])
    print("\n=== grayck codegen --lang python ===")
    cli_main(["codegen", rule, "--lang", "python", "--func-name", "must_encrypt"])


if __name__ == "__main__":
    main()
