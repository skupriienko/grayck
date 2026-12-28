# Security Policy

## Reporting a Vulnerability

Please do not open public issues for security vulnerabilities.
Report privately via GitHub Security Advisories for this repository.

## Built-In Safety Guarantees

- Zero third-party Python runtime dependencies (`dependencies = []`).
- Pure Safe Rust worker (`#![forbid(unsafe_code)]`) with zero external crates.
- Subprocess invocations strictly use `shell=False` and bounded timeouts.
- Input scanning flags null bytes, Unicode BiDi control characters, and shell command-substitution tokens before compilation.
