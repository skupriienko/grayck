# Contributing

Thank you for contributing to `grayck`!

## Development Setup

```bash
python -m pip install -e ".[dev]"
make verify
```

## Standards

- Zero third-party runtime dependencies in `[project].dependencies`.
- Pure Safe Rust (`#![forbid(unsafe_code)]`) in `rust/` with 1:1 pure-Python fallback parity in `src/grayck/rust_core/fallback.py`.
- All 5 test tiers (`unit`, `integration`, `property`, `fuzz`, `mutation`) must pass under `pytest -W error`.
- `ruff check src tests`, `mypy --strict src/grayck`, and `bandit -q -r src` must pass with zero warnings.
- Never commit build artifacts, caches, or local filesystem paths.
