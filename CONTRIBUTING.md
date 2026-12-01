# Contributing

Thank you for your interest in FinTether.

## License

By contributing, you agree that your contributions are licensed under the **Apache License, Version 2.0**, the same license as FinTether (see [LICENSE](LICENSE) and section 5 of that license). You do not need a separate DCO sign-off unless project maintainers later adopt one.

## Build and test

Follow [docs/standard-quickstart.md](docs/standard-quickstart.md) for the supported Standard owner + paired device path from source. Self-host from source: [docs/getting-started.md](docs/getting-started.md). Maintainer build and tests: [docs/developing.md](docs/developing.md).

Typical checks from the repository root:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Some integration and E2E flows require optional bring-your-own components (FinSafe, FinClaw) or Docker; see the docs linked above.

## Pull requests

- Keep changes focused; match existing style and conventions.
- Update user-facing docs when behavior or operator steps change.
- Do not commit secrets, tokens, or environment-specific credentials.