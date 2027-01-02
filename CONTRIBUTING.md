# Contributing

Issues and pull requests are welcome, in English or Spanish. *Se puede escribir en español.* Code, comments and commit messages are in English.

- **A problem or an idea:** open an [issue](https://github.com/crazyro6/bitoxide/issues/new/choose).
- **A security problem:** never in an issue, see [SECURITY.md](SECURITY.md).
- **Code:** read the [security rules](docs/design.md#security-rules) first. How to build is in the [README](README.md#build).

Before opening a pull request, run this in the folder you changed (`core` or `app`):

```sh
cargo fmt
cargo clippy --all-targets
cargo test
```

Tests that need a server are explained in [core/tests/README.md](core/tests/README.md) and [app/tests/README.md](app/tests/README.md).

Use made-up data only, and never paste a real password, key or vault export.
