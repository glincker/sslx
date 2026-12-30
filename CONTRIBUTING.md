# Contributing

Found a bug? Open an issue with the command you ran and the output.

Have a question? Ask in [Discussions](https://github.com/glincker/sslx/discussions/categories/q-a).

Found a security problem? Do not open an issue. [Report it privately](https://github.com/glincker/sslx/security/advisories/new), see [SECURITY.md](SECURITY.md).

Want to add a feature? Open an issue first to discuss it, then a PR. Run `cargo test` before submitting.

## Dev setup

```bash
git clone https://github.com/glincker/sslx
cd sslx
cargo build
cargo test
```

## Before submitting a PR

- `cargo test` passes
- `cargo clippy --all-targets -- -D warnings` is clean
- `cargo fmt --all` has been run
