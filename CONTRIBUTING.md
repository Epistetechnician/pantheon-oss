# Contributing

Open an issue before a large change. Before sending a pull request, run:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Add a test for every behaviour you change. Never commit real keys, tokens or personal data, including in tests. Contributions are accepted under the MIT license.
