# Contributing

Contributions are welcome for defensive, explicitly authorized network
operations and audit workflows.

Before submitting a change:

1. Read `CODEX.md` and preserve its safety invariants.
2. Do not include customer names, real network ranges, audit output, databases,
   credentials, certificates, `.env`, or generated packages.
3. Run `cargo fmt --all -- --check`.
4. Run `cargo test --locked`.
5. Run `cargo clippy --all-targets --locked -- -D warnings`.
6. For packaging changes, run `./build-deb.sh --validate-only`.

Keep pull requests focused and document any changes to scan scope, privilege,
storage, service exposure, or confirmation behavior.
