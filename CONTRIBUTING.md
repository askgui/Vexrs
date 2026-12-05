# Contributing to Vexrs

Thank you for your interest in contributing to Vexrs!

Please read our [Code of Conduct](CODE_OF_CONDUCT.md) and [Governance](GOVERNANCE.md) before getting started.

## License (`MIT OR Apache-2.0`)

This project is dual-licensed under **`MIT OR Apache-2.0`** ([ADR-008](docs/adr/008-licenca-e-dco.md), [`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE)). By submitting a contribution, you agree that it is licensed under the same dual license.

## Developer Certificate of Origin (DCO)

Every commit in a pull request must certify authorship via **DCO 1.1** (<https://developercertificate.org/>) by including a `Signed-off-by` trailer with your name and email:

```bash
git commit -s -m "your commit message"
```

This adds:

```text
Signed-off-by: Your Name <you@example.com>
```

Pull requests without `Signed-off-by` on every commit are rejected by CI.

## AI-Assisted Contributions

AI-assisted contributions are accepted provided that:

1. You have personally reviewed, understood, and verified all generated code and tests.
2. You can honestly certify the DCO 1.1 (`Signed-off-by`) for the entire contribution, confirming you have the right to submit it under `MIT OR Apache-2.0` and that it does not contain proprietary or third-party incompatible code.

## Required Checks Before Opening a PR

Read [`CONVENTIONS.md`](CONVENTIONS.md) and run locally:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -q -p vexrs-cli --locked -- check --report
pnpm -r typecheck && pnpm -r test && pnpm -r build
buf lint
```

## Security Vulnerabilities

Do **not** open a public issue or pull request for security vulnerabilities. See [`SECURITY.md`](SECURITY.md).
