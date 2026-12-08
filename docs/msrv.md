# Workspace MSRV (`Minimum Supported Rust Version`)

Policy defined in [ADR 029](adr/029-politica-msrv.md): the official workspace MSRV is the **highest real minimum required by locked dependencies** (`--locked`). It may only be raised in a minor release, with this table updated and recorded in [`CHANGELOG.md`](../CHANGELOG.md).

> **Current status:** `Cargo.toml` declares workspace `rust-version = "1.88"`, derived from the `rust-version` of locked dependencies (`tonic 0.14.6` requires `1.88`; `prost 0.14.6` requires `1.85`; `zeroize 1.9.2` requires `1.85`). The opt-in Cedar plugin crate `vexrs-cedar` and `vexrs-cli` isolate `rust-version = "1.89"` due to `cedar-policy = "=4.15.0"` (see [ADR 030](adr/030-motor-cedar-plugavel.md)). Compilation under `rustc 1.88.0` and `1.89.0` is configured in the CI `msrv` job (`.github/workflows/ci.yml`) and **has not run yet**; the table below stays marked as pending until it does.

## How to Verify Locally

```bash
rustup toolchain install 1.88.0
cargo +1.88.0 check --workspace --locked --all-targets
```

## Per-Crate Dependency Minimums (`--locked`, normal + build deps)

| Crate | Workspace `rust-version` | Highest dep `rust-version` | Driving dependency | Status |
|---|---|---|---|---|
| `vexrs-core` | `1.88` | none (no external deps) | — | pending `1.88.0` CI compile |
| `vexrs-policy` | `1.88` | none (no external deps) | — | pending `1.88.0` CI compile |
| `vexrs-errors-derive` | `1.88` | `1.71` | `syn 2.0.119` | pending `1.88.0` CI compile |
| `vexrs-errors` | `1.88` | `1.88` | `tonic 0.14.6` | pending `1.88.0` CI compile |
| `vexrs-build` | `1.88` | `1.85` | `prost 0.14.6` | pending `1.88.0` CI compile |
| `vexrs-server` | `1.88` | `1.88` | `tonic 0.14.6` | pending `1.88.0` CI compile |
| `vexrs-testing` | `1.88` | `1.88` | `tonic 0.14.6` | pending `1.88.0` CI compile |
| `vexrs-outbox` | `1.88` | `1.88` | `tonic 0.14.6` (via `vexrs-errors`) | pending `1.88.0` CI compile |
| `vexrs-store` | `1.88` | `1.88` | `tonic 0.14.6` (via `vexrs-errors`) | pending `1.88.0` CI compile |
| `vexrs-store-postgres` | `1.88` | `1.88` | `tonic 0.14.6` / `icu_* 2.4.0` | pending `1.88.0` CI compile |
| `vexrs-store-redis` | `1.88` | `1.88` | `tonic 0.14.6` (via `vexrs-server`; `redis 1.2.2` needs `1.85`) | pending `1.88.0` CI compile |
| `vexrs-cli` | `1.89` (isolated override) | `1.89` | `cedar-policy 4.15.0` (via `vexrs-cedar`) | pending `1.89.0` CI compile |
| `vexrs-cedar` | `1.89` (isolated override) | `1.89` | `cedar-policy 4.15.0` | pending `1.89.0` CI compile |
| `notes-server` | `1.88` | `1.88` | `tonic 0.14.6` | pending `1.88.0` CI compile |
