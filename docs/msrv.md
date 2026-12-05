# MSRV do Workspace (`Minimum Supported Rust Version`)

Política definida no [ADR-029](adr/029-politica-msrv.md): o MSRV oficial do workspace é o **maior mínimo real exigido pelas dependências** com `--locked`. Ele só pode ser elevado em lançamento de versão menor, com atualização desta tabela e registro em [`CHANGELOG.md`](../CHANGELOG.md).

> **Estado atual (não verificado):** o `Cargo.toml` na raiz declara `rust-version = "1.75"`, mas **ainda não foi compilado com o toolchain `1.75.0`** (tarefa H5.1 em [`docs/HARDENING.md`](HARDENING.md)). O ambiente atual de desenvolvimento usa `rustc 1.96.0`.

## Como medir (H5.1)

```bash
rustup toolchain install 1.75.0
cargo +1.75.0 check --workspace --locked --all-targets
```

Se falhar em alguma dependência do `Cargo.lock` (ex.: `tonic 0.14.6`, `tokio 1.54.1`, `hyper 1.12.0`, `axum 0.8.9`, `getrandom 0.4.3`), use `cargo-msrv` por crate e atualize o `rust-version` da raiz e a tabela abaixo antes do corte `v1.0`.

## Tabela por crate

| Crate | `rust-version` declarado | MSRV medido (`--locked`) | Estado |
|---|---|---|---|
| `vexrs-core` | `1.75` | pendente H5.1 | não medido |
| `vexrs-policy` | `1.75` | pendente H5.1 | não medido |
| `vexrs-errors` | `1.75` | pendente H5.1 | não medido |
| `vexrs-errors-derive` | `1.75` | pendente H5.1 | não medido |
| `vexrs-build` | `1.75` | pendente H5.1 | não medido |
| `vexrs-server` | `1.75` | pendente H5.1 | não medido |
| `vexrs-testing` | `1.75` | pendente H5.1 | não medido |
| `vexrs-outbox` | `1.75` | pendente H5.1 | não medido |
| `vexrs-store` | `1.75` | pendente H5.1 | não medido |
| `vexrs-cli` | `1.75` | pendente H5.1 | não medido |
| `notes-server` | `1.75` | pendente H5.1 | não medido |
