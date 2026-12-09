# tests/security

Testes Rust executados via `cargo test -p vexrs-testing --features conformance` (`security_suite.rs`),
combinando:
- execução em processo dos cenários canônicos de `core` e `protocol` (`../conformance/scenarios/`)
  através do adaptador `vexrs_testing::conformance`;
- garantias específicas do runtime Rust (`app.explain()` vs gate, invalidação imediata de
  `RoleCache`, isolamento de idempotência entre atores e `StripSourceDetailsLayer` sobre os
  16 códigos gRPC).

A suíte executável independente de linguagem (runner *black-box* e servidor de fixture) vive em
`../conformance`.
