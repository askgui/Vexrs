# tests/security

Testes Rust das garantias do próprio framework (varredura, isolamento, ausência de vazamento em
eventos e erros e cenários de conformidade `C-001`..`C-010`), implementados em `security_suite.rs`
com `vexrs-testing` e executados via `cargo test -p vexrs-testing --offline`. Os cenários
declarativos independentes de linguagem ficam em `../conformance`.
