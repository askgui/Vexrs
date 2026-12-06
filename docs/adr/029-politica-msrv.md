# ADR 029: Política de MSRV (Minimum Supported Rust Version)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
O `Cargo.toml` raiz declara `rust-version = "1.75"`, mas essa versão nunca foi testada contra o grafo de dependências bloqueado no `Cargo.lock` (`tonic 0.14.6`, `tokio 1.54.1`, `hyper 1.12.0`, `axum 0.8.9`, etc.), nem há política formal sobre quando o MSRV pode subir.

## Alternativas
1. Adotar como MSRV **o mínimo real medido** que compila todo o workspace com `--locked`, permitindo subida apenas em **versões menores (`0.x` ou `1.y`)** com registro explícito em `docs/msrv.md` e `CHANGELOG.md`.
2. Adotar janela móvel fixa ("N versões atrás do Rust stable").

## Decisão
Escolhida a **alternativa 1**:
- O MSRV oficial do workspace é o **maior mínimo real exigido pelas dependências** (medido com `--locked` e documentado por crate em `docs/msrv.md`).
- Enquanto o job `msrv` do CI não rodar com sucesso, o `rust-version` do workspace (`1.88`; `1.89` para `vexrs-cedar` e `vexrs-cli`) permanece marcado como **não verificado** em `docs/msrv.md`.
- Após medido e coberto pelo job `msrv` no CI, o `rust-version` do workspace só pode ser elevado em lançamento de versão menor, nunca em patch, com nota no `CHANGELOG.md`.

## Consequências
- Evita que usuários recebam erro de compilação por `rust-version` mentiroso no `Cargo.toml`.
- A verificação (instalar o toolchain alvo e rodar `cargo +<msrv> check --workspace --locked --all-targets`) permanece obrigatória antes da publicação `v1.0`.
