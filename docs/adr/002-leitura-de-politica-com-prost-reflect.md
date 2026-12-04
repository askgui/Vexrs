# ADR 002: Como o servidor Rust lê a política

- **Status:** proposta (validar no protótipo da §8)
- **Data:** 2026-12-04

## Problema
As declarações `(vexrs.policy.v1.service)`, `(vexrs.policy.v1.method)` e `(vexrs.policy.v1.field)` vivem nos `.proto`. O servidor Rust e o `build.rs` precisam transformar essas declarações em um `PolicyModel` verificável para rodar as invariantes I1–I12 no build e no boot.

## Alternativas
1. **Leitura reflexiva com `prost-reflect`** sobre o `DescriptorPool` (extraindo extensões dinâmicas em `build.rs` e/ou no boot).
2. **Geração de código Rust dedicada em `build.rs`** (emitindo structs/tabelas estáticas em `OUT_DIR`).

## Decisão
Adotar **`prost-reflect`** sobre o `DescriptorPool` para ler as extensões de política e construir `vexrs_policy::PolicyModel`.

## Consequências
- Evita manter um gerador paralelo de código Rust para cada mudança de política.
- A mesma rotina de extração (`DescriptorPool` → `PolicyModel`) serve tanto ao `vexrs-build` (`build.rs` / CLI `vexrs check`) quanto ao boot (`vexrs-server`).
- Depende da preservação dos bytes/extensões do descriptor (ADR-011), a ser validada empiricamente no protótipo da §8 (Dia 4).
