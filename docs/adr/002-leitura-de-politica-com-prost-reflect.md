# ADR 002: Como o servidor Rust lê a política

- **Status:** aceita (validada no protótipo da §8)
- **Data:** 2026-12-04

## Problema
As declarações `(vexrs.policy.v1.service)`, `(vexrs.policy.v1.method)` e `(vexrs.policy.v1.field)` vivem nos `.proto`. O servidor Rust e o `build.rs` precisam transformar essas declarações em um `PolicyModel` verificável para rodar as invariantes I1–I12 no build e no boot.

## Alternativas
1. **Leitura reflexiva / wire sobre os bytes brutos do descriptor (`vexrs-build` → `PolicyModel`)**, usando `prost::encoding` (ou `prost-reflect::DescriptorPool`) sem passar por `prost_types`.
2. **Geração de código Rust dedicada em `build.rs`** (emitindo structs/tabelas estáticas em `OUT_DIR`).

## Decisão
Adotar **`vexrs-build` lendo as extensões diretamente do descriptor binário bruto** para montar `vexrs_policy::PolicyModel`. No protótipo da §8, a decodificação direta via `prost::encoding` sobre o `FileDescriptorSet` gerado por `protoc --include_imports` extraiu `ServicePolicy` (`50100`), `MethodPolicy` (`50101`) e `FieldPolicy` (`50102`) sem código gerado extra e sem depender de `prost-reflect`/`protox`. Caso no futuro se queira trocar para `prost-reflect` (`DescriptorPool`), a interface pública de `vexrs-build` (`policy_model_from_descriptor_bytes` → `PolicyModel`) permanece inalterada.

## Consequências
- Evita manter um gerador paralelo de código Rust para cada mudança de política.
- A mesma rotina de extração (`descriptor_bytes` → `PolicyModel`) serve ao `build.rs`, à CLI (`vexrs check` / `vexrs report` / `vexrs explain`) e ao boot (`vexrs-server`).
- Validado pelos testes de `crates/vexrs-build` contra `examples/notes/proto`.
