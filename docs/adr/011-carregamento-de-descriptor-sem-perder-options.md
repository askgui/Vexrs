# ADR 011: Carregamento do descriptor sem perder options customizadas

- **Status:** aceita (validada no protótipo da §8)
- **Data:** 2026-12-04

## Problema
O compilador Protobuf preserva extensões customizadas no `FileDescriptorSet` binário, mas decodificar e reencodar esse conjunto via `prost_types::FileDescriptorSet` descarta campos de extensão desconhecidos. Se isso acontecer entre o `build.rs` e o binário, todas as options `(vexrs.policy.v1.*)` desaparecem silenciosamente.

## Alternativas
1. **Manter os bytes brutos do `FileDescriptorSet`** gerados no build (`protoc --include_imports --descriptor_set_out=...`), gravar em `OUT_DIR` e decodificar diretamente via `prost::encoding` (ou `prost_reflect::DescriptorPool::decode`), sem nunca passar por `prost_types` para reencodar.
2. **Passar `FileDescriptorSet` por `prost_types`** (descartada: perde extensões).

## Decisão
Em `crates/vexrs-build`:
1. `compile_descriptor_bytes` compila com `protoc --include_imports --descriptor_set_out=...` e preserva os bytes brutos.
2. `write_descriptor_and_check` grava esses bytes em `OUT_DIR` e valida I1–I12 ainda no `build.rs`.
3. `policy_model_from_descriptor_bytes` lê os bytes brutos diretamente (sem `prost_types`).
4. Quando há serviços no descriptor mas **nenhuma** option `vexrs.policy` é encontrada, falha explicitamente com `BuildCheckError::MissingExtensions` ("nenhuma option `vexrs.policy` lida: o descriptor pode ter perdido as extensões").

## Consequências
- **Armadilha reproduzida em teste de regressão:** `regression_prost_types_roundtrip_drops_policy_options` comprova que decodificar e reencodar os bytes reais de `examples/notes/proto` via `prost_types::FileDescriptorSet` apaga todas as options e dispara `MissingExtensions`.
- **Ciclo `build.rs` → binário validado:** `descriptor_bytes_survive_build_to_binary_file_roundtrip` comprova que os bytes gravados em disco preservam integralmente o `PolicyModel` ao serem lidos em runtime.
