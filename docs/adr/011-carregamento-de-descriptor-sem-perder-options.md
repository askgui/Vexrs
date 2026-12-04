# ADR 011: Carregamento do descriptor sem perder options customizadas

- **Status:** proposta (validar no protótipo da §8)
- **Data:** 2026-12-04

## Problema
O compilador Protobuf preserva extensões customizadas no `FileDescriptorSet` binário, mas decodificar e reencodar esse conjunto via `prost_types::FileDescriptorSet` descarta campos de extensão desconhecidos. Se isso acontecer entre o `build.rs` e o binário, todas as options `(vexrs.policy.v1.*)` desaparecem silenciosamente.

## Alternativas
1. **Compilar com `protox` em build e manter os bytes brutos do `FileDescriptorSet` / `DescriptorPool` do `prost-reflect`**, sem nunca passar por `prost_types` para reencodar.
2. **Passar `FileDescriptorSet` por `prost_types`** (descartada: perde extensões).

## Decisão
Compilar os `.proto` com `protox` (ou preservar os bytes brutos gerados no build), carregar diretamente em `prost_reflect::DescriptorPool::decode(&bytes[..])`, e proibir o round-trip via `prost_types`. Adicionalmente, se nenhuma option `vexrs.policy.v1.*` for encontrada em todo o pool, falhar com mensagem explícita apontando possível perda de extensões, em vez de emitir I1 em cada método.

## Consequências
- Exige teste de regressão reproduzindo a perda de options ao passar por `prost_types`.
- Exige teste garantindo que as options sobrevivem ao ciclo completo `build.rs` (`include_bytes!`) → binário em execução.
- O protótipo da §8 (Dia 4) validará esse fluxo com `protox` + `prost-reflect` e `examples/notes/proto`.
