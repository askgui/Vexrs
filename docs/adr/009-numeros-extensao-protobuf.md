# ADR 009: Números de extensão Protobuf (`50100..=50102`)

- **Status:** aceita (para v0.x; registrar globalmente antes da v1.0)
- **Data:** 2026-12-04

## Problema
`ServicePolicy`, `MethodPolicy` e `FieldPolicy` estendem `google.protobuf.*Options`. Sem números dedicados, extensões colidem entre arquivos `.proto`.

## Alternativas
1. Usar intervalo interno reservado (`50000..=99999`) durante a v0.x e registrar no registro global do Protobuf antes da v1.0.
2. Registrar globalmente antes do protótipo.

## Decisão
Utilizar os números **`50100` (`service`), `50101` (`method`) e `50102` (`field`)** em `proto/vexrs/policy/v1/policy.proto` até a estabilização pré-v1.0, reservando o registro global oficial como critério de lançamento da v1.0 (spec §6.2 e §17).

## Consequências
- `vexrs-build` lê diretamente as tags `50100..=50102` do `FileDescriptorSet`.
- Qualquer mudança para números globais antes da v1.0 requer atualização coordenada em `policy.proto` e `vexrs-build`.
