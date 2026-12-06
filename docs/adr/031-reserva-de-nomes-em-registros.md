# ADR 030: Reserva antecipada de nomes em registros públicos (`0.0.x`)

- **Status:** aceita
- **Data:** 2026-12-05

## Problema
O [ADR-008](008-licenca-e-dco.md) definiu `publish = false` até a preparação da `v1.0`, e o [roadmap](../roadmap.md) previa publicar apenas a partir da `0.1.0-rc.1`. Porém, enquanto o projeto permanece fora dos registros públicos, os nomes das crates no crates.io (`vexrs`, `vexrs-*`), o escopo/pacotes no npm (`@vexrs/*`) e o módulo no Buf Schema Registry (`buf.build/vexrs/vexrs`) ficam desprotegidos e podem ser registrados por terceiros antes da `v1.0`.

## Alternativas
1. **Esperar a `v1.0` (ou `0.1.0-rc.1`):** mantém `publish = false` até o fechamento de todos os portões, mas expõe os nomes ao risco de registro por terceiros.
2. **Publicar versões `0.0.x` marcadas como pré-lançamento e instáveis:** habilita a publicação controlada apenas para reservar os nomes em crates.io, npm (`@vexrs/client`, `@vexrs/react`) e BSR (`buf.build/vexrs/vexrs`), deixando explícito que não há garantia de estabilidade até a `v1.0`.

## Decisão
Adotar a alternativa **2**: publicar versões `0.0.x` com aviso explícito de pré-lançamento e instabilidade no topo dos `README.md` de todas as crates e pacotes publicados. Nenhuma garantia de estabilidade de API é oferecida até a `v1.0`.

Os números de extensão Protobuf `50100..=50102` ([ADR-009](009-numeros-extensao-protobuf.md)) permanecem provisórios durante a série `0.x`; o registro global oficial no repositório do Protobuf continua pendente para a `v1.0`.

## Consequências
- Nomes publicados no crates.io são permanentes e não podem ser removidos (apenas marcados como *yank*).
- Crates que não forem publicados devem retornar para `publish = false` (ou permanecer com `publish = false`, como `examples/notes/server`).
- O [ADR-008](008-licenca-e-dco.md) é atualizado com referência a este ADR para registrar a exceção de reserva `0.0.x`.
- A publicação efetiva continua sendo uma ação manual do mantenedor via scripts dedicados com execução simulada por padrão (`--dry-run`) e guia em [`docs/releasing.md`](../releasing.md).
