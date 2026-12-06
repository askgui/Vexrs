# ADR 012: Motor de decisão de autorização (embutido vs plugável)

- **Status:** aceita (evoluída pelo [ADR 030](030-motor-cedar-plugavel.md): o avaliador embutido segue como padrão e um motor plugável opt-in foi adicionado)
- **Data:** 2026-12-04

## Problema
Times com regras de autorização complexas (ABAC, políticas por atributo, regras externas em OPA/Rego ou Cedar) podem querer delegar parte das decisões para um motor externo. Ao mesmo tempo, introduzir um motor externo logo na `v0.x` aumenta a complexidade operacional, dificulta garantias estáticas de build/boot e pode quebrar a paridade entre `VexrsGateLayer` e `vexrs explain`.

## Alternativas
1. **Exigir OPA ou Cedar desde a `v0.x`** como dependência obrigatória do portão.
2. **Manter o motor de autorização embutido na `v0.x`** (autenticidade + superfície + escopo + papel + API key + rate + idempotência, avaliados sobre `PolicyModel`), **sem impedir** que um trait de extensão plugável seja extraído após a estabilização da `v1.0`.

## Decisão
Adotar a alternativa **2**:
- Na `v0.x` e até a `v1.0`, o Vexrs usa exclusivamente o avaliador embutido em `vexrs-policy` / `vexrs-server` (`VexrsGateLayer` e `vexrs_policy::explain`), garantindo que build, boot, eventos de decisão (`SecurityEventSink`) e `vexrs explain` compartilhem exatamente a mesma lógica sem depender de serviço externo.
- Autorização fina por instância de dados ("este documento pertence ao usuário X?") permanece responsabilidade explícita do domínio (etapa `[SKIP]` no `explain`).
- Uma interface plugável (`AuthorizationEngine` para OPA/Cedar ou avaliadores customizados) permanece fora do escopo da `v0.x` e marcada como evolução posterior (introduzida como opt-in pelo [ADR 030](030-motor-cedar-plugavel.md)).

## Consequências
- Zero dependências operacionais externas (como sidecars OPA) para rodar ou testar o Vexrs offline.
- Regras estáticas (`I1`–`I13`) continuam decididas em compilação e no boot com semântica fechada.
- Quando um motor plugável entrar após a `v1.0`, precisará manter o modelo de `ReasonCode` e a restrição de que regras de política em `.proto` não podem ser relaxadas silenciosamente.
