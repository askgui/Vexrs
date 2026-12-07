# ADR 032: Diagnóstico causal no harness de testes

- **Status:** proposta (fase 1 implementada)
- **Data:** 2026-12-07

## Problema
O harness (`vexrs-testing`) detecta que uma chamada teve o resultado errado, mas não diz **onde** nem **por quê**:

- `TestApp::sweep_policy` interrompe no primeiro erro (`assert_code` dispara `panic`), compara apenas o código gRPC e ignora o `reason_code`. Um `PermissionDenied` pelo motivo errado passa como correto, e o caminho positivo (papel igual ao `min_role`) não é testado.
- `TestApp::assert_isolated` apenas executa a closure recebida. Não semeia dados, não procura vazamento e não toca o store/RLS. A descrição em `docs/architecture/security-model.md` promete mais do que o código entrega.
- `vexrs explain` (ADR 023) e os `SecurityEvent` (ADR 022) já carregam a intenção da política e a decisão real do gate, mas nunca são comparados entre si nem com a resposta.

Quando um teste falha, o desenvolvedor precisa reconstruir manualmente qual camada (wiring, identidade, política estática, motor, domínio, store, camada de erro) produziu o resultado.

## Alternativas
1. Manter o harness como está e documentar como depurar manualmente.
2. Expor um endpoint de diagnóstico no servidor. Descartada: contradiz o ADR 023 e revelaria a matriz de autorização.
3. Diagnóstico causal **restrito ao harness**: comparar três oráculos (intenção via `explain`, execução via `SecurityEvent`, efeito via código da resposta), classificar a camada culpada pela divergência e, quando necessário, isolar a variável causal por contrafactuais (*delta debugging*). Instrumentação por etapa compilada apenas com a feature `diagnostics`.

## Decisão
Adotar a alternativa **3**, conforme a especificação [`docs/spec/diagnostico-causal.md`](../spec/diagnostico-causal.md), em fases:

1. Varredura que coleta (sem `panic` no meio) e confere `reason_code` e caminho positivo.
2. Três oráculos e classificação da camada culpada (`Culprit`).
3. `assert_isolated` com canários, incluindo variante direta no store.
4. Trace por etapa do pipeline, existente só com a feature `diagnostics` em `vexrs-server` (`vexrs-testing` a habilita).
5. Contrafactuais de uma dimensão e `ddmin` para causas compostas.

As APIs atuais (`sweep_policy`, `assert_isolated`) permanecem; os novos comportamentos entram por novas funções ou opções, até `0.1.0`.

## Consequências
- Falhas de segurança passam a nomear a camada e, quando possível, a variável responsável.
- Nenhum dado de diagnóstico é exposto em produção; um teste deve provar que o trace por etapa não existe sem `diagnostics`.
- O diagnóstico para na fronteira do domínio, salvo quando erros de domínio carregarem origem tipada (`vexrs-errors-derive`).
- A varredura fica mais lenta (mais chamadas por método); contrafactuais têm orçamento configurável.
- A descrição de `assert_isolated` em `security-model.md` é corrigida até a fase 3 existir.
