# ADR 032: Diagnóstico causal no harness de testes

- **Status:** aceita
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

1. Varredura que coleta (`TestApp::sweep`), sem `panic` no meio, conferindo `reason_code` (com `explain` alinhado à ordem do gate) e caminho positivo.
2. Três oráculos e classificação da camada culpada (`Culprit` e função pura `classify`).
3. Isolamento com canários (`TestApp::prove_isolation` + `TenantSeeder`), incluindo captura do corpo da resposta e variante opcional direta no store (`DomainLeak` vs `StoreLeak` via `StoreIsolationProbe`).
4. Trace por etapa do pipeline (`Stage`, `StageOutcome`, `StageRecord`, `StageRecorder` e `first_divergent_stage`), compilado apenas com a feature `diagnostics` de `vexrs-server` (`vexrs-testing` a habilita; custo zero quando desligada, verificado em `benches/gate_bench.rs` e no CI sem `diagnostics`).
5. Contrafactuais por dimensão única (`Dimension`: `Credential`, `Role`, `Membership`, `Context`, `Idempotency`) e `ddmin` para causas compostas, sob orçamento configurável em `SweepOptions::counterfactuals: Option<CounterfactualBudget>` (padrão `16`/`2000`, desligado por padrão na varredura).
6. Ferramentas complementares: `SweepOptions::require_reason_coverage`, `TestApp::assert_monotonic()`, `mutate()` + `TestApp::mutation_score()`, `SecurityEventsView::shadow_disagreements()` e `vexrs diff --base <...> --target <...> [--json]`.
7. Origem tipada na fronteira do domínio (`#[origin("dominio.regra")]` em `vexrs-errors-derive`, `DomainOrigin` removido em `StripSourceDetailsLayer` e exposto em `Culprit::Domain { origin }`).

As APIs atuais (`sweep_policy`, `assert_isolated`) permanecem; os novos comportamentos entram por novas funções ou opções, até `0.1.0`.

## Consequências
- Falhas de segurança passam a nomear a camada e, quando possível, a variável responsável.
- Nenhum dado de diagnóstico é exposto em produção; um teste deve provar que o trace por etapa não existe sem `diagnostics`.
- O diagnóstico para na fronteira do domínio, salvo quando erros de domínio carregarem origem tipada (`vexrs-errors-derive`).
- A varredura fica mais lenta (mais chamadas por método); contrafactuais têm orçamento configurável.
- A descrição de `assert_isolated` em `security-model.md` foi corrigida para recomendar `prove_isolation`.
