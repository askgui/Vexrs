---
name: vexrs-write-security-tests
description: Escrever testes negativos, de isolamento e diagnóstico causal (`TestApp::sweep`, `TestApp::prove_isolation`, monotonicidade, mutação, eventos sem segredos e `#[origin]`) para serviços Vexrs.
---

# Vexrs: Escrever testes de segurança

Siga os requisitos de [testes e modelo de segurança](../../docs/architecture/security-model.md) e [`CONVENTIONS.md`](../../CONVENTIONS.md) usando `vexrs-testing` (`TestApp`) sobre o pipeline real.

## Cobertura mínima exigida por serviço

1. **Varredura causal (`TestApp::sweep`):**
   - Rode `app.sweep(&SweepOptions::default()).await.assert_clean()` para executar todas as sondas sem parar no primeiro erro, conferir código gRPC e `reason_code` via `explain`, exercitar o caminho positivo, classificar a camada culpada (`Culprit`) e registrar `StageRecord`s.
   - Mantenha `ReasonCheck::Strict` (padrão). Um `ReasonMismatch` indica que o gate e o `explain` discordam sobre o motivo: corrija a ordem em um dos dois, não rebaixe o modo.
   - Para depuração mais funda, habilite `counterfactuals: Some(CounterfactualBudget::default())` em `SweepOptions` (inclui `ddmin`) e verifique `report.reason_codes_missing()` ou exija cobertura via `require_reason_coverage`.
2. **Isolamento entre tenants (`TestApp::prove_isolation`):**
   - Implemente `TenantSeeder<S>` semeando canários por tenant e rode `app.prove_isolation(&seeder, &IsolationOptions::default()).await.assert_clean()`.
   - O harness verifica métodos `read_only = true`, mesmo slug de tenant em organizações diferentes, acesso direto por ID esperando `NotFound` e, quando disponível (`StoreIsolationProbe`), diferença entre `DomainLeak` e `StoreLeak`.
3. **Invariantes complementares:**
   - Rode `app.assert_monotonic().await` para checar monotonicidade de papel, pertencimento e superfície `INTERNAL`.
   - Use `TestApp::mutation_score` com `vexrs_testing::mutate` para medir mutantes eliminados da política e `app.security_events().shadow_disagreements()` quando usar modo sombra.
4. **Proteção de erros, eventos e origem de domínio:**
   - Em erros de negócio negados no domínio, anote `#[origin("dominio.regra")]` com `#[derive(VexrsError)]`: `StripSourceDetailsLayer` remove `DomainOrigin` antes do cliente e o harness preenche `Culprit::Domain { origin }`.
   - Verifique que `x-vexrs-source-details-bin` e `DomainOrigin` não chegam na resposta HTTP/gRPC e que `grpc-message` traz apenas `#[public("...")]`.
   - Inspecione `app.security_events()` com `assert_denied(...)` e `assert_no_secrets(&[...])`.
5. **Execução:**
   - Rode `cargo test --workspace --locked` e confirme que todos os testes passam sem `#[ignore]` (use `VEXRS_TEST_POSTGRES_URL` para ativar a variante live em `vexrs-store-postgres`).
