---
name: vexrs-write-security-tests
description: Escrever testes negativos, de isolamento e diagnóstico causal (`TestApp::sweep`, `TestApp::prove_isolation`, monotonicidade, mutação, eventos sem segredos e `#[origin]`) para serviços Vexrs.
---

# Vexrs: Escrever Testes de Segurança

Implemente os testes usando `vexrs-testing` (`TestApp`) diretamente sobre o pipeline real (`VexrsGateLayer` + `StripSourceDetailsLayer` + rotas Tonic), nunca chamando métodos do handler por fora das camadas.

## Cobertura Mínima Exigida por Serviço

1. **Varredura causal (`TestApp::sweep`):**
   - Rode `app.sweep(&SweepOptions::default()).await.assert_clean()` para exercitar todas as sondas negativas e o caminho positivo, comparar o código gRPC e o `reason_code` com `vexrs_policy::explain`, classificar a camada culpada (`Culprit`) e registrar `StageRecord`s.
   - Mantenha `ReasonCheck::Strict` (padrão). Um `ReasonMismatch` significa divergência entre gate e `explain`: corrija a causa real, nunca rebaixe o modo.
   - Para depuração detalhada, ative `counterfactuals: Some(CounterfactualBudget::default())` em `SweepOptions` e verifique `report.reason_codes_missing()`.
2. **Isolamento entre tenants (`TestApp::prove_isolation`):**
   - Implemente `TenantSeeder<S>` semeando dados canário em dois tenants e rode `app.prove_isolation(&seeder, &IsolationOptions::default()).await.assert_clean()`.
   - O harness testa métodos `read_only = true`, mesmo slug de tenant em organizações distintas e acesso direto por ID esperando `NotFound` (distinguindo `DomainLeak` de `StoreLeak` quando `StoreIsolationProbe` está implementado).
3. **Invariantes complementares:**
   - Execute `app.assert_monotonic().await` para validar monotonicidade de papel, pertencimento e restrição da superfície `INTERNAL`.
   - Use `TestApp::mutation_score` com `vexrs_testing::mutate` para medir cobertura contra mutações da política.
   - Quando usar modo sombra do motor, inspecione `app.security_events().shadow_disagreements()`.
4. **Proteção de erros, eventos e origem de domínio:**
   - Em negações de domínio, anote variantes com `#[origin("dominio.regra")]` em `#[derive(VexrsError)]`: `StripSourceDetailsLayer` remove `DomainOrigin` antes da resposta e o harness preenche `Culprit::Domain { origin }`.
   - Confirme que `x-vexrs-source-details-bin` não é enviado ao cliente e que `grpc-message` exibe apenas `#[public("...")]`.
   - Inspecione `app.security_events()` com `assert_denied(...)` e `assert_no_secrets(&[...])`.
5. **Execução:**
   - Rode `cargo test --workspace --locked` e garanta que todos os testes passem sem `#[ignore]`.
