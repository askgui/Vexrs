---
name: vexrs-write-security-tests
description: Escrever testes negativos e de conformidade (`TestApp::sweep_policy`, isolamento entre tenants, eventos sem segredos e erros sem vazamento) para serviços Vexrs.
---

# Vexrs: Escrever testes de segurança

Siga os requisitos de [testes e modelo de segurança](../../docs/architecture/security-model.md) e [`CONVENTIONS.md`](../../CONVENTIONS.md) usando `vexrs-testing` (`TestApp`) sobre o pipeline real.

## Cobertura mínima exigida por serviço

1. **Varredura que coleta (`TestApp::sweep`), preferida para serviços novos:**
   - `app.sweep(&SweepOptions::default()).await.assert_clean()` roda todas as sondas, compara cada uma com o `explain` (código e `reason_code`), inclui o caminho positivo e falha no fim com a tabela completa.
   - Mantenha `ReasonCheck::Strict` (padrão). Um `ReasonMismatch` indica que o gate e o `explain` discordam sobre o motivo: corrija a ordem em um dos dois, não rebaixe o modo.
   - Verifique `report.reason_codes_missing()` para achar caminhos de negação sem prova.
2. **Varredura automática de política (`TestApp::sweep_policy`):**
   - Garanta que todos os métodos registrados passam pela varredura (sem credencial -> `Unauthenticated`, papel inferior -> `PermissionDenied`, outsider fora da organização/tenant -> `PermissionDenied`, `x-api-key` quando `DENIED` -> `PermissionDenied`).
3. **Isolamento entre tenants:**
   - Crie recurso no tenant A e tente ler/alterar/remover a partir do tenant B (inclusive com mesmo slug de tenant em organizações diferentes): a resposta deve ser `NotFound` (nunca `PermissionDenied`), tanto para usuário quanto para API key de outro tenant.
4. **Proteção de erros e eventos:**
   - Verifique que `x-vexrs-source-details-bin` não chega na resposta HTTP/gRPC e que `grpc-message` traz apenas o texto público.
   - Inspecione `app.security_events()` com `assert_denied(...)` e `assert_no_secrets(&[...])`.
5. **Execução:**
   - Rode `cargo test --workspace` e confirme que todos os testes passam sem `#[ignore]`.
