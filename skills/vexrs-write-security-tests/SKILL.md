---
name: vexrs-write-security-tests
description: Escrever testes negativos e de conformidade (`TestApp::sweep_policy`, isolamento entre tenants, eventos sem segredos e erros sem vazamento) para serviços Vexrs.
---

# Vexrs: Escrever testes de segurança

Siga os requisitos de [testes e modelo de segurança](../../docs/architecture/security-model.md) e [`CONVENTIONS.md`](../../CONVENTIONS.md) usando `vexrs-testing` (`TestApp`) sobre o pipeline real.

## Cobertura mínima exigida por serviço

1. **Varredura automática de política (`TestApp::sweep_policy`):**
   - Garanta que todos os métodos registrados passam pela varredura (sem credencial -> `Unauthenticated`, papel inferior -> `PermissionDenied`, outsider fora da organização/tenant -> `PermissionDenied`, `x-api-key` quando `DENIED` -> `PermissionDenied`).
2. **Isolamento entre tenants (§13.2, §11.3):**
   - Crie recurso no tenant A e tente ler/alterar/remover a partir do tenant B (inclusive com mesmo slug de tenant em organizações diferentes): a resposta deve ser `NotFound` (nunca `PermissionDenied`), tanto para usuário quanto para API key de outro tenant.
3. **Proteção de erros e eventos (§7.5, §7.12):**
   - Verifique que `x-vexrs-source-details-bin` não chega na resposta HTTP/gRPC e que `grpc-message` traz apenas o texto público.
   - Inspecione `app.security_events()` com `assert_denied(...)` e `assert_no_secrets(&[...])`.
4. **Execução:**
   - Rode `cargo test --workspace` e confirme que todos os testes passam sem `#[ignore]`.
