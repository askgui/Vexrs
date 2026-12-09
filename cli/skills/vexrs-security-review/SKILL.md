---
name: vexrs-security-review
description: Revisar PRs ou diffs no Vexrs com `vexrs check --report`, `vexrs explain`, `vexrs diff` e auditoria de handlers, erros e transporte.
---

# Vexrs: Revisão de Segurança

Esta skill orienta auditorias de código e pull requests. Execute sempre os verificadores automatizados em vez de confiar apenas em leitura manual.

## Passos da Revisão

1. **Inspeção estática automatizada (fonte primária):**
   - Rode `vexrs check` e `vexrs check --report --format markdown` (adicione `--engine cedar` se o projeto usar Cedar).
   - Trate todo **ERRO** como bloqueante e revise todo **AVISO** (ex.: `api_key: ALLOWED` em mutação sem `idempotent`, rate limit alto em método anônimo, políticas Cedar não revisadas).
   - Audite cada item de **`Exceções target`** verificando se `reason` justifica o campo e se `min_role` / `surface` respeitam as regras de segurança.
   - Use `vexrs explain <Servico>/<Metodo> --as <ATOR> --scope <ESCOPO>` para confirmar decisões em casos limítrofes.
2. **Revisão manual do diff:**
   - Mudanças em `proto/` (`auth`, `min_role`, `api_key`, `scope`, `surface`, `rate`, `engine`) devem ser auditadas como alterações críticas de autorização (rode `vexrs diff` contra a branch base).
   - Verifique se handlers novos extraem escopo e ator exclusivamente de `RequestExt` (`tenant_scope()`, `actor()`, `authorized_state()`) e nunca aceitam `tenant_id`, `organization_id` ou `user_id` do request body.
   - Confirme que acessos cruzados entre tenants retornam `NotFound`, que `#[public("...")]` e logs não expõem segredos (`SecretString`, `vexrs-outbox`, `SecurityEventSink`) e que `CorsLayer` não usa origem aberta (`Any`) em produção.
   - Confirme que não houve enfraquecimento de CI (`#[allow]` amplo, testes `#[ignore]`, `ignoreBuildErrors`, remoção de invariantes).
3. **Validação:**
   - Execute `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` e, quando houver frontend, `pnpm --dir web typecheck`.
