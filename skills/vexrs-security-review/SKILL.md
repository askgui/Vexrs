---
name: vexrs-security-review
description: Revisar PRs ou diffs no Vexrs contra `CONVENTIONS.md`, a matriz de `vexrs check --report` e garantias do protocolo de fio.
---

# Vexrs: Revisão de segurança

Use [`CONVENTIONS.md`](../../CONVENTIONS.md) e [`docs/spec/wire-protocol.md`](../../docs/spec/wire-protocol.md) como referência normativa única. Esta skill não substitui a execução dos verificadores automatizados.

## Passos da revisão

1. **Inspeção estática automatizada (fonte primária):**
   - Execute `vexrs check` e `vexrs check --report` (ou `--format markdown`).
   - Revise todo **ERRO** (bloqueante) e todo **AVISO** listado no relatório (ex.: `api_key: ALLOWED` em mutação sem `idempotent`, ou rate limit alto em endpoint anônimo).
   - Audite todas as ocorrências da seção **`Exceções target`** confirmando se o motivo (`reason`) e `min_role` atendem às regras do projeto.
2. **Revisão manual do diff:**
   - Confira mudanças de política nos `.proto` (`min_role`, `api_key`, `auth`, `scope`) como alterações críticas de autorização.
   - Verifique se handlers novos obtêm identidade/escopo exclusivamente via `RequestExt` / `TenantScope` e nunca leem `tenant_id`, `organization_id` ou `user_id` do request body.
   - Verifique se acessos cruzados entre tenants retornam `NotFound` (§11.3) e se mensagens `#[public("...")]` e logs não expõem detalhes internos nem credenciais (`SecretString`, `vexrs-outbox`, `SecurityEventSink`).
   - Confirme que não houve enfraquecimento de CI (`#[allow]` amplo, testes ignorados, remoção de invariantes).
3. **Validação:**
   - Execute `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `pnpm -r typecheck` e `pnpm -r test`.
