---
name: vexrs-ci-diff
description: Configurar e interpretar `vexrs diff` e `.vexrs/waivers.toml` como gate automatizado de segurança em Pull Requests.
---

# Vexrs: Gate de Segurança de PR (`vexrs diff`)

Use esta skill para configurar CI de Pull Requests ou analisar mudanças de política entre branches e commits.

## 1. Executando `vexrs diff`

- Comparação direta entre refs Git (calcula `merge-base` por padrão):
  `vexrs diff --base-ref origin/main --fail-on opening --format markdown`
- Quando o projeto usa Cedar, inclua o motor no diff:
  `vexrs diff --base-ref origin/main --engine cedar --policies-path policies --fail-on opening --format markdown`
- Comparação direta entre diretórios `.proto` ou descriptors binários:
  `vexrs diff --base <dir-ou-bin> --target <dir-ou-bin> [--format json]`

## 2. Semântica de Saída e Severidade

- `--fail-on opening` (padrão): retorna código `1` se houver qualquer abertura de superfície/permissão sem waiver válido (ex.: `ADMIN_ROLE -> MEMBER`, `REQUIRED -> ANONYMOUS`, `api_key: DENIED -> ALLOWED`, novo `target: true`, remoção de `forbid` ativo no Cedar).
- `--fail-on review`: também falha em mudanças que exigem revisão humana (ex.: troca de `scope`, `surface`, `idempotent: false -> true`, alteração de `resource_type`, aumento de `rate`).
- `--fail-on none`: apenas gera o relatório sem bloquear (saída `0`).
- Código `2` indica erro de uso, Git (`--base-ref` ausente / clone raso sem histórico — use `fetch-depth: 0` no CI), `protoc` ou snapshot Cedar inválido.

## 3. Governança com `.vexrs/waivers.toml`

Quando uma abertura de política for intencional e aprovada, registre um waiver versionado e auditável (nunca altere `--fail-on` para esconder regressões):

```toml
[[waiver]]
method = "app.api.orders.v1.OrdersService/GetOrder"
field = "api_key"
reason = "Liberado acesso via API key após revisão de escopo tenant"
owner = "@security-team"
expires = "2027-03-01"
```

- Regras de `waivers.toml`:
  - Informe `method` (ou `"*"` com `field`) ou `policy_id` (para políticas Cedar).
  - `reason` e `owner` são obrigatórios e não vazios.
  - `expires` (`YYYY-MM-DD`) é validado contra a data atual; waivers vencidos fazem o comando falhar até serem removidos ou renovados.
- Passe o arquivo explicitamente com `--waivers .vexrs/waivers.toml` (ou use o caminho padrão `.vexrs/waivers.toml` quando presente).

## 4. Verificação

- Execute `vexrs check`, `vexrs gen --cedar-schema --check` (se usar Cedar) e `vexrs diff --base-ref origin/main --fail-on opening` no pipeline de PR.
