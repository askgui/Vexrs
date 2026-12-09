# Eventos de Segurança (`SecurityEvent` NDJSON)

Especificação normativa dos eventos estruturados emitidos pelo portão Vexrs ([ADR 022](../adr/022-eventos-decisao-seguranca.md), [ADR 036](../adr/036-suite-de-conformidade-independente.md)).

## 1. Propósito e restrições de implantação

- Em produção, o servidor emite eventos via `SecurityEventSink` (por padrão `TracingSecurityEventSink` em logs estruturados locais). **Nunca** deve existir endpoint HTTP/gRPC expondo eventos ao cliente.
- Na suíte de conformidade (tier `E`), **somente o `fixture-server`** (ou adaptador de testes equivalente) grava os eventos recebidos do `SecurityEventSink` público em fluxo **NDJSON** (uma linha JSON por evento) para leitura offline pelo runner.
- Eventos **nunca** podem conter credenciais cruas (`Bearer`, tokens, `x-api-key`, senhas) nem o corpo da requisição.

## 2. Esquema de uma linha NDJSON

Cada linha é um objeto JSON válido com os campos abaixo:

| Campo | Tipo | Obrigatório | Valores / Descrição |
|---|---|---|---|
| `event` | `string` | sim | Constante `"authorization.decision"` |
| `decision` | `string` | sim | `"allow"` \| `"deny"` |
| `reason_code` | `string \| null` | sim | Um dos valores normativos em [`reason-codes.json`](../../tests/conformance/spec/reason-codes.json), ou `null` em `allow` sem ressalva |
| `layer` | `string` | sim | Camada emissora: `"auth"`, `"context"`, `"policy"`, `"rate_limit"`, `"rate_limit:missing_ip"`, `"rate_limit:store_error"`, `"idempotency"`, `"idempotency:store_error"`, `"engine:gate"`, `"engine:resource"`, `"engine:shadow"` |
| `method` | `string` | sim | Caminho gRPC completo (ex.: `"/app.api.conf.v1.ConfService/Echo"`) |
| `surface` | `string \| null` | sim | `"API"` \| `"PORTAL"` \| `"ADMIN"` \| `"INTERNAL"` \| `null` |
| `scope` | `string \| null` | sim | `"TENANT"` \| `"ORGANIZATION"` \| `"USER"` \| `"RESOURCE"` \| `"NONE"` \| `null` |
| `required_role` | `string \| null` | sim | `"MEMBER"` \| `"ADMIN_ROLE"` \| `"PLATFORM_ADMIN"` \| `null` |
| `actor_kind` | `string \| null` | sim | `"User"` \| `"ApiKey"` \| `"ResourceHolder"` \| `"Service"` \| `null` |
| `actor_id` | `string \| null` | sim | Identificador opaco do ator |
| `tenant_id` | `string \| null` | sim | Identificador opaco do tenant |
| `trace_id` | `string \| null` | sim | Identificador de correlação, quando presente |
| `engine_policy_hash` | `string \| null` | sim | Hash SHA-256 hex do snapshot de políticas ativo |
| `engine_determining_policies` | `string[]` | sim | Lista de IDs de políticas determinantes (vazia quando não aplicável) |

## 3. Semântica no modo sombra (`engine:shadow`)

Quando um método possui `AuthorizationEngine` em modo `Shadow` e o motor retorna `Deny`:
- O evento é emitido com `decision: "deny"`, `layer: "engine:shadow"` e `reason_code: "ENGINE_DENIED"` (ou `"ENGINE_ERROR"` em falha de avaliação).
- A requisição **não** é bloqueada no fio (prossegue até o handler).
