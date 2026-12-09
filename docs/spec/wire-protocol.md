# Protocolo de fio do Vexrs (Wire Protocol v1)

Especificação normativa da camada de transporte independente de linguagem.

Qualquer cliente ou servidor que implemente as regras abaixo é interoperável com o ecossistema Vexrs.

## 1. Versão do protocolo (ADR-005)

- Versão atual: **`1`** (`x-vexrs-version: 1`).
- Clientes Vexrs enviam `x-vexrs-version: 1` em toda requisição.
- O servidor trata ausência de `x-vexrs-version` como versão `"1"`. Se o cliente enviar uma versão diferente (ou valor inválido/vazio), o servidor rejeita antes da autenticação com código gRPC **`FailedPrecondition`** (HTTP `400`/`412`).
- O servidor anexa `x-vexrs-version: 1` nos headers de resposta (exposto em CORS no gRPC-Web).

## 2. Headers

| Header | Direção | Formato / Semântica |
|---|---|---|
| `Authorization` | req | `Bearer <jwt>` (credencial de usuário) |
| `x-api-key` | req | Chave de API (sempre escopo `TENANT`) |
| `x-vexrs-token` | req | Token escopado a recurso (superfície `PORTAL`) |
| `x-vexrs-context` | req | `<org>/<tenant>` ou `<org>/` (tenant vazio = escopo `ORGANIZATION`) |
| `idempotency-key` | req | 8 a 64 caracteres ASCII seguros |
| `x-vexrs-idempotent-replay` | resp | `"true"` quando a resposta veio do cache de idempotência |
| `x-vexrs-version` | req / resp | `"1"` (ver seção 1 e ADR-005) |
| `retry-after` | resp | Segundos inteiros em `ResourceExhausted` e `Aborted` (in-flight) |

## 3. Ordem e conflito de credenciais (ADR-006)

Ordem canônica de precedência:
1. `x-api-key`
2. `x-vexrs-token`
3. `Authorization: Bearer`

- **Modo padrão (`strict`):** se mais de uma credencial estiver presente na mesma requisição, o servidor rejeita com **`Unauthenticated`** (`reason_code: CREDENTIAL_CONFLICT`).
- **Modo opcional (`first_wins`):** escolhe a primeira credencial segundo a ordem acima.
- Clientes oficiais enviam no máximo **uma** credencial por requisição.

## 4. Mapeamento de códigos de erro

| Situação | gRPC | HTTP equivalente | Observação |
|---|---|---|---|
| Sem credencial / credencial inválida / conflito | `Unauthenticated` | 401 | — |
| Credencial válida, papel/escopo/superfície insuficiente | `PermissionDenied` | 403 | — |
| Recurso inexistente ou pertencente a outro tenant | `NotFound` | 404 | Nunca `PermissionDenied` entre tenants |
| Entrada ou chave de idempotência inválida | `InvalidArgument` | 400 | — |
| Versão incompatível ou pré-condição | `FailedPrecondition` | 400 / 412 | — |
| Chamada idempotente duplicada ainda em andamento | `Aborted` | 409 | Inclui `retry-after` |
| Limite de taxa excedido | `ResourceExhausted` | 429 | Inclui `retry-after` |
| Falha interna | `Internal` | 500 | Mensagem pública genérica fixa; detalhes removidos |

## 5. Conformidade

Os cenários canônicos versionados em [`tests/conformance/scenarios/`](../../tests/conformance/scenarios/) (`C-001` a `C-032`, especificados em [`tests/conformance/spec/README.md`](../../tests/conformance/spec/README.md) e validados por `schema.json`) definem o comportamento normativo verificável sobre o protocolo de fio (tier `W`), eventos de segurança NDJSON ([`docs/spec/security-events.md`](security-events.md), tier `E`) e inicialização fail-closed (tier `B`).

| Comportamento normativo no `wire-protocol` | Cenários |
|---|---|
| `x-vexrs-version` incompatível rejeitado antes da autenticação (`FailedPrecondition`) | `C-021` |
| Ausência de `x-vexrs-version` tratada como `"1"` e resposta inclui `x-vexrs-version: 1` | `C-022` |
| Credencial ausente (`Unauthenticated`) e conflito no modo `strict` (`CREDENTIAL_CONFLICT`) | `C-001`, `C-009` |
| Modo `first_wins` pela ordem canônica (`x-api-key` > `x-vexrs-token` > `Bearer`) | `C-023` |
| Identidade efetiva derivada exclusivamente do contexto/credencial (sem spoof por payload) | `C-002` |
| Não pertencimento em `x-vexrs-context` (`PermissionDenied` / `NOT_A_MEMBER`) | `C-003`, `C-016` |
| Recurso de outro tenant devolve `NotFound` sem vazar detalhes internos | `C-004` |
| `api_key: DENIED`, `min_role`, superfície `INTERNAL` | `C-005`, `C-006`, `C-010` |
| Replay idempotente (`x-vexrs-idempotent-replay: true`) e execução única | `C-007` |
| Chave `idempotency-key` inválida (`InvalidArgument`) e duplicata in-flight (`Aborted` + `retry-after`) | `C-024`, `C-025` |
| Rate limit excedido (`ResourceExhausted` + `retry-after`) e `CLIENT_IP_UNAVAILABLE` | `C-008`, `C-029` |
| Erro `Internal` com mensagem pública genérica e remoção de `x-vexrs-source-details-bin` | `C-026` |
| Indisponibilidade de store (`StoreFailurePolicy`: `FailClosed` vs `FailOpen`) | `C-027`, `C-028` |
| Pré-voo CORS gRPC-Web negado por padrão e transporte `grpc-web` | `C-030`, `C-031`, `C-032` |
| Estágios `GATE` / `RESOURCE`, `Shadow`, falha fechada do motor e `I15` | `C-011`..`C-020` |
