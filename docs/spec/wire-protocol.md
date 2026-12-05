# Protocolo de fio do Vexrs (Wire Protocol v1)

Especificação normativa da camada de transporte independente de linguagem (origem histórica: [`docs/archive/SPEC.md` §11](../archive/SPEC.md#11-protocolo-de-fio-wire)).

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

## 4. Mapeamento de códigos de erro (§11.3)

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

Os cenários declarativos em [`tests/conformance/scenarios.yaml`](../../tests/conformance/scenarios.yaml) definem o comportamento mínimo verificável (C-001 a C-010).
