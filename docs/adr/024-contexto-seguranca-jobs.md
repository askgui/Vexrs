# ADR 024: Propagação de contexto de segurança para jobs (`JobContext`)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Workers assíncronos e consumidores da outbox (§7.10) executam fora da requisição RPC original. Sem um contexto próprio, o worker ou perde o escopo/correlação ou tenta copiar credenciais do usuário (`Authorization`, `x-api-key`), violando as convenções de segurança. A §7.13 deixou quatro questões em aberto: TTL padrão, formato da assinatura, revogação após enfileiramento e delegação encadeada.

## Alternativas
1. **Copiar credenciais ou passar `TenantId` cru** para a fila (rejeitado por `CONVENTIONS.md`).
2. **Apenas trait abstrato sem implementação padrão**, exigindo que cada app implemente criptografia e verificação do zero.
3. **`JobContext` padronizado em `vexrs-outbox`** com TTL padrão de 15 min, HMAC-SHA256 com `key_id` rotacionável, checagem opcional de revogação do ator e delegação encadeada proibida por padrão.

## Decisão
Adotar a alternativa **3** (spec §7.13):
- **TTL padrão:** 15 minutos (`DEFAULT_JOB_TTL = 900 s`) entre `issued_at` e `expires_at`, com rejeição ao expirar.
- **Formato da assinatura:** HMAC-SHA256 sobre representação canônica determinística acompanhada de `key_id` rotacionável (`JobKeyRing`) e comparação em tempo constante.
- **Identidade do worker:** `VerifiedJob` expõe `worker_actor` como `Actor::Service`, preservando `on_behalf_of` apenas para auditoria. Apenas `verify(...)` produz `TenantScope` (§7.11) dentro do worker.
- **Revogação:** quando `on_behalf_of` é `Actor::User`, o verificador aceita um `RevocationChecker` (opcional) para rejeitar jobs cujo usuário foi revogado após o enfileiramento.
- **Delegação encadeada:** proibida por padrão (`depth = 0`, `DelegationPolicy::Denied`), podendo ser opt-in com limite máximo explícito de profundidade mantendo o `on_behalf_of` e o TTL do job raiz.

## Consequências
- Credenciais reais nunca entram na outbox ou em filas externas.
- Jobs adulterados, expirados, com `purpose` incorreto, de ator revogado ou em delegação não autorizada são rejeitados antes de obter `TenantScope`.
