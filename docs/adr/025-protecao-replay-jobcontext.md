# ADR 025: Proteção contra replay no JobContext (H1.4)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Na implementação inicial do `JobContext` (ADR-024), o envelope assinado (`v1`, 13 campos) não possui identificador único por emissão nem registro de consumo no worker. Um envelope válido capturado antes da expiração (TTL padrão de 15 min) pode ser reapresentado repetidamente dentro da janela de validade. Além disso, era necessário decidir se o `JobContext` permanece na `v1.0` ou é adiado para `v1.1`.

## Alternativas
1. Manter `JobContext` na `v1.0` adicionando `job_id` aleatório de 128 bits dentro do contexto assinado (envelope `v2`, 14 campos) e um trait `ReplayGuard` no `JobVerifier`, rejeitando envelopes `v1` sem `job_id`.
2. Delegar a proteção contra replay exclusivamente ao `id` da linha de outbox e aceitar replay de `SignedJobContext` dentro do TTL.
3. Adiar `JobContext` para `v1.1` mantendo-o experimental na `v1.0`.

## Decisão
Escolhida a **alternativa 1**:
- `JobContext` permanece no escopo da `v1.0` (ainda marcado como experimental até a troca da criptografia própria por RustCrypto em H1.2).
- `JobContext::new` (e `VerifiedJob::delegate`) gera um `job_id` aleatório de 128 bits (32 caracteres hex via `getrandom`).
- `job_id` entra na canonicalização assinada e no envelope `v2` (14 campos); envelopes `v1` são rejeitados explicitamente na decodificação e verificação.
- `JobVerifier` aceita um `ReplayGuard` opcional (`fn first_seen(&self, job_id: &str, expires_at_secs: u64) -> bool`), com `InMemoryReplayGuard` incluída para testes e uso local, e ponto de extensão para Redis/Postgres. Quando configurado, uma segunda verificação do mesmo `job_id` falha com `JobError::Replayed`.

## Consequências
- Envelopes `v1` antigos deixam de ser aceitos (quebra intencional em pré-`v1.0` para fechar a superfície de replay).
- Workers que exijam garantia estrita contra reexecução devem plugar um `ReplayGuard` compartilhado (Redis/Postgres) no `JobVerifier`; sem `ReplayGuard` plugado, a verificação ainda valida MAC, expiração, TTL máximo, clock skew, profundidade e revogação.
- A troca de primitiva criptográfica para `sha2`/`hmac`/`zeroize` (H1.2) continua obrigatória antes da publicação `v1.0`.
