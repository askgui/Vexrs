# Especificação e Modelo de Ameaça do `JobContext` (v2)

> **Status:** implementado em `crates/vexrs-outbox/src/job.rs` (`v2`, `ReplayGuard`, limites de envelope/TTL/clock skew, revogação por ator). A troca da implementação própria de SHA-256/HMAC por RustCrypto (`sha2`/`hmac`/`zeroize`, H1.2) segue pendente de `crates.io`; portanto o `JobContext` permanece marcado como **experimental** até H1.2 fechar.

Veja também [ADR-024](../adr/024-contexto-seguranca-jobs.md) e [ADR-025](../adr/025-protecao-replay-jobcontext.md).

## 1. Garantias

Quando emitido via `JobContext::new` / `JobContext::from_state`, assinado por `JobKeyRing` e validado por `JobVerifier::verify_encoded` / `verify_signed`:

1. **Integridade e autenticidade:** assinatura HMAC-SHA256 sobre representação canônica com prefixo de tamanho (`len:valor\n`) cobrindo versão (`v2`), `key_id` e todos os 11 campos do contexto.
2. **Sem credenciais em fila:** tokens `Bearer`, `x-api-key` e `x-vexrs-token` nunca entram no `JobContext` (`ensure_no_credentials` bloqueia na criação e na outbox). O worker autentica-se como `Actor::Service`, mantendo `on_behalf_of` apenas como registro de auditoria.
3. **Expiração, TTL máximo e clock skew:**
   - Expiração obrigatória (`DEFAULT_JOB_TTL` = 15 min).
   - `JobVerifier::with_max_ttl` limita `expires_at - issued_at` (padrão `15 min`), impedindo que um emissor com bug assine tokens de longa duração.
   - `JobVerifier::with_clock_skew` rejeita `issued_at > now + skew` (padrão `30 s`).
4. **Escopo, finalidade e delegação:**
   - Apenas `VerifiedJob::tenant_scope()` libera `TenantScope`.
   - `with_expected_purpose` vincula o token à operação esperada.
   - Delegação encadeada é negada por padrão (`max_delegation_depth = 0`) e nunca estende o `expires_at` raiz.
5. **Revogação por ator:** `RevocationChecker::is_actor_revoked(&Actor)` cobre `User`, `ApiKey`, `ResourceHolder` e `Service`.
6. **Proteção contra replay e limite de entrada:**
   - `SignedJobContext::decode` rejeita `raw.len() > MAX_ENVELOPE_LEN` (`2048` bytes) antes de qualquer alocação.
   - Cada `JobContext` recebe um `job_id` aleatório de 128 bits (`getrandom`). Quando um `ReplayGuard` está configurado no `JobVerifier`, a segunda verificação do mesmo `job_id` falha com `JobError::Replayed`.

## 2. O que o `JobContext` NÃO garante

- **Confidencialidade:** o envelope `v2` é codificado em ASCII/hex, **não cifrado**. Nunca coloque segredos ou PII sensível em `correlation_id` ou `purpose`.
- **Anti-replay entre múltiplos processos sem backend compartilhado:** `InMemoryReplayGuard` protege apenas o processo atual; trabalhadores distribuídos devem fornecer um `ReplayGuard` respaldado por Redis ou Postgres.
- **Revogação instantânea sem consulta:** a revogação só acontece se um `RevocationChecker` estiver plugado e sincronizado com o estado atual de usuários/chaves.
- **Criptografia auditada antes de H1.2:** até a substituição das funções internas `sha256`/`hmac_sha256` pelos crates `sha2`/`hmac`/`zeroize`, não usar em produção.

## 3. Formato do envelope `v2`

14 segmentos hexadecimais minúsculos separados por `.`:

| Posição | Campo | Observação |
|---|---|---|
| `0` | versão | Literal `"v2"` (envelopes `"v1"` de 13 partes são rejeitados) |
| `1` | `key_id` | Identificador da chave no `JobKeyRing` |
| `2` | `signature_hex` | Tag HMAC-SHA256 em hex (64 caracteres) |
| `3` | `job_id` | 128 bits aleatórios em hex (32 caracteres) |
| `4..=6` | `scope` | `(kind, arg1, arg2)` (`tenant`, `organization`, `user`, `resource`, `service`) |
| `7..=8` | `on_behalf_of` | `(actor_kind, actor_value)` |
| `9` | `correlation_id` | Correlação para trace/auditoria |
| `10` | `purpose` | Finalidade autorizada |
| `11` | `issued_at_secs` | Timestamp Unix em segundos |
| `12` | `expires_at_secs` | Timestamp Unix em segundos |
| `13` | `depth` | Profundidade de delegação (`0` na origem) |

## 4. Política de rotação de chaves (`JobKeyRing`)

1. Exija chaves com pelo menos `MIN_HMAC_KEY_LEN` (**32 bytes**) aleatórios.
2. Para rotacionar sem derrubar jobs em voo:
   - Chame `keyring.rotate("k2", novo_segredo)` no emissor e nos workers (a chave `k1` permanece no anel para verificação).
   - Aguarde pelo menos `max_ttl + clock_skew` após a troca do emissor para todos os jobs assinados com `k1` expirarem.
   - Chame `keyring.retire_key("k1")`; tokens com `k1` passam a falhar com `JobError::UnknownKey`.
3. `JobKeyRing` usa `SecretBytes` (`Debug` redigido, `Drop` zera o buffer) e não implementa `Clone` implícito (`duplicate()` é explícito).
