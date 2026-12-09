---
name: vexrs-persistence-outbox
description: Aplicar isolamento de persistência com `TenantScope`, `vexrs-store-postgres` (RLS), `vexrs-store-redis` em multi-instância e `vexrs-outbox` / `JobContext` para eventos e jobs assíncronos.
---

# Vexrs: Persistência Isolada, Redis e Outbox

Use esta skill ao implementar repositórios, deploy com múltiplas réplicas ou filas/jobs assíncronos preservando isolamento entre tenants.

## 1. Isolamento no Domínio e PostgreSQL RLS (`vexrs-store-postgres`)

- Handlers extraem `TenantScope` via `request.tenant_scope()?` e passam `&TenantScope` ao repositório — nunca `String` cru nem `TenantId` sem `OrganizationId`.
- No boot, chame `store.verify_role_is_safe().await?` em `PostgresRlsStore` para recusar inicialização se a role do banco tiver `SUPERUSER` ou `BYPASSRLS` (que ignorariam `FORCE ROW LEVEL SECURITY`).
- Em toda operação de leitura/escrita, abra transação vinculada ao escopo via `let mut tx = store.begin_scoped(&scope).await?;`:
  - Executa `SELECT set_config($1, $2, true), set_config($3, $4, true)` (`is_local = true`) para `app.organization_id` e `app.tenant_id`.
  - Se `tx` for descartada sem `tx.commit().await`, o rollback automático impede vazamento de contexto no pool.
- Retorne erro `NotFound` (via `#[derive(VexrsError)]`) quando o registro não existir no escopo atual.

## 2. Multi-Instância com Redis (`vexrs-store-redis`)

- Em produção replicada (`DeploymentMode::MultiInstance` ou `VEXRS_REPLICAS > 1`), `Vexrs::builder().build()` recusa stores em memória.
- Conecte `let redis = RedisStores::connect(&redis_url).await?;` e configure no builder:
  - `.idempotency_store(redis.idempotency_store())`
  - `.rate_limiter(redis.rate_limiter())`
  - `.role_cache(redis.role_cache())`
- Para proteção anti-replay de jobs em múltiplas réplicas, use `redis.replay_guard()`.

## 3. Outbox Transacional e Jobs Assíncronos (`vexrs-outbox`)

- Nunca serialize credenciais (`Bearer`, `x-api-key`, `x-vexrs-token`, senhas, `client_secret`) em eventos de outbox ou payloads de fila; `NewOutboxEvent::new` e `commit_with` rejeitam padrões de credencial.
- Derive o escopo do evento diretamente de `&AuthorizedState` (`OutboxScope::from(&state)`).
- Para propagar autorização a workers assíncronos, assine um `JobContext` com `JobKeyRing` (HMAC-SHA256, `DEFAULT_JOB_TTL` de 15 min, `purpose` explícito e profundidade máxima de delegação `0` por padrão).
- No worker, valide obrigatoriamente com `JobVerifier` (`ReplayGuard` + `RevocationChecker` opcional) para obter `VerifiedJob` e extrair `verified.tenant_scope()` antes de acessar o banco.

## 4. Verificação

- Escreva testes com `TestApp::prove_isolation(&seeder, &IsolationOptions::default()).await.assert_clean()` (implementando `StoreIsolationProbe` quando aplicável) e rode `cargo test --workspace`.
