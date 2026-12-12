# Especificação de RLS em Postgres (`vexrs-store` / `vexrs-store-postgres`)

> **Status:** API neutra (`PostgresRls`, `TenantScope`, `RlsSessionAdapter`) implementada e testada em memória em `crates/vexrs-store`. O adaptador `vexrs-store-postgres` (`sqlx`, ADR-028) e a suíte adversarial contra Postgres real (`tests/rls_live.rs`, ativada por `VEXRS_TEST_POSTGRES_URL`) estão implementados; a primeira execução no CI (job `postgres-rls`) ainda está pendente.

Veja também [ADR-020](../adr/020-isolamento-persistencia.md) e [ADR-028](../adr/028-driver-postgres-vexrs-store.md).

## 1. Garantias e modelo de ameaça

### O que o RLS do Vexrs garante
- Defesa em profundidade no banco: mesmo que uma query SQL esqueça `WHERE organization_id = ... AND tenant_id = ...`, o Postgres filtra (`USING`) e bloqueia gravações fora do escopo (`WITH CHECK`) com base no contexto da transação.
- `PostgresRls::session_bindings(&TenantScope)` fornece pares `(setting, valor)` para execução parametrizada (`SELECT set_config($1, $2, true), set_config($3, $4, true)`), evitando interpolação de strings.
- O terceiro argumento **`true`** limita o setting **exclusivamente à transação corrente**, impedindo vazamento entre conexões reutilizadas do pool.

### O que o RLS NÃO garante sozinho
- **Papéis com `SUPERUSER` ou `BYPASSRLS`:** ignoram `FORCE ROW LEVEL SECURITY`.
- **Views e funções `SECURITY DEFINER`:** executam com os privilégios do criador/dono. Prefira `WITH (security_invoker = true)` (Postgres 15+) em views.
- **SQL arbitrário do aplicativo:** qualquer código que execute `SET`, `RESET` ou `set_config(...)` dentro da mesma transação pode trocar o tenant ativo. O RLS protege contra *esquecimento de filtro*, não contra SQL injection ou código malicioso.

## 2. Configuração segura do papel e esquema

1. **Papel do aplicativo sem privilégios de bypass:**
   ```sql
   CREATE ROLE vexrs_app LOGIN PASSWORD '...'
     NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
   GRANT SELECT, INSERT, UPDATE, DELETE ON widgets TO vexrs_app;
   ```
2. **Verificação obrigatória no boot (`verify_role_is_safe`):**
   ```sql
   SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user;
   ```
   O servidor deve **recusar subir** se qualquer coluna for `true`.
3. **Proteção contra GUC ausente/vazia (R5):**
   Após o fim da transação, `current_setting('app.tenant_id', true)` pode retornar `NULL` ou `''`. Toda tabela multi-tenant deve declarar:
   ```sql
   CHECK (organization_id <> '' AND tenant_id <> '')
   ```
   e usar colunas `text`/`varchar` compatíveis com IDs do Vexrs (`[A-Za-z0-9_-]`), ou cast explícito caso use `uuid`.
4. **Índice composto:** crie índice em `(organization_id, tenant_id, id)` para evitar *sequential scan* nas políticas `USING`.

## 3. Migração, auditoria e `pgbouncer`

- **Política gerada:** aplique o DDL de `PostgresRls::table_policy_sql("tabela")` diretamente nas migrações (inclui `ENABLE ROW LEVEL SECURITY` e `FORCE ROW LEVEL SECURITY`).
- **Auditoria no banco:**
  ```sql
  SELECT relname, relrowsecurity, relforcerowsecurity
  FROM pg_class WHERE relname = 'widgets';

  SELECT schemaname, tablename, policyname, cmd, qual, with_check
  FROM pg_policies WHERE tablename = 'widgets';
  ```
- **Compatibilidade com `pgbouncer`:**
  - `pool_mode = transaction`: **compatível** com `set_config($1, $2, true)` porque cada transação é isolada e redefinida no início.
  - Configurações de nível de sessão (`set_config(..., false)` ou `SET` sem `LOCAL`): **proibidas**, pois vazam contexto entre tenants no pool.
