# ADRs

Registro de decisões arquiteturais. A tabela abaixo é copiada da §18 da [spec](../SPEC.md). Quando decidir uma, crie `NNNN-titulo.md` a partir de [TEMPLATE.md](TEMPLATE.md) e atualize a coluna de decisão.

| ADR | Pergunta | Opções | Recomendação inicial |
|---|---|---|---|
| [001](001-politica-no-proto.md) | Onde mora a política? | Options no `.proto` · arquivo TOML | Aceita (validada no protótipo §8) |
| [002](002-leitura-de-politica-com-prost-reflect.md) | Como o Rust lê a política? | `prost-reflect` no boot · geração em `build.rs` | **Aceita:** `vexrs-build` lendo bytes brutos do descriptor (§8) |
| [003](003-escopo-nao-multitenant.md) | Escopo para quem não é multi-tenant | Tenant opcional · escopos configuráveis | **Aceita:** `TENANT` opcional; `USER`/`ORGANIZATION`/`RESOURCE`/`NONE` nativos (§2.5, §7.3) |
| [004](004-idempotencia-em-andamento.md) | Chamada duplicada em andamento | `Aborted` · aguardar · reprocessar | **Aceita:** `Aborted` com `retry-after: 1` (§7.7) |
| [005](005-versionamento-protocolo.md) | Versionamento do protocolo | Header de versão · só pelo pacote proto | **Aceita:** `x-vexrs-version: 1` (ausente = `"1"`, incompatível = `FailedPrecondition`) |
| [006](006-credenciais-multiplas.md) | Credenciais múltiplas na mesma chamada | Primeira vence · erro | **Aceita:** padrão = erro (`strict`); `first_wins` opcional |
| [007](007-backend-idempotencia-rate-limit.md) | Backend de idempotência/rate limit | Memória · Redis · trait | **Aceita:** traits `IdempotencyStore`/`RateLimiter`, memória por padrão |
| [008](008-licenca-e-dco.md) | Licença do framework | MIT/Apache-2.0 · outra | **Aceita:** `MIT OR Apache-2.0` + DCO 1.1 (`git commit -s`); `publish = false` até v1.0 |
| [009](009-numeros-extensao-protobuf.md) | Número de extensão Protobuf | Intervalo interno · registro global | **Aceita (v0.x):** `50100..=50102` interno; registrar globalmente antes da v1.0 |
| [010](010-renovacao-token-cliente.md) | Renovação de token no cliente | Dentro do `contextInterceptor` · hook separado | **Aceita:** hook `refreshToken` injetado + `onUnauthenticated` anti-rajada |
| [011](011-carregamento-de-descriptor-sem-perder-options.md) | Como o Rust carrega o descriptor sem perder options | `DescriptorPool` do `prost-reflect` · bytes brutos · `protox` em build | **Aceita:** bytes brutos em build sem `prost_types` (§8) |
| [012](012-motor-autorizacao-plugavel.md) | Motor de decisão de autorização | Embutido (papel + escopo) · interface plugável (OPA/Cedar/etc.) | **Aceita:** embutido na v0.x; trait plugável adiado para pós-v1.0 (§17) |
| [013](013-posicionamento-projetos-existentes.md) | Posicionamento frente a projetos existentes | Citar trabalhos relacionados (§1.6) · omitir | **Aceita:** citar sempre e revisar a cada release (verificado em 2026-12-04) |
| [014](014-transporte-navegador.md) | Transporte no navegador | gRPC-Web (`tonic-web` + `createGrpcWebTransport`) · protocolo Connect no servidor | **Aceita (v0.x):** `tonic-web` + `createGrpcWebTransport` (validado em `notes-server`) |
| [015](015-excecoes-i7-target.md) | Exceção da regra I7 | Nome diferente · campo `target` com `reason` · lista de exceções no `vexrs check` | **Aceita:** `target_*` ou `target: true` + `reason`, listado no `check --report` |
| [016](016-mensagens-publicas-erro.md) | Mensagens públicas de erro | `Display` ao cliente · `#[public]` obrigatório | **Aceita:** `#[public("...")]` literal obrigatório (§7.5) |
| [017](017-cache-papeis.md) | Cache de papéis | Sem cache · TTL fixo · TTL + invalidação | **Aceita:** TTL 60 s + `invalidate_user`/`invalidate_org` (`RoleCache`) |
| [018](018-papel-api-key.md) | Papel de principal autenticado por API key | Sempre `MEMBER` · definido pelo `ApiKeyVerifier` | **Aceita:** definido por `ApiKeyVerifier`, padrão `Role::Member` (§6.2.1) |
| [019](019-verificacao-build-e-boot.md) | Verificação estática das invariantes | Só no boot · também em `build.rs`/`vexrs check` | **Aceita:** `vexrs-build` no build e repetida no boot (§8.1) |
| [020](020-isolamento-persistencia.md) | Isolamento na persistência | Só convenção · `TenantScope` como tipo · Postgres RLS opt-in | **Aceita:** `TenantScope` construído só por `AuthorizedState` + `vexrs-store` opt-in sem ORM (§7.11) |
| [021](021-skills-agentes-ia.md) | Skills para agentes de IA | Fora do projeto · pacote oficial opcional | **Aceita:** `skills/` na raiz sem duplicar regras, usando `vexrs check` como árbitro (§14.1) |
| [022](022-eventos-decisao-seguranca.md) | Eventos de decisão de segurança | Sem eventos · evento por decisão via trait | **Aceita:** `SecurityEventSink` c/ `SamplingSecurityEventSink` e sem segredos (§7.12) |
| [023](023-diagnostico-offline-explain.md) | Diagnóstico de política (`explain`) | Endpoint do servidor · só CLI e harness | **Aceita:** só CLI e `TestApp::explain`; nunca endpoint (§14.2) |
| [024](024-contexto-seguranca-jobs.md) | Contexto de segurança em jobs | Copiar credenciais · `JobContext` mínimo, expirável e verificado | **Aceita:** TTL 15 min, HMAC-SHA256 c/ `key_id`, `RevocationChecker`, delegação negada por padrão (§7.13) |
| [025](025-protecao-replay-jobcontext.md) | Replay no `JobContext` e inclusão na v1.0 | `job_id` + `ReplayGuard` · delegar ao outbox · adiar p/ v1.1 | **Aceita:** `v1.0` com `job_id` 128-bit (`v2`, 14 campos) + `ReplayGuard` (rejeita `v1`) |
| [026](026-semantica-decoder-streaming-i7.md) | Streaming, I7 aninhada, sem `package` e `proto2` | Suportar c/ I13 · rejeitar; `scan_depth` · recursivo; rejeitar `no_package`/`proto2` | **Aceita:** streaming c/ I13 (`!idempotent`), I7 c/ `scan_depth` (padrão 1), rejeitar sem `package` e `proto2` |
| [027](027-decoder-manual-e-protoc.md) | Decoder manual vs `prost-reflect` e requisito de `protoc` | Decoder manual + oráculo · `prost-reflect`/`protox` · `protoc-bin-vendored` | **Aceita:** decoder manual padrão + `prost-reflect` oráculo diferencial; exigir `protoc >= 3.15` |
| [028](028-driver-postgres-vexrs-store.md) | Driver SQL para RLS em Postgres | `sqlx` em crate próprio · `tokio-postgres` · no `vexrs-store` | **Aceita:** crate separado `vexrs-store-postgres` com `sqlx` (SQL puro, zero ORM) |
| [029](029-politica-msrv.md) | Política de MSRV do workspace | Mínimo medido das deps · janela móvel N versões | **Aceita:** mínimo real medido com `--locked`, sobe só em versão menor + `CHANGELOG.md` |
