# Changelog

Todas as mudanças relevantes deste repositório pré-`v1.0` são documentadas aqui. O projeto segue versionamento semântico a partir da `v1.0`; as versões `0.x` pré-`v1.0` são prévias instáveis (portões para a `v1.0` em [`docs/roadmap.md`](docs/roadmap.md)).

## [Unreleased]

## [0.1.0] - 2026-12-08

### Adicionado
- **Diagnóstico causal completo em `vexrs-testing` e `vexrs-cli` ([ADR-032](docs/adr/032-diagnostico-causal-em-testes.md), [`docs/spec/diagnostico-causal.md`](docs/spec/diagnostico-causal.md)):**
  - **Fase 1 (`TestApp::sweep` + `SweepReport`):** varredura que coleta todas as células sem `panic` no meio, deriva expectativa via `explain`, confere `reason_code`, exercita o caminho positivo, cobre conflito de credencial e `PLATFORM_ADMIN` e reporta `ReasonCode` ausentes.
  - **Fase 2 (`Culprit` + `classify`):** classificação determinística da camada culpada (`GateNotMounted`, `IdentityResolution`, `StaticPolicy`, `RateLimit`, `Idempotency`, `EngineGate`, `EngineResource`, `ErrorLayer`, `Domain`) e agregação `SweepReport::by_culprit()`.
  - **Fase 3 (`TestApp::prove_isolation` + `TenantSeeder`):** prova de isolamento com canários aleatórios (`vxc-<tenant>-<16 hex>`), captura de corpo (`TestResponse::body_bytes`) e trailers, verificação com mesmo slug em organizações distintas, checagem de `NotFound` por ID e suporte a `StoreIsolationProbe` (`DomainLeak` vs `StoreLeak`, integrado em `tests/rls_live.rs`).
  - **Fase 4 (feature `diagnostics` em `vexrs-server`):** trace por etapa do portão (`Stage`, `StageOutcome`, `StageRecord`, `StageRecorder`, `VexrsBuilder::stage_recorder`), macro `stage!` no-op sem a feature e `first_divergent_stage()` no harness.
  - **Fase 5 (contrafactuais e `ddmin`):** variação discreta por `Dimension` (`Credential`, `Role`, `Membership`, `Context`, `Idempotency`) via `SweepOptions::counterfactuals: Option<CounterfactualBudget>`, `Note::SecurityNotApplied` e redução 1-mínima `ddmin` para causas compostas.
  - **Fase 6 (ferramentas complementares):** `SweepOptions::require_reason_coverage`, `TestApp::assert_monotonic()`, `mutate()` + `TestApp::mutation_score()`, `SecurityEventsView::shadow_disagreements()` e subcomando `vexrs diff --base <descriptor|proto-dir> --target <descriptor|proto-dir> [--json]`.
  - **Fase 7 (origem tipada no domínio):** atributo opcional `#[origin("dominio.regra")]` em `vexrs-errors-derive`, canal interno `DomainOrigin` removido por `StripSourceDetailsLayer` antes do cliente (nunca em `grpc-message` ou `x-vexrs-source-details-bin`), preenchido em `Culprit::Domain { origin }` e exercitado em `examples/notes` (`notes.only_author_can_delete`).
- Plano de endurecimento consolidado em [`docs/roadmap.md`](docs/roadmap.md) e [`docs/QUICKSTART.md`](docs/QUICKSTART.md).
- ADRs `025`–`029` (replay no `JobContext`, streaming/I13 e `scan_depth`, decoder manual + `protoc >= 3.15`, `vexrs-store-postgres` com `sqlx`, política de MSRV).
- Especificações [`docs/spec/jobcontext.md`](docs/spec/jobcontext.md), [`docs/spec/rls.md`](docs/spec/rls.md), [`docs/msrv.md`](docs/msrv.md) e [`SECURITY.md`](SECURITY.md).
- Invariante **I13** (`idempotent: true` proibido em RPCs com streaming) e `ValidateOptions::scan_depth` (padrão `1`; flag `--scan-depth` no CLI) em `vexrs-policy`.
- Matriz de fixtures `.proto` e testes de entrada hostil em `vexrs-build`, além de checagem de versão mínima do `protoc >= 3.15`.
- Envelope `JobContext` **v2** (14 campos com `job_id` aleatório de 128 bits), `ReplayGuard`/`InMemoryReplayGuard`, limites de tamanho/TTL/clock skew, chave mínima de 32 bytes, revogação para `ApiKey`/`ResourceHolder` e suíte de vetores FIPS 180-4 + RFC 4231 em `vexrs-outbox`.
- Testes reais por TCP (HTTP/2 gRPC + HTTP/1.1 gRPC-Web + pré-voo `OPTIONS` + cenários negativos) em `examples/notes/server`.
- Higiene do repositório: `.gitattributes`, `deny.toml`, `.github/dependabot.yml`, `.github/PULL_REQUEST_TEMPLATE.md` e melhorias no `.github/workflows/ci.yml`.
- Preparação para publicação `0.1.0` em crates.io, npm e Buf Schema Registry: crate guarda-chuva `vexrs`, avisos de pré-lançamento nos `README.md`, módulo `buf.build/vexrs/vexrs` em `buf.yaml`, guia [`docs/releasing.md`](docs/releasing.md) e scripts `scripts/publish-crates.sh` e `scripts/publish-npm.sh`.
- **Adaptadores Redis compartilhados (`vexrs-store-redis`):** `RedisIdempotencyStore`, `RedisRateLimiter`, `RedisRoleCache` e `RedisReplayGuard` com suíte de conformidade multi-réplica (`tests/redis_live.rs`) e job `redis` no CI.
- **Motor de autorização plugável e `vexrs-cedar` ([ADR-030](docs/adr/030-motor-cedar-plugavel.md)):**
  - `EngineStage` / `EnginePolicy` no `policy.proto`, invariantes opt-in **I14–I18**, `PolicyModel::CURRENT_SCHEMA_VERSION = 2` com trava no boot e coluna `ENGINE` / `POLÍTICAS` em `vexrs report`.
  - Trait neutro `AuthorizationEngine`, `EngineQuery`, `AuthzHandle` (`req.authz().check(&resource)`), `Allowed<T>`, guarda `ENGINE_NOT_CONSULTED`, eventos `SecurityEvent` com hash/políticas e Stage 7b no `VexrsGateLayer`.
  - Crate opt-in `vexrs-cedar` (`cedar-policy = "=4.15.0"`, MSRV `1.89` isolado) com gerador de schema `Vexrs`, validação estrita, `@id`/`@vexrs_reviewed`, rejeição de templates, reload atômico, `EntityProvider` + cache, limites defensivos e modo sombra (até 30 dias).
  - Subcomandos CLI `vexrs gen --cedar-schema [--check]`, `vexrs check --engine cedar [--deny-warnings] [--review-days N]`, `vexrs explain --engine cedar [--resource-type ...]`, esqueleto `.cedar` em `vexrs new service`, helpers de motor em `vexrs-testing` e suíte de conformidade `C-011`–`C-020`.
- **`vexrs diff` como gate de PR ([ADR 033](docs/adr/033-vexrs-diff-como-gate-de-pr.md)):** `--format markdown` (saída com marcador `<!-- vexrs-diff -->`, células escapadas, aberturas primeiro e truncamento), `--fail-on <opening|none>` e novos status `policy_removed`, `policy_added` e `added_without_policy`.
- **Refs git, `protoc` no CI e diff semântico Cedar no `vexrs diff` ([ADR 034](docs/adr/034-diff-ref-git-protoc-e-cedar.md)):** `--base-ref`/`--head-ref`/`--no-merge-base`/`--proto-path`/`--policies-path` (com `merge-base` seguro sem shell nem `tar`), `--protoc` e aviso de `PROTOC` ignorado, `--engine cedar` (`vexrs_cedar::diff::diff_snapshots`, cobertura por ação e `cedar_forbids_inativos`), severidade `review` e `--fail-on review`, guia [`docs/ci-diff.md`](docs/ci-diff.md) e job `policy-diff` no CI.
- **Semântica completa, waivers versionados e governança no `vexrs diff` ([ADR 035](docs/adr/035-semantica-completa-waiver-e-governanca-diff.md)):**
  - Mecanismo de aceite versionado em `.vexrs/waivers.toml` (`--waivers <ARQ>`), rebaixando aberturas aprovadas para `DISPENSADO`/`waived` e falhando fechado em waivers vencidos ou malformados.
  - Cobertura completa de políticas no `.proto`: detecção em nível de serviço (`ServiceDiff` para ausência de `ServicePolicy` e alteração de default), alertas em métodos `Added` (`api_key: ALLOWED`, `min_role: MEMBER` em `ADMIN`/`INTERNAL`, `ANONYMOUS` sem `rate`, `UNSPECIFIED`, `engine: OFF` quando há default de serviço) com snapshot completo, campos perdidos em `Removed`, `scope` por categoria (ADR-003), `surface` completa (`API`/`PORTAL` como `review` e `-> UNSPECIFIED` como `opening`), `rate.key`, `idempotent`/`read_only`, `FieldPolicy.target`, flags de streaming/request, correlação heurística de renomeação e bump de versão de pacote, e validação prévia de invariantes (`vexrs_policy::validate`).
  - Saída multilíngue `--lang pt|en`, JSON estruturado com `schema_version` e `rule` por mudança (reutilizando `vexrs_policy::json_escape`), teste oráculo com `vexrs_testing::mutate()` e documentação atualizada nos `README`, `QUICKSTART`, `roadmap` e `docs/adr/README.md`.

### Corrigido
- **`explain` fora de ordem em relação ao gate:** `vexrs explain` / `TestApp::explain` passam a avaliar API key e pertencimento antes da superfície `INTERNAL`, e aplicam a regra da superfície `ADMIN` (`PLATFORM_ADMIN`) como o gate. Antes, serviços `INTERNAL` recebiam `SURFACE_MISMATCH` previsto onde o gate registrava `API_KEY_DENIED` ou `NOT_A_MEMBER` (encontrado pela varredura que coleta, ADR-032).
- **Falha aberta em `vexrs-build`:** `policy_model_from_descriptor_bytes` passa a rejeitar `input_type` não resolvido (`UnresolvedRequestType`) em vez de cair em lista vazia; rejeita também serviços sem `package` e arquivos `proto2` (ADR-026).
- **Vazamento de chave via `Debug`:** `JobKeyRing` substitui `Vec<u8>` por `SecretBytes` redigido e com zeragem no `Drop`, removendo `Clone` implícito.
- **CORS aberto no exemplo:** `grpc_web_cors_layer()` passa a ler `VEXRS_ALLOWED_ORIGINS` negando origens por padrão (o binário de exemplo configura `http://localhost:5173` explicitamente).
- Removido `.unwrap()` em caminho de requisição em `vexrs-server` (`build_replayed_response` em `gate.rs` falha fechado com `Status::internal`).

### Alterado
- **`vexrs diff` como gate de PR ([ADR 033](docs/adr/033-vexrs-diff-como-gate-de-pr.md)):** agora sai com código `1` quando há abertura (antes sempre `0`); falha ao carregar `--base`/`--target` passa de `1` para `2`; método que perde a `MethodPolicy` deixa de aparecer como `REMOVIDO` e passa a ser `POLÍTICA REMOVIDA [ABERTURA]`. Migração para pipelines que esperavam sempre `0`: `--fail-on none`.
- **`PolicySource::dir` recursivo em `vexrs-cedar` (afeta `check --engine cedar` e `diff --engine cedar`):** agora percorre subdiretórios em ordem determinística até profundidade 8 ignorando symlinks; `protoc` fixado em `36.2` no `.github/workflows/ci.yml`; compilação de descriptor em `vexrs-build` passa a usar diretório temporário privado com limpeza via `Drop`.
- Documentação: removidos rascunhos internos (especificação histórica, desenho preliminar do Cedar e relatório de prontidão); remissões a seções dessa especificação e a códigos internos de plano substituídas por texto autossuficiente.
- Numeração do ADR de reserva de nomes corrigida para `031` (links e referências em `Cargo.toml`, scripts, roadmap e guia de publicação).
- `scripts/publish-crates.sh` e `docs/releasing.md`: `vexrs-cedar` e `vexrs-store-redis` incluídos na ordem de publicação; arquivos `LICENSE-MIT` / `LICENSE-APACHE` empacotados em todas as 14 crates publicáveis.
- Status de projeto atualizado: versões `0.x` pré-`v1.0` são prévias instáveis; itens implementados mas ainda sem primeira execução no CI (Postgres RLS real, e2e em navegador, MSRV, auditoria de dependências) deixam de ser descritos como verificados.
