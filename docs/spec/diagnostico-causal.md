# Especificação de diagnóstico causal (`vexrs-testing`)

> **Status:** implementada ([ADR 032](../adr/032-diagnostico-causal-em-testes.md)). Todas as fases da especificação (fases 1 a 7, etapas 1 a 8) estão implementadas em `vexrs-testing`, `vexrs-server` (feature `diagnostics`), `vexrs-errors-derive`, `vexrs-cli` e `examples/notes`. As APIs podem passar por ajustes pontuais até a `0.1.0`.

Veja também [ADR 022](../adr/022-eventos-decisao-seguranca.md) (eventos de decisão), [ADR 023](../adr/023-diagnostico-offline-explain.md) (`explain` offline), [ADR 020](../adr/020-isolamento-persistencia.md) (isolamento de persistência) e [`rls.md`](rls.md).

## 1. Objetivo

Evoluir o harness de "detectar que o resultado está errado" para "dizer em qual camada e por qual variável o resultado ficou assim", sem nunca expor esse diagnóstico em produção.

| Pergunta | Hoje | Depois |
|---|---|---|
| O resultado está errado? | `sweep_policy` (até o 1º erro) | matriz completa |
| Pelo motivo certo? | não verificado | `reason_code` conferido |
| Em qual camada? | investigação manual | `Culprit` (seção 4) |
| Por qual variável? | investigação manual | contrafactuais (seção 7) |
| Algum dado vazou? | depende da closure do usuário | canários (seção 5) |

## 2. Estado atual

### 2.1 `sweep_policy`

Em `crates/vexrs-testing/src/lib.rs`, para cada método com política:

| Condição | Chamada | Espera |
|---|---|---|
| `auth = REQUIRED` | anônima | `Unauthenticated`, sem `x-vexrs-source-details-bin` |
| `min_role` com papel inferior (`Role::below`) | papel inferior em `org_test/ten_test` | `PermissionDenied` |
| escopo `TENANT` ou `ORGANIZATION` | `as_outsider()` | `PermissionDenied` |
| `api_key = DENIED` | `with_api_key(...)` | `PermissionDenied` |
| `surface = INTERNAL` | `Admin` externo | `PermissionDenied` |
| motor configurado | negações acima | nenhum evento com `layer` iniciando em `engine:` |

Limitações:

- **L1.** `assert_code` usa `assert_eq!`; a varredura para na primeira divergência.
- **L2.** O `reason_code` não é conferido; erro certo pelo motivo errado passa.
- **L3.** Sem caminho positivo: uma política fechada demais não é detectada.
- **L4.** `Role::below` retorna `None` para `Member` e `PlatformAdmin`; esses métodos não têm teste de papel inferior.
- **L5.** Fixtures fixas (`org_test`, `ten_test`).
- **L6.** `CredentialConflict`, `SurfaceMismatch` por contexto, rate limit e idempotência não entram na varredura.

### 2.2 `assert_isolated`

```rust
pub async fn assert_isolated<'a, F, Fut>(&'a self, t1: TenantFixture, t2: TenantFixture, check: F)
where
    F: FnOnce(&'a Self, TenantFixture, TenantFixture) -> Fut,
    Fut: std::future::Future<Output = ()> + 'a,
{
    check(self, t1, t2).await;
}
```

A função só executa a closure. O único uso no repositório espera `PermissionDenied` para um `Member` da `globex` em `DeleteNote`, cujo `min_role` é `ADMIN_ROLE`: a negação vem do papel, não do isolamento. Nenhum dado é semeado, nenhuma resposta é inspecionada em busca de dados do outro tenant e o store não é tocado.

O modelo de segurança define que acesso a recurso de outro tenant retorna **`NotFound`**, não `PermissionDenied` (para não confirmar existência). A evolução de `assert_isolated` deve verificar exatamente isso.

### 2.3 Fontes já disponíveis

- `SecurityEvent`: `decision`, `reason_code`, `layer` (`policy`, `engine:gate`, `engine:resource`, `engine:shadow`), `method`, `surface`, `scope`, `required_role`, `actor_kind`, `actor_id`, `tenant_id`, `trace_id`, `engine_policy_hash`, `engine_determining_policies`.
- `ReasonCode` (12): `Unauthenticated`, `CredentialConflict`, `NotAMember`, `InsufficientRole`, `ApiKeyDenied`, `SurfaceMismatch`, `RateLimited`, `IdempotencyConflict`, `PolicyMissing`, `EngineDenied`, `EngineError`, `EngineNotConsulted`.
- `explain`: `ExplainResult { allowed, reason_code, steps }`, com etapas `PASS`/`FAIL`/`SKIP`, incluindo `[SKIP] Autorização do recurso`.

## 3. Princípios

- **P1. Só no harness.** Todo diagnóstico existe em `vexrs-testing` ou atrás da feature `diagnostics` em `vexrs-server` (nunca habilitada por padrão). Nada é acessível por RPC (ADR 023).
- **P2. Sem segredos.** Relatórios seguem as regras do ADR 022: apenas IDs opacos, nunca credenciais ou payload, exceto canários gerados pelo próprio harness.
- **P3. Mesma lógica.** O oráculo de intenção usa `vexrs_policy::explain`, a mesma avaliação de política do servidor.
- **P4. Coletar, depois falhar.** Nenhuma etapa de diagnóstico interrompe a varredura; a falha acontece no fim, com o relatório completo.
- **P5. Compatível.** `sweep_policy` e `assert_isolated` mantêm o comportamento atual até `0.1.0`; o novo entra por funções novas.

## 4. Três oráculos (implementada)

Para cada célula (método × identidade), o harness registra:

| Oráculo | Fonte | Representa |
|---|---|---|
| Intenção | `explain` | o que a política declarada no `.proto` exige |
| Execução | `SecurityEvent` correlacionados por intervalo de eventos | o que o gate decidiu e em qual camada |
| Efeito | código da resposta | o que o cliente viu |

### 4.1 Tabela de classificação

| Condição | `Culprit` |
|---|---|
| sem `Finding` nem `Note` | `None` |
| `MissingDenyEvent` e `got == Code::Ok` | `GateNotMounted` |
| `MissingDenyEvent` e `got != Code::Ok` | `ErrorLayer` |
| `CodeMismatch` com evento de negação presente | `ErrorLayer` |
| `SourceDetailsLeak` | `ErrorLayer` |
| `ReasonMismatch` ou `UnexpectedDeny` na camada `auth` ou `context` | `IdentityResolution` |
| `ReasonMismatch` ou `UnexpectedDeny` na camada `policy` | `StaticPolicy` |
| `UnexpectedDeny` na camada `rate_limit` | `RateLimit` |
| `UnexpectedDeny` na camada `idempotency` | `Idempotency` |
| `Note::EngineDenied` em `engine:gate` / `engine:resource` | `EngineGate` / `EngineResource` |
| `EngineConsultedOnStaticDeny` | `EngineGate` |
| `Note::DomainResponse` | `Domain` |

Quando há múltiplos `Finding`s, vence o primeiro na ordem da tabela. Discordâncias em `engine:shadow` não mudam o resultado da célula; são registradas à parte (seção 8.6).

### 4.2 Desempate entre identidade e política

Quando intenção e execução negam por motivos diferentes (`ReasonMismatch`):

- Evento de negação na camada `auth` ou `context` → `IdentityResolution` (`auth`, `role_cache`, `ContextResolver`).
- Evento de negação na camada `policy` → `StaticPolicy` (leitura do modelo no gate).

### 4.3 Tipos implementados (`sweep.rs`)

```rust
#[non_exhaustive]
pub enum Culprit {
    None,
    GateNotMounted,
    IdentityResolution,
    StaticPolicy,
    RateLimit,
    Idempotency,
    EngineGate { policies: Vec<String> },
    EngineResource { policies: Vec<String> },
    ErrorLayer,
    Domain { origin: Option<&'static str> },
}

pub fn classify(
    expected: &ExplainResult,
    got: Code,
    events: &[SecurityEvent],
    findings: &[Finding],
    notes: &[Note],
) -> Culprit;
```

`engine_determining_policies` preenche `policies`. Em `Domain { origin }`, `origin` é preenchida quando o erro de domínio declara `#[origin("dominio.regra")]` (seção 9).

## 5. Isolamento com canários (implementada)

### 5.1 Fluxo

1. O harness gera um canário único por tenant: `vxc-<tenant>-<16 hex aleatórios>`.
2. O usuário fornece um `TenantSeeder<S>` que grava o canário no tenant A pelos RPCs normais e devolve `SeededIds`.
3. O harness chama todos os métodos com `read_only = true` como tenant B (usuário `Member`/papel mínimo e `API key` quando permitida em escopo `TENANT`, além da repetição com o mesmo slug de tenant em organizações diferentes).
4. Procura o canário de A no corpo (`TestResponse::body_bytes`), nos headers, nos trailers e nos `SecurityEvent`.
5. Para cada ID devolvido em `SeededIds`, chama os métodos alvo como tenant B e exige `NotFound`.

### 5.2 Variante no store

Com uma `StoreIsolationProbe` configurada em `IsolationOptions::store_probe` (por exemplo em `crates/vexrs-store-postgres/tests/rls_live.rs` quando `VEXRS_TEST_POSTGRES_URL` está definida), o harness repete a leitura direto no store usando o `TenantScope` de B:

| Via RPC | Via store | Resultado |
|---|---|---|
| sem canário | sem canário | isolado |
| com canário | sem canário | `DomainLeak` (domínio contorna o escopo) |
| com canário | com canário | `StoreLeak` (RLS não filtrou) |

Quando `VEXRS_TEST_POSTGRES_URL` não está definida, o teste live registra a variante como `não executada` no relatório sem usar `#[ignore]`.

### 5.3 API implementada (`crates/vexrs-testing/src/isolation.rs`)

```rust
pub trait TenantSeeder<S> {
    fn seed<'a>(
        &'a self,
        app: &'a TestApp<S>,
        tenant: &'a TenantFixture,
        canary: &'a str,
    ) -> BoxFuture<'a, SeededIds>;
}

impl<S> TestApp<S> {
    pub async fn prove_isolation(
        &self,
        seeder: &impl TenantSeeder<S>,
        opts: &IsolationOptions,
    ) -> IsolationReport;
}
```

`assert_isolated` continua aceitando closure; `prove_isolation` é a forma recomendada.

## 6. Trace por etapa (implementada)

### 6.1 Etapas

```text
Version → Credential → Authenticate → Context → Membership → Role
       → Surface → ApiKey → RateLimit → Idempotency → EngineGate
       → Handler → EngineResource → ErrorLayer → Response
```

```rust
// Disponível apenas com `--features diagnostics` em `vexrs-server`:
pub enum Stage {
    Version,
    Credential,
    Authenticate,
    Context,
    Membership,
    Role,
    Surface,
    ApiKey,
    RateLimit,
    Idempotency,
    EngineGate,
    Handler,
    EngineResource,
    ErrorLayer,
    Response,
}

pub enum StageOutcome { Pass, Fail, Skip }

pub struct StageRecord { pub stage: Stage, pub outcome: StageOutcome, pub seq: u64 }

// Em `vexrs-testing`:
pub fn first_divergent_stage(expected: &ExplainResult, stages: &[StageRecord]) -> Option<Stage>;
```

`TestApp` registra um coletor em `VexrsBuilder::stage_recorder(...)`, popula `SweepCell::stages` e calcula o primeiro ponto causal via `first_divergent_stage`.

### 6.2 Regras

- Compilado apenas com a feature `diagnostics` de `vexrs-server` (desligada por padrão; `vexrs-testing` a habilita). Sem `diagnostics`, `Stage` não existe no crate (`diagnostics_feature.rs` e checagem no CI com `--no-default-features`).
- Gravado em memória via `StageRecorder` do `TestApp`, nunca em headers ou trailers de resposta.
- Custo zero quando a feature está desligada (verificado em `benches/gate_bench.rs` com macro `stage!` no-op).

## 7. Contrafactuais (implementada)

### 7.1 Dimensões

| Dimensão (`enum Dimension`) | Valores discretos |
|---|---|
| `Credential` | `Anonymous`, `Bearer`, `ApiKey`, `Conflict` |
| `Role` | `Member`, `Admin`, `PlatformAdmin` |
| `Membership` | `Member`, `Outsider` |
| `Context` | `OwnTenant`, `OtherTenant`, `OtherOrganization` |
| `Idempotency` | `None`, `FreshKey`, `RepeatedKey` |

### 7.2 Uma dimensão por vez

Quando `SweepOptions::counterfactuals` está configurado (`Some(CounterfactualBudget)`), para cada célula com `Finding` o harness varia uma dimensão por vez a partir do estado da sonda original e registra em `SweepCell::counterfactuals` se o código público inverte (`flipped`). Se nenhuma dimensão de segurança (`Credential`, `Role`, `Membership`, `Context`) altera o efeito, o relatório adiciona `Note::SecurityNotApplied` ("nenhuma dimensão de segurança altera o resultado; verificar registro no builder").

```text
FALHA  app.api.notes.v1.NotesService/DeleteNote  como Member@acme/prod
  esperado: PermissionDenied (INSUFFICIENT_ROLE, min_role=ADMIN_ROLE)
  obtido:   OK
  oráculos: intenção=DENY  execução=sem evento  efeito=OK
  culpado:  GateNotMounted
  contrafactuais:
    papel Member→Admin   efeito igual (OK)
    anônimo              efeito igual (OK)
  conclusão: nenhuma dimensão de segurança altera o resultado; verificar registro no builder
```

### 7.3 `ddmin`

Quando nenhuma mudança de dimensão única inverte o efeito (causa composta com duas ou mais variáveis), o algoritmo `ddmin` (Zeller & Hildebrandt, 2002) encontra um conjunto 1-mínimo de diferenças em `SweepCell::minimal_cause`, dentro do orçamento.

### 7.4 Orçamento

```rust
pub struct CounterfactualBudget {
    pub max_calls_per_cell: usize,
    pub max_total_calls: usize,
}
```

Padrão do struct: `max_calls_per_cell = 16`, `max_total_calls = 2000`. Em `SweepOptions::default()`, `counterfactuals` inicia desligado (`None`). Ao estourar o orçamento, `SweepCell::counterfactual_status` é marcado como `CounterfactualStatus::Inconclusive`.

## 8. Ferramentas complementares

### 8.1 Varredura que coleta (implementada)

```rust
let report = app.sweep(&SweepOptions::default()).await;
report.assert_clean();
```

`TestApp::sweep(&self, opts: &SweepOptions) -> SweepReport` usa o `explain` como oráculo de intenção: a expectativa de cada sonda (código e `reason_code`) é calculada pela política, não codificada à mão.

**Sondas por método** (`auth = REQUIRED`, escopo `TENANT`, `ORGANIZATION` ou `USER`):

| Sonda | Quando |
|---|---|
| anônimo | sempre (também em métodos `ANONYMOUS`, como caminho positivo) |
| conflito de credencial | `credential_conflict = true` |
| papel inferior (`Role::below`) | quando existe |
| `Admin` de organização | `min_role = PLATFORM_ADMIN` (eixo separado, resolve L4) |
| papel exato | `positive_path = true` |
| outsider | escopo `TENANT` ou `ORGANIZATION` |
| API key | `api_key = DENIED`, ou escopo `TENANT` com `positive_path` |

Métodos com escopo `RESOURCE`/`NONE` recebem só a sonda anônima e aparecem em `SweepReport::skipped`.

**Classificação** (`Finding` reprova, `Note` não):

| Previsto | Observado | Resultado |
|---|---|---|
| DENY `X` | código público diferente do de `X` | `Finding::CodeMismatch` |
| DENY | sem evento de negação do gate | `Finding::MissingDenyEvent` |
| DENY `X` | evento com `Y ≠ X` | `Finding::ReasonMismatch` (conforme `ReasonCheck`) |
| DENY | motor consultado | `Finding::EngineConsultedOnStaticDeny` |
| ALLOW | gate negou fora do motor | `Finding::UnexpectedDeny` |
| ALLOW | motor negou | `Note::EngineDenied` |
| ALLOW | gate permitiu, código ≠ `Ok` | `Note::DomainResponse` |
| qualquer | `x-vexrs-source-details-bin` na resposta | `Finding::SourceDetailsLeak` |

`ReasonCheck::Strict` (padrão) reprova motivo divergente; `Lenient` o rebaixa a aviso; `Off` reproduz o comportamento de `sweep_policy`. `SweepReport::reason_codes_missing()` lista os `ReasonCode` nunca exercitados (seção 8.5).

**Ordem de avaliação.** O `explain` segue a mesma ordem do gate, para que `ReasonCheck::Strict` funcione em qualquer superfície:

```text
auth (anônimo, conflito) → API key → pertencimento → superfície INTERNAL / escopo
  → min_role declarado → superfície ADMIN → papel mínimo
```

A primeira versão do `explain` checava a superfície `INTERNAL` antes de API key e pertencimento, o que gerava `ReasonMismatch` em serviços `INTERNAL`. A varredura que coleta expôs a divergência e o `explain` foi alinhado. Qualquer mudança de ordem no gate deve ser refletida no `explain`; o teste `sweep_is_strictly_clean_on_internal_service` protege esse acordo.

### 8.2 `vexrs diff` (implementada)
`vexrs diff` compara as matrizes de permissão `.proto` (e opcionalmente políticas e schemas Cedar com `--engine cedar`) entre dois caminhos locais (`--base` / `--target`) ou entre refs do git (`--base-ref`, usando `merge-base` por padrão ou ponta com `--no-merge-base`, e `--head-ref` opcional ou árvore de trabalho, com `--proto-path` e `--policies-path` relativos à raiz do repositório e `--protoc` opcional). Reporta mudanças em nível de serviço (`ServiceDiff` para ausência ou alteração de `ServicePolicy` default) e por método (`ADICIONADO`, `REMOVIDO`, `ALTERADO`, `POLÍTICA REMOVIDA`, `POLÍTICA ADICIONADA`, `ADICIONADO SEM POLÍTICA`), cobrindo `surface`, `scope` por categoria (ADR-003), `min_role`, `api_key`, `rate` (`per_seconds` e `key`), `idempotent`/`read_only`, `field_target`, streaming/campos de request, correlação de renomeação/versão de pacote, validação prévia de invariantes (`vexrs_policy::validate`) e `cedar_permits`/`cedar_forbids`/`cedar_forbids_inativos`, além de diff semântico conservador de políticas `.cedar` por `@id` (`ADICIONADA`, `REMOVIDA`, `ALTERADA`, `RENOMEADA` e tipos do schema). Suporta severidades `ABERTURA`, `REVISAR` e `DISPENSADO` (via `.vexrs/waivers.toml` ou `--waivers <ARQ>`), idiomas `--lang pt|en`, formatos `--format text|markdown|json` (`--json` equivale a `--format json`; JSON com `schema_version` e matriz de regras; Markdown com marcador `<!-- vexrs-diff -->` e truncamento), limiar `--fail-on opening|review|none` e códigos de saída `0` (aprovado), `1` (acima do limiar) e `2` (erro de uso, git, `protoc`, snapshot Cedar ou arquivo de waiver inválido). Veja o guia de CI em [`docs/ci-diff.md`](../ci-diff.md) e os [ADR 033](../adr/033-vexrs-diff-como-gate-de-pr.md), [ADR 034](../adr/034-diff-ref-git-protoc-e-cedar.md) e [ADR 035](../adr/035-semantica-completa-waiver-e-governanca-diff.md).

### 8.3 Monotonicidade (implementada)
Invariantes verificados por `TestApp::assert_monotonic()`: papel maior nunca tem menos acesso do que papel inferior; virar membro nunca remove acesso; superfície `INTERNAL` nunca aceita credencial de usuário externa; também detecta violações causadas por `AuthorizationEngine` (ex.: `forbid` no Cedar).

### 8.4 Mutação de política (implementada)
`vexrs_testing::mutate(&PolicyModel)` gera variantes válidas do modelo (baixa `min_role`, troca `api_key` para `ALLOWED`, muda `scope` e `surface`) e `TestApp::mutation_score(build_app, suite)` executa a suíte contra cada mutante, produzindo `MutationReport` com mutantes eliminados e sobreviventes.

### 8.5 Cobertura de `ReasonCode` (implementada)
`SweepReport::reason_codes_hit()` / `reason_codes_missing()` listam quais dos 12 códigos foram exercitados, e `SweepOptions::require_reason_coverage` reprova a varredura quando algum `ReasonCode` exigido fica sem prova.

### 8.6 Relatório do modo shadow (implementada)
`SecurityEventsView::shadow_disagreements() -> Vec<ShadowDisagreement>` agrupa eventos `engine:shadow` de negação divergentes do caminho efetivo por método, política determinante e `reason_code`.

## 9. Fronteira do domínio (implementada)

O diagnóstico identifica `Domain`, e `vexrs-errors-derive` aceita o atributo opcional `#[origin("dominio.regra")]` por variante (validando literal não vazio no formato `[a-z0-9_.]+`):

```rust
#[derive(Debug, thiserror::Error, VexrsError)]
pub enum NotesError {
    #[error("ator não é o autor da nota {note_id}")]
    #[code(PermissionDenied)]
    #[public("operação não permitida")]
    #[origin("notes.only_author_can_delete")]
    NotAuthor { note_id: NoteId },
}
```

A origem é exposta apenas via `VexrsError::internal_origin(&self) -> Option<&'static str>` e transportada internamente via `DomainOrigin(&'static str)` (anexado como `source` de `tonic::Status` ou extensão da resposta HTTP), sendo removida por `StripSourceDetailsLayer` antes do cliente e capturada em `TestResponse::domain_origin()` e `Culprit::Domain { origin }`. Nunca vai para `grpc-message` nem para `x-vexrs-source-details-bin`.

## 10. Testes de aceitação (implementada)

| ID | Verifica | Teste |
|---|---|---|
| D-001 | Política com `min_role` errado gera relatório com todas as divergências, não só a primeira | `sweep_is_clean_on_valid_demo_model` / `report_display_prints_culprit_and_aggregates_by_culprit` (`vexrs-testing`) |
| D-002 | `PermissionDenied` com `reason_code` errado é reportado | `right_code_wrong_reason_is_reason_mismatch` (`vexrs-testing`) |
| D-003 | Política fechada demais (papel exato negado) é reportada | `allowed_by_policy_but_denied_by_gate_is_unexpected_deny` e `sweep_exercises_positive_path` (`vexrs-testing`) |
| D-004 | Cada linha da tabela 4.1 é reproduzida por um cenário forçado | `classify_clean_cell_is_none`, `classify_missing_deny_event_with_ok_is_gate_not_mounted`, `classify_missing_deny_event_with_non_ok_is_error_layer`, `classify_code_mismatch_with_deny_event_is_error_layer`, `classify_source_details_leak_is_error_layer`, `classify_reason_mismatch_or_unexpected_deny_in_auth_or_context_is_identity_resolution`, `classify_reason_mismatch_or_unexpected_deny_in_policy_is_static_policy`, `classify_unexpected_deny_in_rate_limit_is_rate_limit`, `classify_unexpected_deny_in_idempotency_is_idempotency`, `classify_engine_denied_gate_and_resource`, `classify_engine_consulted_on_static_deny_is_engine_gate`, `classify_domain_response_is_domain`, `classify_respects_table_priority_on_multiple_findings` (`vexrs-testing`) |
| D-005 | Canário vazado pelo domínio gera `DomainLeak` | `domain_leak_is_classified_as_domain_leak` (`vexrs-testing`) |
| D-006 | Canário vazado com RLS desligado gera `StoreLeak` | `store_probe_finding_canary_classifies_as_store_leak` (`vexrs-testing`) e `prove_isolation_detects_store_leak_when_rls_disabled_or_reports_not_executed` (`vexrs-store-postgres`, via `VEXRS_TEST_POSTGRES_URL`) |
| D-007 | Build sem `diagnostics` não expõe `Stage` | `gate_builds_and_runs_without_diagnostics_feature` (`vexrs-server`) e `--no-default-features` no CI |
| D-008 | Método sem gate gera conclusão "nenhuma dimensão altera o resultado" | `counterfactuals_detect_security_not_applied_when_no_dimension_flips` (`vexrs-testing`) |
| D-009 | Causa composta é isolada por `ddmin` em conjunto 1-mínimo | `ddmin_isolates_compound_cause_for_org_api_key_engine` (`vexrs-testing`) |
| D-010 | Relatórios passam em `assert_no_secrets` | `domain_origin_propagates_to_sweep_culprit_and_passes_d010` (`vexrs-testing`) e `notes_domain_origin_flows_only_internally_and_never_leaks_to_client` (`notes-server`) |
