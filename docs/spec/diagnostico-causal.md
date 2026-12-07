# Especificação de diagnóstico causal (`vexrs-testing`)

> **Status:** em implementação ([ADR 032](../adr/032-diagnostico-causal-em-testes.md)). A **fase 1** (varredura que coleta, seção 8.1) e a **fase 2** (classificação de camada culpada `Culprit`, seção 4) estão implementadas em `crates/vexrs-testing/src/sweep.rs`. As demais seções são propostas e as assinaturas podem mudar até `0.1.0`.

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

- **P1. Só no harness.** Todo diagnóstico existe em `vexrs-testing` ou atrás da feature `testutil`. Nada é acessível por RPC (ADR 023).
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
    Domain,
}

pub fn classify(
    expected: &ExplainResult,
    got: Code,
    events: &[SecurityEvent],
    findings: &[Finding],
    notes: &[Note],
) -> Culprit;
```

`engine_determining_policies` preenche `policies`. `Domain { origin }` e `DomainLeak` / `StoreLeak` são adicionados nas fases seguintes (seções 5 e 9).

## 5. Isolamento com canários

### 5.1 Fluxo

1. O harness gera um canário único por tenant (ex.: `vxc-<tenant>-<aleatório>`).
2. O usuário fornece um *seeder* que grava o canário no tenant A pelos RPCs normais.
3. O harness chama todos os métodos de leitura como tenant B (usuário e API key, mesmo slug de tenant em organizações diferentes inclusive).
4. Procura o canário de A no corpo, nos headers e nos `SecurityEvent`.
5. Para acesso direto a recurso de A (ID conhecido), espera `NotFound`.

### 5.2 Variante no store

Com `vexrs-store-postgres`, o harness repete a leitura direto no store usando o `TenantScope` de B:

| Via RPC | Via store | Resultado |
|---|---|---|
| sem canário | sem canário | isolado |
| com canário | sem canário | `DomainLeak` (domínio contorna o escopo) |
| com canário | com canário | `StoreLeak` (RLS não filtrou) |

Roda no job `postgres-rls` do CI, junto de `tests/rls_live.rs`.

### 5.3 API proposta

```rust
pub trait TenantSeeder {
    async fn seed(&self, app: &TestApp, tenant: &TenantFixture, canary: &str) -> SeededIds;
}

impl TestApp {
    pub async fn prove_isolation(&self, seeder: &impl TenantSeeder) -> IsolationReport;
}
```

`assert_isolated` continua aceitando closure; `prove_isolation` é a forma recomendada.

## 6. Trace por etapa

### 6.1 Etapas

```text
version → credential → authenticate → context → membership → role
       → surface → api_key → rate_limit → idempotency → engine:gate
       → handler → engine:resource → store → error_layer → response
```

```rust
#[cfg(feature = "testutil")]
pub enum Stage { Version, Credential, Authenticate, Context, Membership, Role,
                 Surface, ApiKey, RateLimit, Idempotency, EngineGate,
                 Handler, EngineResource, Store, ErrorLayer, Response }

#[cfg(feature = "testutil")]
pub struct StageRecord { pub stage: Stage, pub outcome: StepStatus, pub trace_id: String }
```

O ponto causal é a primeira etapa em que o resultado observado diverge do previsto por `explain`.

### 6.2 Regras

- Compilado apenas com `testutil`. Um teste de build sem a feature deve falhar ao referenciar `Stage`.
- Gravado em memória do `TestApp`, correlacionado por `trace_id`; nunca em headers de resposta.
- Custo zero quando a feature está desligada (verificado em `benches/gate_bench.rs`).

## 7. Contrafactuais

### 7.1 Dimensões

| Dimensão | Valores |
|---|---|
| Credencial | anônimo, bearer, API key, service, conflito |
| Papel | `Member`, `Admin`, `PlatformAdmin` |
| Membership | membro, não membro |
| Contexto | próprio tenant, outro tenant, outra organização |
| Superfície | `PUBLIC`, `INTERNAL` |
| Idempotência | sem chave, chave nova, chave repetida |
| Rate limit | abaixo, acima do limite |

### 7.2 Uma dimensão por vez

Para uma célula com divergência, o harness refaz a chamada alterando uma dimensão de cada vez e registra se o efeito inverte. Se nenhuma dimensão de segurança altera o efeito, o relatório conclui que a segurança não é aplicada naquele método.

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

Para causas compostas (o efeito só inverte com duas ou mais dimensões alteradas), aplica o algoritmo `ddmin` (Zeller & Hildebrandt, 2002), que encontra um conjunto 1-mínimo de diferenças: remover qualquer elemento faz a falha sumir.

### 7.4 Orçamento

```rust
pub struct CounterfactualBudget { pub max_calls_per_cell: usize, pub max_total_calls: usize }
```

Padrão: 16 chamadas por célula, 2 000 por varredura. Ao estourar, o relatório marca a célula como `inconclusivo`.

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

### 8.2 `vexrs diff`
`vexrs diff <ref-base> <ref-alvo>` compara as matrizes de permissão de dois commits e lista mudanças (ex.: método passou a aceitar API key, `min_role` caiu). Saída em texto e JSON para comentário em PR.

### 8.3 Monotonicidade
Invariantes verificados por propriedade (`proptest`): papel maior nunca tem menos acesso; virar membro nunca remove acesso; `INTERNAL` nunca aceita chamada externa. Relevante com Cedar, onde `forbid` pode quebrar monotonicidade.

### 8.4 Mutação de política
`vexrs mutate` gera variantes do modelo (baixa `min_role`, troca `api_key`, muda `scope`/`surface`) e exige que a suíte falhe em cada uma. Variante sobrevivente indica teste ausente.

### 8.5 Cobertura de `ReasonCode`
`SweepReport` lista quais dos 12 códigos foram exercitados. O CI pode exigir cobertura total.

### 8.6 Relatório do modo shadow
Agrupa eventos `engine:shadow` cuja decisão diverge do caminho efetivo, por método e por política determinante.

## 9. Fronteira do domínio

O diagnóstico identifica `Domain`, mas não a regra de negócio. Para descer um nível, `vexrs-errors-derive` passa a aceitar uma origem opcional:

```rust
#[derive(VexrsError)]
enum NotesError {
    #[code(PermissionDenied)]
    #[public("operação não permitida")]
    #[origin("notes.only_author_can_delete")]
    NotAuthor,
}
```

A origem é gravada só no canal interno (como `reason_code`) e aparece em `Culprit::Domain { origin }`. Nunca vai para `grpc-message` nem para `x-vexrs-source-details-bin`.

## 10. Testes de aceitação

| ID | Verifica |
|---|---|
| D-001 | Política com `min_role` errado gera relatório com todas as divergências, não só a primeira |
| D-002 | `PermissionDenied` com `reason_code` errado é reportado |
| D-003 | Política fechada demais (papel exato negado) é reportada |
| D-004 | Cada linha da tabela 4.1 é reproduzida por um cenário forçado |
| D-005 | Canário vazado pelo domínio gera `DomainLeak` |
| D-006 | Canário vazado com RLS desligado gera `StoreLeak` |
| D-007 | Build sem `testutil` não expõe `Stage` |
| D-008 | Método sem gate gera conclusão "nenhuma dimensão altera o resultado" |
| D-009 | Causa composta é isolada por `ddmin` em conjunto 1-mínimo |
| D-010 | Relatórios passam em `assert_no_secrets` |
