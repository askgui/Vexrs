# Especificação do plugin Cedar (`vexrs-cedar`)

> **Status:** desenho aprovado em [ADR-030](../adr/030-motor-cedar-plugavel.md); **nada deste documento está implementado ainda**. Os nomes de tipos, funções e campos aqui são os nomes **alvo** da implementação (pós-`v1.0`, conforme [ADR-012](../adr/012-motor-autorizacao-plugavel.md)). Os trechos de API do `cedar-policy` seguem a linha `4.x` (a última versão que consultei em docs.rs foi a `4.12.0`, de ago/2026) e **precisam ser reconfirmados contra a versão fixada no `Cargo.lock`** antes de virarem código.
>
> Trechos de código marcados como *ilustrativo* mostram a intenção; não foram compilados.

Veja também: [ADR-001](../adr/001-politica-no-proto.md) (política no `.proto`), [ADR-012](../adr/012-motor-autorizacao-plugavel.md) (motor embutido × plugável), [ADR-016](../adr/016-mensagens-publicas-erro.md) (mensagens públicas), [ADR-017](../adr/017-cache-papeis.md) (`RoleCache`), [ADR-022](../adr/022-eventos-decisao-seguranca.md) (eventos), [ADR-023](../adr/023-diagnostico-offline-explain.md) (`explain` offline), [ADR-029](../adr/029-politica-msrv.md) (MSRV), [Arquitetura do servidor](../architecture/server.md) e [`CONVENTIONS.md`](../../CONVENTIONS.md).

## 1. Objetivo e não-objetivos

### Objetivo
Permitir que um serviço Vexrs delegue a um motor **Cedar** as decisões de autorização que o `.proto` não consegue expressar: regras que dependem de **atributos** (do chamador, do dado ou do contexto), como "só o dono da nota edita", "só admin apaga nota de outro usuário" ou "só se o plano do tenant incluir este recurso".

### O que o plugin é
- Uma crate **opt-in** (`vexrs-cedar`), no mesmo molde de `vexrs-store-postgres` ([ADR-028](../adr/028-driver-postgres-vexrs-store.md)): quem não usa não paga dependência, MSRV nem superfície de ataque.
- Uma implementação do trait `AuthorizationEngine` (definido em `vexrs-server`) que pode ser consultada em **dois pontos**: no portão (`GATE`, decisão grossa) e no domínio (`RESOURCE`, decisão fina).
- Um gerador de **schema Cedar** a partir do `.proto`, para que ações, tipos de principal e contexto nunca sejam escritos à mão.

### O que o plugin **não** é
| Não-objetivo | Por quê |
|---|---|
| Substituir `surface`, `auth`, `scope`, `min_role`, `api_key`, `rate`, `idempotent` do `.proto` | O `.proto` continua sendo a fonte da verdade (ADR-001). O motor só pode **restringir** o que o `.proto` já permitiu. |
| Fazer isolamento entre tenants | Isolamento continua sendo `TenantScope` + RLS ([ADR-020](../adr/020-isolamento-persistencia.md)). Política Cedar **não** é barreira de tenant. |
| Autenticar ou resolver identidade | Isso é `Authenticator` + `ContextResolver`. O Cedar só **consome** o `AuthorizedState`. |
| Permitir políticas por tenant (cada cliente escreve suas regras) | Fora do escopo da v1 do plugin (ver §21). Políticas são do **operador** do serviço, nunca do cliente. |
| Ser uma prova formal de segurança | "Verified" no Vexrs significa checado automaticamente em build, boot e teste. O Cedar melhora a análise de política, mas não muda essa definição. |
| Rodar como serviço externo (sidecar) | O plugin é **em processo**. OPA/sidecar, se vier, é outro plugin sobre o mesmo trait (§13.1). |

## 2. Garantias e modelo de ameaça

### O que o plugin garante (quando configurado corretamente)
- **O motor nunca relaxa o `.proto`.** Se o gate estático negou, o motor **nem é consultado**. A decisão final é sempre `estático ∧ motor`.
- **Falha fechada.** Erro do motor, erro de avaliação de qualquer política, limite estourado ou timeout resultam em **negação**, nunca em permissão.
- **Entrada só do estado verificado.** O principal e o contexto são construídos exclusivamente a partir do `AuthorizedState` e de dados do servidor. Nada do corpo da requisição vira principal (alinhado a I7/I12).
- **Boot recusa política incompleta.** Método com motor ligado e sem política cobrindo a ação impede o servidor de subir.
- **Sem vazamento.** O cliente recebe mensagens públicas literais ([ADR-016](../adr/016-mensagens-publicas-erro.md)); IDs de política, atributos e diagnósticos ficam só no sink interno e em `vexrs explain` offline.

### O que o plugin **não** garante
- **Política escrita errada continua sendo errada.** `permit` largo demais permite. O plugin reduz o risco (validação estrita, lint, testes), não o elimina.
- **Atributos obsoletos.** Se um atributo vem de cache (`EntityProvider` com TTL), a decisão pode usar valor antigo, como acontece com o `RoleCache`.
- **Check-then-act.** Uma decisão `RESOURCE` vale para o recurso **como foi carregado**. Se o domínio age em outro estado, a garantia se perde (§8.5).
- **Um domínio que esquece de consultar.** O framework detecta (§8.4) e falha fechado, mas para mutações o efeito colateral pode já ter ocorrido.
- **Segurança do Cedar em si.** Bugs no `cedar-policy` são risco de cadeia de suprimentos (§21).

### Atores e superfícies de ataque
| Ameaça | Mitigação neste desenho |
|---|---|
| Cliente forja identidade no corpo | Principal vem só do `AuthorizedState`; construtor do `EngineQuery` é privado (§13.2) |
| Injeção Cedar (UID ou política montados por concatenação) | UIDs só via construtores tipados; **proibido** `format!` + `parse` para UID/política (§6.6) |
| Política com erro silenciosamente ignorada (semântica do Cedar) | Qualquer erro de avaliação ⇒ negação (§9.2) |
| Troca de política em runtime por origem não confiável | Fontes de política só do operador; recarga valida antes de trocar (§10) |
| Oráculo de existência de recurso | `deny_as: NotFound` configurável; recurso só carregado via escopo (§9.4) |
| DoS por entidades/contexto gigantes | `EngineLimits` obrigatórios (§11.3) |
| Versão antiga do decoder ignora o campo `engine` | Teste hostil + trava de versão (§4.3) |

## 3. Visão geral da arquitetura

### 3.1 Onde o motor entra no pipeline

O `VexrsGateLayer` hoje executa: versão do protocolo → credencial → autenticação → contexto → superfície/escopo/papel/API key → **rate limit (estágio 7)** → **idempotência (estágio 8)** → handler. O plugin adiciona **um estágio** e **um ponto no domínio**:

```
requisição
  │
  ├─ [estáticos, inalterados]  versão · credencial · autenticação · contexto
  │                            superfície · escopo · papel · API key
  │          └── negou? → resposta de erro (motor NÃO é consultado)
  │
  ├─ estágio 7   rate limit
  ├─ estágio 7b  ★ MOTOR (GATE)       só se engine.stage ∈ {GATE, GATE_AND_RESOURCE}
  │          └── negou/erro? → PermissionDenied / Internal (fixos)
  ├─ estágio 8   idempotência         (replay passa de novo pelo 7b: ver §16.1)
  │
  └─ handler fino → domínio
                     carrega o recurso via TenantScope
                     ★ MOTOR (RESOURCE)  authz.check(&recurso)
                       só se engine.stage ∈ {RESOURCE, GATE_AND_RESOURCE}
```

A posição **depois do rate limit** protege o motor (e seus provedores de entidades) de rajadas de requisições negadas; a posição **antes da idempotência** garante que requisição negada nunca adquire chave de idempotência e que um replay é reautorizado.

### 3.2 Crates e responsabilidades

| Crate | Mudança |
|---|---|
| `vexrs-policy` | Novos tipos `EngineStage` e `EnginePolicy` no modelo; invariantes I14–I18; `ValidateOptions::engine_required` |
| `vexrs-build` | Decoder manual passa a ler `MethodPolicy.engine` (campo 8) e `ServicePolicy.default_engine_stage` (campo 3) |
| `vexrs-server` | Trait `AuthorizationEngine`, `EngineQuery`/`EngineDecision`, estágio 7b no gate, `AuthzHandle`, `RequestExt::authz()`, novos `ReasonCode` |
| `vexrs-cedar` *(nova, opt-in)* | `CedarEngine`, schema gerado, carga/validação/recarga de políticas, `EntityProvider`, limites |
| `vexrs-testing` | `sweep_policy` ciente do motor, `assert_engine_*`, `TestApp::with_engine` |
| `cli` (`vexrs`) | `check --engine cedar`, `gen --cedar-schema`, `explain --engine cedar`, scaffold de política |

`vexrs-core`, `vexrs-errors`, `vexrs-outbox`, `vexrs-store` **não mudam**. `vexrs-server` **não depende** de `cedar-policy`: só do trait.

### 3.3 Duas decisões, dois níveis

| | `GATE` (grosso) | `RESOURCE` (fino) |
|---|---|---|
| Onde roda | Camada tower, antes do handler | Domínio, depois de carregar o dado |
| O que o motor enxerga | Principal, ação, **entidade de escopo** como recurso, contexto | Principal, ação, **recurso concreto** com atributos, contexto |
| Sabe o conteúdo do corpo? | Não (a camada não decodifica a mensagem) | Só o que o domínio expõe como atributos do **alvo** |
| Exemplos | "plano do tenant inclui exportação", "só em horário comercial" | "só o autor edita a nota", "doc arquivado não se altera" |
| Quem garante que rodou | O gate (estrutural) | A guarda de consulta obrigatória (§8.4) + testes |
| Custo | Uma avaliação por requisição | Uma avaliação por recurso verificado |

## 4. Contrato no `.proto`

### 4.1 Novos elementos em `proto/vexrs/policy/v1/policy.proto`

Mudança **aditiva** (não quebra `buf breaking`): um enum, uma mensagem e dois campos novos.

```proto
// Em quais pontos o motor de autorização é consultado (ADR-030).
enum EngineStage {
  ENGINE_STAGE_UNSPECIFIED = 0;   // ERRO quando o projeto optou pelo motor (I14)
  ENGINE_OFF = 1;                 // sem motor: só o .proto decide
  ENGINE_GATE = 2;                // decisão grossa no portão
  ENGINE_RESOURCE = 3;            // decisão fina no domínio
  ENGINE_GATE_AND_RESOURCE = 4;   // os dois
}

message EnginePolicy {
  EngineStage stage = 1;
  // Tipo Cedar do recurso, ex.: "App::Note". Obrigatório quando o estágio
  // inclui RESOURCE (I14). Ignorado em GATE (o recurso é a entidade de escopo).
  string resource_type = 2;
}

message ServicePolicy {
  Surface surface = 1;
  Scope default_scope = 2;
  // Herdado por métodos que omitem `engine` (mesma regra de default_scope).
  EngineStage default_engine_stage = 3;
}

message MethodPolicy {
  // ... campos 1–7 inalterados ...
  EnginePolicy engine = 8;
}
```

> Os números de campo `3` (em `ServicePolicy`) e `8` (em `MethodPolicy`) são novos e **não** mexem nos números de extensão `50100..=50102` ([ADR-009](../adr/009-numeros-extensao-protobuf.md)).

### 4.2 Exemplo

```proto
service NotesService {
  option (vexrs.policy.v1.service) = {
    surface: API
    default_scope: TENANT
    default_engine_stage: ENGINE_OFF          // padrão do serviço: só o .proto
  };

  rpc ListNotes(ListNotesRequest) returns (ListNotesResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED  min_role: MEMBER  api_key: ALLOWED  read_only: true
      // herda ENGINE_OFF
    };
  }

  rpc UpdateNote(UpdateNoteRequest) returns (UpdateNoteResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED  min_role: MEMBER  api_key: DENIED
      engine: { stage: ENGINE_RESOURCE  resource_type: "App::Note" }
    };
  }

  rpc ExportNotes(ExportNotesRequest) returns (ExportNotesResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED  min_role: ADMIN_ROLE  api_key: DENIED
      engine: { stage: ENGINE_GATE }
    };
  }
}
```

`min_role` **continua obrigatório** em todo método `REQUIRED`, inclusive com motor (I8). O motor não o substitui.

### 4.3 Compatibilidade e a armadilha do decoder

O `vexrs-build` usa um **decoder manual** do descriptor ([ADR-027](../adr/027-decoder-manual-e-protoc.md)). Um decoder que não conhece o campo 8 provavelmente o ignora como campo desconhecido, e então um método declarado `ENGINE_RESOURCE` seria lido como "sem motor": **falha aberta silenciosa**.

Regras para fechar isso:
1. `vexrs-build` e `vexrs-server` são versionados e travados **juntos** no workspace; o servidor recusa subir se o modelo vier de um decoder sem suporte a `engine` (campo de versão do modelo, `PolicyModel::schema_version`, incrementado nesta mudança).
2. Fixture hostil em `crates/vexrs-build/tests/fixtures/engine_unknown_field/` com `engine` declarado: o teste exige que o modelo reflita o estágio, e que um decoder "antigo" simulado **falhe o build** em vez de ignorar.
3. `vexrs check --report` imprime a coluna `ENGINE` na matriz (ver §14.4); ausência da coluna em CI é erro.

## 5. Invariantes do plugin (I14–I18)

As invariantes são **condicionais ao opt-in**: um projeto que nunca liga o motor continua validando exatamente I1–I13, sem mudança de comportamento. O opt-in é `ValidateOptions { engine_required: true, .. }` (padrão `false`), ligado por `Vexrs::builder().engine(..)` e por `vexrs check --engine cedar`.

| ID | Regra | Verificada em |
|---|---|---|
| **I14** | Com opt-in, todo método `auth: REQUIRED` tem estágio **efetivo** ≠ `UNSPECIFIED` (método ou `default_engine_stage`). Se o estágio inclui `RESOURCE`, `resource_type` é um nome de tipo Cedar válido e não vazio. | `vexrs-policy::validate` (build e boot) |
| **I15** | Estágio efetivo ≠ `OFF` exige (a) motor registrado no builder e (b) ao menos um `permit` cuja ação cobre o método. `permit` sem restrição de ação exige a anotação `@vexrs_allow_all("<motivo>")` (mesma lógica de `reason` em I12). | `builder.build()` e `vexrs check --engine` |
| **I16** | Método `ANONYMOUS` só pode ter estágio `OFF` (v1: sem principal para o Cedar avaliar). | `vexrs-policy::validate` |
| **I17** | Schema (gerado + da aplicação) e políticas passam na validação **estrita** do Cedar; toda ação do modelo com motor existe no schema gerado; `resource_type` existe no schema da aplicação. | `builder.build()` e `vexrs check --engine` |
| **I18** | `ENGINE_RESOURCE` e `ENGINE_GATE_AND_RESOURCE` não são permitidos em RPC de **streaming de cliente ou bidirecional** (v1). `GATE` é permitido em qualquer tipo. | `vexrs-policy::validate` |

Mensagens de violação seguem o formato atual (`violation(Invariant::I15, método, "...")`); `Invariant` ganha as variantes `I14`..`I18` e `as_str` os rótulos correspondentes.

## 6. Modelo de dados Cedar

### 6.1 Namespaces e arquivos

| Arquivo | Dono | Conteúdo |
|---|---|---|
| `policies/generated/vexrs.cedarschema` | **Gerado** por `vexrs gen --cedar-schema`; nunca editar | Namespace `Vexrs`: principais, entidades de escopo, grupos de ações, ações dos métodos, tipo de contexto |
| `policies/app.cedarschema` | Aplicação | Tipos de recurso do domínio (`App::Note`, ...) e seus atributos |
| `policies/*.cedar` | Aplicação | As políticas (`permit`/`forbid`) |

O CI roda `vexrs gen --cedar-schema --check` e **falha** se o arquivo gerado estiver desatualizado em relação ao `.proto`.

### 6.2 Entidades do namespace `Vexrs`

*(ilustrativo: sintaxe do schema Cedar; confirmar contra a versão fixada)*

```cedar
namespace Vexrs {
  // Entidades de escopo (viram o "recurso" no estágio GATE)
  entity Global;
  entity Organization;
  entity Tenant in [Organization];
  entity ScopedResource;

  // Principais (um por tipo de Actor do AuthorizedState)
  entity User in [Tenant, Organization] {
    role: String,            // "MEMBER" | "ADMIN_ROLE" | "PLATFORM_ADMIN"
    role_rank: Long,         // 1 | 2 | 3 (para comparar com >=)
    tenant?: Tenant,
    organization?: Organization,
  };
  entity ApiKey in [Tenant, Organization] {
    role: String, role_rank: Long, tenant?: Tenant, organization?: Organization,
  };
  entity ResourceHolder in [ScopedResource];
  entity Service;

  type VexrsContext = {
    surface: String,         // "API" | "PORTAL" | "ADMIN" | "INTERNAL"
    scope: String,           // "TENANT" | "ORGANIZATION" | "USER" | "RESOURCE" | "NONE"
    credential: String,      // "Bearer" | "ApiKey" | "ScopedToken" | "Service"
    read_only: Bool,
    request_time: Long,      // epoch em segundos, relógio do SERVIDOR
  };
}
```

Decisões embutidas:
- `role_rank` existe porque o Cedar não tem enum nem ordem sobre strings. `principal.role_rank >= 2` é o equivalente de `min_role: ADMIN_ROLE`.
- `tenant` e `organization` são **opcionais** porque nem todo `AuthorizedState` tem esses escopos. A validação estrita do Cedar obriga a política a usar `has` antes de acessá-los, o que é exatamente o comportamento desejado.
- O principal é **filho** das entidades de escopo da requisição (`User in Tenant in Organization`), permitindo `principal in Vexrs::Tenant::"ten_1"` quando necessário.
- **Ganchos de extensão:** `vexrs gen --cedar-schema --tenant-profile-type App::TenantProfile --user-profile-type App::UserProfile` acrescenta o atributo opcional `profile?` (de tipo da aplicação) em `Tenant` e em `User`/`ApiKey`. É a **única** forma de ligar dados de negócio (plano, flags) às entidades do namespace `Vexrs`, que fora isso é gerado e fechado.
- Não existe atributo para "isolamento de tenant" em recursos: isolamento é `TenantScope`/RLS (§1). Escrever `resource.tenant == principal.tenant` nas políticas é desnecessário.

### 6.3 Mapeamento `AuthorizedState` → entidades

| `AuthorizedState` | Principal | Escopo (recurso no `GATE`) | `credential` |
|---|---|---|---|
| `Tenant { actor: User, .. }` | `Vexrs::User::"<user>"` | `Vexrs::Tenant::"<tenant>"` | `Bearer` |
| `Tenant { actor: ApiKey, .. }` | `Vexrs::ApiKey::"<id>"` | `Vexrs::Tenant::"<tenant>"` | `ApiKey` |
| `Organization { user, .. }` | `Vexrs::User::"<user>"` | `Vexrs::Organization::"<org>"` | `Bearer` |
| `User { user }` | `Vexrs::User::"<user>"` | `Vexrs::User::"<user>"` | `Bearer` |
| `Resource { resource }` | `Vexrs::ResourceHolder::"<res>"` | `Vexrs::ScopedResource::"<res>"` | `ScopedToken` |
| `Service { name }` | `Vexrs::Service::"<name>"` | `Vexrs::Global::"root"` | `Service` |

Esse mapeamento mora em **um único lugar** (`vexrs-cedar::principal`), com teste exaustivo sobre todas as variantes de `AuthorizedState` e `Actor`: variante nova no `vexrs-core` quebra o `match` (sem `_ =>`) e força revisão.

### 6.4 Ações

Cada método do modelo com estágio efetivo ≠ `OFF` gera **uma ação** com ID `"<pacote>.<Serviço>/<Método>"`, ex.: `Vexrs::Action::"app.api.notes.v1.NotesService/UpdateNote"`. O gerador também cria **grupos** para as políticas reutilizáveis:

| Grupo | Membros |
|---|---|
| `"service:<pacote>.<Serviço>"` | todos os métodos do serviço com motor |
| `"surface:<SURFACE>"` | todos os métodos daquela superfície |
| `"read_only"` / `"mutating"` | conforme `read_only` no `MethodPolicy` |

Cada ação declara `appliesTo` derivado do `.proto`:
- `principal`: sempre `User`; acrescenta `ApiKey` se `api_key: ALLOWED`; `ResourceHolder` se superfície `PORTAL`; `Service` se escopo `NONE` com `INTERNAL`.
- `resource`: a entidade de escopo (`GATE`) ou o `resource_type` declarado (`RESOURCE`).
- `context`: `Vexrs::VexrsContext`.

Assim o validador do Cedar já recusa, em build, uma política que tente casar `ApiKey` num método com `api_key: DENIED`.

### 6.5 Schema da aplicação

A aplicação declara só os **tipos de recurso** e atributos:

```cedar
namespace App {
  entity Note {
    owner: Vexrs::User,
    archived: Bool,
    visibility: String,      // "private" | "shared"
  };
}
```

Regras:
- Nomes de atributo `tenant`, `organization` e `vexrs_*` são **reservados**: o mapeador de recurso que os usar falha em teste e em runtime.
- Atributo vindo do corpo da requisição só é permitido como atributo do **alvo** (o mesmo conceito de `target` com `reason` de I12/[ADR-015](../adr/015-excecoes-i7-target.md)); nunca como principal.

### 6.6 Construção segura de identificadores

- UIDs de entidade são criados **só** por construtores tipados do Cedar (`EntityTypeName` + `EntityId`), a partir de IDs tipados do Vexrs (`UserId`, `TenantId`, ...). **Proibido** `format!("User::\"{}\"", id).parse()` e equivalentes: é injeção Cedar. Um teste de lint (`grep` no CI, no estilo de `scripts/check-tagline.sh`) falha se o padrão aparecer em `crates/vexrs-cedar`.
- Texto de política **nunca** é montado a partir de dados de requisição. Políticas vêm de arquivos do operador (§10).

### 6.7 Contexto da requisição

Fixo na v1 e preenchido só com dados do servidor:

| Campo | Origem |
|---|---|
| `surface`, `scope`, `read_only` | `PolicyModel` |
| `credential` | tipo do autenticador que casou |
| `request_time` | relógio do servidor (`SystemTime`) |

**IP do cliente não entra** na v1. Hoje `rate_bucket_key` lê `x-forwarded-for`/`x-real-ip` sem noção de proxy confiável, e esse valor é forjável por quem fala direto com o servidor. Antes de expor IP ao Cedar é preciso uma configuração de `TrustedProxies` (decisão em aberto D4, §20).

## 7. Estágio `GATE`

### 7.1 Fluxo
1. O gate resolve `outcome` (estáticos aprovados, `AuthorizedState` pronto).
2. Passa pelo rate limit (estágio 7).
3. Se o estágio efetivo inclui `GATE`, monta o `EngineQuery`:
   - `principal`: do §6.3;
   - `action`: ID da ação do método;
   - `resource`: a **entidade de escopo** do §6.3;
   - `context`: do §6.7.
4. Chama `engine.decide(&query)`. Qualquer resultado diferente de `Allow` sem erros encerra a requisição (§9).
5. Segue para a idempotência (estágio 8).

### 7.2 O que o `GATE` resolve bem
- Regras de **capacidade do tenant** ("o plano inclui este método"), via `EntityProvider` que anexa `plan` ao `Tenant`.
- Regras de **tempo** (`context.request_time`).
- Regras de **segregação** entre classes de principal ("`ApiKey` nunca chama métodos `mutating` em tenant `restricted`").
- **Revogação** rápida: como roda a cada requisição (inclusive replay idempotente), é o ponto certo para "suspender usuário".

### 7.3 O que o `GATE` **não** resolve
Qualquer decisão que dependa de **qual registro** está sendo tocado. O gate não decodifica o corpo (ele roda antes do `tonic` decodificar a mensagem). Para isso existe `RESOURCE`.

## 8. Estágio `RESOURCE`

### 8.1 O `AuthzHandle`
O handler obtém, do `Request`, um **handle opaco ligado ao `AuthorizedState` e à ação do método atual**, no mesmo molde de `TenantScope`:

*(ilustrativo)*
```rust
// handler: fino, só repassa (CONVENTIONS: sem regra de negócio no handler)
async fn update_note(&self, req: Request<UpdateNoteRequest>)
    -> Result<Response<UpdateNoteResponse>, Status>
{
    let scope = req.tenant_scope()?;
    let authz = req.authz()?;                 // AuthzHandle: sem construtor público
    let input = req.into_inner();
    self.domain.update_note(&scope, &authz, &input.note_id, input.data)
        .await
        .map(|n| Response::new(UpdateNoteResponse { note: Some(n.into()) }))
        .map_err(Into::into)
}

// domínio: carrega (já escopado) e consulta ANTES de agir
pub async fn update_note(&self, scope: &TenantScope, authz: &AuthzHandle,
                         id: &NoteId, data: NoteInput) -> Result<Note, NoteError> {
    let note = self.store.get(scope, id).await?;       // NotFound entre tenants
    let allowed = authz.check(&note).await?;           // Cedar: ação do método atual
    self.store.update(scope, allowed, data).await      // aceita só Allowed<Note>
}
```

Propriedades:
- `AuthzHandle` **não tem construtor público**: só `RequestExt::authz()` o cria, a partir do `AuthorizedState` que o gate inseriu. O domínio não consegue escolher principal.
- A **ação é a do método atual** (guardada nas extensions pelo gate). O domínio não consegue consultar uma ação mais frouxa de outro método. Sub-ações (`check_action`) ficam como decisão em aberto D3.
- `authz.check(&recurso)` devolve `Allowed<T>` (prova em tipo) ou `Err(EngineDenied)`.

### 8.2 Mapeamento do recurso: o trait `CedarResource`

```rust
pub trait CedarResource {
    /// Tipo Cedar, igual ao `resource_type` do .proto (ex.: "App::Note").
    const TYPE: &'static str;
    fn id(&self) -> String;                       // ID tipado → texto seguro
    fn attrs(&self) -> ResourceAttrs;             // atributos do schema da aplicação
}
```

O plugin acrescenta sozinho o **pai** da entidade (a entidade de escopo da requisição) e rejeita nomes reservados (§6.5). Se o `TYPE` do recurso passado ≠ `resource_type` declarado no `.proto` para o método, `check` falha fechado (`ENGINE_ERROR`).

### 8.3 Decisão sobre recurso em lote
`authz.check_all(&[recursos])` avalia cada recurso e só devolve `Ok` se **todos** forem permitidos (v1: sem resultado parcial). Listagem filtrada por permissão ("só as notas que posso ver") **não** é resolvida por `check_all` item a item em escala: ver limitação L5 (§21).

### 8.4 Guarda de consulta obrigatória
Esquecer o `authz.check` num método `ENGINE_RESOURCE` deixaria a regra fina inexistente sem nenhum erro. Defesas, em camadas:

1. **Em runtime (gate):** o `AuthzHandle` marca uma flag compartilhada (`Arc<AtomicBool>`) ao ser consultado. Quando o handler volta com sucesso e a flag não foi marcada, o gate **troca a resposta** por `Internal` (mensagem fixa), emite `ENGINE_NOT_CONSULTED` com nível `error` e incrementa a métrica. Para **leituras** isso impede o vazamento do dado. Para **mutações** o efeito colateral já aconteceu; o evento alto serve para detecção, não para prevenção.
2. **Em tipo (recomendado):** as operações de escrita do store aceitam `Allowed<T>` (como no exemplo do §8.1). Sem a prova, não compila.
3. **Em teste:** `sweep_policy` falha se algum método `RESOURCE` retornar sucesso sem consulta ao motor (`TestApp::assert_engine_consulted`).

### 8.5 Check-then-act (TOCTOU)
A decisão vale para o recurso **como carregado**. Para não perder a garantia:
- Faça a consulta e a escrita na **mesma transação** (`TenantScope` + RLS já a exigem), com leitura `FOR UPDATE` quando o atributo decisivo pode mudar (`archived`, `owner`).
- Nunca consulte com um objeto e aja sobre outro carregado depois.

## 9. Semântica de decisão

### 9.1 Tabela de verdade

| Gate estático (`.proto`) | Motor | Resultado | `reason_code` |
|---|---|---|---|
| Negou | *não consultado* | Negado (como hoje) | o do gate estático |
| Permitiu | `OFF` | Permitido (como hoje) | — |
| Permitiu | `Allow`, **sem** erros de avaliação | Permitido | — |
| Permitiu | `Deny` (inclui "nenhum `permit` casou") | Negado | `ENGINE_DENIED` |
| Permitiu | `Allow` **com** erro em qualquer política | **Negado** | `ENGINE_ERROR` |
| Permitiu | Erro de entidade/request/limite/timeout/provedor | **Negado** | `ENGINE_ERROR` |
| Permitiu, estágio inclui `RESOURCE` | Handler voltou com sucesso **sem** consultar o motor | Resposta trocada por erro | `ENGINE_NOT_CONSULTED` |
| Estágio ≠ `OFF` sem motor registrado | *não sobe* | Erro de boot (I15) |

### 9.2 Erro de política ⇒ negação (regra de segurança central)
O Cedar avalia cada política isoladamente e, quando a avaliação de uma política **dá erro**, essa política é **ignorada** e o erro aparece nos diagnósticos da resposta. Consequência perigosa: um `forbid` que erra **deixa de valer**, e a decisão pode sair `Allow`.

Regra fixa do plugin: **se `diagnostics.errors()` não está vazio, a decisão é negação**, mesmo quando o Cedar disse `Allow`. A validação estrita (§10.2) torna esses erros raros, mas a regra não depende disso.

### 9.3 Mapeamento para o cliente (mensagens literais, ADR-016)

| Situação | Código gRPC | Mensagem pública (fixa) |
|---|---|---|
| `ENGINE_DENIED` | `PermissionDenied` | `operação não permitida` |
| `ENGINE_DENIED` com `deny_as: NotFound` | `NotFound` | `não encontrado` |
| `ENGINE_ERROR` / `ENGINE_NOT_CONSULTED` | `Internal` | `internal error` (a mensagem genérica já usada) |

Detalhes (IDs de política, atributos, erros do Cedar) vão **só** para o `SecurityEventSink` e logs internos, passando pelo `StripSourceDetailsLayer` como os demais.

### 9.4 `deny_as` e oráculo de existência
Dentro de um tenant, responder `PermissionDenied` a "esse recurso existe mas você não pode" revela a existência. `EngineConfig::resource_deny_as(DenyAs::PermissionDenied | DenyAs::NotFound)` (padrão `PermissionDenied`; recomendado `NotFound` em leituras sensíveis) controla isso por método. Entre tenants nada muda: o recurso nem é carregado (`TenantScope`), então o resultado já é `NotFound`.

## 10. Política: carga, validação e recarga

### 10.1 Fontes (`PolicySource`)

| Fonte | Quando usar | Observação |
|---|---|---|
| `PolicySource::embedded(&[("notes.cedar", include_str!(..))])` | **Padrão recomendado**: política imutável, versionada com o binário | Sem recarga em runtime |
| `PolicySource::dir("policies")` | Operação que precisa trocar política sem deploy | Exige permissões de arquivo restritas; recarga via sinal/intervalo |
| `PolicySource::custom(impl PolicyProvider)` | Política em banco/objeto assinado | Responsabilidade do implementador (v1 não assina) |

Política **nunca** vem de requisição, header ou dado de tenant.

### 10.2 Pipeline de validação (boot e recarga)
Todos os passos precisam passar, na ordem:
1. **Parse** de schema e políticas; falha ⇒ erro com arquivo e linha.
2. **Schema** = fragmento gerado + schema da aplicação; falha ⇒ erro.
3. **Validação estrita** de todas as políticas contra o schema (modo `strict` do validador do Cedar); **avisos também falham** o build no CI (`--deny-warnings`), embora em runtime só erros bloqueiem.
4. **Cobertura (I15):** para cada ação com motor, existe `permit` cuja restrição de ação a cobre. `permit` com ação irrestrita exige `@vexrs_allow_all("<motivo>")`.
5. **Políticas anotadas:** toda política tem `@id("<feature>.<nome>")` único; `@vexrs_todo` é erro (scaffold, §14.3).
6. **Templates:** `PolicySet` com *policy templates* ou políticas linkadas é **rejeitado** na v1 (§21, L2).
7. **Limites** de tamanho (§11.3).
8. **Hash** SHA-256 do conjunto (já temos `sha2` no workspace) para os eventos.

### 10.3 Snapshot e recarga atômica
O motor mantém um `Arc<PolicySnapshot>` (`schema`, `PolicySet`, `hash`, `loaded_at`). `reload()` monta e **valida um snapshot novo inteiro**; só se tudo passar troca o ponteiro (atômico). Em qualquer falha:
- o snapshot anterior **continua valendo**;
- emite evento operacional `engine.reload_failed` (com arquivo/linha, sem conteúdo de política) e incrementa `vexrs_engine_reload_failures_total`;
- nunca troca para estado parcial.

Gatilhos de recarga: `SIGHUP` (helper `vexrs_cedar::reload_on_sighup`) ou intervalo (`ReloadMode::Interval`). **Não** existe endpoint de recarga embutido (alinhado a [ADR-023](../adr/023-diagnostico-offline-explain.md): ferramenta operacional não vira superfície de rede). Se o time quiser um RPC de recarga, ele é um método comum, `surface: ADMIN`, `min_role: PLATFORM_ADMIN`, sob I11.

### 10.4 Anotações Vexrs
| Anotação | Efeito |
|---|---|
| `@id("feature.nome")` | Obrigatória e única; aparece nos eventos como política determinante |
| `@vexrs_allow_all("motivo")` | Autoriza `permit` com ação irrestrita (I15); motivo obrigatório e não vazio |
| `@vexrs_todo("...")` | Placeholder do scaffold; faz `vexrs check` **falhar** |
| `@vexrs_reviewed("AAAA-MM-DD")` | Opcional; `vexrs check --report` lista políticas sem revisão há mais de N dias (N configurável) |

### 10.5 Estilo de política recomendado
O Cedar nega por padrão, então **cada método com motor precisa de pelo menos um `permit` explícito**, o que está alinhado ao "UNSPECIFIED é erro, nunca permissão" do projeto. Prefira:

```cedar
@id("notes.update.owner-or-admin")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.notes.v1.NotesService/UpdateNote",
  resource is App::Note
) when {
  !resource.archived &&
  (resource.owner == principal || principal.role_rank >= 2)
};

@id("notes.mutating.never-on-archived")
forbid (
  principal,
  action in Vexrs::Action::"mutating",
  resource is App::Note
) when { resource.archived };      // `forbid` sempre vence `permit`

```

Evite um `permit` largo seguido de vários `forbid`: um `forbid` que erra é ignorado (§9.2). O plugin protege com a regra do §9.2, mas `permit` estreito é mais seguro e mais fácil de analisar.

## 11. Provedores de entidades, cache e limites

### 11.1 `EntityProvider`
Por padrão o motor só conhece o que o `AuthorizedState` e o `CedarResource` fornecem. Para regras que dependem de dados que **não** estão na requisição (plano do tenant, grupo do usuário, flag de suspensão) a aplicação registra provedores:

```rust
/// Completa o conjunto de entidades de UMA decisão. Mesma convenção assíncrona dos stores de `vexrs-server`.
pub trait EntityProvider: Send + Sync {
    /// Recebe só a visão de leitura do principal e do escopo. Nunca o corpo.
    async fn extra_entities(&self, ctx: &ProviderContext<'_>) -> Result<Vec<ExtraEntity>, ProviderError>;
}
```

Regras:
- O provedor recebe `ProviderContext` (principal, escopo, ação). **Não** recebe o corpo da requisição.
- Atributos devolvidos só podem ir em entidades de tipos **declarados** no schema; atributo ou tipo desconhecido é erro (falha fechada).
- O namespace `Vexrs` é **gerado e fechado**, com uma única exceção: os ganchos `profile?` (§6.2). Dados de negócio do tenant ou do usuário (plano, flags) vivem em tipos da aplicação, por exemplo `App::TenantProfile { plan: String }`; o provedor devolve a entidade de perfil e o plugin a liga em `profile` da entidade de escopo ou do principal.
- Erro ou timeout do provedor ⇒ `ENGINE_ERROR` (negação).

### 11.2 Cache de entidades
| Parâmetro | Padrão | Observação |
|---|---|---|
| `entity_cache_ttl` | **`0` (desligado)** | Atributos de autorização podem ser críticos (ex.: `suspended`); cache é opt-in consciente |
| `entity_cache_max_entries` | `10_000` | Mesmo limite dos stores em memória ([known-limitations](../known-limitations.md)) |
| Invalidação | `engine.invalidate_entity(type, id)` | Afeta só o processo local, como `RoleCache::invalidate_user` |

Com várias réplicas, o cache é **por processo** (mesma limitação do `RoleCache`, [ADR-017](../adr/017-cache-papeis.md)). O padrão `0` existe justamente para não herdar essa janela de obsolescência sem que o time decida.

### 11.3 `EngineLimits` (obrigatórios, ajustáveis)
Valores **iniciais propostos**; a implementação deve calibrar com o benchmark (§15.5) e documentar os números finais aqui.

| Limite | Valor inicial | Falha |
|---|---|---|
| Tamanho total de políticas | 1 MiB | erro de boot/recarga |
| Número de políticas | 5.000 | erro de boot/recarga |
| Entidades por decisão | 256 | `ENGINE_ERROR` |
| Atributos por entidade | 64 | `ENGINE_ERROR` |
| Tamanho de string de atributo | 4.096 bytes | `ENGINE_ERROR` |
| Elementos por conjunto (`Set`) | 1.024 | `ENGINE_ERROR` |
| Profundidade da hierarquia | 8 | `ENGINE_ERROR` |
| Tempo total do `decide` (inclui provedores) | 50 ms | `ENGINE_ERROR` |

O Cedar em si não tem laços, mas o custo cresce com hierarquia, tamanho de conjuntos e quantidade de políticas; os limites existem para que um dado ruim não vire negação de serviço.

## 12. Eventos e observabilidade

### 12.1 Novos `ReasonCode`
| Variante | `as_str()` | Quando |
|---|---|---|
| `EngineDenied` | `ENGINE_DENIED` | O motor negou |
| `EngineError` | `ENGINE_ERROR` | Erro de avaliação, provedor, limite ou timeout |
| `EngineNotConsulted` | `ENGINE_NOT_CONSULTED` | `RESOURCE` voltou com sucesso sem consulta |

A lista em [`docs/architecture/server.md`](../architecture/server.md) §6 deve ganhar essas três.

### 12.2 `SecurityEvent` (campos novos, todos opcionais)
| Campo | Conteúdo |
|---|---|
| `layer` | `"engine:gate"`, `"engine:resource"` ou `"engine:shadow"` |
| `engine_policy_hash` | SHA-256 (hex) do `PolicySnapshot` usado |
| `engine_determining_policies` | IDs `@id` das políticas determinantes (vazio em negação implícita) |

**Proibido** em evento ou log: valores de atributos, conteúdo do contexto, texto de política, mensagens cruas de erro do Cedar. IDs de política e hash são seguros ([ADR-022](../adr/022-eventos-decisao-seguranca.md)); a suíte `assert_no_secrets` ganha casos para o motor.

### 12.3 Métricas e tracing
- `vexrs_engine_decisions_total{method, stage, decision, reason}`
- `vexrs_engine_decision_seconds{stage}` (histograma)
- `vexrs_engine_reload_total{result}` e `vexrs_engine_reload_failures_total`
- `vexrs_engine_policy_age_seconds`
- Span `vexrs.engine.decide` (atributos: `method`, `stage`, `decision`; nunca atributos de entidade), integrado ao `VexrsTelemetryLayer`.

## 13. API Rust

### 13.1 O trait neutro (`vexrs-server::engine`)
*(ilustrativo)*
```rust
pub trait AuthorizationEngine: Send + Sync {
    async fn decide(&self, query: &EngineQuery) -> Result<EngineDecision, EngineError>;
    /// Chamado no boot para I15/I17.
    fn verify(&self, model: &PolicyModel) -> Result<(), Vec<Violation>>;
}

pub enum EngineDecision {
    Allow { determining: Vec<String> },
    Deny  { determining: Vec<String> },
}
```
Qualquer motor (`vexrs-cedar`, um futuro `vexrs-opa`, um motor de teste) implementa esse trait. O `vexrs-server` não conhece Cedar.

### 13.2 `EngineQuery` e por que ele é opaco
`EngineQuery` tem **campos privados** e só é construído dentro de `vexrs-server`, a partir do `AuthorizedState`, do `MethodInfo` e do relógio do servidor. Nenhum caminho público permite montá-lo com dados arbitrários, o mesmo desenho de `TenantScope`.

### 13.3 Registro no builder
*(ilustrativo)*
```rust
let cedar = CedarEngine::builder()
    .schema(SchemaSource::files([
        "policies/generated/vexrs.cedarschema",
        "policies/app.cedarschema",
    ]))
    .policies(PolicySource::embedded(POLICIES))      // ou ::dir("policies")
    .entity_provider(Arc::new(TenantPlanProvider::new(store.clone())))   // opcional
    .limits(EngineLimits::default())
    .resource_deny_as(DenyAs::PermissionDenied)
    .enforcement(Enforcement::Enforce)               // Shadow: ver §18.1
    .build()?;                                        // valida tudo (§10.2)

let server = Vexrs::builder()
    .descriptor_bytes(app_proto::DESCRIPTOR_BYTES)
    .authenticator(JwtBearer::new(config.jwt_secret))
    .context_resolver(resolver)
    .engine(cedar)                                    // liga o opt-in (I14–I18)
    .service(notes::service(store.clone()))
    .build()?;
```

### 13.4 Parâmetros ajustáveis do `CedarEngine`
| Parâmetro | Padrão | Pode mudar? |
|---|---|---|
| `schema` / `policies` | obrigatórios | sim (é o ponto do plugin) |
| `entity_provider` | nenhum | sim |
| `entity_cache_ttl` | `0` | sim, com consciência (§11.2) |
| `limits` | §11.3 | sim, para cima ou para baixo |
| `resource_deny_as` | `PermissionDenied` | sim, por método |
| `reload` | `Manual` | sim |
| `enforcement` | `Enforce` | sim, com guarda (§18.1) |
| Validação estrita | ligada | **não** |
| Erro de política ⇒ negação | ligada | **não** |
| Rejeição de templates | ligada | só com novo ADR |

## 14. CLI (`vexrs`)

Todas as ferramentas abaixo são **offline** e nunca viram endpoint ([ADR-023](../adr/023-diagnostico-offline-explain.md)).

### 14.1 `vexrs gen --cedar-schema`
Gera `policies/generated/vexrs.cedarschema` a partir do descriptor. Flags: `--out`, `--check` (falha se desatualizado, usado no CI), `--tenant-profile-type <TIPO>` e `--user-profile-type <TIPO>` (ganchos `profile?`, §6.2), `--descriptor-only` (mesmo comportamento já existente em `gen`).

### 14.2 `vexrs check --engine cedar`
Roda I1–I13 **mais** I14–I18 (§5): carrega schema e políticas da pasta, valida em modo estrito, confere cobertura e anotações. Flags: `--policies <dir>`, `--schema <dir>`, `--deny-warnings`, `--report`.

### 14.3 `vexrs new service` (scaffold)
Passa a criar também `policies/<feature>.cedar` com um `permit` esqueleto marcado `@vexrs_todo("defina quem pode ...")`. Mesmo estilo do scaffold atual (`.proto` com TODO): `vexrs check` **recusa** até o TODO ser resolvido.

### 14.4 `vexrs check --report` (matriz)
A matriz ganha as colunas `ENGINE` (estágio efetivo) e `POLÍTICAS` (quantidade de `permit`/`forbid` que cobrem a ação), mais a seção "políticas sem `@vexrs_reviewed` há mais de N dias".

### 14.5 `vexrs explain --engine cedar`
Estende o `explain` offline atual (`vexrs explain <Método> --as <ATOR> --scope <ESCOPO> --outsider`). As flags `--engine`, `--policies`, `--schema`, `--resource-type` e `--resource-attr` são **novas** (nomes propostos); `<Método>`, `--as` e `--scope` já existem.

```
vexrs explain app.api.notes.v1.NotesService/UpdateNote \
  --as MEMBER \
  --engine cedar --policies policies --schema policies \
  --resource-type App::Note \
  --resource-attr 'owner=Vexrs::User::"usr_2"' --resource-attr 'archived=false'
```

Saída (ilustrativa, no formato `PASS/FAIL/SKIP` dos passos atuais):

```
[PASS] Política        método com política declarada
[PASS] Superfície      API
[PASS] Autenticação    Bearer
[PASS] Papel           MEMBER >= MEMBER
[PASS] API key         não se aplica (Bearer)
[SKIP] Rate limit      não simulado
[FAIL] Motor (RESOURCE) negado: nenhuma política permit casou
       avaliadas: notes.update.owner-or-admin (não casou)
=> NEGADO  reason_code: ENGINE_DENIED
```

O `[SKIP] Autorização fina por instância` que hoje o `explain` imprime é **substituído** por esse passo quando o motor está ligado. Esse diagnóstico mostra IDs de política **só no terminal do operador**; nunca é exposto por RPC.

## 15. Estratégia de testes

### 15.1 Princípio
O Cedar **não** substitui os testes do Vexrs: ele os amplia. Todo método com motor continua coberto por varredura e isolamento (CONVENTIONS), e ganha testes de política.

### 15.2 `vexrs-testing`
- `TestApp::with_engine(cedar_engine)`: sobe o app com o motor.
- `sweep_policy`: para cada método com motor, varre a matriz `{anônimo, membro, admin, plataforma, ApiKey, forasteiro}` e confere que o resultado bate com o esperado derivado de `explain`.
- `assert_engine_denied(ReasonCode::EngineDenied)` e `assert_engine_consulted()` (§8.4).
- `assert_isolated` continua obrigatório para dados (isolamento é `TenantScope`, §1).

### 15.3 Cenários de conformidade (extensão de `tests/conformance/scenarios.yaml`)
| ID | Cenário | Esperado |
|---|---|---|
| C-011 | Proto permite, motor nega | `PermissionDenied`, `ENGINE_DENIED` |
| C-012 | Proto nega, motor teria permitido | negado pelo gate estático; **motor não consultado** |
| C-013 | Política com erro de avaliação + outro `permit` casando | negado, `ENGINE_ERROR` |
| C-014 | Método com motor e sem `permit` que cubra a ação | servidor **não sobe** (I15) |
| C-015 | Recarga com política inválida | snapshot anterior mantido; evento de falha |
| C-016 | Replay idempotente após política passar a negar | reautorizado no estágio 7b; negado |
| C-017 | Corpo da requisição com identidade de outro usuário | principal continua sendo o do `AuthorizedState` |
| C-018 | `RESOURCE` retorna sucesso sem `authz.check` | resposta trocada por `Internal`; `ENGINE_NOT_CONSULTED` |
| C-019 | Mensagem pública de negação | literal fixa, sem ID de política |
| C-020 | Provedor de entidades estoura o tempo | negado, `ENGINE_ERROR` |

> Hoje `scenarios.yaml` descreve C-001 a C-010 e declara que ainda não há executor no arquivo. O executor deve existir **antes** de C-011..C-020 serem contados como cobertura.

### 15.4 Testes da própria política
- **Golden tests** em `policies/tests/*.json` rodados pelo comando de testes do CLI do Cedar (`run-tests`), com cenários `permit` e `deny` por política.
- **Matriz de regressão:** toda política nova traz ao menos um caso de permissão e um de negação.
- **Hostil:** entidades com atributos de tamanho extremo, hierarquia profunda, tipos errados, atributos reservados, UID com caracteres especiais (garante que o construtor tipado não é burlável).
- **Fixtures de decoder** (§4.3).

### 15.5 Benchmark
Estender `crates/vexrs-server/benches/gate_bench.rs` com o estágio 7b (`GATE`) e `RESOURCE`, com e sem provedor, com 1, 50 e 1.000 políticas. O CI **registra** o resultado; o orçamento de latência (p99) é a decisão em aberto D5. **Nenhum número de desempenho deve entrar na documentação sem medição.**

### 15.6 Análise simbólica (opcional)
O ecossistema Cedar tem um analisador baseado em SMT (`cedar-policy-symcc`, exposto como subcomando do CLI do Cedar a partir da `4.10`). Uso sugerido como portão **opcional** de CI para propriedades como "nenhuma política permite `ApiKey` em método `ADMIN`" ou "o conjunto novo não permite nada que o anterior negava, salvo mudança declarada". Verificar disponibilidade, requisitos (solver externo) e maturidade na versão fixada antes de tornar obrigatório.

## 16. Interações com o resto do Vexrs

### 16.1 Idempotência
O estágio 7b roda **antes** do `acquire` do estágio 8. Logo: requisição negada nunca adquire chave; replay (`Hit`) **passa de novo** pelo `GATE`, então revogação por `GATE` vale também para replays.
Limitação: para `RESOURCE`, o replay devolve a resposta em cache **sem executar o handler**, portanto sem reconsultar o motor fino. Mitigações: usar `GATE_AND_RESOURCE` quando a revogação importa, TTL curto de idempotência, e não cachear respostas com dado sensível sem necessidade.

### 16.2 Rate limit
O motor roda **depois** do rate limit (§3.1). Negações do motor contam no limite do chamador.

### 16.3 `RoleCache` e papéis
O `role` e o `role_rank` do principal vêm do mesmo `AuthorizedState` já resolvido (com `RoleCache`, TTL de 60 s). O motor **não** reconsulta papel: herda a mesma janela de obsolescência e a mesma invalidação explícita ([ADR-017](../adr/017-cache-papeis.md)).

### 16.4 API keys e tokens escopados
`ApiKey` e `ResourceHolder` são principais Cedar próprios (§6.3). `api_key: DENIED` no `.proto` continua negando **antes** do motor (I2/I9); o schema gerado nem declara `ApiKey` como principal aplicável nesses métodos.

### 16.5 Streaming
`GATE` decide **uma vez**, na abertura do stream; não há reavaliação no meio. `RESOURCE` não é permitido em streaming de cliente/bidirecional (I18). Em server-streaming, `RESOURCE` vale para o recurso consultado antes de iniciar o envio.

### 16.6 Outbox e `JobContext`
Jobs assíncronos **não** consultam o motor na v1. A decisão é tomada no handler que enfileira. Reautorização na execução do job é trabalho futuro (§21, L4). O motor **nunca** coloca atributos, contexto ou política no outbox (`ensure_no_credentials` continua valendo).

### 16.7 Persistência e RLS
Sem mudança: `TenantScope`/RLS ([ADR-020](../adr/020-isolamento-persistencia.md), [`spec/rls.md`](rls.md)) continuam sendo a única barreira de isolamento entre tenants. O `AuthzHandle` não dá acesso a dados.

### 16.8 `ANONYMOUS`
Fora do motor na v1 (I16). Se um dia entrar, o principal será um tipo `Vexrs::Anonymous` com contexto restrito e I5/I6 continuam valendo.

## 17. Guia de adoção passo a passo (exemplo `notes`)

Cenário: o exemplo `notes` ganha `UpdateNote` com a regra **"o autor edita a própria nota; admin edita qualquer uma; ninguém edita nota arquivada"**, e `ExportNotes` só para tenants cujo plano inclui exportação.

**Passo 1: dependência.** Adicione `vexrs-cedar` ao crate do servidor. A crate fixa `cedar-policy` com versão **exata** (`=4.x.y`), e o `cargo-deny` do CI passa a cobrir o grafo dela (licença `Apache-2.0` já está na lista de `deny.toml`; confirmar as demais do grafo).

**Passo 2: `.proto`.** Declare o estágio por método (§4.2). `UpdateNote` usa `ENGINE_RESOURCE` com `resource_type: "App::Note"`; `ExportNotes` usa `ENGINE_GATE`.

**Passo 3: schema gerado.**
```bash
vexrs gen --cedar-schema --tenant-profile-type App::TenantProfile
                                  # escreve policies/generated/vexrs.cedarschema
```

**Passo 4: schema da aplicação** (`policies/app.cedarschema`):
```cedar
namespace App {
  entity Note { owner: Vexrs::User, archived: Bool };
  entity TenantProfile { plan: String };
}
```

**Passo 5: políticas** (`policies/notes.cedar`):
```cedar
@id("notes.update.owner-or-admin")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.notes.v1.NotesService/UpdateNote",
  resource is App::Note
) when { resource.owner == principal || principal.role_rank >= 2 };

@id("notes.mutating.never-on-archived")
forbid (principal, action in Vexrs::Action::"mutating", resource is App::Note)
when { resource.archived };

@id("notes.export.admin-on-pro-plan")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.notes.v1.NotesService/ExportNotes",
  resource is Vexrs::Tenant
) when {
  principal.role_rank >= 2 &&
  resource has profile && resource.profile.plan == "pro"
};
```
*Como o plano chega à regra:* o schema foi gerado com `--tenant-profile-type App::TenantProfile` (passo 3); o `EntityProvider` devolve `App::TenantProfile::"<tenant>"` com `plan`, e o plugin o liga em `Tenant.profile`. Tenant sem perfil carregado cai no `has` e é negado (falha fechada).

**Passo 6: recurso do domínio.**
```rust
impl CedarResource for Note {
    const TYPE: &'static str = "App::Note";
    fn id(&self) -> String { self.id.as_str().to_string() }
    fn attrs(&self) -> ResourceAttrs {
        ResourceAttrs::new()
            .entity_ref("owner", "Vexrs::User", self.owner.as_str())
            .bool("archived", self.archived)
    }
}
```

**Passo 7: builder.** Como no §13.3.

**Passo 8: testes.** Para `UpdateNote`: autor permitido; outro membro negado (`ENGINE_DENIED`); admin permitido; nota arquivada negada até para admin; forasteiro de outro tenant recebe `NotFound` (isolamento, não é Cedar); `ApiKey` negada pelo **gate estático** (`api_key: DENIED`) com o motor **não consultado** (C-012).

**Passo 9: portões locais.**
```bash
vexrs gen --cedar-schema --check
vexrs check --engine cedar --policies policies --schema policies --deny-warnings --report
cargo test --workspace --locked
```

**Passo 10: rollout** em modo sombra (§18.1) e depois `Enforce`.

## 18. Operação

### 18.1 Rollout em modo sombra
Para ligar uma regra nova sem derrubar tráfego legítimo, o motor aceita `Enforcement::Shadow { until }`:
- O motor **avalia** e emite eventos com `layer: "engine:shadow"` (inclusive o que **teria** negado), mas a requisição segue.
- `until` é **obrigatório** e tem teto (proposto: 30 dias). Passado o prazo, o servidor **recusa subir** em modo sombra: não existe sombra eterna.
- Cada boot em modo sombra loga um aviso por método afetado.
- O modo sombra relaxa **só a restrição nova do motor**. O `.proto` continua sendo aplicado integralmente.
- Métrica `vexrs_engine_shadow_would_deny_total` guia a decisão de promover para `Enforce`.

Critério sugerido para promover: janela completa de tráfego (incluindo picos e jobs periódicos) sem `would_deny` inesperado.

### 18.2 Mudar política em produção
1. Alteração em PR; `policies/` tem **dono** em `.github/CODEOWNERS` (segurança + dono do serviço).
2. CI: `vexrs gen --cedar-schema --check`, `vexrs check --engine cedar --deny-warnings`, golden tests, análise simbólica se adotada.
3. Deploy: política **embutida** vai com o binário (rollback = rollback do binário); política em **diretório** usa recarga atômica (§10.3) e o `policy_hash` nos eventos confirma qual versão está ativa em cada réplica.
4. Pós-deploy: observar `ENGINE_DENIED`/`ENGINE_ERROR` por método e `vexrs_engine_policy_age_seconds`.

### 18.3 Runbook rápido
| Sintoma | Causa provável | Ação |
|---|---|---|
| Pico de `ENGINE_ERROR` num método | Atributo ausente/tipo errado vindo do domínio ou do provedor; timeout do provedor | Ver evento (sem atributos: use `explain` offline com o mesmo recurso); corrigir mapeador ou provedor. A requisição já está negada (falha fechada) |
| `ENGINE_DENIED` subiu após deploy | Política nova mais estreita, ou atributo mudou de significado | Comparar `engine_policy_hash`; reverter política; usar modo sombra para reintroduzir |
| `engine.reload_failed` | Política/schema inválido no diretório | Snapshot anterior continua ativo; corrigir arquivo; recarregar |
| Servidor não sobe: violação I15 | Método com motor sem `permit` que cubra a ação | Escrever política ou mudar o estágio no `.proto` |
| `ENGINE_NOT_CONSULTED` | Handler/domínio esqueceu `authz.check` | Corrigir código; revisar mutações já executadas desse método no período |
| Réplicas decidindo diferente | Recarga em momentos diferentes ou cache de entidade por processo | Comparar `policy_hash` entre réplicas; reduzir/zerar `entity_cache_ttl` |

### 18.4 Rollback
- **Política embutida:** rollback do binário.
- **Política em diretório:** restaurar os arquivos e recarregar; o snapshot só troca se o conjunto restaurado validar.
- **Plugin inteiro:** mudar os estágios no `.proto` para `ENGINE_OFF` volta ao comportamento "só `.proto`". Com `engine_required` ligado isso exige declarar `OFF` explicitamente (I14), o que fica visível no diff.

## 19. O que é fixo e o que é ajustável

### Fixo (mudar quebra a garantia; exige novo ADR)
1. O `.proto` é a fonte da verdade e o motor só **restringe**; negação estática impede a consulta ao motor.
2. Falha fechada em qualquer erro, inclusive erro de avaliação de uma política isolada (§9.2).
3. Principal e contexto só de dados verificados do servidor; `EngineQuery` e `AuthzHandle` sem construtor público.
4. Validação **estrita** de políticas contra schema; schema `Vexrs` gerado e fechado (exceto os ganchos `profile?`).
5. Boot recusa política incompleta (I14–I18) quando há opt-in.
6. Mensagens públicas literais; diagnósticos só no sink interno e no `explain` offline.
7. Isolamento de tenant não é decidido por Cedar.
8. Construção de UIDs só por construtores tipados; política nunca vem de requisição.
9. Sem endpoint embutido de recarga, explain ou diagnóstico.
10. Sombra só com prazo de expiração.

### Ajustável (decisão do projeto/operador)
| Item | Onde |
|---|---|
| Fonte de política (embutida, diretório, custom) | §10.1 |
| Gatilho de recarga (SIGHUP, intervalo, manual) | §10.3 |
| Provedores de entidades e quais atributos expõem | §11.1 |
| TTL e tamanho do cache de entidades | §11.2 |
| Valores de `EngineLimits` | §11.3 |
| `resource_deny_as` por método | §9.4 |
| Estágio por método/serviço (`OFF`/`GATE`/`RESOURCE`/ambos) | §4 |
| Estilo das políticas (permit estreito, grupos de ação, anotações opcionais) | §10.4–10.5 |
| Frequência de revisão (`@vexrs_reviewed`) | §10.4 |
| Uso da análise simbólica como portão de CI | §15.6 |
| Métricas e amostragem de eventos | §12 |

### Depende de decisão em aberto (§20)
Sub-ações no handle, IP no contexto, contexto definido pela aplicação, orçamento de latência, política de versão do Cedar, MSRV.

## 20. Decisões em aberto (com recomendação)

| ID | Pergunta | Recomendação |
|---|---|---|
| D1 | Permitir modo sombra? | Sim, com `until` obrigatório e teto de 30 dias (§18.1) |
| D2 | TTL padrão do cache de entidades | `0` (desligado) |
| D3 | `authz.check_action("...")` para sub-ações do mesmo método (ex.: `Read` e `Write` num `Patch`)? | Não na v1; se necessário, ações declaradas no `.proto` como lista fechada, nunca texto livre |
| D4 | Expor IP do cliente ao Cedar | Só depois de existir `TrustedProxies`; hoje `x-forwarded-for` é lido sem noção de proxy confiável (ver nota abaixo) |
| D5 | Orçamento de latência do estágio do motor | Definir **depois** do benchmark (§15.5); não chutar |
| D6 | Campos de contexto definidos pela aplicação | Não na v1; contexto fixo e auditável |
| D7 | Políticas por tenant / compartilhamento dinâmico (templates) | Fora da v1; ver L2 |
| D8 | Onde mora o trait `AuthorizationEngine` | `vexrs-server`, a menos que apareça um segundo consumidor; então extrair crate pequena |
| D9 | Política de versão do `cedar-policy` | Pin exato + Dependabot + revisão do changelog (versão da **linguagem** Cedar, não só da crate) a cada atualização |
| D10 | MSRV do `cedar-policy` × `rust-version = "1.88"` | Verificar a MSRV real da versão fixada no `Cargo.lock`; se exceder 1.88, aplicar [ADR-029](../adr/029-politica-msrv.md) (subir em release minor) ou isolar a crate e documentar |

> **Nota sobre D4.** `rate_bucket_key` com `BY_IP` usa o primeiro valor de `x-forwarded-for` (ou `x-real-ip`) sem checar se a requisição veio de um proxy confiável. Quem fala direto com o servidor pode forjar esse header e escapar (ou envenenar) buckets `BY_IP`. É um ponto do código atual, independente do plugin, mas é o motivo de o IP não entrar no contexto do Cedar enquanto isso não for resolvido.

## 21. Riscos conhecidos e limitações da v1

| ID | Limitação | Mitigação / caminho |
|---|---|---|
| L1 | Atributos de cache podem estar obsoletos; cache é por processo | TTL padrão `0`; invalidação explícita; `policy_hash` e métricas para detectar divergência |
| L2 | Sem templates/políticas linkadas e sem política por tenant | Modelar compartilhamento como **relação em entidades** (atributos/hierarquia via `EntityProvider`). Templates exigem armazenar vínculos (estado mutável de autorização) e isolar por tenant: novo ADR |
| L3 | Replay idempotente não reconsulta `RESOURCE` | `GATE_AND_RESOURCE` onde revogação importa; TTL curto (§16.1) |
| L4 | Jobs assíncronos não consultam o motor | Autorizar no enfileiramento; reautorização na execução é evolução futura sobre `JobContext` |
| L5 | Listagem filtrada por permissão em escala | `check_all` item a item só serve para páginas pequenas. Avaliação parcial/slicing de entidades do Cedar é **experimental** e **não** é usada na v1; alternativa é duplicar a regra no filtro SQL, o que cria risco de divergência e exige teste de equivalência |
| L6 | `ENGINE_NOT_CONSULTED` em mutação detecta, não previne | `Allowed<T>` obrigatório no store; teste de varredura |
| L7 | Dependência de terceiros (`cedar-policy`) | Pin exato, `cargo-deny`/`cargo-audit`, revisão de changelog, `SECURITY.md` do projeto cobre relato de falha no plugin |
| L8 | Política errada continua errada | Permit estreito, golden tests, revisão por dono, análise simbólica opcional |
| L9 | `ANONYMOUS` e streaming de cliente/bidi sem `RESOURCE` | I16 e I18; revisitar com caso de uso real |
| L10 | Sem IP no contexto | D4 |
| L11 | Decisão sobre recurso carregado ≠ recurso alterado (TOCTOU) | Mesma transação + `FOR UPDATE` (§8.5) |

## 22. Portões de aceite e plano de implementação

### 22.1 Ordem de trabalho
Seguindo `CLAUDE.md`: mudanças pequenas e focadas, e em correção de segurança **o teste antes**.

| Fase | Entrega | Principais arquivos |
|---|---|---|
| **P0** | ADR-030 + esta especificação aceitos | `docs/adr/030-*.md`, `docs/spec/cedar.md` |
| **P1** | Proto + modelo + invariantes + decoder | `proto/vexrs/policy/v1/policy.proto`, `crates/vexrs-policy/src/{model,types,validate}.rs`, `crates/vexrs-build/src/lib.rs`, fixtures novas |
| **P2** | Trait, estágio 7b, novos `ReasonCode`, eventos | `crates/vexrs-server/src/{gate,events,builder}.rs`, novo `engine.rs` |
| **P3** | `vexrs-cedar` (mapeamento de principal, geração de schema, carga/validação/recarga, `decide` com regra de erro) | `crates/vexrs-cedar/**` |
| **P4** | `RESOURCE`: `AuthzHandle`, `Allowed<T>`, guarda de consulta | `crates/vexrs-server/src/{request,gate}.rs` |
| **P5** | CLI e harness de testes, cenários C-011..C-020 | `cli/src/*`, `crates/vexrs-testing/src/lib.rs`, `tests/conformance/scenarios.yaml` |
| **P6** | Exemplo, benchmark, CI, docs | `examples/notes/**`, `benches/gate_bench.rs`, `.github/workflows/ci.yml` |
| **P7** | Revisão de segurança **externa** do estágio 7b e do `vexrs-cedar` antes de qualquer release | tabela de gates do `docs/roadmap.md` |

### 22.2 Portões de aceite
- [ ] I14–I18 com testes (violação **e** caso válido) em `vexrs-policy` e `vexrs-build`
- [ ] Fixture de decoder (§4.3) falha o build quando o campo `engine` é ignorado
- [ ] C-011..C-020 implementados e rodando (executor existente)
- [ ] Teste "erro de política ⇒ negação" com `forbid` que erra e `permit` que casa (C-013), escrito **antes** da implementação
- [ ] Teste de que `EngineQuery` e `AuthzHandle` não são construíveis fora da crate (`compile_fail`, como o de `TenantScope`)
- [ ] Teste exaustivo do mapeamento `AuthorizedState`/`Actor` → entidades (sem `_ =>`)
- [ ] Lint de CI: nenhum `format!` + `parse` para UID/política em `crates/vexrs-cedar`
- [ ] `vexrs gen --cedar-schema --check` e `vexrs check --engine cedar --deny-warnings` no CI
- [ ] `cargo-deny` e MSRV (D10) verdes com `vexrs-cedar` no grafo
- [ ] `assert_no_secrets` cobre eventos do motor
- [ ] Benchmark registrado; limites do §11.3 calibrados e este documento atualizado com os números medidos
- [ ] Revisão externa (P7) concluída

### 22.3 Mudanças em documentos existentes
| Arquivo | Mudança |
|---|---|
| `docs/adr/README.md` | Linha do ADR-030 em *Authentication, Authorization & Wire Protocol* |
| `docs/adr/012-motor-autorizacao-plugavel.md` | Nota "detalhado por ADR-030" (sem mudar a decisão) |
| `docs/roadmap.md` | Item pós-`v1.0` "motor plugável" ganha link para esta especificação e linhas de gate (P1–P7) |
| `docs/architecture/server.md` | §6 lista os 3 novos `reason_code`; nova seção sobre o estágio 7b e `AuthzHandle` |
| `docs/architecture/README.md` | Menção ao plugin opt-in |
| `CHANGELOG.md` | Entradas em `[Unreleased]` quando cada fase entrar |
| `CONVENTIONS.md` | Itens do §22.4 |
| `README.md` / `README.pt-BR.md` | Mapa do workspace ganha `crates/vexrs-cedar` (opt-in) |
| `docs/known-limitations.md` | L1–L11 relevantes |
| `skills/*/SKILL.md` | `add-service`, `security-review` e `write-security-tests` ganham os passos do motor (continuam sendo orientação, [ADR-021](../adr/021-skills-agentes-ia.md)) |
| `Cargo.toml` / `deny.toml` | Membro novo; allowlist de licenças do grafo do Cedar, se necessário |

### 22.4 Acréscimos propostos a `CONVENTIONS.md`
**DEVE**
- Com o motor ligado, declarar `engine` explícito em todo método `auth: REQUIRED`.
- Dar `@id` único a toda política e cobrir cada política com um caso de permissão e um de negação.
- Em método `RESOURCE`, consultar `authz.check` **antes** de qualquer escrita e usar `Allowed<T>` no store.
- Fazer a consulta e a escrita na mesma transação.

**NÃO DEVE**
- Usar política Cedar como barreira de isolamento entre tenants.
- Montar UID ou texto de política por concatenação de strings.
- Passar campo do corpo da requisição como atributo do **principal** (só como atributo do alvo, com `reason`).
- Escrever `permit` com ação irrestrita sem `@vexrs_allow_all("<motivo>")`.
- Logar atributos de entidade, contexto ou texto de política.
- Ligar modo sombra sem `until`.
- Expor recarga, `explain` ou diagnósticos do motor por RPC.

## 23. Referências

- Documentação do Cedar: <https://docs.cedarpolicy.com> (linguagem, schema, modelo de avaliação e *security best practices*, leitura obrigatória antes da implementação)
- API Rust: <https://docs.rs/cedar-policy>
- Exemplos de integração: repositório `cedar-policy/cedar-examples` (inclui o `tinytodo`)
- Projetos próximos citados no [ADR-013](../adr/013-posicionamento-projetos-existentes.md); a seção de posicionamento deve ser reverificada antes de qualquer divulgação do plugin.
