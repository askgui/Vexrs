# Vexrs

> **Framework Rust + TypeScript para a fronteira entre front-end e back-end.** Contrato único, política declarada, identidade resolvida no servidor, verificação antes de subir. ([English version](Whitepaper.en.md))

**Status do documento:** arquitetura e referência pós-implementação (`v0.0`–`v0.8` offline verificadas; pré-lançamento `v1.0`). Evoluiu da especificação original `v0.4-draft` (ver histórico no Apêndice D). **Convenção de marcação usada em todo o texto:**

| Marca | Significado |
| --- | --- |
| ✅ | Implementado e coberto pelos testes offline do workspace (`cargo test --workspace --offline`, `pnpm -r test`) |
| 🚧 | Parcial ou com pendência externa: núcleo implementado, mas depende de ferramenta/infra externa (`buf`, navegador real, Postgres/Docker, `crates.io`) ou de fechamento pré-v1.0 |
| 🧭 | Direção futura / pós-v1.0 (fora do escopo atual) |

O código-fonte, a suíte de segurança e a CLI descritos com ✅ já existem hoje neste repositório. Itens com 🚧 ou 🧭 indicam com transparência o que ainda falta validar em infra externa ou construir antes/depois do lançamento público.

---

## Sumário

1. [Visão geral](#1-vis%C3%A3o-geral)
2. [Conceitos centrais](#2-conceitos-centrais)
3. [Princípios de design](#3-princ%C3%ADpios-de-design)
4. [Arquitetura](#4-arquitetura)
5. [Ciclo de vida de uma requisição](#5-ciclo-de-vida-de-uma-requisi%C3%A7%C3%A3o)
6. [Contrato e política (`.proto`)](#6-contrato-e-pol%C3%ADtica-proto)
7. [Servidor Rust](#7-servidor-rust)
8. [Verificação no boot](#8-verifica%C3%A7%C3%A3o-no-boot)
9. [Cliente TypeScript e React](#9-cliente-typescript-e-react)
10. [Interoperabilidade Rust ↔ TypeScript](#10-interoperabilidade-rust--typescript)
11. [Protocolo de fio (wire)](#11-protocolo-de-fio-wire)
12. [Modelo de segurança](#12-modelo-de-seguran%C3%A7a)
13. [Testes](#13-testes)
14. [CLI](#14-cli)
15. [Guia de início](#15-guia-de-in%C3%ADcio)
16. [Estrutura do repositório](#16-estrutura-do-reposit%C3%B3rio)
17. [Roadmap](#17-roadmap)
18. [Decisões arquiteturais (ADRs)](#18-decis%C3%B5es-arquiteturais-adrs)
19. [Futuro: outras stacks](#19-futuro-outras-stacks)
20. [Glossário](#20-gloss%C3%A1rio)

---

## 1. Visão geral

### 1.1 O que é

Vexrs é um conjunto de crates Rust e pacotes TypeScript que implementam uma **fronteira de RPC com política declarativa**:

- O **contrato** entre cliente e servidor é um arquivo `.proto`.
- A **política de acesso** de cada método (quem pode chamar, em qual escopo, com qual papel) é declarada **no mesmo arquivo**.
- O **servidor Rust** lê essa política e a aplica em um pipeline de camadas, **antes** de qualquer código de negócio ou banco de dados.
- O **cliente TypeScript/React** usa tipos gerados do mesmo contrato, com interceptors que cuidam de credenciais, contexto e erros.
- Se a política estiver incompleta, o servidor **recusa subir**.

### 1.2 O problema que resolve

Contratos tipados (Protobuf, OpenAPI, tRPC) garantem que front e back concordam sobre o **formato** dos dados. Eles não garantem **política**: quem pode chamar o quê, em qual escopo, com qual papel. Essa parte costuma viver em documentos, convenções e revisão de código, e falha silenciosamente quando alguém esquece uma checagem.

Vexrs move essa parte para o código, em quatro momentos:

| Momento | O que é verificado | Mecanismo |
| --- | --- | --- |
| **Compilação / build** | O que se sabe só pelos contratos e tipos: política ausente ou contraditória, campos de escopo proibidos, erro sem código | Derives, tipos e checagem do descriptor em `build.rs` (§8.1) |
| **Boot** | O que depende da configuração real: serviços registrados, autenticadores | `build()` do servidor |
| **Execução** | O que só se sabe por requisição: identidade, papel, pertencimento ao escopo, limites | Pipeline do portão (§5) |
| **Teste / CI** | Que as regras anteriores continuam valendo | Teste de varredura, isolamento, `vexrs check` |

O que **não** muda de momento: saber se o recurso X pertence ao tenant Y é um dado do banco, só conhecido em execução. O framework entrega o escopo correto ao domínio e testa o isolamento, mas não prova isso em compilação (§12.3).

### 1.3 O que Vexrs **não** é

- Não substitui gRPC, tonic ou Connect. Usa tonic no servidor e as bibliotecas Connect no cliente, com transporte gRPC-Web (ver §10.6).
- Não é ORM, gerador de CRUD, nem plataforma hospedada.
- Não impõe banco de dados, framework de UI, nem provedor de identidade.
- Não é (ainda) multi-linguagem no servidor. O servidor é Rust; os clientes alvo são TypeScript/React. Veja a [§19](#19-futuro-outras-stacks).

### 1.4 Para quem é

Times que:

- escrevem backend em Rust e frontend em TypeScript/React;
- têm mais de um tipo de chamador (usuário logado, chave de API, cliente final, serviço interno);
- precisam isolar dados por organização, tenant ou recurso;
- querem que a arquitetura **se defenda sozinha** em vez de depender de revisão humana.

### 1.5 Escopo e independência de domínio

Vexrs foi projetado para transformar regras arquiteturais de fronteira RPC em verificações automáticas do compilador, do boot e dos testes, de forma independente de qualquer domínio de negócio específico.

### 1.6 Trabalhos relacionados

A ideia central (política de acesso declarada no `.proto` e recusa de subir quando falta) **não é inédita**. Uma pesquisa verificada em **2026-12-04** encontrou o seguinte (revisar antes de cada release pública conforme [ADR-013](adr/013-posicionamento-projetos-existentes.md)).

| Projeto | Linguagem | O que faz | Relação com Vexrs |
| --- | --- | --- | --- |
| [devedge-sdk](https://pkg.go.dev/github.com/infobloxopen/devedge-sdk) | Go | Anota cada RPC com uma regra de autorização no proto; o serviço **não sobe** se algum método servido não tiver declaração. Inclui isolamento por tenant, outbox transacional e um pacote de verificações de segurança para CI | **Referência mais próxima.** Mesma tese, outro ecossistema. Estudar o modelo de verificações de CI e a camada de autorização plugável |
| [grappa](https://pkg.go.dev/github.com/stevecallear/grappa) | Go | Gera regras de autorização por método a partir de uma extensão de `MethodOptions` e as aplica num interceptor JWT | Confirma o padrão "política em options do proto". Escopo menor (só JWT/escopos) |
| [grpc.authz](https://github.com/o3co/grpc.authz) | Go | Política (recurso + ação) em options do proto, aplicada via interceptor, com adaptadores para OPA e Cedar | Mostra o caminho de delegar a decisão a um motor externo (relevante para ADR futura) |
| [Casbin (tutorial gRPC)](https://casbin.apache.org/docs/grpc-rbac-tutorial/) | Go | Autorização por método em interceptor, com política em arquivo | Alternativa "política fora do proto" (ADR-001) |
| [rspc](https://docs.rs/rspc) | Rust + TS | Backend tipado ao estilo tRPC, baseado em Specta, com middleware e contexto por requisição | **Concorrente direto na ponte Rust ↔ TS**, mas sem Protobuf e, até onde se viu, sem política declarada com verificação no boot |
| [grpc-jwt-tonic](https://lib.rs/crates/grpc-jwt-tonic) | Rust | Middleware JWT para tonic que protege métodos selecionados | Cobre só parte da autenticação |
| [udb-client](https://docs.rs/crate/udb-client/latest) | Rust | Cliente que lê o tipo de operação e o contrato de idempotência **do descritor** para decidir política de retry | Valida a ideia da §9.5 (cliente decide retry pela política do contrato) |
| [proto-build-kit](https://docs.rs/crate/proto-build-kit/latest) | Rust | Compila protos e lê valores de extensões de `MethodOptions` via `prost-reflect` | Referência técnica da §8 (alternativa opcional com `prost-reflect` ao caminho atual por bytes brutos) |

**Posicionamento honesto do Vexrs:** levar esse padrão para **Rust** e acoplá-lo a um **cliente TypeScript/React gerado do mesmo contrato**, com os metadados de política (idempotência, somente leitura) chegando ao cliente. Nos materiais consultados, nenhum dos projetos Go oferece o lado TypeScript, e nenhum projeto Rust encontrado combina política declarada com recusa de subir. Isso é uma observação de pesquisa curta, não uma garantia de ineditismo.

**Lições incorporadas:**

1. Tratar a ausência de declaração como falha de boot (já na §8) é um padrão validado por outro projeto.
2. Um pacote de asserções de segurança para CI (isolamento entre contas, erros sem vazamento, método desconhecido negado) deve ser parte do produto, não só testes do exemplo (§13).
3. O motor de decisão deve ser trocável (ADR-012).

---

## 2. Conceitos centrais

### 2.1 Contrato

Arquivos `.proto` com serviços e mensagens. Fonte única da verdade para tipos Rust e TypeScript.

### 2.2 Superfície (*surface*)

Agrupa serviços que têm o mesmo tipo de chamador e a mesma estratégia de autenticação.

| Superfície | Chamador típico | Autenticação padrão |
| --- | --- | --- |
| `API` | Usuário logado ou chave de API | Bearer JWT ou API key |
| `PORTAL` | Cliente final acessando um recurso específico | Token escopado a recurso |
| `ADMIN` | Operadores da plataforma | Bearer JWT + `min_role: PLATFORM_ADMIN` (§6.2.1) |
| `INTERNAL` | Outro serviço | Credencial de serviço |

A superfície é declarada **explicitamente** no serviço (§6). O nome do pacote pode ser validado contra ela, mas **não a define** (evita o risco de "pacote fora do padrão = sem autenticação").

### 2.3 Escopo (*scope*)

A "fatia" de dados em que a chamada opera.

| Escopo | Significado | Chave que o handler recebe |
| --- | --- | --- |
| `TENANT` | Um tenant dentro de uma organização | `tenant()` |
| `ORGANIZATION` | A organização inteira | `organization()` |
| `USER` | O próprio usuário, sem organização | `actor_user()` |
| `RESOURCE` | Um recurso específico (via token de portal) | `resource()` |
| `NONE` | Sem escopo (somente métodos públicos declarados) | — |

Apps que não são multi-tenant usam só `USER` e/ou `ORGANIZATION`. `TENANT` é opcional.

### 2.4 Ator (*actor*)

Quem está agindo: `User`, `ApiKey`, `ResourceHolder`, `Service`. Usado para auditoria e idempotência.

### 2.5 Estado autorizado (`AuthorizedState`)

Resultado da autenticação + resolução de contexto. É o **único** lugar de onde o handler obtém escopo e ator. ✅

```rust
pub enum AuthorizedState {
    Tenant       { tenant: TenantId, organization: OrganizationId, actor: Actor },
    Organization { organization: OrganizationId, user: UserId, role: Role },
    User         { user: UserId },
    Resource     (ResourceAccess),   // extensível pelo app
    Service      { name: String },
}
```

### 2.6 Contexto (`x-vexrs-context`)

Header enviado pelo cliente dizendo **em qual organização/tenant** quer agir. Formato `<org>/<tenant>`; tenant vazio significa escopo de organização. O servidor **nunca confia** nele: valida contra o que a credencial permite.

### 2.7 Política (*policy*)

Declaração por método: autenticação, escopo, papel mínimo, acesso por API key, idempotência, limite de taxa. Detalhes na [§6](#6-contrato-e-pol%C3%ADtica-proto).

---

## 3. Princípios de design

1. **O contrato é a fonte da verdade.** Tipos e política nascem do `.proto`. Ninguém escreve o mesmo DTO duas vezes.
2. **A identidade vem do servidor.** Mensagens de requisição não carregam escopo ou ator para fins de autorização. O handler pergunta ao framework.
3. **Negar por padrão.** Método sem política não existe para o servidor. Valor "não especificado" é erro, nunca permissão.
4. **Política ao lado do contrato.** Quem altera um vê o outro.
5. **Erros são tipados e não vazam.** Toda variante de erro declara seu código; detalhe interno nunca chega ao cliente.
6. **Tipos fortes no lugar de strings.** IDs são tipos nominais.
7. **Handlers finos.** Extrair escopo, validar, chamar **uma** operação de domínio, mapear resposta.
8. **Cada camada conhece só a de baixo.** Handler não toca no banco; domínio não conhece Protobuf; cliente não contorna o RPC.
9. **Falhe cedo e alto.** Preferir erro de compilação, depois de boot, depois de teste, nesta ordem.
10. **Observável por padrão.** Métricas, logs de erro e tracing fazem parte do pipeline, não de um extra.

### 3.1 Três eixos de segurança

Os dez princípios acima se organizam em três eixos, úteis para comunicar o projeto e decidir onde investir:

| Eixo | Pergunta | Princípios e mecanismos do Vexrs |
| --- | --- | --- |
| **Seguro por padrão** (*secure by default*) | O que acontece quando alguém esquece de configurar? | Negar por padrão (3), `UNSPECIFIED` é erro (§6.2), I1–I3, `api_key` explícito, `rate` obrigatório em anônimos (I5) |
| **Seguro por construção** (*secure by construction*) | O caminho natural é o seguro? | Identidade vem do servidor (2), `AuthorizedState` e `RequestExt` (§2.5, §7.3), IDs tipados (6), handlers finos (7), `#[code]`/`#[public]` obrigatórios (§7.5), I7 |
| **Seguro por verificação** (*secure by verification*) | Como se prova que continua valendo? | Checagem no build e no boot (§8), teste de varredura e isolamento (§13), `vexrs check` (§14) |

O padrão evita o erro de **omissão**, a construção evita o erro de **uso**, e a verificação pega o que escapou.

**Nota sobre nomes.** Termos próximos (*secure by design*, *secure by default*) já são usados na indústria, e "correct by construction" vem da engenharia de software formal. Aqui os três eixos são **uma forma de organizar o projeto**, não uma marca nem uma promessa de garantia formal. O Vexrs não prova segurança: ele torna omissões e usos errados detectáveis cedo (§12.3).

---

## 4. Arquitetura

### 4.1 Camadas

```
┌──────────────────────────────────────────────────────────────────────┐
│ CLIENTE   React + @vexrs/client + @vexrs/react                       │
│   transport (Connect / gRPC-Web) · interceptors · hooks tipados      │
└────────────────────────────┬─────────────────────────────────────────┘
                             │  contrato .proto (+ política)
                             │  Authorization | x-api-key | x-vexrs-token
                             │  x-vexrs-context: <org>/<tenant>
┌────────────────────────────▼─────────────────────────────────────────┐
│ PORTÃO   vexrs-server (pipeline de camadas tower)                    │
│   CORS → gRPC-Web → métricas → AUTH → POLÍTICA → rate limit          │
│   → idempotência → logger de erro → tracing                          │
│   Saída: AuthorizedState                                             │
└────────────────────────────┬─────────────────────────────────────────┘
┌────────────────────────────▼─────────────────────────────────────────┐
│ SERVIÇO   handler fino (código do app)                               │
│   RequestExt: tenant() · tenant_scope() · organization() · actor() · role() │
└────────────────────────────┬─────────────────────────────────────────┘
┌────────────────────────────▼─────────────────────────────────────────┐
│ DOMÍNIO / STORE   regras, transações, outbox (código do app)         │
└────────────────────────────┬─────────────────────────────────────────┘
┌────────────────────────────▼─────────────────────────────────────────┐
│ BANCO                                                                │
└──────────────────────────────────────────────────────────────────────┘
```

O que é **do Vexrs**: cliente, portão e o contrato `RequestExt` que o handler enxerga. O que é **do app**: handlers, domínio e banco.

### 4.2 Crates e pacotes

| Pacote | Responsabilidade | Status |
| --- | --- | --- |
| `vexrs-core` | `AuthorizedState`, `Actor`, `Role`, `TenantScope`, `SecretString`, macro `typed_id!`, nomes de header (`PROTOCOL_VERSION`) e tipos comuns | ✅ |
| `vexrs-policy` | Tipos da política, leitura das options direto do `FileDescriptorSet` bruto, validação (I1–I9, I11, I12), relatório e `explain` offline | ✅ |
| `vexrs-errors` + `vexrs-errors-derive` | `#[derive(VexrsError)]` (`#[code]`, `#[public]` obrigatórios em compilação), remoção de detalhe interno | ✅ |
| `vexrs-server` | Builder, `RequestExt`, autenticadores embutidos (`JwtBearer`, `ApiKeyAuthenticator`, `ScopedTokenAuthenticator`), `RoleCache`, camadas (auth, política, `x-vexrs-version`, rate limit, idempotência em memória, telemetria, `SecurityEventSink`) | ✅ *(backend Redis futuro 🧭)* |
| `vexrs-testing` | `TestApp`, `TenantFixture`, asserções, varredura (`sweep_policy`), `SecurityEventsView`, `TestApp::explain` | ✅ |
| `vexrs-build` | Auxiliar de `build.rs`: compila protos via `protoc` preservando extensions `50100..=50102` e roda as invariantes estáticas (§8.1) | ✅ *(troca opcional por `prost-reflect`/`protox` aguarda `crates.io`)* |
| `vexrs-outbox` | Outbox transacional opt-in, bloqueio de credenciais, `OutboxWorker` e `JobContext` assinado (`HMAC-SHA256` + rotação + `RevocationChecker`) | ✅ |
| `vexrs-store` | `TenantScope`, `ScopedRecord<T>`, `InMemoryScopedTable`, helpers `PostgresRls` (`SET LOCAL` + DDL) e `InMemoryRlsAdapter` (zero ORM) | 🚧 *(driver SQL concreto/`sqlx` + Postgres real pendentes)* |
| `@vexrs/client` | Transport gRPC-Web, `contextInterceptor` (`x-vexrs-version`, refresh), `errorInterceptor`, `retryInterceptor`, `idempotencyInterceptor`, `redactingLogger`, `common.ts` | ✅ |
| `@vexrs/react` | `VexrsProvider`, `useQuery` com input obrigatório, `useMutation` | ✅ *(smoke test em app Vite real aguarda `buf`)* |
| `vexrs` (CLI) | `check` (`--report`, `--format`, `--strict-package`), `report`, `explain`, `doctor`, `new app|service`, `gen --descriptor-only` | 🚧 *(`gen` TS completo via `buf` aguarda `buf` no `PATH`)* |
| `proto/vexrs/*.proto` | `policy.proto`, `common.proto` | ✅ *(registro global da extensão pendente para v1.0, ADR-009)* |

---

## 5. Ciclo de vida de uma requisição

Exemplo: usuário autenticado por JWT chama `NotesService/DeleteNote`.

| # | Etapa | O que acontece | Falha → |
| --- | --- | --- | --- |
| 1 | **Cliente** | `useMutation` dispara; interceptor anexa `Authorization` e `x-vexrs-context` | — |
| 2 | **CORS / gRPC-Web** | Adapta protocolo do navegador | `403`/erro de CORS |
| 3 | **Métricas** | Inicia contagem e latência por método | — |
| 4 | **Autenticação** | Escolhe estratégia pelo header presente e valida a credencial | `Unauthenticated` |
| 5 | **Contexto** | Resolve `<org>/<tenant>`, confirma que o principal pertence a eles, carrega o papel | `PermissionDenied` |
| 6 | **Política** | Consulta a tabela: método existe? Credencial permitida? Papel suficiente? Escopo compatível? | `PermissionDenied` |
| 7 | **Rate limit** | Aplica o limite declarado (por IP, ator ou tenant) | `ResourceExhausted` |
| 8 | **Idempotência** | Se há `idempotency-key`, devolve resultado cacheado ou registra "em andamento" | resposta cacheada |
| 9 | **Handler** | Extrai escopo/ator do `AuthorizedState`; valida entrada; chama o domínio | erro de domínio |
| 10 | **Domínio** | Transação: muda dados + grava evento de outbox | erro de domínio |
| 11 | **Erro?** | Enum com `#[code(...)]` → `Status`; detalhe interno vai ao log e é **removido** da resposta | `Status` limpo |
| 12 | **Cliente** | Recebe tipos gerados; interceptor de erro trata `Unauthenticated` | — |

---

## 6. Contrato e política (`.proto`)

### 6.1 Por que no `.proto`

Política em arquivo separado tende a divergir do contrato. Na mesma linha do método, ela é revisada junto, e um único gerador produz a tabela Rust **e** os tipos TypeScript. A alternativa (arquivo TOML) está registrada como ADR-001 ([§18](#18-decis%C3%B5es-arquiteturais-adrs)).

### 6.2 Definição das options ✅

```protobuf
// proto/vexrs/policy.proto
syntax = "proto3";
package vexrs.policy.v1;

import "google/protobuf/descriptor.proto";

extend google.protobuf.ServiceOptions { ServicePolicy service = 50100; }
extend google.protobuf.MethodOptions  { MethodPolicy  method  = 50101; }
extend google.protobuf.FieldOptions   { FieldPolicy   field   = 50102; }

enum Surface { SURFACE_UNSPECIFIED = 0; API = 1; PORTAL = 2; ADMIN = 3; INTERNAL = 4; }
enum Auth    { AUTH_UNSPECIFIED = 0; REQUIRED = 1; ANONYMOUS = 2; }
enum Scope   { SCOPE_UNSPECIFIED = 0; TENANT = 1; ORGANIZATION = 2; USER = 3; RESOURCE = 4; NONE = 5; }
enum Role    { ROLE_UNSPECIFIED = 0; MEMBER = 1; ADMIN_ROLE = 2; PLATFORM_ADMIN = 3; }
enum ApiKeyAccess { API_KEY_UNSPECIFIED = 0; ALLOWED = 1; DENIED = 2; }
enum RateKey { RATE_KEY_UNSPECIFIED = 0; BY_IP = 1; BY_ACTOR = 2; BY_TENANT = 3; }

message RateLimit { uint32 requests = 1; uint32 per_seconds = 2; RateKey key = 3; }

message ServicePolicy {
  Surface surface = 1;
  Scope   default_scope = 2;     // herdado por métodos que omitem `scope` (§6.2.1)
}

message MethodPolicy {
  Auth          auth = 1;
  Scope         scope = 2;
  Role          min_role = 3;
  ApiKeyAccess  api_key = 4;
  bool          idempotent = 5;
  RateLimit     rate = 6;
  bool          read_only = 7;   // metadado: o método não altera estado (usado por retry/cache no cliente). NÃO dispensa min_role
}

// Marca um campo de requisição como "alvo da operação" (e não como identidade do chamador). Ver §6.4.
message FieldPolicy {
  bool   target = 1;
  string reason = 2;             // obrigatório quando target = true
}
```

**Regra de ouro:** todo enum tem `*_UNSPECIFIED = 0`, e `UNSPECIFIED` **é erro no boot**. Como o valor padrão do Protobuf é zero, "esqueci de preencher" nunca vira permissão.

> 🚧 **Número de extensão (ADR-009).** Os números `50000`–`99999` são reservados para uso interno de uma organização (`50100..=50102` em `policy.proto`). Para publicar o Vexrs na v1.0 de forma que outros projetos o combinem com outras extensões sem colisão, o registro no registro global de extensões do Protobuf continua pendente para o lançamento.

### 6.2.1 Regras de resolução da política

1. **Herança de escopo.** O `scope` do método sobrescreve o `default_scope` do serviço. Se ambos forem `UNSPECIFIED`, é violação de I2.
2. **`min_role` em todo método autenticado.** Todo método com `auth: REQUIRED` declara `min_role`, inclusive os de leitura. `read_only` é apenas metadado para o cliente (retry, cache) e **não dispensa** o papel. Motivo: omitir não pode significar "qualquer principal do escopo".
3. **`api_key` explícito.** Omitir o campo é erro no boot (I2). Só `ALLOWED` libera API key; `DENIED` precisa ser escrito.
4. **Papéis.** A ordem é `MEMBER < ADMIN_ROLE` (papéis de organização). `PLATFORM_ADMIN` pertence só à superfície `ADMIN`: todo método `ADMIN` exige `PLATFORM_ADMIN`, e nenhum outro método pode usá-lo (I11). Quem tem esse papel é decidido pelo `ContextResolver`, e ele **não** concede acesso automático a escopos de organização.
5. **Papel de API key** vem do `ApiKeyVerifier`; se não informar, vale `MEMBER` (ADR-018, implementado em `ApiKeyAuthenticator`).

### 6.3 Exemplo de uso

```protobuf
syntax = "proto3";
package app.api.notes.v1;

import "vexrs/policy.proto";

service NotesService {
  option (vexrs.policy.v1.service) = { surface: API default_scope: TENANT };

  rpc ListNotes(ListNotesRequest) returns (ListNotesResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED  min_role: MEMBER  api_key: ALLOWED  read_only: true
    };
  }

  rpc CreateNote(CreateNoteRequest) returns (CreateNoteResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED  min_role: MEMBER  api_key: ALLOWED  idempotent: true
    };
  }

  rpc DeleteNote(DeleteNoteRequest) returns (DeleteNoteResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED  min_role: ADMIN_ROLE  api_key: DENIED
    };
  }
}

message CreateNoteRequest { NoteInput data = 1; }   // sem tenant_id, sem user_id
```

### 6.4 Regras de contrato

- Mensagens de requisição **não podem** conter campos de escopo ou ator usados para autorização. A invariante I7 proíbe uma lista de **nomes** configurável (padrão: `tenant_id`, `organization_id`, `org_id`, `user_id`, `actor_id`). Verificado no boot (§8).
- **Operações sobre outro usuário ou tenant** (ex.: admin suspende um membro) são legítimas e têm duas saídas, ambas visíveis no diff do `.proto`:
  1. usar um nome diferente, que descreve o papel do campo (`target_user_id`); ou
  2. manter o nome e marcar o campo como alvo, com justificativa obrigatória:

```protobuf
message ListMembersRequest {
  string user_id = 1 [(vexrs.policy.v1.field) = {
    target: true
    reason: "filtro administrativo por membro"
  }];
}
```

Regras da marcação (I12): `reason` não pode ser vazio; `user_id` como alvo exige `min_role` ≥ `ADMIN_ROLE`; `tenant_id`/`organization_id` como alvo só na superfície `ADMIN`. O framework **nunca** usa um campo `target` como escopo ou ator. Todas as exceções aparecem em `vexrs check --report` para revisão (ADR-015).

- Campos existentes não mudam de número nem de tipo. Use `buf breaking` no CI.
- Todo serviço é versionado no pacote (`...v1`).
- Valores monetários e decimais usam `vexrs.common.v1.Decimal` (string), nunca `double`.

---

## 7. Servidor Rust

### 7.1 Subida ✅

```rust
use vexrs_server::Vexrs;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let store = Store::connect(&config.database_url).await?;

    let server = Vexrs::builder()
        .config(config.vexrs)
        .descriptor_bytes(app_proto::DESCRIPTOR_BYTES)   // bytes brutos de vexrs-build preservam as options (§8)
        .authenticator(JwtBearer::new(config.jwt_secret))
        .authenticator(ApiKeyAuthenticator::new(ApiKeyVerifierImpl::new(store.clone())))
        .context_resolver(MyContextResolver::new(store.clone()))
        .service(notes::service(store.clone()))
        .service(users::service(store.clone()))
        .build()?;                         // falha aqui se a política estiver incompleta

    server.serve("0.0.0.0:8080".parse()?).await
}
```

### 7.2 Autenticação extensível ✅

O framework define os pontos de extensão; o app fornece a verificação concreta (banco, segredo, etc.).

```rust
#[async_trait]
pub trait Authenticator: Send + Sync {
    /// Retorna true se este autenticador reconhece a credencial presente nos headers.
    fn matches(&self, headers: &HeaderMap) -> bool;
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, AuthError>;
}

#[async_trait]
pub trait ContextResolver: Send + Sync {
    /// Dado o principal e o contexto pedido, devolve o estado autorizado
    /// ou nega. Aqui mora "este usuário pertence a esta organização?".
    async fn resolve(&self, principal: &Principal, ctx: RequestedContext<'_>)
        -> Result<AuthorizedState, AuthError>;
}
```

Autenticadores embutidos e implementados: `JwtBearer`, `ApiKeyAuthenticator` (via `ApiKeyVerifier`), `ScopedTokenAuthenticator` (token de portal). A escolha é pelo **header presente**. Por padrão, **mais de uma credencial na mesma requisição é rejeitada** com `Unauthenticated` (`CredentialMode::Strict`); o modo opcional `CredentialMode::FirstWins` aplica a ordem da §11.2 (ADR-006).

**Cache de papéis.** O `ContextResolver` pode cachear papel e pertencimento atrás do `RoleCache`: TTL padrão de **60 s** (configurável; `0` desliga) e `invalidate_user(user)` / `invalidate_org(org)` para revogação imediata. Sem invalidação explícita, o atraso máximo de revogação é o TTL, e isso deve constar no manual de operação. Coberto pelos testes obrigatórios da §13.3 (ADR-017).

### 7.3 O que o handler enxerga: `RequestExt` ✅

Em `vexrs-server`, `RequestExt` expõe o estado autorizado anexado pelo portão ao `tonic::Request`:

```rust
pub trait RequestExt {
    fn authorized_state(&self) -> Result<&AuthorizedState, Status>;
    fn actor(&self)            -> Result<Actor, Status>;
    fn actor_user(&self)       -> Result<UserId, Status>;
    fn tenant(&self)           -> Result<TenantId, Status>;
    fn tenant_scope(&self)     -> Result<TenantScope, Status>;
    fn organization(&self)     -> Result<OrganizationId, Status>;
    fn role(&self)             -> Result<Role, Status>;
    fn resource(&self)         -> Result<&str, Status>;
    fn require_role(&self, min: Role) -> Result<(), Status>;   // refinamentos finos
}
```

Se o método foi declarado com escopo `TENANT` e o handler chama `organization()` sem que isso seja derivável, o framework devolve erro claro (e o teste de varredura detecta).

### 7.4 Handler fino ✅

```rust
async fn create_note(
    &self,
    request: Request<CreateNoteRequest>,
) -> Result<Response<CreateNoteResponse>, Status> {
    let tenant = request.tenant()?;
    let actor  = request.actor()?;

    let input = request.into_inner().data
        .ok_or(NoteError::MissingArgument("data".into()))?;

    let note = self.domain
        .create_note(tenant, actor, NoteNew::try_from(input)?)
        .await
        .map_err(NoteError::from)?;

    Ok(Response::new(CreateNoteResponse { note: Some(note.into()) }))
}
```

### 7.5 Erros ✅

```rust
#[derive(Debug, thiserror::Error, VexrsError)]
pub enum NoteError {
    #[error("missing argument: {0}")]            // detalhe para LOG: nunca vai ao cliente
    #[code(InvalidArgument)]
    #[public("argumento obrigatório ausente")]   // única mensagem enviada ao cliente
    MissingArgument(String),

    #[error("note {0} not found for tenant {1}")]
    #[code(NotFound)]
    #[public("nota não encontrada")]
    NotFound(NoteId, TenantId),

    #[error("storage error")]
    #[code(Internal)]                             // Internal: mensagem pública fixa e genérica
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),
    // Variante sem #[code(...)] ou sem #[public(...)] (exceto Internal) = erro de compilação.
}
```

Comportamento:

- `From<NoteError> for tonic::Status` é gerado.
- `#[error(...)]` (thiserror) é a mensagem de **log**. Ela **nunca** vai ao cliente.
- `#[public("...")]` é a **única** mensagem enviada ao cliente. Aceita só literal estático (sem interpolação na v0.x) e é obrigatória em toda variante, exceto `Internal`, que sempre usa uma mensagem genérica fixa. A falta é erro de compilação, o mesmo princípio de `#[code]` (ADR-016).
- O erro de origem (`#[source]`), arquivo e linha viajam em metadata binária interna até `StripSourceDetailsLayer`, que **registra e remove** esse metadata antes de responder. Coberto por teste dedicado (incluindo doctests `compile_fail` para ausência de `#[code]`/`#[public]`).

### 7.6 IDs tipados ✅

```rust
vexrs_core::typed_id!(TenantId, OrganizationId, UserId, NoteId);

let id = NoteId::from_proto(&req.note_id)?;   // valida formato
```

Regra: `String`/`Uuid` crus não circulam entre camadas.

### 7.7 Idempotência ✅

- Header `idempotency-key`, 8 a 64 caracteres.
- Chave de cache: `(método, idempotency-key, ator, escopo)`, em que `escopo` é o identificador do escopo resolvido (tenant, organização ou usuário). Um ator nunca vê resposta de outro, e o mesmo ator operando em tenants diferentes com a mesma chave **não** compartilha cache.
- Armazenamento por trait (`IdempotencyStore`); implementação padrão em memória com TTL incluída (`InMemoryIdempotencyStore`); Redis segue como backend opcional futuro 🧭 (ADR-007).
- Resposta repetida inclui header `x-vexrs-idempotent-replay: true`.
- Chamada duplicada **em andamento** é rejeitada com `Aborted` e header `retry-after: 1` (ADR-004).

### 7.8 Rate limit ✅

Declarado na política (`rate`). Chaves: IP, ator ou tenant. Obrigatório para métodos `ANONYMOUS`. Resposta: `ResourceExhausted`, com `retry-after` em metadata. Implementado em memória (`RateLimiter`); backend distribuído/Redis permanece opcional futuro 🧭 (ADR-007).

### 7.9 Observabilidade ✅

- Métricas por método e por código (`VexrsTelemetryLayer`: latência, contagem, erros).
- Tracing compatível com OpenTelemetry.
- Health check (`grpc.health.v1`) ignorado pelos filtros de métrica/tracing.
- Redação de segredos em logs do servidor (tipo `SecretString`).

### 7.10 Efeitos externos: outbox ✅

Pacote opcional `vexrs-outbox`: a mudança de dados e o evento a ser despachado (webhook, e-mail, integração) são gravados na mesma operação (`OutboxStore` / `InMemoryOutboxStore::commit_with`); `OutboxWorker` despacha depois com bloqueio explícito de credenciais (`ensure_no_credentials`). Evita o estado "gravei no banco mas a notificação falhou". Adaptadores SQL concretos entram junto à persistência externa 🚧.

### 7.11 Isolamento na persistência 🚧

O portão entrega o escopo certo; garantir que **a consulta ao banco o use** passa por convenção de domínio e agora conta também com suporte opt-in em `vexrs-store`:

1. **Escopo como tipo (`TenantScope`).** Definido em `vexrs-core` (campos privados; só construível a partir de `AuthorizedState`, garantido inclusive por doctest `compile_fail`), devolvido por `RequestExt::tenant_scope()` e por `VerifiedJob::tenant_scope()`. Métodos de domínio e de repositório podem exigir esse tipo em vez de um `TenantId` cru: esquecer o escopo vira **erro de compilação no código do app**. Não prova que o SQL filtra por tenant, só que o escopo foi passado adiante.
2. **Defesa no banco (Postgres RLS).** `vexrs-store` fornece `PostgresRls` (com geração de comando `SET LOCAL app.tenant_id = ...` e helpers de DDL RLS) e `InMemoryRlsAdapter` como referência, além de `ScopedRecord<T>` e `InMemoryScopedTable`. Conectar um driver SQL concreto (`sqlx` + container Postgres real) permanece pendente 🚧.

Ambas ficam em pacote separado e opt-in (`vexrs-store`), para não impor banco ao framework (§1.3). O teste de isolamento (§13.2) continua obrigatório com ou sem elas (ADR-020).

**Escopo do pacote.** `vexrs-store` **não** é um construtor de consultas nem um ORM (§1.3). Ele oferece: (a) uso do tipo `TenantScope`; (b) *helpers* de escrita que **atribuem o tenant a partir do escopo** (o cliente nunca informa o tenant em um insert) e que exigem escopo em update e delete; (c) vínculo da transação ao escopo; (d) adaptadores de sessão por banco, começando por Postgres/RLS. Uma API do tipo `ctx.database().invoices().find(id)` exigiria modelar o domínio de cada app e fica fora do escopo.

### 7.12 Eventos de decisão de segurança ✅

O portão emite **um evento estruturado por decisão**, mantendo quatro saídas separadas (`SecurityEventSink` + `SamplingSecurityEventSink` implementados em `vexrs-server`):

| Saída | Destino | Conteúdo |
| --- | --- | --- |
| Mensagem pública | Cliente | Código gRPC e texto de `#[public]` ou genérico (§7.5). **Nunca** o motivo interno |
| Motivo interno | Evento de decisão | `reason_code` estável |
| Evento de auditoria | `SecurityEventSink` | Quem, o quê, decisão, motivo, política aplicada |
| Tracing | OpenTelemetry | Atributos e eventos no span da requisição |

Esquema ilustrativo:

```json
{
  "event": "authorization.decision",
  "decision": "deny",
  "reason_code": "INSUFFICIENT_ROLE",
  "layer": "policy",
  "method": "app.api.notes.v1.NotesService/DeleteNote",
  "surface": "API",
  "scope": "TENANT",
  "required_role": "ADMIN_ROLE",
  "actor_kind": "User",
  "actor_id": "usr_01…",
  "tenant_id": "ten_01…",
  "trace_id": "…"
}
```

`reason_code` inicial: `UNAUTHENTICATED`, `CREDENTIAL_CONFLICT`, `NOT_A_MEMBER`, `INSUFFICIENT_ROLE`, `API_KEY_DENIED`, `SURFACE_MISMATCH`, `RATE_LIMITED`, `IDEMPOTENCY_CONFLICT` e `POLICY_MISSING` (defensivo: não deveria ocorrer em runtime, pois I1 barra antes).

Regras:

- Eventos **nunca** contêm tokens, chaves, senhas nem corpo da requisição. Um teste varre os eventos emitidos para garantir isso.
- O ator é identificado por ID opaco, não por e-mail ou dados pessoais.
- Distinguir "não é membro" de "recurso inexistente" é informação sensível: o `reason_code` existe só no evento interno, e o cliente recebe o mesmo status em ambos os casos (§11.3).
- Eventos `deny` são sempre emitidos (com amostragem de repetições idênticas para não inundar o log sob ataque). Eventos `allow` ficam desligados por padrão ou amostrados, por causa do volume.
- `SecurityEventSink` é um trait: o padrão é log estruturado e OpenTelemetry; o app pode plugar uma trilha de auditoria própria (ADR-022).

O mesmo motor de decisão gera os eventos e o diagnóstico de `vexrs explain` (§14.2), para que os dois nunca divirjam.

### 7.13 Propagação do contexto de segurança para jobs 🚧 (experimental)

> **Aviso (H1.0):** implementado, **experimental** (criptografia própria em `crates/vexrs-outbox/src/job.rs`; não usar em produção até a conclusão de H1.2/H1.3 em [`docs/HARDENING.md`](HARDENING.md)).

Um job (worker, fila, despacho da outbox §7.10) roda fora da requisição. Em `vexrs-outbox`, o contexto propagado segue as regras decididas no ADR-024:

1. **Não copiar credenciais.** Tokens de sessão e API keys nunca vão para fila ou outbox (`ensure_no_credentials` rejeita metadados sensíveis).
2. **O que trafega é um `JobContext`:** escopo (`tenant`/`organization`), `on_behalf_of` (ator original, para auditoria), `correlation_id` (liga ao trace e aos eventos da §7.12), `purpose` (a operação que o job pode executar), `issued_at` e `expires_at`.
3. **Identidade do worker ≠ identidade do usuário.** O worker age como `Actor::Service`, *em nome de* quem iniciou. O ator original é registro de auditoria, não credencial.
4. **Integridade e assinatura.** Todo `JobContext` é assinado em Rust puro via `HMAC-SHA256` com `key_id` rotacionável (`JobKeyRing`) e verificado antes do uso.
5. **Privilégio mínimo, TTL, revogação e delegação.** TTL padrão `DEFAULT_JOB_TTL` de **15 minutos**; `verify()` consulta um `RevocationChecker` antes de aceitar o job; delegação encadeada (job disparando outro job) é **negada por padrão**, exigindo autorização explícita (`allow_delegation`).
6. **Só `JobContext::verify()` produz `VerifiedJob`, cujo método `tenant_scope()` gera `TenantScope`** (§7.11) dentro do worker. Sem verificação válida, o job não obtém escopo nem executa.

---

## 8. Verificação no boot

`Vexrs::builder()...build()` executa as invariantes abaixo e retorna **todas** as violações de uma vez (não para na primeira). ✅

| # | Invariante | Como é verificada |
| --- | --- | --- |
| I1 | Todo método registrado tem `MethodPolicy` | Compara router × descriptor set |
| I2 | Nenhum campo de enum da política é `UNSPECIFIED` | Leitura das options |
| I3 | Todo serviço declara `surface` | Leitura das options |
| I4 | Pacote do serviço é compatível com a superfície (se a verificação de nomes estiver ligada) | Prefixo configurável |
| I5 | Método `ANONYMOUS` declara `rate` | Política |
| I6 | Método `ANONYMOUS` tem `scope: NONE` | Política |
| I7 | Nenhuma mensagem de requisição de método autenticado tem campo cujo nome está na lista proibida (§6.4), salvo campo marcado `target` | Descritores de mensagem |
| I8 | Todo método com `auth: REQUIRED` declara `min_role` (leitura inclusive) | Política |
| I9 | `api_key: ALLOWED` só em métodos com escopo `TENANT` | Política (chaves de API são tenant-scoped) |
| I10 | Existe `Authenticator` para cada credencial que a política permite | Builder |
| I11 | `PLATFORM_ADMIN` só aparece em métodos da superfície `ADMIN`, e todo método `ADMIN` o exige | Política |
| I12 | Todo campo `target` tem `reason` não vazio e respeita as regras da §6.4 | Descritores de mensagem + política |

**Saída esperada em caso de falha:**

```
vexrs: 3 violações de política, o servidor não sobe.

  [I1] app.api.notes.v1.NotesService/ArchiveNote
       método registrado sem `option (vexrs.policy.v1.method)`
  [I7] app.api.notes.v1.CreateNoteRequest.tenant_id
       campo de escopo não permitido em requisição autenticada
  [I8] app.api.notes.v1.NotesService/RestoreNote
       método autenticado sem `min_role`

Corrija os .proto e rode `vexrs check`.
```

### 8.1 Em que momento cada invariante roda ✅

Quase todas as invariantes dependem só dos descriptors, que já existem em tempo de build. Isso permite pegá-las **antes** do boot, na compilação ou no CI:

| Invariante | Build (`build.rs` / `vexrs check`) | Boot (`build()` do servidor) |
| --- | --- | --- |
| I1 método sem política | ✅ todo método do descriptor | ✅ serviços registrados × descriptor |
| I2, I3, I4, I5, I6 | ✅ | repetida (defesa em profundidade) |
| I7, I12 (campos de escopo e `target`) | ✅ | repetida |
| I8, I9, I11 (papéis e API key) | ✅ | repetida |
| I10 autenticador existe | não (depende da configuração) | ✅ |

Assim, `vexrs_build::check()` no `build.rs` faz o projeto **deixar de compilar** quando o `.proto` tem política incompleta, e o `build()` do boot continua como segunda barreira (e a única para o que depende de configuração). A repetição é deliberada: o `.proto` pode chegar ao servidor por um caminho que não passou pelo `build.rs` (ADR-019).

O que **nenhuma** das duas etapas verifica: se o handler usa o escopo corretamente, ou se a fatia de dados pedida pertence ao escopo. Isso é execução e teste (§12.3).

> ✅ **Protótipo validado na implementação (`ADR-011`).** A leitura das options customizadas em tempo de build e de boot foi implementada e testada ponta a ponta.

> ⚠️ **Armadilha confirmada e contornada: options customizadas se perdem ao passar por `prost_types`.** Um `FileDescriptorSet` decodificado e reencodado via `prost_types` descarta campos de extensão desconhecidos, fazendo as options de política sumirem sem erro. Em `vexrs-build` e `vexrs-policy`, a escolha atual usa **`protoc` preservando os bytes brutos (`DESCRIPTOR_BYTES`)** e decodificação direta dos wire bytes via `prost::encoding` (mantendo `prost-reflect` + `protox` como alternativa opcional futura quando houver acesso ao `crates.io`). Consequências já aplicadas no Vexrs:
>
> 1. O builder recebe os **bytes brutos** do `FileDescriptorSet` via `.descriptor_bytes(...)`, nunca um `prost_types::FileDescriptorSet` reencodado.
> 2. Se nenhuma option de política for encontrada, o boot falha com erro explícito em vez de mascarar a perda com I1 genérico.
> 3. `vexrs-build` possui teste de regressão que reproduz a perda em `prost_types` e valida o ciclo completo de build.

> ✅ **Como I1 identifica métodos registrados no tonic.** Cada `.service(...)` do `Vexrs::builder()` captura `tonic::server::NamedService::NAME` e o builder cruza os serviços registrados com os serviços e métodos do descriptor, cobrindo toda a árvore servida pelo processo.

---

## 9. Cliente TypeScript e React

### 9.1 Transport e interceptors ✅

```ts
import {
  createVexrsTransport,
  contextInterceptor,
  errorInterceptor,
  redactingLogger,
} from '@vexrs/client'

export const transport = createVexrsTransport({
  baseUrl: import.meta.env.VITE_API_URL,
  interceptors: [
    contextInterceptor({
      getToken:   () => session.token(),                           // Bearer
      getContext: () => ({ org: current.org(), tenant: current.tenant() }),
    }),
    errorInterceptor({
      onUnauthenticated: () => session.logout(),
      onError: (e) => toast.error(e.userMessage),
    }),
    redactingLogger({ fields: ['password', 'apiKey', 'clientSecret', 'accessToken'] }),
  ],
})
```

Decisão importante: o contexto vem de uma **função injetada** (`getContext`), não de um roteador. O framework não conhece `react-router`, `next/router` ou qualquer outro. `contextInterceptor` também suporta `getApiKey`, `getPortalToken`, `refreshToken` (ADR-010) e anexa `x-vexrs-version: 1` (ADR-005).

### 9.2 Interceptors fornecidos ✅

| Interceptor | Função |
| --- | --- |
| `contextInterceptor` | Anexa credencial (`getToken` / `getApiKey` / `getPortalToken`), `x-vexrs-context`, `x-vexrs-version` e fluxo de `refreshToken` |
| `errorInterceptor` | Mapeia `ConnectError` para erro tipado; trata `Unauthenticated` com callback, com proteção contra redirecionamento repetido |
| `redactingLogger` | Log de desenvolvimento com **máscara** de campos sensíveis (ignorado em produção) |
| `idempotencyInterceptor` | Gera `idempotency-key` para métodos marcados `idempotent` e a reutiliza em retentativas |
| `retryInterceptor` | Retentativa com backoff, **somente** para métodos idempotentes ou de leitura |

### 9.3 Hooks React ✅

```tsx
import { VexrsProvider, useQuery, useMutation } from '@vexrs/react'
import { listNotes, createNote } from './gen/notes_pb'

function Notes() {
  // O input é OBRIGATÓRIO quando a requisição tem campos (erro de tipo se faltar)
  const { data, isLoading } = useQuery(listNotes, { pageSize: 20 })

  const create = useMutation(createNote)   // idempotency-key automática
  return (
    <button onClick={() => create.mutate({ data: { title: 'Olá' } })}>
      Nova nota
    </button>
  )
}
```

`@vexrs/react` é uma camada fina sobre `@connectrpc/connect-query` e TanStack Query, com duas garantias a mais: input obrigatório quando houver campos e integração com os interceptors acima.

### 9.4 Erros no cliente

```ts
import { isVexrsError, Code } from '@vexrs/client'

try {
  await client.deleteNote({ noteId })
} catch (e) {
  if (isVexrsError(e, Code.PermissionDenied)) { /* ... */ }
}
```

Mensagens ao usuário passam por i18n no app. O framework expõe `code` estável; o texto do servidor é para diagnóstico, não para exibição final.

### 9.5 Política no cliente 🚧

Como a política vive no `.proto`, os interceptors (`idempotencyInterceptor`, `retryInterceptor`) e os metadados de método no `@vexrs/client` já operam sobre as flags `idempotent` e `readOnly` (cobertos por testes Vitest). A extração automática em lote desses metadados a partir do código gerado pelo `protobuf-es` em um app web real ainda depende da execução de `buf generate` no ambiente (bloqueada externamente pela ausência de `buf` no `PATH`).

> **Regra:** o cliente **nunca** é controle de acesso. Esconder um botão melhora UX; quem protege é o portão.

---

## 10. Interoperabilidade Rust ↔ TypeScript

A "ponte" entre as duas linguagens é o **contrato**, não uma biblioteca de runtime compartilhada.

### 10.1 Pipeline de geração 🚧

O lado Rust (`build.rs` via `vexrs-build`, `vexrs check` e `vexrs gen --descriptor-only`) já funciona offline com `protoc`. O pipeline completo de TypeScript usando `buf generate` (`buf.yaml` + `buf.gen.yaml` já configurados na raiz) aguarda apenas o binário `buf` instalado no `PATH`.

```
        app/proto/**/*.proto  +  vexrs/policy.proto
                     │
                     ▼
                 buf generate
          ┌──────────┴───────────┐
          ▼                      ▼
  Rust (prost + tonic)     TypeScript (protobuf-es + connect-query)
  + FILE_DESCRIPTOR_SET    + descritores com options de política
```

`buf.gen.yaml` de referência:

```yaml
version: v2
plugins:
  - remote: buf.build/bufbuild/es
    out: web/src/gen
    opt: [target=ts, import_extension=none]
  - remote: buf.build/connectrpc/query-es
    out: web/src/gen
    opt: [target=ts, import_extension=none]
# Rust: gerado via build.rs com vexrs-build (tonic-build/prost-build).
# Para o boot do Vexrs, mantenha os bytes brutos do descriptor (DESCRIPTOR_BYTES)
# ou um DescriptorPool do prost-reflect: prost_types descarta as options (ver §8).
```

### 10.2 Mapeamento de tipos

| Conceito | Protobuf | Rust | TypeScript |
| --- | --- | --- | --- |
| ID tipado | `string` | `NoteId` (newtype) | `string` (branded type opcional 🧭) |
| Decimal / dinheiro | `vexrs.common.v1.Decimal { string value }` | `rust_decimal::Decimal` | `string` (+ conversão para `decimal.js` no app) |
| Data civil | `vexrs.common.v1.Date { year, month, day }` | `chrono::NaiveDate` | objeto `{year, month, day}` |
| Timestamp | `google.protobuf.Timestamp` | `chrono::DateTime<Utc>` | `Date` |
| Paginação | `vexrs.common.v1.Pagination` | struct própria | objeto tipado |
| Enum | `enum` | `enum` Rust | `enum` TS gerado |
| `int64` | `int64` | `i64` | `bigint` |

**Atenção a `int64` em TypeScript:** o protobuf-es usa `bigint`. Serialização para JSON e cálculos exigem cuidado; documente no app.

### 10.3 Erros entre linguagens

| Rust | Fio | TypeScript |
| --- | --- | --- |
| `#[code(NotFound)]` | `Status` com código gRPC | `ConnectError` com `code === Code.NotFound` |
| Detalhe interno | removido antes da resposta | nunca chega |
| Mensagem pública | `status.message` | `e.rawMessage` / `e.userMessage` |

### 10.4 Evolução do contrato

- `buf lint` e `buf breaking` obrigatórios no CI.
- Mudança de **política** de um método (ex.: `min_role` de `MEMBER` para `ADMIN_ROLE`) é mudança de comportamento: deve aparecer no diff do `.proto` e ser tratada em code review como mudança de segurança.

### 10.5 Não só React

Qualquer ambiente TypeScript consome o mesmo contrato: Vite, Next.js, React Native, Node (scripts, testes, BFF). `@vexrs/client` não depende de React; só `@vexrs/react` depende.

### 10.6 Transporte no navegador 🚧

Navegadores não falam gRPC puro. Combinação adotada na v0.x e já implementada em código no `examples/notes/server` e em `@vexrs/client`:

- **Servidor:** tonic com camada gRPC-Web (`tonic-web`), aceitando HTTP/1.1 e com testes de CORS no `examples/notes/server` ✅.
- **Cliente:** `@connectrpc/connect-web` com `createGrpcWebTransport` (não `createConnectTransport`), compatível com `connect-query` ✅.
- **Protocolo Connect (JSON/HTTP) no servidor Rust:** fora da v0.x. Exigiria suporte adicional ao tonic 🧭 (ADR-014).
- **CORS:** os headers necessários ao gRPC-Web (como `grpc-status`, `grpc-message`, `x-vexrs-version`, `x-vexrs-idempotent-replay`, `retry-after`) estão cobertos em `vexrs-server` e no exemplo Rust ✅.
- **Pendência externa:** o frontend browser em `examples/notes/web` e a **chamada real de um navegador** ao servidor Rust aguardam `buf generate` no ambiente 🚧.

---

## 11. Protocolo de fio (wire)

Esta seção é a **especificação independente de linguagem** — consolidada também em [docs/spec/wire-protocol.md](spec/wire-protocol.md). Qualquer cliente ou servidor que a respeite é compatível com Vexrs. ✅

### 11.1 Headers

| Header | Direção | Descrição |
| --- | --- | --- |
| `Authorization: Bearer <jwt>` | req | Credencial de usuário |
| `x-api-key: <key>` | req | Chave de API (sempre escopo de tenant) |
| `x-vexrs-token: <token>` | req | Token escopado a recurso (portal) |
| `x-vexrs-context: <org>/<tenant>` | req | Escopo pedido. Tenant vazio = organização |
| `idempotency-key: <8..64 chars>` | req | Chave de idempotência |
| `x-vexrs-idempotent-replay: true` | resp | Resposta veio do cache |
| `x-vexrs-version: <n>` | req/resp | Versão do protocolo (`"1"` atual, ADR-005): header ausente é aceito como `"1"` por compatibilidade; versão divergente retorna `FailedPrecondition`; o servidor ecoa a versão na resposta |
| `retry-after: <s>` | resp | Em `ResourceExhausted` e duplicidade em andamento (`Aborted`) |

### 11.2 Ordem de escolha da credencial

1. `x-api-key`
2. `x-vexrs-token`
3. `Authorization: Bearer`

**Regra normativa:** se mais de uma credencial estiver presente, a requisição é rejeitada com `Unauthenticated` (modo `strict`, padrão). Servidores podem optar pelo modo `first_wins`, em que vale a primeira da lista acima. Clientes Vexrs enviam sempre **uma** credencial por requisição.

### 11.3 Mapeamento de falhas

| Situação | Código gRPC | HTTP equivalente |
| --- | --- | --- |
| Sem credencial / credencial inválida | `Unauthenticated` | 401 |
| Credencial válida, sem permissão (papel, escopo, superfície) | `PermissionDenied` | 403 |
| Recurso inexistente **ou não visível ao escopo** | `NotFound` | 404 |
| Entrada inválida | `InvalidArgument` | 400 |
| Estado impede a operação | `FailedPrecondition` | 400/412 |
| Limite excedido | `ResourceExhausted` | 429 |
| Falha interna | `Internal` | 500 (sem detalhe) |

> Recomendação: ao acessar recurso de **outro** tenant, responder `NotFound`, não `PermissionDenied`, para não confirmar a existência do recurso.

### 11.4 Superfícies

Cada serviço declara sua superfície na política. Opcionalmente, o nome do pacote segue o padrão `<app>.<surface>.<feature>.v<N>` (ex.: `app.api.notes.v1`), e a invariante I4 confere a consistência.

---

## 12. Modelo de segurança

### 12.1 Ameaças e mitigações

| Ameaça | Mitigação no Vexrs |
| --- | --- |
| Cliente forja `tenant_id` no corpo | I7: campo proibido em mensagens autenticadas; handler só lê do `AuthorizedState` |
| Cliente forja `x-vexrs-context` para outro tenant | Resolver valida pertencimento do principal; falha = `PermissionDenied` |
| Serviço novo esquecido sem proteção | I1/I2/I3: servidor não sobe |
| API key acessa serviço de uso humano | `api_key` é *allowlist* por método: omitir o campo é erro no boot (I2), e só `ALLOWED` explícito libera |
| Membro executa ação de admin | `min_role` aplicado no portão (I8) |
| Vazamento de SQL/stack no erro | Camada remove metadata interna; teste dedicado |
| Reenvio duplica efeito | Idempotência por (método, chave, ator) |
| Força bruta em método anônimo | I5: `rate` obrigatório |
| Segredos em log | `SecretString` no servidor; `redactingLogger` no cliente |
| Papel revogado ainda vale | `RoleCache` com TTL padrão de 60 s e `invalidate_user`/`invalidate_org`; o atraso máximo sem invalidação é o TTL (§7.2) |
| Existência de recurso vazada entre tenants | `NotFound` em vez de `PermissionDenied` |
| Abuso ou tentativa de acesso sem rastro | Evento de decisão por negação, com `reason_code` interno (§7.12) |
| Job assíncrono perde o contexto ou herda mais poder que o necessário | `JobContext` mínimo, expirável (15 min), assinado em HMAC-SHA256, com `RevocationChecker` e sem credenciais copiadas (§7.13) ✅ |

### 12.2 Fora do escopo (responsabilidade do app)

- Emissão e rotação de JWT e chaves de API.
- Autorização de nível de linha **dentro** do escopo (ex.: "só o dono da nota edita").
- Sanitização de conteúdo gerado por usuário.
- Criptografia de dados em repouso.
- Proteção de rede (TLS, WAF).

### 12.3 Limites das garantias

O Vexrs reduz a chance de **omissão** e de **uso errado**. Ele não prova que a aplicação é segura. O que cada momento consegue garantir, no exemplo `delete_invoice(ctx, invoice_id)`:

| Pergunta | Quem responde | Quando |
| --- | --- | --- |
| A operação declarou uma política? | Checagem do descriptor | Build |
| A política é válida (papel, escopo, API key)? | Invariantes | Build e boot |
| O chamador está autenticado, no escopo e com papel suficiente? | Pipeline do portão | Execução |
| A fatura `invoice_id` pertence à organização do chamador? | Domínio/banco (consulta com escopo) | **Execução** |
| Isso continua verdade depois de mudanças no código? | Testes de isolamento e de acesso indevido | CI |

A quarta linha **não** pode ser verificada em compilação: o dado está no banco. O framework entrega o escopo correto e (opcionalmente, §7.11) dificulta esquecê-lo, mas a garantia final vem de consulta com escopo mais teste negativo (outro tenant tentando acessar deve receber `NotFound`).

Também ficam fora das garantias: quem chega ao banco ou a outro processo sem passar pelo portão; código do app que ignore o `AuthorizedState` e leia identidade de outro lugar (o I7 reduz, não elimina); e desenvolvedores ou agentes de IA que ignorem as convenções. É por isso que a verificação automatizada existe.

### 12.4 Métodos anônimos

Permitidos apenas quando: `auth: ANONYMOUS`, `scope: NONE`, com `rate` declarado e sem parâmetros que alterem autorização. **Métodos anônimos não carregam identidade**: se a resposta depende do usuário, use um método autenticado separado. "Autenticação opcional" é uma decisão de segurança que exige ADR própria.

---

## 13. Testes

### 13.1 Teste de varredura ✅

Percorre todos os métodos registrados e tenta violar a política:

```rust
#[tokio::test]
async fn varredura_de_politica() {
    let app = vexrs_testing::TestApp::start(build_server).await;

    for m in app.methods() {
        let p = app.policy_of(&m);

        // 1. Sem credencial
        if p.auth_required() {
            assert_eq!(app.call(&m).anonymous().await.code(), Code::Unauthenticated,
                       "{m} aceitou chamada sem credencial");
        }
        // 2. Papel insuficiente (só quando existe papel abaixo do mínimo)
        if let Some(lower) = p.min_role().and_then(|r| r.below()) {
            let r = app.call(&m).as_role(lower).await;
            assert_eq!(r.code(), Code::PermissionDenied, "{m} aceitou papel inferior");
        }
        // 3. Autenticado, mas FORA do escopo pedido (cobre o menor papel, MEMBER)
        if p.scope().requires_membership() {
            let r = app.call(&m).as_outsider().await;
            assert_eq!(r.code(), Code::PermissionDenied, "{m} aceitou principal fora do escopo");
        }
        // 4. API key onde é proibido
        if p.api_key_denied() {
            assert_eq!(app.call(&m).with_api_key().await.code(), Code::PermissionDenied,
                       "{m} aceitou API key");
        }
    }
}
```

`Role::below()` devolve `None` para o menor papel (`MEMBER`); nesse caso o item 3 é o que protege o método. Quando alguém adiciona um serviço, esse teste já o cobre.

### 13.2 Isolamento entre tenants ✅

*(No repositório atual, o harness e o exemplo rodam testes de isolamento sobre armazenamentos em memória `InMemoryScopedTable` / `InMemoryRlsAdapter`; a execução contra container Postgres real fica para a etapa externa 🚧.)*

```rust
app.assert_isolated(|t1, t2| async {
    let note = t1.client().create_note(...).await?;
    // O tenant 2 não pode ver nem alterar a nota do tenant 1
    assert_eq!(t2.client().get_note(note.id).await.code(), Code::NotFound);
});
```

Usa armazenamentos de referência em memória offline (`vexrs-testing` / `examples/notes`); em produção, exige suite equivalente sobre o banco real (container Postgres pendente 🚧).

### 13.3 Outros testes obrigatórios no framework

- Detalhe interno **nunca** aparece na resposta (por método, via fuzz de erros).
- Idempotência: repetição devolve a mesma resposta; atores diferentes não compartilham cache, e o mesmo ator em tenants diferentes com a mesma chave também não.
- Contexto: usuário fora da organização é negado.
- Papel revogado: após `invalidate_user` a negação é imediata; sem invalidação, em no máximo o TTL do `RoleCache`.
- Credenciais múltiplas: requisição com duas credenciais é rejeitada no modo `strict`.
- Rate limit: excedente recebe `ResourceExhausted`.

### 13.4 Testes no cliente

- Interceptor de contexto anexa os headers corretos por superfície.
- `useQuery` não compila sem input quando a requisição tem campos (teste de tipos).
- `redactingLogger` mascara todos os campos configurados.
- `errorInterceptor` não dispara logout repetido.

### 13.5 API do harness de testes ✅

`vexrs-testing` executa **requisições reais pelo pipeline completo** (não mocks), com identidades e dados de teste prontos. A API abaixo é ilustrativa:

```rust
#[tokio::test]
async fn isolamento_entre_tenants() {
    let app = TestApp::start(build_server).await;

    let acme   = app.tenant("acme").await;        // organização + tenant de teste
    let globex = app.tenant("globex").await;
    let ana    = acme.user(Role::Member).await;
    let bruno  = globex.user(Role::Admin).await;

    let nota = app.as_(&ana).client().create_note(input()).await?;

    // Outro tenant: o recurso "não existe" (§11.3)
    app.as_(&bruno).client().get_note(nota.id).await.assert_code(Code::NotFound);
    // Sem credencial
    app.anonymous().client().get_note(nota.id).await.assert_code(Code::Unauthenticated);
    // API key de outro tenant
    let key = globex.api_key().await;
    app.with_api_key(&key).client().get_note(nota.id).await.assert_code(Code::NotFound);

    // O motivo interno fica no evento, não na resposta (§7.12)
    app.security_events().assert_denied(Reason::NotAMember);
}
```

Capacidades:

| Capacidade | Detalhe |
| --- | --- |
| **Identidades** | Usuários por papel, API keys, tokens de portal, credenciais de serviço |
| **Fixtures** | Organizações e tenants com dados isolados, criados e descartados por teste |
| **Pipeline real** | Autenticação, contexto, política, rate limit e idempotência executados de verdade |
| **Asserções** | `assert_code`, `assert_denied`, `assert_replayed` (idempotência), `assert_rate_limited` |
| **Eventos de segurança** | Inspeção dos eventos emitidos (§7.12), para testar o **motivo** da negação e que nenhum segredo vaza |

Observação de consistência: o acesso a recurso de **outro** tenant retorna `NotFound`, não `PermissionDenied` (§11.3). As asserções do harness seguem essa regra.

### 13.6 Suíte de conformidade ✅

Além dos testes unitários e de integração de cada crate e de `tests/security/security_suite.rs`, o projeto mantém os **cenários declarativos** em `tests/conformance/` (`C-001` a `C-010`) executados automaticamente pela suíte Rust do workspace. Isso fornece uma linha de base verificável para futuras implementações (§19).

```yaml
- id: C-001
  nome: método protegido sem credencial
  quando: { credenciais: [] }
  entao:  { codigo: Unauthenticated }
- id: C-004
  nome: tenant não enxerga registro de outro tenant
  dado:   { recurso_do_tenant: A }
  quando: { credenciais: [usuario_do_tenant_B] }
  entao:  { codigo: NotFound }
```

Cenários iniciais:

1. Requisição sem credencial não acessa operação protegida.
2. Corpo da requisição não consegue trocar a identidade do chamador.
3. Contexto (`x-vexrs-context`) de organização à qual o principal não pertence é negado.
4. Um tenant não acessa registros de outro.
5. API key não ultrapassa o que a política permite (método `DENIED`, escopo diferente).
6. Papel inferior ao `min_role` é negado.
7. Repetição com a mesma `idempotency-key` não executa duas vezes.
8. Excedente de rate limit recebe `ResourceExhausted`.
9. Duas credenciais na mesma requisição são rejeitadas (modo `strict`).
10. Serviço `INTERNAL` não é acessível pela superfície pública sem credencial de serviço.

---

## 14. CLI 🚧

| Comando | Status | O que faz |
| --- | --- | --- |
| `vexrs new app <nome>` | ✅ | Cria workspace Rust + app web + proto base + `buf.gen.yaml` |
| `vexrs new service <nome> --surface api` | ✅ | Gera `.proto` com política **preenchida com TODOs que falham no boot**, módulo Rust e hooks TS |
| `vexrs gen` | 🚧 | `vexrs gen --descriptor-only` compila descriptor set via `protoc` offline ✅; geração TS completa aguarda `buf` no `PATH` |
| `vexrs check` | ✅ | Executa as invariantes I1–I12 **sem subir o servidor** (inclui `--demo`, `--demo-ok`, `--proto`, `--strict-package`) |
| `vexrs doctor` | ✅ | Verifica versões de `protoc`, `buf`, Rust, Node e ferramentas no ambiente |
| `vexrs check --report` / `vexrs report` | ✅ | Matriz de política por método (`--format text|markdown|json`), avisos e exceções `target` (§14.2) |
| `vexrs explain <Serviço/Método>` | ✅ | Explica, etapa por etapa, o que a política exige e simula uma decisão, offline (§14.2) |

`vexrs new service` não gera política "permissiva por conveniência". O `.proto` gerado vem com valores `UNSPECIFIED` de propósito: o desenvolvedor precisa decidir.

### 14.1 Skills para agentes de IA ✅

Muitos desenvolvedores usam agentes de código para escrever serviços Vexrs. O repositório inclui o pacote oficial de *skills* em `skills/` (`ADR-021`):

|  | Skill | Framework | Verificador |
| --- | --- | --- | --- |
| **Papel** | Orienta quem escreve o código | Impõe regras no build, boot e execução | Confirma que as regras valem |
| **Autoridade** | Nenhuma: é conselho | Sim | Sim |
| **Pode ser ignorada?** | Sim | Não | Não, se estiver no CI |

**Regra de design: o framework é a autoridade, e a skill nunca é a única barreira.** Um agente (ou uma pessoa) pode ignorar a skill, e o `vexrs check` e o teste de varredura pegam o erro do mesmo jeito.

Conjunto implementado em `skills/`, organizado por **fluxo de trabalho** (e não por princípio), porque é assim que o agente é acionado:

| Skill | Quando usar | O que faz (eixo da §3.1 que reforça) |
| --- | --- | --- |
| `vexrs-add-service` | Criar ou alterar um serviço | Declara `ServicePolicy`/`MethodPolicy` sem `UNSPECIFIED`, handler fino com `RequestExt`, erros com `#[code]`/`#[public]`, escopo passado ao domínio (padrão + construção) |
| `vexrs-security-review` | Revisar mudanças | Confere o diff contra `CONVENTIONS.md` (Apêndice A): campos de escopo no corpo, `min_role` ausente, exceções `target`, mensagens de erro (construção + verificação) |
| `vexrs-write-security-tests` | Cobrir um serviço | Gera testes negativos: sem credencial, papel insuficiente, fora do escopo, isolamento entre tenants, API key proibida (verificação) |

**Fonte única da verdade.** As skills **não** copiam as regras: apontam para `CONVENTIONS.md`, rodam `vexrs check` e `cargo test`, e tratam a saída desses comandos como resposta final. Regra duplicada em skill diverge do framework com o tempo.

### 14.2 Relatório e explicação de política ✅

**`vexrs check --report`** ✅ usa o descriptor para montar a **matriz de política** de todos os métodos, em texto, Markdown ou JSON (para CI e revisão de código):

```
vexrs report: 80 métodos · 78 válidos · 2 com erro · 3 avisos · 1 exceção `target`

Método                              Auth      Papel   Escopo   API key  Rate     Idemp.
NotesService/CreateNote              REQUIRED  MEMBER  TENANT   ALLOWED  —        sim
NotesService/DeleteNote              REQUIRED  ADMIN   TENANT   DENIED   —        não
PublicService/GetStatus              ANONYMOUS —       NONE     —        60/60s   —

ERRO   NotesService/ArchiveNote      sem MethodPolicy (I1)
AVISO  NotesService/ImportNotes      `api_key: ALLOWED` em mutação sem `idempotent`
AVISO  PublicService/GetStatus       limite de taxa alto para método anônimo
```

Severidades: **erro** = viola uma invariante (falha o build e o CI); **aviso** = padrão suspeito, mas válido (não falha, sobe para revisão). O relatório mostra que as **declarações** existem e são coerentes. Ele **não** prova comportamento: isso é papel dos testes (§12.3, §13).

**`vexrs explain`** ✅ avalia uma chamada simulada contra a tabela de política, sem servidor nem banco, e mostra cada etapa:

```
$ vexrs explain NotesService/DeleteNote --as MEMBER --scope TENANT

[PASS] Autenticação            credencial Bearer simulada
[PASS] Superfície               API
[PASS] Pertencimento ao escopo  tenant simulado
[FAIL] Papel mínimo            exige ADMIN_ROLE, simulado MEMBER
[SKIP] Autorização do recurso    responsabilidade do domínio (§12.3)

Decisão: DENY  ·  reason_code: INSUFFICIENT_ROLE
```

O `SKIP` é intencional: deixa visível o que o framework **não** decide. Restrições: `explain` roda apenas na CLI e no harness de testes (`app.explain(...)`), **nunca como endpoint do servidor**, porque explicar as regras a um chamador externo vazaria a política (ADR-023). Usa o mesmo motor de decisão dos eventos da §7.12.

---

## 15. Guia de início

> Os crates Rust, pacotes TypeScript e subcomandos da CLI abaixo já existem e funcionam offline (`cargo test --workspace --offline`, `pnpm -r test`). O fluxo completo com geração automática de TypeScript (`vexrs gen` completo) e frontend web no navegador ainda depende da instalação de `buf` no `PATH` 🚧.

```bash
# 1. criar o projeto
vexrs new app notes && cd notes

# 2. criar um serviço
vexrs new service notes --surface api

# 3. preencher a política no .proto (o servidor não sobe sem isso)
vexrs check          # lista o que falta

# 4. gerar código (use `--descriptor-only` para rodar apenas `protoc` offline)
vexrs gen

# 5. implementar o domínio e os handlers finos
# 6. rodar
cargo run -p server   # backend
pnpm --dir web dev    # frontend (após `buf generate`)
```

Resultado esperado: um app React que lista e cria notas, com autenticação, contexto de organização, erros tipados e idempotência, e `vexrs check` verde no CI. Neste repositório, o exemplo `examples/notes/server` já valida a ponta servidor com `vexrs-build`, `vexrs-store` e `vexrs-outbox`; a pasta `examples/notes/web` e o teste em navegador real aguardam `buf` 🚧.

---

## 16. Estrutura do repositório

```
vexrs/
├─ CONVENTIONS.md              # regras normativas (DEVE / NÃO DEVE)
├─ CONTRIBUTING.md             # política de contribuição (MIT OR Apache-2.0 + DCO 1.1)
├─ LICENSE-MIT / LICENSE-APACHE # ✅ textos oficiais da dupla licença na raiz (ADR-008)
├─ docs/
│  ├─ adr/                     # decisões arquiteturais (ADRs aceitos + pendentes)
│  ├─ spec/wire-protocol.md    # §11 como especificação canônica
│  └─ Whitepaper.md            # este documento
├─ proto/vexrs/
│  ├─ policy.proto
│  └─ common.proto             # Decimal, Date, Pagination
├─ crates/
│  ├─ vexrs-core/              # ✅ tipos de domínio, TenantScope, SecretString, headers
│  ├─ vexrs-policy/            # ✅ política, parser de wire bytes, I1–I12, report, explain
│  ├─ vexrs-errors/            # ✅ Code, mapeamento gRPC/Status, doctests compile_fail
│  ├─ vexrs-errors-derive/     # ✅ proc-macro #[derive(VexrsError)]
│  ├─ vexrs-build/             # ✅ auxiliar build.rs com protoc e checagem estática
│  ├─ vexrs-server/            # ✅ portão Tower/Tonic, auth, política, telemetria, eventos
│  ├─ vexrs-testing/           # ✅ TestApp, varredura, isolamento, explain, eventos
│  ├─ vexrs-outbox/            # ✅ outbox transacional + JobContext assinado (opcional)
│  └─ vexrs-store/             # 🚧 TenantScope helpers e PostgresRls (driver SQL pendente)
├─ packages/
│  ├─ client/                  # ✅ @vexrs/client
│  └─ react/                   # ✅ @vexrs/react
├─ cli/                        # 🚧 binário `vexrs` (offline ✅; `gen` TS aguarda `buf`)
├─ skills/                     # ✅ skills oficiais para agentes de IA (ADR-021)
├─ tests/
│  ├─ security/                # ✅ testes Rust das garantias do framework e fuzz de erros
│  └─ conformance/             # ✅ cenários declarativos C-001..C-010 (§13.6)
└─ examples/
   └─ notes/                   # 🚧 `proto/` e `server/` ✅; `web/` + Postgres Docker pendentes
```

---

## 17. Roadmap

| Versão | Status | Entrega | Estado atual / critério de pronto |
| --- | --- | --- | --- |
| **v0.0** | ✅ | `CONVENTIONS.md`, ADRs iniciais decididos | Documentos revisados e aceitos em `docs/adr/` |
| **v0.1** | 🚧 | `vexrs-core`, `vexrs-errors`, `@vexrs/client` básico | Núcleo e testes offline ✅; chamada real do navegador ao exemplo aguarda `buf` (ADR-014) |
| **v0.2** | ✅ | **Política + verificação no build e no boot** (`vexrs-policy`, `vexrs-build`, `build()`), `vexrs check` | O projeto não compila e o servidor não sobe sem política; I1–I12 verificadas |
| **v0.3** | ✅ | `vexrs-testing` (identidades, fixtures, asserções, varredura, isolamento), eventos de decisão (§7.12), idempotência, rate limit, conformidade C-001..C-010 | Varredura e conformidade verdes; testes inspecionam `reason_code` das negações |
| **v0.4** | ✅ | `@vexrs/react`, `retryInterceptor`, metadados de política no TS | Hooks com input obrigatório e interceptors testados offline em Vitest / `tsc` |
| **v0.5** | 🚧 | CLI (`new`, `gen`, `doctor`, `check --report`) | `check`, `report`, `doctor`, `new` e `gen --descriptor-only` ✅; `gen` TS aguarda `buf` |
| **v0.6** | ✅ | `vexrs-outbox` (opcional) | `OutboxStore`, bloqueio de credenciais e `OutboxWorker` testados em memória e em `examples/notes/server` |
| **v0.7** | 🚧 | Skills para agentes (§14.1), `vexrs explain` (§14.2) e `vexrs-store` com `TenantScope`/RLS opt-in (§7.11) | Skills, `explain` e API `vexrs-store` ✅; driver `sqlx`/Postgres real pendente |
| **v0.8** | ✅ | Propagação de contexto de segurança para jobs (§7.13), sobre a outbox | `JobContext` com TTL 15 min, HMAC-SHA256 + `key_id`, `RevocationChecker` e delegação negada por padrão |
| **v1.0** | 🚧 | API estável (`publish = true`), registro de extensão Protobuf, driver Postgres/Redis opcionais e exemplo browser+Docker | `MIT OR Apache-2.0` (`LICENSE-MIT`/`LICENSE-APACHE` na raiz) + `CONTRIBUTING.md` (DCO) prontos; publicação e registro aguardam lançamento |
| **depois** | 🧭 | Motor de decisão plugável OPA/Cedar (ADR-012) e clientes/sidecar para outras linguagens (§19) | Fora do escopo atual até consolidação da v1.0 |

**Nota sobre `crates.io`:** a eventual substituição de `protoc` + `prost::encoding` / doctests por `prost-reflect`, `protox` e `trybuild` permanece como melhoria opcional para quando houver acesso ao registro.

---

## 18. Decisões arquiteturais (ADRs)

| ADR | Pergunta | Opções | Status / Decisão atual |
| --- | --- | --- | --- |
| 001 | Onde mora a política? | Options no `.proto` · arquivo TOML | ✅ **Aceito:** options no `.proto` |
| 002 | Como o Rust lê a política? | `prost-reflect` no boot · bytes brutos · geração em `build.rs` | ✅ **Aceito:** leitura no boot sobre descriptor preservado (corte atual usa bytes brutos + `prost::encoding`; ver ADR-011) |
| 003 | Escopo para quem não é multi-tenant | Tenant opcional · escopos configuráveis | ✅ **Aceito:** `TENANT` opcional; `USER`/`ORGANIZATION`/`RESOURCE`/`NONE` suportados em `AuthorizedState` e `RequestExt` |
| 004 | Chamada duplicada em andamento | `Aborted` · aguardar · reprocessar | ✅ **Aceito:** retorna `Aborted` com `retry-after: 1` |
| 005 | Versionamento do protocolo | Header de versão · só pelo pacote proto | ✅ **Aceito:** header `x-vexrs-version: 1` (ausente tratado como `"1"`, incompatível -> `FailedPrecondition`) |
| 006 | Credenciais múltiplas na mesma chamada | Primeira vence · erro | ✅ **Aceito:** padrão = erro (`CredentialMode::Strict`); `FirstWins` opcional |
| 007 | Backend de idempotência/rate limit | Memória · Redis · trait | ✅ **Aceito:** traits com memória padrão; backend Redis opcional fica para pós-v0.x 🚧 |
| 008 | Licença do framework | MIT/Apache-2.0 · outra | ✅ **Aceito:** `MIT OR Apache-2.0` (`LICENSE-MIT`/`LICENSE-APACHE` na raiz) + DCO 1.1 (`CONTRIBUTING.md` e `Cargo.toml` configurados; `publish = false` até lançar v1.0) |
| 009 | Número de extensão Protobuf | Intervalo interno · registro global | 🚧 **Aceito para dev:** `50100..=50102` até a v1.0; registrar antes da publicação |
| 010 | Renovação de token no cliente | Dentro do `contextInterceptor` · hook separado | ✅ **Aceito:** callback `refreshToken` no `contextInterceptor` |
| 011 | Como o Rust carrega o descriptor sem perder options | `DescriptorPool` do `prost-reflect` · bytes brutos · `protox` em build | ✅ **Aceito:** `DESCRIPTOR_BYTES` brutos via `protoc` no `vexrs-build`; `prost-reflect`/`protox` opcional após acesso a `crates.io` |
| 012 | Motor de decisão de autorização | Embutido (papel + escopo) · interface plugável (OPA/Cedar/etc.) | ✅ **Aceito (v0.x):** motor embutido; interface plugável (`OPA`/`Cedar`) adiada para pós-v1.0 (§1.6, §17) |
| 013 | Posicionamento frente a projetos existentes | Citar trabalhos relacionados (§1.6) · omitir | ✅ **Aceito:** citar sempre e revalidar por release (última revisão em 2026-12-04) |
| 014 | Transporte no navegador | gRPC-Web (`tonic-web` + `createGrpcWebTransport`) · Connect no servidor | 🚧 **Aceito:** gRPC-Web na v0.x (`tonic-web` + CORS testados em Rust; teste real no navegador aguarda `buf`) |
| 015 | Exceção da regra I7 | Nome diferente · campo `target` com `reason` · relatório de exceções | ✅ **Aceito:** nome alternativo ou `FieldPolicy { target, reason }` com I12 e relatório em `vexrs check --report` |
| 016 | Mensagens públicas de erro | `Display` ao cliente · `#[public]` obrigatório | ✅ **Aceito:** `#[public("...")]` literal obrigatório em `VexrsError` (exceto `Internal`) |
| 017 | Cache de papéis | Sem cache · TTL fixo · TTL + invalidação | ✅ **Aceito:** `RoleCache` com TTL padrão 60 s + `invalidate_user`/`invalidate_org` |
| 018 | Papel de principal autenticado por API key | Sempre `MEMBER` · definido pelo `ApiKeyVerifier` | ✅ **Aceito:** definido pelo `ApiKeyVerifier`; padrão `MEMBER` |
| 019 | Verificação estática das invariantes | Só no boot · também em `build.rs`/`vexrs check` | ✅ **Aceito:** build (`vexrs-build` / `vexrs check`) + boot (`build()`) |
| 020 | Isolamento na persistência | Só convenção · `TenantScope` como tipo · Postgres RLS opt-in | 🚧 **Aceito:** `TenantScope` + `vexrs-store` opt-in sem ORM (helpers prontos; driver SQL concreto pendente) |
| 021 | Skills para agentes de IA | Fora do projeto · pacote oficial opcional | ✅ **Aceito:** pacote em `skills/` usando `vexrs check` e `CONVENTIONS.md` como árbitros |
| 022 | Eventos de decisão de segurança | Sem eventos · evento por decisão via trait | ✅ **Aceito:** `SecurityEventSink` + `SamplingSecurityEventSink`; `deny` sempre, `allow` amostrado; sem segredos |
| 023 | Diagnóstico de política (`explain`) | Endpoint do servidor · só CLI e harness | ✅ **Aceito:** `vexrs explain` e `TestApp::explain` apenas offline; nunca endpoint |
| 024 | Contexto de segurança em jobs | Copiar credenciais · `JobContext` mínimo, expirável e verificado | ✅ **Aceito:** `JobContext` (TTL 15 min, HMAC-SHA256 + `key_id`, `RevocationChecker`, delegação negada por padrão) |

Todas as decisões arquiteturais de `001` a `024` possuem documento próprio em `docs/adr/NNNN-titulo.md` (indexados em [`docs/adr/README.md`](adr/README.md)).

---

## 19. Futuro: outras stacks 🧭

A interoperabilidade futura se apoia em duas coisas independentes de linguagem:

1. **O contrato** (`.proto` + política).
2. **O protocolo de fio** (§11).

Isso permite:

| Alvo | Caminho |
| --- | --- |
| **Clientes** em Kotlin, Swift, Go, Python | Geração via `buf` + implementação das convenções da §11 (contexto, credenciais, idempotência, erros). Pode ser uma pequena biblioteca por linguagem |
| **Gerador de política** para outros ecossistemas | A tabela de política é derivada do descriptor set e pode ser lida por qualquer linguagem |
| **Servidores** em outras linguagens | Hipótese de pesquisa: implementar o portão como processo/proxy (sidecar) que aplica a política na frente de qualquer backend gRPC. Exigiria a suíte de conformidade (§13.6) |

Para garantir compatibilidade, o projeto manterá uma **suíte de conformidade do protocolo** (casos de teste em arquivo declarativo) que qualquer implementação pode rodar.

Nada disso entra antes da v1.0.

---

## 20. Glossário

| Termo | Definição |
| --- | --- |
| **RPC** | Chamada de procedimento remoto: invocar uma função no servidor com tipos definidos por contrato |
| **gRPC / Connect / gRPC-Web** | Protocolos de RPC; os dois últimos funcionam em navegadores |
| **Protobuf / `.proto`** | Linguagem de contrato; gera código em várias linguagens |
| **Descriptor set** | Representação binária do contrato, incluindo options, embutida no servidor |
| **Interceptor** | Código que roda antes/depois de toda chamada no cliente |
| **Layer (tower)** | Equivalente no servidor Rust: envolve o serviço com comportamento |
| **Superfície** | Grupo de serviços com o mesmo tipo de chamador e autenticação |
| **Escopo** | A fatia de dados em que a chamada opera |
| **Ator** | Quem executa a ação (para auditoria e idempotência) |
| **Principal** | Identidade autenticada, antes da resolução de contexto |
| **Contexto** | Organização/tenant pedidos pelo cliente, sempre validados pelo servidor |
| **Idempotência** | Repetir a chamada não repete o efeito |
| **Outbox** | Gravar efeitos externos na mesma transação e despachar depois |
| **Deny-by-default** | Sem autorização explícita, a resposta é "não" |
| **Invariante** | Regra verificada automaticamente (boot ou teste) |
| **ADR** | Registro de decisão arquitetural |
| **Evento de decisão** | Registro estruturado de uma decisão de segurança (permitir/negar), com motivo interno e sem segredos (§7.12) |
| **`JobContext`** | Contexto de segurança mínimo, expirável e verificável que acompanha um job assíncrono (§7.13) |
| **Suíte de conformidade** | Cenários declarativos que qualquer implementação do protocolo deve passar (§13.6) |

---

## Apêndice A — Convenções normativas (`CONVENTIONS.md` resumido)

**DEVE**

- Declarar `surface` em todo serviço e `MethodPolicy` em todo método.
- Obter escopo e ator **apenas** do `AuthorizedState`.
- Usar IDs tipados entre camadas.
- Usar `#[derive(VexrsError)]` com `#[code(...)]` em todas as variantes.
- Cobrir cada serviço novo com o teste de varredura.
- Passar `vexrs check`, `buf lint`, `buf breaking`, `cargo clippy`, `tsc --noEmit` no CI.

**NÃO DEVE**

- Aceitar `tenant_id`, `organization_id` ou `user_id` do corpo para decidir autorização.
- Colocar regra de negócio no handler.
- Acessar o banco a partir do handler.
- Fazer `fetch`/`axios` direto para dados de negócio no cliente (usar o transport Vexrs).
- Enfraquecer o CI (`#[allow]` amplo, `ignoreBuildErrors`, testes ignorados).
- Expor detalhe interno de erro na mensagem pública.

**Exceções:** só via ADR aprovado, com teste cobrindo o ponto excepcional e comentário referenciando o ADR no código.

## Apêndice B — Checklist para adicionar uma feature

- [ ] `.proto` com pacote versionado e **sem** campos de escopo
- [ ] `ServicePolicy` e `MethodPolicy` preenchidas, sem `UNSPECIFIED`
- [ ] `min_role` em todo método autenticado; `api_key` explícito (`ALLOWED` ou `DENIED`)
- [ ] Domínio com escopo como parâmetro de todo método
- [ ] Erros com `#[code(...)]`
- [ ] Handler fino
- [ ] Serviço registrado no builder
- [ ] Hooks TS usando `@vexrs/react`
- [ ] Testes: caminho feliz, sem credencial, papel insuficiente, isolamento entre tenants
- [ ] `vexrs check` verde

## Apêndice C — Perguntas frequentes

**Por que não usar só tRPC?** tRPC é excelente quando o servidor também é TypeScript. Vexrs assume servidor Rust e contrato Protobuf, e acrescenta política verificável.

**Por que não só middleware?** Middleware sem tabela de política empurra o problema: alguém precisa lembrar de configurá-lo para cada método. A parte central do Vexrs é a recusa de subir quando algo falta.

**Funciona sem multi-tenant?** Sim. Use escopos `USER` e/ou `ORGANIZATION`. `TENANT` é opcional.

**Preciso usar Postgres?** Não. O framework termina no domínio; o banco é do app. O `vexrs-store` oferece helpers opcionais para Postgres RLS, ainda sem driver SQL concreto acoplado 🚧.

**Posso usar com REST?** O foco é RPC. O modelo de escopo e identidade se aplica a REST, mas a verificação por contrato não é coberta na v0.x.

**E a performance?** O portão e o motor de política agora possuem suíte local reproduzível sem dependências externas em [`crates/vexrs-server/benches/gate_bench.rs`](../crates/vexrs-server/benches/gate_bench.rs) (`cargo bench -p vexrs-server --bench gate_bench --offline` ou `make bench`). Em medição local em modo `--release` (2026-12-04, modelo demo e stores em memória):

| Benchmark | Iters | Média (ns) | p50 (ns) | p99 (ns) | Throughput (ops/s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `policy_validate_demo` | 20000 | 8107.2 | 6100 | 16700 | 123348 |
| `policy_explain_offline` | 20000 | 5471.0 | 4800 | 11800 | 182781 |
| `gate_authorize_uncached` | 10000 | 3868.1 | 3600 | 5500 | 258523 |
| `gate_layer_allow_cached` | 10000 | 8568.8 | 8000 | 17900 | 116702 |
| `gate_deny_unauthenticated` | 10000 | 2354.0 | 2100 | 5200 | 424816 |
| `gate_layer_idempotency_replay` | 10000 | 13386.4 | 11800 | 32100 | 74703 |

*(Medições ponta a ponta com I/O real de Postgres e navegador continuam pendentes para a etapa externa 🚧.)*

**O Vexrs valida a segurança em compilação?** Parte dela. O que depende só dos contratos e tipos (política ausente ou contraditória, campos de escopo proibidos, erro sem código, criação indevida de `TenantScope`) falha no build ou na compilação Rust. O que depende da configuração falha no boot. O que depende de dados ("esta fatura é deste tenant?") só é conhecido em execução e fica coberto por testes. Veja §1.2, §8.1 e §12.3.

**Skills de IA substituem o framework?** Não. Skills orientam agentes (em `skills/`); o framework e o `vexrs check` impõem e verificam. Veja §14.1.

**O isolamento de tenant chega até o banco?** Por convenção de domínio, pelo tipo `TenantScope` e pelos helpers opt-in de Postgres RLS em `vexrs-store` (§7.11), além dos testes obrigatórios (§13.2). A integração com driver Postgres real (`sqlx` + container) ainda está pendente 🚧.

**Como descubro por que uma requisição foi negada?** Cada decisão do portão gera um evento estruturado com `reason_code` (§7.12), e o `vexrs explain` simula a decisão offline (§14.2). O motivo detalhado nunca vai ao cliente.

**O contexto de segurança chega aos workers?** Implementado, **experimental** (veja [`docs/HARDENING.md`](HARDENING.md) H1), em `vexrs-outbox` (§7.13, ADR-024). Credenciais nunca são copiadas para filas; o que trafega é um `JobContext` assinado (HMAC-SHA256 + `key_id`, TTL padrão de 15 min), verificado com `RevocationChecker` e sem delegação encadeada por padrão, que gera `TenantScope` somente via `JobContext::verify()`.

**Isso já existe?** A ideia de declarar política no `.proto` e recusar subir sem ela existe em projetos Go (veja a §1.6). Em Rust, combinada com um cliente TypeScript/React gerado do mesmo contrato, o núcleo completo do Vexrs (`v0.0`–`v0.8`) já está implementado e testado offline neste repositório. Ainda **não** está publicado em `crates.io` ou `npm` (`publish = false` até v1.0), aguardando o fechamento das pendências externas (`buf`, chamada real no navegador, container Postgres e registro da extensão Protobuf).

---

## Apêndice D — Histórico de revisões

### Atualização pós-implementação (v0.0–v0.8 offline)

Origem: sincronização deste documento com o estado real do workspace após a entrega dos blocos offline `v0.0`–`v0.8` e das decisões de protocolo e licenciamento:

- Substituídas as marcações de rascunho (`📐`/`🔬`/`🧭`) por status verificáveis (`✅` implementado e testado offline, `🚧` parcial/bloqueio externo, `🧭` pós-v1.0).
- Atualizados `RequestExt` (§7.3 em `vexrs-server`), `DESCRIPTOR_BYTES` via `protoc` + `prost::encoding` (§8 / ADR-011), `IdempotencyStore` / `Aborted` (ADR-004), `x-vexrs-version` (ADR-005), `vexrs-outbox` + `JobContext` (ADR-024), `vexrs-store` (ADR-020), `skills/` (ADR-021), CLI `vexrs`, `tests/conformance/` (`C-001`..`C-010`) e licenciamento `MIT OR Apache-2.0` (`LICENSE-MIT`/`LICENSE-APACHE`) + DCO 1.1 (ADR-008).
- Adicionados os textos integrais [`LICENSE-MIT`](../LICENSE-MIT) e [`LICENSE-APACHE`](../LICENSE-APACHE) na raiz, os ADRs restantes (`003`, `012`, `013`), a suíte local reproduzível `gate_bench` e a documentação inicial em inglês ([`README.en.md`](../README.en.md) e [`Whitepaper.en.md`](Whitepaper.en.md)).
- Registradas explicitamente as pendências externas para v1.0: `buf` no `PATH` + app `examples/notes/web` em navegador real, acesso a `crates.io` (`prost-reflect`/`protox`/`trybuild`), driver `sqlx`/Postgres real em container, `publish = true` e registro global de extensão Protobuf (ADR-009).

### v0.4-draft (arquivo histórico)

Origem: proposta com seis mecanismos (testkit, cobertura de política, camada de isolamento, trilha de decisões, explicação de política, propagação de contexto) e uma suíte de conformidade, analisada contra o documento.

| Proposta | Decisão | Onde ficou |
| --- | --- | --- |
| Security Testkit | Aceito, mas **já existia** como `vexrs-testing` (varredura e isolamento). Acrescentado: identidades, fixtures, asserções, inspeção de eventos. O nome do crate não muda | §13.5 |
| Policy Coverage | Aceito com outro nome: **relatório/matriz de política**, porque "cobertura" sugere prova de comportamento | §14.2 (`check --report`) |
| Tenant Isolation Layer | Parcialmente. Já estava como 🧭 (§7.11). Acrescentado: tenant atribuído pelo servidor em inserts, escopo exigido em update/delete, adaptadores. **Rejeitado:** API de consulta tipo `ctx.database().invoices().find()`, que viraria ORM (§1.3) | §7.11, ADR-020 |
| Security Decision Trace | Aceito. Lacuna real: o texto só tinha métricas e tracing genéricos | §7.12, ADR-022 |
| Policy Explainability | Aceito com restrição: só offline (CLI e harness), **nunca endpoint do servidor**, e com etapa `SKIP` para o que o domínio decide | §14.2, ADR-023 |
| Security Context Propagation | Aceito como 🧭. Lacuna real: a outbox não dizia como o contexto chega ao worker. Complexidade alta e questões em aberto registradas | §7.13, ADR-024 |
| Suíte de conformidade | Aceito. Já era citada em §19; agora tem formato e cenários iniciais | §13.6, §16 |
| Ordem sugerida (verificação, depois diagnóstico, depois isolamento avançado) | Aceita no roadmap, com o protótipo da §8 sempre antes de tudo | §17 |
| Observação: assertion `forbidden` no exemplo de teste | Ajustada: acesso a recurso de outro tenant retorna `NotFound` (§11.3) | §13.5 |

### v0.3-draft

Origem: proposta sobre princípios de engenharia de segurança (padrão, construção, verificação) e skills para agentes de IA, analisada contra o documento.

| Ponto da proposta | Decisão | Onde ficou |
| --- | --- | --- |
| Três princípios (padrão, construção, verificação) | Aceito como **organização** dos princípios existentes, sem substituí-los e sem criar mecanismo novo | §3.1 |
| Quatro momentos de verificação | Aceito. Faltava "execução" no texto | §1.2 |
| "O compilador não prova tudo" (a fatura pertence ao tenant?) | Aceito. Limites das garantias explicitados | §12.3 |
| Validar em compilação | Aceito e aprofundado: invariantes estáticas rodam em `build.rs` | §8.1, `vexrs-build`, ADR-019 |
| Isolamento na persistência | Aceito como 🧭 opt-in (`TenantScope`, RLS) | §7.11, ADR-020 |
| Três skills, uma por princípio | Aceito em parte: skills por **fluxo de trabalho**, fonte única de regras, nunca a única barreira | §14.1, ADR-021 |
| Nomes "Security by ..." | Mantidos como organização interna, sem marca (termos próximos já existem na indústria) | §3.1 |
| Cinco perguntas aos mantenedores | Respondidas nos itens acima e no FAQ | FAQ |

### v0.2-draft

Origem: revisão externa da v0.1-draft, feita só sobre o texto da especificação (sem executar código nem testar os projetos citados). Todos os pontos foram analisados contra o documento. Resultado:

| Ponto da revisão | Decisão | Onde ficou |
| --- | --- | --- |
| `api_key`: padrão `DENIED` × erro | Aceito. Omitir é erro | §6.2.1 (3), §12.1 |
| `read_only` e `min_role` confusos | Aceito. `min_role` obrigatório em todo método autenticado; `read_only` vira só metadado | §6.2, §6.2.1 (2), I8, Apêndice B |
| Papel de plataforma na superfície `ADMIN` | Aceito. Novo papel `PLATFORM_ADMIN` e invariante I11 | §2.2, §6.2, §6.2.1 (4), §8 |
| Ordem de credenciais (§11.2 × ADR-006 × §7.2) | Aceito. Padrão = rejeitar (`strict`), uma única fonte normativa | §7.2, §11.2, ADR-006 |
| Varredura com `min.below()` | Aceito. `below()` pode ser `None`; novo caso "autenticado fora do escopo" | §13.1 |
| Herança de `default_scope` | Aceito. Regra de resolução escrita | §6.2.1 (1) |
| Chave de idempotência sem escopo | Aceito como risco plausível. Escopo entra na chave; **confirmar com teste** | §7.7, §13.3 |
| I7 pode bloquear casos legítimos | Aceito. Lista de nomes configurável + `target` com `reason` + relatório de exceções | §6.2, §6.4, I7, I12, ADR-015 |
| Mensagem de erro vai ao cliente por convenção | Aceito. `#[public]` obrigatório e estrutural | §7.5, ADR-016 |
| Transporte no navegador ambíguo | Aceito. gRPC-Web na v0.x e exemplo com navegador real | §10.6, §17, ADR-014 |
| Cache de papel sem valores | Aceito. TTL 60 s e invalidação | §7.2, §12.1, §13.3, ADR-017 |
| Como o tonic expõe métodos registrados (I1) | Aceito como hipótese. Plano via `NamedService`, **a confirmar** no protótipo | §8 |
| Licença e contribuições externas | Aceito. DCO/CLA antes de aceitar contribuições | ADR-008 |
| Links faltando em §1.6 | Corrigido | §1.6 |
| Número de extensão Protobuf | Já coberto | ADR-009 |

**Pendentes (fora deste arquivo):** manter [`Whitepaper.en.md`](Whitepaper.en.md) sincronizado em alterações futuras; revalidar a pesquisa da §1.6 no lançamento v1.0 (ADR-013); executar e validar as pendências externas (`buf generate`, navegador real, Postgres Docker, `crates.io`, publicação).