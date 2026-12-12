# Especificação Normativa da Suíte de Conformidade Vexrs

Contrato executável, versionado e independente de linguagem para servidores, proxies/sidecars e futuros SDKs do ecossistema Vexrs ([ADR 036](../../../docs/adr/036-suite-de-conformidade-independente.md)).

## 1. Estrutura do diretório

- `spec/` — documentos normativos, JSON Schemas (`schema.json`, `report-schema.json`), registro de `reason_code` (`reason-codes.json`), inventário de equivalência (`assertion-inventory.md`) e validador (`validate.mjs`).
- `scenarios/` — cenários canônicos em JSON divididos por área (`core.json`, `engine.json`, `protocol.json`).
- `fixtures/` — contrato `.proto` (`conformance.proto`), catálogo de principais (`principals.json`), perfis de SUT (`profiles/*.json`) e políticas Cedar de referência (`policies/*.cedar`).
- `fixture-server/` — servidor de referência para execução *black-box* (`publish = false`).
- `runner/` — executor *black-box* sobre gRPC e gRPC-Web (`publish = false`).

## 2. Tiers de observabilidade

| Tier | Nome | Canal observado | Requisito no SUT |
|---|---|---|---|
| `W` | Wire | Código gRPC, status HTTP, headers/trailers e corpo protobuf | Sempre obrigatório |
| `E` | Events | Fluxo NDJSON de eventos de segurança ([`docs/spec/security-events.md`](../../../docs/spec/security-events.md)) | Capability `events` |
| `B` | Boot | Falha fechada na inicialização (exit code ≠ 0 e linha `VEXRS_BOOT_ERROR invariant=<ID>`) | `--sut-cmd` gerenciado pelo runner |

## 3. Capabilities

Todo SUT declara o conjunto de capabilities que implementa. Capabilities reconhecidas:

- `core` — pipeline estático Vexrs (autenticação, contexto, superfície, papel mínimo, API key, isolamento entre tenants, idempotência, rate limit).
- `events` — emissão offline de eventos `SecurityEvent` em NDJSON (somente em ambientes de teste/fixture).
- `engine` — interface neutra `AuthorizationEngine` (`GATE` e `RESOURCE`, falha fechada).
- `engine:cedar` — semântica específica do motor Cedar (`forbid` sempre vence `permit`, atributos reservados em `CedarResource`).
- `engine:shadow` — modo sombra (`layer == "engine:shadow"`).
- `cors` — camada CORS gRPC-Web (nega origens não listadas por padrão).
- `grpc-web` — transporte HTTP/1.1 `application/grpc-web`.
- `store-failure-injection` — injeção de falha de backend para validar `StoreFailurePolicy`.

## 4. Semântica de veredito e declaração de conformidade

Cada cenário resulta em exatamente um status no `conformance-report.json`:

- `pass`: todas as asserções dos tiers aplicáveis passaram.
- `fail`: alguma asserção falhou ou o SUT não respeitou o contrato do tier.
- `skipped`: o cenário não pôde ser verificado porque uma capability declarada opcionalmente ausente no ambiente (`--skip-missing-capabilities`) ou ambiente sem spawn (`--endpoint` para tier `B`) impediu a execução. **Regra dura:** `skipped` **nunca** conta como `pass`, e o runner retorna código de saída ≠ 0 se qualquer cenário `required` para uma capability que o SUT afirmou suportar resultar em `skipped`.
- `not_applicable`: o cenário declara `requires` de uma capability que o SUT explicitamente **não** implementa (ex.: `engine:cedar` em um motor OPA) ou `adapters` que excluem o adaptador em execução (ex.: `adapters: ["rust"]` no runner de fio).

Formato da declaração de conformidade:

> `Vexrs Conformance Suite v<suite_version> (protocol v<protocol_version>) — tiers {<W,E,B>} — capabilities {<lista>}`

## 5. Regras de versionamento e imutabilidade (D9)

- `schema_version` (inteiro): versão do formato JSON validado por `schema.json`.
- `suite_version` (SemVer):
  - **MAJOR**: alteração de resultado esperado de um cenário existente ou remoção/quebra de contrato de fixture.
  - **MINOR**: adição de novo cenário (`C-021+`) ou novo `reason_code` em `reason-codes.json`.
  - **PATCH**: esclarecimento textual em `name` ou `description` sem alteração de entrada/asserção.
- `protocol_version` (`"1"`): versão alvo de `x-vexrs-version` ([ADR 005](../../../docs/adr/005-versionamento-protocolo.md)).
- **IDs imutáveis:** um ID (`C-NNN`) nunca muda de propósito e nunca é reutilizado. Para aposentar um cenário, altere `status` para `"retired"` e informe `since`.

## 6. Perfis de SUT (`fixtures/profiles/`)

Cada cenário referencia um `profile` em `tests/conformance/fixtures/profiles/<profile>.json`:

- `default` — configuração padrão (`credentials=strict`, `rate-high`, `store=in-memory`).
- `credentials-strict` — explicitamente `CredentialMode::Strict`.
- `credentials-first-wins` — `CredentialMode::FirstWins`.
- `rate-low` — método `WithRate` limitado a `2` requisições por `60` segundos (`ByIp`).
- `missing-ip` — `WithRate` sem endereço de origem confiável (simula ausência de peer IP).
- `engine-gate-free` — `CedarEngine` ativo com `tenant_profile.plan = "free"` e política `ForbidWins`.
- `engine-gate-paid` — `CedarEngine` ativo com `tenant_profile.plan = "paid"`.
- `engine-resource` — `CedarEngine` ativo para estágio `RESOURCE` com `UpdateWidget` chamando `authz().check()`.
- `engine-eval-error` — política Cedar que dispara erro aritmético em runtime.
- `engine-provider-failure` — `EntityProvider` retornando erro.
- `engine-reserved-attr` — handler `UpdateWidget` enviando atributo reservado `"tenant"`.
- `engine-forgot-check` — handler `UpdateWidget` concluindo `Ok` sem chamar `authz().check()`.
- `engine-shadow` — `CedarEngine` com `Enforcement::Shadow` e `plan = "free"`.
- `engine-misconfigured` — método declarando `ENGINE_GATE` sem motor registrado (boot falha com `I15`).
- `store-fail-closed` — store de idempotência/rate-limit simulando falha com `StoreFailurePolicy::FailClosed`.
- `store-fail-open` — store de idempotência/rate-limit simulando falha com `StoreFailurePolicy::FailOpen`.
- `cors-restricted` — gRPC-Web com lista restrita de origens (`http://localhost:5173`).
