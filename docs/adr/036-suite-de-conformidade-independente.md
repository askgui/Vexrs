# ADR 036: Suíte de conformidade executável, versionada e independente de linguagem

- **Status:** aceita
- **Data:** 2026-12-09

## Problema

Os cenários declarativos em `tests/conformance/scenarios.yaml` (`C-001`..`C-020`) não eram executáveis: o único teste que lia o arquivo fazia busca textual por `id: C-0NN`, enquanto todas as asserções viviam duplicadas manualmente em Rust dentro de `crates/vexrs-testing/tests/security_suite.rs` (`C-001`..`C-010`) e `crates/vexrs-cedar/tests/conformance.rs` (`C-011`..`C-020`). Além disso:
- vocabulário simbólico (`usuario_A`, `exige_admin`, `politica_com_erro_em_runtime`) não tinha `.proto`, credenciais nem perfis de seed definidos;
- os efeitos esperados misturavam três níveis de observabilidade (wire, eventos internos e falha de boot) sem canal explícito para um runner externo;
- cenários específicos do Cedar (`forbid` > `permit`, atributo reservado) estavam acoplados aos cenários neutros de `AuthorizationEngine` ([ADR 012](012-motor-autorizacao-plugavel.md), [ADR 030](030-motor-cedar-plugavel.md));
- comportamentos normativos de [`docs/spec/wire-protocol.md`](../spec/wire-protocol.md) (`x-vexrs-version`, `first_wins`, chave de idempotência inválida, duplicata in-flight, remoção de `x-vexrs-source-details-bin`, `STORE_UNAVAILABLE`, `CLIENT_IP_UNAVAILABLE`, pré-voo CORS gRPC-Web) não tinham cenários atribuídos;
- faltava registro normativo congelando os valores de `ReasonCode`.

## Alternativas

1. **Manter YAML livre + asserções manuais em Rust:** simples a curto prazo, mas permite divergência silenciosa entre especificação e testes e impede validar SDKs externos ou proxies/sidecars.
2. **YAML em subconjunto estrito com novo parser externo em Rust:** exigiria introduzir parser YAML mantido no grafo de dependências (após o arquivamento de `serde_yaml`), passando por auditoria de `cargo-deny` e MSRV `1.88`.
3. **JSON canônico como formato normativo + contrato híbrido executável (escolhida):** usa `serde_json` (já travado no `Cargo.lock`, MSRV `1.88`, zero novas dependências Rust), validado por JSON Schema, executado tanto por um runner *black-box* sobre o fio quanto por um adaptador em processo no `vexrs-testing`.

## Decisão

Registrar as decisões **D1–D11**:

- **D1 — Formato do artefato normativo:** adotar **JSON canônico** (`tests/conformance/scenarios/*.json`) validado contra `tests/conformance/spec/schema.json`. O workspace já utiliza `serde_json` (`Cargo.lock`), evitando novos parsers YAML externos, mantendo MSRV `1.88` e compatibilidade nativa com qualquer linguagem consumidora.
- **D2 — Idioma e vocabulário canônico:** chaves canônicas em **inglês** (`id`, `name`, `description.{pt,en}`, `tier`, `requires`, `profile`, `adapters`, `introduced_in`, `status`, `given`, `when`, `then`). O vocabulário normativo fica congelado em `tests/conformance/spec/README.md` e `schema.json`.
- **D3 — Modelo de execução híbrido:** (a) especificação + schema + fixtures normativos em `tests/conformance/`; (b) runner de referência *black-box* sobre gRPC / gRPC-Web; (c) adaptador em processo em `vexrs-testing` consumindo **os mesmos arquivos JSON** via `TestApp`. Um teste de consistência cruzada garante veredito idêntico entre o adaptador em processo e o runner de fio.
- **D4 — Layout e propriedade:**
  - `tests/conformance/spec/`: especificação normativa, `schema.json`, registro de `reason_code`, inventário de asserções;
  - `tests/conformance/scenarios/`: arquivos por área (`core.json`, `engine.json`, `protocol.json`) com IDs imutáveis;
  - `tests/conformance/fixtures/`: `conformance.proto`, `principals.json`, `profiles/*.json`, políticas Cedar de referência;
  - `tests/conformance/fixture-server/` e `tests/conformance/runner/`: membros do workspace com `publish = false`;
  - `vexrs-cedar` deixa de hospedar o runner e passa a ser usado apenas como perfil de motor no fixture server e nos testes de consistência/adaptador.
- **D5 — Canal de eventos (tier `E`) e escopo de `C-015`:**
  - Eventos de segurança são emitidos **apenas no `fixture-server`** em formato NDJSON (via implementação pública de `SecurityEventSink`, [ADR 022](022-eventos-decisao-seguranca.md)), gravados em arquivo/stdout configurado para o runner — sem adicionar nenhum endpoint de diagnóstico no `vexrs-server` de produção ([ADR 016](016-mensagens-publicas-erro.md), [ADR 023](023-diagnostico-offline-explain.md)). O esquema dos eventos é normatizado em `docs/spec/security-events.md`. SUTs que declaram `events: false` marcam cenários tier `E` como `skipped(capability)`, nunca `passed`.
  - **Escopo de `C-015`:** `forbid` sempre vence `permit` permanece restrito à capability `engine:cedar` (semântica específica do Cedar); o trait `AuthorizationEngine` ([ADR 012](012-motor-autorizacao-plugavel.md), [ADR 030](030-motor-cedar-plugavel.md)) continua neutro devolvendo `Allow` ou `Deny`.
- **D6 — Credenciais e seed:** `fixtures/principals.json` define o catálogo normativo de principais (`usuario_A`, `usuario_B`, `usuario_admin`, `usuario_member`, `outsider`, `api_key_valida`, `bearer_valido`, etc.) e a chave HMAC-SHA256 (JWT `HS256`) usada para assinar tokens de teste. Essa chave e a confiança nela existem **exclusivamente em `fixture-server`** (`publish = false`) e no adaptador de testes, nunca em crates publicados.
- **D7 — Perfis de SUT:** cada perfil (`default`, `credentials-strict`, `credentials-first-wins`, `rate-low`, `engine-gate-free`, `engine-gate-paid`, `engine-resource`, `engine-provider-failure`, `engine-eval-error`, `engine-reserved-attr`, `engine-forgot-check`, `engine-shadow`, `engine-misconfigured`, `store-fail-closed`, `store-fail-open`, `missing-ip`, `cors-restricted`) é um conjunto declarativo em `fixtures/profiles/`. O runner suporta `--sut-cmd` (spawn gerenciado por perfil) ou `--endpoint` (SUT pré-iniciado).
- **D8 — Efeitos colaterais observáveis no fio:** métodos idempotentes/mutáveis da fixture retornam no corpo protobuf o contador monotônico de execuções reais do handler (`execution_count`), permitindo verificar replay cacheado (`C-007`) e não cacheamento (`C-018`) diretamente pelo protocolo sem depender de contadores em memória.
- **D9 — Versionamento e declaração de conformidade:** três eixos independentes no cabeçalho dos arquivos de cenários e do relatório: `schema_version` (inteiro), `suite_version` (SemVer do conjunto de cenários) e `protocol_version` alvo (`1`, `x-vexrs-version`, [ADR 005](005-versionamento-protocolo.md)). IDs são imutáveis e nunca reutilizados; remoção exige `status: "retired"` + `since`. Alterar resultado esperado é *major*; adicionar cenário é *minor*; esclarecimento textual é *patch*. O runner emite `conformance-report.json` com `pass`, `fail`, `skipped` (com motivo) ou `not_applicable`, retornando código de saída ≠ 0 se houver `fail` **ou** `skipped` de cenário `required` cuja capability o SUT declarou suportar.
- **D10 — Registro normativo de `reason_code`:** congelar as 15 strings atuais de `ReasonCode::as_str()` em `tests/conformance/spec/reason-codes.json`, com teste automatizado garantindo igualdade exata com `vexrs_server::ReasonCode::as_str()`. Novo código implica incremento *minor* da `suite_version`.
- **D11 — Distribuição do artefato:** distribuição externa (tarball versionado em GitHub Releases `conformance-vX.Y.Z` com checksum, ou pacote BSR) fica adiada para após a consolidação no workspace; o layout em `tests/conformance/` já isola especificações, fixtures e cenários para empacotamento direto.

## Consequências

- `vexrs-cedar` não referencia mais arquivos fora do diretório do crate (`../../../tests/conformance/...`), corrigindo o risco de empacotamento em `cargo package`.
- `sweep_policy` deixa de ser usada no runner de conformidade Cedar, substituída por `sweep(&SweepOptions::default())`.
- Controles negativos explícitos (`--break <gate-off|skip-membership|cache-denied|leak-detail>`) no `fixture-server` comprovam que a suíte detecta regressões reais.
- Toda adição ou alteração de cenário passa a exigir atualização do `suite_version` e validação automática contra o `schema.json` e contra a base do git no CI.
