# ADRs

Registro de decisões arquiteturais. A tabela abaixo é copiada da §18 da [spec](../SPEC.md). Quando decidir uma, crie `NNNN-titulo.md` a partir de [TEMPLATE.md](TEMPLATE.md) e atualize a coluna de decisão.

| ADR | Pergunta | Opções | Recomendação inicial |
|---|---|---|---|
| [001](001-politica-no-proto.md) | Onde mora a política? | Options no `.proto` · arquivo TOML | Aceita (validada no protótipo §8) |
| [002](002-leitura-de-politica-com-prost-reflect.md) | Como o Rust lê a política? | `prost-reflect` no boot · geração em `build.rs` | **Aceita:** `vexrs-build` lendo bytes brutos do descriptor (§8) |
| 003 | Escopo para quem não é multi-tenant | Tenant opcional · escopos configuráveis | Tenant opcional; `USER`/`ORGANIZATION` suficientes |
| 004 | Chamada duplicada em andamento | `Aborted` · aguardar · reprocessar | `Aborted` com `retry-after` |
| [005](005-versionamento-protocolo.md) | Versionamento do protocolo | Header de versão · só pelo pacote proto | **Aceita:** `x-vexrs-version: 1` (ausente = `"1"`, incompatível = `FailedPrecondition`) |
| [006](006-credenciais-multiplas.md) | Credenciais múltiplas na mesma chamada | Primeira vence · erro | **Aceita:** padrão = erro (`strict`); `first_wins` opcional |
| 007 | Backend de idempotência/rate limit | Memória · Redis · trait | Trait; memória como padrão |
| 008 | Licença do framework | MIT/Apache-2.0 · outra | Dupla licença `MIT OR Apache-2.0` + DCO 1.1 antes de aceitar contribuições externas |
| 009 | Número de extensão Protobuf | Intervalo interno · registro global | Interno até v1.0; registrar antes |
| [010](010-renovacao-token-cliente.md) | Renovação de token no cliente | Dentro do `contextInterceptor` · hook separado | **Aceita:** hook `refreshToken` injetado + `onUnauthenticated` anti-rajada |
| [011](011-carregamento-de-descriptor-sem-perder-options.md) | Como o Rust carrega o descriptor sem perder options | `DescriptorPool` do `prost-reflect` · bytes brutos · `protox` em build | **Aceita:** bytes brutos em build sem `prost_types` (§8) |
| 012 | Motor de decisão de autorização | Embutido (papel + escopo) · interface plugável (OPA/Cedar/etc.) | Embutido na v0.x, com trait para troca futura |
| 013 | Posicionamento frente a projetos existentes | Citar trabalhos relacionados (§1.6) · omitir | Citar sempre e revisar a cada release |
| 014 | Transporte no navegador | gRPC-Web (`tonic-web` + `createGrpcWebTransport`) · protocolo Connect no servidor | gRPC-Web na v0.x; validar no exemplo (§10.6) |
| 015 | Exceção da regra I7 | Nome diferente · campo `target` com `reason` · lista de exceções no `vexrs check` | Os dois primeiros, com relatório de exceções (§6.4) |
| 016 | Mensagens públicas de erro | `Display` ao cliente · `#[public]` obrigatório | `#[public]` literal obrigatório; interpolação adiada (§7.5) |
| 017 | Cache de papéis | Sem cache · TTL fixo · TTL + invalidação | TTL padrão 60 s + invalidação explícita (§7.2) |
| [018](018-papel-api-key.md) | Papel de principal autenticado por API key | Sempre `MEMBER` · definido pelo `ApiKeyVerifier` | **Aceita:** definido por `ApiKeyVerifier`, padrão `Role::Member` (§6.2.1) |
| 019 | Verificação estática das invariantes | Só no boot · também em `build.rs`/`vexrs check` | Também no build; o boot permanece como segunda barreira (§8.1) |
| [020](020-isolamento-persistencia.md) | Isolamento na persistência | Só convenção · `TenantScope` como tipo · Postgres RLS opt-in | **Aceita:** `TenantScope` construído só por `AuthorizedState` + `vexrs-store` opt-in sem ORM (§7.11) |
| [021](021-skills-agentes-ia.md) | Skills para agentes de IA | Fora do projeto · pacote oficial opcional | **Aceita:** `skills/` na raiz sem duplicar regras, usando `vexrs check` como árbitro (§14.1) |
| 022 | Eventos de decisão de segurança | Sem eventos · evento por decisão via trait | Trait `SecurityEventSink`; `deny` sempre, `allow` amostrado; sem segredos (§7.12) |
| 023 | Diagnóstico de política (`explain`) | Endpoint do servidor · só CLI e harness | Só CLI e harness; nunca endpoint (§14.2) |
| [024](024-contexto-seguranca-jobs.md) | Contexto de segurança em jobs | Copiar credenciais · `JobContext` mínimo, expirável e verificado | **Aceita:** TTL 15 min, HMAC-SHA256 c/ `key_id`, `RevocationChecker`, delegação negada por padrão (§7.13) |
