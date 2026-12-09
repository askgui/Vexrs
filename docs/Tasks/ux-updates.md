# Tasks — UX Updates (CLI e Onboarding)

Melhorias de experiência de uso (`vexrs-cli`) identificadas durante testes do fluxo de um usuário novo criando um projeto do zero.

---

## 1. Validar raiz do app em `vexrs new service`

- **Área:** `cli/src/main.rs`, `cli/src/scaffold.rs`
- **Status:** Concluído
- **Problema observado:**
  - Quando o usuário roda `vexrs new app meu-app` e esquece de entrar na pasta (`cd meu-app`) antes de rodar `vexrs new service notas --surface api`, o comando cria `proto/`, `server/`, `policies/` e `web/` no diretório pai.
  - Em seguida, `vexrs check` falha com `vexrs/policy/v1/policy.proto: File not found.`, sem indicar que o serviço foi criado fora da raiz do app.
- **O que ajustar:**
  - [x] Verificar em `vexrs new service` se o diretório alvo (`--dir`, padrão `.`) é a raiz de um app Vexrs válido (ex.: presença de `proto/vexrs/policy/v1/policy.proto` e `Cargo.toml`).
  - [x] Quando não for, abortar antes de criar arquivos e mostrar mensagem clara orientando `cd <app>` ou `--dir <caminho-do-app>`.
  - [x] Atualizar o `README.md` gerado por `vexrs new app` (`cli/src/scaffold.rs`) incluindo `cd <app>` explicitamente nos próximos passos antes de `vexrs new service`.
  - [x] Adicionar teste unitário na CLI cobrindo a recusa fora da raiz do app.

---

## 2. Fluxo opcional sem Web (`--no-web`)

- **Área:** `cli/src/main.rs`, `cli/src/scaffold.rs`
- **Status:** Concluído
- **Problema observado:**
  - Usuários que querem apenas o servidor Rust precisam apagar `web/` e `buf.yaml`/`buf.gen.yaml` manualmente após `vexrs new app`.
  - Mesmo após apagar `web/`, rodar `vexrs new service` recria `web/src/hooks/use<Servico>.ts`.
- **O que ajustar:**
  - [x] Avaliar suporte à flag `--no-web` em `vexrs new app` e `vexrs new service` para pular `web/`, `buf.yaml` e `buf.gen.yaml`.
  - [x] Em `vexrs new service`, se a pasta `web/` não existir no projeto, não recriar `web/src/hooks/...` automaticamente (ou avisar).

---

## 3. Completar geração `tonic_prost_build` no `build.rs` gerado por `vexrs new app`

- **Área:** `cli/src/scaffold.rs` (`server_build`, `server_lib`)
- **Status:** Concluído
- **Problema observado:**
  - O `server/Cargo.toml` gerado já inclui `tonic-prost-build`, mas o `server/build.rs` gerado executa apenas `vexrs_build::write_descriptor_and_check(...)`.
  - Um usuário novo espera que `cargo build` também gere as structs/traits Rust a partir dos `.proto` em `proto/`, como ocorre em `examples/notes/server/build.rs`.
- **O que ajustar:**
  - [x] Atualizar o template de `server/build.rs` em `cli/src/scaffold.rs` para compilar os `.proto` do app com `prost_build::Config` (`protoc_executable(vexrs_build::resolve_protoc())`) + `tonic_prost_build`, além de `vexrs_build::write_descriptor_and_check`.
  - [x] Documentar/preparar o `include!(concat!(env!("OUT_DIR"), "/...rs"))` no `server/src/lib.rs` gerado (ou atualizar automaticamente ao rodar `vexrs new service`).

---

## 4. Gerar pasta de skills para agentes de IA no `vexrs new app` (e expandir cobertura)

- **Área:** `skills/`, `cli/src/scaffold.rs`, `cli/src/main.rs`, `docs/adr/021-skills-agentes-ia.md`
- **Status:** Concluído
- **Problema observado:**
  - O Vexrs já possui skills em `skills/` (`vexrs-add-service`, `vexrs-security-review`, `vexrs-write-security-tests`), mas o `scaffold_new_app` em `cli/src/scaffold.rs` (`vexrs new app`) ainda não cria a pasta `.agents/skills/` (ou `skills/`) no app gerado para o usuário (ex.: `meu-app/.agents/skills/`).
  - Além disso, as skills atuais em `skills/` usam links relativos para o repositório do framework (`../../CONVENTIONS.md`, `../../docs/architecture/policy-reference.md`), que ficariam quebrados se copiados crus para um app consumidor externo.
  - Faltam skills cobrindo outros fluxos e artefatos do framework além dos 3 iniciais.
- **O que ajustar:**
  - [x] Atualizar `scaffold_new_app` em `cli/src/scaffold.rs` para embutir as skills no `vexrs-cli` (via `include_str!`, no mesmo padrão de `cli/proto/`) e gerar automaticamente a pasta `.agents/skills/` (ou `skills/`) dentro do app criado por `vexrs new app`, com opção `--no-skills` caso o usuário não queira (e subcomando `vexrs skills init` / `update` para projetos existentes).
  - [x] Garantir que as skills destinadas a projetos consumidores sejam **autocontidas** (sem links relativos quebrados para `../../CONVENTIONS.md` ou `../../docs/`), respeitando o `ADR-021` ao usar `vexrs check --report`, `vexrs explain`, `Vexrs::builder().build()` e `TestApp::sweep` como árbitro final.
  - [x] Expandir o catálogo de skills para cobrir todo o ciclo do Vexrs:
    - `vexrs-setup`: pré-requisitos (`protoc`), `vexrs doctor`, `vexrs new app`, wiring de `tonic` + `VexrsGateLayer` + `Authenticator`/`ContextResolver`
    - `vexrs-add-service` *(existente)*: `.proto`, `ServicePolicy`/`MethodPolicy`/`FieldPolicy`, handler fino com `RequestExt`, `VexrsError`
    - `vexrs-write-security-tests` *(existente)*: `TestApp::sweep`, `prove_isolation`, isolamento entre tenants
    - `vexrs-security-review` *(existente)*: auditoria de diffs e `vexrs check --report`
    - `vexrs-cedar-policies`: uso opt-in de `vexrs-cedar`, `vexrs gen --cedar-schema`, `.cedar` e `ENGINE_GATE`/`ENGINE_RESOURCE`
    - `vexrs-persistence-outbox`: `TenantScope`, `vexrs-store-postgres` (RLS), `vexrs-store-redis` e `vexrs-outbox` / `JobContext`
    - `vexrs-ci-diff`: `vexrs diff` e `.vexrs/waivers.toml` como gate de PR
  - [x] Atualizar o `ADR-021` (ou criar adendo) se a distribuição via `vexrs new app` alterar o escopo originalmente decidido.

---

## 5. Remover termos de exemplo/simulação e tornar `vexrs new app` 100% pronto para produção (Server + Web)

- **Área:** `cli/src/scaffold.rs`, `cli/src/main.rs`, `crates/vexrs-policy/src/explain.rs`
- **Status:** Concluído
- **Problema observado:**
  - O `README.md` gerado por `vexrs new app` cita `vexrs new service notes --surface api` (`cli/src/scaffold.rs`), misturando o nome do app de exemplo (`examples/notes`) dentro de projetos novos do usuário.
  - Mensagens na CLI e no `explain` usam termos como `simulado` / `demo` (`vexrs-policy/src/explain.rs`, `cli/src/main.rs`), passando a impressão ao usuário final de que o fluxo é apenas uma simulação e não um ambiente real.
  - Tanto o back-end gerado (`server/src/main.rs` apenas com `println!`, `lib.rs` sem builder/autenticador/store real, `service.rs` sem `impl ...Service`) quanto o front-end gerado (`web/src/transport.ts` com `() => undefined` e `web/src/hooks/use<Servico>.ts` só com `// TODO`) vêm como esqueleto mínimo em vez de estrutura real pronta para produção.
- **O que ajustar:**
  - [x] **Eliminar referências cruzadas a `notes` / `demo` nos scaffolds:**
    - Trocar `notes` por placeholder genérico (`<servico>`) no `README.md` e nas mensagens geradas por `vexrs new app`.
    - Isolar qualquer dado de exemplo exclusivamente em `examples/notes/` e `examples/playground/` (no Web pós-publicação npm, apenas o `playground` deve existir como demo separada).
  - [x] **Revisar textos de CLI (`simulado` / `--demo`):**
    - Em `crates/vexrs-policy/src/explain.rs` e `cli/src/main.rs`, substituir termos que soem como "ambiente falso/simulado" por terminologia técnica clara de análise estática/offline (ex.: `cenário avaliado` / `avaliação offline`) e deixar claro que `--demo`/`--demo-ok` são apenas flags opcionais de demonstração da CLI.
  - [x] **Back-end (`server/`) pronto para uso real em produção:**
    - Gerar `server/src/main.rs` e `server/src/lib.rs` com pipeline real completo (`Vexrs::builder()`, `StripSourceDetailsLayer`, `VexrsGateLayer`, `VexrsTelemetryLayer`, e `GrpcWebLayer` + `CorsLayer` com `VEXRS_ALLOWED_ORIGINS` quando Web estiver habilitado).
    - Estruturar configuração real (sem autenticadores `Demo*` hardcoded) para `Authenticator`, `ContextResolver` e stores/adapters de produção (`vexrs-store-postgres` / `vexrs-store-redis` / `DeploymentMode::MultiInstance` via variáveis de ambiente, além do fallback explícito de desenvolvimento).
    - Ao rodar `vexrs new service`, registrar o serviço automaticamente em `server/src/services/mod.rs`, no `Vexrs::builder().service_name(...)`, nas `Routes` do Tonic e já gerar a implementação real do trait Tonic no `service.rs` usando `RequestExt` e `VexrsError`.
  - [x] **Front-end (`web/`) pronto para uso real (pós-publicação npm):**
    - Atualizar `web/src/transport.ts` gerado para ler `baseUrl` via variável de ambiente, conectar provedores reais de token/contexto e handler real de sessão expirada (`onUnauthenticated`), sem `() => undefined` / `() => {}`.
    - Atualizar `web/src/hooks/use<Servico>.ts` gerado por `vexrs new service` para exportar hooks reais (`useQuery` / `useMutation` via `@vexrs/react`) conectados aos tipos gerados por `buf generate`, sem apenas comentários `// TODO`.
    - Garantir scripts reais em `web/package.json` (`dev`, `build`, `typecheck`, `gen`) compatíveis com `@vexrs/client` e `@vexrs/react` publicados no npm.

---

## 6. Limpar referências internas (ADRs, TODOs de infra e códigos internos) dos arquivos gerados para o usuário final

- **Área:** `proto/vexrs/policy/v1/policy.proto`, `cli/proto/vexrs/policy/v1/policy.proto`, `cli/src/scaffold.rs`, `cli/src/diff.rs`, `crates/vexrs-policy`
- **Status:** Concluído
- **Problema observado:**
  - Os arquivos gerados pelo `vexrs new app` / `vexrs new service` contêm comentários e referências voltadas aos mantenedores do Vexrs, e não ao usuário final da aplicação:
    - Em `proto/vexrs/policy/v1/policy.proto` (e na cópia embutida em `cli/proto/vexrs/policy/v1/policy.proto`):
      - Linhas 7–8: `// Os números de extensão 50100–50102 são do intervalo interno (50000–99999).` / `// Registrar um número no registro global do Protobuf antes da v1.0 (ADR-009).`
      - Linha 71: `// Em quais pontos o motor de autorização é consultado (ADR-030).`
      - Códigos internos como `(invariante I11)`, `(I14)`, `(I8)`, `(I2)`, `(I12)` sem explicação amigável para quem usa o framework.
    - Mensagens de `vexrs diff` / validações (`cli/src/diff.rs`) citam códigos de `ADR-0xx` internos que o usuário final não conhece.
    - `cli/src/scaffold.rs` mistura comentários de desenvolvimento interno do Vexrs nos templates entregues ao projeto do usuário.
- **O que ajustar:**
  - [x] Limpar os comentários de `proto/vexrs/policy/v1/policy.proto` (e manter `cli/proto/vexrs/policy/v1/policy.proto` idêntico para passar `embedded_protos_match_workspace_root`):
    - Remover notas internas de roadmap/manutenção (`ADR-009`, `ADR-030`, "antes da v1.0", registro global) dos arquivos entregues ao usuário final — deixar notas de ADR/roadmap apenas em `docs/adr/` e `docs/roadmap.md`.
    - Substituir comentários com códigos secos (`I8`, `I11`, `I12`, `I14`) por explicações diretas e úteis para quem escreve o `.proto` do app.
  - [x] Auditar todos os templates de `cli/src/scaffold.rs` (`new app` e `new service`) e mensagens da CLI (`cli/src/main.rs`, `cli/src/diff.rs`) para garantir que não exponham contexto interno do desenvolvimento do Vexrs (ADRs, tarefas pré-v1.0 ou notas de mantenedor) ao usuário final.



